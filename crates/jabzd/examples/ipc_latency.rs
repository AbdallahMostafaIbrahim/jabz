//! IPC round-trip latency against a running jabzd (M6 benchmark): `hello`,
//! `snapshot.get` and `action.preview` (TERM on a sleep child), plus the
//! size of the `snapshot.get` answer. Prints JSON.
//!
//! ```text
//! cargo run --release -p jabzd --example ipc_latency -- /path/to/jabzd.sock 500
//! ```

use jabz_client::Client;
use jabz_core::protocol::{Action, Signal};
use jabz_core::ProcId;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn pct(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len().saturating_sub(1)) as f64 * p).round() as usize;
    sorted.get(i).copied().unwrap_or(0.0)
}

fn summary(mut v: Vec<f64>) -> serde_json::Value {
    v.sort_by(f64::total_cmp);
    let mean = v.iter().sum::<f64>() / v.len().max(1) as f64;
    serde_json::json!({"n": v.len(), "mean_ms": mean, "p50_ms": pct(&v, 0.5),
                       "p99_ms": pct(&v, 0.99), "max_ms": v.last().copied().unwrap_or(0.0)})
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let socket = PathBuf::from(args.next().unwrap_or_else(|| "/run/jabz/jabzd.sock".into()));
    let n: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(500);

    let mut child = std::process::Command::new("sleep").arg("600").spawn()?;
    let target = ProcId::of(&Default::default(), child.id() as i32)?;
    let mut c = Client::connect_at(Some(&socket), "bench/1")?;
    c.set_timeout(Some(Duration::from_secs(30)))?;
    // Wait until the daemon has swept the child.
    let end = Instant::now() + Duration::from_secs(10);
    while !c.snapshot()?.procs.iter().any(|p| p.id == target) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let term = Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: None,
    };

    let mut hello = Vec::with_capacity(n);
    let mut snap = Vec::with_capacity(n);
    let mut preview = Vec::with_capacity(n);
    let mut connect_hello = Vec::with_capacity(n / 10 + 1);
    for i in 0..n {
        let t = Instant::now();
        c.hello_as("bench/1")?;
        hello.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        std::hint::black_box(c.snapshot()?);
        snap.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        c.preview(target, term.clone(), false)?;
        preview.push(t.elapsed().as_secs_f64() * 1e3);
        if i % 10 == 0 {
            let t = Instant::now();
            let fresh = Client::connect_at(Some(&socket), "bench/1")?;
            connect_hello.push(t.elapsed().as_secs_f64() * 1e3);
            drop(fresh);
        }
    }

    // Raw size of one snapshot.get answer line, and the time to read it
    // without deserializing (transport + daemon serialization only).
    let mut raw = Vec::with_capacity(n);
    let mut bytes = 0;
    let mut s = UnixStream::connect(&socket)?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    for i in 0..n {
        let t = Instant::now();
        writeln!(s, r#"{{"v":1,"id":{i},"method":"snapshot.get"}}"#)?;
        line.clear();
        r.read_line(&mut line)?;
        raw.push(t.elapsed().as_secs_f64() * 1e3);
        bytes = line.len();
    }
    let procs = c.snapshot()?.procs.len();
    let _ = child.kill();
    let _ = child.wait();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "procs": procs,
            "iterations": n,
            "hello": summary(hello),
            "connect_and_hello": summary(connect_hello),
            "snapshot_get": summary(snap),
            "snapshot_get_raw_line": summary(raw),
            "action_preview": summary(preview),
            "snapshot_bytes": bytes,
        }))?
    );
    Ok(())
}
