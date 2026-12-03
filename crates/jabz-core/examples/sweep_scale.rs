//! Sweep latency versus process count (M6 benchmark).
//!
//! Spawns `sleep` processes until `/proc` lists each target count, then times
//! `Sampler::sample` (after a warm-up sweep) with the slow-field refresh
//! period at 1 (every file every sweep, the pre-M6 sampler) and at the
//! default. Also reports the JSON size of one snapshot. Prints JSON.
//!
//! ```text
//! cargo run --release -p jabz-core --example sweep_scale -- 100,500,1000,5000 40
//! ```
//! Run as root to read every process's `io` and `fd/` like the system daemon.

use jabz_core::snapshot::{Sampler, DEFAULT_SLOW_EVERY};
use std::process::{Child, Command, Stdio};
use std::time::Instant;

fn visible() -> usize {
    jabz_core::proc::ProcFs::default()
        .pids()
        .map_or(0, |p| p.len())
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len().saturating_sub(1)) as f64 * p).round() as usize;
    sorted.get(i).copied().unwrap_or(0.0)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let counts: Vec<usize> = args
        .next()
        .unwrap_or_else(|| "100,500,1000,5000".into())
        .split(',')
        .filter_map(|s| s.parse().ok())
        .collect();
    let iters: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(40);
    let mut children: Vec<Child> = Vec::new();
    let mut rows = Vec::new();
    for &target in &counts {
        while visible() < target {
            match Command::new("sleep")
                .arg("3600")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
            {
                Ok(c) => children.push(c),
                Err(e) => {
                    eprintln!("spawn failed at {}: {e}", children.len());
                    break;
                }
            }
        }
        for slow_every in [1, DEFAULT_SLOW_EVERY] {
            let mut s = Sampler::default();
            s.set_slow_every(slow_every);
            let first = s.sample().expect("sweep");
            let json = serde_json::to_vec(&first).map_or(0, |v| v.len());
            let mut ms = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t = Instant::now();
                let snap = s.sample().expect("sweep");
                ms.push(t.elapsed().as_secs_f64() * 1000.0);
                std::hint::black_box(snap);
            }
            ms.sort_by(f64::total_cmp);
            let mean = ms.iter().sum::<f64>() / ms.len().max(1) as f64;
            rows.push(serde_json::json!({
                "target": target,
                "procs": first.procs.len(),
                "slow_every": slow_every,
                "iters": iters,
                "mean_ms": mean,
                "p50_ms": pct(&ms, 0.5),
                "p99_ms": pct(&ms, 0.99),
                "snapshot_json_bytes": json,
                "bytes_per_proc": json as f64 / first.procs.len().max(1) as f64,
            }));
            eprintln!(
                "{}",
                rows.last().map(ToString::to_string).unwrap_or_default()
            );
        }
    }
    for c in &mut children {
        let _ = c.kill();
    }
    for c in &mut children {
        let _ = c.wait();
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({ "sweep": rows })).unwrap_or_default()
    );
}
