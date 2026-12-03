//! Stress tests (M6). The 64-client test is fast and always runs; the heavy
//! ones are `#[ignore]`d and run with
//!
//! ```text
//! cargo test --release -p jabzd --test stress -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Sizes can be lowered for CI with `JABZ_STRESS_PROCS` (default 5000),
//! `JABZ_STRESS_SECS` (default 30) and `JABZ_STRESS_CLIENTS` (default 64).
//! Each test prints one `STRESS {json}` line with its measurements;
//! the measurements are collected from these lines.

#![allow(clippy::unwrap_used)]

mod common;

use common::{wait_until, TestDaemon, CLIENT};
use jabz_client::{Client, Subscription};
use jabz_core::protocol::{Action, EventBody, Signal, Topic};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_jabzd"))
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// VmRSS of `pid` in KiB.
fn rss_kib(pid: i32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

/// utime + stime of `pid` in clock ticks.
fn cpu_ticks(pid: i32) -> u64 {
    jabz_core::proc::ProcFs::default()
        .stat(pid)
        .map_or(0, |s| s.cpu_ticks())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

fn stats_ms(mut v: Vec<f64>) -> serde_json::Value {
    v.sort_by(f64::total_cmp);
    serde_json::json!({
        "n": v.len(),
        "p50_ms": percentile(&v, 0.50),
        "p99_ms": percentile(&v, 0.99),
        "max_ms": v.last().copied().unwrap_or(0.0),
    })
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed().as_secs_f64() * 1000.0)
}

/// Many `sleep` processes, killed on drop.
struct Sleepers(Vec<Child>);

impl Sleepers {
    fn spawn(n: usize) -> Self {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            match Command::new("sleep")
                .arg("600")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => v.push(c),
                Err(e) => {
                    eprintln!("stopped spawning at {}: {e}", v.len());
                    break;
                }
            }
        }
        Self(v)
    }
}

impl Drop for Sleepers {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
        }
        for c in &mut self.0 {
            let _ = c.wait();
        }
    }
}

// ---------------------------------------------------------------------------

#[test]
fn concurrent_clients_with_a_subscriber() {
    let n = env_usize("JABZ_STRESS_CLIENTS", 64);
    let d = TestDaemon::start_with(bin(), &["--max-clients", &(n + 8).to_string()]);
    let socket = d.socket.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let sub = {
        let socket = socket.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut s =
                Subscription::open(Some(&socket), CLIENT, &[Topic::Snapshot], Some(200)).unwrap();
            s.set_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = 0;
            while !stop.load(Ordering::SeqCst) {
                if let EventBody::Snapshot(_) = s.next_event().unwrap().body {
                    got += 1;
                }
            }
            got
        })
    };
    let barrier = Arc::new(Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let socket = socket.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut c = Client::connect_at(Some(&socket), CLIENT).unwrap();
                c.set_timeout(Some(Duration::from_secs(60))).unwrap();
                barrier.wait();
                let mut lat = Vec::new();
                for _ in 0..10 {
                    let (snap, ms) = timed(|| c.snapshot().unwrap());
                    assert!(!snap.procs.is_empty());
                    lat.push(ms);
                    let (h, ms) = timed(|| c.hello_as(CLIENT).unwrap());
                    assert_eq!(h.protocol, 1);
                    lat.push(ms);
                }
                lat
            })
        })
        .collect();
    let lat: Vec<f64> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    stop.store(true, Ordering::SeqCst);
    let snapshots = sub.join().unwrap();
    assert!(snapshots >= 1, "the subscriber kept receiving");
    println!(
        "STRESS {}",
        serde_json::json!({"test": "concurrent_clients", "clients": n,
                           "latency": stats_ms(lat), "subscriber_snapshots": snapshots})
    );
}

/// Leave room under the cgroup's task limit (`pids.max`, which systemd sets
/// from `TasksMax=`) for jabzd's own threads and the test harness. A small VM
/// caps a user slice at a few thousand tasks (4,878 on a 1 GiB Hyper-V
/// guest), and spawning right up to that limit makes the daemon's own spawn
/// fail with EAGAIN.
fn cap_to_task_limit(wanted: usize) -> usize {
    const HEADROOM: usize = 300;
    let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup") else {
        return wanted;
    };
    let Some(own) = cg.lines().find_map(|l| l.strip_prefix("0::")) else {
        return wanted;
    };
    let read = |dir: &str, f: &str| -> Option<usize> {
        std::fs::read_to_string(format!("/sys/fs/cgroup{dir}/{f}"))
            .ok()?
            .trim()
            .parse()
            .ok() // "max" doesn't parse, so it counts as no limit
    };
    // The limit can sit on any ancestor (systemd puts TasksMax on the user
    // slice, not on the session scope), so take the tightest room left.
    let mut room = usize::MAX;
    let mut dir = own.trim_end_matches('/').to_string();
    loop {
        if let (Some(max), Some(cur)) = (read(&dir, "pids.max"), read(&dir, "pids.current")) {
            room = room.min(max.saturating_sub(cur));
        }
        match dir.rfind('/') {
            Some(i) if !dir.is_empty() => dir.truncate(i),
            _ => break,
        }
    }
    if room < wanted + HEADROOM {
        let n = room.saturating_sub(HEADROOM);
        eprintln!("many_processes: capping {wanted} -> {n} (cgroup task room {room})");
        n
    } else {
        wanted
    }
}

#[test]
#[ignore = "heavy: spawns JABZ_STRESS_PROCS (5000) processes"]
fn many_processes() {
    let n = cap_to_task_limit(env_usize("JABZ_STRESS_PROCS", 5000));
    let secs = env_usize("JABZ_STRESS_SECS", 30) as u64;
    let sleepers = Sleepers::spawn(n);
    assert!(sleepers.0.len() >= n * 9 / 10, "could not spawn enough");
    // The default 1 s sweep, like production.
    let d = TestDaemon::start_with(bin(), &["--interval-ms", "1000"]);
    let mut c = d.client();
    assert!(wait_until(Duration::from_secs(30), || c
        .snapshot()
        .unwrap()
        .procs
        .len()
        >= sleepers.0.len()));
    let rss0 = rss_kib(d.pid());
    let ticks0 = cpu_ticks(d.pid());
    let t0 = Instant::now();
    let mut lat = Vec::new();
    let mut bytes = 0;
    let mut max_rss = rss0;
    while t0.elapsed() < Duration::from_secs(secs) {
        let (v, ms) = timed(|| c.call_raw("snapshot.get", serde_json::Value::Null).unwrap());
        lat.push(ms);
        bytes = serde_json::to_vec(&v).unwrap().len();
        max_rss = max_rss.max(rss_kib(d.pid()));
        std::thread::sleep(Duration::from_millis(500));
    }
    let cpu_pct = (cpu_ticks(d.pid()) - ticks0) as f64
        / jabz_core::proc::clock_ticks() as f64
        / t0.elapsed().as_secs_f64()
        * 100.0;
    let procs = c.snapshot().unwrap().procs.len();
    println!(
        "STRESS {}",
        serde_json::json!({"test": "many_processes", "spawned": sleepers.0.len(),
            "visible": procs, "secs": secs, "jabzd_cpu_pct": cpu_pct,
            "rss_start_kib": rss0, "rss_max_kib": max_rss,
            "snapshot_get": stats_ms(lat), "snapshot_bytes": bytes})
    );
    // Bounded: no growth beyond a sane ceiling while the process set is stable.
    assert!(max_rss < 256 * 1024, "jabzd RSS {max_rss} KiB");
    assert!(
        max_rss < rss0 * 2 + 32 * 1024,
        "RSS grew {rss0} -> {max_rss} KiB"
    );
}

#[test]
#[ignore = "heavy: thousands of short-lived processes per second"]
fn fork_churn() {
    let secs = env_usize("JABZ_STRESS_SECS", 30) as u64;
    let workers = 4;
    // stress-ng if present (fork + exit as fast as possible), else a shell loop.
    let churn: Vec<Child> = if Command::new("stress-ng").arg("--version").output().is_ok() {
        vec![Command::new("stress-ng")
            .args([
                "--fork",
                &workers.to_string(),
                "--timeout",
                &format!("{secs}s"),
                "--quiet",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()]
    } else {
        (0..workers)
            .map(|_| {
                Command::new("sh")
                    .args(["-c", &format!("end=$(($(date +%s)+{secs})); while [ $(date +%s) -lt $end ]; do /bin/true; done")])
                    .spawn()
                    .unwrap()
            })
            .collect()
    };
    let d = TestDaemon::start_with(bin(), &["--interval-ms", "200"]);
    let mut c = d.client();
    let pid_start = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().nth(4)?.parse::<u64>().ok())
        .unwrap_or(0);
    let rss0 = rss_kib(d.pid());
    let ticks0 = cpu_ticks(d.pid());
    let t0 = Instant::now();
    let mut lat = Vec::new();
    let mut max_rss = rss0;
    let mut last_ts = 0;
    let mut sweeps = 0;
    while t0.elapsed() < Duration::from_secs(secs) {
        let (snap, ms) = timed(|| c.snapshot().unwrap());
        lat.push(ms);
        if snap.ts_ms != last_ts {
            sweeps += 1;
            last_ts = snap.ts_ms;
        }
        max_rss = max_rss.max(rss_kib(d.pid()));
        std::thread::sleep(Duration::from_millis(100));
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let cpu_pct =
        (cpu_ticks(d.pid()) - ticks0) as f64 / jabz_core::proc::clock_ticks() as f64 / elapsed
            * 100.0;
    let pid_end = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().nth(4)?.parse::<u64>().ok())
        .unwrap_or(0);
    for mut ch in churn {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    // Still healthy after the storm, and actions still work.
    let s = common::Spawned::sleep();
    c.act(
        s.id,
        Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: None,
        },
    )
    .unwrap();
    println!(
        "STRESS {}",
        serde_json::json!({"test": "fork_churn", "secs": secs,
            "forks_per_s_approx": (pid_end.saturating_sub(pid_start)) as f64 / elapsed,
            "jabzd_cpu_pct": cpu_pct, "rss_start_kib": rss0, "rss_max_kib": max_rss,
            "snapshots_observed": sweeps, "snapshot_get": stats_ms(lat)})
    );
    assert!(
        sweeps as f64 >= elapsed * 2.0,
        "sampler fell behind: {sweeps} sweeps in {elapsed:.0}s"
    );
    assert!(
        max_rss < rss0 * 2 + 32 * 1024,
        "RSS grew {rss0} -> {max_rss} KiB"
    );
}

#[test]
#[ignore = "slow: holds a non-reading subscriber for JABZ_STRESS_SECS"]
fn slow_consumer_does_not_hurt_others() {
    let secs = env_usize("JABZ_STRESS_SECS", 30) as u64;
    let sleepers = Sleepers::spawn(env_usize("JABZ_STRESS_PROCS", 5000).min(1000));
    let d = TestDaemon::start_with(bin(), &["--interval-ms", "200"]);
    // Subscribed to everything, never reads: its socket buffer fills with
    // ~100 KiB+ snapshots within a second.
    let mut slow = Subscription::open(
        Some(&d.socket),
        CLIENT,
        &[Topic::Snapshot, Topic::Events],
        Some(200),
    )
    .unwrap();
    let mut fast =
        Subscription::open(Some(&d.socket), CLIENT, &[Topic::Snapshot], Some(200)).unwrap();
    fast.set_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut c = d.client();
    let rss0 = rss_kib(d.pid());
    let mut lat = Vec::new();
    let mut gaps = Vec::new();
    let mut max_rss = rss0;
    let t0 = Instant::now();
    let mut last = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        if let EventBody::Snapshot(_) = fast.next_event().unwrap().body {
            gaps.push(last.elapsed().as_secs_f64() * 1000.0);
            last = Instant::now();
        }
        let (_, ms) = timed(|| c.snapshot().unwrap());
        lat.push(ms);
        max_rss = max_rss.max(rss_kib(d.pid()));
    }
    // The slow one either was dropped (write timeout) or still gets the
    // latest snapshot; it never got a backlog.
    slow.set_timeout(Some(Duration::from_secs(5))).unwrap();
    let slow_alive = slow.next_event().is_ok();
    println!(
        "STRESS {}",
        serde_json::json!({"test": "slow_consumer", "secs": secs, "procs": sleepers.0.len(),
            "rss_start_kib": rss0, "rss_max_kib": max_rss, "slow_still_connected": slow_alive,
            "fast_snapshot_gap": stats_ms(gaps.clone()), "snapshot_get": stats_ms(lat)})
    );
    gaps.sort_by(f64::total_cmp);
    assert!(percentile(&gaps, 0.99) < 2000.0, "fast subscriber starved");
    assert!(
        max_rss < rss0 * 2 + 32 * 1024,
        "RSS grew {rss0} -> {max_rss} KiB"
    );
}
