//! Parser and sampler tests against the fixture tree in `tests/fixtures/proc`.
//!
//! The fixture contains PID 1, kthreadd and a kworker, sshd, a process named
//! `evil) (name` (to exercise the `stat` comm parsing), two children of it, a
//! process with a malformed `stat` (999) and a non-numeric directory.

// Test helpers outside #[test] fns are not covered by allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]

use jabz_core::proc::{PressureKind, ProcFs};
use jabz_core::protocol::ProtectedReason;
use jabz_core::safety::{Protection, SafetyContext};
use jabz_core::snapshot::Sampler;
use jabz_core::tree::ProcTree;
use jabz_core::ProcId;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn fs() -> ProcFs {
    ProcFs::new(fixtures().join("proc"))
}

fn sampler(root: &Path) -> Sampler {
    Sampler::with_passwd(ProcFs::new(root), fixtures().join("passwd"))
}

#[test]
fn lists_numeric_pids_only() {
    assert_eq!(
        fs().pids().unwrap(),
        vec![1, 2, 3, 77, 999, 1234, 1300, 1301]
    );
}

#[test]
fn stat_with_parens_in_comm() {
    let st = fs().stat(1234).unwrap();
    assert_eq!(st.comm, "evil) (name");
    assert_eq!(st.state, 'R');
    assert_eq!(st.ppid, 1);
    assert_eq!(st.nice, 5);
    assert_eq!(st.num_threads, 4);
    assert_eq!(st.utime, 2000);
    assert_eq!(st.stime, 500);
    assert_eq!(st.start_time, 5000);
    assert_eq!(fs().comm(1234).unwrap(), "evil) (name");
}

#[test]
fn per_process_files() {
    let f = fs();
    let status = f.status(1234).unwrap();
    assert_eq!(status.real_uid(), Some(1000));
    assert_eq!(status.threads, Some(4));
    assert_eq!(f.statm(1234).unwrap().resident, 2560);
    assert_eq!(f.io(1234).unwrap().write_bytes, 8192);
    assert_eq!(
        f.cmdline(1234).unwrap(),
        vec!["/usr/bin/evil", "--flag", "with space"]
    );
    assert!(f.cmdline(2).unwrap().is_empty());
    let cg = f.cgroup(77).unwrap();
    assert_eq!(
        jabz_core::proc::unified_path(&cg),
        Some("/system.slice/ssh.service")
    );
    assert_eq!(f.fd_count(1).unwrap(), 3);
    assert_eq!(f.status(2).unwrap().vm_rss_kb, None);
}

#[test]
fn missing_and_malformed() {
    let f = fs();
    assert!(f.stat(4242).unwrap_err().is_gone());
    assert!(f.status(4242).unwrap_err().is_gone());
    assert!(matches!(f.stat(999), Err(jabz_core::Error::Parse { .. })));
}

#[test]
fn system_files() {
    let f = fs();
    let st = f.system_stat().unwrap();
    assert_eq!(st.cpu_count, 2);
    assert_eq!(st.btime, Some(1_700_000_000));
    assert_eq!(st.cpu.total(), 93_800);
    let mem = f.meminfo().unwrap();
    assert_eq!(mem.total, 16_384_000 * 1024);
    assert_eq!(mem.available, 8_192_000 * 1024);
    assert_eq!(f.uptime().unwrap(), 1000.0);
    let cpu = f.pressure(PressureKind::Cpu).unwrap().unwrap();
    assert_eq!(cpu.some.avg10, 1.5);
    assert!(cpu.full.is_none());
    let io = f.pressure(PressureKind::Io).unwrap().unwrap();
    assert_eq!(io.full.unwrap().total_us, 500);
    // A kernel without PSI has no /proc/pressure: not an error.
    let empty = ProcFs::new(fixtures().join("does-not-exist"));
    assert!(empty.pressure(PressureKind::Memory).unwrap().is_none());
}

#[test]
fn first_sweep() {
    let snap = sampler(&fixtures().join("proc")).sample().unwrap();
    assert_eq!(snap.cpu_count, 2);
    assert_eq!(snap.mem_total, 16_384_000 * 1024);
    let pids: Vec<i32> = snap.procs.iter().map(|p| p.id.pid).collect();
    assert_eq!(
        pids,
        vec![1, 2, 3, 77, 1234, 1300, 1301],
        "999 is malformed and skipped"
    );

    let page = jabz_core::proc::page_size();
    let evil = snap.procs.iter().find(|p| p.id.pid == 1234).unwrap();
    assert_eq!(evil.id, ProcId::new(1234, 5000));
    assert_eq!(evil.comm, "evil) (name");
    assert_eq!(evil.name, "evil) (name");
    assert_eq!(evil.user, "alice");
    assert_eq!(evil.uid, 1000);
    assert_eq!(evil.cmdline, "/usr/bin/evil --flag with space");
    assert_eq!(evil.state, 'R');
    assert_eq!(evil.nice, 5);
    assert_eq!(evil.priority, 25);
    assert_eq!(evil.num_threads, 4);
    assert_eq!(evil.rss, 2560 * page);
    assert_eq!(evil.vms, 25600 * page);
    assert_eq!(evil.fd_count, Some(3));
    assert_eq!(evil.unit.as_deref(), Some("app-evil-1234.scope"));
    assert_eq!(evil.cpu_pct, 0.0, "no rate on the first sweep");
    assert_eq!(evil.io_read_bps, None);
    let tck = jabz_core::proc::clock_ticks();
    assert_eq!(evil.started_at_ms, 1_700_000_000_000 + 5000 * 1000 / tck);
    assert!(!evil.is_kernel_thread);

    let by = |pid| snap.procs.iter().find(|p| p.id.pid == pid).unwrap();
    assert_eq!(by(1301).name, "gnome-terminal-server");
    assert_eq!(by(77).name, "sshd");
    assert_eq!(by(77).user, "root");
    assert_eq!(by(77).unit.as_deref(), Some("ssh.service"));
    assert!(by(2).is_kernel_thread);
    assert!(by(3).is_kernel_thread);
    assert!(!by(1).is_kernel_thread);
    assert_eq!(by(2).rss, 0);
}

#[test]
fn tree_and_safety_on_fixture() {
    let mut snap = sampler(&fixtures().join("proc")).sample().unwrap();
    {
        let tree = ProcTree::new(&snap.procs);
        let kids: Vec<i32> = tree.children(1234).iter().map(|p| p.id.pid).collect();
        assert_eq!(kids, vec![1300, 1301]);
        let up: Vec<i32> = tree.ancestors(1300).iter().map(|p| p.id.pid).collect();
        assert_eq!(up, vec![1234, 1]);
    }
    Protection::new(["sleep"]).annotate(&mut snap, None);
    let by = |pid| {
        snap.procs
            .iter()
            .find(|p| p.id.pid == pid)
            .unwrap()
            .protected
    };
    assert_eq!(by(1), Some(ProtectedReason::Init));
    assert_eq!(by(2), Some(ProtectedReason::KernelThread));
    assert_eq!(by(3), Some(ProtectedReason::KernelThread));
    assert_eq!(by(77), Some(ProtectedReason::SshDaemon));
    assert_eq!(by(1234), None);
    assert_eq!(by(1300), Some(ProtectedReason::Config));

    let tree = ProcTree::new(&snap.procs);
    let policy = Protection::default();
    let ctx = SafetyContext {
        daemon_pid: Some(1301),
        caller_session: None,
    };
    let c = policy.classifier(&tree, ctx);
    assert_eq!(
        c.classify(tree.get(1301).unwrap()),
        Some(ProtectedReason::Jabzd)
    );
    assert_eq!(
        c.classify(tree.get(1234).unwrap()),
        Some(ProtectedReason::JabzdAncestor)
    );
}

// ---------------------------------------------------------------------------
// Two sweeps over a mutable copy of the fixture.
// ---------------------------------------------------------------------------

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

fn stat_line(pid: i32, comm: &str, ppid: i32, utime: u64, stime: u64, start: u64) -> String {
    format!(
        "{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194304 100 0 0 0 {utime} {stime} 0 0 20 0 1 0 \
         {start} 104857600 2560 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 1 0 0 0 0 0\n"
    )
}

#[test]
fn second_sweep_computes_rates_and_handles_pid_reuse() {
    let root = std::env::temp_dir().join(format!("jabz-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    copy_dir(&fixtures().join("proc"), &root);
    let mut s = sampler(&root);
    let first = s.sample().unwrap();
    assert_eq!(first.cpu_busy_pct, 0.0);

    // One second later (uptime +1 s). Totals +200 ticks, of which 50 busy.
    std::fs::write(root.join("uptime"), "1001.00 1901.00\n").unwrap();
    std::fs::write(
        root.join("stat"),
        "cpu  10040 200 3010 80150 500 0 100 0 0 0\ncpu0 1 0 0 0\ncpu1 1 0 0 0\nbtime 1700000000\n",
    )
    .unwrap();
    // 1234 used 40 + 10 ticks = 0.5 s of CPU → 50 %, and read 1 MB.
    let evil = std::fs::read_to_string(root.join("1234/stat")).unwrap();
    std::fs::write(
        root.join("1234/stat"),
        evil.replacen(" 2000 500 ", " 2040 510 ", 1),
    )
    .unwrap();
    std::fs::write(
        root.join("1234/io"),
        "rchar: 0\nwchar: 0\nread_bytes: 1004096\nwrite_bytes: 8192\n",
    )
    .unwrap();
    // PID 1300 exited and the PID was reused by a new process (new start
    // time, after the previous sweep at uptime 1000 s = 100000 ticks) that
    // used 10 ticks: its rate must not be computed against the old 1300.
    let tck = jabz_core::proc::clock_ticks();
    let new_start = 1000 * tck + tck / 2;
    std::fs::write(
        root.join("1300/stat"),
        stat_line(1300, "sleep", 1234, 10, 0, new_start),
    )
    .unwrap();
    // A process that started before the previous sweep but was not seen then
    // (e.g. unreadable) gets no rate.
    copy_dir(&root.join("77"), &root.join("1400"));
    std::fs::write(
        root.join("1400/stat"),
        stat_line(1400, "late", 1, 30, 0, 50),
    )
    .unwrap();

    let second = s.sample().unwrap();
    let by = |pid| second.procs.iter().find(|p| p.id.pid == pid).unwrap();
    assert!(
        (second.cpu_busy_pct - 25.0).abs() < 1e-9,
        "{}",
        second.cpu_busy_pct
    );
    let evil = by(1234);
    assert!(
        (evil.cpu_pct - 50.0 * 100.0 / tck as f64).abs() < 1e-6,
        "{}",
        evil.cpu_pct
    );
    assert!((evil.io_read_bps.unwrap() - 1_000_000.0).abs() < 1e-6);
    assert_eq!(evil.io_write_bps, Some(0.0));
    let reused = by(1300);
    assert_eq!(reused.id, ProcId::new(1300, new_start));
    assert!(
        (reused.cpu_pct - 10.0 * 100.0 / tck as f64).abs() < 1e-6,
        "{}",
        reused.cpu_pct
    );
    assert_eq!(
        reused.io_read_bps, None,
        "no previous io reading for the new process"
    );
    let late = by(1400);
    assert_eq!(late.cpu_pct, 0.0);
    // Unchanged process: zero.
    assert_eq!(by(77).cpu_pct, 0.0);

    let _ = std::fs::remove_dir_all(&root);
}
