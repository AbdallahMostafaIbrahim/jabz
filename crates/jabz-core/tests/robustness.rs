//! Robustness of the parsers and the sampler against hostile or vanishing
//! input: `/proc` files that disappear or are truncated between two reads,
//! randomized garbage fed to every parser, and randomized request lines fed
//! to the protocol decoder. None of these may panic; the sampler must skip
//! or degrade a process instead of failing the sweep.
//!
//! The randomized tests use a fixed-seed xorshift generator (no extra
//! dependency) so failures are reproducible; `JABZ_FUZZ_ITERS` raises the
//! iteration count for a longer local run.

#![allow(clippy::unwrap_used)]

use jabz_core::proc::{self, ProcFs};
use jabz_core::protocol::{Call, Request};
use jabz_core::snapshot::Sampler;
use jabz_core::ProcId;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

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

/// A private, writable copy of the fixture tree, removed on drop.
struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("jabz-robust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        copy_dir(&fixtures().join("proc"), &root);
        Self(root)
    }
    fn sampler(&self) -> Sampler {
        Sampler::with_passwd(ProcFs::new(&self.0), fixtures().join("passwd"))
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pids(s: &jabz_core::protocol::Snapshot) -> Vec<i32> {
    s.procs.iter().map(|p| p.id.pid).collect()
}

fn iters(default: usize) -> usize {
    std::env::var("JABZ_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// /proc fields vanishing mid-read
// ---------------------------------------------------------------------------

#[test]
fn files_vanishing_after_stat_mean_the_process_exited() {
    // The kernel removes all of /proc/<pid> at once when a process is
    // reaped; a file missing after `stat` was read means it exited mid-sweep.
    let t = Tree::new("only-stat");
    for f in ["status", "statm", "io", "cmdline", "cgroup", "comm"] {
        std::fs::remove_file(t.path(&format!("1234/{f}"))).unwrap();
    }
    std::fs::remove_dir_all(t.path("1234/fd")).unwrap();
    let snap = t.sampler().sample().unwrap();
    assert!(!pids(&snap).contains(&1234), "skipped as exited");
    assert!(
        pids(&snap).contains(&1300),
        "the rest of the sweep is intact"
    );
}

#[test]
fn unreadable_files_degrade_fields_instead_of_dropping_the_process() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped as root: permissions are not enforced");
        return;
    }
    let t = Tree::new("denied");
    let deny = |rel: &str| {
        std::fs::set_permissions(t.path(rel), std::fs::Permissions::from_mode(0o000)).unwrap()
    };
    // Like another user's io/fd, and a status we may not read.
    deny("1234/io");
    deny("1234/status");
    deny("1234/fd");
    let mut s = t.sampler();
    s.sample().unwrap();
    let snap = s.sample().unwrap();
    let p = snap.procs.iter().find(|p| p.id.pid == 1234).unwrap();
    assert_eq!(p.comm, "evil) (name");
    assert_eq!(p.cmdline, "/usr/bin/evil --flag with space");
    assert_eq!(p.fd_count, None);
    assert_eq!(p.io_read_bps, None);
    // No status: the owner comes from the directory's owner (this user).
    // SAFETY: getuid has no preconditions.
    assert_eq!(p.uid, unsafe { libc::getuid() });
    for rel in ["1234/io", "1234/status", "1234/fd"] {
        std::fs::set_permissions(t.path(rel), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn process_vanishing_between_sweeps_is_dropped_not_an_error() {
    let t = Tree::new("vanish");
    let mut s = t.sampler();
    let first = s.sample().unwrap();
    assert!(pids(&first).contains(&1300));
    std::fs::remove_dir_all(t.path("1300")).unwrap();
    let second = s.sample().unwrap();
    assert!(!pids(&second).contains(&1300));
    assert!(pids(&second).contains(&1301), "its sibling is still there");
}

#[test]
fn truncated_or_empty_stat_skips_only_that_process() {
    let t = Tree::new("trunc");
    let good = std::fs::read_to_string(t.path("1301/stat")).unwrap();
    // Cut mid-way: the process exited while the kernel formatted the file.
    std::fs::write(t.path("1301/stat"), &good[..good.len() / 2]).unwrap();
    std::fs::write(t.path("1300/stat"), "").unwrap();
    let snap = t.sampler().sample().unwrap();
    let got = pids(&snap);
    assert!(!got.contains(&1301));
    assert!(!got.contains(&1300));
    assert!(got.contains(&1234) && got.contains(&1));
}

#[test]
fn garbage_in_optional_files_degrades_fields() {
    let t = Tree::new("garbage");
    std::fs::write(t.path("1234/io"), b"\xff\xfe not io at all").unwrap();
    std::fs::write(t.path("1234/status"), b"\x00\x01\x02").unwrap();
    std::fs::write(t.path("1234/cgroup"), "weird line without colons\n").unwrap();
    std::fs::write(t.path("1234/cmdline"), b"a\xffb\0c\0").unwrap();
    let snap = t.sampler().sample().unwrap();
    let p = snap.procs.iter().find(|p| p.id.pid == 1234).unwrap();
    assert_eq!(p.io_read_bps, None);
    assert_eq!(p.cgroup, None);
    assert_eq!(p.cmdline, "a\u{fffd}b c");
}

#[test]
fn system_files_missing_fail_the_sweep_cleanly() {
    let t = Tree::new("nosys");
    std::fs::remove_file(t.path("meminfo")).unwrap();
    assert!(t.sampler().sample().is_err(), "an error, not a panic");
}

// ---------------------------------------------------------------------------
// Slow-field cache (M6): correctness of what is cached and when it refreshes
// ---------------------------------------------------------------------------

#[test]
fn cached_fields_refresh_on_exec_and_periodically() {
    let t = Tree::new("cache");
    let mut s = t.sampler();
    s.set_slow_every(1000); // refresh only on first sight / exec / reuse
    let first = s.sample().unwrap();
    let by = |snap: &jabz_core::protocol::Snapshot, pid| {
        snap.procs.iter().find(|p| p.id.pid == pid).unwrap().clone()
    };
    assert_eq!(
        by(&first, 1301).cmdline,
        "/usr/libexec/gnome-terminal-server"
    );

    // argv rewritten without an exec: cached until the periodic refresh.
    std::fs::write(t.path("1301/cmdline"), b"rewritten\0argv\0").unwrap();
    let second = s.sample().unwrap();
    assert_eq!(
        by(&second, 1301).cmdline,
        "/usr/libexec/gnome-terminal-server",
        "cached between refreshes"
    );

    // An exec changes comm: refreshed at once.
    let stat = std::fs::read_to_string(t.path("1301/stat")).unwrap();
    std::fs::write(
        t.path("1301/stat"),
        stat.replacen("(gnome-terminal-)", "(bash)", 1),
    )
    .unwrap();
    std::fs::write(t.path("1301/cmdline"), b"/bin/bash\0-l\0").unwrap();
    let third = s.sample().unwrap();
    assert_eq!(by(&third, 1301).cmdline, "/bin/bash -l");
    assert_eq!(by(&third, 1301).name, "bash");

    // PID reuse (new start time): nothing carried over.
    let old = by(&third, 1300);
    let comm = old.comm.clone();
    std::fs::write(
        t.path("1300/stat"),
        format!(
            "1300 ({comm}) S 1234 1300 1300 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 \
             999999 104857600 2560 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 1 0 0 0 0 0\n"
        ),
    )
    .unwrap();
    std::fs::write(t.path("1300/cmdline"), b"newcomer\0").unwrap();
    let fourth = s.sample().unwrap();
    let new = by(&fourth, 1300);
    assert_ne!(new.id, old.id);
    assert_eq!(new.id, ProcId::new(1300, 999_999));
    assert_eq!(new.cmdline, "newcomer");

    // With a short period every field is re-read.
    let mut s = t.sampler();
    s.set_slow_every(1);
    s.sample().unwrap();
    std::fs::write(t.path("1234/cmdline"), b"changed\0").unwrap();
    assert_eq!(by(&s.sample().unwrap(), 1234).cmdline, "changed");
}

#[test]
fn deferred_io_of_idle_processes_keeps_byte_totals_exact() {
    let t = Tree::new("io-defer");
    let mut s = t.sampler();
    s.set_slow_every(1000);
    let set = |up: u32, read: u64| {
        std::fs::write(
            t.path("uptime"),
            format!(
                "{up}.00 1900.00
"
            ),
        )
        .unwrap();
        std::fs::write(
            t.path("77/io"),
            format!(
                "rchar: 0
wchar: 0
read_bytes: {read}
write_bytes: 0
"
            ),
        )
        .unwrap();
    };
    let sshd = |snap: &jabz_core::protocol::Snapshot| {
        snap.procs
            .iter()
            .find(|p| p.id.pid == 77)
            .unwrap()
            .io_read_bps
    };
    set(1000, 0);
    s.sample().unwrap();
    // sshd (77) is asleep and its CPU ticks do not change: `io` is not
    // re-read, so these 3 MB stay invisible for now and the rate reads 0.
    set(1001, 3_000_000);
    assert_eq!(sshd(&s.sample().unwrap()), Some(0.0));
    // It wakes (uses CPU): read again, the 3 MB are spread over the 2 s
    // since the last reading.
    let stat = std::fs::read_to_string(t.path("77/stat")).unwrap();
    let fields: Vec<&str> = stat.split(' ').collect();
    let mut f = fields.clone();
    let utime = (fields[13].parse::<u64>().unwrap() + 5).to_string();
    f[13] = &utime;
    std::fs::write(t.path("77/stat"), f.join(" ")).unwrap();
    set(1002, 3_000_000);
    let rate = sshd(&s.sample().unwrap()).unwrap();
    assert!((rate - 1_500_000.0).abs() < 1e-6, "{rate}");
}

#[test]
fn every_process_is_refreshed_within_the_period() {
    let t = Tree::new("period");
    let mut s = t.sampler();
    s.set_slow_every(3);
    s.sample().unwrap();
    for pid in [1, 77, 1234, 1300, 1301] {
        std::fs::write(t.path(&format!("{pid}/cmdline")), format!("p{pid}\0")).unwrap();
    }
    let mut last = None;
    for _ in 0..3 {
        last = Some(s.sample().unwrap());
    }
    let last = last.unwrap();
    for pid in [1, 77, 1234, 1300, 1301] {
        let p = last.procs.iter().find(|p| p.id.pid == pid).unwrap();
        assert_eq!(p.cmdline, format!("p{pid}"), "pid {pid}");
    }
}

// ---------------------------------------------------------------------------
// Randomized parser input
// ---------------------------------------------------------------------------

/// xorshift64*: tiny, deterministic, good enough for fuzzing.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Mutates `seed`: flips, inserts, deletes, truncates and splices bytes.
fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + r.below(8) {
        match r.below(6) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 => {
                let i = r.below(v.len() + 1);
                let len = 1 + r.below(16);
                let junk = r.bytes(len);
                v.splice(i..i, junk);
            }
            2 if !v.is_empty() => {
                let i = r.below(v.len());
                let j = (i + 1 + r.below(16)).min(v.len());
                v.drain(i..j);
            }
            3 => v.truncate(r.below(v.len() + 1)),
            4 => {
                // Interesting tokens for these formats.
                const TOK: &[&[u8]] = &[
                    b")",
                    b"(",
                    b" ",
                    b"\n",
                    b"\t",
                    b":",
                    b"-1",
                    b"18446744073709551616",
                    b"9999999999999999999999",
                    b"NaN",
                    b"\0",
                    b"\xff",
                    b"{",
                    b"}",
                    b"[",
                    b"\"",
                    b"null",
                    b"1e309",
                    b"-0",
                ];
                let i = r.below(v.len() + 1);
                let t = TOK[r.below(TOK.len())];
                v.splice(i..i, t.iter().copied());
            }
            _ => {}
        }
    }
    v
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let f = fixtures().join("proc");
    let read = |p: &str| std::fs::read(f.join(p)).unwrap();
    vec![
        ("stat", read("1234/stat")),
        ("status", read("77/status")),
        ("statm", read("1/statm")),
        ("io", read("1234/io")),
        ("cgroup", read("1234/cgroup")),
        ("sysstat", read("stat")),
        ("meminfo", read("meminfo")),
        ("uptime", read("uptime")),
        ("pressure", read("pressure/memory")),
    ]
}

#[test]
fn parsers_never_panic_on_mutated_input() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let seeds = seeds();
    let n = iters(4000);
    for i in 0..n {
        let (kind, seed) = &seeds[i % seeds.len()];
        let input = if r.below(10) == 0 {
            let len = r.below(512);
            r.bytes(len)
        } else {
            mutate(&mut r, seed)
        };
        let s = String::from_utf8_lossy(&input);
        // Results are irrelevant; only panics fail the test.
        match *kind {
            "stat" => drop(proc::parse_stat(&s)),
            "status" => drop(proc::parse_status(&s)),
            "statm" => drop(proc::parse_statm(&s)),
            "io" => drop(proc::parse_io(&s)),
            "cgroup" => drop(proc::parse_cgroup(&s)),
            "sysstat" => drop(proc::parse_system_stat(&s)),
            "meminfo" => drop(proc::parse_meminfo(&s)),
            "uptime" => drop(proc::parse_uptime(&s)),
            "pressure" => drop(proc::parse_pressure(&s)),
            _ => unreachable!(),
        }
        drop(proc::parse_cmdline(&input));
    }
}

#[test]
fn sampler_survives_randomly_corrupted_trees() {
    let mut r = Rng(0xdead_beef_cafe_f00d);
    let t = Tree::new("fuzz");
    let originals: Vec<(PathBuf, Vec<u8>)> = ["1", "77", "1234", "1300", "1301"]
        .iter()
        .flat_map(|pid| {
            ["stat", "status", "io", "cmdline", "cgroup"]
                .iter()
                .map(move |f| format!("{pid}/{f}"))
        })
        .map(|rel| {
            let p = t.path(&rel);
            let b = std::fs::read(&p).unwrap();
            (p, b)
        })
        .collect();
    let mut s = t.sampler();
    // Each round rewrites 25 files; scale the shared knob down.
    for _ in 0..iters(6000) / 20 {
        for (p, orig) in &originals {
            match r.below(4) {
                0 => std::fs::write(p, mutate(&mut r, orig)).unwrap(),
                1 => {
                    let _ = std::fs::remove_file(p);
                }
                _ => std::fs::write(p, orig).unwrap(),
            }
        }
        let snap = s.sample().unwrap();
        for p in &snap.procs {
            assert!(p.cpu_pct.is_finite() && p.cpu_pct >= 0.0, "{p:?}");
            assert!(p.cmdline.len() <= jabz_core::snapshot::CMDLINE_MAX);
        }
    }
}

fn request_seeds() -> Vec<&'static [u8]> {
    vec![
        br#"{"v":1,"id":1,"method":"hello","params":{"client":"jabz-cli/1"}}"#,
        br#"{"v":1,"id":2,"method":"snapshot.get"}"#,
        br#"{"v":1,"id":3,"method":"subscribe","params":{"topics":["snapshot","events"],"interval_ms":500}}"#,
        br#"{"v":1,"id":4,"method":"action.preview","params":{"target":{"pid":1234,"start_time":987654},"action":{"kind":"kill_tree","signal":"KILL"}}}"#,
        br#"{"v":1,"id":5,"method":"action.run","params":{"target":{"pid":1,"start_time":2},"action":{"kind":"signal","signal":"TERM","escalate_after_ms":5000},"dry_run":true}}"#,
        br#"{"v":1,"id":6,"method":"action.undo","params":{"undo_token":{"id":"abc","action":{"kind":"renice","nice":0},"target":{"pid":1,"start_time":2},"expires_at_ms":1}}}"#,
        br#"{"v":1,"id":7,"method":"process.history","params":{"target":{"pid":5,"start_time":9},"range_s":600}}"#,
        br#"{"v":1,"id":8,"method":"audit.query","params":{"since_ms":0,"limit":10,"actor":"rule:x"}}"#,
        br#"{"v":1,"id":9,"method":"rules.backtest","params":{"rule":{"toml":"[[rule]]\nname='x'"},"range_s":3600}}"#,
        br#"{"v":1,"id":10,"method":"action.run","params":{"target":{"pid":7,"start_time":1},"action":{"kind":"affinity","cpus":[0,1,4294967295]}}}"#,
    ]
}

#[test]
fn request_decoder_never_panics_on_mutated_lines() {
    let mut r = Rng(0x0bad_5eed_0bad_5eed);
    let seeds = request_seeds();
    let n = iters(20_000);
    let mut decoded = 0usize;
    for i in 0..n {
        let line = mutate(&mut r, seeds[i % seeds.len()]);
        // Exactly what the server does with a line.
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) else {
            continue;
        };
        let Ok(req) = serde_json::from_value::<Request>(value) else {
            continue;
        };
        if Call::from_request(&req).is_ok() {
            decoded += 1;
        }
    }
    // The mutations are mild enough that some requests still decode, so the
    // dispatch side of the decoder is exercised too.
    assert!(decoded > 0);
}

#[test]
fn deeply_nested_and_huge_requests_are_rejected_not_crashed() {
    let deep = format!(
        r#"{{"v":1,"id":1,"method":"hello","params":{}{}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert!(
        serde_json::from_str::<serde_json::Value>(&deep).is_err(),
        "recursion limit"
    );
    let big = format!(
        r#"{{"v":1,"id":1,"method":"action.run","params":{{"target":{{"pid":1,"start_time":1}},"action":{{"kind":"affinity","cpus":[{}]}}}}}}"#,
        vec!["0"; 200_000].join(",")
    );
    let v: serde_json::Value = serde_json::from_str(&big).unwrap();
    let req: Request = serde_json::from_value(v).unwrap();
    // Decodes (it is well-formed); the affinity syscall layer rejects it later.
    let _ = Call::from_request(&req);
}
