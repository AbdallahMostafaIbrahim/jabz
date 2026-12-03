//! Robustness (M6): the daemon restarting under connected clients, clients
//! vanishing mid-request and mid-stream, randomized garbage on the socket,
//! a real PID-reuse attack, and a corrupt or locked SQLite store.
//!
//! All of these run in CI (`cargo test --workspace`). The PID-reuse test
//! needs passwordless `sudo` to steer the kernel's next PID
//! (`/proc/sys/kernel/ns_last_pid`); without it, it falls back to the
//! fabricated-start-time variant and says so on stderr.

#![allow(clippy::unwrap_used)]

mod common;

use common::{nice, state, wait_until, Spawned, TestDaemon, CLIENT};
use jabz_client::{Client, ClientError, Subscription};
use jabz_core::protocol::{
    Action, AuditQueryParams, ErrorCode, EventBody, RunParams, ServerMessage, Signal, Topic,
};
use jabz_core::ProcId;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_jabzd"))
}

fn code(e: &ClientError) -> ErrorCode {
    e.rpc()
        .unwrap_or_else(|| panic!("not an RPC error: {e}"))
        .code
}

fn term() -> Action {
    Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: None,
    }
}

/// Reads events until the subscription fails; returns how long that took.
fn drain_until_error(sub: &mut Subscription) -> Duration {
    let t0 = Instant::now();
    while sub.next_event().is_ok() {
        assert!(t0.elapsed() < Duration::from_secs(15), "stream never ended");
    }
    t0.elapsed()
}

/// What the GUI does: reconnect with backoff (0.5 s doubling to 5 s).
fn reconnect(socket: &Path, budget: Duration) -> Option<(Subscription, u32)> {
    let end = Instant::now() + budget;
    let mut backoff = Duration::from_millis(50);
    let mut attempts = 0;
    while Instant::now() < end {
        attempts += 1;
        if let Ok(s) = Subscription::open(Some(socket), CLIENT, &[Topic::Snapshot], Some(200)) {
            return Some((s, attempts));
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(500));
    }
    None
}

// ---------------------------------------------------------------------------
// Daemon restart and crash with clients connected
// ---------------------------------------------------------------------------

#[test]
fn graceful_restart_with_connected_clients() {
    let mut d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut sub = Subscription::open(
        Some(&d.socket),
        CLIENT,
        &[Topic::Snapshot, Topic::Events],
        Some(200),
    )
    .unwrap();
    sub.set_timeout(Some(Duration::from_secs(10))).unwrap();
    assert!(matches!(
        sub.next_event().unwrap().body,
        EventBody::Snapshot(_)
    ));
    let s = Spawned::sleep();
    let before = c
        .run(RunParams {
            target: s.id,
            action: term(),
            force_protected: false,
            dry_run: true,
        })
        .unwrap();

    assert!(d.stop().unwrap().success());
    // Both kinds of client notice promptly instead of hanging.
    let took = drain_until_error(&mut sub);
    assert!(took < Duration::from_secs(5), "{took:?}");
    let e = c.snapshot().unwrap_err();
    assert!(e.rpc().is_none(), "a transport error, not an RPC one: {e}");

    // Restart on the same state directory; a reconnecting client gets in.
    let d2 = TestDaemon::start_with_dir(bin(), d.dir.clone());
    let (mut sub, _) = reconnect(&d2.socket, Duration::from_secs(15)).unwrap();
    sub.set_timeout(Some(Duration::from_secs(10))).unwrap();
    assert!(matches!(
        sub.next_event().unwrap().body,
        EventBody::Snapshot(_)
    ));
    // The audit log survived.
    let mut c2 = d2.client();
    let log = c2.audit(AuditQueryParams::default()).unwrap();
    assert!(log.iter().any(|e| e.id == before.audit_id));
}

#[test]
fn crash_restart_with_connected_clients() {
    let mut d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut sub =
        Subscription::open(Some(&d.socket), CLIENT, &[Topic::Snapshot], Some(200)).unwrap();
    sub.set_timeout(Some(Duration::from_secs(10))).unwrap();
    sub.next_event().unwrap();
    // SAFETY: plain kill(2) on our own child.
    unsafe {
        libc::kill(d.pid(), libc::SIGKILL);
    }
    d.stop();
    assert!(drain_until_error(&mut sub) < Duration::from_secs(5));
    assert!(c.snapshot().is_err());
    assert!(d.socket.exists(), "SIGKILL leaves the socket file behind");

    // Reconnect attempts fail cleanly while it is down...
    assert!(Client::connect_at(Some(&d.socket), CLIENT).is_err());
    // ...and succeed once it is back (the stale socket is replaced).
    let d2 = TestDaemon::start_with_dir(bin(), d.dir.clone());
    let (mut sub, _) = reconnect(&d2.socket, Duration::from_secs(15)).unwrap();
    sub.set_timeout(Some(Duration::from_secs(10))).unwrap();
    sub.next_event().unwrap();
    assert!(d2.client().snapshot().is_ok());
}

// ---------------------------------------------------------------------------
// Clients that disconnect at the worst moment
// ---------------------------------------------------------------------------

#[test]
fn abrupt_disconnects_free_their_slots() {
    // A small cap: if any abrupt disconnect leaked its slot, the final
    // connections would be refused with `busy`.
    let d = TestDaemon::start_with(bin(), &["--max-clients", "4"]);
    for i in 0..150 {
        let mut s = UnixStream::connect(&d.socket).unwrap();
        match i % 5 {
            // Half a request, then gone.
            // Writes may fail with EPIPE when the daemon has already refused
            // the connection as `busy`. That's fine: only the final slot count
            // matters.
            0 => {
                let _ = s.write_all(br#"{"v":1,"id":1,"method":"snap"#);
            }
            // A request whose (large) answer is never read.
            1 => {
                let _ = s.write_all(b"{\"v\":1,\"id\":1,\"method\":\"snapshot.get\"}\n");
            }
            // Subscribed, then gone mid-stream.
            2 => {
                let _ = s.write_all(
                    b"{\"v\":1,\"id\":1,\"method\":\"subscribe\",\"params\":{\"topics\":[\"snapshot\",\"events\"]}}\n",
                );
                let mut b = [0u8; 64];
                let _ = s.read(&mut b);
            }
            // Many requests pipelined, connection reset before reading.
            3 => {
                for _ in 0..50 {
                    let _ = s.write_all(
                        b"{\"v\":1,\"id\":2,\"method\":\"hello\",\"params\":{\"client\":\"x\"}}\n",
                    );
                }
            }
            // Connect and leave.
            _ => {}
        }
        drop(s);
    }
    // Every slot comes back.
    assert!(
        wait_until(Duration::from_secs(10), || {
            let held: Vec<_> = (0..4)
                .filter_map(|_| Client::connect_at(Some(&d.socket), CLIENT).ok())
                .collect();
            held.len() == 4
        }),
        "slots leaked; log:\n{}",
        d.log()
    );
    // The probe connections above are released asynchronously; retry until
    // the daemon has freed their slots.
    let mut c = None;
    assert!(wait_until(Duration::from_secs(10), || {
        c = Client::connect_at(Some(&d.socket), CLIENT).ok();
        c.is_some()
    }));
    let mut c = c.unwrap();
    assert!(!c.snapshot().unwrap().procs.is_empty());
}

// ---------------------------------------------------------------------------
// Randomized input on the socket
// ---------------------------------------------------------------------------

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
}

/// A random request-ish line without `\n`: mutated valid requests (only
/// read-only methods, so a lucky mutation cannot act on anything), JSON
/// fragments and raw binary.
fn random_line(r: &mut Rng) -> Vec<u8> {
    const SEEDS: &[&[u8]] = &[
        br#"{"v":1,"id":1,"method":"hello","params":{"client":"fuzz"}}"#,
        br#"{"v":1,"id":2,"method":"snapshot.get"}"#,
        br#"{"v":1,"id":3,"method":"action.preview","params":{"target":{"pid":1,"start_time":3},"action":{"kind":"kill_tree","signal":"KILL"}}}"#,
        br#"{"v":1,"id":4,"method":"process.history","params":{"target":{"pid":1,"start_time":3},"range_s":60}}"#,
        br#"{"v":1,"id":5,"method":"audit.query","params":{"limit":5}}"#,
        br#"{"v":1,"id":6,"method":"rules.list"}"#,
        br#"{"v":1,"id":7,"method":"process.detail","params":{"target":{"pid":1,"start_time":3}}}"#,
    ];
    let mut v: Vec<u8> = match r.below(4) {
        0 => (0..r.below(300)).map(|_| r.next() as u8).collect(),
        _ => SEEDS[r.below(SEEDS.len())].to_vec(),
    };
    for _ in 0..r.below(6) {
        let i = r.below(v.len() + 1);
        match r.below(4) {
            0 if i < v.len() => v[i] = r.next() as u8,
            1 => v.insert(i, r.next() as u8),
            2 if i < v.len() => {
                v.remove(i);
            }
            _ => v.truncate(i),
        }
    }
    for b in &mut v {
        if *b == b'\n' {
            *b = b' ';
        }
    }
    v
}

#[test]
fn randomized_lines_get_one_answer_each_and_never_kill_the_daemon() {
    let d = TestDaemon::start(bin());
    let mut r = Rng(0x5eed_1234_abcd_ef01);
    let n: usize = std::env::var("JABZ_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500);
    let mut sent = 0;
    let mut answered = 0;
    let mut conns = 0;
    while sent < n {
        conns += 1;
        let s = UnixStream::connect(&d.socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut reader = BufReader::new(s);
        for _ in 0..100.min(n - sent) {
            let mut line = random_line(&mut r);
            let blank = line.iter().all(u8::is_ascii_whitespace);
            line.push(b'\n');
            w.write_all(&line).unwrap();
            sent += 1;
            if blank {
                continue;
            }
            // Exactly one response per non-blank line (events from a lucky
            // `subscribe` are skipped).
            loop {
                let mut resp = String::new();
                let k = reader.read_line(&mut resp).unwrap();
                assert!(
                    k > 0,
                    "connection closed after {:?}",
                    String::from_utf8_lossy(&line)
                );
                match serde_json::from_str::<ServerMessage>(&resp).unwrap() {
                    ServerMessage::Response(_) => break,
                    ServerMessage::Event(_) => continue,
                }
            }
            answered += 1;
        }
    }
    assert!(answered > 0 && conns > 0);
    // Alive, and still correct.
    let mut c = d.client();
    assert_eq!(c.hello_as(CLIENT).unwrap().protocol, 1);
    assert!(!c.snapshot().unwrap().procs.is_empty());
    assert!(
        !d.log().contains("panicked"),
        "a handler panicked:\n{}",
        d.log()
    );
}

#[test]
fn binary_and_nul_heavy_input() {
    let d = TestDaemon::start(bin());
    let mut c = Client::connect_raw(Some(&d.socket)).unwrap();
    c.set_timeout(Some(Duration::from_secs(10))).unwrap();
    for payload in [
        &b"\0\0\0\0{\"v\":1}"[..],
        b"\xff\xfe\xfd",
        b"{\"v\":1,\"id\":1,\"method\":\"hel\xc3\x28lo\"}",
        b"{\"v\":1,\"id\":18446744073709551615,\"method\":\"hello\",\"params\":{\"client\":\"\\u0000\"}}",
        b"{\"v\":1,\"id\":-1,\"method\":\"hello\"}",
        b"{\"v\":1,\"id\":1,\"method\":\"action.preview\",\"params\":{\"target\":{\"pid\":-2147483648,\"start_time\":18446744073709551615},\"action\":{\"kind\":\"signal\",\"signal\":\"TERM\"}}}",
    ] {
        let mut line = payload.to_vec();
        line.push(b'\n');
        c.send_raw(&line).unwrap();
        assert!(matches!(c.read_message().unwrap(), ServerMessage::Response(_)));
    }
    assert!(c.hello_as(CLIENT).is_ok());
}

// ---------------------------------------------------------------------------
// PID reuse attack
// ---------------------------------------------------------------------------

fn sudo_ok() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Makes the kernel hand out `pid` next (needs root: CAP_CHECKPOINT_RESTORE)
/// and spawns a sleep that, with luck, gets it. Other forks on the machine
/// can race us, so this retries.
fn respawn_at(pid: i32) -> Option<Spawned> {
    for _ in 0..30 {
        let ok = Command::new("sudo")
            .args([
                "-n",
                "sh",
                "-c",
                &format!("echo {} > /proc/sys/kernel/ns_last_pid", pid - 1),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return None;
        }
        let s = Spawned::sleep();
        if s.pid() == pid {
            return Some(s);
        }
    }
    None
}

#[test]
fn pid_reuse_attack_is_refused() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut victim = Spawned::sleep();
    let old = victim.id;
    // A reversible action, so we also hold an undo token for the old process.
    let token = c
        .act(old, Action::Renice { nice: 4 })
        .unwrap()
        .undo
        .unwrap();
    victim.child.kill().unwrap();
    victim.child.wait().unwrap();

    let newcomer = if sudo_ok() { respawn_at(old.pid) } else { None };
    let Some(newcomer) = newcomer else {
        eprintln!("pid_reuse_attack_is_refused: cannot force PID reuse (no sudo); stale-id only");
        assert_eq!(code(&c.act(old, term()).unwrap_err()), ErrorCode::Gone);
        return;
    };
    // The PID really was reused by a different process.
    assert_eq!(newcomer.pid(), old.pid);
    assert_ne!(newcomer.id, old);
    assert!(wait_until(Duration::from_secs(10), || c
        .snapshot()
        .unwrap()
        .procs
        .iter()
        .any(|p| p.id == newcomer.id)));

    // Every way of using the stale identity is refused...
    for action in [
        term(),
        Action::Signal {
            signal: Signal::Kill,
            escalate_after_ms: None,
        },
        Action::KillTree {
            signal: Signal::Kill,
        },
        Action::Freeze {
            thaw_after_ms: Some(1000),
        },
        Action::Renice { nice: 10 },
    ] {
        assert_eq!(
            code(&c.act(old, action.clone()).unwrap_err()),
            ErrorCode::Gone,
            "{action:?}"
        );
        assert_eq!(
            code(&c.preview(old, action, false).unwrap_err()),
            ErrorCode::Gone
        );
    }
    // ...including the undo token issued for the old process.
    assert!(c.undo(token).is_err());
    // ...and the newcomer was never touched.
    assert_eq!(nice(newcomer.pid()), 0);
    assert_eq!(state(newcomer.pid()), 'S');
    assert_eq!(
        ProcId::of(&Default::default(), newcomer.pid()).unwrap(),
        newcomer.id
    );
}

#[test]
fn fabricated_start_times_are_refused() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let live = Spawned::sleep();
    for st in [
        0,
        1,
        live.id.start_time - 1,
        live.id.start_time + 1,
        u64::MAX,
    ] {
        let forged = ProcId::new(live.pid(), st);
        assert_eq!(code(&c.act(forged, term()).unwrap_err()), ErrorCode::Gone);
    }
    // Still alive and untouched. A freshly spawned `sleep` may still be
    // runnable ('R') rather than sleeping ('S'), so 'S' alone is too strict.
    let st = state(live.pid());
    assert!(matches!(st, 'S' | 'R' | 'D'), "unexpected state {st:?}");
}

// ---------------------------------------------------------------------------
// SQLite store: corrupt, locked
// ---------------------------------------------------------------------------

fn fresh_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("jabzd-robust-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    dir
}

#[test]
fn corrupt_database_is_moved_aside_and_replaced() {
    let dir = fresh_dir("corrupt");
    std::fs::write(dir.join("state/jabz.db"), vec![0x5au8; 64 * 1024]).unwrap();
    let d = TestDaemon::start_with_dir(bin(), dir.clone());
    let mut c = d.client();
    let s = Spawned::sleep();
    let r = c
        .run(RunParams {
            target: s.id,
            action: term(),
            force_protected: false,
            dry_run: true,
        })
        .unwrap();
    assert!(r.audit_id > 0, "audit is persisted in the fresh database");
    let aside: Vec<_> = std::fs::read_dir(dir.join("state"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
        .collect();
    assert!(!aside.is_empty(), "the corrupt file is kept for inspection");
    assert!(d.log().contains("moved it to"), "{}", d.log());
}

#[test]
fn database_locked_at_startup_falls_back_to_memory() {
    let dir = fresh_dir("locked");
    let db = dir.join("state/jabz.db");
    let holder = rusqlite::Connection::open(&db).unwrap();
    holder
        .execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE t(x); BEGIN EXCLUSIVE; INSERT INTO t VALUES (1);")
        .unwrap();
    let t0 = Instant::now();
    let d = TestDaemon::start_with_dir(bin(), dir);
    assert!(t0.elapsed() < Duration::from_secs(14));
    assert!(d.log().contains("in-memory"), "{}", d.log());
    let mut c = d.client();
    let s = Spawned::sleep();
    let r = c
        .run(RunParams {
            target: s.id,
            action: term(),
            force_protected: false,
            dry_run: true,
        })
        .unwrap();
    assert!(c
        .audit(AuditQueryParams::default())
        .unwrap()
        .iter()
        .any(|e| e.id == r.audit_id));
    drop(holder);
}

#[test]
fn database_locked_while_running_keeps_the_daemon_serving() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let db = d.dir.join("state/jabz.db");
    let holder = rusqlite::Connection::open(&db).unwrap();
    holder.busy_timeout(Duration::from_secs(5)).unwrap();
    holder.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let s = Spawned::sleep();
    // Writes wait out the busy timeout, fail, and are logged; the action
    // itself still runs and answers.
    let t0 = Instant::now();
    let r = c.act(s.id, Action::Renice { nice: 1 });
    assert!(r.is_ok(), "{r:?}");
    assert!(t0.elapsed() < Duration::from_secs(20));
    assert_eq!(nice(s.pid()), 1);
    holder.execute_batch("ROLLBACK;").unwrap();
    drop(holder);
    // Writes work again afterwards.
    assert!(wait_until(Duration::from_secs(15), || {
        c.run(RunParams {
            target: s.id,
            action: term(),
            force_protected: false,
            dry_run: true,
        })
        .is_ok_and(|r| r.audit_id > 0)
    }));
    assert!(c.snapshot().is_ok());
}
