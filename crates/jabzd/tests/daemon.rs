//! Integration tests: a real `jabzd --user` per test, driven through
//! `jabz-client` and raw socket I/O.

#![allow(clippy::unwrap_used)]

mod common;

use common::{children_of, nice, state, wait_until, Spawned, TestDaemon, CLIENT};
use jabz_client::{Client, ClientError, Subscription};
use jabz_core::protocol::{
    Action, ActionOutcome, AuditQueryParams, AuditResult, ErrorCode, EventBody, Mode, RunParams,
    ServerMessage, Signal, Topic, Via,
};
use jabz_core::ProcId;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_jabzd"))
}

fn code(e: &ClientError) -> ErrorCode {
    e.rpc()
        .unwrap_or_else(|| panic!("not an RPC error: {e}"))
        .code
}

fn term(escalate_ms: Option<u64>) -> Action {
    Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: escalate_ms,
    }
}

#[test]
fn hello_reports_user_mode_and_caller() {
    let d = TestDaemon::start(bin());
    let c = d.client();
    let h = c.server().unwrap();
    assert_eq!(h.protocol, 1);
    assert_eq!(h.mode, Mode::User);
    // SAFETY: getuid has no preconditions.
    assert_eq!(h.uid, unsafe { libc::getuid() });
    assert!(!h.is_admin);
    assert_eq!(h.server_version, jabz_core::VERSION);
}

#[test]
fn snapshot_contains_a_spawned_sleep() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let s = Spawned::sleep();
    let found = wait_until(Duration::from_secs(10), || {
        c.snapshot().unwrap().procs.iter().any(|p| p.id == s.id)
    });
    assert!(found);
    let snap = c.snapshot().unwrap();
    let p = snap.procs.iter().find(|p| p.id == s.id).unwrap();
    assert_eq!(p.name, "sleep");
    assert!(snap.cpu_count >= 1 && snap.mem_total > 0);
    // The daemon itself is marked protected.
    let me = snap.procs.iter().find(|p| p.id.pid == d.pid()).unwrap();
    assert!(me.protected.is_some());

    let detail = c.detail(s.id).unwrap();
    assert_eq!(detail.cmdline, vec!["sleep", "60"]);
    assert!(detail.children.is_empty());
}

#[test]
fn preview_reports_orphans_and_kill_tree_targets() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let parent = Spawned::sh("sleep 60 & sleep 60 & wait");
    assert!(wait_until(Duration::from_secs(10), || children_of(
        parent.pid()
    )
    .len()
        == 2));
    let kids = children_of(parent.pid());

    let i = c.preview(parent.id, term(None), false).unwrap();
    assert!(i.allowed, "{:?}", i.refusal);
    assert_eq!(i.targets.len(), 1);
    let mut orphans: Vec<i32> = i.orphans.iter().map(|o| o.id.pid).collect();
    orphans.sort_unstable();
    let mut want = kids.clone();
    want.sort_unstable();
    assert_eq!(orphans, want);
    assert!(!i.reversible);

    let i = c
        .preview(
            parent.id,
            Action::KillTree {
                signal: Signal::Kill,
            },
            false,
        )
        .unwrap();
    assert_eq!(i.targets.len(), 3);
    assert!(i.orphans.is_empty());

    // Preview never acts.
    assert_ne!(state(parent.pid()), '?');
}

#[test]
fn kill_escalates_on_a_term_ignoring_process() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    // SIG_IGN survives exec, so this `sleep` ignores SIGTERM.
    let mut s = Spawned::sh("trap '' TERM; exec sleep 60");
    assert!(wait_until(Duration::from_secs(5), || {
        std::fs::read_to_string(format!("/proc/{}/comm", s.pid()))
            .is_ok_and(|c| c.trim() == "sleep")
    }));
    let s_id = ProcId::of(&jabz_core::proc::ProcFs::default(), s.pid()).unwrap();
    let r = c.act(s_id, term(Some(300))).unwrap();
    match r.outcome {
        ActionOutcome::Escalated { after_ms, exited } => {
            assert!(after_ms >= 300, "{after_ms}");
            assert!(exited);
        }
        other => panic!("expected escalation, got {other:?}"),
    }
    assert!(r.undo.is_none());
    assert_eq!(s.wait_signal(), Some(libc::SIGKILL));
}

#[test]
fn term_on_a_normal_process_exits_without_escalation() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut s = Spawned::sleep();
    let r = c.act(s.id, term(Some(5000))).unwrap();
    assert!(
        matches!(r.outcome, ActionOutcome::Exited { .. }),
        "{:?}",
        r.outcome
    );
    assert_eq!(s.wait_signal(), Some(libc::SIGTERM));
}

#[test]
fn stale_proc_id_is_gone() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut s = Spawned::sleep();
    let id = s.id;
    s.child.kill().unwrap();
    s.child.wait().unwrap();
    let e = c.act(id, term(None)).unwrap_err();
    assert_eq!(code(&e), ErrorCode::Gone);
    assert_eq!(
        code(&c.preview(id, term(None), false).unwrap_err()),
        ErrorCode::Gone
    );
    // A live PID with the wrong start time is "gone" too (PID reuse).
    let live = Spawned::sleep();
    let wrong = ProcId::new(live.pid(), live.id.start_time + 1);
    assert_eq!(
        code(&c.act(wrong, term(None)).unwrap_err()),
        ErrorCode::Gone
    );
    assert_ne!(state(live.pid()), '?');
}

#[test]
fn freeze_thaws_automatically() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let s = Spawned::sleep();
    let r = c
        .act(
            s.id,
            Action::Freeze {
                thaw_after_ms: Some(500),
            },
        )
        .unwrap();
    assert!(matches!(r.outcome, ActionOutcome::Frozen { .. }));
    assert!(r.undo.is_some());
    assert!(wait_until(Duration::from_secs(5), || state(s.pid()) == 'T'));
    assert!(
        wait_until(Duration::from_secs(10), || state(s.pid()) == 'S'),
        "not thawed: state {}",
        state(s.pid())
    );
    let audit = c.audit(AuditQueryParams::default()).unwrap();
    let thaw = audit
        .iter()
        .find(|e| e.action == Action::Thaw)
        .expect("auto-thaw audit entry");
    assert_eq!(thaw.undo_of, Some(r.audit_id));
    assert_eq!(thaw.actor.via, Via::Other("auto-thaw".into()));
    // The freeze's undo token is retired once the timer thawed it.
    assert!(c.undo_list().unwrap().is_empty());
}

#[test]
fn manual_thaw_cancels_the_timer() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let s = Spawned::sleep();
    let r = c
        .act(
            s.id,
            Action::Freeze {
                thaw_after_ms: Some(60_000),
            },
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || state(s.pid()) == 'T'));
    let u = c.undo(r.undo.unwrap()).unwrap();
    assert_eq!(u.outcome, ActionOutcome::Applied);
    assert!(wait_until(Duration::from_secs(5), || state(s.pid()) == 'S'));
}

/// Lowering a nice value needs `RLIMIT_NICE` on the target (or
/// `CAP_SYS_NICE`). Raise the child's limit with `sudo -n prlimit` when
/// passwordless sudo is available (dev VM, CI); returns whether it worked.
fn allow_renice_back(pid: i32) -> bool {
    std::process::Command::new("sudo")
        .args(["-n", "prlimit", "--nice=20:20", "--pid", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn renice_and_undo() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let s = Spawned::sleep();
    let can_restore = allow_renice_back(s.pid());
    assert_eq!(nice(s.pid()), 0);
    let r = c.act(s.id, Action::Renice { nice: 10 }).unwrap();
    assert_eq!(r.outcome, ActionOutcome::Applied);
    assert_eq!(nice(s.pid()), 10);
    let token = r.undo.clone().unwrap();
    assert_eq!(token.target, s.id);
    assert_eq!(token.audit_id, r.audit_id);
    let listed = c.undo_list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, token.id);

    // The server uses its own copy: a forged restore value is ignored.
    let mut forged = token.clone();
    forged.restore = jabz_core::protocol::UndoAction::Renice { nice: 19 };
    match c.undo(forged) {
        Ok(u) => {
            assert!(can_restore);
            assert!(u.undo.is_none());
            assert_eq!(nice(s.pid()), 0);
            // Consumed.
            assert_eq!(code(&c.undo(token).unwrap_err()), ErrorCode::NotFound);
        }
        Err(e) => {
            assert!(
                !can_restore,
                "undo failed although RLIMIT_NICE allows it: {e}"
            );
            assert_eq!(code(&e), ErrorCode::Forbidden);
            assert_eq!(nice(s.pid()), 10);
            // A failed undo keeps the token for a retry.
            assert_eq!(c.undo_list().unwrap().len(), 1);
        }
    }
    let unknown = jabz_core::protocol::UndoToken {
        id: "nope".into(),
        ..r.undo.unwrap()
    };
    assert_eq!(code(&c.undo(unknown).unwrap_err()), ErrorCode::NotFound);
}

#[test]
fn audit_records_every_attempt() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let s = Spawned::sleep();
    allow_renice_back(s.pid());

    let renice = c.act(s.id, Action::Renice { nice: 5 }).unwrap();
    let _ = c.undo(renice.undo.clone().unwrap());
    let dry = c
        .run(RunParams {
            target: s.id,
            action: term(None),
            force_protected: false,
            dry_run: true,
        })
        .unwrap();
    assert_eq!(dry.outcome, ActionOutcome::DryRun);
    assert_ne!(state(s.pid()), '?', "dry run must not act");

    let snap = c.snapshot().unwrap();
    let init = snap.procs.iter().find(|p| p.id.pid == 1).unwrap().id;
    let denied = c.act(init, term(None)).unwrap_err();
    assert!(matches!(
        code(&denied),
        ErrorCode::Forbidden | ErrorCode::Protected
    ));
    // Even forcing does not help a non-admin.
    let forced = c
        .run(RunParams {
            target: init,
            action: term(None),
            force_protected: true,
            dry_run: false,
        })
        .unwrap_err();
    assert!(matches!(
        code(&forced),
        ErrorCode::Forbidden | ErrorCode::Protected
    ));
    // The daemon refuses to signal itself (protected), even though it is ours.
    let me = snap.procs.iter().find(|p| p.id.pid == d.pid()).unwrap().id;
    assert_eq!(
        code(&c.act(me, term(None)).unwrap_err()),
        ErrorCode::Protected
    );
    let gone = c
        .act(ProcId::new(s.pid(), s.id.start_time + 7), term(None))
        .unwrap_err();
    assert_eq!(code(&gone), ErrorCode::Gone);

    let log = c
        .audit(AuditQueryParams {
            limit: Some(100),
            ..AuditQueryParams::default()
        })
        .unwrap();
    assert!(log.len() >= 7, "{log:#?}");
    assert!(log.windows(2).all(|w| w[0].id > w[1].id), "newest first");
    assert!(log.iter().all(|e| e.actor.via == Via::Cli));
    let find = |pred: &dyn Fn(&jabz_core::protocol::AuditEntry) -> bool| {
        log.iter().find(|e| pred(e)).cloned()
    };
    let r = find(&|e| e.id == renice.audit_id).unwrap();
    assert!(matches!(r.result, AuditResult::Ok { .. }));
    assert_eq!(r.target.id, s.id);
    assert!(
        find(&|e| e.undo_of == Some(renice.audit_id)).is_some(),
        "undo attempt"
    );
    let dr = find(&|e| e.id == dry.audit_id).unwrap();
    assert!(dr.dry_run);
    assert!(matches!(
        dr.result,
        AuditResult::Ok {
            outcome: ActionOutcome::DryRun
        }
    ));
    let refused: Vec<_> = log
        .iter()
        .filter(|e| e.target.id == init && matches!(e.result, AuditResult::Refused { .. }))
        .collect();
    assert_eq!(refused.len(), 2);
    assert!(find(&|e| e.target.id == me
        && matches!(&e.result, AuditResult::Refused { error } if error.code == ErrorCode::Protected))
    .is_some());
    assert!(find(
        &|e| matches!(&e.result, AuditResult::Failed { error } if error.code == ErrorCode::Gone)
    )
    .is_some());

    // Filters.
    let one = c
        .audit(AuditQueryParams {
            limit: Some(1),
            ..AuditQueryParams::default()
        })
        .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].id, log[0].id);
    let none = c
        .audit(AuditQueryParams {
            actor: Some("gui".into()),
            ..AuditQueryParams::default()
        })
        .unwrap();
    assert!(none.is_empty());
}

#[test]
fn malformed_json_gets_an_error_and_the_connection_survives() {
    let d = TestDaemon::start(bin());
    let mut c = Client::connect_raw(Some(&d.socket)).unwrap();
    c.set_timeout(Some(Duration::from_secs(10))).unwrap();
    let expect_err = |c: &mut Client, id: u64, want: ErrorCode| match c.read_message().unwrap() {
        ServerMessage::Response(r) => {
            assert_eq!(r.id, id);
            assert_eq!(r.error.unwrap().code, want);
        }
        other => panic!("unexpected {other:?}"),
    };
    c.send_raw(b"this is not json\n").unwrap();
    expect_err(&mut c, 0, ErrorCode::BadRequest);
    c.send_raw(b"{\"v\":1,\"id\":5,\"method\":\"no.such\"}\n")
        .unwrap();
    expect_err(&mut c, 5, ErrorCode::UnknownMethod);
    c.send_raw(b"{\"v\":1,\"id\":6,\"method\":\"process.detail\",\"params\":{}}\n")
        .unwrap();
    expect_err(&mut c, 6, ErrorCode::InvalidParams);
    c.send_raw(b"{\"v\":9,\"id\":7,\"method\":\"hello\"}\n")
        .unwrap();
    expect_err(&mut c, 7, ErrorCode::UnsupportedVersion);
    c.send_raw(b"[1,2,3]\n\n   \n").unwrap();
    expect_err(&mut c, 0, ErrorCode::BadRequest);
    // Still usable.
    let h = c.hello_as(CLIENT).unwrap();
    assert_eq!(h.protocol, 1);
    assert!(!c.snapshot().unwrap().procs.is_empty());
}

#[test]
fn oversized_line_closes_the_connection() {
    let d = TestDaemon::start(bin());
    let mut stream = UnixStream::connect(&d.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut w = stream.try_clone().unwrap();
    let writer = std::thread::spawn(move || {
        let chunk = vec![b'a'; 64 * 1024];
        // 2 MiB, more than the 1 MiB limit; the server may close mid-way.
        for _ in 0..32 {
            if w.write_all(&chunk).is_err() {
                return;
            }
        }
        let _ = w.write_all(b"\n");
    });
    let mut r = std::io::BufReader::new(&mut stream);
    let mut line = String::new();
    use std::io::BufRead;
    match r.read_line(&mut line) {
        Ok(n) if n > 0 => {
            let msg: ServerMessage = serde_json::from_str(&line).unwrap();
            match msg {
                ServerMessage::Response(resp) => {
                    assert_eq!(resp.error.unwrap().code, ErrorCode::BadRequest)
                }
                other => panic!("unexpected {other:?}"),
            }
            line.clear();
            // Then EOF (or a reset): the server closed the connection.
            assert!(matches!(r.read_line(&mut line), Ok(0) | Err(_)));
        }
        Ok(_) | Err(_) => {} // closed before the error line could be read
    }
    writer.join().unwrap();
    // The daemon is fine.
    let mut c = d.client();
    assert!(!c.snapshot().unwrap().procs.is_empty());
}

#[test]
fn twenty_concurrent_clients() {
    let d = TestDaemon::start(bin());
    let socket = d.socket.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(20));
    let handles: Vec<_> = (0..20)
        .map(|i| {
            let socket = socket.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut c = Client::connect_at(Some(&socket), CLIENT).unwrap();
                c.set_timeout(Some(Duration::from_secs(30))).unwrap();
                barrier.wait();
                for _ in 0..5 {
                    let snap = c.snapshot().unwrap();
                    assert!(!snap.procs.is_empty());
                    c.audit(AuditQueryParams::default()).unwrap();
                }
                i
            })
        })
        .collect();
    let mut done: Vec<i32> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    done.sort_unstable();
    assert_eq!(done, (0..20).collect::<Vec<_>>());
}

#[test]
fn clients_beyond_the_cap_are_refused() {
    let d = TestDaemon::start_with(bin(), &["--max-clients", "2"]);
    // The startup readiness probe may still hold a slot for a moment, so the
    // two allowed clients retry until they get in.
    let connect = || {
        let mut c = None;
        assert!(wait_until(Duration::from_secs(5), || {
            c = Client::connect_at(Some(&d.socket), CLIENT).ok();
            c.is_some()
        }));
        c.unwrap()
    };
    let _a = connect();
    let _b = connect();
    // The daemon writes `busy` and closes; on a slow machine the client can
    // hit EPIPE writing its hello before it reads that reply, so retry until
    // the `busy` reply itself is observed.
    assert!(wait_until(Duration::from_secs(5), || {
        match Client::connect_at(Some(&d.socket), CLIENT) {
            Ok(_) => panic!("a third client was accepted over the cap"),
            Err(e) => e.rpc().is_some_and(|r| r.code == ErrorCode::Busy),
        }
    }));
    drop(_a);
    // A slot frees up once a client disconnects.
    assert!(wait_until(Duration::from_secs(5), || {
        Client::connect_at(Some(&d.socket), CLIENT).is_ok()
    }));
}

#[test]
fn subscribe_receives_snapshots_and_audit_events() {
    let d = TestDaemon::start(bin());
    let mut sub = Subscription::open(
        Some(&d.socket),
        CLIENT,
        &[Topic::Snapshot, Topic::Events],
        Some(200),
    )
    .unwrap();
    sub.set_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut ts = Vec::new();
    while ts.len() < 2 {
        if let EventBody::Snapshot(s) = sub.next_event().unwrap().body {
            assert!(!s.procs.is_empty());
            ts.push(s.ts_ms);
        }
    }
    assert!(ts[1] > ts[0]);

    let mut c = d.client();
    let s = Spawned::sleep();
    // Act only once the sampler has seen the new process.
    assert!(wait_until(Duration::from_secs(10), || {
        c.snapshot().unwrap().procs.iter().any(|p| p.id == s.id)
    }));
    let r = c.act(s.id, Action::Renice { nice: 3 }).unwrap();
    let mut seen = false;
    for _ in 0..200 {
        if let EventBody::Audit(e) = sub.next_event().unwrap().body {
            assert_eq!(e.id, r.audit_id);
            assert_eq!(e.target.id, s.id);
            seen = true;
            break;
        }
    }
    assert!(seen, "no audit event");
}

#[test]
fn slow_and_vanishing_subscribers_do_not_block_the_daemon() {
    let d = TestDaemon::start(bin());
    // Subscribed but never reading.
    let slow = Subscription::open(Some(&d.socket), CLIENT, &[Topic::Snapshot], Some(200)).unwrap();
    // Subscribed, then gone mid-stream.
    let gone = Subscription::open(Some(&d.socket), CLIENT, &[Topic::Snapshot], Some(200)).unwrap();
    drop(gone);
    let mut c = d.client();
    let t0 = c.snapshot().unwrap().ts_ms;
    // The sampler keeps publishing for several seconds' worth of snapshots
    // (several MiB the slow client never reads).
    assert!(wait_until(Duration::from_secs(10), || c
        .snapshot()
        .unwrap()
        .ts_ms
        >= t0 + 2000));
    let s = Spawned::sleep();
    c.act(s.id, Action::Renice { nice: 2 }).unwrap();
    // The slow subscriber still gets the latest snapshot when it reads.
    let mut slow = slow;
    slow.set_timeout(Some(Duration::from_secs(10))).unwrap();
    assert!(matches!(
        slow.next_event().unwrap().body,
        EventBody::Snapshot(_)
    ));
}

#[test]
fn history_comes_from_memory_and_from_sqlite_after_exit() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let mut s = Spawned::sleep();
    assert!(wait_until(Duration::from_secs(10), || {
        c.history(s.id, 60).is_ok_and(|h| h.len() >= 3)
    }));
    let h = c.history(s.id, 60).unwrap();
    assert!(h.windows(2).all(|w| w[0].ts_ms <= w[1].ts_ms));
    // Let at least one store write (300 ms) capture it, then end it.
    std::thread::sleep(Duration::from_millis(800));
    s.child.kill().unwrap();
    s.child.wait().unwrap();
    let after = c.history(s.id, 600).unwrap();
    assert!(!after.is_empty());
    assert_eq!(
        code(&c.history(ProcId::new(s.pid(), 1), 60).unwrap_err()),
        ErrorCode::Gone
    );
}

#[test]
fn rules_methods_are_unimplemented_with_no_rules() {
    let d = TestDaemon::start_with(bin(), &["--no-rules"]);
    let mut c = d.client();
    assert_eq!(code(&c.rules_list().unwrap_err()), ErrorCode::Unimplemented);
    assert_eq!(
        code(&c.rules_delete("x").unwrap_err()),
        ErrorCode::Unimplemented
    );
}

#[test]
fn second_daemon_refuses_and_stale_socket_is_replaced() {
    let mut d = TestDaemon::start(bin());
    let mut second = d.spawn(bin(), &[]);
    let st = second.wait().unwrap();
    assert!(!st.success(), "second jabzd must refuse to start");
    assert!(d.log().contains("already listening"));
    // The first one still works.
    assert!(d.client().snapshot().is_ok());

    // SIGTERM: clean exit, socket removed.
    let st = d.stop().unwrap();
    assert!(st.success(), "{st:?}");
    assert!(!d.socket.exists());

    // A leftover socket file (crash) is replaced.
    drop(UnixListener::bind(&d.socket).unwrap());
    assert!(d.socket.exists());
    let mut restarted = d.spawn(bin(), &[]);
    assert!(wait_until(Duration::from_secs(15), || {
        Client::connect_at(Some(&d.socket), CLIENT).is_ok()
    }));
    // The audit log survived the restart (same state dir).
    let mut c = d.client();
    c.audit(AuditQueryParams::default()).unwrap();
    // SAFETY: plain kill(2) on our own child.
    unsafe {
        libc::kill(restarted.id() as i32, libc::SIGINT);
    }
    assert!(restarted.wait().unwrap().success());
}
