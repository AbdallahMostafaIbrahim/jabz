//! Live tests: real processes spawned with `std::process::Command`.
//!
//! These exercise the kernel interfaces (pidfd, setpriority, ioprio,
//! sched_setaffinity, SIGSTOP/SIGCONT) against throwaway `sleep`/`sh` trees.

// Test helpers outside #[test] fns are not covered by allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]

use jabz_core::actions::{self, Caller};
use jabz_core::identity::PidFd;
use jabz_core::proc::ProcFs;
use jabz_core::protocol::{
    Action, ActionOutcome, ErrorCode, IoClass, ProtectedReason, Signal, UndoAction,
};
use jabz_core::safety::{self, ImpactQuery, NoRestartLookup, Protection, SafetyContext};
use jabz_core::snapshot::Sampler;
use jabz_core::tree::ProcTree;
use jabz_core::{Error, ProcId};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A spawned child that is killed (and its process group) on drop.
struct Spawned {
    child: Child,
    id: ProcId,
}

impl Spawned {
    fn new(program: &str, args: &[&str]) -> Self {
        use std::os::unix::process::CommandExt;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .process_group(0) // own group, so cleanup can kill grandchildren
            .spawn()
            .unwrap();
        let id = ProcId::of(&ProcFs::default(), child.id() as i32).unwrap();
        Self { child, id }
    }

    fn sleep() -> Self {
        Self::new("sleep", &["60"])
    }

    fn pid(&self) -> i32 {
        self.id.pid
    }

    fn wait_signal(&mut self) -> Option<i32> {
        self.child.wait().unwrap().signal()
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        // SAFETY: plain kill(2) on our own process group.
        unsafe {
            libc::kill(-self.id.pid, libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    f()
}

fn state(pid: i32) -> char {
    ProcFs::default().stat(pid).map_or('?', |s| s.state)
}

fn status_field(pid: i32, key: &str) -> String {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn me() -> Caller {
    Caller {
        // SAFETY: getuid cannot fail.
        uid: unsafe { libc::getuid() },
        is_admin: false,
    }
}

fn term() -> Action {
    Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: None,
    }
}

#[test]
fn sampler_sees_live_processes() {
    let child = Spawned::sleep();
    let mut s = Sampler::default();
    s.sample().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let snap = s.sample().unwrap();
    assert!(snap.cpu_count >= 1);
    assert!(snap.mem_total > 0);
    assert!(snap.procs.iter().any(|p| p.id.pid == 1));
    let me_id = ProcId::of(&ProcFs::default(), std::process::id() as i32).unwrap();
    let mine = snap.procs.iter().find(|p| p.id == me_id).unwrap();
    assert_eq!(mine.uid, me().uid);
    assert!(mine.rss > 0);
    assert!(mine.num_threads >= 1);
    assert!(mine.fd_count.is_some(), "own fds are readable");
    assert!(
        mine.io_read_bps.is_some(),
        "own io is readable on the second sweep"
    );
    let sleep = snap.procs.iter().find(|p| p.id == child.id).unwrap();
    assert_eq!(sleep.name, "sleep");
    assert_eq!(sleep.cmdline, "sleep 60");
    assert_eq!(sleep.ppid, std::process::id() as i32);
}

#[test]
fn signal_by_proc_id_works() {
    let mut child = Spawned::sleep();
    let fs = ProcFs::default();
    let done = actions::execute(&fs, child.id, &term()).unwrap();
    assert_eq!(done.outcome, ActionOutcome::Delivered);
    assert!(done.undo.is_none());
    assert_eq!(child.wait_signal(), Some(libc::SIGTERM));
}

#[test]
fn stale_proc_id_is_refused_with_gone() {
    let mut child = Spawned::sleep();
    let fs = ProcFs::default();
    // Same PID, different start time: what a PID-reuse race looks like.
    let stale = ProcId::new(child.pid(), child.id.start_time + 1);
    assert!(PidFd::open(stale).unwrap_err().is_gone());
    for action in [
        term(),
        Action::Renice { nice: 5 },
        Action::Freeze {
            thaw_after_ms: None,
        },
        Action::KillTree {
            signal: Signal::Kill,
        },
    ] {
        let err = actions::execute(&fs, stale, &action).unwrap_err();
        assert!(err.is_gone(), "{action:?}: {err}");
    }
    assert!(
        child.child.try_wait().unwrap().is_none(),
        "the real process was untouched"
    );
    assert!(
        matches!(state(child.pid()), 'S' | 'R'),
        "not stopped or killed"
    );

    // After it exits, the old ProcId is gone too.
    actions::execute(&fs, child.id, &term()).unwrap();
    child.wait_signal();
    assert!(actions::execute(&fs, child.id, &term())
        .unwrap_err()
        .is_gone());
}

#[test]
fn escalation_kills_a_term_ignoring_process() {
    let mut child = Spawned::new("sh", &["-c", "trap '' TERM; sleep 60"]);
    // Wait until the shell has installed the trap (SIGTERM = bit 15 in SigIgn).
    let term_bit = 1u64 << (libc::SIGTERM - 1);
    assert!(wait_until(Duration::from_secs(5), || {
        u64::from_str_radix(&status_field(child.pid(), "SigIgn"), 16).unwrap_or(0) & term_bit != 0
    }));
    let fs = ProcFs::default();
    let action = Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: Some(300),
    };
    let done = actions::execute(&fs, child.id, &action).unwrap();
    match done.outcome {
        ActionOutcome::Escalated { after_ms, exited } => {
            assert!(after_ms >= 290, "waited {after_ms} ms");
            assert!(exited);
        }
        other => panic!("expected escalation, got {other:?}"),
    }
    assert_eq!(child.wait_signal(), Some(libc::SIGKILL));
}

#[test]
fn escalation_not_needed_when_term_works() {
    let mut child = Spawned::sleep();
    let action = Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: Some(5_000),
    };
    let done = actions::execute(&ProcFs::default(), child.id, &action).unwrap();
    assert!(
        matches!(done.outcome, ActionOutcome::Exited { after_ms } if after_ms < 5_000),
        "{:?}",
        done.outcome
    );
    assert_eq!(child.wait_signal(), Some(libc::SIGTERM));
}

/// `sh` with two `sleep` children; waits until both are visible.
fn two_child_tree() -> (Spawned, jabz_core::protocol::Snapshot) {
    let parent = Spawned::new("sh", &["-c", "sleep 60 & sleep 60 & wait"]);
    let mut sampler = Sampler::default();
    let mut snap = sampler.sample().unwrap();
    let ok = wait_until(Duration::from_secs(5), || {
        snap = sampler.sample().unwrap();
        ProcTree::new(&snap.procs).children(parent.pid()).len() == 2
    });
    assert!(ok, "children did not appear");
    (parent, snap)
}

#[test]
fn impact_preview_reports_orphans_and_kill_tree_targets() {
    let (parent, snap) = two_child_tree();
    let tree = ProcTree::new(&snap.procs);
    let policy = Protection::default();
    let classifier = policy.classifier(&tree, SafetyContext::default());
    let preview = |action: &Action| {
        safety::preview(
            &tree,
            &classifier,
            &NoRestartLookup,
            ImpactQuery {
                target: parent.id,
                action,
                caller: me(),
                force_protected: false,
            },
        )
        .unwrap()
    };

    let impact = preview(&term());
    assert_eq!(impact.targets.len(), 1);
    assert_eq!(impact.orphans.len(), 2);
    assert!(impact.orphans.iter().all(|p| p.name == "sleep"));
    assert!(impact.allowed, "{:?}", impact.refusal);
    assert!(!impact.reversible);
    assert!(impact.mem_freed > 0);

    let kt = Action::KillTree {
        signal: Signal::Kill,
    };
    let impact = preview(&kt);
    assert_eq!(impact.targets.len(), 3);
    assert!(impact.orphans.is_empty());

    let freeze = preview(&Action::Freeze {
        thaw_after_ms: None,
    });
    assert!(freeze.reversible && freeze.orphans.is_empty());
}

#[test]
fn kill_tree_ends_parent_and_children() {
    let (mut parent, snap) = two_child_tree();
    let kids: Vec<ProcId> = ProcTree::new(&snap.procs)
        .children(parent.pid())
        .iter()
        .map(|p| p.id)
        .collect();
    let done = actions::execute(
        &ProcFs::default(),
        parent.id,
        &Action::KillTree {
            signal: Signal::Term,
        },
    )
    .unwrap();
    assert_eq!(
        done.outcome,
        ActionOutcome::TreeSignaled {
            signaled: 3,
            gone: 0
        }
    );
    assert_eq!(parent.wait_signal(), Some(libc::SIGTERM));
    // Children are re-parented and reaped elsewhere; they must stop existing
    // (or be zombies awaiting their new parent).
    for kid in kids {
        assert!(
            wait_until(Duration::from_secs(5), || !kid
                .is_current(&ProcFs::default())
                || state(kid.pid) == 'Z'),
            "child {kid} survived"
        );
    }
}

#[test]
fn pid_1_is_protected_and_refused() {
    let snap = Sampler::default().sample().unwrap();
    let tree = ProcTree::new(&snap.procs);
    let policy = Protection::default();
    let classifier = policy.classifier(&tree, SafetyContext::default());
    let init = tree.get(1).unwrap();
    assert_eq!(classifier.classify(init), Some(ProtectedReason::Init));
    for caller in [
        me(),
        Caller {
            uid: 0,
            is_admin: true,
        },
    ] {
        let impact = safety::preview(
            &tree,
            &classifier,
            &NoRestartLookup,
            ImpactQuery {
                target: init.id,
                action: &term(),
                caller,
                force_protected: false,
            },
        )
        .unwrap();
        assert!(!impact.allowed);
        assert_eq!(impact.protected.len(), 1);
        let code = impact.refusal.unwrap().code;
        assert!(code == ErrorCode::Protected || code == ErrorCode::Forbidden);
    }
    let admin = Caller {
        uid: 0,
        is_admin: true,
    };
    let denied = actions::authorize(&admin, init, Some(ProtectedReason::Init), false).unwrap_err();
    assert!(matches!(denied, actions::Denied::Protected { .. }));
}

fn can_raise_priority() -> bool {
    // SAFETY: geteuid cannot fail; getrlimit writes into a valid struct.
    unsafe {
        if libc::geteuid() == 0 {
            return true;
        }
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::getrlimit(libc::RLIMIT_NICE, &mut r) == 0 && r.rlim_cur >= 20
    }
}

#[test]
fn renice_and_undo_restore_nice() {
    let child = Spawned::sleep();
    let fs = ProcFs::default();
    let before = fs.stat(child.pid()).unwrap().nice as i32;
    let done = actions::execute(&fs, child.id, &Action::Renice { nice: 10 }).unwrap();
    assert_eq!(done.outcome, ActionOutcome::Applied);
    assert_eq!(fs.stat(child.pid()).unwrap().nice, 10);
    let undo = done.undo.unwrap();
    assert_eq!(undo, UndoAction::Renice { nice: before });
    match actions::undo(&fs, child.id, &undo) {
        Ok(_) => assert_eq!(fs.stat(child.pid()).unwrap().nice as i32, before),
        // Lowering nice needs CAP_SYS_NICE; the daemon runs as root, an
        // unprivileged test run cannot.
        Err(Error::PermissionDenied) => assert!(!can_raise_priority()),
        Err(e) => panic!("undo failed: {e}"),
    }
}

#[test]
fn ionice_and_undo_round_trip() {
    let child = Spawned::sleep();
    let fs = ProcFs::default();
    let a = actions::ionice(&fs, child.id, IoClass::BestEffort, 7).unwrap();
    // A fresh process has no explicit class (derived from nice).
    assert!(matches!(a, UndoAction::Ionice { .. }));
    let b = actions::ionice(&fs, child.id, IoClass::Idle, 0).unwrap();
    assert_eq!(
        b,
        UndoAction::Ionice {
            class: IoClass::BestEffort,
            level: 7
        },
        "kernel reports the value we set"
    );
    actions::undo(&fs, child.id, &b).unwrap();
    let c = actions::ionice(&fs, child.id, IoClass::BestEffort, 4).unwrap();
    assert_eq!(c, b, "undo restored best-effort/7");
}

#[test]
fn affinity_and_undo_round_trip() {
    let child = Spawned::sleep();
    let fs = ProcFs::default();
    let before = status_field(child.pid(), "Cpus_allowed_list");
    let undo = actions::set_affinity(&fs, child.id, &[0]).unwrap();
    assert_eq!(status_field(child.pid(), "Cpus_allowed_list"), "0");
    actions::undo(&fs, child.id, &undo).unwrap();
    assert_eq!(status_field(child.pid(), "Cpus_allowed_list"), before);
    let UndoAction::Affinity { cpus } = undo else {
        panic!("wrong undo")
    };
    assert!(cpus.contains(&0));
}

#[test]
fn freeze_stops_and_thaw_resumes() {
    let child = Spawned::sleep();
    let fs = ProcFs::default();
    let done = actions::execute(
        &fs,
        child.id,
        &Action::Freeze {
            thaw_after_ms: Some(60_000),
        },
    )
    .unwrap();
    let ActionOutcome::Frozen { thaw_at_ms } = done.outcome else {
        panic!("{:?}", done.outcome)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(thaw_at_ms > now + 50_000 && thaw_at_ms <= now + 60_000);
    assert_eq!(done.undo, Some(UndoAction::Thaw));
    assert!(wait_until(Duration::from_secs(5), || state(child.pid()) == 'T'));
    actions::undo(&fs, child.id, &UndoAction::Thaw).unwrap();
    assert!(wait_until(Duration::from_secs(5), || state(child.pid()) == 'S'));
}

#[test]
fn term_reaches_a_frozen_process() {
    let mut child = Spawned::sleep();
    let fs = ProcFs::default();
    actions::freeze(&fs, child.id, 60_000).unwrap();
    assert!(wait_until(Duration::from_secs(5), || state(child.pid()) == 'T'));
    let action = Action::Signal {
        signal: Signal::Term,
        escalate_after_ms: Some(2_000),
    };
    let done = actions::execute(&fs, child.id, &action).unwrap();
    assert!(
        matches!(done.outcome, ActionOutcome::Exited { .. }),
        "{:?}",
        done.outcome
    );
    assert_eq!(child.wait_signal(), Some(libc::SIGTERM));
}

#[test]
fn other_users_process_is_refused_for_normal_users() {
    let snap = Sampler::default().sample().unwrap();
    let mine = me();
    if mine.uid == 0 {
        return; // root owns everything relevant here
    }
    let theirs = snap.procs.iter().find(|p| p.uid != mine.uid).unwrap();
    assert!(matches!(
        actions::authorize(&mine, theirs, None, false),
        Err(actions::Denied::NotOwner { .. })
    ));
}
