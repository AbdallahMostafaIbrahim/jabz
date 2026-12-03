//! Executing actions safely: pidfd signals, scheduling changes, freeze/thaw,
//! and the authorization rule.
//!
//! **Re-validation.** Every action starts by opening a [`PidFd`] for the
//! target [`ProcId`], which fails with [`Error::Gone`] if the PID now belongs
//! to a different process. Signals then go through the pidfd, so they cannot
//! reach a reused PID. `setpriority`, `ioprio_set` and `sched_setaffinity` have
//! no pidfd variant and take a thread ID. For those Jabz verifies the identity
//! through the pidfd immediately before the syscalls and checks through the
//! same pidfd that the process is still alive afterwards. That narrows the
//! remaining race to a process exiting, being reaped *and* its PID being
//! reused within those few microseconds.
//!
//! **Per-thread attributes.** On Linux the nice value, I/O priority and CPU
//! affinity belong to *threads*, not processes: `renice -p` changes only the
//! main thread. Jabz applies them to every thread in `/proc/<pid>/task`.
//!
//! **Undo.** Renice, ionice and affinity capture the previous value (from the
//! main thread) before changing it and return it as an [`UndoAction`]; freeze
//! returns a thaw. Terminating signals cannot be undone.
//!
//! **Blocking.** [`execute`] blocks for signal escalation (up to
//! `escalate_after_ms` plus a short grace); the daemon runs it on a worker thread.

use crate::error::{Error, Result};
use crate::identity::{PidFd, ProcId};
use crate::proc::ProcFs;
use crate::protocol::{
    Action, ActionOutcome, ErrorCode, IoClass, ProcInfo, ProtectedReason, RpcError, Signal,
    UndoAction, DEFAULT_THAW_AFTER_MS,
};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long to wait for a process to die after SIGKILL during escalation.
pub const KILL_GRACE: Duration = Duration::from_secs(2);

/// Maximum CPU index accepted for affinity (`CPU_SETSIZE`).
pub const MAX_CPUS: u32 = 1024;

/// Who is asking (from `SO_PEERCRED` and group membership).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// Caller's UID.
    pub uid: u32,
    /// Root or a member of `jabz-admin`.
    pub is_admin: bool,
}

/// Why an action was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    /// A normal user tried to act on someone else's process.
    #[error("process {target} belongs to uid {owner}; you can only act on your own processes")]
    NotOwner {
        /// The process.
        target: ProcId,
        /// Its owner.
        owner: u32,
    },
    /// The target is protected and the caller did not (or may not) force it.
    #[error("process {target} is protected ({reason})")]
    Protected {
        /// The process.
        target: ProcId,
        /// Why.
        reason: ProtectedReason,
        /// Whether an admin passing `force_protected` would be allowed.
        overridable: bool,
    },
}

impl From<Denied> for RpcError {
    fn from(d: Denied) -> Self {
        let msg = d.to_string();
        match d {
            Denied::NotOwner { owner, .. } => {
                RpcError::new(ErrorCode::Forbidden, msg).with_data(json!({ "owner": owner }))
            }
            Denied::Protected {
                reason,
                overridable,
                ..
            } => RpcError::new(ErrorCode::Protected, msg)
                .with_data(json!({ "reason": reason, "overridable": overridable })),
        }
    }
}

/// The authorization rule:
///
/// * a normal user may act only on processes whose real UID is theirs (the
///   rule the kernel itself applies to `kill(2)`);
/// * root and `jabz-admin` members may act on any process;
/// * a protected process (`protection` from [`crate::safety::Classifier`]) is
///   refused for everyone unless an admin passes `force_protected`.
pub fn authorize(
    caller: &Caller,
    target: &ProcInfo,
    protection: Option<ProtectedReason>,
    force_protected: bool,
) -> std::result::Result<(), Denied> {
    if !caller.is_admin && target.uid != caller.uid {
        return Err(Denied::NotOwner {
            target: target.id,
            owner: target.uid,
        });
    }
    if let Some(reason) = protection {
        if !(caller.is_admin && force_protected) {
            return Err(Denied::Protected {
                target: target.id,
                reason,
                overridable: caller.is_admin,
            });
        }
    }
    Ok(())
}

/// Re-reads the real UID of `target` from `/proc/<pid>/status` and repeats
/// the ownership half of [`authorize`] against it.
///
/// The snapshot's `uid` can be a few sweeps old (the sampler caches slowly
/// changing fields, and any snapshot is up to one interval old), and a
/// process can change its real UID (`setuid`), so a non-admin's action is
/// checked against the live value right before it executes. A process that
/// is gone or whose start time changed passes here; [`execute`] reports it.
pub fn recheck_owner(
    fs: &ProcFs,
    caller: &Caller,
    target: ProcId,
) -> std::result::Result<(), Denied> {
    if caller.is_admin {
        return Ok(());
    }
    let live = fs
        .status(target.pid)
        .ok()
        .and_then(|s| s.real_uid())
        .filter(|_| target.is_current(fs));
    match live {
        Some(owner) if owner != caller.uid => Err(Denied::NotOwner { target, owner }),
        _ => Ok(()),
    }
}

/// Result of [`execute`].
#[derive(Debug, Clone, PartialEq)]
pub struct Executed {
    /// What happened.
    pub outcome: ActionOutcome,
    /// How to reverse it, if reversible.
    pub undo: Option<UndoAction>,
}

fn applied(undo: UndoAction) -> Executed {
    Executed {
        outcome: ActionOutcome::Applied,
        undo: Some(undo),
    }
}

/// Runs `action` on `target`. Authorization is the caller's job ([`authorize`]).
pub fn execute(fs: &ProcFs, target: ProcId, action: &Action) -> Result<Executed> {
    match action {
        Action::Signal {
            signal,
            escalate_after_ms,
        } => {
            let outcome = signal_process(
                fs,
                target,
                *signal,
                escalate_after_ms.map(Duration::from_millis),
            )?;
            let undo = (*signal == Signal::Stop).then_some(UndoAction::Thaw);
            Ok(Executed { outcome, undo })
        }
        Action::Renice { nice } => renice(fs, target, *nice).map(applied),
        Action::Ionice { class, level } => ionice(fs, target, *class, *level).map(applied),
        Action::Affinity { cpus } => set_affinity(fs, target, cpus).map(applied),
        Action::Freeze { thaw_after_ms } => {
            let thaw_at_ms = freeze(fs, target, thaw_after_ms.unwrap_or(DEFAULT_THAW_AFTER_MS))?;
            Ok(Executed {
                outcome: ActionOutcome::Frozen { thaw_at_ms },
                undo: Some(UndoAction::Thaw),
            })
        }
        Action::Thaw => {
            thaw(fs, target)?;
            Ok(Executed {
                outcome: ActionOutcome::Applied,
                undo: None,
            })
        }
        Action::KillTree { signal } => {
            let (signaled, gone) = kill_tree(fs, target, *signal)?;
            Ok(Executed {
                outcome: ActionOutcome::TreeSignaled { signaled, gone },
                undo: None,
            })
        }
    }
}

/// Reverses an earlier action.
pub fn undo(fs: &ProcFs, target: ProcId, undo: &UndoAction) -> Result<Executed> {
    execute(fs, target, &undo.to_action())
}

fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Sends `signal` through a verified pidfd. With `escalate_after`, waits up
/// to that long for the process to exit; if the *same* process (the pidfd
/// guarantees identity) is still alive, sends SIGKILL and waits up to
/// [`KILL_GRACE`]. Escalation applies only to terminating signals.
///
/// A stopped process cannot run its SIGTERM handler, so it is also sent
/// SIGCONT after a catchable terminating signal.
pub fn signal_process(
    fs: &ProcFs,
    target: ProcId,
    signal: Signal,
    escalate_after: Option<Duration>,
) -> Result<ActionOutcome> {
    let pidfd = PidFd::open_in(fs, target)?;
    let stopped = matches!(fs.stat(target.pid), Ok(st) if st.state == 'T' || st.state == 't');
    let start = Instant::now();
    pidfd.send_signal(signal.as_raw())?;
    if stopped && signal.is_terminating() && signal != Signal::Kill {
        // Ignore failure: the process may already be exiting.
        let _ = pidfd.send_signal(libc::SIGCONT);
    }
    let Some(window) = escalate_after.filter(|_| signal.is_terminating() && signal != Signal::Kill)
    else {
        return Ok(ActionOutcome::Delivered);
    };
    if pidfd.wait_exit(window)? {
        return Ok(ActionOutcome::Exited {
            after_ms: elapsed_ms(start),
        });
    }
    let after_ms = elapsed_ms(start);
    match pidfd.send_signal(libc::SIGKILL) {
        Ok(()) => {}
        // Exited between the timeout and the KILL.
        Err(Error::Gone) => return Ok(ActionOutcome::Exited { after_ms }),
        Err(e) => return Err(e),
    }
    let exited = pidfd.wait_exit(KILL_GRACE)?;
    Ok(ActionOutcome::Escalated { after_ms, exited })
}

/// Applies `f` to every thread of the process. Threads that exit meanwhile
/// are skipped; any other error aborts. Re-checks the process is alive after.
fn for_each_thread(fs: &ProcFs, pidfd: &PidFd, mut f: impl FnMut(i32) -> Result<()>) -> Result<()> {
    let pid = pidfd.id().pid;
    let tids = fs.tasks(pid)?;
    let mut done = 0usize;
    for tid in tids {
        match f(tid) {
            Ok(()) => done += 1,
            Err(Error::Gone) => continue,
            Err(e) => return Err(e),
        }
    }
    if done == 0 || !pidfd.is_alive()? {
        return Err(Error::Gone);
    }
    Ok(())
}

fn clear_errno() {
    // SAFETY: __errno_location returns this thread's errno slot.
    unsafe { *libc::__errno_location() = 0 };
}

fn get_nice(tid: i32) -> Result<i32> {
    clear_errno();
    // SAFETY: getpriority takes two integers; -1 is a valid nice value, so
    // errors are detected through errno.
    let v = unsafe { libc::getpriority(libc::PRIO_PROCESS, tid as libc::id_t) };
    if v == -1 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error().unwrap_or(0) != 0 {
            return Err(e.into());
        }
    }
    Ok(v)
}

/// Sets the nice value (CPU scheduling weight; -20 highest priority, 19
/// lowest) of every thread. Returns the previous value. Raising priority
/// (lowering nice) needs `CAP_SYS_NICE` or a sufficient `RLIMIT_NICE`.
pub fn renice(fs: &ProcFs, target: ProcId, nice: i32) -> Result<UndoAction> {
    if !(-20..=19).contains(&nice) {
        return Err(Error::InvalidArgument(format!(
            "nice {nice} is outside -20..19"
        )));
    }
    let pidfd = PidFd::open_in(fs, target)?;
    let previous = get_nice(target.pid)?;
    for_each_thread(fs, &pidfd, |tid| {
        // SAFETY: plain integer syscall.
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, tid as libc::id_t, nice) };
        if rc < 0 {
            return Err(Error::last_os());
        }
        Ok(())
    })?;
    Ok(UndoAction::Renice { nice: previous })
}

const IOPRIO_WHO_PROCESS: libc::c_long = 1;
const IOPRIO_CLASS_SHIFT: u32 = 13;

fn ioprio_value(class: IoClass, level: u8) -> libc::c_long {
    let (c, data) = match class {
        IoClass::None => (0, 0),
        IoClass::Realtime => (1, level),
        IoClass::BestEffort => (2, level),
        IoClass::Idle => (3, 0),
    };
    (c << IOPRIO_CLASS_SHIFT) | libc::c_long::from(data)
}

fn ioprio_decode(v: libc::c_long) -> (IoClass, u8) {
    let level = u8::try_from(v & 0x7).unwrap_or(0);
    // `none` and `idle` carry no level (the kernel rejects one for `none`).
    match v >> IOPRIO_CLASS_SHIFT {
        1 => (IoClass::Realtime, level),
        2 => (IoClass::BestEffort, level),
        3 => (IoClass::Idle, 0),
        _ => (IoClass::None, 0),
    }
}

fn get_ioprio(tid: i32) -> Result<(IoClass, u8)> {
    // SAFETY: ioprio_get(which, who) takes two integers.
    let v = unsafe {
        libc::syscall(
            libc::SYS_ioprio_get,
            IOPRIO_WHO_PROCESS,
            tid as libc::c_long,
        )
    };
    if v < 0 {
        return Err(Error::last_os());
    }
    Ok(ioprio_decode(v))
}

/// Sets the I/O scheduling class and level of every thread
/// (`ioprio_set(IOPRIO_WHO_PROCESS, tid, ...)`). Returns the previous value.
/// The real-time class needs `CAP_SYS_ADMIN`.
pub fn ionice(fs: &ProcFs, target: ProcId, class: IoClass, level: u8) -> Result<UndoAction> {
    if level > 7 {
        return Err(Error::InvalidArgument(format!(
            "io level {level} is outside 0..7"
        )));
    }
    let pidfd = PidFd::open_in(fs, target)?;
    let (prev_class, prev_level) = get_ioprio(target.pid)?;
    let value = ioprio_value(class, level);
    for_each_thread(fs, &pidfd, |tid| {
        // SAFETY: ioprio_set(which, who, ioprio) takes three integers.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                IOPRIO_WHO_PROCESS,
                tid as libc::c_long,
                value,
            )
        };
        if rc < 0 {
            return Err(Error::last_os());
        }
        Ok(())
    })?;
    Ok(UndoAction::Ionice {
        class: prev_class,
        level: prev_level,
    })
}

fn get_affinity(tid: i32) -> Result<Vec<u32>> {
    // SAFETY: cpu_set_t is plain data; zeroed is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointer and size for the set.
    let rc =
        unsafe { libc::sched_getaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc < 0 {
        return Err(Error::last_os());
    }
    Ok((0..MAX_CPUS)
        // SAFETY: index < CPU_SETSIZE.
        .filter(|&c| unsafe { libc::CPU_ISSET(c as usize, &set) })
        .collect())
}

/// Restricts every thread to `cpus` (`sched_setaffinity`). Returns the
/// previous CPU list. No privilege is needed for one's own processes.
pub fn set_affinity(fs: &ProcFs, target: ProcId, cpus: &[u32]) -> Result<UndoAction> {
    if cpus.is_empty() {
        return Err(Error::InvalidArgument("empty CPU list".into()));
    }
    if let Some(bad) = cpus.iter().find(|&&c| c >= MAX_CPUS) {
        return Err(Error::InvalidArgument(format!("cpu {bad} is out of range")));
    }
    // SAFETY: as above.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &c in cpus {
        // SAFETY: c < CPU_SETSIZE checked above.
        unsafe { libc::CPU_SET(c as usize, &mut set) };
    }
    let pidfd = PidFd::open_in(fs, target)?;
    let previous = get_affinity(target.pid)?;
    for_each_thread(fs, &pidfd, |tid| {
        // SAFETY: valid pointer and size.
        let rc =
            unsafe { libc::sched_setaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &set) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINVAL) {
                return Err(Error::InvalidArgument(
                    "the CPU set contains no online CPU the process may use".into(),
                ));
            }
            return Err(e.into());
        }
        Ok(())
    })?;
    Ok(UndoAction::Affinity { cpus: previous })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Stops the process with SIGSTOP (it keeps its memory but gets no CPU) and
/// returns the time at which the caller must thaw it, `thaw_after_ms` from
/// now. The thaw timer itself is run by the daemon.
pub fn freeze(fs: &ProcFs, target: ProcId, thaw_after_ms: u64) -> Result<u64> {
    let pidfd = PidFd::open_in(fs, target)?;
    pidfd.send_signal(libc::SIGSTOP)?;
    Ok(now_ms().saturating_add(thaw_after_ms))
}

/// Resumes a stopped process with SIGCONT.
pub fn thaw(fs: &ProcFs, target: ProcId) -> Result<()> {
    PidFd::open_in(fs, target)?.send_signal(libc::SIGCONT)
}

/// Maximum rescans while collecting a tree that keeps forking.
const TREE_ROUNDS: usize = 8;

/// Signals `root` and all its descendants without letting the tree escape:
///
/// 1. SIGSTOP the root, so it cannot fork new children;
/// 2. rescan `/proc` for descendants, opening a pidfd and SIGSTOPping each
///    new one, until a scan finds nothing new;
/// 3. send `signal` to every member through its pidfd;
/// 4. SIGCONT everyone (unless `signal` is STOP), so catchable signals such
///    as TERM get handled.
///
/// Returns `(signaled, gone)`. The root must exist ([`Error::Gone`] otherwise).
pub fn kill_tree(fs: &ProcFs, root: ProcId, signal: Signal) -> Result<(u32, u32)> {
    let root_fd = PidFd::open_in(fs, root)?;
    root_fd.send_signal(libc::SIGSTOP)?;
    let mut members: Vec<PidFd> = vec![root_fd];
    let mut known: HashSet<i32> = HashSet::from([root.pid]);
    let mut gone = 0u32;
    for _ in 0..TREE_ROUNDS {
        let parents = parent_map(fs)?;
        let mut new = Vec::new();
        for (&pid, &(ppid, start)) in &parents {
            if !known.contains(&pid) && is_descendant(pid, ppid, &known, &parents) {
                new.push(ProcId::new(pid, start));
            }
        }
        if new.is_empty() {
            break;
        }
        for id in new {
            known.insert(id.pid);
            match PidFd::open_in(fs, id) {
                Ok(fd) => {
                    let _ = fd.send_signal(libc::SIGSTOP);
                    members.push(fd);
                }
                Err(Error::Gone) => gone += 1,
                Err(e) => return Err(e),
            }
        }
    }
    let mut signaled = 0u32;
    for fd in &members {
        match fd.send_signal(signal.as_raw()) {
            Ok(()) => signaled += 1,
            Err(Error::Gone) => gone += 1,
            Err(e) => return Err(e),
        }
    }
    if signal != Signal::Stop {
        for fd in &members {
            let _ = fd.send_signal(libc::SIGCONT);
        }
    }
    Ok((signaled, gone))
}

/// pid → (ppid, start_time) for every readable process.
fn parent_map(fs: &ProcFs) -> Result<HashMap<i32, (i32, u64)>> {
    let mut out = HashMap::new();
    for pid in fs.pids()? {
        if let Ok(st) = fs.stat(pid) {
            out.insert(pid, (st.ppid, st.start_time));
        }
    }
    Ok(out)
}

/// True if following parents from `pid` reaches a member of `known`.
fn is_descendant(
    pid: i32,
    mut ppid: i32,
    known: &HashSet<i32>,
    parents: &HashMap<i32, (i32, u64)>,
) -> bool {
    let mut hops = 0;
    while ppid > 0 && hops < 4096 {
        if known.contains(&ppid) {
            return true;
        }
        if ppid == pid {
            return false;
        }
        match parents.get(&ppid) {
            Some(&(next, _)) => ppid = next,
            None => return false,
        }
        hops += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::tests::proc;

    #[test]
    fn authorization_rules() {
        let alice = Caller {
            uid: 1000,
            is_admin: false,
        };
        let admin = Caller {
            uid: 1001,
            is_admin: true,
        };
        let mine = proc(10, 1, "x");
        let mut theirs = proc(11, 1, "y");
        theirs.uid = 0;
        assert!(authorize(&alice, &mine, None, false).is_ok());
        assert!(matches!(
            authorize(&alice, &theirs, None, false),
            Err(Denied::NotOwner { owner: 0, .. })
        ));
        assert!(authorize(&admin, &theirs, None, false).is_ok());
        let init = Some(ProtectedReason::Init);
        assert!(matches!(
            authorize(&alice, &mine, init, true),
            Err(Denied::Protected {
                overridable: false,
                ..
            })
        ));
        assert!(matches!(
            authorize(&admin, &theirs, init, false),
            Err(Denied::Protected {
                overridable: true,
                ..
            })
        ));
        assert!(authorize(&admin, &theirs, init, true).is_ok());
        let e: RpcError = Denied::NotOwner {
            target: mine.id,
            owner: 0,
        }
        .into();
        assert_eq!(e.code, ErrorCode::Forbidden);
    }

    #[test]
    fn ioprio_encoding() {
        for (c, l) in [
            (IoClass::BestEffort, 7),
            (IoClass::BestEffort, 0),
            (IoClass::Realtime, 3),
            (IoClass::Idle, 0),
            (IoClass::None, 0),
        ] {
            assert_eq!(ioprio_decode(ioprio_value(c, l)), (c, l));
        }
        assert_eq!(ioprio_value(IoClass::BestEffort, 4), (2 << 13) | 4);
    }

    #[test]
    fn invalid_arguments_are_rejected_before_any_syscall() {
        let fs = ProcFs::default();
        let me = ProcId::of(&fs, std::process::id() as i32).unwrap();
        assert!(matches!(
            renice(&fs, me, 20),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            ionice(&fs, me, IoClass::BestEffort, 8),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_affinity(&fs, me, &[]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_affinity(&fs, me, &[5000]),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn descendant_walk() {
        let parents = HashMap::from([(10, (1, 0)), (11, (10, 0)), (12, (11, 0)), (13, (1, 0))]);
        let known = HashSet::from([10]);
        assert!(is_descendant(12, 11, &known, &parents));
        assert!(!is_descendant(13, 1, &known, &parents));
        let cyc = HashMap::from([(20, (21, 0)), (21, (20, 0))]);
        assert!(!is_descendant(20, 21, &known, &cyc));
    }
}
