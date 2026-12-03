//! Protected-process classification and impact preview.
//!
//! Some processes must not be killed or frozen casually: PID 1 (if init exits
//! the kernel panics), kernel threads, the display server (ends the graphical
//! session), the session's D-Bus and service manager, sshd (cuts off remote
//! access), and Jabz itself. [`Protection`] classifies a process into a
//! [`ProtectedReason`]; the built-in rule set can be extended
//! with names from the configuration.
//!
//! [`preview`] computes the [`Impact`] of an action *before* it runs: which
//! processes it reaches, which children would be orphaned, which protected
//! processes are hit, how much memory would be freed, whether systemd would
//! restart the service, and whether the caller is allowed to do it at all.
//! It enforces the same rules as `action.run`, so a preview never promises
//! something the run would refuse.

use crate::actions::{authorize, Caller};
use crate::error::{Error, Result};
use crate::identity::ProcId;
use crate::proc::user_manager_uid;
use crate::protocol::{
    Action, Impact, ProcInfo, ProtectedHit, ProtectedReason, RpcError, Signal, Snapshot,
};
use crate::tree::ProcTree;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::Mutex;

/// Display servers and compositors (`*` = prefix match).
pub const DISPLAY_SERVERS: &[&str] = &[
    "Xorg",
    "X",
    "Xwayland",
    "gnome-shell",
    "mutter",
    "kwin_*",
    "sway",
    "weston",
    "Hyprland",
    "wayfire",
    "labwc",
    "river",
    "gdm",
    "gdm-x-session",
    "gdm-wayland-session",
    "sddm",
    "lightdm",
];

/// D-Bus message bus implementations.
pub const MESSAGE_BUSES: &[&str] = &["dbus-daemon", "dbus-broker", "dbus-broker-launch"];

/// Core systemd daemons.
pub const SYSTEM_DAEMONS: &[&str] = &["systemd-journald", "systemd-logind", "systemd-udevd"];

/// Length of `comm` (`TASK_COMM_LEN - 1`): longer names are truncated there.
const COMM_LEN: usize = 15;

/// True if `pattern` names `p`. Matches the display name or `comm`; because
/// `comm` is truncated to 15 bytes, a long pattern also matches its 15-byte
/// prefix (`systemd-journald` → `systemd-journal`). A trailing `*` makes a
/// prefix match.
pub fn name_matches(pattern: &str, p: &ProcInfo) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        return p.name.starts_with(prefix) || p.comm.starts_with(prefix);
    }
    if p.name == pattern || p.comm == pattern {
        return true;
    }
    pattern.len() > COMM_LEN
        && pattern.is_char_boundary(COMM_LEN)
        && p.comm.len() == COMM_LEN
        && p.comm == pattern[..COMM_LEN]
}

fn any_matches(patterns: &[&str], p: &ProcInfo) -> bool {
    patterns.iter().any(|pat| name_matches(pat, p))
}

/// Per-request context for classification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafetyContext {
    /// PID of the Jabz daemon (protects it and its ancestors).
    pub daemon_pid: Option<i32>,
    /// Session ID of the caller (protects their session leader).
    pub caller_session: Option<i32>,
}

/// Protected-process policy: the built-in rules plus configured names.
#[derive(Debug, Clone, Default)]
pub struct Protection {
    extra: Vec<String>,
}

impl Protection {
    /// The built-in rules plus `extra` names (config `protected = [...]`;
    /// same matching as [`name_matches`]).
    pub fn new<I, S>(extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            extra: extra.into_iter().map(Into::into).collect(),
        }
    }

    /// A classifier for one snapshot (precomputes the daemon's ancestors).
    pub fn classifier<'a>(&'a self, tree: &'a ProcTree<'a>, ctx: SafetyContext) -> Classifier<'a> {
        let daemon_ancestors = ctx
            .daemon_pid
            .map(|pid| tree.ancestors(pid).iter().map(|p| p.id.pid).collect())
            .unwrap_or_default();
        Classifier {
            policy: self,
            ctx,
            daemon_ancestors,
        }
    }

    /// Fills [`ProcInfo::protected`] for every process with the
    /// caller-independent reasons (everything except the session leader).
    pub fn annotate(&self, snap: &mut Snapshot, daemon_pid: Option<i32>) {
        let reasons: Vec<Option<ProtectedReason>> = {
            let tree = ProcTree::new(&snap.procs);
            let ctx = SafetyContext {
                daemon_pid,
                caller_session: None,
            };
            let c = self.classifier(&tree, ctx);
            snap.procs.iter().map(|p| c.classify(p)).collect()
        };
        for (p, r) in snap.procs.iter_mut().zip(reasons) {
            p.protected = r;
        }
    }
}

/// Classifies processes of one snapshot. Created by [`Protection::classifier`].
#[derive(Debug)]
pub struct Classifier<'a> {
    policy: &'a Protection,
    ctx: SafetyContext,
    daemon_ancestors: HashSet<i32>,
}

impl Classifier<'_> {
    /// Why `p` is protected, or `None`.
    pub fn classify(&self, p: &ProcInfo) -> Option<ProtectedReason> {
        let pid = p.id.pid;
        if pid == 1 {
            return Some(ProtectedReason::Init);
        }
        if p.is_kernel_thread {
            return Some(ProtectedReason::KernelThread);
        }
        if self.ctx.daemon_pid == Some(pid) {
            return Some(ProtectedReason::Jabzd);
        }
        if self.daemon_ancestors.contains(&pid) {
            return Some(ProtectedReason::JabzdAncestor);
        }
        if self.ctx.caller_session == Some(pid) {
            return Some(ProtectedReason::SessionLeader);
        }
        if any_matches(DISPLAY_SERVERS, p) {
            return Some(ProtectedReason::DisplayServer);
        }
        if p.comm == "systemd" && p.cmdline.split_whitespace().any(|a| a == "--user") {
            return Some(ProtectedReason::UserManager);
        }
        if any_matches(MESSAGE_BUSES, p) {
            return Some(ProtectedReason::MessageBus);
        }
        if name_matches("sshd", p) {
            return Some(ProtectedReason::SshDaemon);
        }
        if any_matches(SYSTEM_DAEMONS, p) {
            return Some(ProtectedReason::SystemDaemon);
        }
        if self.policy.extra.iter().any(|pat| name_matches(pat, p)) {
            return Some(ProtectedReason::Config);
        }
        None
    }
}

/// Looks up the `Restart=` setting of a systemd unit. A trait so tests (and
/// user mode, which has no system bus) can substitute a fake.
pub trait RestartLookup {
    /// `Restart=` of `unit` (e.g. `"no"`, `"on-failure"`, `"always"`), or
    /// `None` if unknown. `user_manager` is the UID of the `systemd --user`
    /// instance that owns the unit, if it is a user unit.
    fn restart_policy(&self, unit: &str, user_manager: Option<u32>) -> Option<String>;
}

/// Never knows anything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRestartLookup;

impl RestartLookup for NoRestartLookup {
    fn restart_policy(&self, _: &str, _: Option<u32>) -> Option<String> {
        None
    }
}

/// (unit name, owning user manager UID).
type UnitKey = (String, Option<u32>);

/// Asks `systemctl show -p Restart --value <unit>` lazily and caches answers.
#[derive(Debug, Default)]
pub struct SystemctlRestart {
    cache: Mutex<HashMap<UnitKey, Option<String>>>,
}

impl RestartLookup for SystemctlRestart {
    fn restart_policy(&self, unit: &str, user_manager: Option<u32>) -> Option<String> {
        let key = (unit.to_owned(), user_manager);
        if let Ok(cache) = self.cache.lock() {
            if let Some(v) = cache.get(&key) {
                return v.clone();
            }
        }
        let mut cmd = Command::new("systemctl");
        if let Some(uid) = user_manager {
            cmd.arg("--user").arg(format!("--machine={uid}@"));
        }
        cmd.args(["show", "-p", "Restart", "--value", "--", unit]);
        let value = cmd
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, value.clone());
        }
        value
    }
}

/// Would systemd restart a unit with `Restart=policy` after `signal` killed
/// its main process? `on-failure`/`on-abnormal`/`on-abort` treat SIGKILL as
/// unclean, while SIGTERM/INT/HUP are "clean" exit signals.
pub fn would_restart(policy: &str, signal: Signal) -> bool {
    let unclean = matches!(signal, Signal::Kill | Signal::Quit);
    match policy {
        "always" => true,
        "on-failure" | "on-abnormal" => unclean,
        "on-abort" => signal == Signal::Quit,
        _ => false,
    }
}

/// Everything [`preview`] needs.
#[derive(Debug, Clone, Copy)]
pub struct ImpactQuery<'a> {
    /// The process.
    pub target: ProcId,
    /// The action.
    pub action: &'a Action,
    /// Who asks.
    pub caller: Caller,
    /// Whether the caller wants to override protection.
    pub force_protected: bool,
}

/// Computes the [`Impact`] of `q.action` on `q.target` against the snapshot
/// in `tree`. Returns [`Error::Gone`] if the target is not in the snapshot
/// with that start time.
pub fn preview(
    tree: &ProcTree<'_>,
    classifier: &Classifier<'_>,
    restart: &dyn RestartLookup,
    q: ImpactQuery<'_>,
) -> Result<Impact> {
    let target = tree.get_id(q.target).ok_or(Error::Gone)?;
    let mut warnings = Vec::new();

    let mut targets = vec![target];
    if let Action::KillTree { .. } = q.action {
        targets.extend(tree.descendants(target.id.pid));
    }

    let orphans: Vec<&ProcInfo> = match q.action {
        Action::Signal { signal, .. } if signal.is_terminating() => tree.children(target.id.pid),
        _ => Vec::new(),
    };
    if !orphans.is_empty() {
        warnings.push(format!(
            "{} child process(es) will keep running and be re-parented (use kill_tree to end them too)",
            orphans.len()
        ));
    }

    let mut protected = Vec::new();
    let mut refusal: Option<RpcError> = None;
    for p in &targets {
        let reason = classifier.classify(p);
        if let Some(reason) = reason {
            protected.push(ProtectedHit {
                proc: p.brief(),
                reason,
            });
        }
        if refusal.is_none() {
            if let Err(denied) = authorize(&q.caller, p, reason, q.force_protected) {
                refusal = Some(denied.into());
            }
        }
    }

    let destructive = q.action.is_destructive();
    let mem_freed = if destructive {
        targets.iter().map(|p| p.rss).sum()
    } else {
        0
    };
    if destructive {
        warnings.push("terminating a process cannot be undone".into());
    }

    let signal = match q.action {
        Action::Signal { signal, .. } | Action::KillTree { signal } => Some(*signal),
        _ => None,
    };
    let mut service_restart = None;
    if let (Some(sig), Some(unit), Some(cgroup)) =
        (signal, target.unit.as_deref(), target.cgroup.as_deref())
    {
        if sig.is_terminating() && unit.ends_with(".service") {
            if let Some(policy) = restart.restart_policy(unit, user_manager_uid(cgroup)) {
                // With escalation, a TERM may end as a KILL.
                let escalates = matches!(
                    q.action,
                    Action::Signal {
                        escalate_after_ms: Some(_),
                        ..
                    }
                );
                if would_restart(&policy, sig)
                    || (escalates && would_restart(&policy, Signal::Kill))
                {
                    warnings.push(format!(
                        "{unit} has Restart={policy}: systemd may start it again if this is its main process"
                    ));
                    service_restart = Some(unit.to_owned());
                }
            }
        }
    }

    match q.action {
        Action::Freeze { .. } | Action::Signal { signal: Signal::Stop, .. } => {
            if !tree.children(target.id.pid).is_empty() {
                warnings.push("only this process is stopped; its children keep running".into());
            }
        }
        Action::Renice { nice } if *nice < target.nice => warnings.push(
            "lowering the nice value (raising priority) needs CAP_SYS_NICE; undo of a renice has the same requirement"
                .into(),
        ),
        _ => {}
    }

    Ok(Impact {
        targets: targets.iter().map(|p| p.brief()).collect(),
        orphans: orphans.iter().map(|p| p.brief()).collect(),
        protected,
        service_restart,
        mem_freed,
        reversible: q.action.is_reversible(),
        allowed: refusal.is_none(),
        refusal,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::tests::proc;

    struct FakeRestart(&'static str);
    impl RestartLookup for FakeRestart {
        fn restart_policy(&self, _: &str, _: Option<u32>) -> Option<String> {
            Some(self.0.into())
        }
    }

    fn system() -> Vec<ProcInfo> {
        let mut v = vec![
            proc(1, 0, "systemd"),
            proc(2, 0, "kthreadd"),
            proc(3, 2, "kworker/0:0"),
            proc(50, 1, "systemd-journal"),
            proc(60, 1, "sshd"),
            proc(70, 1, "Xorg"),
            proc(71, 70, "kwin_wayland"),
            proc(80, 1, "systemd"),
            proc(81, 80, "dbus-daemon"),
            proc(100, 60, "bash"),
            proc(200, 100, "jabzd"),
            proc(300, 1, "app"),
            proc(301, 300, "worker"),
            proc(302, 300, "worker"),
            proc(303, 301, "helper"),
            proc(400, 1, "precious"),
        ];
        v[2].is_kernel_thread = true;
        v[1].is_kernel_thread = true;
        v[7].cmdline = "/lib/systemd/systemd --user".into();
        v[3].name = "systemd-journald".into();
        v[3].comm = "systemd-journal".into();
        v[3].uid = 0;
        v[11].unit = Some("app.service".into());
        v[11].cgroup = Some("/system.slice/app.service".into());
        v
    }

    fn reasons(ctx: SafetyContext) -> Vec<(i32, Option<ProtectedReason>)> {
        let procs = system();
        let tree = ProcTree::new(&procs);
        let policy = Protection::new(["precious"]);
        let c = policy.classifier(&tree, ctx);
        procs.iter().map(|p| (p.id.pid, c.classify(p))).collect()
    }

    #[test]
    fn classification() {
        use ProtectedReason as R;
        let r = reasons(SafetyContext {
            daemon_pid: Some(200),
            caller_session: Some(100),
        });
        let get = |pid| r.iter().find(|(p, _)| *p == pid).and_then(|(_, r)| *r);
        assert_eq!(get(1), Some(R::Init));
        assert_eq!(get(2), Some(R::KernelThread));
        assert_eq!(get(3), Some(R::KernelThread));
        assert_eq!(get(50), Some(R::SystemDaemon));
        assert_eq!(get(60), Some(R::JabzdAncestor)); // sshd is an ancestor of jabzd here
        assert_eq!(get(70), Some(R::DisplayServer));
        assert_eq!(get(71), Some(R::DisplayServer));
        assert_eq!(get(80), Some(R::UserManager));
        assert_eq!(get(81), Some(R::MessageBus));
        assert_eq!(get(100), Some(R::JabzdAncestor));
        assert_eq!(get(200), Some(R::Jabzd));
        assert_eq!(get(300), None);
        assert_eq!(get(400), Some(R::Config));

        let r = reasons(SafetyContext::default());
        let get = |pid| r.iter().find(|(p, _)| *p == pid).and_then(|(_, r)| *r);
        assert_eq!(get(60), Some(R::SshDaemon));
        assert_eq!(get(100), None);
        assert_eq!(get(200), None);
    }

    #[test]
    fn session_leader_is_caller_specific() {
        let procs = vec![proc(1, 0, "init"), proc(10, 1, "bash")];
        let tree = ProcTree::new(&procs);
        let policy = Protection::default();
        let ctx = SafetyContext {
            daemon_pid: None,
            caller_session: Some(10),
        };
        assert_eq!(
            policy.classifier(&tree, ctx).classify(&procs[1]),
            Some(ProtectedReason::SessionLeader)
        );
    }

    #[test]
    fn name_matching_handles_comm_truncation() {
        let mut p = proc(5, 1, "x");
        p.comm = "systemd-journal".into();
        p.name = "systemd-journal".into();
        assert!(name_matches("systemd-journald", &p));
        assert!(!name_matches(
            "systemd-journalx",
            &proc(5, 1, "systemd-journa")
        ));
        assert!(name_matches("kwin_*", &proc(5, 1, "kwin_x11")));
        assert!(!name_matches("kwin_*", &proc(5, 1, "kwin")));
    }

    #[test]
    fn annotate_marks_snapshot() {
        let mut snap = Snapshot {
            procs: system(),
            ..Snapshot::default()
        };
        Protection::default().annotate(&mut snap, Some(200));
        assert_eq!(snap.procs[0].protected, Some(ProtectedReason::Init));
        assert_eq!(snap.procs[11].protected, None);
        assert_eq!(snap.procs[10].protected, Some(ProtectedReason::Jabzd));
    }

    fn run_preview(
        target: i32,
        action: Action,
        caller: Caller,
        force: bool,
        restart: &dyn RestartLookup,
    ) -> Result<Impact> {
        let procs = system();
        let tree = ProcTree::new(&procs);
        let policy = Protection::default();
        let c = policy.classifier(&tree, SafetyContext::default());
        let id = tree.get(target).map_or(ProcId::new(target, 0), |p| p.id);
        preview(
            &tree,
            &c,
            restart,
            ImpactQuery {
                target: id,
                action: &action,
                caller,
                force_protected: force,
            },
        )
    }

    const ALICE: Caller = Caller {
        uid: 1000,
        is_admin: false,
    };
    const ADMIN: Caller = Caller {
        uid: 0,
        is_admin: true,
    };

    fn pids(v: &[crate::protocol::ProcBrief]) -> Vec<i32> {
        v.iter().map(|p| p.id.pid).collect()
    }

    #[test]
    fn term_on_parent_reports_orphans() {
        let term = Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: None,
        };
        let i = run_preview(300, term, ALICE, false, &NoRestartLookup).unwrap();
        assert_eq!(pids(&i.targets), vec![300]);
        assert_eq!(pids(&i.orphans), vec![301, 302]);
        assert!(i.allowed);
        assert!(!i.reversible);
        assert_eq!(i.mem_freed, 300 * 1024);
        assert!(i.warnings.iter().any(|w| w.contains("cannot be undone")));
    }

    #[test]
    fn kill_tree_targets_whole_subtree() {
        let kt = Action::KillTree {
            signal: Signal::Kill,
        };
        let i = run_preview(300, kt, ALICE, false, &NoRestartLookup).unwrap();
        assert_eq!(pids(&i.targets), vec![300, 301, 302, 303]);
        assert!(i.orphans.is_empty());
        assert_eq!(i.mem_freed, (300 + 301 + 302 + 303) * 1024);
    }

    #[test]
    fn protected_targets_are_refused_unless_admin_forces() {
        let term = Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: None,
        };
        let i = run_preview(1, term.clone(), ADMIN, false, &NoRestartLookup).unwrap();
        assert!(!i.allowed);
        assert_eq!(i.protected[0].reason, ProtectedReason::Init);
        assert_eq!(
            i.refusal.as_ref().map(|e| e.code),
            Some(crate::protocol::ErrorCode::Protected)
        );
        let i = run_preview(1, term.clone(), ADMIN, true, &NoRestartLookup).unwrap();
        assert!(i.allowed);
        // A normal user cannot force.
        let mut alice_init = ALICE;
        alice_init.uid = 1000;
        let i = run_preview(1, term, alice_init, true, &NoRestartLookup).unwrap();
        assert!(!i.allowed);
    }

    #[test]
    fn other_users_processes_are_refused() {
        let i = run_preview(
            50,
            Action::Renice { nice: 5 },
            ALICE,
            false,
            &NoRestartLookup,
        )
        .unwrap();
        assert!(!i.allowed);
        assert_eq!(
            i.refusal.map(|e| e.code),
            Some(crate::protocol::ErrorCode::Forbidden)
        );
        assert!(i.reversible);
        assert_eq!(i.mem_freed, 0);
    }

    #[test]
    fn restart_hint_from_unit() {
        let kill = Action::Signal {
            signal: Signal::Kill,
            escalate_after_ms: None,
        };
        let term = Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: None,
        };
        let term_esc = Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: Some(1000),
        };
        let r = |a: Action, policy| {
            run_preview(300, a, ALICE, false, &FakeRestart(policy))
                .unwrap()
                .service_restart
        };
        assert_eq!(r(kill.clone(), "always").as_deref(), Some("app.service"));
        assert_eq!(
            r(kill.clone(), "on-failure").as_deref(),
            Some("app.service")
        );
        assert_eq!(r(term.clone(), "on-failure"), None);
        assert_eq!(r(term_esc, "on-failure").as_deref(), Some("app.service"));
        assert_eq!(r(term, "always").as_deref(), Some("app.service"));
        assert_eq!(r(kill.clone(), "no"), None);
        assert_eq!(r(Action::Renice { nice: 5 }, "always"), None);
    }

    #[test]
    fn stale_target_is_gone() {
        let procs = system();
        let tree = ProcTree::new(&procs);
        let policy = Protection::default();
        let c = policy.classifier(&tree, SafetyContext::default());
        let err = preview(
            &tree,
            &c,
            &NoRestartLookup,
            ImpactQuery {
                target: ProcId::new(300, 1),
                action: &Action::Thaw,
                caller: ALICE,
                force_protected: false,
            },
        )
        .unwrap_err();
        assert!(err.is_gone());
    }

    #[test]
    fn restart_rules() {
        assert!(would_restart("always", Signal::Term));
        assert!(would_restart("on-failure", Signal::Kill));
        assert!(!would_restart("on-failure", Signal::Term));
        assert!(would_restart("on-abort", Signal::Quit));
        assert!(!would_restart("no", Signal::Kill));
        assert!(!would_restart("on-success", Signal::Kill));
    }
}
