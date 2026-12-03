//! Shared daemon state and the action pipeline.
//!
//! Every action, whether it comes from a client (`action.run`, `action.undo`)
//! or from a rule, goes through [`Daemon::perform`]:
//!
//! 1. find the target in a snapshot (waiting for a fresh sweep if the process
//!    is newer than the current snapshot), else `gone`;
//! 2. compute the impact preview, which applies the protection rules and
//!    `actions::authorize` to every process the action reaches;
//! 3. refuse, dry-run, or execute (`actions::execute`, pidfd based);
//! 4. record an audit entry for *every* outcome and push it to subscribers;
//! 5. keep the bookkeeping: undo tokens (server-side, by ID, with expiry),
//!    the auto-thaw timer of a freeze.

use crate::config::Config;
use crate::now_ms;
use crate::outbox::Outbox;
use crate::rules::{RuleControl, RulesEngine};
use crate::store::{Store, StoredSample};
use crate::timers::{Job, Timers};
use jabz_core::actions::{self, Caller};
use jabz_core::history::History;
use jabz_core::proc::ProcFs;
use jabz_core::protocol::{
    Action, ActionOutcome, ActionResult, Actor, AuditEntry, AuditQueryParams, AuditResult, Call,
    ErrorCode, Event, EventBody, HistoryParams, Impact, Mode, PreviewParams, ProcBrief,
    ProcessDetail, RpcError, Sample, Snapshot, UndoAction, UndoToken, Via,
};
use jabz_core::safety::{
    self, ImpactQuery, NoRestartLookup, Protection, RestartLookup, SafetyContext, SystemctlRestart,
};
use jabz_core::tree::ProcTree;
use jabz_core::users::UserCache;
use jabz_core::ProcId;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Sender, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

/// How long a request waits for a fresh sweep when its target is newer
/// than the current snapshot.
const FRESH_SNAPSHOT_WAIT: Duration = Duration::from_secs(3);

/// The authenticated peer of a connection, or a rule acting as the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerInfo {
    /// UID and admin flag used for authorization.
    pub caller: Caller,
    /// Peer PID (0 for rules).
    pub pid: i32,
    /// User name.
    pub name: String,
    /// Front end, from `hello` (`cli`, `gui`, ...) or `rule:<name>`.
    pub via: Via,
    /// The caller's session ID, whose leader is protected for this caller.
    pub session: Option<i32>,
}

impl CallerInfo {
    /// The audit actor.
    pub fn actor(&self) -> Actor {
        Actor {
            uid: self.caller.uid,
            name: self.name.clone(),
            via: self.via.clone(),
        }
    }
}

/// Maps a `hello` client string (`"jabz-cli/0.1.0"`) to a [`Via`]. A client
/// cannot claim to be a rule.
pub fn via_from_client(client: &str) -> Via {
    let base = client.split('/').next().unwrap_or("").trim();
    match base {
        "jabz-cli" | "jabz" | "cli" => Via::Cli,
        "jabz-gui" | "gui" => Via::Gui,
        "" => Via::Other("unknown".into()),
        other if other.starts_with("rule:") => Via::Other(format!("client:{other}")),
        other => Via::Other(other.to_owned()),
    }
}

#[derive(Debug, Clone)]
struct StoredUndo {
    token: UndoToken,
    owner_uid: u32,
    force_protected: bool,
}

/// A subscribed connection.
#[derive(Debug)]
pub struct Subscriber {
    /// Its queue.
    pub outbox: Arc<Outbox>,
    /// Wants snapshots.
    pub snapshots: bool,
    /// Wants audit / rule / alert events.
    pub events: bool,
    /// Minimum time between snapshots.
    pub interval_ms: u64,
    /// Authorization of the subscriber (for event visibility).
    pub caller: Caller,
    last_sent_ms: u64,
}

impl Subscriber {
    /// A subscriber that has not received anything yet.
    pub fn new(
        outbox: Arc<Outbox>,
        snapshots: bool,
        events: bool,
        interval_ms: u64,
        caller: Caller,
    ) -> Self {
        Self {
            outbox,
            snapshots,
            events,
            interval_ms,
            caller,
            last_sent_ms: 0,
        }
    }
}

/// Parameters of [`Daemon::perform`].
#[derive(Debug, Clone, Copy)]
pub struct Perform<'a> {
    /// Who.
    pub who: &'a CallerInfo,
    /// Target.
    pub target: ProcId,
    /// Action.
    pub action: &'a Action,
    /// Admin override of protection.
    pub force_protected: bool,
    /// Validate and audit only.
    pub dry_run: bool,
    /// Set when this is an undo of that audit entry.
    pub undo_of: Option<u64>,
}

/// Process-wide state shared by all threads.
pub struct Daemon {
    /// Configuration.
    pub cfg: Config,
    /// `/proc`.
    pub fs: ProcFs,
    /// This daemon's PID (protected, as are its ancestors).
    pub self_pid: i32,
    /// This daemon's UID.
    pub self_uid: u32,
    /// GID of `jabz-admin`, if the group exists (system mode only).
    pub admin_gid: Option<u32>,
    snapshot: RwLock<Arc<Snapshot>>,
    snap_seq: Mutex<u64>,
    snap_cv: Condvar,
    wake: Mutex<Option<Sender<()>>>,
    history: RwLock<History>,
    store: Mutex<Store>,
    undo: Mutex<HashMap<String, StoredUndo>>,
    frozen: Mutex<HashMap<ProcId, u64>>,
    /// Auto-thaw deadlines.
    pub timers: Timers,
    subscribers: Mutex<Vec<Subscriber>>,
    users: Mutex<UserCache>,
    protection: Protection,
    restart: Box<dyn RestartLookup + Send + Sync>,
    rules: Mutex<Box<dyn RulesEngine>>,
    rules_tx: Mutex<Option<SyncSender<Arc<Snapshot>>>>,
    shutdown: AtomicBool,
    /// Connected clients.
    pub clients: AtomicUsize,
    /// Connected clients per UID (system mode cap, see `Config`).
    pub clients_by_uid: Mutex<HashMap<u32, usize>>,
    token_seq: AtomicU64,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("mode", &self.cfg.mode)
            .field("socket", &self.cfg.socket)
            .field("self_pid", &self.self_pid)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn internal(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(ErrorCode::Internal, e.to_string())
}

/// The brief recorded when the target is not in any snapshot.
fn unknown_brief(id: ProcId) -> ProcBrief {
    ProcBrief {
        id,
        name: "?".into(),
        uid: u32::MAX,
        user: "?".into(),
        rss: 0,
    }
}

fn random_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    // Fallback: unique within this daemon, which is all an ID needs.
    format!("{:016x}{:016x}", now_ms(), std::process::id())
}

impl Daemon {
    /// Builds the shared state. `initial` is the first snapshot.
    pub fn new(cfg: Config, store: Store, rules: Box<dyn RulesEngine>, initial: Snapshot) -> Self {
        // SAFETY: getuid has no preconditions.
        let self_uid = unsafe { libc::getuid() };
        let admin_gid = match cfg.mode {
            Mode::System => crate::auth::lookup_group(crate::config::ADMIN_GROUP),
            Mode::User => None,
        };
        let restart: Box<dyn RestartLookup + Send + Sync> = if cfg.systemd_lookup {
            Box::new(SystemctlRestart::default())
        } else {
            Box::new(NoRestartLookup)
        };
        let mut history = History::default();
        history.record(&initial);
        Self {
            protection: Protection::new(cfg.protected.clone()),
            cfg,
            fs: ProcFs::default(),
            self_pid: std::process::id() as i32,
            self_uid,
            admin_gid,
            snapshot: RwLock::new(Arc::new(initial)),
            snap_seq: Mutex::new(0),
            snap_cv: Condvar::new(),
            wake: Mutex::new(None),
            history: RwLock::new(history),
            store: Mutex::new(store),
            undo: Mutex::new(HashMap::new()),
            frozen: Mutex::new(HashMap::new()),
            timers: Timers::default(),
            subscribers: Mutex::new(Vec::new()),
            users: Mutex::new(UserCache::default()),
            restart,
            rules: Mutex::new(rules),
            rules_tx: Mutex::new(None),
            shutdown: AtomicBool::new(false),
            clients: AtomicUsize::new(0),
            clients_by_uid: Mutex::new(HashMap::new()),
            token_seq: AtomicU64::new(0),
        }
    }

    /// Lets requests wake the sampler for an immediate sweep.
    pub fn set_wake(&self, tx: Sender<()>) {
        *lock(&self.wake) = Some(tx);
    }

    /// Connects the rules thread.
    pub fn set_rules_channel(&self, tx: SyncSender<Arc<Snapshot>>) {
        *lock(&self.rules_tx) = Some(tx);
    }

    /// Asks every loop to stop.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.timers.stop();
        *lock(&self.wake) = None;
        *lock(&self.rules_tx) = None;
        for s in lock(&self.subscribers).drain(..) {
            s.outbox.close();
        }
    }

    /// True after [`Daemon::request_shutdown`].
    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// User name of `uid`.
    pub fn user_name(&self, uid: u32) -> String {
        lock(&self.users).name(uid)
    }

    /// Identity used for actions of rule `rule`: the daemon's own user, an
    /// admin only in system mode.
    pub fn rule_caller(&self, rule: &str) -> CallerInfo {
        CallerInfo {
            caller: Caller {
                uid: self.self_uid,
                is_admin: self.cfg.mode == Mode::System && self.self_uid == 0,
            },
            pid: 0,
            name: self.user_name(self.self_uid),
            via: Via::Rule(rule.to_owned()),
            session: None,
        }
    }

    // ------------------------------------------------------------------
    // Snapshots
    // ------------------------------------------------------------------

    /// The latest snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Called by the sampler after each sweep: records history, publishes the
    /// snapshot, notifies waiters, subscribers and the rules thread.
    pub fn publish(&self, snap: Snapshot) -> Arc<Snapshot> {
        let snap = Arc::new(snap);
        self.history
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .record(&snap);
        *self.snapshot.write().unwrap_or_else(|e| e.into_inner()) = snap.clone();
        *lock(&self.snap_seq) += 1;
        self.snap_cv.notify_all();
        self.broadcast_snapshot(&snap);
        if let Some(tx) = lock(&self.rules_tx).as_ref() {
            match tx.try_send(snap.clone()) {
                Ok(()) | Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => {}
            }
        }
        snap
    }

    /// A snapshot containing `target`. If the process is alive but newer than
    /// the latest sweep, wakes the sampler and waits for the next one.
    pub fn snapshot_containing(&self, target: ProcId) -> Result<Arc<Snapshot>, RpcError> {
        let gone = || RpcError::new(ErrorCode::Gone, format!("process {target} is gone"));
        let snap = self.snapshot();
        if snap.procs.iter().any(|p| p.id == target) {
            return Ok(snap);
        }
        if !target.is_current(&self.fs) {
            return Err(gone());
        }
        let deadline = Instant::now() + FRESH_SNAPSHOT_WAIT;
        let mut seq = lock(&self.snap_seq);
        let start_seq = *seq;
        if let Some(tx) = lock(&self.wake).as_ref() {
            let _ = tx.send(());
        }
        while *seq == start_seq {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            seq = self
                .snap_cv
                .wait_timeout(seq, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(seq);
        let snap = self.snapshot();
        if snap.procs.iter().any(|p| p.id == target) {
            Ok(snap)
        } else {
            Err(gone())
        }
    }

    // ------------------------------------------------------------------
    // Subscribers
    // ------------------------------------------------------------------

    /// Registers a subscriber.
    pub fn subscribe(&self, sub: Subscriber) {
        lock(&self.subscribers).push(sub);
    }

    /// Number of live subscribers.
    pub fn subscriber_count(&self) -> usize {
        let mut subs = lock(&self.subscribers);
        subs.retain(|s| !s.outbox.is_closed());
        subs.len()
    }

    fn broadcast_snapshot(&self, snap: &Snapshot) {
        let mut subs = lock(&self.subscribers);
        subs.retain(|s| !s.outbox.is_closed());
        if !subs.iter().any(|s| s.snapshots) {
            return;
        }
        // Serialized once for everyone; same shape as `Event` with a snapshot body.
        let data = match serde_json::to_string(snap) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(error = %e, "cannot serialize snapshot");
                return;
            }
        };
        let line: Arc<str> = Arc::from(format!(
            r#"{{"v":{},"event":"snapshot","data":{data}}}"#,
            jabz_core::protocol::PROTOCOL_VERSION
        ));
        let slack = u64::try_from(self.cfg.sample_interval.as_millis() / 2).unwrap_or(0);
        let now = snap.ts_ms;
        for s in subs.iter_mut().filter(|s| s.snapshots) {
            if now + slack >= s.last_sent_ms.saturating_add(s.interval_ms) {
                s.outbox.push_snapshot(line.clone());
                s.last_sent_ms = now;
            }
        }
    }

    /// Pushes an event to `events` subscribers that may see it: admins and
    /// the UIDs in `uids`.
    pub fn broadcast_event(&self, body: EventBody, uids: &[u32]) {
        let line: Arc<str> = match serde_json::to_string(&Event::new(body)) {
            Ok(s) => Arc::from(s),
            Err(e) => {
                tracing::error!(error = %e, "cannot serialize event");
                return;
            }
        };
        let mut subs = lock(&self.subscribers);
        for s in subs.iter().filter(|s| s.events) {
            if (s.caller.is_admin || uids.contains(&s.caller.uid))
                && !s.outbox.push_event(line.clone())
            {
                tracing::warn!("subscriber fell too far behind on events; disconnecting it");
            }
        }
        subs.retain(|s| !s.outbox.is_closed());
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    fn audit(&self, mut entry: AuditEntry) -> u64 {
        let id = match lock(&self.store).insert_audit(&entry) {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "cannot write audit entry");
                0
            }
        };
        entry.id = id;
        let (status, detail) = match &entry.result {
            AuditResult::Ok { outcome } => ("ok", format!("{outcome:?}")),
            AuditResult::Refused { error } => ("refused", error.to_string()),
            AuditResult::Failed { error } => ("failed", error.to_string()),
        };
        tracing::info!(
            audit_id = id,
            actor = %entry.actor.name,
            via = %entry.actor.via,
            action = entry.action.kind(),
            target = %entry.target.id,
            dry_run = entry.dry_run,
            status,
            "{detail}"
        );
        let uids = [entry.actor.uid, entry.target.uid];
        self.broadcast_event(EventBody::Audit(entry), &uids);
        id
    }

    fn audit_entry(&self, p: &Perform<'_>, target: ProcBrief, result: AuditResult) -> u64 {
        self.audit(AuditEntry {
            id: 0,
            ts_ms: now_ms(),
            actor: p.who.actor(),
            action: p.action.clone(),
            target,
            result,
            dry_run: p.dry_run,
            undo_of: p.undo_of,
        })
    }

    /// `audit.query`: non-admins see entries about themselves only.
    pub fn audit_query(
        &self,
        who: &CallerInfo,
        q: &AuditQueryParams,
    ) -> Result<Vec<AuditEntry>, RpcError> {
        let visible_to = (!who.caller.is_admin).then_some(who.caller.uid);
        lock(&self.store)
            .query_audit(q, visible_to)
            .map_err(internal)
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    fn safety_ctx(&self, who: &CallerInfo) -> SafetyContext {
        SafetyContext {
            daemon_pid: Some(self.self_pid),
            caller_session: who.session,
        }
    }

    /// `action.preview`.
    pub fn preview(&self, who: &CallerInfo, p: &PreviewParams) -> Result<Impact, RpcError> {
        let snap = self.snapshot_containing(p.target)?;
        let tree = ProcTree::new(&snap.procs);
        let classifier = self.protection.classifier(&tree, self.safety_ctx(who));
        safety::preview(
            &tree,
            &classifier,
            self.restart.as_ref(),
            ImpactQuery {
                target: p.target,
                action: &p.action,
                caller: who.caller,
                force_protected: p.force_protected,
            },
        )
        .map_err(RpcError::from)
    }

    /// `action.run` for a client or rule.
    pub fn run_action(
        &self,
        who: &CallerInfo,
        target: ProcId,
        action: &Action,
        force_protected: bool,
        dry_run: bool,
    ) -> Result<ActionResult, RpcError> {
        self.perform(Perform {
            who,
            target,
            action,
            force_protected,
            dry_run,
            undo_of: None,
        })
    }

    /// The action pipeline (see the module docs).
    pub fn perform(&self, p: Perform<'_>) -> Result<ActionResult, RpcError> {
        let snap = match self.snapshot_containing(p.target) {
            Ok(s) => s,
            Err(e) => {
                self.audit_entry(
                    &p,
                    unknown_brief(p.target),
                    AuditResult::Failed { error: e.clone() },
                );
                return Err(e);
            }
        };
        let (brief, impact) = {
            let tree = ProcTree::new(&snap.procs);
            let brief = tree
                .get_id(p.target)
                .map_or_else(|| unknown_brief(p.target), |i| i.brief());
            let classifier = self.protection.classifier(&tree, self.safety_ctx(p.who));
            let impact = safety::preview(
                &tree,
                &classifier,
                self.restart.as_ref(),
                ImpactQuery {
                    target: p.target,
                    action: p.action,
                    caller: p.who.caller,
                    force_protected: p.force_protected,
                },
            );
            (brief, impact)
        };
        drop(snap);
        let impact = match impact {
            Ok(i) => i,
            Err(e) => {
                let e = RpcError::from(e);
                self.audit_entry(&p, brief, AuditResult::Failed { error: e.clone() });
                return Err(e);
            }
        };
        if let Some(refusal) = impact.refusal {
            self.audit_entry(
                &p,
                brief,
                AuditResult::Refused {
                    error: refusal.clone(),
                },
            );
            return Err(refusal);
        }
        // The snapshot's owner can be stale; check the live one.
        if let Some(denied) = impact
            .targets
            .iter()
            .find_map(|t| actions::recheck_owner(&self.fs, &p.who.caller, t.id).err())
        {
            let e = RpcError::from(denied);
            self.audit_entry(&p, brief, AuditResult::Refused { error: e.clone() });
            return Err(e);
        }
        if p.dry_run {
            let id = self.audit_entry(
                &p,
                brief,
                AuditResult::Ok {
                    outcome: ActionOutcome::DryRun,
                },
            );
            return Ok(ActionResult {
                audit_id: id,
                outcome: ActionOutcome::DryRun,
                undo: None,
            });
        }

        let executed = match actions::execute(&self.fs, p.target, p.action) {
            Ok(x) => x,
            Err(e) => {
                let e = RpcError::from(&e);
                self.audit_entry(&p, brief, AuditResult::Failed { error: e.clone() });
                return Err(e);
            }
        };
        let audit_id = self.audit_entry(
            &p,
            brief,
            AuditResult::Ok {
                outcome: executed.outcome.clone(),
            },
        );

        match (p.action, &executed.outcome) {
            (Action::Freeze { .. }, ActionOutcome::Frozen { thaw_at_ms }) => {
                lock(&self.frozen).insert(p.target, audit_id);
                let delay = Duration::from_millis(thaw_at_ms.saturating_sub(now_ms()));
                self.timers.schedule(
                    Instant::now() + delay,
                    Job::Thaw {
                        target: p.target,
                        freeze_audit: audit_id,
                    },
                );
            }
            (Action::Thaw, _) => {
                lock(&self.frozen).remove(&p.target);
            }
            _ => {}
        }

        let undo = match (&executed.undo, p.undo_of) {
            (Some(restore), None) => Some(self.issue_undo(p, audit_id, restore.clone())),
            _ => None,
        };
        Ok(ActionResult {
            audit_id,
            outcome: executed.outcome,
            undo,
        })
    }

    fn issue_undo(&self, p: Perform<'_>, audit_id: u64, restore: UndoAction) -> UndoToken {
        let seq = self.token_seq.fetch_add(1, Ordering::Relaxed);
        let ttl = u64::try_from(self.cfg.undo_ttl.as_millis()).unwrap_or(u64::MAX);
        let token = UndoToken {
            id: format!("{}-{seq}", random_id()),
            target: p.target,
            restore,
            audit_id,
            expires_at_ms: Some(now_ms().saturating_add(ttl)),
        };
        let mut map = lock(&self.undo);
        let now = now_ms();
        map.retain(|_, u| u.token.expires_at_ms.map_or(true, |t| t > now));
        map.insert(
            token.id.clone(),
            StoredUndo {
                token: token.clone(),
                owner_uid: p.who.caller.uid,
                force_protected: p.force_protected,
            },
        );
        token
    }

    /// `action.undo`. Only the server's copy of the token is used; the
    /// client's copy only supplies the ID. The caller must be the original
    /// actor or an admin.
    pub fn undo(&self, who: &CallerInfo, token: &UndoToken) -> Result<ActionResult, RpcError> {
        let now = now_ms();
        let stored = {
            let mut map = lock(&self.undo);
            map.retain(|_, u| u.token.expires_at_ms.map_or(true, |t| t > now));
            map.get(&token.id).cloned()
        };
        let refuse = |error: RpcError, target: ProcId, action: &Action, undo_of: u64| {
            let p = Perform {
                who,
                target,
                action,
                force_protected: false,
                dry_run: false,
                undo_of: Some(undo_of),
            };
            let brief = self
                .snapshot()
                .procs
                .iter()
                .find(|i| i.id == target)
                .map_or_else(|| unknown_brief(target), |i| i.brief());
            self.audit_entry(
                &p,
                brief,
                AuditResult::Refused {
                    error: error.clone(),
                },
            );
            Err(error)
        };
        let Some(stored) = stored else {
            return refuse(
                RpcError::new(
                    ErrorCode::NotFound,
                    format!("undo token {} is unknown, used or expired", token.id),
                ),
                token.target,
                &token.restore.to_action(),
                token.audit_id,
            );
        };
        let action = stored.token.restore.to_action();
        if !(who.caller.is_admin || who.caller.uid == stored.owner_uid) {
            return refuse(
                RpcError::new(
                    ErrorCode::Forbidden,
                    "only the user who performed an action (or an admin) can undo it",
                ),
                stored.token.target,
                &action,
                stored.token.audit_id,
            );
        }
        let result = self.perform(Perform {
            who,
            target: stored.token.target,
            action: &action,
            force_protected: stored.force_protected,
            dry_run: false,
            undo_of: Some(stored.token.audit_id),
        });
        // Consumed on success, and when the process is gone (nothing left to
        // undo). Other failures keep the token so the user can retry.
        if result.is_ok() || matches!(&result, Err(e) if e.code == ErrorCode::Gone) {
            lock(&self.undo).remove(&stored.token.id);
        }
        result
    }

    /// `action.undo_list`: unexpired tokens of the caller (all for admins),
    /// newest first.
    pub fn undo_list(&self, who: &CallerInfo) -> Vec<UndoToken> {
        let now = now_ms();
        let mut map = lock(&self.undo);
        map.retain(|_, u| u.token.expires_at_ms.map_or(true, |t| t > now));
        let mut v: Vec<UndoToken> = map
            .values()
            .filter(|u| who.caller.is_admin || u.owner_uid == who.caller.uid)
            .map(|u| u.token.clone())
            .collect();
        v.sort_by_key(|t| std::cmp::Reverse(t.audit_id));
        v
    }

    /// Timer job: thaw a frozen process unless it was thawed or refrozen.
    pub fn run_job(&self, job: Job) {
        match job {
            Job::Thaw {
                target,
                freeze_audit,
            } => {
                let current = lock(&self.frozen).get(&target).copied();
                if current != Some(freeze_audit) {
                    return;
                }
                let who = CallerInfo {
                    caller: Caller {
                        uid: self.self_uid,
                        is_admin: true,
                    },
                    pid: 0,
                    name: self.user_name(self.self_uid),
                    via: Via::Other("auto-thaw".into()),
                    session: None,
                };
                // The freeze was authorized; protection was checked then.
                let result = self.perform(Perform {
                    who: &who,
                    target,
                    action: &Action::Thaw,
                    force_protected: true,
                    dry_run: false,
                    undo_of: Some(freeze_audit),
                });
                if let Err(e) = result {
                    tracing::debug!(%target, error = %e, "auto-thaw did not apply");
                }
                lock(&self.frozen).remove(&target);
                lock(&self.undo).retain(|_, u| {
                    !(u.token.target == target && u.token.restore == UndoAction::Thaw)
                });
            }
        }
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    /// `process.detail`.
    pub fn detail(&self, target: ProcId) -> Result<ProcessDetail, RpcError> {
        let snap = self.snapshot_containing(target)?;
        let tree = ProcTree::new(&snap.procs);
        let info = tree
            .get_id(target)
            .ok_or_else(|| RpcError::new(ErrorCode::Gone, format!("process {target} is gone")))?
            .clone();
        let children = tree.children(target.pid).iter().map(|c| c.id).collect();
        let cmdline = self.fs.cmdline(target.pid).unwrap_or_default();
        let environ_count = self.fs.environ_count(target.pid).ok();
        let fds = self.fs.fd_count(target.pid).ok();
        if !target.is_current(&self.fs) {
            return Err(RpcError::new(
                ErrorCode::Gone,
                format!("process {target} is gone"),
            ));
        }
        let history = self
            .history
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .samples(target);
        Ok(ProcessDetail {
            cgroup: info.cgroup.clone(),
            unit: info.unit.clone(),
            info,
            cmdline,
            environ_count,
            fds,
            children,
            history,
        })
    }

    /// `process.history`: memory ring, extended with SQLite samples for the
    /// part of the range the ring does not cover (and for exited processes).
    pub fn process_history(&self, p: &HistoryParams) -> Result<Vec<Sample>, RpcError> {
        let since = now_ms().saturating_sub(p.range_s.saturating_mul(1000));
        let mem = self
            .history
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .since(p.target, since);
        let until = mem.first().map_or(u64::MAX, |s| s.ts_ms);
        let store = lock(&self.store);
        let mut out = store.samples(p.target, since, until).map_err(internal)?;
        if out.is_empty() && mem.is_empty() && store.proc(p.target).map_err(internal)?.is_none() {
            return Err(RpcError::new(
                ErrorCode::Gone,
                format!("no history for process {}", p.target),
            ));
        }
        drop(store);
        out.extend(mem);
        Ok(out)
    }

    /// Stored history since `since_ms` as rule observations (backtests).
    pub fn history_rows(
        &self,
        since_ms: u64,
        limit: usize,
    ) -> Result<Vec<jabz_core::rules::HistoryRow>, RpcError> {
        let mem_total = self.snapshot().mem_total;
        lock(&self.store)
            .history_rows(since_ms, mem_total, limit)
            .map_err(internal)
    }

    /// True if undo token `id` is still held (not used, expired or dropped
    /// by an auto-thaw).
    pub fn has_undo(&self, id: &str) -> bool {
        let now = now_ms();
        lock(&self.undo)
            .get(id)
            .is_some_and(|u| u.token.expires_at_ms.map_or(true, |t| t > now))
    }

    /// Stored samples since `since_ms`.
    pub fn stored_samples(&self, since_ms: u64) -> Result<Vec<StoredSample>, RpcError> {
        lock(&self.store).all_samples(since_ms).map_err(internal)
    }

    /// Sampler hook: writes the storage selection and prunes old rows.
    pub fn store_tick(&self, snap: &Snapshot) {
        let selected = crate::store::select_for_storage(snap, self.cfg.store_top_n);
        let mut store = lock(&self.store);
        if let Err(e) = store.write_samples(snap, &selected) {
            tracing::warn!(error = %e, "cannot write history");
        }
        let keep = u64::try_from(self.cfg.store_retention.as_millis()).unwrap_or(u64::MAX);
        let keep_audit = u64::try_from(self.cfg.audit_retention.as_millis()).unwrap_or(u64::MAX);
        if let Err(e) = store.prune(
            snap.ts_ms.saturating_sub(keep),
            snap.ts_ms.saturating_sub(keep_audit),
        ) {
            tracing::warn!(error = %e, "cannot prune history");
        }
    }

    // ------------------------------------------------------------------
    // Rules
    // ------------------------------------------------------------------

    /// Rules thread hook.
    pub fn rules_on_snapshot(&self, snap: &Snapshot) {
        let ctl = RuleControl::new(self);
        lock(&self.rules).on_snapshot(snap, &ctl);
    }

    /// SIGHUP: reload rule files.
    pub fn rules_reload(&self) {
        let ctl = RuleControl::new(self);
        lock(&self.rules).reload(&ctl);
    }

    /// `rules.*` methods.
    pub fn rules_call(&self, call: &Call, who: &CallerInfo) -> Result<Value, RpcError> {
        let ctl = RuleControl::new(self);
        lock(&self.rules).handle(call, who, &ctl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_mapping() {
        assert_eq!(via_from_client("jabz-cli/0.1.0"), Via::Cli);
        assert_eq!(via_from_client("jabz-gui/1"), Via::Gui);
        assert_eq!(via_from_client("gui"), Via::Gui);
        assert_eq!(
            via_from_client("my-script/2"),
            Via::Other("my-script".into())
        );
        assert_eq!(via_from_client(""), Via::Other("unknown".into()));
        let spoof = via_from_client("rule:evil");
        assert_eq!(spoof, Via::Other("client:rule:evil".into()));
        assert!(!matches!(
            Via::from(spoof.to_string().as_str()),
            Via::Rule(_)
        ));
    }
}
