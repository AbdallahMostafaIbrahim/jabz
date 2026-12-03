//! The rules-engine seam. [`crate::engine::Engine`] implements it.
//!
//! # Contract
//!
//! * The daemon owns one `Box<dyn RulesEngine>` (see
//!   [`crate::daemon::Daemon::new`] / [`crate::run::run_with_rules`]).
//! * **Feeding.** After every sweep the sampler hands the new snapshot to the
//!   *rules thread* through a `sync_channel(1)`; if the engine is still busy
//!   with the previous one, the newer snapshot is skipped (the sampler never
//!   waits). The rules thread calls [`RulesEngine::on_snapshot`]. The
//!   snapshot is already annotated with `ProcInfo::protected`.
//! * **Methods.** `rules.list/get/put/delete/enable/backtest` requests are
//!   routed to [`RulesEngine::handle`] on the client's thread. The returned
//!   value becomes the response `result`.
//! * **Acting.** An engine must never call `jabz_core::actions` directly. It
//!   acts through [`RuleControl::run`], which applies the same pipeline as a
//!   manual `action.run`: safety preview, authorization (as the daemon user,
//!   never `force_protected`), dry-run, execution, audit entry with
//!   `via = "rule:<name>"`, undo token and `audit` event. Reverting an action
//!   when a condition clears goes through [`RuleControl::undo`].
//! * **Events.** [`RuleControl::emit_firing`] / [`RuleControl::emit_alert`]
//!   push `rule_firing` / `alert` events to subscribers of the `events` topic.
//! * **Backtests** read stored history with [`RuleControl::history_rows`]
//!   (or the raw [`RuleControl::stored_samples`]).
//! * **Reload.** SIGHUP calls [`RulesEngine::reload`].
//!
//! Both entry points run with the engine's mutex held, so an engine needs no
//! internal locking, but it must not block for long in `on_snapshot` (a
//! `rules.*` request waits for the lock).

use crate::daemon::{CallerInfo, Daemon};
use crate::store::StoredSample;
use jabz_core::protocol::{Action, Mode, Via};
use jabz_core::protocol::{
    ActionResult, Alert, Call, ErrorCode, EventBody, RpcError, RuleFiring, Snapshot, UndoToken,
};
use jabz_core::rules::{Coverage, HistoryRow};
use jabz_core::ProcId;
use serde_json::Value;

/// A rules engine. See the module docs for the contract.
pub trait RulesEngine: Send {
    /// Called on the rules thread with each new snapshot.
    fn on_snapshot(&mut self, snap: &Snapshot, ctl: &RuleControl<'_>);

    /// Answers a `rules.*` call.
    fn handle(
        &mut self,
        call: &Call,
        caller: &CallerInfo,
        ctl: &RuleControl<'_>,
    ) -> Result<Value, RpcError>;

    /// Re-reads rule definitions (SIGHUP). The default does nothing.
    fn reload(&mut self, _ctl: &RuleControl<'_>) {}
}

/// The engine used until M4: ignores snapshots, answers `unimplemented`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoRules;

impl RulesEngine for NoRules {
    fn on_snapshot(&mut self, _: &Snapshot, _: &RuleControl<'_>) {}

    fn handle(
        &mut self,
        call: &Call,
        _: &CallerInfo,
        _: &RuleControl<'_>,
    ) -> Result<Value, RpcError> {
        Err(RpcError::new(
            ErrorCode::Unimplemented,
            format!(
                "{} is not implemented yet (rules engine arrives in M4)",
                call.method()
            ),
        ))
    }
}

/// What a rules engine may do to the daemon.
#[derive(Debug, Clone, Copy)]
pub struct RuleControl<'a> {
    daemon: &'a Daemon,
}

impl<'a> RuleControl<'a> {
    /// A control handle for `daemon`.
    pub fn new(daemon: &'a Daemon) -> Self {
        Self { daemon }
    }

    /// Runs `action` on `target` on behalf of rule `rule` (audited as
    /// `rule:<rule>`). Protected processes are always refused.
    pub fn run(
        &self,
        rule: &str,
        target: ProcId,
        action: &Action,
        dry_run: bool,
    ) -> Result<ActionResult, RpcError> {
        let who = self.daemon.rule_caller(rule);
        self.daemon.run_action(&who, target, action, false, dry_run)
    }

    /// Reverts an earlier rule action by its undo token.
    pub fn undo(&self, rule: &str, token: &UndoToken) -> Result<ActionResult, RpcError> {
        let who = self.daemon.rule_caller(rule);
        self.daemon.undo(&who, token)
    }

    /// Pushes a `rule_firing` event.
    pub fn emit_firing(&self, firing: RuleFiring) {
        let uid = firing.proc.uid;
        self.daemon
            .broadcast_event(EventBody::RuleFiring(firing), &[uid]);
    }

    /// Pushes an `alert` event.
    pub fn emit_alert(&self, alert: Alert) {
        let uids: Vec<u32> = alert.proc.iter().map(|p| p.uid).collect();
        self.daemon.broadcast_event(EventBody::Alert(alert), &uids);
    }

    /// Stored (SQLite) samples since `since_ms`, for backtests.
    pub fn stored_samples(&self, since_ms: u64) -> Result<Vec<StoredSample>, RpcError> {
        self.daemon.stored_samples(since_ms)
    }

    /// Stored history since `since_ms` as rule observations, oldest first,
    /// at most `limit` rows.
    pub fn history_rows(&self, since_ms: u64, limit: usize) -> Result<Vec<HistoryRow>, RpcError> {
        self.daemon.history_rows(since_ms, limit)
    }

    /// How the stored history is sampled (for backtest coverage notes).
    pub fn coverage(&self) -> Coverage {
        Coverage {
            period_ms: u64::try_from(self.daemon.cfg.store_interval.as_millis()).unwrap_or(10_000),
            top_n: self.daemon.cfg.store_top_n,
        }
    }

    /// True while undo token `id` can still be used.
    pub fn has_undo(&self, id: &str) -> bool {
        self.daemon.has_undo(id)
    }

    /// The daemon's mode.
    pub fn mode(&self) -> Mode {
        self.daemon.cfg.mode
    }

    /// The daemon's UID (rules act as this user).
    pub fn daemon_uid(&self) -> u32 {
        self.daemon.self_uid
    }

    /// The latest snapshot.
    pub fn snapshot(&self) -> std::sync::Arc<Snapshot> {
        self.daemon.snapshot()
    }

    /// The `via` an action of rule `name` is recorded with.
    pub fn via(name: &str) -> Via {
        Via::Rule(name.to_owned())
    }
}
