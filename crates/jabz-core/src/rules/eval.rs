//! The rule evaluator: a pure, deterministic state machine per
//! (rule, process).
//!
//! ```text
//!            cond                 held for `for`
//!   Idle ───────────► Pending ───────────────────► Firing ──┐ steps fire at
//!    ▲   ◄───────────  (since)                    (k, t0)  ◄┘ t0 + after_k
//!    │     !cond                                   │   ▲
//!    │                                       !cond │   │ cond
//!    │                                             ▼   │
//!    │  cooldown over          held !cond for     Clearing
//!    └──────────────── Cooldown ◄──────────────── (since)
//!                       (until)   `clear_for`: undo reversible steps
//!                          ▲
//!                          └── a terminating step fired (no undo)
//! ```
//!
//! The evaluator never acts. [`Evaluator::tick`] takes the processes seen at
//! one instant and returns [`Decision`]s; the daemon executes them and a
//! backtest records them. The same code therefore serves both.
//!
//! * Steps fire at the first tick at or after `t0 + after`, where `t0` is
//!   the tick at which the condition had held for `for`.
//! * While clearing, no further steps fire; if the condition comes back
//!   before `clear_for` passes, firing resumes where it left off.
//! * A process that is not in a complete feed has exited: its state is
//!   dropped (nothing to undo on a dead process).
//! * Protected processes never match a rule.

use super::model::{is_terminal, is_undoable, Rule};
use super::units::format_duration_ms;
use crate::protocol::{
    Action, BacktestFiring, Metric, ProcBrief, ProcInfo, RuleFiring, RulePhase, RuleTarget,
};
use crate::ProcId;
use std::collections::{BTreeMap, HashSet};

/// The per-process values a condition can test.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    /// CPU, 100 = one core.
    pub cpu_pct: f64,
    /// RSS bytes.
    pub rss: u64,
    /// RSS share of RAM, 0..100.
    pub rss_pct: f64,
    /// Read bytes/s (unknown if `None`).
    pub io_read_bps: Option<f64>,
    /// Write bytes/s.
    pub io_write_bps: Option<f64>,
    /// Threads.
    pub threads: u32,
    /// Open fds.
    pub fds: Option<u32>,
}

impl Metrics {
    /// The value of `m`, `None` when unknown.
    pub fn get(&self, m: Metric) -> Option<f64> {
        match m {
            Metric::CpuPct => Some(self.cpu_pct),
            Metric::Rss => Some(self.rss as f64),
            Metric::RssPct => Some(self.rss_pct),
            Metric::IoReadBps => self.io_read_bps,
            Metric::IoWriteBps => self.io_write_bps,
            Metric::Threads => Some(f64::from(self.threads)),
            Metric::Fds => self.fds.map(f64::from),
        }
    }
}

/// One process at one instant, as the evaluator sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    /// Identity, name, owner, RSS.
    pub brief: ProcBrief,
    /// Kernel command name.
    pub comm: String,
    /// Executable path (first command-line word), may be empty.
    pub exe: String,
    /// cgroup v2 path.
    pub cgroup: Option<String>,
    /// systemd unit.
    pub unit: Option<String>,
    /// Protected (never matched).
    pub protected: bool,
    /// Measured values.
    pub metrics: Metrics,
}

impl Observation {
    /// From a snapshot row; `mem_total` (bytes) gives `rss_pct`.
    pub fn from_proc(p: &ProcInfo, mem_total: u64) -> Self {
        Self {
            brief: p.brief(),
            comm: p.comm.clone(),
            exe: p.cmdline.split(' ').next().unwrap_or("").to_owned(),
            cgroup: p.cgroup.clone(),
            unit: p.unit.clone(),
            protected: p.protected.is_some() || p.is_kernel_thread,
            metrics: Metrics {
                cpu_pct: p.cpu_pct,
                rss: p.rss,
                rss_pct: if mem_total > 0 {
                    p.rss as f64 * 100.0 / mem_total as f64
                } else {
                    0.0
                },
                io_read_bps: p.io_read_bps,
                io_write_bps: p.io_write_bps,
                threads: p.num_threads,
                fds: p.fd_count,
            },
        }
    }
}

/// What the evaluator wants done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionKind {
    /// Run a step's action.
    Act(Action),
    /// Send a notification.
    Notify(String),
    /// Revert step `step` (whose action is given) because the rule cleared,
    /// was disabled or was changed.
    Undo(Action),
}

/// One decision for one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Rule name.
    pub rule: String,
    /// Tick time, ms since epoch.
    pub ts_ms: u64,
    /// The process.
    pub target: ProcBrief,
    /// Step index in the rule.
    pub step: u32,
    /// What to do.
    pub kind: DecisionKind,
    /// Why.
    pub reason: String,
    /// The rule is in dry-run mode.
    pub dry_run: bool,
}

impl Decision {
    /// The action that was (or would be) fired, `None` for notify.
    pub fn action(&self) -> Option<&Action> {
        match &self.kind {
            DecisionKind::Act(a) | DecisionKind::Undo(a) => Some(a),
            DecisionKind::Notify(_) => None,
        }
    }

    /// The `rule_firing` event body (without audit result).
    pub fn to_firing(&self) -> RuleFiring {
        RuleFiring {
            rule: self.rule.clone(),
            ts_ms: self.ts_ms,
            proc: self.target.clone(),
            action: self.action().cloned(),
            dry_run: self.dry_run,
            step: self.step,
            undo: matches!(self.kind, DecisionKind::Undo(_)),
            reason: self.reason.clone(),
            message: match &self.kind {
                DecisionKind::Notify(m) => Some(m.clone()),
                _ => None,
            },
            audit_id: None,
            error: None,
        }
    }

    /// The backtest row.
    pub fn to_backtest(&self) -> BacktestFiring {
        BacktestFiring {
            ts_ms: self.ts_ms,
            proc: self.target.clone(),
            action: self.action().cloned(),
            rule: self.rule.clone(),
            step: self.step,
            undo: matches!(self.kind, DecisionKind::Undo(_)),
            reason: self.reason.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Active {
    /// When the rule fired (t0).
    activated: u64,
    /// Next step to fire.
    next: usize,
    /// Undoable steps that fired, in order.
    undoable: Vec<usize>,
    /// Reason at activation.
    reason: String,
}

#[derive(Debug, Clone, PartialEq)]
enum Phase {
    Pending { since: u64 },
    Firing { a: Active },
    Clearing { since: u64, a: Active },
    Cooldown { since: u64, until: u64 },
}

#[derive(Debug, Clone, PartialEq)]
struct Track {
    phase: Phase,
    brief: ProcBrief,
    last_seen: u64,
}

/// Evaluates a set of rules over a stream of observations.
#[derive(Debug, Clone, Default)]
pub struct Evaluator {
    rules: Vec<Rule>,
    tracks: BTreeMap<(String, ProcId), Track>,
}

fn render_message(template: Option<&str>, rule: &str, b: &ProcBrief, reason: &str) -> String {
    let t = template.unwrap_or("{name} (PID {pid}, {user}): {reason}");
    t.replace("{rule}", rule)
        .replace("{name}", &b.name)
        .replace("{pid}", &b.id.pid.to_string())
        .replace("{user}", &b.user)
        .replace("{reason}", reason)
}

impl Evaluator {
    /// An evaluator for `rules` (all evaluated, whatever `enabled` says; the
    /// caller passes only the rules it wants run).
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            tracks: BTreeMap::new(),
        }
    }

    /// The rules being evaluated.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Replaces the rule set. State of unchanged rules is kept. Processes a
    /// removed or changed rule was acting on get their reversible steps
    /// undone (when the old rule had `undo_when_clear`).
    pub fn set_rules(&mut self, rules: Vec<Rule>, now: u64) -> Vec<Decision> {
        let mut out = Vec::new();
        let old = std::mem::take(&mut self.rules);
        let keep: HashSet<&str> = old
            .iter()
            .filter(|o| rules.iter().any(|n| n == *o))
            .map(Rule::name)
            .collect();
        let tracks = std::mem::take(&mut self.tracks);
        for ((name, id), t) in tracks {
            if keep.contains(name.as_str()) {
                self.tracks.insert((name, id), t);
                continue;
            }
            let Some(rule) = old.iter().find(|r| r.name() == name) else {
                continue;
            };
            if let Phase::Firing { a } | Phase::Clearing { a, .. } = &t.phase {
                if rule.spec.undo_when_clear {
                    undo_all(
                        rule,
                        &t.brief,
                        a,
                        now,
                        "rule was changed or disabled",
                        &mut out,
                    );
                }
            }
        }
        self.rules = rules;
        out
    }

    /// Feeds the processes observed at `now`. With `complete`, a tracked
    /// process missing from `obs` is treated as exited and forgotten.
    pub fn tick(&mut self, now: u64, obs: &[Observation], complete: bool) -> Vec<Decision> {
        let mut out = Vec::new();
        for rule in &self.rules {
            for o in obs {
                let key = (rule.spec.name.clone(), o.brief.id);
                let tracked = self.tracks.contains_key(&key);
                let in_scope = rule.matches(o);
                if !in_scope && !tracked {
                    continue;
                }
                let cond = if in_scope { rule.condition(o) } else { None };
                let prev = self.tracks.remove(&key);
                if let Some(t) = step(rule, prev, o, cond, now, &mut out) {
                    self.tracks.insert(key, t);
                }
            }
        }
        if complete {
            let alive: HashSet<ProcId> = obs.iter().map(|o| o.brief.id).collect();
            self.tracks.retain(|(_, id), _| alive.contains(id));
        }
        out
    }

    /// Forgets processes not seen since `now - max_age_ms` (for incomplete
    /// feeds such as stored history, where absence is not proof of exit).
    pub fn forget_stale(&mut self, now: u64, max_age_ms: u64) {
        let cutoff = now.saturating_sub(max_age_ms);
        self.tracks.retain(|_, t| t.last_seen >= cutoff);
    }

    /// Processes currently tracked by `rule`.
    pub fn targets(&self, rule: &str) -> Vec<RuleTarget> {
        self.tracks
            .iter()
            .filter(|((r, _), _)| r == rule)
            .map(|(_, t)| {
                let (phase, since_ms, steps_fired) = match &t.phase {
                    Phase::Pending { since } => (RulePhase::Pending, *since, 0),
                    Phase::Firing { a } => (RulePhase::Firing, a.activated, a.next),
                    Phase::Clearing { since, a } => (RulePhase::Clearing, *since, a.next),
                    Phase::Cooldown { since, .. } => (RulePhase::Cooldown, *since, 0),
                };
                RuleTarget {
                    proc: t.brief.clone(),
                    phase,
                    since_ms,
                    steps_fired: u32::try_from(steps_fired).unwrap_or(u32::MAX),
                }
            })
            .collect()
    }

    /// Number of processes pending, firing or clearing under `rule`.
    pub fn active_count(&self, rule: &str) -> usize {
        self.tracks
            .iter()
            .filter(|((r, _), t)| r == rule && !matches!(t.phase, Phase::Cooldown { .. }))
            .count()
    }
}

fn decision(
    rule: &Rule,
    b: &ProcBrief,
    now: u64,
    step: usize,
    kind: DecisionKind,
    reason: &str,
) -> Decision {
    Decision {
        rule: rule.spec.name.clone(),
        ts_ms: now,
        target: b.clone(),
        step: u32::try_from(step).unwrap_or(u32::MAX),
        kind,
        reason: reason.to_owned(),
        dry_run: rule.spec.dry_run,
    }
}

fn undo_all(rule: &Rule, b: &ProcBrief, a: &Active, now: u64, why: &str, out: &mut Vec<Decision>) {
    for &i in a.undoable.iter().rev() {
        if let Some(action) = &rule.spec.steps[i].action {
            out.push(decision(
                rule,
                b,
                now,
                i,
                DecisionKind::Undo(action.clone()),
                why,
            ));
        }
    }
}

/// Fires every step that is due. Returns false if a terminating step fired
/// (the activation is over).
fn fire_due(rule: &Rule, b: &ProcBrief, a: &mut Active, now: u64, out: &mut Vec<Decision>) -> bool {
    let elapsed = now.saturating_sub(a.activated);
    while let Some(s) = rule.spec.steps.get(a.next) {
        if s.after_ms > elapsed {
            break;
        }
        let i = a.next;
        a.next += 1;
        match &s.action {
            None => {
                let msg = render_message(s.message.as_deref(), &rule.spec.name, b, &a.reason);
                out.push(decision(
                    rule,
                    b,
                    now,
                    i,
                    DecisionKind::Notify(msg),
                    &a.reason,
                ));
            }
            Some(action) => {
                out.push(decision(
                    rule,
                    b,
                    now,
                    i,
                    DecisionKind::Act(action.clone()),
                    &a.reason,
                ));
                if is_undoable(action) {
                    a.undoable.push(i);
                }
                if is_terminal(action) {
                    return false;
                }
            }
        }
    }
    true
}

fn cooldown_or_idle(rule: &Rule, now: u64, b: &ProcBrief, seen: u64) -> Option<Track> {
    (rule.spec.cooldown_ms > 0).then(|| Track {
        phase: Phase::Cooldown {
            since: now,
            until: now.saturating_add(rule.spec.cooldown_ms),
        },
        brief: b.clone(),
        last_seen: seen,
    })
}

/// One transition of the state machine.
fn step(
    rule: &Rule,
    prev: Option<Track>,
    o: &Observation,
    cond: Option<String>,
    now: u64,
    out: &mut Vec<Decision>,
) -> Option<Track> {
    let b = &o.brief;
    let mut phase = prev.map(|t| t.phase);
    // A finished cooldown behaves like Idle in this same tick.
    if let Some(Phase::Cooldown { until, .. }) = &phase {
        if now >= *until {
            phase = None;
        }
    }
    let track = |phase: Phase| {
        Some(Track {
            phase,
            brief: b.clone(),
            last_seen: now,
        })
    };
    let w = &rule.spec.when;
    let activate = |since: u64, reason: String, out: &mut Vec<Decision>| {
        let reason = if w.for_ms > 0 {
            format!(
                "{reason} for {}",
                format_duration_ms(now.saturating_sub(since).max(w.for_ms))
            )
        } else {
            reason
        };
        let mut a = Active {
            activated: now,
            next: 0,
            undoable: Vec::new(),
            reason,
        };
        if fire_due(rule, b, &mut a, now, out) {
            track(Phase::Firing { a })
        } else {
            cooldown_or_idle(rule, now, b, now)
        }
    };
    match (phase, cond) {
        (None, None) => None,
        (None, Some(reason)) => {
            if w.for_ms == 0 {
                activate(now, reason, out)
            } else {
                track(Phase::Pending { since: now })
            }
        }
        (Some(Phase::Pending { .. }), None) => None,
        (Some(Phase::Pending { since }), Some(reason)) => {
            if now.saturating_sub(since) >= w.for_ms {
                activate(since, reason, out)
            } else {
                track(Phase::Pending { since })
            }
        }
        (Some(Phase::Firing { mut a }), Some(_))
        | (Some(Phase::Clearing { mut a, .. }), Some(_)) => {
            if fire_due(rule, b, &mut a, now, out) {
                track(Phase::Firing { a })
            } else {
                cooldown_or_idle(rule, now, b, now)
            }
        }
        (Some(Phase::Firing { a }), None) => {
            if w.clear_for_ms == 0 {
                clear(rule, b, &a, now, now, out)
            } else {
                track(Phase::Clearing { since: now, a })
            }
        }
        (Some(Phase::Clearing { since, a }), None) => {
            if now.saturating_sub(since) >= w.clear_for_ms {
                clear(rule, b, &a, since, now, out)
            } else {
                track(Phase::Clearing { since, a })
            }
        }
        (Some(Phase::Cooldown { since, until }), _) => track(Phase::Cooldown { since, until }),
    }
}

fn clear(
    rule: &Rule,
    b: &ProcBrief,
    a: &Active,
    since: u64,
    now: u64,
    out: &mut Vec<Decision>,
) -> Option<Track> {
    if rule.spec.undo_when_clear {
        let why = format!(
            "condition cleared {} ago",
            format_duration_ms(now.saturating_sub(since))
        );
        undo_all(rule, b, a, now, &why, out);
    }
    cooldown_or_idle(rule, now, b, now)
}
