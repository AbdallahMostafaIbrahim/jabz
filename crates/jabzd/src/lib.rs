//! `jabzd`: the Jabz daemon.
//!
//! The daemon owns everything that needs privilege or continuity: it samples
//! `/proc` once per interval, keeps the in-memory history and the SQLite
//! store, authorizes and executes actions, runs timers (auto-thaw), and serves
//! the newline-delimited JSON protocol (`jabz_core::protocol`) on a Unix
//! socket. Clients (`jabz`, the GUI) are unprivileged and stateless.
//!
//! # Threads
//!
//! ```text
//!             ┌──────────── sampler (every --interval) ────────────┐
//!             │ Sampler::sample → annotate protection → History    │
//!             │ → publish Arc<Snapshot> → push to subscribers      │
//!             │ → every 10 s: SQLite samples (top 64 CPU ∪ RSS)    │
//!             │ → hand the snapshot to the rules thread            │
//!             └──────────────────────┬─────────────────────────────┘
//!                                    │ sync_channel(1), latest wins
//!   rules thread  ◄──────────────────┘   RulesEngine::on_snapshot
//!   timer thread     min-heap of deadlines: auto-thaw after freeze
//!   signal thread    sigwait(SIGTERM|SIGINT) → shutdown, SIGHUP → reload rules
//!   accept loop      (main thread) one thread per client, capped
//!   client thread    read line → Call → handler → response
//!   pusher thread    one per subscribed client: drains its Outbox
//! ```
//!
//! Shared state lives in [`daemon::Daemon`] behind `RwLock`/`Mutex`es. The
//! sampler never blocks on a client: each subscriber has an [`outbox::Outbox`]
//! that keeps only the latest snapshot (older ones are dropped) and queues
//! audit events (never dropped; a client that lets thousands pile up is
//! disconnected).
//!
//! # The rules seam (M4)
//!
//! [`rules::RulesEngine`] is the slot the M4 rules engine plugs into. It is
//! fed every snapshot on its own thread and answers the `rules.*` methods.
//! It acts through [`rules::RuleControl`], which runs actions through the same
//! authorization, safety, audit and undo path as manual actions, tagged
//! `via = "rule:<name>"`. [`engine::Engine`] is the real engine (rule
//! files, evaluator, undo-when-clear, backtests); [`rules::NoRules`] answers
//! `unimplemented` (`jabzd --no-rules`). See the [`rules`] module docs.
//!
//! Modules:
//! * [`config`]: modes, paths and limits.
//! * [`auth`]: `SO_PEERCRED` and `jabz-admin` membership.
//! * [`daemon`]: shared state and the action pipeline.
//! * [`server`]: socket, framing and method dispatch.
//! * [`store`]: SQLite audit log and history.
//! * [`timers`]: the deadline heap.
//! * [`outbox`]: per-subscriber queues.
//! * [`rules`]: the rules-engine seam.
//! * [`engine`]: the rules engine (M4).

pub mod auth;
pub mod config;
pub mod daemon;
pub mod engine;
pub mod outbox;
pub mod rules;
pub mod run;
pub mod server;
pub mod store;
pub mod timers;

pub use config::Config;
pub use run::run;

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
