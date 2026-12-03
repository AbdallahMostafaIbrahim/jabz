//! Rules: condition rules that act on processes, visibly, gradually and
//! reversibly.
//!
//! * [`model`]: the TOML format, validation with positioned errors
//!   ([`crate::protocol::RuleIssue`]), compiled matchers and canonical TOML.
//! * [`eval`]: the per-(rule, process) state machine. Pure and
//!   deterministic: feed observations and a time, get [`eval::Decision`]s.
//! * [`backtest`]: replays stored history through the same evaluator with
//!   every action suppressed.
//! * [`units`], [`glob`]: value and pattern helpers.
//!
//! The daemon (`jabzd`) loads rule files, runs the evaluator on each
//! snapshot and executes decisions through its normal audited action path.

pub mod backtest;
pub mod eval;
pub mod glob;
pub mod model;
pub mod units;

pub use backtest::{backtest, Coverage, HistoryRow};
pub use eval::{Decision, DecisionKind, Evaluator, Metrics, Observation};
pub use model::{parse_rules, summarize, to_toml, Parsed, Rule};

#[cfg(test)]
mod tests;
