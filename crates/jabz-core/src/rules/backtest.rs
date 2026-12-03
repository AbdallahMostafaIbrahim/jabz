//! Backtest: replays stored history through the same [`Evaluator`] the
//! daemon runs live, with every action suppressed, and collects what would
//! have fired.

use super::eval::{Evaluator, Observation};
use super::model::Rule;
use super::units::format_duration_ms;
use crate::protocol::BacktestResult;
use crate::ProcId;
use std::collections::HashSet;

/// One stored observation.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryRow {
    /// Sample time, ms since epoch.
    pub ts_ms: u64,
    /// The process as stored.
    pub obs: Observation,
}

/// How the stored history was collected, for the coverage note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    /// Time between stored samples.
    pub period_ms: u64,
    /// Processes stored per sample, by CPU and by RSS each.
    pub top_n: usize,
}

impl Default for Coverage {
    fn default() -> Self {
        Self {
            period_ms: 10_000,
            top_n: 64,
        }
    }
}

/// Replays `rows` (sorted by time) through `rules` and returns the firings.
/// `rules` are evaluated whatever their `enabled` flag; nothing is executed.
/// A process missing from the samples for more than three periods is
/// considered gone, since a top-N history cannot prove an exit.
pub fn backtest(
    rules: Vec<Rule>,
    rows: &[HistoryRow],
    from_ms: u64,
    to_ms: u64,
    coverage: Coverage,
) -> BacktestResult {
    let names: Vec<String> = rules.iter().map(|r| r.spec.name.clone()).collect();
    let mut eval = Evaluator::new(rules);
    let mut firings = Vec::new();
    let mut procs: HashSet<ProcId> = HashSet::new();
    let stale = coverage.period_ms.saturating_mul(3).max(1);
    let mut i = 0;
    let mut ticks = 0u64;
    while i < rows.len() {
        let ts = rows[i].ts_ms;
        let mut j = i;
        let mut batch = Vec::new();
        while j < rows.len() && rows[j].ts_ms == ts {
            procs.insert(rows[j].obs.brief.id);
            batch.push(rows[j].obs.clone());
            j += 1;
        }
        firings.extend(eval.tick(ts, &batch, false).iter().map(|d| d.to_backtest()));
        eval.forget_stale(ts, stale);
        ticks += 1;
        i = j;
    }
    let shorter: Vec<String> = eval
        .rules()
        .iter()
        .filter(|r| r.spec.when.for_ms > 0 && r.spec.when.for_ms < coverage.period_ms)
        .map(|r| r.spec.name.clone())
        .collect();
    let mut note = format!(
        "Replayed {} stored samples from {ticks} sweeps, one every {}, of the top {} processes by CPU \
         and by RSS. Processes outside that selection are invisible, and spikes shorter than the \
         sampling period are missed. Hold times are rounded up to the next sample. Firings are \
         simulated: nothing was executed.",
        rows.len(),
        format_duration_ms(coverage.period_ms),
        coverage.top_n
    );
    if !shorter.is_empty() {
        note.push_str(&format!(
            " Rules whose `for` is shorter than the sampling period ({}) fire later in the \
             backtest than they would live.",
            shorter.join(", ")
        ));
    }
    BacktestResult {
        firings,
        evaluated_samples: rows.len() as u64,
        rules: names,
        from_ms,
        to_ms,
        processes: procs.len() as u64,
        coverage_note: note,
    }
}
