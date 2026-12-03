//! In-memory per-process history: a fixed-size ring buffer of [`Sample`]s.
//!
//! A ring buffer keeps the most recent N samples in constant memory: once
//! full, each new sample overwrites the oldest. At one sample per second, the
//! default capacity of 600 holds 10 minutes per process. Entries of processes
//! that exited are kept for a grace period so a detail view can still show
//! the last minutes of a process that just died, then pruned.

use crate::identity::ProcId;
use crate::protocol::{Sample, Snapshot};
use std::collections::{HashMap, VecDeque};

/// Default ring capacity: 600 samples at 1 s.
pub const DEFAULT_CAPACITY: usize = 600;

/// Default time a dead process's history is kept: 60 s.
pub const DEFAULT_GRACE_MS: u64 = 60_000;

/// Fixed-capacity FIFO that drops the oldest element when full.
#[derive(Debug, Clone)]
pub struct Ring<T> {
    buf: VecDeque<T>,
    cap: usize,
}

impl<T> Ring<T> {
    /// An empty ring holding at most `cap` (at least 1) elements.
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            buf: VecDeque::with_capacity(cap),
            cap,
        }
    }

    /// Appends, evicting the oldest element if full.
    pub fn push(&mut self, v: T) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(v);
    }

    /// Elements, oldest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> + ExactSizeIterator {
        self.buf.iter()
    }

    /// Most recent element.
    pub fn last(&self) -> Option<&T> {
        self.buf.back()
    }

    /// Current length.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Capacity.
    pub fn capacity(&self) -> usize {
        self.cap
    }
}

#[derive(Debug, Clone)]
struct Entry {
    ring: Ring<Sample>,
    last_seen_ms: u64,
}

/// Rings for all processes, keyed by [`ProcId`].
#[derive(Debug, Clone)]
pub struct History {
    capacity: usize,
    grace_ms: u64,
    entries: HashMap<ProcId, Entry>,
}

impl Default for History {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY, DEFAULT_GRACE_MS)
    }
}

impl History {
    /// History with `capacity` samples per process, keeping dead processes
    /// for `grace_ms` after they were last seen.
    pub fn new(capacity: usize, grace_ms: u64) -> Self {
        Self {
            capacity,
            grace_ms,
            entries: HashMap::new(),
        }
    }

    /// Records one sample per process of `snap`, then prunes entries not seen
    /// for longer than the grace period.
    pub fn record(&mut self, snap: &Snapshot) {
        for p in &snap.procs {
            let cap = self.capacity;
            let e = self.entries.entry(p.id).or_insert_with(|| Entry {
                ring: Ring::new(cap),
                last_seen_ms: snap.ts_ms,
            });
            e.last_seen_ms = snap.ts_ms;
            e.ring.push(Sample {
                ts_ms: snap.ts_ms,
                cpu_pct: p.cpu_pct,
                rss: p.rss,
            });
        }
        self.prune(snap.ts_ms);
    }

    /// Drops entries last seen more than the grace period before `now_ms`.
    pub fn prune(&mut self, now_ms: u64) {
        let grace = self.grace_ms;
        self.entries
            .retain(|_, e| now_ms.saturating_sub(e.last_seen_ms) <= grace);
    }

    /// All samples of `id`, oldest first (empty if unknown).
    pub fn samples(&self, id: ProcId) -> Vec<Sample> {
        self.since(id, 0)
    }

    /// Samples of `id` at or after `since_ms`, oldest first.
    pub fn since(&self, id: ProcId, since_ms: u64) -> Vec<Sample> {
        self.entries
            .get(&id)
            .map(|e| {
                e.ring
                    .iter()
                    .filter(|s| s.ts_ms >= since_ms)
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Most recent sample of `id`.
    pub fn latest(&self, id: ProcId) -> Option<Sample> {
        self.entries.get(&id).and_then(|e| e.ring.last().copied())
    }

    /// True if `id` has an entry (alive, or dead within the grace period).
    pub fn contains(&self, id: ProcId) -> bool {
        self.entries.contains_key(&id)
    }

    /// Number of tracked processes.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::tests::proc;

    fn snap(ts_ms: u64, pids: &[i32]) -> Snapshot {
        Snapshot {
            ts_ms,
            procs: pids
                .iter()
                .map(|&p| {
                    let mut info = proc(p, 1, "x");
                    info.cpu_pct = ts_ms as f64;
                    info
                })
                .collect(),
            ..Snapshot::default()
        }
    }

    #[test]
    fn ring_evicts_oldest() {
        let mut r = Ring::new(3);
        for i in 0..5 {
            r.push(i);
        }
        assert_eq!(r.iter().copied().collect::<Vec<_>>(), vec![2, 3, 4]);
        assert_eq!(r.last(), Some(&4));
        assert_eq!(r.len(), 3);
        assert_eq!(r.capacity(), 3);
        assert_eq!(Ring::<u8>::new(0).capacity(), 1);
    }

    #[test]
    fn history_caps_each_process() {
        let mut h = History::new(600, 60_000);
        for t in 0..700 {
            h.record(&snap(t * 1000, &[10]));
        }
        let id = proc(10, 1, "x").id;
        let s = h.samples(id);
        assert_eq!(s.len(), 600);
        assert_eq!(s[0].ts_ms, 100_000);
        assert_eq!(h.latest(id).unwrap().ts_ms, 699_000);
        assert_eq!(h.since(id, 698_000).len(), 2);
    }

    #[test]
    fn dead_processes_are_pruned_after_grace() {
        let mut h = History::new(10, 5_000);
        h.record(&snap(0, &[10, 11]));
        h.record(&snap(1_000, &[10]));
        let dead = proc(11, 1, "x").id;
        assert!(h.contains(dead), "kept during grace period");
        h.record(&snap(5_000, &[10]));
        assert!(h.contains(dead));
        h.record(&snap(6_001, &[10]));
        assert!(!h.contains(dead), "pruned after grace period");
        assert_eq!(h.len(), 1);
        assert!(h.samples(dead).is_empty());
    }
}
