//! Deadline timers: a min-heap of jobs served by one thread.
//!
//! Freezing a process schedules its thaw. Rather than one sleeping thread per
//! frozen process, all deadlines go into a binary heap ordered by time; the
//! timer thread sleeps on a condition variable until the earliest deadline
//! (or until a new, earlier job is scheduled) and runs whatever is due.
//!
//! Signal escalation (TERM, wait, KILL) is *not* a timer job: the protocol
//! returns its outcome (`exited` / `escalated`) in the `action.run` reply,
//! so it runs on the requesting client's thread via `actions::execute`.

use jabz_core::ProcId;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Instant;

/// Work the timer thread can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// Thaw a process frozen by the audit entry `freeze_audit`, unless it was
    /// thawed (or frozen again) in the meantime.
    Thaw {
        /// The frozen process.
        target: ProcId,
        /// Audit ID of the freeze.
        freeze_audit: u64,
    },
}

#[derive(Debug)]
struct Entry {
    at: Instant,
    seq: u64,
    job: Job,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}
impl Eq for Entry {}
impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Entry {
    /// Reversed, so the std max-heap pops the earliest deadline first.
    fn cmp(&self, other: &Self) -> Ordering {
        (other.at, other.seq).cmp(&(self.at, self.seq))
    }
}

#[derive(Debug, Default)]
struct State {
    heap: BinaryHeap<Entry>,
    seq: u64,
    stopped: bool,
}

/// The deadline heap. Shared by reference; [`Timers::run`] is the thread body.
#[derive(Debug, Default)]
pub struct Timers {
    state: Mutex<State>,
    cv: Condvar,
}

impl Timers {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Schedules `job` at `at`.
    pub fn schedule(&self, at: Instant, job: Job) {
        let mut st = self.lock();
        st.seq += 1;
        let seq = st.seq;
        st.heap.push(Entry { at, seq, job });
        drop(st);
        self.cv.notify_all();
    }

    /// Number of pending jobs.
    pub fn pending(&self) -> usize {
        self.lock().heap.len()
    }

    /// Makes [`Timers::run`] return.
    pub fn stop(&self) {
        self.lock().stopped = true;
        self.cv.notify_all();
    }

    /// Runs due jobs with `f` until [`Timers::stop`]. `f` is called without
    /// the lock held, so it may schedule more jobs.
    pub fn run(&self, mut f: impl FnMut(Job)) {
        let mut st = self.lock();
        loop {
            if st.stopped {
                return;
            }
            let now = Instant::now();
            match st.heap.peek() {
                Some(e) if e.at <= now => {
                    if let Some(e) = st.heap.pop() {
                        drop(st);
                        f(e.job);
                        st = self.lock();
                    }
                }
                Some(e) => {
                    let wait = e.at - now;
                    st = self
                        .cv
                        .wait_timeout(st, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                None => st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    fn thaw(n: u64) -> Job {
        Job::Thaw {
            target: ProcId::new(1, n),
            freeze_audit: n,
        }
    }

    #[test]
    fn jobs_run_in_deadline_order() {
        let t = Arc::new(Timers::default());
        let now = Instant::now();
        t.schedule(now + Duration::from_millis(120), thaw(3));
        t.schedule(now + Duration::from_millis(40), thaw(1));
        t.schedule(now + Duration::from_millis(80), thaw(2));
        assert_eq!(t.pending(), 3);
        let (tx, rx) = mpsc::channel();
        let t2 = t.clone();
        let h = std::thread::spawn(move || t2.run(|j| tx.send(j).unwrap()));
        let got: Vec<Job> = (0..3)
            .map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(got, vec![thaw(1), thaw(2), thaw(3)]);
        assert!(now.elapsed() >= Duration::from_millis(120));
        // A job scheduled earlier than the current wait wakes the thread.
        t.schedule(Instant::now() + Duration::from_secs(60), thaw(9));
        t.schedule(Instant::now(), thaw(4));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), thaw(4));
        t.stop();
        h.join().unwrap();
        assert_eq!(t.pending(), 1);
    }
}
