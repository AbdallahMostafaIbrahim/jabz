//! Per-subscriber outgoing queue.
//!
//! The sampler must never wait for a slow client. Each subscriber therefore
//! gets an `Outbox` that the sampler fills without blocking and the
//! subscriber's pusher thread drains onto the socket:
//!
//! * **snapshots** are a single slot: a new snapshot replaces one the client
//!   has not received yet (counted in `dropped`), because only the latest
//!   state matters;
//! * **events** (audit entries, rule firings, alerts) are queued in order and
//!   never dropped. If more than [`MAX_EVENTS`] pile up, the client is
//!   hopelessly behind and the outbox is closed, which disconnects it.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// Queued events after which a subscriber is disconnected.
pub const MAX_EVENTS: usize = 4096;

#[derive(Debug, Default)]
struct State {
    snapshot: Option<Arc<str>>,
    events: VecDeque<Arc<str>>,
    closed: bool,
    dropped: u64,
}

/// What [`Outbox::next`] returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// A serialized message line (without the newline).
    Line(Arc<str>),
    /// Nothing arrived within the timeout.
    Timeout,
    /// The outbox was closed.
    Closed,
}

/// A bounded, never-blocking-for-the-producer queue. See the module docs.
#[derive(Debug, Default)]
pub struct Outbox {
    state: Mutex<State>,
    cv: Condvar,
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Offers a snapshot line, replacing an undelivered one.
    pub fn push_snapshot(&self, line: Arc<str>) {
        let mut st = self.lock();
        if st.closed {
            return;
        }
        if st.snapshot.replace(line).is_some() {
            st.dropped += 1;
        }
        drop(st);
        self.cv.notify_one();
    }

    /// Queues an event line. Returns false (and closes the outbox) if the
    /// client is too far behind.
    pub fn push_event(&self, line: Arc<str>) -> bool {
        let mut st = self.lock();
        if st.closed {
            return false;
        }
        if st.events.len() >= MAX_EVENTS {
            st.closed = true;
            drop(st);
            self.cv.notify_all();
            return false;
        }
        st.events.push_back(line);
        drop(st);
        self.cv.notify_one();
        true
    }

    /// Next line to send: queued events first, then the latest snapshot.
    pub fn next(&self, timeout: Duration) -> Next {
        let mut st = self.lock();
        loop {
            if st.closed {
                return Next::Closed;
            }
            if let Some(e) = st.events.pop_front() {
                return Next::Line(e);
            }
            if let Some(s) = st.snapshot.take() {
                return Next::Line(s);
            }
            let (guard, res) = self
                .cv
                .wait_timeout(st, timeout)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
            if res.timed_out() && st.events.is_empty() && st.snapshot.is_none() {
                return if st.closed {
                    Next::Closed
                } else {
                    Next::Timeout
                };
            }
        }
    }

    /// Closes the outbox; pending lines are discarded.
    pub fn close(&self) {
        self.lock().closed = true;
        self.cv.notify_all();
    }

    /// True once closed.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Snapshots replaced before delivery.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> Arc<str> {
        Arc::from(x)
    }

    #[test]
    fn snapshots_coalesce_but_events_do_not() {
        let o = Outbox::default();
        o.push_snapshot(s("snap1"));
        assert!(o.push_event(s("ev1")));
        o.push_snapshot(s("snap2"));
        assert!(o.push_event(s("ev2")));
        let z = Duration::from_millis(1);
        assert_eq!(o.next(z), Next::Line(s("ev1")));
        assert_eq!(o.next(z), Next::Line(s("ev2")));
        assert_eq!(o.next(z), Next::Line(s("snap2")));
        assert_eq!(o.next(z), Next::Timeout);
        assert_eq!(o.dropped(), 1);
    }

    #[test]
    fn overflowing_events_close_the_outbox() {
        let o = Outbox::default();
        for _ in 0..MAX_EVENTS {
            assert!(o.push_event(s("e")));
        }
        assert!(!o.push_event(s("e")));
        assert!(o.is_closed());
        assert_eq!(o.next(Duration::from_millis(1)), Next::Closed);
    }

    #[test]
    fn next_wakes_on_push() {
        let o = Arc::new(Outbox::default());
        let o2 = o.clone();
        let h = std::thread::spawn(move || o2.next(Duration::from_secs(10)));
        std::thread::sleep(Duration::from_millis(20));
        o.push_event(s("x"));
        assert_eq!(h.join().unwrap(), Next::Line(s("x")));
        o.close();
        assert_eq!(o.next(Duration::from_secs(10)), Next::Closed);
    }
}
