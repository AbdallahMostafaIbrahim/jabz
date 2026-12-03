//! Process identity and race-free process handles.
//!
//! **PID reuse.** A PID is only a slot number: once a process exits and is
//! reaped, the kernel may hand the same PID to an unrelated new process. A
//! tool that reads "PID 1234 is firefox", waits for the user to click *Kill*,
//! then calls `kill(1234)` can hit whatever owns 1234 by then. Jabz therefore
//! names processes by [`ProcId`] = `(pid, start_time)`, where `start_time` is
//! field 22 of `/proc/<pid>/stat` (clock ticks since boot). Two processes can
//! share a PID over time but never a PID *and* a start time.
//!
//! **pidfd.** A pidfd (Linux 5.3+) is a file descriptor that refers to one
//! specific process, not to a PID number. Signals sent through it
//! (`pidfd_send_signal`) can never reach a different process, and it becomes
//! readable (`POLLIN`) when the process exits. [`PidFd::open`] closes the
//! remaining gap with *open-then-verify*: open the pidfd for the PID, then
//! re-read the start time and check the pidfd still refers to a live process.
//! If the start time matches while the pidfd's process is alive, the pidfd
//! must refer to the process we meant, because a live process keeps its PID.

use crate::error::{Error, Result};
use crate::proc::ProcFs;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Stable process identity: PID plus start time (field 22 of
/// `/proc/<pid>/stat`, clock ticks since boot), which disambiguates PID reuse.
/// Displayed and parsed as `pid@start_time`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcId {
    /// Process ID (thread-group ID).
    pub pid: i32,
    /// Start time in clock ticks since boot.
    pub start_time: u64,
}

impl ProcId {
    /// Builds an identity from its parts.
    pub fn new(pid: i32, start_time: u64) -> Self {
        Self { pid, start_time }
    }

    /// Reads the current identity of `pid` from `fs`.
    pub fn of(fs: &ProcFs, pid: i32) -> Result<Self> {
        Ok(Self::new(pid, fs.stat(pid)?.start_time))
    }

    /// True if `pid` currently has this start time.
    pub fn is_current(&self, fs: &ProcFs) -> bool {
        matches!(fs.stat(self.pid), Ok(st) if st.start_time == self.start_time)
    }
}

impl fmt::Display for ProcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.pid, self.start_time)
    }
}

impl FromStr for ProcId {
    type Err = Error;

    /// Parses `pid@start_time`.
    fn from_str(s: &str) -> Result<Self> {
        let bad = || Error::InvalidArgument(format!("expected pid@start_time, got {s:?}"));
        let (pid, start) = s.split_once('@').ok_or_else(bad)?;
        Ok(Self::new(
            pid.trim().parse().map_err(|_| bad())?,
            start.trim().parse().map_err(|_| bad())?,
        ))
    }
}

/// A pidfd bound to a verified [`ProcId`]. Closing happens on drop.
#[derive(Debug)]
pub struct PidFd {
    id: ProcId,
    fd: OwnedFd,
}

impl PidFd {
    /// Opens a pidfd for `id` using the system `/proc` (open-then-verify).
    pub fn open(id: ProcId) -> Result<Self> {
        Self::open_in(&ProcFs::default(), id)
    }

    /// Opens a pidfd for `id`, verifying the start time through `fs`. `fs`
    /// must be the procfs of the caller's PID namespace (it is a parameter
    /// only so a non-default mount point can be used).
    ///
    /// Returns [`Error::Gone`] if the process does not exist, has exited, or
    /// the PID now belongs to a process with a different start time.
    pub fn open_in(fs: &ProcFs, id: ProcId) -> Result<Self> {
        if id.pid <= 0 {
            return Err(Error::InvalidArgument(format!("invalid pid {}", id.pid)));
        }
        // SAFETY: pidfd_open(pid, flags) takes two integers and returns a new fd or -1.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, id.pid, 0) };
        if raw < 0 {
            return Err(Error::last_os());
        }
        let raw = RawFd::try_from(raw).map_err(|_| Error::parse("pidfd", "fd out of range"))?;
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let this = Self { id, fd };
        // Verify: the PID has the expected start time *and* the process the
        // pidfd refers to is still alive (so the PID cannot have been reused
        // between pidfd_open and the stat read).
        let start = fs.stat(id.pid)?.start_time;
        if start != id.start_time || !this.is_alive()? {
            return Err(Error::Gone);
        }
        Ok(this)
    }

    /// The identity this pidfd was verified against.
    pub fn id(&self) -> ProcId {
        self.id
    }

    /// Sends `signal` (a raw signal number) through the pidfd. Unlike
    /// `kill(2)` this can only ever reach the process the pidfd refers to.
    pub fn send_signal(&self, signal: i32) -> Result<()> {
        // SAFETY: pidfd_send_signal(fd, sig, info, flags); a null siginfo
        // means "as if sent by kill(2)".
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc < 0 {
            return Err(Error::last_os());
        }
        Ok(())
    }

    /// True while the process has not exited. A pidfd polls readable once
    /// the process terminates (even before its parent reaps the zombie).
    pub fn is_alive(&self) -> Result<bool> {
        Ok(!self.wait_exit(Duration::ZERO)?)
    }

    /// Waits up to `timeout` for the process to exit. Returns `true` if it
    /// exited, `false` on timeout.
    pub fn wait_exit(&self, timeout: Duration) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let ms = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd, count 1.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(Error::Io(e));
            }
            if rc > 0 {
                return Ok(pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0);
            }
            if remaining.is_zero() {
                return Ok(false);
            }
            // poll's millisecond resolution can wake slightly early; loop.
            if Instant::now() >= deadline {
                return Ok(false);
            }
        }
    }
}

impl AsFd for PidFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_id_round_trips() {
        let id = ProcId::new(1234, 987_654);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, r#"{"pid":1234,"start_time":987654}"#);
        let back: ProcId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn display_and_parse() {
        let id = ProcId::new(42, 7);
        assert_eq!(id.to_string(), "42@7");
        assert_eq!("42@7".parse::<ProcId>().unwrap(), id);
        for bad in ["42", "@7", "42@", "a@b", "42@-1", ""] {
            assert!(bad.parse::<ProcId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn own_process_opens_and_stale_id_is_gone() {
        let me = ProcId::of(&ProcFs::default(), std::process::id() as i32).unwrap();
        let fd = PidFd::open(me).unwrap();
        assert!(fd.is_alive().unwrap());
        assert_eq!(fd.id(), me);
        // Signal 0 checks deliverability without sending anything.
        fd.send_signal(0).unwrap();
        let stale = ProcId::new(me.pid, me.start_time + 1);
        assert!(PidFd::open(stale).unwrap_err().is_gone());
        assert!(matches!(
            PidFd::open(ProcId::new(0, 0)),
            Err(Error::InvalidArgument(_))
        ));
    }
}
