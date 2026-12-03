//! Sampler: one sweep over `/proc` produces a [`Snapshot`].
//!
//! The kernel exposes CPU usage only as cumulative counters (clock ticks spent
//! in user and kernel mode since the process started). A *rate* such as
//! "35 % CPU" needs two readings: the Sampler keeps the previous tick count per
//! [`ProcId`] and divides the delta by the elapsed time,
//!
//! ```text
//! cpu_pct = Δ(utime + stime) / (Δuptime × USER_HZ) × 100     (100 = one core)
//! ```
//!
//! I/O rates are computed the same way from `/proc/<pid>/io`. Keying the
//! previous readings by `ProcId` rather than PID means a reused PID starts
//! from scratch instead of producing a nonsensical delta. Elapsed time comes
//! from `/proc/uptime` (`CLOCK_BOOTTIME`), so it is monotonic and can be
//! injected in fixture tests.
//!
//! ## Cost per sweep
//!
//! Every `/proc` file read is an `openat` + `read` + `close` that asks the
//! kernel to format text, so the sweep reads as little as it can:
//!
//! * **every sweep**: `stat` (state, CPU ticks, RSS, VMS, threads, nice) and
//!   `io` (for the rates);
//! * **when a process is first seen, when its `comm` changes (an `exec`), and
//!   otherwise every [`DEFAULT_SLOW_EVERY`] sweeps**, staggered by PID so the
//!   work is spread out: `status` (real UID), `cmdline`, `cgroup` and the
//!   `fd/` count. These change rarely; between refreshes the cached values
//!   (keyed by [`ProcId`], so never carried over to a reused PID) are reused.
//! * `statm` is not read at all: `stat` fields 23/24 carry the same numbers.
//! * A file the kernel refused (`io` of another user's process in user mode)
//!   is not retried until the next slow refresh.
//! * `io` of a sleeping process that used no CPU tick since the last sweep
//!   is deferred to the slow refresh too (I/O needs system calls); its rate
//!   is computed over the real interval since the previous reading, so the
//!   byte totals stay exact.

use crate::error::{optional, Error, Result};
use crate::identity::ProcId;
use crate::proc::{self, ProcFs};
use crate::users::UserCache;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::protocol::{ProcInfo, Snapshot};

/// Maximum length of [`ProcInfo::cmdline`] in bytes.
pub const CMDLINE_MAX: usize = 4096;

/// Default period, in sweeps, of the refresh of slowly changing fields
/// (`status`, `cmdline`, `cgroup`, fd count). See the module docs.
pub const DEFAULT_SLOW_EVERY: u32 = 5;

/// Per-process state carried from one sweep to the next.
#[derive(Debug, Clone)]
struct Tracked {
    cpu_ticks: u64,
    io: Option<(u64, u64)>,
    /// Uptime (s) at which `io` was read.
    io_at: f64,
    slow: Slow,
}

/// Fields read on the slow path, cached between refreshes.
#[derive(Debug, Clone)]
struct Slow {
    comm: String,
    uid: u32,
    name: String,
    cmdline: String,
    cgroup: Option<String>,
    unit: Option<String>,
    fd_count: Option<u32>,
    io_denied: bool,
}

#[derive(Debug, Clone, Copy)]
struct PrevSystem {
    uptime_s: f64,
    total_jiffies: u64,
    busy_jiffies: u64,
}

/// Produces successive [`Snapshot`]s, remembering the previous counters.
#[derive(Debug)]
pub struct Sampler {
    fs: ProcFs,
    users: UserCache,
    prev: HashMap<ProcId, Tracked>,
    prev_sys: Option<PrevSystem>,
    clk_tck: u64,
    page_size: u64,
    sweeps: u64,
    slow_every: u32,
    buf: Vec<u8>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new(ProcFs::default())
    }
}

impl Sampler {
    /// A sampler over `fs`, resolving user names from `/etc/passwd`.
    pub fn new(fs: ProcFs) -> Self {
        Self::with_passwd(fs, "/etc/passwd")
    }

    /// A sampler over `fs` with an explicit passwd file (for fixtures).
    pub fn with_passwd(fs: ProcFs, passwd: impl Into<PathBuf>) -> Self {
        Self {
            fs,
            users: UserCache::new(passwd),
            prev: HashMap::new(),
            prev_sys: None,
            clk_tck: proc::clock_ticks(),
            page_size: proc::page_size(),
            sweeps: 0,
            slow_every: DEFAULT_SLOW_EVERY,
            buf: Vec::with_capacity(4096),
        }
    }

    /// Sets the slow-field refresh period in sweeps (1 = read everything
    /// every sweep, the pre-M6 behaviour; 0 is treated as 1).
    pub fn set_slow_every(&mut self, sweeps: u32) {
        self.slow_every = sweeps.max(1);
    }

    /// The proc filesystem being sampled.
    pub fn fs(&self) -> &ProcFs {
        &self.fs
    }

    /// Runs one sweep. Processes that vanish mid-sweep or have malformed
    /// files are skipped; only failures of the system-wide files are errors.
    pub fn sample(&mut self) -> Result<Snapshot> {
        let sys = self.fs.system_stat()?;
        let mem = self.fs.meminfo()?;
        let uptime_s = self.fs.uptime()?;
        let btime_ms = sys.btime.unwrap_or(0).saturating_mul(1000);

        let prev_sys = self.prev_sys;
        let elapsed_s = prev_sys.map(|p| uptime_s - p.uptime_s).filter(|e| *e > 0.0);
        let cpu_busy_pct = match prev_sys {
            Some(p) => {
                let total = sys.cpu.total().saturating_sub(p.total_jiffies);
                let busy = sys.cpu.busy().saturating_sub(p.busy_jiffies);
                if total > 0 {
                    (busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                }
            }
            None => 0.0,
        };
        let ctx = SweepCtx {
            uptime_s,
            elapsed_s,
            // Uptime of the previous sweep in ticks: processes that started
            // after it consumed all their ticks within this interval.
            prev_uptime_ticks: prev_sys.map(|p| (p.uptime_s * self.clk_tck as f64) as u64),
            btime_ms,
            max_pct: f64::from(sys.cpu_count) * 100.0,
        };

        let pids = self.fs.pids()?;
        let mut next_prev = HashMap::with_capacity(pids.len());
        let mut procs = Vec::with_capacity(pids.len());
        for pid in pids {
            match self.read_proc(pid, &ctx) {
                Ok((info, counters)) => {
                    next_prev.insert(info.id, counters);
                    procs.push(info);
                }
                // Gone: exited mid-sweep. Others: unreadable/malformed stat.
                Err(_) => continue,
            }
        }
        self.prev = next_prev;
        self.sweeps = self.sweeps.wrapping_add(1);
        self.prev_sys = Some(PrevSystem {
            uptime_s,
            total_jiffies: sys.cpu.total(),
            busy_jiffies: sys.cpu.busy(),
        });

        Ok(Snapshot {
            ts_ms: now_ms(),
            cpu_count: sys.cpu_count,
            mem_total: mem.total,
            mem_available: mem.available,
            cpu_busy_pct,
            procs,
        })
    }

    fn read_proc(&mut self, pid: i32, ctx: &SweepCtx) -> Result<(ProcInfo, Tracked)> {
        let stat = self.fs.stat_with(pid, &mut self.buf)?;
        let id = ProcId::new(pid, stat.start_time);
        let prev = self.prev.remove(&id);
        let due = self.sweeps.wrapping_add(u64::from(pid.unsigned_abs()))
            % u64::from(self.slow_every)
            == 0;
        let prev_ticks = prev.as_ref().map(|p| p.cpu_ticks);
        let prev_io = prev.as_ref().and_then(|p| p.io.map(|io| (io, p.io_at)));
        let (mut slow, refreshed) = match prev {
            Some(p) if !due && p.slow.comm == stat.comm => (p.slow, false),
            _ => (self.read_slow(pid, &stat.comm)?, true),
        };

        let ticks = stat.cpu_ticks();
        // Ticks consumed since the previous sweep. A process first seen now
        // counts all its ticks only if it started after the previous sweep.
        let delta_ticks = match prev_ticks {
            Some(p) => Some(ticks.saturating_sub(p)),
            None if ctx.prev_uptime_ticks.is_some_and(|t| stat.start_time >= t) => Some(ticks),
            None => None,
        };
        let cpu_pct = match (ctx.elapsed_s, delta_ticks) {
            (Some(elapsed), Some(d)) => {
                (d as f64 / (elapsed * self.clk_tck as f64) * 100.0).clamp(0.0, ctx.max_pct)
            }
            _ => 0.0,
        };

        // I/O needs system calls, and system calls need CPU time: a process
        // that is asleep and used no tick since the last sweep has its `io`
        // read deferred to the slow refresh. The rate is then computed over
        // the real interval since the last reading, so no byte is lost; it
        // only shows up a few sweeps later for such a process.
        let idle = delta_ticks == Some(0) && matches!(stat.state, 'S' | 'I' | 'T' | 't' | 'Z');
        let skip_io = (slow.io_denied || (idle && prev_io.is_some())) && !refreshed;
        let io = if skip_io {
            None
        } else {
            match self.fs.io_with(pid, &mut self.buf) {
                Ok(io) => {
                    slow.io_denied = false;
                    Some(io)
                }
                Err(Error::Gone) => return Err(Error::Gone),
                Err(Error::PermissionDenied) => {
                    slow.io_denied = true;
                    None
                }
                Err(_) => None,
            }
        };
        let io_now = io.map(|io| (io.read_bytes, io.write_bytes));
        let (io_read_bps, io_write_bps, io_keep) = match (io_now, prev_io) {
            (Some((r, w)), Some(((pr, pw), at))) if ctx.uptime_s > at => {
                let dt = ctx.uptime_s - at;
                (
                    Some(r.saturating_sub(pr) as f64 / dt),
                    Some(w.saturating_sub(pw) as f64 / dt),
                    Some(((r, w), ctx.uptime_s)),
                )
            }
            (Some(now), _) => (None, None, Some((now, ctx.uptime_s))),
            // Deferred: nothing was transferred this interval (no CPU used).
            (None, Some(kept)) if skip_io && !slow.io_denied => (Some(0.0), Some(0.0), Some(kept)),
            (None, _) => (None, None, None),
        };

        // `stat` fields 23/24 are the same counters `statm` reports.
        let rss = u64::try_from(stat.rss_pages).unwrap_or(0) * self.page_size;
        let started_at_ms = ctx
            .btime_ms
            .saturating_add(stat.start_time.saturating_mul(1000) / self.clk_tck.max(1));

        let info = ProcInfo {
            id,
            ppid: stat.ppid,
            pgrp: stat.pgrp,
            session: stat.session,
            uid: slow.uid,
            user: self.users.name(slow.uid),
            is_kernel_thread: stat.is_kernel_thread(),
            name: slow.name.clone(),
            cmdline: slow.cmdline.clone(),
            comm: stat.comm,
            state: stat.state,
            nice: clamp_i32(stat.nice),
            priority: clamp_i32(stat.priority),
            num_threads: u32::try_from(stat.num_threads).unwrap_or(0),
            cpu_pct,
            rss,
            vms: stat.vsize,
            io_read_bps,
            io_write_bps,
            fd_count: slow.fd_count,
            cgroup: slow.cgroup.clone(),
            unit: slow.unit.clone(),
            started_at_ms,
            protected: None,
        };
        let tracked = Tracked {
            cpu_ticks: ticks,
            io: io_keep.map(|(io, _)| io),
            io_at: io_keep.map_or(0.0, |(_, at)| at),
            slow,
        };
        Ok((info, tracked))
    }

    /// The slow path: owner, command line, cgroup, fd count.
    fn read_slow(&mut self, pid: i32, comm: &str) -> Result<Slow> {
        let fs = &self.fs;
        let status = optional(fs.status(pid))?;
        let uid = match status.as_ref().and_then(|s| s.real_uid()) {
            Some(uid) => uid,
            None => fs.owner_uid(pid)?,
        };
        let argv = optional(fs.cmdline(pid))?.unwrap_or_default();
        let cgroup =
            optional(fs.cgroup(pid))?.and_then(|e| proc::unified_path(&e).map(str::to_owned));
        let fd_count = optional(fs.fd_count(pid))?;
        let unit = cgroup.as_deref().and_then(proc::unit_from_cgroup);
        Ok(Slow {
            comm: comm.to_owned(),
            uid,
            name: display_name(comm, argv.first().map(String::as_str)),
            cmdline: truncate(argv.join(" "), CMDLINE_MAX),
            cgroup,
            unit,
            fd_count,
            io_denied: false,
        })
    }
}

struct SweepCtx {
    uptime_s: f64,
    elapsed_s: Option<f64>,
    prev_uptime_ticks: Option<u64>,
    btime_ms: u64,
    max_pct: f64,
}

fn clamp_i32(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Truncates to at most `max` bytes on a character boundary.
fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// The display name of a process. `comm` is capped at 15 bytes, so
/// `gnome-terminal-server` shows up as `gnome-terminal-`. When `comm` is a
/// prefix of the executable's base name (`argv[0]` up to the first space),
/// the base name is used; otherwise `comm` (processes such as Firefox content
/// processes rename themselves and `comm` is the meaningful name).
pub fn display_name(comm: &str, argv0: Option<&str>) -> String {
    let base = argv0
        .and_then(|a| a.split_whitespace().next())
        .map(|a| a.rsplit('/').next().unwrap_or(a))
        .map(|a| a.trim_end_matches(':'))
        .unwrap_or("");
    if comm.is_empty() && !base.is_empty() {
        return base.to_owned();
    }
    if !base.is_empty() && base.len() > comm.len() && base.starts_with(comm) {
        base.to_owned()
    } else {
        comm.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names() {
        assert_eq!(
            display_name(
                "gnome-terminal-",
                Some("/usr/libexec/gnome-terminal-server")
            ),
            "gnome-terminal-server"
        );
        assert_eq!(
            display_name("Isolated Web Co", Some("/usr/lib/firefox/firefox")),
            "Isolated Web Co"
        );
        assert_eq!(display_name("sshd", Some("sshd: alice@pts/0")), "sshd");
        assert_eq!(display_name("kworker/0:1", None), "kworker/0:1");
        assert_eq!(display_name("bash", Some("-bash")), "bash");
        assert_eq!(display_name("", Some("/bin/x")), "x");
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate("héllo".into(), 2), "h");
        assert_eq!(truncate("abc".into(), 10), "abc");
    }
}
