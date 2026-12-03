//! System-wide files (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`,
//! `/proc/pressure/*`) and the per-process `io` file, which share the
//! `key: value` / `key value` text formats.

use crate::error::{Error, Result};

/// Aggregate CPU time counters from the `cpu` line of `/proc/stat`, in clock
/// ticks summed over all CPUs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    /// Normal processes in user mode (includes `guest`).
    pub user: u64,
    /// Niced processes in user mode.
    pub nice: u64,
    /// Kernel mode.
    pub system: u64,
    /// Idle.
    pub idle: u64,
    /// Idle while waiting for I/O.
    pub iowait: u64,
    /// Servicing hardware interrupts.
    pub irq: u64,
    /// Servicing softirqs.
    pub softirq: u64,
    /// Involuntary wait while the hypervisor ran another guest.
    pub steal: u64,
}

impl CpuTimes {
    /// All ticks (busy + idle). `guest` time is already included in `user`.
    pub fn total(&self) -> u64 {
        self.busy() + self.idle_all()
    }

    /// Idle + iowait.
    pub fn idle_all(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Ticks spent doing work.
    pub fn busy(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }
}

/// Parsed `/proc/stat`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemStat {
    /// Aggregate over all CPUs.
    pub cpu: CpuTimes,
    /// Number of `cpuN` lines (online CPUs).
    pub cpu_count: u32,
    /// Boot time, seconds since the Unix epoch.
    pub btime: Option<u64>,
    /// Runnable tasks right now.
    pub procs_running: Option<u32>,
    /// Tasks blocked on I/O right now.
    pub procs_blocked: Option<u32>,
}

/// Parses `/proc/stat`. Requires the aggregate `cpu` line.
pub fn parse_system_stat(s: &str) -> Result<SystemStat> {
    let mut out = SystemStat::default();
    let mut have_cpu = false;
    for line in s.lines() {
        let mut it = line.split_ascii_whitespace();
        let Some(key) = it.next() else { continue };
        match key {
            "cpu" => {
                let v: Vec<u64> = it.map(|x| x.parse().unwrap_or(0)).collect();
                let g = |i: usize| v.get(i).copied().unwrap_or(0);
                if v.len() < 4 {
                    return Err(Error::parse("/proc/stat", "short cpu line"));
                }
                out.cpu = CpuTimes {
                    user: g(0),
                    nice: g(1),
                    system: g(2),
                    idle: g(3),
                    iowait: g(4),
                    irq: g(5),
                    softirq: g(6),
                    steal: g(7),
                };
                have_cpu = true;
            }
            k if k.starts_with("cpu") && k[3..].bytes().all(|b| b.is_ascii_digit()) => {
                out.cpu_count += 1;
            }
            "btime" => out.btime = it.next().and_then(|v| v.parse().ok()),
            "procs_running" => out.procs_running = it.next().and_then(|v| v.parse().ok()),
            "procs_blocked" => out.procs_blocked = it.next().and_then(|v| v.parse().ok()),
            _ => {}
        }
    }
    if !have_cpu {
        return Err(Error::parse("/proc/stat", "no cpu line"));
    }
    out.cpu_count = out.cpu_count.max(1);
    Ok(out)
}

/// Parsed `/proc/meminfo`, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    /// `MemTotal`: usable RAM.
    pub total: u64,
    /// `MemFree`: completely unused RAM.
    pub free: u64,
    /// `MemAvailable`: kernel estimate of memory available to new
    /// allocations without swapping (free + reclaimable caches).
    pub available: u64,
    /// `Buffers`.
    pub buffers: u64,
    /// `Cached`: page cache.
    pub cached: u64,
    /// `SwapTotal`.
    pub swap_total: u64,
    /// `SwapFree`.
    pub swap_free: u64,
}

/// Parses `/proc/meminfo`. Requires `MemTotal`; values are converted from kB.
pub fn parse_meminfo(s: &str) -> Result<MemInfo> {
    let mut out = MemInfo::default();
    let mut have_total = false;
    let mut have_available = false;
    for line in s.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(kb) = value
            .split_ascii_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        let bytes = kb.saturating_mul(1024);
        match key {
            "MemTotal" => {
                out.total = bytes;
                have_total = true;
            }
            "MemFree" => out.free = bytes,
            "MemAvailable" => {
                out.available = bytes;
                have_available = true;
            }
            "Buffers" => out.buffers = bytes,
            "Cached" => out.cached = bytes,
            "SwapTotal" => out.swap_total = bytes,
            "SwapFree" => out.swap_free = bytes,
            _ => {}
        }
    }
    if !have_total {
        return Err(Error::parse("/proc/meminfo", "no MemTotal"));
    }
    if !have_available {
        // Pre-3.14 kernels: approximate.
        out.available = out.free + out.buffers + out.cached;
    }
    Ok(out)
}

/// Parses `/proc/uptime` (first field, seconds since boot).
pub fn parse_uptime(s: &str) -> Result<f64> {
    s.split_ascii_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| Error::parse("/proc/uptime", "bad value"))
}

/// Which resource a pressure file describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PressureKind {
    /// `/proc/pressure/cpu`.
    Cpu,
    /// `/proc/pressure/memory`.
    Memory,
    /// `/proc/pressure/io`.
    Io,
}

impl PressureKind {
    /// File name under `/proc/pressure`.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Io => "io",
        }
    }
}

/// One line of a PSI file.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiLine {
    /// Percentage of wall time stalled, averaged over 10 s.
    pub avg10: f64,
    /// ... over 60 s.
    pub avg60: f64,
    /// ... over 300 s.
    pub avg300: f64,
    /// Total stall time in microseconds.
    pub total_us: u64,
}

/// Pressure stall information (PSI): the share of time in which tasks were
/// delayed waiting for a resource. `some` means at least one task was stalled;
/// `full` means all non-idle tasks were stalled at once (not reported for CPU
/// on older kernels).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pressure {
    /// At least one task stalled.
    pub some: PsiLine,
    /// All non-idle tasks stalled.
    pub full: Option<PsiLine>,
}

fn parse_psi_line(rest: &str) -> Result<PsiLine> {
    let mut out = PsiLine::default();
    let mut seen = 0;
    for kv in rest.split_ascii_whitespace() {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let bad = || Error::parse("pressure", format!("bad value {kv:?}"));
        match k {
            "avg10" => out.avg10 = v.parse().map_err(|_| bad())?,
            "avg60" => out.avg60 = v.parse().map_err(|_| bad())?,
            "avg300" => out.avg300 = v.parse().map_err(|_| bad())?,
            "total" => out.total_us = v.parse().map_err(|_| bad())?,
            _ => continue,
        }
        seen += 1;
    }
    if seen < 4 {
        return Err(Error::parse("pressure", "missing fields"));
    }
    Ok(out)
}

/// Parses a `/proc/pressure/*` file.
pub fn parse_pressure(s: &str) -> Result<Pressure> {
    let mut some = None;
    let mut full = None;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("some ") {
            some = Some(parse_psi_line(rest)?);
        } else if let Some(rest) = line.strip_prefix("full ") {
            full = Some(parse_psi_line(rest)?);
        }
    }
    Ok(Pressure {
        some: some.ok_or_else(|| Error::parse("pressure", "no 'some' line"))?,
        full,
    })
}

/// `/proc/<pid>/io` counters (bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidIo {
    /// Bytes passed to `read()`-like syscalls (includes page-cache hits).
    pub rchar: u64,
    /// Bytes passed to `write()`-like syscalls.
    pub wchar: u64,
    /// Bytes actually fetched from the storage layer.
    pub read_bytes: u64,
    /// Bytes caused to be sent to the storage layer.
    pub write_bytes: u64,
    /// Written bytes later discarded (e.g. truncated dirty pages).
    pub cancelled_write_bytes: u64,
}

/// Parses `/proc/<pid>/io`. Requires `read_bytes` and `write_bytes`.
pub fn parse_io(s: &str) -> Result<PidIo> {
    let mut out = PidIo::default();
    let mut seen = 0;
    for line in s.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let Ok(v) = v.trim().parse::<u64>() else {
            continue;
        };
        match k {
            "rchar" => out.rchar = v,
            "wchar" => out.wchar = v,
            "read_bytes" => {
                out.read_bytes = v;
                seen += 1;
            }
            "write_bytes" => {
                out.write_bytes = v;
                seen += 1;
            }
            "cancelled_write_bytes" => out.cancelled_write_bytes = v,
            _ => {}
        }
    }
    if seen < 2 {
        return Err(Error::parse("io", "missing read_bytes/write_bytes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_stat() {
        let s = "cpu  10 2 3 80 5 0 1 0 0 0\ncpu0 5 1 1 40 2 0 0 0 0 0\ncpu1 5 1 2 40 3 0 1 0 0 0\n\
                 intr 1 2\nctxt 3\nbtime 1700000000\nprocesses 9\nprocs_running 2\nprocs_blocked 1\n";
        let st = parse_system_stat(s).unwrap();
        assert_eq!(st.cpu_count, 2);
        assert_eq!(st.cpu.total(), 101);
        assert_eq!(st.cpu.busy(), 16);
        assert_eq!(st.btime, Some(1_700_000_000));
        assert_eq!(st.procs_running, Some(2));
        assert!(parse_system_stat("intr 1\n").is_err());
        assert!(parse_system_stat("cpu 1 2\n").is_err());
    }

    #[test]
    fn meminfo() {
        let m = parse_meminfo("MemTotal:  1000 kB\nMemFree: 100 kB\nMemAvailable: 500 kB\nweird\n")
            .unwrap();
        assert_eq!(m.total, 1_024_000);
        assert_eq!(m.available, 512_000);
        assert!(parse_meminfo("MemFree: 1 kB\n").is_err());
        let old = parse_meminfo("MemTotal: 10 kB\nMemFree: 1 kB\nCached: 2 kB\n").unwrap();
        assert_eq!(old.available, 3 * 1024);
    }

    #[test]
    fn uptime() {
        assert_eq!(parse_uptime("1000.50 1900.00\n").unwrap(), 1000.5);
        assert!(parse_uptime("").is_err());
        assert!(parse_uptime("-1 2").is_err());
        assert!(parse_uptime("NaN 2").is_err());
    }

    #[test]
    fn pressure() {
        let p = parse_pressure(
            "some avg10=0.60 avg60=0.15 avg300=0.03 total=149840\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        assert_eq!(p.some.avg10, 0.60);
        assert_eq!(p.some.total_us, 149_840);
        assert_eq!(p.full.unwrap().total_us, 0);
        assert!(parse_pressure("").is_err());
        assert!(parse_pressure("some avg10=x avg60=0 avg300=0 total=0").is_err());
        assert!(parse_pressure("some avg10=1").is_err());
    }

    #[test]
    fn io() {
        let io = parse_io(
            "rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: 4096\nwrite_bytes: 8192\n\
             cancelled_write_bytes: 0\n",
        )
        .unwrap();
        assert_eq!(io.read_bytes, 4096);
        assert_eq!(io.write_bytes, 8192);
        assert!(parse_io("rchar: 1\n").is_err());
    }
}
