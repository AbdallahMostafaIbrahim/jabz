//! Hand-written `/proc` parsers (no procfs crate).
//!
//! `/proc` is a pseudo-filesystem: every read asks the kernel to format the
//! current state of a process into text. Two consequences shape this module:
//!
//! * **Every read is fallible.** A process can exit between reading its `stat`
//!   and its `status`. A vanished process surfaces as [`Error::Gone`]; a file
//!   restricted to its owner (e.g. `io`, `fd/`) surfaces as
//!   [`Error::PermissionDenied`], which callers turn into a missing field.
//! * **Content is untrusted.** The `comm` field is chosen by the process itself
//!   and may contain spaces, parentheses or invalid UTF-8, so the parsers never
//!   panic and decode text lossily.
//!
//! The parsers are pure functions over text (`parse_*`) so they can be unit
//! tested; [`ProcFs`] binds them to a root directory, `/proc` by default or a
//! fixture directory in tests.

mod cgroup;
mod stat;
mod statm;
mod status;
mod system;

pub use cgroup::{parse_cgroup, unified_path, unit_from_cgroup, user_manager_uid, CgroupEntry};
pub use stat::{parse_stat, PidStat, PF_KTHREAD};
pub use statm::{parse_statm, Statm};
pub use status::{parse_status, PidStatus};
pub use system::{
    parse_io, parse_meminfo, parse_pressure, parse_system_stat, parse_uptime, CpuTimes, MemInfo,
    PidIo, Pressure, PressureKind, PsiLine, SystemStat,
};

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// Kernel clock ticks per second (`USER_HZ`), the unit of the time fields in
/// `/proc/<pid>/stat` and `/proc/stat`. Almost always 100.
pub fn clock_ticks() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as u64
    } else {
        100
    }
}

/// Size of a memory page in bytes, the unit of `statm` and `stat` field 24.
pub fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if v > 0 {
        v as u64
    } else {
        4096
    }
}

/// A proc filesystem rooted at some directory (default `/proc`).
#[derive(Debug, Clone)]
pub struct ProcFs {
    root: PathBuf,
}

impl Default for ProcFs {
    fn default() -> Self {
        Self::new("/proc")
    }
}

impl ProcFs {
    /// A proc filesystem rooted at `root` (a fixture directory in tests).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn pid_path(&self, pid: i32, file: &str) -> PathBuf {
        let mut p = self.root.join(pid.to_string());
        if !file.is_empty() {
            p.push(file);
        }
        p
    }

    /// Reads a per-process file as (lossy) UTF-8. `ENOENT`/`ESRCH` mean the
    /// process is gone.
    fn read_pid(&self, pid: i32, file: &str) -> Result<String> {
        let bytes = std::fs::read(self.pid_path(pid, file))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads a per-process file into `buf` (cleared first). Unlike
    /// `std::fs::read` this skips the size probe (`statx` + `lseek`), which
    /// matters because the sampler reads two files per process per sweep:
    /// one `openat`, two `read`s and a `close` per file.
    pub fn read_pid_into(&self, pid: i32, file: &str, buf: &mut Vec<u8>) -> Result<()> {
        use std::io::Read;
        buf.clear();
        let mut f = std::fs::File::open(self.pid_path(pid, file))?;
        let mut chunk = [0u8; 4096];
        loop {
            match f.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// `/proc/<pid>/stat` through a reusable buffer (see [`ProcFs::read_pid_into`]).
    pub fn stat_with(&self, pid: i32, buf: &mut Vec<u8>) -> Result<PidStat> {
        self.read_pid_into(pid, "stat", buf)?;
        parse_stat(&String::from_utf8_lossy(buf))
    }

    /// `/proc/<pid>/io` through a reusable buffer (see [`ProcFs::read_pid_into`]).
    pub fn io_with(&self, pid: i32, buf: &mut Vec<u8>) -> Result<PidIo> {
        self.read_pid_into(pid, "io", buf)?;
        parse_io(&String::from_utf8_lossy(buf))
    }

    /// Reads a system-wide file. Errors are plain I/O errors, never `Gone`.
    fn read_system(&self, file: &str) -> Result<String> {
        let bytes = std::fs::read(self.root.join(file)).map_err(Error::Io)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// PIDs of all processes (thread-group leaders): the numeric entries of
    /// the root directory. Threads live under `/proc/<pid>/task/` and are not
    /// listed here.
    pub fn pids(&self) -> Result<Vec<i32>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root).map_err(Error::Io)? {
            let Ok(entry) = entry else { continue };
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            {
                if pid > 0 {
                    out.push(pid);
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Thread IDs of a process (`/proc/<pid>/task/*`). Scheduling attributes
    /// such as nice value and CPU affinity are per thread on Linux.
    pub fn tasks(&self, pid: i32) -> Result<Vec<i32>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self.pid_path(pid, "task"))? {
            let Ok(entry) = entry else { continue };
            if let Some(tid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            {
                out.push(tid);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// `/proc/<pid>/stat`: scheduler state, parent, CPU times, start time.
    pub fn stat(&self, pid: i32) -> Result<PidStat> {
        parse_stat(&self.read_pid(pid, "stat")?)
    }

    /// `/proc/<pid>/status`: human-readable status including real/effective UIDs.
    pub fn status(&self, pid: i32) -> Result<PidStatus> {
        Ok(parse_status(&self.read_pid(pid, "status")?))
    }

    /// `/proc/<pid>/statm`: memory usage in pages.
    pub fn statm(&self, pid: i32) -> Result<Statm> {
        parse_statm(&self.read_pid(pid, "statm")?)
    }

    /// `/proc/<pid>/io`: I/O counters. Only readable by the owner or root.
    pub fn io(&self, pid: i32) -> Result<PidIo> {
        parse_io(&self.read_pid(pid, "io")?)
    }

    /// `/proc/<pid>/comm`: the 15-byte command name (`TASK_COMM_LEN - 1`).
    pub fn comm(&self, pid: i32) -> Result<String> {
        let s = self.read_pid(pid, "comm")?;
        Ok(s.strip_suffix('\n').unwrap_or(&s).to_owned())
    }

    /// `/proc/<pid>/cmdline`: the argument vector, NUL separated. Empty for
    /// kernel threads and zombies.
    pub fn cmdline(&self, pid: i32) -> Result<Vec<String>> {
        let bytes = std::fs::read(self.pid_path(pid, "cmdline"))?;
        Ok(parse_cmdline(&bytes))
    }

    /// `/proc/<pid>/cgroup`: control-group membership, one line per hierarchy.
    pub fn cgroup(&self, pid: i32) -> Result<Vec<CgroupEntry>> {
        Ok(parse_cgroup(&self.read_pid(pid, "cgroup")?))
    }

    /// Number of open file descriptors (entries of `/proc/<pid>/fd`). Only
    /// readable by the owner or root.
    pub fn fd_count(&self, pid: i32) -> Result<u32> {
        let n = std::fs::read_dir(self.pid_path(pid, "fd"))?.count();
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Number of environment variables (`/proc/<pid>/environ`, NUL separated).
    /// Only readable by the owner or root.
    pub fn environ_count(&self, pid: i32) -> Result<u32> {
        let bytes = std::fs::read(self.pid_path(pid, "environ"))?;
        let n = bytes.split(|b| *b == 0).filter(|s| !s.is_empty()).count();
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Owner UID of `/proc/<pid>`, a fallback when `status` is unreadable.
    pub fn owner_uid(&self, pid: i32) -> Result<u32> {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata(self.pid_path(pid, ""))?.uid())
    }

    /// `/proc/stat`: system-wide CPU time counters.
    pub fn system_stat(&self) -> Result<SystemStat> {
        parse_system_stat(&self.read_system("stat")?)
    }

    /// `/proc/meminfo`: system memory counters.
    pub fn meminfo(&self) -> Result<MemInfo> {
        parse_meminfo(&self.read_system("meminfo")?)
    }

    /// `/proc/uptime`: seconds since boot (`CLOCK_BOOTTIME`).
    pub fn uptime(&self) -> Result<f64> {
        parse_uptime(&self.read_system("uptime")?)
    }

    /// `/proc/pressure/<kind>`: pressure stall information. `Ok(None)` when the
    /// kernel was built without PSI.
    pub fn pressure(&self, kind: PressureKind) -> Result<Option<Pressure>> {
        match std::fs::read(self.root.join("pressure").join(kind.file_name())) {
            Ok(bytes) => parse_pressure(&String::from_utf8_lossy(&bytes)).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }
}

/// Splits a NUL-separated argument vector, decoding each argument lossily.
/// A trailing NUL does not produce an empty argument.
pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_splits_on_nul() {
        assert_eq!(
            parse_cmdline(b"/bin/sh\0-c\0echo hi\0"),
            vec!["/bin/sh", "-c", "echo hi"]
        );
        assert_eq!(parse_cmdline(b""), Vec::<String>::new());
        assert_eq!(parse_cmdline(b"\0"), Vec::<String>::new());
        // Processes that rewrite argv often drop the trailing NUL.
        assert_eq!(
            parse_cmdline(b"sshd: alice@pts/0"),
            vec!["sshd: alice@pts/0"]
        );
        // Invalid UTF-8 is replaced, not rejected.
        assert_eq!(parse_cmdline(b"a\xffb\0").len(), 1);
    }

    #[test]
    fn sysconf_values_are_sane() {
        assert!(clock_ticks() > 0);
        assert!(page_size() >= 4096);
    }
}
