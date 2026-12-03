//! `/proc/<pid>/stat` parser.
//!
//! The file is one line of space-separated fields (see `proc_pid_stat(5)`).
//! Field 2, `comm`, is wrapped in parentheses but is *not* escaped: a process
//! can name itself `a) (b` and inject fake fields. The only robust split is at
//! the **last** `)` in the line, because no later field can contain one.

use crate::error::{Error, Result};

/// `PF_KTHREAD` bit of the `flags` field (field 9): set for kernel threads.
pub const PF_KTHREAD: u64 = 0x0020_0000;

/// The fields of `/proc/<pid>/stat` that Jabz uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidStat {
    /// Field 1: process ID.
    pub pid: i32,
    /// Field 2: command name (up to 15 bytes, may contain spaces/parens).
    pub comm: String,
    /// Field 3: state (`R` running, `S` sleeping, `D` uninterruptible disk
    /// sleep, `T` stopped, `t` tracing stop, `Z` zombie, `I` idle kernel thread, ...).
    pub state: char,
    /// Field 4: parent PID (0 for PID 1 and kthreadd).
    pub ppid: i32,
    /// Field 5: process group ID.
    pub pgrp: i32,
    /// Field 6: session ID (the PID of the session leader).
    pub session: i32,
    /// Field 7: controlling terminal (encoded device number, 0 if none).
    pub tty_nr: i32,
    /// Field 9: kernel `PF_*` flags.
    pub flags: u64,
    /// Field 14: user-mode CPU time in clock ticks.
    pub utime: u64,
    /// Field 15: kernel-mode CPU time in clock ticks.
    pub stime: u64,
    /// Field 18: kernel priority (20 + nice for normal tasks, negative for real-time).
    pub priority: i64,
    /// Field 19: nice value, -20 (highest priority) to 19 (lowest).
    pub nice: i64,
    /// Field 20: number of threads.
    pub num_threads: i64,
    /// Field 22: start time in clock ticks since boot. Together with the PID
    /// this uniquely identifies a process across PID reuse.
    pub start_time: u64,
    /// Field 23: virtual memory size in bytes.
    pub vsize: u64,
    /// Field 24: resident set size in pages.
    pub rss_pages: i64,
    /// Field 39: CPU the task last ran on (absent on very old kernels).
    pub processor: Option<i32>,
}

impl PidStat {
    /// Total CPU time (user + system) in clock ticks.
    pub fn cpu_ticks(&self) -> u64 {
        self.utime.saturating_add(self.stime)
    }

    /// True for kernel threads: `PF_KTHREAD` set, or kthreadd (PID 2) and its children.
    pub fn is_kernel_thread(&self) -> bool {
        self.flags & PF_KTHREAD != 0 || self.pid == 2 || self.ppid == 2
    }
}

/// Parses the content of `/proc/<pid>/stat`.
pub fn parse_stat(s: &str) -> Result<PidStat> {
    let s = s.trim_end();
    let open = s
        .find('(')
        .ok_or_else(|| Error::parse("stat", "missing '('"))?;
    let close = s
        .rfind(')')
        .ok_or_else(|| Error::parse("stat", "missing ')'"))?;
    if close < open {
        return Err(Error::parse("stat", "')' before '('"));
    }
    let pid = s[..open]
        .trim()
        .parse::<i32>()
        .map_err(|_| Error::parse("stat", "bad pid"))?;
    let comm = s[open + 1..close].to_owned();
    // rest[0] is field 3; field n is rest[n - 3].
    let rest: Vec<&str> = s[close + 1..].split_ascii_whitespace().collect();
    let field = |n: usize| -> Result<&str> {
        rest.get(n - 3)
            .copied()
            .ok_or_else(|| Error::parse("stat", format!("missing field {n}")))
    };
    fn num<T: std::str::FromStr>(v: &str, n: usize) -> Result<T> {
        v.parse::<T>()
            .map_err(|_| Error::parse("stat", format!("field {n} is not a number: {v:?}")))
    }
    let state = field(3)?
        .chars()
        .next()
        .ok_or_else(|| Error::parse("stat", "empty state"))?;
    Ok(PidStat {
        pid,
        comm,
        state,
        ppid: num(field(4)?, 4)?,
        pgrp: num(field(5)?, 5)?,
        session: num(field(6)?, 6)?,
        tty_nr: num(field(7)?, 7)?,
        flags: num(field(9)?, 9)?,
        utime: num(field(14)?, 14)?,
        stime: num(field(15)?, 15)?,
        priority: num(field(18)?, 18)?,
        nice: num(field(19)?, 19)?,
        num_threads: num(field(20)?, 20)?,
        start_time: num(field(22)?, 22)?,
        vsize: num(field(23)?, 23)?,
        rss_pages: num(field(24)?, 24)?,
        processor: field(39).ok().and_then(|v| v.parse().ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAT: &str = "464 (cat) R 366 366 366 34816 366 4194304 101 0 0 0 3 4 0 0 20 0 1 0 609 \
        3362816 417 18446744073709551615 94666435592192 94666435609777 140721200448112 0 0 0 0 \
        0 0 0 0 0 17 12 0 0 0 0 0 94666435623568 94666435625064 94666727137280 \
        140721200455638 140721200455658 140721200455658 140721200459755 0\n";

    #[test]
    fn parses_a_real_line() {
        let st = parse_stat(CAT).unwrap();
        assert_eq!(st.pid, 464);
        assert_eq!(st.comm, "cat");
        assert_eq!(st.state, 'R');
        assert_eq!(st.ppid, 366);
        assert_eq!(st.session, 366);
        assert_eq!(st.utime, 3);
        assert_eq!(st.stime, 4);
        assert_eq!(st.cpu_ticks(), 7);
        assert_eq!(st.priority, 20);
        assert_eq!(st.nice, 0);
        assert_eq!(st.num_threads, 1);
        assert_eq!(st.start_time, 609);
        assert_eq!(st.vsize, 3_362_816);
        assert_eq!(st.rss_pages, 417);
        assert_eq!(st.processor, Some(12));
        assert!(!st.is_kernel_thread());
    }

    #[test]
    fn comm_with_parens_and_spaces_splits_at_last_paren() {
        let line = CAT.replacen("(cat)", "(a) (b) S 9 9)", 1);
        let st = parse_stat(&line).unwrap();
        assert_eq!(st.comm, "a) (b) S 9 9");
        assert_eq!(st.state, 'R');
        assert_eq!(st.ppid, 366);
        assert_eq!(st.start_time, 609);
    }

    #[test]
    fn empty_comm_is_fine() {
        let st = parse_stat(&CAT.replacen("(cat)", "()", 1)).unwrap();
        assert_eq!(st.comm, "");
    }

    #[test]
    fn kernel_thread_flag() {
        let line = CAT.replacen("4194304", "2129984", 1); // 0x208040 includes PF_KTHREAD
        assert!(parse_stat(&line).unwrap().is_kernel_thread());
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        for bad in [
            "",
            "garbage",
            "12 (x",
            "12 x) S",
            ")(",
            "x (y) S 1 2 3",
            "12 (y) S notanumber 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
            "12 (y)",
            "\u{fffd}(\u{fffd}) \u{fffd}",
        ] {
            assert!(parse_stat(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn truncated_after_rss_has_no_processor() {
        let fields: Vec<&str> = CAT.split(' ').take(24).collect();
        let st = parse_stat(&fields.join(" ")).unwrap();
        assert_eq!(st.processor, None);
        assert_eq!(st.rss_pages, 417);
    }
}
