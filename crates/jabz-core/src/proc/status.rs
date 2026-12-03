//! `/proc/<pid>/status` parser.
//!
//! `status` is a `Key:\tvalue` listing. It is the easiest place to read the
//! process credentials: `Uid:` holds the real, effective, saved and
//! filesystem UIDs. Parsing is lenient: unknown keys are ignored and missing or
//! malformed values leave the field `None`, because the set of keys varies
//! between kernel versions and kernel threads have no `Vm*` lines.

/// The fields of `/proc/<pid>/status` that Jabz uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PidStatus {
    /// `Name:` (same as `comm`, with escaping of `\n` and `\\`).
    pub name: Option<String>,
    /// `PPid:`.
    pub ppid: Option<i32>,
    /// `Uid:` real, effective, saved set, filesystem.
    pub uid: Option<[u32; 4]>,
    /// `Gid:` real, effective, saved set, filesystem.
    pub gid: Option<[u32; 4]>,
    /// `Groups:` supplementary group IDs (empty list when the line is empty).
    pub groups: Option<Vec<u32>>,
    /// `VmSize:` in kB.
    pub vm_size_kb: Option<u64>,
    /// `VmRSS:` in kB.
    pub vm_rss_kb: Option<u64>,
    /// `VmSwap:` in kB.
    pub vm_swap_kb: Option<u64>,
    /// `Threads:`.
    pub threads: Option<u32>,
    /// `voluntary_ctxt_switches:` (the task blocked, e.g. waiting for I/O).
    pub voluntary_ctxt_switches: Option<u64>,
    /// `nonvoluntary_ctxt_switches:` (the scheduler preempted the task).
    pub nonvoluntary_ctxt_switches: Option<u64>,
}

impl PidStatus {
    /// Real UID (the user who started the process).
    pub fn real_uid(&self) -> Option<u32> {
        self.uid.map(|u| u[0])
    }
}

fn ids(v: &str) -> Option<[u32; 4]> {
    let mut it = v.split_ascii_whitespace().map(|x| x.parse::<u32>().ok());
    Some([it.next()??, it.next()??, it.next()??, it.next()??])
}

fn kb(v: &str) -> Option<u64> {
    v.split_ascii_whitespace().next()?.parse().ok()
}

/// Parses the content of `/proc/<pid>/status`. Never fails.
pub fn parse_status(s: &str) -> PidStatus {
    let mut out = PidStatus::default();
    for line in s.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Name" => out.name = Some(value.to_owned()),
            "PPid" => out.ppid = value.parse().ok(),
            "Uid" => out.uid = ids(value),
            "Gid" => out.gid = ids(value),
            "Groups" => {
                out.groups = value
                    .split_ascii_whitespace()
                    .map(|g| g.parse::<u32>().ok())
                    .collect::<Option<Vec<u32>>>()
            }
            "VmSize" => out.vm_size_kb = kb(value),
            "VmRSS" => out.vm_rss_kb = kb(value),
            "VmSwap" => out.vm_swap_kb = kb(value),
            "Threads" => out.threads = value.parse().ok(),
            "voluntary_ctxt_switches" => out.voluntary_ctxt_switches = value.parse().ok(),
            "nonvoluntary_ctxt_switches" => out.nonvoluntary_ctxt_switches = value.parse().ok(),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_keys() {
        let s = "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t1\n\
                 Uid:\t1000\t1001\t1002\t1003\nGid:\t100\t100\t100\t100\n\
                 VmSize:\t   10000 kB\nVmRSS:\t    5000 kB\nVmSwap:\t       0 kB\n\
                 Threads:\t3\nvoluntary_ctxt_switches:\t42\nnonvoluntary_ctxt_switches:\t7\n";
        let st = parse_status(s);
        assert_eq!(st.name.as_deref(), Some("bash"));
        assert_eq!(st.ppid, Some(1));
        assert_eq!(st.uid, Some([1000, 1001, 1002, 1003]));
        assert_eq!(st.real_uid(), Some(1000));
        assert_eq!(st.vm_rss_kb, Some(5000));
        assert_eq!(st.vm_swap_kb, Some(0));
        assert_eq!(st.threads, Some(3));
        assert_eq!(st.voluntary_ctxt_switches, Some(42));
        assert_eq!(st.groups, None);
    }

    #[test]
    fn parses_supplementary_groups() {
        let st = parse_status(
            "Uid:	1000	1000	1000	1000
Groups:	4 27 1001 
",
        );
        assert_eq!(st.groups, Some(vec![4, 27, 1001]));
        assert_eq!(
            parse_status(
                "Groups:	
"
            )
            .groups,
            Some(vec![])
        );
        assert_eq!(
            parse_status(
                "Groups:	4 x
"
            )
            .groups,
            None
        );
    }

    #[test]
    fn kernel_thread_has_no_vm_lines() {
        let st = parse_status("Name:\tkthreadd\nUid:\t0\t0\t0\t0\nThreads:\t1\n");
        assert_eq!(st.vm_rss_kb, None);
        assert_eq!(st.real_uid(), Some(0));
    }

    #[test]
    fn malformed_values_become_none() {
        let st = parse_status("Uid:\t1000\nThreads:\tlots\nVmRSS:\nno colon here\n:::\n");
        assert_eq!(st.uid, None);
        assert_eq!(st.threads, None);
        assert_eq!(st.vm_rss_kb, None);
    }
}
