//! Parent/child index over a snapshot.
//!
//! Every process except PID 1 and kthreadd (PID 2) has a parent (`ppid`).
//! When a parent exits, its children are *re-parented* to the nearest
//! "subreaper" ancestor or to PID 1, which is why killing a parent alone does
//! not kill its children (they become orphans). The tree answers the
//! questions the impact preview needs: who are the children, the whole
//! subtree, and the ancestors of a process.
//!
//! Snapshot data can be inconsistent (a process may be read before its
//! parent exits and after its new parent is assigned), so all traversals are
//! cycle-safe.

use crate::identity::ProcId;
use crate::protocol::ProcInfo;
use std::collections::{HashMap, HashSet, VecDeque};

/// Index over a slice of [`ProcInfo`].
#[derive(Debug)]
pub struct ProcTree<'a> {
    procs: &'a [ProcInfo],
    by_pid: HashMap<i32, usize>,
    children: HashMap<i32, Vec<usize>>,
}

impl<'a> ProcTree<'a> {
    /// Builds the index. Children are ordered by PID.
    pub fn new(procs: &'a [ProcInfo]) -> Self {
        let mut by_pid = HashMap::with_capacity(procs.len());
        for (i, p) in procs.iter().enumerate() {
            by_pid.insert(p.id.pid, i);
        }
        let mut children: HashMap<i32, Vec<usize>> = HashMap::new();
        for (i, p) in procs.iter().enumerate() {
            if p.ppid != p.id.pid && p.ppid > 0 {
                children.entry(p.ppid).or_default().push(i);
            }
        }
        for list in children.values_mut() {
            list.sort_by_key(|&i| procs[i].id.pid);
        }
        Self {
            procs,
            by_pid,
            children,
        }
    }

    /// Number of processes.
    pub fn len(&self) -> usize {
        self.procs.len()
    }

    /// True if there are no processes.
    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// All processes.
    pub fn procs(&self) -> &'a [ProcInfo] {
        self.procs
    }

    /// The process with `pid`, whatever its start time.
    pub fn get(&self, pid: i32) -> Option<&'a ProcInfo> {
        self.by_pid.get(&pid).map(|&i| &self.procs[i])
    }

    /// The process with exactly this identity (start time must match).
    pub fn get_id(&self, id: ProcId) -> Option<&'a ProcInfo> {
        self.get(id.pid).filter(|p| p.id == id)
    }

    /// Direct children of `pid`, ordered by PID.
    pub fn children(&self, pid: i32) -> Vec<&'a ProcInfo> {
        self.children
            .get(&pid)
            .map(|v| v.iter().map(|&i| &self.procs[i]).collect())
            .unwrap_or_default()
    }

    /// All descendants of `pid` (not including it), breadth first.
    pub fn descendants(&self, pid: i32) -> Vec<&'a ProcInfo> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut queue = VecDeque::from([pid]);
        while let Some(p) = queue.pop_front() {
            for &i in self.children.get(&p).into_iter().flatten() {
                let child = &self.procs[i];
                if seen.insert(child.id.pid) {
                    out.push(child);
                    queue.push_back(child.id.pid);
                }
            }
        }
        out
    }

    /// Ancestors of `pid`, parent first, ending at a root.
    pub fn ancestors(&self, pid: i32) -> Vec<&'a ProcInfo> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut cur = self.get(pid);
        while let Some(p) = cur {
            let Some(parent) = self.get(p.ppid) else {
                break;
            };
            if !seen.insert(parent.id.pid) {
                break;
            }
            out.push(parent);
            cur = Some(parent);
        }
        out
    }

    /// Processes whose parent is not in the snapshot (normally PID 1 and 2).
    pub fn roots(&self) -> Vec<&'a ProcInfo> {
        self.procs
            .iter()
            .filter(|p| p.ppid == p.id.pid || !self.by_pid.contains_key(&p.ppid))
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal ProcInfo for tests.
    pub(crate) fn proc(pid: i32, ppid: i32, name: &str) -> ProcInfo {
        ProcInfo {
            id: ProcId::new(pid, 100 + pid as u64),
            ppid,
            pgrp: pid,
            session: pid,
            uid: 1000,
            user: "alice".into(),
            comm: name.into(),
            name: name.into(),
            cmdline: String::new(),
            state: 'S',
            nice: 0,
            priority: 20,
            num_threads: 1,
            cpu_pct: 0.0,
            rss: 1024 * pid as u64,
            vms: 0,
            io_read_bps: None,
            io_write_bps: None,
            fd_count: None,
            cgroup: None,
            unit: None,
            started_at_ms: 0,
            is_kernel_thread: false,
            protected: None,
        }
    }

    fn pids(v: &[&ProcInfo]) -> Vec<i32> {
        v.iter().map(|p| p.id.pid).collect()
    }

    #[test]
    fn children_descendants_ancestors() {
        let procs = vec![
            proc(1, 0, "init"),
            proc(10, 1, "a"),
            proc(12, 10, "c"),
            proc(11, 10, "b"),
            proc(20, 11, "d"),
            proc(30, 1, "e"),
        ];
        let t = ProcTree::new(&procs);
        assert_eq!(t.len(), 6);
        assert_eq!(pids(&t.children(10)), vec![11, 12]);
        assert_eq!(pids(&t.descendants(10)), vec![11, 12, 20]);
        assert_eq!(pids(&t.ancestors(20)), vec![11, 10, 1]);
        assert_eq!(pids(&t.roots()), vec![1]);
        assert!(t.children(20).is_empty());
        assert!(t.get_id(ProcId::new(10, 110)).is_some());
        assert!(t.get_id(ProcId::new(10, 999)).is_none());
    }

    #[test]
    fn cycles_do_not_hang() {
        let procs = vec![proc(5, 6, "x"), proc(6, 5, "y"), proc(7, 7, "self")];
        let t = ProcTree::new(&procs);
        assert_eq!(pids(&t.descendants(5)), vec![6]);
        assert_eq!(pids(&t.ancestors(5)), vec![6]);
        assert!(t.descendants(7).is_empty());
        assert_eq!(pids(&t.roots()), vec![7]);
    }
}
