//! SQLite persistence: the audit log and on-disk history.
//!
//! Storage policy:
//!
//! * **History.** Every 10 s the sampler stores one sample for the union of
//!   the top 64 processes by CPU and the top 64 by RSS, the processes a user
//!   is likely to ask about later. The `procs` table keeps each stored
//!   process's name, owner and command line, and its exit time once it
//!   disappears, so the history of a process that has exited can still be
//!   shown. Samples and processes older than 24 h are pruned.
//! * **Audit.** One row per action attempt (including refusals, dry runs and
//!   undos), kept 30 days. The full [`AuditEntry`] is stored as JSON next to
//!   the indexed columns used for filtering.
//!
//! The database runs in WAL mode so audit writes from client threads and
//! history writes from the sampler do not block readers.

use jabz_core::protocol::{AuditEntry, AuditQueryParams, ProcInfo, Sample, Snapshot};
use jabz_core::rules::{HistoryRow, Metrics, Observation};
use jabz_core::ProcId;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::Path;

/// Default and maximum `audit.query` result sizes.
pub const AUDIT_DEFAULT_LIMIT: u32 = 100;
/// Upper bound for `audit.query` `limit`.
pub const AUDIT_MAX_LIMIT: u32 = 10_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms       INTEGER NOT NULL,
    actor_uid   INTEGER NOT NULL,
    actor_name  TEXT NOT NULL,
    via         TEXT NOT NULL,
    target_pid  INTEGER NOT NULL,
    target_uid  INTEGER NOT NULL,
    action      TEXT NOT NULL,
    status      TEXT NOT NULL,
    entry       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts_ms);
CREATE TABLE IF NOT EXISTS procs (
    pid          INTEGER NOT NULL,
    start_time   INTEGER NOT NULL,
    name         TEXT NOT NULL,
    uid          INTEGER NOT NULL,
    user         TEXT NOT NULL,
    cmdline      TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    exited_at_ms INTEGER,
    PRIMARY KEY (pid, start_time)
);
CREATE TABLE IF NOT EXISTS samples (
    pid        INTEGER NOT NULL,
    start_time INTEGER NOT NULL,
    ts_ms      INTEGER NOT NULL,
    cpu_pct    REAL NOT NULL,
    rss        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS samples_proc ON samples(pid, start_time, ts_ms);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts_ms);
";

/// Columns added after the first schema (M4, for rule backtests). Added with
/// `ALTER TABLE` when missing, so databases written by older versions keep
/// working; their rows read these columns as NULL (unknown).
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    ("samples", "threads", "INTEGER"),
    ("samples", "fds", "INTEGER"),
    ("samples", "io_read_bps", "REAL"),
    ("samples", "io_write_bps", "REAL"),
    ("procs", "comm", "TEXT"),
    ("procs", "cgroup", "TEXT"),
    ("procs", "unit", "TEXT"),
    ("procs", "protected", "INTEGER"),
];

/// A stored process (row of `procs`).
#[derive(Debug, Clone, PartialEq)]
pub struct StoredProc {
    /// Identity.
    pub id: ProcId,
    /// Display name.
    pub name: String,
    /// Owner.
    pub uid: u32,
    /// Owner name.
    pub user: String,
    /// Command line.
    pub cmdline: String,
    /// Last time it was seen alive.
    pub last_seen_ms: u64,
    /// When it was first noticed missing.
    pub exited_at_ms: Option<u64>,
}

/// One sample with its process identity (for backtests).
#[derive(Debug, Clone, PartialEq)]
pub struct StoredSample {
    /// Process.
    pub id: ProcId,
    /// The sample.
    pub sample: Sample,
}

/// The SQLite connection. Not `Sync`; the daemon wraps it in a `Mutex`.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn u64_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// The processes stored on each history write: the union of the top `n` by
/// CPU and the top `n` by RSS (each process once), in snapshot order.
pub fn select_for_storage(snap: &Snapshot, n: usize) -> Vec<&ProcInfo> {
    let mut by_cpu: Vec<&ProcInfo> = snap.procs.iter().collect();
    by_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
    let mut by_rss: Vec<&ProcInfo> = snap.procs.iter().collect();
    by_rss.sort_by_key(|p| std::cmp::Reverse(p.rss));
    let chosen: HashSet<ProcId> = by_cpu
        .iter()
        .take(n)
        .chain(by_rss.iter().take(n))
        .map(|p| p.id)
        .collect();
    snap.procs
        .iter()
        .filter(|p| chosen.contains(&p.id))
        .collect()
}

impl Store {
    /// Opens (creating if needed) the database at `path`.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn)
    }

    /// Opens the database at `path`, degrading instead of failing:
    ///
    /// * a file that is not a database or is corrupt is moved aside to
    ///   `<path>.corrupt-<ms>` (with its `-wal`/`-shm`) and a fresh one is
    ///   created;
    /// * if the database still cannot be opened (locked by another process
    ///   for longer than the busy timeout, unwritable directory, ...), an
    ///   in-memory database is used so the daemon still serves, acts and
    ///   audits; nothing persists across a restart then.
    ///
    /// Returns the store and, when it degraded, a description for the log.
    /// Fails only if even the in-memory database cannot be created.
    pub fn open_or_recover(path: &Path) -> rusqlite::Result<(Self, Option<String>)> {
        let first = match Self::open(path) {
            Ok(s) => return Ok((s, None)),
            Err(e) => e,
        };
        let corrupt = matches!(
            first.sqlite_error_code(),
            Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt)
        );
        let mut note = format!("cannot open {}: {first}", path.display());
        if corrupt {
            let aside = path.with_extension(format!("db.corrupt-{}", crate::now_ms()));
            match std::fs::rename(path, &aside) {
                Ok(()) => {
                    for ext in ["-wal", "-shm"] {
                        let mut from = path.as_os_str().to_owned();
                        from.push(ext);
                        let mut to = aside.as_os_str().to_owned();
                        to.push(ext);
                        let _ = std::fs::rename(from, to);
                    }
                    note.push_str(&format!("; moved it to {}", aside.display()));
                    match Self::open(path) {
                        Ok(s) => return Ok((s, Some(note))),
                        Err(e) => note.push_str(&format!("; a fresh database failed too: {e}")),
                    }
                }
                Err(e) => note.push_str(&format!("; cannot move it aside: {e}")),
            }
        }
        note.push_str("; using an in-memory database (history and audit will not persist)");
        Ok((Self::open_in_memory()?, Some(note)))
    }

    /// An in-memory database (tests).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(SCHEMA)?;
        for (table, column, ty) in ADDED_COLUMNS {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let exists = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .iter()
                .any(|c| c == column);
            drop(stmt);
            if !exists {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
            }
        }
        Ok(Self { conn })
    }

    /// Appends an audit entry and returns its ID (`entry.id` is ignored).
    pub fn insert_audit(&mut self, entry: &AuditEntry) -> rusqlite::Result<u64> {
        let json = serde_json::to_string(entry)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let status = match &entry.result {
            jabz_core::protocol::AuditResult::Ok { .. } => "ok",
            jabz_core::protocol::AuditResult::Refused { .. } => "refused",
            jabz_core::protocol::AuditResult::Failed { .. } => "failed",
        };
        self.conn.execute(
            "INSERT INTO audit (ts_ms, actor_uid, actor_name, via, target_pid, target_uid, action, status, entry)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                i64_of(entry.ts_ms),
                entry.actor.uid,
                entry.actor.name,
                entry.actor.via.to_string(),
                entry.target.id.pid,
                entry.target.uid,
                entry.action.kind(),
                status,
                json
            ],
        )?;
        Ok(u64_of(self.conn.last_insert_rowid()))
    }

    /// Audit entries matching `q`, newest first. `visible_to` restricts the
    /// result to entries whose actor or target belongs to that UID.
    pub fn query_audit(
        &self,
        q: &AuditQueryParams,
        visible_to: Option<u32>,
    ) -> rusqlite::Result<Vec<AuditEntry>> {
        let limit = q
            .limit
            .unwrap_or(AUDIT_DEFAULT_LIMIT)
            .clamp(1, AUDIT_MAX_LIMIT);
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, entry FROM audit
             WHERE ts_ms >= ?1
               AND (?2 IS NULL OR actor_name = ?2 OR via = ?2)
               AND (?3 IS NULL OR actor_uid = ?3 OR target_uid = ?3)
             ORDER BY id DESC LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![
                i64_of(q.since_ms.unwrap_or(0)),
                q.actor,
                visible_to,
                i64::from(limit)
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (id, json) = row?;
            // A row that no longer parses (schema drift) is skipped, not fatal.
            if let Ok(mut e) = serde_json::from_str::<AuditEntry>(&json) {
                e.id = u64_of(id);
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Stores one sample for each of `selected`, refreshes their `procs`
    /// rows and marks stored processes missing from `snap` as exited.
    pub fn write_samples(
        &mut self,
        snap: &Snapshot,
        selected: &[&ProcInfo],
    ) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO samples (pid, start_time, ts_ms, cpu_pct, rss, threads, fds, io_read_bps, io_write_bps)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let mut upsert = tx.prepare_cached(
                "INSERT INTO procs (pid, start_time, name, uid, user, cmdline, first_seen_ms, last_seen_ms,
                                    comm, cgroup, unit, protected)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(pid, start_time) DO UPDATE SET
                   name = excluded.name, cmdline = excluded.cmdline,
                   last_seen_ms = excluded.last_seen_ms, exited_at_ms = NULL,
                   comm = excluded.comm, cgroup = excluded.cgroup, unit = excluded.unit,
                   protected = excluded.protected",
            )?;
            let ts = i64_of(snap.ts_ms);
            for p in selected {
                let st = i64_of(p.id.start_time);
                ins.execute(params![
                    p.id.pid,
                    st,
                    ts,
                    p.cpu_pct,
                    i64_of(p.rss),
                    p.num_threads,
                    p.fd_count,
                    p.io_read_bps,
                    p.io_write_bps
                ])?;
                let protected = p.protected.is_some() || p.is_kernel_thread;
                upsert.execute(params![
                    p.id.pid, st, p.name, p.uid, p.user, p.cmdline, ts, p.comm, p.cgroup, p.unit,
                    protected
                ])?;
            }
            let alive: HashSet<ProcId> = snap.procs.iter().map(|p| p.id).collect();
            let mut live =
                tx.prepare_cached("SELECT pid, start_time FROM procs WHERE exited_at_ms IS NULL")?;
            let stored: Vec<ProcId> = live
                .query_map([], |r| Ok(ProcId::new(r.get(0)?, u64_of(r.get(1)?))))?
                .collect::<rusqlite::Result<_>>()?;
            let mut exited = tx.prepare_cached(
                "UPDATE procs SET exited_at_ms = ?3 WHERE pid = ?1 AND start_time = ?2",
            )?;
            for id in stored.into_iter().filter(|id| !alive.contains(id)) {
                exited.execute(params![id.pid, i64_of(id.start_time), ts])?;
            }
        }
        tx.commit()
    }

    /// Stored samples of `id` with `since_ms <= ts_ms < until_ms`, oldest first.
    pub fn samples(
        &self,
        id: ProcId,
        since_ms: u64,
        until_ms: u64,
    ) -> rusqlite::Result<Vec<Sample>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ts_ms, cpu_pct, rss FROM samples
             WHERE pid = ?1 AND start_time = ?2 AND ts_ms >= ?3 AND ts_ms < ?4 ORDER BY ts_ms",
        )?;
        let rows = stmt.query_map(
            params![
                id.pid,
                i64_of(id.start_time),
                i64_of(since_ms),
                i64_of(until_ms)
            ],
            |r| {
                Ok(Sample {
                    ts_ms: u64_of(r.get(0)?),
                    cpu_pct: r.get(1)?,
                    rss: u64_of(r.get(2)?),
                })
            },
        )?;
        rows.collect()
    }

    /// Every stored sample since `since_ms`, ordered by time (for backtests).
    pub fn all_samples(&self, since_ms: u64) -> rusqlite::Result<Vec<StoredSample>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT pid, start_time, ts_ms, cpu_pct, rss FROM samples WHERE ts_ms >= ?1 ORDER BY ts_ms, pid",
        )?;
        let rows = stmt.query_map(params![i64_of(since_ms)], |r| {
            Ok(StoredSample {
                id: ProcId::new(r.get(0)?, u64_of(r.get(1)?)),
                sample: Sample {
                    ts_ms: u64_of(r.get(2)?),
                    cpu_pct: r.get(3)?,
                    rss: u64_of(r.get(4)?),
                },
            })
        })?;
        rows.collect()
    }

    /// Every stored sample since `since_ms` joined with its process, as rule
    /// observations ordered by time (for backtests). At most `limit` rows.
    /// `mem_total` (bytes) gives `rss_pct`. Rows written before M4 have no
    /// fds/io (unknown, so conditions on them never hold), no thread count
    /// (0) and no protection flag; they are treated as protected, so a
    /// backtest never reports a firing the live engine would refuse.
    pub fn history_rows(
        &self,
        since_ms: u64,
        mem_total: u64,
        limit: usize,
    ) -> rusqlite::Result<Vec<HistoryRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT s.pid, s.start_time, s.ts_ms, s.cpu_pct, s.rss, s.threads, s.fds,
                    s.io_read_bps, s.io_write_bps,
                    p.name, p.uid, p.user, p.cmdline, p.comm, p.cgroup, p.unit, p.protected
             FROM samples s JOIN procs p ON p.pid = s.pid AND p.start_time = s.start_time
             WHERE s.ts_ms >= ?1 ORDER BY s.ts_ms, s.pid LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![i64_of(since_ms), i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| {
                let rss = u64_of(r.get(4)?);
                let name: String = r.get(9)?;
                let cmdline: String = r.get(12)?;
                let comm: Option<String> = r.get(13)?;
                Ok(HistoryRow {
                    ts_ms: u64_of(r.get(2)?),
                    obs: Observation {
                        brief: jabz_core::protocol::ProcBrief {
                            id: ProcId::new(r.get(0)?, u64_of(r.get(1)?)),
                            name: name.clone(),
                            uid: r.get(10)?,
                            user: r.get(11)?,
                            rss,
                        },
                        comm: comm.unwrap_or(name),
                        exe: cmdline.split(' ').next().unwrap_or("").to_owned(),
                        cgroup: r.get(14)?,
                        unit: r.get(15)?,
                        protected: r.get::<_, Option<bool>>(16)?.unwrap_or(true),
                        metrics: Metrics {
                            cpu_pct: r.get(3)?,
                            rss,
                            rss_pct: if mem_total > 0 {
                                rss as f64 * 100.0 / mem_total as f64
                            } else {
                                0.0
                            },
                            threads: r.get::<_, Option<u32>>(5)?.unwrap_or(0),
                            fds: r.get(6)?,
                            io_read_bps: r.get(7)?,
                            io_write_bps: r.get(8)?,
                        },
                    },
                })
            },
        )?;
        rows.collect()
    }

    /// The `procs` row of `id`.
    pub fn proc(&self, id: ProcId) -> rusqlite::Result<Option<StoredProc>> {
        self.conn
            .query_row(
                "SELECT name, uid, user, cmdline, last_seen_ms, exited_at_ms FROM procs
                 WHERE pid = ?1 AND start_time = ?2",
                params![id.pid, i64_of(id.start_time)],
                |r| {
                    Ok(StoredProc {
                        id,
                        name: r.get(0)?,
                        uid: r.get(1)?,
                        user: r.get(2)?,
                        cmdline: r.get(3)?,
                        last_seen_ms: u64_of(r.get(4)?),
                        exited_at_ms: r.get::<_, Option<i64>>(5)?.map(u64_of),
                    })
                },
            )
            .optional()
    }

    /// Deletes history older than `history_before_ms` and audit entries
    /// older than `audit_before_ms`.
    pub fn prune(&mut self, history_before_ms: u64, audit_before_ms: u64) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM samples WHERE ts_ms < ?1",
            params![i64_of(history_before_ms)],
        )?;
        tx.execute(
            "DELETE FROM procs WHERE last_seen_ms < ?1",
            params![i64_of(history_before_ms)],
        )?;
        tx.execute(
            "DELETE FROM audit WHERE ts_ms < ?1",
            params![i64_of(audit_before_ms)],
        )?;
        tx.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jabz_core::protocol::{
        Action, ActionOutcome, Actor, AuditResult, ErrorCode, ProcBrief, RpcError, Via,
    };

    fn proc(pid: i32, cpu: f64, rss: u64) -> ProcInfo {
        ProcInfo {
            id: ProcId::new(pid, 1000 + pid as u64),
            ppid: 1,
            pgrp: pid,
            session: pid,
            uid: 1000,
            user: "alice".into(),
            comm: format!("p{pid}"),
            name: format!("p{pid}"),
            cmdline: format!("/bin/p{pid}"),
            state: 'S',
            nice: 0,
            priority: 20,
            num_threads: 1,
            cpu_pct: cpu,
            rss,
            vms: rss * 2,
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

    fn snap(ts_ms: u64, procs: Vec<ProcInfo>) -> Snapshot {
        Snapshot {
            ts_ms,
            procs,
            ..Snapshot::default()
        }
    }

    fn entry(ts_ms: u64, uid: u32, via: Via, target_uid: u32) -> AuditEntry {
        AuditEntry {
            id: 0,
            ts_ms,
            actor: Actor {
                uid,
                name: format!("u{uid}"),
                via,
            },
            action: Action::Renice { nice: 5 },
            target: ProcBrief {
                id: ProcId::new(10, 1),
                name: "x".into(),
                uid: target_uid,
                user: "t".into(),
                rss: 0,
            },
            result: AuditResult::Ok {
                outcome: ActionOutcome::Applied,
            },
            dry_run: false,
            undo_of: None,
        }
    }

    #[test]
    fn storage_selection_is_union_of_top_cpu_and_rss() {
        let s = snap(
            0,
            vec![
                proc(1, 90.0, 10),
                proc(2, 1.0, 9000),
                proc(3, 50.0, 20),
                proc(4, 0.0, 5000),
                proc(5, 0.5, 1),
            ],
        );
        let pids: Vec<i32> = select_for_storage(&s, 2).iter().map(|p| p.id.pid).collect();
        assert_eq!(pids, vec![1, 2, 3, 4]);
        assert_eq!(select_for_storage(&s, 64).len(), 5);
    }

    #[test]
    fn audit_insert_query_and_filters() {
        let mut st = Store::open_in_memory().unwrap();
        let a = st.insert_audit(&entry(100, 1000, Via::Cli, 1000)).unwrap();
        let b = st.insert_audit(&entry(200, 0, Via::Gui, 0)).unwrap();
        let mut refused = entry(300, 1001, Via::Rule("hog".into()), 1000);
        refused.result = AuditResult::Refused {
            error: RpcError::new(ErrorCode::Protected, "no"),
        };
        let c = st.insert_audit(&refused).unwrap();
        assert!(a < b && b < c);

        let all = st.query_audit(&AuditQueryParams::default(), None).unwrap();
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![c, b, a]);
        assert_eq!(all[0].result, refused.result);

        let q = |since, limit, actor: Option<&str>| AuditQueryParams {
            since_ms: since,
            limit,
            actor: actor.map(str::to_owned),
        };
        assert_eq!(
            st.query_audit(&q(Some(200), None, None), None)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            st.query_audit(&q(None, Some(1), None), None).unwrap()[0].id,
            c
        );
        assert_eq!(
            st.query_audit(&q(None, None, Some("gui")), None).unwrap()[0].id,
            b
        );
        assert_eq!(
            st.query_audit(&q(None, None, Some("rule:hog")), None)
                .unwrap()[0]
                .id,
            c
        );
        assert_eq!(
            st.query_audit(&q(None, None, Some("u1000")), None).unwrap()[0].id,
            a
        );
        // uid 1000 sees its own action and the rule's action on its process.
        let mine = st
            .query_audit(&AuditQueryParams::default(), Some(1000))
            .unwrap();
        assert_eq!(mine.iter().map(|e| e.id).collect::<Vec<_>>(), vec![c, a]);
    }

    #[test]
    fn samples_exits_and_pruning() {
        let mut st = Store::open_in_memory().unwrap();
        let s1 = snap(1_000, vec![proc(1, 5.0, 100), proc(2, 1.0, 200)]);
        st.write_samples(&s1, &select_for_storage(&s1, 64)).unwrap();
        let s2 = snap(11_000, vec![proc(1, 6.0, 150)]);
        st.write_samples(&s2, &select_for_storage(&s2, 64)).unwrap();

        let p1 = proc(1, 0.0, 0).id;
        let p2 = proc(2, 0.0, 0).id;
        let h = st.samples(p1, 0, u64::MAX).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].ts_ms, h[1].rss), (1_000, 150));
        assert_eq!(st.samples(p1, 5_000, u64::MAX).unwrap().len(), 1);
        assert_eq!(st.proc(p1).unwrap().unwrap().exited_at_ms, None);
        let gone = st.proc(p2).unwrap().unwrap();
        assert_eq!(gone.exited_at_ms, Some(11_000));
        assert_eq!(gone.name, "p2");
        assert_eq!(st.samples(p2, 0, u64::MAX).unwrap().len(), 1);
        assert_eq!(st.all_samples(0).unwrap().len(), 3);

        st.insert_audit(&entry(500, 0, Via::Cli, 0)).unwrap();
        st.prune(5_000, 1_000).unwrap();
        assert_eq!(st.samples(p1, 0, u64::MAX).unwrap().len(), 1);
        assert!(st.proc(p2).unwrap().is_none());
        assert!(st
            .query_audit(&AuditQueryParams::default(), None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn history_rows_feed_backtests() {
        let mut st = Store::open_in_memory().unwrap();
        let mut a = proc(1, 50.0, 1 << 30);
        a.fd_count = Some(7);
        a.io_write_bps = Some(10.0);
        a.num_threads = 3;
        a.unit = Some("app.scope".into());
        let mut b = proc(2, 1.0, 10);
        b.protected = Some(jabz_core::protocol::ProtectedReason::Init);
        let s1 = snap(1_000, vec![a, b]);
        st.write_samples(&s1, &select_for_storage(&s1, 64)).unwrap();
        let rows = st.history_rows(0, 4 << 30, 100).unwrap();
        assert_eq!(rows.len(), 2);
        let r = &rows[0];
        assert_eq!(r.ts_ms, 1_000);
        assert_eq!(r.obs.brief.name, "p1");
        assert_eq!(r.obs.comm, "p1");
        assert_eq!(r.obs.exe, "/bin/p1");
        assert_eq!(r.obs.unit.as_deref(), Some("app.scope"));
        assert!(!r.obs.protected);
        assert_eq!(r.obs.metrics.fds, Some(7));
        assert_eq!(r.obs.metrics.threads, 3);
        assert_eq!(r.obs.metrics.io_write_bps, Some(10.0));
        assert_eq!(r.obs.metrics.io_read_bps, None);
        assert!((r.obs.metrics.rss_pct - 25.0).abs() < 1e-9);
        assert!(rows[1].obs.protected);
        assert_eq!(st.history_rows(0, 0, 1).unwrap().len(), 1, "limit");
    }

    #[test]
    fn old_databases_are_migrated() {
        let dir = std::env::temp_dir().join(format!("jabzd-store-mig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        let _ = std::fs::remove_file(&path);
        {
            // The M3 schema, with one row.
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE procs (pid INTEGER NOT NULL, start_time INTEGER NOT NULL,
                   name TEXT NOT NULL, uid INTEGER NOT NULL, user TEXT NOT NULL,
                   cmdline TEXT NOT NULL, first_seen_ms INTEGER NOT NULL,
                   last_seen_ms INTEGER NOT NULL, exited_at_ms INTEGER,
                   PRIMARY KEY (pid, start_time));
                 CREATE TABLE samples (pid INTEGER NOT NULL, start_time INTEGER NOT NULL,
                   ts_ms INTEGER NOT NULL, cpu_pct REAL NOT NULL, rss INTEGER NOT NULL);
                 INSERT INTO procs VALUES (5, 9, 'old', 1000, 'alice', '/bin/old', 1, 1, NULL);
                 INSERT INTO samples VALUES (5, 9, 1, 2.0, 100);",
            )
            .unwrap();
        }
        let mut st = Store::open(&path).unwrap();
        let rows = st.history_rows(0, 1000, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].obs.protected,
            "unknown protection is treated as protected"
        );
        assert_eq!(rows[0].obs.metrics.fds, None);
        assert_eq!(rows[0].obs.comm, "old");
        // New writes work on the migrated schema.
        let s = snap(2_000, vec![proc(1, 1.0, 1)]);
        st.write_samples(&s, &select_for_storage(&s, 64)).unwrap();
        assert_eq!(st.history_rows(0, 1000, 10).unwrap().len(), 2);
        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn database_file_persists() {
        let dir = std::env::temp_dir().join(format!("jabzd-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        {
            let mut st = Store::open(&path).unwrap();
            st.insert_audit(&entry(1, 0, Via::Cli, 0)).unwrap();
        }
        let st = Store::open(&path).unwrap();
        assert_eq!(
            st.query_audit(&AuditQueryParams::default(), None)
                .unwrap()
                .len(),
            1
        );
        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
