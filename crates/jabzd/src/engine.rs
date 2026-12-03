//! The rules engine: rule files on disk, the live evaluator, execution of
//! decisions through [`RuleControl`], and the `rules.*` methods.
//!
//! # Files
//!
//! Every `*.toml` file in the rules directory (`/etc/jabz/rules.d` or
//! `~/.config/jabz/rules.d`) holds one or more `[[rule]]` tables. Files are
//! read in name order; a file that does not parse (or redefines a rule name
//! already loaded) is listed with its error and contributes no rules, while
//! the other files keep working. The directory is re-read on SIGHUP, after
//! every `rules.put/delete/enable`, and when a file's size or mtime changes
//! (checked every [`RESCAN_EVERY`]), so hand edits apply without a restart.
//!
//! `rules.put` stores the submitted TOML verbatim (comments kept) in
//! `<slug-of-first-rule>.toml` and removes rules of the same names from other
//! files. `rules.enable` and `rules.delete` edit files in place with
//! `toml_edit`, preserving formatting and comments. Writes are atomic
//! (temporary file + rename).
//!
//! # Execution
//!
//! On each snapshot the evaluator returns decisions, which are executed in
//! order through [`RuleControl`]: actions are authorized, protected-checked,
//! audited as `rule:<name>` and get undo tokens exactly like manual ones.
//! The engine keeps the undo token of every reversible step per (rule,
//! process, step) and spends it when the evaluator asks for an undo. Every
//! decision is pushed as a `rule_firing` event (with its audit ID or error);
//! `notify` steps also push an `alert`.
//!
//! In user mode the engine only looks at the daemon user's own processes
//! (others would be refused anyway). Actions run on the rules thread with the
//! engine lock held; a `signal` step with `escalate_after` therefore delays
//! the next evaluation (and `rules.*` requests) by up to that window
//! (validation caps it at 60 s).
//!
//! # Authorization
//!
//! Anyone connected may list, read and backtest rules (non-admins in system
//! mode only see backtest firings on their own processes). Changing rules
//! needs root or `jabz-admin` in system mode; in user mode the daemon's own
//! user owns the rules.

use crate::daemon::CallerInfo;
use crate::now_ms;
use crate::rules::{RuleControl, RulesEngine};
use jabz_core::protocol::{
    Alert, AlertLevel, BacktestParams, BacktestResult, Call, ErrorCode, Mode, OkResult, RuleDetail,
    RuleIssue, RulePutResult, RuleRef, RuleSummary, Snapshot, UndoToken,
};
use jabz_core::rules::{self, Decision, DecisionKind, Evaluator, Observation, Rule};
use jabz_core::ProcId;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How often the rules directory is checked for hand edits.
pub const RESCAN_EVERY: Duration = Duration::from_secs(2);
/// Largest rule file accepted (`rules.put` and on disk).
pub const MAX_RULE_FILE: usize = 256 * 1024;
/// Longest backtest window (stored history is kept 24 h by default).
pub const MAX_BACKTEST_RANGE_S: u64 = 7 * 24 * 3600;
/// Most stored rows a backtest replays.
pub const MAX_BACKTEST_ROWS: usize = 2_000_000;

/// One rule file as loaded.
#[derive(Debug, Clone)]
struct RuleFile {
    path: PathBuf,
    source: String,
    rules: Vec<Rule>,
    /// Why the file contributes no rules.
    error: Option<String>,
}

impl RuleFile {
    fn stem(&self) -> String {
        self.path
            .file_stem()
            .map_or_else(|| "?".into(), |s| s.to_string_lossy().into_owned())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Stats {
    fired: u64,
    last_ms: Option<u64>,
}

type TokenKey = (String, ProcId, u32);
type Stamp = Vec<(PathBuf, Option<SystemTime>, u64)>;

/// The rules engine plugged into the daemon.
#[derive(Debug)]
pub struct Engine {
    dir: PathBuf,
    system: bool,
    files: Vec<RuleFile>,
    eval: Evaluator,
    tokens: HashMap<TokenKey, UndoToken>,
    stats: HashMap<String, Stats>,
    stamp: Stamp,
    last_scan: Instant,
}

fn invalid(msg: impl Into<String>) -> jabz_core::protocol::RpcError {
    jabz_core::protocol::RpcError::new(ErrorCode::InvalidParams, msg)
}

fn failed(msg: impl Into<String>) -> jabz_core::protocol::RpcError {
    jabz_core::protocol::RpcError::new(ErrorCode::Failed, msg)
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value, jabz_core::protocol::RpcError> {
    serde_json::to_value(v)
        .map_err(|e| jabz_core::protocol::RpcError::new(ErrorCode::Internal, e.to_string()))
}

/// The `invalid_params` error for a file with problems; `data.issues` lists
/// them all.
pub fn issues_error(issues: &[RuleIssue]) -> jabz_core::protocol::RpcError {
    let first = issues.first().map_or_else(String::new, ToString::to_string);
    let more = match issues.len() {
        0 | 1 => String::new(),
        n => format!(" (and {} more)", n - 1),
    };
    invalid(format!("invalid rule file: {first}{more}")).with_data(json!({ "issues": issues }))
}

/// File-name slug of a rule name: `"Browser memory hog"` → `browser-memory-hog`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let s = out.trim_matches('-').to_owned();
    if s.is_empty() {
        "rule".into()
    } else {
        s
    }
}

fn is_rule_file(p: &Path) -> bool {
    p.extension().is_some_and(|e| e == "toml")
        && p.file_name()
            .is_some_and(|n| !n.to_string_lossy().starts_with('.'))
}

fn dir_stamp(dir: &Path) -> Stamp {
    let mut out: Stamp = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| is_rule_file(p))
            .map(|p| {
                let meta = fs::metadata(&p).ok();
                let mtime = meta.as_ref().and_then(|m| m.modified().ok());
                let len = meta.map_or(0, |m| m.len());
                (p, mtime, len)
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    out
}

/// Reads and parses every rule file in `dir`.
fn load_dir(dir: &Path) -> Vec<RuleFile> {
    let mut files = Vec::new();
    let mut seen: HashMap<String, PathBuf> = HashMap::new();
    for (path, _, len) in dir_stamp(dir) {
        let file = if len > MAX_RULE_FILE as u64 {
            RuleFile {
                path,
                source: String::new(),
                rules: Vec::new(),
                error: Some(format!("file is larger than {} KiB", MAX_RULE_FILE / 1024)),
            }
        } else {
            match fs::read_to_string(&path) {
                Err(e) => RuleFile {
                    path,
                    source: String::new(),
                    rules: Vec::new(),
                    error: Some(format!("cannot read: {e}")),
                },
                Ok(source) => match rules::parse_rules(&source) {
                    Ok(parsed) => {
                        let dup = parsed
                            .rules
                            .iter()
                            .find_map(|r| seen.get(r.name()).map(|p| (r.name().to_owned(), p)));
                        match dup {
                            Some((name, other)) => RuleFile {
                                error: Some(format!(
                                    "rule {name:?} is already defined in {}",
                                    other.display()
                                )),
                                path,
                                source,
                                rules: Vec::new(),
                            },
                            None => {
                                for r in &parsed.rules {
                                    seen.insert(r.name().to_owned(), path.clone());
                                }
                                RuleFile {
                                    path,
                                    source,
                                    rules: parsed.rules,
                                    error: None,
                                }
                            }
                        }
                    }
                    Err(issues) => RuleFile {
                        error: Some(
                            issues
                                .iter()
                                .take(5)
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join("; "),
                        ),
                        path,
                        source,
                        rules: Vec::new(),
                    },
                },
            }
        };
        if let Some(e) = &file.error {
            tracing::warn!(file = %file.path.display(), "rule file not loaded: {e}");
        }
        files.push(file);
    }
    files
}

impl Engine {
    /// An engine for the rules directory of `cfg`, loaded immediately.
    pub fn new(cfg: &crate::Config) -> Self {
        Self::with_dir(cfg.rules_dir.clone(), cfg.mode)
    }

    /// An engine for `dir`.
    pub fn with_dir(dir: PathBuf, mode: Mode) -> Self {
        let files = load_dir(&dir);
        let mut e = Self {
            stamp: dir_stamp(&dir),
            dir,
            system: mode == Mode::System,
            files,
            eval: Evaluator::default(),
            tokens: HashMap::new(),
            stats: HashMap::new(),
            last_scan: Instant::now(),
        };
        let active = e.active_rules();
        tracing::info!(
            dir = %e.dir.display(),
            rules = active.len(),
            files = e.files.len(),
            "rules loaded"
        );
        e.eval = Evaluator::new(active);
        e
    }

    fn active_rules(&self) -> Vec<Rule> {
        self.files
            .iter()
            .flat_map(|f| f.rules.iter())
            .filter(|r| r.spec.enabled)
            .cloned()
            .collect()
    }

    fn reload_now(&mut self, ctl: &RuleControl<'_>) {
        self.files = load_dir(&self.dir);
        self.stamp = dir_stamp(&self.dir);
        self.last_scan = Instant::now();
        let active = self.active_rules();
        tracing::info!(rules = active.len(), "rules reloaded");
        let decisions = self.eval.set_rules(active, now_ms());
        self.execute(decisions, ctl);
    }

    fn maybe_rescan(&mut self, ctl: &RuleControl<'_>) {
        if self.last_scan.elapsed() < RESCAN_EVERY {
            return;
        }
        self.last_scan = Instant::now();
        if dir_stamp(&self.dir) != self.stamp {
            self.reload_now(ctl);
        }
    }

    fn find(&self, name: &str) -> Option<(&RuleFile, Option<&Rule>)> {
        for f in &self.files {
            if let Some(r) = f.rules.iter().find(|r| r.name() == name) {
                return Some((f, Some(r)));
            }
        }
        self.files
            .iter()
            .find(|f| f.error.is_some() && f.stem() == name)
            .map(|f| (f, None))
    }

    fn summary(&self, file: &RuleFile, rule: Option<&Rule>) -> RuleSummary {
        let path = Some(file.path.display().to_string());
        match rule {
            Some(r) => {
                let st = self.stats.get(r.name()).copied().unwrap_or_default();
                RuleSummary {
                    name: r.name().to_owned(),
                    enabled: r.spec.enabled,
                    dry_run: r.spec.dry_run,
                    system: self.system,
                    description: r.spec.description.clone(),
                    summary: r.summary(),
                    file: path,
                    active: u32::try_from(self.eval.active_count(r.name())).unwrap_or(u32::MAX),
                    fired: st.fired,
                    last_fired_ms: st.last_ms,
                    error: None,
                }
            }
            None => RuleSummary {
                name: file.stem(),
                enabled: false,
                dry_run: false,
                system: self.system,
                description: None,
                summary: String::new(),
                file: path,
                active: 0,
                fired: 0,
                last_fired_ms: None,
                error: file.error.clone(),
            },
        }
    }

    fn list(&self) -> Vec<RuleSummary> {
        let mut out = Vec::new();
        for f in &self.files {
            if f.error.is_some() {
                out.push(self.summary(f, None));
            }
            for r in &f.rules {
                out.push(self.summary(f, Some(r)));
            }
        }
        out
    }

    fn detail(&self, name: &str) -> Result<RuleDetail, jabz_core::protocol::RpcError> {
        let (file, rule) = self.find(name).ok_or_else(|| not_found(name))?;
        let toml = match rule {
            Some(r) if file.rules.len() > 1 => rules::to_toml(&r.spec),
            _ => file.source.clone(),
        };
        Ok(RuleDetail {
            summary: self.summary(file, rule),
            spec: rule.map(|r| r.spec.clone()),
            toml,
            targets: rule.map_or_else(Vec::new, |r| self.eval.targets(r.name())),
        })
    }

    // ------------------------------------------------------------------
    // Execution
    // ------------------------------------------------------------------

    fn execute(&mut self, decisions: Vec<Decision>, ctl: &RuleControl<'_>) {
        for d in decisions {
            let key: TokenKey = (d.rule.clone(), d.target.id, d.step);
            let mut firing = d.to_firing();
            match &d.kind {
                DecisionKind::Notify(msg) => {
                    let message = if d.dry_run {
                        format!("[dry run] {msg}")
                    } else {
                        msg.clone()
                    };
                    ctl.emit_alert(Alert {
                        ts_ms: d.ts_ms,
                        level: AlertLevel::Warning,
                        message,
                        proc: Some(d.target.clone()),
                        rule: Some(d.rule.clone()),
                    });
                }
                DecisionKind::Act(action) => {
                    match ctl.run(&d.rule, d.target.id, action, d.dry_run) {
                        Ok(r) => {
                            firing.audit_id = Some(r.audit_id);
                            if let Some(tok) = r.undo {
                                self.tokens.insert(key, tok);
                            }
                        }
                        Err(e) => {
                            tracing::info!(rule = %d.rule, target = %d.target.id, error = %e, "rule action not applied");
                            firing.error = Some(e);
                        }
                    }
                }
                DecisionKind::Undo(_) => {
                    if !d.dry_run {
                        // Nothing to undo if the step failed, or the token is
                        // gone (auto-thaw already ran, expired).
                        let Some(tok) = self.tokens.remove(&key) else {
                            continue;
                        };
                        if !ctl.has_undo(&tok.id) {
                            continue;
                        }
                        match ctl.undo(&d.rule, &tok) {
                            Ok(r) => firing.audit_id = Some(r.audit_id),
                            Err(e) => {
                                tracing::info!(rule = %d.rule, target = %d.target.id, error = %e, "rule undo not applied");
                                firing.error = Some(e);
                            }
                        }
                    }
                }
            }
            let st = self.stats.entry(d.rule.clone()).or_default();
            st.fired += 1;
            st.last_ms = Some(d.ts_ms);
            tracing::info!(
                rule = %d.rule,
                target = %d.target.id,
                name = %d.target.name,
                step = d.step,
                undo = firing.undo,
                dry_run = d.dry_run,
                action = firing.action.as_ref().map_or("notify", |a| a.kind()),
                "rule fired: {}",
                d.reason
            );
            ctl.emit_firing(firing);
        }
    }

    fn observations(&self, snap: &Snapshot, ctl: &RuleControl<'_>) -> Vec<Observation> {
        let owner = (!self.system).then(|| ctl.daemon_uid());
        snap.procs
            .iter()
            .filter(|p| owner.map_or(true, |u| p.uid == u))
            .map(|p| Observation::from_proc(p, snap.mem_total))
            .collect()
    }

    // ------------------------------------------------------------------
    // Methods
    // ------------------------------------------------------------------

    fn authorize_write(
        &self,
        caller: &CallerInfo,
        ctl: &RuleControl<'_>,
    ) -> Result<(), jabz_core::protocol::RpcError> {
        let ok = caller.caller.is_admin || (!self.system && caller.caller.uid == ctl.daemon_uid());
        if ok {
            Ok(())
        } else {
            Err(jabz_core::protocol::RpcError::new(
                ErrorCode::Forbidden,
                if self.system {
                    "changing system rules requires root or membership in jabz-admin"
                } else {
                    "only the daemon's user may change its rules"
                },
            ))
        }
    }

    fn ensure_dir(&self) -> Result<(), jabz_core::protocol::RpcError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(if self.system { 0o755 } else { 0o700 })
            .create(&self.dir)
            .map_err(|e| failed(format!("cannot create {}: {e}", self.dir.display())))
    }

    fn write_atomic(
        &self,
        path: &Path,
        content: &str,
    ) -> Result<(), jabz_core::protocol::RpcError> {
        self.ensure_dir()?;
        let name = path
            .file_name()
            .map_or_else(|| "rule".into(), |n| n.to_string_lossy().into_owned());
        let tmp = path.with_file_name(format!(".{name}.tmp"));
        let res = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o644)
                .open(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, path)
        })();
        res.map_err(|e| {
            let _ = fs::remove_file(&tmp);
            failed(format!("cannot write {}: {e}", path.display()))
        })
    }

    /// Removes the rules `names` from `file` (deleting it when nothing is left).
    fn remove_from_file(
        &self,
        file: &RuleFile,
        names: &HashSet<String>,
    ) -> Result<(), jabz_core::protocol::RpcError> {
        let keep: Vec<&Rule> = file
            .rules
            .iter()
            .filter(|r| !names.contains(r.name()))
            .collect();
        if keep.is_empty() {
            return fs::remove_file(&file.path)
                .map_err(|e| failed(format!("cannot remove {}: {e}", file.path.display())));
        }
        let text = edit_rules(&file.source, |aot| {
            aot.retain(|t| {
                t.get("name")
                    .and_then(|v| v.as_str())
                    .map_or(true, |n| !names.contains(n))
            });
        })
        .unwrap_or_else(|| keep.iter().map(|r| rules::to_toml(&r.spec)).collect());
        self.write_atomic(&file.path, &text)
    }

    fn put(
        &mut self,
        toml: &str,
        ctl: &RuleControl<'_>,
    ) -> Result<RulePutResult, jabz_core::protocol::RpcError> {
        if toml.len() > MAX_RULE_FILE {
            return Err(invalid(format!(
                "rule file is larger than {} KiB",
                MAX_RULE_FILE / 1024
            )));
        }
        let parsed = rules::parse_rules(toml).map_err(|i| issues_error(&i))?;
        let names: HashSet<String> = parsed.rules.iter().map(|r| r.name().to_owned()).collect();
        let first = parsed.rules.first().map_or("rule", |r| r.name());
        // Files that only hold rules being replaced are superseded.
        let superseded: Vec<PathBuf> = self
            .files
            .iter()
            .filter(|f| !f.rules.is_empty() && f.rules.iter().all(|r| names.contains(r.name())))
            .map(|f| f.path.clone())
            .collect();
        let base = slug(first);
        let mut target = self.dir.join(format!("{base}.toml"));
        let mut n = 2;
        while target.exists() && !superseded.contains(&target) {
            target = self.dir.join(format!("{base}-{n}.toml"));
            n += 1;
        }
        let mut text = toml.to_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        self.write_atomic(&target, &text)?;
        let files = self.files.clone();
        for f in &files {
            if f.path == target || !f.rules.iter().any(|r| names.contains(r.name())) {
                continue;
            }
            self.remove_from_file(f, &names)?;
        }
        self.reload_now(ctl);
        let rules = parsed
            .rules
            .iter()
            .filter_map(|r| self.find(r.name()).map(|(f, rule)| self.summary(f, rule)))
            .collect();
        Ok(RulePutResult {
            ok: true,
            rules,
            warnings: parsed.warnings,
        })
    }

    fn delete(
        &mut self,
        name: &str,
        ctl: &RuleControl<'_>,
    ) -> Result<(), jabz_core::protocol::RpcError> {
        let (file, rule) = self.find(name).ok_or_else(|| not_found(name))?;
        let file = file.clone();
        match rule {
            None => fs::remove_file(&file.path)
                .map_err(|e| failed(format!("cannot remove {}: {e}", file.path.display())))?,
            Some(_) => {
                let names = HashSet::from([name.to_owned()]);
                self.remove_from_file(&file, &names)?;
            }
        }
        self.reload_now(ctl);
        Ok(())
    }

    fn enable(
        &mut self,
        name: &str,
        enabled: bool,
        ctl: &RuleControl<'_>,
    ) -> Result<(), jabz_core::protocol::RpcError> {
        let (file, rule) = self.find(name).ok_or_else(|| not_found(name))?;
        let Some(rule) = rule else {
            return Err(invalid(format!(
                "{} does not load ({}); fix or delete it",
                file.path.display(),
                file.error.clone().unwrap_or_default()
            )));
        };
        if rule.spec.enabled == enabled {
            return Ok(());
        }
        let file = file.clone();
        let text = edit_rules(&file.source, |aot| {
            for t in aot.iter_mut() {
                if t.get("name").and_then(|v| v.as_str()) == Some(name) {
                    t["enabled"] = toml_edit::value(enabled);
                }
            }
        })
        .unwrap_or_else(|| {
            file.rules
                .iter()
                .map(|r| {
                    let mut spec = r.spec.clone();
                    if spec.name == name {
                        spec.enabled = enabled;
                    }
                    rules::to_toml(&spec)
                })
                .collect()
        });
        self.write_atomic(&file.path, &text)?;
        self.reload_now(ctl);
        Ok(())
    }

    fn backtest(
        &self,
        p: &BacktestParams,
        caller: &CallerInfo,
        ctl: &RuleControl<'_>,
    ) -> Result<BacktestResult, jabz_core::protocol::RpcError> {
        let rules: Vec<Rule> = match &p.rule {
            RuleRef::Name(name) => match self.find(name) {
                Some((_, Some(r))) => vec![r.clone()],
                Some((f, None)) => {
                    return Err(invalid(format!(
                        "{} does not load: {}",
                        f.path.display(),
                        f.error.clone().unwrap_or_default()
                    )))
                }
                None => return Err(not_found(name)),
            },
            RuleRef::Inline(src) => {
                if src.len() > MAX_RULE_FILE {
                    return Err(invalid("rule file is too large"));
                }
                rules::parse_rules(src).map_err(|i| issues_error(&i))?.rules
            }
        };
        let range_s = p.range_s.clamp(1, MAX_BACKTEST_RANGE_S);
        let to_ms = now_ms();
        let from_ms = to_ms.saturating_sub(range_s * 1000);
        let mut rows = ctl.history_rows(from_ms, MAX_BACKTEST_ROWS)?;
        let truncated = rows.len() >= MAX_BACKTEST_ROWS;
        // Same scope as the live engine; non-admins in system mode see only
        // their own processes.
        let owner = if !self.system {
            Some(ctl.daemon_uid())
        } else if !caller.caller.is_admin {
            Some(caller.caller.uid)
        } else {
            None
        };
        if let Some(uid) = owner {
            rows.retain(|r| r.obs.brief.uid == uid);
        }
        let mut result = rules::backtest(rules, &rows, from_ms, to_ms, ctl.coverage());
        if truncated {
            result.coverage_note.push_str(&format!(
                " Only the first {MAX_BACKTEST_ROWS} stored samples were replayed; use a shorter range."
            ));
        }
        if owner.is_some() && self.system {
            result
                .coverage_note
                .push_str(" Only your own processes are included.");
        }
        Ok(result)
    }
}

fn not_found(name: &str) -> jabz_core::protocol::RpcError {
    jabz_core::protocol::RpcError::new(ErrorCode::NotFound, format!("no rule named {name:?}"))
}

/// Applies `f` to the `[[rule]]` array of `source` with formatting kept.
/// `None` if the file does not use `[[rule]]` tables (then the caller
/// rewrites it canonically).
fn edit_rules(source: &str, f: impl FnOnce(&mut toml_edit::ArrayOfTables)) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = source.parse().ok()?;
    let aot = doc.get_mut("rule")?.as_array_of_tables_mut()?;
    f(aot);
    Some(doc.to_string())
}

impl RulesEngine for Engine {
    fn on_snapshot(&mut self, snap: &Snapshot, ctl: &RuleControl<'_>) {
        self.maybe_rescan(ctl);
        let obs = self.observations(snap, ctl);
        let decisions = self.eval.tick(snap.ts_ms, &obs, true);
        let alive: HashSet<ProcId> = snap.procs.iter().map(|p| p.id).collect();
        self.tokens.retain(|(_, id, _), _| alive.contains(id));
        self.execute(decisions, ctl);
    }

    fn handle(
        &mut self,
        call: &Call,
        caller: &CallerInfo,
        ctl: &RuleControl<'_>,
    ) -> Result<Value, jabz_core::protocol::RpcError> {
        self.maybe_rescan(ctl);
        match call {
            Call::RulesList => to_value(&self.list()),
            Call::RulesGet(p) => to_value(&self.detail(&p.name)?),
            Call::RulesPut(p) => {
                self.authorize_write(caller, ctl)?;
                to_value(&self.put(&p.toml, ctl)?)
            }
            Call::RulesDelete(p) => {
                self.authorize_write(caller, ctl)?;
                self.delete(&p.name, ctl)?;
                to_value(&OkResult { ok: true })
            }
            Call::RulesEnable(p) => {
                self.authorize_write(caller, ctl)?;
                self.enable(&p.name, p.enabled, ctl)?;
                to_value(&OkResult { ok: true })
            }
            Call::RulesBacktest(p) => to_value(&self.backtest(p, caller, ctl)?),
            other => Err(jabz_core::protocol::RpcError::new(
                ErrorCode::UnknownMethod,
                format!("{} is not a rules method", other.method()),
            )),
        }
    }

    fn reload(&mut self, ctl: &RuleControl<'_>) {
        self.reload_now(ctl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug("Browser memory hog"), "browser-memory-hog");
        assert_eq!(slug("a.b_c"), "a-b-c");
        assert_eq!(slug("--"), "rule");
        assert_eq!(slug("ünï"), "n");
        assert_eq!(slug("ü"), "rule");
    }

    #[test]
    fn toml_edit_keeps_comments() {
        let src =
            "# top\n[[rule]]\nname = \"a\" # keep\nenabled = true\n\n[[rule]]\nname = \"b\"\n";
        let out = edit_rules(src, |aot| {
            for t in aot.iter_mut() {
                if t.get("name").and_then(|v| v.as_str()) == Some("a") {
                    t["enabled"] = toml_edit::value(false);
                }
            }
        })
        .unwrap();
        assert!(out.contains("# top") && out.contains("# keep"), "{out}");
        assert!(out.contains("enabled = false"), "{out}");
        let out = edit_rules(&out, |aot| {
            aot.retain(|t| t.get("name").and_then(|v| v.as_str()) != Some("a"))
        })
        .unwrap();
        assert!(!out.contains("\"a\"") && out.contains("\"b\""), "{out}");
        assert!(edit_rules("rule = []", |_| {}).is_none());
    }

    #[test]
    fn broken_and_duplicate_files_are_listed() {
        let dir = std::env::temp_dir().join(format!("jabz-engine-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ok = "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n";
        fs::write(dir.join("a.toml"), ok).unwrap();
        fs::write(dir.join("b.toml"), ok).unwrap();
        fs::write(dir.join("c.toml"), "[[rule]]\nname = 5\n").unwrap();
        fs::write(dir.join(".hidden.toml"), "garbage").unwrap();
        fs::write(dir.join("notes.txt"), "garbage").unwrap();
        let e = Engine::with_dir(dir.clone(), Mode::User);
        let list = e.list();
        let names: Vec<_> = list
            .iter()
            .map(|s| (s.name.as_str(), s.error.is_some()))
            .collect();
        assert_eq!(names, vec![("a", false), ("b", true), ("c", true)]);
        assert!(list[1]
            .error
            .as_deref()
            .unwrap()
            .contains("already defined"));
        assert_eq!(e.eval.rules().len(), 1);
        assert!(e.detail("c").unwrap().spec.is_none());
        assert_eq!(e.detail("nope").unwrap_err().code, ErrorCode::NotFound);
        let _ = fs::remove_dir_all(&dir);
    }
}
