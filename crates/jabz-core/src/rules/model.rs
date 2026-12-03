//! The rule file format: parsing, validation, compilation and canonical
//! TOML output.
//!
//! ```toml
//! [[rule]]
//! name = "browser memory hog"
//! enabled = true
//! dry_run = false
//! match = { name = "firefox|chrome", user = "*", exclude_protected = true }
//! when = { metric = "rss", op = ">", value = "2GiB", for = "30s" }
//! cooldown = "5m"
//! actions = [
//!   { after = "0s",  do = "notify" },
//!   { after = "0s",  do = "renice", nice = 10 },
//!   { after = "60s", do = "freeze", thaw_after = "2m" },
//!   { after = "5m",  do = "signal", signal = "TERM", escalate_after = "10s" },
//! ]
//! undo_when_clear = true
//! ```
//!
//! Several conditions: `when = { any = [ {metric=..., op=..., value=...}, ... ], for = "30s" }`
//! (or `all = [...]`). Optional keys: `description`, `clear_for` in `when`
//! (hysteresis, default = `for`), `match.unit` / `match.cgroup` (globs).
//!
//! Every problem is reported as a [`RuleIssue`] with line, column, rule
//! name and field path, and all problems of a file are reported at once.

use super::eval::Observation;
use super::glob::Glob;
use super::units::{
    format_duration_ms, format_metric_value, parse_duration_ms, parse_metric_value,
};
use crate::protocol::{
    Action, Combine, CompareOp, IoClass, Metric, RuleCondition, RuleIssue, RuleMatch, RuleSpec,
    RuleStep, RuleWhen, Signal, DEFAULT_THAW_AFTER_MS,
};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::ops::Range;
use toml::Spanned;

/// Default `cooldown` when a rule does not set one.
pub const DEFAULT_COOLDOWN_MS: u64 = 60_000;
/// Longest accepted rule name.
pub const MAX_NAME_LEN: usize = 64;

// ---------------------------------------------------------------------------
// Raw TOML shapes
// ---------------------------------------------------------------------------

type Sp<T> = Spanned<T>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    rule: Vec<Sp<RawRule>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: Sp<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default, rename = "match")]
    matcher: Option<RawMatch>,
    when: Sp<RawWhen>,
    #[serde(default)]
    cooldown: Option<Sp<toml::Value>>,
    actions: Sp<Vec<Sp<RawStep>>>,
    #[serde(default)]
    undo_when_clear: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(default)]
    name: Option<Sp<String>>,
    #[serde(default)]
    user: Option<Sp<String>>,
    #[serde(default)]
    unit: Option<Sp<String>>,
    #[serde(default)]
    cgroup: Option<Sp<String>>,
    #[serde(default)]
    exclude_protected: Option<Sp<bool>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWhen {
    #[serde(default)]
    metric: Option<Sp<String>>,
    #[serde(default)]
    op: Option<Sp<String>>,
    #[serde(default)]
    value: Option<Sp<toml::Value>>,
    #[serde(default)]
    any: Option<Vec<Sp<RawCond>>>,
    #[serde(default)]
    all: Option<Vec<Sp<RawCond>>>,
    #[serde(default, rename = "for")]
    for_: Option<Sp<toml::Value>>,
    #[serde(default)]
    clear_for: Option<Sp<toml::Value>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCond {
    metric: Sp<String>,
    op: Sp<String>,
    value: Sp<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    #[serde(default)]
    after: Option<Sp<toml::Value>>,
    #[serde(rename = "do")]
    do_: Sp<String>,
    #[serde(default)]
    nice: Option<Sp<i64>>,
    #[serde(default)]
    class: Option<Sp<String>>,
    #[serde(default)]
    level: Option<Sp<i64>>,
    #[serde(default)]
    cpus: Option<Sp<Vec<i64>>>,
    #[serde(default)]
    thaw_after: Option<Sp<toml::Value>>,
    #[serde(default)]
    signal: Option<Sp<String>>,
    #[serde(default)]
    escalate_after: Option<Sp<toml::Value>>,
    #[serde(default)]
    message: Option<Sp<String>>,
}

// ---------------------------------------------------------------------------
// Issue collection
// ---------------------------------------------------------------------------

/// 1-based (line, column) of byte offset `pos` in `src`.
pub fn line_col(src: &str, pos: usize) -> (u32, u32) {
    let pos = pos.min(src.len());
    let before = &src[..pos];
    let line = before.matches('\n').count() + 1;
    let col = before
        .rfind('\n')
        .map_or(before.chars().count(), |i| before[i + 1..].chars().count())
        + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(col).unwrap_or(u32::MAX),
    )
}

struct Ctx<'s> {
    src: &'s str,
    rule: Option<String>,
    issues: Vec<RuleIssue>,
    warnings: Vec<RuleIssue>,
}

impl Ctx<'_> {
    fn issue(&self, span: Option<Range<usize>>, field: &str, msg: impl Into<String>) -> RuleIssue {
        let (line, column) = match span {
            Some(s) => {
                let (l, c) = line_col(self.src, s.start);
                (Some(l), Some(c))
            }
            None => (None, None),
        };
        RuleIssue {
            line,
            column,
            rule: self.rule.clone(),
            field: (!field.is_empty()).then(|| field.to_owned()),
            message: msg.into(),
        }
    }

    fn err(&mut self, span: Option<Range<usize>>, field: &str, msg: impl Into<String>) {
        let i = self.issue(span, field, msg);
        self.issues.push(i);
    }

    fn warn(&mut self, span: Option<Range<usize>>, field: &str, msg: impl Into<String>) {
        let i = self.issue(span, field, msg);
        self.warnings.push(i);
    }

    fn duration(&mut self, v: &Sp<toml::Value>, field: &str) -> Option<u64> {
        let r = match v.get_ref() {
            toml::Value::String(s) => parse_duration_ms(s),
            toml::Value::Integer(0) => Ok(0),
            other => Err(format!(
                "expected a duration string like \"30s\", found {}",
                other.type_str()
            )),
        };
        match r {
            Ok(ms) => Some(ms),
            Err(e) => {
                self.err(Some(v.span()), field, e);
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Compiled rules
// ---------------------------------------------------------------------------

/// A validated rule with its matchers compiled.
#[derive(Debug, Clone)]
pub struct Rule {
    /// The normalized rule.
    pub spec: RuleSpec,
    name_re: Option<Regex>,
    user: Option<Glob>,
    unit: Option<Glob>,
    cgroup: Option<Glob>,
}

impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
    }
}

/// Result of parsing one rule file.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// The rules, in file order.
    pub rules: Vec<Rule>,
    /// Non-fatal remarks.
    pub warnings: Vec<RuleIssue>,
}

fn compile_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("invalid regex: {e}"))
}

/// Checks a rule name: 1..=64 characters of letters, digits, space, `-`,
/// `_`, `.`; not starting or ending with a space.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("rule name must not be empty".into());
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(format!(
            "rule name is longer than {MAX_NAME_LEN} characters"
        ));
    }
    if name.trim() != name {
        return Err("rule name must not start or end with a space".into());
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')))
    {
        return Err(format!(
            "rule name contains {c:?}; use letters, digits, spaces, '-', '_' or '.'"
        ));
    }
    Ok(())
}

impl Rule {
    /// Validates and compiles a [`RuleSpec`] (e.g. one received as JSON).
    pub fn compile(spec: RuleSpec) -> Result<Self, String> {
        validate_name(&spec.name)?;
        if spec.when.conditions.is_empty() {
            return Err("a rule needs at least one condition".into());
        }
        if spec.steps.is_empty() {
            return Err("a rule needs at least one action".into());
        }
        if spec.steps.windows(2).any(|w| w[0].after_ms > w[1].after_ms) {
            return Err("actions must be ordered by `after`".into());
        }
        let name_re = spec
            .matcher
            .name
            .as_deref()
            .map(compile_regex)
            .transpose()?;
        Ok(Self {
            name_re,
            user: spec.matcher.user.as_deref().map(Glob::new),
            unit: spec.matcher.unit.as_deref().map(Glob::new),
            cgroup: spec.matcher.cgroup.as_deref().map(Glob::new),
            spec,
        })
    }

    /// Rule name.
    pub fn name(&self) -> &str {
        &self.spec.name
    }

    /// True if `obs` is in scope. Protected processes never are.
    pub fn matches(&self, obs: &Observation) -> bool {
        if obs.protected {
            return false;
        }
        if let Some(re) = &self.name_re {
            if !(re.is_match(&obs.comm) || re.is_match(&obs.brief.name) || re.is_match(&obs.exe)) {
                return false;
            }
        }
        if let Some(g) = &self.user {
            if !(g.matches(&obs.brief.user) || g.matches(&obs.brief.uid.to_string())) {
                return false;
            }
        }
        if let Some(g) = &self.unit {
            if !obs.unit.as_deref().is_some_and(|u| g.matches(u)) {
                return false;
            }
        }
        if let Some(g) = &self.cgroup {
            if !obs.cgroup.as_deref().is_some_and(|c| g.matches(c)) {
                return false;
            }
        }
        true
    }

    /// `Some(reason)` when the condition holds for `obs`, e.g.
    /// `"rss 2.3GiB > 2GiB"`. A metric that is unknown for this process
    /// (unreadable `/proc/<pid>/io`, first sweep) never satisfies a condition.
    pub fn condition(&self, obs: &Observation) -> Option<String> {
        let mut held = Vec::new();
        for c in &self.spec.when.conditions {
            let ok = obs.metrics.get(c.metric).filter(|v| c.op.test(*v, c.value));
            match (ok, self.spec.when.combine) {
                (Some(v), _) => held.push(format!(
                    "{} {} {} {}",
                    c.metric,
                    format_metric_value(c.metric, v),
                    c.op,
                    format_metric_value(c.metric, c.value)
                )),
                (None, Combine::All) => return None,
                (None, Combine::Any) => {}
            }
        }
        if held.is_empty() {
            return None;
        }
        let sep = match self.spec.when.combine {
            Combine::All => " and ",
            Combine::Any => " or ",
        };
        Some(held.join(sep))
    }

    /// One-line description, e.g. `"rss > 2GiB for 30s → notify, renice 10, +60s freeze 2m"`.
    pub fn summary(&self) -> String {
        summarize(&self.spec)
    }
}

/// Short text for a step's action.
pub fn describe_action(a: &Action) -> String {
    match a {
        Action::Signal {
            signal,
            escalate_after_ms,
        } => match escalate_after_ms {
            Some(ms) => format!("{} (KILL after {})", signal.name(), format_duration_ms(*ms)),
            None => signal.name().to_owned(),
        },
        Action::Renice { nice } => format!("renice {nice}"),
        Action::Ionice { class, level } => match class {
            IoClass::Idle => "ionice idle".into(),
            IoClass::None => "ionice none".into(),
            IoClass::BestEffort => format!("ionice best_effort {level}"),
            IoClass::Realtime => format!("ionice realtime {level}"),
        },
        Action::Affinity { cpus } => format!(
            "affinity {}",
            cpus.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Action::Freeze { thaw_after_ms } => format!(
            "freeze {}",
            format_duration_ms(thaw_after_ms.unwrap_or(DEFAULT_THAW_AFTER_MS))
        ),
        Action::Thaw => "thaw".into(),
        Action::KillTree { signal } => format!("kill tree {}", signal.name()),
    }
}

/// See [`Rule::summary`].
pub fn summarize(spec: &RuleSpec) -> String {
    let sep = match spec.when.combine {
        Combine::All => " and ",
        Combine::Any => " or ",
    };
    let cond = spec
        .when
        .conditions
        .iter()
        .map(|c| {
            format!(
                "{} {} {}",
                c.metric,
                c.op,
                format_metric_value(c.metric, c.value)
            )
        })
        .collect::<Vec<_>>()
        .join(sep);
    let steps = spec
        .steps
        .iter()
        .map(|s| {
            let what = s
                .action
                .as_ref()
                .map_or_else(|| "notify".to_owned(), describe_action);
            if s.after_ms == 0 {
                what
            } else {
                format!("+{} {what}", format_duration_ms(s.after_ms))
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = cond;
    if spec.when.for_ms > 0 {
        out.push_str(&format!(" for {}", format_duration_ms(spec.when.for_ms)));
    }
    out.push_str(" → ");
    out.push_str(&steps);
    if spec.undo_when_clear {
        out.push_str("; undo when clear");
    }
    out
}

/// True for steps that `undo_when_clear` reverts.
pub fn is_undoable(a: &Action) -> bool {
    matches!(
        a,
        Action::Renice { .. }
            | Action::Ionice { .. }
            | Action::Affinity { .. }
            | Action::Freeze { .. }
    )
}

/// True for steps after which a process is expected to be gone.
pub fn is_terminal(a: &Action) -> bool {
    a.is_destructive()
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parses and validates a rule file. On failure every problem found is
/// returned.
pub fn parse_rules(src: &str) -> Result<Parsed, Vec<RuleIssue>> {
    let raw: RawFile = match toml::from_str(src) {
        Ok(r) => r,
        Err(e) => {
            let (line, column) = match e.span() {
                Some(s) => {
                    let (l, c) = line_col(src, s.start);
                    (Some(l), Some(c))
                }
                None => (None, None),
            };
            return Err(vec![RuleIssue {
                line,
                column,
                rule: None,
                field: None,
                message: e.message().trim().to_owned(),
            }]);
        }
    };
    let mut ctx = Ctx {
        src,
        rule: None,
        issues: Vec::new(),
        warnings: Vec::new(),
    };
    if raw.rule.is_empty() {
        ctx.err(
            None,
            "",
            "no rules found (expected one or more [[rule]] tables)",
        );
    }
    let mut rules: Vec<Rule> = Vec::new();
    for r in raw.rule {
        let span = r.span();
        let r = r.into_inner();
        ctx.rule = Some(r.name.get_ref().clone());
        if let Some(spec) = build_spec(&mut ctx, r) {
            if rules.iter().any(|x| x.spec.name == spec.name) {
                ctx.err(Some(span), "name", "duplicate rule name in this file");
                continue;
            }
            match Rule::compile(spec) {
                Ok(rule) => rules.push(rule),
                Err(e) => ctx.err(Some(span), "", e),
            }
        }
    }
    if ctx.issues.is_empty() {
        Ok(Parsed {
            rules,
            warnings: ctx.warnings,
        })
    } else {
        Err(ctx.issues)
    }
}

fn parse_metric(ctx: &mut Ctx<'_>, s: &Sp<String>, field: &str) -> Option<Metric> {
    let m = Metric::ALL.into_iter().find(|m| m.as_str() == s.get_ref());
    if m.is_none() {
        let all: Vec<&str> = Metric::ALL.iter().map(|m| m.as_str()).collect();
        ctx.err(
            Some(s.span()),
            field,
            format!(
                "unknown metric {:?} (one of: {})",
                s.get_ref(),
                all.join(", ")
            ),
        );
    }
    m
}

fn parse_op(ctx: &mut Ctx<'_>, s: &Sp<String>, field: &str) -> Option<CompareOp> {
    let op = match s.get_ref().trim() {
        ">" => Some(CompareOp::Gt),
        ">=" => Some(CompareOp::Ge),
        "<" => Some(CompareOp::Lt),
        "<=" => Some(CompareOp::Le),
        "==" | "=" => Some(CompareOp::Eq),
        "!=" => Some(CompareOp::Ne),
        _ => None,
    };
    if op.is_none() {
        ctx.err(
            Some(s.span()),
            field,
            format!(
                "unknown operator {:?} (one of: > >= < <= == !=)",
                s.get_ref()
            ),
        );
    }
    op
}

fn parse_cond(
    ctx: &mut Ctx<'_>,
    metric: &Sp<String>,
    op: &Sp<String>,
    value: &Sp<toml::Value>,
    prefix: &str,
) -> Option<RuleCondition> {
    let m = parse_metric(ctx, metric, &format!("{prefix}metric"));
    let o = parse_op(ctx, op, &format!("{prefix}op"));
    let m = m?;
    let v = match parse_metric_value(m, value.get_ref()) {
        Ok(v) => v,
        Err(e) => {
            ctx.err(Some(value.span()), &format!("{prefix}value"), e);
            return None;
        }
    };
    Some(RuleCondition {
        metric: m,
        op: o?,
        value: v,
    })
}

fn build_when(ctx: &mut Ctx<'_>, w: Sp<RawWhen>) -> Option<RuleWhen> {
    let span = w.span();
    let w = w.into_inner();
    let single = w.metric.is_some() || w.op.is_some() || w.value.is_some();
    let lists = usize::from(w.any.is_some()) + usize::from(w.all.is_some());
    let mut conditions = Vec::new();
    let mut combine = Combine::All;
    let mut ok = true;
    if single && lists > 0 {
        ctx.err(
            Some(span.clone()),
            "when",
            "use either metric/op/value or an `any`/`all` list, not both",
        );
        return None;
    }
    if lists > 1 {
        ctx.err(Some(span), "when", "use either `any` or `all`, not both");
        return None;
    }
    if single {
        match (&w.metric, &w.op, &w.value) {
            (Some(m), Some(o), Some(v)) => match parse_cond(ctx, m, o, v, "when.") {
                Some(c) => conditions.push(c),
                None => ok = false,
            },
            _ => {
                let missing: Vec<&str> = [
                    ("metric", w.metric.is_none()),
                    ("op", w.op.is_none()),
                    ("value", w.value.is_none()),
                ]
                .into_iter()
                .filter(|(_, m)| *m)
                .map(|(n, _)| n)
                .collect();
                ctx.err(
                    Some(span),
                    "when",
                    format!("missing {}", missing.join(", ")),
                );
                return None;
            }
        }
    } else {
        let (list, name) = match (w.any, w.all) {
            (Some(l), _) => {
                combine = Combine::Any;
                (l, "any")
            }
            (None, Some(l)) => (l, "all"),
            (None, None) => {
                ctx.err(
                    Some(span),
                    "when",
                    "missing condition: set metric, op and value (or an `any`/`all` list)",
                );
                return None;
            }
        };
        if list.is_empty() {
            ctx.err(
                Some(span),
                &format!("when.{name}"),
                "needs at least one condition",
            );
            return None;
        }
        for (i, c) in list.into_iter().enumerate() {
            let c = c.into_inner();
            match parse_cond(
                ctx,
                &c.metric,
                &c.op,
                &c.value,
                &format!("when.{name}[{i}]."),
            ) {
                Some(c) => conditions.push(c),
                None => ok = false,
            }
        }
    }
    let for_ms = match &w.for_ {
        Some(v) => ctx.duration(v, "when.for"),
        None => Some(0),
    };
    let clear_for_ms = match &w.clear_for {
        Some(v) => ctx.duration(v, "when.clear_for"),
        None => for_ms,
    };
    if !ok {
        return None;
    }
    Some(RuleWhen {
        combine,
        conditions,
        for_ms: for_ms?,
        clear_for_ms: clear_for_ms?,
    })
}

fn build_match(ctx: &mut Ctx<'_>, m: Option<RawMatch>) -> Option<RuleMatch> {
    let Some(m) = m else {
        return Some(RuleMatch {
            exclude_protected: true,
            ..RuleMatch::default()
        });
    };
    let mut ok = true;
    if let Some(n) = &m.name {
        if let Err(e) = compile_regex(n.get_ref()) {
            ctx.err(Some(n.span()), "match.name", e);
            ok = false;
        }
    }
    for (field, g) in [
        ("match.user", &m.user),
        ("match.unit", &m.unit),
        ("match.cgroup", &m.cgroup),
    ] {
        if let Some(g) = g {
            if g.get_ref().trim().is_empty() {
                ctx.err(
                    Some(g.span()),
                    field,
                    "empty pattern (omit the key to match everything)",
                );
                ok = false;
            }
        }
    }
    if let Some(ep) = &m.exclude_protected {
        if !*ep.get_ref() {
            ctx.warn(
                Some(ep.span()),
                "match.exclude_protected",
                "protected processes are never acted on; this setting has no effect",
            );
        }
    }
    ok.then(|| RuleMatch {
        name: m.name.map(Spanned::into_inner),
        user: m
            .user
            .map(Spanned::into_inner)
            .filter(|u| !Glob::new(u).is_any()),
        unit: m.unit.map(Spanned::into_inner),
        cgroup: m.cgroup.map(Spanned::into_inner),
        exclude_protected: m.exclude_protected.map_or(true, Spanned::into_inner),
    })
}

fn parse_signal(ctx: &mut Ctx<'_>, s: &Sp<String>, field: &str) -> Option<Signal> {
    match s.get_ref().parse::<Signal>() {
        Ok(sig) => Some(sig),
        Err(e) => {
            ctx.err(Some(s.span()), field, e);
            None
        }
    }
}

fn build_step(ctx: &mut Ctx<'_>, step: Sp<RawStep>, i: usize) -> Option<RuleStep> {
    let span = step.span();
    let s = step.into_inner();
    let f = |name: &str| format!("actions[{i}].{name}");
    let after_ms = match &s.after {
        Some(v) => ctx.duration(v, &f("after"))?,
        None => 0,
    };
    let kind = s.do_.get_ref().trim().to_owned();
    // Which optional keys each `do` accepts.
    let allowed: &[&str] = match kind.as_str() {
        "notify" => &["message"],
        "renice" => &["nice"],
        "ionice" => &["class", "level"],
        "affinity" => &["cpus"],
        "freeze" => &["thaw_after"],
        "signal" => &["signal", "escalate_after"],
        "term" => &["escalate_after"],
        "kill" => &[],
        "kill_tree" => &["signal"],
        "thaw" => {
            ctx.err(
                Some(s.do_.span()),
                &f("do"),
                "\"thaw\" is not a rule step; use undo_when_clear or freeze's thaw_after",
            );
            return None;
        }
        other => {
            ctx.err(
                Some(s.do_.span()),
                &f("do"),
                format!(
                    "unknown action {other:?} (one of: notify, renice, ionice, affinity, freeze, signal, term, kill, kill_tree)"
                ),
            );
            return None;
        }
    };
    let present: [(&str, Option<Range<usize>>); 8] = [
        ("nice", s.nice.as_ref().map(Spanned::span)),
        ("class", s.class.as_ref().map(Spanned::span)),
        ("level", s.level.as_ref().map(Spanned::span)),
        ("cpus", s.cpus.as_ref().map(Spanned::span)),
        ("thaw_after", s.thaw_after.as_ref().map(Spanned::span)),
        ("signal", s.signal.as_ref().map(Spanned::span)),
        (
            "escalate_after",
            s.escalate_after.as_ref().map(Spanned::span),
        ),
        ("message", s.message.as_ref().map(Spanned::span)),
    ];
    let mut ok = true;
    for (key, sp) in present {
        if let Some(sp) = sp {
            if !allowed.contains(&key) {
                ctx.err(
                    Some(sp),
                    &f(key),
                    format!("`{key}` does not apply to do = {kind:?}"),
                );
                ok = false;
            }
        }
    }
    if !ok {
        return None;
    }
    let required = |ctx: &mut Ctx<'_>, key: &str| {
        ctx.err(
            Some(span.clone()),
            &f(key),
            format!("do = {kind:?} needs `{key}`"),
        );
    };
    let action = match kind.as_str() {
        "notify" => None,
        "renice" => {
            let Some(n) = &s.nice else {
                required(ctx, "nice");
                return None;
            };
            let v = *n.get_ref();
            if !(-20..=19).contains(&v) {
                ctx.err(
                    Some(n.span()),
                    &f("nice"),
                    format!("nice must be -20..19, got {v}"),
                );
                return None;
            }
            Some(Action::Renice { nice: v as i32 })
        }
        "ionice" => {
            let Some(c) = &s.class else {
                required(ctx, "class");
                return None;
            };
            let class = match c.get_ref().as_str() {
                "idle" => IoClass::Idle,
                "best_effort" | "best-effort" | "be" => IoClass::BestEffort,
                "realtime" | "rt" => IoClass::Realtime,
                "none" => IoClass::None,
                other => {
                    ctx.err(
                        Some(c.span()),
                        &f("class"),
                        format!("unknown I/O class {other:?} (idle, best_effort, realtime, none)"),
                    );
                    return None;
                }
            };
            let level = match &s.level {
                Some(l) => {
                    let v = *l.get_ref();
                    if !(0..=7).contains(&v) {
                        ctx.err(
                            Some(l.span()),
                            &f("level"),
                            format!("level must be 0..7, got {v}"),
                        );
                        return None;
                    }
                    v as u8
                }
                None => 4,
            };
            Some(Action::Ionice { class, level })
        }
        "affinity" => {
            let Some(c) = &s.cpus else {
                required(ctx, "cpus");
                return None;
            };
            if c.get_ref().is_empty() {
                ctx.err(Some(c.span()), &f("cpus"), "needs at least one CPU");
                return None;
            }
            let mut cpus = Vec::new();
            for &n in c.get_ref() {
                match u32::try_from(n) {
                    Ok(n) if n < 4096 => cpus.push(n),
                    _ => {
                        ctx.err(Some(c.span()), &f("cpus"), format!("invalid CPU index {n}"));
                        return None;
                    }
                }
            }
            cpus.sort_unstable();
            cpus.dedup();
            Some(Action::Affinity { cpus })
        }
        "freeze" => {
            let thaw = match &s.thaw_after {
                Some(v) => {
                    let ms = ctx.duration(v, &f("thaw_after"))?;
                    if ms == 0 {
                        ctx.err(Some(v.span()), &f("thaw_after"), "must be longer than 0s");
                        return None;
                    }
                    ms
                }
                None => DEFAULT_THAW_AFTER_MS,
            };
            Some(Action::Freeze {
                thaw_after_ms: Some(thaw),
            })
        }
        "signal" | "term" | "kill" => {
            let signal = match kind.as_str() {
                "term" => Signal::Term,
                "kill" => Signal::Kill,
                _ => match &s.signal {
                    Some(sig) => parse_signal(ctx, sig, &f("signal"))?,
                    None => {
                        required(ctx, "signal");
                        return None;
                    }
                },
            };
            let escalate_after_ms = match &s.escalate_after {
                Some(v) => {
                    let ms = ctx.duration(v, &f("escalate_after"))?;
                    if !signal.is_terminating() || signal == Signal::Kill {
                        ctx.err(
                            Some(v.span()),
                            &f("escalate_after"),
                            format!("escalation only applies to terminating signals other than KILL, not {}", signal.name()),
                        );
                        return None;
                    }
                    if ms > 60_000 {
                        ctx.err(Some(v.span()), &f("escalate_after"), "must be at most 60s");
                        return None;
                    }
                    Some(ms)
                }
                None => None,
            };
            Some(Action::Signal {
                signal,
                escalate_after_ms,
            })
        }
        "kill_tree" => {
            let signal = match &s.signal {
                Some(sig) => parse_signal(ctx, sig, &f("signal"))?,
                None => Signal::Term,
            };
            Some(Action::KillTree { signal })
        }
        _ => None,
    };
    Some(RuleStep {
        after_ms,
        action,
        message: s.message.map(Spanned::into_inner),
    })
}

fn build_spec(ctx: &mut Ctx<'_>, r: RawRule) -> Option<RuleSpec> {
    let start_issues = ctx.issues.len();
    let name = r.name.get_ref().clone();
    if let Err(e) = validate_name(&name) {
        ctx.err(Some(r.name.span()), "name", e);
    }
    let matcher = build_match(ctx, r.matcher);
    let when = build_when(ctx, r.when);
    let cooldown_ms = match &r.cooldown {
        Some(v) => ctx.duration(v, "cooldown"),
        None => Some(DEFAULT_COOLDOWN_MS),
    };
    let actions_span = r.actions.span();
    let raw_steps = r.actions.into_inner();
    if raw_steps.is_empty() {
        ctx.err(
            Some(actions_span.clone()),
            "actions",
            "needs at least one action",
        );
    }
    let mut steps = Vec::new();
    let mut spans = Vec::new();
    for (i, s) in raw_steps.into_iter().enumerate() {
        let sp = s.span();
        if let Some(step) = build_step(ctx, s, i) {
            steps.push(step);
            spans.push((i, sp));
        }
    }
    if ctx.issues.len() > start_issues {
        return None;
    }
    // Ordering and reachability.
    for w in 0..steps.len().saturating_sub(1) {
        if steps[w].after_ms > steps[w + 1].after_ms {
            let (i, sp) = spans[w + 1].clone();
            ctx.err(
                Some(sp),
                &format!("actions[{i}].after"),
                format!(
                    "actions must be ordered by `after` ({} comes after {})",
                    format_duration_ms(steps[w + 1].after_ms),
                    format_duration_ms(steps[w].after_ms)
                ),
            );
            return None;
        }
    }
    if let Some(t) = steps
        .iter()
        .position(|s| s.action.as_ref().is_some_and(is_terminal))
    {
        if t + 1 < steps.len() {
            let (i, sp) = spans[t + 1].clone();
            ctx.warn(
                Some(sp),
                &format!("actions[{i}]"),
                "this step comes after a terminating signal and only runs if the process survives it",
            );
        }
    }
    let undo_when_clear = r.undo_when_clear.unwrap_or(true);
    let spec = RuleSpec {
        name,
        description: r.description,
        enabled: r.enabled.unwrap_or(true),
        dry_run: r.dry_run.unwrap_or(false),
        matcher: matcher?,
        when: when?,
        cooldown_ms: cooldown_ms?,
        steps,
        undo_when_clear,
    };
    if spec.matcher.name.is_none()
        && spec.matcher.unit.is_none()
        && spec.matcher.cgroup.is_none()
        && spec
            .steps
            .iter()
            .any(|s| s.action.as_ref().is_some_and(is_terminal))
    {
        ctx.warn(
            Some(actions_span),
            "match",
            "this rule can terminate any matching process; consider narrowing `match`",
        );
    }
    Some(spec)
}

// ---------------------------------------------------------------------------
// Canonical TOML
// ---------------------------------------------------------------------------

fn q(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn value_toml(metric: Metric, v: f64) -> String {
    let pretty = format_metric_value(metric, v);
    if parse_metric_value(metric, &toml::Value::String(pretty.clone())) == Ok(v) {
        q(&pretty)
    } else if v.fract() == 0.0 && v < 9.0e15 {
        format!("{}", v as u64)
    } else {
        format!("{v}")
    }
}

/// Renders a rule as a `[[rule]]` table in the documented format. Parsing
/// the output yields the same [`RuleSpec`].
pub fn to_toml(spec: &RuleSpec) -> String {
    let mut o = String::from("[[rule]]\n");
    o.push_str(&format!("name = {}\n", q(&spec.name)));
    if let Some(d) = &spec.description {
        o.push_str(&format!("description = {}\n", q(d)));
    }
    o.push_str(&format!("enabled = {}\n", spec.enabled));
    o.push_str(&format!("dry_run = {}\n", spec.dry_run));
    let mut m = Vec::new();
    if let Some(n) = &spec.matcher.name {
        m.push(format!("name = {}", q(n)));
    }
    if let Some(u) = &spec.matcher.user {
        m.push(format!("user = {}", q(u)));
    }
    if let Some(u) = &spec.matcher.unit {
        m.push(format!("unit = {}", q(u)));
    }
    if let Some(c) = &spec.matcher.cgroup {
        m.push(format!("cgroup = {}", q(c)));
    }
    m.push(format!(
        "exclude_protected = {}",
        spec.matcher.exclude_protected
    ));
    o.push_str(&format!("match = {{ {} }}\n", m.join(", ")));
    let cond = |c: &RuleCondition| {
        format!(
            "metric = {}, op = {}, value = {}",
            q(c.metric.as_str()),
            q(c.op.as_str()),
            value_toml(c.metric, c.value)
        )
    };
    let timing = format!(
        "for = {}, clear_for = {}",
        q(&format_duration_ms(spec.when.for_ms)),
        q(&format_duration_ms(spec.when.clear_for_ms))
    );
    match (spec.when.conditions.as_slice(), spec.when.combine) {
        ([c], Combine::All) => o.push_str(&format!("when = {{ {}, {timing} }}\n", cond(c))),
        (cs, combine) => {
            let key = match combine {
                Combine::All => "all",
                Combine::Any => "any",
            };
            let list = cs
                .iter()
                .map(|c| format!("{{ {} }}", cond(c)))
                .collect::<Vec<_>>()
                .join(", ");
            o.push_str(&format!("when = {{ {key} = [{list}], {timing} }}\n"));
        }
    }
    o.push_str(&format!(
        "cooldown = {}\n",
        q(&format_duration_ms(spec.cooldown_ms))
    ));
    o.push_str("actions = [\n");
    for s in &spec.steps {
        let mut f = vec![format!("after = {}", q(&format_duration_ms(s.after_ms)))];
        match &s.action {
            None => f.push("do = \"notify\"".into()),
            Some(Action::Renice { nice }) => {
                f.push("do = \"renice\"".into());
                f.push(format!("nice = {nice}"));
            }
            Some(Action::Ionice { class, level }) => {
                let c = match class {
                    IoClass::Idle => "idle",
                    IoClass::BestEffort => "best_effort",
                    IoClass::Realtime => "realtime",
                    IoClass::None => "none",
                };
                f.push("do = \"ionice\"".into());
                f.push(format!("class = {}", q(c)));
                f.push(format!("level = {level}"));
            }
            Some(Action::Affinity { cpus }) => {
                f.push("do = \"affinity\"".into());
                f.push(format!(
                    "cpus = [{}]",
                    cpus.iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            Some(Action::Freeze { thaw_after_ms }) => {
                f.push("do = \"freeze\"".into());
                f.push(format!(
                    "thaw_after = {}",
                    q(&format_duration_ms(
                        thaw_after_ms.unwrap_or(DEFAULT_THAW_AFTER_MS)
                    ))
                ));
            }
            Some(Action::Thaw) => f.push("do = \"thaw\"".into()),
            Some(Action::Signal {
                signal,
                escalate_after_ms,
            }) => {
                f.push("do = \"signal\"".into());
                f.push(format!("signal = {}", q(signal.name())));
                if let Some(ms) = escalate_after_ms {
                    f.push(format!("escalate_after = {}", q(&format_duration_ms(*ms))));
                }
            }
            Some(Action::KillTree { signal }) => {
                f.push("do = \"kill_tree\"".into());
                f.push(format!("signal = {}", q(signal.name())));
            }
        }
        if let Some(m) = &s.message {
            f.push(format!("message = {}", q(m)));
        }
        o.push_str(&format!("  {{ {} }},\n", f.join(", ")));
    }
    o.push_str("]\n");
    o.push_str(&format!("undo_when_clear = {}\n", spec.undo_when_clear));
    o
}
