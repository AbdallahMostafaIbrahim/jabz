//! Rule model, evaluator and backtest tests with synthetic feeds.

use super::*;
use crate::protocol::{Action, Combine, CompareOp, IoClass, Metric, ProcBrief, RulePhase, Signal};
use crate::ProcId;

const MIB: u64 = 1024 * 1024;

fn obs(pid: i32, name: &str, rss: u64, cpu: f64) -> Observation {
    Observation {
        brief: ProcBrief {
            id: ProcId::new(pid, 5000 + pid as u64),
            name: name.into(),
            uid: 1000,
            user: "alice".into(),
            rss,
        },
        comm: name.into(),
        exe: format!("/usr/bin/{name}"),
        cgroup: Some("/user.slice/user-1000.slice/app-x.scope".into()),
        unit: Some("app-x.scope".into()),
        protected: false,
        metrics: Metrics {
            cpu_pct: cpu,
            rss,
            rss_pct: rss as f64 * 100.0 / (8192.0 * MIB as f64),
            io_read_bps: None,
            io_write_bps: Some(0.0),
            threads: 4,
            fds: Some(10),
        },
    }
}

fn rules(src: &str) -> Vec<Rule> {
    match parse_rules(src) {
        Ok(p) => p.rules,
        Err(e) => panic!("parse failed: {e:?}"),
    }
}

fn issues(src: &str) -> Vec<crate::protocol::RuleIssue> {
    match parse_rules(src) {
        Ok(p) => panic!("expected errors, got {:?}", p.rules),
        Err(e) => e,
    }
}

/// Kinds of decisions as short strings, e.g. "act:renice@0".
fn kinds(ds: &[Decision]) -> Vec<String> {
    ds.iter()
        .map(|d| {
            let k = match &d.kind {
                DecisionKind::Act(a) => format!("act:{}", a.kind()),
                DecisionKind::Notify(_) => "notify".into(),
                DecisionKind::Undo(a) => format!("undo:{}", a.kind()),
            };
            format!("{k}#{}", d.step)
        })
        .collect()
}

const HOG: &str = r#"
[[rule]]
name = "hog"
match = { name = "^hog$" }
when = { metric = "rss", op = ">", value = "100MiB", for = "2s", clear_for = "1s" }
cooldown = "10s"
actions = [
  { after = "0s", do = "notify" },
  { after = "0s", do = "renice", nice = 10 },
  { after = "3s", do = "freeze", thaw_after = "1m" },
  { after = "5s", do = "signal", signal = "TERM", escalate_after = "2s" },
]
undo_when_clear = true
"#;

/// Runs `ticks` (time, rss MiB) for pid 7 through `ev`, returning decisions per tick.
fn feed(ev: &mut Evaluator, ticks: &[(u64, u64)]) -> Vec<(u64, Vec<String>)> {
    ticks
        .iter()
        .map(|&(t, mib)| {
            (
                t,
                kinds(&ev.tick(t, &[obs(7, "hog", mib * MIB, 1.0)], true)),
            )
        })
        .filter(|(_, k)| !k.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn plan_example_parses() {
    let src = r#"
[[rule]]
name = "browser memory hog"
enabled = true
dry_run = false
match = { name = "firefox|chrome", user = "*", exclude_protected = true }   # regex on comm/exe
when = { metric = "rss", op = ">", value = "2GiB", for = "30s" }
cooldown = "5m"
actions = [
  { after = "0s",  do = "notify" },
  { after = "0s",  do = "renice", nice = 10 },
  { after = "60s", do = "freeze", thaw_after = "2m" },
  { after = "5m",  do = "signal", signal = "TERM", escalate_after = "10s" },
]
undo_when_clear = true
"#;
    let p = parse_rules(src).unwrap();
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    let s = &p.rules[0].spec;
    assert_eq!(s.name, "browser memory hog");
    assert_eq!(s.matcher.name.as_deref(), Some("firefox|chrome"));
    assert_eq!(s.matcher.user, None, "user = \"*\" is normalized away");
    assert_eq!(s.when.conditions[0].metric, Metric::Rss);
    assert_eq!(s.when.conditions[0].op, CompareOp::Gt);
    assert_eq!(s.when.conditions[0].value, 2.0 * 1024.0 * MIB as f64);
    assert_eq!(s.when.for_ms, 30_000);
    assert_eq!(s.when.clear_for_ms, 30_000, "clear_for defaults to for");
    assert_eq!(s.cooldown_ms, 300_000);
    assert_eq!(s.steps.len(), 4);
    assert_eq!(s.steps[0].action, None);
    assert_eq!(s.steps[1].action, Some(Action::Renice { nice: 10 }));
    assert_eq!(
        s.steps[2].action,
        Some(Action::Freeze {
            thaw_after_ms: Some(120_000)
        })
    );
    assert_eq!(s.steps[3].after_ms, 300_000);
    assert_eq!(
        s.steps[3].action,
        Some(Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: Some(10_000)
        })
    );
    assert!(s.undo_when_clear);
    assert_eq!(
        p.rules[0].summary(),
        "rss > 2GiB for 30s → notify, renice 10, +1m freeze 2m, +5m TERM (KILL after 10s); undo when clear"
    );
}

#[test]
fn defaults_and_multiple_conditions() {
    let r = rules(
        r#"
[[rule]]
name = "busy"
when = { any = [ { metric = "cpu_pct", op = ">=", value = "90%" }, { metric = "io_write_bps", op = ">", value = "50MB/s" } ], for = "10s" }
actions = [ { do = "ionice", class = "idle" }, { do = "affinity", cpus = [1, 0, 1] } ]

[[rule]]
name = "leaky"
dry_run = true
when = { all = [ { metric = "fds", op = ">", value = 1000 }, { metric = "threads", op = "<", value = "50" } ] }
actions = [ { do = "notify", message = "{name} leaks fds" } ]
undo_when_clear = false
"#,
    );
    assert_eq!(r.len(), 2);
    let a = &r[0].spec;
    assert!(a.enabled && !a.dry_run);
    assert_eq!(a.when.combine, Combine::Any);
    assert_eq!(a.when.conditions[1].value, 5e7);
    assert_eq!(a.cooldown_ms, model::DEFAULT_COOLDOWN_MS);
    assert_eq!(
        a.steps[0].action,
        Some(Action::Ionice {
            class: IoClass::Idle,
            level: 4
        })
    );
    assert_eq!(
        a.steps[1].action,
        Some(Action::Affinity { cpus: vec![0, 1] })
    );
    assert!(a.matcher.exclude_protected);
    let b = &r[1].spec;
    assert!(b.dry_run && !b.undo_when_clear);
    assert_eq!(b.when.combine, Combine::All);
    assert_eq!(b.when.for_ms, 0);
}

#[test]
fn canonical_toml_round_trips() {
    for src in [
        HOG,
        r#"[[rule]]
name = "x.y z"
description = "quote \" and newline \n"
match = { user = "alice|bob", unit = "app-*.scope", cgroup = "/user.slice/*" }
when = { any = [ { metric = "rss_pct", op = "<=", value = 12.5 }, { metric = "rss", op = ">", value = 1000001 } ], for = "1h30m", clear_for = "0s" }
cooldown = "0s"
actions = [ { do = "kill_tree", signal = "KILL" }, { after = "1s", do = "kill" }, { after = "2s", do = "term", escalate_after = "5s" }, { after = "3s", do = "ionice", class = "best_effort", level = 2 } ]
"#,
    ] {
        let a = rules(src);
        let text: String = a.iter().map(|r| to_toml(&r.spec)).collect();
        let b = rules(&text);
        assert_eq!(a, b, "{text}");
    }
}

#[test]
fn parse_errors_have_positions_and_fields() {
    // Syntax error: line reported.
    let e = issues("[[rule]]\nname = \"x\"\nwhen = {\n");
    assert_eq!(e.len(), 1);
    assert!(e[0].line.is_some());

    // Several semantic errors in one go, each with line, column and field.
    let src = r#"[[rule]]
name = "bad"
when = { metric = "rssz", op = "~", value = "2GiB", for = "30" }
actions = [
  { do = "renice", nice = 40 },
  { do = "freeze", nice = 1 },
  { do = "explode" },
]
"#;
    let e = issues(src);
    let find = |field: &str| {
        e.iter()
            .find(|i| i.field.as_deref() == Some(field))
            .unwrap_or_else(|| panic!("no issue for {field}: {e:#?}"))
    };
    let m = find("when.metric");
    assert_eq!((m.line, m.column), (Some(3), Some(19)));
    assert!(m.message.contains("unknown metric \"rssz\""));
    assert!(m.message.contains("cpu_pct"));
    assert_eq!(m.rule.as_deref(), Some("bad"));
    assert!(find("when.op").message.contains("unknown operator"));
    assert!(find("when.for").message.contains("missing unit"));
    let n = find("actions[0].nice");
    assert_eq!(n.line, Some(5));
    assert!(n.message.contains("-20..19"));
    assert!(find("actions[1].nice")
        .message
        .contains("does not apply to do = \"freeze\""));
    assert!(find("actions[2].do").message.contains("unknown action"));
    // Display form is compiler-like.
    assert!(m
        .to_string()
        .starts_with("3:19: rule \"bad\": when.metric: "));
}

#[test]
fn more_validation() {
    let cases: &[(&str, &str)] = &[
        ("", "no rules found"),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = []\n",
            "at least one action",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\" }\nactions = [{do=\"notify\"}]\n",
            "missing value",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{after=\"5s\", do=\"notify\"},{after=\"1s\", do=\"notify\"}]\n",
            "ordered by `after`",
        ),
        (
            "[[rule]]\nname = \"a:b\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n",
            "rule name contains ':'",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n",
            "duplicate rule name",
        ),
        (
            "[[rule]]\nname = \"a\"\nmatch = { name = \"(\" }\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n",
            "invalid regex",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"io_read_bps\", op = \">\", value = \"5MB\" }\nactions = [{do=\"notify\"}]\n",
            "per second",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"signal\", signal=\"USR1\", escalate_after=\"1s\"}]\n",
            "escalation only applies",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"thaw\"}]\n",
            "not a rule step",
        ),
        (
            "[[rule]]\nname = \"a\"\nbogus = 1\nwhen = { metric = \"rss\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n",
            "unknown field `bogus`",
        ),
        (
            "[[rule]]\nname = \"a\"\nwhen = { metric = \"rss\", op = \">\", value = 1, any = [] }\nactions = [{do=\"notify\"}]\n",
            "not both",
        ),
    ];
    for (src, want) in cases {
        let e = issues(src);
        assert!(
            e.iter().any(|i| i.message.contains(want)),
            "{want:?} not in {e:#?}"
        );
    }
}

#[test]
fn warnings_do_not_block() {
    let p = parse_rules(
        r#"[[rule]]
name = "w"
match = { exclude_protected = false }
when = { metric = "cpu_pct", op = ">", value = 90 }
actions = [ { do = "kill" }, { after = "1s", do = "notify" } ]
"#,
    )
    .unwrap();
    let fields: Vec<_> = p.warnings.iter().filter_map(|w| w.field.clone()).collect();
    assert!(
        fields.contains(&"match.exclude_protected".to_owned()),
        "{fields:?}"
    );
    assert!(fields.contains(&"actions[1]".to_owned()), "{fields:?}");
    assert!(fields.contains(&"match".to_owned()), "{fields:?}");
}

#[test]
fn packaged_examples_are_valid() {
    for (file, src) in [
        (
            "memory-hog.toml",
            include_str!("../../../../packaging/rules.d/memory-hog.toml"),
        ),
        (
            "cpu-runaway.toml",
            include_str!("../../../../packaging/rules.d/cpu-runaway.toml"),
        ),
        (
            "fd-leak.toml",
            include_str!("../../../../packaging/rules.d/fd-leak.toml"),
        ),
    ] {
        let p = parse_rules(src).unwrap_or_else(|e| panic!("{file}: {e:#?}"));
        assert!(!p.rules.is_empty(), "{file}");
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

#[test]
fn pending_then_fire_at_for() {
    let mut ev = Evaluator::new(rules(HOG));
    let fired = feed(
        &mut ev,
        &[(0, 50), (1000, 200), (2000, 200), (2999, 200), (3000, 200)],
    );
    // True since 1000; `for` = 2s → fires at 3000 with both t+0 steps.
    assert_eq!(
        fired,
        vec![(3000, vec!["notify#0".into(), "act:renice#1".into()])]
    );
    let t = ev.targets("hog");
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].phase, RulePhase::Firing);
    assert_eq!(t[0].steps_fired, 2);
}

#[test]
fn pending_resets_when_condition_drops() {
    let mut ev = Evaluator::new(rules(HOG));
    let fired = feed(
        &mut ev,
        &[
            (0, 200),
            (1500, 200),
            (1600, 10),
            (2000, 200),
            (3000, 200),
            (3999, 200),
            (4000, 200),
        ],
    );
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].0, 4000, "the hold restarted at 2000");
}

#[test]
fn graduated_steps_fire_at_their_offsets() {
    let mut ev = Evaluator::new(rules(HOG));
    let ticks: Vec<(u64, u64)> = (0..=10).map(|s| (s * 1000, 200)).collect();
    let fired = feed(&mut ev, &ticks);
    // Activated at 2000: +0 notify/renice, +3s freeze, +5s TERM.
    assert_eq!(
        fired,
        vec![
            (2000, vec!["notify#0".into(), "act:renice#1".into()]),
            (5000, vec!["act:freeze#2".into()]),
            (7000, vec!["act:signal#3".into()]),
        ]
    );
    // After the terminating step: cooldown, no undo, nothing more.
    assert_eq!(ev.targets("hog")[0].phase, RulePhase::Cooldown);
}

#[test]
fn coarse_ticks_fire_all_due_steps_at_once() {
    let mut ev = Evaluator::new(rules(HOG));
    let fired = feed(&mut ev, &[(0, 200), (2000, 200), (10_000, 200)]);
    assert_eq!(
        fired[1],
        (10_000, vec!["act:freeze#2".into(), "act:signal#3".into()])
    );
}

#[test]
fn clear_undoes_reversible_steps_then_cooldown() {
    let mut ev = Evaluator::new(rules(HOG));
    let fired = feed(
        &mut ev,
        &[
            (0, 200),
            (2000, 200), // fire: notify, renice
            (5000, 200), // freeze
            (5500, 10),  // clearing starts
            (6000, 10),  // 500 ms < clear_for
            (6500, 10),  // cleared: undo freeze, then renice
            (7000, 200), // cooldown (10s from 6500): ignored
            (16_000, 200),
            (16_500, 200), // cooldown over at 16_500 → pending
            (18_500, 200), // fires again
        ],
    );
    assert_eq!(
        fired,
        vec![
            (2000, vec!["notify#0".into(), "act:renice#1".into()]),
            (5000, vec!["act:freeze#2".into()]),
            (6500, vec!["undo:freeze#2".into(), "undo:renice#1".into()]),
            (18_500, vec!["notify#0".into(), "act:renice#1".into()]),
        ]
    );
}

#[test]
fn condition_returning_during_clearing_resumes_without_undo() {
    let mut ev = Evaluator::new(rules(HOG));
    let fired = feed(
        &mut ev,
        &[(0, 200), (2000, 200), (3000, 10), (3500, 200), (5000, 200)],
    );
    assert_eq!(
        fired,
        vec![
            (2000, vec!["notify#0".into(), "act:renice#1".into()]),
            (5000, vec!["act:freeze#2".into()]),
        ]
    );
}

#[test]
fn no_undo_without_undo_when_clear() {
    let src = HOG.replace("undo_when_clear = true", "undo_when_clear = false");
    let mut ev = Evaluator::new(rules(&src));
    let fired = feed(&mut ev, &[(0, 200), (2000, 200), (3000, 10), (5000, 10)]);
    assert_eq!(fired.len(), 1);
    assert_eq!(ev.targets("hog")[0].phase, RulePhase::Cooldown);
}

#[test]
fn exited_process_state_is_dropped() {
    let mut ev = Evaluator::new(rules(HOG));
    feed(&mut ev, &[(0, 200), (2000, 200)]);
    assert_eq!(ev.targets("hog").len(), 1);
    // Complete feed without pid 7: exited, no undo for a dead process.
    let d = ev.tick(3000, &[obs(8, "other", MIB, 0.0)], true);
    assert!(d.is_empty(), "{d:?}");
    assert!(ev.targets("hog").is_empty());
    // An incomplete feed keeps state until it is stale.
    feed(&mut ev, &[(4000, 200)]);
    ev.tick(5000, &[], false);
    assert_eq!(ev.targets("hog").len(), 1);
    ev.forget_stale(20_000, 10_000);
    assert!(ev.targets("hog").is_empty());
}

#[test]
fn pid_reuse_starts_fresh() {
    let mut ev = Evaluator::new(rules(HOG));
    feed(&mut ev, &[(0, 200), (2000, 200)]);
    let mut reused = obs(7, "hog", 200 * MIB, 0.0);
    reused.brief.id = ProcId::new(7, 99_999);
    let d = ev.tick(3000, &[reused.clone()], true);
    assert!(d.is_empty(), "new process starts pending: {d:?}");
    let t = ev.targets("hog");
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].proc.id, reused.brief.id);
    assert_eq!(t[0].phase, RulePhase::Pending);
}

#[test]
fn dry_run_decisions_are_marked() {
    let src = HOG.replace("cooldown", "dry_run = true\ncooldown");
    let mut ev = Evaluator::new(rules(&src));
    let mut all = Vec::new();
    for t in (0..=8).map(|s| s * 1000) {
        all.extend(ev.tick(t, &[obs(7, "hog", 200 * MIB, 0.0)], true));
    }
    assert_eq!(all.len(), 4);
    assert!(all.iter().all(|d| d.dry_run));
    assert!(all.iter().all(|d| d.to_firing().dry_run));
}

#[test]
fn protected_processes_never_match() {
    let src = HOG.replace(
        "match = { name = \"^hog$\" }",
        "match = { name = \"^hog$\", exclude_protected = false }",
    );
    let mut ev = Evaluator::new(rules(&src));
    let mut p = obs(7, "hog", 500 * MIB, 0.0);
    p.protected = true;
    for t in (0..=10).map(|s| s * 1000) {
        assert!(ev.tick(t, &[p.clone()], true).is_empty());
    }
    assert!(ev.targets("hog").is_empty());
}

#[test]
fn match_filters() {
    let r = rules(
        r#"[[rule]]
name = "m"
match = { name = "^/opt/app/", user = "ali*", unit = "app-*.scope", cgroup = "/user.slice/*" }
when = { metric = "rss", op = ">", value = 0 }
actions = [ { do = "notify" } ]
"#,
    );
    let rule = &r[0];
    let mut o = obs(1, "worker", MIB, 0.0);
    assert!(!rule.matches(&o), "exe is /usr/bin/worker");
    o.exe = "/opt/app/worker".into();
    assert!(rule.matches(&o));
    o.brief.user = "bob".into();
    assert!(!rule.matches(&o));
    o.brief.user = "alice".into();
    o.unit = None;
    assert!(!rule.matches(&o));
    o.unit = Some("app-x.scope".into());
    o.cgroup = Some("/system.slice/x".into());
    assert!(!rule.matches(&o));
}

#[test]
fn any_all_and_unknown_metrics() {
    let any = &rules(
        r#"[[rule]]
name = "any"
when = { any = [ { metric = "cpu_pct", op = ">", value = 50 }, { metric = "io_read_bps", op = ">=", value = 0 } ] }
actions = [ { do = "notify" } ]
"#,
    )[0];
    let all = &rules(
        r#"[[rule]]
name = "all"
when = { all = [ { metric = "cpu_pct", op = ">", value = 50 }, { metric = "fds", op = ">=", value = 10 } ] }
actions = [ { do = "notify" } ]
"#,
    )[0];
    let mut o = obs(1, "x", MIB, 10.0);
    assert_eq!(any.condition(&o), None, "io_read_bps unknown never holds");
    assert_eq!(all.condition(&o), None);
    o.metrics.cpu_pct = 80.0;
    assert_eq!(any.condition(&o).as_deref(), Some("cpu_pct 80% > 50%"));
    assert_eq!(
        all.condition(&o).as_deref(),
        Some("cpu_pct 80% > 50% and fds 10 >= 10")
    );
    o.metrics.fds = None;
    assert_eq!(all.condition(&o), None);
}

#[test]
fn notify_message_and_reason() {
    let r = rules(
        r#"[[rule]]
name = "n"
when = { metric = "rss", op = ">", value = "1MiB", for = "1s" }
actions = [ { do = "notify", message = "[{rule}] {name}/{pid} by {user}: {reason}" } ]
"#,
    );
    let mut ev = Evaluator::new(r);
    ev.tick(0, &[obs(3, "big", 2 * MIB, 0.0)], true);
    let d = ev.tick(1000, &[obs(3, "big", 2 * MIB, 0.0)], true);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].reason, "rss 2MiB > 1MiB for 1s");
    assert_eq!(
        d[0].kind,
        DecisionKind::Notify("[n] big/3 by alice: rss 2MiB > 1MiB for 1s".into())
    );
    let f = d[0].to_firing();
    assert_eq!(f.action, None);
    assert_eq!(
        f.message.as_deref(),
        Some("[n] big/3 by alice: rss 2MiB > 1MiB for 1s")
    );
}

#[test]
fn changing_or_removing_a_rule_undoes_its_actions() {
    let hog = rules(HOG);
    let mut ev = Evaluator::new(hog.clone());
    feed(&mut ev, &[(0, 200), (2000, 200)]);
    // Same rules again: state kept, no decisions.
    assert!(ev.set_rules(hog.clone(), 2500).is_empty());
    assert_eq!(ev.targets("hog").len(), 1);
    // Rule removed: renice is undone.
    let d = ev.set_rules(Vec::new(), 3000);
    assert_eq!(kinds(&d), vec!["undo:renice#1".to_owned()]);
    assert!(ev.targets("hog").is_empty());
}

#[test]
fn evaluator_is_deterministic() {
    let run = || {
        let mut ev = Evaluator::new(rules(HOG));
        let mut out = Vec::new();
        for t in (0..20).map(|s| s * 700) {
            let procs: Vec<Observation> = (1..6)
                .map(|p| obs(p, "hog", (t / 100 + p as u64 * 37) % 300 * MIB, 0.0))
                .collect();
            out.extend(ev.tick(t, &procs, true));
        }
        out
    };
    let a = run();
    assert!(!a.is_empty());
    assert_eq!(a, run());
}

// ---------------------------------------------------------------------------
// Backtest
// ---------------------------------------------------------------------------

#[test]
fn backtest_replays_history() {
    // Samples every 10 s; pid 7 grows past 100 MiB at t=20 s and drops at 80 s.
    let mut rows = Vec::new();
    for i in 0..12u64 {
        let t = 1_000_000 + i * 10_000;
        let mib = if (2..8).contains(&i) { 300 } else { 50 };
        rows.push(HistoryRow {
            ts_ms: t,
            obs: obs(7, "hog", mib * MIB, 0.0),
        });
        rows.push(HistoryRow {
            ts_ms: t,
            obs: obs(9, "idle", MIB, 0.0),
        });
    }
    let r = backtest(rules(HOG), &rows, 1_000_000, 1_120_000, Coverage::default());
    assert_eq!(r.evaluated_samples, 24);
    assert_eq!(r.processes, 2);
    assert_eq!(r.rules, vec!["hog".to_owned()]);
    let got: Vec<(u64, u32, bool)> = r
        .firings
        .iter()
        .map(|f| (f.ts_ms - 1_000_000, f.step, f.undo))
        .collect();
    // Pending at 20 s, fires at 30 s (notify+renice), freeze at 40 s (+3s ≤ 10s),
    // TERM at 40 s too (+5s): terminal → cooldown (10 s), no undo. The
    // process survived in the history, so after the cooldown it is pending
    // again at 50 s and the rule fires a second time at 60 s / 70 s.
    assert_eq!(
        got,
        vec![
            (30_000, 0, false),
            (30_000, 1, false),
            (40_000, 2, false),
            (40_000, 3, false),
            (60_000, 0, false),
            (60_000, 1, false),
            (70_000, 2, false),
            (70_000, 3, false),
        ]
    );
    assert!(r
        .firings
        .iter()
        .all(|f| f.rule == "hog" && f.proc.id.pid == 7));
    assert!(r.coverage_note.contains("every 10s"));
    assert!(r.coverage_note.contains("top 64"));
    assert!(r
        .coverage_note
        .contains("shorter than the sampling period (hog)"));
}

#[test]
fn backtest_undo_and_gaps() {
    let src = r#"[[rule]]
name = "cpu"
dry_run = false
when = { metric = "cpu_pct", op = ">", value = 90, for = "20s" }
cooldown = "0s"
actions = [ { do = "renice", nice = 10 } ]
"#;
    let mut rows = Vec::new();
    // Busy 0..60 s, with pid 4 missing from the 30 s sample (outside top-N).
    for i in 0..10u64 {
        if i == 3 {
            continue;
        }
        let cpu = if i < 6 { 99.0 } else { 1.0 };
        rows.push(HistoryRow {
            ts_ms: i * 10_000,
            obs: obs(4, "spin", MIB, cpu),
        });
    }
    let r = backtest(rules(src), &rows, 0, 100_000, Coverage::default());
    let got: Vec<(u64, bool)> = r.firings.iter().map(|f| (f.ts_ms, f.undo)).collect();
    // Fires at 20 s; one missed sample is not an exit; clears at 60 s and
    // undoes after clear_for (= for = 20 s) at 80 s.
    assert_eq!(got, vec![(20_000, false), (80_000, true)]);
    assert_eq!(r.firings[1].action, Some(Action::Renice { nice: 10 }));
}
