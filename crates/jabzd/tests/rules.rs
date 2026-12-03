//! End-to-end tests of the rules engine: a real `jabzd --user` with a private
//! rules directory, real memory hogs, and the audit log / event stream as
//! the observable result.

#![allow(clippy::unwrap_used)]

mod common;

use common::{nice, state, wait_until, Spawned, TestDaemon, CLIENT};
use jabz_client::{ClientError, Subscription};
use jabz_core::protocol::{
    Action, ActionOutcome, AuditEntry, AuditQueryParams, AuditResult, BacktestParams, ErrorCode,
    Event, EventBody, RuleFiring, RulePhase, RuleRef, Topic, Via,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_jabzd"))
}

fn code(e: &ClientError) -> ErrorCode {
    e.rpc()
        .unwrap_or_else(|| panic!("not an RPC error: {e}"))
        .code
}

const PYTHON: &str = "/usr/bin/python3";

/// A Python interpreter reachable under a unique name, so that its `comm`
/// (and thus the rule match) is unique to this test.
fn hog_exe(d: &TestDaemon, name: &str) -> PathBuf {
    let p = d.dir.join(name);
    std::os::unix::fs::symlink(PYTHON, &p).unwrap();
    p
}

/// Allocates (and touches) `mib` MiB, optionally frees it after
/// `free_after` seconds, then sleeps.
fn spawn_hog(exe: &Path, mib: u64, free_after: Option<u64>) -> Spawned {
    let free = free_after.map_or_else(String::new, |s| format!("time.sleep({s})\ndel b\n"));
    let script = format!("import time\nb = b'x' * ({mib} << 20)\n{free}time.sleep(120)\n");
    Spawned::new(exe.to_str().unwrap(), &["-c", &script])
}

fn events(d: &TestDaemon) -> Receiver<jabz_client::Result<Event>> {
    let sub = Subscription::open(Some(&d.socket), CLIENT, &[Topic::Events], None).unwrap();
    sub.into_channel()
}

/// Drains events for up to `wait`, keeping rule firings (and counting alerts).
fn firings(rx: &Receiver<jabz_client::Result<Event>>, wait: Duration) -> (Vec<RuleFiring>, usize) {
    let end = Instant::now() + wait;
    let mut out = Vec::new();
    let mut alerts = 0;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(Ok(e)) => match e.body {
                EventBody::RuleFiring(f) => out.push(f),
                EventBody::Alert(a) if a.rule.is_some() => alerts += 1,
                _ => {}
            },
            _ => break,
        }
    }
    (out, alerts)
}

fn rule_audit(d: &TestDaemon, rule: &str) -> Vec<AuditEntry> {
    d.client()
        .audit(AuditQueryParams {
            actor: Some(format!("rule:{rule}")),
            ..AuditQueryParams::default()
        })
        .unwrap()
}

fn hog_rule(name: &str, comm: &str, dry_run: bool) -> String {
    format!(
        r#"# e2e rule
[[rule]]
name = "{name}"
dry_run = {dry_run}
match = {{ name = "^{comm}$" }}
when = {{ metric = "rss", op = ">", value = "200MiB", for = "2s" }}
cooldown = "5m"
actions = [
  {{ after = "0s", do = "notify" }},
  {{ after = "0s", do = "renice", nice = 10 }},
  {{ after = "3s", do = "freeze", thaw_after = "1s" }},
]
undo_when_clear = false
"#
    )
}

#[test]
fn memory_hog_is_reniced_then_frozen_and_thawed() {
    if !Path::new(PYTHON).exists() {
        eprintln!("skipping: {PYTHON} not found");
        return;
    }
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let rx = events(&d);
    let put = c
        .rules_add(&hog_rule("e2e hog", "jabzhog-live", false))
        .unwrap();
    assert!(put.ok);
    assert_eq!(put.rules[0].name, "e2e hog");
    let exe = hog_exe(&d, "jabzhog-live");
    let hog = spawn_hog(&exe, 300, None);
    let pid = hog.pid();

    // renice fires once RSS > 200 MiB has held for 2 s.
    assert!(
        wait_until(Duration::from_secs(20), || nice(pid) == 10),
        "not reniced; log:\n{}",
        d.log()
    );
    // freeze 3 s later, then the 1 s auto-thaw.
    assert!(wait_until(Duration::from_secs(20), || {
        rule_audit(&d, "e2e hog")
            .iter()
            .any(|e| matches!(e.action, Action::Freeze { .. }))
    }));
    let audit = rule_audit(&d, "e2e hog");
    let renice = audit
        .iter()
        .find(|e| e.action == Action::Renice { nice: 10 })
        .unwrap();
    assert_eq!(renice.actor.via, Via::Rule("e2e hog".into()));
    assert_eq!(renice.target.id, hog.id);
    assert!(!renice.dry_run);
    assert!(matches!(
        renice.result,
        AuditResult::Ok {
            outcome: ActionOutcome::Applied
        }
    ));
    let freeze = audit
        .iter()
        .find(|e| matches!(e.action, Action::Freeze { .. }))
        .unwrap();
    assert!(matches!(
        freeze.result,
        AuditResult::Ok {
            outcome: ActionOutcome::Frozen { .. }
        }
    ));
    assert!(
        freeze.ts_ms >= renice.ts_ms + 2_900,
        "freeze is 3 s after renice"
    );
    assert!(wait_until(Duration::from_secs(10), || {
        c.audit(AuditQueryParams::default())
            .unwrap()
            .iter()
            .any(|e| e.action == Action::Thaw && e.undo_of == Some(freeze.id))
    }));
    assert!(wait_until(Duration::from_secs(5), || state(pid) != 'T'));

    // Events: notify (alert + firing), renice, freeze, each with audit IDs.
    let (fs, alerts) = firings(&rx, Duration::from_millis(500));
    assert!(alerts >= 1, "no alert event");
    let steps: Vec<u32> = fs
        .iter()
        .filter(|f| f.proc.id == hog.id)
        .map(|f| f.step)
        .collect();
    assert_eq!(steps, vec![0, 1, 2], "{fs:#?}");
    assert!(fs
        .iter()
        .all(|f| !f.dry_run && f.error.is_none() && !f.undo));
    assert_eq!(fs[1].audit_id, Some(renice.id));
    assert!(fs[0].message.as_deref().unwrap().contains("rss"));

    // The rule shows the process as firing (all steps done).
    let detail = c.rules_show("e2e hog").unwrap();
    let t = detail.targets.iter().find(|t| t.proc.id == hog.id).unwrap();
    assert_eq!(t.phase, RulePhase::Firing);
    assert_eq!(t.steps_fired, 3);
    assert!(detail.toml.contains("# e2e rule"), "stored verbatim");
    let list = c.rules_list().unwrap();
    assert_eq!(list[0].fired, 3);
    assert_eq!(list[0].active, 1);
}

#[test]
fn dry_run_rule_reports_but_changes_nothing() {
    if !Path::new(PYTHON).exists() {
        return;
    }
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let rx = events(&d);
    c.rules_add(&hog_rule("dry hog", "jabzhog-dry", true))
        .unwrap();
    let hog = spawn_hog(&hog_exe(&d, "jabzhog-dry"), 300, None);
    let mut seen = Vec::new();
    let mut frozen = false;
    let end = Instant::now() + Duration::from_secs(25);
    while Instant::now() < end && !seen.iter().any(|f: &RuleFiring| f.step == 2) {
        let (fs, _) = firings(&rx, Duration::from_millis(100));
        seen.extend(fs);
        frozen |= state(hog.pid()) == 'T';
    }
    assert!(
        seen.iter().any(|f| f.step == 2),
        "no freeze firing; log:\n{}",
        d.log()
    );
    assert!(seen.iter().all(|f| f.dry_run), "{seen:#?}");
    assert!(!frozen, "a dry-run freeze stopped the process");
    assert_eq!(
        nice(hog.pid()),
        0,
        "a dry-run renice changed the nice value"
    );
    let audit = rule_audit(&d, "dry hog");
    assert_eq!(audit.len(), 2, "renice + freeze, both audited as dry runs");
    assert!(audit.iter().all(|e| e.dry_run
        && matches!(
            e.result,
            AuditResult::Ok {
                outcome: ActionOutcome::DryRun
            }
        )));
}

/// See `daemon.rs`: lowering nice needs RLIMIT_NICE (raised with sudo).
fn allow_renice_back(pid: i32) -> bool {
    std::process::Command::new("sudo")
        .args(["-n", "prlimit", "--nice=20:20", "--pid", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn renice_is_undone_when_the_condition_clears() {
    if !Path::new(PYTHON).exists() {
        return;
    }
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let rx = events(&d);
    c.rules_add(
        r#"[[rule]]
name = "shrinks"
match = { name = "^jabzhog-undo$" }
when = { metric = "rss", op = ">", value = "200MiB", for = "1s", clear_for = "500ms" }
actions = [ { do = "renice", nice = 10 } ]
undo_when_clear = true
"#,
    )
    .unwrap();
    // Frees its memory after 4 s.
    let hog = spawn_hog(&hog_exe(&d, "jabzhog-undo"), 300, Some(4));
    let can_restore = allow_renice_back(hog.pid());
    assert!(wait_until(Duration::from_secs(20), || nice(hog.pid()) == 10));
    let mut seen = Vec::new();
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end && !seen.iter().any(|f: &RuleFiring| f.undo) {
        seen.extend(firings(&rx, Duration::from_millis(200)).0);
    }
    let undo = seen.iter().find(|f| f.undo).expect("no undo firing");
    assert_eq!(undo.action, Some(Action::Renice { nice: 10 }));
    assert!(undo.reason.contains("cleared"), "{}", undo.reason);
    if can_restore {
        assert!(undo.error.is_none(), "{:?}", undo.error);
        assert_eq!(nice(hog.pid()), 0);
        let audit = rule_audit(&d, "shrinks");
        let original = audit.iter().find(|e| e.undo_of.is_none()).unwrap();
        assert!(audit.iter().any(|e| e.undo_of == Some(original.id)));
    } else {
        // Without CAP_SYS_NICE / RLIMIT_NICE the kernel refuses, cleanly.
        assert!(undo.error.is_some());
    }
    let detail = c.rules_show("shrinks").unwrap();
    assert!(detail
        .targets
        .iter()
        .all(|t| t.phase == RulePhase::Cooldown));
}

#[test]
fn protected_processes_are_never_acted_on() {
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    // This test process is jabzd's parent, so it is protected (an ancestor of
    // the daemon). A rule aimed squarely at it must do nothing. (Matching
    // "jabzd" would hit the other tests' daemons, which this one may act on.)
    let comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    let rule = format!(
        r#"[[rule]]
name = "parent"
match = {{ name = "^{}$", exclude_protected = false }}
when = {{ metric = "rss", op = ">", value = 0 }}
actions = [ {{ do = "notify" }}, {{ do = "renice", nice = 5 }} ]
"#,
        comm.trim()
    );
    let put = c.rules_add(&rule).unwrap();
    assert_eq!(
        put.warnings[0].field.as_deref(),
        Some("match.exclude_protected")
    );
    std::thread::sleep(Duration::from_secs(2));
    assert!(rule_audit(&d, "parent").is_empty());
    assert_eq!(c.rules_list().unwrap()[0].fired, 0);
    assert_eq!(nice(std::process::id() as i32), 0);
}

const TWO: &str = r#"# two rules, one file
[[rule]]
name = "alpha"   # keep me
when = { metric = "cpu_pct", op = ">", value = "99999%" }
actions = [ { do = "notify" } ]

[[rule]]
name = "beta"
when = { metric = "fds", op = ">", value = 1000000 }
actions = [ { do = "notify" } ]
"#;

#[test]
fn crud_validation_and_reload() {
    let mut d = TestDaemon::start(bin());
    let mut c = d.client();
    assert!(c.rules_list().unwrap().is_empty());

    // Invalid TOML: invalid_params with positioned issues in data.
    let e = c
        .rules_add("[[rule]]\nname = \"x\"\nwhen = { metric = \"nope\", op = \">\", value = 1 }\nactions = [{do=\"notify\"}]\n")
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidParams);
    let issues = &e.rpc().unwrap().data.as_ref().unwrap()["issues"];
    assert_eq!(issues[0]["line"], 3);
    assert_eq!(issues[0]["field"], "when.metric");
    assert!(c.rules_list().unwrap().is_empty(), "nothing stored");

    // Two rules from one file.
    let put = c.rules_add(TWO).unwrap();
    assert_eq!(put.rules.len(), 2);
    let file = d.rules_dir().join("alpha.toml");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), TWO);
    let names: Vec<String> = c
        .rules_list()
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, vec!["alpha", "beta"]);

    // get: spec plus TOML (canonical form for a multi-rule file).
    let g = c.rules_show("beta").unwrap();
    assert_eq!(g.spec.unwrap().name, "beta");
    assert!(g.toml.contains("name = \"beta\""));
    assert_eq!(
        code(&c.rules_show("nope").unwrap_err()),
        ErrorCode::NotFound
    );

    // Disable edits the file in place, keeping comments.
    c.rules_enable("alpha", false).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.contains("# keep me") && text.contains("enabled = false"),
        "{text}"
    );
    let list = c.rules_list().unwrap();
    assert!(!list[0].enabled && list[1].enabled);

    // Replacing "beta" alone moves it to its own file.
    c.rules_add("[[rule]]\nname = \"beta\"\nwhen = { metric = \"threads\", op = \">\", value = 100000 }\nactions = [{do=\"notify\"}]\n")
        .unwrap();
    assert!(!std::fs::read_to_string(&file).unwrap().contains("\"beta\""));
    assert!(d.rules_dir().join("beta.toml").exists());

    // Delete.
    c.rules_delete("alpha").unwrap();
    assert!(!file.exists());
    assert_eq!(
        code(&c.rules_delete("alpha").unwrap_err()),
        ErrorCode::NotFound
    );

    // A hand-written file is picked up without a restart; a broken one is
    // listed with its error and can be deleted by file name.
    std::fs::write(
        d.rules_dir().join("hand.toml"),
        "[[rule]]\nname = \"hand\"\nwhen = { metric = \"rss\", op = \">\", value = \"1TiB\" }\nactions = [{do=\"notify\"}]\n",
    )
    .unwrap();
    std::fs::write(d.rules_dir().join("broken.toml"), "[[rule]]\nname = \n").unwrap();
    // SAFETY: plain kill(2) on our own child: SIGHUP reloads at once.
    unsafe {
        libc::kill(d.pid(), libc::SIGHUP);
    }
    assert!(wait_until(Duration::from_secs(5), || {
        c.rules_list().unwrap().iter().any(|r| r.name == "hand")
    }));
    let list = c.rules_list().unwrap();
    let broken = list.iter().find(|r| r.name == "broken").unwrap();
    assert!(
        broken.error.as_deref().unwrap().starts_with("2:"),
        "{broken:?}"
    );
    assert!(!broken.enabled);
    assert_eq!(
        code(&c.rules_enable("broken", true).unwrap_err()),
        ErrorCode::InvalidParams
    );
    c.rules_delete("broken").unwrap();
    assert!(!d.rules_dir().join("broken.toml").exists());
    assert!(d.log().contains("SIGHUP: reloading rules"));

    // Rules survive a restart (they are files).
    d.stop();
    let d2 = TestDaemon::start_with_dir(bin(), d.dir.clone());
    let names: Vec<String> = d2
        .client()
        .rules_list()
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, vec!["beta", "hand"]);
}

#[test]
fn backtest_replays_stored_history() {
    if !Path::new(PYTHON).exists() {
        return;
    }
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    let hog = spawn_hog(&hog_exe(&d, "jabzhog-bt"), 250, None);
    // History is written every 300 ms in tests; let a few samples land.
    std::thread::sleep(Duration::from_secs(3));
    let src = r#"[[rule]]
name = "bt"
match = { name = "^jabzhog-bt$" }
when = { metric = "rss", op = ">", value = "200MiB", for = "1s" }
actions = [ { do = "notify" }, { after = "500ms", do = "freeze" } ]
"#;
    let r = c
        .rules_backtest(BacktestParams {
            rule: RuleRef::Inline(src.into()),
            range_s: 60,
        })
        .unwrap();
    assert!(r.evaluated_samples > 0);
    assert_eq!(r.rules, vec!["bt".to_owned()]);
    assert!(!r.coverage_note.is_empty());
    let mine: Vec<_> = r.firings.iter().filter(|f| f.proc.id == hog.id).collect();
    assert!(mine.len() >= 2, "{r:#?}");
    assert_eq!(mine[0].action, None);
    assert!(matches!(mine[1].action, Some(Action::Freeze { .. })));
    // Simulated only: the hog was never stopped and nothing was audited.
    assert_ne!(state(hog.pid()), 'T');
    assert!(c.audit(AuditQueryParams::default()).unwrap().is_empty());

    // By name: an installed (even disabled) rule.
    c.rules_add(&src.replace("name = \"bt\"", "name = \"bt\"\nenabled = false"))
        .unwrap();
    let by_name = c
        .rules_backtest(BacktestParams {
            rule: RuleRef::Name("bt".into()),
            range_s: 60,
        })
        .unwrap();
    assert!(by_name.firings.iter().any(|f| f.proc.id == hog.id));
    assert_eq!(
        code(
            &c.rules_backtest(BacktestParams {
                rule: RuleRef::Name("missing".into()),
                range_s: 60,
            })
            .unwrap_err()
        ),
        ErrorCode::NotFound
    );
    let bad = c
        .rules_backtest(BacktestParams {
            rule: RuleRef::Inline("[[rule]]\n".into()),
            range_s: 60,
        })
        .unwrap_err();
    assert_eq!(code(&bad), ErrorCode::InvalidParams);
}

#[test]
fn stress_ng_memory_hog() {
    let Some(stress) = ["/usr/bin/stress-ng", "/usr/local/bin/stress-ng"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        eprintln!("skipping: stress-ng not installed");
        return;
    };
    let d = TestDaemon::start(bin());
    let mut c = d.client();
    c.rules_add(
        r#"[[rule]]
name = "stress hog"
match = { name = "^stress-ng" }
when = { metric = "rss", op = ">", value = "200MiB", for = "2s" }
actions = [
  { after = "0s", do = "renice", nice = 10 },
  { after = "3s", do = "freeze", thaw_after = "1s" },
]
undo_when_clear = false
"#,
    )
    .unwrap();
    let _hog = Spawned::new(
        stress,
        &[
            "--vm",
            "1",
            "--vm-bytes",
            "300M",
            "--vm-keep",
            "--timeout",
            "60s",
            "--quiet",
        ],
    );
    // The vm worker (a child of the stress-ng parent) holds the memory.
    assert!(
        wait_until(Duration::from_secs(30), || {
            let a = rule_audit(&d, "stress hog");
            a.iter().any(|e| e.action == Action::Renice { nice: 10 })
                && a.iter().any(|e| matches!(e.action, Action::Freeze { .. }))
        }),
        "log:\n{}",
        d.log()
    );
    let audit = rule_audit(&d, "stress hog");
    let renice = audit
        .iter()
        .find(|e| e.action == Action::Renice { nice: 10 })
        .unwrap();
    assert!(renice.target.name.starts_with("stress-ng"));
    assert!(renice.target.rss > 200 << 20);
    assert!(matches!(renice.result, AuditResult::Ok { .. }));
    let pid = renice.target.id.pid;
    assert!(nice(pid) == 10 || state(pid) == '?', "nice was not changed");
    // Only the worker crossed the threshold.
    assert!(audit.iter().all(|e| e.target.id == renice.target.id));
}
