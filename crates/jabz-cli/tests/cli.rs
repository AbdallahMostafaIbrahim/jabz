//! End-to-end tests of the `jabz` binary against a real `jabzd --user`.

#![allow(clippy::unwrap_used)]

#[path = "../../jabzd/tests/common/mod.rs"]
mod common;

use common::{state, wait_until, Spawned, TestDaemon};
use jabz_core::protocol::{AuditEntry, ProcInfo, Snapshot};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

fn jabz_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_jabz"))
}

/// `jabzd` is built into the same target directory when the workspace is
/// tested (`cargo test --workspace`); `JabzD_BIN` overrides.
fn jabzd_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("JabzD_BIN") {
        return PathBuf::from(p);
    }
    let p = jabz_bin().with_file_name("jabzd");
    assert!(
        p.exists(),
        "{} not found: run `cargo test --workspace` or `cargo build -p jabzd` first",
        p.display()
    );
    p
}

fn jabz(d: &TestDaemon, args: &[&str]) -> Output {
    Command::new(jabz_bin())
        .arg("--socket")
        .arg(&d.socket)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn ok_stdout(out: &Output) -> String {
    assert!(
        out.status.success(),
        "jabz failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn json_ps_parses_and_lists_a_spawned_process() {
    let d = TestDaemon::start(&jabzd_bin());
    let s = Spawned::sleep();
    let found = wait_until(Duration::from_secs(10), || {
        let out = jabz(&d, &["--json", "ps", "--sort", "pid"]);
        let procs: Vec<ProcInfo> = serde_json::from_str(&ok_stdout(&out)).unwrap();
        procs.iter().any(|p| p.id == s.id)
    });
    assert!(found);
    let out = jabz(&d, &["--json", "ps", "-n", "3", "--sort", "mem"]);
    let procs: Vec<ProcInfo> = serde_json::from_str(&ok_stdout(&out)).unwrap();
    assert_eq!(procs.len(), 3);
    assert!(procs.windows(2).all(|w| w[0].rss >= w[1].rss));
    let out = jabz(&d, &["--json", "ps", "--filter", "^sleep$"]);
    let procs: Vec<ProcInfo> = serde_json::from_str(&ok_stdout(&out)).unwrap();
    assert!(procs.iter().all(|p| p.name == "sleep"));
}

#[test]
fn human_commands_work() {
    let d = TestDaemon::start(&jabzd_bin());
    let status = ok_stdout(&jabz(&d, &["status"]));
    assert!(status.contains("user mode"), "{status}");
    let ps = ok_stdout(&jabz(&d, &["ps", "-n", "5"]));
    assert!(
        ps.starts_with("PID") || ps.trim_start().starts_with("PID"),
        "{ps}"
    );
    let tree = ok_stdout(&jabz(&d, &["tree"]));
    assert!(tree.lines().count() > 3);
    let s = Spawned::sleep();
    let pid = s.pid().to_string();
    let info = ok_stdout(&jabz(&d, &["info", &pid]));
    assert!(info.contains("sleep 60"), "{info}");
    let watch = ok_stdout(&jabz(
        &d,
        &["watch", "--count", "2", "-n", "3", "-i", "200ms"],
    ));
    assert_eq!(watch.matches("jabz watch").count(), 2, "{watch}");
    let v: serde_json::Value =
        serde_json::from_str(&ok_stdout(&jabz(&d, &["--json", "status"]))).unwrap();
    assert_eq!(v["hello"]["mode"], "user");
    let snap_line = ok_stdout(&jabz(&d, &["--json", "watch", "--count", "1"]));
    let _: Snapshot = serde_json::from_str(snap_line.trim()).unwrap();
}

#[test]
fn kill_without_yes_refuses_when_not_interactive() {
    let d = TestDaemon::start(&jabzd_bin());
    let mut s = Spawned::sleep();
    let pid = s.pid().to_string();
    let out = jabz(&d, &["kill", &pid]);
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("This would affect 1 process"), "{stdout}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes"));
    assert_ne!(state(s.pid()), '?', "must not have been killed");

    let dry = ok_stdout(&jabz(&d, &["kill", &pid, "--dry-run"]));
    assert!(dry.contains("dry run"), "{dry}");
    assert_ne!(state(s.pid()), '?');

    let v: serde_json::Value = serde_json::from_str(&ok_stdout(&jabz(
        &d,
        &["--json", "kill", &pid, "--yes", "--escalate", "2s"],
    )))
    .unwrap();
    assert_eq!(v["result"]["outcome"]["kind"], "exited");
    assert_eq!(s.wait_signal(), Some(libc::SIGTERM));

    let out = jabz(&d, &["kill", "1", "--yes"]);
    assert_eq!(out.status.code(), Some(1));
    let audit: Vec<AuditEntry> =
        serde_json::from_str(&ok_stdout(&jabz(&d, &["--json", "audit", "-n", "10"]))).unwrap();
    assert!(audit.iter().any(|e| e.target.id.pid == 1));
    assert!(audit.iter().any(|e| e.dry_run));
    let human = ok_stdout(&jabz(&d, &["audit", "--since", "1h"]));
    assert!(human.contains("REFUSED"), "{human}");
}

#[test]
fn freeze_thaw_renice_and_undo_last() {
    let d = TestDaemon::start(&jabzd_bin());
    let s = Spawned::sleep();
    let pid = s.pid().to_string();
    let out = ok_stdout(&jabz(&d, &["freeze", &pid, "--thaw-after", "10m"]));
    assert!(out.contains("frozen"), "{out}");
    assert!(wait_until(Duration::from_secs(5), || state(s.pid()) == 'T'));
    ok_stdout(&jabz(&d, &["thaw", &pid]));
    assert!(wait_until(Duration::from_secs(5), || state(s.pid()) == 'S'));

    let out = ok_stdout(&jabz(&d, &["renice", &pid, "7"]));
    assert!(out.contains("jabz undo"), "{out}");
    let list = ok_stdout(&jabz(&d, &["undo"]));
    assert!(list.contains("renice back to 0"), "{list}");
    // Undoing a renice to a lower value may be refused without RLIMIT_NICE;
    // either way the CLI reports it cleanly.
    let out = jabz(&d, &["undo", "--last"]);
    assert!(matches!(out.status.code(), Some(0) | Some(1)), "{out:?}");

    let hist = ok_stdout(&jabz(&d, &["history", &pid, "--range", "1m"]));
    assert!(hist.contains("cpu"), "{hist}");
}

#[test]
fn unknown_pid_and_missing_daemon_fail_cleanly() {
    let d = TestDaemon::start(&jabzd_bin());
    let out = jabz(&d, &["info", "999999999"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no process"));

    let out = Command::new(jabz_bin())
        .args(["--socket", "/nonexistent/jabzd.sock", "status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot connect"));
}

#[test]
fn rules_check_works_without_a_daemon() {
    let dir = std::env::temp_dir().join(format!("jabz-cli-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.toml");
    std::fs::write(
        &good,
        "[[rule]]\nname = \"g\"\nwhen = { metric = \"rss\", op = \">\", value = \"1GiB\", for = \"5s\" }\nactions = [{do=\"notify\"}]\n",
    )
    .unwrap();
    let bad = dir.join("bad.toml");
    std::fs::write(
        &bad,
        "[[rule]]\nname = \"b\"\nwhen = { metric = \"rss\", op = \">\", value = \"1 parsec\" }\nactions = [{do=\"notify\"}]\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(jabz_bin())
            .arg("--socket")
            .arg(dir.join("no-daemon.sock"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["rules", "check", good.to_str().unwrap()]);
    let text = ok_stdout(&out);
    assert!(text.contains("1 rule(s) OK"), "{text}");
    assert!(text.contains("rss > 1GiB for 5s → notify"), "{text}");

    let out = run(&["rules", "check", bad.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("bad.toml:3:44: error: rule \"b\": when.value: unknown size unit"),
        "{err}"
    );

    let out = run(&["--json", "rules", "check", bad.to_str().unwrap()]);
    assert!(!out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["issues"][0]["line"], 3);

    // The shipped examples are valid.
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/rules.d");
    for f in std::fs::read_dir(examples).unwrap() {
        let p = f.unwrap().path();
        ok_stdout(&run(&["rules", "check", p.to_str().unwrap()]));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_lifecycle_through_the_cli() {
    let d = TestDaemon::start(&jabzd_bin());
    let file = d.dir.join("r.toml");
    std::fs::write(
        &file,
        "[[rule]]\nname = \"cli rule\"\ndry_run = true\nwhen = { metric = \"rss\", op = \">\", value = \"1TiB\" }\nactions = [{do=\"renice\", nice = 5}]\n",
    )
    .unwrap();
    let f = file.to_str().unwrap();
    let text = ok_stdout(&jabz(&d, &["rules", "add", f]));
    assert!(
        text.contains("Stored rule \"cli rule\" (dry-run)"),
        "{text}"
    );

    let text = ok_stdout(&jabz(&d, &["rules", "list"]));
    assert!(
        text.contains("cli rule") && text.contains("dry-run"),
        "{text}"
    );
    assert!(text.contains("rss > 1TiB → renice 5"), "{text}");
    let list: Vec<jabz_core::protocol::RuleSummary> =
        serde_json::from_str(&ok_stdout(&jabz(&d, &["--json", "rules", "list"]))).unwrap();
    assert_eq!(list.len(), 1);

    let text = ok_stdout(&jabz(&d, &["rules", "show", "cli rule"]));
    assert!(
        text.contains("Rule:   cli rule") && text.contains("[[rule]]"),
        "{text}"
    );

    ok_stdout(&jabz(&d, &["rules", "disable", "cli rule"]));
    let text = ok_stdout(&jabz(&d, &["rules", "list"]));
    assert!(text.contains(" off "), "{text}");
    ok_stdout(&jabz(&d, &["rules", "enable", "cli rule"]));

    let text = ok_stdout(&jabz(
        &d,
        &["rules", "backtest", "cli rule", "--range", "5m"],
    ));
    assert!(text.contains("would not have fired"), "{text}");
    let bt: jabz_core::protocol::BacktestResult = serde_json::from_str(&ok_stdout(&jabz(
        &d,
        &["--json", "rules", "backtest", f, "--range", "1m"],
    )))
    .unwrap();
    assert_eq!(bt.rules, vec!["cli rule".to_owned()]);
    assert!(!bt.coverage_note.is_empty());

    // A bad file is refused with positioned errors.
    std::fs::write(&file, "[[rule]]\nname = \"x\"\n").unwrap();
    let out = jabz(&d, &["rules", "add", f]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing field `when`"));

    ok_stdout(&jabz(&d, &["rules", "rm", "cli rule"]));
    assert!(ok_stdout(&jabz(&d, &["rules", "list"])).contains("No rules"));
    let out = jabz(&d, &["rules", "show", "cli rule"]);
    assert!(!out.status.success());
}
