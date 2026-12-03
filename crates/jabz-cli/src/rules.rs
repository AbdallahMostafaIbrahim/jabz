//! `jabz rules ...`: list, show, add, enable/disable, remove, check locally,
//! and backtest against stored history.

use crate::fmt::{datetime, ellipsize, millis, Table};
use crate::print_json;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use jabz_client::{Client, ClientError};
use jabz_core::protocol::{BacktestParams, RuleIssue, RulePhase, RuleRef, RuleSummary};
use jabz_core::rules::{model::describe_action, parse_rules};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

/// `jabz rules` subcommands.
#[derive(Debug, Subcommand)]
pub enum RulesCmd {
    /// List rules with their state.
    List,
    /// Show one rule: definition, tracked processes and TOML.
    Show {
        /// Rule name.
        name: String,
    },
    /// Install the rules in a TOML file ("-" reads stdin).
    Add {
        /// Rule file.
        file: PathBuf,
    },
    /// Enable a rule.
    Enable {
        /// Rule name.
        name: String,
    },
    /// Disable a rule (its reversible actions are undone).
    Disable {
        /// Rule name.
        name: String,
    },
    /// Delete a rule.
    Rm {
        /// Rule name.
        name: String,
    },
    /// Validate a rule file locally, without the daemon.
    Check {
        /// Rule file ("-" reads stdin).
        file: PathBuf,
    },
    /// Replay stored history through a rule (installed name, or a file) and
    /// show what it would have done. Nothing is executed.
    Backtest {
        /// Rule name or path to a rule file.
        rule: String,
        /// How far back.
        #[arg(long, value_parser = crate::fmt::parse_duration, default_value = "1h")]
        range: Duration,
    },
}

fn read_source(file: &Path) -> Result<String> {
    if file == Path::new("-") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))
}

/// Prints issues compiler-style: `file:3:19: error: rule "x": when.metric: ...`.
fn print_issues(file: &str, issues: &[RuleIssue], kind: &str) {
    for i in issues {
        let pos = match (i.line, i.column) {
            (Some(l), Some(c)) => format!(":{l}:{c}"),
            (Some(l), None) => format!(":{l}"),
            _ => String::new(),
        };
        let mut what = String::new();
        if let Some(r) = &i.rule {
            what.push_str(&format!("rule {r:?}: "));
        }
        if let Some(f) = &i.field {
            what.push_str(&format!("{f}: "));
        }
        eprintln!("{file}{pos}: {kind}: {what}{}", i.message);
    }
}

/// Issues carried in an `invalid_params` error's data.
fn issues_of(e: &ClientError) -> Option<Vec<RuleIssue>> {
    let data = e.rpc()?.data.as_ref()?.get("issues")?;
    serde_json::from_value(data.clone()).ok()
}

/// `jabz rules check`, which needs no daemon.
pub fn check(json: bool, file: &Path) -> Result<ExitCode> {
    let src = read_source(file)?;
    let name = file.display().to_string();
    match parse_rules(&src) {
        Ok(parsed) => {
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "rules": parsed.rules.iter().map(|r| &r.spec).collect::<Vec<_>>(),
                    "warnings": parsed.warnings,
                }))?;
            } else {
                print_issues(&name, &parsed.warnings, "warning");
                println!("{name}: {} rule(s) OK", parsed.rules.len());
                for r in &parsed.rules {
                    println!("  {}: {}", r.name(), r.summary());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(issues) => {
            if json {
                print_json(&serde_json::json!({ "ok": false, "issues": issues }))?;
            } else {
                print_issues(&name, &issues, "error");
            }
            Ok(ExitCode::FAILURE)
        }
    }
}

fn state(s: &RuleSummary) -> &'static str {
    match (&s.error, s.enabled, s.dry_run) {
        (Some(_), _, _) => "error",
        (None, false, _) => "off",
        (None, true, true) => "dry-run",
        (None, true, false) => "on",
    }
}

fn list(c: &mut Client, json: bool) -> Result<ExitCode> {
    let rules = c.rules_list()?;
    if json {
        print_json(&rules)?;
        return Ok(ExitCode::SUCCESS);
    }
    if rules.is_empty() {
        println!("No rules. Add one with `jabz rules add FILE` (examples: packaging/rules.d/).");
        return Ok(ExitCode::SUCCESS);
    }
    let mut t = Table::new(&[
        ("NAME", false),
        ("STATE", false),
        ("ACTIVE", true),
        ("FIRED", true),
        ("LAST", false),
        ("RULE", false),
    ]);
    for r in &rules {
        let what = match &r.error {
            Some(e) => ellipsize(e, 100),
            None => r.summary.clone(),
        };
        t.row(vec![
            r.name.clone(),
            state(r).into(),
            r.active.to_string(),
            r.fired.to_string(),
            r.last_fired_ms.map_or_else(|| "-".into(), datetime),
            what,
        ]);
    }
    print!("{}", t.render());
    Ok(ExitCode::SUCCESS)
}

fn show(c: &mut Client, json: bool, name: &str) -> Result<ExitCode> {
    let d = c.rules_show(name)?;
    if json {
        print_json(&d)?;
        return Ok(ExitCode::SUCCESS);
    }
    let s = &d.summary;
    println!("Rule:   {}", s.name);
    println!(
        "State:  {}{}",
        state(s),
        if s.system { " (system rule)" } else { "" }
    );
    if let Some(f) = &s.file {
        println!("File:   {f}");
    }
    if let Some(desc) = &s.description {
        println!("About:  {desc}");
    }
    if let Some(e) = &s.error {
        println!("Error:  {e}");
    } else {
        println!("Does:   {}", s.summary);
        println!(
            "Fired:  {} step(s){}",
            s.fired,
            s.last_fired_ms
                .map_or_else(String::new, |t| format!(", last at {}", datetime(t)))
        );
    }
    if !d.targets.is_empty() {
        println!();
        let mut t = Table::new(&[
            ("PID", true),
            ("NAME", false),
            ("USER", false),
            ("PHASE", false),
            ("SINCE", false),
            ("STEPS", true),
        ]);
        for tg in &d.targets {
            let phase = match tg.phase {
                RulePhase::Pending => "pending",
                RulePhase::Firing => "firing",
                RulePhase::Clearing => "clearing",
                RulePhase::Cooldown => "cooldown",
            };
            t.row(vec![
                tg.proc.id.pid.to_string(),
                tg.proc.name.clone(),
                tg.proc.user.clone(),
                phase.into(),
                datetime(tg.since_ms),
                tg.steps_fired.to_string(),
            ]);
        }
        print!("{}", t.render());
    }
    println!("\n{}", d.toml.trim_end());
    Ok(ExitCode::SUCCESS)
}

fn add(c: &mut Client, json: bool, file: &Path) -> Result<ExitCode> {
    let src = read_source(file)?;
    match c.rules_add(&src) {
        Ok(r) => {
            if json {
                print_json(&r)?;
            } else {
                print_issues(&file.display().to_string(), &r.warnings, "warning");
                for s in &r.rules {
                    println!(
                        "Stored rule {:?} ({}){}",
                        s.name,
                        state(s),
                        s.file
                            .as_ref()
                            .map_or_else(String::new, |f| format!(" in {f}"))
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => match issues_of(&e) {
            Some(issues) if !json => {
                print_issues(&file.display().to_string(), &issues, "error");
                Ok(ExitCode::FAILURE)
            }
            _ => Err(e.into()),
        },
    }
}

fn backtest(c: &mut Client, json: bool, rule: &str, range: Duration) -> Result<ExitCode> {
    let path = Path::new(rule);
    let rule_ref = if path.is_file() || rule == "-" {
        RuleRef::Inline(read_source(path)?)
    } else {
        RuleRef::Name(rule.to_owned())
    };
    let range_s = (millis(range) / 1000).max(1);
    let r = match c.rules_backtest(BacktestParams {
        rule: rule_ref,
        range_s,
    }) {
        Ok(r) => r,
        Err(e) => match issues_of(&e) {
            Some(issues) if !json => {
                print_issues(rule, &issues, "error");
                return Ok(ExitCode::FAILURE);
            }
            _ => return Err(e.into()),
        },
    };
    if json {
        print_json(&r)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Backtest of {} from {} to {}: {} firing(s) over {} processes.",
        r.rules.join(", "),
        datetime(r.from_ms),
        datetime(r.to_ms),
        r.firings.len(),
        r.processes
    );
    println!("{}\n", r.coverage_note);
    if r.firings.is_empty() {
        println!("The rule would not have fired.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut t = Table::new(&[
        ("TIME", false),
        ("RULE", false),
        ("PID", true),
        ("NAME", false),
        ("STEP", false),
        ("WHY", false),
    ]);
    for f in &r.firings {
        let what = match (&f.action, f.undo) {
            (None, _) => "notify".to_owned(),
            (Some(a), false) => describe_action(a),
            (Some(a), true) => format!("undo {}", describe_action(a)),
        };
        t.row(vec![
            datetime(f.ts_ms),
            f.rule.clone(),
            f.proc.id.pid.to_string(),
            f.proc.name.clone(),
            what,
            f.reason.clone(),
        ]);
    }
    print!("{}", t.render());
    Ok(ExitCode::SUCCESS)
}

/// Runs a daemon-backed `jabz rules` subcommand.
pub fn run(c: &mut Client, json: bool, cmd: &RulesCmd) -> Result<ExitCode> {
    match cmd {
        RulesCmd::List => list(c, json),
        RulesCmd::Show { name } => show(c, json, name),
        RulesCmd::Add { file } => add(c, json, file),
        RulesCmd::Enable { name } | RulesCmd::Disable { name } => {
            let on = matches!(cmd, RulesCmd::Enable { .. });
            c.rules_enable(name, on)?;
            if json {
                print_json(&serde_json::json!({ "ok": true, "name": name, "enabled": on }))?;
            } else {
                println!("Rule {name:?} {}.", if on { "enabled" } else { "disabled" });
            }
            Ok(ExitCode::SUCCESS)
        }
        RulesCmd::Rm { name } => {
            c.rules_delete(name)?;
            if json {
                print_json(&serde_json::json!({ "ok": true, "name": name }))?;
            } else {
                println!("Rule {name:?} deleted.");
            }
            Ok(ExitCode::SUCCESS)
        }
        RulesCmd::Check { file } => check(json, file),
        RulesCmd::Backtest { rule, range } => backtest(c, json, rule, *range),
    }
}

/// Fails early with a clear message when `p` is not a readable file.
pub fn ensure_file(p: &Path) -> Result<()> {
    if p != Path::new("-") && !p.is_file() {
        bail!("{} is not a file", p.display());
    }
    Ok(())
}
