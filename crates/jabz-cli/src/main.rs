//! `jabz`: command-line client for jabzd.
//!
//! Every command prints a human-readable view by default and the raw
//! protocol objects with `--json`. Destructive commands (`kill`) show the
//! impact preview first and ask for confirmation unless `--yes` is given;
//! without a terminal to ask on, they refuse.

mod fmt;
mod rules;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use fmt::{bytes, clock, datetime, ellipsize, parse_duration, span, sparkline, Table};
use jabz_client::{Client, ClientError, Subscription};
use jabz_core::protocol::{
    Action, ActionOutcome, ActionResult, AuditEntry, AuditQueryParams, AuditResult, EventBody,
    Impact, ProcInfo, RunParams, Signal, Snapshot, Topic, UndoToken,
};
use jabz_core::tree::ProcTree;
use jabz_core::ProcId;
use regex::Regex;
use serde::Serialize;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const CLIENT_NAME: &str = concat!("jabz-cli/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Parser)]
#[command(name = "jabz", version, about = "Jabz process manager client")]
struct Cli {
    /// Print machine-readable JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
    /// jabzd socket (default: $JABZ_SOCKET, /run/jabz/jabzd.sock, $XDG_RUNTIME_DIR/jabz/jabzd.sock).
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SortKey {
    Cpu,
    Mem,
    Pid,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Show the daemon's version, mode and your privileges.
    Status,
    /// List processes.
    Ps {
        /// Only processes of this user (name or UID).
        #[arg(long, short)]
        user: Option<String>,
        /// Sort order.
        #[arg(long, short, value_enum, default_value_t = SortKey::Cpu)]
        sort: SortKey,
        /// Only processes whose name or command line matches this regex.
        #[arg(long, short)]
        filter: Option<String>,
        /// Show at most N processes.
        #[arg(short = 'n', long = "limit", value_name = "N")]
        limit: Option<usize>,
    },
    /// Show the process tree (whole system, or rooted at PID).
    Tree {
        /// Root process.
        pid: Option<String>,
    },
    /// Refreshing top-like view (Ctrl-C to quit).
    Watch {
        /// Rows to show.
        #[arg(short = 'n', long = "limit", default_value_t = 20)]
        limit: usize,
        /// Sort order.
        #[arg(long, short, value_enum, default_value_t = SortKey::Cpu)]
        sort: SortKey,
        /// Refresh interval.
        #[arg(long, short, value_parser = parse_duration, default_value = "1s")]
        interval: Duration,
        /// Exit after this many refreshes.
        #[arg(long, value_name = "N")]
        count: Option<u64>,
    },
    /// Show details of a process.
    Info {
        /// PID (or pid@start_time).
        pid: String,
    },
    /// Send a signal (default TERM), after showing what it would affect.
    Kill {
        /// PID (or pid@start_time).
        pid: String,
        /// Signal name or number.
        #[arg(long, short, default_value = "TERM")]
        signal: String,
        /// If the process outlives this window, send KILL.
        #[arg(long, value_parser = parse_duration, value_name = "DURATION")]
        escalate: Option<Duration>,
        /// Signal the process and all its descendants.
        #[arg(long)]
        tree: bool,
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
        /// Check and record the action, but do not send anything.
        #[arg(long)]
        dry_run: bool,
        /// Admins only: act on a protected process.
        #[arg(long)]
        force_protected: bool,
    },
    /// Stop a process (SIGSTOP); it is thawed automatically later.
    Freeze {
        /// PID (or pid@start_time).
        pid: String,
        /// Automatic thaw delay.
        #[arg(long, value_parser = parse_duration, default_value = "5m")]
        thaw_after: Duration,
        /// Check and record the action only.
        #[arg(long)]
        dry_run: bool,
    },
    /// Resume a stopped process (SIGCONT).
    Thaw {
        /// PID (or pid@start_time).
        pid: String,
    },
    /// Change the nice value (-20 highest priority … 19 lowest).
    Renice {
        /// PID (or pid@start_time).
        pid: String,
        /// New nice value.
        #[arg(allow_negative_numbers = true)]
        nice: i32,
        /// Check and record the action only.
        #[arg(long)]
        dry_run: bool,
    },
    /// Undo a previous action (renice, ionice, affinity, freeze). Without
    /// arguments, list what can be undone.
    Undo {
        /// Token ID (or a unique prefix).
        token: Option<String>,
        /// Undo your most recent undoable action.
        #[arg(long, conflicts_with = "token")]
        last: bool,
    },
    /// Show the audit log.
    Audit {
        /// Only entries newer than this.
        #[arg(long, value_parser = parse_duration)]
        since: Option<Duration>,
        /// Maximum entries.
        #[arg(short = 'n', long = "limit", default_value_t = 50)]
        limit: u32,
        /// Only this actor (user name, "cli", "gui", "rule:<name>").
        #[arg(long)]
        actor: Option<String>,
    },
    /// Manage condition rules (list, show, add, enable, disable, rm,
    /// check, backtest).
    Rules {
        #[command(subcommand)]
        cmd: rules::RulesCmd,
    },
    /// Show CPU and memory history of a process.
    History {
        /// PID (or pid@start_time).
        pid: String,
        /// How far back.
        #[arg(long, value_parser = parse_duration, default_value = "10m")]
        range: Duration,
        /// Print every sample instead of a sparkline.
        #[arg(long)]
        samples: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("jabz: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn connect(cli: &Cli) -> Result<Client> {
    Client::connect_at(cli.socket.as_deref(), CLIENT_NAME).map_err(|e| match e {
        ClientError::Connect { .. } => {
            anyhow!("{e}\nhint: start the daemon (`sudo systemctl start jabzd`, or `jabzd --user`)")
        }
        other => anyhow!(other),
    })
}

fn print_json<T: Serialize + ?Sized>(v: &T) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, v)?;
    writeln!(out)?;
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode> {
    let json = cli.json;
    // `rules check` validates locally and needs no daemon.
    if let Cmd::Rules {
        cmd: rules::RulesCmd::Check { file },
    } = &cli.cmd
    {
        rules::ensure_file(file)?;
        return rules::check(json, file);
    }
    let mut c = connect(&cli)?;
    match &cli.cmd {
        Cmd::Status => status(&mut c, json),
        Cmd::Ps {
            user,
            sort,
            filter,
            limit,
        } => ps(
            &mut c,
            json,
            user.as_deref(),
            *sort,
            filter.as_deref(),
            *limit,
        ),
        Cmd::Tree { pid } => tree(&mut c, json, pid.as_deref()),
        Cmd::Watch {
            limit,
            sort,
            interval,
            count,
        } => watch(&cli, json, *limit, *sort, *interval, *count),
        Cmd::Info { pid } => info(&mut c, json, pid),
        Cmd::Kill {
            pid,
            signal,
            escalate,
            tree,
            yes,
            dry_run,
            force_protected,
        } => {
            let signal: Signal = signal.parse().map_err(|e: String| anyhow!(e))?;
            let action = if *tree {
                if escalate.is_some() {
                    bail!("--escalate cannot be combined with --tree");
                }
                Action::KillTree { signal }
            } else {
                Action::Signal {
                    signal,
                    escalate_after_ms: escalate.map(fmt::millis),
                }
            };
            kill(&mut c, json, pid, action, *yes, *dry_run, *force_protected)
        }
        Cmd::Freeze {
            pid,
            thaw_after,
            dry_run,
        } => {
            let action = Action::Freeze {
                thaw_after_ms: Some(fmt::millis(*thaw_after)),
            };
            simple_action(&mut c, json, pid, action, *dry_run)
        }
        Cmd::Thaw { pid } => simple_action(&mut c, json, pid, Action::Thaw, false),
        Cmd::Renice { pid, nice, dry_run } => {
            simple_action(&mut c, json, pid, Action::Renice { nice: *nice }, *dry_run)
        }
        Cmd::Undo { token, last } => undo(&mut c, json, token.as_deref(), *last),
        Cmd::Audit {
            since,
            limit,
            actor,
        } => audit(&mut c, json, *since, *limit, actor.clone()),
        Cmd::History {
            pid,
            range,
            samples,
        } => history(&mut c, json, pid, *range, *samples),
        Cmd::Rules { cmd } => rules::run(&mut c, json, cmd),
    }
}

// ---------------------------------------------------------------------------
// PID resolution
// ---------------------------------------------------------------------------

/// Resolves `1234` or `1234@5678` to a [`ProcId`]: from the daemon's
/// snapshot, else from the local `/proc` (a process younger than the last
/// sweep). Refuses PIDs that do not exist.
fn resolve(c: &mut Client, arg: &str) -> Result<(ProcId, Option<ProcInfo>)> {
    let snap = c.snapshot()?;
    resolve_in(&snap, arg)
}

fn resolve_in(snap: &Snapshot, arg: &str) -> Result<(ProcId, Option<ProcInfo>)> {
    if arg.contains('@') {
        let id: ProcId = arg.parse().map_err(|e| anyhow!("{e}"))?;
        let info = snap.procs.iter().find(|p| p.id == id).cloned();
        return Ok((id, info));
    }
    let pid: i32 = arg
        .trim()
        .parse()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| anyhow!("invalid PID {arg:?}"))?;
    if let Some(p) = snap.procs.iter().find(|p| p.id.pid == pid) {
        return Ok((p.id, Some(p.clone())));
    }
    match ProcId::of(&jabz_core::proc::ProcFs::default(), pid) {
        Ok(id) => Ok((id, None)),
        Err(_) => bail!("no process with PID {pid}"),
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn status(c: &mut Client, json: bool) -> Result<ExitCode> {
    let hello = c.server().cloned().context("daemon did not answer hello")?;
    let snap = c.snapshot()?;
    let undo = c.undo_list()?.len();
    if json {
        print_json(&serde_json::json!({
            "socket": c.path(),
            "hello": hello,
            "processes": snap.procs.len(),
            "cpu_count": snap.cpu_count,
            "cpu_busy_pct": snap.cpu_busy_pct,
            "mem_total": snap.mem_total,
            "mem_available": snap.mem_available,
            "undo_tokens": undo,
        }))?;
        return Ok(ExitCode::SUCCESS);
    }
    let mode = match hello.mode {
        jabz_core::protocol::Mode::System => "system",
        jabz_core::protocol::Mode::User => "user",
    };
    println!(
        "jabzd {} (protocol {}), {mode} mode",
        hello.server_version, hello.protocol
    );
    println!("socket     {}", c.path().display());
    println!(
        "you        uid {}{}",
        hello.uid,
        if hello.is_admin { " (admin)" } else { "" }
    );
    println!(
        "system     {} processes, {} CPUs {:.0}% busy, {} of {} memory available",
        snap.procs.len(),
        snap.cpu_count,
        snap.cpu_busy_pct,
        bytes(snap.mem_available),
        bytes(snap.mem_total)
    );
    println!("undo       {undo} action(s) can be undone (jabz undo)");
    Ok(ExitCode::SUCCESS)
}

fn sort_procs(procs: &mut [&ProcInfo], key: SortKey) {
    match key {
        SortKey::Cpu => procs.sort_by(|a, b| {
            b.cpu_pct
                .total_cmp(&a.cpu_pct)
                .then(b.rss.cmp(&a.rss))
                .then(a.id.pid.cmp(&b.id.pid))
        }),
        SortKey::Mem => procs.sort_by(|a, b| b.rss.cmp(&a.rss).then(a.id.pid.cmp(&b.id.pid))),
        SortKey::Pid => procs.sort_by_key(|p| p.id.pid),
    }
}

fn select<'a>(
    snap: &'a Snapshot,
    user: Option<&str>,
    sort: SortKey,
    filter: Option<&Regex>,
    limit: Option<usize>,
) -> Vec<&'a ProcInfo> {
    let mut v: Vec<&ProcInfo> = snap
        .procs
        .iter()
        .filter(|p| user.map_or(true, |u| p.user == u || p.uid.to_string() == u))
        .filter(|p| filter.map_or(true, |re| re.is_match(&p.name) || re.is_match(&p.cmdline)))
        .collect();
    sort_procs(&mut v, sort);
    if let Some(n) = limit {
        v.truncate(n);
    }
    v
}

fn proc_table(procs: &[&ProcInfo], width: usize) -> String {
    let mut t = Table::new(&[
        ("PID", true),
        ("USER", false),
        ("NI", true),
        ("S", false),
        ("CPU%", true),
        ("RSS", true),
        ("THR", true),
        ("COMMAND", false),
    ]);
    for p in procs {
        let cmd = if p.cmdline.is_empty() {
            format!("[{}]", p.name)
        } else {
            p.cmdline.clone()
        };
        let mark = if p.protected.is_some() { "*" } else { "" };
        t.row(vec![
            p.id.pid.to_string(),
            ellipsize(&p.user, 10),
            p.nice.to_string(),
            p.state.to_string(),
            format!("{:.1}", p.cpu_pct),
            bytes(p.rss),
            p.num_threads.to_string(),
            ellipsize(&format!("{mark}{cmd}"), width),
        ]);
    }
    t.render()
}

fn ps(
    c: &mut Client,
    json: bool,
    user: Option<&str>,
    sort: SortKey,
    filter: Option<&str>,
    limit: Option<usize>,
) -> Result<ExitCode> {
    let re = filter
        .map(Regex::new)
        .transpose()
        .context("invalid --filter regex")?;
    let snap = c.snapshot()?;
    let procs = select(&snap, user, sort, re.as_ref(), limit);
    if json {
        print_json(&procs)?;
    } else {
        print!("{}", proc_table(&procs, 60));
        println!(
            "({} of {} processes; * = protected)",
            procs.len(),
            snap.procs.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, Serialize)]
struct TreeNode<'a> {
    id: ProcId,
    name: &'a str,
    user: &'a str,
    cpu_pct: f64,
    rss: u64,
    children: Vec<TreeNode<'a>>,
}

fn build_node<'a>(t: &ProcTree<'a>, p: &'a ProcInfo, depth: usize) -> TreeNode<'a> {
    let children = if depth > 512 {
        Vec::new()
    } else {
        t.children(p.id.pid)
            .into_iter()
            .map(|c| build_node(t, c, depth + 1))
            .collect()
    };
    TreeNode {
        id: p.id,
        name: &p.name,
        user: &p.user,
        cpu_pct: p.cpu_pct,
        rss: p.rss,
        children,
    }
}

fn render_node(n: &TreeNode<'_>, prefix: &str, last: bool, root: bool, out: &mut String) {
    let (branch, next) = if root {
        ("", String::new())
    } else if last {
        ("└─ ", format!("{prefix}   "))
    } else {
        ("├─ ", format!("{prefix}│  "))
    };
    out.push_str(&format!(
        "{prefix}{branch}{} {} [{}] {:.1}% {}\n",
        n.id.pid,
        n.name,
        n.user,
        n.cpu_pct,
        bytes(n.rss)
    ));
    let k = n.children.len();
    for (i, ch) in n.children.iter().enumerate() {
        render_node(ch, &next, i + 1 == k, false, out);
    }
}

fn tree(c: &mut Client, json: bool, pid: Option<&str>) -> Result<ExitCode> {
    let snap = c.snapshot()?;
    let t = ProcTree::new(&snap.procs);
    let roots: Vec<&ProcInfo> = match pid {
        Some(arg) => {
            let (id, _) = resolve_in(&snap, arg)?;
            vec![t
                .get_id(id)
                .ok_or_else(|| anyhow!("process {id} is not in the snapshot"))?]
        }
        None => t.roots(),
    };
    let nodes: Vec<TreeNode<'_>> = roots.iter().map(|r| build_node(&t, r, 0)).collect();
    if json {
        print_json(&nodes)?;
    } else {
        let mut out = String::new();
        for n in &nodes {
            render_node(n, "", true, true, &mut out);
        }
        print!("{out}");
    }
    Ok(ExitCode::SUCCESS)
}

fn watch(
    cli: &Cli,
    json: bool,
    limit: usize,
    sort: SortKey,
    interval: Duration,
    count: Option<u64>,
) -> Result<ExitCode> {
    let sub = Subscription::open(
        cli.socket.as_deref(),
        CLIENT_NAME,
        &[Topic::Snapshot],
        Some(fmt::millis(interval)),
    )?;
    let tty = std::io::stdout().is_terminal();
    let mut frames = 0u64;
    for ev in sub {
        let ev = ev?;
        let EventBody::Snapshot(snap) = ev.body else {
            continue;
        };
        let procs = select(&snap, None, sort, None, Some(limit));
        let mut out = std::io::stdout().lock();
        if json {
            serde_json::to_writer(&mut out, &snap)?;
            writeln!(out)?;
        } else {
            if tty {
                // Home the cursor and clear the screen.
                write!(out, "\x1b[H\x1b[2J")?;
            }
            writeln!(
                out,
                "jabz watch  {}  {} processes  CPU {:.0}% of {}  mem {} / {}  (Ctrl-C to quit)\n",
                clock(snap.ts_ms),
                snap.procs.len(),
                snap.cpu_busy_pct,
                snap.cpu_count,
                bytes(snap.mem_total.saturating_sub(snap.mem_available)),
                bytes(snap.mem_total),
            )?;
            write!(out, "{}", proc_table(&procs, 50))?;
        }
        out.flush()?;
        frames += 1;
        if count.is_some_and(|n| frames >= n) {
            break;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn info(c: &mut Client, json: bool, pid: &str) -> Result<ExitCode> {
    let (id, _) = resolve(c, pid)?;
    let d = c.detail(id)?;
    if json {
        print_json(&d)?;
        return Ok(ExitCode::SUCCESS);
    }
    let i = &d.info;
    println!("{} {} ({})", i.id.pid, i.name, i.id);
    println!("user       {} (uid {})", i.user, i.uid);
    println!(
        "state      {}  nice {}  threads {}",
        i.state, i.nice, i.num_threads
    );
    println!(
        "parent     {}  pgrp {}  session {}",
        i.ppid, i.pgrp, i.session
    );
    println!("started    {}", datetime(i.started_at_ms));
    println!("cpu        {:.1}%", i.cpu_pct);
    println!("memory     rss {}  virtual {}", bytes(i.rss), bytes(i.vms));
    if let (Some(r), Some(w)) = (i.io_read_bps, i.io_write_bps) {
        println!(
            "io         read {}/s  write {}/s",
            bytes(r as u64),
            bytes(w as u64)
        );
    }
    let opt = |v: Option<u32>| v.map_or("?".to_owned(), |n| n.to_string());
    println!(
        "fds        {}  environment vars {}",
        opt(d.fds),
        opt(d.environ_count)
    );
    println!("cgroup     {}", d.cgroup.as_deref().unwrap_or("-"));
    println!("unit       {}", d.unit.as_deref().unwrap_or("-"));
    if let Some(r) = i.protected {
        println!("protected  {r}");
    }
    println!("command    {}", d.cmdline.join(" "));
    let kids: Vec<String> = d.children.iter().map(|c| c.pid.to_string()).collect();
    println!(
        "children   {}",
        if kids.is_empty() {
            "-".to_owned()
        } else {
            kids.join(" ")
        }
    );
    if !d.history.is_empty() {
        let cpu: Vec<f64> = d.history.iter().map(|s| s.cpu_pct).collect();
        println!("cpu hist   {}", sparkline(&fmt::downsample(&cpu, 60)));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_impact(i: &Impact) {
    println!("This would affect {} process(es):", i.targets.len());
    for t in &i.targets {
        println!("  {} {} [{}] {}", t.id.pid, t.name, t.user, bytes(t.rss));
    }
    if !i.orphans.is_empty() {
        println!("Children left running (re-parented):");
        for t in i.orphans.iter().take(10) {
            println!("  {} {} [{}]", t.id.pid, t.name, t.user);
        }
        if i.orphans.len() > 10 {
            println!("  ... and {} more", i.orphans.len() - 10);
        }
    }
    for p in &i.protected {
        println!(
            "PROTECTED: {} {} ({})",
            p.proc.id.pid, p.proc.name, p.reason
        );
    }
    if i.mem_freed > 0 {
        println!("Memory freed: up to {}", bytes(i.mem_freed));
    }
    if let Some(u) = &i.service_restart {
        println!("Restart: systemd may restart {u}");
    }
    for w in &i.warnings {
        println!("Note: {w}");
    }
    println!("Reversible: {}", if i.reversible { "yes" } else { "no" });
    if let Some(r) = &i.refusal {
        println!("Not allowed: {}", r.message);
    }
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

fn describe_outcome(o: &ActionOutcome) -> String {
    match o {
        ActionOutcome::Delivered => "signal delivered".into(),
        ActionOutcome::Exited { after_ms } => format!("process exited after {}", span(*after_ms)),
        ActionOutcome::Escalated { after_ms, exited } => format!(
            "still running after {}, sent KILL{}",
            span(*after_ms),
            if *exited {
                "; it exited"
            } else {
                "; exit not yet observed"
            }
        ),
        ActionOutcome::Applied => "applied".into(),
        ActionOutcome::Frozen { thaw_at_ms } => {
            format!("frozen; thaws automatically at {}", clock(*thaw_at_ms))
        }
        ActionOutcome::TreeSignaled { signaled, gone } => {
            format!("signaled {signaled} process(es), {gone} already gone")
        }
        ActionOutcome::DryRun => "dry run: nothing was done".into(),
    }
}

fn print_result(r: &ActionResult) {
    println!("{} (audit #{})", describe_outcome(&r.outcome), r.audit_id);
    if let Some(u) = &r.undo {
        println!("undo with: jabz undo {}", u.id);
    }
}

#[allow(clippy::too_many_arguments)]
fn kill(
    c: &mut Client,
    json: bool,
    pid: &str,
    action: Action,
    yes: bool,
    dry_run: bool,
    force_protected: bool,
) -> Result<ExitCode> {
    let (target, _) = resolve(c, pid)?;
    let impact = c.preview(target, action.clone(), force_protected)?;
    if !json {
        print_impact(&impact);
    }
    // A refused action is still sent so the daemon records the attempt.
    if impact.allowed && !dry_run && !yes {
        if !std::io::stdin().is_terminal() {
            if json {
                print_json(&serde_json::json!({ "impact": impact, "result": null }))?;
            }
            eprintln!(
                "jabz: refusing to act without confirmation: stdin is not a terminal (pass --yes)"
            );
            return Ok(ExitCode::from(2));
        }
        if !confirm("Proceed?")? {
            println!("Cancelled.");
            return Ok(ExitCode::from(1));
        }
    }
    let result = c.run(RunParams {
        target,
        action,
        force_protected,
        dry_run,
    });
    report_run(json, Some(&impact), result)
}

fn report_run(
    json: bool,
    impact: Option<&Impact>,
    result: jabz_client::Result<ActionResult>,
) -> Result<ExitCode> {
    match result {
        Ok(r) => {
            if json {
                match impact {
                    Some(i) => print_json(&serde_json::json!({ "impact": i, "result": r }))?,
                    None => print_json(&r)?,
                }
            } else {
                print_result(&r);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(ClientError::Rpc(e)) => {
            if json {
                print_json(&serde_json::json!({ "impact": impact, "error": e }))?;
            }
            eprintln!("jabz: {}: {}", e.code, e.message);
            Ok(ExitCode::FAILURE)
        }
        Err(e) => Err(e.into()),
    }
}

fn simple_action(
    c: &mut Client,
    json: bool,
    pid: &str,
    action: Action,
    dry_run: bool,
) -> Result<ExitCode> {
    let (target, _) = resolve(c, pid)?;
    let result = c.run(RunParams {
        target,
        action,
        force_protected: false,
        dry_run,
    });
    report_run(json, None, result)
}

fn print_tokens(tokens: &[UndoToken]) {
    if tokens.is_empty() {
        println!("Nothing to undo.");
        return;
    }
    let mut t = Table::new(&[
        ("TOKEN", false),
        ("PID", true),
        ("UNDO", false),
        ("EXPIRES", false),
    ]);
    for tok in tokens {
        let what = match &tok.restore {
            jabz_core::protocol::UndoAction::Renice { nice } => format!("renice back to {nice}"),
            jabz_core::protocol::UndoAction::Ionice { class, level } => {
                format!("ionice back to {class:?} {level}")
            }
            jabz_core::protocol::UndoAction::Affinity { cpus } => {
                format!("affinity back to {cpus:?}")
            }
            jabz_core::protocol::UndoAction::Thaw => "thaw".into(),
        };
        t.row(vec![
            tok.id.clone(),
            tok.target.pid.to_string(),
            what,
            tok.expires_at_ms.map_or("-".into(), clock),
        ]);
    }
    print!("{}", t.render());
}

fn undo(c: &mut Client, json: bool, token: Option<&str>, last: bool) -> Result<ExitCode> {
    let tokens = c.undo_list()?;
    let chosen = match (token, last) {
        (None, false) => {
            if json {
                print_json(&tokens)?;
            } else {
                print_tokens(&tokens);
            }
            return Ok(ExitCode::SUCCESS);
        }
        (_, true) => tokens
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("nothing to undo"))?,
        (Some(t), false) => {
            let matches: Vec<&UndoToken> = tokens.iter().filter(|k| k.id.starts_with(t)).collect();
            match matches.as_slice() {
                [one] => (*one).clone(),
                [] => bail!("no undo token {t:?} (it may have been used or expired)"),
                _ => bail!("token prefix {t:?} is ambiguous"),
            }
        }
    };
    report_run(json, None, c.undo(chosen))
}

fn audit_line(e: &AuditEntry) -> Vec<String> {
    let action = match &e.action {
        Action::Signal {
            signal,
            escalate_after_ms,
        } => match escalate_after_ms {
            Some(ms) => format!("signal {} (escalate {})", signal.name(), span(*ms)),
            None => format!("signal {}", signal.name()),
        },
        Action::Renice { nice } => format!("renice {nice}"),
        Action::Ionice { class, level } => format!("ionice {class:?} {level}"),
        Action::Affinity { cpus } => format!("affinity {cpus:?}"),
        Action::Freeze { thaw_after_ms } => match thaw_after_ms {
            Some(ms) => format!("freeze ({})", span(*ms)),
            None => "freeze".into(),
        },
        Action::Thaw => "thaw".into(),
        Action::KillTree { signal } => format!("kill tree {}", signal.name()),
    };
    let mut action = action;
    if e.dry_run {
        action.push_str(" [dry run]");
    }
    if let Some(u) = e.undo_of {
        action.push_str(&format!(" [undo #{u}]"));
    }
    let result = match &e.result {
        AuditResult::Ok { outcome } => describe_outcome(outcome),
        AuditResult::Refused { error } => format!("REFUSED {}: {}", error.code, error.message),
        AuditResult::Failed { error } => format!("FAILED {}: {}", error.code, error.message),
    };
    vec![
        e.id.to_string(),
        datetime(e.ts_ms),
        format!("{} ({})", e.actor.name, e.actor.via),
        action,
        format!("{} {}", e.target.id.pid, e.target.name),
        result,
    ]
}

fn audit(
    c: &mut Client,
    json: bool,
    since: Option<Duration>,
    limit: u32,
    actor: Option<String>,
) -> Result<ExitCode> {
    let since_ms = since.map(|d| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, fmt::millis);
        now.saturating_sub(fmt::millis(d))
    });
    let entries = c.audit(AuditQueryParams {
        since_ms,
        limit: Some(limit),
        actor,
    })?;
    if json {
        print_json(&entries)?;
        return Ok(ExitCode::SUCCESS);
    }
    if entries.is_empty() {
        println!("No audit entries.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut t = Table::new(&[
        ("ID", true),
        ("TIME", false),
        ("ACTOR", false),
        ("ACTION", false),
        ("TARGET", false),
        ("RESULT", false),
    ]);
    // Oldest first reads like a log.
    for e in entries.iter().rev() {
        t.row(audit_line(e));
    }
    print!("{}", t.render());
    Ok(ExitCode::SUCCESS)
}

fn history(c: &mut Client, json: bool, pid: &str, range: Duration, all: bool) -> Result<ExitCode> {
    let (id, _) = resolve(c, pid)?;
    let samples = c.history(id, range.as_secs().max(1))?;
    if json {
        print_json(&samples)?;
        return Ok(ExitCode::SUCCESS);
    }
    if samples.is_empty() {
        println!(
            "No samples for {id} in the last {}.",
            span(fmt::millis(range))
        );
        return Ok(ExitCode::SUCCESS);
    }
    if all {
        let mut t = Table::new(&[("TIME", false), ("CPU%", true), ("RSS", true)]);
        for s in &samples {
            t.row(vec![
                clock(s.ts_ms),
                format!("{:.1}", s.cpu_pct),
                bytes(s.rss),
            ]);
        }
        print!("{}", t.render());
        return Ok(ExitCode::SUCCESS);
    }
    let cpu: Vec<f64> = samples.iter().map(|s| s.cpu_pct).collect();
    let rss: Vec<f64> = samples.iter().map(|s| s.rss as f64).collect();
    let max_cpu = cpu.iter().copied().fold(0.0, f64::max);
    let max_rss = samples.iter().map(|s| s.rss).max().unwrap_or(0);
    let (first, last) = (samples[0], samples[samples.len() - 1]);
    println!(
        "{id}: {} samples from {} to {}",
        samples.len(),
        clock(first.ts_ms),
        clock(last.ts_ms)
    );
    println!(
        "cpu  {}  now {:.1}%  max {:.1}%",
        sparkline(&fmt::downsample(&cpu, 60)),
        last.cpu_pct,
        max_cpu
    );
    println!(
        "rss  {}  now {}  max {}",
        sparkline(&fmt::downsample(&rss, 60)),
        bytes(last.rss),
        bytes(max_rss)
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses() {
        Cli::try_parse_from(["jabz", "--json", "ps", "-n", "5", "--sort", "mem"]).unwrap();
        Cli::try_parse_from(["jabz", "kill", "12", "--escalate", "5s", "--yes"]).unwrap();
        Cli::try_parse_from(["jabz", "renice", "12", "-5"]).unwrap();
        Cli::try_parse_from(["jabz", "undo", "--last"]).unwrap();
        assert!(Cli::try_parse_from(["jabz", "undo", "abc", "--last"]).is_err());
        Cli::try_parse_from(["jabz", "audit", "--since", "1h", "-n", "3"]).unwrap();
        Cli::try_parse_from(["jabz", "history", "1", "--range", "10m"]).unwrap();
        Cli::try_parse_from(["jabz", "freeze", "1", "--thaw-after", "500ms"]).unwrap();
    }

    #[test]
    fn pid_resolution() {
        let snap = Snapshot::default();
        assert!(resolve_in(&snap, "abc").is_err());
        assert!(resolve_in(&snap, "0").is_err());
        let me = std::process::id().to_string();
        let (id, info) = resolve_in(&snap, &me).unwrap();
        assert_eq!(id.pid.to_string(), me);
        assert!(info.is_none());
        let (id2, _) = resolve_in(&snap, &id.to_string()).unwrap();
        assert_eq!(id, id2);
    }
}
