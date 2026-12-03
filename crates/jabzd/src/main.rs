//! `jabzd` binary: argument parsing and logging; the daemon lives in the library.

use clap::Parser;
use jabzd::Config;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(name = "jabzd", version, about = "Jabz process manager daemon")]
struct Args {
    /// Run unprivileged, managing only the caller's own processes
    /// (socket in $XDG_RUNTIME_DIR/jabz, state in ~/.local/state/jabz).
    #[arg(long)]
    user: bool,
    /// Socket path (overrides the mode default).
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// State directory for the SQLite database (overrides the mode default).
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Time between /proc sweeps, in milliseconds.
    #[arg(long, value_name = "MS", default_value_t = 1000, value_parser = clap::value_parser!(u64).range(50..))]
    interval_ms: u64,
    /// Time between SQLite history writes, in milliseconds.
    #[arg(long, value_name = "MS", default_value_t = 10_000, value_parser = clap::value_parser!(u64).range(100..))]
    store_interval_ms: u64,
    /// Processes stored per history write, by CPU and by RSS each.
    #[arg(long, value_name = "N", default_value_t = 64, hide = true)]
    store_top_n: usize,
    /// Maximum simultaneous clients.
    #[arg(long, value_name = "N", default_value_t = 64)]
    max_clients: usize,
    /// Maximum simultaneous clients of one non-root user (system mode).
    #[arg(long, value_name = "N", default_value_t = 16)]
    max_clients_per_uid: usize,
    /// Extra protected process name (repeatable; `name*` is a prefix match).
    #[arg(long = "protect", value_name = "NAME")]
    protected: Vec<String>,
    /// Do not ask systemd for Restart= policies in impact previews.
    #[arg(long)]
    no_systemd: bool,
    /// Rules directory (default /etc/jabz/rules.d, or ~/.config/jabz/rules.d
    /// with --user). Reloaded on SIGHUP and when its files change.
    #[arg(long, value_name = "DIR")]
    rules_dir: Option<PathBuf>,
    /// Do not run the rules engine.
    #[arg(long)]
    no_rules: bool,
}

fn init_logging() {
    use std::io::IsTerminal;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false);
    // journald timestamps every line itself.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    init_logging();
    let cfg = if args.user {
        Config::user(args.socket, args.state_dir)
    } else {
        let mut c = Config::system();
        if let Some(s) = args.socket {
            c.socket = s;
        }
        if let Some(d) = args.state_dir {
            c.state_dir = d;
        }
        Ok(c)
    };
    let mut cfg = match cfg {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("{e:#}");
            return std::process::ExitCode::FAILURE;
        }
    };
    cfg.sample_interval = Duration::from_millis(args.interval_ms);
    cfg.store_interval = Duration::from_millis(args.store_interval_ms);
    cfg.max_clients = args.max_clients.max(1);
    cfg.max_clients_per_uid = args.max_clients_per_uid.max(1);
    cfg.store_top_n = args.store_top_n;
    cfg.protected = args.protected;
    cfg.systemd_lookup = !args.no_systemd;
    if let Some(d) = args.rules_dir {
        cfg.rules_dir = d;
    }
    cfg.rules = !args.no_rules;
    match jabzd::run(cfg) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
