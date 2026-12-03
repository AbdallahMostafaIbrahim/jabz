//! Daemon configuration: mode, paths and limits.
//!
//! * **System mode** (root, under systemd): socket `/run/jabz/jabzd.sock` with
//!   mode 0666 so every user can connect (authorization happens per request),
//!   state in `/var/lib/jabz`.
//! * **User mode** (`--user`): socket `$XDG_RUNTIME_DIR/jabz/jabzd.sock` (0600),
//!   state in `$XDG_STATE_HOME/jabz` (`~/.local/state/jabz`). Only the daemon's
//!   own user may connect, and it can only act on that user's processes.
//!
//! Rules live in `/etc/jabz/rules.d` (system) or `$XDG_CONFIG_HOME/jabz/rules.d`
//! (`~/.config/jabz/rules.d`, user mode).

use anyhow::{bail, Context};
use jabz_core::protocol::Mode;
use std::path::PathBuf;
use std::time::Duration;

/// System-mode socket path.
pub const SYSTEM_SOCKET: &str = "/run/jabz/jabzd.sock";
/// System-mode state directory.
pub const SYSTEM_STATE_DIR: &str = "/var/lib/jabz";
/// Name of the administrators group.
pub const ADMIN_GROUP: &str = "jabz-admin";
/// System-mode rules directory.
pub const SYSTEM_RULES_DIR: &str = "/etc/jabz/rules.d";
/// SQLite file name inside the state directory.
pub const DB_FILE: &str = "jabz.db";

/// Everything the daemon needs to start.
#[derive(Debug, Clone)]
pub struct Config {
    /// System or user mode.
    pub mode: Mode,
    /// Unix socket path.
    pub socket: PathBuf,
    /// Directory for the SQLite database.
    pub state_dir: PathBuf,
    /// Time between sweeps (default 1 s).
    pub sample_interval: Duration,
    /// Time between SQLite history writes (default 10 s).
    pub store_interval: Duration,
    /// How long history and exited processes are kept on disk (24 h).
    pub store_retention: Duration,
    /// How long audit entries are kept (30 days).
    pub audit_retention: Duration,
    /// Processes stored per write, by CPU and by RSS (64 each).
    pub store_top_n: usize,
    /// Maximum simultaneous client connections.
    pub max_clients: usize,
    /// Maximum simultaneous connections of one non-root UID in system mode,
    /// so a single local user cannot take every slot (the system socket is
    /// world-connectable). Not applied in user mode, where only the owner
    /// can connect.
    pub max_clients_per_uid: usize,
    /// Maximum request line length in bytes.
    pub max_line: usize,
    /// Lifetime of undo tokens.
    pub undo_ttl: Duration,
    /// Extra protected process names (`Protection::new`).
    pub protected: Vec<String>,
    /// Ask systemd about `Restart=` for impact previews.
    pub systemd_lookup: bool,
    /// Directory of `*.toml` rule files.
    pub rules_dir: PathBuf,
    /// Run the rules engine (`--no-rules` turns it off).
    pub rules: bool,
}

impl Config {
    fn base(mode: Mode, socket: PathBuf, state_dir: PathBuf, rules_dir: PathBuf) -> Self {
        Self {
            rules_dir,
            rules: true,
            mode,
            socket,
            state_dir,
            sample_interval: Duration::from_secs(1),
            store_interval: Duration::from_secs(10),
            store_retention: Duration::from_secs(24 * 3600),
            audit_retention: Duration::from_secs(30 * 24 * 3600),
            store_top_n: 64,
            max_clients: 64,
            max_clients_per_uid: 16,
            max_line: 1024 * 1024,
            undo_ttl: Duration::from_secs(3600),
            protected: Vec::new(),
            systemd_lookup: true,
        }
    }

    /// Defaults for the root daemon.
    pub fn system() -> Self {
        Self::base(
            Mode::System,
            PathBuf::from(SYSTEM_SOCKET),
            PathBuf::from(SYSTEM_STATE_DIR),
            PathBuf::from(SYSTEM_RULES_DIR),
        )
    }

    /// Defaults for `jabzd --user`, from `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`
    /// and `HOME`. `socket`/`state_dir` overrides skip the lookups.
    pub fn user(socket: Option<PathBuf>, state_dir: Option<PathBuf>) -> anyhow::Result<Self> {
        let socket = match socket {
            Some(s) => s,
            None => match std::env::var_os("XDG_RUNTIME_DIR") {
                Some(dir) => PathBuf::from(dir).join("jabz").join("jabzd.sock"),
                None => bail!("XDG_RUNTIME_DIR is not set; pass --socket PATH"),
            },
        };
        let state_dir = match state_dir {
            Some(d) => d,
            None => match std::env::var_os("XDG_STATE_HOME") {
                Some(dir) => PathBuf::from(dir).join("jabz"),
                None => {
                    let home = std::env::var_os("HOME")
                        .context("neither XDG_STATE_HOME nor HOME is set; pass --state-dir")?;
                    PathBuf::from(home)
                        .join(".local")
                        .join("state")
                        .join("jabz")
                }
            },
        };
        let rules_dir = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(dir) => PathBuf::from(dir).join("jabz").join("rules.d"),
            None => match std::env::var_os("HOME") {
                Some(home) => PathBuf::from(home)
                    .join(".config")
                    .join("jabz")
                    .join("rules.d"),
                None => state_dir.join("rules.d"),
            },
        };
        Ok(Self::base(Mode::User, socket, state_dir, rules_dir))
    }

    /// Path of the SQLite database.
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join(DB_FILE)
    }
}
