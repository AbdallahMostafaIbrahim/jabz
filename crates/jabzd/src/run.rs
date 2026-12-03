//! Startup, threads and shutdown.

use crate::config::Config;
use crate::daemon::Daemon;
use crate::engine::Engine;
use crate::rules::{NoRules, RulesEngine};
use crate::store::Store;
use anyhow::{bail, Context};
use jabz_core::protocol::{Mode, Snapshot};
use jabz_core::safety::Protection;
use jabz_core::snapshot::Sampler;
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Instant;

/// Runs the daemon until SIGTERM/SIGINT, with the rules engine reading
/// `cfg.rules_dir` (or none with `cfg.rules == false`).
pub fn run(cfg: Config) -> anyhow::Result<()> {
    let rules: Box<dyn RulesEngine> = if cfg.rules {
        Box::new(Engine::new(&cfg))
    } else {
        Box::new(NoRules)
    };
    run_with_rules(cfg, rules)
}

/// Runs the daemon with `rules` until SIGTERM/SIGINT.
pub fn run_with_rules(cfg: Config, rules: Box<dyn RulesEngine>) -> anyhow::Result<()> {
    // Block the shutdown and reload signals in every thread; a dedicated
    // thread receives them with sigwait. Threads spawned below inherit the mask.
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals.add(Signal::SIGHUP);
    nix::sys::signal::pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&signals), None)
        .context("cannot block signals")?;

    prepare_socket_path(&cfg.socket, cfg.mode)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(&cfg.state_dir)
        .with_context(|| format!("cannot create state directory {}", cfg.state_dir.display()))?;
    let (store, degraded) = Store::open_or_recover(&cfg.db_path())
        .with_context(|| format!("cannot open database {}", cfg.db_path().display()))?;
    if let Some(note) = degraded {
        tracing::error!("{note}");
    }

    let mut sampler = Sampler::default();
    let protection = Protection::new(cfg.protected.clone());
    let self_pid = std::process::id() as i32;
    let mut first = sampler.sample().context("first /proc sweep failed")?;
    protection.annotate(&mut first, Some(self_pid));

    let listener = UnixListener::bind(&cfg.socket)
        .with_context(|| format!("cannot bind {}", cfg.socket.display()))?;
    let mode = match cfg.mode {
        Mode::System => 0o666,
        Mode::User => 0o600,
    };
    fs::set_permissions(&cfg.socket, fs::Permissions::from_mode(mode))
        .context("cannot set socket permissions")?;

    let daemon = Arc::new(Daemon::new(cfg, store, rules, first));
    tracing::info!(
        version = jabz_core::VERSION,
        mode = ?daemon.cfg.mode,
        socket = %daemon.cfg.socket.display(),
        state = %daemon.cfg.state_dir.display(),
        admin_group = ?daemon.admin_gid,
        "jabzd listening"
    );

    spawn_sampler(&daemon, sampler, protection)?;
    spawn_rules(&daemon)?;
    {
        let d = daemon.clone();
        std::thread::Builder::new()
            .name("timers".into())
            .spawn(move || d.timers.run(|job| d.run_job(job)))?;
    }
    {
        let d = daemon.clone();
        std::thread::Builder::new()
            .name("signals".into())
            .spawn(move || loop {
                let sig = signals.wait();
                if sig == Ok(Signal::SIGHUP) {
                    tracing::info!("SIGHUP: reloading rules");
                    d.rules_reload();
                    continue;
                }
                tracing::info!(signal = ?sig, "shutting down");
                d.request_shutdown();
                // Wake the accept loop.
                let _ = UnixStream::connect(&d.cfg.socket);
                return;
            })?;
    }

    crate::server::serve(&daemon, &listener);

    drop(listener);
    if let Err(e) = fs::remove_file(&daemon.cfg.socket) {
        tracing::warn!(error = %e, "cannot remove socket");
    }
    tracing::info!("jabzd stopped");
    Ok(())
}

/// Creates the socket's directory and refuses to start if another jabzd
/// answers on the socket; a stale socket file is removed.
fn prepare_socket_path(socket: &Path, mode: Mode) -> anyhow::Result<()> {
    if let Some(dir) = socket.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            let dir_mode = match mode {
                Mode::System => 0o755,
                Mode::User => 0o700,
            };
            fs::DirBuilder::new()
                .recursive(true)
                .mode(dir_mode)
                .create(dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
    }
    match UnixStream::connect(socket) {
        Ok(_) => bail!(
            "another jabzd is already listening on {} (stop it first)",
            socket.display()
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            // Exists but nobody listens: left over from a crash.
            match fs::symlink_metadata(socket) {
                Ok(meta) if meta.file_type().is_dir() => {
                    bail!("{} is a directory", socket.display())
                }
                Ok(_) => {
                    tracing::warn!(socket = %socket.display(), "removing stale socket");
                    fs::remove_file(socket)
                        .with_context(|| format!("cannot remove stale {}", socket.display()))
                }
                Err(_) => Ok(()),
            }
        }
    }
}

/// History writes run on their own thread: SQLite can block (another
/// process holding a lock waits out the 5 s busy timeout), and the sampler
/// must keep sweeping meanwhile. One pending snapshot at most; while a write
/// is stuck, newer ones are dropped (the next write catches up).
fn spawn_store(daemon: &Arc<Daemon>) -> io::Result<mpsc::SyncSender<Arc<Snapshot>>> {
    let (tx, rx) = mpsc::sync_channel::<Arc<Snapshot>>(1);
    let d = daemon.clone();
    std::thread::Builder::new()
        .name("store".into())
        .spawn(move || {
            while let Ok(snap) = rx.recv() {
                if d.is_shutting_down() {
                    return;
                }
                d.store_tick(&snap);
            }
        })?;
    Ok(tx)
}

fn spawn_sampler(
    daemon: &Arc<Daemon>,
    mut sampler: Sampler,
    protection: Protection,
) -> io::Result<()> {
    let store_tx = spawn_store(daemon)?;
    let (wake_tx, wake_rx) = mpsc::channel::<()>();
    daemon.set_wake(wake_tx);
    let d = daemon.clone();
    std::thread::Builder::new()
        .name("sampler".into())
        .spawn(move || {
            let interval = d.cfg.sample_interval;
            let mut last_store: Option<Instant> = None;
            let mut next = Instant::now() + interval;
            loop {
                // Sleep until the next tick, or sweep early when a request
                // needs a process newer than the current snapshot.
                let wait = next.saturating_duration_since(Instant::now());
                match wake_rx.recv_timeout(wait) {
                    Ok(()) => {
                        // Coalesce a burst of wake-ups into one sweep.
                        while wake_rx.try_recv().is_ok() {}
                    }
                    Err(RecvTimeoutError::Timeout) => next += interval,
                    Err(RecvTimeoutError::Disconnected) => {
                        if d.is_shutting_down() {
                            return;
                        }
                        std::thread::sleep(wait);
                        next += interval;
                    }
                }
                if d.is_shutting_down() {
                    return;
                }
                if next < Instant::now() {
                    next = Instant::now() + interval;
                }
                let mut snap: Snapshot = match sampler.sample() {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "sweep failed");
                        continue;
                    }
                };
                protection.annotate(&mut snap, Some(d.self_pid));
                let snap = d.publish(snap);
                if last_store.map_or(true, |t| t.elapsed() >= d.cfg.store_interval) {
                    match store_tx.try_send(snap) {
                        Ok(()) => last_store = Some(Instant::now()),
                        Err(mpsc::TrySendError::Full(_)) => {
                            tracing::debug!("history write still pending; skipping one");
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => {}
                    }
                }
            }
        })?;
    Ok(())
}

fn spawn_rules(daemon: &Arc<Daemon>) -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel::<Arc<Snapshot>>(1);
    daemon.set_rules_channel(tx);
    let d = daemon.clone();
    std::thread::Builder::new()
        .name("rules".into())
        .spawn(move || {
            while let Ok(snap) = rx.recv() {
                if d.is_shutting_down() {
                    return;
                }
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    d.rules_on_snapshot(&snap)
                }));
                if r.is_err() {
                    tracing::error!("rules engine panicked on a snapshot");
                }
            }
        })?;
    Ok(())
}
