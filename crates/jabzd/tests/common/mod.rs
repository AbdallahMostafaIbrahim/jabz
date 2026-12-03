//! Test harness shared by the jabzd and jabz-cli integration tests: start a
//! real `jabzd --user` on a private socket and state directory, spawn
//! throwaway processes, poll for conditions.

#![allow(clippy::unwrap_used, dead_code)]

use jabz_client::Client;
use jabz_core::proc::ProcFs;
use jabz_core::ProcId;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Client name used by tests (the daemon records `via = "cli"`).
pub const CLIENT: &str = "jabz-cli/test";

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Polls `f` every 20 ms until it returns true or `timeout` passes.
pub fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A running `jabzd --user`, stopped with SIGTERM on drop.
pub struct TestDaemon {
    child: Option<Child>,
    /// Private directory (socket, state, log).
    pub dir: PathBuf,
    /// Socket path.
    pub socket: PathBuf,
}

impl TestDaemon {
    /// Starts jabzd with a 200 ms sweep and 300 ms history writes.
    pub fn start(bin: &Path) -> Self {
        Self::start_with(bin, &[])
    }

    /// Starts jabzd with extra arguments.
    pub fn start_with(bin: &Path, extra: &[&str]) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("jabzd-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self::launch(bin, dir, extra)
    }

    /// Starts jabzd on an existing directory (a restart: same state, rules).
    pub fn start_with_dir(bin: &Path, dir: PathBuf) -> Self {
        Self::launch(bin, dir, &[])
    }

    fn launch(bin: &Path, dir: PathBuf, extra: &[&str]) -> Self {
        let socket = dir.join("jabzd.sock");
        let mut d = Self {
            child: None,
            dir,
            socket,
        };
        d.child = Some(d.spawn(bin, extra));
        let ok = wait_until(Duration::from_secs(15), || {
            UnixStream::connect(&d.socket).is_ok()
        });
        assert!(ok, "jabzd did not come up; log:\n{}", d.log());
        d
    }

    /// Spawns another jabzd on the same socket and state dir (not waited for).
    pub fn spawn(&self, bin: &Path, extra: &[&str]) -> Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("jabzd.log"))
            .unwrap();
        // `extra` may set its own sweep interval (the stress tests use 1 s).
        let interval = if extra.contains(&"--interval-ms") {
            &[][..]
        } else {
            &["--interval-ms", "200"][..]
        };
        Command::new(bin)
            .args(["--user", "--no-systemd", "--store-interval-ms", "300"])
            .args(interval)
            .args(["--store-top-n", "100000"])
            .arg("--socket")
            .arg(&self.socket)
            .arg("--state-dir")
            .arg(self.dir.join("state"))
            .arg("--rules-dir")
            .arg(self.rules_dir())
            .args(extra)
            .env("RUST_LOG", "debug")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    /// The daemon's private rules directory.
    pub fn rules_dir(&self) -> PathBuf {
        self.dir.join("rules.d")
    }

    /// PID of the daemon.
    pub fn pid(&self) -> i32 {
        self.child.as_ref().map_or(0, |c| c.id() as i32)
    }

    /// The daemon's log so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("jabzd.log")).unwrap_or_default()
    }

    /// A connected client that said hello as [`CLIENT`].
    pub fn client(&self) -> Client {
        let c = Client::connect_at(Some(&self.socket), CLIENT).unwrap();
        c.set_timeout(Some(Duration::from_secs(30))).unwrap();
        c
    }

    /// Sends SIGTERM and waits for exit; returns the exit status.
    pub fn stop(&mut self) -> Option<std::process::ExitStatus> {
        let mut child = self.child.take()?;
        // SAFETY: plain kill(2) on our own child.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Some(st);
            }
            if Instant::now() > end {
                let _ = child.kill();
                return child.wait().ok();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.stop();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        } else {
            eprintln!("jabzd log ({}):\n{}", self.dir.display(), self.log());
        }
    }
}

/// A spawned process (in its own process group) killed on drop.
pub struct Spawned {
    /// The child.
    pub child: Child,
    /// Its identity.
    pub id: ProcId,
}

impl Spawned {
    /// Spawns `program args`.
    pub fn new(program: &str, args: &[&str]) -> Self {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let id = ProcId::of(&ProcFs::default(), child.id() as i32).unwrap();
        Self { child, id }
    }

    /// `sleep 60`.
    pub fn sleep() -> Self {
        Self::new("sleep", &["60"])
    }

    /// `sh -c script`.
    pub fn sh(script: &str) -> Self {
        Self::new("sh", &["-c", script])
    }

    /// PID.
    pub fn pid(&self) -> i32 {
        self.id.pid
    }

    /// Waits for exit and returns the terminating signal, if any.
    pub fn wait_signal(&mut self) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        self.child.wait().unwrap().signal()
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        // SAFETY: plain kill(2) on our own process group.
        unsafe {
            libc::kill(-self.id.pid, libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

/// Scheduler state letter of `pid` (`?` if gone).
pub fn state(pid: i32) -> char {
    ProcFs::default().stat(pid).map_or('?', |s| s.state)
}

/// Nice value of `pid`.
pub fn nice(pid: i32) -> i64 {
    ProcFs::default().stat(pid).map_or(i64::MIN, |s| s.nice)
}

/// Direct children of `pid` according to `/proc`.
pub fn children_of(pid: i32) -> Vec<i32> {
    let fs = ProcFs::default();
    fs.pids()
        .unwrap()
        .into_iter()
        .filter(|&p| fs.stat(p).is_ok_and(|s| s.ppid == pid))
        .collect()
}
