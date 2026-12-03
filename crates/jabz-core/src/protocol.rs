//! Wire protocol v1 shared by `jabzd` and its clients (the contract).
//!
//! Transport: newline-delimited JSON over a Unix stream socket. Every message
//! is one JSON object on one line and carries `"v": 1`.
//!
//! ```text
//! client → server  {"v":1,"id":7,"method":"action.run","params":{...}}
//! server → client  {"v":1,"id":7,"result":{...}}
//!                  {"v":1,"id":7,"error":{"code":"gone","message":"..."}}
//! server push      {"v":1,"event":"snapshot","data":{...}}
//! ```
//!
//! [`Request`] keeps `method` as a string and `params` as raw JSON so that the
//! server can always recover the request `id` and answer an unknown method or
//! bad params with a proper error instead of dropping the line. [`Call`] is the
//! typed view: [`Call::from_request`] validates, [`Call::into_request`] builds.
//!
//! Every target is a [`ProcId`] (`pid` + `start_time`); a stale start time
//! yields [`ErrorCode::Gone`].

use crate::identity::ProcId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::fmt;

/// Protocol version carried in every message as `"v"`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default thaw timer for [`Action::Freeze`]: 5 minutes.
pub const DEFAULT_THAW_AFTER_MS: u64 = 5 * 60 * 1000;

fn v1() -> u32 {
    PROTOCOL_VERSION
}

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

/// Client → server message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Protocol version.
    #[serde(default = "v1")]
    pub v: u32,
    /// Client-chosen correlation ID, echoed in the [`Response`].
    pub id: u64,
    /// Method name, e.g. `"action.run"` (see [`method`]).
    pub method: String,
    /// Method parameters; may be omitted for methods without parameters.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
}

/// Server → client reply to a [`Request`]. Exactly one of `result` / `error`
/// is set. `id` is 0 when the request line could not be parsed at all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// Protocol version.
    #[serde(default = "v1")]
    pub v: u32,
    /// The request's `id`.
    pub id: u64,
    /// Success payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Failure payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    /// A success response carrying `result`.
    pub fn ok<T: Serialize>(id: u64, result: &T) -> Result<Self, serde_json::Error> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            id,
            result: Some(serde_json::to_value(result)?),
            error: None,
        })
    }

    /// An error response.
    pub fn err(id: u64, error: RpcError) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }

    /// Decodes the result as `T`, or returns the server's error.
    pub fn into_result<T: DeserializeOwned>(self) -> Result<T, RpcError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let value = self.result.unwrap_or(Value::Null);
        serde_json::from_value(value)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, format!("bad result: {e}")))
    }
}

/// Server push message, sent after `subscribe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Protocol version.
    #[serde(default = "v1")]
    pub v: u32,
    /// `"event"` names the kind, `"data"` carries the payload.
    #[serde(flatten)]
    pub body: EventBody,
}

impl Event {
    /// Wraps a body in a v1 envelope.
    pub fn new(body: EventBody) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            body,
        }
    }
}

/// Payload of an [`Event`], tagged by `"event"` with content under `"data"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum EventBody {
    /// Full snapshot (topic `snapshot`).
    Snapshot(Snapshot),
    /// A new audit-log entry (topic `events`).
    Audit(AuditEntry),
    /// A rule matched and fired an action (topic `events`).
    RuleFiring(RuleFiring),
    /// A notification, e.g. from a rule's `notify` step (topic `events`).
    Alert(Alert),
}

/// Anything the server can send: lets a client decode one line without
/// knowing in advance whether it is a reply or a push.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    /// A push (has `"event"`).
    Event(Event),
    /// A reply (has `"id"`).
    Response(Response),
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Machine-readable error codes (`error.code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The line was not a valid request.
    BadRequest,
    /// `v` is not supported by this server.
    UnsupportedVersion,
    /// Unknown `method`.
    UnknownMethod,
    /// `params` did not match the method.
    InvalidParams,
    /// The target process exited or its start time does not match.
    Gone,
    /// The target is a protected process (see `safety`).
    Protected,
    /// The caller may not act on the target (not their process).
    Forbidden,
    /// A named object (undo token, rule, ...) does not exist.
    NotFound,
    /// The kernel refused or the operation failed.
    Failed,
    /// Server bug.
    Internal,
    /// The method exists but this server does not implement it (yet).
    Unimplemented,
    /// The server is at its connection limit; retry later.
    Busy,
}

impl ErrorCode {
    /// The wire spelling, e.g. `"gone"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnknownMethod => "unknown_method",
            Self::InvalidParams => "invalid_params",
            Self::Gone => "gone",
            Self::Protected => "protected",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Failed => "failed",
            Self::Internal => "internal",
            Self::Unimplemented => "unimplemented",
            Self::Busy => "busy",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `error` object of a [`Response`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct RpcError {
    /// Machine-readable code.
    pub code: ErrorCode,
    /// Human-readable explanation.
    pub message: String,
    /// Optional structured details (e.g. the protected reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    /// An error without `data`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Attaches `data`.
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
}

impl From<&crate::Error> for RpcError {
    fn from(e: &crate::Error) -> Self {
        use crate::Error as E;
        let code = match e {
            E::Gone => ErrorCode::Gone,
            E::PermissionDenied => ErrorCode::Forbidden,
            E::InvalidArgument(_) => ErrorCode::InvalidParams,
            E::Parse { .. } | E::Io(_) => ErrorCode::Failed,
        };
        Self::new(code, e.to_string())
    }
}

impl From<crate::Error> for RpcError {
    fn from(e: crate::Error) -> Self {
        Self::from(&e)
    }
}

// ---------------------------------------------------------------------------
// Process data
// ---------------------------------------------------------------------------

/// Why a process is protected from destructive actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedReason {
    /// PID 1, the init process. If it exits the kernel panics.
    Init,
    /// A kernel thread; signals are ignored and it has no user-space memory.
    KernelThread,
    /// The Jabz daemon itself.
    Jabzd,
    /// An ancestor of the Jabz daemon (killing it could kill the daemon).
    JabzdAncestor,
    /// The caller's own session leader (usually their login shell).
    SessionLeader,
    /// A display server or compositor; killing it ends the graphical session.
    DisplayServer,
    /// The per-user service manager (`systemd --user`).
    UserManager,
    /// The D-Bus message bus.
    MessageBus,
    /// The SSH daemon (remote access).
    SshDaemon,
    /// A core systemd daemon (journald, logind, udevd).
    SystemDaemon,
    /// Listed in the configuration's `protected = [...]`.
    Config,
}

impl ProtectedReason {
    /// Short human-readable description.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Init => "init (PID 1)",
            Self::KernelThread => "kernel thread",
            Self::Jabzd => "the Jabz daemon",
            Self::JabzdAncestor => "an ancestor of the Jabz daemon",
            Self::SessionLeader => "your session leader",
            Self::DisplayServer => "display server or compositor",
            Self::UserManager => "user service manager (systemd --user)",
            Self::MessageBus => "D-Bus message bus",
            Self::SshDaemon => "SSH daemon",
            Self::SystemDaemon => "core systemd daemon",
            Self::Config => "listed as protected in the configuration",
        }
    }
}

impl fmt::Display for ProtectedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.describe())
    }
}

/// One process in a [`Snapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcInfo {
    /// Identity: PID + start time (clock ticks since boot).
    pub id: ProcId,
    /// Parent PID.
    pub ppid: i32,
    /// Process group ID (job-control unit; a shell pipeline shares one).
    pub pgrp: i32,
    /// Session ID (PID of the session leader).
    pub session: i32,
    /// Real UID.
    pub uid: u32,
    /// User name for `uid` (the number as text if unknown).
    pub user: String,
    /// Kernel command name (`comm`, at most 15 bytes).
    pub comm: String,
    /// Display name: `comm`, or the executable's base name when `comm` is a
    /// truncated prefix of it.
    pub name: String,
    /// Command line joined with spaces, truncated; empty for kernel threads.
    pub cmdline: String,
    /// Scheduler state letter (`R`, `S`, `D`, `T`, `Z`, `I`, ...).
    pub state: char,
    /// Nice value (-20..19).
    pub nice: i32,
    /// Kernel priority.
    pub priority: i32,
    /// Number of threads.
    pub num_threads: u32,
    /// CPU usage since the previous sweep; 100 means one full core.
    pub cpu_pct: f64,
    /// Resident set size in bytes.
    pub rss: u64,
    /// Virtual memory size in bytes.
    pub vms: u64,
    /// Storage read rate in bytes/s (`None` if `/proc/<pid>/io` is unreadable
    /// or this is the first sweep that saw the process).
    pub io_read_bps: Option<f64>,
    /// Storage write rate in bytes/s.
    pub io_write_bps: Option<f64>,
    /// Open file descriptors (`None` if unreadable).
    pub fd_count: Option<u32>,
    /// cgroup v2 path.
    pub cgroup: Option<String>,
    /// systemd unit derived from the cgroup path.
    pub unit: Option<String>,
    /// Wall-clock start time, ms since the Unix epoch.
    pub started_at_ms: u64,
    /// Kernel thread (no user space).
    pub is_kernel_thread: bool,
    /// Caller-independent protection, filled in by the daemon
    /// (`safety::Protection::annotate`). Absent when not protected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected: Option<ProtectedReason>,
}

impl ProcInfo {
    /// The short form used in impact previews and audit entries.
    pub fn brief(&self) -> ProcBrief {
        ProcBrief {
            id: self.id,
            name: self.name.clone(),
            uid: self.uid,
            user: self.user.clone(),
            rss: self.rss,
        }
    }
}

/// One sweep over all processes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// When the sweep ran, ms since the Unix epoch.
    pub ts_ms: u64,
    /// Online CPUs.
    pub cpu_count: u32,
    /// Total RAM in bytes.
    pub mem_total: u64,
    /// RAM available without swapping, bytes (`MemAvailable`).
    pub mem_available: u64,
    /// System-wide CPU busy share since the previous sweep, 0..100.
    pub cpu_busy_pct: f64,
    /// All processes, sorted by PID.
    pub procs: Vec<ProcInfo>,
}

/// Short description of a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcBrief {
    /// Identity.
    pub id: ProcId,
    /// Display name.
    pub name: String,
    /// Real UID.
    pub uid: u32,
    /// User name.
    pub user: String,
    /// Resident set size in bytes.
    pub rss: u64,
}

/// One history point for a process.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Sweep time, ms since the Unix epoch.
    pub ts_ms: u64,
    /// CPU usage (100 = one core).
    pub cpu_pct: f64,
    /// Resident set size in bytes.
    pub rss: u64,
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// Signals Jabz can send. Serialized by name without the `SIG` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Signal {
    /// Hangup (often "reload configuration").
    #[serde(rename = "HUP")]
    Hup,
    /// Interrupt (Ctrl-C).
    #[serde(rename = "INT")]
    Int,
    /// Quit with core dump.
    #[serde(rename = "QUIT")]
    Quit,
    /// Kill; cannot be caught or ignored.
    #[serde(rename = "KILL")]
    Kill,
    /// User-defined 1.
    #[serde(rename = "USR1")]
    Usr1,
    /// User-defined 2.
    #[serde(rename = "USR2")]
    Usr2,
    /// Polite termination request; may be caught.
    #[serde(rename = "TERM")]
    Term,
    /// Resume a stopped process.
    #[serde(rename = "CONT")]
    Cont,
    /// Stop; cannot be caught or ignored.
    #[serde(rename = "STOP")]
    Stop,
}

impl Signal {
    /// The Linux signal number.
    pub fn as_raw(self) -> i32 {
        match self {
            Self::Hup => libc::SIGHUP,
            Self::Int => libc::SIGINT,
            Self::Quit => libc::SIGQUIT,
            Self::Kill => libc::SIGKILL,
            Self::Usr1 => libc::SIGUSR1,
            Self::Usr2 => libc::SIGUSR2,
            Self::Term => libc::SIGTERM,
            Self::Cont => libc::SIGCONT,
            Self::Stop => libc::SIGSTOP,
        }
    }

    /// The name without `SIG`, e.g. `"TERM"`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Hup => "HUP",
            Self::Int => "INT",
            Self::Quit => "QUIT",
            Self::Kill => "KILL",
            Self::Usr1 => "USR1",
            Self::Usr2 => "USR2",
            Self::Term => "TERM",
            Self::Cont => "CONT",
            Self::Stop => "STOP",
        }
    }

    /// True for signals whose default action ends the process and that the
    /// caller means as "stop running": HUP, INT, QUIT, TERM, KILL.
    pub fn is_terminating(self) -> bool {
        matches!(
            self,
            Self::Hup | Self::Int | Self::Quit | Self::Term | Self::Kill
        )
    }

    const ALL: [Signal; 9] = [
        Self::Hup,
        Self::Int,
        Self::Quit,
        Self::Kill,
        Self::Usr1,
        Self::Usr2,
        Self::Term,
        Self::Cont,
        Self::Stop,
    ];
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SIG{}", self.name())
    }
}

impl std::str::FromStr for Signal {
    type Err = String;

    /// Accepts `TERM`, `SIGTERM`, `term` or the number `15`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let upper = s.trim().to_ascii_uppercase();
        let name = upper.strip_prefix("SIG").unwrap_or(&upper);
        if let Ok(n) = name.parse::<i32>() {
            return Self::ALL
                .into_iter()
                .find(|sig| sig.as_raw() == n)
                .ok_or_else(|| format!("unsupported signal number {n}"));
        }
        Self::ALL
            .into_iter()
            .find(|sig| sig.name() == name)
            .ok_or_else(|| format!("unknown signal {s:?}"))
    }
}

/// I/O scheduling class (`ioprio`), used by the CFQ/BFQ/mq-deadline schedulers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IoClass {
    /// No explicit class: derived from the nice value.
    None,
    /// Real-time: always served first (root only).
    Realtime,
    /// Best effort, levels 0 (high) to 7 (low). The default.
    BestEffort,
    /// Only served when no one else wants the disk.
    Idle,
}

/// An operation on a process. Serialized with a `"kind"` tag, e.g.
/// `{"kind":"signal","signal":"TERM","escalate_after_ms":5000}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Send a signal. With `escalate_after_ms`, wait that long and send KILL
    /// if the same process is still alive.
    Signal {
        /// Signal to send.
        signal: Signal,
        /// Escalation window in ms (terminating signals only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        escalate_after_ms: Option<u64>,
    },
    /// Change the nice value (CPU scheduling weight) of every thread.
    Renice {
        /// New nice value, -20..19.
        nice: i32,
    },
    /// Change the I/O priority of every thread.
    Ionice {
        /// I/O class.
        class: IoClass,
        /// Level 0..7 (ignored for `idle`/`none`).
        #[serde(default)]
        level: u8,
    },
    /// Restrict every thread to a set of CPUs.
    Affinity {
        /// CPU indices.
        cpus: Vec<u32>,
    },
    /// SIGSTOP now, SIGCONT automatically after `thaw_after_ms`.
    Freeze {
        /// Thaw timer; [`DEFAULT_THAW_AFTER_MS`] when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thaw_after_ms: Option<u64>,
    },
    /// SIGCONT.
    Thaw,
    /// Send a signal to the target and all its descendants.
    KillTree {
        /// Signal to send.
        signal: Signal,
    },
}

impl Action {
    /// True if the action can end processes.
    pub fn is_destructive(&self) -> bool {
        match self {
            Self::Signal { signal, .. } | Self::KillTree { signal } => signal.is_terminating(),
            _ => false,
        }
    }

    /// True if the action yields an undo token (or is itself harmless to repeat).
    pub fn is_reversible(&self) -> bool {
        !self.is_destructive()
    }

    /// Short name, e.g. `"renice"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Signal { .. } => "signal",
            Self::Renice { .. } => "renice",
            Self::Ionice { .. } => "ionice",
            Self::Affinity { .. } => "affinity",
            Self::Freeze { .. } => "freeze",
            Self::Thaw => "thaw",
            Self::KillTree { .. } => "kill_tree",
        }
    }
}

/// How to reverse an action: the previous value, captured just before it
/// was applied. Tagged by `"kind"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UndoAction {
    /// Restore a nice value.
    Renice {
        /// Previous nice value.
        nice: i32,
    },
    /// Restore an I/O priority.
    Ionice {
        /// Previous class.
        class: IoClass,
        /// Previous level.
        level: u8,
    },
    /// Restore a CPU mask.
    Affinity {
        /// Previous CPU set.
        cpus: Vec<u32>,
    },
    /// SIGCONT a stopped process.
    Thaw,
}

impl UndoAction {
    /// The action that performs the undo.
    pub fn to_action(&self) -> Action {
        match self {
            Self::Renice { nice } => Action::Renice { nice: *nice },
            Self::Ionice { class, level } => Action::Ionice {
                class: *class,
                level: *level,
            },
            Self::Affinity { cpus } => Action::Affinity { cpus: cpus.clone() },
            Self::Thaw => Action::Thaw,
        }
    }
}

/// Handle returned by a reversible `action.run`. The daemon keeps the
/// authoritative copy keyed by `id`; clients send the token back to
/// `action.undo` and the server must look it up rather than trust `restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoToken {
    /// Opaque server-generated identifier.
    pub id: String,
    /// The process the undo applies to.
    pub target: ProcId,
    /// What the undo will do (informational for clients).
    pub restore: UndoAction,
    /// Audit ID of the action this undoes.
    pub audit_id: u64,
    /// After this time the token is no longer accepted, ms since epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

/// What happened when an action ran. Tagged by `"kind"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionOutcome {
    /// A signal was delivered; no waiting was requested.
    Delivered,
    /// The process exited within the escalation window.
    Exited {
        /// Time from the first signal to exit.
        after_ms: u64,
    },
    /// The process outlived the window, so SIGKILL was sent.
    Escalated {
        /// Time from the first signal to the SIGKILL.
        after_ms: u64,
        /// Whether the exit was observed after SIGKILL.
        exited: bool,
    },
    /// A scheduling attribute was changed, or the process was thawed.
    Applied,
    /// The process was stopped and will be thawed at `thaw_at_ms`.
    Frozen {
        /// Scheduled thaw time, ms since epoch.
        thaw_at_ms: u64,
    },
    /// A tree signal was sent.
    TreeSignaled {
        /// Processes that received the signal.
        signaled: u32,
        /// Tree members that were already gone.
        gone: u32,
    },
    /// Nothing was done because `dry_run` was set.
    DryRun,
}

/// Result of `action.run` / `action.undo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionResult {
    /// ID of the audit entry recording the attempt.
    pub audit_id: u64,
    /// What happened.
    pub outcome: ActionOutcome,
    /// Present when the action can be undone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<UndoToken>,
}

/// A protected process hit by an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedHit {
    /// The process.
    pub proc: ProcBrief,
    /// Why it is protected.
    pub reason: ProtectedReason,
}

/// What an action would do, computed before running it (`action.preview`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Impact {
    /// Every process the action applies to (the whole subtree for KillTree).
    pub targets: Vec<ProcBrief>,
    /// Children that would survive their parent and be re-parented
    /// (to the nearest subreaper or init).
    pub orphans: Vec<ProcBrief>,
    /// Protected processes among `targets`.
    pub protected: Vec<ProtectedHit>,
    /// The systemd unit that would restart the process, if any.
    pub service_restart: Option<String>,
    /// Upper bound on RAM freed (sum of target RSS; shared pages are counted
    /// once per process, so the real figure is often lower).
    pub mem_freed: u64,
    /// False for terminating signals, which cannot be undone.
    pub reversible: bool,
    /// Whether `action.run` would be accepted for this caller.
    pub allowed: bool,
    /// The refusal `action.run` would return when `allowed` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RpcError>,
    /// Human-readable caveats.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Audit, rules, alerts
// ---------------------------------------------------------------------------

/// Which front end (or rule) initiated an action. Serialized as a string:
/// `"cli"`, `"gui"`, `"rule:<name>"`, anything else verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Via {
    /// The `jabz` CLI.
    Cli,
    /// The desktop GUI.
    Gui,
    /// An automatic rule.
    Rule(String),
    /// Another client.
    Other(String),
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli => f.write_str("cli"),
            Self::Gui => f.write_str("gui"),
            Self::Rule(name) => write!(f, "rule:{name}"),
            Self::Other(s) => f.write_str(s),
        }
    }
}

impl From<&str> for Via {
    fn from(s: &str) -> Self {
        match s {
            "cli" => Self::Cli,
            "gui" => Self::Gui,
            _ => match s.strip_prefix("rule:") {
                Some(name) => Self::Rule(name.to_owned()),
                None => Self::Other(s.to_owned()),
            },
        }
    }
}

impl Serialize for Via {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Via {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self::from(s.as_str()))
    }
}

/// Who performed an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// Caller UID (from `SO_PEERCRED`), or the daemon's for rules.
    pub uid: u32,
    /// User name.
    pub name: String,
    /// Front end or rule.
    pub via: Via,
}

/// Outcome recorded in the audit log. Tagged by `"status"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditResult {
    /// The action ran.
    Ok {
        /// What happened.
        outcome: ActionOutcome,
    },
    /// The action was refused before running (authorization, protection).
    Refused {
        /// The refusal.
        error: RpcError,
    },
    /// The action was attempted and failed (gone, kernel error).
    Failed {
        /// The failure.
        error: RpcError,
    },
}

/// One audit-log record. Every attempt is recorded, including refusals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic ID.
    pub id: u64,
    /// Time of the attempt, ms since epoch.
    pub ts_ms: u64,
    /// Who.
    pub actor: Actor,
    /// What.
    pub action: Action,
    /// On which process.
    pub target: ProcBrief,
    /// Result.
    pub result: AuditResult,
    /// Whether this was a dry run.
    #[serde(default)]
    pub dry_run: bool,
    /// If this entry is an undo, the audit ID of the original action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_of: Option<u64>,
}

/// A rule step fired on a process (event `rule_firing`).
///
/// * A normal step: `action` is what was run (`None` for a `notify` step,
///   whose text is in `message`).
/// * An undo when the condition cleared: `undo` is true and `action` is the
///   step's original action that was reverted (e.g. the `renice` whose old
///   nice value was restored, or the `freeze` that was thawed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleFiring {
    /// Rule name.
    pub rule: String,
    /// When, ms since epoch.
    pub ts_ms: u64,
    /// The process.
    pub proc: ProcBrief,
    /// The action fired (`None` for a `notify` step).
    pub action: Option<Action>,
    /// The rule is in dry-run mode, so nothing was executed.
    #[serde(default)]
    pub dry_run: bool,
    /// Index of the step in the rule's `actions` list (0-based).
    #[serde(default)]
    pub step: u32,
    /// This firing reverts step `step` because the condition cleared.
    #[serde(default)]
    pub undo: bool,
    /// Why it fired, e.g. `"rss 2.3GiB > 2GiB for 30s"`.
    #[serde(default)]
    pub reason: String,
    /// Notification text of a `notify` step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Audit entry of the executed (or dry-run) action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<u64>,
    /// Set when the action was refused or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// Alert severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertLevel {
    /// Informational.
    Info,
    /// Something needs attention.
    Warning,
}

/// A notification pushed to subscribers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// When, ms since epoch.
    pub ts_ms: u64,
    /// Severity.
    pub level: AlertLevel,
    /// Text.
    pub message: String,
    /// Related process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc: Option<ProcBrief>,
    /// Originating rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

// ---------------------------------------------------------------------------
// Method parameters and results
// ---------------------------------------------------------------------------

/// Method names.
pub mod method {
    /// `hello`.
    pub const HELLO: &str = "hello";
    /// `snapshot.get`.
    pub const SNAPSHOT_GET: &str = "snapshot.get";
    /// `subscribe`.
    pub const SUBSCRIBE: &str = "subscribe";
    /// `process.detail`.
    pub const PROCESS_DETAIL: &str = "process.detail";
    /// `process.history`.
    pub const PROCESS_HISTORY: &str = "process.history";
    /// `action.preview`.
    pub const ACTION_PREVIEW: &str = "action.preview";
    /// `action.run`.
    pub const ACTION_RUN: &str = "action.run";
    /// `action.undo`.
    pub const ACTION_UNDO: &str = "action.undo";
    /// `action.undo_list`: the caller's live undo tokens (added in M3).
    pub const ACTION_UNDO_LIST: &str = "action.undo_list";
    /// `rules.list`.
    pub const RULES_LIST: &str = "rules.list";
    /// `rules.get`.
    pub const RULES_GET: &str = "rules.get";
    /// `rules.put`.
    pub const RULES_PUT: &str = "rules.put";
    /// `rules.delete`.
    pub const RULES_DELETE: &str = "rules.delete";
    /// `rules.enable`.
    pub const RULES_ENABLE: &str = "rules.enable";
    /// `rules.backtest`.
    pub const RULES_BACKTEST: &str = "rules.backtest";
    /// `audit.query`.
    pub const AUDIT_QUERY: &str = "audit.query";
}

/// `hello` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloParams {
    /// Client name and version, e.g. `"jabz-cli/0.1.0"`.
    pub client: String,
}

/// Whether the daemon manages the whole system or one user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Root daemon under systemd.
    System,
    /// `jabzd --user`, the caller's processes only.
    User,
}

/// `hello` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// Daemon version.
    pub server_version: String,
    /// Protocol version (1).
    pub protocol: u32,
    /// Caller UID as seen by the server.
    pub uid: u32,
    /// Root or `jabz-admin` member.
    pub is_admin: bool,
    /// Daemon mode.
    pub mode: Mode,
}

/// Subscription topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    /// Periodic [`EventBody::Snapshot`].
    Snapshot,
    /// Audit entries, rule firings and alerts.
    Events,
}

/// `subscribe` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeParams {
    /// Topics to receive.
    pub topics: Vec<Topic>,
    /// Snapshot interval (default 1000 ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
}

/// Generic `{ok: true}` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResult {
    /// Always true on success.
    pub ok: bool,
}

/// Params naming a single process (`process.detail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetParams {
    /// The process.
    pub target: ProcId,
}

/// `process.detail` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessDetail {
    /// Snapshot row.
    pub info: ProcInfo,
    /// Full argument vector.
    pub cmdline: Vec<String>,
    /// Environment variable count (`None` if unreadable).
    pub environ_count: Option<u32>,
    /// Open file descriptors (`None` if unreadable).
    pub fds: Option<u32>,
    /// cgroup v2 path.
    pub cgroup: Option<String>,
    /// systemd unit.
    pub unit: Option<String>,
    /// Direct children.
    pub children: Vec<ProcId>,
    /// In-memory history.
    pub history: Vec<Sample>,
}

/// `process.history` params.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryParams {
    /// The process.
    pub target: ProcId,
    /// How far back, in seconds.
    pub range_s: u64,
}

/// `action.preview` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewParams {
    /// The process.
    pub target: ProcId,
    /// The action.
    pub action: Action,
    /// Preview as if `force_protected` were set.
    #[serde(default)]
    pub force_protected: bool,
}

/// `action.run` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunParams {
    /// The process.
    pub target: ProcId,
    /// The action.
    pub action: Action,
    /// Admins only: allow acting on a protected process.
    #[serde(default)]
    pub force_protected: bool,
    /// Validate and audit, but do not act.
    #[serde(default)]
    pub dry_run: bool,
}

/// `action.undo` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoParams {
    /// Token from a previous [`ActionResult`].
    pub undo_token: UndoToken,
}

/// Params naming a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleNameParams {
    /// Rule name.
    pub name: String,
}

/// `rules.put` params: TOML with one or more `[[rule]]` tables. Each rule
/// is stored in its own file in the rules directory, replacing a rule of the
/// same name. Invalid TOML is refused with `invalid_params` whose `data` is
/// `{"issues": [RuleIssue, ...]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePutParams {
    /// Rule file content (TOML).
    pub toml: String,
}

/// `rules.put` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePutResult {
    /// Always true on success (compatible with [`OkResult`]).
    pub ok: bool,
    /// The rules that were stored.
    pub rules: Vec<RuleSummary>,
    /// Non-fatal remarks (e.g. a step that can never run).
    #[serde(default)]
    pub warnings: Vec<RuleIssue>,
}

/// A problem found in a rule file, with its position when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleIssue {
    /// 1-based line in the TOML source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// 1-based column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// Name of the rule, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Dotted field path, e.g. `"when.value"` or `"actions[2].nice"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for RuleIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(f, "{l}:{c}: ")?,
            (Some(l), None) => write!(f, "{l}: ")?,
            _ => {}
        }
        if let Some(r) = &self.rule {
            write!(f, "rule {r:?}: ")?;
        }
        if let Some(field) = &self.field {
            write!(f, "{field}: ")?;
        }
        f.write_str(&self.message)
    }
}

/// A per-process metric a rule condition can test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    /// CPU usage, 100 = one full core (`"50%"` or `50`).
    CpuPct,
    /// Resident set size in bytes (`"2GiB"`, `"512MB"`).
    Rss,
    /// RSS as a percentage of total RAM, 0..100.
    RssPct,
    /// Storage read rate, bytes/s (`"10MB/s"`).
    IoReadBps,
    /// Storage write rate, bytes/s.
    IoWriteBps,
    /// Number of threads.
    Threads,
    /// Open file descriptors.
    Fds,
}

impl Metric {
    /// Wire / TOML name, e.g. `"rss_pct"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpuPct => "cpu_pct",
            Self::Rss => "rss",
            Self::RssPct => "rss_pct",
            Self::IoReadBps => "io_read_bps",
            Self::IoWriteBps => "io_write_bps",
            Self::Threads => "threads",
            Self::Fds => "fds",
        }
    }

    /// Every metric.
    pub const ALL: [Metric; 7] = [
        Self::CpuPct,
        Self::Rss,
        Self::RssPct,
        Self::IoReadBps,
        Self::IoWriteBps,
        Self::Threads,
        Self::Fds,
    ];
}

impl fmt::Display for Metric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Comparison operator of a condition. Serialized as the symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompareOp {
    /// `>`
    #[serde(rename = ">")]
    Gt,
    /// `>=`
    #[serde(rename = ">=")]
    Ge,
    /// `<`
    #[serde(rename = "<")]
    Lt,
    /// `<=`
    #[serde(rename = "<=")]
    Le,
    /// `==`
    #[serde(rename = "==")]
    Eq,
    /// `!=`
    #[serde(rename = "!=")]
    Ne,
}

impl CompareOp {
    /// The symbol, e.g. `">="`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }

    /// Applies the comparison.
    pub fn test(self, lhs: f64, rhs: f64) -> bool {
        match self {
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Eq => (lhs - rhs).abs() < f64::EPSILON * lhs.abs().max(1.0),
            Self::Ne => (lhs - rhs).abs() >= f64::EPSILON * lhs.abs().max(1.0),
        }
    }
}

impl fmt::Display for CompareOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One comparison, e.g. `rss > 2GiB`. `value` is in base units: bytes for
/// `rss`, bytes/s for `io_*_bps`, percent (0..100, or per core for
/// `cpu_pct`) for `*_pct`, a count for `threads` / `fds`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleCondition {
    /// What to measure.
    pub metric: Metric,
    /// How to compare.
    pub op: CompareOp,
    /// Threshold in base units.
    pub value: f64,
}

/// How several conditions combine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Combine {
    /// Every condition must hold (also used for a single condition).
    #[default]
    All,
    /// At least one condition must hold.
    Any,
}

/// When a rule triggers: the conditions must hold continuously for `for_ms`;
/// the rule clears once they have stopped holding for `clear_for_ms`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleWhen {
    /// `all` or `any`.
    #[serde(default)]
    pub combine: Combine,
    /// At least one condition.
    pub conditions: Vec<RuleCondition>,
    /// Hold time before the rule fires (TOML `for`).
    pub for_ms: u64,
    /// Hysteresis before the rule clears (TOML `clear_for`, default = `for`).
    pub clear_for_ms: u64,
}

/// Which processes a rule applies to. Unset fields match everything.
/// Protected processes never match, whatever `exclude_protected` says.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Regex searched in `comm`, the display name and the executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Glob on the owner's user name (or UID), e.g. `"*"` or `"alice"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Glob on the systemd unit, e.g. `"app-firefox-*.scope"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Glob on the cgroup v2 path, e.g. `"/user.slice/*"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// Kept for the documented format; protected processes are always
    /// excluded.
    pub exclude_protected: bool,
}

/// One graduated step: at `after_ms` from the moment the rule fired, run
/// `action`, or send a notification when `action` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStep {
    /// Offset from the moment the condition had held for `for`.
    pub after_ms: u64,
    /// The action (`None` = `notify`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    /// Notification text for `notify` (`{rule}`, `{name}`, `{pid}`,
    /// `{user}`, `{reason}` are substituted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A validated rule in normalized form (durations in ms, values in base
/// units). The TOML file is the source of truth; this is its JSON view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSpec {
    /// Unique name.
    pub name: String,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Evaluated at all.
    pub enabled: bool,
    /// Firings are reported and audited as dry runs; nothing is changed.
    pub dry_run: bool,
    /// Which processes.
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    /// Trigger condition.
    pub when: RuleWhen,
    /// Quiet time per process after the rule cleared or ran a terminating
    /// action.
    pub cooldown_ms: u64,
    /// Graduated steps, ordered by `after_ms`.
    pub steps: Vec<RuleStep>,
    /// Revert renice/ionice/affinity/freeze steps when the condition clears.
    pub undo_when_clear: bool,
}

/// State of one process under one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePhase {
    /// The condition holds but not yet for `for`.
    Pending,
    /// The rule fired; steps run at their offsets.
    Firing,
    /// The condition stopped holding; waiting `clear_for` before undoing.
    Clearing,
    /// Cleared (or terminated); ignored until the cooldown ends.
    Cooldown,
}

/// A process a rule is currently tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTarget {
    /// The process.
    pub proc: ProcBrief,
    /// Where it is in the state machine.
    pub phase: RulePhase,
    /// When the phase began, ms since epoch.
    pub since_ms: u64,
    /// Steps already fired in this activation.
    pub steps_fired: u32,
}

/// `rules.get` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleDetail {
    /// The list row.
    pub summary: RuleSummary,
    /// Parsed rule (`None` when the file is invalid; see `summary.error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<RuleSpec>,
    /// TOML source of this rule (the whole file for an invalid file).
    pub toml: String,
    /// Processes currently pending, firing, clearing or cooling down.
    #[serde(default)]
    pub targets: Vec<RuleTarget>,
}

/// `rules.enable` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEnableParams {
    /// Rule name.
    pub name: String,
    /// New state.
    pub enabled: bool,
}

/// A rule reference for backtesting: a stored rule or inline TOML.
/// Wire form: `{"name":"x"}` or `{"inline":"[[rule]]\n..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleRef {
    /// A stored rule by name.
    Name(String),
    /// Inline TOML (every rule in it is backtested, enabled or not).
    Inline(String),
}

/// `rules.backtest` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacktestParams {
    /// Which rule.
    pub rule: RuleRef,
    /// How far back, in seconds.
    pub range_s: u64,
}

/// One firing found by a backtest. Same meaning as [`RuleFiring`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BacktestFiring {
    /// When it would have fired.
    pub ts_ms: u64,
    /// On which process.
    pub proc: ProcBrief,
    /// Which step (`None` for notify).
    pub action: Option<Action>,
    /// Rule name.
    #[serde(default)]
    pub rule: String,
    /// Step index.
    #[serde(default)]
    pub step: u32,
    /// An undo when the condition cleared.
    #[serde(default)]
    pub undo: bool,
    /// Why it fired.
    #[serde(default)]
    pub reason: String,
}

/// `rules.backtest` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BacktestResult {
    /// Firings in time order.
    pub firings: Vec<BacktestFiring>,
    /// Samples fed through the evaluator.
    pub evaluated_samples: u64,
    /// Rules that were replayed.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Start of the replayed window, ms since epoch.
    #[serde(default)]
    pub from_ms: u64,
    /// End of the replayed window.
    #[serde(default)]
    pub to_ms: u64,
    /// Distinct processes seen in the window.
    #[serde(default)]
    pub processes: u64,
    /// What the stored history can and cannot show (sampling period,
    /// top-N selection), to read the result with.
    #[serde(default)]
    pub coverage_note: String,
}

/// Summary row of `rules.list`. A rule file that fails to parse is listed
/// under its file name with `enabled = false` and `error` set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    /// Rule name.
    pub name: String,
    /// Enabled.
    pub enabled: bool,
    /// Dry-run mode.
    pub dry_run: bool,
    /// System rule (admin-only edits) vs user rule.
    pub system: bool,
    /// Free text from the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// One-line description, e.g.
    /// `"rss > 2GiB for 30s → notify, renice 10, +60s freeze"`.
    #[serde(default)]
    pub summary: String,
    /// File the rule lives in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Processes currently pending, firing or clearing.
    #[serde(default)]
    pub active: u32,
    /// Steps fired since the daemon started.
    #[serde(default)]
    pub fired: u64,
    /// Last firing, ms since epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_ms: Option<u64>,
    /// Why the file could not be loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `audit.query` params.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryParams {
    /// Only entries at or after this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    /// Maximum entries (newest first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only this actor (user name or `via` string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

/// A typed, validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `hello` → [`HelloResult`].
    Hello(HelloParams),
    /// `snapshot.get` → [`Snapshot`].
    SnapshotGet,
    /// `subscribe` → [`OkResult`], then events.
    Subscribe(SubscribeParams),
    /// `process.detail` → [`ProcessDetail`].
    ProcessDetail(TargetParams),
    /// `process.history` → `Vec<Sample>`.
    ProcessHistory(HistoryParams),
    /// `action.preview` → [`Impact`].
    ActionPreview(PreviewParams),
    /// `action.run` → [`ActionResult`].
    ActionRun(RunParams),
    /// `action.undo` → [`ActionResult`].
    ActionUndo(UndoParams),
    /// `action.undo_list` → `Vec<UndoToken>`: the caller's unexpired undo
    /// tokens, newest first (every token for admins). Added in M3.
    ActionUndoList,
    /// `rules.list` → `Vec<RuleSummary>`.
    RulesList,
    /// `rules.get` → [`RuleDetail`].
    RulesGet(RuleNameParams),
    /// `rules.put` → [`RulePutResult`] (a superset of [`OkResult`]).
    RulesPut(RulePutParams),
    /// `rules.delete` → [`OkResult`].
    RulesDelete(RuleNameParams),
    /// `rules.enable` → [`OkResult`].
    RulesEnable(RuleEnableParams),
    /// `rules.backtest` → [`BacktestResult`].
    RulesBacktest(BacktestParams),
    /// `audit.query` → `Vec<AuditEntry>`.
    AuditQuery(AuditQueryParams),
}

fn params<T: DeserializeOwned>(v: &Value) -> Result<T, RpcError> {
    let v = if v.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        v.clone()
    };
    serde_json::from_value(v).map_err(|e| RpcError::new(ErrorCode::InvalidParams, e.to_string()))
}

impl Call {
    /// Validates the version, method and params of a request.
    pub fn from_request(req: &Request) -> Result<Self, RpcError> {
        if req.v != PROTOCOL_VERSION {
            return Err(RpcError::new(
                ErrorCode::UnsupportedVersion,
                format!(
                    "protocol version {} is not supported (server speaks 1)",
                    req.v
                ),
            ));
        }
        let p = &req.params;
        Ok(match req.method.as_str() {
            method::HELLO => Self::Hello(params(p)?),
            method::SNAPSHOT_GET => Self::SnapshotGet,
            method::SUBSCRIBE => Self::Subscribe(params(p)?),
            method::PROCESS_DETAIL => Self::ProcessDetail(params(p)?),
            method::PROCESS_HISTORY => Self::ProcessHistory(params(p)?),
            method::ACTION_PREVIEW => Self::ActionPreview(params(p)?),
            method::ACTION_RUN => Self::ActionRun(params(p)?),
            method::ACTION_UNDO => Self::ActionUndo(params(p)?),
            method::ACTION_UNDO_LIST => Self::ActionUndoList,
            method::RULES_LIST => Self::RulesList,
            method::RULES_GET => Self::RulesGet(params(p)?),
            method::RULES_PUT => Self::RulesPut(params(p)?),
            method::RULES_DELETE => Self::RulesDelete(params(p)?),
            method::RULES_ENABLE => Self::RulesEnable(params(p)?),
            method::RULES_BACKTEST => Self::RulesBacktest(params(p)?),
            method::AUDIT_QUERY => Self::AuditQuery(params(p)?),
            other => {
                return Err(RpcError::new(
                    ErrorCode::UnknownMethod,
                    format!("unknown method {other:?}"),
                ))
            }
        })
    }

    /// The wire method name.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Hello(_) => method::HELLO,
            Self::SnapshotGet => method::SNAPSHOT_GET,
            Self::Subscribe(_) => method::SUBSCRIBE,
            Self::ProcessDetail(_) => method::PROCESS_DETAIL,
            Self::ProcessHistory(_) => method::PROCESS_HISTORY,
            Self::ActionPreview(_) => method::ACTION_PREVIEW,
            Self::ActionRun(_) => method::ACTION_RUN,
            Self::ActionUndo(_) => method::ACTION_UNDO,
            Self::ActionUndoList => method::ACTION_UNDO_LIST,
            Self::RulesList => method::RULES_LIST,
            Self::RulesGet(_) => method::RULES_GET,
            Self::RulesPut(_) => method::RULES_PUT,
            Self::RulesDelete(_) => method::RULES_DELETE,
            Self::RulesEnable(_) => method::RULES_ENABLE,
            Self::RulesBacktest(_) => method::RULES_BACKTEST,
            Self::AuditQuery(_) => method::AUDIT_QUERY,
        }
    }

    /// Builds the wire request.
    pub fn into_request(self, id: u64) -> Result<Request, serde_json::Error> {
        let method = self.method().to_owned();
        let params = match self {
            Self::Hello(p) => serde_json::to_value(p)?,
            Self::SnapshotGet | Self::RulesList | Self::ActionUndoList => Value::Null,
            Self::Subscribe(p) => serde_json::to_value(p)?,
            Self::ProcessDetail(p) => serde_json::to_value(p)?,
            Self::ProcessHistory(p) => serde_json::to_value(p)?,
            Self::ActionPreview(p) => serde_json::to_value(p)?,
            Self::ActionRun(p) => serde_json::to_value(p)?,
            Self::ActionUndo(p) => serde_json::to_value(p)?,
            Self::RulesGet(p) | Self::RulesDelete(p) => serde_json::to_value(p)?,
            Self::RulesPut(p) => serde_json::to_value(p)?,
            Self::RulesEnable(p) => serde_json::to_value(p)?,
            Self::RulesBacktest(p) => serde_json::to_value(p)?,
            Self::AuditQuery(p) => serde_json::to_value(p)?,
        };
        Ok(Request {
            v: PROTOCOL_VERSION,
            id,
            method,
            params,
        })
    }
}

#[cfg(test)]
mod tests;
