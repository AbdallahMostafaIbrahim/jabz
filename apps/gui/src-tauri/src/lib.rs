//! Jabz desktop app: Tauri commands over `jabz-client`, plus a background
//! subscription that turns daemon pushes into Tauri events.
//!
//! * Request/response calls go through a small pool of [`Client`]
//!   connections, so a slow call (a backtest, a TERM with escalation) never
//!   blocks the others.
//! * One thread holds a [`Subscription`] and emits `jabz://snapshot`,
//!   `jabz://audit`, `jabz://rule_firing` and `jabz://alert`. When jabzd is down it
//!   reconnects with backoff and emits `jabz://status` so the UI can explain.
//! * Every connection says hello as `jabz-gui/<version>`, so the audit log
//!   records `via = "gui"`.
//! * While the window is hidden (minimized, or the page reports itself
//!   hidden through `set_visible`), snapshots are not forwarded to the
//!   webview: only the latest one is kept and sent when the window shows
//!   again, so a hidden GUI does no rendering work. Events (audit, rule
//!   firings, alerts) are always forwarded.

use jabz_client::{Client, ClientError, Subscription};
use jabz_core::protocol::{
    Action, AuditQueryParams, BacktestParams, EventBody, HelloResult, HistoryParams,
    PreviewParams, RuleEnableParams, RuleNameParams, RulePutParams, RuleRef, RunParams, Topic,
    UndoParams, UndoToken,
};
use jabz_core::ProcId;
use serde::Serialize;
use serde_json::Value;
use jabz_core::protocol::Snapshot;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};

const CLIENT_NAME: &str = concat!("jabz-gui/", env!("CARGO_PKG_VERSION"));
const POOL_MAX: usize = 4;
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Snapshots arrive every second; silence this long means the daemon hung.
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Error returned to the frontend: the daemon's `{code, message, data}`, or
/// `disconnected` / `protocol` for transport problems.
#[derive(Debug, Serialize)]
struct GuiError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl From<ClientError> for GuiError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Rpc(r) => Self {
                code: r.code.as_str().to_owned(),
                message: r.message,
                data: r.data,
            },
            ClientError::Connect { .. } | ClientError::Io(_) => Self {
                code: "disconnected".into(),
                message: e.to_string(),
                data: None,
            },
            ClientError::Protocol(m) => Self {
                code: "protocol".into(),
                message: m,
                data: None,
            },
        }
    }
}

impl From<serde_json::Error> for GuiError {
    fn from(e: serde_json::Error) -> Self {
        Self {
            code: "invalid_params".into(),
            message: e.to_string(),
            data: None,
        }
    }
}

type CmdResult = Result<Value, GuiError>;

/// Connection state shown in the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Status {
    Connecting,
    Connected {
        hello: HelloResult,
        socket: String,
    },
    Disconnected {
        error: String,
        retry_in_ms: u64,
    },
}

struct Shared {
    pool: Mutex<Vec<Client>>,
    status: Mutex<Status>,
    /// The page's `document.visibilityState`, reported by `set_visible`.
    page_visible: AtomicBool,
    /// The newest snapshot held back while hidden.
    held: Mutex<Option<Snapshot>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Shared {
    fn take_client(&self) -> Result<Client, ClientError> {
        if let Some(c) = lock(&self.pool).pop() {
            return Ok(c);
        }
        let c = Client::connect(CLIENT_NAME)?;
        c.set_timeout(Some(CALL_TIMEOUT))?;
        Ok(c)
    }

    fn give_back(&self, c: Client) {
        let mut pool = lock(&self.pool);
        if pool.len() < POOL_MAX {
            pool.push(c);
        }
    }

    /// One call on a pooled connection. A connection that failed at the
    /// transport level is dropped instead of returned to the pool.
    fn call(&self, method: &str, params: Value) -> CmdResult {
        let mut c = self.take_client()?;
        match c.call_raw(method, params) {
            Ok(v) => {
                self.give_back(c);
                Ok(v)
            }
            Err(e @ ClientError::Rpc(_)) => {
                self.give_back(c);
                Err(e.into())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Whether snapshots should reach the webview now.
    fn showing(&self, app: &AppHandle) -> bool {
        if !self.page_visible.load(Ordering::Relaxed) {
            return false;
        }
        let minimized = app
            .webview_windows()
            .values()
            .all(|w| w.is_minimized().unwrap_or(false) || !w.is_visible().unwrap_or(true));
        !minimized
    }

    /// Forwards a snapshot, or holds it back while the window is hidden.
    fn snapshot(&self, app: &AppHandle, s: Snapshot) {
        if self.showing(app) {
            lock(&self.held).take();
            let _ = app.emit("jabz://snapshot", s);
        } else {
            *lock(&self.held) = Some(s);
        }
    }

    fn set_status(&self, app: &AppHandle, s: Status) {
        *lock(&self.status) = s.clone();
        let _ = app.emit("jabz://status", s);
    }
}

type St<'a> = State<'a, Arc<Shared>>;

fn to_value<T: Serialize>(t: &T) -> Result<Value, GuiError> {
    Ok(serde_json::to_value(t)?)
}

// ---------------------------------------------------------------------------
// Commands (async = off the main thread; every call blocks on the socket)
// ---------------------------------------------------------------------------

#[tauri::command(async)]
fn connection_status(st: St<'_>) -> Status {
    lock(&st.status).clone()
}

/// `JABZ_GUI_THEME=light|dark` forces a theme (screenshots, odd desktops).
#[tauri::command]
fn theme_override() -> Option<String> {
    std::env::var("JABZ_GUI_THEME")
        .ok()
        .filter(|t| t == "light" || t == "dark")
}

/// The page reports `document.visibilityState`. Becoming visible flushes
/// the snapshot held back while hidden.
#[tauri::command(async)]
fn set_visible(app: AppHandle, st: St<'_>, visible: bool) {
    st.page_visible.store(visible, Ordering::Relaxed);
    if visible {
        if let Some(s) = lock(&st.held).take() {
            let _ = app.emit("jabz://snapshot", s);
        }
    }
}

#[tauri::command(async)]
fn snapshot_get(st: St<'_>) -> CmdResult {
    st.call("snapshot.get", Value::Null)
}

#[tauri::command(async)]
fn process_detail(st: St<'_>, target: ProcId) -> CmdResult {
    st.call(
        "process.detail",
        to_value(&jabz_core::protocol::TargetParams { target })?,
    )
}

#[tauri::command(async)]
fn process_history(st: St<'_>, target: ProcId, range_s: u64) -> CmdResult {
    st.call(
        "process.history",
        to_value(&HistoryParams { target, range_s })?,
    )
}

#[tauri::command(async)]
fn action_preview(
    st: St<'_>,
    target: ProcId,
    action: Action,
    force_protected: Option<bool>,
) -> CmdResult {
    st.call(
        "action.preview",
        to_value(&PreviewParams {
            target,
            action,
            force_protected: force_protected.unwrap_or(false),
        })?,
    )
}

#[tauri::command(async)]
fn action_run(
    st: St<'_>,
    target: ProcId,
    action: Action,
    force_protected: Option<bool>,
    dry_run: Option<bool>,
) -> CmdResult {
    st.call(
        "action.run",
        to_value(&RunParams {
            target,
            action,
            force_protected: force_protected.unwrap_or(false),
            dry_run: dry_run.unwrap_or(false),
        })?,
    )
}

#[tauri::command(async)]
fn action_undo(st: St<'_>, undo_token: UndoToken) -> CmdResult {
    st.call("action.undo", to_value(&UndoParams { undo_token })?)
}

#[tauri::command(async)]
fn action_undo_list(st: St<'_>) -> CmdResult {
    st.call("action.undo_list", Value::Null)
}

#[tauri::command(async)]
fn rules_list(st: St<'_>) -> CmdResult {
    st.call("rules.list", Value::Null)
}

#[tauri::command(async)]
fn rules_get(st: St<'_>, name: String) -> CmdResult {
    st.call("rules.get", to_value(&RuleNameParams { name })?)
}

#[tauri::command(async)]
fn rules_put(st: St<'_>, toml: String) -> CmdResult {
    st.call("rules.put", to_value(&RulePutParams { toml })?)
}

#[tauri::command(async)]
fn rules_delete(st: St<'_>, name: String) -> CmdResult {
    st.call("rules.delete", to_value(&RuleNameParams { name })?)
}

#[tauri::command(async)]
fn rules_enable(st: St<'_>, name: String, enabled: bool) -> CmdResult {
    st.call(
        "rules.enable",
        to_value(&RuleEnableParams { name, enabled })?,
    )
}

#[tauri::command(async)]
fn rules_backtest(st: St<'_>, rule: RuleRef, range_s: u64) -> CmdResult {
    st.call("rules.backtest", to_value(&BacktestParams { rule, range_s })?)
}

#[tauri::command(async)]
fn audit_query(st: St<'_>, params: AuditQueryParams) -> CmdResult {
    st.call("audit.query", to_value(&params)?)
}

// ---------------------------------------------------------------------------
// Subscription thread
// ---------------------------------------------------------------------------

fn subscribe_loop(app: AppHandle, shared: Arc<Shared>) {
    let mut backoff = Duration::from_millis(500);
    loop {
        match connect_and_pump(&app, &shared) {
            Ok(()) => backoff = Duration::from_millis(500),
            Err(e) => {
                // Stale pooled connections would fail on first use; drop them.
                lock(&shared.pool).clear();
                shared.set_status(
                    &app,
                    Status::Disconnected {
                        error: e.to_string(),
                        retry_in_ms: backoff.as_millis() as u64,
                    },
                );
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

/// Connects, then forwards events until the connection fails. Returns
/// `Ok(())` only if the stream ended cleanly (daemon shut down).
fn connect_and_pump(app: &AppHandle, shared: &Shared) -> Result<(), ClientError> {
    // A request connection first: it tells us the server's identity, and it
    // seeds the pool.
    let probe = Client::connect(CLIENT_NAME)?;
    probe.set_timeout(Some(CALL_TIMEOUT))?;
    let hello = probe
        .server()
        .cloned()
        .ok_or_else(|| ClientError::Protocol("no hello result".into()))?;
    let socket = probe.path().display().to_string();
    lock(&shared.pool).clear();
    shared.give_back(probe);

    let mut sub = Subscription::open(
        None,
        CLIENT_NAME,
        &[Topic::Snapshot, Topic::Events],
        Some(1000),
    )?;
    sub.set_timeout(Some(SUBSCRIPTION_TIMEOUT))?;
    shared.set_status(app, Status::Connected { hello, socket });

    loop {
        let ev = sub.next_event()?;
        let _ = match ev.body {
            EventBody::Snapshot(s) => {
                shared.snapshot(app, s);
                Ok(())
            }
            EventBody::Audit(a) => app.emit("jabz://audit", a),
            EventBody::RuleFiring(f) => app.emit("jabz://rule_firing", f),
            EventBody::Alert(a) => app.emit("jabz://alert", a),
        };
    }
}

/// Entry point used by `main.rs`.
pub fn run() {
    let shared = Arc::new(Shared {
        pool: Mutex::new(Vec::new()),
        status: Mutex::new(Status::Connecting),
        page_visible: AtomicBool::new(true),
        held: Mutex::new(None),
    });
    let result = tauri::Builder::default()
        .manage(shared)
        .setup(|app| {
            let handle = app.handle().clone();
            let shared = app.state::<Arc<Shared>>().inner().clone();
            std::thread::Builder::new()
                .name("jabz-subscribe".into())
                .spawn(move || subscribe_loop(handle, shared))?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            connection_status,
            theme_override,
            set_visible,
            snapshot_get,
            process_detail,
            process_history,
            action_preview,
            action_run,
            action_undo,
            action_undo_list,
            rules_list,
            rules_get,
            rules_put,
            rules_delete,
            rules_enable,
            rules_backtest,
            audit_query,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("jabz-gui: {e}");
        std::process::exit(1);
    }
}
