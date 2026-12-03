//! Blocking client for the jabzd socket, used by the `jabz` CLI and the GUI.
//!
//! ```no_run
//! use jabz_client::Client;
//! let mut c = Client::connect("jabz-cli/0.1.0")?;
//! let snap = c.snapshot()?;
//! println!("{} processes", snap.procs.len());
//! # Ok::<(), jabz_client::ClientError>(())
//! ```
//!
//! * [`Client`] is one connection for request/response calls. It is `Send`
//!   (move it to a worker thread) and holds no global state; a GUI that
//!   wants concurrent calls opens several clients.
//! * [`Subscription`] is a separate connection that receives pushed
//!   [`Event`]s (`snapshot`, `audit`, ...). Iterate over it, or call
//!   [`Subscription::into_channel`] to receive on a background thread.
//!
//! The socket is found in this order: `$JABZ_SOCKET`, the system socket
//! `/run/jabz/jabzd.sock`, then `$XDG_RUNTIME_DIR/jabz/jabzd.sock` (`jabzd --user`).

use jabz_core::protocol::{
    Action, ActionResult, AuditEntry, AuditQueryParams, BacktestParams, BacktestResult, Call,
    Event, HelloParams, HelloResult, HistoryParams, Impact, OkResult, PreviewParams, ProcessDetail,
    Request, Response, RpcError, RuleDetail, RuleEnableParams, RuleNameParams, RulePutParams,
    RulePutResult, RuleSummary, RunParams, Sample, ServerMessage, Snapshot, SubscribeParams,
    TargetParams, Topic, UndoParams, UndoToken,
};
use jabz_core::ProcId;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

/// Socket path used when jabzd runs as root under systemd.
pub const SYSTEM_SOCKET: &str = "/run/jabz/jabzd.sock";

/// Largest response line accepted (a snapshot of many thousand processes
/// is a few MiB).
pub const MAX_RESPONSE: usize = 256 * 1024 * 1024;

/// Candidate socket paths in lookup order: `JABZ_SOCKET`, the system path,
/// then `$XDG_RUNTIME_DIR/jabz/jabzd.sock`.
pub fn socket_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = std::env::var_os("JABZ_SOCKET") {
        out.push(PathBuf::from(p));
    }
    out.push(PathBuf::from(SYSTEM_SOCKET));
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        out.push(PathBuf::from(dir).join("jabz").join("jabzd.sock"));
    }
    out
}

/// Client errors.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No candidate socket accepted the connection.
    #[error("cannot connect to jabzd (tried {}): {source}", fmt_paths(.tried))]
    Connect {
        /// Paths tried.
        tried: Vec<PathBuf>,
        /// Last error.
        source: io::Error,
    },
    /// Socket I/O failed or the daemon closed the connection.
    #[error("connection to jabzd failed: {0}")]
    Io(#[from] io::Error),
    /// The daemon sent something that is not valid protocol.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The daemon answered with an error.
    #[error("{0}")]
    Rpc(RpcError),
}

impl ClientError {
    /// The daemon's error, if this is one.
    pub fn rpc(&self) -> Option<&RpcError> {
        match self {
            Self::Rpc(e) => Some(e),
            _ => None,
        }
    }
}

fn fmt_paths(p: &[PathBuf]) -> String {
    p.iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Result alias.
pub type Result<T> = std::result::Result<T, ClientError>;

fn open(path: Option<&Path>) -> Result<(UnixStream, PathBuf)> {
    let candidates = match path {
        Some(p) => vec![p.to_path_buf()],
        None => socket_candidates(),
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no socket path");
    for p in &candidates {
        match UnixStream::connect(p) {
            Ok(s) => return Ok((s, p.clone())),
            Err(e) => last = e,
        }
    }
    Err(ClientError::Connect {
        tried: candidates,
        source: last,
    })
}

fn read_message(reader: &mut BufReader<UnixStream>, buf: &mut Vec<u8>) -> Result<ServerMessage> {
    buf.clear();
    let n = reader
        .by_ref()
        .take(MAX_RESPONSE as u64)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Err(ClientError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "jabzd closed the connection",
        )));
    }
    if buf.last() != Some(&b'\n') && n >= MAX_RESPONSE {
        return Err(ClientError::Protocol("response too large".into()));
    }
    serde_json::from_slice(buf).map_err(|e| ClientError::Protocol(format!("bad message: {e}")))
}

/// One request/response connection. See the crate docs.
#[derive(Debug)]
pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    path: PathBuf,
    next_id: u64,
    hello: Option<HelloResult>,
    buf: Vec<u8>,
}

impl Client {
    /// Connects to the first reachable socket and says `hello` as
    /// `client_name` (e.g. `"jabz-cli/0.1.0"`, which the audit log shows
    /// as `via: "cli"`).
    pub fn connect(client_name: &str) -> Result<Self> {
        Self::connect_at(None, client_name)
    }

    /// Like [`Client::connect`] with an explicit socket (`None` = search).
    pub fn connect_at(path: Option<&Path>, client_name: &str) -> Result<Self> {
        let mut c = Self::connect_raw(path)?;
        let h = c.hello_as(client_name)?;
        c.hello = Some(h);
        Ok(c)
    }

    /// Connects without sending `hello`.
    pub fn connect_raw(path: Option<&Path>) -> Result<Self> {
        let (stream, path) = open(path)?;
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            path,
            next_id: 1,
            hello: None,
            buf: Vec::new(),
        })
    }

    /// The socket this client is connected to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The `hello` result from connecting, if any.
    pub fn server(&self) -> Option<&HelloResult> {
        self.hello.as_ref()
    }

    /// Sets a read timeout for responses (`None` = wait forever).
    pub fn set_timeout(&self, t: Option<Duration>) -> Result<()> {
        self.reader.get_ref().set_read_timeout(t)?;
        Ok(())
    }

    /// Sends `method` with raw `params` and returns the raw `result`.
    pub fn call_raw(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = Request {
            v: jabz_core::protocol::PROTOCOL_VERSION,
            id,
            method: method.to_owned(),
            params,
        };
        let mut line =
            serde_json::to_vec(&req).map_err(|e| ClientError::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.writer.write_all(&line)?;
        self.writer.flush()?;
        loop {
            match read_message(&mut self.reader, &mut self.buf)? {
                ServerMessage::Response(r) if r.id == id => return Self::finish(r),
                // An error the server could not attribute to a request
                // (busy, forbidden at connect) is ours.
                ServerMessage::Response(r) if r.id == 0 && r.error.is_some() => {
                    return Self::finish(r)
                }
                // Stale replies or pushes on a request connection: skip.
                _ => continue,
            }
        }
    }

    fn finish(r: Response) -> Result<Value> {
        if let Some(e) = r.error {
            return Err(ClientError::Rpc(e));
        }
        Ok(r.result.unwrap_or(Value::Null))
    }

    /// Sends a typed call and decodes the result as `T`.
    pub fn call<T: DeserializeOwned>(&mut self, call: Call) -> Result<T> {
        let req = call
            .into_request(0)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self.call_raw(&req.method, req.params)?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(format!("bad result: {e}")))
    }

    /// `hello`.
    pub fn hello_as(&mut self, client_name: &str) -> Result<HelloResult> {
        self.call(Call::Hello(HelloParams {
            client: client_name.to_owned(),
        }))
    }

    /// `snapshot.get`.
    pub fn snapshot(&mut self) -> Result<Snapshot> {
        self.call(Call::SnapshotGet)
    }

    /// `process.detail`.
    pub fn detail(&mut self, target: ProcId) -> Result<ProcessDetail> {
        self.call(Call::ProcessDetail(TargetParams { target }))
    }

    /// `process.history` over the last `range_s` seconds.
    pub fn history(&mut self, target: ProcId, range_s: u64) -> Result<Vec<Sample>> {
        self.call(Call::ProcessHistory(HistoryParams { target, range_s }))
    }

    /// `action.preview`.
    pub fn preview(
        &mut self,
        target: ProcId,
        action: Action,
        force_protected: bool,
    ) -> Result<Impact> {
        self.call(Call::ActionPreview(PreviewParams {
            target,
            action,
            force_protected,
        }))
    }

    /// `action.run`.
    pub fn run(&mut self, params: RunParams) -> Result<ActionResult> {
        self.call(Call::ActionRun(params))
    }

    /// `action.run` without dry-run or protection override.
    pub fn act(&mut self, target: ProcId, action: Action) -> Result<ActionResult> {
        self.run(RunParams {
            target,
            action,
            force_protected: false,
            dry_run: false,
        })
    }

    /// `action.undo`.
    pub fn undo(&mut self, token: UndoToken) -> Result<ActionResult> {
        self.call(Call::ActionUndo(UndoParams { undo_token: token }))
    }

    /// `action.undo_list`: the caller's live undo tokens, newest first.
    pub fn undo_list(&mut self) -> Result<Vec<UndoToken>> {
        self.call(Call::ActionUndoList)
    }

    /// `audit.query`.
    pub fn audit(&mut self, q: AuditQueryParams) -> Result<Vec<AuditEntry>> {
        self.call(Call::AuditQuery(q))
    }

    /// `rules.list`.
    pub fn rules_list(&mut self) -> Result<Vec<RuleSummary>> {
        self.call(Call::RulesList)
    }

    /// `rules.get` as raw JSON (see [`Client::rules_show`] for the typed form).
    pub fn rules_get(&mut self, name: &str) -> Result<Value> {
        self.call(Call::RulesGet(RuleNameParams { name: name.into() }))
    }

    /// `rules.get` → [`RuleDetail`].
    pub fn rules_show(&mut self, name: &str) -> Result<RuleDetail> {
        self.call(Call::RulesGet(RuleNameParams { name: name.into() }))
    }

    /// `rules.put`, keeping only `ok` (see [`Client::rules_add`]).
    pub fn rules_put(&mut self, toml: &str) -> Result<OkResult> {
        self.call(Call::RulesPut(RulePutParams { toml: toml.into() }))
    }

    /// `rules.put` → [`RulePutResult`] (stored rules and warnings).
    pub fn rules_add(&mut self, toml: &str) -> Result<RulePutResult> {
        self.call(Call::RulesPut(RulePutParams { toml: toml.into() }))
    }

    /// `rules.delete`.
    pub fn rules_delete(&mut self, name: &str) -> Result<OkResult> {
        self.call(Call::RulesDelete(RuleNameParams { name: name.into() }))
    }

    /// `rules.enable`.
    pub fn rules_enable(&mut self, name: &str, enabled: bool) -> Result<OkResult> {
        self.call(Call::RulesEnable(RuleEnableParams {
            name: name.into(),
            enabled,
        }))
    }

    /// `rules.backtest`.
    pub fn rules_backtest(&mut self, params: BacktestParams) -> Result<BacktestResult> {
        self.call(Call::RulesBacktest(params))
    }

    /// Writes raw bytes to the socket (robustness tests).
    pub fn send_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes)?;
        Ok(self.writer.flush()?)
    }

    /// Reads one raw server message (robustness tests).
    pub fn read_message(&mut self) -> Result<ServerMessage> {
        read_message(&mut self.reader, &mut self.buf)
    }
}

/// A subscribed connection yielding [`Event`]s.
#[derive(Debug)]
pub struct Subscription {
    client: Client,
}

impl Subscription {
    /// Opens a new connection (`None` = search), says hello as
    /// `client_name` and subscribes to `topics`. `interval_ms` is the
    /// snapshot interval (the server clamps it to its sweep interval).
    pub fn open(
        path: Option<&Path>,
        client_name: &str,
        topics: &[Topic],
        interval_ms: Option<u64>,
    ) -> Result<Self> {
        let mut client = Client::connect_at(path, client_name)?;
        let _: OkResult = client.call(Call::Subscribe(SubscribeParams {
            topics: topics.to_vec(),
            interval_ms,
        }))?;
        Ok(Self { client })
    }

    /// Sets a read timeout: [`Subscription::next_event`] then fails with a
    /// timeout I/O error instead of blocking forever.
    pub fn set_timeout(&self, t: Option<Duration>) -> Result<()> {
        self.client.set_timeout(t)
    }

    /// Blocks for the next event.
    pub fn next_event(&mut self) -> Result<Event> {
        loop {
            match self.client.read_message()? {
                ServerMessage::Event(e) => return Ok(e),
                ServerMessage::Response(r) => {
                    if let Some(e) = r.error {
                        return Err(ClientError::Rpc(e));
                    }
                }
            }
        }
    }

    /// Moves the subscription to a background thread and returns a channel
    /// of events. The thread ends when the connection fails (after sending
    /// the error) or the receiver is dropped.
    pub fn into_channel(mut self) -> mpsc::Receiver<Result<Event>> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || loop {
            let ev = self.next_event();
            let failed = ev.is_err();
            if tx.send(ev).is_err() || failed {
                break;
            }
        });
        rx
    }
}

impl Iterator for Subscription {
    type Item = Result<Event>;

    /// `None` once the connection is closed.
    fn next(&mut self) -> Option<Self::Item> {
        match self.next_event() {
            Err(ClientError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => None,
            other => Some(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}

    #[test]
    fn client_types_are_send() {
        assert_send::<Client>();
        assert_send::<Subscription>();
        assert_send::<ClientError>();
    }

    #[test]
    fn env_socket_comes_first() {
        let c = socket_candidates();
        assert!(c.contains(&PathBuf::from(SYSTEM_SOCKET)));
        if std::env::var_os("JABZ_SOCKET").is_none() {
            assert_eq!(c[0], PathBuf::from(SYSTEM_SOCKET));
        }
    }

    #[test]
    fn connect_error_lists_paths() {
        let p = std::env::temp_dir().join("jabz-client-test-no-such.sock");
        let e = Client::connect_at(Some(&p), "t").unwrap_err();
        assert!(matches!(e, ClientError::Connect { .. }));
        assert!(e.to_string().contains("jabz-client-test-no-such.sock"));
    }

    #[test]
    fn talks_to_a_fake_server() {
        let (a, b) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut r = BufReader::new(b.try_clone().unwrap());
            let mut w = b;
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let req: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(req.method, "snapshot.get");
            // A push and a stale reply first: the client must skip them.
            writeln!(
                w,
                r#"{{"v":1,"event":"alert","data":{{"ts_ms":1,"level":"info","message":"x"}}}}"#
            )
            .unwrap();
            writeln!(w, r#"{{"v":1,"id":999,"result":null}}"#).unwrap();
            let snap = Snapshot::default();
            let resp = Response::ok(req.id, &snap).unwrap();
            writeln!(w, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            let req: Request = serde_json::from_str(&line).unwrap();
            let resp = Response::err(
                req.id,
                RpcError::new(jabz_core::protocol::ErrorCode::Gone, "gone"),
            );
            writeln!(w, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
        });
        let writer = a.try_clone().unwrap();
        let mut c = Client {
            reader: BufReader::new(a),
            writer,
            path: PathBuf::from("pair"),
            next_id: 1,
            hello: None,
            buf: Vec::new(),
        };
        assert_eq!(c.snapshot().unwrap(), Snapshot::default());
        let e = c.detail(ProcId::new(5, 5)).unwrap_err();
        assert_eq!(e.rpc().unwrap().code, jabz_core::protocol::ErrorCode::Gone);
        server.join().unwrap();
    }
}
