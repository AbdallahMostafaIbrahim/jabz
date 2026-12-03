//! Socket server: accept loop, per-client threads, framing and dispatch.
//!
//! **Framing.** One JSON object per line. Lines longer than
//! `Config::max_line` are answered with a `bad_request` error and the
//! connection is closed (the rest of the line cannot be skipped reliably).
//! A line that is not valid JSON or not a valid request gets an error
//! response (with `id` 0 when no ID can be recovered) and the connection
//! stays open.
//!
//! **Threads.** One thread per client, capped at `Config::max_clients`; a
//! client beyond the cap gets a `busy` error and is disconnected. In system
//! mode one non-root UID may hold at most `Config::max_clients_per_uid` of
//! those slots, so idle connections from one user cannot lock everyone else
//! (including root) out. A
//! subscribed connection also gets a pusher thread that drains its
//! [`Outbox`] onto the socket; responses and pushes share the writer through
//! a mutex, so lines never interleave.
//!
//! **Robustness.** A handler panic is caught and turned into an `internal`
//! error; a client thread never takes the daemon down. Writes have a timeout
//! so a client that stops reading is eventually dropped.

use crate::auth::{self, Peer};
use crate::daemon::{via_from_client, CallerInfo, Daemon, Subscriber};
use crate::outbox::{Next, Outbox};
use jabz_core::actions::Caller;
use jabz_core::protocol::{
    Call, ErrorCode, HelloResult, Mode, OkResult, Request, Response, RpcError, Topic, Via,
    PROTOCOL_VERSION,
};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A client that does not read for this long is disconnected.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of [`read_line_limited`].
#[derive(Debug, PartialEq, Eq)]
pub enum ReadLine {
    /// A line (without the newline) is in the buffer.
    Line,
    /// The line exceeded the limit; its first part was discarded.
    TooLong,
    /// End of stream.
    Eof,
}

/// Reads one `\n`-terminated line into `buf`, never buffering more than
/// `max` bytes. A final line without newline counts as a line.
pub fn read_line_limited<R: BufRead>(
    r: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> io::Result<ReadLine> {
    buf.clear();
    loop {
        let avail = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(if buf.is_empty() {
                ReadLine::Eof
            } else {
                ReadLine::Line
            });
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max {
                r.consume(pos + 1);
                return Ok(ReadLine::TooLong);
            }
            buf.extend_from_slice(&avail[..pos]);
            r.consume(pos + 1);
            return Ok(ReadLine::Line);
        }
        let n = avail.len();
        if buf.len() + n > max {
            r.consume(n);
            return Ok(ReadLine::TooLong);
        }
        buf.extend_from_slice(avail);
        r.consume(n);
    }
}

type Writer = Arc<Mutex<UnixStream>>;

fn write_line(w: &Writer, line: &str) -> io::Result<()> {
    let mut s = w.lock().unwrap_or_else(|e| e.into_inner());
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    s.write_all(&buf)?;
    s.flush()
}

fn send<T: Serialize>(w: &Writer, msg: &T) -> io::Result<()> {
    let line = serde_json::to_string(msg).map_err(io::Error::other)?;
    write_line(w, &line)
}

fn send_error(w: &Writer, id: u64, err: RpcError) -> io::Result<()> {
    send(w, &Response::err(id, err))
}

/// Accepts connections until shutdown.
pub fn serve(daemon: &Arc<Daemon>, listener: &UnixListener) {
    let mut next_id: u64 = 0;
    for stream in listener.incoming() {
        if daemon.is_shutting_down() {
            break;
        }
        match stream {
            Ok(stream) => {
                next_id += 1;
                accept(daemon, stream, next_id);
            }
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                // EMFILE and friends: back off instead of spinning.
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Decrements the client counts when a client thread ends (even by panic).
struct ClientSlot {
    daemon: Arc<Daemon>,
    uid: Option<u32>,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.daemon.clients.fetch_sub(1, Ordering::SeqCst);
        if let Some(uid) = self.uid {
            let mut by = self
                .daemon
                .clients_by_uid
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(n) = by.get_mut(&uid) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    by.remove(&uid);
                }
            }
        }
    }
}

/// Takes a per-UID slot for `uid` unless it already holds `limit`.
pub fn take_uid_slot(
    by_uid: &mut std::collections::HashMap<u32, usize>,
    uid: u32,
    limit: usize,
) -> bool {
    let n = by_uid.entry(uid).or_insert(0);
    if *n >= limit {
        return false;
    }
    *n += 1;
    true
}

fn refuse_busy(stream: UnixStream, message: String) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let w: Writer = Arc::new(Mutex::new(stream));
    let _ = send_error(&w, 0, RpcError::new(ErrorCode::Busy, message));
}

fn accept(daemon: &Arc<Daemon>, stream: UnixStream, conn_id: u64) {
    let active = daemon.clients.fetch_add(1, Ordering::SeqCst);
    let mut slot = ClientSlot {
        daemon: daemon.clone(),
        uid: None,
    };
    if active >= daemon.cfg.max_clients {
        tracing::warn!(active, "too many clients; refusing connection");
        let msg = format!(
            "server is at its limit of {} clients",
            daemon.cfg.max_clients
        );
        refuse_busy(stream, msg);
        return;
    }
    if daemon.cfg.mode == Mode::System {
        if let Ok(peer) = auth::peer_cred(&stream) {
            if peer.uid != 0 {
                let mut by = daemon
                    .clients_by_uid
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !take_uid_slot(&mut by, peer.uid, daemon.cfg.max_clients_per_uid) {
                    drop(by);
                    tracing::warn!(uid = peer.uid, "per-user client limit reached");
                    let msg = format!(
                        "uid {} is at its limit of {} connections",
                        peer.uid, daemon.cfg.max_clients_per_uid
                    );
                    refuse_busy(stream, msg);
                    return;
                }
                slot.uid = Some(peer.uid);
            }
        }
    }
    let d = daemon.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("client-{conn_id}"))
        .spawn(move || {
            let _slot = slot;
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| handle_client(&d, stream)));
            if result.is_err() {
                tracing::error!(conn_id, "client thread panicked; connection dropped");
            }
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "cannot spawn client thread");
    }
}

/// Per-connection state.
struct Conn {
    who: CallerInfo,
    writer: Writer,
    outbox: Option<Arc<Outbox>>,
}

fn caller_info(daemon: &Daemon, peer: &Peer) -> CallerInfo {
    let is_admin = match daemon.cfg.mode {
        Mode::System => auth::is_admin(&daemon.fs, peer, daemon.admin_gid),
        Mode::User => false,
    };
    let session = daemon
        .fs
        .stat(peer.pid)
        .ok()
        .map(|st| st.session)
        .filter(|&s| s > 0);
    CallerInfo {
        caller: Caller {
            uid: peer.uid,
            is_admin,
        },
        pid: peer.pid,
        name: daemon.user_name(peer.uid),
        via: Via::Other("unknown".into()),
        session,
    }
}

fn handle_client(daemon: &Arc<Daemon>, stream: UnixStream) {
    let peer = match auth::peer_cred(&stream) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "SO_PEERCRED failed; dropping connection");
            return;
        }
    };
    let write_half = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot clone client socket");
            return;
        }
    };
    let _ = write_half.set_write_timeout(Some(WRITE_TIMEOUT));
    let writer: Writer = Arc::new(Mutex::new(write_half));
    if daemon.cfg.mode == Mode::User && peer.uid != daemon.self_uid {
        let _ = send_error(
            &writer,
            0,
            RpcError::new(
                ErrorCode::Forbidden,
                format!(
                    "this jabzd --user instance belongs to uid {}",
                    daemon.self_uid
                ),
            ),
        );
        return;
    }
    let mut conn = Conn {
        who: caller_info(daemon, &peer),
        writer,
        outbox: None,
    };
    tracing::debug!(
        uid = peer.uid,
        pid = peer.pid,
        admin = conn.who.caller.is_admin,
        "client connected"
    );

    let mut reader = BufReader::with_capacity(64 * 1024, &stream);
    let mut buf = Vec::new();
    loop {
        match read_line_limited(&mut reader, daemon.cfg.max_line, &mut buf) {
            Ok(ReadLine::Line) => {
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if handle_line(daemon, &mut conn, &buf).is_err() {
                    break;
                }
            }
            Ok(ReadLine::TooLong) => {
                let _ = send_error(
                    &conn.writer,
                    0,
                    RpcError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "request line exceeds {} bytes; closing",
                            daemon.cfg.max_line
                        ),
                    ),
                );
                break;
            }
            Ok(ReadLine::Eof) | Err(_) => break,
        }
        if daemon.is_shutting_down() {
            break;
        }
    }
    if let Some(o) = &conn.outbox {
        o.close();
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    tracing::debug!(uid = peer.uid, pid = peer.pid, "client disconnected");
}

/// Handles one request line. `Err` means the connection is unusable.
fn handle_line(daemon: &Arc<Daemon>, conn: &mut Conn, line: &[u8]) -> io::Result<()> {
    let value: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(e) => {
            return send_error(
                &conn.writer,
                0,
                RpcError::new(ErrorCode::BadRequest, format!("malformed JSON: {e}")),
            )
        }
    };
    let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
    let req: Request = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_error(
                &conn.writer,
                id,
                RpcError::new(ErrorCode::BadRequest, format!("not a request: {e}")),
            )
        }
    };
    let call = match Call::from_request(&req) {
        Ok(c) => c,
        Err(e) => return send_error(&conn.writer, id, e),
    };
    if let Call::Subscribe(p) = &call {
        return subscribe(daemon, conn, id, &p.topics, p.interval_ms);
    }
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| dispatch(daemon, conn, call)))
        .unwrap_or_else(|_| {
            tracing::error!(method = %req.method, "handler panicked");
            Err(RpcError::new(ErrorCode::Internal, "internal error"))
        });
    let resp = match result {
        Ok(v) => Response {
            v: PROTOCOL_VERSION,
            id,
            result: Some(v),
            error: None,
        },
        Err(e) => Response::err(id, e),
    };
    send(&conn.writer, &resp)
}

fn to_value<T: Serialize>(v: T) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))
}

fn dispatch(daemon: &Daemon, conn: &mut Conn, call: Call) -> Result<Value, RpcError> {
    let who = &conn.who;
    match call {
        Call::Hello(p) => {
            conn.who.via = via_from_client(&p.client);
            to_value(HelloResult {
                server_version: jabz_core::VERSION.to_owned(),
                protocol: PROTOCOL_VERSION,
                uid: conn.who.caller.uid,
                is_admin: conn.who.caller.is_admin,
                mode: daemon.cfg.mode,
            })
        }
        Call::SnapshotGet => to_value(&*daemon.snapshot()),
        Call::Subscribe(_) => Err(RpcError::new(
            ErrorCode::Internal,
            "subscribe is handled by the server",
        )),
        Call::ProcessDetail(p) => to_value(daemon.detail(p.target)?),
        Call::ProcessHistory(p) => to_value(daemon.process_history(&p)?),
        Call::ActionPreview(p) => to_value(daemon.preview(who, &p)?),
        Call::ActionRun(p) => {
            to_value(daemon.run_action(who, p.target, &p.action, p.force_protected, p.dry_run)?)
        }
        Call::ActionUndo(p) => to_value(daemon.undo(who, &p.undo_token)?),
        Call::ActionUndoList => to_value(daemon.undo_list(who)),
        Call::AuditQuery(q) => to_value(daemon.audit_query(who, &q)?),
        Call::RulesList
        | Call::RulesGet(_)
        | Call::RulesPut(_)
        | Call::RulesDelete(_)
        | Call::RulesEnable(_)
        | Call::RulesBacktest(_) => daemon.rules_call(&call, who),
    }
}

fn subscribe(
    daemon: &Arc<Daemon>,
    conn: &mut Conn,
    id: u64,
    topics: &[Topic],
    interval_ms: Option<u64>,
) -> io::Result<()> {
    let min = u64::try_from(daemon.cfg.sample_interval.as_millis()).unwrap_or(1000);
    let interval = interval_ms.unwrap_or(1000).max(min);
    // Re-subscribing replaces the previous subscription.
    if let Some(old) = conn.outbox.take() {
        old.close();
    }
    send(
        &conn.writer,
        &Response::ok(id, &OkResult { ok: true }).map_err(io::Error::other)?,
    )?;
    let outbox = Arc::new(Outbox::default());
    daemon.subscribe(Subscriber::new(
        outbox.clone(),
        topics.contains(&Topic::Snapshot),
        topics.contains(&Topic::Events),
        interval,
        conn.who.caller,
    ));
    conn.outbox = Some(outbox.clone());
    let writer = conn.writer.clone();
    let spawned = std::thread::Builder::new()
        .name("pusher".into())
        .spawn(move || loop {
            match outbox.next(Duration::from_secs(1)) {
                Next::Line(line) => {
                    if write_line(&writer, &line).is_err() {
                        outbox.close();
                        break;
                    }
                }
                Next::Timeout => {}
                Next::Closed => break,
            }
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "cannot spawn pusher thread");
        if let Some(o) = conn.outbox.take() {
            o.close();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(input: &[u8], max: usize) -> Vec<(ReadLine, String)> {
        // A tiny buffer forces lines to span several fill_buf calls.
        let mut r = BufReader::with_capacity(4, input);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        loop {
            let k = read_line_limited(&mut r, max, &mut buf).unwrap();
            if k == ReadLine::Eof {
                break;
            }
            out.push((k, String::from_utf8_lossy(&buf).into_owned()));
        }
        out
    }

    #[test]
    fn framing() {
        let got = read_all(b"abc\nhello world\n\nlast", 100);
        let lines: Vec<&str> = got.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(lines, vec!["abc", "hello world", "", "last"]);
        assert!(got.iter().all(|(k, _)| *k == ReadLine::Line));
    }

    #[test]
    fn per_uid_slots() {
        let mut by = std::collections::HashMap::new();
        assert!(take_uid_slot(&mut by, 1000, 2));
        assert!(take_uid_slot(&mut by, 1000, 2));
        assert!(!take_uid_slot(&mut by, 1000, 2), "third connection refused");
        assert!(take_uid_slot(&mut by, 1001, 2), "other users unaffected");
        assert_eq!(by[&1000], 2);
    }

    #[test]
    fn long_lines_are_reported_without_buffering_them() {
        let got = read_all(b"0123456789abcdef\nok\n", 8);
        assert_eq!(got[0].0, ReadLine::TooLong);
        let got = read_all(b"12345678\n", 8);
        assert_eq!(got, vec![(ReadLine::Line, "12345678".to_owned())]);
    }
}
