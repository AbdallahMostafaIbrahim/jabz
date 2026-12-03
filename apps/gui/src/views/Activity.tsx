import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Ban, Bot, CheckCircle, Clock, Monitor, Terminal, XCircle } from "../components/icons";
import type { AuditEntry, GuiError, UndoToken } from "../lib/types";
import { api } from "../lib/api";
import { liveAuditStore, pushToast, useStore } from "../lib/store";
import { describeAction, describeOutcome, describeResult, fmtClock, fmtDay } from "../lib/format";

function ActorCell({ e }: { e: AuditEntry }) {
  const via = e.actor.via;
  if (via.startsWith("rule:"))
    return (
      <span className="actor" title={`Rule ${via.slice(5)}`}>
        <Bot size={14} className="faint" /> {via.slice(5)}
      </span>
    );
  const Icon = via === "cli" ? Terminal : via === "gui" ? Monitor : Clock;
  const label = via === "cli" ? "CLI" : via === "gui" ? "App" : via;
  return (
    <span className="actor" title={`${e.actor.name} via ${via}`}>
      <Icon size={14} className="faint" /> {e.actor.name} <span className="faint">· {label}</span>
    </span>
  );
}

function ResultCell({ e }: { e: AuditEntry }) {
  const r = e.result;
  const Icon = r.status === "ok" ? CheckCircle : r.status === "refused" ? Ban : XCircle;
  const tone = r.status === "ok" ? "tone-ok" : r.status === "refused" ? "tone-danger" : "tone-warn";
  return (
    <span className="res" title={describeResult(r)}>
      <Icon size={14} className={tone} />
      <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
        {r.status === "refused" ? "Refused: " : r.status === "failed" ? "Failed: " : ""}
        {describeResult(r)}
      </span>
    </span>
  );
}

const actorKey = (e: AuditEntry) => e.actor.via;

export function ActivityView({ connected }: { connected: boolean }) {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<GuiError | null>(null);
  const [actor, setActor] = useState("");
  const [tokens, setTokens] = useState<Map<number, UndoToken>>(new Map());
  const live = useStore(liveAuditStore);

  const load = useCallback(async () => {
    try {
      const [list, undo] = await Promise.all([
        api.audit({ limit: 500 }),
        api.undoList().catch(() => [] as UndoToken[]),
      ]);
      setEntries(list);
      setTokens(new Map(undo.map((t) => [t.audit_id, t])));
      setError(null);
    } catch (e) {
      setError(e as GuiError);
    }
  }, []);

  useEffect(() => {
    if (connected) void load();
  }, [connected, load]);

  // New audit entries may create or consume undo tokens.
  useEffect(() => {
    if (!live.length) return;
    api
      .undoList()
      .then((u) => setTokens(new Map(u.map((t) => [t.audit_id, t]))))
      .catch(() => undefined);
  }, [live]);

  const all = useMemo(() => {
    const m = new Map<number, AuditEntry>();
    for (const e of entries ?? []) m.set(e.id, e);
    for (const e of live) m.set(e.id, e);
    return [...m.values()].sort((a, b) => b.ts_ms - a.ts_ms || b.id - a.id);
  }, [entries, live]);

  const actors = useMemo(() => [...new Set(all.map(actorKey))].sort(), [all]);
  const shown = actor ? all.filter((e) => actorKey(e) === actor) : all;
  const undone = useMemo(() => new Set(all.map((e) => e.undo_of).filter((x): x is number => x != null)), [all]);

  // An undo is offered only while it would still do something: the token is
  // live, and no later action on the same process already reversed or
  // replaced the change (a thaw after a freeze, a new renice).
  const superseded = useMemo(() => {
    const out = new Set<number>();
    const latest = new Map<string, number>(); // "pid:kind" -> newest ts
    for (const e of all) {
      const group = e.action.kind === "thaw" ? "freeze" : e.action.kind;
      const k = `${e.target.id.pid}@${e.target.id.start_time}:${group}`;
      const t = latest.get(k);
      if (t !== undefined && t > e.ts_ms) out.add(e.id);
      else latest.set(k, e.ts_ms);
    }
    return out;
  }, [all]);
  const canUndo = (e: AuditEntry, t: UndoToken | undefined): t is UndoToken =>
    !!t && !undone.has(e.id) && !superseded.has(e.id) && (t.expires_at_ms == null || t.expires_at_ms > Date.now());

  const undo = async (t: UndoToken) => {
    try {
      const r = await api.undo(t);
      pushToast({ tone: "success", title: "Undone", detail: describeOutcome(r.outcome) });
      void load();
    } catch (e) {
      pushToast({ tone: "danger", title: "Undo failed", detail: (e as GuiError).message });
    }
  };

  let lastDay = "";

  return (
    <>
      <header className="toolbar">
        <h1>Activity</h1>
        <span className="faint" style={{ fontSize: "var(--fs-sm)" }}>
          Every action from this app, the CLI and rules, including refusals.
        </span>
        <div className="spacer" />
        <label className="field" style={{ width: 200 }}>
          <span className="sr-only">Filter by actor</span>
          <select value={actor} onChange={(e) => setActor(e.target.value)} aria-label="Filter by actor">
            <option value="">All actors</option>
            {actors.map((a) => (
              <option key={a} value={a}>
                {a === "gui" ? "This app" : a === "cli" ? "CLI" : a.startsWith("rule:") ? `Rule: ${a.slice(5)}` : a}
              </option>
            ))}
          </select>
        </label>
      </header>

      <div className="activity" role="table" aria-label="Audit log">
        {error ? (
          <div className="empty">
            <div className="empty-inner">
              <h2>The audit log could not be loaded</h2>
              <p>{error.message}</p>
              <button className="btn" onClick={() => void load()}>
                Try again
              </button>
            </div>
          </div>
        ) : entries && shown.length === 0 ? (
          <div className="empty">
            <div className="empty-inner">
              <span className="icon-ring">
                <Clock size={18} />
              </span>
              <h2>{actor ? "Nothing from this actor yet" : "No activity yet"}</h2>
              <p>Freeze, renice or stop a process from the Processes screen and it appears here, with an Undo when it can be reversed.</p>
            </div>
          </div>
        ) : (
          <>
            <div className="ev ev-head" role="row">
              <span role="columnheader">Time</span>
              <span role="columnheader">Actor</span>
              <span role="columnheader">Action</span>
              <span role="columnheader">Target</span>
              <span role="columnheader">Result</span>
              <span role="columnheader" className="undo-cell">
                Undo
              </span>
            </div>
            {shown.map((e) => {
              const day = fmtDay(e.ts_ms);
              const header = day !== lastDay;
              lastDay = day;
              const token = tokens.get(e.id);
              return (
                <Fragment key={e.id}>
                  {header && <div className="day">{day}</div>}
                  <div className="ev" role="row">
                    <span className="time">{fmtClock(e.ts_ms)}</span>
                    <ActorCell e={e} />
                    <span title={describeAction(e.action)}>
                      {e.undo_of != null ? <span className="faint">Undo · </span> : null}
                      {describeAction(e.action)}
                    </span>
                    <span title={`${e.target.name} (${e.target.id.pid})`}>
                      {e.target.name === "?" ? <span className="faint">exited process</span> : e.target.name}{" "}
                      <span className="faint num">{e.target.id.pid}</span>
                    </span>
                    <ResultCell e={e} />
                    <span className="undo-cell">
                      {canUndo(e, token) ? (
                        <button className="btn sm" onClick={() => void undo(token)}>
                          Undo
                        </button>
                      ) : undone.has(e.id) ? (
                        <span className="faint" style={{ fontSize: "var(--fs-sm)" }}>
                          Undone
                        </span>
                      ) : null}
                    </span>
                  </div>
                </Fragment>
              );
            })}
          </>
        )}
      </div>
    </>
  );
}
