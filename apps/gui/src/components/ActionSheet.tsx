import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Ban, Gauge, Lock, OctagonX, Play, RotateCcw, Snowflake, Square } from "./icons";
import type { Action, GuiError, Impact, ProcBrief, ProcInfo } from "../lib/types";
import { api } from "../lib/api";
import { pushToast } from "../lib/store";
import { cleanMessage, describeOutcome, fmtBytes, fmtDuration, PROTECTED_LABEL, processes } from "../lib/format";

export type SheetKind = "freeze" | "thaw" | "renice" | "terminate" | "kill";

const THAW_OPTIONS = [60_000, 300_000, 900_000, 3_600_000];
const NICE_PRESETS = [5, 10, 15, 19];
const ESCALATE_MS = 5000;

const TITLE: Record<SheetKind, string> = {
  freeze: "Freeze",
  thaw: "Thaw",
  renice: "Renice",
  terminate: "Terminate",
  kill: "Kill",
};
const ICON = { freeze: Snowflake, thaw: Play, renice: Gauge, terminate: Square, kill: OctagonX };

export function ActionSheet({
  proc,
  kind,
  childCount,
  onClose,
}: {
  proc: ProcInfo;
  kind: SheetKind;
  childCount: number;
  onClose: () => void;
}) {
  const [thawAfter, setThawAfter] = useState(300_000);
  const [nice, setNice] = useState(Math.max(proc.nice, 10));
  const [tree, setTree] = useState(false);
  const [escalate, setEscalate] = useState(true);
  const [impact, setImpact] = useState<Impact | null>(null);
  const [previewError, setPreviewError] = useState<GuiError | null>(null);
  const [runError, setRunError] = useState<GuiError | null>(null);
  const [running, setRunning] = useState(false);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const sheetRef = useRef<HTMLDivElement>(null);

  const action: Action = useMemo(() => {
    switch (kind) {
      case "freeze":
        return { kind: "freeze", thaw_after_ms: thawAfter };
      case "thaw":
        return { kind: "thaw" };
      case "renice":
        return { kind: "renice", nice };
      case "terminate":
        return tree
          ? { kind: "kill_tree", signal: "TERM" }
          : { kind: "signal", signal: "TERM", ...(escalate ? { escalate_after_ms: ESCALATE_MS } : {}) };
      case "kill":
        return tree ? { kind: "kill_tree", signal: "KILL" } : { kind: "signal", signal: "KILL" };
    }
  }, [kind, thawAfter, nice, tree, escalate]);

  // Preview on every option change (debounced for the nice input).
  useEffect(() => {
    let alive = true;
    setRunError(null);
    const t = window.setTimeout(() => {
      api
        .preview(proc.id, action)
        .then((i) => {
          if (!alive) return;
          setImpact(i);
          setPreviewError(null);
        })
        .catch((e: GuiError) => alive && setPreviewError(e));
    }, 120);
    return () => {
      alive = false;
      window.clearTimeout(t);
    };
  }, [proc.id, action]);

  // Keep keyboard focus inside the sheet: the confirm button once the preview
  // allows it, otherwise the sheet itself (so Esc always works).
  useEffect(() => {
    if (impact?.allowed) confirmRef.current?.focus();
    else sheetRef.current?.focus();
  }, [impact === null]); // eslint-disable-line react-hooks/exhaustive-deps

  const destructive = kind === "terminate" || kind === "kill";
  const n = impact?.targets.length ?? 1;
  const allowed = !!impact?.allowed && !previewError;

  const confirmLabel = (() => {
    const who = n === 1 ? proc.name : processes(n);
    switch (kind) {
      case "freeze":
        return `Freeze ${who} for ${fmtDuration(thawAfter)}`;
      case "thaw":
        return `Thaw ${who}`;
      case "renice":
        return `Renice ${who} to ${nice}`;
      case "terminate":
        return escalate && !tree ? `Terminate ${who}, kill after ${fmtDuration(ESCALATE_MS)}` : `Terminate ${who}`;
      case "kill":
        return `Kill ${who}`;
    }
  })();

  const run = async () => {
    if (!allowed || running) return;
    setRunning(true);
    setRunError(null);
    try {
      const r = await api.run(proc.id, action);
      onClose();
      const done =
        kind === "freeze" ? "Frozen" : kind === "thaw" ? "Thawed" : kind === "renice" ? "Reniced" : kind === "kill" ? "Killed" : "Terminated";
      pushToast(
        {
          tone: "success",
          title: `${done} ${n === 1 ? proc.name : processes(n)}`,
          detail: describeOutcome(r.outcome),
          undo: r.undo,
        },
        r.undo ? 10_000 : 5000,
      );
    } catch (e) {
      setRunError(e as GuiError);
      setRunning(false);
    }
  };

  // Esc closes, Enter confirms, Tab stays inside.
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onClose();
    } else if (e.key === "Enter" && (e.target as HTMLElement).tagName !== "BUTTON") {
      e.preventDefault();
      void run();
    } else if (e.key === "Tab" && sheetRef.current) {
      const f = sheetRef.current.querySelectorAll<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), [tabindex='0']",
      );
      if (!f.length) return;
      const first = f[0];
      const last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  };

  const Icon = ICON[kind];
  const refusal = impact && !impact.allowed ? impact.refusal : undefined;

  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div
        ref={sheetRef}
        className="sheet"
        role="dialog"
        aria-modal="true"
        aria-labelledby="sheet-title"
        tabIndex={-1}
        onKeyDown={onKeyDown}
      >
        <div className="sheet-head">
          <h2 id="sheet-title">
            <Icon size={16} aria-hidden className={destructive ? "tone-danger" : undefined} />
            {TITLE[kind]} {proc.name}
            <span className="faint num" style={{ fontWeight: 400 }}>
              {proc.id.pid}
            </span>
            <span style={{ marginLeft: "auto" }}>
              {impact &&
                (!impact.allowed ? (
                  <span className="badge danger">Refused</span>
                ) : impact.reversible ? (
                  <span className="badge ok">
                    <RotateCcw size={11} aria-hidden /> Reversible
                  </span>
                ) : (
                  <span className="badge danger">Irreversible</span>
                ))}
            </span>
          </h2>
          <p>{lede(kind, thawAfter)}</p>
        </div>

        <Options
          kind={kind}
          thawAfter={thawAfter}
          setThawAfter={setThawAfter}
          nice={nice}
          setNice={setNice}
          tree={tree}
          setTree={setTree}
          escalate={escalate}
          setEscalate={setEscalate}
          childCount={childCount}
        />

        <div className="sheet-body">
          {previewError ? (
            <div className="notice danger">
              <Ban size={14} aria-hidden />
              <span>
                <b>Preview failed.</b> {previewError.message}
              </span>
            </div>
          ) : !impact ? (
            <ImpactSkeleton />
          ) : (
            <>
              <ImpactTable impact={impact} kind={kind} destructive={destructive} thawAfter={thawAfter} />
              {visibleWarnings(impact).map((w, i) => (
                <div className="notice warn" key={i}>
                  <AlertTriangle size={14} aria-hidden />
                  <span>{w}</span>
                </div>
              ))}
              {refusal && (
                <div className="notice danger" role="alert">
                  <Ban size={14} aria-hidden />
                  <span>
                    <b>Jabz will refuse this.</b> {cleanMessage(refusal.message)}
                  </span>
                </div>
              )}
            </>
          )}
          {runError && (
            <div className="notice danger" role="alert">
              <Ban size={14} aria-hidden />
              <span>
                <b>{runError.code === "gone" ? "The process already exited." : "The action failed."}</b>{" "}
                {runError.code === "gone" ? "Nothing was sent." : cleanMessage(runError.message)}
              </span>
            </div>
          )}
        </div>

        <div className="sheet-foot">
          <span className="hint">
            <kbd>Enter</kbd> confirm <kbd>Esc</kbd> cancel
          </span>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            ref={confirmRef}
            className={`btn ${destructive ? "danger" : "primary"}`}
            onClick={run}
            disabled={!allowed || running}
          >
            {refusal ? "Refused" : running ? `${TITLE[kind]}…` : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

/** Daemon warnings minus the ones the impact table already states. */
function visibleWarnings(impact: Impact): string[] {
  return impact.warnings.filter((w) => {
    const s = w.toLowerCase();
    if (impact.orphans.length > 0 && (s.includes("re-parent") || s.includes("reparent"))) return false;
    if (!impact.reversible && s.includes("cannot be undone")) return false;
    if (impact.service_restart && s.includes(impact.service_restart.toLowerCase())) return false;
    if (impact.protected.length > 0 && s.includes("protected")) return false;
    return true;
  });
}

function lede(kind: SheetKind, thawAfter: number): string {
  switch (kind) {
    case "freeze":
      return `Stops the process with SIGSTOP. Jabz thaws it automatically after ${fmtDuration(thawAfter)}, or when you undo.`;
    case "thaw":
      return "Resumes a stopped process with SIGCONT.";
    case "renice":
      return "Changes the CPU scheduling weight of every thread. Higher is nicer to other processes.";
    case "terminate":
      return "Asks the process to exit with SIGTERM, so it can save and clean up.";
    case "kill":
      return "Ends the process at once with SIGKILL. It cannot clean up.";
  }
}

function Options(props: {
  kind: SheetKind;
  thawAfter: number;
  setThawAfter: (n: number) => void;
  nice: number;
  setNice: (n: number) => void;
  tree: boolean;
  setTree: (b: boolean) => void;
  escalate: boolean;
  setEscalate: (b: boolean) => void;
  childCount: number;
}) {
  const { kind } = props;
  if (kind === "freeze")
    return (
      <div className="sheet-opts">
        Thaw after
        <div className="seg" role="group" aria-label="Thaw after">
          {THAW_OPTIONS.map((ms) => (
            <button key={ms} aria-pressed={props.thawAfter === ms} onClick={() => props.setThawAfter(ms)}>
              {fmtDuration(ms)}
            </button>
          ))}
        </div>
      </div>
    );
  if (kind === "renice")
    return (
      <div className="sheet-opts">
        <label>
          Nice
          <input
            className="plain num"
            type="number"
            min={-20}
            max={19}
            value={props.nice}
            onChange={(e) => props.setNice(Math.max(-20, Math.min(19, Number(e.target.value) || 0)))}
            style={{ width: 64 }}
            aria-label="Nice value, -20 to 19"
          />
        </label>
        <div className="seg" role="group" aria-label="Presets">
          {NICE_PRESETS.map((v) => (
            <button key={v} aria-pressed={props.nice === v} onClick={() => props.setNice(v)}>
              {v}
            </button>
          ))}
        </div>
      </div>
    );
  if (kind === "terminate" || kind === "kill")
    return (
      <div className="sheet-opts">
        {props.childCount > 0 && (
          <label>
            <input type="checkbox" checked={props.tree} onChange={(e) => props.setTree(e.target.checked)} />
            Also {kind === "kill" ? "kill" : "end"} its children and their descendants
          </label>
        )}
        {kind === "terminate" && props.tree && (
          <span className="faint">Each process gets SIGTERM once; there is no SIGKILL fallback for a tree.</span>
        )}
        {kind === "terminate" && !props.tree && (
          <label>
            <input
              type="checkbox"
              checked={props.escalate}
              onChange={(e) => props.setEscalate(e.target.checked)}
            />
            Kill if still running after {fmtDuration(ESCALATE_MS)}
          </label>
        )}
      </div>
    );
  return null;
}

function ImpactSkeleton() {
  return (
    <table className="impact" aria-busy="true">
      <tbody>
        {["Affects", "Left behind", "Protected", "systemd", "Memory freed"].map((h) => (
          <tr key={h}>
            <th>{h}</th>
            <td>
              <div className="skeleton" style={{ width: "60%" }} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ImpactTable({
  impact,
  kind,
  destructive,
  thawAfter,
}: {
  impact: Impact;
  kind: SheetKind;
  destructive: boolean;
  thawAfter: number;
}) {
  return (
    <table className="impact">
      <caption className="sr-only">Impact of this action</caption>
      <tbody>
        <tr>
          <th scope="row">Affects</th>
          <td className="val">
            {!impact.allowed && impact.protected.length >= impact.targets.length ? (
              <span className="muted">Nothing. The only target is protected.</span>
            ) : (
              <>
                <span className="count">{processes(impact.targets.length)}</span>
                <ProcList procs={impact.targets} />
              </>
            )}
          </td>
        </tr>
        {destructive && (
          <tr>
            <th scope="row">Left behind</th>
            <td className="val">
              {impact.orphans.length === 0 ? (
                <span className="muted">No child processes are left running</span>
              ) : (
                <>
                  <span className="count tone-warn">{processes(impact.orphans.length)}</span>
                  <span className="muted">keep running and are re-parented</span>
                  <ProcList procs={impact.orphans} />
                </>
              )}
            </td>
          </tr>
        )}
        <tr>
          <th scope="row">Protected</th>
          <td className="val">
            {impact.protected.length === 0 ? (
              <span className="muted">None</span>
            ) : (
              <>
                <span className="count tone-danger">{processes(impact.protected.length)}</span>
                <span className="muted">will not be touched</span>
                <ul className="plist">
                  {impact.protected.map((h) => (
                    <li key={`${h.proc.id.pid}`}>
                      <span className="n">
                        <Lock size={10} aria-hidden /> {h.proc.name}
                      </span>
                      <span className="num">{h.proc.id.pid}</span>
                      <span>{PROTECTED_LABEL[h.reason]}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </td>
        </tr>
        <tr>
          <th scope="row">systemd</th>
          <td className="val">
            {impact.service_restart ? (
              <span className="tone-warn">
                <b>{impact.service_restart}</b> will restart it{destructive ? "" : " if it exits"}
              </span>
            ) : (
              <span className="muted">No unit will restart it</span>
            )}
          </td>
        </tr>
        {destructive && impact.allowed && (
          <tr>
            <th scope="row">Memory freed</th>
            <td className="val">
              up to <b>{fmtBytes(impact.mem_freed)}</b>
            </td>
          </tr>
        )}
        <tr>
          <th scope="row">Undo</th>
          <td className="val">
            {!impact.allowed ? (
              <span className="muted">Nothing will happen</span>
            ) : impact.reversible ? (
              <span className="tone-ok">
                {kind === "freeze"
                  ? `Undo any time; thaws by itself after ${fmtDuration(thawAfter)}`
                  : kind === "renice"
                    ? "Undo restores the previous nice value"
                    : "Harmless to repeat"}
              </span>
            ) : (
              <span className="tone-danger">Cannot be undone</span>
            )}
          </td>
        </tr>
      </tbody>
    </table>
  );
}

function ProcList({ procs }: { procs: ProcBrief[] }) {
  if (procs.length === 0) return null;
  return (
    <ul className="plist">
      {procs.slice(0, 50).map((p) => (
        <li key={`${p.id.pid}@${p.id.start_time}`}>
          <span className="n">{p.name}</span>
          <span className="num">{p.id.pid}</span>
          <span className="num" style={{ minWidth: 64, textAlign: "right" }}>
            {fmtBytes(p.rss)}
          </span>
        </li>
      ))}
      {procs.length > 50 && <li className="faint">and {procs.length - 50} more</li>}
    </ul>
  );
}
