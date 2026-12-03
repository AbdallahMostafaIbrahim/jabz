import { useEffect, useMemo, useRef, useState } from "react";
import { Gauge, Lock, OctagonX, Play, Snowflake, Square, X } from "./icons";
import type { ProcessDetail, ProcInfo, Sample, Snapshot } from "../lib/types";
import { procKey } from "../lib/types";
import { api } from "../lib/api";
import { fmtAge, fmtBytes, fmtClock, fmtPct, PROTECTED_LABEL, STATE_LABEL } from "../lib/format";
import { Sparkline } from "./Sparkline";
import type { SheetKind } from "./ActionSheet";

const WINDOW_S = 600;

export function DetailDrawer({
  procKeyStr,
  proc,
  lastKnown,
  snapshot,
  byKey,
  onAction,
  onSelect,
  onClose,
}: {
  procKeyStr: string;
  proc: ProcInfo | null;
  lastKnown: ProcInfo | null;
  snapshot: Snapshot | null;
  byKey: Map<string, ProcInfo>;
  onAction: (k: SheetKind) => void;
  onSelect: (key: string) => void;
  onClose: () => void;
}) {
  const p = proc ?? lastKnown;
  const gone = !proc;
  const [detail, setDetail] = useState<ProcessDetail | null>(null);
  const [series, setSeries] = useState<Sample[]>([]);
  const target = p?.id;

  // Detail + history once per selection; detail again every few seconds.
  useEffect(() => {
    if (!target) return;
    let alive = true;
    const loadDetail = () =>
      api
        .detail(target)
        .then((d) => alive && setDetail(d))
        .catch(() => undefined);
    void loadDetail();
    api
      .history(target, WINDOW_S)
      .then((h) => alive && setSeries((cur) => merge(h, cur)))
      .catch(() => undefined);
    const t = window.setInterval(loadDetail, 3000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [procKeyStr]);

  // Append each live sample.
  const lastTs = useRef(0);
  useEffect(() => {
    if (!proc || !snapshot || snapshot.ts_ms <= lastTs.current) return;
    lastTs.current = snapshot.ts_ms;
    setSeries((cur) => merge(cur, [{ ts_ms: snapshot.ts_ms, cpu_pct: proc.cpu_pct, rss: proc.rss }]));
  }, [snapshot, proc]);

  const { xs, cpu, mem, cpuPeak, memPeak } = useMemo(() => {
    const now = snapshot?.ts_ms ?? Date.now();
    const s = series.filter((x) => x.ts_ms >= now - WINDOW_S * 1000);
    return {
      xs: s.map((x) => x.ts_ms / 1000),
      cpu: s.map((x) => x.cpu_pct),
      mem: s.map((x) => x.rss),
      cpuPeak: s.reduce((m, x) => Math.max(m, x.cpu_pct), 0),
      memPeak: s.reduce((m, x) => Math.max(m, x.rss), 0),
    };
  }, [series, snapshot?.ts_ms]);

  if (!p) return null;

  const parent = snapshot?.procs.find((x) => x.id.pid === p.ppid);
  const children = (detail?.children ?? [])
    .map((id) => byKey.get(procKey(id)))
    .filter((x): x is ProcInfo => !!x);
  const frozen = p.state === "T";
  const minutes = Math.max(1, Math.round((xs.length ? xs[xs.length - 1] - xs[0] : 0) / 60));

  return (
    <aside className="drawer" aria-label={`Details for ${p.name}`}>
      <div className="drawer-head">
        <div className="drawer-title">
          <h2 title={p.name}>{p.name}</h2>
          <button className="btn ghost icon sm" onClick={onClose} aria-label="Close details (Esc)">
            <X size={15} aria-hidden />
          </button>
        </div>
        <div className="drawer-sub">
          <span className="num">PID {p.id.pid}</span>
          <span>{p.user}</span>
          <span className={`state-${p.state}`}>
            {gone ? "Exited" : frozen ? "Frozen" : (STATE_LABEL[p.state] ?? p.state)}
          </span>
          {p.protected && (
            <span className="badge" title="Jabz refuses destructive actions on this process">
              <Lock size={11} aria-hidden /> Protected · {PROTECTED_LABEL[p.protected]}
            </span>
          )}
        </div>
      </div>

      <div className="drawer-actions" role="toolbar" aria-label="Actions">
        {frozen ? (
          <button className="btn" onClick={() => onAction("thaw")} disabled={gone} title="Thaw (F)">
            <Play size={14} aria-hidden /> Thaw
          </button>
        ) : (
          <button className="btn" onClick={() => onAction("freeze")} disabled={gone} title="Freeze (F)">
            <Snowflake size={14} aria-hidden /> Freeze
          </button>
        )}
        <button className="btn" onClick={() => onAction("renice")} disabled={gone} title="Renice (N)">
          <Gauge size={14} aria-hidden /> Renice
        </button>
        <button className="btn" onClick={() => onAction("terminate")} disabled={gone} title="Terminate (Del)">
          <Square size={13} aria-hidden /> Terminate
        </button>
        <button
          className="btn danger-ghost"
          onClick={() => onAction("kill")}
          disabled={gone}
          title="Kill (Shift+Del)"
        >
          <OctagonX size={14} aria-hidden /> Kill
        </button>
      </div>

      <div className="drawer-body">
        {gone && (
          <div className="notice info" style={{ margin: "12px 0 0" }}>
            This process has exited. The details below are its last known state.
          </div>
        )}
        <section className="section" aria-label="Usage">
          <h3>
            Usage <span className="aside">last {minutes} min</span>
          </h3>
          <div className="chart">
            <div className="chart-head">
              CPU <b>{fmtPct(p.cpu_pct)}%</b>
              <span className="aside">peak {fmtPct(cpuPeak)}%</span>
            </div>
            <Sparkline xs={xs} ys={cpu} max={10} label={`CPU usage, peak ${fmtPct(cpuPeak)} percent`} />
          </div>
          <div className="chart">
            <div className="chart-head">
              Memory <b>{fmtBytes(p.rss)}</b>
              <span className="aside">peak {fmtBytes(memPeak)}</span>
            </div>
            <Sparkline xs={xs} ys={mem} headroom={1.6} label={`Memory, peak ${fmtBytes(memPeak)}`} />
          </div>
        </section>

        <section className="section" aria-label="Command line">
          <h3>Command line</h3>
          <div className="cmdline">
            {(detail?.cmdline.length ? detail.cmdline : [p.cmdline || `[${p.name}]`]).map((a, i) => (
              <span className="arg" key={i}>
                {a}
              </span>
            ))}
          </div>
        </section>

        <section className="section" aria-label="Process">
          <h3>Process</h3>
          <dl className="kv">
            <dt>Parent</dt>
            <dd>
              {parent ? (
                <button className="btn ghost sm" style={{ margin: "-3px 0 -3px -8px" }} onClick={() => onSelect(procKey(parent.id))}>
                  {parent.name} <span className="faint num">{parent.id.pid}</span>
                </button>
              ) : (
                <span className="num">{p.ppid}</span>
              )}
            </dd>
            <dt>Started</dt>
            <dd className="num">
              {fmtClock(p.started_at_ms)} <span className="faint">({fmtAge(p.started_at_ms, snapshot?.ts_ms ?? Date.now())} ago)</span>
            </dd>
            <dt>Nice</dt>
            <dd className="num">{p.nice}</dd>
            <dt>Threads</dt>
            <dd className="num">{p.num_threads}</dd>
            <dt>Open files</dt>
            <dd className="num">{detail?.fds ?? p.fd_count ?? "–"}</dd>
            <dt>Disk I/O</dt>
            <dd className="num">
              {p.io_read_bps == null ? "–" : `${fmtBytes(p.io_read_bps)}/s read · ${fmtBytes(p.io_write_bps ?? 0)}/s write`}
            </dd>
            <dt>Virtual mem</dt>
            <dd className="num">{fmtBytes(p.vms)}</dd>
          </dl>
        </section>

        <section className="section" aria-label="Control group">
          <h3>Control group</h3>
          <dl className="kv">
            <dt>Unit</dt>
            <dd>{detail?.unit ?? p.unit ?? "–"}</dd>
            <dt>cgroup</dt>
            <dd className="mono selectable">{detail?.cgroup ?? p.cgroup ?? "–"}</dd>
          </dl>
        </section>

        <section className="section" aria-label="Children">
          <h3>
            Children <span className="aside num">{children.length}</span>
          </h3>
          {children.length === 0 ? (
            <p className="faint" style={{ margin: 0, fontSize: "var(--fs-sm)" }}>
              No child processes.
            </p>
          ) : (
            <div className="child-list">
              {children.map((c) => (
                <button className="child" key={procKey(c.id)} onClick={() => onSelect(procKey(c.id))}>
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {c.name} <span className="faint num">{c.id.pid}</span>
                  </span>
                  <span className="num muted">{fmtPct(c.cpu_pct)}%</span>
                  <span className="num muted" style={{ minWidth: 64, textAlign: "right" }}>
                    {fmtBytes(c.rss)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>
    </aside>
  );
}

/** Merges two time-sorted sample lists, dropping duplicate timestamps. */
function merge(a: Sample[], b: Sample[]): Sample[] {
  const m = new Map<number, Sample>();
  for (const s of a) m.set(s.ts_ms, s);
  for (const s of b) m.set(s.ts_ms, s);
  const out = [...m.values()].sort((x, y) => x.ts_ms - y.ts_ms);
  return out.length > 1200 ? out.slice(-1200) : out;
}
