import { useCallback, useEffect, useMemo, useState } from "react";
import { History, Plus, ScrollText, Trash } from "../components/icons";
import type { BacktestResult, GuiError, RuleDetail, RuleIssue, RuleSummary } from "../lib/types";
import { api } from "../lib/api";
import { pushToast } from "../lib/store";
import { describeAction, fmtClock, fmtInt } from "../lib/format";

const RANGES = [
  { s: 3600, label: "1 h" },
  { s: 6 * 3600, label: "6 h" },
  { s: 24 * 3600, label: "24 h" },
];

const TEMPLATE = `[[rule]]
name = "browser memory hog"
enabled = false
dry_run = true
match = { name = "firefox|chrome", exclude_protected = true }
when = { metric = "rss", op = ">", value = "2GiB", for = "30s" }
cooldown = "5m"
actions = [
  { after = "0s",  do = "notify" },
  { after = "0s",  do = "renice", nice = 10 },
  { after = "60s", do = "freeze", thaw_after = "2m" },
]
undo_when_clear = true
`;

/** `rules.get` returns a RuleDetail; older daemons sent bare TOML. */
function tomlOf(v: RuleDetail | string): string {
  return typeof v === "string" ? v : v.toml;
}

function fmtIssue(i: RuleIssue): string {
  const at = i.line != null ? `Line ${i.line}${i.column != null ? `:${i.column}` : ""}  ` : "";
  return `${at}${i.field ? `${i.field}: ` : ""}${i.message}`;
}

/** The daemon's validation error, one issue per line when it lists them. */
function errorText(e: GuiError): string {
  const issues = (e.data as { issues?: RuleIssue[] } | undefined)?.issues;
  if (issues?.length) return issues.map(fmtIssue).join("\n");
  return e.message;
}

function nameFromToml(t: string): string | null {
  const m = t.match(/^\s*name\s*=\s*"([^"]+)"/m);
  return m ? m[1] : null;
}

export function RulesView({ connected }: { connected: boolean }) {
  const [rules, setRules] = useState<RuleSummary[] | null>(null);
  const [listError, setListError] = useState<GuiError | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [saved, setSaved] = useState("");
  const [isNew, setIsNew] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);
  const [detail, setDetail] = useState<RuleDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [range, setRange] = useState(3600);
  const [bt, setBt] = useState<{ r: BacktestResult; range: number; at: number } | null>(null);
  const [btError, setBtError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api.rulesList();
      setRules(r);
      setListError(null);
      return r;
    } catch (e) {
      setListError(e as GuiError);
      return null;
    }
  }, []);

  useEffect(() => {
    if (connected) void load();
  }, [connected, load]);

  // Select the first rule once the list arrives.
  useEffect(() => {
    if (rules && rules.length && selected === null && !isNew) void open(rules[0].name);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rules]);

  const open = async (name: string) => {
    setSelected(name);
    setIsNew(false);
    setEditorError(null);
    setBt(null);
    setBtError(null);
    setConfirmDelete(false);
    try {
      const d = await api.rulesGet(name);
      const t = tomlOf(d);
      setDetail(typeof d === "string" ? null : d);
      setDraft(t);
      setSaved(t);
    } catch (e) {
      setDetail(null);
      setDraft("");
      setSaved("");
      setEditorError(errorText(e as GuiError));
    }
  };

  const newRule = () => {
    setSelected(null);
    setIsNew(true);
    setDetail(null);
    setDraft(TEMPLATE);
    setSaved("");
    setEditorError(null);
    setBt(null);
    setBtError(null);
  };

  const save = async () => {
    setBusy(true);
    setEditorError(null);
    try {
      const r = await api.rulesPut(draft);
      setSaved(draft);
      const name = nameFromToml(draft);
      await load();
      if (name) {
        setSelected(name);
        setIsNew(false);
        api.rulesGet(name).then((d) => setDetail(d)).catch(() => undefined);
      }
      const warnings = r?.warnings ?? [];
      pushToast({
        tone: warnings.length ? "warning" : "success",
        title: `Saved rule${name ? ` "${name}"` : ""}`,
        detail: warnings.length ? warnings.map(fmtIssue).join("; ") : undefined,
      });
    } catch (e) {
      setEditorError(errorText(e as GuiError));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!selected) return;
    if (!confirmDelete) {
      setConfirmDelete(true);
      return;
    }
    setBusy(true);
    try {
      await api.rulesDelete(selected);
      pushToast({ tone: "success", title: `Deleted rule "${selected}"` });
      setSelected(null);
      setDraft("");
      setSaved("");
      const r = await load();
      if (r && r.length) void open(r[0].name);
    } catch (e) {
      setEditorError(errorText(e as GuiError));
    } finally {
      setBusy(false);
      setConfirmDelete(false);
    }
  };

  const toggle = async (r: RuleSummary) => {
    setRules((cur) => cur?.map((x) => (x.name === r.name ? { ...x, enabled: !r.enabled } : x)) ?? cur);
    try {
      await api.rulesEnable(r.name, !r.enabled);
    } catch (e) {
      pushToast({ tone: "danger", title: `Could not ${r.enabled ? "disable" : "enable"} "${r.name}"`, detail: (e as GuiError).message });
    }
    void load();
  };

  const backtest = async () => {
    setBusy(true);
    setBtError(null);
    try {
      // Test the editor's text, so a rule can be tried before it is saved.
      const r = await api.rulesBacktest({ inline: draft }, range);
      setBt({ r, range, at: Date.now() });
    } catch (e) {
      setBt(null);
      setBtError(errorText(e as GuiError));
    } finally {
      setBusy(false);
    }
  };

  const dirty = draft !== saved;
  const current = rules?.find((r) => r.name === selected) ?? null;

  if (listError?.code === "unimplemented") return <RulesUnavailable />;

  return (
    <>
      <header className="toolbar">
        <h1>Rules</h1>
        <span className="faint" style={{ fontSize: "var(--fs-sm)" }}>
          Match processes, wait for a condition, then act in steps. Undone when the condition clears.
        </span>
        <div className="spacer" />
        <button className="btn" onClick={newRule}>
          <Plus size={14} /> New rule
        </button>
      </header>

      {listError ? (
        <div className="empty">
          <div className="empty-inner">
            <h2>Rules could not be loaded</h2>
            <p>{listError.message}</p>
            <button className="btn" onClick={() => void load()}>
              Try again
            </button>
          </div>
        </div>
      ) : (
        <div className="split">
          <div className="list" role="listbox" aria-label="Rules">
            {rules && rules.length === 0 && !isNew && (
              <div className="empty" style={{ height: "auto", padding: "32px 12px" }}>
                <div className="empty-inner">
                  <h2>No rules yet</h2>
                  <p style={{ fontSize: "var(--fs-sm)" }}>
                    Start from the example: it freezes a browser that holds more than 2 GiB for 30 s, in dry-run mode.
                  </p>
                  <button className="btn primary" onClick={newRule}>
                    <Plus size={14} /> New rule
                  </button>
                </div>
              </div>
            )}
            {isNew && (
              <div className="list-item" aria-selected="true" role="option">
                <ScrollText size={15} />
                <div>
                  <div className="li-name">{nameFromToml(draft) ?? "New rule"}</div>
                  <div className="li-sub">Not saved</div>
                </div>
              </div>
            )}
            {rules?.map((r) => (
              <div
                key={r.name}
                className="list-item"
                role="option"
                tabIndex={0}
                aria-selected={r.name === selected && !isNew}
                onClick={() => void open(r.name)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    void open(r.name);
                  }
                }}
              >
                <button
                  className="switch"
                  role="switch"
                  aria-checked={r.enabled}
                  aria-label={`${r.enabled ? "Disable" : "Enable"} ${r.name}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    void toggle(r);
                  }}
                />
                <div style={{ minWidth: 0 }}>
                  <div className="li-name">{r.name}</div>
                  {r.summary && (
                    <div className="li-summary" title={r.summary}>
                      {r.summary}
                    </div>
                  )}
                  {(r.error || r.active > 0 || r.fired > 0 || r.system || !r.enabled) && (
                    <div className="li-sub" title={r.error}>
                      {r.error && <span className="tone-danger">Does not load</span>}
                      {!r.error && !r.enabled && <span>Off</span>}
                      {r.active > 0 && <span className="tone-warn">Active on {r.active}</span>}
                      {r.fired > 0 && <span>Fired {r.fired}×</span>}
                      {r.system && <span className="badge">System</span>}
                    </div>
                  )}
                </div>
                {r.dry_run && <span className="badge">Dry run</span>}
              </div>
            ))}
          </div>

          {selected || isNew ? (
            <div className="editor">
              <div className="editor-head">
                <h2>{isNew ? (nameFromToml(draft) ?? "New rule") : selected}</h2>
                {current?.dry_run && <span className="badge">Dry run: logs, never acts</span>}
                {dirty && <span className="badge warn">Unsaved</span>}
                {!isNew && (
                  <button className={`btn ${confirmDelete ? "danger" : "ghost"}`} onClick={remove} disabled={busy}>
                    <Trash size={14} /> {confirmDelete ? "Confirm delete" : "Delete"}
                  </button>
                )}
                <button className="btn primary" onClick={save} disabled={busy || (!dirty && !isNew)}>
                  Save
                </button>
              </div>
              {!isNew && detail && (detail.summary.description || detail.targets.length > 0 || detail.summary.error) && (
                <div className="editor-meta">
                  {detail.summary.error && <div className="tone-danger">{detail.summary.error}</div>}
                  {detail.summary.description && <div className="muted">{detail.summary.description}</div>}
                  {detail.targets.length > 0 && (
                    <div className="muted">
                      Now:{" "}
                      {detail.targets.slice(0, 4).map((t, i) => (
                        <span key={t.proc.id.pid}>
                          {i > 0 && ", "}
                          {t.proc.name} <span className="faint num">{t.proc.id.pid}</span> {t.phase}
                        </span>
                      ))}
                      {detail.targets.length > 4 && ` and ${detail.targets.length - 4} more`}
                    </div>
                  )}
                </div>
              )}
              <label className="sr-only" htmlFor="rule-toml">
                Rule TOML
              </label>
              <textarea
                id="rule-toml"
                className="code"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                spellCheck={false}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === "s") {
                    e.preventDefault();
                    void save();
                  }
                }}
              />
              {editorError && (
                <pre className="editor-error" role="alert">
                  {editorError}
                </pre>
              )}
              <div className="backtest">
                <div className="backtest-head">
                  <button className="btn" onClick={backtest} disabled={busy || !draft.trim()}>
                    <History size={14} /> Backtest
                  </button>
                  <div className="seg" role="group" aria-label="Backtest range">
                    {RANGES.map((r) => (
                      <button key={r.s} aria-pressed={range === r.s} onClick={() => setRange(r.s)}>
                        {r.label}
                      </button>
                    ))}
                  </div>
                  <span className="faint" style={{ fontSize: "var(--fs-sm)" }}>
                    Replays recorded history through this rule. Nothing is acted on.
                  </span>
                </div>
                {btError && <div className="tone-danger" style={{ fontSize: "var(--fs-sm)" }}>{btError}</div>}
                {bt && <BacktestView bt={bt} />}
              </div>
            </div>
          ) : (
            <div className="empty">
              <div className="empty-inner">
                <p>Select a rule to edit it.</p>
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}

function BacktestView({ bt }: { bt: { r: BacktestResult; range: number; at: number } }) {
  const { r, range, at } = bt;
  const end = r.to_ms || at;
  const start = r.from_ms || end - range * 1000;
  const span = Math.max(1, end - start);
  const label = RANGES.find((x) => x.s === range)?.label ?? `${range / 3600} h`;
  const fired = useMemo(() => r.firings.filter((f) => !f.undo), [r]);
  // One episode = the rule's first step on a process; later steps belong to it.
  const n = useMemo(() => fired.filter((f) => f.step === 0).length || fired.length, [fired]);
  const steps = fired.length;
  const procs = useMemo(() => new Set(fired.map((f) => f.proc.id.pid)).size, [fired]);
  const what = (f: BacktestResult["firings"][number]) =>
    (f.undo ? "Undo " : "") + (f.action ? describeAction(f.action) : "Notify");
  return (
    <>
      <div className="backtest-head">
        <span className="verdict">
          {n === 0 ? `Would not have fired in the last ${label}` : `Would have fired ${n === 1 ? "once" : `${n} times`} in the last ${label}`}
        </span>
        <span className="faint num" style={{ fontSize: "var(--fs-sm)" }}>
          {n > 0 && `${steps} ${steps === 1 ? "step" : "steps"} on ${procs} ${procs === 1 ? "process" : "processes"} · `}
          {fmtInt(r.evaluated_samples)} samples
          {r.processes ? ` from ${fmtInt(r.processes)} processes` : ""} replayed
        </span>
      </div>
      <div className="timeline" role="img" aria-label={`${n} firings over the last ${label}`}>
        {r.firings.map((f, i) => (
          <span
            key={i}
            className={f.undo ? "tick undo" : "tick"}
            style={{ left: `${Math.min(100, Math.max(0, ((f.ts_ms - start) / span) * 100))}%` }}
            title={`${fmtClock(f.ts_ms)} · ${f.proc.name} (${f.proc.id.pid}) · ${what(f)}${f.reason ? ` · ${f.reason}` : ""}`}
          />
        ))}
        <span className="axis first">{fmtClock(start).slice(0, 5)}</span>
        <span className="axis" style={{ left: "50%" }}>
          {fmtClock(start + span / 2).slice(0, 5)}
        </span>
        <span className="axis last">now</span>
      </div>
      {r.coverage_note && <div className="faint" style={{ fontSize: "var(--fs-xs)" }}>{r.coverage_note}</div>}
      {r.firings.length > 0 && (
        <ul className="plist" style={{ maxHeight: 110 }}>
          {r.firings.slice(-8).reverse().map((f, i) => (
            <li key={i}>
              <span className="n">
                <span className="faint num">{fmtClock(f.ts_ms)}</span>&nbsp;&nbsp;{f.proc.name}{" "}
                <span className="faint num">{f.proc.id.pid}</span>
              </span>
              <span />
              <span title={f.reason}>{what(f)}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function RulesUnavailable() {
  return (
    <>
      <header className="toolbar">
        <h1>Rules</h1>
      </header>
      <div className="empty">
        <div className="empty-inner">
          <span className="icon-ring">
            <ScrollText size={18} />
          </span>
          <h2>This jabzd has no rules engine yet</h2>
          <p>
            Rules watch for a condition, such as a browser holding more than 2 GiB for 30 seconds, then renice,
            freeze or stop it in steps, and undo the steps when the condition clears.
          </p>
          <p className="faint" style={{ fontSize: "var(--fs-sm)" }}>
            Update jabzd to a build with rules support; everything else works as usual.
          </p>
        </div>
      </div>
    </>
  );
}
