import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createColumnHelper,
  getCoreRowModel,
  useReactTable,
  type SortingState,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp, Lock, Search, Snowflake, Unplug } from "../components/icons";
import type { ProcInfo, Snapshot } from "../lib/types";
import { procKey } from "../lib/types";
import { fmtBytes, fmtPct, PROTECTED_LABEL, STATE_LABEL } from "../lib/format";
import { isTyping } from "../lib/keys";
import { DetailDrawer } from "../components/DetailDrawer";
import { ActionSheet, type SheetKind } from "../components/ActionSheet";

/** One table row: a process plus its depth when the tree is shown. */
interface Row {
  key: string;
  p: ProcInfo;
  depth: number;
}

type ColId = "name" | "pid" | "user" | "cpu" | "mem" | "threads" | "state" | "unit";

const col = createColumnHelper<Row>();
const COLUMNS = [
  col.accessor((r) => r.p.name, { id: "name", header: "Name" }),
  col.accessor((r) => r.p.id.pid, { id: "pid", header: "PID" }),
  col.accessor((r) => r.p.user, { id: "user", header: "User" }),
  col.accessor((r) => r.p.cpu_pct, { id: "cpu", header: "CPU %" }),
  col.accessor((r) => r.p.rss, { id: "mem", header: "Memory" }),
  col.accessor((r) => r.p.num_threads, { id: "threads", header: "Threads" }),
  col.accessor((r) => r.p.state, { id: "state", header: "State" }),
  col.accessor((r) => r.p.unit ?? "", { id: "unit", header: "Unit" }),
];

const WIDTH: Record<ColId, string> = {
  name: "minmax(180px, 1.5fr)",
  pid: "72px",
  user: "minmax(90px, 140px)",
  cpu: "70px",
  mem: "86px",
  threads: "70px",
  state: "88px",
  unit: "minmax(140px, 1.4fr)",
};
const ROW_H = 26;
const RIGHT = new Set<ColId>(["pid", "cpu", "mem", "threads"]);
/** Columns that start descending when first clicked (big numbers first). */
const DESC_FIRST = new Set<ColId>(["cpu", "mem", "threads"]);

function compare(a: ProcInfo, b: ProcInfo, id: ColId): number {
  switch (id) {
    case "name":
      return a.name.localeCompare(b.name) || a.id.pid - b.id.pid;
    case "pid":
      return a.id.pid - b.id.pid;
    case "user":
      return a.user.localeCompare(b.user) || a.id.pid - b.id.pid;
    case "cpu":
      return a.cpu_pct - b.cpu_pct || b.id.pid - a.id.pid;
    case "mem":
      return a.rss - b.rss || b.id.pid - a.id.pid;
    case "threads":
      return a.num_threads - b.num_threads;
    case "state":
      return a.state.localeCompare(b.state);
    case "unit":
      return (a.unit ?? "~").localeCompare(b.unit ?? "~");
  }
}

function matches(p: ProcInfo, q: string): boolean {
  if (!q) return true;
  if (String(p.id.pid) === q) return true;
  return (
    p.name.toLowerCase().includes(q) ||
    p.cmdline.toLowerCase().includes(q) ||
    p.user.toLowerCase().includes(q) ||
    (p.unit ?? "").toLowerCase().includes(q)
  );
}

function buildRows(procs: ProcInfo[], q: string, tree: boolean, sort: SortingState): Row[] {
  const s = sort[0];
  const id = (s?.id ?? "cpu") as ColId;
  const dir = s?.desc ? -1 : 1;
  const cmp = (a: ProcInfo, b: ProcInfo) => dir * compare(a, b, id);

  if (!tree) {
    return procs
      .filter((p) => matches(p, q))
      .sort(cmp)
      .map((p) => ({ key: procKey(p.id), p, depth: 0 }));
  }

  const byPid = new Map<number, ProcInfo>();
  for (const p of procs) byPid.set(p.id.pid, p);
  const kids = new Map<number, ProcInfo[]>();
  const roots: ProcInfo[] = [];
  for (const p of procs) {
    if (p.ppid !== p.id.pid && byPid.has(p.ppid)) {
      const list = kids.get(p.ppid);
      if (list) list.push(p);
      else kids.set(p.ppid, [p]);
    } else roots.push(p);
  }

  // With a search, keep matches and their ancestors.
  let keep: Set<number> | null = null;
  if (q) {
    keep = new Set();
    for (const p of procs) {
      if (!matches(p, q)) continue;
      let cur: ProcInfo | undefined = p;
      let guard = 0;
      while (cur && !keep.has(cur.id.pid) && guard++ < 512) {
        keep.add(cur.id.pid);
        cur = cur.ppid !== cur.id.pid ? byPid.get(cur.ppid) : undefined;
      }
    }
  }

  const out: Row[] = [];
  const walk = (list: ProcInfo[], depth: number) => {
    const visible = (keep ? list.filter((p) => keep!.has(p.id.pid)) : list).sort(cmp);
    for (const p of visible) {
      out.push({ key: procKey(p.id), p, depth });
      const children = kids.get(p.id.pid);
      if (children && depth < 64) walk(children, depth + 1);
    }
  };
  walk(roots, 0);
  return out;
}

// ---------------------------------------------------------------------------

interface RowProps {
  row: Row;
  top: number;
  selected: boolean;
  cols: ColId[];
  grid: string;
  onPick: (key: string) => void;
}

const ProcRow = memo(
  function ProcRow({ row, top, selected, cols, grid, onPick }: RowProps) {
    const p = row.p;
    // Stripe by list position, not DOM order (virtual rows are recycled).
    const odd = Math.round(top / ROW_H) % 2 === 1;
    return (
      <div
        className={odd ? "tr odd" : "tr"}
        role="row"
        aria-selected={selected}
        style={{ transform: `translateY(${top}px)`, gridTemplateColumns: grid }}
        onMouseDown={() => onPick(row.key)}
      >
        {cols.map((c) => (
          <Cell key={c} c={c} p={p} depth={row.depth} />
        ))}
      </div>
    );
  },
  (a, b) =>
    a.top === b.top &&
    a.selected === b.selected &&
    a.grid === b.grid &&
    a.cols === b.cols &&
    a.row.key === b.row.key &&
    a.row.depth === b.row.depth &&
    a.row.p.cpu_pct === b.row.p.cpu_pct &&
    a.row.p.rss === b.row.p.rss &&
    a.row.p.state === b.row.p.state &&
    a.row.p.num_threads === b.row.p.num_threads &&
    a.row.p.name === b.row.p.name &&
    a.row.p.unit === b.row.p.unit &&
    a.row.p.protected === b.row.p.protected,
);

function Cell({ c, p, depth }: { c: ColId; p: ProcInfo; depth: number }) {
  switch (c) {
    case "name":
      return (
        <div className="td name" role="gridcell" title={p.cmdline || p.name}>
          {depth > 0 && <span className="tree-indent" style={{ width: depth * 16 }} aria-hidden />}
          <span className="label">{p.name}</span>
          {p.protected && (
            <Lock
              size={11}
              strokeWidth={2}
              className="lock"
              aria-label={`Protected: ${PROTECTED_LABEL[p.protected]}`}
            />
          )}
        </div>
      );
    case "pid":
      return <div className="td right faint" role="gridcell">{p.id.pid}</div>;
    case "user":
      return <div className="td muted" role="gridcell">{p.user}</div>;
    case "cpu":
      return (
        <div className={`td right${p.cpu_pct >= 50 ? " hot" : ""}`} role="gridcell">
          {fmtPct(p.cpu_pct)}
        </div>
      );
    case "mem":
      return <div className="td right" role="gridcell">{fmtBytes(p.rss)}</div>;
    case "threads":
      return <div className="td right muted" role="gridcell">{p.num_threads}</div>;
    case "state":
      return (
        <div className={`td state-${p.state}`} role="gridcell">
          {p.state === "T" ? (
            <>
              <Snowflake size={11} aria-hidden /> Frozen
            </>
          ) : (
            (STATE_LABEL[p.state] ?? p.state)
          )}
        </div>
      );
    case "unit":
      return (
        <div className="td faint" role="gridcell" title={p.cgroup ?? undefined}>
          {p.unit ?? "–"}
        </div>
      );
  }
}

// ---------------------------------------------------------------------------

export function ProcessesView({
  snapshot,
  connected,
}: {
  snapshot: Snapshot | null;
  connected: boolean;
}) {
  const [query, setQuery] = useState("");
  const [tree, setTree] = useState(false);
  const [sorting, setSorting] = useState<SortingState>([{ id: "cpu", desc: true }]);
  const [selected, setSelected] = useState<string | null>(null);
  const [sheet, setSheet] = useState<{ proc: ProcInfo; kind: SheetKind } | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);

  const procs = useMemo(
    () => (snapshot?.procs ?? []).filter((p) => !p.is_kernel_thread),
    [snapshot],
  );
  const kernelThreads = (snapshot?.procs.length ?? 0) - procs.length;
  const q = query.trim().toLowerCase();
  const rows = useMemo(() => buildRows(procs, q, tree, sorting), [procs, q, tree, sorting]);

  const byKey = useMemo(() => {
    const m = new Map<string, ProcInfo>();
    for (const p of snapshot?.procs ?? []) m.set(procKey(p.id), p);
    return m;
  }, [snapshot]);

  const selectedProc = selected ? (byKey.get(selected) ?? null) : null;
  const lastSelected = useRef<ProcInfo | null>(null);
  if (selectedProc) lastSelected.current = selectedProc;

  const drawerOpen = selected !== null;
  const cols: ColId[] = useMemo(
    () =>
      drawerOpen
        ? ["name", "pid", "user", "cpu", "mem", "state"]
        : ["name", "pid", "user", "cpu", "mem", "threads", "state", "unit"],
    [drawerOpen],
  );
  const grid = useMemo(() => cols.map((c) => WIDTH[c]).join(" "), [cols]);

  const table = useReactTable({
    data: rows,
    columns: COLUMNS,
    state: { sorting },
    onSortingChange: setSorting,
    manualSorting: true,
    enableSortingRemoval: false,
    sortDescFirst: false,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (r) => r.key,
  });

  const virt = useVirtualizer({
    count: rows.length,
    getScrollElement: () => bodyRef.current,
    estimateSize: () => ROW_H,
    overscan: 12,
  });

  const indexOf = useCallback((key: string | null) => rows.findIndex((r) => r.key === key), [rows]);

  const move = useCallback(
    (delta: number | "home" | "end") => {
      if (!rows.length) return;
      const cur = indexOf(selected);
      let next: number;
      if (delta === "home") next = 0;
      else if (delta === "end") next = rows.length - 1;
      else next = cur < 0 ? 0 : Math.min(rows.length - 1, Math.max(0, cur + delta));
      setSelected(rows[next].key);
      virt.scrollToIndex(next, { align: "auto" });
    },
    [rows, selected, indexOf, virt],
  );

  const openSheet = useCallback(
    (kind: SheetKind) => {
      const p = selectedProc;
      if (p) setSheet({ proc: p, kind });
    },
    [selectedProc],
  );

  // Keyboard: / search, t tree, arrows move, f/n/Del act, Esc closes.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (sheet) return;
      if (e.target === searchRef.current) {
        if (e.key === "Escape") {
          e.preventDefault();
          if (query) setQuery("");
          else searchRef.current?.blur();
        } else if (e.key === "ArrowDown" || e.key === "Enter") {
          e.preventDefault();
          bodyRef.current?.focus();
          // Leaving the search box selects the first match unless the current
          // selection is still visible. A filtered-out selection must not stay
          // the target of the next keyboard action.
          if (rows.length && (e.key === "Enter" || !selected || indexOf(selected) < 0)) {
            setSelected(rows[0].key);
            virt.scrollToIndex(0);
          }
        }
        return;
      }
      if (isTyping(e) || e.ctrlKey || e.metaKey || e.altKey) return;
      const k = e.key;
      if (k === "/") {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
      } else if (k === "t") {
        e.preventDefault();
        setTree((v) => !v);
      } else if (k === "ArrowDown" || k === "j") {
        e.preventDefault();
        move(1);
      } else if (k === "ArrowUp" || k === "k") {
        e.preventDefault();
        move(-1);
      } else if (k === "PageDown") {
        e.preventDefault();
        move(20);
      } else if (k === "PageUp") {
        e.preventDefault();
        move(-20);
      } else if (k === "Home") {
        e.preventDefault();
        move("home");
      } else if (k === "End") {
        e.preventDefault();
        move("end");
      } else if (k === "Escape" && selected) {
        e.preventDefault();
        setSelected(null);
      } else if (selectedProc && indexOf(selected) >= 0) {
        // Action keys only target a row that is visible in the table. (The
        // drawer's buttons still work, since the drawer names the process.)
        if (k === "f") openSheet(selectedProc.state === "T" ? "thaw" : "freeze");
        else if (k === "n") openSheet("renice");
        else if (k === "Delete" && e.shiftKey) openSheet("kill");
        else if (k === "Delete") openSheet("terminate");
        else return;
        e.preventDefault();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [sheet, query, selected, selectedProc, rows, move, openSheet, virt, indexOf]);

  const pick = useCallback((key: string) => {
    setSelected(key);
    bodyRef.current?.focus();
  }, []);

  const memUsed = snapshot ? snapshot.mem_total - snapshot.mem_available : 0;
  const memPct = snapshot && snapshot.mem_total ? (memUsed / snapshot.mem_total) * 100 : 0;
  const cpuPct = snapshot?.cpu_busy_pct ?? 0;

  return (
    <>
      <header className="toolbar">
        <h1>Processes</h1>
        <label className="field" style={{ width: 300 }}>
          <Search size={14} aria-hidden />
          <span className="sr-only">Search processes</span>
          <input
            ref={searchRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Name, command, user, unit or PID"
            spellCheck={false}
          />
          {!query && <kbd aria-hidden>/</kbd>}
        </label>
        <div className="seg" role="group" aria-label="Layout">
          <button aria-pressed={!tree} onClick={() => setTree(false)}>
            List
          </button>
          <button aria-pressed={tree} onClick={() => setTree(true)} title="Toggle with T">
            Tree
          </button>
        </div>
        <div className="spacer" />
        {!connected && (
          <span className="badge warn">
            <Unplug size={12} aria-hidden /> Reconnecting — data is stale
          </span>
        )}
      </header>

      <div className="proc-layout">
        <div className="table-wrap" role="grid" aria-rowcount={rows.length} aria-label="Processes">
          <div className="thead" role="row" style={{ gridTemplateColumns: grid }}>
            {table
              .getHeaderGroups()[0]
              .headers.filter((h) => cols.includes(h.column.id as ColId))
              .sort((a, b) => cols.indexOf(a.column.id as ColId) - cols.indexOf(b.column.id as ColId))
              .map((h) => {
                const id = h.column.id as ColId;
                const s = h.column.getIsSorted();
                return (
                  <button
                    key={h.id}
                    className={`th${RIGHT.has(id) ? " right" : ""}`}
                    role="columnheader"
                    aria-sort={s === "asc" ? "ascending" : s === "desc" ? "descending" : "none"}
                    onClick={() => {
                      const cur = sorting[0];
                      setSorting([
                        {
                          id,
                          desc: cur?.id === id ? !cur.desc : DESC_FIRST.has(id),
                        },
                      ]);
                    }}
                  >
                    {String(h.column.columnDef.header)}
                    {s === "asc" && <ArrowUp size={12} aria-hidden />}
                    {s === "desc" && <ArrowDown size={12} aria-hidden />}
                  </button>
                );
              })}
          </div>
          <div className="tbody" ref={bodyRef} tabIndex={0} aria-label="Process rows">
            {rows.length === 0 && snapshot && (
              <div className="empty">
                <div className="empty-inner">
                  <h2>No process matches “{query}”</h2>
                  <p>Search looks at the name, command line, user, systemd unit and PID.</p>
                  <button className="btn" onClick={() => setQuery("")}>
                    Clear search
                  </button>
                </div>
              </div>
            )}
            <div style={{ height: virt.getTotalSize(), position: "relative" }}>
              {virt.getVirtualItems().map((vi) => {
                const row = rows[vi.index];
                return (
                  <ProcRow
                    key={row.key}
                    row={row}
                    top={vi.start}
                    selected={row.key === selected}
                    cols={cols}
                    grid={grid}
                    onPick={pick}
                  />
                );
              })}
            </div>
          </div>
        </div>

        {drawerOpen && (
          <DetailDrawer
            key={selected}
            procKeyStr={selected}
            proc={selectedProc}
            lastKnown={lastSelected.current}
            snapshot={snapshot}
            byKey={byKey}
            onAction={(kind) => {
              const p = selectedProc;
              if (p) setSheet({ proc: p, kind });
            }}
            onSelect={(k) => {
              setSelected(k);
              const i = indexOf(k);
              if (i >= 0) virt.scrollToIndex(i, { align: "center" });
            }}
            onClose={() => setSelected(null)}
          />
        )}
      </div>

      <footer className="statusbar" aria-label="System totals">
        <span>
          <b className="num">{procs.length}</b> processes
          {q && (
            <>
              {" "}
              · <b className="num">{rows.length}</b> shown
            </>
          )}
        </span>
        <span title={`${snapshot?.cpu_count ?? 0} CPUs`}>
          <span className="meter" aria-hidden>
            <i style={{ width: `${Math.min(100, cpuPct)}%` }} />
          </span>
          CPU <b className="num">{cpuPct.toFixed(0)}%</b>
          <span className="faint"> of {snapshot?.cpu_count ?? 0} cores</span>
        </span>
        <span>
          <span className="meter" aria-hidden>
            <i style={{ width: `${memPct}%` }} />
          </span>
          Memory <b className="num">{fmtBytes(memUsed)}</b>
          <span className="faint"> of {fmtBytes(snapshot?.mem_total ?? 0)}</span>
        </span>
        <span className="spacer" />
        {kernelThreads > 0 && <span className="faint">{kernelThreads} kernel threads hidden</span>}
        {!drawerOpen && (
          <span className="faint hints">
            <kbd>/</kbd> search <kbd>T</kbd> tree <kbd>F</kbd> freeze <kbd>Del</kbd> terminate
          </span>
        )}
      </footer>

      {sheet && (
        <ActionSheet
          proc={sheet.proc}
          kind={sheet.kind}
          childCount={procs.filter((p) => p.ppid === sheet.proc.id.pid).length}
          onClose={() => {
            setSheet(null);
            bodyRef.current?.focus();
          }}
        />
      )}
    </>
  );
}
