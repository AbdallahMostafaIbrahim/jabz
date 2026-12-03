// Browser-only stand-in for the Tauri backend, used when the frontend runs
// outside Tauri (`npm run dev` in a plain browser) so layouts can be checked
// without a daemon. The data is synthetic; the Tauri build never loads this.
import type {
  Action,
  AuditEntry,
  Impact,
  ProcBrief,
  ProcInfo,
  ProcessDetail,
  Sample,
  Snapshot,
} from "./types";

const NAMES = [
  "systemd", "bash", "code", "node", "firefox", "Isolated Web Co", "pipewire", "wireplumber",
  "gnome-shell", "Xwayland", "cargo", "rustc", "rust-analyzer", "sleep", "python3", "postgres",
  "dockerd", "containerd", "sshd", "tmux: server", "zsh", "vim", "chrome", "slack", "spotify",
];

let seed = 7;
const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);

const BOOT = Date.now() - 6 * 3600_000;
const procs: ProcInfo[] = [];
function add(pid: number, ppid: number, name: string, extra: Partial<ProcInfo> = {}) {
  procs.push({
    id: { pid, start_time: 1000 + pid },
    ppid,
    pgrp: pid,
    session: pid,
    uid: 1000,
    user: "jabz",
    comm: name.slice(0, 15),
    name,
    cmdline: `/usr/bin/${name} --flag value`,
    state: "S",
    nice: 0,
    priority: 20,
    num_threads: 1 + Math.floor(rnd() * 12),
    cpu_pct: rnd() < 0.8 ? rnd() * 0.6 : rnd() * 30,
    rss: Math.floor((rnd() * 300 + 2) * 1024 * 1024),
    vms: Math.floor((rnd() * 3000 + 20) * 1024 * 1024),
    io_read_bps: rnd() * 2e5,
    io_write_bps: rnd() * 1e5,
    fd_count: Math.floor(rnd() * 80),
    cgroup: `/user.slice/user-1000.slice/user@1000.service/app.slice/${name}.service`,
    unit: rnd() < 0.5 ? `${name}.service` : null,
    started_at_ms: BOOT + pid * 3000,
    is_kernel_thread: false,
    ...extra,
  });
}
add(1, 0, "systemd", { user: "root", uid: 0, protected: "init" });
add(812, 1, "systemd", { cmdline: "/usr/lib/systemd/systemd --user", protected: "user_manager" });
add(900, 812, "gnome-shell", { protected: "display_server", cpu_pct: 4.2, rss: 412 * 1024 ** 2 });
let pid = 1000;
for (let i = 0; i < 420; i++) {
  const parent = i < 30 ? 812 : procs[Math.floor(rnd() * procs.length)].id.pid;
  add(pid, parent, NAMES[Math.floor(rnd() * NAMES.length)]);
  pid += 1 + Math.floor(rnd() * 20);
}
add(7001, 812, "bash");
add(7002, 7001, "sleep", { cmdline: "sleep 1000" });
add(7003, 7001, "sleep", { cmdline: "sleep 1000" });
add(7004, 7001, "sleep", { cmdline: "sleep 1000" });

function snapshot(): Snapshot {
  for (const p of procs) {
    p.cpu_pct = Math.max(0, p.cpu_pct + (rnd() - 0.5) * 0.8);
    p.rss = Math.max(1 << 20, p.rss + Math.floor((rnd() - 0.5) * 200_000));
  }
  const used = procs.reduce((s, p) => s + p.rss, 0);
  return {
    ts_ms: Date.now(),
    cpu_count: 16,
    mem_total: 16 * 1024 ** 3,
    mem_available: 16 * 1024 ** 3 - used / 6,
    cpu_busy_pct: 9 + rnd() * 4,
    procs: procs.map((p) => ({ ...p })),
  };
}

const brief = (p: ProcInfo): ProcBrief => ({ id: p.id, name: p.name, uid: p.uid, user: p.user, rss: p.rss });
const find = (pid: number) => procs.find((p) => p.id.pid === pid);
const kids = (pid: number) => procs.filter((p) => p.ppid === pid);
function descendants(pid: number): ProcInfo[] {
  return kids(pid).flatMap((k) => [k, ...descendants(k.id.pid)]);
}

const audit: AuditEntry[] = [];
let auditId = 40;

export async function mockInvoke(cmd: string, args: Record<string, unknown> = {}): Promise<unknown> {
  await new Promise((r) => setTimeout(r, 60));
  const target = args.target as { pid: number } | undefined;
  const p = target ? find(target.pid) : undefined;
  switch (cmd) {
    case "connection_status":
      return {
        state: "connected",
        socket: "/run/user/1000/jabz/jabzd.sock",
        hello: { server_version: "0.1.0", protocol: 1, uid: 1000, is_admin: false, mode: "user" },
      };
    case "set_visible":
      return null;
    case "theme_override":
      return new URLSearchParams(location.search).get("theme");
    case "snapshot_get":
      return snapshot();
    case "process_detail": {
      if (!p) throw { code: "gone", message: "process exited" };
      return {
        info: p,
        cmdline: p.cmdline.split(" "),
        environ_count: 42,
        fds: p.fd_count,
        cgroup: p.cgroup,
        unit: p.unit,
        children: kids(p.id.pid).map((k) => k.id),
        history: [],
      } satisfies ProcessDetail;
    }
    case "process_history": {
      if (!p) return [];
      const out: Sample[] = [];
      const now = Date.now();
      for (let i = 600; i > 0; i--)
        out.push({
          ts_ms: now - i * 1000,
          cpu_pct: Math.max(0, p.cpu_pct + Math.sin(i / 30) * 2 + (rnd() - 0.5)),
          rss: p.rss + Math.floor(Math.sin(i / 80) * 4e6),
        });
      return out;
    }
    case "action_preview": {
      if (!p) throw { code: "gone", message: "process exited" };
      const a = args.action as Action;
      const tree = a.kind === "kill_tree";
      const targets = tree ? [p, ...descendants(p.id.pid)] : [p];
      const destructive =
        (a.kind === "signal" || a.kind === "kill_tree") && ["TERM", "KILL"].includes(a.signal);
      const prot = targets.filter((t) => t.protected);
      return {
        targets: targets.map(brief),
        orphans: destructive && !tree ? kids(p.id.pid).map(brief) : [],
        protected: prot.map((t) => ({ proc: brief(t), reason: t.protected! })),
        service_restart: destructive && p.unit ? p.unit : null,
        mem_freed: destructive ? targets.reduce((s, t) => s + t.rss, 0) : 0,
        reversible: !destructive,
        allowed: prot.length === 0,
        refusal: prot.length
          ? { code: "protected", message: `PID ${prot[0].id.pid} is protected (${prot[0].protected})` }
          : undefined,
        warnings: [],
      } satisfies Impact;
    }
    case "action_run": {
      if (!p) throw { code: "gone", message: "process exited" };
      const a = args.action as Action;
      const id = ++auditId;
      if (a.kind === "freeze") p.state = "T";
      if (a.kind === "thaw") p.state = "S";
      const entry: AuditEntry = {
        id,
        ts_ms: Date.now(),
        actor: { uid: 1000, name: "jabz", via: "gui" },
        action: a,
        target: brief(p),
        result: { status: "ok", outcome: a.kind === "freeze" ? { kind: "frozen", thaw_at_ms: Date.now() + 300_000 } : { kind: "applied" } },
        dry_run: false,
      };
      audit.unshift(entry);
      const undo =
        a.kind === "freeze" || a.kind === "renice"
          ? { id: `u${id}`, target: p.id, restore: a.kind === "freeze" ? { kind: "thaw" } : { kind: "renice", nice: 0 }, audit_id: id }
          : undefined;
      return { audit_id: id, outcome: entry.result.status === "ok" ? entry.result.outcome : { kind: "applied" }, undo };
    }
    case "action_undo":
      return { audit_id: ++auditId, outcome: { kind: "applied" } };
    case "action_undo_list":
      return [];
    case "rules_list":
      if (!location.search.includes("rules"))
        throw { code: "unimplemented", message: "rules.list is not implemented yet" };
      return [
        { name: "browser memory hog", enabled: true, dry_run: false, system: false },
        { name: "runaway build", enabled: false, dry_run: true, system: false },
      ];
    case "rules_get":
      return `[[rule]]\nname = "${args.name}"\nenabled = true\ndry_run = false\nmatch = { name = "firefox|chrome", exclude_protected = true }\nwhen = { metric = "rss", op = ">", value = "2GiB", for = "30s" }\ncooldown = "5m"\nactions = [\n  { after = "0s",  do = "renice", nice = 10 },\n  { after = "60s", do = "freeze", thaw_after = "2m" },\n]\nundo_when_clear = true\n`;
    case "rules_backtest": {
      const now = Date.now();
      const f = [0.12, 0.31, 0.33, 0.58, 0.81, 0.83, 0.84].map((x) => ({
        ts_ms: now - (1 - x) * (args.rangeS as number) * 1000,
        proc: brief(procs[10]),
        action: { kind: "renice", nice: 10 } as Action,
      }));
      return { firings: f, evaluated_samples: 214_380 };
    }
    case "audit_query":
      return audit;
    default:
      throw { code: "unknown_method", message: cmd };
  }
}

/** Pushes a synthetic snapshot every second. */
export function mockLive(onSnapshot: (s: Snapshot) => void) {
  window.setInterval(() => onSnapshot(snapshot()), 1000);
}
