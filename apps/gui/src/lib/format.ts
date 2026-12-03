import type { Action, ActionOutcome, AuditResult, ProtectedReason } from "./types";

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

export function fmtBytes(n: number | null | undefined): string {
  if (n == null) return "–";
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  const digits = i === 0 ? 0 : v < 10 ? 1 : 0;
  return `${v.toFixed(digits)} ${UNITS[i]}`;
}

export function fmtPct(n: number): string {
  if (n < 0.05) return "0.0";
  return n < 100 ? n.toFixed(1) : n.toFixed(0);
}

const CLOCK = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const DAY = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short" });
const INT = new Intl.NumberFormat(undefined);

export function fmtClock(ms: number): string {
  return CLOCK.format(ms);
}

export function fmtInt(n: number): string {
  return INT.format(n);
}

export function fmtDay(ms: number): string {
  const d = new Date(ms);
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return "Today";
  const y = new Date(today);
  y.setDate(today.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return "Yesterday";
  return DAY.format(d);
}

export function fmtDuration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return rm ? `${h} h ${rm} min` : `${h} h`;
}

export function fmtAge(startedMs: number, nowMs: number): string {
  const s = Math.max(0, Math.floor((nowMs - startedMs) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d`;
}

export const STATE_LABEL: Record<string, string> = {
  R: "Running",
  S: "Sleeping",
  D: "Disk wait",
  T: "Stopped",
  t: "Traced",
  Z: "Zombie",
  X: "Dead",
  I: "Idle",
  P: "Parked",
};

export const PROTECTED_LABEL: Record<ProtectedReason, string> = {
  init: "init (PID 1)",
  kernel_thread: "kernel thread",
  jabzd: "the Jabz daemon",
  jabzd_ancestor: "an ancestor of the Jabz daemon",
  session_leader: "your session leader",
  display_server: "display server or compositor",
  user_manager: "user service manager",
  message_bus: "D-Bus message bus",
  ssh_daemon: "SSH daemon",
  system_daemon: "core systemd daemon",
  config: "protected in the configuration",
};

/** Short description of an action, e.g. "Renice to 10". */
export function describeAction(a: Action): string {
  switch (a.kind) {
    case "signal":
      if (a.signal === "TERM")
        return a.escalate_after_ms
          ? `Terminate, kill after ${fmtDuration(a.escalate_after_ms)}`
          : "Terminate";
      if (a.signal === "KILL") return "Kill";
      return `Send SIG${a.signal}`;
    case "kill_tree":
      return a.signal === "KILL" ? "Kill tree" : "Terminate tree";
    case "renice":
      return `Renice to ${a.nice}`;
    case "ionice":
      return `I/O priority ${a.class.replace("_", " ")}${a.level != null ? ` ${a.level}` : ""}`;
    case "affinity":
      return `Pin to CPU ${a.cpus.join(", ")}`;
    case "freeze":
      return `Freeze for ${fmtDuration(a.thaw_after_ms ?? 300_000)}`;
    case "thaw":
      return "Thaw";
  }
}

export function describeOutcome(o: ActionOutcome): string {
  switch (o.kind) {
    case "delivered":
      return "Signal delivered";
    case "exited":
      return `Exited after ${fmtDuration(o.after_ms)}`;
    case "escalated":
      return o.exited ? "Did not exit; killed" : "Did not exit; KILL sent";
    case "applied":
      return "Applied";
    case "frozen":
      return `Frozen until ${fmtClock(o.thaw_at_ms)}`;
    case "tree_signaled":
      return `${o.signaled} signalled${o.gone ? `, ${o.gone} already gone` : ""}`;
    case "dry_run":
      return "Dry run";
  }
}

/** Daemon messages name processes as pid@start_time; people only need the PID. */
export function cleanMessage(m: string): string {
  return m.replace(/\b(\d+)@\d+\b/g, "$1");
}

export function describeResult(r: AuditResult): string {
  if (r.status === "ok") return describeOutcome(r.outcome);
  return cleanMessage(r.error.message);
}

export const plural = (n: number, one: string, many = `${one}es`) =>
  `${n} ${n === 1 ? one : many}`;
export const processes = (n: number) => plural(n, "process");
