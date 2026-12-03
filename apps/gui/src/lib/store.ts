import { useSyncExternalStore } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, inTauri } from "./api";
import { describeAction } from "./format";
import type {
  Alert,
  AuditEntry,
  ConnStatus,
  RuleFiring,
  Snapshot,
  UndoToken,
} from "./types";

export interface Store<T> {
  get: () => T;
  set: (v: T) => void;
  subscribe: (f: () => void) => () => void;
}

export function createStore<T>(initial: T): Store<T> {
  let value = initial;
  const subs = new Set<() => void>();
  return {
    get: () => value,
    set: (v) => {
      value = v;
      subs.forEach((f) => f());
    },
    subscribe: (f) => {
      subs.add(f);
      return () => subs.delete(f);
    },
  };
}

export function useStore<T>(s: Store<T>): T {
  return useSyncExternalStore(s.subscribe, s.get);
}

export const snapshotStore = createStore<Snapshot | null>(null);
export const statusStore = createStore<ConnStatus>({ state: "connecting" });
/** Newest first; audit entries pushed since the app started. */
export const liveAuditStore = createStore<AuditEntry[]>([]);

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

export interface Toast {
  id: number;
  tone: "info" | "success" | "warning" | "danger";
  title: string;
  detail?: string;
  undo?: UndoToken;
  /** ms since epoch when the toast dismisses itself. */
  until: number;
}

export const toastStore = createStore<Toast[]>([]);
let toastSeq = 1;

export function pushToast(t: Omit<Toast, "id" | "until">, ms = 6000): number {
  const id = toastSeq++;
  const toast: Toast = { ...t, id, until: Date.now() + ms };
  toastStore.set([...toastStore.get(), toast].slice(-4));
  window.setTimeout(() => dismissToast(id), ms);
  return id;
}

export function dismissToast(id: number) {
  toastStore.set(toastStore.get().filter((t) => t.id !== id));
}

// ---------------------------------------------------------------------------
// Wiring to the Tauri side
// ---------------------------------------------------------------------------

let started = false;

export async function startLive() {
  if (started) return;
  started = true;
  if (!inTauri) {
    const { mockLive } = await import("./mock");
    statusStore.set(await api.status());
    snapshotStore.set(await api.snapshot());
    mockLive((s) => snapshotStore.set(s));
    return;
  }
  // A hidden window gets no snapshots (the Rust side holds the latest back),
  // so it does no layout or painting until it is shown again.
  const reportVisibility = () => {
    api.setVisible(document.visibilityState === "visible").catch(() => {});
  };
  document.addEventListener("visibilitychange", reportVisibility);
  reportVisibility();
  await listen<ConnStatus>("jabz://status", (e) => statusStore.set(e.payload));
  await listen<Snapshot>("jabz://snapshot", (e) => snapshotStore.set(e.payload));
  await listen<AuditEntry>("jabz://audit", (e) => {
    liveAuditStore.set([e.payload, ...liveAuditStore.get()].slice(0, 500));
  });
  await listen<RuleFiring>("jabz://rule_firing", (e) => {
    const f = e.payload;
    // A notify step also arrives as an alert, which shows its own toast.
    if (!f.action) return;
    const what = `${f.undo ? "Undid " : ""}${describeAction(f.action)}`;
    pushToast({
      tone: f.error ? "danger" : "info",
      title: `Rule "${f.rule}"${f.dry_run ? " (dry run)" : ""}`,
      detail: `${what} on ${f.proc.name} (${f.proc.id.pid})${f.error ? `: ${f.error.message}` : f.reason ? ` · ${f.reason}` : ""}`,
    });
  });
  await listen<Alert>("jabz://alert", (e) => {
    const a = e.payload;
    pushToast({
      tone: a.level === "warning" ? "warning" : "info",
      title: a.rule ? `Rule "${a.rule}"` : "Alert",
      detail: a.message,
    });
  });
  // Events emitted before the listeners existed are lost: catch up.
  try {
    statusStore.set(await api.status());
  } catch {
    /* keep "connecting" */
  }
  try {
    if (!snapshotStore.get()) snapshotStore.set(await api.snapshot());
  } catch {
    /* daemon down: status says so */
  }
}
