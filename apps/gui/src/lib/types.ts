// Mirror of crates/jabz-core/src/protocol.rs (wire protocol v1). Keep in sync.

export interface ProcId {
  pid: number;
  start_time: number;
}

export type ProtectedReason =
  | "init"
  | "kernel_thread"
  | "jabzd"
  | "jabzd_ancestor"
  | "session_leader"
  | "display_server"
  | "user_manager"
  | "message_bus"
  | "ssh_daemon"
  | "system_daemon"
  | "config";

export interface ProcInfo {
  id: ProcId;
  ppid: number;
  pgrp: number;
  session: number;
  uid: number;
  user: string;
  comm: string;
  name: string;
  cmdline: string;
  state: string;
  nice: number;
  priority: number;
  num_threads: number;
  cpu_pct: number;
  rss: number;
  vms: number;
  io_read_bps: number | null;
  io_write_bps: number | null;
  fd_count: number | null;
  cgroup: string | null;
  unit: string | null;
  started_at_ms: number;
  is_kernel_thread: boolean;
  protected?: ProtectedReason;
}

export interface Snapshot {
  ts_ms: number;
  cpu_count: number;
  mem_total: number;
  mem_available: number;
  cpu_busy_pct: number;
  procs: ProcInfo[];
}

export interface ProcBrief {
  id: ProcId;
  name: string;
  uid: number;
  user: string;
  rss: number;
}

export interface Sample {
  ts_ms: number;
  cpu_pct: number;
  rss: number;
}

export type Signal = "HUP" | "INT" | "QUIT" | "KILL" | "USR1" | "USR2" | "TERM" | "CONT" | "STOP";
export type IoClass = "none" | "realtime" | "best_effort" | "idle";

export type Action =
  | { kind: "signal"; signal: Signal; escalate_after_ms?: number }
  | { kind: "renice"; nice: number }
  | { kind: "ionice"; class: IoClass; level?: number }
  | { kind: "affinity"; cpus: number[] }
  | { kind: "freeze"; thaw_after_ms?: number }
  | { kind: "thaw" }
  | { kind: "kill_tree"; signal: Signal };

export type UndoAction =
  | { kind: "renice"; nice: number }
  | { kind: "ionice"; class: IoClass; level: number }
  | { kind: "affinity"; cpus: number[] }
  | { kind: "thaw" };

export interface UndoToken {
  id: string;
  target: ProcId;
  restore: UndoAction;
  audit_id: number;
  expires_at_ms?: number;
}

export type ActionOutcome =
  | { kind: "delivered" }
  | { kind: "exited"; after_ms: number }
  | { kind: "escalated"; after_ms: number; exited: boolean }
  | { kind: "applied" }
  | { kind: "frozen"; thaw_at_ms: number }
  | { kind: "tree_signaled"; signaled: number; gone: number }
  | { kind: "dry_run" };

export interface ActionResult {
  audit_id: number;
  outcome: ActionOutcome;
  undo?: UndoToken;
}

export type ErrorCode =
  | "bad_request"
  | "unsupported_version"
  | "unknown_method"
  | "invalid_params"
  | "gone"
  | "protected"
  | "forbidden"
  | "not_found"
  | "failed"
  | "internal"
  | "unimplemented"
  | "busy";

export interface RpcError {
  code: ErrorCode;
  message: string;
  data?: unknown;
}

export interface ProtectedHit {
  proc: ProcBrief;
  reason: ProtectedReason;
}

export interface Impact {
  targets: ProcBrief[];
  orphans: ProcBrief[];
  protected: ProtectedHit[];
  service_restart: string | null;
  mem_freed: number;
  reversible: boolean;
  allowed: boolean;
  refusal?: RpcError;
  warnings: string[];
}

/** "cli", "gui", "rule:<name>", or anything else verbatim. */
export type Via = string;

export interface Actor {
  uid: number;
  name: string;
  via: Via;
}

export type AuditResult =
  | { status: "ok"; outcome: ActionOutcome }
  | { status: "refused"; error: RpcError }
  | { status: "failed"; error: RpcError };

export interface AuditEntry {
  id: number;
  ts_ms: number;
  actor: Actor;
  action: Action;
  target: ProcBrief;
  result: AuditResult;
  dry_run: boolean;
  undo_of?: number;
}

export interface RuleFiring {
  rule: string;
  ts_ms: number;
  proc: ProcBrief;
  /** null for a notify step. */
  action: Action | null;
  dry_run: boolean;
  /** 0-based index into the rule's actions. */
  step: number;
  /** This firing reverts step `step` because the condition cleared. */
  undo: boolean;
  /** e.g. "rss 2.3GiB > 2GiB for 30s". */
  reason: string;
  message?: string;
  audit_id?: number;
  error?: RpcError;
}

export type AlertLevel = "info" | "warning";

export interface Alert {
  ts_ms: number;
  level: AlertLevel;
  message: string;
  proc?: ProcBrief;
  rule?: string;
}

export type Mode = "system" | "user";

export interface HelloResult {
  server_version: string;
  protocol: number;
  uid: number;
  is_admin: boolean;
  mode: Mode;
}

export interface ProcessDetail {
  info: ProcInfo;
  cmdline: string[];
  environ_count: number | null;
  fds: number | null;
  cgroup: string | null;
  unit: string | null;
  children: ProcId[];
  history: Sample[];
}

export type RuleRef = { name: string } | { inline: string };

export interface BacktestFiring {
  ts_ms: number;
  proc: ProcBrief;
  action: Action | null;
  rule: string;
  step: number;
  undo: boolean;
  reason: string;
}

export interface BacktestResult {
  firings: BacktestFiring[];
  evaluated_samples: number;
  rules: string[];
  from_ms: number;
  to_ms: number;
  processes: number;
  coverage_note: string;
}

export interface RuleSummary {
  name: string;
  enabled: boolean;
  dry_run: boolean;
  system: boolean;
  description?: string;
  /** e.g. "rss > 2GiB for 30s → notify, renice 10, +60s freeze". */
  summary: string;
  file?: string;
  /** Processes currently pending, firing or clearing. */
  active: number;
  /** Steps fired since the daemon started. */
  fired: number;
  last_fired_ms?: number;
  /** Why the file could not be loaded. */
  error?: string;
}

/** A validation problem in a rule file (`error.data.issues` of rules.put). */
export interface RuleIssue {
  line?: number;
  column?: number;
  rule?: string;
  field?: string;
  message: string;
}

export interface RulePutResult {
  ok: boolean;
  rules: RuleSummary[];
  warnings: RuleIssue[];
}

export type RulePhase = "pending" | "firing" | "clearing" | "cooldown";

export interface RuleTarget {
  proc: ProcBrief;
  phase: RulePhase;
  since_ms: number;
  steps_fired: number;
}

/** `rules.get` result. `spec` is the parsed rule (shape in protocol.rs: RuleSpec). */
export interface RuleDetail {
  summary: RuleSummary;
  spec?: unknown;
  toml: string;
  targets: RuleTarget[];
}

export interface AuditQueryParams {
  since_ms?: number;
  limit?: number;
  actor?: string;
}

/** Connection state emitted by the Tauri side (`jabz://status`). */
export type ConnStatus =
  | { state: "connecting" }
  | { state: "connected"; hello: HelloResult; socket: string }
  | { state: "disconnected"; error: string; retry_in_ms: number };

/** Error rejected by every command: an RpcError or a transport error. */
export interface GuiError {
  code: ErrorCode | "disconnected" | "protocol";
  message: string;
  data?: unknown;
}

export const procKey = (id: ProcId): string => `${id.pid}@${id.start_time}`;
