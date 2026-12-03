import { invoke } from "@tauri-apps/api/core";
import type {
  Action,
  ActionResult,
  AuditEntry,
  AuditQueryParams,
  BacktestResult,
  ConnStatus,
  GuiError,
  Impact,
  ProcessDetail,
  ProcId,
  RuleDetail,
  RulePutResult,
  RuleRef,
  RuleSummary,
  Sample,
  Snapshot,
  UndoToken,
} from "./types";

/** Normalises whatever a rejected invoke carries into a GuiError. */
export function asGuiError(e: unknown): GuiError {
  if (e && typeof e === "object" && "code" in e && "message" in e) return e as GuiError;
  return { code: "internal", message: String(e) };
}

/** False in a plain browser (`npm run dev`), where a synthetic backend stands in. */
export const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    if (!inTauri) {
      const { mockInvoke } = await import("./mock");
      return (await mockInvoke(cmd, args)) as T;
    }
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw asGuiError(e);
  }
}

export const api = {
  status: () => call<ConnStatus>("connection_status"),
  themeOverride: () => call<string | null>("theme_override"),
  setVisible: (visible: boolean) => call<void>("set_visible", { visible }),
  snapshot: () => call<Snapshot>("snapshot_get"),
  detail: (target: ProcId) => call<ProcessDetail>("process_detail", { target }),
  history: (target: ProcId, rangeS: number) =>
    call<Sample[]>("process_history", { target, rangeS }),
  preview: (target: ProcId, action: Action) => call<Impact>("action_preview", { target, action }),
  run: (target: ProcId, action: Action, dryRun = false) =>
    call<ActionResult>("action_run", { target, action, dryRun }),
  undo: (undoToken: UndoToken) => call<ActionResult>("action_undo", { undoToken }),
  undoList: () => call<UndoToken[]>("action_undo_list"),
  rulesList: () => call<RuleSummary[]>("rules_list"),
  rulesGet: (name: string) => call<RuleDetail>("rules_get", { name }),
  rulesPut: (toml: string) => call<RulePutResult>("rules_put", { toml }),
  rulesDelete: (name: string) => call<unknown>("rules_delete", { name }),
  rulesEnable: (name: string, enabled: boolean) => call<unknown>("rules_enable", { name, enabled }),
  rulesBacktest: (rule: RuleRef, rangeS: number) =>
    call<BacktestResult>("rules_backtest", { rule, rangeS }),
  audit: (params: AuditQueryParams) => call<AuditEntry[]>("audit_query", { params }),
};
