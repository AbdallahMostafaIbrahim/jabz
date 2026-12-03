import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle, Info, X, XCircle } from "./icons";
import { dismissToast, pushToast, toastStore, useStore, type Toast } from "../lib/store";
import { api } from "../lib/api";
import { describeOutcome } from "../lib/format";

const ICON = {
  success: CheckCircle,
  danger: XCircle,
  warning: AlertTriangle,
  info: Info,
};

export function Toasts() {
  const toasts = useStore(toastStore);

  // Ctrl+Z undoes the newest undoable action while its toast is visible.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "z") return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA") return;
      const t = [...toastStore.get()].reverse().find((x) => x.undo);
      if (!t) return;
      e.preventDefault();
      document.getElementById(`undo-${t.id}`)?.click();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="toasts" role="region" aria-label="Notifications" aria-live="polite">
      {toasts.map((t) => (
        <ToastView key={t.id} t={t} />
      ))}
    </div>
  );
}

function ToastView({ t }: { t: Toast }) {
  const [busy, setBusy] = useState(false);
  const Icon = ICON[t.tone];
  const remaining = Math.max(0, t.until - Date.now());

  const undo = async () => {
    if (!t.undo) return;
    setBusy(true);
    try {
      const r = await undoToken(t.undo);
      dismissToast(t.id);
      pushToast({ tone: "success", title: "Undone", detail: describeOutcome(r.outcome) });
    } catch (e) {
      dismissToast(t.id);
      pushToast({ tone: "danger", title: "Undo failed", detail: (e as { message?: string }).message });
    }
  };

  return (
    <div className="toast" role={t.tone === "danger" ? "alert" : "status"}>
      <Icon size={16} className={`t-icon tone-icon-${t.tone}`} aria-hidden />
      <div className="t-title">{t.title}</div>
      <div className="t-actions">
        {t.undo && (
          <button id={`undo-${t.id}`} className="btn sm" onClick={undo} disabled={busy} title="Undo (Ctrl+Z)">
            Undo
          </button>
        )}
        <button className="btn sm ghost icon" onClick={() => dismissToast(t.id)} aria-label="Dismiss">
          <X size={14} aria-hidden />
        </button>
      </div>
      {t.detail && <div className="t-detail">{t.detail}</div>}
      {t.undo && <div className="t-timer" style={{ width: "100%", animationDuration: `${remaining}ms` }} />}
    </div>
  );
}

function undoToken(token: NonNullable<Toast["undo"]>) {
  return api.undo(token);
}
