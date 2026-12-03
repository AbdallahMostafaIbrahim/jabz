import { useEffect, useState } from "react";
import { Activity, ListTree, ScrollText } from "./components/icons";
import { useStore, statusStore, snapshotStore } from "./lib/store";
import { ProcessesView } from "./views/Processes";
import { RulesView } from "./views/Rules";
import { ActivityView } from "./views/Activity";
import { DaemonDown } from "./components/DaemonDown";
import { Toasts } from "./components/Toasts";
import { isTyping } from "./lib/keys";

type View = "processes" | "rules" | "activity";

const NAV: { id: View; label: string; icon: typeof ListTree; key: string }[] = [
  { id: "processes", label: "Processes", icon: ListTree, key: "1" },
  { id: "rules", label: "Rules", icon: ScrollText, key: "2" },
  { id: "activity", label: "Activity", icon: Activity, key: "3" },
];

export function App() {
  const [view, setView] = useState<View>("processes");
  const status = useStore(statusStore);
  const snapshot = useStore(snapshotStore);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (isTyping(e) || e.ctrlKey || e.metaKey || e.altKey) return;
      const item = NAV.find((n) => n.key === e.key);
      if (item && !document.querySelector(".scrim")) {
        e.preventDefault();
        setView(item.id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const connected = status.state === "connected";
  const hello = status.state === "connected" ? status.hello : null;

  return (
    <div className="app">
      <aside className="rail" aria-label="Sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden>
            JZ
          </span>
          Jabz
        </div>
        <nav className="nav" aria-label="Screens">
          {NAV.map((n) => (
            <button
              key={n.id}
              className="nav-item"
              aria-current={view === n.id ? "page" : undefined}
              onClick={() => setView(n.id)}
            >
              <n.icon size={16} strokeWidth={1.75} aria-hidden />
              {n.label}
              <kbd className="kbd-hint" aria-hidden>
                {n.key}
              </kbd>
            </button>
          ))}
        </nav>
        <div className="rail-foot" aria-live="polite">
          <div className="conn">
            <span className={`dot ${connected ? "ok" : status.state === "disconnected" ? "bad" : ""}`} />
            {connected ? "Connected" : status.state === "connecting" ? "Connecting" : "Not connected"}
          </div>
          {hello && (
            <div className="faint">
              jabzd {hello.server_version} · {hello.mode === "user" ? "user mode" : "system"}
              {hello.is_admin ? " · admin" : ""}
            </div>
          )}
          {!hello && <div className="faint">Daemon: jabzd</div>}
        </div>
      </aside>

      <main className="main">
        {!connected && !snapshot ? (
          <DaemonDown status={status} />
        ) : view === "processes" ? (
          <ProcessesView snapshot={snapshot} connected={connected} />
        ) : view === "rules" ? (
          <RulesView connected={connected} />
        ) : (
          <ActivityView connected={connected} />
        )}
      </main>
      <Toasts />
    </div>
  );
}
