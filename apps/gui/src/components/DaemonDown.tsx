import { useState } from "react";
import { Copy, Check, Unplug, Loader } from "./icons";
import type { ConnStatus } from "../lib/types";

const START_CMD = "jabzd --user";

export function DaemonDown({ status }: { status: ConnStatus }) {
  const [copied, setCopied] = useState(false);

  if (status.state === "connecting") {
    return (
      <div className="empty" role="status">
        <div className="empty-inner">
          <span className="icon-ring">
            <Loader size={18} strokeWidth={1.75} aria-hidden />
          </span>
          <h2>Connecting to jabzd</h2>
        </div>
      </div>
    );
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(START_CMD);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable: the text is selectable */
    }
  };

  const retry =
    status.state === "disconnected" ? Math.max(1, Math.round(status.retry_in_ms / 1000)) : 1;

  return (
    <div className="empty" role="status" aria-live="polite">
      <div className="empty-inner">
        <span className="icon-ring">
          <Unplug size={18} strokeWidth={1.75} aria-hidden />
        </span>
        <h2>The jabzd daemon is not running</h2>
        <p>Jabz reads processes and runs actions through jabzd. Start it in a terminal:</p>
        <span className="codeline">
          {START_CMD}
          <button className="btn sm ghost" onClick={copy} aria-label="Copy command">
            {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
            {copied ? "Copied" : "Copy"}
          </button>
        </span>
        <p className="faint" style={{ fontSize: "var(--fs-sm)" }}>
          or run it as a service with <span className="mono">systemctl --user start jabzd</span>.
          <br />
          Retrying every {retry} s.
        </p>
      </div>
    </div>
  );
}
