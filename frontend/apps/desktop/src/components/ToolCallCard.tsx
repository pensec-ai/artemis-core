import { useState } from "react";
import clsx from "clsx";
import type { TranscriptItem } from "../hooks/useAgentSession";

type Tool = Extract<TranscriptItem, { kind: "tool" }>;

export function ToolCallCard({ tool }: { tool: Tool }) {
  const [open, setOpen] = useState(false);

  const dot =
    tool.status === "ok"
      ? "bg-ok"
      : tool.status === "error"
        ? "bg-err"
        : tool.status === "needs_approval"
          ? "bg-warn"
          : "bg-accent animate-pulse";

  const statusLabel =
    tool.status === "running"
      ? "Running…"
      : tool.status === "needs_approval"
        ? "Awaiting approval"
        : tool.status === "ok"
          ? "Done"
          : "Failed";

  return (
    <div className="my-1 border border-bg-3 rounded bg-bg-1 text-2xs">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="w-full flex items-center gap-2 px-2 py-1.5 text-left"
      >
        <span className={clsx("w-1.5 h-1.5 rounded-full shrink-0", dot)} />
        <span className="font-mono text-fg-0 truncate" title={tool.name}>{tool.name}</span>
        {tool.tier && <TierPill tier={tool.tier} />}
        <span className="text-fg-2 ml-auto whitespace-nowrap">{statusLabel}</span>
        <span className="text-fg-2" aria-hidden="true">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="px-2 pb-2 space-y-2 border-t border-bg-3">
          <div>
            <div className="text-fg-2 uppercase tracking-wide mt-1 mb-0.5">Arguments</div>
            <pre className="font-mono bg-bg-0 border border-bg-3 rounded p-1.5 overflow-auto max-h-40 whitespace-pre-wrap break-all">
              {JSON.stringify(tool.args, null, 2)}
            </pre>
          </div>
          {tool.summary && (
            <div>
              <div className="text-fg-2 uppercase tracking-wide mb-0.5">Result</div>
              <pre className="font-mono bg-bg-0 border border-bg-3 rounded p-1.5 overflow-auto max-h-40 whitespace-pre-wrap break-all">
                {tool.structured
                  ? JSON.stringify(tool.structured, null, 2)
                  : tool.summary}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TierPill({ tier }: { tier: string }) {
  const cls =
    tier === "critical" || tier === "high"
      ? "text-err border-err/60"
      : tier === "medium"
        ? "text-warn border-warn/60"
        : "text-ok border-ok/60";
  return (
    <span
      className={clsx(
        "px-1 border rounded uppercase tracking-wide text-[0.6rem]",
        cls,
      )}
    >
      {tier}
    </span>
  );
}
