import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import { decodedArgs } from "../lib/decodedArgs";
import { Dialog } from "./Dialog";

export type Tier = "low" | "medium" | "high";

export interface ApprovalRequest {
  /** Opaque id the host uses to resolve the gateway. */
  id: string;
  /** Namespaced tool name, e.g. `"intruder.launch"`. */
  tool: string;
  tier: Tier;
  /** Who's asking: `"mcp"` for an external harness, `"agent"` for Arti,
   *  `"scheduler"` for a scheduled run, `"ipc"` for a Tauri command. */
  source: string;
  /** Client manifest string (`"cursor/0.42"`, `"claude-desktop/0.7"`, …), or
   *  the schedule's name for a scheduled run. */
  client: string;
  args: unknown;
}

/** How long a new request ignores answers, so a click or key press meant for
 *  the previous one cannot answer it. */
export const ANSWER_DELAY_MS = 500;

// Written here rather than taken from the tool's own description, which a
// plugin controls.
const TOOL_EFFECTS: Record<string, string> = {
  "repeater.send": "Sends a request to the target.",
  "intruder.launch": "Sends many requests to the target.",
  "macros.replay": "Sends the recorded requests again.",
  "scanner.active_scan": "Sends attack requests to the target.",
  "scanner.schedule": "Schedules scans that send attack requests to the target.",
  "crawler.start": "Sends requests to every page it finds on the target.",
  "discovery.run": "Sends many requests to look for hidden content.",
  "scope.set": "Changes which hosts Artemis may send requests to.",
  "plugins.load": "Loads a plugin, which may run code on this computer.",
  "collaborator.configure": "Changes the server that receives callbacks.",
  "intercept.forward": "Releases a held message, with any edits shown below.",
  "intercept.ws_forward": "Releases a held WebSocket message, with any edits shown below.",
  "proxy.clear_history": "Deletes the captured proxy history.",
  "workspace.export": "Writes the workspace to a file.",
  "workspace.import": "Writes the contents of a workspace file to a folder.",
};

function toolEffect(tool: string, tier: Tier): string {
  return (
    TOOL_EFFECTS[tool] ??
    (tier === "high"
      ? "Can send traffic, change or delete data, or run code."
      : "Can change Artemis settings or project data.")
  );
}

function requester(source: string, client: string): string {
  if (source === "agent") return "Arti";
  // The client names itself, so always say that it is external.
  if (source === "mcp") return client ? `MCP client ${client}` : "An MCP client";
  if (source === "scheduler") return `Schedule “${client}”`;
  return "Artemis";
}

/** Render with `key={request.id}` so each request starts fresh. */
export function ApprovalModal({
  request,
  waiting = 0,
  onDecide,
}: {
  request: ApprovalRequest;
  /** Further requests queued behind this one. */
  waiting?: number;
  onDecide: (approved: boolean) => void;
}) {
  const denyRef = useRef<HTMLButtonElement>(null);
  const [ready, setReady] = useState(false);
  const answered = useRef(false);

  useEffect(() => {
    const t = window.setTimeout(() => setReady(true), ANSWER_DELAY_MS);
    return () => window.clearTimeout(t);
  }, []);

  function decide(approved: boolean) {
    if (!ready || answered.current) return;
    answered.current = true;
    onDecide(approved);
  }

  const high = request.tier === "high";
  const argsPretty =
    typeof request.args === "string" ? request.args : JSON.stringify(request.args, null, 2);

  return (
    <Dialog
      labelledBy="approval-modal-title"
      onClose={() => decide(false)}
      initialFocus={denyRef}
      alwaysOnTop
      closeOnBackdrop={false}
      className="w-[min(560px,95vw)]"
    >
      <div className="px-4 py-3 border-b border-bg-3 flex items-center gap-3">
        <TierPill tier={request.tier} />
        <h2
          id="approval-modal-title"
          className="text-fg-0 text-sm font-semibold truncate"
          title={request.tool}
        >
          Allow <span className="font-mono">{request.tool}</span>?
        </h2>
        {waiting > 0 && (
          <span className="ml-auto shrink-0 text-2xs text-fg-2">{waiting} more waiting</span>
        )}
      </div>

      <div className="px-4 py-3 space-y-3 text-sm text-fg-1 overflow-auto">
        <p className={high ? "text-warn" : undefined}>{toolEffect(request.tool, request.tier)}</p>
        <p className="break-words">
          <span className="text-fg-2">Requested by</span>{" "}
          <span className="text-fg-0">{requester(request.source, request.client)}</span>
        </p>
        {decodedArgs(request.args).map((arg, i) => (
          <div key={i}>
            <div className="text-2xs text-fg-2 uppercase tracking-wide mb-1">
              {arg.name} (decoded)
            </div>
            <pre
              aria-label={`${arg.name} (decoded)`}
              className="font-mono text-2xs text-fg-0 bg-bg-0 border border-bg-3 rounded p-2 max-h-56 overflow-auto whitespace-pre-wrap break-all"
            >
              {arg.text ?? `Binary data, ${arg.size.toLocaleString()} bytes`}
            </pre>
          </div>
        ))}
        <div>
          <div className="text-2xs text-fg-2 uppercase tracking-wide mb-1">Arguments</div>
          <pre className="font-mono text-2xs bg-bg-0 border border-bg-3 rounded p-2 max-h-56 overflow-auto whitespace-pre-wrap break-all">
            {argsPretty}
          </pre>
        </div>
      </div>

      <div className="px-4 py-3 flex justify-end gap-2 border-t border-bg-3">
        <button
          ref={denyRef}
          onClick={() => decide(false)}
          className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0 hover:border-fg-2"
        >
          Deny
        </button>
        <button
          onClick={() => decide(true)}
          disabled={!ready}
          className={clsx(
            "px-3 h-7 text-xs rounded border disabled:opacity-40",
            high
              ? "text-err border-err/60 hover:bg-err/15"
              : "text-fg-0 border-accent hover:bg-accent/15",
          )}
        >
          Allow once
        </button>
      </div>
    </Dialog>
  );
}

function TierPill({ tier }: { tier: Tier }) {
  const classes =
    tier === "high"
      ? "text-err border-err/60"
      : tier === "medium"
        ? "text-warn border-warn/60"
        : "text-ok border-ok/60";
  return (
    <span
      className={clsx(
        "inline-flex items-center justify-center px-2 h-5 text-2xs font-mono uppercase tracking-wide border rounded",
        classes,
      )}
    >
      {tier}
    </span>
  );
}
