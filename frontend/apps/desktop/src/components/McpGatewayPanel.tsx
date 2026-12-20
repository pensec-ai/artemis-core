import { useEffect, useState } from "react";
import { api, type McpGatewayStatus } from "../ipc";
import { DocsLink } from "./DocsLink";
import { errorText } from "../lib/errorText";

export function McpGatewayPanel() {
  const [status, setStatus] = useState<McpGatewayStatus | null>(null);
  const [portInput, setPortInput] = useState<string>("7850");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [tokenCopied, setTokenCopied] = useState(false);

  useEffect(() => {
    api.mcpGatewayStatus().then(setStatus).catch(() => {});
  }, []);

  // Blank means 0, as the placeholder says.
  const port = portInput.trim() || "0";
  const portValid = /^\d+$/.test(port) && Number(port) <= 65535;

  async function start() {
    if (!portValid) return;
    setBusy(true);
    setErr(null);
    try {
      const s = await api.mcpGatewayStart(Number(port));
      setStatus(s);
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    setErr(null);
    try {
      const s = await api.mcpGatewayStop();
      setStatus(s);
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyUrl() {
    if (!status?.url) return;
    await navigator.clipboard.writeText(status.url);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }

  async function copyToken() {
    if (!status?.token) return;
    await navigator.clipboard.writeText(status.token);
    setTokenCopied(true);
    setTimeout(() => setTokenCopied(false), 1200);
  }

  return (
    <section>
      <h2 className="text-fg-0 text-sm font-semibold mb-2">MCP gateway (Streamable HTTP)</h2>
      <p className="text-xs text-fg-1 max-w-2xl mb-3">
        Lets AI clients on this computer, such as Claude Code or Cursor, use
        the Artemis tools. High-risk tools, such as{" "}
        <code className="font-mono">intruder.launch</code>, ask for your
        approval before they run.
      </p>
      <div className="flex items-center gap-2 mb-2">
        <label htmlFor="mcp-port" className="text-xs text-fg-2">Port</label>
        <input
          id="mcp-port"
          aria-invalid={!portValid}
          aria-describedby={portValid ? undefined : "mcp-port-error"}
          value={portInput}
          onChange={(e) => setPortInput(e.target.value)}
          disabled={status?.running || busy}
          placeholder="0 (random)"
          className="w-20 px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
        />
        {!status?.running ? (
          <button
            onClick={start}
            disabled={busy || !portValid}
            className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-50"
          >
            {busy ? "Starting…" : "Start gateway"}
          </button>
        ) : (
          <button
            onClick={stop}
            disabled={busy}
            className="px-3 h-7 text-xs text-err border border-err/60 rounded hover:bg-err/15 disabled:opacity-50"
          >
            {busy ? "Stopping…" : "Stop gateway"}
          </button>
        )}
      </div>
      {!portValid && (
        <p id="mcp-port-error" className="text-xs text-err mb-2">
          Enter a port from 1 to 65535, or 0 for a random port.
        </p>
      )}
      {status?.running && status.url && (
        <div className="text-xs text-fg-1 mb-2">
          <span className="text-fg-2">URL</span>{" "}
          <code className="font-mono text-fg-0">{status.url}</code>{" "}
          <button
            onClick={copyUrl}
            aria-label="Copy URL"
            className="ml-1 text-fg-2 hover:text-fg-0 underline"
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      )}
      {status?.running && status.token && (
        <div className="text-xs text-fg-1 mb-2">
          <span className="text-fg-2">Bearer token</span>{" "}
          <code className="font-mono text-fg-0">{status.token}</code>{" "}
          <button
            onClick={copyToken}
            aria-label="Copy bearer token"
            className="ml-1 text-fg-2 hover:text-fg-0 underline"
          >
            {tokenCopied ? "Copied" : "Copy"}
          </button>
          <p className="text-2xs text-fg-2 mt-1">
            Send as <code className="font-mono">Authorization: Bearer &lt;token&gt;</code>{" "}
            on every request. Requests without it get 401.
          </p>
        </div>
      )}
      {err && (
        <p className="text-xs text-err">{err}</p>
      )}
      <p className="text-2xs text-fg-2 max-w-2xl">
        Only this computer can connect. Add the URL and the bearer token to
        your client's MCP configuration. <DocsLink label="Documentation" />
      </p>
    </section>
  );
}
