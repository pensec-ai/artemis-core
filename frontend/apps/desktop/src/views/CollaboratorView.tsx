import { useEffect, useState } from "react";
import clsx from "clsx";
import {
  collaboratorApi,
  type CollaboratorMode,
  type CollaboratorPayload,
  type CollaboratorStatus,
  type Interaction,
} from "../api/collaborator";
import { DocsLink } from "../components/DocsLink";
import { formatDateTime, shortTime } from "../lib/time";

const MODES: { key: CollaboratorMode; label: string }[] = [
  { key: "local", label: "local" },
  { key: "hosted", label: "hosted" },
  { key: "self_hosted", label: "self-hosted" },
];

export function CollaboratorView() {
  // -- Status --------------------------------------------------------------
  const [status, setStatus] = useState<CollaboratorStatus | null>(null);
  const [statusErr, setStatusErr] = useState<string | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);

  // -- Config form ---------------------------------------------------------
  const [mode, setMode] = useState<CollaboratorMode>("local");
  const [baseUrl, setBaseUrl] = useState("");
  const [domain, setDomain] = useState("");
  const [pollUrl, setPollUrl] = useState("");
  const [token, setToken] = useState("");
  const [applyBusy, setApplyBusy] = useState(false);
  const [applyErr, setApplyErr] = useState<string | null>(null);

  // -- Payload -------------------------------------------------------------
  const [payload, setPayload] = useState<CollaboratorPayload | null>(null);
  const [genBusy, setGenBusy] = useState(false);
  const [genErr, setGenErr] = useState<string | null>(null);

  // -- Interactions --------------------------------------------------------
  const [interactions, setInteractions] = useState<Interaction[]>([]);
  const [pollBusy, setPollBusy] = useState(false);
  const [pollErr, setPollErr] = useState<string | null>(null);

  async function refreshStatus() {
    if (!collaboratorApi.inTauri) return;
    setStatusBusy(true);
    setStatusErr(null);
    try {
      const [s, recorded] = await Promise.all([
        collaboratorApi.status(),
        collaboratorApi.interactions(),
      ]);
      setStatus(s);
      setInteractions(recorded);
      // Keep the config radio in step with the active mode on first load.
      setMode((m) => (status == null ? (s.mode as CollaboratorMode) : m));
    } catch (e: unknown) {
      setStatusErr(String(e));
    } finally {
      setStatusBusy(false);
    }
  }

  useEffect(() => {
    refreshStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function applyConfig() {
    if (applyBusy) return;
    setApplyBusy(true);
    setApplyErr(null);
    try {
      const info = await collaboratorApi.configure({
        mode,
        baseUrl: mode === "hosted" ? baseUrl.trim() || undefined : undefined,
        domain: mode === "self_hosted" ? domain.trim() || undefined : undefined,
        pollUrl: mode === "self_hosted" ? pollUrl.trim() || undefined : undefined,
        token:
          mode === "hosted" || mode === "self_hosted"
            ? token.trim() || undefined
            : undefined,
      });
      // Fold the returned mode/health back into the status summary so the
      // header + warning banner update without a second round trip.
      setStatus((s) =>
        s
          ? { ...s, mode: info.mode, health: info.health, healthReason: info.healthReason }
          : {
              mode: info.mode,
              health: info.health,
              healthReason: info.healthReason,
              payloadsIssued: 0,
              interactionsSeen: 0,
            },
      );
    } catch (e: unknown) {
      setApplyErr(String(e));
    } finally {
      setApplyBusy(false);
    }
  }

  async function generate() {
    if (genBusy) return;
    setGenBusy(true);
    setGenErr(null);
    try {
      const p = await collaboratorApi.generate();
      setPayload(p);
      // Optimistically bump the issued counter.
      setStatus((s) => (s ? { ...s, payloadsIssued: s.payloadsIssued + 1 } : s));
    } catch (e: unknown) {
      setGenErr(String(e));
    } finally {
      setGenBusy(false);
    }
  }

  async function pollNow() {
    if (pollBusy) return;
    setPollBusy(true);
    setPollErr(null);
    try {
      const fresh = await collaboratorApi.poll();
      // Newest first; prepend so earlier interactions stay visible.
      const ids = new Set(fresh.map((i) => i.id));
      setInteractions((prev) => [...fresh, ...prev.filter((i) => !ids.has(i.id))]);
      if (fresh.length) {
        setStatus((s) =>
          s ? { ...s, interactionsSeen: s.interactionsSeen + fresh.length } : s,
        );
      }
    } catch (e: unknown) {
      setPollErr(String(e));
    } finally {
      setPollBusy(false);
    }
  }

  const activeMode = status?.mode ?? "local";
  const isLocal = activeMode === "local";

  return (
    <div className="h-full flex flex-col overflow-auto">
      {/* ---- Header ------------------------------------------------------ */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="font-semibold text-fg-0 uppercase tracking-wide text-2xs">
          Collaborator
        </span>
        <div className="flex items-center gap-1">
          <span className="text-fg-2">mode</span>
          <span className="text-fg-0 font-mono">{activeMode}</span>
        </div>
        <div className="flex items-center gap-1">
          <span className="text-fg-2">health</span>
          {status ? <HealthBadge health={status.health} /> : <span className="text-fg-2">—</span>}
        </div>
        {status?.healthReason && (
          <span className="text-fg-2 truncate max-w-[220px]" title={status.healthReason}>
            {status.healthReason}
          </span>
        )}
        <div className="ml-auto flex items-center gap-4 text-fg-2">
          <span>
            payloads <span className="text-fg-0 font-mono">{status?.payloadsIssued ?? "—"}</span>
          </span>
          <span>
            interactions <span className="text-fg-0 font-mono">{status?.interactionsSeen ?? "—"}</span>
          </span>
          <button
            onClick={refreshStatus}
            disabled={statusBusy}
            className="px-2 h-7 text-fg-1 hover:text-fg-0"
            title="Reload collaborator status"
          >
            {statusBusy ? "Refreshing…" : "Refresh"}
          </button>
          <DocsLink feature="collaborator" />
        </div>
        {statusErr && <span className="text-err truncate" title={statusErr}>{statusErr}</span>}
      </div>

      {/* Local-mode warning banner. */}
      {isLocal && (
        <div className="px-3 py-2 text-xs bg-warn/15 text-warn border-b border-warn/30">
          <span className="font-semibold uppercase tracking-wide text-2xs mr-2">Warning</span>
          Running in local mode — external out-of-band callbacks will not be
          detected. Switch to a hosted or self-hosted collaborator to catch
          interactions from the target.
        </div>
      )}

      {/* ---- Mode config ------------------------------------------------- */}
      <section className="p-3 border-b border-bg-3 flex flex-col gap-3">
        <div className="text-2xs uppercase tracking-wide text-fg-2">Mode</div>
        <div className="flex flex-wrap items-center gap-4">
          {MODES.map((m) => (
            <label key={m.key} className="flex items-center gap-1 text-xs text-fg-1">
              <input
                type="radio"
                name="collab-mode"
                checked={mode === m.key}
                onChange={() => setMode(m.key)}
              />
              {m.label}
            </label>
          ))}
        </div>

        {/* Mode-specific fields. */}
        {mode === "hosted" && (
          <div className="grid gap-3 sm:grid-cols-2 max-w-2xl">
            <Field label="Base URL" value={baseUrl} onChange={setBaseUrl} placeholder="https://oast.example.net" />
            <Field label="Token" value={token} onChange={setToken} placeholder="api token" />
          </div>
        )}
        {mode === "self_hosted" && (
          <div className="grid gap-3 sm:grid-cols-2 max-w-2xl">
            <Field label="Domain" value={domain} onChange={setDomain} placeholder="oast.mydomain.com" />
            <Field label="Poll URL" value={pollUrl} onChange={setPollUrl} placeholder="https://oast.mydomain.com/poll" />
            <Field label="Token" value={token} onChange={setToken} placeholder="polling token" />
          </div>
        )}
        {mode === "local" && (
          <p className="text-xs text-fg-2 max-w-2xl">
            Local mode serves callbacks on the loopback interface only — useful
            for wiring up and testing payloads, but it cannot observe
            interactions originating outside this machine.
          </p>
        )}

        <div className="flex items-center gap-4">
          <button
            onClick={applyConfig}
            disabled={applyBusy}
            className={clsx(
              "px-4 h-8 rounded text-xs font-medium border",
              applyBusy
                ? "bg-bg-2 text-fg-2 border-bg-3 cursor-default"
                : "bg-accent/20 text-accent border-accent/40 hover:bg-accent/30",
            )}
          >
            {applyBusy ? "Applying…" : "Apply"}
          </button>
          {applyErr && <span className="text-err text-xs" title={applyErr}>{applyErr}</span>}
        </div>
      </section>

      {/* ---- Payload generation ------------------------------------------ */}
      <section className="p-3 border-b border-bg-3 flex flex-col gap-3">
        <div className="flex items-center gap-3">
          <span className="text-2xs uppercase tracking-wide text-fg-2">Payload</span>
          <button
            onClick={generate}
            disabled={genBusy}
            className={clsx(
              "px-4 h-8 rounded text-xs font-medium border",
              genBusy
                ? "bg-bg-2 text-fg-2 border-bg-3 cursor-default"
                : "bg-accent/20 text-accent border-accent/40 hover:bg-accent/30",
            )}
          >
            {genBusy ? "Generating…" : "Generate payload"}
          </button>
          {genErr && <span className="text-err text-xs" title={genErr}>{genErr}</span>}
        </div>

        {payload ? (
          <div className="flex flex-col gap-1.5 max-w-3xl">
            <CopyRow label="host" value={payload.host} />
            <CopyRow label="HTTP URL" value={payload.httpUrl} />
            <CopyRow label="SMTP" value={payload.smtpAddr} />
            <div className="text-2xs text-fg-2 font-mono truncate" title={payload.cid}>
              cid: {payload.cid}
            </div>
          </div>
        ) : (
          <p className="text-xs text-fg-2">
            Generate a payload, then plant the host / URL / SMTP address in the
            target and poll for interactions.
          </p>
        )}
      </section>

      {/* ---- Interactions ------------------------------------------------ */}
      <section className="flex flex-col min-h-0 flex-1">
        <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
          <span className="text-2xs uppercase tracking-wide text-fg-2">Interactions</span>
          <button
            onClick={pollNow}
            disabled={pollBusy}
            className={clsx(
              "px-3 h-7 rounded text-xs font-medium border",
              pollBusy
                ? "bg-bg-2 text-fg-2 border-bg-3 cursor-default"
                : "bg-bg-2 text-fg-1 border-bg-3 hover:text-fg-0 hover:bg-bg-3",
            )}
          >
            {pollBusy ? "Polling…" : "Poll now"}
          </button>
          <span className="text-fg-2">
            {interactions.length} shown
          </span>
          {pollErr && <span className="text-err truncate" title={pollErr}>{pollErr}</span>}
        </div>

        <div
          className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1"
          style={{ gridTemplateColumns: INT_GRID }}
        >
          <div>Kind</div>
          <div>Source</div>
          <div>Time</div>
          <div>CID</div>
          <div>Query</div>
        </div>
        <div className="flex-1 overflow-auto bg-bg-0">
          {interactions.length === 0 ? (
            <div className="h-24 flex items-center justify-center text-fg-2 text-sm text-center px-6">
              {pollBusy ? "Polling…" : "No interactions yet — generate a payload and poll."}
            </div>
          ) : (
            interactions.map((it) => (
              <div
                key={it.id}
                className="grid gap-2 px-3 py-1 text-xs items-center border-b border-bg-2 text-fg-1 hover:bg-bg-2"
                style={{ gridTemplateColumns: INT_GRID }}
              >
                <div>
                  <KindBadge kind={it.kind} />
                </div>
                <div className="truncate font-mono text-fg-2" title={it.remoteAddr}>
                  {it.remoteAddr}
                </div>
                <div className="truncate text-fg-2" title={formatDateTime(it.receivedAt)}>
                  {shortTime(it.receivedAt)}
                </div>
                <div className="truncate font-mono text-fg-2" title={it.cid}>
                  {it.cid}
                </div>
                <div className="truncate font-mono text-fg-2" title={it.query ?? ""}>
                  {it.query ?? "—"}
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}

const INT_GRID = "80px 140px 90px 1fr 1fr";

function Field({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
}) {
  return (
    <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
      {label}
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        spellCheck={false}
        className="bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0"
      />
    </label>
  );
}

function CopyRow({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard unavailable — ignore */
    }
  }
  return (
    <div className="flex items-center gap-2">
      <span className="text-2xs uppercase tracking-wide text-fg-2 w-16 shrink-0">{label}</span>
      <input
        readOnly
        aria-label={label}
        value={value}
        className="bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 flex-1 min-w-0"
        onFocus={(e) => e.currentTarget.select()}
      />
      <button
        onClick={copy}
        className="px-2 h-7 rounded text-2xs border bg-bg-2 text-fg-1 border-bg-3 hover:text-fg-0 hover:bg-bg-3"
        aria-label={`Copy ${label}`}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function HealthBadge({ health }: { health: string }) {
  const h = health.toLowerCase();
  const cls =
    h === "ok"
      ? "bg-green-500/20 text-green-400 border-green-500/40"
      : h === "degraded"
        ? "bg-amber-400/20 text-amber-300 border-amber-400/40"
        : h === "local"
          ? "bg-slate-500/20 text-slate-300 border-slate-500/40"
          : "bg-red-500/20 text-red-400 border-red-500/40";
  return (
    <span className={clsx("px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide", cls)}>
      {health}
    </span>
  );
}

function KindBadge({ kind }: { kind: string }) {
  const k = kind.toLowerCase();
  const cls = k.includes("http")
    ? "bg-accent/20 text-accent border-accent/40"
    : k.includes("dns")
      ? "bg-blue-500/20 text-blue-300 border-blue-500/40"
      : k.includes("smtp")
        ? "bg-amber-400/20 text-amber-300 border-amber-400/40"
        : "bg-slate-500/20 text-slate-300 border-slate-500/40";
  return (
    <span className={clsx("px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide", cls)}>
      {kind}
    </span>
  );
}
