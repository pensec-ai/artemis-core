import { useEffect, useState } from "react";
import clsx from "clsx";
import { api, type ExchangeBodies } from "../ipc";
import { SeverityBadge } from "../components/SeverityBadge";
import { Markdown } from "../components/Markdown";
import { formatDateTime } from "../lib/time";
import type { Evidence, Finding, FindingStatus } from "../api/findings";

const STATUS_ACTIONS: { status: FindingStatus; label: string; accent: string }[] = [
  { status: "confirmed", label: "Confirm", accent: "text-err border-err/60 hover:bg-err/15" },
  { status: "false_positive", label: "False positive", accent: "text-fg-1 border-bg-3 hover:bg-bg-2" },
  { status: "open", label: "Open", accent: "text-warn border-warn/60 hover:bg-warn/15" },
  { status: "fixed", label: "Fixed", accent: "text-ok border-ok/60 hover:bg-ok/15" },
];

type Props = {
  finding: Finding;
  busy: boolean;
  /** Why the last status change failed. */
  error?: string | null;
  onSetStatus: (status: FindingStatus) => void;
  onClose: () => void;
  onSendToAgent?: () => void;
};

export function FindingDetail({
  finding,
  busy,
  error,
  onSetStatus,
  onClose,
  onSendToAgent,
}: Props) {
  return (
    <div className="bg-bg-0 flex flex-col min-h-0 h-full">
      <div className="flex items-start gap-2 px-3 py-2 border-b border-bg-3 bg-bg-1">
        <SeverityBadge severity={finding.severity} />
        <div className="min-w-0">
          <div className="text-fg-0 text-sm font-semibold truncate" title={finding.name}>
            {finding.name}
          </div>
          <div className="text-2xs text-fg-2 font-mono truncate">
            {finding.scheme}://{finding.host}:{finding.port}
            {finding.path}
          </div>
        </div>
        <div className="ml-auto flex items-center gap-1">
          {onSendToAgent && (
            <button
              onClick={onSendToAgent}
              className="px-2 h-6 text-2xs text-accent border border-accent/50 rounded hover:bg-accent/15"
              title="Attach this finding to Arti"
              aria-label="Send finding to Arti"
            >
              Send to Arti
            </button>
          )}
          <button
            onClick={onClose}
            className="px-2 h-6 text-2xs text-fg-1 border border-bg-3 rounded hover:text-fg-0"
            title="Close detail"
            aria-label="Close detail"
          >
            ✕
          </button>
        </div>
      </div>

      {/* Triage status controls — the parent owns the optimistic update. */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-bg-3 bg-bg-1 text-2xs">
        <span className="uppercase tracking-wide text-fg-2">Status</span>
        <StatusPill status={finding.status} />
        <div className="ml-auto flex items-center gap-1">
          {STATUS_ACTIONS.map((a) => (
            <button
              key={a.status}
              onClick={() => onSetStatus(a.status)}
              disabled={busy || finding.status === a.status}
              className={clsx(
                "px-2 h-6 rounded border text-2xs disabled:opacity-40 disabled:cursor-default",
                a.accent,
              )}
            >
              {a.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="px-3 py-1.5 text-xs text-err border-b border-err/40 bg-err/10 break-words"
        >
          {error}
        </div>
      )}

      <div className="flex-1 min-h-0 overflow-auto px-3 py-2 space-y-3">
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-2xs">
          <Meta label="Rule" value={finding.rule_id} mono />
          <Meta label="Confidence" value={finding.confidence} />
          <Meta label="Insertion point" value={finding.insertion_point ?? "—"} mono />
          <Meta label="Source" value={finding.source} />
          <Meta label="First seen" value={formatDateTime(finding.first_seen)} mono />
          <Meta label="Last seen" value={formatDateTime(finding.last_seen)} mono />
        </dl>

        <section>
          <h4 className="text-2xs uppercase tracking-wide text-fg-2 mb-1">Detail</h4>
          {finding.detail ? (
            <Markdown text={finding.detail} className="text-xs text-fg-1 break-words" />
          ) : (
            <div className="text-xs text-fg-2">No detail provided.</div>
          )}
        </section>

        <section>
          <h4 className="text-2xs uppercase tracking-wide text-fg-2 mb-1">
            Evidence{finding.evidence.length > 0 ? ` (${finding.evidence.length})` : ""}
          </h4>
          {finding.evidence.length === 0 ? (
            <div className="text-2xs text-fg-2">No captured evidence.</div>
          ) : (
            <div className="space-y-2">
              {finding.evidence.map((ev, i) => (
                <EvidenceCard key={`${finding.id}:${i}`} evidence={ev} defaultOpen={i === 0} />
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function Meta({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <>
      <dt className="text-fg-2">{label}</dt>
      <dd className={clsx("text-fg-1 break-all", mono && "font-mono")}>{value}</dd>
    </>
  );
}

function EvidenceCard({ evidence, defaultOpen }: { evidence: Evidence; defaultOpen: boolean }) {
  const [requestOpen, setRequestOpen] = useState(defaultOpen);
  const [responseOpen, setResponseOpen] = useState(defaultOpen);
  const [exchange, setExchange] = useState<ExchangeBodies | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Evidence that carries its own messages shows exactly those. Otherwise the
  // linked exchange is loaded once a block is opened.
  const inline = !!(evidence.request_b64 || evidence.response_b64);
  const exchangeId = inline ? null : evidence.exchange_id;
  const pending = !!exchangeId && !exchange;
  const load = pending && (requestOpen || responseOpen);
  useEffect(() => {
    if (!exchangeId || !load) return;
    let cancelled = false;
    setErr(null);
    api
      .getExchange(exchangeId)
      .then((b) => {
        if (!cancelled) setExchange(b);
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [exchangeId, load]);

  const request = inline ? decodeB64(evidence.request_b64) : (exchange?.request ?? null);
  const response = inline ? decodeB64(evidence.response_b64) : (exchange?.response ?? null);

  return (
    <div className="border border-bg-3 rounded bg-bg-1">
      {(evidence.exchange_id || evidence.highlights.length > 0) && (
        <div className="px-2 py-1 border-b border-bg-3 text-2xs text-fg-2 flex items-center gap-2">
          {evidence.exchange_id && (
            <span className="font-mono" title={evidence.exchange_id}>
              exchange {evidence.exchange_id.slice(0, 8)}…
            </span>
          )}
          {evidence.highlights.length > 0 && (
            <span className="ml-auto">{evidence.highlights.length} highlight(s)</span>
          )}
        </div>
      )}
      {evidence.note && (
        <div className="px-2 py-1 text-2xs text-fg-1 border-b border-bg-3 last:border-b-0 break-words">
          {evidence.note}
        </div>
      )}
      {err && <div className="px-2 py-1 text-2xs text-err break-words">{err}</div>}
      {exchange && !request && !response && (
        <div className="px-2 py-1 text-2xs text-fg-2">Exchange is no longer in history.</div>
      )}
      {(request || pending) && (
        <EvidenceBody
          title="Request"
          body={request}
          truncated={exchange?.request_truncated ?? false}
          open={requestOpen}
          onToggle={() => setRequestOpen((o) => !o)}
        />
      )}
      {(response || pending) && (
        <EvidenceBody
          title="Response"
          body={response}
          truncated={exchange?.response_truncated ?? false}
          open={responseOpen}
          onToggle={() => setResponseOpen((o) => !o)}
        />
      )}
    </div>
  );
}

function EvidenceBody({
  title,
  body,
  truncated,
  open,
  onToggle,
}: {
  title: string;
  body: string | null;
  truncated: boolean;
  open: boolean;
  onToggle: () => void;
}) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    if (!body) return;
    try {
      await navigator.clipboard.writeText(body);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard unavailable */
    }
  }

  return (
    <div className="border-b border-bg-3 last:border-b-0">
      <div className="flex items-center gap-2 px-2 h-6 text-2xs text-fg-2">
        <button
          onClick={onToggle}
          aria-expanded={open}
          className="uppercase tracking-wide hover:text-fg-0"
        >
          <span aria-hidden="true">{open ? "▾" : "▸"}</span> {title}
        </button>
        {truncated && <span>truncated</span>}
        {body && (
          <button
            onClick={copy}
            aria-label={`Copy ${title.toLowerCase()}`}
            className="ml-auto hover:text-fg-0"
          >
            {copied ? "Copied" : "Copy"}
          </button>
        )}
      </div>
      {open && body && (
        <pre className="px-2 pb-2 pt-0.5 text-2xs font-mono whitespace-pre-wrap break-all max-h-56 overflow-auto text-fg-1">
          {body}
        </pre>
      )}
    </div>
  );
}

function StatusPill({ status }: { status: FindingStatus }) {
  const cls =
    status === "confirmed"
      ? "bg-err/20 text-err"
      : status === "fixed"
        ? "bg-ok/20 text-ok"
        : status === "false_positive"
          ? "bg-bg-3 text-fg-2"
          : "bg-warn/20 text-warn";
  return (
    <span className={clsx("px-1.5 h-5 inline-flex items-center rounded text-2xs uppercase tracking-wide", cls)}>
      {status.replace("_", " ")}
    </span>
  );
}

/** Base64-decode raw HTTP into a displayable string, tolerating binary bytes
 *  and malformed input (returns `null` so the caller can skip the pane). */
function decodeB64(b64: string | null): string | null {
  if (!b64) return null;
  try {
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}
