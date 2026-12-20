import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import {
  findingsApi,
  type Finding,
  type FindingStatus,
  type FindingSummary,
  type Severity,
} from "../api/findings";
import { SeverityBadge, SEVERITY_RANK } from "../components/SeverityBadge";
import { FindingDetail } from "./FindingDetail";
import { useNav } from "../context";
import { onProxyEvent } from "../ipc";
import { DocsLink } from "../components/DocsLink";
import { errorText } from "../lib/errorText";
import { formatDateTime, shortTime } from "../lib/time";

const SEVERITY_OPTIONS: Severity[] = ["info", "low", "medium", "high", "critical"];
const STATUS_OPTIONS: FindingStatus[] = ["open", "confirmed", "false_positive", "fixed"];

// Server-side `limit` for the initial fetch. The scanner can accumulate a lot
// of low-severity noise; this keeps the first paint bounded while still being
// plenty for a triage session.
const LIST_LIMIT = 500;

// Active scans (from Proxy, the agent or a schedule) file findings without a
// backend event, so the visible list is re-read on this interval.
const POLL_MS = 5_000;

export function IssuesView() {
  const { tab, pushAgentAttachment, findingsFocusId, clearFindingsFocus } = useNav();
  const [rows, setRows] = useState<FindingSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // Filters. `hostInput` is the live text box; `hostFilter` is the debounced
  // value actually sent to the backend so we don't refetch on every keystroke.
  const [minSeverity, setMinSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState<FindingStatus | "">("");
  const [hostInput, setHostInput] = useState("");
  const [hostFilter, setHostFilter] = useState("");

  const [refreshBump, setRefreshBump] = useState(0);
  // A background refresh leaves the loading indicator alone.
  const quietRef = useRef(false);
  const refreshQuietly = useCallback(() => {
    quietRef.current = true;
    setRefreshBump((n) => n + 1);
  }, []);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<Finding | null>(null);
  const [detailErr, setDetailErr] = useState<string | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);

  // Passive scanning toggle. The frozen contract has no "get current state"
  // command, only `scanner_passive_enable` which returns the new state, so we
  // track it locally and default to on (the scanner's usual default). The
  // toggle corrects it to whatever the backend reports.
  const [passiveEnabled, setPassiveEnabled] = useState(true);
  const [passiveBusy, setPassiveBusy] = useState(false);

  // Debounce the host text box into `hostFilter` (300ms).
  useEffect(() => {
    const t = window.setTimeout(() => setHostFilter(hostInput.trim()), 300);
    return () => window.clearTimeout(t);
  }, [hostInput]);

  // Passive checks (built-in and plugin) file findings shortly after each
  // proxied exchange completes; refetch then so the list stays live without a
  // manual refresh. Debounced so a burst of traffic causes one refetch.
  useEffect(() => {
    let timer: number | undefined;
    let unlisten: (() => void) | undefined;
    let disposed = false;
    onProxyEvent((e) => {
      if (e.type !== "exchange_complete") return;
      window.clearTimeout(timer);
      timer = window.setTimeout(refreshQuietly, 1500);
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      unlisten?.();
    };
  }, [refreshQuietly]);

  // Paused while a triage change is being saved, then re-read.
  const visible = tab === "issues";
  useEffect(() => {
    if (!visible || statusBusy) return;
    refreshQuietly();
    const timer = window.setInterval(refreshQuietly, POLL_MS);
    return () => window.clearInterval(timer);
  }, [visible, statusBusy, refreshQuietly]);

  // Fetch whenever a filter or the manual refresh changes. `cancelled` guards
  // against a slow response landing after a newer request (or unmount).
  useEffect(() => {
    if (!findingsApi.inTauri) return;
    let cancelled = false;
    if (!quietRef.current) setLoading(true);
    quietRef.current = false;
    setErr(null);
    findingsApi
      .list({
        minSeverity: minSeverity || undefined,
        hostContains: hostFilter || undefined,
        status: status || undefined,
        limit: LIST_LIMIT,
      })
      .then((list) => {
        if (!cancelled) setRows(list);
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(errorText(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [minSeverity, status, hostFilter, refreshBump]);

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      setDetailErr(null);
      return;
    }
    let cancelled = false;
    setDetail(null);
    setDetailErr(null);
    findingsApi
      .get(selectedId)
      .then((f) => {
        if (cancelled) return;
        if (f) setDetail(f);
        else setDetailErr("This finding no longer exists.");
      })
      .catch((e: unknown) => {
        if (!cancelled) setDetailErr(errorText(e));
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  useEffect(() => {
    if (!findingsFocusId) return;
    setSelectedId(findingsFocusId);
    refreshQuietly();
    clearFindingsFocus();
  }, [findingsFocusId, clearFindingsFocus, refreshQuietly]);

  function sendDetailToAgent() {
    if (!detail) return;
    pushAgentAttachment({
      key: `finding:${detail.id}`,
      kind: "finding",
      finding_id: detail.id,
      severity: detail.severity,
      title: detail.name,
      label: detail.name,
    });
  }

  // Sort Critical→Info, then most-recently-seen first within a severity.
  const sorted = useMemo(
    () =>
      [...rows].sort((a, b) => {
        const d = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
        if (d !== 0) return d;
        return b.last_seen.localeCompare(a.last_seen);
      }),
    [rows],
  );

  async function togglePassive() {
    if (passiveBusy) return;
    setPassiveBusy(true);
    try {
      const next = await findingsApi.passiveEnable(!passiveEnabled);
      setPassiveEnabled(next);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setPassiveBusy(false);
    }
  }

  // Optimistically apply a status change to both the detail panel and the
  // matching list row, then persist. Revert both on failure.
  async function setFindingStatus(next: FindingStatus) {
    if (!detail || statusBusy) return;
    const id = detail.id;
    const prev = detail.status;
    setStatusBusy(true);
    setDetailErr(null);
    setDetail((d) => (d ? { ...d, status: next } : d));
    setRows((list) => list.map((r) => (r.id === id ? { ...r, status: next } : r)));
    try {
      const ok = await findingsApi.setStatus(id, next);
      if (!ok) throw new Error("the finding no longer exists.");
    } catch (e: unknown) {
      // Revert.
      setDetail((d) => (d && d.id === id ? { ...d, status: prev } : d));
      setRows((list) => list.map((r) => (r.id === id ? { ...r, status: prev } : r)));
      setDetailErr(`Could not change the status: ${errorText(e)}`);
    } finally {
      setStatusBusy(false);
    }
  }

  const hasDetail = selectedId != null;
  const gridTemplateColumns = hasDetail ? COMPACT_GRID : GRID;

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar: title + filters + passive toggle + refresh. */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-0 font-semibold">Issues</span>
        <select
          value={minSeverity}
          onChange={(e) => setMinSeverity(e.target.value as Severity | "")}
          className="bg-bg-2 h-7 px-2 rounded text-xs"
          title="Minimum severity"
          aria-label="Minimum severity"
        >
          <option value="">all severities</option>
          {[...SEVERITY_OPTIONS].reverse().map((s) => (
            <option key={s} value={s}>
              {s}+
            </option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value as FindingStatus | "")}
          className="bg-bg-2 h-7 px-2 rounded text-xs"
          title="Status"
          aria-label="Status"
        >
          <option value="">any status</option>
          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s.replace("_", " ")}
            </option>
          ))}
        </select>
        <input
          value={hostInput}
          onChange={(e) => setHostInput(e.target.value)}
          placeholder="filter host"
          aria-label="Filter by host"
          className="bg-bg-2 px-2 h-7 rounded text-xs flex-1 min-w-[140px] font-mono"
        />
        <label className="flex items-center gap-1 text-fg-1" title="Toggle passive scanning">
          <input
            type="checkbox"
            checked={passiveEnabled}
            disabled={passiveBusy}
            onChange={togglePassive}
          />
          passive scanning
        </label>
        <button
          onClick={() => setRefreshBump((n) => n + 1)}
          className="px-2 h-7 text-fg-1 hover:text-fg-0"
          title="Reload findings"
        >
          Refresh
        </button>
        <span className="text-fg-2">
          {loading ? "loading…" : `${sorted.length} finding${sorted.length === 1 ? "" : "s"}`}
        </span>
        {err && <span className="text-err truncate" title={err}>{err}</span>}
        <DocsLink feature="scanner" className="ml-auto" />
      </div>

      <div
        className={clsx(
          "flex-1 min-h-0 grid gap-px bg-bg-3",
          hasDetail ? "grid-cols-[minmax(0,1fr)_minmax(360px,42%)]" : "grid-cols-1",
        )}
      >
        {/* Findings table. */}
        <div className="bg-bg-0 flex flex-col min-h-0">
          <div className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1"
            style={{ gridTemplateColumns }}
          >
            <div>Severity</div>
            <div>Name</div>
            <div>Host</div>
            <div>Path</div>
            {!hasDetail && <div>Insertion</div>}
            {!hasDetail && <div>Status</div>}
            <div>Last seen</div>
          </div>

          <div className="flex-1 overflow-auto">
            {sorted.length === 0 ? (
              <div className="m-auto h-full flex items-center justify-center text-fg-2 text-sm text-center px-6">
                {loading
                  ? "Loading findings…"
                  : rows.length === 0 && !hostFilter && !minSeverity && !status
                    ? "No findings yet — browse the target through the proxy or run an active scan."
                    : "No findings match the current filters."}
              </div>
            ) : (
              sorted.map((f) => (
                <div
                  key={f.id}
                  role="button"
                  tabIndex={0}
                  aria-pressed={selectedId === f.id}
                  onClick={() => setSelectedId(f.id)}
                  onKeyDown={(e) => {
                    if (e.key !== "Enter" && e.key !== " ") return;
                    e.preventDefault();
                    setSelectedId(f.id);
                  }}
                  className={clsx(
                    "grid gap-2 px-3 py-1 text-xs cursor-pointer items-center border-b border-bg-2",
                    selectedId === f.id ? "bg-bg-2 text-fg-0" : "text-fg-1 hover:bg-bg-2",
                  )}
                  style={{ gridTemplateColumns }}
                >
                  <div>
                    <SeverityBadge severity={f.severity} />
                  </div>
                  <div className="truncate" title={f.name}>
                    {f.name}
                  </div>
                  <div className="truncate font-mono text-fg-2" title={`${f.host}:${f.port}`}>
                    {f.host}
                  </div>
                  <div className="truncate font-mono text-fg-2" title={f.path}>
                    {f.path}
                  </div>
                  {!hasDetail && (
                    <>
                      <div className="truncate font-mono text-fg-2" title={f.insertion_point ?? ""}>
                        {f.insertion_point ?? "—"}
                      </div>
                      <div className="truncate text-fg-2">{f.status.replace("_", " ")}</div>
                    </>
                  )}
                  <div className="truncate text-fg-2" title={formatDateTime(f.last_seen)}>
                    {shortTime(f.last_seen)}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Detail panel. */}
        {hasDetail && (
          <div className="bg-bg-0 flex flex-col min-h-0">
            {detail ? (
              <FindingDetail
                finding={detail}
                busy={statusBusy}
                error={detailErr}
                onSetStatus={setFindingStatus}
                onClose={() => setSelectedId(null)}
                onSendToAgent={sendDetailToAgent}
              />
            ) : (
              <div className="m-auto p-4 flex flex-col items-center gap-3 text-fg-2 text-sm text-center">
                <span className="break-words">{detailErr ?? "Loading finding…"}</span>
                {detailErr && (
                  <button
                    onClick={() => setSelectedId(null)}
                    className="px-3 h-7 text-xs text-fg-1 border border-bg-3 rounded hover:text-fg-0"
                  >
                    Close
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// Shared grid track lists for the header + rows, so columns line up. The
// compact one drops Insertion and Status, which the open detail panel shows.
const GRID =
  "90px minmax(180px,2fr) minmax(80px,1fr) minmax(80px,1fr) minmax(60px,120px) 100px 80px";
const COMPACT_GRID = "80px minmax(140px,2fr) minmax(0,1fr) minmax(0,1fr) 70px";
