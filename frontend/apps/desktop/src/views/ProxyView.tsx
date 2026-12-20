import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  type Ref,
} from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import { SplitPane } from "../components/SplitPane";
import {
  api,
  onHistoryCleared,
  onProxyEvent,
  type ExchangeBodies,
  type ExchangeSummary,
  type HistoryFilter,
} from "../ipc";
import { ContextMenu, type MenuItem } from "../components/ContextMenu";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useNav, type StagedItem } from "../context";
import { findingsApi } from "../api/findings";
import { formatBytes } from "../api/workspace";
import { organizerApi } from "../api/organizer";
import { SaveMacroModal } from "../components/SaveMacroModal";
import { useHistory } from "../hooks/useHistory";
import { buildCurl } from "../lib/curl";
import { errorText } from "../lib/errorText";
import { formatTime } from "../lib/time";
import { RewriteRulesPanel } from "./RewriteRulesPanel";
import { WebSocketFrames } from "./WebSocketFrames";
import { DocsLink } from "../components/DocsLink";

type Highlight = "none" | "red" | "yellow" | "green" | "blue" | "purple";

const HIGHLIGHT_BG: Record<Highlight, string> = {
  none: "",
  red: "bg-err/25",
  yellow: "bg-warn/25",
  green: "bg-ok/25",
  blue: "bg-accent/25",
  purple: "bg-[#bb9af7]/25",
};

type MenuState = { x: number; y: number; row: ExchangeSummary } | null;

type StatusClass = "1xx" | "2xx" | "3xx" | "4xx" | "5xx" | "none";

const STATUS_CLASSES: { key: StatusClass; label: string }[] = [
  { key: "1xx", label: "1xx informational" },
  { key: "2xx", label: "2xx success" },
  { key: "3xx", label: "3xx redirect" },
  { key: "4xx", label: "4xx client error" },
  { key: "5xx", label: "5xx server error" },
  { key: "none", label: "no status (errors)" },
];

const STATUS_FILTER_KEY = "artemis.proxy.statusFilter";
const SEARCH_KEY = "artemis.proxy.filter";
const ROW_HEIGHT = 28;

type Scan = {
  id: number;
  label: string;
  state: "running" | "done" | "failed";
  message: string;
  findingId?: string;
};

type Detail = { id: string; bodies?: ExchangeBodies; error?: string };

function loadStatusFilter(): Set<StatusClass> {
  if (typeof window === "undefined") return allClassesSet();
  try {
    const raw = window.localStorage.getItem(STATUS_FILTER_KEY);
    if (!raw) return allClassesSet();
    const arr: StatusClass[] = JSON.parse(raw);
    if (!Array.isArray(arr) || arr.length === 0) return allClassesSet();
    return new Set(arr.filter((c) => STATUS_CLASSES.some((sc) => sc.key === c)));
  } catch {
    return allClassesSet();
  }
}

function saveStatusFilter(set: Set<StatusClass>) {
  try {
    window.localStorage.setItem(STATUS_FILTER_KEY, JSON.stringify([...set]));
  } catch {
    /* ignore */
  }
}

function allClassesSet(): Set<StatusClass> {
  return new Set(STATUS_CLASSES.map((c) => c.key));
}

function authorityFor(r: { scheme: string; host: string; port: number }): string {
  const defaultPort = r.scheme === "https" ? 443 : 80;
  const portPart = r.port !== defaultPort ? `:${r.port}` : "";
  return `${r.host}${portPart}`;
}

function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

function rowId(id: string): string {
  return `exchange-${id}`;
}

function absoluteUrlFor(r: ExchangeSummary): string {
  return `${r.scheme}://${authorityFor(r)}${r.path}`;
}

function repeaterLabelFor(r: ExchangeSummary): string {
  const short = r.path.length > 24 ? r.path.slice(0, 24) + "…" : r.path;
  return `${r.method} ${r.host}${short}`;
}

export function ProxyView() {
  const {
    sendToRepeater,
    sendToIntruder,
    sendToComparer,
    pushAgentAttachment,
    proxyFocusId,
    clearProxyFocus,
    proxyEndpoint,
    clearProxyEndpoint,
    interceptEnabled,
    interceptPending,
    toggleIntercept,
    selectFinding,
  } = useNav();
  const [listen, setListen] = useState("127.0.0.1:8080");
  const [running, setRunning] = useState(false);
  const [autoLaunch, setAutoLaunch] = useState(true);
  // The search box, and the same text once the user stops typing.
  const [filter, setFilter] = useState<string>(() => {
    try {
      return window.localStorage.getItem(SEARCH_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [search, setSearch] = useState(() => filter.trim());

  // Persist the search text so switching tabs / restarting keeps it.
  useEffect(() => {
    try {
      window.localStorage.setItem(SEARCH_KEY, filter);
    } catch {
      /* ignore */
    }
    const t = window.setTimeout(() => setSearch(filter.trim()), 250);
    return () => window.clearTimeout(t);
  }, [filter]);

  // Opening an endpoint from the Site Map shows all of its requests.
  useEffect(() => {
    if (!proxyEndpoint) return;
    setFilter("");
    setSearch("");
  }, [proxyEndpoint]);

  // `selected` drives the detail pane; `selection` is every highlighted row.
  const [selected, setSelected] = useState<string | null>(null);
  const [selection, setSelection] = useState<Set<string>>(() => new Set());
  const anchorRef = useRef<string | null>(null);
  const [macroIds, setMacroIds] = useState<string[] | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const nextScanId = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [highlights, setHighlights] = useState<Record<string, Highlight>>({});
  const [menu, setMenu] = useState<MenuState>(null);
  // Which status classes are visible. Persisted in localStorage so switching
  // tabs / restarting the app keeps the user's choice. "none" is the bucket
  // for rows without a status code (e.g. MITM-failure error rows).
  const [statusClasses, setStatusClasses] = useState<Set<StatusClass>>(() =>
    loadStatusFilter(),
  );
  const [statusMenuOpen, setStatusMenuOpen] = useState(false);
  const [rewriteRulesOpen, setRewriteRulesOpen] = useState(false);
  const [clearConfirmOpen, setClearConfirmOpen] = useState(false);
  const [framesFor, setFramesFor] = useState<string | null>(null);

  const query = useMemo<HistoryFilter>(
    () => ({
      // The full-text index cannot match terms under 3 characters.
      search: search.length >= 3 ? search : undefined,
      url_contains: search.length > 0 && search.length < 3 ? search : undefined,
      status_classes:
        statusClasses.size === STATUS_CLASSES.length
          ? undefined
          : STATUS_CLASSES.filter((c) => statusClasses.has(c.key)).map((c) => Number(c.key[0]) || 0),
      endpoint: proxyEndpoint ?? undefined,
    }),
    [search, statusClasses, proxyEndpoint],
  );
  const history = useHistory(query);
  const { rows, isInFlight } = history;

  const parentRef = useRef<HTMLDivElement>(null);
  const requestRef = useRef<HTMLPreElement>(null);

  function toggleStatusClass(c: StatusClass) {
    setStatusClasses((prev) => {
      const next = new Set(prev);
      if (next.has(c)) next.delete(c);
      else next.add(c);
      // At least one class must be visible — if the user unchecks the last
      // box we reset to "all" instead of showing nothing.
      if (next.size === 0) return allClassesSet();
      saveStatusFilter(next);
      return next;
    });
  }

  function selectAllStatusClasses() {
    const next = allClassesSet();
    saveStatusFilter(next);
    setStatusClasses(next);
  }

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 16,
  });
  const virtualRows = virtualizer.getVirtualItems();

  // Read the next page shortly before the user reaches the end.
  const { loadOlder } = history;
  const nearEnd = virtualRows.length > 0 && virtualRows[virtualRows.length - 1].index >= rows.length - 50;
  useEffect(() => {
    if (nearEnd) loadOlder();
  }, [nearEnd, history.loadedCount, loadOlder]);

  // New requests are added on top. Hold a scrolled list still meanwhile.
  const shownRows = useRef(rows);
  useLayoutEffect(() => {
    const before = shownRows.current;
    shownRows.current = rows;
    const el = parentRef.current;
    if (!el || el.scrollTop === 0 || before === rows) return;
    const top = Math.floor(el.scrollTop / ROW_HEIGHT);
    const id = before[top]?.id;
    const now = id ? rows.findIndex((r) => r.id === id) : -1;
    if (now >= 0 && now !== top) el.scrollTop += (now - top) * ROW_HEIGHT;
  }, [rows]);
  useEffect(() => {
    if (parentRef.current) parentRef.current.scrollTop = 0;
  }, [query]);

  function selectOnly(id: string) {
    anchorRef.current = id;
    setSelected(id);
    setSelection(new Set([id]));
  }

  function clearSelection() {
    anchorRef.current = null;
    setSelected(null);
    setSelection(new Set());
  }

  /** Select everything between the anchor row and `id`. */
  function selectTo(id: string) {
    const from = rows.findIndex((r) => r.id === anchorRef.current);
    const to = rows.findIndex((r) => r.id === id);
    if (from < 0 || to < 0) return selectOnly(id);
    const range = rows.slice(Math.min(from, to), Math.max(from, to) + 1);
    setSelection(new Set(range.map((r) => r.id)));
    setSelected(id);
  }

  function openMenu(row: ExchangeSummary, x: number, y: number) {
    if (selection.has(row.id)) setSelected(row.id);
    else selectOnly(row.id);
    setMenu({ x, y, row });
  }

  function onGridKeyDown(e: KeyboardEvent) {
    if (rows.length === 0) return;
    const at = selected ? rows.findIndex((r) => r.id === selected) : -1;
    const page = Math.max(1, Math.floor((parentRef.current?.clientHeight ?? 0) / ROW_HEIGHT) - 1);
    const to = {
      ArrowDown: at + 1,
      ArrowUp: at - 1,
      PageDown: at + page,
      PageUp: at - page,
      Home: 0,
      End: rows.length - 1,
    }[e.key];
    if (to !== undefined) {
      e.preventDefault();
      const index = Math.max(0, Math.min(rows.length - 1, to));
      const { id } = rows[index];
      if (framesFor !== id) setFramesFor(null);
      if (e.shiftKey) selectTo(id);
      else selectOnly(id);
      virtualizer.scrollToIndex(index);
      return;
    }
    const row = rows[at] as ExchangeSummary | undefined;
    if (!row) return;
    if (e.key === "Enter") {
      e.preventDefault();
      if (row.ws_frame_count > 0) setFramesFor(row.id);
      else requestRef.current?.focus();
    } else if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
      e.preventDefault();
      const box = document.getElementById(rowId(row.id))?.getBoundingClientRect();
      openMenu(row, (box?.left ?? 0) + 24, box?.bottom ?? 0);
    }
  }

  function onRowClick(e: MouseEvent, id: string) {
    if (framesFor !== id) setFramesFor(null);
    if (e.shiftKey) {
      selectTo(id);
      return;
    } else if (e.metaKey || e.ctrlKey) {
      const next = new Set(selection);
      anchorRef.current = id;
      if (next.delete(id)) {
        if (selected === id) setSelected([...next].pop() ?? null);
      } else {
        next.add(id);
        setSelected(id);
      }
      setSelection(next);
      return;
    }
    selectOnly(id);
  }

  useEffect(() => {
    if (!notice) return;
    const t = window.setTimeout(() => setNotice(null), 2500);
    return () => window.clearTimeout(t);
  }, [notice]);

  useEffect(() => {
    if (!proxyFocusId) return;
    selectOnly(proxyFocusId);
    setFramesFor(null);
    const idx = rows.findIndex((r) => r.id === proxyFocusId);
    if (idx >= 0) virtualizer.scrollToIndex(idx, { align: "center" });
    clearProxyFocus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [proxyFocusId, rows]);

  useEffect(() => {
    if (!api.inTauri) return;
    const readStatus = async () => {
      try {
        const s = await api.status();
        setRunning(!!s.proxy_listen);
        if (s.proxy_listen) setListen(s.proxy_listen);
      } catch {
        /* the next poll retries */
      }
    };
    readStatus();
    const off = onProxyEvent((e) => {
      if (e.type === "proxy_started") {
        setListen(e.listen);
        setRunning(true);
      }
      // Read it back: after a quick restart the old proxy's event can come last.
      if (e.type === "proxy_stopped") readStatus();
    });
    const poll = window.setInterval(readStatus, 3000);
    return () => {
      window.clearInterval(poll);
      off.then((u) => u());
    };
  }, []);

  // An in-flight exchange is not stored yet, so it is read once it completes.
  const waiting = selected != null && isInFlight(selected);
  useEffect(() => {
    setDetail(null);
    if (!selected || waiting) return;
    let stale = false;
    api
      .getExchange(selected)
      .then((bodies) => {
        if (!stale) setDetail({ id: selected, bodies });
      })
      .catch((e: unknown) => {
        if (!stale) setDetail({ id: selected, error: errorText(e) });
      });
    return () => {
      stale = true;
    };
  }, [selected, waiting]);

  async function start() {
    setError(null);
    try {
      const l = await api.proxyStart(listen);
      setListen(l);
      setRunning(true);
      if (autoLaunch && api.inTauri) {
        try {
          await api.launchBrowser(l);
        } catch (e: unknown) {
          setError(`proxy started but browser launch failed: ${e}`);
        }
      }
    } catch (e: unknown) {
      setError(String(e));
    }
  }

  async function stop() {
    setError(null);
    try {
      await api.proxyStop();
      setRunning(false);
    } catch (e: unknown) {
      setError(String(e));
    }
  }

  function clear() {
    if (!api.inTauri) return;
    setError(null);
    setClearConfirmOpen(true);
  }

  async function confirmClear() {
    setClearConfirmOpen(false);
    try {
      await api.clearHistory();
    } catch (e: unknown) {
      setError(String(e));
    }
  }


  // Whoever clears the history, its rows can no longer be selected.
  useEffect(() => {
    const off = onHistoryCleared(() => {
      clearSelection();
      setFramesFor(null);
    });
    return () => {
      off.then((u) => u());
    };
  }, []);

  function setHighlight(id: string, c: Highlight) {
    setHighlights((m) => ({ ...m, [id]: c }));
  }

  async function stagedRequest(r: ExchangeSummary): Promise<StagedItem> {
    const { b64, truncated } = await api.exchangeRawRequest(r.id);
    return {
      key: `${r.id}-${Date.now()}`,
      label: repeaterLabelFor(r),
      scheme: r.scheme,
      host: r.host,
      port: r.port,
      raw: "",
      rawB64: b64,
      truncated,
    };
  }

  async function onSendToRepeater(r: ExchangeSummary) {
    setError(null);
    try {
      await sendToRepeater(await stagedRequest(r));
    } catch (e: unknown) {
      setError(`Could not send to Repeater: ${e}`);
    }
  }

  async function onSendToIntruder(r: ExchangeSummary) {
    setError(null);
    try {
      sendToIntruder(await stagedRequest(r));
    } catch (e: unknown) {
      setError(`Could not send to Intruder: ${e}`);
    }
  }

  function onSendToAgent(r: ExchangeSummary) {
    pushAgentAttachment({
      key: r.id,
      kind: "exchange",
      exchange_id: r.id,
      method: r.method,
      scheme: r.scheme,
      host: r.host,
      port: r.port,
      path: r.path,
      label: repeaterLabelFor(r),
      status_code: r.status_code,
    });
  }

  async function onActiveScan(r: ExchangeSummary) {
    const id = nextScanId.current++;
    const label = `${r.method} ${r.host}${r.path.split("?")[0]}`;
    setScans((list) => [...list, { id, label, state: "running", message: "Scanning" }]);
    const finish = (result: Pick<Scan, "state" | "message" | "findingId">) =>
      setScans((list) => list.map((s) => (s.id === id ? { ...s, ...result } : s)));
    try {
      const res = await findingsApi.activeScan(r.id);
      const lost = res.failedRequests ?? 0;
      const failed = (res.pluginChecks ?? []).filter((c) => !c.ok);
      finish({
        state: lost > 0 || failed.length > 0 ? "failed" : "done",
        message: [
          `Scan ${lost > 0 ? "incomplete" : "finished"}, ${plural(new Set(res.findingIds).size, "finding")}`,
          ...(lost > 0
            ? [`${plural(lost, "request")} failed, last error: ${res.lastError ?? "unknown error"}`]
            : []),
          ...failed.map((c) => `${c.plugin} ${c.check} failed: ${c.error ?? "unknown error"}`),
        ].join(". "),
        findingId: res.findingIds[0],
      });
    } catch (e: unknown) {
      finish({ state: "failed", message: `Scan failed: ${errorText(e)}` });
    }
  }

  async function onSendToComparer(r: ExchangeSummary) {
    setError(null);
    try {
      sendToComparer((await api.getExchange(r.id)).response);
    } catch (e: unknown) {
      setError(errorText(e));
    }
  }

  async function onSendToOrganizer(r: ExchangeSummary) {
    setError(null);
    try {
      await organizerApi.add({
        kind: "exchange",
        refId: r.id,
        title: `${r.method} ${absoluteUrlFor(r)}`,
      });
      setNotice("Added to Organizer");
    } catch (e: unknown) {
      setError(String(e));
    }
  }

  async function onCopyUrl(r: ExchangeSummary) {
    try {
      await navigator.clipboard.writeText(absoluteUrlFor(r));
    } catch (e: unknown) {
      setError(String(e));
    }
  }

  async function onCopyCurl(r: ExchangeSummary) {
    setError(null);
    try {
      const { b64, truncated } = await api.exchangeRawRequest(r.id);
      const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      await navigator.clipboard.writeText(buildCurl(`${r.scheme}://${authorityFor(r)}`, raw));
      setNotice(truncated ? "Copied. Part of the request body was not captured." : "Copied");
    } catch (e: unknown) {
      setError(`Could not copy as curl: ${errorText(e)}`);
    }
  }

  function menuItemsFor(r: ExchangeSummary): MenuItem[] {
    // The grid is newest first and a macro replays oldest first. Rows hidden by
    // a filter or still in flight are left out.
    const recordable = rows
      .filter((x) => selection.has(x.id) && !isInFlight(x.id))
      .map((x) => x.id)
      .reverse();
    // Nothing can be read back until the exchange is stored.
    const disabled = isInFlight(r.id);
    return [
      {
        kind: "item",
        label: "Send to Repeater",
        accent: true,
        disabled,
        onClick: () => {
          onSendToRepeater(r);
        },
      },
      {
        kind: "item",
        label: "Send to Intruder",
        disabled,
        onClick: () => {
          onSendToIntruder(r);
        },
      },
      {
        kind: "item",
        label: "Send to Arti",
        onClick: () => {
          onSendToAgent(r);
        },
      },
      { kind: "item", label: "Send to Organizer", disabled, onClick: () => onSendToOrganizer(r) },
      {
        kind: "item",
        label: "Active scan",
        disabled,
        onClick: () => {
          onActiveScan(r);
        },
      },
      {
        kind: "item",
        label: "Send response to Comparer",
        disabled,
        onClick: () => {
          onSendToComparer(r);
        },
      },
      { kind: "sep" },
      {
        kind: "submenu",
        label: "Highlight",
        items: (
          [
            ["red", "Red"],
            ["yellow", "Yellow"],
            ["green", "Green"],
            ["blue", "Blue"],
            ["purple", "Purple"],
            ["none", "Clear"],
          ] as [Highlight, string][]
        ).map(([c, label]) => ({
          kind: "item",
          label,
          onClick: () => setHighlight(r.id, c),
        })),
      },
      { kind: "sep" },
      {
        kind: "item",
        label:
          recordable.length > 1
            ? `Save ${recordable.length} requests as macro…`
            : "Save request as macro…",
        disabled: recordable.length === 0,
        onClick: () => setMacroIds(recordable),
      },
      { kind: "sep" },
      { kind: "item", label: "Copy URL", onClick: () => onCopyUrl(r) },
      { kind: "item", label: "Copy as curl", disabled, onClick: () => onCopyCurl(r) },
    ];
  }

  // While a newly selected exchange loads, the panes are empty, not stale.
  const bodies = detail?.id === selected ? detail?.bodies : undefined;

  return (
    <div className="h-full flex flex-col">
      <div className="flex flex-wrap items-center gap-2 px-3 py-1.5 border-b border-bg-3 bg-bg-1">
        <div className="flex flex-wrap items-center gap-2">
          <input
            aria-label="Listen address"
            value={listen}
            onChange={(e) => setListen(e.target.value)}
            className="bg-bg-2 px-2 h-7 rounded text-xs w-48"
            placeholder="127.0.0.1:8080"
          />
          {running ? (
            <button onClick={stop} className="px-3 h-7 text-xs bg-err/20 text-err rounded">
              Stop
            </button>
          ) : (
            <button onClick={start} className="px-3 h-7 text-xs bg-ok/20 text-ok rounded">
              Start
            </button>
          )}
          <span
            className={clsx(
              "px-2 h-7 text-xs rounded flex items-center gap-1 whitespace-nowrap",
              running ? "bg-ok/15 text-ok" : "bg-bg-2 text-fg-2",
            )}
            title={
              running
                ? "Proxy is listening. Status is polled every 3s."
                : "Proxy is not running. Click Start."
            }
          >
            <span
              className={clsx(
                "inline-block w-2 h-2 rounded-full",
                running ? "bg-ok" : "bg-fg-2",
              )}
            />
            {running ? "listening" : "stopped"}
          </span>
          <label className="flex items-center gap-1 text-xs text-fg-1">
            <input
              type="checkbox"
              checked={autoLaunch}
              onChange={(e) => setAutoLaunch(e.target.checked)}
            />
            Launch browser
          </label>
          <button
            onClick={toggleIntercept}
            className={clsx(
              "px-3 h-7 text-xs rounded whitespace-nowrap",
              interceptEnabled ? "bg-warn/25 text-warn" : "bg-bg-2 text-fg-1 hover:text-fg-0",
            )}
            title="Toggle request interception. Paused requests are edited in the Intercept tab."
          >
            intercept {interceptEnabled ? "ON" : "off"}
            {interceptPending > 0 && (
              <span className="ml-1 px-1 rounded bg-warn/40 text-warn text-2xs">
                {interceptPending}
              </span>
            )}
          </button>
        </div>
        {/* Wraps below the proxy controls as one group in a narrow window. */}
        <div className="flex flex-wrap items-center gap-2 grow basis-[480px] min-w-0">
          <input
            aria-label="Search history"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={`search: /login and 200 not html  ·  ("/a" or "/b") and json`}
            title={
              "Full-text search over URL, method, request + response body. " +
              "Operators: AND, OR, NOT (case-insensitive), grouping with " +
              "parentheses, phrase quoting with \"…\". Example: " +
              '("/login" or "/register") and "200" not "html"'
            }
            className="bg-bg-2 px-2 h-7 rounded text-xs flex-1 min-w-[160px]"
          />
          <div
            className="relative"
            onKeyDown={(e) => {
              if (e.key === "Escape") setStatusMenuOpen(false);
            }}
          >
            <button
              onClick={() => setStatusMenuOpen((o) => !o)}
              aria-expanded={statusMenuOpen}
              className="bg-bg-2 px-2 h-7 rounded text-xs flex items-center gap-1 whitespace-nowrap"
              title="Filter by HTTP status class (check / uncheck)"
            >
              status:{" "}
              <span className="text-fg-0">
                {statusClasses.size === STATUS_CLASSES.length
                  ? "all"
                  : [...statusClasses].sort().join("·")}
              </span>
              <span className="text-fg-2">▾</span>
            </button>
            {statusMenuOpen && (
              <>
                <div className="fixed inset-0 z-10" onClick={() => setStatusMenuOpen(false)} />
                <div className="absolute right-0 top-8 z-20 bg-bg-1 border border-bg-3 rounded shadow-lg p-2 min-w-[180px]">
                  {STATUS_CLASSES.map((sc) => (
                    <label
                      key={sc.key}
                      className="flex items-center gap-2 px-2 h-7 text-xs hover:bg-bg-2 rounded cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={statusClasses.has(sc.key)}
                        onChange={() => toggleStatusClass(sc.key)}
                      />
                      <span>{sc.label}</span>
                    </label>
                  ))}
                  <div className="border-t border-bg-3 mt-1 pt-1">
                    <button
                      onClick={selectAllStatusClasses}
                      className="text-2xs text-fg-2 hover:text-fg-0 px-2 h-6"
                    >
                      Show all
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
          <button
            onClick={() => setRewriteRulesOpen((o) => !o)}
            className={clsx(
              "px-2 h-7 text-xs rounded border",
              rewriteRulesOpen
                ? "bg-bg-3 text-fg-0 border-accent"
                : "bg-bg-2 text-fg-1 border-bg-3 hover:text-fg-0",
            )}
            title="Show / hide match-and-replace rules"
          >
            Rules {rewriteRulesOpen ? "▾" : "▸"}
          </button>
          <button onClick={history.refresh} className="px-2 h-7 text-xs text-fg-1 hover:text-fg-0">
            Refresh
          </button>
          <button
            onClick={clear}
            className="px-2 h-7 text-xs text-fg-1 hover:text-err"
            title="Delete all logged exchanges from the local project database."
          >
            Clear
          </button>
          {history.loadedCount < history.total && (
            <span
              className="text-xs text-fg-2 whitespace-nowrap"
              title="Scroll down to load older requests."
            >
              {history.loadedCount.toLocaleString()} of {history.total.toLocaleString()}
            </span>
          )}
          <DocsLink feature="proxy" className="ml-auto text-xs" />
        </div>
      </div>

      {proxyEndpoint && (
        <Message onDismiss={clearProxyEndpoint} dismissLabel="Show all requests">
          <span className="text-fg-2">Endpoint </span>
          <span className="text-fg-0 font-mono">
            {proxyEndpoint.scheme}://{authorityFor(proxyEndpoint)}
            {proxyEndpoint.path}
          </span>
        </Message>
      )}
      {error && (
        <Message role="alert" onDismiss={() => setError(null)}>
          <span className="text-err">{error}</span>
        </Message>
      )}
      {history.error && (
        <Message role="alert">
          <span className="text-err">Could not read the history: {history.error}</span>
        </Message>
      )}
      {notice && (
        <Message role="status">
          <span className="text-ok">{notice}</span>
        </Message>
      )}
      {scans.map((scan) => (
        <Message
          key={scan.id}
          role="status"
          onDismiss={
            scan.state === "running"
              ? undefined
              : () => setScans((list) => list.filter((s) => s.id !== scan.id))
          }
        >
          <span className={scan.state === "failed" ? "text-err" : "text-fg-0"}>{scan.message}</span>{" "}
          <span className="text-fg-2 font-mono">{scan.label}</span>
          {scan.findingId && (
            <button
              onClick={() => selectFinding(scan.findingId!)}
              className="ml-2 text-accent hover:underline"
            >
              View finding
            </button>
          )}
        </Message>
      ))}

      <RewriteRulesPanel
        open={rewriteRulesOpen}
        onClose={() => setRewriteRulesOpen(false)}
      />

      <ConfirmDialog
        open={clearConfirmOpen}
        title="Clear proxy history"
        message={
          <>
            Delete every logged request and response from this project's
            history? <span className="text-fg-2">This can't be undone.</span>
          </>
        }
        confirmLabel="Clear history"
        destructive
        onConfirm={confirmClear}
        onCancel={() => setClearConfirmOpen(false)}
      />

      {macroIds && (
        <SaveMacroModal
          exchangeIds={macroIds}
          onClose={() => setMacroIds(null)}
          onSaved={(name) => {
            setMacroIds(null);
            setNotice(`Saved macro ${name}`);
          }}
        />
      )}

      <SplitPane direction="horizontal" storageKey="proxy" defaultFraction={0.56} minFraction={0.25} className="flex-1">
        <div className="proxy-grid h-full bg-bg-0 flex flex-col min-h-0 min-w-0">
          <div className="proxy-columns gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 sticky top-0 bg-bg-1">
            <div data-optional>#</div>
            <div data-wide>Time</div>
            <div>Method</div>
            <div data-optional>Scheme</div>
            <div className="truncate">Host / Path</div>
            <div>Status</div>
            <div data-wide>Size</div>
            <div data-optional>Latency</div>
          </div>
          <div
            ref={parentRef}
            role="listbox"
            aria-label="Requests"
            aria-multiselectable
            aria-activedescendant={selected ? rowId(selected) : undefined}
            tabIndex={0}
            onKeyDown={onGridKeyDown}
            className="flex-1 overflow-auto"
          >
            <div
              role="presentation"
              style={{
                height: virtualizer.getTotalSize(),
                position: "relative",
                width: "100%",
              }}
            >
              {virtualRows.map((vi) => {
                const r = rows[vi.index];
                if (!r) return null;
                const hl = highlights[r.id] ?? "none";
                return (
                  <div
                    key={r.id}
                    id={rowId(r.id)}
                    role="option"
                    aria-selected={selection.has(r.id)}
                    data-selected={selection.has(r.id)}
                    onMouseDown={(e) => {
                      // Keep shift-click from selecting text across rows.
                      if (e.shiftKey) e.preventDefault();
                    }}
                    onClick={(e) => onRowClick(e, r.id)}
                    onDoubleClick={() => {
                      if (r.ws_frame_count > 0) {
                        setSelected(r.id);
                        setFramesFor(r.id);
                      }
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      openMenu(r, e.clientX, e.clientY);
                    }}
                    className={clsx(
                      "absolute left-0 right-0 proxy-columns gap-2 px-3 py-1 text-xs cursor-pointer select-none font-mono",
                      HIGHLIGHT_BG[hl],
                      selection.has(r.id)
                        ? ["shadow-[inset_3px_0_0_rgb(var(--accent))]", hl === "none" && "bg-accent/15"]
                        : "hover:bg-bg-2",
                      selected === r.id ? "outline outline-1 outline-accent text-fg-0" : "text-fg-1",
                    )}
                    style={{
                      transform: `translateY(${vi.start}px)`,
                      height: vi.size,
                    }}
                  >
                    <div data-optional className="text-fg-2 truncate">{vi.index + 1}</div>
                    <div data-wide className="text-fg-2 truncate" title={r.ts}>{formatTime(r.ts)}</div>
                    <div className="truncate">{r.method}</div>
                    <div
                      data-optional
                      className="text-fg-2 truncate"
                      title={r.protocol}
                    >
                      {r.scheme}
                    </div>
                    <div className="flex min-w-0" title={absoluteUrlFor(r)}>
                      {r.ws_frame_count > 0 && (
                        <span
                          className="shrink-0 mr-1 px-1 rounded bg-accent/20 text-accent text-2xs"
                          title={`WebSocket — ${r.ws_frame_count} frame(s) captured. Double-click to open frame viewer.`}
                        >
                          WS {r.ws_frame_count}
                        </span>
                      )}
                      {/* The origin gives way before the path, clipped from its start. */}
                      <span
                        dir="rtl"
                        className="proxy-origin text-fg-2 text-left truncate shrink-[9999]"
                      >
                        <bdi dir="ltr">{authorityFor(r)}</bdi>
                      </span>
                      <span className="truncate min-w-0">{r.path}</span>
                    </div>
                    <div
                      className={clsx(
                        "truncate",
                        r.status_code && r.status_code >= 400 ? "text-err" : "text-ok",
                      )}
                    >
                      {r.status_code ?? "—"}
                    </div>
                    <div
                      data-wide
                      className="text-fg-2 truncate"
                      title={`${r.response_size.toLocaleString()} bytes`}
                    >
                      {/* Exact while it fits: small differences in length matter. */}
                      {r.response_size < 100_000 ? r.response_size : formatBytes(r.response_size)}
                    </div>
                    <div data-optional className="text-fg-2 truncate">
                      {r.latency_ms == null ? "—" : `${r.latency_ms}ms`}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        <div className="h-full bg-bg-0 flex flex-col min-h-0 relative">
          {framesFor ? (
            <>
              <div className="px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 flex items-center gap-2">
                <span>WebSocket Frames</span>
                <button
                  className="ml-auto text-2xs text-fg-2 hover:text-fg-0"
                  onClick={() => setFramesFor(null)}
                  title="Back to request / response bodies"
                >
                  Back to bodies
                </button>
              </div>
              <div className="flex-1 min-h-0">
                <WebSocketFrames exchangeId={framesFor} />
              </div>
            </>
          ) : !selected ? (
            <div className="m-auto text-fg-2 text-sm">Select an exchange.</div>
          ) : waiting ? (
            <div className="m-auto text-fg-2 text-sm">Waiting for the response…</div>
          ) : detail?.error ? (
            <div role="alert" className="m-auto p-3 text-err text-sm">
              {detail.error}
            </div>
          ) : (
            <SplitPane direction="vertical" storageKey="proxy-bodies" className="h-full">
              <BodyPane
                title="Request"
                preRef={requestRef}
                body={bodies?.request}
                truncated={bodies?.request_truncated}
                size={bodies?.request_size}
              />
              <BodyPane
                title="Response"
                body={bodies?.response}
                truncated={bodies?.response_truncated}
                size={bodies?.response_size}
              />
            </SplitPane>
          )}
        </div>
      </SplitPane>

      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          items={menuItemsFor(menu.row)}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}

/** A full-width row under the toolbar. */
function Message({
  role,
  onDismiss,
  dismissLabel = "Dismiss",
  children,
}: {
  role?: "alert" | "status";
  onDismiss?: () => void;
  dismissLabel?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex items-start gap-2 px-3 py-1 text-xs border-b border-bg-3 bg-bg-1">
      <div role={role} className="min-w-0 break-words">
        {children}
      </div>
      {onDismiss && (
        <button
          onClick={onDismiss}
          aria-label={dismissLabel}
          title={dismissLabel}
          className="ml-auto px-1 text-fg-2 hover:text-fg-0"
        >
          ×
        </button>
      )}
    </div>
  );
}

function BodyPane({
  title,
  preRef,
  body,
  truncated,
  size,
}: {
  title: string;
  preRef?: Ref<HTMLPreElement>;
  body?: string;
  truncated?: boolean;
  size?: number;
}) {
  return (
    <div className="h-full bg-bg-0 flex flex-col min-h-0">
      <div className="px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 flex items-center gap-2">
        <span>{title}</span>
        {size !== undefined && (
          <span className="ml-auto">{size.toLocaleString()} bytes{truncated ? " (truncated)" : ""}</span>
        )}
      </div>
      <pre
        ref={preRef}
        tabIndex={0}
        aria-label={title}
        className="flex-1 overflow-auto p-3 text-xs font-mono whitespace-pre-wrap break-all"
      >
        {body}
      </pre>
    </div>
  );
}
