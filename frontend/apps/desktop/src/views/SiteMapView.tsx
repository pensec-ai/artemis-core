import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import clsx from "clsx";
import {
  api,
  onHistoryCleared,
  onProxyEvent,
  onProxyEventLagged,
  type SiteMapNode,
} from "../ipc";
import { useNav } from "../context";
import {
  buildTree,
  filterTree,
  visibleRows,
  worstStatus,
  type HostGroup,
  type TreeRow,
} from "./sitemap/tree";
import { ContextMenu, type MenuItem } from "../components/ContextMenu";
import type { TargetReport } from "../api/manual";
import { errorText } from "../lib/errorText";

const STATUS_FILTER_KEY = "artemis.sitemap.filter";
const IN_SCOPE_KEY = "artemis.sitemap.inScope";

export function SiteMapView() {
  const { sendToRepeater, sendToIntruder, tab, openInProxy } = useNav();
  const [nodes, setNodes] = useState<SiteMapNode[]>([]);
  const [filter, setFilter] = useState(() => {
    try {
      return window.localStorage.getItem(STATUS_FILTER_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [inScopeOnly, setInScopeOnly] = useState(() => {
    try {
      return window.localStorage.getItem(IN_SCOPE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [err, setErr] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; node: SiteMapNode } | null>(null);
  const [toggled, setToggled] = useState<ReadonlySet<string>>(() => new Set());
  const [active, setActive] = useState<string | null>(null);
  const treeRef = useRef<HTMLDivElement>(null);

  // The origin being analysed, e.g. `http://localhost:3000`.
  const [analyzed, setAnalyzed] = useState<string | null>(null);
  const analyzedRef = useRef<string | null>(null);
  const [report, setReport] = useState<TargetReport | null>(null);
  const [reportErr, setReportErr] = useState<string | null>(null);

  function showAnalysis(origin: string | null) {
    analyzedRef.current = origin;
    setAnalyzed(origin);
    setReport(null);
    setReportErr(null);
  }

  async function analyzeTarget(node: SiteMapNode) {
    const origin = originOf(node);
    showAnalysis(origin);
    try {
      const r = await api.targetAnalyze(node.scheme, node.host, node.port);
      if (analyzedRef.current === origin) setReport(r);
    } catch (e: unknown) {
      if (analyzedRef.current === origin) setReportErr(errorText(e));
    }
  }

  useEffect(() => {
    try {
      window.localStorage.setItem(STATUS_FILTER_KEY, filter);
    } catch { /* ignore */ }
  }, [filter]);
  useEffect(() => {
    try {
      window.localStorage.setItem(IN_SCOPE_KEY, inScopeOnly ? "1" : "0");
    } catch { /* ignore */ }
  }, [inScopeOnly]);

  const pendingRef = useRef(false);
  const againRef = useRef(false);
  async function refresh() {
    if (!api.inTauri) return;
    if (pendingRef.current) {
      againRef.current = true;
      return;
    }
    pendingRef.current = true;
    do {
      againRef.current = false;
      try {
        setNodes(await api.siteMap());
        setErr(null);
      } catch (e: unknown) {
        setErr(errorText(e));
      }
    } while (againRef.current);
    pendingRef.current = false;
  }

  // Aggregating a long history is not free, so only a visible map follows
  // traffic. Coming back to the tab also picks up scope changes.
  const visible = tab === "sitemap";
  useEffect(() => {
    refresh();
    if (!visible) return;

    // Coalesce refreshes during bursts — no need to re-aggregate on every
    // single request when the browser is firing a waterfall.
    let timer: number | null = null;
    const bump = () => {
      if (timer != null) return;
      timer = window.setTimeout(() => {
        timer = null;
        refresh();
      }, 500);
    };
    const offEvent = onProxyEvent((e) => {
      if (e.type === "exchange_complete" || e.type === "exchange_error") bump();
    });
    const offLag = onProxyEventLagged(bump);
    return () => {
      if (timer != null) window.clearTimeout(timer);
      offEvent.then((u) => u());
      offLag.then((u) => u());
    };
  }, [visible]);

  useEffect(() => {
    const off = onHistoryCleared(() => setNodes([]));
    return () => {
      off.then((u) => u());
    };
  }, []);

  const shownNodes = useMemo(
    () => (inScopeOnly ? nodes.filter((n) => n.in_scope) : nodes),
    [nodes, inScopeOnly],
  );
  const filtered = useMemo<HostGroup[]>(() => {
    const groups = buildTree(shownNodes);
    const f = filter.trim().toLowerCase();
    if (!f) return groups;
    return filterTree(
      groups,
      (n, host) => host.toLowerCase().includes(f) || n.path.toLowerCase().includes(f),
    );
  }, [shownNodes, filter]);
  const rows = useMemo(() => visibleRows(filtered, toggled), [filtered, toggled]);
  const activeIndex = rows.findIndex((r) => r.key === active);

  // Site Map nodes carry no headers or bodies, so this is a bare request. The
  // Proxy tab can replay the original bytes.
  function stagedRequest(node: SiteMapNode) {
    const method = node.methods[0] ?? "GET";
    return {
      key: `sitemap-${originOf(node)}${node.path}-${Date.now()}`,
      label: `${method} ${node.host}${node.path}`,
      scheme: node.scheme,
      host: node.host,
      port: node.port,
      raw: `${method} ${node.path} HTTP/1.1\r\nHost: ${authorityOf(node)}\r\nConnection: close\r\n\r\n`,
    };
  }

  async function attempt(action: () => unknown) {
    try {
      await action();
      setErr(null);
    } catch (e: unknown) {
      setErr(errorText(e));
    }
  }

  function menuItemsFor(node: SiteMapNode): MenuItem[] {
    const { scheme, host, port, path } = node;
    return [
      {
        kind: "item",
        label: "Send to Repeater",
        accent: true,
        onClick: () => attempt(() => sendToRepeater(stagedRequest(node))),
      },
      { kind: "item", label: "Send to Intruder", onClick: () => sendToIntruder(stagedRequest(node)) },
      { kind: "sep" },
      { kind: "item", label: "Analyze target", onClick: () => analyzeTarget(node) },
      { kind: "sep" },
      {
        kind: "item",
        label: "Copy URL",
        onClick: () => attempt(() => navigator.clipboard.writeText(originOf(node) + path)),
      },
      {
        kind: "item",
        label: "Open in Proxy",
        onClick: () => openInProxy({ scheme, host, port, path }),
      },
    ];
  }

  function toggle(key: string) {
    setToggled((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }

  function openMenu(row: TreeRow, x: number, y: number) {
    if (row.path?.node) setMenu({ x, y, node: row.path.node });
  }

  function onTreeKeyDown(e: KeyboardEvent) {
    if (rows.length === 0) return;
    const row = rows[activeIndex] as TreeRow | undefined;
    const go = (index: number) => {
      const i = Math.max(0, Math.min(rows.length - 1, index));
      setActive(rows[i].key);
      treeRef.current
        ?.querySelector(`#${rowId(i)}`)
        ?.scrollIntoView({ block: "nearest" });
    };
    const menuKey = e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey);
    if (e.key === "ArrowDown") go(activeIndex + 1);
    else if (e.key === "ArrowUp") go(activeIndex - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(rows.length - 1);
    else if (!row) return;
    else if (e.key === "ArrowRight" && row.expandable) {
      if (row.open) go(activeIndex + 1);
      else toggle(row.key);
    } else if (e.key === "ArrowLeft") {
      if (row.expandable && row.open) toggle(row.key);
      else if (row.parent) go(rows.findIndex((r) => r.key === row.parent));
    } else if ((e.key === "Enter" || e.key === " ") && row.expandable) toggle(row.key);
    else if (menuKey || e.key === "Enter") {
      const box = treeRef.current?.querySelector(`#${rowId(activeIndex)}`)?.getBoundingClientRect();
      openMenu(row, (box?.left ?? 0) + 24, box?.bottom ?? 0);
    } else return;
    e.preventDefault();
  }

  return (
    <div className="h-full flex flex-col">
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1">
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="filter host/path"
          className="bg-bg-2 px-2 h-7 rounded text-xs flex-1 min-w-[160px]"
        />
        <label className="flex items-center gap-1 text-xs text-fg-1">
          <input
            type="checkbox"
            checked={inScopeOnly}
            onChange={(e) => setInScopeOnly(e.target.checked)}
          />
          In-scope only
        </label>
        <button
          onClick={refresh}
          className="px-2 h-7 text-xs text-fg-1 hover:text-fg-0"
          title="Re-read aggregated history"
        >
          Refresh
        </button>
        <span className="text-xs text-fg-2">
          hosts: {filtered.length} · endpoints: {shownNodes.length}
        </span>
      </div>
      {err && (
        <div role="alert" className="px-3 py-1 text-err text-xs border-b border-bg-3 break-words">
          {err}
        </div>
      )}

      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 flex flex-col">
          {filtered.length === 0 ? (
            <div className="m-auto text-fg-2 text-sm text-center max-w-md">
              {nodes.length === 0
                ? "Waiting for proxy traffic… browse through the proxy and this tab will fill in."
                : shownNodes.length === 0
                  ? "No captured endpoint is in scope."
                  : "No nodes match the current filter."}
            </div>
          ) : (
            <div
              ref={treeRef}
              role="tree"
              aria-label="Site map"
              aria-activedescendant={activeIndex >= 0 ? rowId(activeIndex) : undefined}
              tabIndex={0}
              onKeyDown={onTreeKeyDown}
              className="group flex-1 min-h-0 overflow-auto p-2"
            >
              {rows.map((row, i) => (
                <Row
                  key={row.key}
                  id={rowId(i)}
                  row={row}
                  last={i === rows.length - 1 || rows[i + 1].path === null}
                  active={i === activeIndex}
                  onClick={() => {
                    setActive(row.key);
                    if (row.expandable) toggle(row.key);
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setActive(row.key);
                    openMenu(row, e.clientX, e.clientY);
                  }}
                />
              ))}
            </div>
          )}
        </div>
        {analyzed != null && (
          <TargetReportPanel
            origin={analyzed}
            report={report}
            error={reportErr}
            onClose={() => showAnalysis(null)}
          />
        )}
      </div>

      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          items={menuItemsFor(menu.node)}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}

function authorityOf({ scheme, host, port }: { scheme: string; host: string; port: number }) {
  return port === (scheme === "https" ? 443 : 80) ? host : `${host}:${port}`;
}

function originOf(o: { scheme: string; host: string; port: number }): string {
  return `${o.scheme}://${authorityOf(o)}`;
}

function rowId(index: number): string {
  return `sitemap-row-${index}`;
}

function Row({
  id,
  row,
  last,
  active,
  onClick,
  onContextMenu,
}: {
  id: string;
  row: TreeRow;
  /** Closes the box drawn around each origin. */
  last: boolean;
  active: boolean;
  onClick: () => void;
  onContextMenu: (e: React.MouseEvent) => void;
}) {
  const node = row.path?.node ?? null;
  return (
    <div
      id={id}
      role="treeitem"
      aria-level={row.level}
      aria-expanded={row.expandable ? row.open : undefined}
      aria-selected={active}
      onClick={onClick}
      onContextMenu={onContextMenu}
      className={clsx(
        "flex items-center gap-1 px-2 text-xs font-mono cursor-pointer border-x border-bg-3",
        row.path
          ? "py-0.5 bg-bg-0 hover:bg-bg-2"
          : "h-8 bg-bg-1 border-y rounded-t [&:not(:first-child)]:mt-2",
        last && "border-b rounded-b",
        active && "bg-bg-2 group-focus-visible:outline group-focus-visible:outline-1 group-focus-visible:outline-accent",
      )}
      style={row.path ? { paddingLeft: 8 + (row.level - 2) * 14 } : undefined}
    >
      <span aria-hidden className="w-3 text-fg-2">
        {row.expandable ? (row.open ? "▾" : "▸") : " "}
      </span>
      {row.path ? (
        <span className={node ? "text-fg-0" : "text-fg-2"}>{row.path.label}</span>
      ) : (
        <>
          <span className="text-fg-0">{originOf(row.group)}</span>
          <span className="ml-auto text-2xs text-fg-2 font-sans">{row.group.totalCount} hits</span>
        </>
      )}
      {node && (
        <>
          <span className="ml-2 flex items-center gap-1">
            {node.methods.map((m) => (
              <span key={m} className="px-1 text-2xs uppercase text-accent bg-accent/10 rounded">
                {m}
              </span>
            ))}
          </span>
          <span className={clsx("ml-auto text-2xs", statusClass(worstStatus(node)))}>
            {node.status_codes.length > 0 ? node.status_codes.join(", ") : "—"}
          </span>
          <span className="text-fg-2 text-2xs ml-2 w-12 text-right">×{node.count}</span>
          <span className="text-fg-2 text-2xs ml-2 w-28 text-right truncate" title={node.last_seen}>
            {shortTime(node.last_seen)}
          </span>
        </>
      )}
    </div>
  );
}

function TargetReportPanel({
  origin,
  report,
  error,
  onClose,
}: {
  origin: string;
  report: TargetReport | null;
  error: string | null;
  onClose: () => void;
}) {
  return (
    <div className="w-[360px] shrink-0 border-l border-bg-3 bg-bg-0 flex flex-col min-h-0">
      <div className="flex items-center gap-2 px-3 h-8 border-b border-bg-3 bg-bg-1 shrink-0">
        <span className="text-2xs uppercase tracking-wide text-fg-1">Target analysis</span>
        <span className="text-2xs text-fg-2 font-mono truncate" title={origin}>
          {origin}
        </span>
        <button
          onClick={onClose}
          className="ml-auto text-fg-2 hover:text-fg-0 text-sm leading-none"
          title="Close analysis"
          aria-label="Close analysis"
        >
          ×
        </button>
      </div>
      <div className="flex-1 overflow-auto p-3 text-xs space-y-4">
        {error ? (
          <div className="text-err">{error}</div>
        ) : !report ? (
          <div className="text-fg-2">Analyzing…</div>
        ) : (
          <>
            <Section title={`Paths (${report.paths.length})`}>
              {report.paths.length === 0 ? (
                <div className="text-fg-2">No paths observed.</div>
              ) : (
                <div className="space-y-1">
                  {report.paths.map((p) => (
                    <div key={p.path} className="flex items-center gap-2 font-mono">
                      <span className="text-fg-0 truncate flex-1" title={p.path}>
                        {p.path}
                      </span>
                      <span className="flex items-center gap-1">
                        {p.methods.map((m) => (
                          <span key={m} className="px-1 text-2xs uppercase text-accent bg-accent/10 rounded">
                            {m}
                          </span>
                        ))}
                      </span>
                      {p.dynamic && (
                        <span className="px-1 text-2xs uppercase text-warn bg-warn/10 rounded">dyn</span>
                      )}
                      <span className="text-fg-2 text-2xs w-10 text-right">×{p.count}</span>
                    </div>
                  ))}
                </div>
              )}
            </Section>

            <Section title={`Parameters (${report.params.length})`}>
              {report.params.length === 0 ? (
                <div className="text-fg-2">No parameters observed.</div>
              ) : (
                <div className="space-y-1">
                  {report.params.map((pr) => (
                    <div key={pr.name} className="font-mono">
                      <div className="flex items-center gap-2">
                        <span className="text-fg-0 truncate flex-1" title={pr.name}>
                          {pr.name}
                        </span>
                        <span className="flex items-center gap-1">
                          {pr.locations.map((l) => (
                            <span key={l} className="px-1 text-2xs text-fg-2 bg-bg-2 rounded">
                              {l}
                            </span>
                          ))}
                        </span>
                        <span className="text-fg-2 text-2xs">{pr.distinctValues} val</span>
                      </div>
                      {pr.example && (
                        <div className="text-fg-2 text-2xs truncate" title={pr.example}>
                          e.g. {pr.example}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Section>

            <Section title={`Auth surfaces (${report.authSurfaces.length})`}>
              {report.authSurfaces.length === 0 ? (
                <div className="text-fg-2">None detected.</div>
              ) : (
                <div className="flex flex-wrap gap-1">
                  {report.authSurfaces.map((a) => (
                    <span
                      key={a}
                      className="px-1.5 h-5 inline-flex items-center rounded border border-warn/40 bg-warn/10 text-warn text-2xs font-mono"
                    >
                      {a}
                    </span>
                  ))}
                </div>
              )}
            </Section>
          </>
        )}
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-2xs uppercase tracking-wide text-fg-2 mb-1">{title}</div>
      {children}
    </div>
  );
}

function statusClass(worst: number | null): string {
  if (worst == null) return "text-fg-2";
  if (worst >= 500) return "text-err";
  if (worst >= 400) return "text-warn";
  if (worst >= 300) return "text-accent";
  return "text-ok";
}

function shortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const now = Date.now();
  const ago = now - d.getTime();
  if (ago < 60_000) return `${Math.max(0, Math.floor(ago / 1000))}s ago`;
  if (ago < 3_600_000) return `${Math.floor(ago / 60_000)}m ago`;
  if (ago < 86_400_000) return `${Math.floor(ago / 3_600_000)}h ago`;
  return d.toISOString().slice(0, 10);
}
