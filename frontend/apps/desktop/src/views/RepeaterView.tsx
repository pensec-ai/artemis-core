import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import clsx from "clsx";
import { api } from "../ipc";
import { useNav } from "../context";
import { BinaryBodyNote } from "../components/BinaryBodyNote";
import { ContextMenu, type MenuItem } from "../components/ContextMenu";
import { Inspector } from "../components/Inspector";
import { manualApi } from "../api/manual";
import { parseMessage } from "../inspector/parse";
import { DocsLink } from "../components/DocsLink";
import { saveTextFile } from "../lib/saveFile";
import {
  encodeText,
  loadMessage,
  removeBinaryBody,
  restoreLineEndings,
  splitMessage,
  toB64,
  toLf,
  wireMessage,
  withContentLength,
  type HttpMessage,
} from "../lib/rawHttp";

type Tab = {
  id: string;
  label: string;
  scheme: string;
  host: string;
  port: number;
  history_len: number;
};

type SendResult = Awaited<ReturnType<typeof api.repeaterSend>>;

/** What one tab shows. Kept for every opened tab, so switching tabs loses
 *  nothing and a late response lands where it was requested. */
type TabState = {
  message: HttpMessage;
  /** The request as loaded: the reference for line endings the textarea drops. */
  loadedText: string;
  scheme: string;
  host: string;
  port: string;
  targetErr: string | null;
  result: SendResult | null;
  busy: boolean;
  err: string | null;
};

type MenuState = { x: number; y: number; tab: Tab } | null;

function targetError(host: string, port: string): string | null {
  if (!host.trim() || /[\s/?#@]/.test(host.trim())) return "Enter a host name or IP address.";
  const n = Number(port);
  if (!/^\d+$/.test(port.trim()) || n < 1 || n > 65535) return "Port must be from 1 to 65535.";
  return null;
}

export function RepeaterView() {
  const {
    repeaterBump,
    repeaterFocusId,
    clearRepeaterFocus,
    truncatedRepeaterIds,
    pushAgentAttachment,
  } = useNav();
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [states, setStates] = useState<Record<string, TabState>>({});
  const [autoContentLength, setAutoContentLength] = useState(true);
  const [viewErr, setViewErr] = useState<string | null>(null);
  const [menu, setMenu] = useState<MenuState>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const [showInspector, setShowInspector] = useState(false);
  const [pocBusy, setPocBusy] = useState(false);
  const [savedPoc, setSavedPoc] = useState<{ tab: string; path: string } | null>(null);
  const tabListRef = useRef<HTMLDivElement>(null);

  const current = active ? states[active] : undefined;
  const err = current?.err ?? viewErr;

  /** Ignored for a tab that has been closed. */
  function patchTab(id: string, patch: Partial<TabState>) {
    setStates((all) => (all[id] ? { ...all, [id]: { ...all[id], ...patch } } : all));
  }

  async function refresh() {
    if (!api.inTauri) return;
    try {
      const list = await api.repeaterList();
      setTabs(list);
      if (repeaterFocusId && list.some((t) => t.id === repeaterFocusId)) {
        setActive(repeaterFocusId);
        clearRepeaterFocus();
      } else {
        setActive((id) => (id && list.some((t) => t.id === id) ? id : (list[0]?.id ?? null)));
      }
    } catch (e: unknown) {
      setViewErr(String(e));
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [repeaterBump]);

  useEffect(() => {
    setViewErr(null);
    if (!api.inTauri || !active || states[active]) return;
    let cancelled = false;
    api
      .repeaterGet(active)
      .then((t) => {
        if (cancelled) return;
        const message = loadMessage(t.raw, t.raw_b64);
        setStates((all) => ({
          ...all,
          [active]: {
            message,
            loadedText: message.text,
            scheme: t.scheme,
            host: t.host,
            port: String(t.port),
            targetErr: null,
            result: null,
            busy: false,
            err: null,
          },
        }));
      })
      .catch((e) => {
        if (!cancelled) setViewErr(String(e));
      });
    return () => {
      cancelled = true;
    };
    // Loaded once per tab; later changes live in `states`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  /** Save the target. False, with the reason shown, when it was not saved. */
  async function commitTarget(id: string, tab: TabState): Promise<boolean> {
    const invalid = targetError(tab.host, tab.port);
    if (invalid) {
      patchTab(id, { targetErr: invalid });
      return false;
    }
    const target = { scheme: tab.scheme, host: tab.host.trim(), port: Number(tab.port) };
    try {
      await api.repeaterUpdateTarget(id, target.scheme, target.host, target.port);
    } catch (e: unknown) {
      patchTab(id, { targetErr: `Target not changed: ${e}` });
      return false;
    }
    patchTab(id, { targetErr: null });
    setTabs((list) => list.map((t) => (t.id === id ? { ...t, ...target } : t)));
    return true;
  }

  function saveTarget() {
    if (active && current) void commitTarget(active, current);
  }

  async function send() {
    if (!active || !current || current.busy) return;
    const id = active;
    const message = autoContentLength ? withContentLength(current.message) : current.message;
    patchTab(id, { message, busy: true, err: null });
    try {
      if (!(await commitTarget(id, current))) return;
      patchTab(id, { result: await api.repeaterSend(id, wireMessage(message)) });
    } catch (e: unknown) {
      patchTab(id, { err: String(e) });
    } finally {
      patchTab(id, { busy: false });
    }
  }

  async function closeTab(id: string) {
    if (!api.inTauri) return;
    try {
      await api.repeaterClose(id);
      const at = tabs.findIndex((t) => t.id === id);
      const remaining = tabs.filter((t) => t.id !== id);
      setTabs((list) => list.filter((t) => t.id !== id));
      setStates(({ [id]: _closed, ...rest }) => rest);
      setActive((cur) =>
        cur === id ? (remaining[Math.min(at, remaining.length - 1)]?.id ?? null) : cur,
      );
    } catch (e: unknown) {
      setViewErr(String(e));
    }
  }

  function onTabKeyDown(e: KeyboardEvent, index: number) {
    const last = tabs.length - 1;
    const next = {
      ArrowRight: index === last ? 0 : index + 1,
      ArrowLeft: index === 0 ? last : index - 1,
      Home: 0,
      End: last,
    }[e.key];
    if (next !== undefined) {
      e.preventDefault();
      setActive(tabs[next].id);
      tabListRef.current?.querySelectorAll<HTMLElement>("[role=tab]")[next]?.focus();
    } else if (e.key === "F2") {
      e.preventDefault();
      startRename(tabs[index]);
    } else if (e.key === "Delete") {
      e.preventDefault();
      void closeTab(tabs[index].id);
    }
  }

  function startRename(t: Tab) {
    setRenamingId(t.id);
    setRenameDraft(t.label);
  }

  async function commitRename() {
    const id = renamingId;
    const label = renameDraft.trim();
    setRenamingId(null);
    if (!id || !label) return;
    try {
      await api.repeaterRename(id, label);
      setTabs((list) => list.map((t) => (t.id === id ? { ...t, label } : t)));
    } catch (e: unknown) {
      setViewErr(String(e));
    }
  }

  function cancelRename() {
    setRenamingId(null);
    setRenameDraft("");
  }

  function menuItemsFor(t: Tab): MenuItem[] {
    return [
      { kind: "item", label: "Rename", accent: true, onClick: () => startRename(t) },
      { kind: "item", label: "Close tab", onClick: () => closeTab(t.id) },
    ];
  }

  function updateText(text: string) {
    if (active && current) patchTab(active, { message: { ...current.message, text } });
  }

  function updateTarget(patch: Partial<Pick<TabState, "scheme" | "host" | "port">>) {
    if (active) patchTab(active, { ...patch, targetErr: null });
  }

  /** Scheme://host[:port] for the active target, omitting the default port. */
  function targetOrigin({ scheme, host, port }: TabState): string {
    const portPart = Number(port) !== (scheme === "https" ? 443 : 80) ? `:${port}` : "";
    return `${scheme}://${host}${portPart}`;
  }

  async function generateCsrf() {
    if (!active || !current || pocBusy) return;
    const id = active;
    setPocBusy(true);
    patchTab(id, { err: null });
    try {
      const { text, binaryBody } = current.message;
      const parsed = parseMessage(text);
      const method = parsed.method ?? "GET";
      const path = parsed.target ?? "/";
      const headers = parsed.fields
        .filter((f) => f.section === "headers")
        .map((f) => [f.name, f.value] as [string, string]);
      const body = binaryBody?.bytes ?? encodeText(splitMessage(text).body);
      const poc = await manualApi.csrfGenerate({
        method,
        url: `${targetOrigin(current)}${path}`,
        headers,
        bodyB64: body.length ? toB64(body) : undefined,
      });
      const saved = await saveTextFile(`csrf-poc-${Date.now()}.html`, poc.html);
      setSavedPoc(saved ? { tab: id, path: saved } : null);
    } catch (e: unknown) {
      patchTab(id, { err: String(e) });
    } finally {
      setPocBusy(false);
    }
  }

  // The Repeater has no exchange id (it sends raw bytes), so we attach the
  // absolute URL built from the target strip + request line instead.
  function sendToAgent() {
    if (!current) return;
    const parsed = parseMessage(current.message.text);
    const method = parsed.method ?? "GET";
    const path = parsed.target ?? "/";
    const url = `${targetOrigin(current)}${path}`;
    pushAgentAttachment({
      key: `url:${method}:${url}`,
      kind: "url",
      url,
      method,
      source: "repeater",
      label: `${method} ${url}`,
    });
  }

  async function generateClickjacking() {
    if (!active || !current || pocBusy) return;
    const id = active;
    setPocBusy(true);
    patchTab(id, { err: null });
    try {
      const parsed = parseMessage(current.message.text);
      const path = parsed.target ?? "/";
      const poc = await manualApi.clickbanditGenerate({
        targetUrl: `${targetOrigin(current)}${path}`,
      });
      const saved = await saveTextFile(`clickjacking-poc-${Date.now()}.html`, poc.html);
      setSavedPoc(saved ? { tab: id, path: saved } : null);
    } catch (e: unknown) {
      patchTab(id, { err: String(e) });
    } finally {
      setPocBusy(false);
    }
  }

  const hasTabs = tabs.length > 0;

  const result = current?.result;

  return (
    <div className="h-full flex flex-col min-w-0">
      <div className="flex flex-wrap items-center gap-2 px-3 py-1 min-h-9 border-b border-bg-3 bg-bg-1">
        {hasTabs ? (
          <div
            ref={tabListRef}
            role="tablist"
            aria-label="Repeater tabs"
            className="flex-1 min-w-[12rem] flex items-center gap-1 overflow-x-auto"
          >
            {tabs.map((t, i) => {
              if (renamingId === t.id) {
                return (
                  <input
                    key={t.id}
                    autoFocus
                    aria-label="Tab name"
                    value={renameDraft}
                    onChange={(e) => setRenameDraft(e.target.value)}
                    onBlur={commitRename}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") commitRename();
                      if (e.key === "Escape") cancelRename();
                    }}
                    className="bg-bg-0 px-2 h-6 rounded border border-accent text-xs w-32 font-mono outline-none shrink-0"
                  />
                );
              }
              return (
                <div
                  key={t.id}
                  role="presentation"
                  onDoubleClick={() => startRename(t)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setMenu({ x: e.clientX, y: e.clientY, tab: t });
                  }}
                  className={clsx(
                    "group h-6 text-xs rounded whitespace-nowrap border flex items-center shrink-0",
                    active === t.id
                      ? "bg-bg-3 text-fg-0 border-accent"
                      : "bg-bg-2 text-fg-1 border-bg-3 hover:bg-bg-3 hover:text-fg-0",
                  )}
                  title={`${t.scheme}://${t.host}:${t.port}`}
                >
                  <button
                    role="tab"
                    aria-selected={active === t.id}
                    tabIndex={active === t.id ? 0 : -1}
                    onClick={() => setActive(t.id)}
                    onKeyDown={(e) => onTabKeyDown(e, i)}
                    className="pl-2 pr-1 h-full"
                  >
                    {t.label} <span className="text-fg-2">· {t.host}</span>
                  </button>
                  <button
                    aria-label={`Close ${t.label}`}
                    title="Close tab"
                    tabIndex={active === t.id ? 0 : -1}
                    className="px-1.5 h-full text-fg-2 hover:text-err opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity"
                    onClick={() => closeTab(t.id)}
                    onDoubleClick={(e) => e.stopPropagation()}
                  >
                    ×
                  </button>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="flex-1 min-w-[12rem] text-xs text-fg-2 italic">
            No tabs. Right-click a request in the Proxy tab → “Send to Repeater” to add one.
          </div>
        )}
        <button
          onClick={send}
          disabled={!current || current.busy}
          className="px-3 h-6 text-xs bg-ok/20 text-ok rounded disabled:opacity-50"
        >
          {current?.busy ? "Sending…" : "Send"}
        </button>
        <label
          className="flex items-center gap-1 text-xs text-fg-2 whitespace-nowrap"
          title="Rewrite Content-Length to match the body length on send. Turn off only if you're testing the header itself."
        >
          <input
            type="checkbox"
            checked={autoContentLength}
            onChange={(e) => setAutoContentLength(e.target.checked)}
          />
          auto Content-Length
        </label>
        {result && (
          <>
            <span className={clsx("text-xs", result.status >= 400 ? "text-err" : "text-ok")}>
              {result.status}
            </span>
            <span className="text-fg-2 text-xs">{result.latency_ms}ms</span>
          </>
        )}
        <button
          onClick={generateCsrf}
          disabled={!current || pocBusy}
          className="px-2 h-6 text-xs bg-bg-2 text-fg-1 rounded whitespace-nowrap hover:text-fg-0 hover:bg-bg-3 disabled:opacity-50"
          title="Generate an auto-submitting CSRF PoC from this request"
        >
          CSRF PoC
        </button>
        <button
          onClick={generateClickjacking}
          disabled={!current || pocBusy}
          className="px-2 h-6 text-xs bg-bg-2 text-fg-1 rounded whitespace-nowrap hover:text-fg-0 hover:bg-bg-3 disabled:opacity-50"
          title="Generate a clickjacking PoC for this target"
        >
          Clickjacking PoC
        </button>
        <button
          onClick={sendToAgent}
          disabled={!current}
          className="px-2 h-6 text-xs rounded border whitespace-nowrap border-accent/50 text-accent bg-accent/10 hover:bg-accent/20 disabled:opacity-50"
          title="Attach this request's URL to Arti"
        >
          Send to Arti
        </button>
        <button
          onClick={() => setShowInspector((v) => !v)}
          aria-pressed={showInspector}
          className={clsx(
            "px-2 h-6 text-xs rounded border",
            showInspector
              ? "bg-bg-3 text-fg-0 border-accent"
              : "bg-bg-2 text-fg-1 border-bg-3 hover:text-fg-0 hover:bg-bg-3",
          )}
          title="Toggle the request Inspector"
        >
          Inspector
        </button>
        <DocsLink feature="repeater" className="ml-auto text-xs" />
        {err && (
          <div role="alert" className="basis-full text-err text-xs break-words">
            {err}
          </div>
        )}
        {savedPoc && savedPoc.tab === active && (
          <div
            role="status"
            className="basis-full min-w-0 text-ok text-xs truncate"
            title={savedPoc.path}
          >
            Saved to {savedPoc.path}
          </div>
        )}
      </div>

      {current && (
        <div className="flex flex-wrap items-center gap-2 px-3 py-1 min-h-8 border-b border-bg-3 bg-bg-1 text-xs text-fg-2">
          <span className="text-2xs uppercase tracking-wide">target</span>
          <select
            aria-label="Scheme"
            title="https sends the request over TLS"
            value={current.scheme}
            onChange={(e) => {
              const scheme = e.target.value;
              const swap = { https: ["80", "443"], http: ["443", "80"] }[scheme];
              updateTarget({
                scheme,
                port: current.port === swap?.[0] ? swap[1] : current.port,
              });
            }}
            onBlur={saveTarget}
            className="bg-bg-2 px-2 h-6 rounded"
          >
            <option value="https">https</option>
            <option value="http">http</option>
          </select>
          <span>://</span>
          <input
            aria-label="Host"
            value={current.host}
            onChange={(e) => updateTarget({ host: e.target.value })}
            onBlur={saveTarget}
            className="bg-bg-2 px-2 h-6 rounded w-56 min-w-0 font-mono"
          />
          <span>:</span>
          <input
            aria-label="Port"
            inputMode="numeric"
            value={current.port}
            onChange={(e) => updateTarget({ port: e.target.value })}
            onBlur={saveTarget}
            className="bg-bg-2 px-2 h-6 rounded w-20 font-mono"
          />
          {current.targetErr && (
            <span role="alert" className="text-err">
              {current.targetErr}
            </span>
          )}
        </div>
      )}

      {active && truncatedRepeaterIds.includes(active) && (
        <div className="px-3 py-1 border-b border-bg-3 bg-warn/10 text-warn text-xs">
          This request was captured incomplete. Part of its body is missing.
        </div>
      )}

      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 grid grid-cols-2 gap-px bg-bg-3">
          <div className="bg-bg-0 flex flex-col min-h-0 min-w-0">
            <textarea
              aria-label="Request"
              value={toLf(current?.message.text ?? "")}
              onChange={(e) =>
                current && updateText(restoreLineEndings(e.target.value, current.loadedText))
              }
              disabled={!current}
              placeholder={active ? "" : "No tab selected."}
              className="flex-1 min-h-0 bg-bg-0 p-3 text-xs font-mono outline-none resize-none disabled:opacity-60"
              spellCheck={false}
            />
            {active && current?.message.binaryBody && (
              <BinaryBodyNote
                body={current.message.binaryBody}
                onRemove={() => patchTab(active, { message: removeBinaryBody(current.message) })}
              />
            )}
          </div>
          <div className="bg-bg-0 flex flex-col min-h-0 min-w-0">
            {result?.response_truncated && (
              <div className="px-3 py-1 border-b border-bg-3 bg-warn/10 text-warn text-xs">
                Only the first 256 KiB is shown. {result.response_size.toLocaleString()} bytes
                received.
              </div>
            )}
            <pre
              aria-label="Response"
              className="flex-1 min-h-0 p-3 text-xs font-mono overflow-auto whitespace-pre-wrap break-all"
            >
              {result?.response || <span className="text-fg-2">No response yet.</span>}
            </pre>
          </div>
        </div>
        {showInspector && (
          <Inspector
            raw={current?.message.text ?? ""}
            onChange={current ? updateText : undefined}
            onClose={() => setShowInspector(false)}
          />
        )}
      </div>

      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          items={menuItemsFor(menu.tab)}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}
