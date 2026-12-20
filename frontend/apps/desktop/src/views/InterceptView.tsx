import { useCallback, useEffect, useState, type Dispatch, type SetStateAction } from "react";
import clsx from "clsx";
import {
  api,
  onProxyEvent,
  type InterceptedRequestBody,
  type InterceptedRequestSummary,
} from "../ipc";
import { useNav } from "../context";
import { InterceptRulesPanel } from "./InterceptRulesPanel";
import { InterceptWebsocket } from "./InterceptWebsocket";
import { BinaryBodyNote } from "../components/BinaryBodyNote";
import {
  loadMessage,
  removeBinaryBody,
  restoreLineEndings,
  toLf,
  wireMessage,
  withContentLength,
  type HttpMessage,
} from "../lib/rawHttp";

const EMPTY: HttpMessage = { text: "", binaryBody: null };

type InterceptTab = "http" | "ws";

export function InterceptView() {
  // Read interceptor state from the shared nav context so the toggle stays
  // in sync with the header pill + Proxy-tab button even when the user
  // switches tabs or toggles from elsewhere.
  const { interceptEnabled, toggleIntercept } = useNav();
  const [tab, setTab] = useState<InterceptTab>("http");
  const [pending, setPending] = useState<InterceptedRequestSummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [body, setBody] = useState<InterceptedRequestBody | null>(null);
  const [edited, setEdited] = useState(EMPTY);
  // The message as loaded: the reference for line endings the textarea drops.
  const [loadedText, setLoadedText] = useState("");
  const [dirty, setDirty] = useState(false);
  const [autoContentLength, setAutoContentLength] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [rulesOpen, setRulesOpen] = useState(false);
  // False when the rules let every message through, so nothing will pause.
  const [canPause, setCanPause] = useState(true);

  const loadCanPause = useCallback(() => {
    if (!api.inTauri) return;
    api
      .interceptorRulesGet()
      .then((cfg) =>
        setCanPause(
          cfg.default_action === "intercept" || cfg.rules.some((r) => r.action === "intercept"),
        ),
      )
      .catch((e) => setErr(String(e)));
  }, []);

  useEffect(loadCanPause, [loadCanPause, interceptEnabled]);

  async function refreshList() {
    if (!api.inTauri) return;
    try {
      const list = await api.interceptorList();
      setPending(list);
      setSelected((cur) => {
        if (cur && list.some((p) => p.id === cur)) return cur;
        return list[0]?.id ?? null;
      });
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  useEffect(() => {
    refreshList();
    const off = onProxyEvent((e) => {
      if (
        e.type === "request_intercepted" ||
        e.type === "request_released" ||
        e.type === "response_intercepted" ||
        e.type === "response_released"
      ) {
        refreshList();
      }
    });
    return () => {
      off.then((u) => u());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Clear first: an edit of the previous message must never be forwarded as
  // the next one while that is still loading.
  useEffect(() => {
    setBody(null);
    setEdited(EMPTY);
    setDirty(false);
    if (!selected) return;
    let cancelled = false;
    api
      .interceptorGet(selected)
      .then((b) => {
        if (cancelled) return;
        const message = loadMessage(b.raw, b.raw_b64);
        setBody(b);
        setEdited(message);
        setLoadedText(message.text);
      })
      .catch((e) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [selected]);

  async function toggle() {
    setErr(null);
    await toggleIntercept();
    // After disabling, everything gets force-forwarded on the Rust side.
    await refreshList();
  }

  async function forward() {
    if (!selected) return;
    setErr(null);
    try {
      // Direction-aware command. Both forward funcs accept the optional
      // edited bytes; the backend's resolution map is shared across
      // request- and response-side pendings.
      const response = pending.find((p) => p.id === selected)?.direction === "response";
      if (response) {
        await api.interceptResponseForward(selected, dirty ? wireMessage(edited) : undefined);
      } else {
        // The proxy re-frames edited responses itself, but not requests.
        const message = autoContentLength ? withContentLength(edited) : edited;
        await api.interceptorForward(selected, dirty ? wireMessage(message) : undefined);
      }
      setPending((list) => list.filter((p) => p.id !== selected));
      setSelected(null);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  async function dropReq() {
    if (!selected) return;
    setErr(null);
    try {
      const response = pending.find((p) => p.id === selected)?.direction === "response";
      if (response) {
        await api.interceptResponseDrop(selected);
      } else {
        await api.interceptorDrop(selected);
      }
      setPending((list) => list.filter((p) => p.id !== selected));
      setSelected(null);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  return (
    <div className="h-full flex flex-col">
      {/* HTTP / WebSocket selector. The two interceptors are separate state
          machines on the backend, so we show one or the other. */}
      <div className="flex items-center gap-2 px-3 h-9 border-b border-bg-3 bg-bg-1">
        <button
          onClick={() => setTab("http")}
          className={clsx(
            "px-3 h-7 text-xs rounded",
            tab === "http" ? "bg-bg-3 text-fg-0" : "text-fg-1 hover:text-fg-0",
          )}
        >
          HTTP
        </button>
        <button
          onClick={() => setTab("ws")}
          className={clsx(
            "px-3 h-7 text-xs rounded",
            tab === "ws" ? "bg-bg-3 text-fg-0" : "text-fg-1 hover:text-fg-0",
          )}
        >
          WebSocket
        </button>
      </div>

      {tab === "ws" ? (
        <InterceptWebsocket />
      ) : (
        <HttpInterceptPanel
          interceptEnabled={interceptEnabled}
          toggle={toggle}
          rulesOpen={rulesOpen}
          setRulesOpen={setRulesOpen}
          canPause={canPause}
          onRulesApplied={loadCanPause}
          pending={pending}
          err={err}
          selected={selected}
          setSelected={setSelected}
          body={body}
          edited={edited}
          loadedText={loadedText}
          onEdit={(message) => {
            setEdited(message);
            setDirty(true);
          }}
          dirty={dirty}
          autoContentLength={autoContentLength}
          setAutoContentLength={setAutoContentLength}
          forward={forward}
          dropReq={dropReq}
        />
      )}
    </div>
  );
}

function HttpInterceptPanel({
  interceptEnabled,
  toggle,
  rulesOpen,
  setRulesOpen,
  canPause,
  onRulesApplied,
  pending,
  err,
  selected,
  setSelected,
  body,
  edited,
  loadedText,
  onEdit,
  dirty,
  autoContentLength,
  setAutoContentLength,
  forward,
  dropReq,
}: {
  interceptEnabled: boolean;
  toggle: () => Promise<void>;
  rulesOpen: boolean;
  setRulesOpen: Dispatch<SetStateAction<boolean>>;
  canPause: boolean;
  onRulesApplied: () => void;
  pending: InterceptedRequestSummary[];
  err: string | null;
  selected: string | null;
  setSelected: Dispatch<SetStateAction<string | null>>;
  body: InterceptedRequestBody | null;
  edited: HttpMessage;
  loadedText: string;
  onEdit: (message: HttpMessage) => void;
  dirty: boolean;
  autoContentLength: boolean;
  setAutoContentLength: Dispatch<SetStateAction<boolean>>;
  forward: () => Promise<void>;
  dropReq: () => Promise<void>;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 min-h-10 border-b border-bg-3 bg-bg-1">
        <button
          onClick={toggle}
          className={clsx(
            "px-3 h-7 text-xs rounded",
            interceptEnabled ? "bg-warn/20 text-warn" : "bg-bg-2 text-fg-1",
          )}
          title="Toggle request interception"
        >
          intercept is {interceptEnabled ? "ON" : "off"}
        </button>
        <span className="text-xs text-fg-2">
          {!interceptEnabled
            ? "turn on to hold outbound requests for editing"
            : canPause
              ? "requests are paused here until you forward / drop"
              : "the current rules do not pause anything"}
        </span>
        <button
          onClick={() => setRulesOpen((o) => !o)}
          aria-expanded={rulesOpen}
          className={clsx(
            "px-3 h-7 text-xs rounded border",
            rulesOpen ? "bg-bg-3 text-fg-0 border-accent" : "bg-bg-2 text-fg-1 border-bg-3",
          )}
          title="Show / hide the auto-forward rule editor"
        >
          Rules <span aria-hidden="true">{rulesOpen ? "▾" : "▸"}</span>
        </button>
        <span className="ml-auto text-xs text-fg-2">pending: {pending.length}</span>
        {err && (
          <div role="alert" className="basis-full text-err text-xs break-words">
            {err}
          </div>
        )}
      </div>

      <InterceptRulesPanel
        open={rulesOpen}
        onClose={() => setRulesOpen(false)}
        onApplied={onRulesApplied}
      />

      {pending.length === 0 ? (
        <div className="m-auto text-fg-2 text-sm">
          {!interceptEnabled
            ? "Interception is off."
            : canPause
              ? "Waiting for outbound requests…"
              : "Nothing will be paused. Add an intercept rule or change the default action."}
        </div>
      ) : (
        <div className="flex-1 min-h-0 grid grid-cols-[clamp(180px,30%,320px)_minmax(0,1fr)] gap-px bg-bg-3">
          <div className="bg-bg-0 overflow-auto">
            {pending.map((p) => (
              <button
                key={p.id}
                onClick={() => setSelected(p.id)}
                className={clsx(
                  "block w-full text-left px-3 py-2 border-b border-bg-2 text-xs",
                  selected === p.id ? "bg-bg-2 text-fg-0" : "text-fg-1 hover:bg-bg-2",
                )}
              >
                <div className="font-mono truncate flex items-center gap-2">
                  <span
                    className={clsx(
                      "px-1.5 rounded text-2xs font-semibold",
                      p.direction === "response"
                        ? "bg-warn/30 text-warn"
                        : "bg-accent/30 text-accent",
                    )}
                  >
                    {p.direction === "response" ? "RES" : "REQ"}
                  </span>
                  {p.direction === "response" && p.status != null ? (
                    <span className="text-fg-0 font-semibold">{p.status}</span>
                  ) : (
                    <span className="text-accent">{p.method}</span>
                  )}{" "}
                  <span className="text-fg-0 truncate">{p.path}</span>
                </div>
                <div className="text-fg-2 font-mono truncate">
                  {p.scheme}://{p.host}:{p.port} · {p.size} bytes
                </div>
              </button>
            ))}
          </div>
          <div className="bg-bg-0 flex flex-col min-h-0">
            <div className="flex flex-wrap items-center gap-2 px-3 py-1 min-h-9 border-b border-bg-3 bg-bg-1">
              <button
                onClick={forward}
                disabled={!selected}
                className="px-3 h-7 text-xs bg-ok/20 text-ok rounded disabled:opacity-50"
              >
                {dirty ? "Forward modified" : "Forward"}
              </button>
              <button
                onClick={dropReq}
                disabled={!selected}
                className="px-3 h-7 text-xs bg-err/20 text-err rounded disabled:opacity-50"
              >
                Drop
              </button>
              {body?.direction === "request" && (
                <label
                  className="flex items-center gap-1 text-xs text-fg-2"
                  title="Rewrite Content-Length to match the body length when forwarding an edited request. Turn off only if you're testing the header itself."
                >
                  <input
                    type="checkbox"
                    checked={autoContentLength}
                    onChange={(e) => setAutoContentLength(e.target.checked)}
                  />
                  auto Content-Length
                </label>
              )}
              {body && (
                <span className="text-2xs text-fg-2 ml-auto font-mono truncate">
                  {body.scheme}://{body.host}:{body.port}
                </span>
              )}
            </div>
            <textarea
              aria-label="Paused message"
              value={toLf(edited.text)}
              onChange={(e) =>
                onEdit({ ...edited, text: restoreLineEndings(e.target.value, loadedText) })
              }
              className="flex-1 min-h-0 bg-bg-0 p-3 text-xs font-mono outline-none resize-none"
              spellCheck={false}
              placeholder={selected ? "" : "Select a paused request."}
              disabled={!body}
            />
            {edited.binaryBody && (
              <BinaryBodyNote
                body={edited.binaryBody}
                onRemove={() => onEdit(removeBinaryBody(edited))}
              />
            )}
          </div>
        </div>
      )}
    </>
  );
}
