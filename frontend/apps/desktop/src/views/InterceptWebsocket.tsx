// Separate component (rather than reusing the HTTP intercept view): a
// frame is a `(exchange_id, seq)` pair, not a stand-alone request, and the
// resolve calls take both.

import { useEffect, useState } from "react";
import clsx from "clsx";
import { api, type PendingWsFrame } from "../ipc";
import { decodeText, fromB64, restoreTextEndings, toB64, toLf } from "../lib/rawHttp";

/// Same rationale as `WebSocketFrames`: a short poll keeps the pending
/// list in sync without any event-subscription cleverness. The
/// `intercept_ws_pending` query is an in-memory `HashMap` lookup on the
/// Rust side, so the cost is essentially zero.
const POLL_INTERVAL_MS = 250;

/** A paused frame's full payload. Binary payloads are edited as hex. */
type LoadedFrame = { hex: boolean; original: string };

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(" ");
}

/** Null unless `hex` is whole bytes. Spaces and line breaks are ignored. */
function fromHex(hex: string): Uint8Array | null {
  const digits = hex.replace(/\s+/g, "");
  if (digits.length % 2 || /[^0-9a-f]/i.test(digits)) return null;
  return Uint8Array.from(digits.match(/../g) ?? [], (b) => parseInt(b, 16));
}

const DIRECTION = {
  c2s: { label: "C2S", title: "Client to server" },
  s2c: { label: "S2C", title: "Server to client" },
};

export function InterceptWebsocket() {
  const [enabled, setEnabled] = useState(false);
  const [pending, setPending] = useState<PendingWsFrame[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [frame, setFrame] = useState<LoadedFrame | null>(null);
  const [edited, setEdited] = useState<string>("");
  const [dirty, setDirty] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  function frameKey(p: { exchange_id: string; seq: number }): string {
    return `${p.exchange_id}#${p.seq}`;
  }

  async function refreshPending() {
    if (!api.inTauri) return;
    try {
      const list = await api.interceptWsPending();
      setPending(list);
      setSelectedKey((cur) => {
        if (cur && list.some((p) => frameKey(p) === cur)) return cur;
        return list.length > 0 ? frameKey(list[0]) : null;
      });
    } catch (e) {
      setErr(String(e));
    }
  }

  // Pull the current `intercept_ws_status` on mount so the toggle reflects
  // the backend state. Without this, leaving the sub-section and coming
  // back would render the toggle as OFF even when staging is actively
  // pausing frames — the local `useState` default lies until the user
  // clicks something.
  useEffect(() => {
    if (api.inTauri) {
      api
        .interceptWsStatus()
        .then(setEnabled)
        .catch((e) => setErr(String(e)));
    }
    refreshPending();
    const poll = window.setInterval(() => {
      refreshPending();
    }, POLL_INTERVAL_MS);
    return () => {
      window.clearInterval(poll);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    setFrame(null);
    setEdited("");
    setDirty(false);
    const p = pending.find((p) => frameKey(p) === selectedKey);
    if (!p) return;
    let cancelled = false;
    api
      .interceptWsGet(p.exchange_id, p.seq)
      .then((b64) => {
        if (cancelled) return;
        const bytes = fromB64(b64);
        const text = decodeText(bytes);
        const original = text ?? toHex(bytes);
        setFrame({ hex: text === null, original });
        setEdited(original);
      })
      .catch((e) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
    // The poll replaces `pending`; a frame's payload never changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedKey]);

  /** The edit to forward, undefined for none, or null when it is not valid. */
  function editedPayload() {
    if (!dirty || !frame) return undefined;
    if (!frame.hex) return { edited };
    const bytes = fromHex(edited);
    return bytes && { edited_b64: toB64(bytes) };
  }

  async function toggle() {
    setErr(null);
    try {
      const next = await api.interceptWsEnable(!enabled);
      setEnabled(next);
    } catch (e) {
      setErr(String(e));
    }
  }

  async function forward() {
    if (!selectedKey) return;
    const p = pending.find((p) => frameKey(p) === selectedKey);
    if (!p) return;
    const edit = editedPayload();
    if (edit === null) {
      setErr("Enter whole bytes as pairs of hex digits.");
      return;
    }
    setErr(null);
    try {
      await api.interceptWsForward(p.exchange_id, p.seq, edit);
      // Optimistic local removal — refresh will reconcile if the
      // backend list disagrees.
      setPending((list) => list.filter((q) => frameKey(q) !== selectedKey));
      setSelectedKey(null);
    } catch (e) {
      setErr(String(e));
    }
  }

  async function dropFrame() {
    if (!selectedKey) return;
    const p = pending.find((p) => frameKey(p) === selectedKey);
    if (!p) return;
    setErr(null);
    try {
      await api.interceptWsDrop(p.exchange_id, p.seq);
      setPending((list) => list.filter((q) => frameKey(q) !== selectedKey));
      setSelectedKey(null);
    } catch (e) {
      setErr(String(e));
    }
  }

  return (
    <div className="h-full flex flex-col">
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 min-h-10 border-b border-bg-3 bg-bg-1">
        <button
          onClick={toggle}
          className={clsx(
            "px-3 h-7 text-xs rounded",
            enabled ? "bg-warn/20 text-warn" : "bg-bg-2 text-fg-1",
          )}
          title="Toggle per-frame WebSocket interception"
        >
          ws intercept is {enabled ? "ON" : "off"}
        </button>
        <span className="text-xs text-fg-2">
          {enabled
            ? "every frame is paused here until you forward / drop"
            : "turn on to hold WebSocket frames for editing"}
        </span>
        <span className="ml-auto text-xs text-fg-2">pending: {pending.length}</span>
        {err && (
          <div role="alert" className="basis-full text-err text-xs break-words">
            {err}
          </div>
        )}
      </div>

      {pending.length === 0 ? (
        <div className="m-auto text-fg-2 text-sm">
          {enabled ? "Waiting for frames…" : "WebSocket interception is off."}
        </div>
      ) : (
        <div className="flex-1 min-h-0 grid grid-cols-[clamp(180px,30%,320px)_minmax(0,1fr)] gap-px bg-bg-3">
          <div className="bg-bg-0 overflow-auto">
            {pending.map((p) => {
              const k = frameKey(p);
              return (
                <button
                  key={k}
                  onClick={() => setSelectedKey(k)}
                  className={clsx(
                    "block w-full text-left px-3 py-2 border-b border-bg-2 text-xs",
                    selectedKey === k ? "bg-bg-2 text-fg-0" : "text-fg-1 hover:bg-bg-2",
                  )}
                >
                  <div className="font-mono truncate flex items-center gap-2">
                    <span
                      title={DIRECTION[p.direction].title}
                      className={clsx(
                        "px-1.5 rounded text-2xs font-semibold",
                        p.direction === "c2s"
                          ? "bg-accent/30 text-accent"
                          : "bg-warn/30 text-warn",
                      )}
                    >
                      {DIRECTION[p.direction].label}
                    </span>
                    <span className="text-fg-2">#{p.seq}</span>
                    <span className="text-fg-2">{p.size}B</span>
                  </div>
                  <div className="text-fg-2 font-mono truncate" title={p.exchange_id}>
                    {p.preview || <em>(binary / empty)</em>}
                  </div>
                </button>
              );
            })}
          </div>
          <div className="bg-bg-0 flex flex-col min-h-0">
            <div className="flex items-center gap-2 px-3 h-9 border-b border-bg-3 bg-bg-1">
              <button
                onClick={forward}
                disabled={!selectedKey}
                className="px-3 h-7 text-xs bg-ok/20 text-ok rounded disabled:opacity-50"
              >
                {dirty ? "Forward modified" : "Forward"}
              </button>
              <button
                onClick={dropFrame}
                disabled={!selectedKey}
                className="px-3 h-7 text-xs bg-err/20 text-err rounded disabled:opacity-50"
              >
                Drop
              </button>
              {frame && (
                <span className="text-2xs text-fg-2 ml-auto">
                  {frame.hex ? "Binary frame, shown as hex" : "Text"}
                </span>
              )}
            </div>
            <textarea
              aria-label="Frame payload"
              value={toLf(edited)}
              onChange={(e) => {
                setEdited(restoreTextEndings(e.target.value, frame?.original ?? ""));
                setDirty(true);
              }}
              className="flex-1 min-h-0 bg-bg-0 p-3 text-xs font-mono outline-none resize-none"
              spellCheck={false}
              placeholder={selectedKey ? "" : "Select a paused frame."}
              disabled={!frame}
            />
          </div>
        </div>
      )}
    </div>
  );
}
