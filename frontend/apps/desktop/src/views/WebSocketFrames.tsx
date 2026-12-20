import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import { api, type WsFrameDto } from "../ipc";
import { SplitPane } from "../components/SplitPane";
import { useNav } from "../context";
import { errorText } from "../lib/errorText";

/// How often to ask for new frames while the panel is on screen.
const POLL_INTERVAL_MS = 250;
const PAGE = 1000;
/// Larger payloads are cut to this until the user asks for the rest.
const DISPLAY_LIMIT = 128 * 1024;

const OPCODE_LABELS: Record<number, string> = {
  0: "cont",
  1: "text",
  2: "binary",
  8: "close",
  9: "ping",
  10: "pong",
};

/** Text as is, anything else as a hex dump. */
export function formatPayload(bytes: Uint8Array, opcode: number): string {
  if (opcode !== 2) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      /* not text after all */
    }
  }
  const lines: string[] = [];
  for (let at = 0; at < bytes.length; at += 16) {
    const row = [...bytes.subarray(at, at + 16)];
    const hex = row.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const text = row.map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${at.toString(16).padStart(8, "0")}  ${hex.padEnd(47)}  ${text}`);
  }
  return lines.join("\n");
}

export function WebSocketFrames({ exchangeId }: { exchangeId: string }) {
  const visible = useNav().tab === "proxy";
  const [frames, setFrames] = useState<WsFrameDto[]>([]);
  const [selected, setSelected] = useState<WsFrameDto | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const lastSeq = useRef<number | undefined>(undefined);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setFrames([]);
    setSelected(null);
    setErr(null);
    lastSeq.current = undefined;
  }, [exchangeId]);

  useEffect(() => {
    if (!api.inTauri || !visible) return;
    let stopped = false;
    let timer: number | undefined;

    async function poll() {
      try {
        while (!document.hidden) {
          const page = await api.proxyWebsocketFrames(exchangeId, lastSeq.current, PAGE);
          if (stopped) return;
          if (page.length > 0) {
            lastSeq.current = page[page.length - 1].seq;
            setFrames((prev) => prev.concat(page));
          }
          setErr(null);
          if (page.length < PAGE) break;
        }
      } catch (e: unknown) {
        if (stopped) return;
        setErr(errorText(e));
      }
      timer = window.setTimeout(poll, POLL_INTERVAL_MS);
    }

    poll();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [exchangeId, visible]);

  const virtualizer = useVirtualizer({
    count: frames.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 44,
    overscan: 12,
  });

  function onKeyDown(e: KeyboardEvent) {
    if (frames.length === 0) return;
    const at = selected ? frames.findIndex((f) => f.seq === selected.seq) : -1;
    const to = {
      ArrowDown: at + 1,
      ArrowUp: at - 1,
      PageDown: at + 10,
      PageUp: at - 10,
      Home: 0,
      End: frames.length - 1,
    }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const index = Math.max(0, Math.min(frames.length - 1, to));
    setSelected(frames[index]);
    virtualizer.scrollToIndex(index);
  }

  return (
    <div className="h-full flex flex-col min-h-0">
      {err && (
        <div role="alert" className="px-3 py-1 text-err text-xs border-b border-bg-3 break-words">
          {err}
        </div>
      )}
      <SplitPane
        direction="horizontal"
        storageKey="ws-frames"
        defaultFraction={0.45}
        minFraction={0.2}
        className="flex-1"
      >
        <div className="h-full bg-bg-0 flex flex-col">
          <div className="px-3 py-1 text-2xs uppercase text-fg-2 border-b border-bg-3 bg-bg-1">
            Frames ({frames.length})
          </div>
          {frames.length === 0 && <div className="px-3 py-3 text-xs text-fg-2">No frames.</div>}
          <div
            ref={listRef}
            role="listbox"
            aria-label="Frames"
            aria-activedescendant={selected ? `ws-frame-${selected.seq}` : undefined}
            tabIndex={0}
            onKeyDown={onKeyDown}
            className="flex-1 min-h-0 overflow-auto"
          >
            <div
              role="presentation"
              style={{ height: virtualizer.getTotalSize(), position: "relative" }}
            >
              {virtualizer.getVirtualItems().map((vi) => {
                const f = frames[vi.index];
                return (
                  <div
                    key={f.seq}
                    id={`ws-frame-${f.seq}`}
                    role="option"
                    aria-selected={selected?.seq === f.seq}
                    onClick={() => setSelected(f)}
                    style={{ transform: `translateY(${vi.start}px)`, height: vi.size }}
                    className={clsx(
                      "absolute left-0 right-0 px-3 py-1 border-b border-bg-2 text-2xs font-mono cursor-pointer overflow-hidden",
                      selected?.seq === f.seq ? "bg-bg-2 text-fg-0" : "hover:bg-bg-2 text-fg-1",
                    )}
                  >
                    <div className="truncate">
                      <span className="text-fg-2 mr-2">#{f.seq}</span>
                      <span
                        className={clsx(
                          "px-1 rounded mr-2",
                          f.direction === "c2s"
                            ? "bg-accent/30 text-accent"
                            : "bg-warn/30 text-warn",
                        )}
                      >
                        {f.direction.toUpperCase()}
                      </span>
                      <span className="text-fg-0 mr-2">{OPCODE_LABELS[f.opcode] ?? f.opcode}</span>
                      <span className="text-fg-2">{f.size}B</span>
                    </div>
                    <div className="text-fg-2 truncate">{f.preview}</div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        {selected ? (
          <FramePayload key={selected.seq} exchangeId={exchangeId} frame={selected} />
        ) : (
          <div className="h-full flex items-center justify-center text-fg-2 text-sm">
            Select a frame.
          </div>
        )}
      </SplitPane>
    </div>
  );
}

function FramePayload({ exchangeId, frame }: { exchangeId: string; frame: WsFrameDto }) {
  const [bytes, setBytes] = useState<Uint8Array | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [all, setAll] = useState(false);

  useEffect(() => {
    let stale = false;
    api
      .websocketFramePayload(exchangeId, frame.seq)
      .then((b64) => {
        if (!stale) setBytes(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
      })
      .catch((e: unknown) => {
        if (!stale) setErr(errorText(e));
      });
    return () => {
      stale = true;
    };
  }, [exchangeId, frame.seq]);

  let shown = bytes;
  if (bytes && !all && bytes.length > DISPLAY_LIMIT) {
    // Cut between characters, so the text is still valid UTF-8.
    let end = DISPLAY_LIMIT;
    while (end > DISPLAY_LIMIT - 4 && (bytes[end] & 0xc0) === 0x80) end--;
    shown = bytes.subarray(0, end);
  }

  return (
    <div className="h-full bg-bg-0 flex flex-col">
      <div className="px-3 py-1 text-2xs uppercase text-fg-2 border-b border-bg-3 bg-bg-1 flex items-center gap-2">
        <span>
          Frame #{frame.seq} · {frame.direction.toUpperCase()} ·{" "}
          {OPCODE_LABELS[frame.opcode] ?? frame.opcode} · {frame.size}B
        </span>
        {bytes && shown !== bytes && (
          <button
            onClick={() => setAll(true)}
            className="ml-auto normal-case text-fg-1 hover:text-fg-0"
          >
            Show all {bytes.length.toLocaleString()} bytes
          </button>
        )}
      </div>
      {err ? (
        <div className="p-3 text-xs text-err">{err}</div>
      ) : (
        <pre
          tabIndex={0}
          aria-label="Frame payload"
          className="flex-1 min-h-0 p-3 text-xs font-mono overflow-auto whitespace-pre-wrap break-all"
        >
          {shown && formatPayload(shown, frame.opcode)}
        </pre>
      )}
    </div>
  );
}
