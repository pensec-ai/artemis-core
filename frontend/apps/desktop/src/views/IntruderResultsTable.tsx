import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import {
  api,
  onIntruderEvent,
  type AttackState,
  type AttackStatus,
  type IntruderRow,
  type IntruderRowDetail,
} from "../ipc";
import { useNav } from "../context";
import { sortRows, type SortDirection, type SortValue } from "../lib/sortRows";

type SortKey = "seq" | "payload" | "status" | "length" | "latency" | "match" | `extract:${number}`;
type Sort = { key: SortKey; direction: SortDirection } | null;

function sortValue(r: IntruderRow, key: SortKey): SortValue {
  switch (key) {
    case "seq":
      return r.seq;
    case "payload":
      return r.payload_preview;
    case "status":
      return r.status;
    case "length":
      return r.response_length;
    case "latency":
      return r.latency_ms;
    case "match":
      return r.grep_matched;
    default:
      return r.extracted[Number(key.slice("extract:".length))] ?? null;
  }
}

export const ATTACK_STATE_LABELS: Record<AttackState, string> = {
  running: "Running",
  done: "Done",
  cancelled: "Cancelled",
  failed: "Failed",
};

/** Most rows the backend returns at once. */
const PAGE = 5_000;
const MAX_ROWS = 100_000;

type Props = {
  attackId: string;
  /** Called with the status read when the table opens. */
  onStatus?: (status: AttackStatus) => void;
  onDone: () => void;
};

export function IntruderResultsTable({ attackId, onStatus, onDone }: Props) {
  const { sendToSequencer } = useNav();
  const [status, setStatus] = useState<AttackStatus | null>(null);
  const [rows, setRows] = useState<IntruderRow[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [detail, setDetail] = useState<IntruderRowDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [matchedOnly, setMatchedOnly] = useState(false);
  const [sort, setSort] = useState<Sort>(null);
  const parentRef = useRef<HTMLDivElement>(null);

  const extractColumns = status?.extracted_columns ?? [];
  const hasErrors = rows.some((r) => r.error);
  const hasGrep = extractColumns.length > 0 || rows.some((r) => r.grep_matched);
  const columns = gridTemplate(hasErrors, hasGrep, extractColumns);

  const visibleRows = useMemo(() => {
    const shown = matchedOnly ? rows.filter((r) => r.grep_matched) : rows;
    return sort ? sortRows(shown, (r) => sortValue(r, sort.key), sort.direction) : shown;
  }, [rows, matchedOnly, sort]);

  // Ascending, descending, then back to arrival order.
  function cycleSort(key: SortKey) {
    setSort((cur) => {
      if (cur?.key !== key) return { key, direction: "asc" };
      return cur.direction === "asc" ? { key, direction: "desc" } : null;
    });
  }

  // **StrictMode tolerance**: in dev React mounts → unmounts → mounts every
  // effect once on first run. Naively storing the listener-handle from
  // `onIntruderEvent(...).then(u => off = u)` leaks the listener if the
  // cleanup fires before the promise resolves: `off` is still undefined,
  // the listener attaches *after* unmount, and the next remount adds a
  // SECOND listener. Both call setRows, producing duplicate rows for
  // every event (each event's rows would arrive in our state twice).
  // The `cancelled` flag closes that gap by either skipping the late
  // attach altogether or detaching it as soon as it's available.
  //
  // We also de-dupe rows on append: even with the fix above, an in-flight
  // backend tick can race with the initial fetch (poller emits seq N–M
  // moments before our hydrate sees rows up to seq M+k), so we always
  // drop incoming rows whose seq we already have.
  useEffect(() => {
    let cancelled = false;
    let off: (() => void) | undefined;

    (async () => {
      try {
        const s = await api.intruderStatus(attackId);
        if (cancelled) return;
        // A status event may have arrived first and is newer.
        setStatus((cur) => cur ?? s);
        onStatus?.(s);
        let stored: IntruderRow[] = [];
        for (let offset = 0; ; offset += PAGE) {
          const { items } = await api.intruderResults(attackId, offset, PAGE);
          if (cancelled) return;
          stored = mergeRows(stored, items);
          const loaded = stored;
          // Rows streamed meanwhile go after the stored ones.
          setRows((prev) => mergeRows(loaded, prev));
          if (items.length < PAGE) return;
        }
      } catch (e: unknown) {
        if (!cancelled) setErr(String(e));
      }
    })();

    onIntruderEvent((ev) => {
      if (cancelled) return;
      if ("attack_id" in ev && ev.attack_id !== attackId) return;
      if (ev.type === "status" && ev.status.attack_id === attackId) {
        setStatus(ev.status);
      } else if (ev.type === "rows" && ev.attack_id === attackId) {
        setRows((prev) => mergeRows(prev, ev.rows));
      } else if (ev.type === "done" && ev.status.attack_id === attackId) {
        setStatus(ev.status);
      }
    }).then((u) => {
      // Component already unmounted before the listener attached —
      // detach immediately so we don't leak a callback on the bus.
      if (cancelled) {
        u();
      } else {
        off = u;
      }
    });
    return () => {
      cancelled = true;
      off?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attackId]);

  useEffect(() => {
    setDetail(null);
    if (selected == null) return;
    let cancelled = false;
    api
      .intruderGet(attackId, selected)
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        setErr(null);
      })
      .catch((e) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [attackId, selected]);

  const virtualizer = useVirtualizer({
    count: visibleRows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 24,
    overscan: 16,
  });

  function onListKeyDown(e: KeyboardEvent) {
    const last = visibleRows.length - 1;
    const at = visibleRows.findIndex((r) => r.seq === selected);
    const next = {
      ArrowDown: Math.min(at + 1, last),
      ArrowUp: Math.max(at - 1, 0),
      Home: 0,
      End: last,
    }[e.key];
    if (next === undefined || last < 0) return;
    e.preventDefault();
    setSelected(visibleRows[next].seq);
    virtualizer.scrollToIndex(next);
  }

  async function cancel() {
    setErr(null);
    try {
      await api.intruderCancel(attackId);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  async function sendToSequencerColumn(column: string) {
    try {
      const tokens = await api.sequencerCollectFromIntruder(attackId, column);
      sendToSequencer(tokens);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  const running = status?.state === "running";
  const total = status?.total ?? null;
  const sent = status?.sent ?? rows.length;

  return (
    <div className="flex flex-col h-full min-h-0 min-w-0">
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 min-h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="uppercase tracking-wide text-fg-2">Attack</span>
        <span className="font-mono text-fg-2 truncate" title={attackId}>
          {attackId.slice(0, 8)}…
        </span>
        <span
          className={clsx(
            "px-2 h-6 rounded text-2xs uppercase tracking-wide flex items-center",
            running
              ? "bg-accent/20 text-accent"
              : status?.state === "cancelled"
                ? "bg-warn/20 text-warn"
                : status?.state === "failed"
                  ? "bg-err/20 text-err"
                  : "bg-ok/20 text-ok",
          )}
        >
          {status ? ATTACK_STATE_LABELS[status.state] : "Loading"}
        </span>
        <span className="text-fg-2">
          sent <span className="text-fg-0 font-mono">{sent}</span>
          {total != null && <span className="text-fg-2"> / {total}</span>}
        </span>
        {rows.length === MAX_ROWS && sent > MAX_ROWS && (
          <span className="text-fg-2">last {MAX_ROWS.toLocaleString()} kept</span>
        )}
        {status && (
          <span className="text-fg-2">
            {(status.elapsed_ms / 1000).toFixed(1)}s
          </span>
        )}
        {running && (
          <button onClick={cancel} className="ml-auto px-3 h-7 bg-err/20 text-err rounded">
            Cancel
          </button>
        )}
        <button
          onClick={onDone}
          className={clsx(
            "px-3 h-7 bg-bg-2 border border-bg-3 rounded text-fg-1",
            !running && "ml-auto",
          )}
        >
          Back
        </button>
        {err && (
          <div role="alert" className="basis-full text-err break-words">
            {err}
          </div>
        )}
      </div>
      {status?.error && (
        <div role="alert" className="px-3 py-2 text-xs bg-err/10 text-err border-b border-bg-3 break-words">
          Attack stopped: {status.error}
        </div>
      )}

      <div className="flex-1 min-h-0 grid grid-cols-2 gap-px bg-bg-3">
        <div className="bg-bg-0 min-h-0 min-w-0 overflow-x-auto">
          <div
            className={clsx(
              "h-full flex flex-col min-h-0",
              hasErrors || hasGrep ? "min-w-[34rem]" : "min-w-[26rem]",
            )}
          >
            {hasGrep && (
              <div className="flex items-center gap-2 px-3 py-1 text-2xs border-b border-bg-3 bg-bg-1">
                <label className="flex items-center gap-1 text-fg-2">
                  <input
                    type="checkbox"
                    checked={matchedOnly}
                    onChange={(e) => setMatchedOnly(e.target.checked)}
                  />
                  Matched only
                </label>
                {extractColumns.length > 0 && (
                  <span className="text-fg-2">
                    Send to Sequencer:
                    {extractColumns.map((c) => (
                      <button
                        key={c}
                        onClick={() => sendToSequencerColumn(c)}
                        aria-label={`Send ${c} to Sequencer`}
                        className="ml-1 px-1 h-5 bg-bg-2 border border-bg-3 rounded text-fg-1 hover:text-fg-0"
                      >
                        {c}
                      </button>
                    ))}
                  </span>
                )}
              </div>
            )}
            <div className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1"
              style={{ gridTemplateColumns: columns }}
            >
              <SortHeader label="#" column="seq" sort={sort} onSort={cycleSort} />
              <SortHeader label="Payload" column="payload" sort={sort} onSort={cycleSort} />
              <SortHeader label="Status" column="status" sort={sort} onSort={cycleSort} />
              <SortHeader label="Length" column="length" sort={sort} onSort={cycleSort} />
              <SortHeader label="Latency" column="latency" sort={sort} onSort={cycleSort} />
              {hasErrors && <span>Error</span>}
              {hasGrep && (
                <SortHeader label="M" title="Matched" column="match" sort={sort} onSort={cycleSort} />
              )}
              {extractColumns.map((c, idx) => (
                <SortHeader
                  key={c}
                  label={c}
                  title={c}
                  column={`extract:${idx}`}
                  sort={sort}
                  onSort={cycleSort}
                />
              ))}
            </div>
            <div
              ref={parentRef}
              role="listbox"
              aria-label="Attack results"
              aria-activedescendant={selected == null ? undefined : `attack-row-${selected}`}
              tabIndex={0}
              onKeyDown={onListKeyDown}
              className="flex-1 overflow-y-auto overflow-x-hidden outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-accent"
            >
              <div
                style={{
                  height: virtualizer.getTotalSize(),
                  position: "relative",
                  width: "100%",
                }}
              >
                {virtualizer.getVirtualItems().map((vi) => {
                  const r = visibleRows[vi.index];
                  return (
                    <div
                      key={r.seq}
                      id={`attack-row-${r.seq}`}
                      role="option"
                      aria-selected={selected === r.seq}
                      onClick={() => setSelected(r.seq)}
                      className={clsx(
                        "absolute left-0 right-0 grid gap-2 px-3 py-1 text-xs cursor-pointer font-mono",
                        selected === r.seq
                          ? "outline outline-1 outline-accent text-fg-0"
                          : "text-fg-1 hover:bg-bg-2",
                      )}
                      style={{
                        transform: `translateY(${vi.start}px)`,
                        height: vi.size,
                        gridTemplateColumns: columns,
                      }}
                    >
                      <div className="text-fg-2">{r.seq}</div>
                      <div className="truncate" title={r.payload_preview}>
                        {r.payload_preview}
                      </div>
                      <div
                        className={clsx(
                          r.status === 0
                            ? "text-err"
                            : r.status >= 400
                              ? "text-warn"
                              : "text-ok",
                        )}
                      >
                        {r.status === 0 ? "—" : r.status}
                      </div>
                      <div className="text-fg-2">{r.response_length}</div>
                      <div className="text-fg-2">{r.latency_ms}ms</div>
                      {hasErrors && (
                        <div className="truncate text-err" title={r.error ?? ""}>
                          {r.error}
                        </div>
                      )}
                      {hasGrep && (
                        <div className={r.grep_matched ? "text-ok" : "text-fg-2"}>
                          {r.grep_matched ? "✓" : "·"}
                        </div>
                      )}
                      {extractColumns.map((c, idx) => (
                        <div key={c} className="truncate text-fg-1" title={r.extracted[idx] ?? ""}>
                          {r.extracted[idx] ?? "—"}
                        </div>
                      ))}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>

        <div className="bg-bg-0 flex flex-col min-h-0 min-w-0">
          {detail ? (
            <div className="grid grid-rows-2 h-full gap-px bg-bg-3">
              <BodyPane title="Request" body={detail.request} size={detail.request_size} />
              <BodyPane title="Response" body={detail.response} size={detail.response_size} />
            </div>
          ) : (
            <div className="m-auto text-fg-2 text-sm">Select a row to inspect.</div>
          )}
        </div>
      </div>
    </div>
  );
}

function SortHeader({
  label,
  title,
  column,
  sort,
  onSort,
}: {
  label: string;
  title?: string;
  column: SortKey;
  sort: Sort;
  onSort: (key: SortKey) => void;
}) {
  const direction = sort?.key === column ? sort.direction : null;
  return (
    <button
      onClick={() => onSort(column)}
      title={title}
      className={clsx(
        "flex items-center gap-0.5 min-w-0 uppercase tracking-wide text-left hover:text-fg-0",
        direction && "text-fg-0",
      )}
    >
      <span className="truncate">{label}</span>
      {direction && <span aria-hidden="true">{direction === "asc" ? "▲" : "▼"}</span>}
    </button>
  );
}

/// Append `incoming` rows to `prev`, dropping any whose seq already
/// appears in `prev`. Necessary because (a) hydrate-on-mount and the
/// streaming listener can both deliver the same seq if a backend tick
/// fires between the two, and (b) StrictMode can briefly run two
/// listeners before the cleanup catches up.
/// Keeps the newest `MAX_ROWS`, as the backend does.
function mergeRows(prev: IntruderRow[], incoming: IntruderRow[]): IntruderRow[] {
  if (incoming.length === 0) return prev;
  const seen = new Set(prev.map((r) => r.seq));
  const novel = incoming.filter((r) => !seen.has(r.seq));
  if (novel.length === 0) return prev;
  return prev.concat(novel).slice(-MAX_ROWS);
}

function gridTemplate(hasErrors: boolean, hasGrep: boolean, extractColumns: string[]): string {
  const parts = ["50px", "minmax(0, 1fr)", "64px", "90px", "80px"];
  if (hasErrors) parts.push("minmax(0, 1.5fr)");
  if (hasGrep) parts.push("32px");
  for (let i = 0; i < extractColumns.length; i++) {
    parts.push("minmax(60px, 140px)");
  }
  return parts.join(" ");
}

function BodyPane({ title, body, size }: { title: string; body: string; size: number }) {
  return (
    <div className="bg-bg-0 flex flex-col min-h-0">
      <div className="px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 flex items-center gap-2">
        <span>{title}</span>
        <span className="ml-auto">{size} bytes</span>
      </div>
      <pre className="flex-1 overflow-auto p-3 text-xs font-mono whitespace-pre-wrap break-all">
        {body}
      </pre>
    </div>
  );
}
