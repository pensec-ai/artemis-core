// The Proxy grid's data: stored exchanges, newest first and loaded page by page,
// plus placeholders for requests that have not been stored yet.
//
// Ids are UUIDv7, so their string order is the order the requests started in. A
// slow request is therefore stored *below* newer rows that are already loaded;
// `settled` tracks such ids until their row has been read.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  onHistoryCleared,
  onProxyEvent,
  onProxyEventLagged,
  type ExchangeSummary,
  type HistoryFilter,
} from "../ipc";

const PAGE = 500;
const OLDER_PAGE = 1000;
const MAX_PAGE = 2000;
/** Live traffic triggers at most one read per interval. */
const REFRESH_MS = 250;
/** Placeholder changes are shown together, so a burst of events costs one render. */
const IN_FLIGHT_MS = 50;
/** How long a finished exchange may take to be written before it counts as
 *  filtered out (or, when an intercepted request was dropped, never stored). */
const SETTLE_MS = 1000;
/** Catches traffic from tools that raise no proxy events. */
const POLL_MS = 5000;

type InFlight = Map<string, ExchangeSummary>;

export function statusClassOf(code: number | null | undefined): number {
  return code != null && code >= 100 && code < 600 ? Math.floor(code / 100) : 0;
}

/** Whether a request that is not stored yet belongs in the filtered grid. Its
 *  bodies are unknown, so only searches over its URL can match. */
export function matchesInFlight(r: ExchangeSummary, f: HistoryFilter): boolean {
  if (f.status_classes && !f.status_classes.includes(statusClassOf(r.status_code))) return false;
  const ep = f.endpoint;
  if (
    ep &&
    (r.scheme !== ep.scheme ||
      r.host !== ep.host ||
      r.port !== ep.port ||
      r.path.split("?")[0] !== ep.path)
  ) {
    return false;
  }
  const fields = [r.method, r.host, r.path].map((s) => s.toLowerCase());
  const matches = (term: string) => fields.some((s) => s.includes(term));
  if (f.url_contains && !matches(f.url_contains.toLowerCase())) return false;
  if (!f.search) return true;
  const terms = f.search.toLowerCase().split(/\s+/);
  return !terms.some((t) => /["()]|^(and|or|not)$/.test(t)) && terms.every(matches);
}

/** Merge `extra` into `rows`, both newest first. `winner` is kept when both have
 *  a row. */
function merge(
  rows: ExchangeSummary[],
  extra: ExchangeSummary[],
  winner: "rows" | "extra",
): ExchangeSummary[] {
  if (extra.length === 0) return rows;
  const out: ExchangeSummary[] = [];
  let i = 0;
  for (const r of extra) {
    while (i < rows.length && rows[i].id > r.id) out.push(rows[i++]);
    const both = rows[i]?.id === r.id;
    out.push(both && winner === "rows" ? rows[i] : r);
    if (both) i++;
  }
  return out.concat(rows.slice(i));
}

export function useHistory(filter: HistoryFilter) {
  const [rows, setRowsState] = useState<ExchangeSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [inFlight, setInFlight] = useState<InFlight>(() => new Map());

  const rowsRef = useRef(rows);
  const inFlightRef = useRef<InFlight>(new Map());
  const filterRef = useRef(filter);
  filterRef.current = filter;
  /** Bumped when the filter changes or history is cleared: older reads are void. */
  const generation = useRef(0);
  /** The generation `rowsRef` was read for. */
  const loaded = useRef(-1);
  const reachedEnd = useRef(false);
  const settled = useRef(new Map<string, number>());
  const timer = useRef<number | undefined>(undefined);
  const inFlightTimer = useRef<number | undefined>(undefined);
  const running = useRef(false);
  const again = useRef(false);
  const loadingOlder = useRef(false);

  const actions = useMemo(() => {
    function setRows(next: ExchangeSummary[]) {
      rowsRef.current = next;
      setRowsState(next);
    }

    function updateInFlight(change: (m: InFlight) => void) {
      change(inFlightRef.current);
      if (inFlightTimer.current !== undefined) return;
      inFlightTimer.current = window.setTimeout(() => {
        inFlightTimer.current = undefined;
        setInFlight(new Map(inFlightRef.current));
      }, IN_FLIGHT_MS);
    }

    async function load() {
      const gen = generation.current;
      const f = filterRef.current;
      const startedAt = Date.now();
      try {
        const [head, count] = await Promise.all([
          api.listHistory({ ...f, limit: PAGE }),
          api.historyCount(f),
        ]);
        const newestLoaded = loaded.current === gen ? rowsRef.current[0]?.id : undefined;
        let fresh = head;
        let complete = head.length < PAGE;
        // After a burst, read on until this meets the rows already loaded.
        while (!complete && newestLoaded && fresh[fresh.length - 1].id > newestLoaded) {
          const page = await api.listHistory({
            ...f,
            limit: MAX_PAGE,
            before_id: fresh[fresh.length - 1].id,
          });
          fresh = fresh.concat(page);
          complete = page.length < MAX_PAGE;
        }

        const found = new Set(fresh.map((r) => r.id));
        const waiting = [...settled.current].slice(0, PAGE);
        const missing = waiting.map(([id]) => id).filter((id) => !found.has(id));
        const late =
          complete || missing.length === 0
            ? []
            : await api.listHistory({ ...f, ids: missing, limit: PAGE });
        for (const r of late) found.add(r.id);
        if (gen !== generation.current) return;

        const current = loaded.current === gen ? rowsRef.current : [];
        if (complete) {
          reachedEnd.current = true;
          setRows(fresh);
        } else {
          if (current.length === 0) reachedEnd.current = false;
          const oldestFresh = fresh[fresh.length - 1].id;
          const older = current.filter((r) => r.id < oldestFresh);
          // A late row below the loaded range arrives with its own page.
          const floor = reachedEnd.current ? "" : (older[older.length - 1]?.id ?? oldestFresh);
          setRows(
            fresh.concat(
              merge(
                older,
                late.filter((r) => r.id < oldestFresh && r.id >= floor),
                "extra",
              ),
            ),
          );
        }
        loaded.current = gen;
        setTotal(count);
        setError(null);

        const done = waiting.filter(
          ([id, at]) => found.has(id) || startedAt - at >= SETTLE_MS,
        );
        for (const [id, at] of done) {
          if (settled.current.get(id) === at) settled.current.delete(id);
        }
        if (done.some(([id]) => inFlightRef.current.has(id))) {
          updateInFlight((m) => done.forEach(([id]) => m.delete(id)));
        }
        if (settled.current.size > 0) schedule();
      } catch (e: unknown) {
        if (gen !== generation.current) return;
        setError(String(e));
        if (loaded.current !== gen) {
          // Rows of the previous search must not pass for results of this one.
          loaded.current = gen;
          reachedEnd.current = true;
          setRows([]);
          setTotal(0);
        }
      }
    }

    async function refresh() {
      if (!api.inTauri) return;
      if (running.current) {
        again.current = true;
        return;
      }
      running.current = true;
      do {
        again.current = false;
        await load();
      } while (again.current);
      running.current = false;
    }

    function schedule() {
      if (timer.current !== undefined) return;
      timer.current = window.setTimeout(() => {
        timer.current = undefined;
        refresh();
      }, REFRESH_MS);
    }

    async function loadOlder() {
      const gen = generation.current;
      const last = rowsRef.current[rowsRef.current.length - 1];
      if (loadingOlder.current || reachedEnd.current || loaded.current !== gen || !last) return;
      loadingOlder.current = true;
      try {
        const page = await api.listHistory({
          ...filterRef.current,
          limit: OLDER_PAGE,
          before_id: last.id,
        });
        if (gen !== generation.current) return;
        // A refresh read past the same rows meanwhile.
        if (rowsRef.current[rowsRef.current.length - 1]?.id !== last.id) return;
        reachedEnd.current = page.length < OLDER_PAGE;
        setRows(rowsRef.current.concat(page));
      } catch (e: unknown) {
        if (gen === generation.current) setError(String(e));
      } finally {
        loadingOlder.current = false;
      }
    }

    /** Find placeholders whose completion event was missed. */
    async function resync() {
      const ids = [...inFlightRef.current.keys()].slice(0, MAX_PAGE);
      if (ids.length > 0) {
        try {
          const stored = await api.listHistory({ ids, limit: MAX_PAGE });
          for (const r of stored) settled.current.set(r.id, Date.now());
        } catch {
          /* refresh() reports a failing database */
        }
      }
      await refresh();
    }

    function reset() {
      generation.current += 1;
      loaded.current = generation.current;
      reachedEnd.current = true;
      settled.current.clear();
      setRows([]);
      setTotal(0);
      updateInFlight((m) => m.clear());
    }

    function settle(id: string) {
      settled.current.delete(id);
      settled.current.set(id, Date.now());
      schedule();
    }

    return { updateInFlight, refresh, loadOlder, resync, reset, settle };
  }, []);

  const key = JSON.stringify(filter);
  useEffect(() => {
    generation.current += 1;
    actions.refresh();
  }, [key, actions]);

  useEffect(() => {
    const { updateInFlight, resync, reset, settle } = actions;
    const offEvent = onProxyEvent((e) => {
      if (e.type === "exchange_start") {
        updateInFlight((m) =>
          m.set(e.id, {
            id: e.id,
            ts: new Date().toISOString(),
            method: e.method,
            scheme: e.tls ? "https" : "http",
            host: e.host,
            port: e.port,
            path: e.path,
            status_code: null,
            request_size: 0,
            response_size: 0,
            latency_ms: null,
            tool_source: "proxy",
            // Unknown until the response arrives.
            protocol: "http/1.1",
            ws_frame_count: 0,
          }),
        );
      } else if (e.type === "exchange_complete") {
        const row = inFlightRef.current.get(e.id);
        if (row) {
          updateInFlight((m) =>
            m.set(e.id, {
              ...row,
              status_code: e.status,
              latency_ms: e.latency_ms,
              request_size: e.request_bytes,
              response_size: e.response_bytes,
            }),
          );
        }
        settle(e.id);
      } else if (
        e.type === "exchange_error" ||
        // The upgrade row is stored when the socket opens, and its frame count
        // grows while it is open.
        e.type === "websocket_open" ||
        e.type === "websocket_frame"
      ) {
        settle(e.id);
      } else if (e.type === "proxy_stopped") {
        updateInFlight((m) => m.clear());
      }
    });
    const offLag = onProxyEventLagged(resync);
    const offCleared = onHistoryCleared(reset);
    const poll = window.setInterval(resync, POLL_MS);
    return () => {
      window.clearInterval(poll);
      window.clearTimeout(timer.current);
      window.clearTimeout(inFlightTimer.current);
      timer.current = undefined;
      inFlightTimer.current = undefined;
      offEvent.then((u) => u());
      offLag.then((u) => u());
      offCleared.then((u) => u());
    };
  }, [actions]);

  const visible = useMemo(() => {
    if (inFlight.size === 0) return rows;
    const pending = [...inFlight.values()]
      .filter((r) => matchesInFlight(r, filter))
      .sort((a, b) => (a.id < b.id ? 1 : -1));
    return merge(rows, pending, "rows");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, inFlight, key]);

  const isInFlight = useCallback((id: string) => inFlight.has(id), [inFlight]);

  return {
    /** Stored and in-flight rows, newest first. */
    rows: visible,
    loadedCount: rows.length,
    total,
    error,
    isInFlight,
    refresh: actions.refresh,
    loadOlder: actions.loadOlder,
    reset: actions.reset,
  };
}
