import { useEffect, useState } from "react";
import clsx from "clsx";
import {
  ratelimitApi,
  type HostLimit,
  type RateLimitConfig,
} from "../api/ratelimit";
import { errorText } from "../lib/errorText";

export function RateLimitPanel() {
  const [config, setConfig] = useState<RateLimitConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [refreshBump, setRefreshBump] = useState(0);
  const [busy, setBusy] = useState(false);

  // Global-default edit fields (string-backed so the inputs can be cleared).
  const [defRate, setDefRate] = useState("");
  const [defConc, setDefConc] = useState("");

  // Add-override row.
  const [newHost, setNewHost] = useState("");
  const [newRate, setNewRate] = useState("");
  const [newConc, setNewConc] = useState("");

  useEffect(() => {
    if (!ratelimitApi.inTauri) return;
    let cancelled = false;
    setLoading(true);
    setErr(null);
    ratelimitApi
      .get()
      .then((c) => {
        if (cancelled) return;
        setConfig(c);
        setDefRate(c.defaultRatePerSec == null ? "" : String(c.defaultRatePerSec));
        setDefConc(String(c.defaultConcurrency));
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [refreshBump]);

  async function apply(fn: () => Promise<boolean>) {
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      const ok = await fn();
      if (!ok) throw new Error("Could not save the rate limit.");
      setRefreshBump((n) => n + 1);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  function saveDefault() {
    void apply(() => ratelimitApi.set(parseLimits(defRate, defConc)));
  }

  function saveHost(host: string, rate: string, conc: string) {
    void apply(() => ratelimitApi.set({ host, ...parseLimits(rate, conc) }));
  }

  function addOverride() {
    const host = newHost.trim();
    if (!host) {
      setErr("Enter a host.");
      return;
    }
    void apply(async () => {
      const ok = await ratelimitApi.set({ host, ...parseLimits(newRate, newConc) });
      if (ok) {
        setNewHost("");
        setNewRate("");
        setNewConc("");
      }
      return ok;
    });
  }

  return (
    <section>
      <h2 className="text-fg-0 text-sm font-semibold mb-2">Rate limits &amp; circuit breakers</h2>
      <p className="text-xs text-fg-1 max-w-2xl mb-3">
        Applies to every request Artemis sends: Scanner, Intruder, Repeater,
        Crawl, Arti and plugins. Proxied browser traffic is not limited. When a
        host stops responding, requests to it pause for 10 seconds.
      </p>

      {/* Global default. */}
      <div className="text-2xs uppercase tracking-wide text-fg-2 mb-1">Global default</div>
      <div className="flex items-end gap-3 mb-4 flex-wrap">
        <label className="block">
          <div className="text-2xs text-fg-2 mb-1">rate / sec</div>
          <input
            value={defRate}
            onChange={(e) => setDefRate(e.target.value)}
            placeholder="∞ (none)"
            className="w-28 px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
          />
        </label>
        <label className="block">
          <div className="text-2xs text-fg-2 mb-1">concurrency</div>
          <input
            value={defConc}
            onChange={(e) => setDefConc(e.target.value)}
            placeholder="e.g. 8"
            className="w-28 px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
          />
        </label>
        <button
          onClick={saveDefault}
          disabled={busy}
          className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
        >
          {busy ? "Saving…" : "Save default"}
        </button>
        <button
          onClick={() => setRefreshBump((n) => n + 1)}
          className="px-2 h-7 text-fg-1 hover:text-fg-0 text-xs"
          title="Reload limiter config"
        >
          Refresh
        </button>
      </div>

      {/* Per-host overrides. */}
      <div className="text-2xs uppercase tracking-wide text-fg-2 mb-1">Hosts</div>
      <div className="border border-bg-3 rounded overflow-hidden max-w-3xl">
        <div
          className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 bg-bg-1 border-b border-bg-3"
          style={{ gridTemplateColumns: GRID }}
        >
          <div>Host</div>
          <div>Rate/sec</div>
          <div>Concurrency</div>
          <div>Breaker</div>
          <div />
        </div>

        {config == null || config.hosts.length === 0 ? (
          <div className="px-3 py-3 text-fg-2 text-xs text-center">
            {loading ? "Loading…" : "No hosts contacted yet."}
          </div>
        ) : (
          config.hosts.map((h) => (
            <HostRow
              key={h.host}
              h={h}
              busy={busy}
              onSave={saveHost}
              onReset={(host) => void apply(() => ratelimitApi.clear(host))}
            />
          ))
        )}

        {/* Add-override row. */}
        <div
          className="grid gap-2 px-3 py-2 text-xs items-center bg-bg-1 border-t border-bg-3"
          style={{ gridTemplateColumns: GRID }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && e.target instanceof HTMLInputElement) addOverride();
          }}
        >
          <input
            aria-label="Host for new limit"
            value={newHost}
            onChange={(e) => setNewHost(e.target.value)}
            placeholder="api.example.com"
            className="px-2 h-6 text-xs bg-bg-2 border border-bg-3 rounded font-mono w-full"
          />
          <input
            aria-label="Rate for new limit"
            value={newRate}
            onChange={(e) => setNewRate(e.target.value)}
            placeholder="rate"
            className="px-2 h-6 text-xs bg-bg-2 border border-bg-3 rounded font-mono w-full"
          />
          <input
            aria-label="Concurrency for new limit"
            value={newConc}
            onChange={(e) => setNewConc(e.target.value)}
            placeholder="conc"
            className="px-2 h-6 text-xs bg-bg-2 border border-bg-3 rounded font-mono w-full"
          />
          <button
            onClick={addOverride}
            disabled={busy}
            className="px-2 h-6 bg-accent/20 text-accent rounded text-2xs disabled:opacity-50 justify-self-start"
          >
            Add
          </button>
        </div>
      </div>

      {err && <p className="mt-2 text-xs text-err">{err}</p>}
    </section>
  );
}

const GRID = "1fr 100px 110px 80px 80px";

/** A blank rate is unlimited; a blank concurrency keeps the current value. */
function parseLimits(rate: string, conc: string) {
  const ratePerSec = rate.trim() === "" ? undefined : Number(rate);
  const concurrency = conc.trim() === "" ? undefined : Number(conc);
  if (ratePerSec !== undefined && !(Number.isFinite(ratePerSec) && ratePerSec > 0)) {
    throw new Error("Rate must be a number greater than 0, or blank for no limit.");
  }
  if (concurrency !== undefined && !(Number.isInteger(concurrency) && concurrency > 0)) {
    throw new Error("Concurrency must be a whole number of at least 1.");
  }
  return { ratePerSec, concurrency };
}

function HostRow({
  h,
  busy,
  onSave,
  onReset,
}: {
  h: HostLimit;
  busy: boolean;
  onSave: (host: string, rate: string, conc: string) => void;
  onReset: (host: string) => void;
}) {
  const [rate, setRate] = useState(h.ratePerSec == null ? "" : String(h.ratePerSec));
  const [conc, setConc] = useState(String(h.concurrency));

  // Re-sync when the backing config refreshes.
  useEffect(() => {
    setRate(h.ratePerSec == null ? "" : String(h.ratePerSec));
    setConc(String(h.concurrency));
  }, [h.ratePerSec, h.concurrency]);

  const dirty =
    rate !== (h.ratePerSec == null ? "" : String(h.ratePerSec)) ||
    conc !== String(h.concurrency);

  return (
    <div
      className="grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 last:border-b-0 text-fg-1"
      style={{ gridTemplateColumns: GRID }}
    >
      <div className="truncate font-mono text-fg-0" title={h.host}>
        {h.host}
      </div>
      <input
        aria-label={`Rate for ${h.host}`}
        value={rate}
        onChange={(e) => setRate(e.target.value)}
        placeholder="∞"
        className="px-2 h-6 text-xs bg-bg-2 border border-bg-3 rounded font-mono w-full"
      />
      <input
        aria-label={`Concurrency for ${h.host}`}
        value={conc}
        onChange={(e) => setConc(e.target.value)}
        className="px-2 h-6 text-xs bg-bg-2 border border-bg-3 rounded font-mono w-full"
      />
      <div>
        <BreakerBadge state={h.breakerState} />
      </div>
      <div className="text-right text-2xs">
        {dirty ? (
          <button
            onClick={() => onSave(h.host, rate, conc)}
            disabled={busy}
            className="text-accent hover:underline disabled:opacity-50"
          >
            Save
          </button>
        ) : h.overridden ? (
          <button
            onClick={() => onReset(h.host)}
            disabled={busy}
            title="Use the global default"
            aria-label={`Reset ${h.host} to the global default`}
            className="text-fg-2 hover:text-fg-0 disabled:opacity-50"
          >
            Reset
          </button>
        ) : (
          <span className="text-fg-2">default</span>
        )}
      </div>
    </div>
  );
}

function BreakerBadge({ state }: { state: string }) {
  const cls =
    state === "open"
      ? "bg-err/15 text-err border-err/40"
      : state === "half_open"
        ? "bg-warn/15 text-warn border-warn/40"
        : "bg-ok/15 text-ok border-ok/40";
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded border text-2xs",
        cls,
      )}
      title={`circuit breaker: ${state}`}
    >
      {state.replace("_", " ")}
    </span>
  );
}
