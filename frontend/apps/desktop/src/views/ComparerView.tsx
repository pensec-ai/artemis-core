import { useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { api, type ChangeSpan, type DiffResult, type Granularity } from "../ipc";
import { useNav } from "../context";
import { DocsLink } from "../components/DocsLink";

const GRANULARITIES: { key: Granularity; label: string }[] = [
  { key: "word", label: "Word" },
  { key: "line", label: "Line" },
  { key: "byte", label: "Byte" },
  { key: "http_token", label: "HTTP" },
];

function spanColour(tag: ChangeSpan["tag"]): string {
  switch (tag) {
    case "equal":
      return "";
    case "insert":
      return "bg-ok/30";
    case "delete":
      return "bg-err/30";
    case "replace":
      return "bg-warn/30";
  }
}

/// We deliberately do not virtualise — `react-window` with variable
/// heights is fiddly and the spans collapse cheaply for typical diffs.
///
/// HTTP mode returns header spans grouped by name rather than in document
/// order, so each side is sorted by position before the text between spans
/// (line breaks included) is filled in. Ranges are UTF-8 byte offsets.
function renderSide(
  source: string,
  spans: ChangeSpan[],
  side: "left" | "right",
): JSX.Element[] {
  const bytes = new TextEncoder().encode(source);
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  const text = (start: number, end?: number) => decoder.decode(bytes.subarray(start, end));
  const ordered = spans
    .flatMap((span) => {
      const range = span[side];
      return range ? [{ tag: span.tag, range }] : [];
    })
    .sort((a, b) => a.range.start - b.range.start);

  const out: JSX.Element[] = [];
  let cursor = 0;
  ordered.forEach(({ tag, range }, i) => {
    if (range.start > cursor) {
      out.push(
        <span key={`g-${i}`} className="text-fg-2">
          {text(cursor, range.start)}
        </span>,
      );
    }
    out.push(
      <span key={`s-${i}`} className={clsx("font-mono", spanColour(tag))}>
        {text(range.start, range.end)}
      </span>,
    );
    cursor = Math.max(cursor, range.end);
  });
  if (cursor < bytes.length) {
    out.push(
      <span key="tail" className="text-fg-2">
        {text(cursor)}
      </span>,
    );
  }
  return out;
}

export function ComparerView() {
  const nav = useNav() as unknown as { comparerInputs?: [string?, string?] };
  const [left, setLeft] = useState(nav.comparerInputs?.[0] ?? "");
  const [right, setRight] = useState(nav.comparerInputs?.[1] ?? "");
  const [granularity, setGranularity] = useState<Granularity>("word");
  const [result, setResult] = useState<DiffResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // The view stays mounted across tab switches (App.tsx uses display:none),
  // so the `useState(...)` initialiser only runs once at app startup —
  // long before the user clicks "Send to Comparer". Without this effect,
  // later context updates (which is the *only* way Send populates the
  // panes) would never propagate into local state and the panes would
  // stay empty.
  //
  // We track the last context value we consumed so subsequent re-renders
  // don't repeatedly clobber the user's manual textarea edits with the
  // same stale staged input.
  const lastConsumed = useRef<[string?, string?]>([
    nav.comparerInputs?.[0],
    nav.comparerInputs?.[1],
  ]);
  useEffect(() => {
    const [ctxL, ctxR] = nav.comparerInputs ?? [undefined, undefined];
    const [lastL, lastR] = lastConsumed.current;
    if (ctxL !== undefined && ctxL !== lastL) setLeft(ctxL);
    if (ctxR !== undefined && ctxR !== lastR) setRight(ctxR);
    lastConsumed.current = [ctxL, ctxR];
  }, [nav.comparerInputs]);

  useEffect(() => {
    if (!api.inTauri) return;
    if (!left && !right) {
      setResult(null);
      return;
    }
    let cancelled = false;
    api
      .comparerDiff(left, right, granularity)
      .then((r) => {
        if (!cancelled) setResult(r);
      })
      .catch((e) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [left, right, granularity]);

  const renderedLeft = useMemo(
    () => (result ? renderSide(left, result.spans, "left") : []),
    [left, result],
  );
  const renderedRight = useMemo(
    () => (result ? renderSide(right, result.spans, "right") : []),
    [right, result],
  );

  return (
    <div className="h-full flex flex-col bg-bg-0">
      <div className="flex items-center gap-2 px-3 h-10 border-b border-bg-3 bg-bg-1">
        <span className="text-xs uppercase tracking-wide text-accent">Comparer</span>
        <div className="ml-2 flex items-center gap-1">
          {GRANULARITIES.map((g) => (
            <button
              key={g.key}
              onClick={() => setGranularity(g.key)}
              aria-pressed={granularity === g.key}
              className={clsx(
                "px-2 h-7 text-xs rounded",
                granularity === g.key
                  ? "bg-accent/20 text-accent"
                  : "bg-bg-2 text-fg-2 hover:text-fg-0",
              )}
            >
              {g.label}
            </button>
          ))}
        </div>
        <DocsLink feature="comparer" className="ml-auto text-xs" />
        {result && (
          <span className="text-2xs text-fg-2 font-mono">
            +{result.stats.added} −{result.stats.removed} · sim{" "}
            {(result.stats.similarity * 100).toFixed(1)}%
          </span>
        )}
        {err && <span className="text-err text-xs">{err}</span>}
      </div>

      <div className="grid grid-cols-2 gap-px bg-bg-3 flex-1 min-h-0">
        <Pane
          title="Item 1"
          value={left}
          onChange={setLeft}
          rendered={renderedLeft}
          hasResult={!!result}
        />
        <Pane
          title="Item 2"
          value={right}
          onChange={setRight}
          rendered={renderedRight}
          hasResult={!!result}
        />
      </div>
    </div>
  );
}

function Pane({
  title,
  value,
  onChange,
  rendered,
  hasResult,
}: {
  title: string;
  value: string;
  onChange: (s: string) => void;
  rendered: JSX.Element[];
  hasResult: boolean;
}) {
  return (
    <div className="bg-bg-0 flex flex-col min-h-0">
      <div className="px-3 py-1 text-2xs text-fg-2 uppercase">{title}</div>
      <div className="grid grid-rows-[1fr_1fr] gap-px bg-bg-3 flex-1 min-h-0">
        <textarea
          aria-label={title}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          spellCheck={false}
          className="bg-bg-0 p-3 text-xs font-mono outline-none resize-none"
          placeholder="paste here…"
        />
        <pre className="bg-bg-0 p-3 text-xs font-mono whitespace-pre-wrap overflow-auto">
          {hasResult ? rendered : <span className="text-fg-2">diff appears here</span>}
        </pre>
      </div>
    </div>
  );
}
