import { useState } from "react";
import clsx from "clsx";
import {
  crawlerApi,
  type CrawlResult,
  type DiscoveredNode,
} from "../api/crawler";
import { useNav } from "../context";
import { DocsLink } from "../components/DocsLink";

/** Split a textarea into trimmed, non-empty lines. */
function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** Parse a textarea into comma/space/newline-separated tokens. */
function tokens(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

/** Limits are sent as unsigned 32-bit integers. Blank uses the default. */
function validLimit(text: string, min: number): boolean {
  const t = text.trim();
  return t === "" || (/^\d+$/.test(t) && Number(t) >= min && Number(t) <= 0xffffffff);
}

function limit(text: string): number | undefined {
  return text.trim() === "" ? undefined : Number(text);
}

export function CrawlView() {
  const { pushAgentAttachment } = useNav();

  function sendNodeToAgent(n: DiscoveredNode) {
    pushAgentAttachment({
      key: `url:${n.method}:${n.url}`,
      kind: "url",
      url: n.url,
      method: n.method,
      source: "crawl",
      label: `${n.method} ${n.url}`,
    });
  }

  // -- Crawler launcher state ----------------------------------------------
  const [seeds, setSeeds] = useState("");
  const [maxRequests, setMaxRequests] = useState("200");
  const [maxPages, setMaxPages] = useState("100");
  const [maxDepth, setMaxDepth] = useState("3");
  const [followForms, setFollowForms] = useState(false);

  const [crawling, setCrawling] = useState(false);
  const [crawlErr, setCrawlErr] = useState<string | null>(null);
  const [result, setResult] = useState<CrawlResult | null>(null);

  // -- Content discovery state ---------------------------------------------
  const [base, setBase] = useState("");
  const [wordlist, setWordlist] = useState("");
  const [extensions, setExtensions] = useState("");

  const [discovering, setDiscovering] = useState(false);
  const [discoveryErr, setDiscoveryErr] = useState<string | null>(null);
  const [hits, setHits] = useState<DiscoveredNode[] | null>(null);

  // Depth 0 fetches only the seed URLs.
  const limitErr =
    !validLimit(maxRequests, 1) || !validLimit(maxPages, 1)
      ? "Max requests and max pages must be whole numbers of at least 1."
      : !validLimit(maxDepth, 0)
        ? "Max depth must be a whole number. 0 crawls only the seed URLs."
        : null;

  async function runCrawl() {
    if (crawling || limitErr) return;
    const seedList = lines(seeds);
    if (seedList.length === 0) {
      setCrawlErr("Add at least one seed URL.");
      return;
    }
    setCrawling(true);
    setCrawlErr(null);
    try {
      const r = await crawlerApi.start({
        seeds: seedList,
        maxRequests: limit(maxRequests),
        maxPages: limit(maxPages),
        maxDepth: limit(maxDepth),
        followForms,
      });
      setResult(r);
    } catch (e: unknown) {
      setCrawlErr(String(e));
    } finally {
      setCrawling(false);
    }
  }

  async function runDiscovery() {
    if (discovering) return;
    const words = lines(wordlist);
    if (!base.trim()) {
      setDiscoveryErr("Set a base URL.");
      return;
    }
    if (words.length === 0) {
      setDiscoveryErr("Add at least one wordlist entry.");
      return;
    }
    setDiscovering(true);
    setDiscoveryErr(null);
    try {
      const exts = tokens(extensions);
      const nodes = await crawlerApi.discovery(
        base.trim(),
        words,
        exts.length ? exts : undefined,
      );
      setHits(nodes);
    } catch (e: unknown) {
      setDiscoveryErr(String(e));
    } finally {
      setDiscovering(false);
    }
  }

  return (
    <div className="h-full flex flex-col overflow-auto">
      {/* ---- Crawler ------------------------------------------------------ */}
      <section className="flex flex-col border-b border-bg-3">
        <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
          <span className="font-semibold text-fg-0 uppercase tracking-wide text-2xs">
            Crawler
          </span>
          <span className="text-fg-2">
            Breadth-first HTTP crawl from seed URLs within budget.
          </span>
          <DocsLink feature="crawler" className="ml-auto" />
        </div>

        <div className="p-3 grid gap-3 lg:grid-cols-[minmax(260px,1fr)_auto] items-start">
          {/* Seeds */}
          <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
            Seeds <span className="normal-case text-fg-2">(one URL per line)</span>
            <textarea
              value={seeds}
              onChange={(e) => setSeeds(e.target.value)}
              placeholder={"https://app.example.com/\nhttps://app.example.com/login"}
              spellCheck={false}
              className="bg-bg-2 rounded px-2 py-1.5 text-xs font-mono text-fg-0 h-24 resize-y min-w-[220px]"
            />
          </label>

          {/* Budget + options + launch */}
          <div className="flex flex-col gap-3">
            <div className="grid grid-cols-3 gap-2">
              <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
                Max requests
                <input
                  value={maxRequests}
                  onChange={(e) => setMaxRequests(e.target.value)}
                  inputMode="numeric"
                  aria-invalid={!validLimit(maxRequests, 1)}
                  className="aria-[invalid=true]:outline aria-[invalid=true]:outline-1 aria-[invalid=true]:outline-err bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 w-24"
                />
              </label>
              <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
                Max pages
                <input
                  value={maxPages}
                  onChange={(e) => setMaxPages(e.target.value)}
                  inputMode="numeric"
                  aria-invalid={!validLimit(maxPages, 1)}
                  className="aria-[invalid=true]:outline aria-[invalid=true]:outline-1 aria-[invalid=true]:outline-err bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 w-24"
                />
              </label>
              <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
                Max depth
                <input
                  value={maxDepth}
                  onChange={(e) => setMaxDepth(e.target.value)}
                  inputMode="numeric"
                  aria-invalid={!validLimit(maxDepth, 0)}
                  className="aria-[invalid=true]:outline aria-[invalid=true]:outline-1 aria-[invalid=true]:outline-err bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 w-24"
                />
              </label>
            </div>
            <div className="flex items-center gap-4">
              <label className="flex items-center gap-1 text-xs text-fg-1" title="Submit discovered forms while crawling">
                <input
                  type="checkbox"
                  checked={followForms}
                  onChange={(e) => setFollowForms(e.target.checked)}
                />
                follow forms
              </label>
              <button
                onClick={runCrawl}
                disabled={crawling || limitErr !== null}
                className={clsx(
                  "px-4 h-8 rounded text-xs font-medium border",
                  crawling || limitErr
                    ? "bg-bg-2 text-fg-2 border-bg-3 cursor-default"
                    : "bg-accent/20 text-accent border-accent/40 hover:bg-accent/30",
                )}
              >
                {crawling ? "Crawling…" : "Crawl"}
              </button>
            </div>
            {(limitErr ?? crawlErr) && (
              <span role="alert" className="text-err text-xs">
                {limitErr ?? crawlErr}
              </span>
            )}
          </div>
        </div>

        {/* Summary strip. */}
        <div className="flex items-center gap-4 px-3 py-1.5 border-t border-bg-3 bg-bg-1 text-xs">
          <Stat label="requests" value={result ? result.requestsSent : "—"} />
          <Stat label="pages" value={result ? result.pagesSeen : "—"} />
          <Stat label="nodes" value={result ? result.nodesFound : "—"} />
          <div className="flex items-center gap-1">
            <span className="text-fg-2">state</span>
            {result ? <StateBadge state={result.state} /> : <span className="text-fg-2">—</span>}
          </div>
          {result && (
            <span className="ml-auto text-fg-2 font-mono text-2xs truncate" title={result.crawlId}>
              {result.crawlId}
            </span>
          )}
        </div>

        {/* Discovered-nodes table. */}
        <NodesTable
          nodes={result?.nodes ?? null}
          loading={crawling}
          emptyHint="Launch a crawl to map the target's reachable endpoints."
          onSendToAgent={sendNodeToAgent}
        />
      </section>

      {/* ---- Content discovery ------------------------------------------- */}
      <section className="flex flex-col">
        <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
          <span className="font-semibold text-fg-0 uppercase tracking-wide text-2xs">
            Content discovery
          </span>
          <span className="text-fg-2">
            Dictionary-driven probing for unlinked paths.
          </span>
        </div>

        <div className="p-3 grid gap-3 lg:grid-cols-[minmax(260px,1fr)_auto] items-start">
          <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
            Wordlist <span className="normal-case text-fg-2">(one word per line)</span>
            <textarea
              value={wordlist}
              onChange={(e) => setWordlist(e.target.value)}
              placeholder={"admin\nbackup\nconfig\napi"}
              spellCheck={false}
              className="bg-bg-2 rounded px-2 py-1.5 text-xs font-mono text-fg-0 h-24 resize-y min-w-[220px]"
            />
          </label>

          <div className="flex flex-col gap-3">
            <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
              Base URL
              <input
                value={base}
                onChange={(e) => setBase(e.target.value)}
                placeholder="https://app.example.com/"
                spellCheck={false}
                className="bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 min-w-[220px]"
              />
            </label>
            <label className="flex flex-col gap-1 text-2xs uppercase tracking-wide text-fg-2">
              Extensions <span className="normal-case text-fg-2">(optional, e.g. .php .bak)</span>
              <input
                value={extensions}
                onChange={(e) => setExtensions(e.target.value)}
                placeholder=".php .bak .old"
                spellCheck={false}
                className="bg-bg-2 h-7 px-2 rounded text-xs font-mono text-fg-0 min-w-[220px]"
              />
            </label>
            <div className="flex items-center gap-4">
              <button
                onClick={runDiscovery}
                disabled={discovering}
                className={clsx(
                  "px-4 h-8 rounded text-xs font-medium border",
                  discovering
                    ? "bg-bg-2 text-fg-2 border-bg-3 cursor-default"
                    : "bg-accent/20 text-accent border-accent/40 hover:bg-accent/30",
                )}
              >
                {discovering ? "Running…" : "Run discovery"}
              </button>
              {hits && !discovering && (
                <span className="text-fg-2 text-xs">
                  {hits.length} hit{hits.length === 1 ? "" : "s"}
                </span>
              )}
            </div>
            {discoveryErr && (
              <span className="text-err text-xs" title={discoveryErr}>
                {discoveryErr}
              </span>
            )}
          </div>
        </div>

        <NodesTable
          nodes={hits}
          loading={discovering}
          emptyHint="Run discovery to probe for unlinked content."
          onSendToAgent={sendNodeToAgent}
        />
      </section>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="flex items-center gap-1">
      <span className="text-fg-2">{label}</span>
      <span className="text-fg-0 font-mono">{value}</span>
    </div>
  );
}

function StateBadge({ state }: { state: string }) {
  const s = state.toLowerCase();
  const cls = s.includes("run")
    ? "bg-accent/20 text-accent border-accent/40"
    : s.includes("done") || s.includes("complete") || s.includes("finish")
      ? "bg-green-500/20 text-green-400 border-green-500/40"
      : s.includes("error") || s.includes("stop") || s.includes("fail")
        ? "bg-red-500/20 text-red-400 border-red-500/40"
        : "bg-slate-500/20 text-slate-300 border-slate-500/40";
  return (
    <span className={clsx("px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide", cls)}>
      {state}
    </span>
  );
}

function ViaBadge({ via }: { via: string }) {
  const v = via.toLowerCase();
  const cls = v.includes("seed")
    ? "bg-accent/20 text-accent border-accent/40"
    : v.includes("form")
      ? "bg-amber-400/20 text-amber-300 border-amber-400/40"
      : v.includes("word") || v.includes("discover")
        ? "bg-blue-500/20 text-blue-300 border-blue-500/40"
        : "bg-slate-500/20 text-slate-300 border-slate-500/40";
  return (
    <span className={clsx("px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide", cls)}>
      {via}
    </span>
  );
}

// Shared grid track list for the nodes table header + rows. The trailing
// column holds the per-row "Send to Arti" action (revealed on row hover).
const NODE_GRID = "1fr 70px 90px 60px 70px 44px";

/** The discovered-nodes table, reused by the crawler and discovery sections.
 *  `nodes === null` means "not run yet"; an empty array means "ran, no hits". */
function NodesTable({
  nodes,
  loading,
  emptyHint,
  onSendToAgent,
}: {
  nodes: DiscoveredNode[] | null;
  loading: boolean;
  emptyHint: string;
  onSendToAgent?: (n: DiscoveredNode) => void;
}) {
  return (
    <div className="flex flex-col min-h-0 max-h-80 bg-bg-0 border-t border-bg-3">
      <div
        className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1"
        style={{ gridTemplateColumns: NODE_GRID }}
      >
        <div>URL</div>
        <div>Method</div>
        <div>Via</div>
        <div>Depth</div>
        <div>Params</div>
        <div className="sr-only">Actions</div>
      </div>
      <div className="flex-1 overflow-auto">
        {nodes == null || nodes.length === 0 ? (
          <div className="h-20 flex items-center justify-center text-fg-2 text-sm text-center px-6">
            {loading
              ? "Working…"
              : nodes == null
                ? emptyHint
                : "No nodes found."}
          </div>
        ) : (
          nodes.map((n, i) => (
            <div
              key={`${n.method}:${n.url}:${i}`}
              className="group grid gap-2 px-3 py-1 text-xs items-center border-b border-bg-2 text-fg-1 hover:bg-bg-2"
              style={{ gridTemplateColumns: NODE_GRID }}
            >
              <div className="truncate font-mono text-fg-0" title={n.url}>
                {n.url}
              </div>
              <div className="truncate font-mono text-fg-2" title={n.method}>
                {n.method}
              </div>
              <div>
                <ViaBadge via={n.via} />
              </div>
              <div className="font-mono text-fg-2">{n.depth}</div>
              <div className="font-mono text-fg-2" title={n.params.join(", ")}>
                {n.params.length}
              </div>
              <div className="text-right">
                {onSendToAgent && (
                  <button
                    onClick={() => onSendToAgent(n)}
                    className="px-1.5 h-5 rounded text-2xs text-accent border border-accent/40 opacity-0 group-hover:opacity-100 focus:opacity-100 hover:bg-accent/15 transition-opacity"
                    title="Send this URL to Arti"
                    aria-label={`Send ${n.method} ${n.url} to Arti`}
                  >
                    Arti
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
