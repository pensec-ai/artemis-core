// NOTE: these commands take their arguments as *top-level* (camelCase) keys,
// not nested under an `args` object. Tauri maps the camelCase JS keys to the
// snake_case Rust params automatically. This is part of the frozen contract;
// don't "normalise" it.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

// -- Domain types -----------------------------------------------------------
// Return DTOs are camelCase (as serialised by the Rust side), unlike the
// snake_case findings shapes.

/** A single endpoint the crawler / content discovery turned up. `via`
 *  records how it was discovered (e.g. "seed", "link", "form", "wordlist");
 *  `exchangeId` links back to a captured proxy exchange when one exists. */
export interface DiscoveredNode {
  url: string;
  method: string;
  via: string;
  params: string[];
  depth: number;
  exchangeId: string | null;
}

/** Result of `crawler_start` — the launch returns once the crawl has run to
 *  its budget, with the summary counters and the nodes it found. */
export interface CrawlResult {
  crawlId: string;
  requestsSent: number;
  pagesSeen: number;
  nodesFound: number;
  state: string;
  nodes: DiscoveredNode[];
}

export interface CrawlStatus {
  crawlId: string;
  mode: string;
  status: string;
  requestsSent: number;
  pagesSeen: number;
  nodes: DiscoveredNode[];
}

/** Launch parameters for `crawler_start`. `seeds` is required; the budget
 *  fields are optional and fall back to the backend's defaults when omitted. */
export interface CrawlerStartOptions {
  seeds: string[];
  maxRequests?: number;
  maxPages?: number;
  maxDepth?: number;
  followForms?: boolean;
}

// -- Command wrappers -------------------------------------------------------

export const crawlerApi = {
  inTauri,

  /** Launch a crawl from one or more seed URLs. Long-running — the caller is
   *  expected to await it; it resolves with the final summary + nodes. */
  start: (opts: CrawlerStartOptions) =>
    invoke<CrawlResult>("crawler_start", {
      seeds: opts.seeds,
      maxRequests: opts.maxRequests,
      maxPages: opts.maxPages,
      maxDepth: opts.maxDepth,
      followForms: opts.followForms,
    }),

  /** Poll a running (or finished) crawl by id, or `null` if the id is
   *  unknown. */
  status: (crawlId: string) =>
    invoke<CrawlStatus | null>("crawler_status", { crawlId }),

  /** Dictionary-driven content discovery against a base URL. Returns the
   *  endpoints that responded. */
  discovery: (base: string, words: string[], extensions?: string[]) =>
    invoke<DiscoveredNode[]>("discovery_run", { base, words, extensions }),
};
