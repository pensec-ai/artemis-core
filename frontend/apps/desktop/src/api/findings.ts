// NOTE: these commands take their arguments as *top-level* keys (camelCase),
// not nested under an `args` object — matching the `intruderStatus` /
// `interceptorEnable` style in `ipc.ts` rather than the struct-wrapped
// commands. This is part of the frozen contract; don't "normalise" it.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

// -- Domain types -----------------------------------------------------------
// Field names are snake_case to match how the Rust side serialises them (same
// convention as `ExchangeSummary`, `SiteMapNode`, etc. in `ipc.ts`).

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "open" | "confirmed" | "false_positive" | "fixed";

/** A single row in the findings table — the lightweight shape returned by
 *  `findings_list`. The full `Finding` (with evidence + detail) is fetched
 *  lazily on row select via `findings_get`. */
export interface FindingSummary {
  id: string;
  rule_id: string;
  name: string;
  severity: Severity;
  confidence: string;
  host: string;
  port: number;
  path: string;
  insertion_point: string | null;
  status: FindingStatus;
  last_seen: string;
  source: string;
}

/** One piece of supporting evidence for a finding. `request_b64` /
 *  `response_b64` are base64-encoded raw HTTP when present; `highlights` are
 *  [start, end) byte offsets into the decoded response worth drawing the
 *  operator's eye to. */
export interface Evidence {
  exchange_id: string | null;
  request_b64: string | null;
  response_b64: string | null;
  highlights: [number, number][];
  note: string;
}

/** The full finding, returned by `findings_get`. Extends the summary row
 *  with the long-form markdown `detail`, per-occurrence `evidence`, and the
 *  scheme / first-seen timestamp. */
export interface Finding extends FindingSummary {
  scheme: string;
  detail: string;
  evidence: Evidence[];
  first_seen: string;
}

export interface CheckInfo {
  id: string;
  severity: Severity;
  description: string;
}

export interface CheckInventory {
  passive: CheckInfo[];
  active: CheckInfo[];
}

export interface ActiveScanResult {
  jobs: number;
  findingIds: string[];
  /** Requests that got no response. */
  failedRequests?: number;
  lastError?: string | null;
  /** Plugin active checks that also ran (they file their own findings). */
  pluginChecks?: { plugin: string; check: string; ok: boolean; error?: string }[];
}

/** Optional server-side filters for `findings_list`. Omitted fields mean "no
 *  filter on that dimension". */
export interface FindingsFilter {
  minSeverity?: Severity;
  hostContains?: string;
  status?: FindingStatus;
  limit?: number;
}

// -- Command wrappers -------------------------------------------------------

export const findingsApi = {
  inTauri,

  list: (filter: FindingsFilter = {}) =>
    invoke<FindingSummary[]>("findings_list", {
      minSeverity: filter.minSeverity,
      hostContains: filter.hostContains,
      status: filter.status,
      limit: filter.limit,
    }),

  /** Fetch the full finding (detail + evidence) by id, or `null` if it no
   *  longer exists. */
  get: (id: string) => invoke<Finding | null>("findings_get", { id }),

  setStatus: (id: string, status: FindingStatus) =>
    invoke<boolean>("findings_set_status", { id, status }),

  listChecks: () => invoke<CheckInventory>("scanner_list_checks", {}),

  /** Run the active checks against one captured exchange. Long-running — the
   *  caller is expected to await it. */
  activeScan: (exchangeId: string) =>
    invoke<ActiveScanResult>("scanner_active_scan", { exchangeId }),

  passiveEnable: (enabled: boolean) =>
    invoke<boolean>("scanner_passive_enable", { enabled }),
};
