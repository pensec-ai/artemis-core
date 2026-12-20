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
// Return DTOs are camelCase (as serialised by the Rust side).

/** One observed path on a host: the methods seen, whether its query/body
 *  varied enough to be considered dynamic, and how many exchanges hit it. */
export interface PathStat {
  path: string;
  methods: string[];
  dynamic: boolean;
  count: number;
}

/** One parameter name seen across a host's traffic, aggregated: where it
 *  appeared (query/body/cookie/…), how many distinct values were observed,
 *  and one example value. */
export interface ParamStat {
  name: string;
  locations: string[];
  distinctValues: number;
  example: string;
}

export interface TargetReport {
  host: string;
  paths: PathStat[];
  params: ParamStat[];
  /** Likely auth surfaces — e.g. "/login", "cookie: session",
   *  "header: Authorization". */
  authSurfaces: string[];
}

/** A generated CSRF proof-of-concept. `strategy` is "form" or "fetch"; `note`
 *  carries any honesty the generator wants to relay (e.g. CORS/preflight may
 *  block the fetch variant). */
export interface CsrfPoc {
  html: string;
  strategy: string;
  note: string;
}

/** Arguments for `csrf_generate`. `headers` is a list of [name, value] pairs;
 *  `bodyB64` is the base64-encoded request body when present. */
export interface CsrfInput {
  method: string;
  url: string;
  headers?: [string, string][];
  bodyB64?: string;
}

export interface ClickbanditPoc {
  html: string;
}

export interface ClickbanditInput {
  targetUrl: string;
  baitText?: string;
  opacity?: number;
}

// -- Command wrappers -------------------------------------------------------

export const manualApi = {
  inTauri,

  /** Generate an auto-submitting CSRF PoC from a captured request. Returns the
   *  HTML the user downloads. */
  csrfGenerate: (input: CsrfInput) =>
    invoke<CsrfPoc>("csrf_generate", {
      method: input.method,
      url: input.url,
      headers: input.headers,
      bodyB64: input.bodyB64,
    }),

  clickbanditGenerate: (input: ClickbanditInput) =>
    invoke<ClickbanditPoc>("clickbandit_generate", {
      targetUrl: input.targetUrl,
      baitText: input.baitText,
      opacity: input.opacity,
    }),
};
