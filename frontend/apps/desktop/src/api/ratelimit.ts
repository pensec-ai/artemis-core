// NOTE: these commands take their arguments as *top-level* (camelCase) keys,
// not nested under an `args` object. Tauri maps the camelCase JS keys to the
// snake_case Rust params automatically. Return DTOs are camelCase. This is
// part of the frozen contract; don't "normalise" it.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

// -- Domain types -----------------------------------------------------------

/** Circuit-breaker state for a host. `closed` is healthy (green), `half_open`
 *  is probing after a cooldown (yellow), `open` is failing fast (red). */
export type BreakerState = "closed" | "half_open" | "open";

/** A per-host limiter entry, as returned inside `ratelimit_get`. A null
 *  `ratePerSec` means "no rate cap" (concurrency-only). */
export interface HostLimit {
  host: string;
  ratePerSec: number | null;
  concurrency: number;
  breakerState: string;
  /** False when the host just follows the global default. */
  overridden: boolean;
}

export interface RateLimitConfig {
  defaultRatePerSec: number | null;
  defaultConcurrency: number;
  hosts: HostLimit[];
}

/** Arguments for `ratelimit_set`. Omit `host` to set the global default.
 *  No `ratePerSec` means unthrottled; an omitted `concurrency` is unchanged. */
export interface RateLimitInput {
  host?: string;
  ratePerSec?: number;
  concurrency?: number;
}

// -- Command wrappers -------------------------------------------------------

export const ratelimitApi = {
  inTauri,

  get: () => invoke<RateLimitConfig>("ratelimit_get", {}),

  set: (input: RateLimitInput) =>
    invoke<boolean>("ratelimit_set", {
      host: input.host,
      ratePerSec: input.ratePerSec,
      concurrency: input.concurrency,
    }),

  clear: (host: string) => invoke<boolean>("ratelimit_clear", { host }),
};
