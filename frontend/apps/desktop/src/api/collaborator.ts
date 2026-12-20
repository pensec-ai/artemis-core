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

/** Which collaborator back end payloads resolve against. `local` serves
 *  callbacks on the loopback interface only — external out-of-band callbacks
 *  will not be seen. */
export type CollaboratorMode = "hosted" | "self_hosted" | "local";

export type CollaboratorHealth = "ok" | "degraded" | "local" | string;

export interface CollaboratorStatus {
  mode: string;
  health: string;
  healthReason: string | null;
  payloadsIssued: number;
  interactionsSeen: number;
}

export interface CollaboratorHealthInfo {
  mode: string;
  health: string;
  healthReason: string | null;
}

/** A freshly minted OAST payload. The `cid` correlates any interaction back
 *  to the payload that triggered it. */
export interface CollaboratorPayload {
  cid: string;
  host: string;
  httpUrl: string;
  smtpAddr: string;
}

export interface Interaction {
  id: string;
  cid: string;
  kind: string;
  remoteAddr: string;
  receivedAt: string;
  query: string | null;
}

/** Options for minting a payload via `collaborator_generate`. All fields are
 *  optional; the backend fills sensible defaults. */
export interface GeneratePayloadOptions {
  ruleId?: string;
  hostTarget?: string;
  port?: number;
  path?: string;
  insertionPoint?: string;
}

/** Options for `collaborator_configure`. `mode` is required; the remaining
 *  fields are only meaningful for the hosted / self-hosted modes. */
export interface ConfigureOptions {
  mode: CollaboratorMode;
  baseUrl?: string;
  domain?: string;
  pollUrl?: string;
  token?: string;
}

// -- Command wrappers -------------------------------------------------------

export const collaboratorApi = {
  inTauri,

  status: () => invoke<CollaboratorStatus>("collaborator_status", {}),

  generate: (opts: GeneratePayloadOptions = {}) =>
    invoke<CollaboratorPayload>("collaborator_generate", {
      ruleId: opts.ruleId,
      hostTarget: opts.hostTarget,
      port: opts.port,
      path: opts.path,
      insertionPoint: opts.insertionPoint,
    }),

  /** Drain any interactions observed since the last poll. */
  poll: () => invoke<Interaction[]>("collaborator_poll", {}),

  /** Recorded interactions, newest first. */
  interactions: () => invoke<Interaction[]>("collaborator_interactions", {}),

  configure: (opts: ConfigureOptions) =>
    invoke<CollaboratorHealthInfo>("collaborator_configure", {
      mode: opts.mode,
      baseUrl: opts.baseUrl,
      domain: opts.domain,
      pollUrl: opts.pollUrl,
      token: opts.token,
    }),
};
