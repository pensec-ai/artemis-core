// NOTE: these commands take their arguments as *top-level* (camelCase) keys,
// not nested under an `args` object. Tauri maps the camelCase JS keys to the
// snake_case Rust params automatically. Return DTOs are camelCase (as
// serialised by the Rust side). This is part of the frozen contract; don't
// "normalise" it.

import { invoke as tauriInvoke } from "@tauri-apps/api/core";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

// -- Domain types -----------------------------------------------------------

export type SessionTool = "scanner" | "intruder" | "repeater";

export interface MacroSummary {
  id: string;
  name: string;
  stepCount: number;
  updatedAt: string;
}

/** A session-handling rule, as returned by `session_rules_list`. Binds an
 *  optional login macro + cookie jar to a set of tools, scoped by host
 *  suffix / path prefix (reuses scope semantics). */
export interface SessionRule {
  id: string;
  name: string;
  enabled: boolean;
  hostSuffix: string | null;
  pathPrefix: string | null;
  tools: SessionTool[];
  macroId: string | null;
}

/** Arguments for creating / replacing a session rule via `session_rules_set`.
 *  Omit `id` to create; pass it to replace an existing rule. The
 *  `logout*` fields configure the logged-out detector that triggers an
 *  automatic macro re-run mid-scan. */
export interface SessionRuleInput {
  id?: string;
  name: string;
  enabled: boolean;
  hostSuffix?: string;
  pathPrefix?: string;
  tools: SessionTool[];
  macroId?: string;
  logoutStatus?: number[];
  logoutRedirect?: string;
  logoutBodyRegex?: string;
}

export interface Cookie {
  domain: string;
  path: string;
  name: string;
  value: string;
  secure: boolean;
  httpOnly: boolean;
}

// -- Command wrappers -------------------------------------------------------

export const sessionsApi = {
  inTauri,

  listMacros: () => invoke<MacroSummary[]>("macros_list", {}),

  /** Record captured exchanges, in the given order, as a macro. */
  recordMacro: (name: string, exchangeIds: string[]) =>
    invoke<{ id: string; steps: number }>("macros_record", { name, exchangeIds }),

  /** Rejects while a session rule still uses the macro. */
  deleteMacro: (id: string) => invoke<void>("macros_delete", { id }),

  deleteRule: (id: string) => invoke<void>("session_rules_delete", { id }),

  listRules: () => invoke<SessionRule[]>("session_rules_list", {}),

  setRule: (input: SessionRuleInput) =>
    invoke<{ id: string }>("session_rules_set", {
      id: input.id,
      name: input.name,
      enabled: input.enabled,
      hostSuffix: input.hostSuffix,
      pathPrefix: input.pathPrefix,
      tools: input.tools,
      macroId: input.macroId,
      logoutStatus: input.logoutStatus,
      logoutRedirect: input.logoutRedirect,
      logoutBodyRegex: input.logoutBodyRegex,
    }),

  cookieJar: (ruleId: string) =>
    invoke<Cookie[]>("cookie_jar_get", { ruleId }),
};
