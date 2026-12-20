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

export type PluginTier = "tier_a" | "subprocess" | "wasm" | string;

/** Runtime state of a loaded plugin. `quarantined` means the host disabled it
 *  after it overran its resource bounds or crashed. */
export type PluginState = "loaded" | "quarantined" | string;

/** One installed plugin, as returned by `plugins_list`. `capabilities` are the
 *  manifest-declared capability grants; `tools` are the bus tools it
 *  contributed once activated. */
export interface PluginInfo {
  id: string;
  name: string;
  version: string;
  tier: PluginTier;
  state: PluginState;
  capabilities: string[];
  tools: string[];
  /** Scanner checks it registered (passive ones run on proxied traffic,
   *  active ones alongside an active scan). Absent on older backends. */
  checks?: string[];
  /** Declared egress hosts (`in-scope` = any host the scope allows). */
  egress?: string[];
  /** Optional long-form, markdown-formatted description from the plugin's
   *  manifest. Absent on older backends / manifests that omit it. */
  description?: string | null;
}

/** A plugin folder found in the managed plugin directory, loaded or not. */
export interface InstalledPlugin {
  /** Folder name — what {@link pluginsApi.load} takes. */
  folder: string;
  id: string | null;
  name: string | null;
  version: string | null;
  tier: PluginTier | null;
  /** What loading would grant. */
  capabilities: string[];
  egress: string[];
  loaded: boolean;
  /** Why the manifest is unreadable/invalid (it cannot load). */
  error: string | null;
}

// -- Command wrappers -------------------------------------------------------

export const pluginsApi = {
  inTauri,

  list: () => invoke<PluginInfo[]>("plugins_list", {}),

  /** The managed plugin directory; plugins load only from folders inside it. */
  dir: () => invoke<string>("plugins_dir", {}),

  /** Every plugin folder in the plugin directory, loaded or not. */
  installed: () => invoke<InstalledPlugin[]>("plugins_installed", {}),

  /** Load a plugin from a local directory / manifest path. High-tier on the
   *  backend — loading grants the whole declared capability bundle at once.
   *  Returns the new plugin's id. */
  load: (path: string) => invoke<{ id: string }>("plugins_load", { path }),

  unload: (id: string) => invoke<boolean>("plugins_unload", { id }),

  /** Whether Tier B (subprocess) plugins are currently allowed to load.
   *  Defaults off — subprocess plugins are unsandboxed arbitrary-code
   *  execution. */
  subprocessAllowed: () => invoke<boolean>("plugins_subprocess_allowed", {}),

  /** The exact acknowledgement phrase the backend requires to enable
   *  subprocess plugins. The UI shows it to the operator and echoes it back on
   *  consent. */
  subprocessAck: () => invoke<string>("plugins_subprocess_ack", {}),

  /** Enable or disable subprocess (Tier B) plugin loading, persisted
   *  per-install. Enabling requires passing the exact `acknowledgement` phrase
   *  from {@link subprocessAck}; the backend refuses any other value. */
  setSubprocessAllowed: (allowed: boolean, acknowledgement?: string) =>
    invoke<void>("plugins_set_subprocess_allowed", { allowed, acknowledgement }),
};
