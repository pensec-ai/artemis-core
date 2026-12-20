import { invoke as tauriInvoke } from "@tauri-apps/api/core";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

export interface NetworkSettings {
  allowPrivateTargets: boolean;
  /** Fixed by ARTEMIS_ALLOW_PRIVATE_TARGETS; `set` rejects while this is true. */
  lockedByEnv: boolean;
}

export const networkApi = {
  inTauri,

  get: () => invoke<NetworkSettings>("network_settings_get", {}),

  set: (allowPrivateTargets: boolean) =>
    invoke<NetworkSettings>("network_settings_set", { allowPrivateTargets }),
};
