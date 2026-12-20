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

/** Describes a portable `.artemis` workspace bundle. Returned by all three
 *  commands: `workspace_export` (what was written), `workspace_manifest`
 *  (peek without importing) and `workspace_import` (what was restored).
 *  `createdUnix` is seconds since the epoch; the byte counts describe the
 *  DB + blob store the bundle carries. */
export interface WorkspaceManifest {
  formatVersion: number;
  artemisVersion: string;
  schemaVersion: number;
  createdUnix: number;
  label: string;
  encrypted: boolean;
  includedAudit: boolean;
  dbBytes: number;
  blobCount: number;
  blobBytes: number;
}

/** Arguments for `workspace_export`. `passphrase` encrypts the bundle (no
 *  recovery if lost); omit for a plaintext bundle. `label` is a free-form
 *  note stored in the manifest. */
export interface WorkspaceExportInput {
  outPath: string;
  includeAudit: boolean;
  passphrase?: string;
  label?: string;
}

/** Arguments for `workspace_import`. `destDir` must be an empty directory;
 *  `passphrase` is required only when the manifest reports `encrypted`. */
export interface WorkspaceImportInput {
  bundlePath: string;
  destDir: string;
  passphrase?: string;
}

// -- Command wrappers -------------------------------------------------------

export const workspaceApi = {
  inTauri,

  export: (input: WorkspaceExportInput) =>
    invoke<WorkspaceManifest>("workspace_export", {
      outPath: input.outPath,
      includeAudit: input.includeAudit,
      passphrase: input.passphrase,
      label: input.label,
    }),

  /** Peek at a bundle's manifest without importing it. */
  manifest: (bundlePath: string) =>
    invoke<WorkspaceManifest>("workspace_manifest", { bundlePath }),

  import: (input: WorkspaceImportInput) =>
    invoke<WorkspaceManifest>("workspace_import", {
      bundlePath: input.bundlePath,
      destDir: input.destDir,
      passphrase: input.passphrase,
    }),

  /** The terminal command that starts Artemis on an imported workspace. */
  openCommand: (dir: string) => invoke<string>("workspace_open_command", { dir }),
};

// -- Formatting helpers ------------------------------------------------------

/** Human-readable byte size (KB / MB / GB). */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

/** Format a Unix timestamp (seconds) as a local date-time string. */
export function formatUnix(unix: number): string {
  if (!Number.isFinite(unix) || unix <= 0) return "—";
  return new Date(unix * 1000).toLocaleString();
}
