import { invoke } from "@tauri-apps/api/core";

/**
 * Ask where to save, then write the text there. Resolves to the saved path, or
 * null if the dialog was cancelled. The webview has no download handler, so
 * blob downloads do nothing.
 */
export function saveTextFile(fileName: string, contents: string): Promise<string | null> {
  return invoke<string | null>("save_text_file", { fileName, contents });
}

/** Choose a path in a system dialog. Resolves to null if cancelled. */
export function pickPath(kind: "save_bundle" | "open_bundle" | "folder"): Promise<string | null> {
  return invoke<string | null>("pick_path", { kind });
}
