import { invoke } from "@tauri-apps/api/core";

/**
 * Open an http(s) link in the default browser. The webview has no new-window
 * handler, so `target="_blank"` alone does nothing. The backend validates the
 * URL; the promise rejects if the link is refused or no browser could open it.
 */
export function openExternal(url: string): Promise<void> {
  return invoke<void>("open_external", { url });
}
