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

export type OrganizerKind = "exchange" | "finding";

export type OrganizerStatus = "todo" | "done";

/** A single shelved item, as returned by `organizer_list` (newest-first). */
export interface OrganizerItem {
  id: string;
  createdAt: string;
  kind: OrganizerKind;
  refId: string;
  title: string;
  note: string | null;
  label: string | null;
  status: string;
}

export interface OrganizerAddInput {
  kind: OrganizerKind;
  refId: string;
  title: string;
  note?: string;
  label?: string;
}

// -- Command wrappers -------------------------------------------------------

export const organizerApi = {
  inTauri,

  add: (input: OrganizerAddInput) =>
    invoke<{ id: string }>("organizer_add", {
      kind: input.kind,
      refId: input.refId,
      title: input.title,
      note: input.note,
      label: input.label,
    }),

  list: () => invoke<OrganizerItem[]>("organizer_list", {}),

  setStatus: (id: string, status: OrganizerStatus) =>
    invoke<boolean>("organizer_set_status", { id, status }),

  remove: (id: string) => invoke<boolean>("organizer_remove", { id }),
};
