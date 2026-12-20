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

export type ScheduleKind = "active_scan" | "crawl";

/** A recurring scan/crawl schedule, as returned by `schedules_list`.
 *  `nextRun` / `lastRun` are ISO timestamps, null when never computed / run. */
export interface Schedule {
  id: string;
  name: string;
  enabled: boolean;
  cron: string;
  kind: string;
  target: string;
  nextRun: string | null;
  lastRun: string | null;
}

export interface ScheduleInput {
  name: string;
  cron: string;
  kind: ScheduleKind;
  target: string;
  profile?: string;
}

// -- Command wrappers -------------------------------------------------------

export const schedulerApi = {
  inTauri,

  list: () => invoke<Schedule[]>("schedules_list", {}),

  /** Create a recurring scan/crawl schedule. This generates traffic, so the
   *  bus tool (`scanner.schedule`) is approval-gated when driven via the
   *  agent / MCP. Returns the new schedule's id. */
  create: (input: ScheduleInput) =>
    invoke<{ id: string }>("scanner_schedule", {
      name: input.name,
      cron: input.cron,
      kind: input.kind,
      target: input.target,
      profile: input.profile,
    }),

  setEnabled: (id: string, enabled: boolean) =>
    invoke<boolean>("schedule_set_enabled", { id, enabled }),

  remove: (id: string) => invoke<boolean>("schedule_delete", { id }),
};
