// Test-only stand-in for `@tauri-apps/api/core`, wired in via `resolve.alias`
// in `vitest.config.ts`. The REAL `ipc.ts` + `src/api/*.ts` wrappers import
// `invoke` / `Channel` from here, so every command the GUI issues flows
// through this single dispatcher. We mock only this IPC boundary — the views,
// their state, and the arg-nesting logic in the wrappers all run for real.
//
// A command is served by a handler registered with `setInvoke(cmd, fn)`.
// Unregistered commands resolve to `undefined`. Every call is recorded in
// `calls` so a test can assert "clicking Send issued `repeater_send`".

export type InvokeHandler = (args: Record<string, unknown> | undefined) => unknown;

export interface RecordedCall {
  cmd: string;
  args: Record<string, unknown> | undefined;
}

const handlers = new Map<string, InvokeHandler>();

/** Every invoke the component tree issued this test, in order. */
export const calls: RecordedCall[] = [];

/** Register (or replace) the handler for one Tauri command. */
export function setInvoke(cmd: string, fn: InvokeHandler): void {
  handlers.set(cmd, fn);
}

/** Register many handlers at once. */
export function setInvokes(map: Record<string, InvokeHandler>): void {
  for (const [cmd, fn] of Object.entries(map)) handlers.set(cmd, fn);
}

/** Clear all handlers + recorded calls. Called from the global `beforeEach`. */
export function resetInvoke(): void {
  handlers.clear();
  calls.length = 0;
}

/** All recorded calls for one command. */
export function callsFor(cmd: string): RecordedCall[] {
  return calls.filter((c) => c.cmd === cmd);
}

/** The most recent recorded call for one command, or undefined. */
export function lastCall(cmd: string): RecordedCall | undefined {
  for (let i = calls.length - 1; i >= 0; i--) if (calls[i].cmd === cmd) return calls[i];
  return undefined;
}

/** True iff `cmd` was invoked at least once. */
export function wasCalled(cmd: string): boolean {
  return calls.some((c) => c.cmd === cmd);
}

export async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  calls.push({ cmd, args });
  const h = handlers.get(cmd);
  const out = h ? h(args) : undefined;
  return (await out) as T;
}

/** Minimal stand-in for Tauri's `Channel`. The streaming agent turn uses it;
 *  tests that don't drive a turn simply never see a message. */
export class Channel<T> {
  onmessage: ((msg: T) => void) | null = null;
  /** Test helper: push a message as if the backend emitted one. */
  __emit(msg: T): void {
    this.onmessage?.(msg);
  }
}
