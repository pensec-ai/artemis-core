// Test-only stand-in for `@tauri-apps/api/event`, wired in via `resolve.alias`
// in `vitest.config.ts`. The GUI's event helpers (`onProxyEvent`,
// `onInterceptorState`, …) call `listen(...)` and expect an unsubscribe
// function back. In tests there is no backend emitting events, so `listen`
// registers the callback and returns a no-op unlisten. A test that needs to
// simulate an event can grab the callback from `listeners`.

export type EventCallback = (ev: { payload: unknown }) => void;

export interface Registered {
  event: string;
  cb: EventCallback;
}

/** Every active listener registered this test. */
export const listeners: Registered[] = [];

export function resetListeners(): void {
  listeners.length = 0;
}

/** Fire a synthetic event to every listener registered for `event`. */
export function emit(event: string, payload: unknown): void {
  for (const l of listeners) if (l.event === event) l.cb({ payload });
}

export type UnlistenFn = () => void;

export async function listen<_T>(event: string, cb: EventCallback): Promise<UnlistenFn> {
  const entry: Registered = { event, cb };
  listeners.push(entry);
  return () => {
    const i = listeners.indexOf(entry);
    if (i >= 0) listeners.splice(i, 1);
  };
}
