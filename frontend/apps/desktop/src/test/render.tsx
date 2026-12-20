// Shared render helpers. Views are wrapped in the REAL `NavProvider` (the
// cross-view context is app state, not the IPC boundary, so we don't mock it).
// `seed` lets a test prime context before the view under test reads it — e.g.
// stage a request for Intruder, or push inputs into Comparer — by calling the
// genuine nav setters.

import { useEffect, type ReactElement, type ReactNode } from "react";
import { render, type RenderResult } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { NavProvider, useNav } from "../context";

type Nav = ReturnType<typeof useNav>;

function Seeder({ seed }: { seed: (nav: Nav) => void }) {
  const nav = useNav();
  useEffect(() => {
    seed(nav);
    // Seed exactly once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return null;
}

export interface RenderOpts {
  /** Prime the nav context before the view reads it. */
  seed?: (nav: Nav) => void;
  /** Extra nodes rendered inside the provider, after the view. */
  extra?: ReactNode;
}

export function renderWithNav(ui: ReactElement, opts: RenderOpts = {}): RenderResult {
  return render(
    <NavProvider>
      {opts.seed && <Seeder seed={opts.seed} />}
      {ui}
      {opts.extra}
    </NavProvider>,
  );
}

/** A fresh user-event instance. `delay: null` keeps interactions synchronous
 *  and fast under fake-free timers. */
export function makeUser() {
  return userEvent.setup({ delay: null });
}

export { userEvent };
