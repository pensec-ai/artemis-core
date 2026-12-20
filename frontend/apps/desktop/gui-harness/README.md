# GUI harnesses

Two ways to actually *run and see* the desktop app from a headless
environment (CI, a cloud sandbox, anywhere without a display). Both were
used to verify the Phase 2 Copilot UI; both caught real bugs that
component-level mockups hid.

One-time setup on a fresh container: `scripts/gui-setup.sh`.

## Level 1 — real React, mocked Tauri backend (fast, reliable)

Runs the **real compiled React app** (Vite dev server) in headless
Chromium with a fake `window.__TAURI_INTERNALS__` so `invoke()`,
`Channel` streaming, and the event system work without a backend. This
exercises the actual components, Tailwind, and state logic — only the
backend boundary is a double.

```bash
pnpm dev &                 # Vite on http://127.0.0.1:1420
node gui-harness/run.mjs   # -> gui-harness/shots/*.png
```

`mock-tauri.js` is the injected bridge: an `invoke` router (returns
canned data per command), `transformCallback` + Channel plumbing (it
drives a scripted `AgentEvent` stream for `agent_send_turn`), and an
event emitter (`window.__MOCK_EMIT__`) so the test can fire
`mcp-approval-pending` and watch the real approval modal appear.

What this verifies: the Copilot panel opens, the streaming transcript
folds events correctly, tool cards render with tier/status, the approval
modal pops via the real event subscription, and Allow/Deny calls back
through `mcp_resolve_approval`.

**Bug it caught:** the app had no React error boundary — one view
getting an unexpected data shape (e.g. `null` where it expected an
array) threw during render and blanked the whole window (all views mount
at once). Fixed in `src/components/ErrorBoundary.tsx`.

## Level 2 — the real Tauri app under Xvfb (full stack, ground truth)

Launches the **actual compiled desktop binary** (real React + real Tauri
IPC + real Rust backend) against a virtual X display, and screenshots
it. WebKitGTK needs software GL + compositing off (the script sets this).

```bash
pnpm build                                              # frontend -> dist/
cargo build -p artemis-desktop --bin artemis-desktop    # embeds dist
bash scripts/gui-xvfb.sh 9 /tmp/artemis.png             # launch + shot
```

Interaction: `xdotool` sends clicks to `DISPLAY=:99`; `scrot` captures.
Verified: the full window renders, a real click opens the Copilot panel,
and the real `AgentManager.agent_has_key` IPC drives the key-setup
screen.

Caveats: launching multiple binary instances back-to-back can race on
the SQLite/webview-cache lock — reset `~/.local/share/io.artemis.desktop`
between runs. A full agent turn needs a real `ANTHROPIC_API_KEY` (set it
in the env before launching).

## What neither can do
Real Claude Desktop / Cursor connecting to the MCP endpoint (those run on
the user's machine), and macOS / Windows behavior (this is Linux).
