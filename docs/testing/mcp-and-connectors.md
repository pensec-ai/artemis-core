# MCP and connectors: per-client verification runbook

A short checklist for confirming that a client (Claude Desktop, Cursor, Claude
Code, Cline, opencode, Zed, Goose, Windsurf, Continue, VS Code) is actually
talking to the Artemis MCP server, `quiver`. Use it after pasting one of the
[`harness-configs`](../harness-configs/) snippets.

## 0. Prerequisites (once)

Build and install the server so it is on `PATH`:

```bash
cargo install --path bin/quiver        # drops ~/.cargo/bin/quiver
# or, in-tree:
cargo build --release -p quiver        # target/release/quiver
```

Sanity-check the binary directly before wiring any client:

```bash
quiver --help                          # prints the usage banner and exits
```

If you built in-tree instead of installing, use the absolute
`target/release/quiver` path everywhere a config says `command`.

## 1. Pick the transport

* **stdio** (standalone, no desktop app): the client launches `quiver` as a
  subprocess. Use the per-client snippet in
  [`../harness-configs/`](../harness-configs/).
* **Streamable HTTP** (desktop app running): start the gateway from the desktop
  app's Settings pane, note the port and bearer token, and use
  [`../harness-configs/http-gui.json`](../harness-configs/http-gui.json) with
  `<PORT>`/`<TOKEN>` filled in.

## 2. Install the config for your client

| Client            | File to edit                                                     | Snippet |
| ----------------- | ---------------------------------------------------------------- | ------- |
| Claude Desktop    | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) / `%APPDATA%\Claude\claude_desktop_config.json` (Win) | [`claude-desktop.json`](../harness-configs/claude-desktop.json) |
| Cursor            | `~/.cursor/mcp.json` or `.cursor/mcp.json`                        | [`cursor.json`](../harness-configs/cursor.json) |
| Claude Code       | `.mcp.json` at the repo root                                     | [`claude-code.mcp.json`](../harness-configs/claude-code.mcp.json) |
| Cline (VS Code)   | VS Code settings `cline.mcpServers`                             | [`cline.json`](../harness-configs/cline.json) |
| opencode          | `opencode.json` or `~/.config/opencode/opencode.json`; `mcp` key | [`opencode.json`](../harness-configs/opencode.json) |
| Zed               | `~/.config/zed/settings.json`; `context_servers` key            | [`zed.json`](../harness-configs/zed.json) |
| Goose             | `~/.config/goose/config.yaml`; `extensions` key                 | [`goose.yaml`](../harness-configs/goose.yaml) |
| Windsurf          | `~/.codeium/windsurf/mcp_config.json`; `mcpServers` key          | [`windsurf.json`](../harness-configs/windsurf.json) |
| Continue          | `~/.continue/config.yaml` or `.continue/mcpServers/artemis.yaml` | [`continue.yaml`](../harness-configs/continue.yaml) |
| VS Code (native)  | `.vscode/mcp.json`; top-level `servers` key                      | [`vscode.mcp.json`](../harness-configs/vscode.mcp.json) |

Notes that bite:

* **Absolute `command` path on macOS.** GUI apps often launch with a minimal
  `PATH` that excludes `~/.cargo/bin`, so a bare `quiver` resolves in a terminal
  but not inside the client. If the server never appears, switch `command` to
  the absolute path.
* **Windsurf expects strict JSON**, so strip the `//` header comment before
  saving. opencode, Zed and VS Code accept JSONC, so their `//` comments are
  fine.
* **Trailing commas** are rejected silently by most clients.

## 3. Restart the client and verify

1. Fully restart (or reload) the client so it re-reads its MCP config.
2. Open a **new** conversation.
3. Ask: *"What Artemis tools do you have?"*
4. The client should list the `proxy.*`, `scope.*`, `repeater.*`, `decoder.*`,
   `comparer.*`, `intruder.*`, `scanner.*`, `crawler.*` tool families. Over
   stdio you should see **73** tools (the full 79-tool catalogue minus the six
   withheld below).

If nothing shows up, open the client's MCP log pane. The usual causes are the
stale-`PATH` and trailing-comma issues above, or a `command` that points at a
binary that was never built.

## 4. What's withheld over stdio

A stdio client is untrusted (every approval tier is auto-granted because
launching the process is the only consent), so six tools are kept out of the
stdio catalogue entirely:

| Withheld tool        | Why |
| -------------------- | --- |
| `scope.set`          | A client must not widen its own scope; set scope out of band via `ARTEMIS_SCOPE_SUFFIXES`. |
| `plugins.load`       | Loading a plugin runs code. |
| `plugins.unload`     | Pairs with `plugins.load`. |
| `workspace.export`   | Takes an unconfined host path and writes/clobbers any file the user can write. |
| `workspace.import`   | Reads an arbitrary path and can arm plugins from a planted bundle. |
| `workspace.manifest` | Reads an arbitrary host path. |

`scope.get` and all read/traffic tools stay. Over the **HTTP** transport (the
desktop app is attended and shows approval modals) the full catalogue is
available.

## 5. Authorizing targets

`quiver` starts **deny-all**: proxy/Repeater/Intruder refuse every target until
authorized. Set `ARTEMIS_SCOPE_SUFFIXES` (comma-separated host suffixes) in the
config's env block, and `ARTEMIS_ALLOW_PRIVATE_TARGETS=1` to reach
`localhost`/internal hosts.

## 6. Full end-to-end walkthrough

The browser walkthrough at
[`test-target/public/walkthrough-mcp-harness.html`](../../test-target/public/walkthrough-mcp-harness.html)
(served at `http://127.0.0.1:4000/walkthrough-mcp-harness` with the test target
running) drives a real request through the proxy and confirms it lands in
history.
