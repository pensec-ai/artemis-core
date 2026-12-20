# MCP client configuration examples

Configuration snippets for connecting Quiver, the Artemis MCP server, to each
supported MCP client. Copy the snippet for your client into its config file (the
table below says which file, and where it lives).

Each config exposes the full 79-tool catalogue (proxy, scope, repeater,
intruder, decoder, comparer, sequencer, scanner, crawler, collaborator,
findings, organizer, sessions, workspace, plugins, agent memory and docs, and
more); see [`../API.md`](../API.md). Over stdio, 73 of those are exposed. Six
are withheld so an untrusted client cannot widen its own scope, load code, or
read and write arbitrary host paths: `scope.set`, `plugins.load`,
`plugins.unload`, `workspace.export`, `workspace.import`, and
`workspace.manifest`.

Two transports are supported:

* **stdio**: the client launches `quiver` as a subprocess. It runs standalone,
  with no desktop app required. The audit log lives at
  `~/.local/share/artemis-mcp/artemis.audit.jsonl`. The approval gateway
  auto-grants every tier, since there is no UI to show modals to.
* **Streamable HTTP**: the client connects to a loopback URL served by the
  running desktop app. Approval modals appear inside Artemis for High-tier calls
  (`intruder.launch`), and every edit shows up in the GUI immediately because the
  project state is shared.

For step-by-step verification, see
[`../testing/mcp-and-connectors.md`](../testing/mcp-and-connectors.md).

## Prerequisites

Build and install the server once:

```bash
cargo install --path bin/quiver
```

That drops the binary at `~/.cargo/bin/quiver`, which is on `PATH` on every
supported platform. Alternatively, build in-tree with
`cargo build --release -p quiver` and reference `target/release/quiver` by
absolute path in the configs below.

The binary's project files (SQLite DB, blob store, root CA) default to
`~/.local/share/artemis-mcp` (Linux) or
`~/Library/Application Support/artemis-mcp` (macOS). Override with
`--data-dir DIR`.

## stdio configs (standalone)

| Client              | File to edit                                                     | Snippet                                                                 |
| ------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------------------- |
| **Claude Desktop**  | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) / `%APPDATA%\Claude\claude_desktop_config.json` (Windows) | [`claude-desktop.json`](./claude-desktop.json) |
| **Cursor**          | `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (per-project) | [`cursor.json`](./cursor.json)                                          |
| **Claude Code**     | `.mcp.json` at the repository root                               | [`claude-code.mcp.json`](./claude-code.mcp.json)                        |
| **Cline (VS Code)** | VS Code settings `cline.mcpServers` entry                        | [`cline.json`](./cline.json)                                            |
| **opencode**        | `opencode.json` (per-project) or `~/.config/opencode/opencode.json` (global); top-level `mcp` key | [`opencode.json`](./opencode.json)             |
| **Zed**             | `~/.config/zed/settings.json` (or `.zed/settings.json`); `context_servers` key | [`zed.json`](./zed.json)                           |
| **Goose**           | `~/.config/goose/config.yaml`; `extensions` key (or `goose configure`) | [`goose.yaml`](./goose.yaml)                               |
| **Windsurf**        | `~/.codeium/windsurf/mcp_config.json`; `mcpServers` key          | [`windsurf.json`](./windsurf.json)                                      |
| **Continue**        | `~/.continue/config.yaml` or `.continue/mcpServers/artemis.yaml`; `mcpServers` list | [`continue.yaml`](./continue.yaml)             |
| **VS Code (native)**| `.vscode/mcp.json` (workspace) or `mcp.servers` in `settings.json`; `servers` key | [`vscode.mcp.json`](./vscode.mcp.json)         |

> **Config formats drift.** The snippets for opencode, Zed, Goose, Windsurf,
> Continue and VS Code each carry a header comment citing where the shape came
> from, plus a "verify against current docs" note. These clients change their
> MCP schema often, so confirm the keys before filing a bug. The three
> JSON-with-`//`-comments files (opencode, Zed, VS Code) are JSONC-friendly.
> Windsurf expects strict JSON, so strip the `//` header before saving.

### Authorizing hosts (deny-all scope)

`quiver` starts with a deny-all scope: proxy, Repeater and Intruder tools refuse
every target until you allow it. List the hosts you are testing in the
**`ARTEMIS_SCOPE_SUFFIXES`** env var (set in the `env`/`environment`/`envs`
block of each config) as comma-separated host suffixes, for example
`example.com,api.example.com`. The sample configs set `example.com`. The value
is read when `quiver` starts.

To reach `localhost` or other internal targets, also set
`ARTEMIS_ALLOW_PRIVATE_TARGETS=1` in the same env block.

## Streamable HTTP config (desktop app)

Start the HTTP gateway from the desktop app's Settings pane (or via the
`mcp_gateway_start` Tauri command). Note the port and the bearer token it
reports (both shown in the gateway panel). The gateway binds loopback only,
enforces a `Host`/`Origin` guard, and requires `Authorization: Bearer <TOKEN>`
(requests without it get 401). Then drop
[`http-gui.json`](./http-gui.json) into the same file paths as the stdio configs
above, replacing `<PORT>` with the reported port and `<TOKEN>` with the token.
See [`../testing/mcp-and-connectors.md`](../testing/mcp-and-connectors.md) for a
full per-client runbook.

Each snippet is the top-level JSON object the client expects. Drop its
`"mcpServers"` entry into whatever file above the client reads from. The Claude
Desktop and Claude Code shapes are already a full file (they *are*
`{"mcpServers": {...}}`), so you can usually replace the file wholesale when it
is empty, or merge the `artemis` entry into an existing `"mcpServers"` map.

## Verifying

After editing the file and restarting the client:

1. Open a new conversation.
2. Ask: *"What Artemis tools do you have?"*
3. The client should list the full `proxy.*`, `scope.*`, `repeater.*`,
   `decoder.*`, `comparer.*` and `intruder.*` tools.

If nothing shows up, check the client's MCP log pane. The most common misses are
a stale `PATH` on macOS (fix with an absolute `"command"` path) or trailing
commas in the JSON file, which the client rejects silently.
