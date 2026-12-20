# Artemis

**The AI-driveable web pentest toolkit.** An intercepting HTTP proxy with
Repeater, Intruder, Scanner, Crawler, Decoder, Comparer and Sequencer, written
in Rust, React and Tauri. The whole toolkit (79 capability-bus tools) is
exposed over the Model Context Protocol, so an AI can *operate* the pentest
tool, not just read its findings.

> **Authorized use only.** Artemis sends real attack traffic. Use it only
> against systems you own or have explicit written permission to test. See
> [`SECURITY.md`](./SECURITY.md) for the threat model and
> [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the ground rules.

There are three ways in:

* **Artemis GUI.** The Tauri desktop app with the full proxy workbench and a
  built-in copilot, Arti.
* **Quiver, the MCP server.** The same proxy, repeater, intruder, scanner,
  decoder, comparer and scope engine, exposed over the
  [Model Context Protocol](https://modelcontextprotocol.io) so any MCP client
  (Claude Desktop, Cursor, Cline, Claude Code, and more) can drive it.
* **The engine, embedded.** The Rust crates underneath are usable on their own.

## Build

You need Rust 1.97, Node 22, and pnpm 10.28. On Linux, install the WebKitGTK
build dependencies first (see [`CONTRIBUTING.md`](./CONTRIBUTING.md) or
`scripts/gui-setup.sh`).

```bash
pnpm install
pnpm tauri build          # installers land in target/release/bundle/
```

For a quick runnable build without packaging an installer:

```bash
pnpm install && pnpm run build
cargo build -p artemis-desktop      # target/debug/artemis-desktop
```

## Test target

A small Express + WebSocket server that gives you something to point Artemis
at. Three listeners come up: plain HTTP on `:4000`, HTTP/1 over TLS on `:4443`,
and HTTP/2 over TLS on `:4444`.

```bash
cd test-target
pnpm install --ignore-workspace
pnpm start
```

(`--ignore-workspace` is needed because the test target sits outside the pnpm
workspace defined in `pnpm-workspace.yaml`.)

Then open the guided walkthroughs served next to it to verify features
end-to-end through the UI:

* `http://127.0.0.1:4000/walkthrough` covers proxy basics, match-and-replace,
  response intercept, decoder, comparer, HTTP/2, alt-svc, and WebSocket capture
  and intercept.
* `http://127.0.0.1:4000/walkthrough-tokens` covers Sequencer token analysis,
  Intruder payload processors (Base64-encode, skip-if-matches), and grep
  match-and-extract into the Sequencer.

## Tests

| Layer | Run with | What it covers |
|---|---|---|
| Unit + integration | `./scripts/run-tests.sh` | every Rust crate that doesn't need a Tauri build, plus the desktop frontend's `tsc` |
| Test-target smoke | `./scripts/run-tests.sh smoke` | spins up the test target, hits every endpoint over h1 / h2 / ws, asserts shape |
| Walkthroughs | `cd test-target && pnpm start`, then open `/walkthrough` and `/walkthrough-tokens` | per-feature flows that verify each feature end-to-end through the UI |

## Drive Artemis from an MCP client

Artemis exposes its full tool catalogue (proxy intercept, Repeater send,
Intruder launch, Decoder, Comparer, Scope, and the rest) over the
[Model Context Protocol](https://modelcontextprotocol.io), with two transports.

### Transport A: standalone stdio

`quiver` is a self-contained binary your client launches as a subprocess. No
desktop app required; approvals auto-grant, since launching the subprocess is
itself operator consent.

```bash
# Install from the repo (needs a Rust toolchain):
cargo install --git https://github.com/pensec-ai/artemis-core quiver --locked

# ...or from a local clone:
cargo install --path bin/quiver --locked
```

### Transport B: in-process Streamable HTTP (desktop app)

The running desktop app serves MCP on a loopback port. Tool calls go through
the GUI approval modal for high-tier operations, and every edit shows up in the
open UI immediately.

```ts
// Toggle from Settings, or via the dev console:
await __TAURI_INTERNALS__.invoke('mcp_gateway_start', { port: 7850 })
// returns { running: true, url: "http://127.0.0.1:7850/mcp", port: 7850 }
```

### Pick your client config

Drop the matching snippet from
[`docs/harness-configs/`](./docs/harness-configs/) into your client's MCP
server config file:

| Client              | stdio                                                                 | HTTP (desktop)                                                        |
| ------------------- | --------------------------------------------------------------------- | -------------------------------------------------------------------- |
| **Claude Desktop**  | [`claude-desktop.json`](./docs/harness-configs/claude-desktop.json)   | [`http-gui.json`](./docs/harness-configs/http-gui.json)              |
| **Cursor**          | [`cursor.json`](./docs/harness-configs/cursor.json)                   | [`http-gui.json`](./docs/harness-configs/http-gui.json)              |
| **Claude Code**     | [`claude-code.mcp.json`](./docs/harness-configs/claude-code.mcp.json) | [`http-gui.json`](./docs/harness-configs/http-gui.json)              |
| **Cline (VS Code)** | [`cline.json`](./docs/harness-configs/cline.json)                     | [`http-gui.json`](./docs/harness-configs/http-gui.json)              |
| **opencode**        | [`opencode.json`](./docs/harness-configs/opencode.json)              | remote entry in [`opencode.json`](./docs/harness-configs/opencode.json) |
| **Zed**             | [`zed.json`](./docs/harness-configs/zed.json)                         | —                                                                    |
| **Goose**           | [`goose.yaml`](./docs/harness-configs/goose.yaml)                     | remote entry in [`goose.yaml`](./docs/harness-configs/goose.yaml)    |
| **Windsurf**        | [`windsurf.json`](./docs/harness-configs/windsurf.json)              | `serverUrl` in [`windsurf.json`](./docs/harness-configs/windsurf.json) |
| **Continue**        | [`continue.yaml`](./docs/harness-configs/continue.yaml)              | remote entry in [`continue.yaml`](./docs/harness-configs/continue.yaml) |
| **VS Code (native)**| [`vscode.mcp.json`](./docs/harness-configs/vscode.mcp.json)         | `type: http` in [`vscode.mcp.json`](./docs/harness-configs/vscode.mcp.json) |

The opencode, Zed, Goose, Windsurf, Continue and VS Code snippets each carry a
header comment citing the doc their format came from, plus a note to verify
against current docs, since those clients revise their MCP schema often.

**Any MCP client.** A client not in the table is still easy to wire up:

* **stdio.** Point the client at `quiver` as the launch `command` (absolute
  path, no args needed), and set `ARTEMIS_SCOPE_SUFFIXES` (comma-separated host
  suffixes, e.g. `example.com`) in its environment so the deny-all scope lets
  traffic through. Add `ARTEMIS_ALLOW_PRIVATE_TARGETS=1` to reach
  `localhost` / internal targets. That is the whole recipe; every stdio config
  above is just this in the client's own JSON or YAML shape.
* **Streamable HTTP.** Start the desktop app's gateway and point the client at
  the loopback URL `http://127.0.0.1:<PORT>/mcp` (see
  [`http-gui.json`](./docs/harness-configs/http-gui.json)).

See [`docs/harness-configs/`](./docs/harness-configs/) for the full index, the
scope-authorization details, and per-transport approval behavior.

After restarting the client, ask it *"What Artemis tools do you have?"* It
should list 73 of the 79-tool catalogue. Over stdio, the scope- and
plugin-mutating tools and the workspace bundle-IO tools (`scope.set`,
`plugins.load` / `unload`, `workspace.export` / `import` / `manifest`) are
withheld; see [`docs/API.md`](./docs/API.md) for the full catalogue, the tiers,
and the approval model. Note that `quiver` ships a **deny-all scope**, so
authorize hosts with `ARTEMIS_SCOPE_SUFFIXES` (or `--scope`) before the traffic
tools will do anything. A full acceptance walkthrough is at
`http://127.0.0.1:4000/walkthrough-mcp-harness` (served by the test target).

## Arti

The desktop app has a built-in agent. Open the chat drawer with **Cmd/Ctrl+J**,
pick a provider and model, add an API key (held in memory only, never written
to disk), and talk to it:

> *"Find any login requests that returned a 500, then check whether the
> password-reset endpoint rate-limits."*

The agent plans, calls tools (proxy inspection, repeater, decoder, intruder,
and so on), and streams its reasoning and each tool call into the drawer. It
drives the same tool catalogue and the same approval gateway as the MCP path,
so high-impact calls (`repeater.send` with a body, `intruder.launch`) pause for
the same approval modal before running. Right-click a proxy row, finding, or
crawl node to send it to Arti as an attachment.

* **Bring your own model.** Anthropic, OpenAI, or any OpenAI-compatible
  endpoint (Ollama, LM Studio, vLLM) via a base URL. Switch provider or model
  mid-session. A per-model cost meter tracks spend, with optional token or USD
  budget caps. Keys stay in memory only (seeded from `ANTHROPIC_API_KEY` /
  `OPENAI_API_KEY`); only the provider config is persisted, never the key.
* **Working memory and docs.** The agent can `notes.remember` and `recall`
  across a session, and `docs.search` a built-in user guide.
* **Engagement and airgap.** Bind a session to an authorization document
  (stored as a hash). An engagement can force **airgap** mode, which blocks
  non-loopback model egress. Sessions default to an ad-hoc engagement, so
  governance is opt-in.
* **Every action is audited.** A per-session blake3 hash chain in
  `agent_actions`, keyed and tamper-evident, verifiable from Arti's
  agent-settings panel (the gear, then Audit chain).
* **Sessions persist.** Transcripts, usage, and cost survive restarts.

## Workspaces

Each engagement lives in a workspace: a SQLite database plus content-addressed
blobs. Export the whole thing to a portable, optionally passphrase-encrypted
`.artemis` bundle (Settings, then Workspace), and import it elsewhere. Secrets
(the proxy CA key, your model API key) are never bundled.

## Documentation

| Doc | For |
|---|---|
| [`docs/API.md`](./docs/API.md) | Connecting your AI: transports, the 79-tool catalogue, tiers, approval model |
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | Contributors: crate layering, the capability bus, persistence, the egress boundary |
| [`SECURITY.md`](./SECURITY.md) | Threat model, controls, known limitations, vulnerability reporting |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | Dev setup, conventions, the QA gate (`./scripts/qa.sh`) |

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
