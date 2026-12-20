# Artemis architecture

This document orients contributors. It describes how the workspace is layered,
the core abstractions, the persistence model, the egress security boundary, and
known scalability considerations. Public "how to connect your AI" docs are in
[`API.md`](API.md); the security model is in [`../SECURITY.md`](../SECURITY.md).

## The shape of the thing

Artemis is a Burp-Suite-style web-security testing tool with an AI copilot named "Arti".
Everything the AI (or an external MCP client) can do is a **capability-bus
tool**; the same tool registry drives three surfaces:

- the **desktop app** (Tauri + React), the primary product;
- **`quiver`**, which exposes the tools to any MCP client (Claude Code,
  Cursor, and so on) over stdio;
- **`artemis-headless`**, a headless intercepting proxy for CI and automation.

## Crate layering

A Rust workspace (`crates/*` libraries, `bin/*` binaries) + a React/TS frontend
(`frontend/apps/desktop`). The dependency graph is acyclic and deliberately
layered:

```
L0  foundation:   core, findings, decoder, comparer, poc-gen, plugins-api,
                  capability-bus, audit, scheduler, project, sequencer
L1  → core:       scope, tls-ca, history(→findings)
L2  engines:      sendengine, proxy, repeater, intruder, crawler, scanner,
                  scanner-checks, sessions, plugins-host
L3  tool hub:     tools   - wraps the engines as bus tools; defines AppDeps
L4  drivers:      agent (ReAct loop), mcp-server (bus→MCP adapter)
L5  assembly:     ipc     - Tauri commands + MCP HTTP server + agent wiring
L6  binaries:     desktop-app, quiver, headless, collaborator-server
```

Two deliberate design choices keep this clean:

- **`plugins-host` is generic over its context** (`Ctx`) and never names
  `AppDeps`, and **`AppDeps` lives in `tools`, not `ipc`**. Together these break
  the cycle that would otherwise exist (AppDeps must hold a plugin host; the
  plugin host must register tools into the registry).
- **`capability-bus` leaks no concrete Artemis type.** It is generic over
  `Ctx`, stores `Arc<dyn DynTool<Ctx>>` in a registry, and auto-erases typed
  `ToolHandler`s via a blanket impl. One registry, three surfaces.

## Core abstractions

### The capability bus (`crates/capability-bus`)

A `ToolHandler<Ctx>` has typed `Args`/`Output` (both `JsonSchema` +
`Serialize`/`Deserialize`), a `name`, a `description`, and a **tier**:

- **Low**: read-only (e.g. `proxy.get_exchange`, `findings.list`).
- **Medium**: changes local state (e.g. `proxy.start`, `scope.set`).
- **High**: generates outbound traffic (e.g. `repeater.send`,
  `scanner.active_scan`, `intruder.launch`).

Handlers register into a `ToolRegistry`. Every dispatch goes through an
`ApprovalGateway` (tier → allow/prompt/deny) and is recorded by the
`AuditWriter`. Adding a tool: implement `ToolHandler`, register it in
`crates/tools/src/lib.rs::register_all`, and extend
`crates/tools/tests/catalogue.rs` (which pins `TOOL_COUNT`).

### `AppDeps` (`crates/tools/src/deps.rs`)

The concrete context the bus tools run against: a flat struct of `Arc`'d runtime
handles (proxy, history/stores, send engine, scanner, agent state, plugin host,
sessions, scheduler, and so on). In the desktop app its fields are shared with
`ipc::Artemis` so the Tauri UI and the bus tools see one view of state.

> **Maintenance note.** `AppDeps` and `ipc::Artemis` currently share handles by
> hand-mirrored fields. When you add a runtime handle used by both the UI and
> the tools, add it to both. A future refactor could group these into
> sub-structs (`StoreDeps`, `AgentDeps`, and so on) shared by reference.

### The agent (`crates/agent`)

A provider-agnostic ReAct loop. `LlmProvider` has an `AnthropicProvider`
(streaming Messages API) and a `MockProvider` (scripted, for tests). The agent
holds its own capability map (tiers per tool) and dispatches through the bus.
The LLM API key lives only in memory and never enters the prompt (see
SECURITY.md). Tool output is wrapped in a nonce-delimited `<untrusted_data>`
envelope before reaching the model.

## Persistence

One SQLite database per workspace (`<data_dir>/project.sqlite`) plus a
content-addressed blob store (`<data_dir>/blobs/`, keyed by blake3) for request/
response bodies. Schema is a forward-only, append-only migration ledger in
`crates/history/src/schema.rs` (`MIGRATIONS`); each migration applies in a
single transaction, gated by a `schema_version` table. **Never edit an existing
migration; append a new one.**

A **workspace** = that DB + blobs + (optionally) the agent-audit log. The
`artemis-project` crate bundles these into a portable, optionally
passphrase-encrypted `.artemis` file (`VACUUM INTO` snapshot → container →
gzip → optional XChaCha20-Poly1305). Secrets are never bundled.

## The egress boundary

All outbound **target** traffic funnels through `SendEngine::send`, the single
chokepoint where the scope gate, SSRF guard and per-host rate limiter apply. No
engine opens sockets to targets directly; the proxy pipeline is separate (it
MITMs the operator's browser traffic). This is what makes the boundary
enforceable even against a jailbroken agent or plugin. See SECURITY.md.

## Error-handling conventions

- **Domain crates** expose typed errors with `thiserror`.
- **Store / orchestration crates** use `anyhow`.
- **The IPC boundary** (Tauri commands, agent run loop) returns
  `Result<_, String>` (serialised to the UI / MCP client).

Production code is kept essentially free of `unwrap`/`expect`; use them only in
tests and in genuinely-unreachable cases with a comment.

## Scalability considerations (known, intentional)

For a single-user desktop tool the current design is appropriate; these are the
ceilings to be aware of before scaling it further:

1. **Single SQLite writer.** All stores share one `project.sqlite`. WAL handles
   reader concurrency, but concurrent scanner + crawler + intruder writes
   serialise on SQLite's single-writer lock. A multi-user/server deployment
   (plan 08) would move to Postgres.
2. **Blocking DB I/O in async contexts.** Stores are synchronous `rusqlite`.
   Tauri commands run off the async pool (fine), but async-internal callers (the
   ingest actor, scheduled scans) occupy a tokio worker for the duration of a DB
   call. If throughput becomes a concern, move those call sites to
   `spawn_blocking` or run the ingest actor on a dedicated blocking thread.
3. **In-memory bundle export.** `artemis-project` reads the whole workspace into
   memory to build a bundle; very large engagements would want streaming.

## Build / test

`cargo build --workspace`, `cargo test --workspace`; frontend via `pnpm`
(see [`../CONTRIBUTING.md`](../CONTRIBUTING.md)). `./scripts/qa.sh` runs the full
local gate. CI mirrors it in `.github/workflows/`.
