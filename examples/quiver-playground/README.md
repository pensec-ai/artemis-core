# Artemis Quiver, live-target playground

Drive the **real `quiver` MCP server** (the exact binary Claude Desktop/Code,
Cursor, Cline, ... launch) against the local, deliberately-vulnerable lab
([`../../test-target`](../../test-target)) and watch the **entire tool catalogue**
work end to end, all **73** tools a scoped stdio client can reach: proxy
(capture / rewrite / live HTTP **and** WebSocket interception), repeater,
crawler, discovery, sitemap, scanner (passive + active + schedules), decoder,
comparer, intruder (with grep-extract), sequencer, findings triage, macros,
session-handling rules, organizer, notes, rate limits, OAST collaborator, and
the CSRF / clickjacking PoC generators.

This is for anyone wiring Artemis into an AI harness or building an agent on top
of it: it shows how a stdio MCP client talks to quiver, how scope is authorized,
and what each tool returns against a live target.

> **Insecure by design.** The lab is intentionally vulnerable and the scope here
> authorizes a loopback/private host. Keep it local.

## Run it

```sh
# 1. (optional) start the lab yourself, the driver auto-starts a bare-Node one
#    if nothing is listening, and stops it on exit:
(cd ../lab && docker compose up --build -d)      # Docker, or:
(cd ../../test-target && node server.js &)        # bare Node

# 2. build quiver once if you haven't:
cargo build -p quiver                              # -> ../../target/debug/quiver

# 3. drive it:
./playground.sh
```

Everything is overridable by env var: `QUIVER` (binary path), `LAB_HTTP`,
`LAB_HOST`, `LAB_PORT`, `SCOPE_SUFFIX`.

### What `playground.sh` does

It launches `quiver` over **stdio** (newline-delimited JSON-RPC, the MCP stdio
transport), scoped to the lab host, and then walks the full catalogue in the
order an operator would. Highlights:

1. `initialize` + `tools/list`, asserts **73** tools (the full 79-tool
   catalogue minus the 6 withheld from untrusted stdio clients).
2. `scope.get`, `docs.search`, the authorized scope, and the bundled user guide
   queried in-band.
3. `proxy.start` + real traffic **driven through the proxy** (`curl --proxy`), so
   the rest of the tour operates on genuinely captured history:
   `proxy.list_requests`, `proxy.get_exchange`, and the match-and-replace rewrite
   tools (`proxy.rewrite_rules_set` / `_get` / `rewrite_test`).
4. `repeater.send` / `repeater.from_exchange`, `sitemap.get`, `target.analyze`.
5. `crawler.start` / `crawler.status`, `discovery.run`.
6. `scanner.*`, `list_checks`, passive + `active_scan` into **real findings**,
   plus the schedule CRUD (`schedule` / `schedules` / `schedule_set_enabled` /
   `schedule_delete`).
7. `decoder.transform` / `list_ops` / `smart`, `comparer.diff`.
8. `intruder.launch`, a sniper sweep with a grep-extract column, then
   `get_results`, `test_processor`, and `cancel`; `sequencer.analyze` +
   `collect_from_intruder` judge the (deliberately weak) token randomness.
9. `findings.create` / `get` / `update` / `list`, the full triage workflow.
10. **Interceptor**, `intercept.*` pauses a live HTTP request and forwards then
    drops it; the WebSocket family (`ws_set_enabled` / `ws_pending` /
    `ws_forward` / `ws_drop`) pauses a live `/ws-echo` frame, **edits** it, and
    drops another, driven by the bundled `ws-probe.js`. `proxy.ws_frames` then
    pages the captured frames.
11. `macros.*`, `session_rules.*`, `organizer.*`, `notes.*`, `ratelimit.*`,
    `collaborator.*`, `csrf.generate_poc`, `clickbandit.generate`,
    `plugins.list`, and finally `proxy.clear_history` + `proxy.stop`.

The run ends with a **coverage tally** that fails loudly if any stdio tool was
missed:

```
Coverage
   exercised 73 of 73 stdio tools
   ✓ every stdio tool was invoked at least once
```

Along the way you'll see the scanner's real findings (XSS, SSRF, NoSQLi on
`/api/reflect`), the sequencer's `fail` verdict on the weak tokens, and the
WebSocket frame arriving at the probe as `EDITED` after `intercept.ws_forward`
rewrote it in flight.

## How scope works over stdio (important)

An external MCP harness driving `quiver` over stdio is **untrusted**: the binary
auto-approves every tool tier (there's no UI to show approval modals), so the
scope-*mutating* tool `scope.set` is **withheld** from the stdio catalogue, 
along with `plugins.load/unload` and the `workspace.*` bundle-IO tools. A client
therefore **cannot widen its own scope over the wire**.

Scope is instead set **out of band, at launch**, by the operator, exactly what
this playground does:

```sh
ARTEMIS_SCOPE_SUFFIXES=127.0.0.1 \   # comma-separated host suffixes to authorize
ARTEMIS_ALLOW_PRIVATE_TARGETS=1 \    # permit loopback/RFC-1918 targets (off by default)
  quiver
```

Without a scope the server starts **deny-all** and every traffic-generating tool
is refused. `ARTEMIS_ALLOW_PRIVATE_TARGETS=1` is additionally required because
the lab is on a private/loopback address. This is the real, supported mechanism
(see [`../../docs/API.md`](../../docs/API.md) and
[`../../docs/harness-configs/README.md`](../../docs/harness-configs/README.md));
the driver uses nothing a real client couldn't.

## Point a real MCP client at quiver instead

To let Claude Desktop/Code, Cursor, Cline, Zed, Windsurf, ... drive the same tools
against the lab, add an MCP server entry that runs `quiver` with the lab in
scope. Paste-ready configs live in
[`../../docs/harness-configs/`](../../docs/harness-configs/). For example,
Claude Code / Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "artemis": {
      "command": "quiver",
      "args": [],
      "env": {
        "ARTEMIS_LOG": "warn",
        "ARTEMIS_SCOPE_SUFFIXES": "127.0.0.1",
        "ARTEMIS_ALLOW_PRIVATE_TARGETS": "1"
      }
    }
  }
}
```

(Use an absolute path to the binary, e.g. `target/release/quiver`, or
`cargo install --path bin/quiver` to drop `quiver` on your `PATH`.) Then start
the lab (`../lab`), and ask the harness things like *"list your Artemis tools"*,
*"crawl http://127.0.0.1:4000/site/ and scan the reflected-input endpoint"*.

For High-tier approval modals and a shared GUI, point the harness at the desktop
app's **Streamable HTTP** gateway instead of stdio, see the harness-configs
README.

## Why no `docker-compose.yml` here?

`quiver` is a **stdio** server: it's launched as a subprocess by its client and
speaks over that subprocess's stdin/stdout. There's nothing to run as a
long-lived container alongside the lab, the client *is* the thing that spawns
it. So this playground is the driver script plus this README. To run the lab
itself in Docker, use [`../lab`](../lab); then point the driver (or a real MCP
client) at it. (For the HTTP-gateway transport, run the desktop app and use
[`../../docs/harness-configs/http-gui.json`](../../docs/harness-configs/http-gui.json).)

## Files

| File | What it is |
|---|---|
| `playground.sh` | Launches quiver over stdio, scoped to the lab, and exercises all 73 tools. |
| `ws-probe.js` | Zero-dependency Node WebSocket client that connects *through* the proxy, so the `ws.*` tools get real frames to pause/edit/drop. |
| `../lab/` | One-command Docker lab the driver points at. |
| `../../docs/harness-configs/` | Paste-ready MCP configs for real clients. |
