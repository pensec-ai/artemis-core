# Writing Artemis plugins

Artemis plugins (the "extensions", the Burp-Extender equivalent) add **bus
tools** and **scanner checks** that Arti, an external MCP client, and the GUI
can all use. Once loaded, a plugin tool is indistinguishable from a native one.

A plugin is a directory with a **`manifest.toml`** and an entry file.

Three runtime tiers are implemented and shipped in every build:

| Tier | `tier =` | Entry | Sandbox? | Use it for |
|---|---|---|---|---|
| **A: in-process JS** | `tier_a` | a `.js` file (QuickJS) | **yes**, sandboxed, capability-gated, CPU/mem/time bounded | small, hot-path logic with no separate executable |
| **B: subprocess** | `subprocess` | any executable | **no**: arbitrary native code at your full privileges | anything, in any language, when you fully trust the code |
| **C: WASM** | `wasm` | a `.wasm` module | **yes**: `wasmi` interpreter, capability-gated, fuel-metered, deny-by-default imports (no WASI, no ambient fs/net/clock) | portable, sandboxed logic in any language that compiles to WASM |

All three tiers present the **same capability model** for the host↔guest API,
but they do **not** offer the same isolation: Tiers A and C are real sandboxes,
Tier B is not (see [Security model](#security-model)). Tier B is **disabled by
default** and must be explicitly enabled (below); Tiers A and C load with no
extra opt-in.

## The manifest

```toml
id = "yourorg.your-plugin"     # unique id
name = "Your Plugin"
version = "0.1.0"
tier = "tier_a"                # or "subprocess" or "wasm"
api = "1"
entry = "plugin.js"            # or your executable, relative to the dir

[capabilities]                 # least privilege; omitted = denied
register_tools = true          # may register bus tools
register_checks = ["passive"]  # scanner check kinds it may add
add_findings   = true          # may file findings
observe        = false         # may read traffic
call_tools     = ["findings.list"]   # explicit allowlist (never "*")
ui_panel       = false

[egress]
hosts = ["example.com"]        # hosts it may send to (intersected with scope);
                               # "in-scope" = any host the operator's scope allows

[limits]                       # optional; each field is CLAMPED to a host max
wall_ms = 1000                 # wall-clock deadline (host max 30000)
mem_mb  = 32                   # memory ceiling, Tier A (host max 512)
```

The operator approves these capabilities at load time; the host grants nothing
beyond what's declared, and `send` targets are additionally checked against the
global scope at the egress chokepoint.

`[limits]` are a *request*: because the manifest ships with the plugin, each
field is clamped host-side to a hard maximum (`effective = min(requested,
HOST_MAX)`), so a manifest can only ever lower a bound, never raise it. There is
no `cpu_ms`, because CPU-time accounting isn't enforceable on the runtimes the
host runs, and a limit that's silently ignored is worse than none. `wall_ms` is
the enforced time bound.

## Tier A (JavaScript)

The host injects one global, `artemis`. Register tools at load time; each
handler is a synchronous function `(args) -> result` (both plain JS
objects/JSON). There is no `require`, filesystem, or network access, only the
`artemis` global.

```js
// plugin.js
artemis.registerTool({
  name: "echo.reverse",
  description: "Reverse the input string.",
  tier: "low",                 // low | medium | high (approval tier)
  schema: { type: "object", properties: { input: { type: "string" } } },
  handler: (args) => ({ reversed: String(args.input).split("").reverse().join("") }),
});

// Host callbacks available inside handlers (each capability-checked):
//   artemis.send({ scheme, host, port, raw_b64, timeout_ms? })
//       -> { status, raw_b64, latency_ms }      (needs egress, or observe)
//   artemis.callTool("findings.list", { ... }) -> result  (needs call_tools entry)
//   artemis.addFinding(finding)                  (needs add_findings; a full
//       Finding: id, rule_id, name, severity, confidence, scheme, host, port,
//       path, detail, fingerprint, status, first_seen, last_seen, source)
```

### Scanner checks

A check is registered like a tool, with a `kind` the manifest lists in
`register_checks`, and reports by calling `addFinding`:

```js
// Passive: runs on every proxied exchange while passive scanning is on.
// Needs `observe = true` (a plugin that cannot observe sees no traffic).
artemis.registerCheck({
  name: "mycheck.banner",
  kind: "passive",
  description: "Flags a versioned Server banner.",
  handler: (ex) => {
    // ex = { exchange_id, request_b64, response_b64, scheme, host, port }
  },
});

// Active: runs alongside an active scan of a captured exchange.
artemis.registerCheck({
  name: "mycheck.probe",
  kind: "active",
  handler: (target) => {
    // target = { scheme, host, port, baseUrl, path }; probe it with
    // artemis.send (egress "in-scope" fits a target known only at run time).
  },
});
```

`scanner.active_scan` (and the GUI's *Active scan*) reports the plugin checks
it ran under `plugin_checks`; a failing check is logged and never affects the
scan or other checks.

Bounds: handlers run under a wall-clock watchdog and a memory limit (both
clamped to the host maximum), so a runaway handler is interrupted, not left to
hang. Each host→guest call also has an independent host-side timeout, so even a
handler wedged inside a native host callback (where the in-interpreter watchdog
can't fire) can't make a caller await forever: the call returns a timeout error
and the plugin is torn down. A full runnable example is in
[`crates/plugins-host/fixtures/echo-js/`](../crates/plugins-host/fixtures/echo-js/).

## Tier B (subprocess)

> **Tier B is not a sandbox.** A subprocess plugin is a native executable that
> runs with **your full user privileges**. It can read your files, open network
> connections, and launch other programs. The host's only barriers are process
> isolation and a cleared environment (`env_clear`, so secrets like the model
> API key aren't inherited). That is *not* containment. Treat loading a Tier B
> plugin exactly like running any other binary from its author. For untrusted or
> third-party logic, use **Tier A** instead.

Because of that, **Tier B is disabled by default.** Loading a subprocess plugin
while it's disabled fails with a clear error. Enable it explicitly first:

- **GUI**: Extensions tab → the "subprocess plugins disabled" banner →
  **Enable subprocess plugins**, then confirm with **Enable full access**. The choice is persisted
  per-install.
- **Programmatically**: `plugins_set_subprocess_allowed(allowed = true,
  acknowledgement = <the exact phrase from `plugins_subprocess_ack`>)`. The
  backend refuses any other acknowledgement value, so enabling is always a
  deliberate act, never a silent flag flip.

The entry executable speaks **line-delimited JSON-RPC 2.0** over stdin/stdout.
The host sends `activate`, then `call_tool` (`{name, args}`) and `run_check`
(`{name, kind, input}`, input as above); the guest sends `register_tool` /
`register_check` / `send` / `call_tool` / `add_finding`. A `null` result is a
valid success. Each post-activate call is bounded by the clamped `wall_ms` plus
a short grace. Any language works; the reference fixture is dependency-free
Node.js:
[`crates/plugins-host/fixtures/echo-plugin/`](../crates/plugins-host/fixtures/echo-plugin/).
The guest API and capabilities are identical to Tier A; only the transport (and
the isolation guarantee) differs. The host bounds the child's I/O: an over-long
stdout/stderr line (a hostile child trying to OOM the host) tears the plugin
down, and the number of concurrent guest→host requests is capped.

A script entry with a `#!` line (`#!/usr/bin/env node`) runs on every
platform: on Windows, and for a script that lost its executable bit (e.g. one
unzipped from a download), the host launches it through the interpreter that
line names.

## Tier C (WASM)

Always compiled in (`wasmi` is a non-optional dependency). The module exports `memory`,
`alloc(i32) -> i32`, `activate(ptr,len) -> i64`, `call_tool(ptr,len) -> i64` and,
if it registers checks, `run_check(ptr,len) -> i64`, and imports a single
`env.host_call` bridge carrying the same JSON calls as Tier B. See
[`crates/plugins-host/src/tier_c/wasm_rt.rs`](../crates/plugins-host/src/tier_c/wasm_rt.rs)
for the full ABI.

## Loading a plugin

Put the plugin directory under the app's plugin directory, then load it:

- **GUI**: the Extensions tab shows the plugin folder (with a copy button) and
  lists every plugin folder in it; **load** one and confirm the capabilities
  and egress it will be granted.
- **Programmatically** (MCP / Arti): the `plugins.load` tool with the
  directory name (relative to the managed plugin dir; absolute paths and `..`
  are rejected). `plugins.list` and `plugins.unload` manage the rest.

A plugin tool's argument schema is included in its description, so MCP
clients and Arti know how to call it.

## Testing a plugin from a terminal

`plugin_run` loads one plugin folder into the real host and runs it against a
live `http://` target (sends confined to that host), printing the result,
findings, and requests:

```sh
cargo run -p artemis-plugins-host --example plugin_run -- ./my.plugin tool my.tool '{"input":"x"}'
cargo run -p artemis-plugins-host --example plugin_run -- ./my.plugin passive http://127.0.0.1:4100/page
cargo run -p artemis-plugins-host --example plugin_run -- ./my.plugin active  http://127.0.0.1:4100/
```

Add `--allow-subprocess` for a Tier B plugin.

## Security model

What the host actually guarantees, stated plainly, because the tiers are
**not** equivalent:

- **Capabilities** are least-privilege and operator-approved; every guest→host
  call is re-checked against the manifest, and `send` is additionally
  scope-gated at the egress chokepoint.
- **Load confinement**: plugins load **only** from the managed plugin directory.
  Both the load path and the manifest's `entry` are confined to it. Absolute
  paths, `..` traversal, and symlinks escaping the directory are all rejected,
  so a manifest can't point the host at an arbitrary file on disk.
- **Resource limits** (`wall_ms`, `mem_mb`) are clamped to a host maximum, since
  the manifest is attacker-controlled.
- **Tier A = sandboxed.** QuickJS with no `require`, filesystem, or network
  globals (the only bridge is the capability-checked `artemis` object), plus a
  clamped memory limit and a wall-clock and independent host-side call timeout.
  This is the real sandbox; prefer it for anything you don't fully trust.
- **Tier B = NOT sandboxed.** A subprocess runs arbitrary native code with your
  full OS privileges. `env_clear` keeps secrets out of its environment and the
  process is separate, but that is process isolation, **not** containment: it
  does nothing to stop the plugin from touching your files, the network, or
  other processes. Disabled by default; enable only for code you trust as you
  would any binary. The host bounds the child's line-length and concurrent
  request count to protect itself, but cannot constrain what the code does.
- **Tier C = sandboxed.** A `.wasm` guest runs in the `wasmi` interpreter with a
  deny-by-default import surface (it can reach nothing but the capability-checked
  host functions wired into the Linker: no WASI, no ambient filesystem, network,
  or clock), and is fuel-metered so a runaway compute loop traps instead of
  hanging. Like Tier A, it is a real sandbox; use it for untrusted logic in any
  language that compiles to WASM.

## Importing Burp extensions?

Not directly. Burp extensions target the Java Montoya/Extender API (or
Jython/JRuby), a different runtime. Port the logic to a small Tier A or B plugin
against the API above. A guided porting path is a post-MVP item.
