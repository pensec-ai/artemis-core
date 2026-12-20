# Artemis API: connect your AI

Artemis exposes its full tool catalogue over the **Model Context Protocol
(MCP)**, so any MCP-capable AI client (Claude Code, Claude Desktop, Cursor, and others)
can drive it. This is the headline capability: an AI agent can *operate* the
whole web-security toolkit, not just read its findings.

There are two ways to connect, plus the built-in in-app copilot, Arti.

## 1. stdio (local, any MCP client): `quiver`

Install it with `cargo install --git https://github.com/pensec-ai/artemis-core quiver --locked`
(or `cargo build --release -p quiver` from a clone), then point your client's
MCP config at the binary. Example (Claude Code / Cursor style):

```json
{
  "mcpServers": {
    "artemis": {
      "command": "/path/to/quiver",
      "env": {
        "ARTEMIS_SCOPE_SUFFIXES": "example.com,staging.example.net"
      }
    }
  }
}
```

Ready-to-copy configs for several clients are in
[`docs/harness-configs/`](harness-configs/).

**Important: scope is deny-all by default.** Traffic-generating tools refuse
every host until you authorise one in the `ARTEMIS_SCOPE_SUFFIXES` env var
(comma-separated host suffixes), which `quiver` reads at startup. `scope.set`
is not available over stdio. Internal/loopback targets are additionally blocked
unless you set `ARTEMIS_ALLOW_PRIVATE_TARGETS=1`.

## 2. Streamable HTTP (from the desktop app)

The desktop app can start an in-process MCP server on loopback. Point your
client at the printed URL (`http://127.0.0.1:<port>/mcp`). The transport is
loopback-only and validates the `Host`/`Origin` header (defeats browser DNS-
rebinding). Approvals surface in the desktop UI (see below).

## 3. Arti (in-app copilot)

The desktop app embeds the agent directly. Set your model key via the UI or
`ANTHROPIC_API_KEY`. The key is never persisted, logged, or sent to the model.

## Approval model

Every tool has a **tier**, and a gateway decides whether a call needs operator
approval:

| Tier | Meaning | MCP client | In-app agent |
|---|---|---|---|
| **Low** | read-only | auto | auto |
| **Medium** | changes local state | **prompts operator** | **prompts operator** (except `proxy.start`, `proxy.stop`) |
| **High** | generates outbound traffic | **prompts operator** | **prompts operator** |

The scope + SSRF gate is enforced at the network layer
regardless of tier (see [`../SECURITY.md`](../SECURITY.md)).

## Tool catalogue (79 tools)

Each tool takes a typed JSON object and returns typed JSON; schemas are
published via MCP `tools/list` (your client fetches them automatically). Grouped
by area:

### Proxy & scope
| Tool | Tier | Purpose |
|---|---|---|
| `proxy.status` | Low | is the intercepting proxy running |
| `proxy.start` / `proxy.stop` | Medium | control the proxy¹ |
| `proxy.list_requests` | Low | list captured exchanges |
| `proxy.get_exchange` | Low | full request/response for one exchange |
| `scope.get` | Low | current scope rules |
| `scope.set` | Medium | replace the scope rules (include/exclude host suffixes, regex, paths) and save them with the project; not available over stdio |

¹ `proxy.start` only listens on loopback addresses, such as `127.0.0.1:8080`.
To accept connections from other machines, start the proxy from the desktop app.

### Repeater / Intruder / Decoder / Comparer
| Tool | Tier | Purpose |
|---|---|---|
| `repeater.send` | Medium² | send/replay a single request |
| `intruder.launch` | High | run a fuzzing attack (payload sets × positions) |
| `intruder.get_results` | Low | attack progress/results |
| `intruder.cancel` / `intruder.test_processor` | Medium / Low | cancel a running attack / test a payload processor |
| `decoder.transform` | Low | encode/decode/hash chains |
| `comparer.diff` | Low | diff two payloads |

² The in-app agent treats `repeater.send` as High (traffic).

### Scanner & crawler
| Tool | Tier | Purpose |
|---|---|---|
| `scanner.list_checks` / `scanner.status` | Low | catalogue / run state |
| `scanner.passive_enable` | Medium | enable passive observation |
| `scanner.active_scan` | High | active vulnerability scan of an exchange |
| `crawler.start` | High | crawl from seed URLs |
| `crawler.status` | Low | crawl progress |
| `discovery.run` | High | content/endpoint discovery |

### Findings & organizer
| Tool | Tier | Purpose |
|---|---|---|
| `findings.list` / `findings.get` | Low | query findings |
| `findings.create` / `findings.update` | Medium | author/triage findings |
| `organizer.add` / `organizer.list` | Low | the triage shelf |
| `organizer.set_status` / `organizer.remove` | Medium | triage / remove shelf items |
| `target.analyze` | Low | summarise a target from captured traffic |

### Collaborator (OAST)
| Tool | Tier | Purpose |
|---|---|---|
| `collaborator.status` | Low | OAST availability |
| `collaborator.generate_payload` | Medium | mint an out-of-band payload |
| `collaborator.poll` | Low | poll for interactions |
| `collaborator.configure` | High | configure the OOB domain |

### PoC generation
| Tool | Tier | Purpose |
|---|---|---|
| `csrf.generate_poc` | Low | CSRF PoC HTML |
| `clickbandit.generate` | Low | clickjacking PoC |

### Extensibility (plugins)
| Tool | Tier | Purpose |
|---|---|---|
| `plugins.list` | Low | loaded plugins |
| `plugins.load` | High | load a plugin from the managed plugin dir |
| `plugins.unload` | Medium | unload a plugin |

### Automation (sessions, rate limits, scheduling)
| Tool | Tier | Purpose |
|---|---|---|
| `macros.record` | Medium | save a macro (e.g. a login flow) from exchanges |
| `macros.list` | Low | list macros |
| `macros.replay` | High | replay a macro (auth traffic) |
| `session_rules.set` | Medium | bind a macro + cookie jar + logout detector to tools |
| `session_rules.list` | Low | list session rules |
| `ratelimit.set` / `ratelimit.get` | Medium / Low | set / read per-host rate / concurrency / breaker policy |
| `scanner.schedule` | High | create a recurring scan/crawl (cron) |
| `scanner.schedules` | Low | list schedules |
| `scanner.schedule_set_enabled` / `scanner.schedule_delete` | Medium | manage schedules |
| `session_rules.cookie_jar` | Low | inspect a rule's live cookie jar |

### Proxy manipulation & interception
Everything the GUI's proxy/intercept panels do, headless:
| Tool | Tier | Purpose |
|---|---|---|
| `intercept.set_enabled` | Medium | toggle request/response interception |
| `intercept.list` / `intercept.get` | Low | list paused items, oldest first / fetch one; `get` returns the exact bytes, with a compressed or chunked response decoded, and its `head` |
| `intercept.forward` / `intercept.drop` | Medium | release / drop a paused item; `forward` takes an edited message (`raw_b64`) or an edited `head` to join to the original body, and updates Content-Length unless `auto_content_length` is false |
| `intercept.rules_get` / `intercept.rules_set` | Low / Medium | read / replace intercept rules + default action |
| `intercept.ws_set_enabled` | Medium | turn per-frame WebSocket interception on or off |
| `intercept.ws_pending` | Low | list WebSocket frames paused awaiting a forward/drop decision |
| `intercept.ws_forward` | Medium | release a paused WebSocket frame, optionally replacing its payload with edited bytes |
| `intercept.ws_drop` | Medium | drop a paused WebSocket frame instead of forwarding it |
| `proxy.rewrite_rules_get` | Low | list the match-and-replace (rewrite) rules applied to in-flight traffic |
| `proxy.rewrite_rules_set` | Medium | replace the match-and-replace rule set (compiled live + persisted); rejects invalid regexes |
| `proxy.rewrite_test` | Low | dry-run one match-and-replace rule over a sample buffer and return the before/after bytes |
| `proxy.ws_frames` | Low | page captured WebSocket frames |
| `proxy.clear_history` | Medium | clear captured history |
| `sitemap.get` | Low | aggregated endpoint/site map |
| `repeater.from_exchange` | Low | seed a replay from a captured exchange |

### Sequencer, decoder helpers, workspace
| Tool | Tier | Purpose |
|---|---|---|
| `sequencer.analyze` | Low | token randomness battery (entropy/FIPS) |
| `sequencer.collect_from_intruder` | Medium | pull an Intruder extract column and analyze |
| `decoder.smart` / `decoder.list_ops` | Low | auto-decode / list decoder ops |
| `workspace.export` / `workspace.import` | High | save / restore a portable `.artemis` bundle |
| `workspace.manifest` | Low | inspect a bundle without importing |

### Agent working memory & docs
| Tool | Tier | Purpose |
|---|---|---|
| `notes.remember` | Low | pin a working-memory note (`fact`/`hypothesis`/`plan`/`note`) |
| `notes.recall` | Low | read working memory back, filtered by query substring and/or kind |
| `docs.search` | Low | BM25 search over the bundled user guide (`docs/user/`) |

> **Parity:** the bus catalogue mirrors the desktop GUI. Anything a GUI user
> can do, a headless MCP client can do too.

## Typical agent flow

> "Record my login as a macro, apply it to the scanner for `*.example.com`,
> throttle to 5 req/s, and active-scan the product search endpoint."

1. `scope.set` → authorise `example.com` (operator approves). Over stdio, set
   `ARTEMIS_SCOPE_SUFFIXES` before starting `quiver` instead.
2. `macros.record` → save the login exchanges; `session_rules.set` → bind it.
3. `ratelimit.set` → 5 req/s for the host.
4. `proxy.list_requests` / `proxy.get_exchange` → find the search exchange.
5. `scanner.active_scan` → scan it (operator approves); `findings.list` → review.

Every traffic-generating step is scope-gated and (for High tiers)
operator-approved.
