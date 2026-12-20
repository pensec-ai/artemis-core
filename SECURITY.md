# Security Policy

Artemis is an **offensive web-security testing tool**. It drives attack traffic
at targets and embeds an AI assistant that can call those tools. This document
describes the threat model, the controls that enforce it, known limitations, and
how to report a vulnerability.

## Reporting a vulnerability

Please report security issues privately via **GitHub's "Report a vulnerability"**
(Security → Advisories) on this repository, rather than opening a public issue.
We aim to acknowledge within a few business days. Include a description, impact,
and a reproduction if possible.

Do **not** use Artemis against systems you are not authorized to test. You are
responsible for operating it within the law and your engagement's scope.

## Threat model

| Principal | Trust |
|---|---|
| The **operator** (local user running the desktop app / binaries) | Trusted |
| The **AI agent / connected MCP client** | Semi-trusted, constrained by the capability tiers and the egress gate; assumed potentially *prompt-injected* |
| The **target** (and any bytes it returns) | **Untrusted**, may attempt prompt injection, SSRF pivots, and oversized/malicious responses |

The primary assets we protect, in order:

1. **The LLM/API key**, must never leak to the target, the agent's context, a
   plugin, logs, or disk.
2. **The egress boundary**, the agent/tools/plugins must only reach hosts the
   operator authorized, and never the local host or cloud-metadata endpoints by
   default.
3. **Operator visibility**, traffic-generating and state-changing actions
   require operator approval, especially from external MCP clients.

A deliberately-crafted malicious *target* is the main adversary. An operator who
intentionally crashes their own instance is out of scope.

## Controls

### API-key containment
- Keys live only in memory (`AgentManager`, one slot per provider), seeded from
  `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` or set at runtime. They are **never**
  persisted, logged, or placed in the model's prompt/context, a key rides only
  the provider's auth header (`x-api-key` / `Authorization: Bearer`). Only the
  non-secret provider *config* (kind, name, base URL, model, flags) is persisted;
  the `llm_providers` table has no key column (enforced by a test), and the
  in-memory key wrapper redacts itself in `Debug`.
- No bus tool has filesystem/env/process access, so a jailbroken agent has no
  tool path to read it.
- Plugin subprocesses are spawned with a **cleared environment** (only `PATH`
  forwarded), so a malicious plugin cannot inherit a key.
- The audit log stores a **digest** of tool arguments, not the arguments, as a
  per-session blake3 hash chain that is verifiable from the UI.

### Engagement & airgap
- An agent session may be bound to an **engagement**, an authorization document
  whose text is hashed (blake3) and timestamped. Sessions default to an "ad-hoc"
  engagement, so this is opt-in governance, not a gate on ordinary use.
- An engagement can force **airgap** mode, which blocks model egress to any
  non-loopback host. Airgap is enforced for **every** provider, Anthropic,
  OpenAI, and OpenAI-compatible/local, inside each provider's egress gate, and
  is applied **per session/turn** (one session's setting cannot affect another).
  The engagement's airgap is authoritative: the per-session caps control can
  raise airgap but never lower it below what the engagement mandates. Useful for
  driving a local/OpenAI-compatible model with no outbound network at all.

### Egress / SSRF
- Scope is a **hard gate at the single egress chokepoint** (`SendEngine`); a
  jailbroken agent or plugin cannot route around it. Scope matching is
  anchored on DNS **label boundaries** (`example.com` ≠ `evil-example.com`).
- Before every connection the target name is **resolved and validated**:
  loopback, link-local (incl. the `169.254.169.254` metadata endpoint),
  RFC1918 private, CGNAT, unspecified, and multicast addresses are **refused**,
  and the connection is **pinned to the validated IP** (closing DNS rebinding).
  Internal-network testing requires the explicit `ARTEMIS_ALLOW_PRIVATE_TARGETS`
  opt-in.
- Response reads are capped (32 MiB) to prevent unbounded-memory DoS.
- **LLM/model egress** goes through the same discipline: each provider resolves
  and validates its `base_url` against the denylist and **pins** the connection
  to the validated IP (a malicious/misconfigured `base_url` cannot reach
  `169.254.169.254`, RFC1918, or loopback, loopback is allowed only for an
  explicit local/OpenAI-compatible provider), and provider/collaborator clients
  **do not follow redirects** (closes a loopback-302 → metadata escape). The
  denylist also covers all of `0.0.0.0/8` and IPv6-embedded (`::ffff:`, NAT64
  `64:ff9b::/96`, `::/96`) internal IPv4.

### Prompt-injection hardening
- The agent's system prompt marks the target as untrusted.
- Tool results that can embed target bytes, **both success and error output**, 
  are wrapped in a **nonce-delimited `<untrusted_data>` envelope**; because the
  per-result nonce is unpredictable to the attacker, injected text cannot forge
  the boundary or impersonate operator/system input.
- `scope.set` (which widens the egress gate) requires **operator approval** from
  the agent, so injection cannot silently authorize new hosts.
- The operator-approval gateway **fails closed**: an unanswered prompt times out
  as *denied*, never as allowed.

### MCP exposure
- The in-desktop HTTP MCP transport binds **loopback only**, enforces a
  **`Host`/`Origin` loopback guard** (requests with no `Host`/authority are
  refused, defeating DNS-rebinding / CSRF from a local browser), **and requires
  a per-session bearer token** minted at start and shown in the gateway panel, 
  so loopback access alone is not enough.
- The `quiver` binary ships a **deny-all scope** by default, and
  **withholds scope-mutating and plugin-loading tools** (`scope.set`,
  `plugins.load/unload`) from the wire, an untrusted stdio client cannot widen
  its own scope. Operators set scope via `ARTEMIS_SCOPE_SUFFIXES`.
- From an MCP client, only **read-only (Low)** tools are auto-approved; Medium
  (state-changing) and High (traffic-generating) tools require operator approval.

### Plugin isolation
- Plugins load only from the managed plugin directory, and the manifest `entry`
  itself is confined there (absolute paths and `..` rejected; canonical-prefix /
  symlink-escape checked), a manifest cannot point `entry` at an arbitrary file.
- Every guest→host call is checked against the plugin's declared capabilities;
  `send` is additionally constrained to the plugin's declared `egress.hosts`
  (intersected with global scope). Manifest resource limits are **clamped** to
  host maxima, and an in-process (Tier A) plugin runs under a watchdog with an
  independent host-side call timeout; subprocess (Tier B) child output is
  length-bounded and its concurrent host calls are capped.
- **Tier A** (in-process QuickJS) is **sandboxed**: no filesystem/network/process
  ambient authority, only the capability-gated host bridge.
- **Tier B** (subprocess, any language) is **NOT a sandbox**, it is arbitrary
  native code with the operator's full privileges (process isolation + an
  `env_clear`'d environment only). It is therefore **disabled by default** and
  loading a subprocess plugin requires an **explicit, unmistakable operator
  acknowledgement**; such plugins are badged "unsandboxed" in the UI. Only enable
  it for plugins you trust as you would any binary. OS-level sandboxing
  (seccomp/Landlock/AppContainer) and a WASM tier are planned hardening.

### Desktop / WebView
- The WebView runs under a strict **Content-Security-Policy** (`default-src
  'self'`; no remote scripts; `object-src`/`frame-src` none), limiting the blast
  radius of any rendering bug, and the Tauri command allowlist is minimized.
- Attacker-controlled data (responses, headers, findings, agent/tool output) is
  rendered as escaped text / through a hand-rolled Markdown renderer that permits
  no raw HTML and only `http(s)` links.

### Audit integrity
- Every agent tool action is recorded in a per-session **BLAKE3 hash chain**,
  verifiable from the UI. The chain is **keyed** with a per-install secret stored
  in a `0600` file separate from the database, and verification anchors the chain
  to the session tip so **tail-truncation is detected**. This is defense-in-depth
  (an attacker needs both DB write *and* the key file), **not** cryptographic
  non-repudiation.

## Known limitations

- **TLS verification is disabled for target traffic** (`SendEngine`). This is
  intentional: targets routinely use self-signed/expired certs. The cost is no
  protection against an on-path MITM between Artemis and an HTTPS target (which
  can also see session cookies the session hooks inject). This is accepted
  within the tool's threat model.
- **`SSL_CERT_FILE`** is honored for the LLM client's trust anchors; an attacker
  with local env/file-write could MITM that connection. This requires local
  access, which is already game-over.
- **Collaborator (OAST) polling** uses its own authenticated client to the
  operator-configured out-of-band domain, outside the `SendEngine` scope gate by
  design.
- **`artemis-headless`** can be bound to a non-loopback address via
  `ARTEMIS_LISTEN`; it warns when you do. Only do so behind a firewall/tunnel.

## Supported versions

Pre-1.0: security fixes land on the default branch. Pin a commit for
reproducible builds until tagged releases begin.
