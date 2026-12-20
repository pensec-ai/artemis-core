// Injected before the app loads. Fakes the Tauri IPC surface so the REAL
// compiled React app runs in a plain browser: invoke() routing, Channel
// streaming (for agent_send_turn), and the event system (for the approval
// modal). This is a test double of the backend boundary ONLY — everything
// above it (components, Tailwind, state logic, event folding) is the real
// app.
(() => {
  const callbacks = {};
  let nextId = 1;
  const listeners = {}; // event name -> [callbackId]

  function emit(event, payload) {
    for (const id of listeners[event] || []) {
      const cb = callbacks[id];
      if (cb) cb({ event, id, payload });
    }
  }
  // expose so the test script can fire global events
  window.__MOCK_EMIT__ = emit;

  // Scripted agent turn: a realistic multi-step ReAct exchange.
  const AGENT_SCRIPT = [
    { kind: "text", text: "I'll check recent traffic for errors, then test the reset endpoint.\n\n" },
    { kind: "tool_call_start", id: "c1", name: "proxy.list_requests", args: { status: 500 }, tier: "low" },
    { kind: "tool_call_result", id: "c1", ok: true, summary: "{rows, next_cursor}",
      structured: { rows: [{ id: "018f", host: "app.example.com", path: "/login", status_code: 500 }], next_cursor: null } },
    { kind: "text", text: "Found a 500 on POST /login. Now I'll run an Intruder sweep on the reset endpoint — that's high-impact, so it needs your approval.\n" },
    { kind: "tool_call_start", id: "c2", name: "intruder.launch",
      args: { scheme: "http", host: "127.0.0.1", port: 4000, attack_type: "sniper", payload_sets: [{ kind: "numeric_range", start: 1, end: 200 }] }, tier: "critical" },
    { kind: "tool_call_needs_approval", id: "c2", name: "intruder.launch" },
  ];

  // ---- Scanner findings (Issues tab) --------------------------------------
  // A handful of realistic findings across severities so the Issues tab
  // renders with content when the real backend is absent. `findings_get`
  // returns the full record (detail + evidence); `findings_set_status`
  // mutates the in-memory store so a re-fetch reflects the triage.
  const b64 = (s) => btoa(unescape(encodeURIComponent(s)));
  const agoIso = (mins) => new Date(Date.now() - mins * 60_000).toISOString();

  const FINDINGS = [
    {
      id: "f-0001", rule_id: "sqli.error-based", name: "SQL injection (error-based)",
      severity: "critical", confidence: "firm", scheme: "https",
      host: "app.example.com", port: 443, path: "/api/products",
      insertion_point: "query: id", status: "open",
      first_seen: agoIso(42), last_seen: agoIso(3), source: "active",
      detail: "The `id` parameter is appended to a SQL query without\nparameterisation. A single quote triggers a database error disclosing\nthe backend as PostgreSQL.\n\nRemediation: use parameterised queries / prepared statements.",
      evidence: [{
        exchange_id: "018f2a3b4c5d", note: "Single quote in id triggers a 500 with a SQL error.",
        highlights: [[40, 72]],
        request_b64: b64("GET /api/products?id=1' HTTP/1.1\r\nHost: app.example.com\r\n\r\n"),
        response_b64: b64("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\nPostgreSQL: unterminated quoted string at or near \"'\""),
      }],
    },
    {
      id: "f-0002", rule_id: "xss.reflected", name: "Reflected XSS in search",
      severity: "high", confidence: "firm", scheme: "https",
      host: "app.example.com", port: 443, path: "/search",
      insertion_point: "query: q", status: "confirmed",
      first_seen: agoIso(30), last_seen: agoIso(8), source: "active",
      detail: "The `q` parameter is reflected into the HTML response without\nencoding, allowing script injection.",
      evidence: [{
        exchange_id: "018f9988aabb", note: "Payload reflected unencoded in the response body.",
        highlights: [[0, 0]],
        request_b64: b64("GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: app.example.com\r\n\r\n"),
        response_b64: b64("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Results for <script>alert(1)</script></p>"),
      }],
    },
    {
      id: "f-0003", rule_id: "headers.missing-csp", name: "Missing Content-Security-Policy header",
      severity: "medium", confidence: "certain", scheme: "https",
      host: "app.example.com", port: 443, path: "/",
      insertion_point: null, status: "open",
      first_seen: agoIso(120), last_seen: agoIso(1), source: "passive",
      detail: "Responses do not set a `Content-Security-Policy` header, weakening\ndefence-in-depth against XSS.",
      evidence: [{
        exchange_id: "018f1122ccdd", note: "No CSP header present on the root document.",
        highlights: [],
        request_b64: null,
        response_b64: b64("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\n\r\n<!doctype html>"),
      }],
    },
    {
      id: "f-0004", rule_id: "cookie.insecure-flag", name: "Session cookie without Secure flag",
      severity: "low", confidence: "certain", scheme: "https",
      host: "api.example.com", port: 443, path: "/login",
      insertion_point: "header: Set-Cookie", status: "open",
      first_seen: agoIso(200), last_seen: agoIso(15), source: "passive",
      detail: "The `session` cookie is set without the `Secure` attribute, so it may\nbe transmitted over plaintext HTTP.",
      evidence: [{
        exchange_id: "018f5566eeff", note: "Set-Cookie lacks the Secure attribute.",
        highlights: [],
        request_b64: null,
        response_b64: b64("HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; HttpOnly; Path=/\r\n\r\n"),
      }],
    },
    {
      id: "f-0005", rule_id: "info.server-banner", name: "Server version disclosure",
      severity: "info", confidence: "certain", scheme: "https",
      host: "api.example.com", port: 443, path: "/",
      insertion_point: "header: Server", status: "false_positive",
      first_seen: agoIso(260), last_seen: agoIso(50), source: "passive",
      detail: "The `Server` response header discloses the exact nginx version.",
      evidence: [{
        exchange_id: "018f7788a1b2", note: "Server header reveals nginx/1.25.3.",
        highlights: [],
        request_b64: null,
        response_b64: b64("HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n"),
      }],
    },
  ];
  const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  // Mirrors the `{ id, severity, description }` CheckInfo shape.
  const CHECKS = {
    passive: [
      { id: "headers.missing-csp", severity: "medium", description: "Missing Content-Security-Policy header" },
      { id: "cookie.insecure-flag", severity: "low", description: "Insecure session cookie flags" },
      { id: "info.server-banner", severity: "info", description: "Server version disclosure" },
    ],
    active: [
      { id: "sqli.error-based", severity: "critical", description: "Error-based SQL injection" },
      { id: "xss.reflected", severity: "high", description: "Reflected cross-site scripting" },
    ],
  };
  let passiveEnabled = true;

  // ---- Crawler + content discovery (Crawl tab) ----------------------------
  // A couple of discovered nodes so the crawl summary + nodes table render
  // with content when the real backend is absent. `crawler_start` returns the
  // final summary; `crawler_status` echoes it back as a CrawlStatus.
  const CRAWL_NODES = [
    { url: "https://app.example.com/", method: "GET", via: "seed", params: [], depth: 0, exchangeId: "018f2a3b4c5d" },
    { url: "https://app.example.com/login", method: "GET", via: "link", params: [], depth: 1, exchangeId: "018f2a3b4c5e" },
    { url: "https://app.example.com/login", method: "POST", via: "form", params: ["username", "password", "csrf"], depth: 1, exchangeId: "018f2a3b4c5f" },
    { url: "https://app.example.com/api/products", method: "GET", via: "link", params: ["id", "page"], depth: 2, exchangeId: "018f2a3b4c60" },
  ];
  const DISCOVERY_HITS = [
    { url: "https://app.example.com/admin", method: "GET", via: "wordlist", params: [], depth: 0, exchangeId: "018f2a3b4d01" },
    { url: "https://app.example.com/backup.bak", method: "GET", via: "wordlist", params: [], depth: 0, exchangeId: "018f2a3b4d02" },
    { url: "https://app.example.com/config", method: "GET", via: "wordlist", params: [], depth: 0, exchangeId: null },
  ];
  let lastCrawl = null;

  // ---- Collaborator / OAST (Collaborator tab) -----------------------------
  // Defaults to local mode + local health. `collaborator_generate` mints a
  // sample payload; `collaborator_poll` drains the seeded interactions once
  // (so a second poll shows the empty state), matching real poll semantics.
  let collabState = { mode: "local", health: "local", healthReason: null };
  let payloadsIssued = 2;
  let interactionsSeen = 3;
  let payloadSeq = 0;
  const PENDING_INTERACTIONS = [
    { id: "int-1", cid: "a1b2c3d4", kind: "dns", remoteAddr: "203.0.113.44", receivedAt: agoIso(6), query: "a1b2c3d4.oast.example.net" },
    { id: "int-2", cid: "a1b2c3d4", kind: "http", remoteAddr: "203.0.113.44", receivedAt: agoIso(5), query: "GET /a1b2c3d4" },
    { id: "int-3", cid: "e5f6a7b8", kind: "smtp", remoteAddr: "198.51.100.12", receivedAt: agoIso(2), query: null },
  ];
  let collabPolled = false;

  // ---- Organizer (Organizer tab) ------------------------------------------
  // A few shelved items across kinds / statuses so the Organizer table renders
  // with content when the real backend is absent. `organizer_set_status` and
  // `organizer_remove` mutate the in-memory store so a re-fetch reflects it.
  let ORGANIZER = [
    {
      id: "org-1", createdAt: agoIso(12), kind: "finding", refId: "f-0001",
      title: "SQL injection (error-based) — /api/products",
      note: "Confirm exploitability before reporting.", label: "critical", status: "todo",
    },
    {
      id: "org-2", createdAt: agoIso(40), kind: "exchange", refId: "018f2a3b4c5f",
      title: "POST /login — password-change flow",
      note: "Candidate for a CSRF PoC.", label: "review", status: "todo",
    },
    {
      id: "org-3", createdAt: agoIso(180), kind: "exchange", refId: "018f2a3b4c60",
      title: "GET /api/products?id= — IDOR?",
      note: null, label: "low", status: "done",
    },
  ];
  let organizerSeq = ORGANIZER.length;

  // ---- Target analyzer (Site Map "Analyze target") ------------------------
  function targetReport(host) {
    return {
      host: host || "app.example.com",
      paths: [
        { path: "/", methods: ["GET"], dynamic: false, count: 14 },
        { path: "/login", methods: ["GET", "POST"], dynamic: false, count: 9 },
        { path: "/search", methods: ["GET"], dynamic: true, count: 22 },
        { path: "/api/products", methods: ["GET"], dynamic: true, count: 31 },
        { path: "/account", methods: ["GET", "POST"], dynamic: false, count: 6 },
      ],
      params: [
        { name: "id", locations: ["query"], distinctValues: 18, example: "1042" },
        { name: "q", locations: ["query"], distinctValues: 12, example: "shoes" },
        { name: "username", locations: ["body"], distinctValues: 3, example: "admin" },
        { name: "csrf", locations: ["body"], distinctValues: 9, example: "a1b2c3d4" },
        { name: "session", locations: ["cookie"], distinctValues: 4, example: "abc123" },
      ],
      authSurfaces: ["/login", "/logout", "cookie: session", "header: Authorization"],
    };
  }

  // ---- PoC generators (CSRF / Clickbandit) --------------------------------
  function csrfPoc(args) {
    const method = (args.method || "POST").toUpperCase();
    const url = args.url || "https://app.example.com/account";
    const strategy = method === "GET" ? "form" : "form";
    const html =
      "<!doctype html>\n<html>\n  <body onload=\"document.forms[0].submit()\">\n" +
      "    <!-- Auto-submitting CSRF PoC for " + url + " -->\n" +
      "    <form action=\"" + url + "\" method=\"" + method + "\">\n" +
      "      <input type=\"hidden\" name=\"username\" value=\"admin\">\n" +
      "      <input type=\"hidden\" name=\"email\" value=\"attacker@evil.example\">\n" +
      "    </form>\n  </body>\n</html>\n";
    return { html, strategy, note: "Form strategy: body is form-encoded and all headers are form-safe." };
  }
  function clickbanditPoc(args) {
    const url = args.targetUrl || "https://app.example.com/";
    const bait = args.baitText || "Click to win!";
    const opacity = args.opacity != null ? args.opacity : 0.0001;
    const html =
      "<!doctype html>\n<html>\n  <head><style>\n" +
      "    #bait { position:absolute; top:220px; left:60px; z-index:1; }\n" +
      "    iframe { position:absolute; top:0; left:0; width:1000px; height:700px;\n" +
      "             opacity:" + opacity + "; z-index:2; }\n" +
      "  </style></head>\n  <body>\n" +
      "    <div id=\"bait\"><button>" + bait + "</button></div>\n" +
      "    <iframe src=\"" + url + "\"></iframe>\n" +
      "  </body>\n</html>\n";
    return { html };
  }

  // ---- Plugin host (Extensions tab) ---------------------------------------
  // A couple of sample plugins across tiers / states with contributed tools so
  // the Extensions tab renders with content when the real backend is absent.
  let PLUGINS = [
    {
      id: "acme.graphql-scanner", name: "GraphQL Scanner", version: "1.2.0",
      tier: "wasm", state: "loaded",
      description:
        "Probes **GraphQL** endpoints for common misconfigurations.\n\n" +
        "- Runs introspection and flags it when left enabled in production\n" +
        "- Detects batching / alias-based rate-limit bypass\n\n" +
        "Register the `graphql.introspect` tool and point it at a `/graphql` route.",
      capabilities: ["register_tools", "register_checks:active", "register_checks:passive", "add_findings", "observe"],
      tools: ["graphql.introspect", "graphql.batch_probe"],
    },
    {
      id: "corp.ai-triage", name: "AI Triage Assistant", version: "0.4.1",
      tier: "subprocess", state: "quarantined",
      description:
        "Summarises findings and suggests a triage order. _Quarantined_ after it\n" +
        "overran its memory bound — reload from a trusted `manifest.toml` to re-enable.",
      capabilities: ["call_tools:findings.list", "add_findings", "ui_panel"],
      tools: ["triage.summarise"],
    },
  ];
  let pluginSeq = 0;

  // ---- Sessions / macros / cookie jar (Sessions tab) ----------------------
  // Two macros, two session rules, and a per-rule cookie jar so the Sessions
  // tab renders with content when the real backend is absent.
  // `session_rules_set` mutates the in-memory store (create when no id,
  // replace when id present) so a re-fetch reflects the change.
  const MACROS = [
    { id: "mac-login", name: "app.example.com login", stepCount: 3, updatedAt: agoIso(55) },
    { id: "mac-oauth", name: "api.example.com OAuth token", stepCount: 2, updatedAt: agoIso(300) },
  ];
  let SESSION_RULES = [
    {
      id: "rule-1", name: "app.example.com (scanner+intruder)", enabled: true,
      hostSuffix: "example.com", pathPrefix: "/app",
      tools: ["scanner", "intruder"], macroId: "mac-login",
    },
    {
      id: "rule-2", name: "api.example.com repeater", enabled: false,
      hostSuffix: "api.example.com", pathPrefix: null,
      tools: ["repeater"], macroId: "mac-oauth",
    },
  ];
  let sessionRuleSeq = SESSION_RULES.length;
  const COOKIE_JARS = {
    "rule-1": [
      { domain: "app.example.com", path: "/", name: "session", value: "s%3Aabc123def456...", secure: true, httpOnly: true },
      { domain: "app.example.com", path: "/", name: "csrf_token", value: "a1b2c3d4e5f6", secure: true, httpOnly: false },
      { domain: ".example.com", path: "/", name: "lang", value: "en-US", secure: false, httpOnly: false },
    ],
    "rule-2": [
      { domain: "api.example.com", path: "/", name: "access_token", value: "eyJhbGciOiJIUzI1Ni9...", secure: true, httpOnly: true },
    ],
  };

  // ---- Rate limits + circuit breaker (Settings → Rate limits) -------------
  // A global default plus per-host overrides, one of which (flaky.example.com)
  // is showing an OPEN breaker. `ratelimit_set` mutates the store: host
  // omitted updates the global default, otherwise it upserts a per-host row.
  let RATELIMIT = {
    defaultRatePerSec: 10,
    defaultConcurrency: 8,
    hosts: [
      { host: "app.example.com", ratePerSec: 5, concurrency: 4, breakerState: "closed" },
      { host: "api.example.com", ratePerSec: null, concurrency: 2, breakerState: "half_open" },
      { host: "flaky.example.com", ratePerSec: 2, concurrency: 1, breakerState: "open" },
    ],
  };

  // ---- Scheduler (Scheduler tab) ------------------------------------------
  // Two schedules so the table renders with content when the backend is
  // absent. `scanner_schedule` appends; `schedule_set_enabled` /
  // `schedule_delete` mutate the store.
  let SCHEDULES = [
    {
      id: "sch-1", name: "nightly scan — app.example.com", enabled: true,
      cron: "0 2 * * *", kind: "active_scan", target: "https://app.example.com",
      nextRun: new Date(Date.now() + 6 * 3_600_000).toISOString(), lastRun: agoIso(18 * 60),
    },
    {
      id: "sch-2", name: "hourly crawl — api.example.com", enabled: false,
      cron: "0 * * * *", kind: "crawl", target: "https://api.example.com",
      nextRun: null, lastRun: agoIso(130),
    },
  ];
  let scheduleSeq = SCHEDULES.length;

  // ---- Copilot agent / providers (AI drawer) ------------------------------
  // The drawer (AgentView) + settings modal (AgentSettingsModal) call a
  // multi-provider command surface. Canned data here lets the drawer render
  // — provider + model pickers, session list, cost meter, tool catalogue,
  // system prompt — and run one scripted streaming turn without a backend.
  const PROVIDERS = [
    {
      id: "anthropic", kind: "anthropic", name: "Anthropic",
      base_url: null, default_model: "claude-opus-4-8",
      flags: { native_tool_use: true, streaming: true, prompt_caching: true },
      has_key: true,
    },
    {
      id: "openai", kind: "openai", name: "OpenAI",
      base_url: null, default_model: "gpt-4o",
      flags: { native_tool_use: true, streaming: true, prompt_caching: false },
      has_key: true,
    },
  ];
  const PROVIDER_MODELS = {
    anthropic: ["claude-opus-4-8", "claude-sonnet-4-5", "claude-haiku-4-5"],
    openai: ["gpt-4o", "gpt-4o-mini", "o3-mini"],
  };
  // Mirrors ipc::agent::ToolInfoDto { name, description, tier }.
  const AGENT_TOOLS = [
    { name: "proxy.list_requests", tier: "low", description: "List captured proxy exchanges with status / host filters." },
    { name: "proxy.get_exchange", tier: "low", description: "Fetch one exchange's full request + response bytes." },
    { name: "findings.get", tier: "low", description: "Fetch a scanner finding (detail + evidence) by id." },
    { name: "repeater.send", tier: "medium", description: "Replay a single edited request once (scope-gated)." },
    { name: "crawler.start", tier: "high", description: "Crawl a target within scope + budget." },
    { name: "intruder.launch", tier: "critical", description: "Run a fuzzing attack against a target (scope-gated)." },
  ];
  const AGENT_DEFAULT_PROMPT =
    "You are the Artemis Copilot, a web-application security testing assistant.\n\n" +
    "Work from the captured traffic and findings the operator shares. High-impact\n" +
    "tools (crawl, scan, intruder, repeater) pause for explicit approval.";
  // Mirrors history::AgentSessionRow. One seeded session so the drawer
  // auto-selects it on open (the composer is enabled, not "(no session)").
  let AGENT_SESSIONS = [
    {
      id: "sess-mock-1", created_at: agoIso(25), model: "claude-opus-4-8",
      provider: "anthropic", provider_id: "anthropic",
      title: "Recon — app.example.com", label: "Recon — app.example.com",
      tokens_in: 1840, tokens_out: 920, cost_usd: 0.0123,
      tip_hash: "mock-tip", system_prompt_override: null,
      engagement_id: "ad-hoc",
    },
    {
      id: "sess-mock-2", created_at: agoIso(5), model: "claude-opus-4-8",
      provider: "anthropic", provider_id: "anthropic",
      title: "Acme login fuzzing", label: "Acme login fuzzing",
      tokens_in: 420, tokens_out: 210, cost_usd: 0.004,
      tip_hash: "mock-tip", system_prompt_override: null,
      engagement_id: "eng-acme",
    },
  ];
  let agentSessionSeq = AGENT_SESSIONS.length;
  // Phase F engagements = "projects". The seeded ad-hoc default is always
  // present; a second project gives the switcher something to switch to.
  const ENGAGEMENTS = [
    {
      id: "ad-hoc", name: "Ad-hoc (no authorization document)",
      auth_doc_hash: null, auth_doc_text: null, airgap: false,
      created_at: "0", confirmed_at: "0", reconfirmed_at: null,
    },
    {
      id: "eng-acme", name: "Acme Q4 external pentest",
      auth_doc_hash: "mock-hash-acme", auth_doc_text: "Authorized scope: *.acme.test",
      airgap: false,
      created_at: agoIso(60), confirmed_at: agoIso(60), reconfirmed_at: null,
    },
  ];
  // Preference memory (Feature 3): scope ("user" | engagement id) -> text.
  // Seed a sample global pref so the editor shows round-tripping.
  const PREFERENCES = {
    user: "Summarise findings as a numbered list. Prefer curl in examples.",
  };
  const AGENT_PROMPT_OVERRIDES = {}; // sessionId -> prompt | null
  const AGENT_MAX_USD = {}; // sessionId -> cap
  // Mirrors history::MemoryRow — a couple of pinned working-memory notes.
  const AGENT_MEMORY = [
    { id: "mem-1", session_id: "sess-mock-1", kind: "fact", content: "Target in scope: app.example.com (https).", created_at: agoIso(20) },
    { id: "mem-2", session_id: "sess-mock-1", kind: "hypothesis", content: "POST /login may be vulnerable to error-based SQLi.", created_at: agoIso(12) },
  ];

  function findingSummary(f) {
    const { detail, evidence, scheme, first_seen, ...summary } = f;
    return summary;
  }

  async function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  async function driveChannel(channel) {
    const cb = callbacks[channel.id];
    if (!cb) return;
    let i = 0;
    for (const ev of AGENT_SCRIPT) {
      cb({ index: i++, message: ev });
      await sleep(180); // visible streaming cadence
    }
    cb({ index: i, end: true });
  }

  const INVOKE = {
    // agent — legacy key check + multi-provider surface
    agent_has_key: () => true,
    // providers (AgentView toolbar + model picker, AgentSettingsModal)
    provider_list: () => PROVIDERS.map((p) => ({ ...p, flags: { ...p.flags } })),
    provider_list_models: (args) => PROVIDER_MODELS[args.providerId] ?? [],
    provider_upsert: (args) => {
      const cfg = args.cfg || {};
      const id = cfg.id || cfg.kind || "provider";
      const existing = PROVIDERS.find((p) => p.id === id);
      if (existing) {
        existing.name = cfg.name ?? existing.name;
        existing.default_model = cfg.default_model ?? existing.default_model;
        existing.base_url = cfg.base_url ?? existing.base_url;
        if (cfg.flags) existing.flags = cfg.flags;
        if (cfg.api_key) existing.has_key = true;
      }
      return id;
    },
    provider_remove: () => null,
    provider_test: () => null,
    // sessions
    agent_session_create: (args) => {
      const id = "sess-mock-" + (++agentSessionSeq);
      const providerId = args.providerId || PROVIDERS[0].id;
      const provider = PROVIDERS.find((p) => p.id === providerId) || PROVIDERS[0];
      AGENT_SESSIONS.push({
        id,
        created_at: new Date().toISOString(),
        model: args.model || provider.default_model,
        provider: providerId,
        provider_id: providerId,
        title: args.label || null,
        label: args.label || null,
        tokens_in: 0, tokens_out: 0, cost_usd: 0,
        tip_hash: "mock-tip", system_prompt_override: null,
        engagement_id: args.engagementId || "ad-hoc",
      });
      return id;
    },
    // Accepts an optional engagementId to scope to one project; omitted =>
    // all chats (the "ad-hoc" project also includes legacy sessions).
    agent_list_sessions: (args) => {
      const eng = args && args.engagementId;
      return AGENT_SESSIONS.filter((s) =>
        eng ? (s.engagement_id || "ad-hoc") === eng : true,
      ).map((s) => ({ ...s }));
    },
    agent_load_messages: () => [],
    agent_cancel: () => null,
    agent_session_delete: (args) => {
      AGENT_SESSIONS = AGENT_SESSIONS.filter((s) => s.id !== args.sessionId);
      return null;
    },
    agent_session_update_model: (args) => {
      const s = AGENT_SESSIONS.find((x) => x.id === args.sessionId);
      if (s) {
        s.model = args.model;
        if (args.providerId) { s.provider = args.providerId; s.provider_id = args.providerId; }
      }
      return null;
    },
    // live token/cost snapshot (CostSnapshot)
    agent_cost: (args) => {
      const s = AGENT_SESSIONS.find((x) => x.id === args.sessionId);
      const inTok = s ? s.tokens_in : 0;
      const outTok = s ? s.tokens_out : 0;
      return {
        input_tokens: inTok,
        output_tokens: outTok,
        total_cost_usd: s ? s.cost_usd : 0,
        max_cost_usd: AGENT_MAX_USD[args.sessionId] ?? 5.0,
      };
    },
    // system prompt
    agent_default_system_prompt: () => AGENT_DEFAULT_PROMPT,
    agent_session_get_system_prompt: (args) =>
      AGENT_PROMPT_OVERRIDES[args.sessionId] ?? AGENT_DEFAULT_PROMPT,
    agent_session_set_system_prompt: (args) => {
      AGENT_PROMPT_OVERRIDES[args.sessionId] = args.prompt ?? null;
      return null;
    },
    // caps / airgap
    agent_session_update_caps: (args) => {
      const caps = args.caps || {};
      if (caps.max_cost_usd != null) AGENT_MAX_USD[args.sessionId] = caps.max_cost_usd;
      return null;
    },
    // tool catalogue (settings modal)
    agent_tools_list: () => AGENT_TOOLS.map((t) => ({ ...t })),
    // working memory (Phase C)
    agent_memory_add: (args) => {
      const id = "mem-" + (AGENT_MEMORY.length + 1);
      AGENT_MEMORY.unshift({
        id, session_id: args.sessionId, kind: args.kind,
        content: args.content, created_at: new Date().toISOString(),
      });
      return id;
    },
    agent_memory_query: (args) =>
      AGENT_MEMORY
        .filter((m) => (args.kind ? m.kind === args.kind : true))
        .slice(0, args.limit || 50)
        .map((m) => ({ ...m })),
    // audit chain (Phase F) — empty chain, trivially intact
    agent_audit_list: () => [],
    agent_audit_verify: () => ({ ok: true, broken_seq: null }),
    // engagements (Phase F) — the seeded ad-hoc default is always present
    engagement_list: () => ENGAGEMENTS.map((e) => ({ ...e })),
    engagement_get: (args) => {
      const e = ENGAGEMENTS.find((x) => x.id === args.id) || ENGAGEMENTS[0];
      return { ...e };
    },
    engagement_create: (args) => {
      const id = "eng-mock-" + (ENGAGEMENTS.length + 1);
      ENGAGEMENTS.unshift({
        id,
        name: args.name,
        auth_doc_hash: "mock-hash-" + id,
        auth_doc_text: args.authDocText || "",
        airgap: false,
        created_at: new Date().toISOString(),
        confirmed_at: new Date().toISOString(),
        reconfirmed_at: null,
      });
      return id;
    },
    engagement_set_airgap: (args) => {
      const e = ENGAGEMENTS.find((x) => x.id === args.id);
      if (e) e.airgap = !!args.on;
      return null;
    },
    agent_session_set_engagement: (args) => {
      const s = AGENT_SESSIONS.find((x) => x.id === args.sessionId);
      if (s) s.engagement_id = args.engagementId || "ad-hoc";
      return null;
    },
    // preference memory (Feature 3) — scope is "user" or an engagement id
    preferences_get: (args) => PREFERENCES[args.scope] ?? null,
    preferences_set: (args) => {
      const text = (args.content || "").trim();
      if (text.length === 0) delete PREFERENCES[args.scope];
      else PREFERENCES[args.scope] = args.content;
      return null;
    },
    agent_send_turn: (args) => { driveChannel(args.onEvent); return null; },
    // mcp approval host
    mcp_list_pending: () => [],
    mcp_resolve_approval: () => null,
    // gateway panel / misc
    mcp_gateway_status: () => ({ running: false, url: null, port: null }),
    status: () => ({ running: false, listen: null }),
    // views that mount eagerly expect arrays / scalars
    site_map: () => [
      { scheme: "https", host: "app.example.com", port: 443, path: "/", methods: ["GET"], status_codes: [200], last_seen: agoIso(1), count: 14 },
      { scheme: "https", host: "app.example.com", port: 443, path: "/login", methods: ["GET", "POST"], status_codes: [200, 302], last_seen: agoIso(4), count: 9 },
      { scheme: "https", host: "app.example.com", port: 443, path: "/api/products", methods: ["GET"], status_codes: [200, 500], last_seen: agoIso(2), count: 31 },
      { scheme: "https", host: "api.example.com", port: 443, path: "/login", methods: ["POST"], status_codes: [200], last_seen: agoIso(15), count: 6 },
    ],
    list_history: () => [],
    history_count: () => 0,
    interceptor_status: () => false,
    intercept_ws_status: () => false,
    scope_get: () => [],
    decoder_list_ops: () => [],
    repeater_list: () => [],
    proxy_rules_list: () => [],
    interceptor_rules_get: () => [],
    // scanner findings (Issues tab)
    findings_list: (args) => {
      const min = args.minSeverity ? SEV_RANK[args.minSeverity] : null;
      const host = (args.hostContains || "").toLowerCase();
      return FINDINGS
        .filter((f) => (min == null ? true : SEV_RANK[f.severity] >= min))
        .filter((f) => (host ? f.host.toLowerCase().includes(host) : true))
        .filter((f) => (args.status ? f.status === args.status : true))
        .slice(0, args.limit || 1000)
        .map(findingSummary);
    },
    findings_get: (args) => FINDINGS.find((f) => f.id === args.id) ?? null,
    findings_set_status: (args) => {
      const f = FINDINGS.find((x) => x.id === args.id);
      if (f) f.status = args.status;
      return !!f;
    },
    scanner_list_checks: () => CHECKS,
    scanner_active_scan: () => ({ jobs: 2, findingIds: ["f-0001", "f-0002"] }),
    scanner_passive_enable: (args) => {
      passiveEnabled = !!args.enabled;
      return passiveEnabled;
    },
    // crawler + content discovery (Crawl tab)
    crawler_start: (args) => {
      const seeds = Array.isArray(args.seeds) ? args.seeds : [];
      const maxDepth = args.maxDepth ?? 3;
      const nodes = CRAWL_NODES.filter((n) => n.depth <= maxDepth);
      lastCrawl = {
        crawlId: "crawl-mock-" + Date.now().toString(36),
        requestsSent: Math.max(nodes.length, seeds.length),
        pagesSeen: nodes.filter((n) => n.method === "GET").length,
        nodesFound: nodes.length,
        state: "done",
        nodes,
      };
      return lastCrawl;
    },
    crawler_status: () =>
      lastCrawl
        ? {
            crawlId: lastCrawl.crawlId,
            mode: "crawl",
            status: lastCrawl.state,
            requestsSent: lastCrawl.requestsSent,
            pagesSeen: lastCrawl.pagesSeen,
            nodes: lastCrawl.nodes,
          }
        : null,
    discovery_run: () => DISCOVERY_HITS,
    // collaborator / OAST (Collaborator tab)
    collaborator_status: () => ({
      mode: collabState.mode,
      health: collabState.health,
      healthReason: collabState.healthReason,
      payloadsIssued,
      interactionsSeen,
    }),
    collaborator_generate: () => {
      payloadsIssued += 1;
      const cid = "cid" + (++payloadSeq).toString().padStart(4, "0");
      const host = cid + ".oast.example.net";
      return {
        cid,
        host,
        httpUrl: "https://" + host + "/",
        smtpAddr: cid + "@" + host,
      };
    },
    collaborator_poll: () => {
      if (collabPolled) return [];
      collabPolled = true;
      return PENDING_INTERACTIONS;
    },
    collaborator_configure: (args) => {
      const mode = args.mode || "local";
      collabState = {
        mode,
        health: mode === "local" ? "local" : "ok",
        healthReason: null,
      };
      return collabState;
    },
    // organizer (Organizer tab)
    organizer_list: () =>
      [...ORGANIZER].sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
    organizer_add: (args) => {
      const id = "org-" + (++organizerSeq);
      ORGANIZER.push({
        id,
        createdAt: new Date().toISOString(),
        kind: args.kind,
        refId: args.refId,
        title: args.title,
        note: args.note ?? null,
        label: args.label ?? null,
        status: "todo",
      });
      return { id };
    },
    organizer_set_status: (args) => {
      const it = ORGANIZER.find((i) => i.id === args.id);
      if (it) it.status = args.status;
      return !!it;
    },
    organizer_remove: (args) => {
      const before = ORGANIZER.length;
      ORGANIZER = ORGANIZER.filter((i) => i.id !== args.id);
      return ORGANIZER.length < before;
    },
    // target analyzer (Site Map "Analyze target")
    target_analyze: (args) => targetReport(args.host),
    // PoC generators (CSRF / Clickbandit)
    csrf_generate: (args) => csrfPoc(args),
    clickbandit_generate: (args) => clickbanditPoc(args),
    // plugin host (Extensions tab)
    plugins_list: () => PLUGINS.map((p) => ({ ...p })),
    plugins_load: (args) => {
      const id = "local.plugin-" + (++pluginSeq);
      PLUGINS.push({
        id,
        name: "Loaded plugin " + pluginSeq,
        version: "0.1.0",
        tier: "tier_a",
        state: "loaded",
        capabilities: ["register_tools", "observe"],
        tools: ["sample.hello"],
      });
      void args; // path echoed by the real backend; ignored here
      return { id };
    },
    plugins_unload: (args) => {
      const before = PLUGINS.length;
      PLUGINS = PLUGINS.filter((p) => p.id !== args.id);
      return PLUGINS.length < before;
    },
    // sessions / macros / cookie jar (Sessions tab)
    macros_list: () => MACROS.map((m) => ({ ...m })),
    session_rules_list: () => SESSION_RULES.map((r) => ({ ...r, tools: [...r.tools] })),
    session_rules_set: (args) => {
      if (args.id) {
        const r = SESSION_RULES.find((x) => x.id === args.id);
        if (r) {
          r.name = args.name;
          r.enabled = !!args.enabled;
          r.hostSuffix = args.hostSuffix ?? null;
          r.pathPrefix = args.pathPrefix ?? null;
          r.tools = Array.isArray(args.tools) ? args.tools : [];
          r.macroId = args.macroId ?? null;
        }
        return { id: args.id };
      }
      const id = "rule-" + (++sessionRuleSeq);
      SESSION_RULES.push({
        id,
        name: args.name,
        enabled: !!args.enabled,
        hostSuffix: args.hostSuffix ?? null,
        pathPrefix: args.pathPrefix ?? null,
        tools: Array.isArray(args.tools) ? args.tools : [],
        macroId: args.macroId ?? null,
      });
      COOKIE_JARS[id] = [];
      return { id };
    },
    cookie_jar_get: (args) => (COOKIE_JARS[args.ruleId] || []).map((c) => ({ ...c })),
    // rate limits + circuit breaker (Settings → Rate limits)
    ratelimit_get: () => ({
      defaultRatePerSec: RATELIMIT.defaultRatePerSec,
      defaultConcurrency: RATELIMIT.defaultConcurrency,
      hosts: RATELIMIT.hosts.map((h) => ({ ...h })),
    }),
    ratelimit_set: (args) => {
      if (args.host == null) {
        if (args.ratePerSec !== undefined) RATELIMIT.defaultRatePerSec = args.ratePerSec;
        if (args.concurrency !== undefined) RATELIMIT.defaultConcurrency = args.concurrency;
        return true;
      }
      let h = RATELIMIT.hosts.find((x) => x.host === args.host);
      if (!h) {
        h = {
          host: args.host,
          ratePerSec: RATELIMIT.defaultRatePerSec,
          concurrency: RATELIMIT.defaultConcurrency,
          breakerState: "closed",
        };
        RATELIMIT.hosts.push(h);
      }
      if (args.ratePerSec !== undefined) h.ratePerSec = args.ratePerSec;
      if (args.concurrency !== undefined) h.concurrency = args.concurrency;
      return true;
    },
    // workspace export / import (Settings → Workspace)
    // Returns a realistic manifest. Export reflects the caller's label /
    // audit / passphrase choices; manifest/import peek at a fixed sample
    // bundle (encrypted when the path hints at it) so the UI flow renders.
    workspace_export: (args) => ({
      formatVersion: 1,
      artemisVersion: "0.1.0",
      schemaVersion: 13,
      createdUnix: Math.floor(Date.now() / 1000),
      label: args.label || "untitled engagement",
      encrypted: !!(args.passphrase && String(args.passphrase).length > 0),
      includedAudit: !!args.includeAudit,
      dbBytes: 2_113_536,
      blobCount: 40,
      blobBytes: 7_864_320,
    }),
    workspace_manifest: (args) => {
      const encrypted = /enc|secret|crypt/i.test(args.bundlePath || "");
      return {
        formatVersion: 1,
        artemisVersion: "0.1.0",
        schemaVersion: 13,
        createdUnix: Math.floor(Date.now() / 1000) - 3 * 86_400,
        label: "acme-corp Q3 engagement",
        encrypted,
        includedAudit: true,
        dbBytes: 2_113_536,
        blobCount: 40,
        blobBytes: 7_864_320,
      };
    },
    workspace_import: (args) => {
      const encrypted = /enc|secret|crypt/i.test(args.bundlePath || "");
      if (encrypted && !(args.passphrase && String(args.passphrase).length > 0)) {
        throw new Error("passphrase required: bundle is encrypted");
      }
      return {
        formatVersion: 1,
        artemisVersion: "0.1.0",
        schemaVersion: 13,
        createdUnix: Math.floor(Date.now() / 1000) - 3 * 86_400,
        label: "acme-corp Q3 engagement",
        encrypted,
        includedAudit: true,
        dbBytes: 2_113_536,
        blobCount: 40,
        blobBytes: 7_864_320,
      };
    },
    // scheduler (Scheduler tab)
    schedules_list: () => SCHEDULES.map((s) => ({ ...s })),
    scanner_schedule: (args) => {
      const id = "sch-" + (++scheduleSeq);
      SCHEDULES.push({
        id,
        name: args.name,
        enabled: true,
        cron: args.cron,
        kind: args.kind,
        target: args.target,
        nextRun: new Date(Date.now() + 3_600_000).toISOString(),
        lastRun: null,
      });
      return { id };
    },
    schedule_set_enabled: (args) => {
      const s = SCHEDULES.find((x) => x.id === args.id);
      if (s) {
        s.enabled = !!args.enabled;
        s.nextRun = s.enabled ? new Date(Date.now() + 3_600_000).toISOString() : null;
      }
      return !!s;
    },
    schedule_delete: (args) => {
      const before = SCHEDULES.length;
      SCHEDULES = SCHEDULES.filter((s) => s.id !== args.id);
      return SCHEDULES.length < before;
    },
    // event plugin
    "plugin:event|listen": (args) => {
      const id = args.handler; // already a callback id from transformCallback
      (listeners[args.event] ||= []).push(id);
      return id;
    },
    "plugin:event|unlisten": () => null,
  };

  // The event plugin keeps its own internals object (used by _unlisten).
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener(event, eventId) {
      const arr = listeners[event];
      if (arr) listeners[event] = arr.filter((x) => x !== eventId);
    },
  };

  window.__TAURI_INTERNALS__ = {
    transformCallback(cb /*, once */) {
      const id = nextId++;
      callbacks[id] = cb;
      return id;
    },
    // Newer @tauri-apps/api calls this directly from _unlisten.
    unregisterListener(event, eventId) {
      const arr = listeners[event];
      if (arr) listeners[event] = arr.filter((x) => x !== eventId);
    },
    // Channel cleanup calls this to drop its callback.
    unregisterCallback(id) {
      delete callbacks[id];
    },
    async invoke(cmd, args /*, options */) {
      const h = INVOKE[cmd];
      if (h) return h(args || {});
      // Unknown command: default to an empty array (most unhandled calls
      // in this app are list fetches). Object-returning commands are
      // handled explicitly above.
      return [];
    },
  };
})();
