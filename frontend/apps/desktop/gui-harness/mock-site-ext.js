// Site-screenshot mock EXTENSION. Injected AFTER mock-tauri.js. It wraps the
// base `window.__TAURI_INTERNALS__.invoke` so that a set of commands return
// richer *fixture data* that drives each tab into the exact state the website
// screenshots need. Everything here is a data double only — no UI is faked;
// the real React components render it. Commands not handled here fall through
// to the base mock unchanged.
(() => {
  const base = window.__TAURI_INTERNALS__;
  if (!base || typeof base.invoke !== "function") return;
  const orig = base.invoke.bind(base);

  const agoIso = (mins) => new Date(Date.now() - mins * 60_000).toISOString();
  const b64 = (s) => btoa(unescape(encodeURIComponent(s)));

  // ---- Proxy history (test-target-style fixture) --------------------------
  const ROWS = [
    row("018f7e0c0012", 0.4, "GET", "/search?q=laptop", 500, 612, 384, 61),
    row("018f7e0c0011", 1.1, "GET", "/api/user/profile", 401, 540, 173, 22),
    row("018f7e0c0010", 1.6, "GET", "/assets/app.4f1c.js", 200, 448, 284_114, 9),
    row("018f7e0c000f", 2.2, "GET", "/api/orders", 403, 585, 221, 18),
    row("018f7e0c000e", 2.9, "POST", "/api/cart", 201, 734, 196, 44),
    row("018f7e0c000d", 3.7, "GET", "/api/products?category=books", 200, 561, 4_820, 33),
    row("018f7e0c000c", 4.5, "GET", "/api/products?id=2", 200, 548, 1_312, 29),
    row("018f7e0c000b", 5.2, "GET", "/api/products?id=1", 200, 548, 1_287, 27),
    row("018f7e0c000a", 6.0, "GET", "/dashboard", 200, 602, 18_442, 51),
    row("018f7e0c0009", 7.4, "POST", "/login", 302, 712, 142, 73),
    row("018f7e0c0008", 8.1, "GET", "/login", 200, 489, 9_204, 24),
    row("018f7e0c0007", 9.0, "GET", "/", 200, 452, 14_006, 31),
  ];
  function row(id, agoMin, method, path, status, reqSize, respSize, latency) {
    return {
      id,
      ts: agoIso(agoMin),
      method,
      scheme: "https",
      host: "app.example.com",
      port: 443,
      path,
      status_code: status,
      request_size: reqSize,
      response_size: respSize,
      latency_ms: latency,
      tool_source: "proxy",
      protocol: "http/1.1",
      ws_frame_count: 0,
    };
  }

  // Canned request/response bytes for the rows the screenshots inspect.
  const BODIES = {
    "018f7e0c000b": {
      request:
        "GET /api/products?id=1 HTTP/1.1\r\n" +
        "Host: app.example.com\r\n" +
        "Accept: application/json\r\n" +
        "Cookie: session=s%3Aabc123def456\r\n" +
        "User-Agent: Mozilla/5.0 (Artemis proxy)\r\n\r\n",
      response:
        "HTTP/1.1 200 OK\r\n" +
        "Content-Type: application/json\r\n" +
        "Cache-Control: no-store\r\n" +
        "X-Request-Id: 7f3a9c21\r\n\r\n" +
        JSON.stringify(
          {
            id: 1,
            name: "Aluminum Water Bottle",
            price: 18.99,
            currency: "USD",
            category: "accessories",
            inStock: true,
            tags: ["eco", "bestseller"],
          },
          null,
          2,
        ),
    },
  };
  function bodiesFor(id) {
    if (BODIES[id]) {
      const b = BODIES[id];
      return {
        request: b.request,
        response: b.response,
        request_size: b.request.length,
        response_size: b.response.length,
        request_truncated: false,
        response_truncated: false,
      };
    }
    const r = ROWS.find((x) => x.id === id);
    const method = r ? r.method : "GET";
    const path = r ? r.path : "/";
    const status = r ? r.status_code : 200;
    const req =
      `${method} ${path} HTTP/1.1\r\n` +
      "Host: app.example.com\r\n" +
      "Accept: */*\r\n\r\n";
    const resp =
      `HTTP/1.1 ${status} ${statusText(status)}\r\n` +
      "Content-Type: text/html; charset=utf-8\r\n\r\n" +
      `<!doctype html><title>${status}</title>`;
    return {
      request: req,
      response: resp,
      request_size: req.length,
      response_size: resp.length,
      request_truncated: false,
      response_truncated: false,
    };
  }
  function statusText(s) {
    return (
      {
        200: "OK",
        201: "Created",
        302: "Found",
        401: "Unauthorized",
        403: "Forbidden",
        500: "Internal Server Error",
      }[s] || "OK"
    );
  }

  // ---- Repeater -----------------------------------------------------------
  const REPEATER = {
    id: "rep-1",
    label: "POST /api/users",
    scheme: "https",
    host: "app.example.com",
    port: 443,
    raw:
      "POST /api/users HTTP/1.1\r\n" +
      "Host: app.example.com\r\n" +
      "Content-Type: application/json\r\n" +
      "Authorization: Bearer eyJhbGciOiJIUzI1Ni9...\r\n" +
      "Content-Length: 71\r\n\r\n" +
      '{"email":"pentester@example.com","name":"QA Bot","role":"admin"}',
  };
  const REPEATER_RESPONSE =
    "HTTP/1.1 201 Created\r\n" +
    "Content-Type: application/json\r\n" +
    "Location: /api/users/1042\r\n" +
    "X-Request-Id: 3b7f20ac\r\n\r\n" +
    JSON.stringify(
      {
        id: 1042,
        email: "pentester@example.com",
        name: "QA Bot",
        role: "admin",
        created_at: new Date().toISOString(),
      },
      null,
      2,
    );

  // ---- Intruder -----------------------------------------------------------
  const INTRUDER_COLUMNS = ["csrf_token"];
  function intruderRows() {
    // A numeric payload sweep (user ids), sorted by status ascending so the
    // grid reads as "sorted by status". One grep-extract column (csrf_token).
    const rows = [];
    let seq = 1;
    const add = (status, payload, len, lat, token) => {
      rows.push({
        seq: seq++,
        payload_preview: payload,
        status,
        response_length: len,
        latency_ms: lat,
        error: null,
        grep_matched: token != null,
        extracted: [token],
      });
    };
    // 200s (valid users -> token extracted)
    add(200, "1001", 1442, 31, "a1b2c3d4e5");
    add(200, "1002", 1455, 29, "f6a7b8c9d0");
    add(200, "1003", 1448, 33, "1122334455");
    add(200, "1007", 1460, 28, "aa99bb88cc");
    add(200, "1012", 1439, 35, "0f1e2d3c4b");
    // 302 redirects
    add(302, "1020", 142, 19, null);
    add(302, "1021", 142, 21, null);
    // 403 forbidden
    add(403, "1050", 233, 17, null);
    add(403, "1051", 233, 18, null);
    add(403, "1052", 233, 16, null);
    // 404 not found
    add(404, "1900", 198, 14, null);
    add(404, "1901", 198, 15, null);
    // 500 server error (interesting)
    add(500, "1337", 612, 58, null);
    return rows;
  }
  const INTRUDER_RESULTS = intruderRows();
  function intruderDetail(seq) {
    const r = INTRUDER_RESULTS.find((x) => x.seq === seq) || INTRUDER_RESULTS[0];
    const req =
      `GET /api/user/${r.payload_preview} HTTP/1.1\r\n` +
      "Host: app.example.com\r\n" +
      "Accept: application/json\r\n\r\n";
    const resp =
      `HTTP/1.1 ${r.status} ${statusText(r.status)}\r\n` +
      "Content-Type: application/json\r\n" +
      (r.extracted[0] ? `Set-Cookie: csrf=${r.extracted[0]}; Path=/\r\n` : "") +
      "\r\n" +
      (r.status === 200
        ? JSON.stringify({ id: Number(r.payload_preview), active: true }, null, 2)
        : `{"error":"${statusText(r.status)}"}`);
    return {
      seq,
      request: req,
      response: resp,
      request_size: req.length,
      response_size: resp.length,
    };
  }

  // ---- Sequencer (weak / sequential sample -> FAIL) -----------------------
  function sequencerSession(args) {
    const tokens = (args && args.tokens) || [];
    const n = tokens.length || 20;
    // A per-position entropy profile that reads as "mostly dead, a little
    // movement in the low nibble" — the signature of a sequential counter.
    const per = [];
    const width = 32;
    for (let i = 0; i < width; i++) {
      // last few positions carry most of the (small) entropy
      const base = i >= width - 6 ? 0.18 + (i - (width - 6)) * 0.12 : 0.03;
      per.push(Math.min(0.95, base + (i % 3) * 0.01));
    }
    return {
      n_tokens: n,
      total_bits: n * 32,
      bit_entropy: 0.213,
      char_entropy: 1.842,
      per_position_entropy: per,
      fips_tests: [
        { name: "Monobit", statistic: 8421.0, p_value: 0.0000, passed: false, note: "bit balance far from 0.5 — counter high bits are constant" },
        { name: "Poker", statistic: 9123.4, p_value: 0.0000, passed: false, note: "4-bit groups are not uniform" },
        { name: "Runs", statistic: 512.7, p_value: 0.0001, passed: false, note: "run lengths inconsistent with randomness" },
        { name: "Long Run", statistic: 41.0, p_value: null, passed: false, note: "a run of ≥26 identical bits was observed" },
        { name: "Serial correlation", statistic: 0.981, p_value: 0.0000, passed: false, note: "adjacent tokens are near-perfectly correlated" },
      ],
      overall: "fail",
    };
  }

  // ---- Decoder ------------------------------------------------------------
  const DECODER_OPS = [
    { id: "url", name: "URL", group: "web", directions: "both", args: [] },
    { id: "html", name: "HTML entities", group: "web", directions: "both", args: [] },
    { id: "base64", name: "Base64", group: "encoding", directions: "both", args: [] },
    { id: "hex", name: "Hex", group: "encoding", directions: "both", args: [] },
    { id: "gzip", name: "Gzip", group: "compression", directions: "decode_only", args: [] },
  ];
  const te = new TextEncoder();
  const td = new TextDecoder("utf-8", { fatal: false });
  const toBytes = (s) => Array.from(te.encode(s));
  const toStr = (bs) => td.decode(new Uint8Array(bs));
  function runStep(bytes, opId, dir) {
    const s = toStr(bytes);
    try {
      if (opId === "url") {
        return toBytes(dir === "encode" ? encodeURIComponent(s) : decodeURIComponent(s));
      }
      if (opId === "base64") {
        if (dir === "encode") return toBytes(btoa(String.fromCharCode(...bytes)));
        const dec = atob(s);
        return Array.from(dec, (c) => c.charCodeAt(0));
      }
      if (opId === "hex") {
        if (dir === "encode")
          return toBytes(bytes.map((b) => b.toString(16).padStart(2, "0")).join(""));
        const out = [];
        for (let i = 0; i + 1 < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16));
        return out;
      }
      if (opId === "html") {
        if (dir === "encode")
          return toBytes(s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])));
        return toBytes(s.replace(/&(amp|lt|gt|quot|#39);/g, (m) => ({ "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'" }[m])));
      }
    } catch (e) {
      return { error: String(e && e.message ? e.message : e) };
    }
    return bytes; // passthrough for unimplemented ops
  }
  function decoderRun(args) {
    const a = args && args.args ? args.args : args || {};
    const input = a.input || "";
    const steps = (a.pipeline && a.pipeline.steps) || [];
    let cur = toBytes(input);
    const out = [];
    for (const st of steps) {
      const res = runStep(cur, st.op_id, st.direction);
      if (res && res.error) {
        out.push({ op_id: st.op_id, direction: st.direction, bytes: [], printable_ratio: 0, error: res.error });
        continue;
      }
      cur = res;
      const printable = cur.filter((b) => b >= 32 && b < 127).length;
      out.push({
        op_id: st.op_id,
        direction: st.direction,
        bytes: cur,
        printable_ratio: cur.length ? printable / cur.length : 1,
        error: null,
      });
    }
    return { steps: out, final_bytes: cur };
  }

  // ---- Comparer (line-granular diff; status line highlighted) -------------
  function comparerDiff(args) {
    const a = args && args.args ? args.args : args || {};
    const left = a.left || "";
    const right = a.right || "";
    const granularity = a.granularity || "http_token";
    const L = splitLines(left);
    const R = splitLines(right);
    const spans = [];
    let added = 0;
    let removed = 0;
    let equalRuns = 0;
    const max = Math.max(L.length, R.length);
    for (let i = 0; i < max; i++) {
      const l = L[i];
      const r = R[i];
      if (l && r) {
        if (l.text === r.text) {
          spans.push({ tag: "equal", left: { start: l.start, end: l.end }, right: { start: r.start, end: r.end }, region_tag: null });
          equalRuns++;
        } else {
          spans.push({ tag: "replace", left: { start: l.start, end: l.end }, right: { start: r.start, end: r.end }, region_tag: null });
          added++;
          removed++;
        }
      } else if (l) {
        spans.push({ tag: "delete", left: { start: l.start, end: l.end }, right: null, region_tag: null });
        removed++;
      } else if (r) {
        spans.push({ tag: "insert", left: null, right: { start: r.start, end: r.end }, region_tag: null });
        added++;
      }
    }
    const sim = max ? equalRuns / max : 1;
    return { granularity, spans, stats: { added, removed, similarity: sim, equal_runs: equalRuns } };
  }
  function splitLines(s) {
    const out = [];
    let start = 0;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "\n") {
        out.push({ text: s.slice(start, i + 1), start, end: i + 1 });
        start = i + 1;
      }
    }
    if (start < s.length) out.push({ text: s.slice(start), start, end: s.length });
    return out;
  }

  // ---- Plugins (Extensions tab) -------------------------------------------
  const PLUGINS_SITE = [
    {
      id: "acme.graphql-scanner",
      name: "GraphQL Scanner",
      version: "1.2.0",
      tier: "tier_a",
      state: "loaded",
      description:
        "Probes **GraphQL** endpoints for common misconfigurations.\n\n" +
        "- Runs introspection and flags it when left enabled in production\n" +
        "- Detects batching / alias-based rate-limit bypass\n\n" +
        "Sandboxed in the QuickJS runtime.",
      capabilities: ["register_tools", "register_checks:active", "register_checks:passive", "add_findings", "observe"],
      tools: ["graphql.introspect", "graphql.batch_probe"],
    },
    {
      id: "corp.native-fuzzer",
      name: "Native Protocol Fuzzer",
      version: "0.4.1",
      tier: "subprocess",
      state: "loaded",
      description:
        "High-throughput native fuzzer for binary protocols. Runs as an external\n" +
        "subprocess — **not** sandboxed. Trust it as you would any binary you run\n" +
        "yourself.",
      capabilities: ["register_tools", "call_tools:repeater.send", "observe"],
      tools: ["nativefuzz.run"],
    },
  ];

  // ---- Scheduler (one past-due + one future) ------------------------------
  const SCHEDULES_SITE = [
    {
      id: "sch-1",
      name: "nightly scan — app.example.com",
      enabled: true,
      cron: "0 2 * * *",
      kind: "active_scan",
      target: "https://app.example.com",
      nextRun: agoIso(14), // past-due
      lastRun: agoIso(24 * 60 + 14),
    },
    {
      id: "sch-2",
      name: "hourly crawl — api.example.com",
      enabled: true,
      cron: "0 * * * *",
      kind: "crawl",
      target: "https://api.example.com",
      nextRun: new Date(Date.now() + 46 * 60_000).toISOString(), // future
      lastRun: agoIso(14),
    },
  ];

  // ---- Crawl (5-page fixture) + Site map ----------------------------------
  const CRAWL_NODES_SITE = [
    { url: "https://app.example.com/", method: "GET", via: "seed", params: [], depth: 0, exchangeId: "018f7e0c0007" },
    { url: "https://app.example.com/login", method: "GET", via: "link", params: [], depth: 1, exchangeId: "018f7e0c0008" },
    { url: "https://app.example.com/login", method: "POST", via: "form", params: ["username", "password", "csrf"], depth: 1, exchangeId: "018f7e0c0009" },
    { url: "https://app.example.com/dashboard", method: "GET", via: "link", params: [], depth: 1, exchangeId: "018f7e0c000a" },
    { url: "https://app.example.com/api/products", method: "GET", via: "link", params: ["id", "category"], depth: 2, exchangeId: "018f7e0c000b" },
    { url: "https://app.example.com/search", method: "GET", via: "link", params: ["q"], depth: 2, exchangeId: "018f7e0c0012" },
  ];
  const SITE_MAP_SITE = [
    { scheme: "https", host: "app.example.com", port: 443, path: "/", methods: ["GET"], status_codes: [200], last_seen: agoIso(9), count: 14 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/login", methods: ["GET", "POST"], status_codes: [200, 302], last_seen: agoIso(7), count: 11 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/dashboard", methods: ["GET"], status_codes: [200], last_seen: agoIso(6), count: 6 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/search", methods: ["GET"], status_codes: [200, 500], last_seen: agoIso(0.4), count: 8 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/api/products", methods: ["GET"], status_codes: [200], last_seen: agoIso(5), count: 31 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/api/cart", methods: ["POST"], status_codes: [201], last_seen: agoIso(3), count: 4 },
    { scheme: "https", host: "app.example.com", port: 443, path: "/api/orders", methods: ["GET"], status_codes: [403], last_seen: agoIso(2), count: 3 },
    { scheme: "https", host: "api.example.com", port: 443, path: "/v1/token", methods: ["POST"], status_codes: [200], last_seen: agoIso(15), count: 6 },
    { scheme: "https", host: "api.example.com", port: 443, path: "/v1/users", methods: ["GET", "POST"], status_codes: [200, 201, 401], last_seen: agoIso(12), count: 9 },
  ];

  // ---- Audit chain (copilot settings) -------------------------------------
  const AUDIT_ROWS = [
    { seq: 1, tool: "proxy.list_requests", args_digest: "d1", outcome: "ok", prev_hash: "genesis", this_hash: "9f2a71c08b3e4d5a6c7b", created_at: agoIso(22) },
    { seq: 2, tool: "proxy.get_exchange", args_digest: "d2", outcome: "ok", prev_hash: "9f2a71c0", this_hash: "11c4e9a0f72b3d8e5a61", created_at: agoIso(20) },
    { seq: 3, tool: "findings.get", args_digest: "d3", outcome: "ok", prev_hash: "11c4e9a0", this_hash: "a830bf41d26c9e0718f4", created_at: agoIso(17) },
    { seq: 4, tool: "repeater.send", args_digest: "d4", outcome: "ok", prev_hash: "a830bf41", this_hash: "55e1c7920ab4836df0a2", created_at: agoIso(12) },
    { seq: 5, tool: "intruder.launch", args_digest: "d5", outcome: "ok", prev_hash: "55e1c792", this_hash: "c93f04ae71d582b6e4c0", created_at: agoIso(6) },
  ];

  // ---- Engagements / projects (copilot) -----------------------------------
  const ENGAGEMENTS_SITE = [
    {
      id: "ad-hoc",
      name: "Ad-hoc (no authorization document)",
      auth_doc_hash: null,
      auth_doc_text: null,
      airgap: false,
      created_at: "0",
      confirmed_at: "0",
      reconfirmed_at: null,
    },
    {
      id: "eng-acme",
      name: "Acme Q4 external pentest",
      auth_doc_hash: "9c17ab20e4f3d8b1aa5e6f7c8d9e0a1b",
      auth_doc_text: "Authorized scope: *.acme.test",
      airgap: true,
      created_at: agoIso(60),
      confirmed_at: agoIso(60),
      reconfirmed_at: null,
    },
  ];

  // ---- The override map ---------------------------------------------------
  const H = {
    list_history: () => ROWS.map((r) => ({ ...r })),
    get_exchange: (a) => bodiesFor(a && a.id),
    history_count: () => ROWS.length,

    // repeater
    repeater_list: () => [
      { id: REPEATER.id, label: REPEATER.label, scheme: REPEATER.scheme, host: REPEATER.host, port: REPEATER.port, history_len: 1 },
    ],
    repeater_get: () => ({ ...REPEATER }),
    repeater_update_target: () => null,
    repeater_rename: () => null,
    repeater_close: () => true,
    repeater_send: () => ({
      exchange_id: "018f7e0c9001",
      status: 201,
      latency_ms: 48,
      response_size: REPEATER_RESPONSE.length,
      response: REPEATER_RESPONSE,
      response_truncated: false,
    }),

    // intruder
    intruder_launch: () => ({ attack_id: "atk-9f2c71a0", estimate: INTRUDER_RESULTS.length }),
    intruder_status: () => ({
      attack_id: "atk-9f2c71a0",
      state: "done",
      sent: INTRUDER_RESULTS.length,
      total: INTRUDER_RESULTS.length,
      elapsed_ms: 2140,
      error: null,
      attack_type: "sniper",
      extracted_columns: INTRUDER_COLUMNS.slice(),
    }),
    intruder_results: () => ({ items: INTRUDER_RESULTS.map((r) => ({ ...r, extracted: r.extracted.slice() })), total: INTRUDER_RESULTS.length, done: true }),
    intruder_get: (a) => {
      const seq = a && a.args ? a.args.seq : a && a.seq;
      return intruderDetail(seq ?? 1);
    },
    intruder_cancel: () => true,

    // sequencer
    sequencer_analyze: (a) => sequencerSession(a && a.args ? a.args : a),

    // decoder
    decoder_list_ops: () => DECODER_OPS.map((o) => ({ ...o, args: [] })),
    decoder_run: (a) => decoderRun(a),

    // comparer
    comparer_diff: (a) => comparerDiff(a),

    // gateway
    mcp_gateway_start: () => ({
      running: true,
      url: "http://127.0.0.1:7850/mcp",
      port: 7850,
      token: "demo-token-REDACTED",
    }),

    // plugins / extensions
    plugins_list: () => PLUGINS_SITE.map((p) => ({ ...p })),
    plugins_subprocess_allowed: () => true,
    plugins_subprocess_ack: () => "I understand subprocess plugins run unsandboxed",
    plugins_set_subprocess_allowed: () => null,

    // scheduler
    schedules_list: () => SCHEDULES_SITE.map((s) => ({ ...s })),

    // crawl + site map
    crawler_start: () => ({
      crawlId: "crawl-9f2c71a0",
      requestsSent: 9,
      pagesSeen: 5,
      nodesFound: CRAWL_NODES_SITE.length,
      state: "done",
      nodes: CRAWL_NODES_SITE.map((n) => ({ ...n })),
    }),
    crawler_status: () => ({
      crawlId: "crawl-9f2c71a0",
      mode: "crawl",
      status: "done",
      requestsSent: 9,
      pagesSeen: 5,
      nodes: CRAWL_NODES_SITE.map((n) => ({ ...n })),
    }),
    site_map: () => SITE_MAP_SITE.map((n) => ({ ...n })),

    // copilot audit chain (intact)
    agent_audit_list: () => AUDIT_ROWS.map((r) => ({ ...r })),
    agent_audit_verify: () => ({ ok: true, broken_seq: null }),

    // copilot projects (engagements) — Acme has airgap ON
    engagement_list: () => ENGAGEMENTS_SITE.map((e) => ({ ...e })),
    engagement_get: (a) => {
      const e = ENGAGEMENTS_SITE.find((x) => x.id === (a && a.id)) || ENGAGEMENTS_SITE[0];
      return { ...e };
    },
  };

  base.invoke = async (cmd, args, options) => {
    if (Object.prototype.hasOwnProperty.call(H, cmd)) {
      return H[cmd](args || {});
    }
    return orig(cmd, args, options);
  };
})();
