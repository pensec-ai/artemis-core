// Artemis test target.
//
// Run with:           pnpm install && pnpm start
// Default URL:        http://127.0.0.1:4000
// HTTPS (h1+h2):      https://127.0.0.1:4443     (self-signed; trust on first use)
// WebSocket echo:     ws://127.0.0.1:4000/ws-echo
//                     wss://127.0.0.1:4443/ws-echo
// Override port:      PORT=4321 pnpm start
//                     HTTPS_PORT=5443 pnpm start
//
// The whole point of this server is to be the "real backend" Artemis is
// poking at while you exercise every tab. Endpoints below are the v1
// surface; Part 1 (h2, WebSocket, response intercept, match-and-replace,
// decoder, comparer) added a parallel TLS listener (with HTTP/2 ALPN) and
// a /ws-echo endpoint for the WebSocket tests.
//
// What you can hit:
//
//   GET    /                       — the test web page (auto-fires + manual buttons)
//   GET    /api/items              — list every row in the items table
//   POST   /api/items              — create one (body: {name, value})
//   GET    /api/items/:id          — fetch one
//   PUT    /api/items/:id          — replace one (body: {name, value})
//   PATCH  /api/items/:id          — partial update
//   DELETE /api/items/:id          — delete one
//
//   GET    /api/echo               — echoes method, query, headers, ip
//   POST   /api/echo               — echoes the above + the request body
//
//   GET    /api/status/:code       — replies with the given HTTP status
//   GET    /api/delay/:ms          — sleeps N ms, then 200 OK
//   GET    /api/large/:kb          — returns N KB of text (tests gzip decode)
//
//   POST   /api/login              — body: {username}; sets a `sid` cookie
//   GET    /api/me                 — requires the cookie; returns who you are
//   POST   /api/logout             — clears the cookie
//
//   POST   /api/auth               — body: {authorization: N}. Accepts iff
//                                    N === 85 (returns a flag); else 403.
//
//   GET    /redirect               — 302 to /api/items
//   GET    /set-cookie             — sets a "tracker" cookie + 200
//
//   GET    /api/secret             — returns {"token":"hunter2","ok":true} —
//                                    target for response-side match-and-replace.
//   GET    /api/jwt                — returns a known JWT in JSON for the
//                                    Decoder smart-decode test.
//   GET    /api/htmlentities       — returns a body with HTML entities.
//   GET    /api/altsvc             — sends `Alt-Svc: h3=":443"` (proxy strips it).
//
//   WS     /ws-echo                — every text/binary frame is echoed back.
//                                    Sends a `hello/0` text frame on connect.
//
//   Scanner / crawler ground-truth fixtures (planted vulns — see the
//   "Scanner / crawler ground-truth fixtures" section for the rule_id each
//   one trips):
//   GET    /api/reflect?q=         — reflected XSS (rule xss.reflected)
//   GET    /api/user?id=           — error-based SQLi on a quote (sqli.error_based)
//   GET    /api/no-sec-headers     — HTML missing CSP/X-Frame-Options (header.missing_*)
//   GET    /api/boom               — stack trace + Server version banner
//                                    (info.stack_trace, info.server_version)
//   GET    /api/goto?url=          — user-controlled open redirect (redirect.open)
//   GET    /site/                  — crawler fixture: 4 interlinked HTML pages
//   GET    /site/<unknown>         — soft-404 (HTTP 200 with a "not found" body)

import express from "express";
import cookieParser from "cookie-parser";
import zlib from "node:zlib";
import crypto from "node:crypto";
import path from "node:path";
import http from "node:http";
import https from "node:https";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";
import { generateSelfSigned } from "./certs.js";
import { createSecureContext } from "node:tls";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 4000);
const HTTPS_PORT = Number(process.env.HTTPS_PORT ?? 4443);
const TLS_HOST = process.env.TLS_HOST ?? "127.0.0.1";

// ---------------------------------------------------------------------------
// In-memory "database".
// ---------------------------------------------------------------------------
const items = new Map();
let nextItemId = 1;

function insertItem(name, value) {
  const id = nextItemId++;
  const row = { id, name, value: String(value), createdAt: new Date().toISOString() };
  items.set(id, row);
  return row;
}
function listItems() {
  return [...items.values()].sort((a, b) => a.id - b.id);
}

insertItem("alpha", "first item");
insertItem("beta", "second item");

// ---------------------------------------------------------------------------
// App + middleware.
// ---------------------------------------------------------------------------
const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.text({ type: "text/*", limit: "1mb" }));
app.use(cookieParser());

// Tiny gzip middleware.
app.use((req, res, next) => {
  const accepts = (req.headers["accept-encoding"] ?? "").includes("gzip");
  if (!accepts) return next();
  const origSend = res.send.bind(res);
  res.send = (body) => {
    if (body == null) return origSend(body);
    const buf = Buffer.isBuffer(body)
      ? body
      : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
    if (buf.length < 64) return origSend(buf);
    const gz = zlib.gzipSync(buf);
    res.setHeader("Content-Encoding", "gzip");
    res.setHeader("Content-Length", gz.length);
    res.removeHeader("Transfer-Encoding");
    return res.end(gz);
  };
  next();
});

app.use((req, _res, next) => {
  const ts = new Date().toISOString();
  console.log(`${ts}  ${req.method.padEnd(6)} ${req.originalUrl}`);
  next();
});

// Permissive CORS for the walkthrough's cross-origin fetches. The page
// loads over http://127.0.0.1:3000 (or :4443) and the "h2 GET" buttons
// fetch from https://127.0.0.1:4444 — different port = different origin,
// and the walkthrough uses `credentials: "include"`, so we have to echo
// the request's Origin (a literal `*` is not allowed with credentials)
// and set Allow-Credentials. Preflights short-circuit with 204.
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader(
      "Access-Control-Allow-Methods",
      "GET, POST, PUT, DELETE, PATCH, OPTIONS",
    );
    res.setHeader(
      "Access-Control-Allow-Headers",
      req.headers["access-control-request-headers"] ?? "content-type",
    );
  }
  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }
  next();
});

// ---------------------------------------------------------------------------
// Items CRUD.
// ---------------------------------------------------------------------------
app.get("/api/items", (_req, res) => {
  const rows = listItems();
  res.json({ items: rows, count: rows.length });
});

app.post("/api/items", (req, res) => {
  const { name, value = "" } = req.body ?? {};
  if (typeof name !== "string" || name.length === 0) {
    return res.status(400).json({ error: "name is required" });
  }
  const row = insertItem(name, value);
  res.status(201).json(row);
});

app.get("/api/items/:id", (req, res) => {
  const row = items.get(Number(req.params.id));
  if (!row) return res.status(404).json({ error: "not found" });
  res.json(row);
});

app.put("/api/items/:id", (req, res) => {
  const { name, value = "" } = req.body ?? {};
  if (typeof name !== "string" || name.length === 0) {
    return res.status(400).json({ error: "name is required" });
  }
  const id = Number(req.params.id);
  const current = items.get(id);
  if (!current) return res.status(404).json({ error: "not found" });
  current.name = name;
  current.value = String(value);
  res.json(current);
});

app.patch("/api/items/:id", (req, res) => {
  const { name, value } = req.body ?? {};
  const id = Number(req.params.id);
  const current = items.get(id);
  if (!current) return res.status(404).json({ error: "not found" });
  if (name !== undefined) current.name = name;
  if (value !== undefined) current.value = String(value);
  res.json(current);
});

app.delete("/api/items/:id", (req, res) => {
  const id = Number(req.params.id);
  if (!items.delete(id)) return res.status(404).json({ error: "not found" });
  res.json({ deleted: id });
});

// ---------------------------------------------------------------------------
// Echo.
// ---------------------------------------------------------------------------
function echoPayload(req) {
  return {
    method: req.method,
    path: req.originalUrl,
    query: req.query,
    headers: req.headers,
    cookies: req.cookies,
    ip: req.ip,
    body: req.body && Object.keys(req.body).length ? req.body : null,
  };
}
app.get("/api/echo", (req, res) => res.json(echoPayload(req)));
app.post("/api/echo", (req, res) => res.json(echoPayload(req)));
app.put("/api/echo", (req, res) => res.json(echoPayload(req)));
app.delete("/api/echo", (req, res) => res.json(echoPayload(req)));

// ---------------------------------------------------------------------------
// Variable response.
// ---------------------------------------------------------------------------
app.get("/api/status/:code", (req, res) => {
  const code = Math.max(100, Math.min(599, Number(req.params.code) || 200));
  res.status(code).json({ status: code, message: `you asked for ${code}` });
});

app.get("/api/delay/:ms", async (req, res) => {
  const ms = Math.max(0, Math.min(30_000, Number(req.params.ms) || 0));
  await new Promise((r) => setTimeout(r, ms));
  res.json({ slept_ms: ms });
});

app.get("/api/large/:kb", (req, res) => {
  const kb = Math.max(1, Math.min(1024, Number(req.params.kb) || 1));
  const line = "the quick brown fox jumps over the lazy dog. ";
  const body = line.repeat(Math.ceil((kb * 1024) / line.length)).slice(0, kb * 1024);
  res.type("text/plain").send(body);
});

// ---------------------------------------------------------------------------
// Cookie-based "auth".
// ---------------------------------------------------------------------------
app.post("/api/login", (req, res) => {
  const username = req.body?.username;
  if (typeof username !== "string" || username.length === 0) {
    return res.status(400).json({ error: "username is required" });
  }
  res.cookie("sid", username, { httpOnly: false, sameSite: "lax" });
  res.json({ ok: true, user: username });
});
app.get("/api/me", (req, res) => {
  const sid = req.cookies?.sid;
  if (!sid) return res.status(401).json({ error: "not logged in" });
  res.json({ user: sid });
});
app.post("/api/logout", (_req, res) => {
  res.clearCookie("sid");
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Numeric "authorization" guessing endpoint.
// ---------------------------------------------------------------------------
app.post("/api/auth", (req, res) => {
  const raw = req.body?.authorization;
  const value = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(value)) {
    return res.status(400).json({ error: "authorization must be a number" });
  }
  if (value === 85) {
    return res.json({ ok: true, flag: "artemis{brute_forced_the_magic_number}" });
  }
  res.status(403).json({ ok: false, error: "forbidden" });
});

// Misc convenience endpoints.
app.get("/redirect", (_req, res) => res.redirect(302, "/api/items"));
app.get("/set-cookie", (_req, res) => {
  res.cookie("tracker", `t-${Date.now()}`, { sameSite: "lax" });
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Part 1 fixtures
// ---------------------------------------------------------------------------

// Match-and-replace target — body has a literal token to redact.
app.get("/api/secret", (_req, res) => {
  res.json({ ok: true, token: "hunter2", expires_at: "2099-01-01T00:00:00Z" });
});

// Decoder smart-decode target — known JWT.
app.get("/api/jwt", (_req, res) => {
  // alg=HS256, typ=JWT, payload sub=1234567890 name="John Doe" iat=1516239022
  const jwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
  res.json({ token: jwt });
});

// HTML-entities / unicode-escape target for the decoder.
app.get("/api/htmlentities", (_req, res) => {
  res.type("text/html").send("<p>caf&eacute; &amp; &copy; 2099 &mdash; &lt;b&gt;bold&lt;/b&gt;</p>");
});

// Alt-Svc h3 advertisement — Artemis should strip this on response.
app.get("/api/altsvc", (_req, res) => {
  res.setHeader("Alt-Svc", 'h3=":4443"; ma=2592000');
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Part 2 fixtures
// ---------------------------------------------------------------------------

// Random-bytes token generator. Each line is a fresh hex token, length
// `bytes` bytes (default 32). The Sequencer should return Verdict::Pass
// on output here — the bytes come from `crypto.randomBytes` which is the
// reference "good" PRNG.
app.get("/api/tokens", (req, res) => {
  const count = Math.min(Number(req.query.count ?? 100) || 100, 1000);
  const bytes = Math.min(Number(req.query.bytes ?? 32) || 32, 256);
  const lines = [];
  for (let i = 0; i < count; i++) {
    lines.push(crypto.randomBytes(bytes).toString("hex"));
  }
  res.type("text/plain").send(lines.join("\n") + "\n");
});

// Deliberately weak token generator. Tokens are `tok000001`, `tok000002`,
// … — sequential ASCII. Per-position entropy is near-zero for the prefix
// and the digit columns walk linearly. Sequencer should land on Fail.
app.get("/api/weak-tokens", (req, res) => {
  const count = Math.min(Number(req.query.count ?? 100) || 100, 1000);
  const lines = [];
  for (let i = 0; i < count; i++) {
    lines.push("tok" + String(i).padStart(6, "0"));
  }
  res.type("text/plain").send(lines.join("\n") + "\n");
});

// Base64-gated endpoint. Accepts whatever bytes you POST and only returns
// 200 if the *decoded* payload equals "open-sesame". Used to demo the
// Intruder Base64-encode payload processor: send the raw word as the
// payload, attach a `base64_encode` processor, and only the matching row
// comes back 200.
app.post("/api/secret-b64", (req, res) => {
  // Express's text middleware gives us the raw body for `text/*`. Force
  // a string regardless of incoming content-type.
  let body = req.body;
  if (typeof body !== "string") {
    body = body == null ? "" : Buffer.isBuffer(body) ? body.toString("utf8") : JSON.stringify(body);
  }
  const trimmed = body.trim();
  let decoded = "";
  try {
    decoded = Buffer.from(trimmed, "base64").toString("utf8");
  } catch {
    decoded = "";
  }
  if (decoded === "open-sesame") {
    return res.json({ ok: true, flag: "artemis{base64_processor_works}" });
  }
  res.status(403).json({ ok: false, decoded });
});

// Role lookup. `?u=<name>` controls the role; any name starting with
// "admin" gets `role: admin`, everything else gets `role: user`. The
// response also sets a per-request `Set-Cookie: session=<token>` header,
// which the grep extract demo pulls into a results column. The session
// token is `tok<base64-of-name>` so it's easy to eyeball during the
// walkthrough.
app.get("/api/role", (req, res) => {
  const name = String(req.query.u ?? "anonymous");
  const role = name.startsWith("admin") ? "admin" : "user";
  const session = "tok" + Buffer.from(name).toString("base64").replace(/[^a-zA-Z0-9]/g, "");
  res.setHeader("Set-Cookie", `session=${session}; Path=/; SameSite=Lax`);
  res.json({ ok: true, name, role });
});

// ---------------------------------------------------------------------------
// Scanner / crawler ground-truth fixtures.
// ---------------------------------------------------------------------------
//
// These endpoints plant DELIBERATE, documented vulnerabilities so the
// scanner (passive + active) and crawler can be exercised end-to-end with a
// known expected result. Each one names the Artemis `rule_id` it is meant to
// trip (see crates/scanner-checks/src/{active,passive}). DO NOT "fix" them —
// the bug IS the fixture. None of this is wired into the rest of the app.

// [GROUND TRUTH] Reflected XSS — rule_id: `xss.reflected` (active).
// Echoes `q` into an HTML body WITHOUT any escaping, so the scanner's
// `artxss…"><svg/onload=1>` breakout marker survives verbatim and the check
// fires with Confidence::Certain. Passive `info.reflected_input` also flags
// the reflection.
app.get("/api/reflect", (req, res) => {
  const q = String(req.query.q ?? "");
  // INTENTIONAL: `q` is interpolated unescaped into an HTML context.
  res
    .type("text/html")
    .send(
      `<!doctype html><html><head><title>Search</title></head>` +
        `<body><h1>Results</h1><p>You searched for: ${q}</p>` +
        `<p><a href="/site/">back to site</a></p></body></html>`,
    );
});

// [GROUND TRUTH] Error-based SQL injection — rule_id: `sqli.error_based`
// (active). When `id` contains a quote the response leaks a MySQL syntax
// error whose text matches the scanner signature
// "You have an error in your SQL syntax". With a clean `id` it returns normal
// JSON, so the baseline is a well-formed 200. The scanner injects a lone `'`.
app.get("/api/user", (req, res) => {
  const id = String(req.query.id ?? "1");
  if (id.includes("'") || id.includes('"')) {
    // INTENTIONAL: unparameterised query — the quote breaks SQL and the
    // raw DB error (with the offending value) is returned to the client.
    return res
      .status(500)
      .type("text/plain")
      .send(
        `Error: You have an error in your SQL syntax; check the manual that ` +
          `corresponds to your MySQL server version for the right syntax to ` +
          `use near "${id}" at line 1`,
      );
  }
  res.json({ id: Number(id) || 0, name: `user-${id}`, role: "user" });
});

// [GROUND TRUTH] Missing security headers — rule_ids: `header.missing_csp`
// and `header.missing_xfo` (passive). An HTML response that deliberately sets
// NO Content-Security-Policy and NO X-Frame-Options. (HSTS/`header.missing_hsts`
// only fires over HTTPS, so hit this via the https listener to trip that too.)
app.get("/api/no-sec-headers", (_req, res) => {
  // INTENTIONAL: no CSP, no X-Frame-Options, no HSTS.
  res
    .type("text/html")
    .send(
      `<!doctype html><html><head><title>Insecure</title></head>` +
        `<body><h1>Insecure page</h1>` +
        `<p>This HTML page ships without CSP or X-Frame-Options.</p></body></html>`,
    );
});

// [GROUND TRUTH] Stack-trace + server-version leak — rule_ids:
// `info.stack_trace` and `info.server_version` (passive). Returns a Node/V8
// stack trace (matches the "Stack frame" signature `\n\s*at …(…:\d+:\d+)`)
// AND a `Server: Express/4.21.0` banner carrying a version digit.
app.get("/api/boom", (_req, res) => {
  // INTENTIONAL: version banner with a digit -> info.server_version.
  res.setHeader("Server", "Express/4.21.0");
  // INTENTIONAL: verbose stack trace in the body -> info.stack_trace.
  res
    .status(500)
    .type("text/plain")
    .send(
      [
        "TypeError: Cannot read properties of undefined (reading 'id')",
        "    at Object.handler (/srv/artemis-test-target/server.js:512:28)",
        "    at Layer.handle (/srv/app/node_modules/express/lib/router/layer.js:95:5)",
        "    at next (/srv/app/node_modules/express/lib/router/route.js:144:13)",
      ].join("\n"),
    );
});

// [GROUND TRUTH] User-controlled open redirect — rule_id: `redirect.open`
// (active). Reflects `url` verbatim into the `Location` of a 302, so the
// scanner's `https://evil.example/` / `//evil.example/` payloads produce an
// off-site redirect.
app.get("/api/goto", (req, res) => {
  const url = String(req.query.url ?? "/");
  // INTENTIONAL: unvalidated redirect target.
  res.status(302).setHeader("Location", url);
  res.end();
});

// ---------------------------------------------------------------------------
// Crawler fixture: a tiny interlinked site under /site/ plus a soft-404.
// ---------------------------------------------------------------------------
// Four pages link to each other so the crawler/discovery can walk the graph
// from /site/ and reach every page. Unknown /site/* paths return a SOFT 404:
// HTTP 200 with a "not found" body — the thing a crawler must learn to treat
// as "page missing" despite the 200 status.
function sitePage(title, links) {
  const nav = links
    .map(([href, text]) => `<li><a href="${href}">${text}</a></li>`)
    .join("");
  return (
    `<!doctype html><html><head><title>${title}</title></head>` +
    `<body><h1>${title}</h1><nav><ul>${nav}</ul></nav></body></html>`
  );
}
app.get("/site/", (_req, res) =>
  res.type("text/html").send(
    sitePage("Home", [
      ["/site/about", "About"],
      ["/site/products", "Products"],
      ["/site/contact", "Contact"],
    ]),
  ),
);
app.get("/site/about", (_req, res) =>
  res.type("text/html").send(
    sitePage("About", [
      ["/site/", "Home"],
      ["/site/products", "Products"],
    ]),
  ),
);
app.get("/site/products", (_req, res) =>
  res.type("text/html").send(
    sitePage("Products", [
      ["/site/products/widget", "Widget"],
      ["/site/contact", "Contact"],
      ["/site/", "Home"],
    ]),
  ),
);
app.get("/site/products/widget", (_req, res) =>
  res.type("text/html").send(
    sitePage("Widget", [
      ["/site/products", "Back to products"],
    ]),
  ),
);
app.get("/site/contact", (_req, res) =>
  res.type("text/html").send(sitePage("Contact", [["/site/", "Home"]])),
);
// SOFT 404: unknown /site/* => 200 with a "not found" body. Must come after
// the real pages above and before express.static so it owns the namespace.
app.get(/^\/site\/.*/, (_req, res) =>
  res
    .status(200)
    .type("text/html")
    .send(
      `<!doctype html><html><head><title>Not found</title></head>` +
        `<body><h1>Page not found</h1><p>The page you requested was not found.</p>` +
        `<p><a href="/site/">Home</a></p></body></html>`,
    ),
);

// ---------------------------------------------------------------------------
// Static UI.
// ---------------------------------------------------------------------------
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

// ---------------------------------------------------------------------------
// HTTP/1.1 server (plain).
// ---------------------------------------------------------------------------
const httpServer = http.createServer(app);

// ---------------------------------------------------------------------------
// HTTPS server with HTTP/2 ALPN. Self-signed cert. Two listeners:
//
//   * `httpsServer` — h1-only over TLS on HTTPS_PORT (default 4443). This is
//     what the Artemis proxy hits when MITMing https://… traffic, because
//     the upstream-side connector is h1-only in Part 1.
//   * `h2Server`    — h2-only over TLS on HTTP2_PORT (default 4444). Used by
//     the walkthrough's "h2 GET" buttons (which set ALPN h2 directly via
//     fetch(); the browser then negotiates h2 to *Artemis*, which speaks h2
//     to the client and h1 to upstream).
//
// We deliberately split rather than using `allowHTTP1: true` on a single
// listener — Node's http2 compat layer occasionally chokes on Express's
// `req.socket` access patterns, surfacing as a misleading
// "Cannot read properties of undefined (reading 'readable')" crash.
// ---------------------------------------------------------------------------
const HTTP2_PORT = Number(process.env.HTTP2_PORT ?? 4444);
let httpsServer = null;
let h2Server = null;
const tls = await generateSelfSigned();
try {
  httpsServer = https.createServer(
    {
      cert: tls.cert,
      key: tls.key,
      ALPNProtocols: ["http/1.1"],
    },
    app,
  );
  httpsServer.listen(HTTPS_PORT, TLS_HOST, () => {
    console.log(
      `artemis-test-target (https/h1) listening on https://${TLS_HOST}:${HTTPS_PORT}`,
    );
  });
} catch (e) {
  console.warn("HTTPS/h1 listener disabled:", e.message);
}

try {
  const http2 = await import("node:http2");
  // Use native h2 stream handlers (NOT Express). Node 22's http2-compat layer
  // crashes on Express's `req.socket` access pattern with
  // "Cannot read properties of undefined (reading 'readable')". A native
  // stream handler is enough for testing — we only need a handful of
  // endpoints reachable via h2.
  h2Server = http2.createSecureServer({
    cert: tls.cert,
    key: tls.key,
    ALPNProtocols: ["h2"],
  });
  h2Server.on("stream", (stream, headers) => {
    const rawPath = headers[":path"] ?? "/";
    // Route on the path component only — `:path` includes the query string,
    // so a literal-equality match against "/api/items" misses
    // "/api/items?via=rule" and falls through to the 404 branch. The h1
    // listener gets this normalisation for free from Express; the native
    // h2 handler has to do it itself.
    const qIndex = rawPath.indexOf("?");
    const path = qIndex >= 0 ? rawPath.slice(0, qIndex) : rawPath;
    const method = headers[":method"] ?? "GET";
    const log = `${new Date().toISOString()}  h2  ${method.padEnd(6)} ${rawPath}`;
    console.log(log);

    // Mirror the Express CORS middleware: the walkthrough page is served
    // from a different origin (port 3000 / 4443) than this h2 listener
    // (port 4444), and the walkthrough fetches with credentials, so we
    // need to echo Origin + Allow-Credentials on every response. Without
    // this, the browser surfaces "Failed to fetch" even though the
    // proxy + upstream completed the exchange successfully.
    const origin = headers["origin"];
    const corsHeaders = origin
      ? {
          "access-control-allow-origin": origin,
          vary: "Origin",
          "access-control-allow-credentials": "true",
          "access-control-allow-methods":
            "GET, POST, PUT, DELETE, PATCH, OPTIONS",
          "access-control-allow-headers":
            headers["access-control-request-headers"] ?? "content-type",
        }
      : {};

    function respond(status, body, extra = {}) {
      const buf = Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
      stream.respond({
        ":status": status,
        "content-type": "application/json; charset=utf-8",
        "content-length": buf.length,
        ...corsHeaders,
        ...extra,
      });
      stream.end(buf);
    }

    if (method === "OPTIONS") {
      // CORS preflight: short-circuit before draining the body.
      stream.respond({ ":status": 204, "content-length": 0, ...corsHeaders });
      stream.end();
      return;
    }

    // Drain request body if any.
    const chunks = [];
    stream.on("data", (c) => chunks.push(c));
    stream.on("end", () => {
      const reqBody = Buffer.concat(chunks);
      try {
        if (path === "/api/items" && method === "GET") {
          return respond(200, { items: listItems(), count: items.size });
        }
        if (path === "/api/jwt" && method === "GET") {
          return respond(200, {
            token:
              "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
              "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
              "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
          });
        }
        if (path === "/api/secret" && method === "GET") {
          return respond(200, {
            ok: true,
            token: "hunter2",
            expires_at: "2099-01-01T00:00:00Z",
          });
        }
        if (path === "/api/altsvc" && method === "GET") {
          return respond(200, { ok: true }, { "alt-svc": 'h3=":4444"; ma=2592000' });
        }
        if (path.startsWith("/api/echo")) {
          return respond(200, {
            method,
            path: rawPath,
            headers,
            body:
              reqBody.length > 0
                ? safeJson(reqBody.toString("utf8")) ?? reqBody.toString("utf8")
                : null,
          });
        }
        if (path.startsWith("/api/status/")) {
          const code = Math.max(100, Math.min(599, Number(path.split("/").pop()) || 200));
          return respond(code, { status: code });
        }
        return respond(404, { error: "not found", path: rawPath });
      } catch (e) {
        try {
          respond(500, { error: String(e) });
        } catch {
          /* stream gone */
        }
      }
    });
    stream.on("error", () => {});
  });
  h2Server.on("sessionError", () => {});
  h2Server.listen(HTTP2_PORT, TLS_HOST, () => {
    console.log(
      `artemis-test-target (https/h2) listening on https://${TLS_HOST}:${HTTP2_PORT}`,
    );
  });
} catch (e) {
  console.warn("HTTPS/h2 listener disabled:", e.message);
}

function safeJson(s) {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// WebSocket echo server. Mounted on both http and https listeners. Sends a
// greeting frame on connection so the test harness can assert s2c capture
// without ever sending a c2s frame first.
// ---------------------------------------------------------------------------
function attachWsEcho(server, label) {
  const wss = new WebSocketServer({ noServer: true });
  server.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url, `http://x`);
    if (url.pathname === "/ws-echo") {
      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit("connection", ws, req);
      });
    } else {
      socket.destroy();
    }
  });
  wss.on("connection", (ws) => {
    console.log(`ws  open  (${label})`);
    ws.send(JSON.stringify({ kind: "hello", at: Date.now() }));
    ws.on("message", (data, isBinary) => {
      // Echo verbatim. Binary frames stay binary; text stays text.
      ws.send(data, { binary: isBinary });
    });
    ws.on("close", (code) => {
      console.log(`ws  close (${label}) code=${code}`);
    });
  });
}
attachWsEcho(httpServer, "ws://");
if (httpsServer) attachWsEcho(httpsServer, "wss://");

httpServer.listen(PORT, () => {
  console.log(`artemis-test-target (http) listening on http://127.0.0.1:${PORT}`);
  console.log(`open http://127.0.0.1:${PORT}/ in the browser pointed at Artemis`);
});
