// Self-test: hit every endpoint the test-target exposes and assert the
// shape we expect. Run BEFORE pointing Artemis at the target so you can
// rule out fixture bugs when an Artemis test goes red.
//
//   pnpm smoke
//
// Prints one line per check; exits non-zero on any failure.

import http from "node:http";
import https from "node:https";
import { WebSocket } from "ws";
import { setTimeout as wait } from "node:timers/promises";

const HTTP_BASE = process.env.HTTP_BASE ?? "http://127.0.0.1:4000";
const HTTPS_BASE = process.env.HTTPS_BASE ?? "https://127.0.0.1:4443";
const HTTP2_BASE = process.env.HTTP2_BASE ?? "https://127.0.0.1:4444";
const WS_BASE = process.env.WS_BASE ?? "ws://127.0.0.1:4000";

let failed = 0;

async function fetchWith(url, opts = {}) {
  const u = new URL(url);
  const isHttps = u.protocol === "https:";
  const lib = isHttps ? https : http;
  const reqOpts = {
    method: opts.method ?? "GET",
    headers: {
      accept: "application/json",
      ...(opts.headers ?? {}),
    },
    rejectUnauthorized: false,
  };
  return await new Promise((resolve, reject) => {
    const req = lib.request(u, reqOpts, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () =>
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        }),
      );
      res.on("error", reject);
    });
    req.on("error", reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function check(name, ok, detail = "") {
  const tag = ok ? "PASS" : "FAIL";
  console.log(`${tag}  ${name}${detail ? "  " + detail : ""}`);
  if (!ok) failed++;
}

async function http1Smoke() {
  let r = await fetchWith(`${HTTP_BASE}/api/items`);
  check("GET /api/items returns 200", r.status === 200, `(${r.status})`);
  check("GET /api/items has items[]", JSON.parse(r.body).items.length >= 2);

  r = await fetchWith(`${HTTP_BASE}/api/secret`);
  check("GET /api/secret returns 200", r.status === 200);
  const sec = JSON.parse(r.body);
  check("GET /api/secret token=hunter2 (m&r target)", sec.token === "hunter2");

  r = await fetchWith(`${HTTP_BASE}/api/jwt`);
  check("GET /api/jwt has 3-part token (decoder target)", JSON.parse(r.body).token.split(".").length === 3);

  r = await fetchWith(`${HTTP_BASE}/api/altsvc`);
  check("GET /api/altsvc sends Alt-Svc h3", (r.headers["alt-svc"] ?? "").includes("h3"));

  r = await fetchWith(`${HTTP_BASE}/api/status/418`);
  check("GET /api/status/418 returns 418", r.status === 418);

  // Part 2 fixtures (sequencer + intruder walkthrough).
  r = await fetchWith(`${HTTP_BASE}/api/tokens?count=3&bytes=8`);
  const lines = r.body.trim().split("\n");
  check("GET /api/tokens emits N hex lines", r.status === 200 && lines.length === 3);
  check(
    "GET /api/tokens lines are even-length lowercase hex",
    lines.every((l) => /^[0-9a-f]+$/.test(l) && l.length % 2 === 0),
  );

  r = await fetchWith(`${HTTP_BASE}/api/weak-tokens?count=3`);
  check("GET /api/weak-tokens emits sequential tok###### lines", r.body.startsWith("tok000000\ntok000001\ntok000002"));

  r = await fetchWith(`${HTTP_BASE}/api/role?u=admin1`);
  const roleAdmin = JSON.parse(r.body);
  check(
    "GET /api/role?u=admin* returns role=admin + Set-Cookie session",
    roleAdmin.role === "admin" && (r.headers["set-cookie"] ?? []).join(",").includes("session="),
  );
  r = await fetchWith(`${HTTP_BASE}/api/role?u=alice`);
  check("GET /api/role?u=alice returns role=user", JSON.parse(r.body).role === "user");

  // Base64("open-sesame") == "b3Blbi1zZXNhbWU="
  r = await fetchWith(`${HTTP_BASE}/api/secret-b64`, {
    method: "POST",
    headers: { "content-type": "text/plain" },
    body: "b3Blbi1zZXNhbWU=",
  });
  check("POST /api/secret-b64 with correct b64 returns 200", r.status === 200);
  r = await fetchWith(`${HTTP_BASE}/api/secret-b64`, {
    method: "POST",
    headers: { "content-type": "text/plain" },
    body: "Z3Vlc3Q=",
  });
  check("POST /api/secret-b64 with wrong b64 returns 403", r.status === 403);

  await scannerFixturesSmoke();
  await crawlerFixturesSmoke();
}

// --- Scanner ground-truth fixtures ------------------------------------------
async function scannerFixturesSmoke() {
  // Reflected XSS (xss.reflected): the marker must come back UNESCAPED.
  const marker = 'artxss123"><svg/onload=1>';
  let r = await fetchWith(`${HTTP_BASE}/api/reflect?q=${encodeURIComponent(marker)}`);
  check(
    "GET /api/reflect echoes q unescaped (xss.reflected)",
    r.status === 200 && r.body.includes(marker),
    `(${r.status})`,
  );

  // Error-based SQLi (sqli.error_based): a quote leaks a MySQL syntax error;
  // a clean id returns well-formed JSON (the scan baseline).
  r = await fetchWith(`${HTTP_BASE}/api/user?id=1`);
  check("GET /api/user?id=1 returns normal JSON", r.status === 200 && JSON.parse(r.body).id === 1);
  r = await fetchWith(`${HTTP_BASE}/api/user?id=${encodeURIComponent("'")}`);
  check(
    "GET /api/user?id=' leaks SQL error (sqli.error_based)",
    r.status === 500 && r.body.includes("You have an error in your SQL syntax"),
    `(${r.status})`,
  );

  // Missing security headers (header.missing_csp / header.missing_xfo).
  r = await fetchWith(`${HTTP_BASE}/api/no-sec-headers`);
  check(
    "GET /api/no-sec-headers is HTML with no CSP/X-Frame-Options",
    r.status === 200 &&
      (r.headers["content-type"] ?? "").includes("text/html") &&
      !("content-security-policy" in r.headers) &&
      !("x-frame-options" in r.headers),
  );

  // Stack-trace + server-version leak (info.stack_trace / info.server_version).
  r = await fetchWith(`${HTTP_BASE}/api/boom`);
  check(
    "GET /api/boom leaks a stack frame (info.stack_trace)",
    / {2,}at .+\(.*:\d+:\d+\)/.test(r.body),
    `(${r.status})`,
  );
  check(
    "GET /api/boom sends versioned Server banner (info.server_version)",
    /\d/.test(r.headers["server"] ?? ""),
    `Server=${r.headers["server"]}`,
  );

  // Open redirect (redirect.open): url is reflected verbatim into Location.
  r = await fetchWith(`${HTTP_BASE}/api/goto?url=${encodeURIComponent("https://evil.example/")}`);
  check(
    "GET /api/goto redirects to the supplied url (redirect.open)",
    r.status === 302 && (r.headers["location"] ?? "").includes("evil.example"),
    `(${r.status} -> ${r.headers["location"]})`,
  );
}

// --- Crawler ground-truth fixtures ------------------------------------------
async function crawlerFixturesSmoke() {
  // The four real pages are interlinked and each returns 200 HTML with links.
  const pages = ["/site/", "/site/about", "/site/products", "/site/products/widget", "/site/contact"];
  for (const p of pages) {
    const r = await fetchWith(`${HTTP_BASE}${p}`);
    check(
      `GET ${p} is a 200 HTML crawler page with links`,
      r.status === 200 &&
        (r.headers["content-type"] ?? "").includes("text/html") &&
        r.body.includes("<a href="),
      `(${r.status})`,
    );
  }
  // The home page links out to the other pages (crawl graph is reachable).
  const home = await fetchWith(`${HTTP_BASE}/site/`);
  check(
    "GET /site/ links to about/products/contact",
    ["/site/about", "/site/products", "/site/contact"].every((h) => home.body.includes(h)),
  );
  // Soft-404: an unknown /site/* path returns 200 with a "not found" body.
  const r = await fetchWith(`${HTTP_BASE}/site/does-not-exist-xyz`);
  check(
    "GET /site/<unknown> is a soft-404 (200 + 'not found' body)",
    r.status === 200 && /not found/i.test(r.body),
    `(${r.status})`,
  );
}

async function http1TlsSmoke() {
  const r = await fetchWith(`${HTTPS_BASE}/api/items`);
  check("https/h1 GET /api/items returns 200", r.status === 200, `(${r.status})`);
  check(
    "https/h1 GET /api/items has items[]",
    JSON.parse(r.body).items.length >= 2,
  );
}

async function http2Smoke() {
  // Easiest h2 sanity check: rely on Node's built-in `http2` client.
  const http2 = await import("node:http2");
  const client = http2.connect(HTTP2_BASE, { rejectUnauthorized: false });
  await new Promise((resolve, reject) => {
    client.on("error", reject);
    const req = client.request({ ":path": "/api/items" });
    let body = "";
    let status = 0;
    req.on("response", (h) => {
      status = h[":status"];
    });
    req.setEncoding("utf8");
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      check("h2 GET /api/items returns 200", status === 200, `(${status})`);
      try {
        const obj = JSON.parse(body);
        check("h2 GET /api/items has items[]", obj.items.length >= 2);
      } catch (e) {
        check("h2 GET /api/items body parses", false, e.message);
      }
      client.close();
      resolve();
    });
    req.end();
  });
}

async function wsSmoke() {
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(`${WS_BASE}/ws-echo`);
    let sawHello = false;
    let sawEcho = false;
    ws.on("open", () => ws.send("smoke-text"));
    ws.on("message", (data) => {
      const s = data.toString();
      if (s.includes("hello")) sawHello = true;
      if (s === "smoke-text") sawEcho = true;
      if (sawHello && sawEcho) {
        check("ws greeting + echo round-trip", true);
        ws.close();
      }
    });
    ws.on("close", () => {
      check("ws greeting received", sawHello);
      check("ws echo received", sawEcho);
      resolve();
    });
    ws.on("error", reject);
    setTimeout(() => {
      check("ws round-trip within 5s", sawHello && sawEcho);
      ws.close();
      resolve();
    }, 5000);
  });
}

(async () => {
  console.log(`smoke: http=${HTTP_BASE} https=${HTTPS_BASE} ws=${WS_BASE}`);
  // Give the server a moment in case smoke is run as `pnpm start & pnpm smoke`.
  await wait(50);
  try {
    await http1Smoke();
  } catch (e) {
    check("http1 smoke", false, e.message);
  }
  try {
    await http1TlsSmoke();
  } catch (e) {
    check("http1+tls smoke", false, e.message);
  }
  try {
    await http2Smoke();
  } catch (e) {
    check("http2 smoke", false, e.message);
  }
  try {
    await wsSmoke();
  } catch (e) {
    check("ws smoke", false, e.message);
  }
  if (failed > 0) {
    console.error(`\n${failed} check(s) failed`);
    process.exit(1);
  }
  console.log("\nall checks passed");
})();
