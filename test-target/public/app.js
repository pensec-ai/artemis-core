// Tiny client for the test page. Every button on the page is either:
//
//   * a generic data-fire button (data-url, data-fire="METHOD", optional
//     data-body) → goes through `fire()`;
//   * a one-off (login, auto) wired up by id at the bottom.
//
// Responses dump into the #out <pre> as `STATUS  ms  body`. The Tauri-style
// minimal output is on purpose: the focus is the Artemis UI, not this page.

const out = document.getElementById("out");

function show(status, ms, headers, body) {
  const ct = headers.get("content-type") ?? "";
  let pretty = body;
  if (ct.includes("application/json")) {
    try {
      pretty = JSON.stringify(JSON.parse(body), null, 2);
    } catch {
      /* leave as-is */
    }
  }
  const headerLines = [...headers.entries()]
    .map(([k, v]) => `  ${k}: ${v}`)
    .join("\n");
  out.textContent =
    `${status}  ${ms} ms\n` +
    headerLines +
    "\n\n" +
    (pretty.length > 4000 ? pretty.slice(0, 4000) + "\n…(truncated)" : pretty);
}

async function fire(method, url, body) {
  const t0 = performance.now();
  const init = { method, credentials: "include", headers: {} };
  if (body !== undefined && body !== null) {
    init.headers["content-type"] = "application/json";
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  try {
    const r = await fetch(url, init);
    const text = await r.text();
    const ms = Math.round(performance.now() - t0);
    show(`${r.status} ${r.statusText}`, ms, r.headers, text);
  } catch (e) {
    out.textContent = `request failed: ${e}`;
  }
}

// Wire up every data-fire button in one go. `data-h2` switches the URL to
// the HTTPS port so the test exercises the proxy's HTTP/2 path. The host
// stays 127.0.0.1 because the browser will only let us hit same-origin'ish
// targets without explicit user trust; in the Artemis-MITM flow Artemis
// presents its own cert anyway.
for (const btn of document.querySelectorAll("button[data-fire]")) {
  btn.addEventListener("click", () => {
    const method = btn.dataset.fire;
    let url = btn.dataset.url;
    if (btn.dataset.h2 !== undefined) {
      url = `https://${location.hostname}:4444${url}`;
    }
    const body = btn.dataset.body ? JSON.parse(btn.dataset.body) : undefined;
    fire(method, url, body);
  });
}

// Login uses the username field's current value.
document.getElementById("login").addEventListener("click", () => {
  const username = document.getElementById("loginUser").value || "anon";
  fire("POST", "/api/login", { username });
});

// Numeric auth — posts whatever's in the input field as `authorization`.
// Designed so the user can send one real request, mark the number as a §…§
// position in the Intruder, and sweep a numeric range.
document.getElementById("auth").addEventListener("click", () => {
  const raw = document.getElementById("authNumber").value;
  const n = Number(raw);
  fire("POST", "/api/auth", { authorization: Number.isFinite(n) ? n : raw });
});

// ---------------------------------------------------------------------------
// WebSocket exerciser. Connects to /ws-echo, prints every received frame,
// supports text + binary + a 25-frame burst (handy for the Frame Viewer).
// ---------------------------------------------------------------------------
let ws = null;
const wsOut = document.getElementById("ws-out");
function wsLog(line) {
  if (!wsOut) return;
  const stamp = new Date().toLocaleTimeString();
  wsOut.textContent = `[${stamp}] ${line}\n` + wsOut.textContent.split("\n").slice(0, 50).join("\n");
}

document.getElementById("ws-connect")?.addEventListener("click", () => {
  if (ws && ws.readyState <= 1) {
    wsLog("already connected");
    return;
  }
  // Browsers don't proxy ws:// through HTTP-proxy settings the way Chrome
  // proxies HTTP/HTTPS, so to capture this in Artemis the user has to
  // configure their browser's proxy globally. The button still works for
  // exercising the test target end-to-end without a proxy.
  const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws-echo`;
  ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => wsLog(`open ${url}`);
  ws.onclose = (e) => wsLog(`close code=${e.code} reason=${e.reason}`);
  ws.onerror = (e) => wsLog(`error ${e.message ?? "?"}`);
  ws.onmessage = (e) => {
    if (typeof e.data === "string") {
      wsLog(`recv text  ${e.data.slice(0, 200)}`);
    } else {
      const bytes = new Uint8Array(e.data);
      wsLog(`recv binary ${bytes.length}B  ${[...bytes.slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join(" ")}`);
    }
  };
});

document.getElementById("ws-send-text")?.addEventListener("click", () => {
  if (!ws || ws.readyState !== 1) return wsLog("not connected");
  const v = document.getElementById("ws-text")?.value ?? "ping";
  ws.send(v);
  wsLog(`send text  ${v}`);
});

document.getElementById("ws-send-binary")?.addEventListener("click", () => {
  if (!ws || ws.readyState !== 1) return wsLog("not connected");
  const buf = crypto.getRandomValues(new Uint8Array(16));
  ws.send(buf);
  wsLog(`send binary 16B`);
});

document.getElementById("ws-burst")?.addEventListener("click", async () => {
  if (!ws || ws.readyState !== 1) return wsLog("not connected");
  for (let i = 0; i < 25; i++) {
    ws.send(`burst-${i}`);
    await new Promise((r) => setTimeout(r, 20));
  }
  wsLog("sent 25 burst frames");
});

document.getElementById("ws-close")?.addEventListener("click", () => {
  if (!ws) return;
  ws.close(1000, "user-close");
});

// Auto-fire — useful for stress-testing the proxy list, the auto-refresh,
// and the ingest batcher. Mix of methods + sizes + statuses.
document.getElementById("auto").addEventListener("click", async () => {
  const plan = [
    ["GET", "/api/items"],
    ["GET", "/api/echo?n=1"],
    ["POST", "/api/items", { name: "auto", value: "x" }],
    ["GET", "/api/large/16"],
    ["GET", "/api/status/404"],
    ["GET", "/api/echo?n=2"],
    ["PATCH", "/api/items/1", { value: "auto patched" }],
    ["GET", "/api/status/500"],
    ["GET", "/api/items"],
    ["DELETE", "/api/echo"],
  ];
  for (let i = 0; i < 2; i++) {
    for (const [m, u, b] of plan) {
      fire(m, u, b);
      await new Promise((r) => setTimeout(r, 80));
    }
  }
});
