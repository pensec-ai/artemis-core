// Sprint-2 walkthrough script.
//
// Same shape as walkthrough.js but with three Sprint-2-specific helpers:
//
//   * `copy-strong-tokens` / `copy-weak-tokens` — fetch tokens from the
//     test target and stash them on the clipboard so the user can paste
//     into the Sequencer tab without context-switching to a console.
//   * `copy-long-names` — generates 100 alice0/alice1/…/admin0/admin1/…
//     names so the grep extract demo has enough sample size for the
//     Sequencer's "≥ 100 bits" requirement.
//   * The shared `data-fire` button can carry a `data-content-type`
//     attribute so the Base64 demo can POST text/plain bodies (the
//     default `application/json` content-type would route the body
//     through Express's JSON parser and trip the b64 decode).
//
// State key is namespaced (`v2`) so finishing Part 1 doesn't pre-tick
// Part 2 and vice versa.

const STATE_KEY = "artemis.walkthrough.s2.v1";

function loadState() {
  try {
    return JSON.parse(localStorage.getItem(STATE_KEY) ?? "{}");
  } catch {
    return {};
  }
}
function saveState(s) {
  localStorage.setItem(STATE_KEY, JSON.stringify(s));
}
const state = loadState();

function applyState() {
  for (const [id, ok] of Object.entries(state)) {
    const sec = document.querySelector(`[data-step="${id}"]`);
    if (sec) sec.classList.toggle("done", !!ok);
  }
  refreshSummary();
}

function refreshSummary() {
  const summary = document.getElementById("result-summary");
  if (!summary) return;
  const total = document.querySelectorAll("[data-mark-done]").length;
  const done = Object.values(state).filter(Boolean).length;
  summary.textContent = `${done} / ${total} feature checks marked verified`;
  if (done === total) {
    summary.textContent += "  —  all green ✓";
  }
}

function showOutput(stepEl, status, ms, headers, body) {
  const pre = stepEl.querySelector("pre[data-out]");
  if (!pre) return;
  const ct = headers.get("content-type") ?? "";
  let pretty = body;
  if (ct.includes("application/json")) {
    try {
      pretty = JSON.stringify(JSON.parse(body), null, 2);
    } catch {
      /* leave */
    }
  }
  const hdrs = [...headers.entries()].map(([k, v]) => `  ${k}: ${v}`).join("\n");
  pre.textContent =
    `${status}  ${ms} ms\n` +
    hdrs +
    "\n\n" +
    (pretty.length > 4000 ? pretty.slice(0, 4000) + "\n…(truncated)" : pretty);
}

async function fire(stepEl, method, url, body, contentType) {
  const t0 = performance.now();
  const init = { method, credentials: "include", headers: {} };
  if (body !== undefined && body !== null) {
    init.headers["content-type"] = contentType ?? "application/json";
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  try {
    const r = await fetch(url, init);
    const text = await r.text();
    const ms = Math.round(performance.now() - t0);
    showOutput(stepEl, `${r.status} ${r.statusText}`, ms, r.headers, text);
    return { ok: r.ok, status: r.status, body: text, headers: r.headers };
  } catch (e) {
    showOutput(
      stepEl,
      "fetch error",
      Math.round(performance.now() - t0),
      new Headers(),
      String(e),
    );
    return { ok: false, status: 0, body: String(e), headers: new Headers() };
  }
}

// Wire all data-fire buttons.
for (const btn of document.querySelectorAll("button[data-fire]")) {
  btn.addEventListener("click", () => {
    const stepEl = btn.closest("[data-step]");
    const method = btn.dataset.fire;
    const url = btn.dataset.url;
    let body;
    if (btn.dataset.body !== undefined) {
      // Allow JSON-encoded text strings, e.g. data-body='"plain-text"'
      // resolves to the JS string `plain-text` and gets posted verbatim.
      try {
        body = JSON.parse(btn.dataset.body);
      } catch {
        body = btn.dataset.body;
      }
    }
    fire(stepEl, method, url, body, btn.dataset.contentType);
  });
}

// Mark-done toggles.
for (const btn of document.querySelectorAll("button[data-mark-done]")) {
  btn.addEventListener("click", () => {
    const id = btn.dataset.markDone;
    state[id] = !state[id];
    saveState(state);
    applyState();
  });
}

// ---------------------------------------------------------------------------
// Prereq panel — same checks as Part 1 (proxy + listeners).
// ---------------------------------------------------------------------------
async function checkPrereqs() {
  const wrap = document.getElementById("prereqs");
  if (!wrap) return;
  wrap.innerHTML = "";
  const rows = [
    {
      label: "Plain HTTP target reachable",
      detail: location.origin,
      probe: async () =>
        (await fetch("/api/items", { credentials: "include" })).ok,
    },
    {
      label: "Part 2 fixtures present (/api/tokens)",
      detail: "/api/tokens?count=1",
      probe: async () =>
        (await fetch("/api/tokens?count=1", { credentials: "include" })).ok,
    },
    {
      label: "Part 2 fixtures present (/api/role)",
      detail: "/api/role?u=alice",
      probe: async () =>
        (await fetch("/api/role?u=alice", { credentials: "include" })).ok,
    },
    {
      label: "Traffic likely flowing through Artemis (proxy listening)",
      detail:
        "browser must be configured to use Artemis as proxy; we cannot detect this from this page",
      probe: async () => "manual",
    },
  ];
  for (const row of rows) {
    const div = document.createElement("div");
    div.className = "pre-row";
    const dot = document.createElement("span");
    dot.className = "pre-status";
    div.appendChild(dot);
    const label = document.createElement("span");
    label.className = "label";
    label.textContent = row.label;
    div.appendChild(label);
    const detail = document.createElement("span");
    detail.className = "detail";
    detail.textContent = row.detail;
    div.appendChild(detail);
    wrap.appendChild(div);
    let ok = false;
    try {
      ok = await row.probe();
    } catch {
      ok = false;
    }
    if (ok === "manual") {
      dot.style.background = "var(--accent)";
      dot.title = "manual check";
    } else {
      dot.classList.toggle("ok", !!ok);
      dot.classList.toggle("bad", !ok);
    }
  }
}

// ---------------------------------------------------------------------------
// Steps 1 & 2 — fetch tokens + copy to clipboard.
// ---------------------------------------------------------------------------

async function fetchAndCopy(stepEl, url, label) {
  const r = await fire(stepEl, "GET", url);
  if (!r.ok) return;
  try {
    await navigator.clipboard.writeText(r.body);
    const pre = stepEl.querySelector("pre[data-out]");
    pre.textContent =
      `--- ${label} copied to clipboard ---\n\n` +
      // Show the first few lines so the user can sanity-check.
      r.body.split("\n").slice(0, 5).join("\n") +
      (r.body.split("\n").length > 5 ? "\n…(truncated)" : "");
  } catch (e) {
    const pre = stepEl.querySelector("pre[data-out]");
    pre.textContent +=
      "\n\nclipboard write failed: " +
      String(e) +
      "\ncopy the lines above by hand.";
  }
}

document
  .getElementById("copy-strong-tokens")
  ?.addEventListener("click", () => {
    const stepEl = document.querySelector('[data-step="s2-1"]');
    fetchAndCopy(stepEl, "/api/tokens?count=100&bytes=32", "100 strong tokens");
  });

document.getElementById("copy-weak-tokens")?.addEventListener("click", () => {
  const stepEl = document.querySelector('[data-step="s2-2"]');
  fetchAndCopy(stepEl, "/api/weak-tokens?count=100", "100 weak tokens");
});

// ---------------------------------------------------------------------------
// Step 6 — generate a 100-name list (50 alice*, 50 admin*) and copy.
// The Sequencer needs ≥ 100 bits; the per-name `tok<base64>` cookies are
// roughly 12–16 bytes each, so 100 names gives ~10kbits. Plenty.
// ---------------------------------------------------------------------------
document.getElementById("copy-long-names")?.addEventListener("click", async () => {
  const stepEl = document.querySelector('[data-step="s2-6"]');
  const lines = [];
  for (let i = 0; i < 50; i++) lines.push(`alice${i}`);
  for (let i = 0; i < 50; i++) lines.push(`admin${i}`);
  const text = lines.join("\n");
  try {
    await navigator.clipboard.writeText(text);
    const pre = stepEl.querySelector("pre[data-out]");
    pre.textContent =
      "--- 100 names copied to clipboard ---\n\n" +
      lines.slice(0, 4).join("\n") +
      "\n…\n" +
      lines.slice(-4).join("\n");
  } catch (e) {
    const pre = stepEl.querySelector("pre[data-out]");
    pre.textContent =
      "clipboard write failed: " + String(e) + "\n\n" + text;
  }
});

// First load.
applyState();
checkPrereqs();
