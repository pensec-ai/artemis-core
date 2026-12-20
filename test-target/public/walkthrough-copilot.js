// Arti walkthrough script. Mark-done persistence + the two data-fire
// seed buttons (reusing the generic fire pattern from the other
// walkthroughs). State key namespaced so it doesn't collide.

const STATE_KEY = "artemis.walkthrough.copilot.v1";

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
  if (done === total && total > 0) summary.textContent += "  —  all green ✓";
}

async function fire(method, url, body) {
  const opts = { method, headers: {}, credentials: "include" };
  if (body) {
    opts.headers["content-type"] = "application/json";
    opts.body = body;
  }
  try {
    const res = await fetch(url, opts);
    const text = await res.text();
    return `${res.status} ${res.statusText}\n\n${text.slice(0, 500)}`;
  } catch (e) {
    return `error: ${e}`;
  }
}

document.addEventListener("click", async (e) => {
  const done = e.target.closest("[data-mark-done]");
  if (done) {
    state[done.dataset.markDone] = true;
    saveState(state);
    applyState();
    return;
  }
  const fb = e.target.closest("[data-fire]");
  if (fb) {
    const out = fb.closest(".step")?.querySelector("pre[data-out]");
    const result = await fire(fb.dataset.fire, fb.dataset.url, fb.dataset.body);
    if (out) out.textContent = result;
  }
});

applyState();
