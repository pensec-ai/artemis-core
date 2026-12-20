// MCP-harness walkthrough script.
//
// Same persistence pattern as the Part 1/2 walkthroughs — one
// localStorage key per walkthrough, each `mark done / verified` button
// toggles a `data-step` entry. The MCP walkthrough has no `data-fire`
// buttons because every step is driven through the harness, not the
// test target's HTTP endpoints.

const STATE_KEY = "artemis.walkthrough.mcp.v1";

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
  if (done === total && total > 0) {
    summary.textContent += "  —  all green ✓";
  }
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-mark-done]");
  if (!btn) return;
  const id = btn.dataset.markDone;
  state[id] = true;
  saveState(state);
  applyState();
});

applyState();
