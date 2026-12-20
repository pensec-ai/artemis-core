// GUI Level 1 harness: drives the REAL compiled React app (Vite dev
// server) in headless Chromium with a mocked Tauri backend, then
// screenshots the Copilot flow (streaming turn + approval modal).
//
// Prereqs: Vite dev server running (pnpm dev, port 1420). See
// gui-harness/README.md.
//
// Output PNGs land in gui-harness/shots/.
import { chromium } from "playwright";
import { readFileSync, readdirSync, mkdirSync, existsSync } from "fs";

const HERE = new URL("./", import.meta.url).pathname;
const SHOTS = HERE + "shots/";
if (!existsSync(SHOTS)) mkdirSync(SHOTS, { recursive: true });
const MOCK = readFileSync(HERE + "mock-tauri.js", "utf8");

// Resolve the system Chromium (container ships it under PLAYWRIGHT_BROWSERS_PATH).
function chromiumPath() {
  const base = process.env.PLAYWRIGHT_BROWSERS_PATH || "/opt/pw-browsers";
  try {
    const dir = readdirSync(base).find((d) => /^chromium-\d+$/.test(d));
    if (dir) return `${base}/${dir}/chrome-linux/chrome`;
  } catch {}
  return undefined; // fall back to Playwright's own download
}

const b = await chromium.launch({ executablePath: chromiumPath() });
const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
const errors = [];
p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
p.on("pageerror", (e) => errors.push("PAGEERROR: " + e.message));

await p.addInitScript(MOCK);
await p.goto("http://127.0.0.1:1420/", { waitUntil: "networkidle" });
await p.waitForTimeout(500);
await p.screenshot({ path: SHOTS + "01-app-loaded.png" });

await p.getByRole("button", { name: "Arti" }).click();
await p.waitForTimeout(300);
await p.screenshot({ path: SHOTS + "02-panel-open.png" });

await p.getByPlaceholder(/Ask Arti/).fill(
  "Find 500s and test the reset endpoint for rate limiting",
);
await p.getByRole("button", { name: "Send" }).click();
await p.waitForTimeout(1600);
await p.screenshot({ path: SHOTS + "03-streaming-turn.png" });

// Fire the approval event as the GuiApprovalGateway would.
await p.evaluate(() => {
  window.__MOCK_EMIT__("mcp-approval-pending", {
    id: "appr-1", tool: "intruder.launch", tier: "high", source: "agent", client: "copilot",
    args_preview: JSON.stringify(
      { scheme: "http", host: "127.0.0.1", port: 4000, attack_type: "sniper",
        payload_sets: [{ kind: "numeric_range", start: 1, end: 200 }] }, null, 2),
  });
});
await p.waitForTimeout(400);
await p.screenshot({ path: SHOTS + "04-approval-modal.png" });

// Verify Allow-once resolves + dismisses.
let resolved = null;
await p.evaluate(() => {
  const orig = window.__TAURI_INTERNALS__.invoke.bind(window.__TAURI_INTERNALS__);
  window.__RESOLVES__ = [];
  window.__TAURI_INTERNALS__.invoke = (c, a, o) => {
    if (c === "mcp_resolve_approval") window.__RESOLVES__.push(a);
    return orig(c, a, o);
  };
});
// Re-fire (the above wrap replaced invoke after the first modal) + click.
await p.getByRole("button", { name: "Allow once" }).click();
await p.waitForTimeout(300);
resolved = await p.evaluate(() => window.__RESOLVES__);
await p.screenshot({ path: SHOTS + "05-after-allow.png" });

console.log("screenshots ->", SHOTS);
console.log("console/page errors:", errors.length);
for (const e of errors.slice(0, 20)) console.log("  -", e);
console.log("mcp_resolve_approval calls:", JSON.stringify(resolved));
await b.close();
