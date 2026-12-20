// GUI Level 1 harness for the Issues (scanner findings) tab: drives the real
// compiled React app with a mocked Tauri backend, opens the Issues tab, and
// screenshots the findings list + a finding's detail panel.
//
// Prereqs: Vite dev server on port 1420 (pnpm dev). Output -> shots/.
import { chromium } from "playwright";
import { readFileSync, readdirSync, mkdirSync, existsSync } from "fs";

const HERE = new URL("./", import.meta.url).pathname;
const SHOTS = HERE + "shots/";
if (!existsSync(SHOTS)) mkdirSync(SHOTS, { recursive: true });
const MOCK = readFileSync(HERE + "mock-tauri.js", "utf8");

function chromiumPath() {
  const base = process.env.PLAYWRIGHT_BROWSERS_PATH || "/opt/pw-browsers";
  try {
    const dir = readdirSync(base).find((d) => /^chromium-\d+$/.test(d));
    if (dir) return `${base}/${dir}/chrome-linux/chrome`;
  } catch {}
  return undefined;
}

const b = await chromium.launch({ executablePath: chromiumPath() });
const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
const errors = [];
p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
p.on("pageerror", (e) => errors.push("PAGEERROR: " + e.message));

await p.addInitScript(MOCK);
await p.goto("http://127.0.0.1:1420/", { waitUntil: "networkidle" });
await p.waitForTimeout(400);

// Open the Issues tab.
await p.getByRole("button", { name: "Issues" }).click();
await p.waitForTimeout(500);
await p.screenshot({ path: SHOTS + "issues-01-list.png" });

// The mock seeds findings across every severity; assert a few are rendered.
const criticalShown = await p.getByText("SQL injection (error-based)").count();
const xssShown = await p.getByText("Reflected XSS in search").count();

// Open the top finding's detail panel.
await p.getByText("SQL injection (error-based)").first().click();
await p.waitForTimeout(400);
await p.screenshot({ path: SHOTS + "issues-02-detail.png" });

console.log("screenshots ->", SHOTS);
console.log("critical row rendered:", criticalShown > 0);
console.log("xss row rendered:", xssShown > 0);
console.log("console/page errors:", errors.length);
for (const e of errors.slice(0, 20)) console.log("  -", e);
await b.close();
