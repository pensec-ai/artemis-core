// GUI Level 1 harness for the Sprint 5 Crawl + Collaborator tabs.
// Prereq: Vite dev server on :1420. Output -> shots/.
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

await p.getByRole("button", { name: "Crawl" }).click();
await p.waitForTimeout(400);
// Kick a crawl so the result table + discovery populate from the mock.
const crawlBtn = p.getByRole("button", { name: /^Crawl$/ }).last();
await crawlBtn.click().catch(() => {});
await p.waitForTimeout(500);
await p.screenshot({ path: SHOTS + "s5-crawl.png" });

await p.getByRole("button", { name: "Collaborator" }).click();
await p.waitForTimeout(400);
await p.getByRole("button", { name: /Generate/ }).first().click().catch(() => {});
await p.waitForTimeout(300);
await p.getByRole("button", { name: /Poll/ }).first().click().catch(() => {});
await p.waitForTimeout(400);
await p.screenshot({ path: SHOTS + "s5-collaborator.png" });

console.log("console/page errors:", errors.length);
for (const e of errors.slice(0, 20)) console.log("  -", e);
await b.close();
