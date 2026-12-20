// Website-screenshot driver. Runs the REAL React app (Vite dev server on
// :1420) in headless Chromium with the mocked Tauri backend (mock-tauri.js) +
// the site fixture extension (mock-site-ext.js), drives each tab into the
// required state, and captures <id>-light.png / <id>-dark.png into .site-shots/.
//
// The app is dark-only (fixed semantic color tokens, no theme mechanism), so
// the "light" variant is produced by a harness-injected stylesheet that remaps
// those exact tokens — no app source is touched, only presentation is recolored.
//
// Usage:  node gui-harness/shots-site.mjs [onlyId]
import { chromium } from "playwright";
import { readFileSync, readdirSync, mkdirSync, existsSync } from "fs";
import { fileURLToPath } from "url";

const HERE = fileURLToPath(new URL("./", import.meta.url));
const OUT = process.env.SITE_SHOTS_OUT || HERE + ".site-shots/";
const SITE_URL = process.env.SITE_SHOTS_URL || "http://127.0.0.1:1420/";
if (!existsSync(OUT)) mkdirSync(OUT, { recursive: true });
const MOCK = readFileSync(HERE + "mock-tauri.js", "utf8");
const EXT = readFileSync(HERE + "mock-site-ext.js", "utf8");
const ONLY = process.argv[2] || null;

function chromiumPath() {
  const base = process.env.PLAYWRIGHT_BROWSERS_PATH || "/opt/pw-browsers";
  try {
    const dir = readdirSync(base).find((d) => /^chromium-\d+$/.test(d));
    if (dir) return `${base}/${dir}/chrome-linux/chrome`;
  } catch {}
  return undefined;
}

// ---- Light theme: remap the app's semantic tokens -------------------------
const LIGHT = {
  "bg-0": "255 255 255",
  "bg-1": "247 249 251",
  "bg-2": "237 241 245",
  "bg-3": "214 221 229",
  "fg-0": "24 27 31",
  "fg-1": "74 82 92",
  "fg-2": "120 128 138",
  accent: "43 92 215",
  ok: "34 139 58",
  warn: "176 101 16",
  err: "211 42 55",
};
const COLOR_CLASSES = [
  "bg-accent", "bg-accent/10", "bg-accent/15", "bg-accent/20", "bg-accent/25", "bg-accent/30", "bg-accent/40",
  "bg-bg-0", "bg-bg-1", "bg-bg-2", "bg-bg-2/40", "bg-bg-2/60", "bg-bg-3",
  "bg-err", "bg-err/10", "bg-err/15", "bg-err/20", "bg-err/25", "bg-err/30",
  "bg-fg-2",
  "bg-ok", "bg-ok/10", "bg-ok/15", "bg-ok/20", "bg-ok/25", "bg-ok/30",
  "bg-warn", "bg-warn/10", "bg-warn/15", "bg-warn/20", "bg-warn/25", "bg-warn/30", "bg-warn/35", "bg-warn/40",
  "border-accent", "border-accent/40", "border-accent/50", "border-accent/60",
  "border-bg-2", "border-bg-3",
  "border-err/40", "border-err/50", "border-err/60",
  "border-fg-2",
  "border-ok/40", "border-ok/60",
  "border-warn/30", "border-warn/40", "border-warn/60",
  "divide-bg-3",
  "outline-accent", "ring-accent",
  "text-accent", "text-err", "text-fg-0", "text-fg-1", "text-fg-2", "text-ok", "text-warn",
];
function esc(cls) {
  return cls.replace("/", "\\/");
}
function propFor(prefix) {
  return { bg: "background-color", text: "color", border: "border-color", ring: "--tw-ring-color", outline: "outline-color" }[prefix];
}
function buildLightCss() {
  let css = "html,body,#root{background:#fbfcfe!important;color:#181b1f!important}";
  css += "::selection{background:#2b5cd7!important;color:#fff!important}";
  css += "::-webkit-scrollbar-track{background:#eef2f6}::-webkit-scrollbar-thumb{background:#c3ccd6}::-webkit-scrollbar-thumb:hover{background:#a9b4c0}";
  for (const cls of COLOR_CLASSES) {
    const [baseCls, op] = cls.split("/");
    const parts = baseCls.split("-");
    const prefix = parts[0];
    const token = parts.slice(1).join("-");
    const rgb = LIGHT[token];
    if (!rgb) continue;
    const color = op ? `rgb(${rgb} / ${Number(op) / 100})` : `rgb(${rgb})`;
    if (prefix === "divide") {
      css += `.${esc(cls)}>:not([hidden])~:not([hidden]){border-color:${color}!important}`;
      continue;
    }
    const prop = propFor(prefix);
    if (!prop) continue;
    css += `.${esc(cls)}{${prop}:${color}!important}`;
  }
  return css;
}
const LIGHT_CSS = buildLightCss();

// ---- Helpers --------------------------------------------------------------
async function tab(page, name) {
  await page.getByRole("button", { name, exact: true }).click();
  await page.waitForTimeout(350);
}
const DRAWER_WIDE = "try{localStorage.setItem('artemis.split.agent','0.4');}catch(e){}";

// ---- Screen definitions ---------------------------------------------------
// Each: { id, w?, h?, element?, init?, run }. run(page) reaches the state.
const SCREENS = [
  {
    id: "extensions",
    async run(page) {
      await tab(page, "Extensions");
      await page.waitForTimeout(600);
    },
  },
  {
    id: "proxy",
    async run(page) {
      await tab(page, "Proxy");
      await page.getByText("/api/products?id=1", { exact: false }).first().click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "repeater",
    async run(page) {
      await tab(page, "Repeater");
      await page.waitForTimeout(300);
      await page.getByRole("button", { name: "Send", exact: true }).click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "intruder",
    async run(page) {
      await tab(page, "Proxy");
      await page.getByText("/api/products?id=2", { exact: false }).first().click({ button: "right" });
      await page.waitForTimeout(300);
      await page.getByText("Send to Intruder", { exact: true }).filter({ visible: true }).click();
      await page.waitForTimeout(400);
      const raw = page.locator("textarea:visible").first();
      await raw.fill(
        "GET /api/user/§1001§ HTTP/1.1\nHost: app.example.com\nAccept: application/json\n\n",
      );
      await page.waitForTimeout(200);
      // Flip payload set 1 to a numeric range.
      const kind = page.locator('select:visible', { has: page.locator('option[value="numeric_range"]') }).first();
      try { await kind.selectOption("numeric_range"); } catch (e) { /* non-fatal */ }
      await page.waitForTimeout(200);
      await page.getByRole("button", { name: "Start attack" }).click();
      await page.waitForTimeout(700);
      // Select a result row so the request/response inspector fills in.
      await page.getByText("1337", { exact: true }).first().click();
      await page.waitForTimeout(400);
    },
  },
  {
    id: "sequencer",
    async run(page) {
      await tab(page, "Sequencer");
      const toks = [];
      for (let i = 1; i <= 20; i++) toks.push("0000" + i.toString(16).padStart(4, "0"));
      await page.getByPlaceholder("paste tokens, one per line").fill(toks.join("\n"));
      await page.waitForTimeout(250);
      await page.getByRole("button", { name: "Analyze" }).click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "decoder",
    async run(page) {
      await tab(page, "Decoder");
      await page.getByPlaceholder("Paste input here. Bytes as UTF-8 text.").fill("user=admin&role=1");
      await page.waitForTimeout(150);
      for (let i = 0; i < 3; i++) {
        await page.getByRole("button", { name: "Add step" }).click();
        await page.waitForTimeout(120);
      }
      const sel = page.locator("select:visible");
      await sel.nth(0).selectOption("url");
      await sel.nth(1).selectOption("encode");
      await sel.nth(2).selectOption("base64");
      await sel.nth(3).selectOption("encode");
      await sel.nth(4).selectOption("base64");
      await sel.nth(5).selectOption("decode");
      await page.waitForTimeout(500);
    },
  },
  {
    id: "comparer",
    async run(page) {
      await tab(page, "Comparer");
      const left =
        "HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store\nX-Request-Id: 7f3a9c21\n\n{\"ok\":true,\"items\":3}\n";
      const right =
        "HTTP/1.1 201 Created\nContent-Type: application/json\nCache-Control: no-store\nX-Request-Id: 9b2e81d4\n\n{\"ok\":true,\"items\":4}\n";
      const ta = page.getByPlaceholder("paste here…");
      await ta.nth(0).fill(left);
      await ta.nth(1).fill(right);
      await page.waitForTimeout(200);
      await page.getByRole("button", { name: "HTTP", exact: true }).click();
      await page.waitForTimeout(400);
    },
  },
  {
    id: "issues",
    async run(page) {
      await tab(page, "Issues");
      await page.waitForTimeout(400);
    },
  },
  {
    id: "finding",
    async run(page) {
      await tab(page, "Issues");
      await page.getByText("SQL injection (error-based)", { exact: false }).first().click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "crawl",
    h: 1180,
    async run(page) {
      await tab(page, "Crawl");
      await page.locator("textarea:visible").first().fill("https://app.example.com/\nhttps://app.example.com/login");
      await page.waitForTimeout(150);
      await page.getByRole("button", { name: "Crawl", exact: true }).last().click();
      await page.waitForTimeout(600);
    },
  },
  {
    id: "sitemap",
    h: 740,
    async run(page) {
      await tab(page, "Site Map");
      await page.waitForTimeout(500);
    },
  },
  {
    id: "collaborator",
    h: 940,
    async run(page) {
      await tab(page, "Collaborator");
      await page.getByRole("button", { name: "Generate payload" }).click();
      await page.waitForTimeout(300);
      await page.getByRole("button", { name: "Poll now" }).click();
      await page.waitForTimeout(400);
    },
  },
  {
    id: "sessions",
    h: 1200,
    async run(page) {
      await tab(page, "Sessions");
      await page.getByText("app.example.com (scanner+intruder)", { exact: false }).first().click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "scheduler",
    h: 820,
    async run(page) {
      await tab(page, "Scheduler");
      await page.waitForTimeout(500);
    },
  },
  {
    id: "workspace",
    element: 'section:has(h2:has-text("Workspace"))',
    async run(page) {
      await tab(page, "Settings");
      await page.getByPlaceholder("e.g. acme-corp Q3 engagement").fill("Acme Corp Q4 engagement");
      await page.getByPlaceholder("/path/to/engagement.artemis").first().fill("/exports/acme-corp-q4.artemis");
      await page.getByRole("button", { name: "Export workspace…" }).click();
      await page.waitForTimeout(300);
      await page.getByPlaceholder("/path/to/engagement.artemis").nth(1).fill("/imports/acme-corp-q3.artemis");
      await page.getByRole("button", { name: "Inspect" }).click();
      await page.waitForTimeout(400);
    },
  },
  {
    id: "gateway",
    element: 'section:has(h2:has-text("MCP gateway"))',
    async run(page) {
      await tab(page, "Settings");
      await page.getByRole("button", { name: "Start gateway" }).click();
      await page.waitForTimeout(500);
    },
  },
  {
    id: "copilot-turn",
    init: DRAWER_WIDE,
    async run(page) {
      await page.getByRole("button", { name: "Arti", exact: true }).click();
      await page.waitForTimeout(400);
      await page.getByPlaceholder(/Ask Arti/).fill(
        "Find the 500 on /search and test the user id endpoint for IDOR",
      );
      await page.getByRole("button", { name: "Send", exact: true }).click();
      await page.waitForTimeout(1700);
      await page.evaluate(() => {
        window.__MOCK_EMIT__("mcp-approval-pending", {
          id: "appr-1",
          tool: "intruder.launch",
          tier: "high",
          source: "agent",
          client: "copilot",
          args_preview: JSON.stringify(
            {
              scheme: "https",
              host: "app.example.com",
              port: 443,
              attack_type: "sniper",
              payload_sets: [{ kind: "numeric_range", start: 1000, end: 1100 }],
            },
            null,
            2,
          ),
        });
      });
      await page.waitForTimeout(500);
    },
  },
  {
    id: "copilot-projects",
    init: DRAWER_WIDE,
    async run(page) {
      await page.getByRole("button", { name: "Arti", exact: true }).click();
      await page.waitForTimeout(500);
      const proj = page.locator("select", { has: page.locator('option[value="__new__"]') }).first();
      await proj.selectOption("eng-acme");
      await page.waitForTimeout(500);
    },
  },
  {
    id: "copilot-settings",
    init: DRAWER_WIDE,
    h: 1150,
    async run(page) {
      await page.getByRole("button", { name: "Arti", exact: true }).click();
      await page.waitForTimeout(400);
      await page.getByLabel("Arti settings").click();
      await page.waitForTimeout(400);
      await page.getByRole("button", { name: "Verify integrity" }).click();
      await page.waitForTimeout(400);
      await page.getByRole("heading", { name: /Audit chain/ }).scrollIntoViewIfNeeded();
      await page.waitForTimeout(300);
    },
  },
  {
    id: "copilot-memory",
    init: DRAWER_WIDE,
    h: 1150,
    async run(page) {
      await page.getByRole("button", { name: "Arti", exact: true }).click();
      await page.waitForTimeout(400);
      await page.getByLabel("Arti settings").click();
      await page.waitForTimeout(400);
      await page.getByRole("heading", { name: /Memory & preferences/ }).scrollIntoViewIfNeeded();
      await page.waitForTimeout(300);
    },
  },
];

async function main() {
  const browser = await chromium.launch({ executablePath: chromiumPath() });
  const results = [];
  for (const theme of ["light", "dark"]) {
    const ctx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 2,
      colorScheme: theme,
    });
    await ctx.addInitScript(MOCK);
    await ctx.addInitScript(EXT);
    for (const s of SCREENS) {
      if (ONLY && s.id !== ONLY) continue;
      const page = await ctx.newPage();
      const errs = [];
      page.on("pageerror", (e) => errs.push("PAGEERROR: " + e.message));
      try {
        if (s.init) await page.addInitScript(s.init);
        // The app ships a real light theme; set the saved preference before load
        // so both the palette (main.tsx) and the header toggle glyph agree.
        if (theme === "light")
          await page.addInitScript(() => {
            try {
              localStorage.setItem("artemis.theme", "light");
            } catch (e) {
              void e;
            }
          });
        if (s.w || s.h) await page.setViewportSize({ width: s.w || 1440, height: s.h || 900 });
        await page.goto(SITE_URL, { waitUntil: "networkidle" });
        await page.waitForTimeout(400);
        await s.run(page);
        const file = `${OUT}${s.id}-${theme}.png`;
        if (s.element) {
          await page.locator(s.element).first().screenshot({ path: file });
        } else {
          await page.screenshot({ path: file });
        }
        results.push(`OK   ${s.id}-${theme}` + (errs.length ? `  (pageerrors: ${errs.length})` : ""));
      } catch (e) {
        results.push(`FAIL ${s.id}-${theme}: ${String(e).split("\n")[0]}`);
      } finally {
        await page.close();
      }
    }
    await ctx.close();
  }
  await browser.close();
  console.log("\n==== shots summary ====");
  for (const r of results) console.log(r);
}

main();
