import { chromium } from "playwright";
import { readFileSync, readdirSync, mkdirSync, existsSync } from "fs";
const HERE = new URL("./", import.meta.url).pathname;
const SHOTS = HERE + "shots/";
if (!existsSync(SHOTS)) mkdirSync(SHOTS, { recursive: true });
const MOCK = readFileSync(HERE + "mock-tauri.js", "utf8");
function cp(){const b=process.env.PLAYWRIGHT_BROWSERS_PATH||"/opt/pw-browsers";try{const d=readdirSync(b).find(x=>/^chromium-\d+$/.test(x));if(d)return `${b}/${d}/chrome-linux/chrome`;}catch{}return undefined;}
const b = await chromium.launch({ executablePath: cp() });
const p = await b.newPage({ viewport: { width: 1280, height: 900 } });
const errors=[]; p.on("console",m=>m.type()==="error"&&errors.push(m.text())); p.on("pageerror",e=>errors.push("PE: "+e.message));
await p.addInitScript(MOCK);
await p.goto("http://127.0.0.1:1420/", { waitUntil:"networkidle" });
await p.waitForTimeout(400);
await p.getByRole("button",{name:"Settings"}).click(); await p.waitForTimeout(500);
// scroll to the workspace panel
await p.evaluate(() => { const el=[...document.querySelectorAll('*')].find(n=>/Workspace/i.test(n.textContent||'')&&n.children.length<3); el&&el.scrollIntoView(); });
await p.waitForTimeout(300);
await p.screenshot({ path: SHOTS+"workspace-settings.png", fullPage: true });
console.log("errors:", errors.length); for(const e of errors.slice(0,10)) console.log("  -",e);
await b.close();
