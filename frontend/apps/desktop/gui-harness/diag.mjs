import { chromium } from "playwright";
import { readFileSync, readdirSync } from "fs";
const HERE = new URL("./", import.meta.url).pathname;
const MOCK = readFileSync(HERE + "mock-tauri.js", "utf8");
function cp(){const b=process.env.PLAYWRIGHT_BROWSERS_PATH||"/opt/pw-browsers";try{const d=readdirSync(b).find(x=>/^chromium-\d+$/.test(x));if(d)return `${b}/${d}/chrome-linux/chrome`;}catch{}return undefined;}
const b = await chromium.launch({ executablePath: cp() });
const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
await p.addInitScript(MOCK);
await p.goto("http://127.0.0.1:1420/", { waitUntil:"networkidle" });
await p.waitForTimeout(400);
for (const tab of ["Organizer","Scheduler"]) {
  await p.getByRole("button",{name:tab}).click();
  await p.waitForTimeout(300);
  const r = await p.evaluate(() => {
    const main = document.querySelector('main');
    const pane = main.querySelector('div[class*="row-start-1"]:not([style*="display: none"])') || main.querySelector('div');
    // find first grid header (uppercase tracking)
    const grid = main.querySelector('[style*="grid-template-columns"]');
    const bb = el => el ? (({x,width}) => ({x:Math.round(x),width:Math.round(width)}))(el.getBoundingClientRect()) : null;
    return {
      main: { cw: main.clientWidth, sw: main.scrollWidth, ...bb(main) },
      pane: pane ? { cw: pane.clientWidth, sw: pane.scrollWidth, ...bb(pane) } : null,
      grid: grid ? { cw: grid.clientWidth, sw: grid.scrollWidth, ...bb(grid) } : null,
    };
  });
  console.log(tab, JSON.stringify(r));
}
await b.close();
