// Renderiza las recreaciones de interfaces gráficas (herramientas/capturas/gui/*.html) a PNG
// usando Chrome sin cabeza. Cada HTML puede fijar su tamaño con <meta name="viewport" content="width=1280,height=720">.
import fs from 'node:fs';
import path from 'node:path';
import puppeteer from 'puppeteer-core';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(ROOT, 'herramientas/capturas/gui');
const OUT = path.join(ROOT, 'libro/capturas');
const CHROME = process.env.CHROME || '/usr/bin/google-chrome-stable';
const solo = process.argv[2];

const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ['--no-sandbox', '--font-render-hinting=none'] });
const page = await browser.newPage();
for (const f of fs.readdirSync(SRC).filter((f) => f.endsWith('.html') && !f.startsWith('_'))) {
  if (solo && !f.includes(solo)) continue;
  const html = fs.readFileSync(path.join(SRC, f), 'utf8');
  const m = html.match(/content="width=(\d+),height=(\d+)"/);
  const [w, h] = m ? [+m[1], +m[2]] : [1280, 720];
  await page.setViewport({ width: w, height: h, deviceScaleFactor: 1.5 });
  await page.goto('file://' + path.join(SRC, f), { waitUntil: 'networkidle0' });
  const out = path.join(OUT, f.replace(/\.html$/, '.png'));
  await page.screenshot({ path: out, clip: { x: 0, y: 0, width: w, height: h } });
  console.log('gui:', path.basename(out));
}
await browser.close();
