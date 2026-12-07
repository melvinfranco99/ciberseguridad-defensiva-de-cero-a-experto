// Valida con el analizador real de Mermaid todos los diagramas de libro/*.md
import fs from 'node:fs';
import path from 'node:path';
import puppeteer from 'puppeteer-core';
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const bloques = [];
for (const f of fs.readdirSync(path.join(ROOT, 'libro')).filter((f) => f.endsWith('.md')).sort()) {
  const md = fs.readFileSync(path.join(ROOT, 'libro', f), 'utf8');
  for (const m of md.matchAll(/```mermaid\n([\s\S]*?)```/g)) bloques.push({ f, linea: md.slice(0, m.index).split('\n').length, codigo: m[1] });
}
const b = await puppeteer.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome-stable', args: ['--no-sandbox'] });
const p = await b.newPage();
await p.goto('file://' + path.join(ROOT, 'docs/libro/index.html'));
await p.addScriptTag({ path: path.join(ROOT, 'docs/assets/vendor/mermaid.min.js') });
const res = await p.evaluate(async (bloques) => {
  mermaid.initialize({ startOnLoad: false });
  const out = [];
  for (const x of bloques) { try { await mermaid.parse(x.codigo); } catch (e) { out.push(`${x.f}:${x.linea} → ${String(e.message || e).split('\n').slice(0, 3).join(' | ')}`); } }
  return out;
}, bloques);
console.log(`${bloques.length} diagramas, ${res.length} con errores`); res.forEach((r) => console.log(' ✗', r));
await b.close();
process.exit(res.length ? 1 : 0);
