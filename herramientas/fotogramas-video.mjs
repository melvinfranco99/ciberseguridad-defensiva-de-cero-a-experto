import puppeteer from 'puppeteer-core';
const [,, id, tema, out, ...ts] = process.argv;
const b = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome-stable', args: ['--no-sandbox'] });
const p = await b.newPage(); const errs=[]; p.on('pageerror', e => errs.push(String(e))); p.on('console', m => m.type()==='error' && errs.push(m.text()));
await p.setViewport({ width: 1280, height: 900 });
await p.evaluateOnNewDocument(t => localStorage.setItem('cd-tema', t), tema);
await p.goto('file://' + process.cwd() + '/docs/videos.html#' + id, { waitUntil: 'networkidle0' });
const el = await p.$('.vr-lienzo');
let i = 0;
for (const t of ts) { await p.evaluate(t => { const r = window.__reproductor(); r.t = +t; r.render(+t); }, t); await new Promise(r => setTimeout(r, 80)); await el.screenshot({ path: out.replace('.png', `-${i++}.png`) }); }
if (errs.length) console.log(errs.join('\n'));
await b.close();
