// Captura una página de la web para revisión visual: node herramientas/captura-pagina.mjs <url> <salida.png> [claro|oscuro] [ancho] [alto] [scroll]
import puppeteer from 'puppeteer-core';
const [,, url, out, tema='claro', w='1440', h='900', scroll='0'] = process.argv;
const b = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome-stable', headless: true, args: ['--no-sandbox','--autoplay-policy=no-user-gesture-required'] });
const p = await b.newPage();
const errs=[]; p.on('console', m => { if (m.type()==='error') errs.push(m.text()); }); p.on('pageerror', e => errs.push(String(e)));
await p.setViewport({ width: +w, height: +h });
await p.evaluateOnNewDocument((t) => localStorage.setItem('cd-tema', t), tema);
await p.goto(url, { waitUntil: 'networkidle0' });
await new Promise(r => setTimeout(r, 1500));
if (+scroll) { await p.evaluate(y => { document.documentElement.style.scrollBehavior='auto'; window.scrollTo(0, y); }, +scroll); await new Promise(r => setTimeout(r, 500)); }
await p.screenshot({ path: out });
if (errs.length) console.log('ERRORES:', errs.join('\n'));
await b.close();
