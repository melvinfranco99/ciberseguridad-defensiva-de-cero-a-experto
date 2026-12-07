// Compila el libro (libro/*.md) en:
//   docs/libro/*.html            → versión web navegable (tema claro/oscuro)
//   docs/libro/completo.html     → libro en una sola página (base del PDF)
//   docs/assets/datos/libro.js   → metadatos, resúmenes y autoevaluaciones para la web
//   docs/descargas/*.pdf         → PDF (con --pdf)
// Uso: node herramientas/construir-libro.mjs [--pdf]
import fs from 'node:fs';
import path from 'node:path';
import { Marked } from 'marked';
import hljs from 'highlight.js';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(ROOT, 'libro');
const OUT = path.join(ROOT, 'docs/libro');
const DATOS = path.join(ROOT, 'docs/assets/datos');
const TITULO = 'Ciberseguridad defensiva: de cero a experto';
fs.mkdirSync(OUT, { recursive: true });
fs.mkdirSync(DATOS, { recursive: true });

// ---------- Estructura a partir del índice del prólogo ----------
const prologo = fs.readFileSync(path.join(SRC, '00-prologo.md'), 'utf8');
const partes = [{ nombre: 'Introducción', caps: ['00-prologo.md'] }];
for (const linea of prologo.split('\n')) {
  const p = linea.match(/^\*\*(Parte [IVX]+ — .+|Apéndices)\*\*\s*$/);
  if (p) { partes.push({ nombre: p[1], caps: [] }); continue; }
  const c = linea.match(/^(?:\d+\.|-)\s+\[.+?\]\(([\w-]+\.md)\)/);
  if (c && partes.length > 1) partes.at(-1).caps.push(c[1]);
}
const orden = partes.flatMap((p) => p.caps);
const faltan = fs.readdirSync(SRC).filter((f) => f.endsWith('.md') && !orden.includes(f));
if (faltan.length) console.warn('Capítulos fuera del índice:', faltan);

// ---------- Utilidades ----------
const slug = (s) => s.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/<[^>]+>/g, '')
  .replace(/&[a-z]+;/g, '').replace(/[^a-z0-9\s-]/g, '').trim().replace(/\s+/g, '-').replace(/-+/g, '-');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const html2txt = (s) => s.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
const LENG = { ps: 'powershell', ps1: 'powershell', sh: 'bash', shell: 'bash', console: 'bash', kql: 'sql', spl: 'bash', yml: 'yaml', tf: 'ini', hcl: 'ini', text: 'plaintext', txt: 'plaintext', yara: 'plaintext' };

function crearMarked(prefijo = '') {
  const ids = new Set();
  const titulos = [];
  const m = new Marked({ gfm: true });
  m.use({
    renderer: {
      code({ text, lang }) {
        const l = (lang || '').trim().split(/\s/)[0].toLowerCase();
        if (l === 'mermaid') return `<pre class="mermaid">${esc(text)}</pre>\n`;
        const real = LENG[l] || l;
        let cuerpo;
        try { cuerpo = real && hljs.getLanguage(real) ? hljs.highlight(text, { language: real }).value : esc(text); } catch { cuerpo = esc(text); }
        return `<pre><code class="hljs${l ? ' lang-' + l : ''}">${cuerpo}</code></pre>\n`;
      },
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        let id = prefijo + slug(html2txt(inner)) || 'seccion';
        while (ids.has(id)) id += '-2';
        ids.add(id);
        if (depth === 2 || depth === 3) titulos.push({ depth, id, texto: html2txt(inner) });
        return `<h${depth} id="${id}">${inner}</h${depth}>\n`;
      },
      image({ href, title, text }) {
        return `<img src="${href}" alt="${esc(text)}" loading="lazy"${title ? ` title="${esc(title)}"` : ''}>`;
      },
    },
  });
  return { m, titulos };
}

const CALLOUTS = [['💡', 'analogia'], ['📌', 'clave'], ['⚠️', 'aviso'], ['🧪', 'practica'], ['🔍', 'deteccion'], ['🛡️', 'defensa'], ['🎓', 'clave'], ['💰', 'clave']];
function postprocesar(html) {
  return html
    .replace(/<table>/g, '<div class="tabla"><table>').replace(/<\/table>/g, '</table></div>')
    .replace(/<blockquote>\s*<p>(\S+)/g, (t, em) => {
      const c = CALLOUTS.find(([e]) => em.startsWith(e));
      return c ? t.replace('<blockquote>', `<blockquote class="${c[1]}">`) : t;
    })
    .replace(/<p><strong>Nivel:<\/strong>/, '<p class="meta"><strong>Nivel:</strong>')
    .replace(/<p>(<img [^>]*alt="([^"]+)"[^>]*>)<\/p>/g, '<figure>$1<figcaption class="pie">$2</figcaption></figure>')
    .replace(/href="((?:\d\d|[A-E])-[\w-]+)\.md(#[^"]*)?"/g, 'href="$1.html$2"');
}

// ---------- Lectura de capítulos ----------
const caps = orden.map((archivo, i) => {
  const md = fs.readFileSync(path.join(SRC, archivo), 'utf8');
  const id = archivo.replace(/\.md$/, '');
  const titulo = (md.match(/^# (.+)$/m) || [, id])[1];
  const meta = md.match(/\*\*Nivel:\*\*\s*(.+?)\s*·\s*\*\*Tiempo estimado:\*\*\s*(.+?)\s*·\s*\*\*Certificaciones relacionadas:\*\*\s*(.+)/);
  const parte = partes.find((p) => p.caps.includes(archivo)).nombre;
  // Resumen
  const res = md.match(/## Resumen\n([\s\S]*?)\n## /);
  const resumen = res ? res[1].split('\n').filter((l) => l.startsWith('- ')).map((l) => l.slice(2).replace(/\*\*/g, '')) : [];
  // Autoevaluación: preguntas numeradas + soluciones numeradas dentro de <details>
  const auto = md.match(/## Autoevaluación\n([\s\S]*?)<details>[\s\S]*?<\/summary>([\s\S]*?)<\/details>/);
  let preguntas = [];
  if (auto) {
    const items = (t) => {
      const out = []; let cur = null;
      for (const l of t.split('\n')) {
        const m = l.match(/^(\d+)\.\s+(.*)/);
        if (m) { cur && out.push(cur); cur = m[2]; } else if (cur !== null && l.trim() && !/^\s*$/.test(l)) cur += ' ' + l.trim();
      }
      cur && out.push(cur); return out;
    };
    const q = items(auto[1]), a = items(auto[2]);
    preguntas = q.map((p, k) => ({ p: p.replace(/\*\*/g, ''), r: (a[k] || '').replace(/\*\*/g, '') }));
  }
  const num = /^\d\d/.test(id) ? String(parseInt(id, 10)) : id[0];
  return {
    archivo, id, num, titulo, parte, md, resumen, preguntas,
    nivel: meta ? meta[1] : '', tiempo: meta ? meta[2] : '', certs: meta ? meta[3].replace(/\*\*/g, '') : '',
    palabras: md.split(/\s+/).length,
  };
});

// ---------- Plantilla de página ----------
const barra = (raiz, activo) => `
<a class="saltar" href="#contenido">Saltar al contenido</a>
<header class="barra">
  <button class="btn-menu" aria-label="Abrir índice" onclick="document.querySelector('.indice')?.classList.toggle('abierto')">☰</button>
  <a class="marca" href="${raiz}index.html"><span class="escudo">🛡️</span><span class="nombre-largo">Ciberseguridad defensiva</span></a>
  <nav aria-label="Principal">
    <a href="${raiz}index.html"${activo === 'inicio' ? ' class="activo"' : ''}>Inicio</a>
    <a href="${raiz}libro/index.html"${activo === 'libro' ? ' class="activo"' : ''}>Libro</a>
    <a href="${raiz}videos.html"${activo === 'videos' ? ' class="activo"' : ''}>Vídeos</a>
    <a href="${raiz}interactivos.html"${activo === 'interactivos' ? ' class="activo"' : ''}>Interactivos</a>
    <a href="${raiz}practica.html"${activo === 'practica' ? ' class="activo"' : ''}>Ponte a prueba</a>
  </nav>
  <button class="btn-tema" type="button">🌙 Oscuro</button>
</header>`;

const cabeza = (titulo, raiz, extra = '') => `<!DOCTYPE html>
<html lang="es" data-tema="claro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(titulo)}</title>
<meta name="description" content="${esc(TITULO)}: libro profesional y gratuito de ciberseguridad defensiva (Blue Team).">
<link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🛡️</text></svg>">
<script src="${raiz}assets/js/tema.js"></script>
<link rel="stylesheet" href="${raiz}assets/estilo.css">
${extra}
</head>`;

function indiceLateral(actual) {
  return partes.map((p) => `<h4>${esc(p.nombre)}</h4>` + p.caps.map((a) => {
    const c = caps.find((x) => x.archivo === a);
    const etiqueta = c.num !== "0" ? `${c.num}. ` : "";
    const t = c.titulo.replace(/^(Capítulo \d+\.|Apéndice [A-E]\.)\s*/, '');
    return `<a href="${c.id}.html"${c.id === actual ? ' class="activo" aria-current="page"' : ''}>${etiqueta}${esc(t)}</a>`;
  }).join('')).join('');
}

const scriptsPagina = (raiz) => `
<div class="visor" onclick="this.classList.remove('abierto')"><img alt=""></div>
<script src="${raiz}assets/vendor/mermaid.min.js"></script>
<script src="${raiz}assets/js/libro.js"></script>`;

// ---------- Páginas de capítulo ----------
const videosPorCap = {}; // se rellena si existe docs/assets/datos/videos.js con "capitulos"
try {
  const v = fs.readFileSync(path.join(DATOS, 'videos.js'), 'utf8');
  const j = JSON.parse(v.replace(/^[^=]+=\s*/, '').replace(/;\s*$/, ''));
  for (const vid of j) for (const c of vid.capitulos || []) (videosPorCap[c] ||= []).push(vid);
} catch { /* aún no hay vídeos */ }

caps.forEach((c, i) => {
  const { m, titulos } = crearMarked();
  const cuerpo = postprocesar(m.parse(c.md));
  const ant = caps[i - 1], sig = caps[i + 1];
  const vids = videosPorCap[c.id] || [];
  const complemento = (c.preguntas.length || vids.length) ? `<div class="complemento">
    ${vids.map((v) => `<a class="btn secundario" href="../videos.html#${v.id}">🎬 Vídeo: ${esc(v.titulo)}</a>`).join('')}
    ${c.preguntas.length ? `<a class="btn secundario" href="../practica.html#${c.id}">🧠 Tarjetas de repaso (${c.preguntas.length})</a>` : ''}
  </div>` : '';
  const html = `${cabeza(`${html2txt(c.titulo)} · ${TITULO}`, '../')}
<body>
<div class="progreso"></div>
${barra('../', 'libro')}
<div class="libro">
  <aside class="indice" aria-label="Índice del libro">${indiceLateral(c.id)}</aside>
  <main class="contenido" id="contenido">
    <div class="chip">${esc(c.parte)}</div>
    ${cuerpo.replace(/(<\/h1>)/, `$1${complemento}`)}
    <nav class="anterior-siguiente" aria-label="Capítulos">
      ${ant ? `<a href="${ant.id}.html"><small>← Anterior</small>${esc(html2txt(ant.titulo))}</a>` : '<span></span>'}
      ${sig ? `<a class="sig" href="${sig.id}.html"><small>Siguiente →</small>${esc(html2txt(sig.titulo))}</a>` : ''}
    </nav>
  </main>
  <aside class="en-pagina" aria-label="En esta página"><h4>En esta página</h4>${titulos.filter((t) => t.depth === 2).map((t) => `<a href="#${t.id}">${esc(t.texto)}</a>`).join('')}</aside>
</div>
${scriptsPagina('../')}
</body></html>`;
  fs.writeFileSync(path.join(OUT, c.id + '.html'), html);
});

// ---------- Índice del libro ----------
const totalPal = caps.reduce((s, c) => s + c.palabras, 0);
fs.writeFileSync(path.join(OUT, 'index.html'), `${cabeza(`Índice · ${TITULO}`, '../')}
<body>
${barra('../', 'libro')}
<div class="libro">
  <aside class="indice" aria-label="Índice del libro">${indiceLateral('')}</aside>
  <main class="contenido" id="contenido">
    <h1>📘 ${TITULO}</h1>
    <p class="meta">${caps.length} capítulos y apéndices · ~${Math.round(totalPal / 1000)} 000 palabras · ${fs.readdirSync(path.join(SRC, 'img')).length} ilustraciones · ${fs.readdirSync(path.join(SRC, 'capturas')).length} capturas · nivel 🟢 → 🔴</p>
    <div class="complemento">
      <a class="btn primario" href="00-prologo.html">Empezar a leer →</a>
      <a class="btn secundario" href="../descargas/ciberseguridad-defensiva.pdf">⬇️ Descargar PDF</a>
      <a class="btn secundario" href="completo.html">📄 Todo en una página</a>
    </div>
    ${partes.map((p) => `<h2 id="${slug(p.nombre)}">${esc(p.nombre)}</h2><div class="tabla"><table><thead><tr><th>Capítulo</th><th>Nivel</th><th>Tiempo</th></tr></thead><tbody>${p.caps.map((a) => {
      const c = caps.find((x) => x.archivo === a);
      return `<tr><td><a href="${c.id}.html">${esc(html2txt(c.titulo))}</a></td><td>${esc(c.nivel)}</td><td>${esc(c.tiempo)}</td></tr>`;
    }).join('')}</tbody></table></div>`).join('')}
  </main>
</div>
${scriptsPagina('../')}
</body></html>`);

// ---------- Libro completo en una página (para PDF) ----------
const completo = caps.map((c) => {
  const { m } = crearMarked(c.id + '--');
  return `<section class="capitulo" id="${c.id}">${postprocesar(m.parse(c.md)).replace(/href="((?:\d\d|[A-E])-[\w-]+)\.html(#[^"]*)?"/g, 'href="#$1"')}</section>`;
}).join('\n');
const portada = `<section class="portada">
  <div class="escudo-grande">🛡️</div>
  <h1>Ciberseguridad defensiva</h1>
  <p class="sub">De cero a experto</p>
  <p class="desc">Sistemas · Redes · Telecomunicaciones · Active Directory · Linux · Cloud (AWS, Azure, Microsoft 365, GCP) · Inteligencia artificial · SOC · Respuesta a incidentes · Forense · GRC</p>
  <p class="ed">Edición ${new Date().getFullYear()}</p>
</section>`;
const indicePdf = `<section class="toc"><h1>Índice</h1>${partes.map((p) => `<h3>${esc(p.nombre)}</h3><ol>${p.caps.map((a) => { const c = caps.find((x) => x.archivo === a); return `<li><a href="#${c.id}">${esc(html2txt(c.titulo))}</a></li>`; }).join('')}</ol>`).join('')}</section>`;
fs.writeFileSync(path.join(OUT, 'completo.html'), `${cabeza(TITULO, '../', `<style>
  .contenido { max-width: 900px; margin: 0 auto; }
  .portada { min-height: 92vh; display: flex; flex-direction: column; justify-content: center; align-items: center; text-align: center; background: linear-gradient(135deg,#0b1120,#1d4ed8 60%,#0f766e); color: #fff; border-radius: 18px; padding: 40px; margin-bottom: 30px; }
  .portada h1 { font-size: 3.4rem; margin: 0; color: #fff; } .portada .sub { font-size: 1.8rem; margin: .2em 0 1em; opacity: .95; }
  .portada .escudo-grande { font-size: 6rem; } .portada .desc { max-width: 640px; opacity: .9; } .portada .ed { margin-top: 3em; opacity: .7; }
  .toc ol { columns: 1; } .toc a { text-decoration: none; } .toc h3 { margin-bottom: .2em; }
  @media print {
    html { --fondo: #fff; } body { background: #fff; font-size: 11pt; }
    .contenido { max-width: none; padding: 0; }
    .portada { min-height: 25cm; break-after: page; border-radius: 0; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .toc, .capitulo { break-after: page; }
    .capitulo > h1 { break-before: page; }
    pre, .tabla, figure, blockquote, img { break-inside: avoid; }
    h2, h3 { break-after: avoid; }
    pre { white-space: pre-wrap; word-break: break-word; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .tabla { overflow: visible; } table { font-size: 9pt; width: 100%; }
    td, th { overflow-wrap: anywhere; padding: 5px 7px !important; }
    pre, pre code { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 8.6pt; }
    td code, li code, p code { overflow-wrap: anywhere; }
    .portada { min-height: 25.4cm; }
    .toc ol { list-style: none; padding-left: 0; } .toc li { margin: 2px 0; }
    blockquote, th, code { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    details > *:not(summary) { display: block; }
    a { color: inherit; text-decoration: none; }
  }
</style>`)}
<body>
${barra('../', 'libro')}
<main class="contenido" id="contenido">${portada}${indicePdf}${completo}</main>
${scriptsPagina('../')}
</body></html>`);

// ---------- Recursos ----------
for (const dir of ['img', 'capturas']) {
  fs.mkdirSync(path.join(OUT, dir), { recursive: true });
  for (const f of fs.readdirSync(path.join(SRC, dir))) fs.copyFileSync(path.join(SRC, dir, f), path.join(OUT, dir, f));
}
const datos = {
  titulo: TITULO,
  partes: partes.map((p) => ({ nombre: p.nombre, caps: p.caps.map((a) => a.replace(/\.md$/, '')) })),
  capitulos: caps.map(({ id, num, titulo, parte, nivel, tiempo, certs, resumen, preguntas, palabras }) => ({ id, num, titulo, parte, nivel, tiempo, certs, resumen, preguntas, palabras })),
};
fs.writeFileSync(path.join(DATOS, 'libro.js'), 'window.LIBRO = ' + JSON.stringify(datos) + ';\n');
console.log(`Libro web: ${caps.length} páginas, ${totalPal} palabras, ${caps.reduce((s, c) => s + c.preguntas.length, 0)} preguntas de repaso.`);

// ---------- PDF ----------
if (process.argv.includes('--pdf')) {
  const { default: puppeteer } = await import('puppeteer-core');
  const browser = await puppeteer.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome-stable', headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  await page.goto('file://' + path.join(OUT, 'completo.html'), { waitUntil: 'networkidle0', timeout: 0 });
  await page.evaluate(() => { document.documentElement.setAttribute('data-tema', 'claro'); document.querySelectorAll('details').forEach((d) => (d.open = true)); });
  await page.waitForFunction(() => window.__mermaidListo === true, { timeout: 180000 });
  await page.emulateMediaType('print');
  // Ajusta los diagramas Mermaid al tamaño de una página A4 (ancho útil ≈ 660 px, alto ≈ 820 px)
  await page.evaluate(() => {
    const maxW = 650, maxH = 800;
    document.querySelectorAll('pre.mermaid svg').forEach((svg) => {
      const vb = svg.viewBox && svg.viewBox.baseVal;
      if (!vb || !vb.width) return;
      let w = Math.min(maxW, vb.width), h = (w * vb.height) / vb.width;
      if (h > maxH) { h = maxH; w = (h * vb.width) / vb.height; }
      svg.style.maxWidth = 'none'; svg.style.width = w + 'px'; svg.style.height = h + 'px';
      svg.setAttribute('width', w); svg.setAttribute('height', h);
    });
  });
  fs.mkdirSync(path.join(ROOT, 'docs/descargas'), { recursive: true });
  const destino = path.join(ROOT, 'docs/descargas/ciberseguridad-defensiva.pdf');
  await page.pdf({
    path: destino, format: 'A4', printBackground: true, timeout: 0,
    margin: { top: '18mm', bottom: '18mm', left: '16mm', right: '16mm' },
    displayHeaderFooter: true,
    headerTemplate: `<div style="font:8px Helvetica,Arial;color:#94a3b8;width:100%;text-align:right;padding-right:16mm">${TITULO}</div>`,
    footerTemplate: '<div style="font:9px Helvetica,Arial;color:#64748b;width:100%;text-align:center"><span class="pageNumber"></span> / <span class="totalPages"></span></div>',
  });
  await browser.close();
  console.log('PDF:', destino, (fs.statSync(destino).size / 1e6).toFixed(1), 'MB');
}
