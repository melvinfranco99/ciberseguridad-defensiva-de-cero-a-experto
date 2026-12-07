// Genera "capturas de pantalla" de terminal en SVG a partir de ficheros de texto.
// Formato de entrada (herramientas/capturas/term/NOMBRE.txt):
//   línea 1: título de la ventana  (p. ej. "analista@soc: ~")
//   línea 2: tipo de terminal: bash | powershell | cmd
//   resto  : contenido. Las líneas que empiezan por "$ ", "# ", "PS ...> " o "C:\...>" se pintan como comandos.
//   Puedes resaltar texto con [[rojo:texto]], [[verde:texto]], [[amarillo:texto]], [[azul:texto]].
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(ROOT, 'herramientas/capturas/term');
const OUT = path.join(ROOT, 'libro/capturas');
fs.mkdirSync(OUT, { recursive: true });

const THEMES = {
  bash: { bg: '#0d1117', fg: '#c9d1d9', prompt: '#3fb950', bar: '#21262d' },
  powershell: { bg: '#012456', fg: '#eeedf0', prompt: '#f9f1a5', bar: '#0b1a3a' },
  cmd: { bg: '#0c0c0c', fg: '#cccccc', prompt: '#ffffff', bar: '#1f1f1f' },
};
const COLORS = { rojo: '#ff7b72', verde: '#3fb950', amarillo: '#e3b341', azul: '#79c0ff', gris: '#8b949e', morado: '#d2a8ff' };

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function lineToTspans(line, theme) {
  // comandos
  let m;
  if ((m = line.match(/^(\$ |# )(.*)$/))) {
    return `<tspan fill="${theme.prompt}" font-weight="bold">${esc(m[1])}</tspan><tspan fill="#ffffff">${colorize(m[2])}</tspan>`;
  }
  if ((m = line.match(/^(PS [^>]*> |[A-Z]:\\[^>]*>)(.*)$/))) {
    return `<tspan fill="${theme.prompt}">${esc(m[1])}</tspan><tspan fill="#ffffff">${colorize(m[2])}</tspan>`;
  }
  return colorize(line);
}

function colorize(s) {
  const parts = [];
  let last = 0;
  const re = /\[\[(rojo|verde|amarillo|azul|gris|morado):(.*?)\]\]/g;
  let m;
  while ((m = re.exec(s))) {
    parts.push(esc(s.slice(last, m.index)));
    parts.push(`<tspan fill="${COLORS[m[1]]}">${esc(m[2])}</tspan>`);
    last = re.lastIndex;
  }
  parts.push(esc(s.slice(last)));
  return parts.join('');
}

function visibleLen(s) {
  return s.replace(/\[\[(?:rojo|verde|amarillo|azul|gris|morado):(.*?)\]\]/g, '$1').length;
}

function render(file) {
  const raw = fs.readFileSync(file, 'utf8').replace(/\t/g, '    ').replace(/\s+$/, '');
  const [title, kind, ...lines] = raw.split('\n');
  const theme = THEMES[kind.trim()] || THEMES.bash;
  const charW = 8.4, lineH = 19, padX = 18, padTop = 52, padBottom = 18;
  const maxLen = Math.max(60, ...lines.map(visibleLen));
  const width = Math.ceil(padX * 2 + maxLen * charW);
  const height = padTop + lines.length * lineH + padBottom;
  const body = lines
    .map((l, i) => `<text x="${padX}" y="${padTop + i * lineH + 12}" xml:space="preserve">${lineToTspans(l, theme)}</text>`)
    .join('\n');
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Captura de terminal: ${esc(title)}">
<defs><filter id="s" x="-5%" y="-5%" width="110%" height="115%"><feDropShadow dx="0" dy="4" stdDeviation="6" flood-opacity="0.35"/></filter></defs>
<rect x="4" y="4" width="${width - 8}" height="${height - 8}" rx="10" fill="${theme.bg}" filter="url(#s)"/>
<path d="M4 14 a10 10 0 0 1 10 -10 h${width - 28} a10 10 0 0 1 10 10 v20 h-${width - 8} z" fill="${theme.bar}"/>
<circle cx="24" cy="19" r="6" fill="#ff5f57"/><circle cx="44" cy="19" r="6" fill="#febc2e"/><circle cx="64" cy="19" r="6" fill="#28c840"/>
<text x="${width / 2}" y="23" text-anchor="middle" font-family="Segoe UI, Helvetica, Arial, sans-serif" font-size="12" fill="#8b949e">${esc(title)}</text>
<g font-family="'JetBrains Mono','Fira Code','DejaVu Sans Mono',Consolas,monospace" font-size="14" fill="${theme.fg}">
${body}
</g>
</svg>`;
  const name = path.basename(file, '.txt') + '.svg';
  fs.writeFileSync(path.join(OUT, name), svg);
  return name;
}

const files = fs.existsSync(SRC) ? fs.readdirSync(SRC).filter((f) => f.endsWith('.txt')) : [];
for (const f of files) console.log('captura:', render(path.join(SRC, f)));
