/* Motor de vídeo explicativo: escenas animadas sincronizadas con narración.
 * Cada fotograma es una función pura del tiempo t (segundos), de modo que avanzar, retroceder
 * o exportar a MP4 fotograma a fotograma da exactamente el mismo resultado.
 * Datos: window.VIDEOS (generado por herramientas/generar-videos.py). */
(function () {
  'use strict';
  var W = 1280, H = 720;
  var clamp = function (x, a, b) { return Math.max(a, Math.min(b, x)); };
  var suave = function (x) { x = clamp(x, 0, 1); return 1 - Math.pow(1 - x, 3); };            // ease-out cúbica
  var rebote = function (x) { x = clamp(x, 0, 1); var c = 1.70158; return 1 + (c + 1) * Math.pow(x - 1, 3) + c * Math.pow(x - 1, 2); };
  var prog = function (t, t0, d) { return clamp((t - t0) / (d || 0.6), 0, 1); };
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function aparecer(e, p, dx, dy, escala) {
    e.style.opacity = p;
    var tr = 'translate(' + ((1 - p) * (dx || 0)) + 'px,' + ((1 - p) * (dy == null ? 24 : dy)) + 'px)';
    if (escala) tr += ' scale(' + (escala + (1 - escala) * p) + ')';
    e.style.transform = tr;
    e.style.visibility = p <= 0 ? 'hidden' : 'visible';
  }
  function fmt(s) { s = Math.max(0, Math.floor(s)); return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2); }
  function iconoHTML(i) { return /^\d$/.test(String(i)) ? '<span class="vr-num">' + i + '</span>' : esc(i); }
  // Pasos con contenido visual (los que solo narran no añaden elementos)
  function visibles(esc_, campo) { return esc_.pasos.filter(function (p) { return p[campo] != null; }); }

  /* ---------------- Constructores de escena ---------------- */
  var ESCENAS = {
    portada: function (s) {
      var r = el('div', 'vr-portada');
      var fondo = el('div', 'vr-orbitas', '<i></i><i></i><i></i>');
      var ic = el('div', 'vr-portada-icono', esc(s.icono || '🛡️'));
      var ti = el('h2', 'vr-portada-titulo', esc(s.titulo));
      var su = el('p', 'vr-portada-sub', esc(s.subtitulo || ''));
      r.append(fondo, ic, ti, su);
      return { el: r, render: function (t) {
        aparecer(ic, rebote(prog(t, s.ini + 0.1, 0.8)), 0, 0, 0.3);
        aparecer(ti, suave(prog(t, s.ini + 0.45, 0.7)), 0, 30);
        aparecer(su, suave(prog(t, s.ini + 0.8, 0.7)), 0, 30);
        fondo.style.transform = 'rotate(' + (t * 6) + 'deg)';
      } };
    },

    idea: function (s) {
      var r = el('div', 'vr-idea');
      var ps = visibles(s, 'icono');
      var paneles = ps.map(function (p) {
        var d = el('div', 'vr-idea-panel');
        d.innerHTML = '<div class="vr-idea-icono">' + iconoHTML(p.icono) + '</div><div class="vr-idea-texto">' + esc(p.texto) + '</div>' + (p.detalle ? '<div class="vr-idea-detalle">' + esc(p.detalle) + '</div>' : '');
        r.appendChild(d); return d;
      });
      var puntos = el('div', 'vr-idea-puntos', ps.map(function () { return '<b></b>'; }).join(''));
      if (ps.length > 1) r.appendChild(puntos);
      return { el: r, render: function (t) {
        paneles.forEach(function (d, i) {
          var ini = ps[i].t - 0.15, sig = ps[i + 1] ? ps[i + 1].t - 0.15 : 1e9;
          var pin = suave(prog(t, ini, 0.6)), pout = suave(prog(t, sig, 0.45));
          d.style.opacity = pin * (1 - pout);
          d.style.visibility = pin * (1 - pout) <= 0 ? 'hidden' : 'visible';
          d.style.transform = 'translateX(' + ((1 - pin) * 60 - pout * 60) + 'px)';
          var ico = d.firstChild; ico.style.transform = 'scale(' + (0.6 + 0.4 * rebote(prog(t, ini, 0.8))) + ') translateY(' + (Math.sin(t * 1.6) * 6) + 'px)';
          puntos.children[i] && puntos.children[i].classList.toggle('on', t >= ini);
        });
      } };
    },

    tarjetas: function (s) {
      var r = el('div', 'vr-tarjetas');
      var ps = visibles(s, 'icono');
      r.style.setProperty('--n', ps.length);
      var cards = ps.map(function (p) {
        var c = el('div', 'vr-tarjeta c-' + (p.color || 'azul'));
        c.innerHTML = '<div class="vr-tarjeta-icono">' + iconoHTML(p.icono) + '</div><div class="vr-tarjeta-texto">' + esc(p.texto) + '</div>' + (p.detalle ? '<div class="vr-tarjeta-detalle">' + esc(p.detalle) + '</div>' : '');
        r.appendChild(c); return c;
      });
      var final = s.pasos.filter(function (p) { return p.icono == null; }).map(function (p) { return p.t; })[0];
      return { el: r, render: function (t) {
        cards.forEach(function (c, i) {
          var p = prog(t, ps[i].t - 0.1, 0.7);
          aparecer(c, suave(p), 0, 40, 0.85);
          var activa = t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t) && !(final && t >= final);
          c.classList.toggle('activa', activa);
          if (final && t >= final) c.style.transform += ' translateY(' + (Math.sin((t - final) * 3 + i) * 4) + 'px)';
        });
      } };
    },

    puntos: function (s) {
      var r = el('div', 'vr-puntos');
      var ps = visibles(s, 'texto');
      var filas = ps.map(function (p) {
        var f = el('div', 'vr-punto');
        f.innerHTML = '<div class="vr-punto-icono">' + iconoHTML(p.icono || '•') + '</div><div><div class="vr-punto-texto">' + esc(p.texto) + '</div>' + (p.detalle ? '<div class="vr-punto-detalle">' + esc(p.detalle) + '</div>' : '') + '</div>';
        r.appendChild(f); return f;
      });
      return { el: r, render: function (t) {
        filas.forEach(function (f, i) {
          aparecer(f, suave(prog(t, ps[i].t - 0.1, 0.6)), -60, 0);
          f.classList.toggle('activa', t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t));
        });
      } };
    },

    capas: function (s) {
      var r = el('div', 'vr-capas');
      var ps = visibles(s, 'texto');
      var barras = ps.map(function (p, i) {
        var b = el('div', 'vr-capa c-' + (p.color || 'azul'));
        b.innerHTML = '<span class="vr-capa-texto">' + esc(p.texto) + '</span>' + (p.detalle ? '<span class="vr-capa-detalle">' + esc(p.detalle) + '</span>' : '');
        b.style.width = (62 + 38 * (i / Math.max(1, ps.length - 1))) + '%';
        r.appendChild(b); return b;
      });
      return { el: r, render: function (t) {
        barras.forEach(function (b, i) {
          aparecer(b, suave(prog(t, ps[i].t - 0.1, 0.6)), -120, 0);
          b.classList.toggle('activa', t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t));
        });
      } };
    },

    flujo: function (s) {
      var r = el('div', 'vr-flujo');
      var ps = visibles(s, 'texto');
      var n = ps.length, x0 = 110, x1 = W - 110, y = 330;
      var paso = n > 1 ? (x1 - x0) / (n - 1) : 0;
      var flechas = [], nodos = [];
      ps.forEach(function (p, i) {
        var x = n > 1 ? x0 + paso * i : W / 2;
        if (i > 0) {
          var f = el('div', 'vr-flecha');
          f.style.left = (x - paso + 62) + 'px'; f.style.top = y + 'px'; f.style.width = (paso - 124) + 'px';
          var dot = el('div', 'vr-paquete'); f.appendChild(dot);
          r.appendChild(f); flechas.push({ f: f, dot: dot });
        }
        var nd = el('div', 'vr-nodo');
        nd.style.left = x + 'px'; nd.style.top = y + 'px';
        nd.innerHTML = '<div class="vr-nodo-icono">' + iconoHTML(p.icono || '•') + '</div><div class="vr-nodo-texto">' + esc(p.texto) + '</div>';
        r.appendChild(nd); nodos.push(nd);
      });
      var tFin = ps.length ? ps[ps.length - 1].t + 1.2 : 0;
      return { el: r, render: function (t) {
        nodos.forEach(function (nd, i) {
          var t0 = ps[i].t + (i ? 0.35 : -0.1);
          var p = rebote(prog(t, t0, 0.6));
          nd.style.opacity = clamp(p, 0, 1); nd.style.visibility = p <= 0 ? 'hidden' : 'visible';
          nd.style.transform = 'translate(-50%,-50%) scale(' + (0.4 + 0.6 * p) + ')';
          nd.classList.toggle('activa', t >= t0 && (!ps[i + 1] || t < ps[i + 1].t + 0.35));
        });
        flechas.forEach(function (o, k) {
          var t0 = ps[k + 1].t - 0.2, p = suave(prog(t, t0, 0.55));
          o.f.style.opacity = p > 0 ? 1 : 0; o.f.style.setProperty('--p', p);
          // paquete: viaja al dibujarse y, al final, recorre la cadena en bucle
          var q = prog(t, t0, 0.55), visible = q > 0 && q < 1;
          if (t > tFin) { var ciclo = ((t - tFin) / 0.9) % (flechas.length + 1.5); q = ciclo - k; visible = q > 0 && q < 1; }
          o.dot.style.opacity = visible ? 1 : 0; o.dot.style.left = (clamp(q, 0, 1) * 100) + '%';
        });
      } };
    },

    secuencia: function (s) {
      var r = el('div', 'vr-secuencia');
      var actores = s.actores || [];
      var na = actores.length, margen = na > 2 ? 190 : 300;
      var xs = actores.map(function (_, i) { return na > 1 ? margen + (W - 2 * margen) * i / (na - 1) : W / 2; });
      var cabs = actores.map(function (a, i) {
        var c = el('div', 'vr-actor', '<div class="vr-actor-icono">' + esc(a.icono) + '</div><div class="vr-actor-texto">' + esc(a.texto) + '</div>');
        c.style.left = xs[i] + 'px';
        var l = el('div', 'vr-vida'); l.style.left = xs[i] + 'px';
        r.append(l, c); return { c: c, l: l };
      });
      var ps = visibles(s, 'de');
      var dy = Math.min(106, 340 / Math.max(1, ps.length));
      var msgs = ps.map(function (p, i) {
        var a = xs[p.de], b = xs[p.a], izq = Math.min(a, b);
        var m = el('div', 'vr-mensaje' + (b < a ? ' inversa' : ''));
        m.style.left = (izq + 14) + 'px'; m.style.width = (Math.abs(b - a) - 28) + 'px'; m.style.top = (282 + i * dy) + 'px';
        m.innerHTML = '<div class="vr-mensaje-texto">' + esc(p.texto) + '</div><div class="vr-mensaje-linea"></div><div class="vr-paquete"></div>';
        r.appendChild(m); return m;
      });
      return { el: r, render: function (t) {
        cabs.forEach(function (o, i) {
          var p = suave(prog(t, s.ini + 0.15 + i * 0.15, 0.6));
          aparecer(o.c, p, 0, -30); o.l.style.opacity = p; o.l.style.transform = 'scaleY(' + p + ')';
        });
        msgs.forEach(function (m, i) {
          var t0 = ps[i].t - 0.1, p = suave(prog(t, t0, 0.8));
          m.style.opacity = p > 0 ? 1 : 0; m.style.visibility = p > 0 ? 'visible' : 'hidden';
          m.style.setProperty('--p', p);
          var dot = m.lastChild, q = prog(t, t0, 0.8);
          dot.style.opacity = q > 0 && q < 1 ? 1 : 0;
          dot.style.left = (m.classList.contains('inversa') ? (1 - q) : q) * 100 + '%';
          m.firstChild.style.opacity = suave(prog(t, t0 + 0.35, 0.5));
          m.classList.toggle('activa', t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t));
        });
      } };
    },

    comparar: function (s) {
      var r = el('div', 'vr-comparar');
      var cols = [s.izquierda || {}, s.derecha || {}].map(function (c) {
        var d = el('div', 'vr-col c-' + (c.color || 'azul'));
        d.innerHTML = '<div class="vr-col-titulo">' + esc(c.titulo || '') + '</div><div class="vr-col-items"></div>';
        r.appendChild(d); return d;
      });
      var ps = visibles(s, 'lado');
      var items = ps.map(function (p) {
        var it = el('div', 'vr-col-item', esc(p.texto));
        cols[p.lado === 'der' ? 1 : 0].lastChild.appendChild(it); return it;
      });
      var vs = el('div', 'vr-vs', 'vs'); r.appendChild(vs);
      return { el: r, render: function (t) {
        cols.forEach(function (c, i) { aparecer(c, suave(prog(t, s.ini + 0.1 + i * 0.2, 0.6)), 0, 30); });
        aparecer(vs, rebote(prog(t, s.ini + 0.5, 0.6)), 0, 0, 0.2);
        items.forEach(function (it, i) {
          aparecer(it, suave(prog(t, ps[i].t - 0.1, 0.55)), ps[i].lado === 'der' ? 60 : -60, 0);
          it.classList.toggle('activa', t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t));
        });
      } };
    },

    cronologia: function (s) {
      var r = el('div', 'vr-crono');
      var linea = el('div', 'vr-crono-linea'); r.appendChild(linea);
      var ps = visibles(s, 'texto');
      var alto = Math.min(98, 470 / Math.max(1, ps.length));
      var filas = ps.map(function (p, i) {
        var f = el('div', 'vr-evento c-' + (p.color || 'azul'));
        f.style.top = (150 + i * alto) + 'px';
        f.innerHTML = '<div class="vr-evento-hora">' + esc(p.hora || '') + '</div><div class="vr-evento-icono">' + iconoHTML(p.icono || '•') + '</div><div class="vr-evento-texto">' + esc(p.texto) + '</div>';
        r.appendChild(f); return f;
      });
      return { el: r, render: function (t) {
        var ultimo = ps.length ? ps[ps.length - 1].t + 0.6 : s.ini;
        linea.style.height = (Math.max(0, Math.min(1, (t - s.ini) / Math.max(1, ultimo - s.ini))) * (ps.length * alto - 20)) + 'px';
        filas.forEach(function (f, i) {
          aparecer(f, suave(prog(t, ps[i].t - 0.1, 0.6)), 50, 0);
          f.classList.toggle('activa', t >= ps[i].t && (!ps[i + 1] || t < ps[i + 1].t));
        });
      } };
    },

    terminal: function (s) {
      var r = el('div', 'vr-terminal');
      r.innerHTML = '<div class="vr-term-barra"><i></i><i></i><i></i><span>defensor@lab: ~</span></div><pre class="vr-term-cuerpo"></pre>';
      var cuerpo = r.lastChild;
      var cmds = visibles(s, 'linea');
      return { el: r, render: function (t) {
        aparecer(r, suave(prog(t, s.ini + 0.05, 0.5)), 0, 30);
        var lineas = [];
        cmds.forEach(function (c) {
          if (t < c.t - 0.05) return;
          var n = Math.floor((t - c.t + 0.05) * 32);
          var escrito = c.linea.slice(0, n);
          var completo = n >= c.linea.length;
          lineas.push('<span class="p">$</span> ' + esc(escrito) + (!completo ? '<span class="cursor">▌</span>' : ''));
          if (completo) {
            var tl = c.t + c.linea.length / 32 + 0.25;
            (c.salida || []).forEach(function (o, k) { if (t >= tl + k * 0.18) lineas.push('<span class="o">' + esc(o) + '</span>'); });
          }
        });
        var ultimo = cmds[cmds.length - 1];
        if (!ultimo || (t > ultimo.t + ultimo.linea.length / 32 + 0.3 + (ultimo.salida || []).length * 0.18))
          lineas.push('<span class="p">$</span> ' + (Math.floor(t * 2) % 2 ? '<span class="cursor">▌</span>' : ''));
        cuerpo.innerHTML = lineas.slice(-13).join('\n');
      } };
    },

    cierre: function (s, video) {
      var r = el('div', 'vr-cierre');
      var lista = el('div', 'vr-cierre-lista');
      var items = (s.puntos || []).map(function (p) { var d = el('div', 'vr-cierre-item', '<span>✓</span>' + esc(p)); lista.appendChild(d); return d; });
      var caps = (video.capitulos || []).slice(0, 3);
      var enlace = el('div', 'vr-cierre-enlace', caps.length ? '📘 En el libro: ' + caps.map(function (c) { return '<a href="libro/' + c + '.html" target="_top">cap. ' + esc(String(parseInt(c, 10))) + '</a>'; }).join(' · ') : '');
      r.append(lista, enlace);
      var t0 = s.pasos[0] ? s.pasos[0].t : s.ini, t1 = Math.max(t0 + 2, s.fin - 2.5);
      return { el: r, render: function (t) {
        items.forEach(function (d, i) {
          var ti = t0 + (t1 - t0) * (i / Math.max(1, items.length)) * 0.85;
          aparecer(d, suave(prog(t, ti, 0.6)), -40, 0);
          d.firstChild.style.transform = 'scale(' + rebote(prog(t, ti + 0.2, 0.6)) + ')';
        });
        aparecer(enlace, suave(prog(t, t1 - 0.5, 0.8)), 0, 20);
      } };
    },
  };

  /* ---------------- Reproductor ---------------- */
  function Reproductor(contenedor, video, opciones) {
    this.v = video; this.op = opciones || {};
    this.c = contenedor; this.t = 0; this.subs = true; this.idx = -1;
    this.construir();
  }
  Reproductor.prototype.construir = function () {
    var self = this, v = this.v;
    this.c.innerHTML = '';
    var marco = this.marco = el('div', 'vr');
    var esc_ = this.escenario = el('div', 'vr-escenario');
    esc_.setAttribute('role', 'img'); esc_.setAttribute('aria-label', 'Animación: ' + v.titulo);
    var fondo = el('div', 'vr-fondo'); esc_.appendChild(fondo);
    this.escenas = v.escenas.map(function (s) {
      var f = (ESCENAS[s.tipo] || ESCENAS.idea)(s, v);
      var caja = el('div', 'vr-escena e-' + s.tipo);
      if (s.tipo !== 'portada') caja.appendChild(el('h3', 'vr-titulo-escena', esc(s.titulo || '')));
      caja.appendChild(f.el); esc_.appendChild(caja);
      return { s: s, caja: caja, render: f.render };
    });
    this.cab = el('div', 'vr-cabecera', '<span class="vr-marca">🛡️ Ciberseguridad defensiva</span><span class="vr-contador"></span>');
    this.sub = el('div', 'vr-subtitulo');
    this.barraT = el('div', 'vr-barra-tiempo');
    esc_.append(this.cab, this.sub, this.barraT);
    var portadaPlay = this.portadaPlay = el('button', 'vr-play-grande', '<span>▶</span>');
    portadaPlay.setAttribute('aria-label', 'Reproducir vídeo');
    portadaPlay.onclick = function () { self.alternar(); };
    esc_.addEventListener('click', function (e) { if (!e.target.closest('a,button')) self.alternar(); });
    var lienzo = this.lienzo = el('div', 'vr-lienzo'); lienzo.append(esc_, portadaPlay);
    // Controles
    var ctl = el('div', 'vr-controles');
    ctl.innerHTML =
      '<button class="vr-b" data-a="play" aria-label="Reproducir">▶</button>' +
      '<button class="vr-b" data-a="ant" aria-label="Escena anterior">⏮</button>' +
      '<button class="vr-b" data-a="sig" aria-label="Escena siguiente">⏭</button>' +
      '<span class="vr-tiempo">0:00 / ' + fmt(v.duracion) + '</span>' +
      '<div class="vr-progreso"><div class="vr-marcas">' + v.escenas.map(function (s) { return '<i style="left:' + (100 * s.ini / v.duracion) + '%" title="' + esc(s.titulo || '') + '"></i>'; }).join('') + '</div>' +
      '<input type="range" min="0" max="' + v.duracion + '" step="0.05" value="0" aria-label="Posición del vídeo"></div>' +
      '<button class="vr-b on" data-a="cc" aria-label="Subtítulos" aria-pressed="true">CC</button>' +
      '<select class="vr-vel" aria-label="Velocidad"><option value="0.75">0,75×</option><option value="1" selected>1×</option><option value="1.25">1,25×</option><option value="1.5">1,5×</option></select>' +
      '<button class="vr-b" data-a="fs" aria-label="Pantalla completa">⛶</button>';
    marco.append(lienzo, ctl);
    this.c.appendChild(marco);
    this.bPlay = ctl.querySelector('[data-a=play]'); this.rango = ctl.querySelector('input'); this.tiempo = ctl.querySelector('.vr-tiempo');
    ctl.addEventListener('click', function (e) {
      var b = e.target.closest('button'); if (!b) return;
      var a = b.dataset.a;
      if (a === 'play') self.alternar();
      if (a === 'ant') self.irEscena(-1);
      if (a === 'sig') self.irEscena(1);
      if (a === 'cc') { self.subs = !self.subs; b.classList.toggle('on', self.subs); b.setAttribute('aria-pressed', self.subs); self.render(self.t); }
      if (a === 'fs') self.pantallaCompleta();
    });
    this.rango.addEventListener('input', function () { self.buscar(+self.rango.value); });
    ctl.querySelector('.vr-vel').addEventListener('change', function (e) { self.audio.playbackRate = +e.target.value; });
    // Audio
    var audio = this.audio = new Audio();
    audio.preload = 'auto';
    audio.src = (this.op.base || '') + v.audio;
    audio.addEventListener('ended', function () { self.pintarPlay(); self.render(v.duracion); });
    audio.addEventListener('pause', function () { self.pintarPlay(); });
    audio.addEventListener('play', function () { self.pintarPlay(); self.bucle(); });
    // Escalado del escenario al ancho disponible
    var escalar = function () { var k = lienzo.clientWidth / W; esc_.style.transform = 'scale(' + k + ')'; lienzo.style.height = (H * k) + 'px'; };
    if (window.ResizeObserver) new ResizeObserver(escalar).observe(lienzo); else window.addEventListener('resize', escalar);
    escalar();
    this.render(0);
  };
  Reproductor.prototype.pintarPlay = function () {
    var p = !this.audio.paused;
    this.bPlay.textContent = p ? '⏸' : '▶'; this.bPlay.setAttribute('aria-label', p ? 'Pausar' : 'Reproducir');
    this.portadaPlay.classList.toggle('oculto', p);
  };
  Reproductor.prototype.alternar = function () {
    if (this.audio.paused) { if (this.audio.ended || this.t >= this.v.duracion - 0.05) this.buscar(0); this.audio.play().catch(function () {}); }
    else this.audio.pause();
  };
  Reproductor.prototype.buscar = function (t) { this.t = clamp(t, 0, this.v.duracion); try { this.audio.currentTime = this.t; } catch (e) {} this.render(this.t); };
  Reproductor.prototype.irEscena = function (d) {
    var i = this.indice(this.t), s = this.v.escenas;
    if (d < 0 && this.t - s[i].ini > 2) return this.buscar(s[i].ini + 0.01);
    var j = clamp(i + d, 0, s.length - 1); this.buscar(s[j].ini + 0.01);
  };
  Reproductor.prototype.pantallaCompleta = function () {
    var m = this.marco;
    if (document.fullscreenElement) document.exitFullscreen(); else if (m.requestFullscreen) m.requestFullscreen();
  };
  Reproductor.prototype.bucle = function () {
    var self = this;
    if (this._raf) return;
    var paso = function () {
      self._raf = null;
      if (self.audio.paused) return;
      self.t = self.audio.currentTime; self.render(self.t);
      self._raf = requestAnimationFrame(paso);
    };
    this._raf = requestAnimationFrame(paso);
  };
  Reproductor.prototype.indice = function (t) {
    var s = this.v.escenas, i = 0;
    while (i < s.length - 1 && t >= s[i + 1].ini) i++;
    return i;
  };
  Reproductor.prototype.render = function (t) {
    var v = this.v, i = this.indice(t);
    this.escenas.forEach(function (e, k) {
      var entrada = suave(prog(t, e.s.ini, 0.45)), salida = k < i ? 1 : 0;
      var op = k === i ? entrada : 0;
      // fundido cruzado: la escena anterior se desvanece mientras entra la nueva
      if (k === i - 1) op = 1 - suave(prog(t, v.escenas[i].ini, 0.45));
      e.caja.style.opacity = op; e.caja.style.visibility = op > 0 ? 'visible' : 'hidden';
      if (op > 0) e.render(t);
    });
    this.cab.lastChild.textContent = (i + 1) + ' / ' + v.escenas.length;
    var sub = null;
    if (this.subs) for (var k = 0; k < v.subtitulos.length; k++) { var x = v.subtitulos[k]; if (t >= x.ini && t < x.fin + 0.15) { sub = x; } if (x.ini > t) break; }
    this.sub.textContent = sub ? sub.texto : ''; this.sub.style.opacity = sub ? 1 : 0;
    this.barraT.style.width = (100 * t / v.duracion) + '%';
    if (this.rango && document.activeElement !== this.rango) this.rango.value = t;
    if (this.tiempo) this.tiempo.textContent = fmt(t) + ' / ' + fmt(v.duracion);
    if (i !== this.idx) { this.idx = i; this.op.alCambiarEscena && this.op.alCambiarEscena(i); }
    this.op.alAvanzar && this.op.alAvanzar(t);
  };
  Reproductor.prototype.destruir = function () { this.audio.pause(); this.audio.src = ''; cancelAnimationFrame(this._raf); this._raf = null; };

  window.Reproductor = Reproductor;
})();
