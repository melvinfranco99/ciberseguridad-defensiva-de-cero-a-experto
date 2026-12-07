// Comportamiento de las páginas del libro: Mermaid, copiar código, visor de imágenes, progreso e índice activo.
(function () {
  window.__mermaidListo = false;
  if (window.mermaid) {
    mermaid.initialize({ startOnLoad: false, theme: 'default', securityLevel: 'strict', fontFamily: 'Segoe UI, Helvetica, Arial, sans-serif', flowchart: { htmlLabels: true, useMaxWidth: true } });
    var nodos = document.querySelectorAll('pre.mermaid');
    (nodos.length ? mermaid.run({ nodes: nodos }) : Promise.resolve())
      .catch(function (e) { console.error('Mermaid:', e); })
      .finally(function () { window.__mermaidListo = true; });
  } else window.__mermaidListo = true;

  document.querySelectorAll('.contenido pre:not(.mermaid)').forEach(function (pre) {
    var b = document.createElement('button');
    b.className = 'copiar'; b.type = 'button'; b.textContent = 'Copiar';
    b.addEventListener('click', function () {
      navigator.clipboard.writeText(pre.innerText.replace(/\nCopiar$/, '')).then(function () { b.textContent = '¡Copiado!'; setTimeout(function () { b.textContent = 'Copiar'; }, 1500); });
    });
    pre.appendChild(b);
  });

  var visor = document.querySelector('.visor');
  document.querySelectorAll('.contenido figure img, .contenido p > img').forEach(function (img) {
    img.addEventListener('click', function () { visor.querySelector('img').src = img.src; visor.querySelector('img').alt = img.alt; visor.classList.add('abierto'); });
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && visor) visor.classList.remove('abierto'); });

  var barra = document.querySelector('.progreso');
  var enlaces = Array.prototype.slice.call(document.querySelectorAll('.en-pagina a'));
  var secciones = enlaces.map(function (a) { return document.getElementById(decodeURIComponent(a.hash.slice(1))); });
  function alDesplazar() {
    var h = document.documentElement;
    if (barra) barra.style.width = (100 * h.scrollTop / Math.max(1, h.scrollHeight - h.clientHeight)) + '%';
    var actual = -1;
    secciones.forEach(function (s, i) { if (s && s.getBoundingClientRect().top < 120) actual = i; });
    enlaces.forEach(function (a, i) { a.classList.toggle('visible', i === actual); });
  }
  document.addEventListener('scroll', alDesplazar, { passive: true }); alDesplazar();

  var activo = document.querySelector('.indice a.activo');
  if (activo) activo.scrollIntoView({ block: 'center' });
})();
