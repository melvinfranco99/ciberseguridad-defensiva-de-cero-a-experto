// Tema claro/oscuro: se aplica antes de pintar para evitar parpadeos y se recuerda en localStorage.
(function () {
  var KEY = 'cd-tema';
  var guardado = null;
  try { guardado = localStorage.getItem(KEY); } catch (e) {}
  var oscuro = guardado ? guardado === 'oscuro' : window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.setAttribute('data-tema', oscuro ? 'oscuro' : 'claro');

  function pintarBoton(btn) {
    var o = document.documentElement.getAttribute('data-tema') === 'oscuro';
    btn.innerHTML = o ? '<span aria-hidden="true">☀️</span><span class="txt">Claro</span>' : '<span aria-hidden="true">🌙</span><span class="txt">Oscuro</span>';
    btn.setAttribute('aria-label', o ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro');
    btn.setAttribute('aria-pressed', o ? 'true' : 'false');
  }
  window.cambiarTema = function () {
    var o = document.documentElement.getAttribute('data-tema') !== 'oscuro';
    document.documentElement.setAttribute('data-tema', o ? 'oscuro' : 'claro');
    try { localStorage.setItem(KEY, o ? 'oscuro' : 'claro'); } catch (e) {}
    document.querySelectorAll('.btn-tema').forEach(pintarBoton);
    document.dispatchEvent(new CustomEvent('tema', { detail: o ? 'oscuro' : 'claro' }));
  };
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.btn-tema').forEach(function (b) { pintarBoton(b); b.addEventListener('click', window.cambiarTema); });
  });
})();
