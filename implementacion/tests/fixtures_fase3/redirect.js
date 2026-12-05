// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-redirect -> BD-10
// (redirección a URL externa).
function goToExternal() {
  window.location.href = 'https://example.invalid/oferta';
}
module.exports = { goToExternal };
