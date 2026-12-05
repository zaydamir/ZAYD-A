// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-settimeout-string -> BD-04
// (setTimeout con cadena).
function scheduleLegacy() {
  setTimeout("console.log('fixture')", 1000);
}
module.exports = { scheduleLegacy };
