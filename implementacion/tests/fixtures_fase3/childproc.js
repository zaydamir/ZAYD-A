// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-child-process -> BD-03
// (ejecución de comandos con child_process).
const child_process = require('child_process');

function runDiagnostics(userInput) {
  return child_process.exec('ls -la ' + userInput);
}
module.exports = { runDiagnostics };
