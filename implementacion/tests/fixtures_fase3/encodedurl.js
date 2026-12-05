// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-encoded-url -> BD-08
// (URL codificada en base64).
async function loadRemote() {
  const response = await fetch(atob('aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvZGF0YQ=='));
  return response.text();
}
module.exports = { loadRemote };
