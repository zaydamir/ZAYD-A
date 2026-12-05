// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-sw-fetch -> BD-14
// (service worker que intercepta fetch).
// Solo se aplica en archivos sw.js / service-worker.js.
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.pathname === '/api/data') {
    event.respondWith(fetch(event.request));
  }
});
