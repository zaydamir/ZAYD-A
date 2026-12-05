"""Servidor local mínimo de SENTINEL PRO — Fase 1.

Solo para el panel base (doc 14, entregable 1.6) en localhost: sin
despliegue, sin TLS (local), sin datos reales. Sirve:
- GET /            panel vacío con los módulos en PENDIENTE
- GET /api/status  estado JSON (sesión no requerida: solo contadores)

Las acciones (login, aprobar, trabajos) se hacen por CLI en esta fase.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import audit_log, db

ROOT = Path(__file__).resolve().parent.parent

PAGE = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<title>SENTINEL PRO — Panel base (Fase 1)</title>
<style>
body{background:#0A0F1A;color:#E5E7EB;font-family:system-ui,sans-serif;margin:2rem}
.panel{background:#141B2A;border:1px solid #1E293B;border-radius:8px;padding:1rem 1.5rem;max-width:720px}
h1{color:#38BDF8}.ok{color:#22C55E}.warn{color:#FACC15}.muted{color:#94A3B8}
code{font-family:ui-monospace,monospace}
</style></head><body>
<div class="panel">
<h1>SENTINEL PRO</h1>
<p class="muted">Panel base — Fase 1: Fundación y seguridad (local, sin despliegue).</p>
<p>Estado del registro inmutable: <span id="registro">…</span></p>
<ul>
<li>Dashboard: <span class="ok">estructura base</span></li>
<li>Activos y aprobaciones: <span class="ok">implementados (CLI)</span></li>
<li>Blue Team: <span class="warn">PENDIENTE (Fase 2)</span></li>
<li>Backdoor Hunter: <span class="warn">PENDIENTE (Fase 3)</span></li>
<li>Red Team: <span class="warn">PENDIENTE (Fase 4)</span></li>
<li>Password Lab: <span class="warn">PENDIENTE (Fase 5)</span></li>
<li>Informes y Wazuh: <span class="warn">PENDIENTE (Fase 6)</span></li>
</ul>
<p class="muted">Los datos de demostración llevan el rótulo DEMO-SIMULADO.
Los datos reales nunca llevan ese rótulo. Sin datos reales en esta fase.</p>
<p><code>python -m sentinel dashboard</code> para el mismo estado por CLI.</p>
</div>
<script>
fetch('/api/status').then(r=>r.json()).then(d=>{
  document.getElementById('registro').textContent =
    d.registro_integro ? 'ÍNTEGRO ('+d.entradas_registro+' entradas)' : 'ROTO — revisar';
});
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silencio
        pass

    def _send(self, code, body, ctype):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
            return
        if self.path == "/api/status":
            db_path = ROOT / "data" / "sentinel.db"
            if not db_path.exists():
                self._send(200, json.dumps({"inicializado": False}), "application/json")
                return
            conn = db.connect(db_path)
            chain = audit_log.verify_chain(conn)
            status = {
                "inicializado": True,
                "activos": conn.execute("SELECT COUNT(*) c FROM activos").fetchone()["c"],
                "solicitudes": conn.execute("SELECT COUNT(*) c FROM solicitudes").fetchone()["c"],
                "trabajos": conn.execute("SELECT COUNT(*) c FROM trabajos").fetchone()["c"],
                "entradas_registro": chain["entradas"],
                "registro_integro": chain["ok"],
                "wazuh": "NO INSTALADO (Fase 6)",
            }
            conn.close()
            self._send(200, json.dumps(status), "application/json")
            return
        self._send(404, "No encontrado", "text/plain")


def run_server(port: int = 8931) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"SENTINEL PRO (Fase 1, local) en http://127.0.0.1:{port}/ — Ctrl+C para parar")
    print("Sin despliegue, sin datos reales; panel vacío con módulos PENDIENTE.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
