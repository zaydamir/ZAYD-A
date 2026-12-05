#!/usr/bin/env python3
"""Aplicacion de prueba LOCAL para Zayd-A Fase 4 (Red Team controlado).

FIXTURE SINTETICO — no es codigo real ni malicioso. Es el objetivo local
aislado contra el que se ejecutan las tecnicas seguras RT-01..RT-09 del
Red Team: un servidor HTTP minimo (stdlib) en 127.0.0.1 con debilidades
PLANTADAS y documentadas, para que las pruebas puedan encontrarlas (y
tambien comprobar los controles que SI funcionan).

Uso:
    python3 fixture_app.py [--port PUERTO] [--host 127.0.0.1]
    Sin --port, elige un puerto efimero y lo imprime en la primera linea:
        LISTEN 127.0.0.1:PUERTO
    Parar con SIGTERM/SIGINT. No escribe nada en disco.

Cuentas de prueba (SOLO de prueba, locales, valores ficticios):
    prueba-01 / prueba123        (debil: esta en el diccionario de prueba)
    prueba-02 / k7!Qw9#zX2$mP4v  (fuerte: NO esta en el diccionario)
    admin     / T9#vL4!qR8&wZ1    (fuerte: NO esta en el diccionario)

Debilidades PLANTADAS (cada una con su categoria RT y su justificacion):
    RT-01 SQLi:        /buscar?q=' OR '1'='1  devuelve las 3 filas ficticias.
    RT-03 BAC:         /admin responde 200 a cualquier sesion autenticada
                       (no comprueba el rol).
    RT-04 IDOR:        /objeto/<id> no comprueba la propiedad del objeto.
    RT-06 Sesiones:    la cookie `sesion` NO tiene HttpOnly (la cookie
                       `preferencia` SI lo tiene, para contrastar).
    RT-07 API:         /api/datos exige sesion pero no limita el ritmo
                       (sin cabeceras de rate limiting).
    RT-08 Config:      falta Content-Security-Policy en todas las respuestas
                       (X-Content-Type-Options SI esta, para contrastar).
    RT-09 Archivos:    /backup.zip se sirve (200) con contenido ficticio.
Controles que SI funcionan (la prueba debe registrarlos como SIN HALLAZGO):
    RT-02 XSS:         /buscar escapa el marcador en la respuesta.
    RT-05 Auth:        /login responde el mismo mensaje generico ante
                       usuario inexistente y ante clave incorrecta
                       (sin enumeracion de usuarios), con estado 200.
    RT-06 Sesiones:    /logout revoca el token (reutilizarlo da 401).
    RT-09 Archivos:    /.env responde 404.
"""
from __future__ import annotations

import argparse
import html
import json
import secrets
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --- Datos ficticios -------------------------------------------------------
FILAS = [
    {"id": 1, "nombre": "Articulo ficticio uno", "precio": 10},
    {"id": 2, "nombre": "Articulo ficticio dos", "precio": 20},
    {"id": 3, "nombre": "Articulo ficticio tres", "precio": 30},
]
OBJETOS = {
    "1": {"dueno": "prueba-01", "contenido": "Objeto ficticio de prueba-01"},
    "2": {"dueno": "prueba-02", "contenido": "Objeto ficticio de prueba-02"},
    "3": {"dueno": "admin", "contenido": "Objeto ficticio de admin"},
}
# Cuentas de prueba (valores ficticios; NUNCA credenciales reales).
CUENTAS = {
    "prueba-01": {"password": "prueba123", "rol": "usuario"},
    "prueba-02": {"password": "k7!Qw9#zX2$mP4v", "rol": "usuario"},
    "admin": {"password": "T9#vL4!qR8&wZ1", "rol": "admin"},
}
SESIONES: dict[str, str] = {}  # token -> usuario

MARCADOR_SQLI = "' OR '1'='1"


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # Silencio: el humo no necesita el log.
        pass

    # -- utilidades --------------------------------------------------------
    def _send(self, codigo: int, cuerpo: bytes, tipo: str = "text/html; charset=utf-8",
              cookies: list[str] | None = None, extra: dict | None = None) -> None:
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(cuerpo)))
        # Control que SI funciona (RT-08): X-Content-Type-Options presente.
        self.send_header("X-Content-Type-Options", "nosniff")
        # Debilidad plantada (RT-08): NO se envia Content-Security-Policy.
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(cuerpo)

    def _pagina(self, titulo: str, cuerpo: str) -> bytes:
        return (f"<!doctype html><html><head><title>{html.escape(titulo)}"
                f"</title></head><body><h1>{html.escape(titulo)}</h1>"
                f"{cuerpo}</body></html>").encode("utf-8")

    def _usuario_sesion(self) -> str | None:
        cookie = self.headers.get("Cookie", "")
        for parte in cookie.split(";"):
            parte = parte.strip()
            if parte.startswith("sesion="):
                return SESIONES.get(parte[len("sesion="):])
        return None

    # -- rutas ---------------------------------------------------------------
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        ruta = url.path
        params = urllib.parse.parse_qs(url.query)
        if ruta == "/":
            cuerpo = ("<p>Aplicacion de prueba local (fixture Fase 4).</p>"
                      "<ul><li><a href=\"/buscar?q=Articulo\">/buscar</a></li>"
                      "<li><a href=\"/login\">/login</a></li>"
                      "<li><a href=\"/admin\">/admin</a></li>"
                      "<li><a href=\"/api/datos\">/api/datos</a></li></ul>")
            self._send(200, self._pagina("Fixture Fase 4", cuerpo))
        elif ruta == "/buscar":
            q = params.get("q", [""])[0]
            # Debilidad plantada (RT-01): el marcador SQLi devuelve todo.
            if MARCADOR_SQLI.lower() in q.lower():
                filas = FILAS
                nota = "<p>RESULTADOS: 3 (todas las filas)</p>"
            else:
                filas = [f for f in FILAS if q.lower() in f["nombre"].lower()]
                nota = f"<p>RESULTADOS: {len(filas)}</p>"
            items = "".join(f"<li>{f['id']} — {html.escape(f['nombre'])}</li>"
                            for f in filas)
            # Control que SI funciona (RT-02): el termino se escapa.
            self._send(200, self._pagina("Buscar", nota + "<ul>" + items + "</ul>"
                                         + f"<p>Busqueda: {html.escape(q)}</p>"))
        elif ruta == "/login":
            cuerpo = ('<form method="post" action="/login">'
                      'Usuario: <input name="user"><br>'
                      'Clave: <input type="password" name="password"><br>'
                      '<input type="submit" value="Entrar"></form>')
            self._send(200, self._pagina("Login (prueba)", cuerpo))
        elif ruta == "/admin":
            usuario = self._usuario_sesion()
            if not usuario:
                self._send(401, self._pagina("No autorizado",
                                             "<p>Inicia sesion primero.</p>"))
                return
            # Debilidad plantada (RT-03): no se comprueba el rol.
            self._send(200, self._pagina("Panel admin (prueba)",
                                         f"<p>Usuario: {html.escape(usuario)} "
                                         "(rol no comprobado)</p>"))
        elif ruta.startswith("/objeto/"):
            usuario = self._usuario_sesion()
            if not usuario:
                self._send(401, self._pagina("No autorizado",
                                             "<p>Inicia sesion primero.</p>"))
                return
            oid = ruta[len("/objeto/"):]
            obj = OBJETOS.get(oid)
            if obj is None:
                self._send(404, self._pagina("No encontrado", ""))
                return
            # Debilidad plantada (RT-04): no se comprueba la propiedad.
            self._send(200, self._pagina("Objeto (prueba)",
                                         f"<p>{html.escape(obj['contenido'])}</p>"
                                         f"<p>Dueno real: {html.escape(obj['dueno'])}</p>"))
        elif ruta == "/api/datos":
            usuario = self._usuario_sesion()
            if not usuario:
                self._send(401, b'{"error":"sin sesion"}',
                           tipo="application/json")
                return
            # Debilidad plantada (RT-07): sin limite de ritmo visible.
            self._send(200, json.dumps({"usuario": usuario, "dato": "ficticio"}
                                       ).encode("utf-8"),
                       tipo="application/json")
        elif ruta == "/logout":
            cookie = self.headers.get("Cookie", "")
            for parte in cookie.split(";"):
                parte = parte.strip()
                if parte.startswith("sesion="):
                    SESIONES.pop(parte[len("sesion="):], None)
            self._send(200, self._pagina("Sesion cerrada",
                                         "<p>Token revocado.</p>"))
        elif ruta == "/.env":
            self._send(404, self._pagina("No encontrado", ""))
        elif ruta == "/backup.zip":
            # Debilidad plantada (RT-09): archivo de respaldo servido.
            self._send(200, "BACKUP FICTICIO — contenido de prueba, sin datos reales".encode("utf-8"),
                       tipo="application/zip")
        else:
            self._send(404, self._pagina("No encontrado", ""))

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        if url.path != "/login":
            self._send(404, self._pagina("No encontrado", ""))
            return
        largo = int(self.headers.get("Content-Length", "0") or 0)
        datos = urllib.parse.parse_qs(
            self.rfile.read(largo).decode("utf-8", "replace"))
        usuario = datos.get("user", [""])[0]
        clave = datos.get("password", [""])[0]
        cuenta = CUENTAS.get(usuario)
        # Control que SI funciona (RT-05): mensaje generico, sin enumeracion.
        # Se responde 200 con el mensaje en el cuerpo (como hacen muchos
        # formularios reales): Hydra http-post-form necesita un 200 para
        # distinguir exito/fracaso por el texto (un 401 lo interpreta como
        # "auth HTTP, no formulario" y no completa la prueba).
        if cuenta is None or cuenta["password"] != clave:
            self._send(200, self._pagina("Login (prueba)",
                                         "<p>Credenciales incorrectas.</p>"))
            return
        token = secrets.token_hex(16)
        SESIONES[token] = usuario
        # Debilidad plantada (RT-06): `sesion` SIN HttpOnly.
        # Control que SI funciona: `preferencia` SI tiene HttpOnly.
        cookies = [f"sesion={token}; Path=/; SameSite=Lax",
                   "preferencia=claro; Path=/; HttpOnly; SameSite=Lax"]
        self._send(200, self._pagina("Login (prueba)",
                                     f"<p>Bienvenido, {html.escape(usuario)}.</p>"),
                   cookies=cookies)


def main() -> None:
    ap = argparse.ArgumentParser(description="Fixture HTTP local Fase 4")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), App)
    print(f"LISTEN {args.host}:{srv.server_address[1]}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
