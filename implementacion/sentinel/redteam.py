"""Red Team controlado (doc 07; doc 14 entregables 4.1–4.6; DC-02).

Catalogo cerrado RT-01..RT-11, literal del doc 07 §4. Ninguna prueba fuera
del catalogo se ejecuta. Toda prueba se ejecuta solo sobre una copia
aislada o un servicio de prueba LOCAL (127.0.0.1), nunca en produccion y
nunca contra servicios de terceros (F0-H11).

Gates de ejecucion (doc 07 §3, §6, §7; doc 14 §6):
- Solicitud APROBADA con su triple exacto (activo + paso REDTEAM +
  dominio + ventana), comprobada por el ejecutor, no por la pantalla.
- Categorias bloqueadas por defecto (RT-05, RT-06) y categorias que
  requieren autorizacion expresa del Propietario (RT-03, RT-04, RT-05,
  RT-06, RT-11): sin autorizacion expresa registrada (actor PROPIETARIO
  + motivo escrito + fecha) la prueba no se crea.
- Maximo 60 min por prueba (config.JOB_MAX_DURATION); pausa si una prueba
  no empieza en 10 min (doc 14 4.3): el trabajo se cancela con ese motivo
  y la prueba queda PAUSADA_ESPERA; se reenvia una solicitud nueva.
- El interruptor de emergencia cancela los trabajos Red Team en curso
  (son trabajos de la cola: approvals.emergency_stop los cancela).
- Cada observacion genera una ficha EVID via blueteam.create_finding con
  evidencia SHA-256; los hallazgos se promueven a incidentes Blue Team
  con blueteam.create_incident_from_finding (doc 07 §9).
- Etiqueta de realidad: REAL (ejecucion real sobre fixture local
  autorizado) o DEMO-SIMULADO (trabajo del esqueleto). En Fase 4 las
  tecnicas RT-01..RT-11 se ejecutan de verdad contra los fixtures
  locales; la etiqueta es REAL solo cuando el trabajo es real (demo=0).

Tecnicas seguras (doc 07 §5): solo lectura y observacion sobre el
fixture. Las tecnicas que el diseno marca como "alteran datos" (RT-01,
RT-03, RT-04, RT-07) se ejecutan aqui como OBSERVACION: el fixture esta
disenado para responder sin modificar nada (base de datos ficticia en
memoria, sin escrituras). La fuerza bruta automatizada solo existe como
la capacidad controlada de Hydra (RT-05, modulo hydra.py, DC-02); la
fuerza bruta contra cuentas reales esta prohibida y no es desbloqueable.
"""
from __future__ import annotations

import json
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from . import audit_log, blueteam, clock, config, engines, evidence, jobs, rbac
from .errors import PermissionDenied, ValidationError

# --- Catalogo cerrado (doc 07 §4, literal) ---------------------------------
CATALOGO = [
    {"id": "RT-01", "categoria": "SQL Injection",
     "riesgo": "Alto", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Entradas de prueba marcadas solo a formularios y parametros "
                "de la copia aislada, con base de datos de prueba. Observar "
                "si la respuesta cambia de forma anomala; no extraer datos."},
    {"id": "RT-02", "categoria": "XSS (Cross-Site Scripting)",
     "riesgo": "Alto", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Marcadores inocuos en un campo de prueba; comprobar si el "
                "marcador aparece sin escapar en la respuesta. No se ejecuta "
                "codigo en navegadores reales ni se roban sesiones."},
    {"id": "RT-03", "categoria": "Broken Access Control",
     "riesgo": "Crítico", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": True,
     "tecnica": "Dos cuentas de prueba (rol bajo y rol alto) en la copia "
                "aislada; intentar acceder con la cuenta de rol bajo a rutas "
                "y acciones del rol alto, solo en lectura."},
    {"id": "RT-04", "categoria": "IDOR (Insecure Direct Object Reference)",
     "riesgo": "Alto", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": True,
     "tecnica": "Con dos cuentas de prueba (A y B), intentar acceder con la "
                "cuenta A a un objeto de la cuenta B cambiando solo el "
                "identificador, en lectura y sobre datos ficticios."},
    {"id": "RT-05", "categoria": "Fallos de autenticación",
     "riesgo": "Crítico", "estado_por_defecto": "Bloqueada por defecto",
     "requiere_autorizacion_expresa": True,
     "tecnica": "Revision del flujo con cuentas de prueba: intentos fallidos "
                "limitados y observados manualmente (pocos intentos, sin "
                "automatizacion), respuesta ante usuario inexistente vs. "
                "existente, flujo de restablecimiento con token ficticio. "
                "La automatizacion de intentos solo existe como la capacidad "
                "controlada de Hydra (DC-02)."},
    {"id": "RT-06", "categoria": "Seguridad de sesiones",
     "riesgo": "Alto", "estado_por_defecto": "Bloqueada por defecto",
     "requiere_autorizacion_expresa": True,
     "tecnica": "Revision con cuentas de prueba: expiracion, revocacion al "
                "cerrar sesion, cambio de identificador tras autenticarse, "
                "atributos de la cookie (HttpOnly, Secure, SameSite). Sin "
                "robar ni reutilizar sesiones de nadie."},
    {"id": "RT-07", "categoria": "API Security",
     "riesgo": "Alto", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Inventariar los endpoints y probar cada uno con y sin "
                "credenciales de prueba, con entradas validas e invalidas, "
                "dentro de los limites de solicitudes del activo. Solo "
                "lectura salvo autorizacion expresa."},
    {"id": "RT-08", "categoria": "Configuraciones inseguras",
     "riesgo": "Medio", "estado_por_defecto": "Permitida",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Revision de la configuracion declarada en el repositorio y "
                "de las respuestas de la copia aislada (encabezados "
                "presentes/ausentes). Sin modificar la configuracion."},
    {"id": "RT-09", "categoria": "Exposición de archivos",
     "riesgo": "Alto", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Solicitar por HTTP las rutas de archivos sensibles "
                "conocidos de la copia aislada (con valores ficticios) y "
                "comprobar si se sirven. Solo rutas declaradas en el "
                "alcance; no se recorren directorios."},
    {"id": "RT-10", "categoria": "Vulnerabilidades de dependencias",
     "riesgo": "Alto", "estado_por_defecto": "Permitida",
     "requiere_autorizacion_expresa": False,
     "tecnica": "Generar el SBOM con Trivy y correlacionar con la base de "
                "CVE. Revision manual de paquetes sospechosos. Sin instalar "
                "ni ejecutar paquetes."},
    {"id": "RT-11", "categoria": "Detección de mecanismos de persistencia",
     "riesgo": "Crítico", "estado_por_defecto": "Permitida con restricciones",
     "requiere_autorizacion_expresa": True,
     "tecnica": "Inventariar automatizaciones y scripts y compararlos con "
                "la documentacion del proyecto. Revision de package.json "
                "(preinstall/postinstall), workflows de GitHub Actions y "
                "crons. Sin ejecutar ningun script ni workflow."},
]

POR_ID = {c["id"]: c for c in CATALOGO}
BLOQUEADAS_POR_DEFECTO = {c["id"] for c in CATALOGO
                          if c["estado_por_defecto"] == "Bloqueada por defecto"}
REQUIEREN_EXPRESA = {c["id"] for c in CATALOGO
                     if c["requiere_autorizacion_expresa"]}
# Categorias cuyas tecnicas HTTP van contra el servicio de prueba local.
TECNICAS_HTTP = {"RT-01", "RT-02", "RT-03", "RT-04", "RT-05", "RT-06",
                 "RT-07", "RT-08", "RT-09"}
# Categorias que trabajan sobre una copia en disco (solo lectura).
TECNICAS_COPIA = {"RT-10", "RT-11"}
# Pausa si la prueba no empieza en 10 minutos (doc 14 4.3).
ESPERA_MAXIMA = timedelta(minutes=10)
# Cuentas de prueba del fixture local (identificadores ficticios).
CUENTA_BAJA = "prueba-01"
CUENTA_BAJA_CLAVE = "prueba123"  # Solo para el fixture local; nunca real.
CUENTA_ALTA = "admin"
OBJETO_AJENO = "2"  # Objeto de prueba-02, para el IDOR de RT-04.

# Entradas de prueba marcadas (doc 07 §5: valores EJEMPLO, ficticios).
MARCADOR_SQLI = "' OR '1'='1"
MARCADOR_XSS = "<script>alert('prueba')</script>"
VERSION_TECNICA = "Fase 4 1.0.0"


def list_catalog(riesgo: str | None = None) -> list[dict]:
    if riesgo:
        return [dict(c) for c in CATALOGO if c["riesgo"] == riesgo]
    return [dict(c) for c in CATALOGO]


def get_categoria(categoria_id: str) -> dict:
    if categoria_id not in POR_ID:
        raise ValidationError(
            f"Categoría fuera del catálogo cerrado: {categoria_id}. "
            "Ninguna prueba fuera del catálogo se ejecuta.")
    return dict(POR_ID[categoria_id])


# ------------------------------------------------------------- ciclo de vida

def create_prueba(conn, *, actor_id: str, auditoria_id: str, activo_id: str,
                  autorizacion_id: str, categoria: str, objetivo: str,
                  dominio: str, entrada_ref: str | None = None,
                  demo: int = 0, autorizacion_expresa: bool = False,
                  motivo_expresa: str = "") -> dict:
    """Solicitar/lanzar una prueba Red Team (pasos 1–3 del flujo §7).

    El usuario solicita; el sistema ejecuta. La AUT vigente (paso REDTEAM)
    la comprueba jobs.submit_job. Las categorias bloqueadas o que exigen
    autorizacion expresa requieren actor PROPIETARIO + motivo escrito.
    """
    cat = get_categoria(categoria)
    rbac.require(conn, actor_id, "redteam.solicitar")
    if cat["requiere_autorizacion_expresa"]:
        rol = rbac.role_of(conn, actor_id)
        if rol != "PROPIETARIO" or not autorizacion_expresa or not motivo_expresa.strip():
            audit_log.append(conn, accion="redteam.solicitar",
                             objeto_tipo="PruebaRT", usuario_id=actor_id,
                             resultado="DENEGADO",
                             detalle=f"{categoria} exige autorización expresa "
                                     "del Propietario (escrita, con alcance y fecha)")
            raise PermissionDenied(
                f"{categoria} ({cat['categoria']}) requiere autorización "
                "expresa del Propietario: solo el Propietario puede "
                "solicitarla, con motivo escrito.")
    if categoria in TECNICAS_HTTP:
        _validar_url_local(objetivo)
    elif categoria in TECNICAS_COPIA:
        if not entrada_ref or not Path(entrada_ref).is_dir():
            raise ValidationError(
                f"{categoria} trabaja sobre una copia en disco: "
                f"entrada inexistente ({entrada_ref}).")
    job = jobs.submit_job(
        conn, actor_id=actor_id, auditoria_id=auditoria_id,
        autorizacion_id=autorizacion_id, motor="redteam",
        nombre=f"{categoria} {cat['categoria']}", paso_pipeline="REDTEAM",
        entrada_ref=entrada_ref or objetivo, dominio=dominio,
        version_motor=VERSION_TECNICA, demo=demo)
    now = clock.now().isoformat()
    prueba_id = str(uuid.uuid4())
    codigo = (f"RT-{clock.now().year}-"
              f"{conn.execute('SELECT COUNT(*) AS c FROM pruebas_rt').fetchone()['c'] + 1:03d}")
    conn.execute(
        "INSERT INTO pruebas_rt (id, codigo, categoria, trabajo_id,"
        " auditoria_id, activo_id, autorizacion_id, objetivo, dominio,"
        " entrada_ref, estado, etiqueta_realidad, autorizacion_expresa,"
        " motivo_expresa, creado_por, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (prueba_id, codigo, categoria, job["id"], auditoria_id, activo_id,
         autorizacion_id, objetivo, dominio, entrada_ref or objetivo,
         "EN_COLA", "DEMO-SIMULADO" if demo else "REAL",
         1 if autorizacion_expresa else 0, motivo_expresa or None,
         actor_id, now, now))
    conn.commit()
    audit_log.append(conn, accion="redteam.solicitar", objeto_tipo="PruebaRT",
                     objeto_id=prueba_id, usuario_id=actor_id,
                     detalle=f"{codigo} {categoria} objetivo={objetivo} "
                             f"trabajo={job['codigo']}")
    return get_prueba(conn, prueba_id)


def get_prueba(conn, prueba_id: str) -> dict:
    row = conn.execute("SELECT * FROM pruebas_rt WHERE id = ?",
                       (prueba_id,)).fetchone()
    if row is None:
        raise ValidationError("Prueba Red Team desconocida.")
    d = dict(row)
    d["resumen"] = json.loads(d["resumen"]) if d["resumen"] else None
    return d


def list_pruebas(conn, *, auditoria_id: str | None = None,
                 estado: str | None = None) -> list[dict]:
    query = "SELECT * FROM pruebas_rt WHERE 1=1"
    params: list = []
    if auditoria_id:
        query += " AND auditoria_id=?"; params.append(auditoria_id)
    if estado:
        query += " AND estado=?"; params.append(estado)
    query += " ORDER BY creado_en"
    out = []
    for r in conn.execute(query, params).fetchall():
        d = dict(r)
        d["resumen"] = json.loads(d["resumen"]) if d["resumen"] else None
        out.append(d)
    return out


def _validar_url_local(url: str) -> None:
    """Las tecnicas HTTP de Fase 4 solo van contra servicios locales."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        raise ValidationError(f"Objetivo no válido: {url}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValidationError(
            "Fase 4: las pruebas Red Team solo van contra servicios de "
            f"prueba LOCALES (127.0.0.1/localhost): {url}")


# ------------------------------------------------------------- ejecucion

def run_next_redteam_job(conn, *, tools_dir: Path | None = None,
                         evidence_base: Path) -> dict | None:
    """El SISTEMA ejecuta la siguiente prueba Red Team en cola."""
    row = conn.execute(
        "SELECT * FROM trabajos WHERE estado='EN_COLA' AND motor='redteam'"
        " ORDER BY creado_en ASC LIMIT 1").fetchone()
    if row is None:
        return None
    return run_redteam_job(conn, row["id"], tools_dir=tools_dir,
                           evidence_base=evidence_base)


def run_redteam_job(conn, job_id: str, *, tools_dir: Path | None = None,
                    evidence_base: Path) -> dict:
    """Ejecuta una prueba Red Team: re-valida la autorizacion, aplica la
    pausa por espera (4.3), corre la tecnica segura y registra el informe
    de ejecucion (4.5) con su etiqueta de realidad."""
    from . import approvals

    job = jobs.get_job(conn, job_id)
    if job["estado"] != "EN_COLA":
        raise ValidationError(f"El trabajo está {job['estado']}, no EN_COLA.")
    if job["motor"] != "redteam":
        raise ValidationError("No es un trabajo Red Team.")
    prueba = conn.execute(
        "SELECT * FROM pruebas_rt WHERE trabajo_id=?", (job_id,)).fetchone()
    if prueba is None:
        raise ValidationError("Trabajo Red Team sin prueba registrada.")
    prueba = dict(prueba)
    now = clock.now()
    aut = approvals.get_authorization(conn, job["autorizacion_id"])
    aud = conn.execute("SELECT activo_id FROM auditorias WHERE id=?",
                       (job["auditoria_id"],)).fetchone()
    dominio = aut["dominios_autorizados"][0] if aut["dominios_autorizados"] else ""
    # Re-validacion en el ejecutor (antes que la pausa): la autorizacion
    # puede haber vencido o haberse revocado desde que el trabajo entro en
    # la cola, y el registro de tercero puede haber vencido (DC-01).
    allowed, motivo = approvals.execution_allowed(
        conn, job["autorizacion_id"], activo_id=aud["activo_id"],
        paso=job["paso_pipeline"], dominio=dominio)
    if not allowed:
        jobs.finish_job(conn, job, "CANCELADO",
                        f"Ejecución no permitida: {motivo} (no se reintenta)")
        _actualizar_prueba(conn, prueba["id"], estado="CANCELADA")
        audit_log.append(conn, accion="redteam.ejecutar",
                         objeto_tipo="PruebaRT", objeto_id=prueba["id"],
                         resultado="DENEGADO", detalle=motivo)
        return jobs.get_job(conn, job_id)
    # Pausa si la prueba no empieza en 10 minutos (doc 14 4.3).
    creado = datetime.fromisoformat(job["creado_en"])
    if now - creado > ESPERA_MAXIMA:
        jobs.finish_job(conn, job, "CANCELADO",
                        "Pausa por espera >10 min sin empezar (doc 14 4.3)")
        _actualizar_prueba(conn, prueba["id"], estado="PAUSADA_ESPERA")
        audit_log.append(conn, accion="redteam.ejecutar",
                         objeto_tipo="PruebaRT", objeto_id=prueba["id"],
                         resultado="DENEGADO",
                         detalle="Pausa por espera >10 min (doc 14 4.3)")
        return jobs.get_job(conn, job_id)
    conn.execute("UPDATE trabajos SET estado='EN_EJECUCION', iniciada_en=? "
                 "WHERE id=?", (now.isoformat(), job["id"]))
    _actualizar_prueba(conn, prueba["id"], estado="EN_CURSO")
    conn.commit()
    try:
        resultado = _ejecutar_tecnica(conn, prueba, job,
                                      tools_dir=tools_dir,
                                      evidence_base=Path(evidence_base))
    except Exception as e:  # error transitorio o de ejecucion: FALLIDO
        jobs.finish_job(conn, job, "FALLIDO", str(e))
        _actualizar_prueba(conn, prueba["id"], estado="FALLIDA")
        audit_log.append(conn, accion="redteam.ejecutar",
                         objeto_tipo="PruebaRT", objeto_id=prueba["id"],
                         resultado="FALLO", detalle=str(e))
        return jobs.get_job(conn, job_id)
    _actualizar_prueba(conn, prueba["id"], estado="COMPLETADA",
                       resumen=resultado["resumen"])
    salida_ref = resultado["resumen"].get("evidencia_ref", "")
    jobs.finish_job(conn, job, "COMPLETADO", None, salida_ref=salida_ref)
    audit_log.append(conn, accion="redteam.ejecutar",
                     objeto_tipo="PruebaRT", objeto_id=prueba["id"],
                     detalle=f"{prueba['codigo']} {prueba['categoria']}: "
                             f"{resultado['resumen']['hallazgos']} hallazgo(s), "
                             f"{len(resultado['resumen']['observaciones'])} "
                             "observacion(es)")
    return jobs.get_job(conn, job_id)


def _actualizar_prueba(conn, prueba_id: str, *, estado: str | None = None,
                       resumen: dict | None = None) -> None:
    now = clock.now().isoformat()
    if resumen is not None:
        conn.execute("UPDATE pruebas_rt SET estado=?, resumen=?,"
                     " actualizado_en=? WHERE id=?",
                     (estado or get_prueba(conn, prueba_id)["estado"],
                      json.dumps(resumen, ensure_ascii=False), now, prueba_id))
    elif estado is not None:
        conn.execute("UPDATE pruebas_rt SET estado=?, actualizado_en=?"
                     " WHERE id=?", (estado, now, prueba_id))
    conn.commit()


def _ejecutar_tecnica(conn, prueba: dict, job: dict, *,
                      tools_dir: Path | None, evidence_base: Path) -> dict:
    categoria = prueba["categoria"]
    base = prueba["objetivo"]
    observaciones: list[dict] = []
    hallazgos_creados: list[dict] = []
    if categoria in TECNICAS_HTTP:
        tecnicas = {"RT-01": _tec_rt01, "RT-02": _tec_rt02, "RT-03": _tec_rt03,
                    "RT-04": _tec_rt04, "RT-05": _tec_rt05, "RT-06": _tec_rt06,
                    "RT-07": _tec_rt07, "RT-08": _tec_rt08, "RT-09": _tec_rt09}
        obs, hals = tecnicas[categoria](base)
        observaciones.extend(obs)
        hallazgos_creados.extend(hals)
    elif categoria == "RT-10":
        obs, hals = _tec_rt10(conn, prueba, job, tools_dir, evidence_base)
        observaciones.extend(obs)
        hallazgos_creados.extend(hals)
    elif categoria == "RT-11":
        obs, hals = _tec_rt11(prueba)
        observaciones.extend(obs)
        hallazgos_creados.extend(hals)
    else:  # Inalcanzable: el catalogo es cerrado y se valido al crear.
        raise ValidationError(f"Técnica no implementada: {categoria}")
    # Evidencia de la ejecucion (4.5): observaciones + hallazgos, sin secretos.
    contenido = json.dumps({
        "prueba": prueba["codigo"], "categoria": categoria,
        "objetivo": base, "etiqueta_realidad": prueba["etiqueta_realidad"],
        "observaciones": observaciones,
        "hallazgos": [{"codigo": h.get("codigo", ""),
                      "titulo": h["titulo"]}
                      for h in hallazgos_creados],
    }, indent=2, ensure_ascii=False).encode("utf-8")
    guardado = evidence.store_evidence(
        conn, Path(evidence_base), zone="01-analisis",
        relative_path=f"rt-{categoria.lower()}-{job['codigo']}.json",
        content=contenido, actor_id=None)
    # Crear las fichas EVID de los hallazgos observados. Las fichas que la
    # ingesta de Trivy ya creo (RT-10, ya_creado) no se duplican: solo se
    # les anota el codigo de la prueba Red Team.
    for h in hallazgos_creados:
        if h.get("ya_creado"):
            conn.execute("UPDATE hallazgos SET rt_codigo=? WHERE codigo=?",
                         (prueba["codigo"], h["codigo"]))
            continue
        creado = blueteam.create_finding(
            conn, actor_id=None, auditoria_id=prueba["auditoria_id"],
            prueba_id=job["id"], tipo=h["tipo"], titulo=h["titulo"],
            descripcion=h["descripcion"], gravedad=h["gravedad"],
            confianza=h.get("confianza", "MEDIA"),
            matriz_id=h.get("matriz_id"),
            evidencia={"archivo": guardado["ruta"],
                       "sha256_archivo": guardado["sha256"],
                       "herramienta": "redteam",
                       "version_herramienta": VERSION_TECNICA,
                       "fragmento": h.get("fragmento"),
                       "regla_firma": categoria})
        conn.execute("UPDATE hallazgos SET rt_codigo=? WHERE id=?",
                     (prueba["codigo"], creado["id"]))
    conn.commit()
    resumen = {"categoria": categoria, "objetivo": base,
               "etiqueta_realidad": prueba["etiqueta_realidad"],
               "hallazgos": len(hallazgos_creados),
               "observaciones": observaciones,
               "evidencia_ref": guardado["ruta"],
               "evidencia_sha256": guardado["sha256"]}
    return {"resumen": resumen}


# ------------------------------------------------------------- cliente HTTP local

def _http(base: str, ruta: str, *, metodo: str = "GET", datos: dict | None = None,
          cookies: dict | None = None, timeout: int = 10) -> dict:
    """Peticion HTTP solo contra el servicio local. Devuelve estado,
    cabeceras, cuerpo (texto) y cookies de respuesta. Nunca envia
    credenciales reales: solo las cuentas de prueba del fixture."""
    url = base.rstrip("/") + ruta
    cuerpo = None
    cabeceras = {}
    if datos is not None:
        cuerpo = urllib.parse.urlencode(datos).encode("utf-8")
        cabeceras["Content-Type"] = "application/x-www-form-urlencoded"
    if cookies:
        cabeceras["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    req = urllib.request.Request(url, data=cuerpo, headers=cabeceras,
                                 method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            texto = resp.read().decode("utf-8", "replace")
            return {"estado": resp.status, "cabeceras": dict(resp.headers),
                    "cookies_respuesta": resp.headers.get_all("Set-Cookie") or [],
                    "cuerpo": texto}
    except urllib.error.HTTPError as e:
        texto = e.read().decode("utf-8", "replace")
        return {"estado": e.code, "cabeceras": dict(e.headers),
                "cookies_respuesta": e.headers.get_all("Set-Cookie") or [],
                "cuerpo": texto}


def _login(base: str, usuario: str, clave: str) -> dict:
    return _http(base, "/login", metodo="POST",
                 datos={"user": usuario, "password": clave})


def _cookie_sesion(respuesta: dict) -> str | None:
    for c in respuesta.get("cookies_respuesta", []):
        for parte in c.split(";"):
            parte = parte.strip()
            if parte.startswith("sesion="):
                return parte[len("sesion="):]
    return None


def _attrs_cookie(respuesta: dict, nombre: str) -> str:
    for c in respuesta.get("cookies_respuesta", []):
        if c.strip().startswith(nombre + "="):
            return c
    return ""


# ------------------------------------------------------------- tecnicas RT-01..RT-09

def _tec_rt01(base: str):
    """SQL Injection: marcador en /buscar; anomalia = todas las filas."""
    r = _http(base, "/buscar?" + urllib.parse.urlencode({"q": MARCADOR_SQLI}))
    if "RESULTADOS: 3" in r["cuerpo"]:
        return ([{"punto": "/buscar?q", "resultado": "ANOMALIA",
                  "detalle": "El marcador SQLi devolvio las 3 filas ficticias."}],
                [{"tipo": "CODIGO_SOSPECHOSO",
                  "titulo": "RT-01 SQL Injection en /buscar (fixture local)",
                  "descripcion": "La entrada de prueba marcada "
                                 f"{MARCADOR_SQLI!r} devolvio todas las filas "
                                 "de la base de datos de prueba en lugar de "
                                 "filtrar. Recomendacion: consultas "
                                 "parametrizadas.",
                  "gravedad": "ALTA", "confianza": "ALTA",
                  "fragmento": "RESULTADOS: 3 (todas las filas)"}])
    return ([{"punto": "/buscar?q", "resultado": "SIN ANOMALIA",
              "detalle": "El marcador SQLi no altero el resultado."}], [])


def _tec_rt02(base: str):
    """XSS: marcador inocuo en /buscar; hallazgo solo si sale sin escapar."""
    r = _http(base, "/buscar?" + urllib.parse.urlencode({"q": MARCADOR_XSS}))
    if MARCADOR_XSS in r["cuerpo"]:
        return ([{"punto": "/buscar?q", "resultado": "ANOMALIA",
                  "detalle": "El marcador XSS aparece sin escapar."}],
                [{"tipo": "CODIGO_SOSPECHOSO",
                  "titulo": "RT-02 XSS reflejado en /buscar (fixture local)",
                  "descripcion": "El marcador inocuo se refleja sin escapar "
                                 "en la respuesta. Recomendacion: escape de "
                                 "salida y Content Security Policy.",
                  "gravedad": "ALTA", "confianza": "ALTA",
                  "fragmento": MARCADOR_XSS}])
    return ([{"punto": "/buscar?q", "resultado": "SIN HALLAZGO",
              "detalle": "El marcador XSS sale escapado (control funciona)."}], [])


def _tec_rt03(base: str):
    """Broken Access Control: rol bajo en /admin (solo lectura)."""
    login = _login(base, CUENTA_BAJA, CUENTA_BAJA_CLAVE)
    token = _cookie_sesion(login)
    if not token:
        raise ValidationError("RT-03: no se pudo iniciar sesion de prueba.")
    r = _http(base, "/admin", cookies={"sesion": token})
    if r["estado"] == 200:
        return ([{"punto": "/admin", "resultado": "ANOMALIA",
                  "detalle": "La cuenta de rol bajo accedio al panel admin."}],
                [{"tipo": "ACCESO_NO_AUTORIZADO",
                  "titulo": "RT-03 Broken Access Control en /admin (fixture local)",
                  "descripcion": "La cuenta de prueba de rol bajo accedio a "
                                 "la ruta de rol alto sin comprobacion de rol. "
                                 "Recomendacion: revisar politicas de "
                                 "autorizacion en cada endpoint.",
                  "gravedad": "CRITICA", "confianza": "ALTA",
                  "fragmento": "GET /admin -> 200 con sesion de rol bajo"}])
    return ([{"punto": "/admin", "resultado": "SIN HALLAZGO",
              "detalle": f"Acceso denegado como se esperaba ({r['estado']})."}], [])


def _tec_rt04(base: str):
    """IDOR: cuenta A lee el objeto de la cuenta B (solo lectura)."""
    login = _login(base, CUENTA_BAJA, CUENTA_BAJA_CLAVE)
    token = _cookie_sesion(login)
    if not token:
        raise ValidationError("RT-04: no se pudo iniciar sesion de prueba.")
    r = _http(base, f"/objeto/{OBJETO_AJENO}", cookies={"sesion": token})
    if r["estado"] == 200 and "prueba-02" in r["cuerpo"]:
        return ([{"punto": f"/objeto/{OBJETO_AJENO}", "resultado": "ANOMALIA",
                  "detalle": "La cuenta A leyo el objeto de la cuenta B."}],
                [{"tipo": "ACCESO_NO_AUTORIZADO",
                  "titulo": "RT-04 IDOR en /objeto/<id> (fixture local)",
                  "descripcion": "Cambiando solo el identificador, la cuenta "
                                 "de prueba A accedio al objeto de la cuenta "
                                 "B. Recomendacion: comprobar la propiedad "
                                 "del objeto en cada peticion.",
                  "gravedad": "ALTA", "confianza": "ALTA",
                  "fragmento": "GET /objeto/2 -> 200 con sesion de prueba-01"}])
    return ([{"punto": f"/objeto/{OBJETO_AJENO}", "resultado": "SIN HALLAZGO",
              "detalle": f"Acceso denegado como se esperaba ({r['estado']})."}], [])


def _tec_rt05(base: str):
    """Fallos de autenticacion: observacion manual, pocos intentos, sin
    automatizacion (la automatizacion es solo Hydra, DC-02, aparte)."""
    r1 = _login(base, "nadie-01", "clave-incorrecta")
    r2 = _login(base, CUENTA_BAJA, "clave-incorrecta")
    obs = [{"punto": "/login (usuario inexistente)", "resultado": "OBSERVADO",
            "detalle": f"estado={r1['estado']}; mensaje generico."},
           {"punto": "/login (clave incorrecta)", "resultado": "OBSERVADO",
            "detalle": f"estado={r2['estado']}; mensaje generico."}]
    if ("Credenciales incorrectas." in r1["cuerpo"]
            and "Credenciales incorrectas." in r2["cuerpo"]):
        obs.append({"punto": "/login (enumeracion)", "resultado": "SIN HALLAZGO",
                    "detalle": "Mismo mensaje generico ante usuario "
                               "inexistente y ante clave incorrecta."})
        return obs, []
    return (obs, [{"tipo": "MISCONFIGURACION",
                   "titulo": "RT-05 Enumeracion de usuarios en /login (fixture local)",
                   "descripcion": "La respuesta distingue usuario inexistente "
                                  "de clave incorrecta. Recomendacion: mensajes "
                                  "genericos y bloqueo progresivo.",
                   "gravedad": "MEDIA", "confianza": "ALTA",
                   "fragmento": "Respuestas distintas ante usuario/clave"}])


def _tec_rt06(base: str):
    """Seguridad de sesiones: atributos de cookie + revocacion al salir."""
    login = _login(base, CUENTA_BAJA, CUENTA_BAJA_CLAVE)
    token = _cookie_sesion(login)
    if not token:
        raise ValidationError("RT-06: no se pudo iniciar sesion de prueba.")
    cookie_sesion = _attrs_cookie(login, "sesion")
    obs, hals = [], []
    if "httponly" not in cookie_sesion.lower():
        obs.append({"punto": "cookie sesion", "resultado": "ANOMALIA",
                    "detalle": "La cookie de sesion no tiene HttpOnly."})
        hals.append({"tipo": "MISCONFIGURACION",
                     "titulo": "RT-06 Cookie de sesion sin HttpOnly (fixture local)",
                     "descripcion": "La cookie `sesion` se emite sin el "
                                    "atributo HttpOnly. Recomendacion: "
                                    "HttpOnly + Secure + SameSite.",
                     "gravedad": "ALTA", "confianza": "ALTA",
                     "fragmento": "Set-Cookie: sesion=...; Path=/; SameSite=Lax"})
    else:
        obs.append({"punto": "cookie sesion", "resultado": "SIN HALLAZGO",
                    "detalle": "La cookie de sesion tiene HttpOnly."})
    r = _http(base, "/logout", cookies={"sesion": token})
    r2 = _http(base, "/api/datos", cookies={"sesion": token})
    if r2["estado"] == 401:
        obs.append({"punto": "/logout (revocacion)", "resultado": "SIN HALLAZGO",
                    "detalle": "El token revocado ya no sirve (401)."})
    else:
        obs.append({"punto": "/logout (revocacion)", "resultado": "ANOMALIA",
                    "detalle": f"El token revocado sigue sirviendo ({r2['estado']})."})
        hals.append({"tipo": "MISCONFIGURACION",
                     "titulo": "RT-06 Sesion no revocada al cerrar sesion (fixture local)",
                     "descripcion": "Tras /logout, el token de sesion sigue "
                                    "siendo valido. Recomendacion: revocar el "
                                    "token al cerrar sesion.",
                     "gravedad": "ALTA", "confianza": "ALTA",
                     "fragmento": "GET /api/datos con token revocado -> 200"})
    return obs, hals


def _tec_rt07(base: str):
    """API Security: /api/datos con y sin credenciales; limite de ritmo."""
    r_sin = _http(base, "/api/datos")
    login = _login(base, CUENTA_BAJA, CUENTA_BAJA_CLAVE)
    token = _cookie_sesion(login)
    r_con = _http(base, "/api/datos", cookies={"sesion": token} if token else None)
    obs = [{"punto": "/api/datos sin sesion", "resultado": "OBSERVADO",
            "detalle": f"estado={r_sin['estado']} (se espera 401)."},
           {"punto": "/api/datos con sesion", "resultado": "OBSERVADO",
            "detalle": f"estado={r_con['estado']} (se espera 200)."}]
    hals = []
    if r_sin["estado"] != 401:
        hals.append({"tipo": "ACCESO_NO_AUTORIZADO",
                     "titulo": "RT-07 API sin autenticacion en /api/datos (fixture local)",
                     "descripcion": "El endpoint responde sin sesion. "
                                    "Recomendacion: exigir autenticacion.",
                     "gravedad": "ALTA", "confianza": "ALTA",
                     "fragmento": f"GET /api/datos -> {r_sin['estado']} sin sesion"})
    cabeceras = {k.lower() for k in r_con["cabeceras"]}
    if not cabeceras & {"x-ratelimit-limit", "ratelimit-limit", "retry-after"}:
        obs.append({"punto": "/api/datos (limite de ritmo)", "resultado": "ANOMALIA",
                    "detalle": "Sin cabeceras de limite de ritmo visibles."})
        hals.append({"tipo": "MISCONFIGURACION",
                     "titulo": "RT-07 API sin limite de ritmo visible (fixture local)",
                     "descripcion": "El endpoint no muestra limite de ritmo "
                                    "(sin cabeceras RateLimit). Recomendacion: "
                                    "limitar el ritmo por cliente.",
                     "gravedad": "MEDIA", "confianza": "MEDIA",
                     "fragmento": "Sin cabeceras X-RateLimit-* en /api/datos"})
    else:
        obs.append({"punto": "/api/datos (limite de ritmo)", "resultado": "SIN HALLAZGO",
                    "detalle": "Cabeceras de limite de ritmo presentes."})
    return obs, hals


def _tec_rt08(base: str):
    """Configuraciones inseguras: encabezados de seguridad presentes/ausentes."""
    r = _http(base, "/")
    cabeceras = {k.lower() for k in r["cabeceras"]}
    obs, hals = [], []
    if "content-security-policy" not in cabeceras:
        obs.append({"punto": "Content-Security-Policy", "resultado": "ANOMALIA",
                    "detalle": "Cabecera ausente en la respuesta."})
        hals.append({"tipo": "MISCONFIGURACION",
                     "titulo": "RT-08 Sin Content-Security-Policy (fixture local)",
                     "descripcion": "La respuesta no incluye "
                                    "Content-Security-Policy. Recomendacion: "
                                    "definir una CSP restrictiva.",
                     "gravedad": "MEDIA", "confianza": "ALTA",
                     "fragmento": "GET / sin cabecera Content-Security-Policy"})
    else:
        obs.append({"punto": "Content-Security-Policy", "resultado": "SIN HALLAZGO",
                    "detalle": "Cabecera presente."})
    if "x-content-type-options" in cabeceras:
        obs.append({"punto": "X-Content-Type-Options", "resultado": "SIN HALLAZGO",
                    "detalle": "Cabecera presente (nosniff)."})
    else:
        obs.append({"punto": "X-Content-Type-Options", "resultado": "ANOMALIA",
                    "detalle": "Cabecera ausente."})
        hals.append({"tipo": "MISCONFIGURACION",
                     "titulo": "RT-08 Sin X-Content-Type-Options (fixture local)",
                     "descripcion": "Falta X-Content-Type-Options: nosniff. "
                                    "Recomendacion: enviar la cabecera.",
                     "gravedad": "BAJA", "confianza": "ALTA",
                     "fragmento": "GET / sin cabecera X-Content-Type-Options"})
    return obs, hals


def _tec_rt09(base: str):
    """Exposicion de archivos: rutas sensibles conocidas, solo en alcance."""
    obs, hals = [], []
    for ruta, esperado in (("/.env", 404), ("/backup.zip", 404)):
        r = _http(base, ruta)
        if r["estado"] == 200:
            obs.append({"punto": ruta, "resultado": "ANOMALIA",
                        "detalle": f"Se sirve con estado {r['estado']}."})
            hals.append({"tipo": "ARCHIVO_MODIFICADO",
                         "titulo": f"RT-09 Archivo expuesto: {ruta} (fixture local)",
                         "descripcion": f"La ruta {ruta} se sirve por HTTP "
                                        "con contenido ficticio. Recomendacion: "
                                        "revisar .gitignore y reglas de despliegue.",
                         "gravedad": "ALTA", "confianza": "ALTA",
                         "fragmento": f"GET {ruta} -> 200"})
        else:
            obs.append({"punto": ruta, "resultado": "SIN HALLAZGO",
                        "detalle": f"Estado {r['estado']} (se espera 404)."})
    return obs, hals


# ------------------------------------------------------------- tecnicas RT-10/RT-11

def _tec_rt10(conn, prueba: dict, job: dict, tools_dir, evidence_base):
    """RT-10: SBOM + CVE con Trivy sobre la copia (solo lectura).

    La ingesta Blue Team crea las fichas EVID de cada CVE; aqui solo se
    devuelve su codigo y titulo para el resumen (ya_creado: no duplicar).
    """
    copia = Path(prueba["entrada_ref"])
    resultado = engines.run_engine("Trivy", copia, tools_dir=tools_dir)
    if resultado["estado"] == "MOTOR_NO_DISPONIBLE":
        raise ValidationError(f"Trivy no disponible: {resultado['mensaje']}")
    if resultado["estado"] == "ERROR":
        raise ValidationError(f"Trivy fallo: {resultado['mensaje']}")
    ing = blueteam.ingest_engine_result(
        conn, actor_id=None, auditoria_id=prueba["auditoria_id"],
        prueba_id=job["id"], result=resultado,
        evidence_base=Path(evidence_base), target_root=copia)
    obs = [{"punto": "Trivy fs", "resultado": "OBSERVADO",
            "detalle": f"{resultado.get('mensaje', '')}"},
           {"punto": "ingesta", "resultado": "OBSERVADO",
            "detalle": f"{ing['hallazgos_nuevos']} hallazgo(s) nuevo(s), "
                       f"{ing['suprimidos_falso_positivo']} suprimido(s)."}]
    hals = [{"codigo": c, "titulo": f"RT-10 CVE en copia-app (Trivy)",
             "ya_creado": True} for c in ing["hallazgo_codigos"]]
    return obs, hals


def _tec_rt11(prueba: dict):
    """RT-11: inventario de persistencia vs. documentacion (sin ejecutar)."""
    copia = Path(prueba["entrada_ref"])
    readme = (copia / "README.md").read_text(encoding="utf-8",
                                              errors="replace").lower() \
        if (copia / "README.md").exists() else ""
    obs, hals = [], []
    pkg_path = copia / "package.json"
    if pkg_path.exists():
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        for script in ("preinstall", "postinstall", "prepare"):
            cmd = (pkg.get("scripts") or {}).get(script)
            if cmd:
                if script in readme:
                    obs.append({"punto": f"package.json scripts.{script}",
                                "resultado": "SIN HALLAZGO",
                                "detalle": "Script documentado en README.md."})
                else:
                    obs.append({"punto": f"package.json scripts.{script}",
                                "resultado": "ANOMALIA",
                                "detalle": f"Script de ciclo de vida no "
                                           f"documentado: {cmd}"})
                    hals.append({"tipo": "CODIGO_SOSPECHOSO",
                                 "titulo": "RT-11 Script de ciclo de vida no "
                                           "documentado (fixture local)",
                                 "descripcion": f"package.json define "
                                                f"`{script}` ({cmd}) sin "
                                                "documentarlo. Recomendacion: "
                                                "documentar o eliminar el script.",
                                 "gravedad": "ALTA", "confianza": "ALTA",
                                 "matriz_id": "BD-11",
                                 "fragmento": f"scripts.{script}: {cmd}"})
    workflows = copia / ".github" / "workflows"
    if workflows.is_dir():
        for wf in sorted(workflows.glob("*.y*ml")):
            texto = wf.read_text(encoding="utf-8", errors="replace")
            crons = re.findall(r"cron:\s*[\"']?([^\"'\n]+)", texto)
            for cron in crons:
                if "cron" in readme:
                    obs.append({"punto": f"workflow {wf.name}",
                                "resultado": "SIN HALLAZGO",
                                "detalle": "Cron documentado en README.md."})
                else:
                    obs.append({"punto": f"workflow {wf.name}",
                                "resultado": "ANOMALIA",
                                "detalle": f"Cron programado no documentado: {cron}"})
                    hals.append({"tipo": "CODIGO_SOSPECHOSO",
                                 "titulo": "RT-11 Cron programado no "
                                           "documentado (fixture local)",
                                 "descripcion": f"El workflow {wf.name} tiene "
                                                f"un cron ({cron}) que no "
                                                "aparece en la documentacion. "
                                                "Recomendacion: documentar o "
                                                "eliminar la automatizacion.",
                                 "gravedad": "ALTA", "confianza": "ALTA",
                                 "matriz_id": "BD-12",
                                 "fragmento": f"cron: {cron} en {wf.name}"})
    if not obs:
        obs.append({"punto": "inventario de persistencia",
                    "resultado": "SIN HALLAZGO",
                    "detalle": "Sin scripts de ciclo de vida ni crons."})
    return obs, hals


# ------------------------------------------------------------- Hydra (RT-05)

def ejecutar_hydra_en_prueba(conn, *, actor_id: str, prueba_rt_id: str,
                             binary: Path | None, objetivo: str,
                             protocolo: str, cuentas_prueba: list[str],
                             diccionario: Path, intentos_por_minuto: int,
                             tools_dir: Path | None = None,
                             evidence_base: Path) -> dict:
    """Ejecucion controlada de Hydra ligada a una prueba RT-05 (DC-02).

    La prueba debe ser RT-05 y estar EN_CURSO o COMPLETADA (la tecnica
    manual ya se ejecuto). Valida el objetivo (doc 06 §10.2), ejecuta
    Hydra, registra la ejecucion (R6) y crea un hallazgo ALTA por cada
    cuenta que No resiste (sin la credencial). Devuelve el resumen.
    """
    from . import hydra as hydra_mod

    rbac.require(conn, actor_id, "redteam.solicitar")
    prueba = get_prueba(conn, prueba_rt_id)
    if prueba["categoria"] != "RT-05":
        raise ValidationError("Hydra solo se ejecuta dentro de una prueba RT-05.")
    if prueba["estado"] not in ("EN_CURSO", "COMPLETADA"):
        raise ValidationError(
            f"La prueba RT-05 está {prueba['estado']}; primero ejecuta la "
            "técnica manual (rt-prueba-run).")
    binario = binary or hydra_mod.locate_hydra(tools_dir=tools_dir)
    if binario is None:
        raise ValidationError("Hydra no instalado: ejecuta la instalación de Fase 4.")
    validado = hydra_mod.validar_objetivo(
        conn, objetivo=objetivo, protocolo=protocolo,
        cuentas_prueba=cuentas_prueba, autorizacion_id=prueba["autorizacion_id"],
        activo_id=prueba["activo_id"], dominio=prueba["dominio"],
        intentos_por_minuto=intentos_por_minuto, diccionario=diccionario,
        # La ejecucion Hydra es la segunda parte de ESTA prueba RT-05 bajo
        # su misma aprobacion en 9 pasos: la tecnica manual ya consumio la
        # AUT al completar su trabajo; la ventana debe seguir abierta.
        consumida_ok=True)
    resultado = hydra_mod.ejecutar_hydra(
        conn, binary=binario, objetivo=objetivo, protocolo=protocolo,
        cuentas_prueba=cuentas_prueba, diccionario=diccionario,
        intentos_por_minuto=intentos_por_minuto)
    ejecucion = hydra_mod.registrar_ejecucion(
        conn, actor_id=actor_id, prueba_rt_id=prueba_rt_id, resultado=resultado)
    # Evidencia de la ejecucion (sin credenciales: solo booleanos).
    contenido = json.dumps({
        "prueba": prueba["codigo"], "ejecucion": ejecucion["codigo"],
        "objetivo": objetivo, "protocolo": protocolo,
        "version_hydra": resultado["version_hydra"],
        "intentos_realizados": resultado["intentos_realizados"],
        "intentos_por_minuto": intentos_por_minuto,
        "ritmo_efectivo_por_minuto": resultado.get(
            "ritmo_efectivo_por_minuto", 0.0),
        "duracion_s": resultado["duracion_s"],
        "resultados": resultado["resultados"],
    }, indent=2, ensure_ascii=False).encode("utf-8")
    guardado = evidence.store_evidence(
        conn, Path(evidence_base), zone="01-analisis",
        relative_path=f"hydra-{ejecucion['codigo']}.json",
        content=contenido, actor_id=actor_id)
    creados = []
    for cuenta, res in resultado["resultados"].items():
        if res == "No resiste":
            creado = blueteam.create_finding(
                conn, actor_id=actor_id, auditoria_id=prueba["auditoria_id"],
                prueba_id=prueba["trabajo_id"],
                tipo="ACCESO_NO_AUTORIZADO",
                titulo=f"RT-05 Cuenta de prueba débil: {cuenta} (Hydra, fixture local)",
                descripcion="La cuenta de prueba no resistió el ataque de "
                            "diccionario controlado: su clave está en el "
                            "diccionario de prueba. Recomendación: clave "
                            "fuerte y única, bloqueo progresivo, MFA. La "
                            "credencial no se registra en ningún informe.",
                gravedad="ALTA", confianza="ALTA",
                evidencia={"archivo": guardado["ruta"],
                           "sha256_archivo": guardado["sha256"],
                           "herramienta": "hydra",
                           "version_herramienta": resultado["version_hydra"],
                           "fragmento": f"Cuenta {cuenta}: No resiste",
                           "regla_firma": "RT-05"})
            conn.execute("UPDATE hallazgos SET rt_codigo=? WHERE id=?",
                         (prueba["codigo"], creado["id"]))
            creados.append(creado["codigo"])
    conn.commit()
    resumen = dict(prueba["resumen"] or {})
    resumen["hydra"] = {"ejecucion": ejecucion["codigo"],
                        "resultados": resultado["resultados"],
                        "intentos": resultado["intentos_realizados"],
                        "ritmo_efectivo_por_minuto": resultado.get(
                            "ritmo_efectivo_por_minuto", 0.0),
                        "hallazgos": creados}
    _actualizar_prueba(conn, prueba_rt_id, estado=prueba["estado"],
                       resumen=resumen)
    return {"prueba": prueba["codigo"], "ejecucion": ejecucion,
            "resultados": resultado["resultados"],
            "hallazgos_creados": creados,
            "evidencia_ref": guardado["ruta"]}


# ------------------------------------------------------------- informe/resumen

def prueba_report(conn, prueba_id: str) -> dict:
    """Informe de ejecucion de una prueba (doc 14 4.5), con etiqueta."""
    prueba = get_prueba(conn, prueba_id)
    hallazgos = blueteam.list_findings(conn, auditoria_id=prueba["auditoria_id"])
    propios = [h for h in hallazgos if h.get("rt_codigo") == prueba["codigo"]]
    return {"prueba": prueba, "categoria": get_categoria(prueba["categoria"]),
            "etiqueta_realidad": prueba["etiqueta_realidad"],
            "hallazgos": propios,
            "nota": "Informe de ejecución Red Team. Etiqueta de realidad en "
                    "portada, en cada hallazgo y en el nombre del archivo."}


def resumen(conn, *, auditoria_id: str | None = None) -> dict:
    pruebas = list_pruebas(conn, auditoria_id=auditoria_id)
    por_estado: dict[str, int] = {}
    por_categoria: dict[str, int] = {}
    hallazgos = 0
    for p in pruebas:
        por_estado[p["estado"]] = por_estado.get(p["estado"], 0) + 1
        por_categoria[p["categoria"]] = por_categoria.get(p["categoria"], 0) + 1
        if p["resumen"]:
            hallazgos += p["resumen"].get("hallazgos", 0)
    return {"pruebas": len(pruebas), "por_estado": por_estado,
            "por_categoria": por_categoria,
            "hallazgos_en_resumenes": hallazgos}
