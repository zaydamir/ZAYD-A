"""Cola de trabajos y ejecutor esqueleto (doc 01 §3.3–§3.4; doc 14 1.13).

Reglas:
- El usuario SOLICITA/LANZA (crea el trabajo en la cola); el sistema
  EJECUTA (el motor corre la herramienta). Nadie ejecuta directamente.
- Un trabajo solo se crea y solo se ejecuta con una Autorización VIGENTE
  que cubra activo + paso + dominio + ventana (la comprueba el ejecutor,
  no la pantalla). Sin autorización vigente no hay ejecución: no existe
  ningún camino para ejecutar una prueba sin solicitud APROBADA.
- Reintentos: 3, solo por error transitorio; un fallo por autorización no
  se reintenta.
- Duración máxima por prueba: 60 min.
- Control SSRF (control 01) y listas de destinos (control 02) aplicados:
  el ejecutor valida cada destino contra la allow-list S-1–S-6 ANTES de
  cualquier petición. En esta fase NO hay llamadas de red reales ni
  motores de análisis: el ejecutor es un ESQUELETO que solo ejecuta
  trabajos de demostración marcados DEMO-SIMULADO (doc 14 §3, «Qué NO se
  hace»). Los motores reales son fases posteriores.
- El motor nunca pide datos al backend ni tiene credenciales: recibe todo
  lo necesario con el trabajo (ver `isolation.py`).
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime

from . import approvals, audit_log, clock, config, rbac, ssrf
from .errors import PermissionDenied, ValidationError


def submit_job(conn, *, actor_id: str, auditoria_id: str, autorizacion_id: str,
               motor: str, nombre: str, paso_pipeline: str,
               entrada_ref: str, dominio: str, version_motor: str | None = None,
               demo: int = 1) -> dict:
    """Solicitar/lanzar un trabajo. El ejecutor valida la autorización.
    Fase 2: los trabajos Blue Team pasan su versión real de motor y demo=0
    (ejecución real sobre una copia; el demo=1 queda para el esqueleto)."""
    rbac.require(conn, actor_id, "prueba.solicitar")
    aud = conn.execute("SELECT * FROM auditorias WHERE id = ?",
                       (auditoria_id,)).fetchone()
    if aud is None:
        raise ValidationError("Auditoría desconocida.")
    if aud["estado"] in ("CERRADA", "CANCELADA"):
        raise ValidationError(f"La auditoría está {aud['estado']}.")
    aut = approvals.get_authorization(conn, autorizacion_id)
    allowed, motivo = approvals.execution_allowed(
        conn, autorizacion_id, activo_id=aud["activo_id"],
        paso=paso_pipeline, dominio=dominio)
    if not allowed:
        audit_log.append(conn, accion="trabajo.solicitar", objeto_tipo="Trabajo",
                         usuario_id=actor_id, resultado="DENEGADO",
                         detalle=f"sin autorización vigente para {paso_pipeline} en {dominio}: {motivo}")
        raise PermissionDenied(
            "No hay una autorización VIGENTE que cubra este activo, paso, dominio y ventana. "
            f"{motivo}")
    # Límite de concurrencia local (control 04 adaptado; Fase 2): cuenta
    # solo trabajos EN_EJECUCION. El ejecutor corre un trabajo a la vez, así
    # que la profundidad de la cola no consume recursos; limitarla impedía
    # enviar flujos de pipeline de más de 2 pasos (doc 08 §5).
    en_curso = conn.execute(
        "SELECT COUNT(*) AS c FROM trabajos WHERE estado='EN_EJECUCION'"
    ).fetchone()["c"]
    if en_curso >= config.JOB_MAX_CONCURRENT:
        raise ValidationError("Límite de ejecución concurrente alcanzado.")
    now = clock.now()
    job_id = str(uuid.uuid4())
    codigo = f"TRB-{now.year}-{conn.execute('SELECT COUNT(*) AS c FROM trabajos').fetchone()['c'] + 1:03d}"
    conn.execute(
        "INSERT INTO trabajos (id, codigo, auditoria_id, autorizacion_id, motor,"
        " nombre, paso_pipeline, estado, entrada_ref, version_motor, intentos,"
        " demo, creado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (job_id, codigo, auditoria_id, autorizacion_id, motor, nombre,
         paso_pipeline, "EN_COLA", entrada_ref,
         version_motor or "esqueleto-demo 0.1.0", 0, demo,
         now.isoformat()),
    )
    conn.commit()
    audit_log.append(conn, accion="trabajo.solicitar", objeto_tipo="Trabajo",
                     objeto_id=job_id, usuario_id=actor_id,
                     detalle=f"{codigo} paso={paso_pipeline} DEMO-SIMULADO")
    return get_job(conn, job_id)


def get_job(conn, job_id: str) -> dict:
    row = conn.execute("SELECT * FROM trabajos WHERE id = ?", (job_id,)).fetchone()
    if row is None:
        raise ValidationError("Trabajo desconocido.")
    return dict(row)


def run_next_job(conn, *, actor_sistema: str = "sistema") -> dict | None:
    """El SISTEMA ejecuta el siguiente trabajo en cola (no un usuario).
    En Fase 1 el trabajo es DEMO-SIMULADO: valida la autorización de nuevo,
    valida el destino contra la allow-list SSRF y registra el resultado.
    No hay llamadas de red ni análisis reales."""
    row = conn.execute(
        "SELECT * FROM trabajos WHERE estado='EN_COLA' AND motor='esqueleto-demo'"
        " ORDER BY creado_en ASC LIMIT 1"
    ).fetchone()
    # Fase 2: los trabajos de motores reales (Blue Team) los ejecuta
    # blueteam.run_next_flow_job; el esqueleto DEMO nunca los toca.
    if row is None:
        return None
    job = dict(row)
    now = clock.now()
    aut = approvals.get_authorization(conn, job["autorizacion_id"])
    aud = conn.execute("SELECT activo_id FROM auditorias WHERE id = ?",
                       (job["auditoria_id"],)).fetchone()
    dominio = aut["dominios_autorizados"][0] if aut["dominios_autorizados"] else ""
    # Re-validación en el ejecutor: la autorización puede haber vencido o
    # haberse revocado desde que el trabajo entró en la cola, y el registro
    # de tercero puede haber vencido o haberse revocado (DC-01).
    allowed, motivo = approvals.execution_allowed(
        conn, job["autorizacion_id"], activo_id=aud["activo_id"],
        paso=job["paso_pipeline"], dominio=dominio)
    if not allowed:
        _finish(conn, job, "CANCELADO", f"Ejecución no permitida: {motivo} (no se reintenta)")
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="DENEGADO",
                         detalle=motivo)
        return get_job(conn, job["id"])
    # Duración máxima: 60 min por prueba.
    conn.execute("UPDATE trabajos SET estado='EN_EJECUCION', iniciada_en=? WHERE id=?",
                 (now.isoformat(), job["id"]))
    conn.commit()
    # Validación SSRF del destino declarado (S-2, verificación V-1 simulada
    # contra fixture: la única salida de red de esta fase, y no se realiza).
    destino = f"https://{dominio}/sentinel-verify-<TOKEN>.txt" if dominio else ""
    valid = ssrf.validate_destination(
        origin="S-2", url=destino, allow_list=set(aut["dominios_autorizados"]),
        resolved_ips=["203.0.113.10"])  # TEST-NET-3 (RFC 5737), IP pública ficticia
    if not valid.allowed:
        _finish(conn, job, "FALLIDO", f"Destino rechazado por SSRF: {valid.reason}")
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="DENEGADO",
                         detalle=f"SSRF: {valid.reason}")
        return get_job(conn, job["id"])
    # Ejecución DEMO-SIMULADO: sin análisis real, sin red. La salida es un
    # registro de que el esqueleto funcionó, no un hallazgo.
    _finish(conn, job, "COMPLETADO", None,
            salida_ref=f"demo://salida/{job['codigo']}.json")
    audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                     objeto_id=job["id"],
                     detalle=f"{job['codigo']} DEMO-SIMULADO completado (sin análisis real)")
    return get_job(conn, job["id"])


def finish_job(conn, job: dict, estado: str, error: str | None,
               salida_ref: str | None = None) -> None:
    """Cierra un trabajo (lo usa también el ejecutor Blue Team de Fase 2)."""
    now = clock.now()
    conn.execute("UPDATE trabajos SET estado=?, terminada_en=?, mensaje_error=?,"
                 " salida_ref=? WHERE id=?",
                 (estado, now.isoformat(), error, salida_ref, job["id"]))
    # Si el trabajo completó la ejecución, la autorización puede pasar a
    # CONSUMIDA cuando ya no cubre más trabajos pendientes (doc 12 §3.14:
    # CONSUMIDA solo existe como resultado de una ejecución completada).
    if estado == "COMPLETADO":
        pendientes = conn.execute(
            "SELECT COUNT(*) AS c FROM trabajos WHERE autorizacion_id=?"
            " AND estado IN ('PENDIENTE','EN_COLA','EN_EJECUCION')",
            (job["autorizacion_id"],)).fetchone()["c"]
        if pendientes == 0:
            conn.execute("UPDATE autorizaciones SET estado='CONSUMIDA',"
                         " actualizado_en=? WHERE id=? AND estado='VIGENTE'",
                         (now.isoformat(), job["autorizacion_id"]))
            conn.execute("UPDATE solicitudes SET estado='EJECUTADA',"
                         " actualizada_en=? WHERE id=(SELECT solicitud_id FROM"
                         " autorizaciones WHERE id=?)",
                         (now.isoformat(), job["autorizacion_id"]))
            conn.execute("UPDATE auditorias SET estado='EN_REVISION',"
                         " actualizado_en=? WHERE id=?",
                         (now.isoformat(), job["auditoria_id"]))
    conn.commit()


def _finish(conn, job: dict, estado: str, error: str | None,
            salida_ref: str | None = None) -> None:
    finish_job(conn, job, estado, error, salida_ref)


def retry_failed_job(conn, *, actor_id: str, job_id: str) -> dict:
    """Reintento manual de un trabajo FALLIDO por error transitorio (máx. 3).
    Un fallo por autorización no se reintenta."""
    rbac.require(conn, actor_id, "prueba.solicitar")
    job = get_job(conn, job_id)
    if job["estado"] != "FALLIDO":
        raise ValidationError("Solo se reintentan trabajos FALLIDOS.")
    if job["mensaje_error"] and "Autorización" in job["mensaje_error"]:
        raise ValidationError("Un fallo por autorización no se reintenta.")
    if job["intentos"] >= config.JOB_MAX_RETRIES:
        raise ValidationError(f"Reintentos agotados ({config.JOB_MAX_RETRIES}).")
    conn.execute("UPDATE trabajos SET estado='EN_COLA', intentos=intentos+1,"
                 " mensaje_error=NULL WHERE id=?", (job_id,))
    conn.commit()
    audit_log.append(conn, accion="trabajo.reintentar", objeto_tipo="Trabajo",
                     objeto_id=job_id, usuario_id=actor_id,
                     detalle=f"intento {job['intentos'] + 1}/{config.JOB_MAX_RETRIES}")
    return get_job(conn, job_id)


def list_jobs(conn, auditoria_id: str | None = None) -> list[dict]:
    if auditoria_id:
        rows = conn.execute("SELECT * FROM trabajos WHERE auditoria_id=? ORDER BY creado_en",
                            (auditoria_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM trabajos ORDER BY creado_en").fetchall()
    return [dict(r) for r in rows]
