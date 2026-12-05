"""Sistema de aprobación en 9 pasos (doc 10; doc 12 §3.14; doc 14 1.7–1.16).

Pasos: 1 REGISTRO → 2 ALCANCE → 3 PROPUESTA → 4 RIESGOS → 5 REVISIÓN →
6 AUTORIZACIÓN → 7 EJECUCIÓN → 8 REGISTRO → 9 INFORME.

Tres objetos con tres vocabularios que cambian juntos en cada hito:
- Solicitud APR: PROPUESTA / EN REVISIÓN / APROBADA / RECHAZADA /
  CANCELADA / EJECUTADA / REVOCADA.
- Autorización AUT: BORRADOR / PENDIENTE / VIGENTE / DENEGADA / REVOCADA /
  EXPIRADA / CONSUMIDA.
- Auditoría AUD: BORRADOR / PENDIENTE_APROBACION / APROBADA / EN_CURSO /
  EN_REVISION / CERRADA / CANCELADA.

Reglas duras:
- Solo el Propietario aprueba, deniega y revoca (F0-H01).
- Aprobar exige step-up MFA (TOTP verificado en los últimos 15 min).
- Una autorización no se extiende: cambiar prueba, activo o ventana la
  invalida (se crea una nueva).
- Vencida la ventana sin ejecutar, la solicitud pasa a CANCELADA.
- Interruptor de emergencia: detiene todo, revoca la solicitud, registra
  la interrupción y NO reanuda solo (doc 10 §7).
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime

from . import audit_log, auth, clock, config, rbac
from .assets import is_auditable
from .errors import PermissionDenied, StepUpRequired, ValidationError

STEP_NAMES = ["REGISTRO", "ALCANCE", "PROPUESTA", "RIESGOS", "REVISIÓN",
              "AUTORIZACIÓN", "EJECUCIÓN", "REGISTRO", "INFORME"]
PIPELINE_STEPS = ["INGESTA", "INVENTARIO", "SECRETOS", "DEPENDENCIAS", "SAST",
                  "FIRMAS", "MALWARE", "REVISION_MANUAL", "CORRELACION",
                  "REDTEAM"]  # Fase 4: paso unico de las pruebas Red Team.


def _code(conn, table: str, prefix: str) -> str:
    year = clock.now().year
    n = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"] + 1
    return f"{prefix}-{year}-{n:03d}"


def _iso(dt) -> str:
    return dt.isoformat()


def create_request(conn, *, actor_id: str, activo_id: str, titulo: str,
                   alcance: str, pruebas_propuestas: list[str]) -> dict:
    """Pasos 1–3: el Analista (o Propietario) crea la solicitud. El activo
    debe estar VERIFICADO; si no, se rechaza explícitamente."""
    rbac.require(conn, actor_id, "auditoria.crear")
    if not is_auditable(conn, activo_id):
        audit_log.append(conn, accion="solicitud.crear", objeto_tipo="Solicitud",
                         usuario_id=actor_id, resultado="DENEGADO",
                         detalle=f"activo {activo_id} no verificable")
        raise ValidationError("El activo no está VERIFICADO: no es auditable.")
    for p in pruebas_propuestas:
        if p not in PIPELINE_STEPS:
            raise ValidationError(f"Paso de pipeline desconocido: {p}")
    now = clock.now()
    auditoria_id = str(uuid.uuid4())
    solicitud_id = str(uuid.uuid4())
    codigo_aud = _code(conn, "auditorias", "AUD")
    codigo_apr = _code(conn, "solicitudes", "APR")
    conn.execute(
        "INSERT INTO auditorias (id, codigo, activo_id, solicitada_por, titulo,"
        " alcance, estado, fecha_solicitud, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (auditoria_id, codigo_aud, activo_id, actor_id, titulo, alcance,
         "BORRADOR", _iso(now), _iso(now), _iso(now)),
    )
    conn.execute(
        "INSERT INTO solicitudes (id, codigo, auditoria_id, activo_id,"
        " solicitada_por, titulo, alcance, pruebas_propuestas, paso_actual,"
        " estado, creada_en, actualizada_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (solicitud_id, codigo_apr, auditoria_id, activo_id, actor_id, titulo,
         alcance, json.dumps(pruebas_propuestas), 3, "PROPUESTA",
         _iso(now), _iso(now)),
    )
    # La Autorización nace en BORRADOR con la solicitud (doc 12 §3.14).
    autorizacion_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO autorizaciones (id, codigo, solicitud_id, auditoria_id,"
        " activo_id, solicitada_por, pruebas_permitidas, dominios_autorizados,"
        " ventana_inicio, ventana_fin, paso_actual, estado, creado_en,"
        " actualizado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (autorizacion_id, _code(conn, "autorizaciones", "AUT"), solicitud_id,
         auditoria_id, activo_id, actor_id, json.dumps(pruebas_propuestas),
         json.dumps([]), _iso(now), _iso(now), 3, "BORRADOR",
         _iso(now), _iso(now)),
    )
    conn.commit()
    audit_log.append(conn, accion="solicitud.crear", objeto_tipo="Solicitud",
                     objeto_id=solicitud_id, usuario_id=actor_id,
                     detalle=f"{codigo_apr} sobre activo {activo_id}")
    return get_request(conn, solicitud_id)


def get_request(conn, solicitud_id: str) -> dict:
    row = conn.execute("SELECT * FROM solicitudes WHERE id = ?",
                       (solicitud_id,)).fetchone()
    if row is None:
        raise ValidationError("Solicitud desconocida.")
    d = dict(row)
    d["pruebas_propuestas"] = json.loads(d["pruebas_propuestas"])
    return d


def get_authorization(conn, autorizacion_id: str) -> dict:
    row = conn.execute("SELECT * FROM autorizaciones WHERE id = ?",
                       (autorizacion_id,)).fetchone()
    if row is None:
        raise ValidationError("Autorización desconocida.")
    d = dict(row)
    d["pruebas_permitidas"] = json.loads(d["pruebas_permitidas"])
    d["dominios_autorizados"] = json.loads(d["dominios_autorizados"])
    return d


def submit_for_review(conn, *, actor_id: str, solicitud_id: str,
                      dominios_autorizados: list[str],
                      ventana_inicio, ventana_fin) -> dict:
    """Pasos 4–5: revisión prueba por prueba (sin «aceptar todo»).
    Fija la lista B y la ventana; la solicitud pasa a EN REVISIÓN."""
    sol = get_request(conn, solicitud_id)
    if sol["solicitada_por"] != actor_id:
        rbac.require(conn, actor_id, "auditoria.crear")
    if sol["estado"] != "PROPUESTA":
        raise ValidationError(f"La solicitud está {sol['estado']}; no se puede revisar.")
    if ventana_fin <= ventana_inicio:
        raise ValidationError("La ventana temporal es inválida.")
    if not dominios_autorizados:
        raise ValidationError("La lista B no puede estar vacía.")
    aut = conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id = ?",
                       (solicitud_id,)).fetchone()
    now = clock.now()
    conn.execute("UPDATE solicitudes SET estado='EN REVISIÓN', paso_actual=5,"
                 " actualizada_en=? WHERE id=?", (_iso(now), solicitud_id))
    conn.execute("UPDATE autorizaciones SET estado='PENDIENTE',"
                 " dominios_autorizados=?, ventana_inicio=?, ventana_fin=?,"
                 " paso_actual=5, actualizado_en=? WHERE id=?",
                 (json.dumps(dominios_autorizados), _iso(ventana_inicio),
                  _iso(ventana_fin), _iso(now), aut["id"]))
    conn.execute("UPDATE auditorias SET estado='PENDIENTE_APROBACION',"
                 " actualizado_en=? WHERE id=?", (_iso(now), sol["auditoria_id"]))
    conn.commit()
    audit_log.append(conn, accion="solicitud.revision", objeto_tipo="Solicitud",
                     objeto_id=solicitud_id, usuario_id=actor_id,
                     detalle=f"lista B={dominios_autorizados} ventana={ventana_inicio}..{ventana_fin}")
    return get_request(conn, solicitud_id)


def approve(conn, secrets, *, actor_id: str, solicitud_id: str,
            sesion_id: str, motivo: str = "") -> dict:
    """Paso 6: autorización expresa del Propietario. Exige step-up MFA
    (TOTP en los últimos 15 min) y confirmación del alcance exacto."""
    sol = get_request(conn, solicitud_id)
    rol = rbac.role_of(conn, actor_id)
    if rol != "PROPIETARIO":
        audit_log.append(conn, accion="autorizacion.aprobar", objeto_tipo="Autorizacion",
                         objeto_id=sol["id"], usuario_id=actor_id, resultado="DENEGADO",
                         detalle=f"rol {rol} intentó aprobar")
        raise PermissionDenied("Solo el Propietario aprueba autorizaciones.")
    auth.require_step_up(conn, sesion_id)
    if sol["estado"] != "EN REVISIÓN":
        raise ValidationError(f"La solicitud está {sol['estado']}; no se puede aprobar.")
    aut = conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id = ?",
                       (solicitud_id,)).fetchone()
    now = clock.now()
    conn.execute("UPDATE solicitudes SET estado='APROBADA', paso_actual=6,"
                 " motivo_decision=?, actualizada_en=? WHERE id=?",
                 (motivo, _iso(now), solicitud_id))
    conn.execute("UPDATE autorizaciones SET estado='VIGENTE', aprobada_por=?,"
                 " aprobada_en=?, paso_actual=6, motivo_decision=?,"
                 " actualizado_en=? WHERE id=?",
                 (actor_id, _iso(now), motivo, _iso(now), aut["id"]))
    conn.execute("UPDATE auditorias SET estado='APROBADA', autorizacion_id=?,"
                 " actualizado_en=? WHERE id=?",
                 (aut["id"], _iso(now), sol["auditoria_id"]))
    conn.commit()
    audit_log.append(conn, accion="autorizacion.aprobar", objeto_tipo="Autorizacion",
                     objeto_id=aut["id"], usuario_id=actor_id,
                     detalle=f"{aut['codigo']} aprobada; alcance={sol['alcance']}")
    return get_authorization(conn, aut["id"])


def deny(conn, *, actor_id: str, solicitud_id: str, motivo: str) -> dict:
    """Denegación: solo el Propietario. APR→RECHAZADA, AUT→DENEGADA,
    AUD→CANCELADA (doc 12 §3.14)."""
    sol = get_request(conn, solicitud_id)
    if rbac.role_of(conn, actor_id) != "PROPIETARIO":
        raise PermissionDenied("Solo el Propietario deniega autorizaciones.")
    if sol["estado"] not in ("PROPUESTA", "EN REVISIÓN"):
        raise ValidationError(f"La solicitud está {sol['estado']}; no se puede denegar.")
    aut = conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id = ?",
                       (solicitud_id,)).fetchone()
    now = clock.now()
    conn.execute("UPDATE solicitudes SET estado='RECHAZADA', motivo_decision=?,"
                 " actualizada_en=? WHERE id=?", (motivo, _iso(now), solicitud_id))
    conn.execute("UPDATE autorizaciones SET estado='DENEGADA', motivo_decision=?,"
                 " actualizado_en=? WHERE id=?", (motivo, _iso(now), aut["id"]))
    conn.execute("UPDATE auditorias SET estado='CANCELADA', actualizado_en=?"
                 " WHERE id=?", (_iso(now), sol["auditoria_id"]))
    conn.commit()
    audit_log.append(conn, accion="autorizacion.denegar", objeto_tipo="Autorizacion",
                     objeto_id=aut["id"], usuario_id=actor_id, detalle=motivo)
    return get_authorization(conn, aut["id"])


def revoke(conn, *, actor_id: str, solicitud_id: str, motivo: str) -> dict:
    """Revocación: solo el Propietario. Revoca la autorización y cancela la
    auditoría y sus trabajos pendientes (doc 12 §3.2)."""
    sol = get_request(conn, solicitud_id)
    if rbac.role_of(conn, actor_id) != "PROPIETARIO":
        raise PermissionDenied("Solo el Propietario revoca autorizaciones.")
    if sol["estado"] in ("RECHAZADA", "CANCELADA", "REVOCADA", "EJECUTADA"):
        raise ValidationError(f"La solicitud está {sol['estado']}; no se puede revocar.")
    aut = conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id = ?",
                       (solicitud_id,)).fetchone()
    now = clock.now()
    conn.execute("UPDATE solicitudes SET estado='REVOCADA', motivo_decision=?,"
                 " actualizada_en=? WHERE id=?", (motivo, _iso(now), solicitud_id))
    conn.execute("UPDATE autorizaciones SET estado='REVOCADA', motivo_decision=?,"
                 " actualizado_en=? WHERE id=?", (motivo, _iso(now), aut["id"]))
    conn.execute("UPDATE auditorias SET estado='CANCELADA', actualizado_en=?"
                 " WHERE id=?", (_iso(now), sol["auditoria_id"]))
    n = conn.execute(
        "UPDATE trabajos SET estado='CANCELADO', mensaje_error='Autorización revocada'"
        " WHERE autorizacion_id=? AND estado IN ('PENDIENTE','EN_COLA','EN_EJECUCION')",
        (aut["id"],)).rowcount
    conn.commit()
    audit_log.append(conn, accion="autorizacion.revocar", objeto_tipo="Autorizacion",
                     objeto_id=aut["id"], usuario_id=actor_id,
                     detalle=f"{motivo}; trabajos cancelados={n}")
    return get_authorization(conn, aut["id"])


def cancel(conn, *, actor_id: str, solicitud_id: str, motivo: str) -> dict:
    """Cancelación antes de ejecutar (por quien la solicitó o el Propietario)."""
    sol = get_request(conn, solicitud_id)
    if actor_id != sol["solicitada_por"] and rbac.role_of(conn, actor_id) != "PROPIETARIO":
        raise PermissionDenied("Solo quien la solicitó o el Propietario puede cancelarla.")
    if sol["estado"] in ("EJECUTADA", "CANCELADA", "REVOCADA"):
        raise ValidationError(f"La solicitud está {sol['estado']}.")
    aut = conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id = ?",
                       (solicitud_id,)).fetchone()
    now = clock.now()
    estado_aut = "DENEGADA" if aut["estado"] in ("BORRADOR", "PENDIENTE") else "EXPIRADA"
    conn.execute("UPDATE solicitudes SET estado='CANCELADA', motivo_decision=?,"
                 " actualizada_en=? WHERE id=?", (motivo, _iso(now), solicitud_id))
    conn.execute("UPDATE autorizaciones SET estado=?, motivo_decision=?,"
                 " actualizado_en=? WHERE id=?", (estado_aut, motivo, _iso(now), aut["id"]))
    conn.execute("UPDATE auditorias SET estado='CANCELADA', actualizado_en=?"
                 " WHERE id=?", (_iso(now), sol["auditoria_id"]))
    conn.commit()
    audit_log.append(conn, accion="solicitud.cancelar", objeto_tipo="Solicitud",
                     objeto_id=solicitud_id, usuario_id=actor_id, detalle=motivo)
    return get_request(conn, solicitud_id)


def expire_windows(conn) -> list[str]:
    """Caducidad automática: una solicitud APROBADA cuya ventana vence sin
    ejecutar pasa a CANCELADA (doc 14 §3.2)."""
    now = clock.now()
    rows = conn.execute(
        "SELECT s.id AS sid, a.id AS aid, s.auditoria_id AS audid"
        " FROM solicitudes s JOIN autorizaciones a ON a.solicitud_id = s.id"
        " WHERE s.estado='APROBADA' AND a.estado='VIGENTE' AND a.ventana_fin <= ?",
        (_iso(now),)).fetchall()
    afectados = []
    for r in rows:
        conn.execute("UPDATE solicitudes SET estado='CANCELADA',"
                     " motivo_decision='Ventana vencida sin ejecutar',"
                     " actualizada_en=? WHERE id=?", (_iso(now), r["sid"]))
        conn.execute("UPDATE autorizaciones SET estado='EXPIRADA',"
                     " actualizado_en=? WHERE id=?", (_iso(now), r["aid"]))
        conn.execute("UPDATE auditorias SET estado='CANCELADA', actualizado_en=?"
                     " WHERE id=?", (_iso(now), r["audid"]))
        conn.execute("UPDATE trabajos SET estado='CANCELADO',"
                     " mensaje_error='Ventana vencida' WHERE autorizacion_id=?"
                     " AND estado IN ('PENDIENTE','EN_COLA')", (r["aid"],))
        afectados.append(r["sid"])
        audit_log.append(conn, accion="autorizacion.expirar", objeto_tipo="Autorizacion",
                         objeto_id=r["aid"], detalle="Ventana vencida sin ejecutar")
    conn.commit()
    return afectados


def emergency_stop(conn, *, actor_id: str, motivo: str) -> dict:
    """Interruptor de emergencia (doc 10 §7): detiene todo, revoca las
    solicitudes vigentes, cancela los trabajos y registra la interrupción.
    NO reanuda solo: no existe función de reanudación."""
    rbac.require(conn, actor_id, "emergencia.activar")
    now = clock.now()
    vigentes = conn.execute(
        "SELECT s.id AS sid, a.id AS aid FROM solicitudes s"
        " JOIN autorizaciones a ON a.solicitud_id = s.id"
        " WHERE s.estado IN ('APROBADA','EN REVISIÓN')").fetchall()
    n_sol = 0
    for r in vigentes:
        conn.execute("UPDATE solicitudes SET estado='REVOCADA',"
                     " motivo_decision='Interruptor de emergencia',"
                     " actualizada_en=? WHERE id=?", (_iso(now), r["sid"]))
        conn.execute("UPDATE autorizaciones SET estado='REVOCADA',"
                     " motivo_decision='Interruptor de emergencia',"
                     " actualizado_en=? WHERE id=?", (_iso(now), r["aid"]))
        n_sol += 1
    n_trb = conn.execute(
        "UPDATE trabajos SET estado='CANCELADO',"
        " mensaje_error='Interruptor de emergencia'"
        " WHERE estado IN ('PENDIENTE','EN_COLA','EN_EJECUCION')").rowcount
    eid = str(uuid.uuid4())
    conn.execute("INSERT INTO interruptor_emergencia (id, activado_por,"
                 " activado_en, motivo, solicitudes_revocadas, trabajos_cancelados)"
                 " VALUES (?,?,?,?,?,?)",
                 (eid, actor_id, _iso(now), motivo, n_sol, n_trb))
    conn.commit()
    audit_log.append(conn, accion="emergencia.activar", objeto_tipo="Emergencia",
                     objeto_id=eid, usuario_id=actor_id,
                     detalle=f"{motivo}; solicitudes revocadas={n_sol}; trabajos cancelados={n_trb}")
    return {"id": eid, "solicitudes_revocadas": n_sol,
            "trabajos_cancelados": n_trb, "motivo": motivo}


def authorization_covers(conn, autorizacion_id: str, *, activo_id: str,
                         paso: str, dominio: str) -> bool:
    """¿La autorización VIGENTE cubre este activo, este paso y este dominio?
    La comprueba el ejecutor, no la pantalla (doc 14 §3.2)."""
    aut = get_authorization(conn, autorizacion_id)
    now = clock.now()
    if aut["estado"] != "VIGENTE":
        return False
    if not (_parse(aut["ventana_inicio"]) <= now <= _parse(aut["ventana_fin"])):
        return False
    if aut["activo_id"] != activo_id:
        return False
    if paso not in aut["pruebas_permitidas"]:
        return False
    if dominio not in aut["dominios_autorizados"]:
        return False
    return True


def execution_allowed(conn, autorizacion_id: str, *, activo_id: str,
                      paso: str, dominio: str) -> tuple[bool, str]:
    """Enforcement DC-01: ¿se puede ejecutar esta prueba contra este activo?
    - Activo PROPIO → basta la AUT vigente que cubra activo/paso/dominio/ventana.
    - Activo TERCERO → se exigen LAS DOS: AUT vigente Y Registro de
      Autorización de tercero válido y vigente. Sin registro válido, no hay
      pruebas activas contra ese activo.
    Devuelve (permitido, motivo)."""
    from . import third_party

    if not authorization_covers(conn, autorizacion_id, activo_id=activo_id,
                                paso=paso, dominio=dominio):
        return False, "Sin autorización interna (AUT) vigente que cubra activo, paso, dominio y ventana"
    asset = conn.execute("SELECT origen FROM activos WHERE id = ?",
                         (activo_id,)).fetchone()
    if asset is None:
        return False, "Activo desconocido"
    if asset["origen"] == "TERCERO" and not third_party.has_valid_registro(conn, activo_id):
        return False, ("Activo de tercero sin Registro de Autorización válido y "
                       "vigente (DC-01): no hay pruebas activas contra él")
    return True, ""


def _parse(ts: str):
    return datetime.fromisoformat(ts)
