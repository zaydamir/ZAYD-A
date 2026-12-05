"""Registros de Autorización de terceros (DC-01, 2026-12-04).

Un activo de un tercero (sitios de amigos, proyectos de la escuela —
proyecto educativo, no comercial) NO se verifica por propiedad: se registra
con un Registro de Autorización documentado ANTES de cualquier prueba
activa. Campos: quién autoriza (nombre), relación con el activo
(dueno/admin/profesor), contacto si lo hay, alcance autorizado (qué pruebas),
fecha y vencimiento.

Reglas de enforcement (las comprueba `approvals.execution_allowed`):
- Activo PROPIO → basta la aprobación interna del Propietario (AUT vigente).
- Activo TERCERO → se exigen LAS DOS: AUT vigente Y registro de
  autorización válido y vigente. Sin registro válido y vigente, NO hay
  pruebas activas contra ese activo.
- El registro ES la autorización específica que exige la regla «no atacar
  sistemas de terceros / no escanear sin autorización específica», y queda
  en el registro de auditoría.

No confundir con la entidad Autorización (AUT-XXX): esa es la aprobación
interna del Propietario para ejecutar pruebas; esta es la autorización del
titular del activo de tercero.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid

from . import audit_log, clock, rbac
from .errors import PermissionDenied, ValidationError

RELACIONES = ["DUENO", "ADMIN", "PROFESOR"]
ESTADOS = ["VIGENTE", "EXPIRADA", "REVOCADA"]


def _canonical_hash(activo_id: str, autorizador_nombre: str, relacion: str,
                    contacto: str | None, alcance: str,
                    fecha_autorizacion: str, fecha_vencimiento: str) -> str:
    payload = {
        "activo_id": activo_id,
        "autorizador_nombre": autorizador_nombre,
        "relacion": relacion,
        "contacto": contacto or "",
        "alcance": alcance,
        "fecha_autorizacion": fecha_autorizacion,
        "fecha_vencimiento": fecha_vencimiento,
    }
    canon = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def create_registro(conn, *, actor_id: str, activo_id: str,
                    autorizador_nombre: str, relacion: str,
                    contacto: str | None, alcance: str,
                    fecha_vencimiento) -> dict:
    """Crea el registro. Solo el Propietario (DC-01; es una decisión de
    autorización). El activo debe ser de origen TERCERO."""
    rbac.require(conn, actor_id, "autorizacion_tercero.gestionar")
    if relacion not in RELACIONES:
        raise ValidationError(f"Relación desconocida: {relacion} (DUENO/ADMIN/PROFESOR)")
    asset = conn.execute("SELECT * FROM activos WHERE id = ?", (activo_id,)).fetchone()
    if asset is None:
        raise ValidationError("Activo desconocido.")
    if asset["origen"] != "TERCERO":
        raise ValidationError("El registro de autorización solo se aplica a activos de origen TERCERO.")
    if not autorizador_nombre.strip():
        raise ValidationError("El nombre de quien autoriza es obligatorio.")
    if not alcance.strip():
        raise ValidationError("El alcance autorizado es obligatorio.")
    now = clock.now()
    if fecha_vencimiento <= now:
        raise ValidationError("La fecha de vencimiento debe estar en el futuro.")
    registro_id = str(uuid.uuid4())
    h = _canonical_hash(activo_id, autorizador_nombre, relacion, contacto,
                        alcance, now.isoformat(), fecha_vencimiento.isoformat())
    conn.execute(
        "INSERT INTO registros_autorizacion (id, activo_id, autorizador_nombre,"
        " relacion, contacto, alcance, fecha_autorizacion, fecha_vencimiento,"
        " estado, creado_por, hash, creado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (registro_id, activo_id, autorizador_nombre, relacion, contacto,
         alcance, now.isoformat(), fecha_vencimiento.isoformat(), "VIGENTE",
         actor_id, h, now.isoformat()),
    )
    conn.commit()
    audit_log.append(conn, accion="autorizacion_tercero.crear",
                     objeto_tipo="RegistroAutorizacion", objeto_id=registro_id,
                     usuario_id=actor_id,
                     detalle=f"activo={activo_id} autorizador={autorizador_nombre} relacion={relacion} vence={fecha_vencimiento.isoformat()}")
    return get_registro(conn, registro_id)


def get_registro(conn, registro_id: str) -> dict:
    row = conn.execute("SELECT * FROM registros_autorizacion WHERE id = ?",
                       (registro_id,)).fetchone()
    if row is None:
        raise ValidationError("Registro de autorización desconocido.")
    return dict(row)


def list_registros(conn, activo_id: str | None = None) -> list[dict]:
    if activo_id:
        rows = conn.execute("SELECT * FROM registros_autorizacion WHERE activo_id=?"
                            " ORDER BY creado_en DESC", (activo_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM registros_autorizacion ORDER BY creado_en DESC").fetchall()
    return [dict(r) for r in rows]


def has_valid_registro(conn, activo_id: str) -> bool:
    """¿Existe un registro VIGENTE y no vencido para este activo?"""
    now = clock.now().isoformat()
    row = conn.execute(
        "SELECT 1 FROM registros_autorizacion WHERE activo_id=? AND estado='VIGENTE'"
        " AND fecha_vencimiento > ? LIMIT 1", (activo_id, now)).fetchone()
    return row is not None


def verify_registro_hash(conn, registro_id: str) -> bool:
    """Verifica la integridad del registro contra su hash."""
    r = get_registro(conn, registro_id)
    h = _canonical_hash(r["activo_id"], r["autorizador_nombre"], r["relacion"],
                        r["contacto"], r["alcance"], r["fecha_autorizacion"],
                        r["fecha_vencimiento"])
    return h == r["hash"]


def revoke_registro(conn, *, actor_id: str, registro_id: str, motivo: str) -> dict:
    """Revoca el registro. Solo el Propietario. Inmediata, sin reactivación."""
    rbac.require(conn, actor_id, "autorizacion_tercero.gestionar")
    r = get_registro(conn, registro_id)
    if r["estado"] != "VIGENTE":
        raise ValidationError(f"El registro está {r['estado']}; no se puede revocar.")
    conn.execute("UPDATE registros_autorizacion SET estado='REVOCADA' WHERE id=?",
                 (registro_id,))
    conn.commit()
    audit_log.append(conn, accion="autorizacion_tercero.revocar",
                     objeto_tipo="RegistroAutorizacion", objeto_id=registro_id,
                     usuario_id=actor_id, detalle=motivo)
    return get_registro(conn, registro_id)


def expire_registros(conn) -> list[str]:
    """Caducidad automática: los registros vencidos pasan a EXPIRADA."""
    now = clock.now().isoformat()
    rows = conn.execute(
        "SELECT id FROM registros_autorizacion WHERE estado='VIGENTE'"
        " AND fecha_vencimiento <= ?", (now,)).fetchall()
    afectados = []
    for r in rows:
        conn.execute("UPDATE registros_autorizacion SET estado='EXPIRADA' WHERE id=?",
                     (r["id"],))
        afectados.append(r["id"])
        audit_log.append(conn, accion="autorizacion_tercero.expirar",
                         objeto_tipo="RegistroAutorizacion", objeto_id=r["id"],
                         detalle="Fecha de vencimiento alcanzada")
    conn.commit()
    return afectados
