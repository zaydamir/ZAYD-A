"""Activos y verificación de propiedad (control 02 aprobado).

Entidad Activo (doc 12 §3.1): estado operativo y estado de verificación
separados. Métodos V-1 / V-2 / V-3 con sus reglas:
- Token de un solo uso, 7 días, solo se muestra una vez; se guarda su hash.
- Verificación válida 90 días; aviso 14 días antes; al caducar sin renovar,
  el activo pasa a EXCLUIDO con motivo «Verificación caducada».
- 3 intentos fallidos consecutivos → bloqueo de 24 h.
- V-3: doble responsable; si declarante y revisor son la misma persona, la
  verificación queda PENDIENTE hasta que otra persona la revise.
- Marca de sospecha: dominio de marca conocida / entidad pública / servicio
  de terceros exige V-3 con documento (lista mantenida por el Propietario).
- La verificación NO autoriza pruebas: cada auditoría requiere su propia
  autorización.

V-1/V-2 se comprueban contra FIXTURES LOCALES (`fixtures.py`), nunca contra
dominios reales ni con llamadas de red.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import timedelta

from . import audit_log, clock, config, crypto, rbac
from .errors import PermissionDenied, ValidationError
from .fixtures import FixtureHost

# Lista de marcas/entidades que disparan la marca de sospecha (control 02
# §3.2.4). La mantiene el Propietario en Configuración; esta es la lista
# inicial, documentada. Son nombres genéricos de ejemplo, no activos reales.
SUSPICIOUS_MARKS = ["google", "microsoft", "amazon", "facebook", "apple",
                    "gobierno", "banco", "github", "vercel", "supabase"]

ASSET_TYPES = ["SITIO_WEB", "REPOSITORIO", "BASE_DATOS", "SERVICIO", "OTRO"]
VERIFICATION_STATES = ["SIN_VERIFICAR", "VERIFICADO", "EXCLUIDO",
                       "BLOQUEADO_VERIFICACION"]


def _domain_of(ubicacion: str) -> str:
    """Extrae el dominio de la ubicación (URL o nombre). Sin red."""
    u = ubicacion.strip().lower()
    for prefix in ("https://", "http://"):
        if u.startswith(prefix):
            u = u[len(prefix):]
    return u.split("/")[0].split(":")[0].rstrip(".")


def register_asset(conn, *, actor_id: str, nombre: str, tipo: str,
                   ubicacion: str, propietario_id: str,
                   descripcion: str = "", origen: str = "PROPIO") -> dict:
    rbac.require(conn, actor_id, "activo.registrar")
    if tipo not in ASSET_TYPES:
        raise ValidationError(f"Tipo de activo desconocido: {tipo}")
    if origen not in ("PROPIO", "TERCERO"):
        raise ValidationError(f"Origen desconocido: {origen} (PROPIO/TERCERO)")
    dominio = _domain_of(ubicacion)
    if not dominio:
        raise ValidationError("La ubicación no tiene un dominio válido.")
    # Un activo EXCLUIDO no se puede re-registrar por silencio: se registra
    # de nuevo y vuelve a SIN_VERIFICAR, con registro del intento.
    asset_id = str(uuid.uuid4())
    now = clock.now()
    conn.execute(
        "INSERT INTO activos (id, nombre, tipo, descripcion, ubicacion,"
        " propietario_id, origen, estado, estado_verificacion, creado_en, creado_por,"
        " actualizado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (asset_id, nombre, tipo, descripcion, ubicacion, propietario_id,
         origen, "ACTIVO", "SIN_VERIFICAR", now.isoformat(), actor_id, now.isoformat()),
    )
    conn.commit()
    audit_log.append(conn, accion="activo.registrar", objeto_tipo="Activo",
                     objeto_id=asset_id, usuario_id=actor_id,
                     detalle=f"nombre={nombre} tipo={tipo} ubicacion={ubicacion} origen={origen}")
    return get_asset(conn, asset_id)


def get_asset(conn, asset_id: str) -> dict:
    row = conn.execute("SELECT * FROM activos WHERE id = ?", (asset_id,)).fetchone()
    if row is None:
        raise ValidationError("Activo desconocido.")
    return dict(row)


def issue_verification_token(conn, *, actor_id: str, asset_id: str,
                             metodo: str) -> dict:
    """Genera el token de un solo uso. El valor completo se devuelve UNA
    vez; después solo queda su hash. Token: 7 días."""
    rbac.require(conn, actor_id, "activo.verificar")
    asset = get_asset(conn, asset_id)
    now = clock.now()
    if asset["estado_verificacion"] == "BLOQUEADO_VERIFICACION":
        bloqueado = asset["bloqueado_verificacion_hasta"]
        if bloqueado and now < _parse(bloqueado):
            raise ValidationError("Activo bloqueado por verificación (24 h).")
        # Bloqueo vencido: vuelve a SIN_VERIFICAR y se puede emitir de nuevo.
        conn.execute("UPDATE activos SET estado_verificacion='SIN_VERIFICAR',"
                     " intentos_fallidos_verificacion=0,"
                     " bloqueado_verificacion_hasta=NULL WHERE id=?", (asset_id,))
        asset = get_asset(conn, asset_id)
    if metodo not in ("V-1", "V-2", "V-3"):
        raise ValidationError(f"Método desconocido: {metodo}")
    dominio = _domain_of(asset["ubicacion"])
    if any(mark in dominio for mark in SUSPICIOUS_MARKS) and metodo in ("V-1", "V-2"):
        raise ValidationError(
            "Marca de sospecha: este dominio exige V-3 con documento de autorización.")
    token = crypto.new_opaque_token()
    now = clock.now()
    conn.execute(
        "UPDATE activos SET metodo_verificacion=?, token_verificacion_hash=?,"
        " token_verificacion_caduca_en=?, actualizado_en=? WHERE id=?",
        (metodo, crypto.hash_token(token),
         (now + config.VERIFICATION_TOKEN_LIFETIME).isoformat(),
         now.isoformat(), asset_id),
    )
    conn.commit()
    audit_log.append(conn, accion="activo.token_emitir", objeto_tipo="Activo",
                     objeto_id=asset_id, usuario_id=actor_id,
                     detalle=f"metodo={metodo} (valor del token no registrado)")
    return {"asset_id": asset_id, "metodo": metodo, "token": token,
            "caduca_en": (now + config.VERIFICATION_TOKEN_LIFETIME).isoformat(),
            "dominio": dominio}


def _fail_attempt(conn, asset: dict, actor_id: str, motivo: str) -> None:
    fallos = asset["intentos_fallidos_verificacion"] + 1
    now = clock.now()
    bloqueado_hasta = None
    nuevo_estado = asset["estado_verificacion"]
    if fallos >= config.VERIFICATION_MAX_FAILED_ATTEMPTS:
        bloqueado_hasta = now + config.VERIFICATION_BLOCK_DURATION
        nuevo_estado = "BLOQUEADO_VERIFICACION"
    conn.execute(
        "UPDATE activos SET intentos_fallidos_verificacion=?,"
        " bloqueado_verificacion_hasta=?, estado_verificacion=?,"
        " actualizado_en=? WHERE id=?",
        (fallos, bloqueado_hasta.isoformat() if bloqueado_hasta else None,
         nuevo_estado, now.isoformat(), asset["id"]),
    )
    conn.commit()
    audit_log.append(conn, accion="activo.verificar_fallido", objeto_tipo="Activo",
                     objeto_id=asset["id"], usuario_id=actor_id, resultado="FALLO",
                     detalle=f"{motivo} intentos_fallidos={fallos}")


def _succeed(conn, asset: dict, actor_id: str, metodo: str,
             evidencia_ref: str) -> dict:
    now = clock.now()
    conn.execute(
        "UPDATE activos SET estado_verificacion='VERIFICADO',"
        " metodo_verificacion=?, evidencia_verificacion_ref=?, verificado_en=?,"
        " verificacion_caduca_en=?, token_verificacion_hash=NULL,"
        " token_verificacion_caduca_en=NULL, intentos_fallidos_verificacion=0,"
        " bloqueado_verificacion_hasta=NULL, motivo_exclusion=NULL,"
        " actualizado_en=? WHERE id=?",
        (metodo, evidencia_ref, now.isoformat(),
         (now + config.VERIFICATION_VALIDITY).isoformat(),
         now.isoformat(), asset["id"]),
    )
    conn.commit()
    audit_log.append(conn, accion="activo.verificar", objeto_tipo="Activo",
                     objeto_id=asset["id"], usuario_id=actor_id,
                     detalle=f"metodo={metodo} evidencia={evidencia_ref}")
    return get_asset(conn, asset["id"])


def verify_v1(conn, fixtures: FixtureHost, *, actor_id: str, asset_id: str,
              token: str) -> dict:
    """V-1: el fixture local simula el archivo publicado en el dominio."""
    rbac.require(conn, actor_id, "activo.verificar")
    asset = get_asset(conn, asset_id)
    now = clock.now()
    if asset["estado_verificacion"] == "BLOQUEADO_VERIFICACION":
        bloqueado = asset["bloqueado_verificacion_hasta"]
        if bloqueado and now < _parse(bloqueado):
            raise ValidationError("Activo bloqueado por verificación (24 h).")
        conn.execute("UPDATE activos SET estado_verificacion='SIN_VERIFICAR',"
                     " intentos_fallidos_verificacion=0,"
                     " bloqueado_verificacion_hasta=NULL WHERE id=?", (asset_id,))
        asset = get_asset(conn, asset_id)
    if asset["metodo_verificacion"] != "V-1":
        raise ValidationError("No hay token V-1 emitido para este activo.")
    if asset["token_verificacion_caduca_en"] and now > _parse(asset["token_verificacion_caduca_en"]):
        _fail_attempt(conn, asset, actor_id, "token caducado")
        raise ValidationError("El token de verificación caducó (7 días).")
    if crypto.hash_token(token) != asset["token_verificacion_hash"]:
        _fail_attempt(conn, asset, actor_id, "token incorrecto")
        raise ValidationError("El token no coincide.")
    dominio = _domain_of(asset["ubicacion"])
    publicado = fixtures.read_v1_file(dominio)
    if publicado != token:
        _fail_attempt(conn, asset, actor_id, "archivo no publicado o contenido distinto")
        raise ValidationError("El archivo de verificación no está publicado con ese contenido.")
    evidencia = (f"V-1 https://{dominio}/sentinel-verify-<TOKEN>.txt "
                 f"sha256={hashlib.sha256(token.encode()).hexdigest()[:16]}…")
    return _succeed(conn, asset, actor_id, "V-1", evidencia)


def verify_v2(conn, fixtures: FixtureHost, *, actor_id: str, asset_id: str,
              token: str) -> dict:
    """V-2: el fixture local simula el registro TXT publicado en el DNS."""
    rbac.require(conn, actor_id, "activo.verificar")
    asset = get_asset(conn, asset_id)
    now = clock.now()
    if asset["metodo_verificacion"] != "V-2":
        raise ValidationError("No hay token V-2 emitido para este activo.")
    if asset["token_verificacion_caduca_en"] and now > _parse(asset["token_verificacion_caduca_en"]):
        _fail_attempt(conn, asset, actor_id, "token caducado")
        raise ValidationError("El token de verificación caducó (7 días).")
    if crypto.hash_token(token) != asset["token_verificacion_hash"]:
        _fail_attempt(conn, asset, actor_id, "token incorrecto")
        raise ValidationError("El token no coincide.")
    dominio = _domain_of(asset["ubicacion"])
    txt = fixtures.read_v2_txt(dominio)
    if txt != f"sentinel-verify={token}":
        _fail_attempt(conn, asset, actor_id, "registro TXT no publicado o distinto")
        raise ValidationError("El registro TXT no está publicado con ese valor.")
    evidencia = (f"V-2 TXT sentinel-verify=<TOKEN> en {dominio} "
                 f"sha256={hashlib.sha256(token.encode()).hexdigest()[:16]}…")
    return _succeed(conn, asset, actor_id, "V-2", evidencia)


def verify_v3(conn, *, actor_id: str, asset_id: str, declarante_id: str,
              revisor_id: str, referencia_documento: str,
              declaracion: str) -> dict:
    """V-3: declaración escrita + revisión por un segundo responsable.
    Si declarante y revisor son la misma persona, queda PENDIENTE."""
    rbac.require(conn, actor_id, "activo.verificar")
    asset = get_asset(conn, asset_id)
    if declarante_id == revisor_id:
        audit_log.append(conn, accion="activo.verificar_v3_pendiente",
                         objeto_tipo="Activo", objeto_id=asset_id,
                         usuario_id=actor_id, resultado="DENEGADO",
                         detalle="V-3: declarante y revisor son la misma persona")
        raise ValidationError(
            "V-3 exige doble responsable: declarante y revisor no pueden ser la misma persona.")
    evidencia = (f"V-3 declaración de {declarante_id}, revisor {revisor_id}, "
                 f"ref={referencia_documento}")
    return _succeed(conn, asset, actor_id, "V-3", evidencia)


def expire_verifications(conn) -> list[str]:
    """Caducidad de 90 días: el activo pasa a EXCLUIDO con motivo
    «Verificación caducada» (control 02 §3.2.5). Devuelve los ids afectados."""
    now = clock.now()
    rows = conn.execute(
        "SELECT id FROM activos WHERE estado_verificacion='VERIFICADO'"
        " AND verificacion_caduca_en IS NOT NULL AND verificacion_caduca_en <= ?",
        (now.isoformat(),)).fetchall()
    afectados = []
    for r in rows:
        conn.execute(
            "UPDATE activos SET estado_verificacion='EXCLUIDO',"
            " motivo_exclusion='Verificación caducada', actualizado_en=?"
            " WHERE id=?", (now.isoformat(), r["id"]))
        afectados.append(r["id"])
        audit_log.append(conn, accion="activo.verificacion_caducada",
                         objeto_tipo="Activo", objeto_id=r["id"],
                         detalle="Verificación caducada (90 días)")
    conn.commit()
    return afectados


def exclude_asset(conn, *, actor_id: str, asset_id: str, motivo: str) -> dict:
    rbac.require(conn, actor_id, "activo.excluir")
    now = clock.now()
    conn.execute("UPDATE activos SET estado_verificacion='EXCLUIDO',"
                 " motivo_exclusion=?, actualizado_en=? WHERE id=?",
                 (motivo, now.isoformat(), asset_id))
    conn.commit()
    audit_log.append(conn, accion="activo.excluir", objeto_tipo="Activo",
                     objeto_id=asset_id, usuario_id=actor_id, detalle=motivo)
    return get_asset(conn, asset_id)


def is_auditable(conn, asset_id: str) -> bool:
    """¿El activo admite auditorías? (DC-01)
    - PROPIO: estado ACTIVO y verificación VERIFICADO.
    - TERCERO: estado ACTIVO y un Registro de Autorización válido y vigente
      (la verificación de propiedad no se le exige: el tercero no puede
      completarla por el usuario).
    Un activo SIN_VERIFICAR o EXCLUIDO sin registro válido no es auditable
    aunque su estado operativo sea ACTIVO (doc 12 §3.1)."""
    from . import third_party

    asset = get_asset(conn, asset_id)
    if asset["estado"] != "ACTIVO":
        return False
    if asset["origen"] == "TERCERO":
        return (asset["estado_verificacion"] != "EXCLUIDO"
                and third_party.has_valid_registro(conn, asset_id))
    return asset["estado_verificacion"] == "VERIFICADO"


def _parse(ts: str):
    from datetime import datetime
    return datetime.fromisoformat(ts)
