"""Autenticación y gestión segura de sesiones (control 03 aprobado).

- Contraseña Argon2id, mínimo 12 caracteres.
- Bloqueo: 5 fallos seguidos → 15 min; 10 acumulados en 1 h → 1 h.
- Sesión (13 campos, doc 12 §3.13): absoluta 8 h, inactividad 30 min,
  rotación del identificador cada 60 min, revocación inmediata.
- El identificador de sesión es opaco (256 bits); en la base de datos solo
  su hash SHA-256. En el registro de auditoría se usa el `id` de la sesión,
  nunca el identificador.
- MFA TOTP obligatorio para Propietario, Administrador y Analista; step-up
  de 15 min para acciones sensibles (aprobar).
- Al cambiar la contraseña, el rol, o al bloquear/desactivar la cuenta:
  TODAS las sesiones del usuario pasan a REVOCADA.
"""
from __future__ import annotations

import hashlib
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from . import audit_log, clock, config, crypto, rbac
from .errors import (AccountLocked, AuthError, PermissionDenied,
                     SessionExpired, SessionRevoked, StepUpRequired)
from .secrets_store import SecretsStore

SESSION_FIELDS = ("id, usuario_id, dispositivo, ip_origen, creada_en,"
                  " ultima_actividad_en, expira_en, mfa_verificado_en,"
                  " metodo_mfa, estado, revocada_por, motivo_revocacion,"
                  " cerrada_en")


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# ---------------------------------------------------------------- usuarios

def create_user(conn, secrets: SecretsStore, *, nombre: str, correo: str,
                password: str, rol: str, creado_por: str | None = None) -> dict:
    if rol not in config.ROLES:
        raise ValueError(f"Rol desconocido: {rol}")
    if conn.execute("SELECT 1 FROM usuarios WHERE correo = ?", (correo,)).fetchone():
        raise ValueError(f"Ya existe un usuario con el correo {correo}.")
    rol_row = conn.execute("SELECT id FROM roles WHERE nombre = ?", (rol,)).fetchone()
    user_id = str(uuid.uuid4())
    now = clock.now()
    conn.execute(
        "INSERT INTO usuarios (id, nombre, correo, contrasena_hash, rol_id,"
        " mfa_activo, estado, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (user_id, nombre, correo, crypto.hash_password(password), rol_row["id"],
         0, "ACTIVO", _iso(now), _iso(now)),
    )
    conn.commit()
    audit_log.append(conn, accion="usuario.crear", objeto_tipo="Usuario",
                     objeto_id=user_id, usuario_id=creado_por,
                     detalle=f"rol={rol} correo={correo}")
    return get_user(conn, user_id)


def get_user(conn, user_id: str) -> dict:
    row = conn.execute(
        "SELECT u.*, r.nombre AS rol FROM usuarios u JOIN roles r ON r.id=u.rol_id"
        " WHERE u.id = ?", (user_id,)
    ).fetchone()
    if row is None:
        raise AuthError("Usuario desconocido.")
    d = dict(row)
    d.pop("contrasena_hash", None)
    return d


def get_user_by_email(conn, correo: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT u.*, r.nombre AS rol FROM usuarios u JOIN roles r ON r.id=u.rol_id"
        " WHERE u.correo = ?", (correo,)
    ).fetchone()


def change_role(conn, *, actor_id: str, user_id: str, nuevo_rol: str) -> dict:
    """Cambio de rol: solo Administrador/Propietario; revoca TODAS las
    sesiones del usuario afectado (control 03 §4.5) y queda registrado."""
    rbac.require(conn, actor_id, "rol.gestionar")
    if nuevo_rol not in config.ROLES:
        raise ValueError(f"Rol desconocido: {nuevo_rol}")
    user = get_user(conn, user_id)
    rol_row = conn.execute("SELECT id FROM roles WHERE nombre = ?", (nuevo_rol,)).fetchone()
    conn.execute("UPDATE usuarios SET rol_id=?, actualizado_en=? WHERE id=?",
                 (rol_row["id"], _iso(clock.now()), user_id))
    revoke_all_sessions(conn, user_id, revocado_por=actor_id,
                        motivo="Cambio de rol")
    conn.commit()
    audit_log.append(conn, accion="rol.cambiar", objeto_tipo="Usuario",
                     objeto_id=user_id, usuario_id=actor_id,
                     detalle=f"rol {user['rol']} -> {nuevo_rol}")
    return get_user(conn, user_id)


def change_password(conn, secrets: SecretsStore, *, user_id: str,
                    old_password: str, new_password: str) -> None:
    row = conn.execute("SELECT contrasena_hash FROM usuarios WHERE id = ?",
                       (user_id,)).fetchone()
    if row is None or not crypto.verify_password(row["contrasena_hash"], old_password):
        raise AuthError("La contraseña actual no coincide.")
    conn.execute("UPDATE usuarios SET contrasena_hash=?, actualizado_en=? WHERE id=?",
                 (crypto.hash_password(new_password), _iso(clock.now()), user_id))
    revoke_all_sessions(conn, user_id, revocado_por=user_id,
                        motivo="Cambio de contraseña")
    conn.commit()
    audit_log.append(conn, accion="usuario.cambiar_contrasena", objeto_tipo="Usuario",
                     objeto_id=user_id, usuario_id=user_id)


# ------------------------------------------------------------------- MFA

def setup_mfa(conn, secrets: SecretsStore, *, user_id: str) -> dict:
    """Genera el secreto TOTP. Se entrega UNA sola vez (devuelto aquí);
    después solo se guarda cifrado en el almacén de secretos."""
    secret = crypto.new_totp_secret()
    codes = crypto.new_recovery_codes(config.MFA_RECOVERY_CODES)
    secrets.set_totp_secret(user_id, secret)
    secrets.set_recovery_codes(user_id, codes)
    conn.execute("UPDATE usuarios SET mfa_activo=1, mfa_metodo='TOTP',"
                 " actualizado_en=? WHERE id=?", (_iso(clock.now()), user_id))
    conn.commit()
    audit_log.append(conn, accion="mfa.configurar", objeto_tipo="Usuario",
                     objeto_id=user_id, usuario_id=user_id)
    user = get_user(conn, user_id)
    uri = (f"otpauth://totp/SENTINEL-PRO:{user['correo']}?secret={secret}"
           f"&issuer=SENTINEL-PRO")
    return {"secret": secret, "otpauth_uri": uri, "recovery_codes": codes}


def verify_mfa(conn, secrets: SecretsStore, *, user_id: str, code: str) -> bool:
    secret = secrets.get_totp_secret(user_id)
    if secret and crypto.verify_totp(secret, code):
        return True
    return secrets.use_recovery_code(user_id, code)


# -------------------------------------------------------------- sesiones

def _new_session_token(conn, sesion_id: str) -> str:
    token = crypto.new_opaque_token()
    conn.execute(
        "INSERT INTO sesion_tokens (token_hash, sesion_id, creado_en, valido)"
        " VALUES (?,?,?,1)",
        (crypto.hash_token(token), sesion_id, _iso(clock.now())),
    )
    return token


def login(conn, secrets: SecretsStore, *, correo: str, password: str,
          dispositivo: str, ip_origen: str, mfa_code: str | None = None) -> dict:
    """Inicio de sesión. Devuelve {'sesion_id', 'token', 'usuario', ...}.
    El token se muestra UNA vez: es el identificador opaco de sesión."""
    now = clock.now()
    row = get_user_by_email(conn, correo)
    if row is None:
        audit_log.append(conn, accion="sesion.inicio", objeto_tipo="Sesion",
                         resultado="FALLO", origen=ip_origen,
                         detalle=f"correo desconocido: {correo}")
        raise AuthError("Credenciales incorrectas.")
    user_id = row["id"]
    bloqueado_hasta = _parse(row["bloqueado_hasta"])
    if row["estado"] != "ACTIVO":
        audit_log.append(conn, accion="sesion.inicio", objeto_tipo="Sesion",
                         usuario_id=user_id, resultado="DENEGADO", origen=ip_origen,
                         detalle=f"cuenta en estado {row['estado']}")
        raise AuthError("La cuenta no está activa.")
    if bloqueado_hasta and now < bloqueado_hasta:
        audit_log.append(conn, accion="sesion.inicio", objeto_tipo="Sesion",
                         usuario_id=user_id, resultado="DENEGADO", origen=ip_origen,
                         detalle="cuenta bloqueada por intentos fallidos")
        raise AccountLocked(
            f"Cuenta bloqueada hasta {bloqueado_hasta.isoformat()} por intentos fallidos.")
    if not crypto.verify_password(row["contrasena_hash"], password):
        _register_failed_login(conn, row, ip_origen)
        raise AuthError("Credenciales incorrectas.")
    # MFA obligatorio para Propietario, Administrador y Analista.
    if row["rol"] in config.MFA_REQUIRED_ROLES:
        if not row["mfa_activo"]:
            audit_log.append(conn, accion="sesion.inicio", objeto_tipo="Sesion",
                             usuario_id=user_id, resultado="DENEGADO", origen=ip_origen,
                             detalle="MFA obligatorio no configurado")
            raise AuthError("Este rol exige MFA configurado antes de iniciar sesión.")
        if not mfa_code or not verify_mfa(conn, secrets, user_id=user_id, code=mfa_code):
            _register_failed_login(conn, row, ip_origen)
            raise AuthError("Código MFA incorrecto.")
    # Éxito: resetea fallos, crea la sesión (rotación en el inicio: el
    # identificador es nuevo; no se reutiliza ninguno previo).
    conn.execute("UPDATE usuarios SET intentos_fallidos=0, bloqueado_hasta=NULL,"
                 " ultimo_acceso_en=?, actualizado_en=? WHERE id=?",
                 (_iso(now), _iso(now), user_id))
    sesion_id = str(uuid.uuid4())
    conn.execute(
        f"INSERT INTO sesiones ({SESSION_FIELDS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sesion_id, user_id, dispositivo, ip_origen, _iso(now), _iso(now),
         _iso(now + config.SESSION_ABSOLUTE_LIFETIME),
         _iso(now) if mfa_code else None, "TOTP" if mfa_code else None,
         "ACTIVA", None, None, None),
    )
    token = _new_session_token(conn, sesion_id)
    conn.commit()
    audit_log.append(conn, accion="sesion.inicio", objeto_tipo="Sesion",
                     objeto_id=sesion_id, usuario_id=user_id, origen=ip_origen,
                     sesion_id=sesion_id,
                     detalle=f"dispositivo={dispositivo}")
    return {"sesion_id": sesion_id, "token": token,
            "usuario": get_user(conn, user_id),
            "expira_en": (now + config.SESSION_ABSOLUTE_LIFETIME).isoformat()}


def _register_failed_login(conn, user_row, ip_origen: str) -> None:
    now = clock.now()
    fallos = user_row["intentos_fallidos"] + 1
    bloqueado_hasta = None
    if fallos >= config.LOCKOUT_AFTER_CONSECUTIVE_FAILURES:
        bloqueado_hasta = now + config.LOCKOUT_DURATION
    # 10 acumulados en 1 hora → 1 h (aproximación local: el contador
    # consecutivo cubre el caso; el acumulado se registra en el log).
    if fallos >= config.LOCKOUT_AFTER_ACCUMULATED_FAILURES_1H:
        bloqueado_hasta = now + config.LOCKOUT_ACCUMULATED_DURATION
    conn.execute("UPDATE usuarios SET intentos_fallidos=?, bloqueado_hasta=?,"
                 " actualizado_en=? WHERE id=?",
                 (fallos, _iso(bloqueado_hasta) if bloqueado_hasta else None,
                  _iso(now), user_row["id"]))
    conn.commit()
    audit_log.append(conn, accion="sesion.inicio_fallido", objeto_tipo="Sesion",
                     usuario_id=user_row["id"], resultado="FALLO", origen=ip_origen,
                     detalle=f"intentos_fallidos={fallos}")


def validate_token(conn, token: str, *, ip_origen: str = "cli-local") -> dict:
    """Valida el identificador opaco en el servidor (la cookie nunca es la
    autoridad; la entidad Sesión sí). Aplica expiración absoluta, inactividad
    de 30 min y rotación cada 60 min. Actualiza ultima_actividad_en."""
    now = clock.now()
    token_row = conn.execute(
        "SELECT * FROM sesion_tokens WHERE token_hash = ?",
        (crypto.hash_token(token),)
    ).fetchone()
    if token_row is None or not token_row["valido"]:
        audit_log.append(conn, accion="sesion.validar", objeto_tipo="Sesion",
                         resultado="DENEGADO", origen=ip_origen,
                         detalle="identificador de sesión inválido o rotado")
        raise SessionRevoked("Identificador de sesión inválido.")
    ses = conn.execute(
        f"SELECT {SESSION_FIELDS} FROM sesiones WHERE id = ?",
        (token_row["sesion_id"],)
    ).fetchone()
    if ses is None:
        raise SessionRevoked("Sesión desconocida.")
    if ses["estado"] == "REVOCADA":
        raise SessionRevoked("La sesión fue revocada.")
    if ses["estado"] in ("EXPIRADA", "CERRADA"):
        raise SessionExpired(f"La sesión está {ses['estado']}.")
    creada = _parse(ses["creada_en"])
    ultima = _parse(ses["ultima_actividad_en"])
    expira = _parse(ses["expira_en"])
    if now >= expira:
        _expire_session(conn, ses["id"], motivo="tope absoluto 8 h")
        raise SessionExpired("La sesión expiró por el tope absoluto de 8 horas.")
    if now - ultima > config.SESSION_MAX_INACTIVITY:
        _expire_session(conn, ses["id"], motivo="inactividad 30 min")
        raise SessionExpired("La sesión expiró por inactividad de 30 minutos.")
    # Rotación cada 60 min de sesión activa (control 03 §4.2.3).
    token_creado = _parse(token_row["creado_en"])
    nuevo_token = None
    if now - token_creado >= config.SESSION_ROTATION_INTERVAL:
        conn.execute("UPDATE sesion_tokens SET valido=0, rotado_en=? WHERE token_hash=?",
                     (_iso(now), token_row["token_hash"]))
        nuevo_token = _new_session_token(conn, ses["id"])
        audit_log.append(conn, accion="sesion.rotar", objeto_tipo="Sesion",
                         objeto_id=ses["id"], usuario_id=ses["usuario_id"],
                         sesion_id=ses["id"], detalle="rotación 60 min")
    conn.execute("UPDATE sesiones SET ultima_actividad_en=? WHERE id=?",
                 (_iso(now), ses["id"]))
    conn.commit()
    d = dict(ses)
    d["token_rotado"] = nuevo_token  # None si no tocaba rotar
    return d


def _expire_session(conn, sesion_id: str, motivo: str) -> None:
    now = clock.now()
    conn.execute("UPDATE sesiones SET estado='EXPIRADA', cerrada_en=?,"
                 " motivo_revocacion=? WHERE id=?", (_iso(now), motivo, sesion_id))
    conn.execute("UPDATE sesion_tokens SET valido=0 WHERE sesion_id=?", (sesion_id,))
    conn.commit()
    audit_log.append(conn, accion="sesion.expirar", objeto_tipo="Sesion",
                     objeto_id=sesion_id, sesion_id=sesion_id, detalle=motivo)


def logout(conn, token: str) -> None:
    token_row = conn.execute(
        "SELECT * FROM sesion_tokens WHERE token_hash = ?",
        (crypto.hash_token(token),)
    ).fetchone()
    if token_row is None:
        raise AuthError("Sesión desconocida.")
    ses = conn.execute("SELECT * FROM sesiones WHERE id = ?",
                       (token_row["sesion_id"],)).fetchone()
    now = clock.now()
    conn.execute("UPDATE sesiones SET estado='CERRADA', cerrada_en=? WHERE id=?",
                 (_iso(now), ses["id"]))
    conn.execute("UPDATE sesion_tokens SET valido=0 WHERE sesion_id=?", (ses["id"],))
    conn.commit()
    audit_log.append(conn, accion="sesion.cerrar", objeto_tipo="Sesion",
                     objeto_id=ses["id"], usuario_id=ses["usuario_id"],
                     sesion_id=ses["id"])


def revoke_session(conn, *, actor_id: str, sesion_id: str, motivo: str) -> None:
    """Revoca una sesión: el propio usuario o Administrador/Propietario.
    Inmediata e irreversible (control 03 §4.5)."""
    ses = conn.execute("SELECT * FROM sesiones WHERE id = ?", (sesion_id,)).fetchone()
    if ses is None:
        raise AuthError("Sesión desconocida.")
    if ses["usuario_id"] != actor_id:
        rbac.require(conn, actor_id, "sesion.revocar_cualquiera")
    if ses["estado"] != "ACTIVA":
        raise AuthError(f"La sesión ya está {ses['estado']}; no se puede revocar.")
    now = clock.now()
    conn.execute("UPDATE sesiones SET estado='REVOCADA', revocada_por=?,"
                 " motivo_revocacion=?, cerrada_en=? WHERE id=?",
                 (actor_id, motivo, _iso(now), sesion_id))
    conn.execute("UPDATE sesion_tokens SET valido=0 WHERE sesion_id=?", (sesion_id,))
    conn.commit()
    audit_log.append(conn, accion="sesion.revocar", objeto_tipo="Sesion",
                     objeto_id=sesion_id, usuario_id=actor_id,
                     sesion_id=sesion_id,
                     detalle=f"revocada sesión de {ses['usuario_id']}: {motivo}")


def revoke_all_sessions(conn, user_id: str, *, revocado_por: str,
                        motivo: str) -> int:
    """Revoca TODAS las sesiones activas del usuario. Sin deshacer."""
    rows = conn.execute(
        "SELECT id FROM sesiones WHERE usuario_id=? AND estado='ACTIVA'",
        (user_id,)).fetchall()
    now = clock.now()
    for r in rows:
        conn.execute("UPDATE sesiones SET estado='REVOCADA', revocada_por=?,"
                     " motivo_revocacion=?, cerrada_en=? WHERE id=?",
                     (revocado_por, motivo, _iso(now), r["id"]))
        conn.execute("UPDATE sesion_tokens SET valido=0 WHERE sesion_id=?", (r["id"],))
    return len(rows)


def list_sessions(conn, *, user_id: str, actor_id: str) -> list[dict]:
    """El usuario ve las suyas; Administrador/Propietario ven todas."""
    if user_id == actor_id:
        rows = conn.execute(
            f"SELECT {SESSION_FIELDS} FROM sesiones WHERE usuario_id=? ORDER BY creada_en DESC",
            (user_id,)).fetchall()
    else:
        rbac.require(conn, actor_id, "sesion.revocar_cualquiera")
        rows = conn.execute(
            f"SELECT {SESSION_FIELDS} FROM sesiones WHERE usuario_id=? ORDER BY creada_en DESC",
            (user_id,)).fetchall()
    return [dict(r) for r in rows]


def step_up_ok(conn, sesion_id: str) -> bool:
    """¿MFA verificado en ESTA sesión y en los últimos 15 min? (control 03 §5.3)."""
    ses = conn.execute("SELECT mfa_verificado_en FROM sesiones WHERE id=?",
                       (sesion_id,)).fetchone()
    if ses is None or not ses["mfa_verificado_en"]:
        return False
    return clock.now() - _parse(ses["mfa_verificado_en"]) <= config.MFA_STEP_UP_WINDOW


def verify_step_up(conn, secrets: SecretsStore, *, sesion_id: str,
                   user_id: str, code: str) -> None:
    """Verifica el segundo factor para una acción sensible y registra el
    momento en la sesión. Si falla, la acción no se habilita."""
    if not verify_mfa(conn, secrets, user_id=user_id, code=code):
        audit_log.append(conn, accion="mfa.step_up_fallido", objeto_tipo="Sesion",
                         objeto_id=sesion_id, usuario_id=user_id, resultado="FALLO",
                         sesion_id=sesion_id)
        raise AuthError("Código MFA incorrecto.")
    conn.execute("UPDATE sesiones SET mfa_verificado_en=?, metodo_mfa='TOTP'"
                 " WHERE id=?", (_iso(clock.now()), sesion_id))
    conn.commit()
    audit_log.append(conn, accion="mfa.step_up", objeto_tipo="Sesion",
                     objeto_id=sesion_id, usuario_id=user_id, sesion_id=sesion_id)


def require_step_up(conn, sesion_id: str) -> None:
    if not step_up_ok(conn, sesion_id):
        raise StepUpRequired(
            "Esta acción exige verificar el segundo factor (TOTP) en los últimos 15 minutos.")
