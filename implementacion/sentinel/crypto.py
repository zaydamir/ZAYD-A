"""Criptografía de la plataforma (Fase 1).

- Contraseñas: Argon2id (argon2-cffi), parámetros de `config.py`.
- TOTP: RFC 6238, solo stdlib (hmac/hashlib/base64). El secreto TOTP NO vive
  en la base de datos: vive en el almacén local de secretos
  (`secrets_store.py`), archivo 0600 dentro de la carpeta del proyecto.
- Identificadores de sesión: opacos, 256 bits de `secrets`; en la base de
  datos solo su hash SHA-256 (nunca en texto plano).
- Tokens de verificación V-1/V-2: opacos de un solo uso; solo su hash.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import config

_hasher = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_COST_KIB,
    parallelism=config.ARGON2_PARALLELISM,
    hash_len=config.ARGON2_HASH_LEN,
    salt_len=config.ARGON2_SALT_LEN,
)


def hash_password(password: str) -> str:
    """Argon2id con sal única. La contraseña nunca se guarda ni se registra."""
    if len(password) < config.PASSWORD_MIN_LENGTH:
        raise ValueError(
            f"La contraseña debe tener al menos {config.PASSWORD_MIN_LENGTH} caracteres."
        )
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def new_opaque_token(nbytes: int = 32) -> str:
    """Token opaco URL-seguro (256 bits por defecto)."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """SHA-256 hex de un token. Es lo único que se guarda."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_totp_secret() -> str:
    """Secreto TOTP base32 (160 bits). Se entrega UNA sola vez al configurarlo."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_code(secret_b32: str, for_time: float | None = None, period: int = 30) -> str:
    """Código TOTP de 6 dígitos (RFC 6238, SHA-1)."""
    if for_time is None:
        for_time = time.time()
    key = base64.b32decode(secret_b32)
    counter = int(for_time // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def verify_totp(secret_b32: str, code: str, for_time: float | None = None) -> bool:
    """Verifica con tolerancia de ±1 paso (control 03 §5)."""
    if for_time is None:
        for_time = time.time()
    period = config.MFA_TOTP_PERIOD_SECONDS
    for step in range(-config.MFA_TOTP_TOLERANCE_STEPS, config.MFA_TOTP_TOLERANCE_STEPS + 1):
        if hmac.compare_digest(totp_code(secret_b32, for_time + step * period, period), code):
            return True
    return False


def new_recovery_codes(n: int = 8) -> list[str]:
    """Códigos de recuperación de un solo uso (control 03 §5.4)."""
    return [secrets.token_hex(4).upper() for _ in range(n)]
