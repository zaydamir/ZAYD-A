"""RBAC y separación de responsabilidades (doc 12 §3.8; doc 10 §9).

Matriz única de permisos. Reglas duras:
- Solo el Propietario aprueba, deniega y revoca autorizaciones (F0-H01).
- Solo el Propietario cambia la lista A (control 02 §2.1).
- El Lector solo consulta; el Verificador no solicita/lanza trabajos nuevos
  ni aprueba; el Analista no aprueba ni cambia roles.
- Verbos (F0-H05): el usuario solicita/lanza; el sistema ejecuta. Nadie
  ejecuta directamente una herramienta.
"""
from __future__ import annotations

import json
import sqlite3

from .db import ROLE_PERMISSIONS
from .errors import PermissionDenied

# Permisos reservados al Propietario aunque el rol los tenga listados por
# error: defensa en profundidad (la decisión del Propietario es la única
# que autoriza; doc 10 §9).
OWNER_ONLY = {"autorizacion.aprobar", "autorizacion.denegar",
              "autorizacion.revocar", "lista_a.gestionar"}


def role_of(conn: sqlite3.Connection, user_id: str) -> str:
    row = conn.execute(
        "SELECT r.nombre FROM usuarios u JOIN roles r ON r.id = u.rol_id"
        " WHERE u.id = ?", (user_id,)
    ).fetchone()
    if row is None:
        raise PermissionDenied("Usuario desconocido.")
    return row["nombre"]


def permissions_of(conn: sqlite3.Connection, user_id: str) -> set[str]:
    row = conn.execute(
        "SELECT r.permisos FROM usuarios u JOIN roles r ON r.id = u.rol_id"
        " WHERE u.id = ?", (user_id,)
    ).fetchone()
    if row is None:
        return set()
    return set(json.loads(row["permisos"]))


def require(conn: sqlite3.Connection, user_id: str, permission: str) -> None:
    """Exige el permiso; si falta, deniega. El intento queda registrado por
    quien llama (acción `*.denegado` en el registro)."""
    rol = role_of(conn, user_id)
    if permission in OWNER_ONLY and rol != "PROPIETARIO":
        raise PermissionDenied(
            f"Solo el Propietario puede realizar esta acción ({permission}).")
    if permission not in permissions_of(conn, user_id):
        raise PermissionDenied(
            f"El rol {rol} no tiene el permiso {permission}.")


def can(conn: sqlite3.Connection, user_id: str, permission: str) -> bool:
    try:
        require(conn, user_id, permission)
        return True
    except PermissionDenied:
        return False


def matrix() -> dict:
    """La matriz completa, para el panel y las pruebas."""
    return {rol: sorted(perms) for rol, perms in ROLE_PERMISSIONS.items()}
