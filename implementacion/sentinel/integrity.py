"""Inventario y análisis de integridad (doc 08 funciones 1–2; doc 14 2.7;
lab 04 A1/A6, E4; matriz BD-05, BD-26, BD-27, BD-28).

Manifiesto SHA-256 base por activo/copia auditada + comparación: archivos
nuevos, modificados, eliminados y permisos de ejecución inesperados.
Solo lectura: nunca modifica ni ejecuta los archivos auditados.
"""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from pathlib import Path

from . import audit_log, clock
from .errors import ValidationError

# Extensiones de datos: un bit de ejecución aquí es siempre inesperado (BD-05).
DATA_EXTENSIONS = {".json", ".txt", ".md", ".png", ".jpg", ".jpeg", ".gif",
                   ".html", ".css", ".csv", ".lock"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk(root: Path) -> list[dict]:
    """Inventario de archivos bajo `root` (sin seguir enlaces simbólicos).
    Devuelve ruta relativa, sha256, tamaño, permisos y bit de ejecución."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not (Path(dirpath) / d).is_symlink()]
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            rel = str(path.relative_to(root))
            mode = path.stat().st_mode
            entries.append({
                "ruta_relativa": rel,
                "sha256": sha256_file(path),
                "tamano": path.stat().st_size,
                "permisos": oct(stat.S_IMODE(mode)),
                "es_ejecutable": 1 if mode & 0o111 else 0,
            })
    return entries


def build_baseline(conn, *, actor_id: str, activo_id: str, copia_ref: str,
                   root: Path) -> dict:
    """Crea (o sustituye) el manifiesto base SHA-256 de una copia auditada.
    El inventario anterior de ese activo/copia se reemplaza: la base es
    siempre el estado de referencia declarado por el analista."""
    root = Path(root)
    if not root.is_dir():
        raise ValidationError(f"Copia inexistente o no es un directorio: {root}")
    entries = _walk(root)
    now = clock.now().isoformat()
    conn.execute("DELETE FROM inventario_base WHERE activo_id=? AND copia_ref=?",
                 (activo_id, copia_ref))
    for e in entries:
        conn.execute(
            "INSERT INTO inventario_base (id, activo_id, copia_ref, ruta_relativa,"
            " sha256, tamano, permisos, es_ejecutable, creado_en)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), activo_id, copia_ref, e["ruta_relativa"],
             e["sha256"], e["tamano"], e["permisos"], e["es_ejecutable"], now))
    conn.commit()
    audit_log.append(conn, accion="integridad.baseline", objeto_tipo="Activo",
                     objeto_id=activo_id, usuario_id=actor_id,
                     detalle=f"copia {copia_ref}: {len(entries)} archivos")
    return {"activo_id": activo_id, "copia_ref": copia_ref,
            "archivos": len(entries)}


def compare_baseline(conn, *, activo_id: str, copia_ref: str,
                     root: Path) -> dict:
    """Compara el estado actual de la copia contra su manifiesto base.
    Devuelve nuevos, modificados, eliminados, permisos cambiados y
    ejecutables inesperados (BD-05)."""
    root = Path(root)
    if not root.is_dir():
        raise ValidationError(f"Copia inexistente o no es un directorio: {root}")
    base = {r["ruta_relativa"]: dict(r) for r in conn.execute(
        "SELECT * FROM inventario_base WHERE activo_id=? AND copia_ref=?",
        (activo_id, copia_ref)).fetchall()}
    if not base:
        raise ValidationError(
            f"Sin manifiesto base para {activo_id} / {copia_ref}: "
            "crea la base antes de comparar.")
    actual = {e["ruta_relativa"]: e for e in _walk(root)}
    nuevos = sorted(set(actual) - set(base))
    eliminados = sorted(set(base) - set(actual))
    modificados, permisos_cambiados = [], []
    for rel in sorted(set(actual) & set(base)):
        if actual[rel]["sha256"] != base[rel]["sha256"]:
            modificados.append(rel)
        if actual[rel]["permisos"] != base[rel]["permisos"]:
            permisos_cambiados.append(
                {"archivo": rel, "antes": base[rel]["permisos"],
                 "ahora": actual[rel]["permisos"]})
    ejecutables_inesperados = sorted(
        rel for rel, e in actual.items()
        if e["es_ejecutable"] and Path(rel).suffix.lower() in DATA_EXTENSIONS)
    return {
        "activo_id": activo_id, "copia_ref": copia_ref,
        "nuevos": nuevos, "modificados": modificados, "eliminados": eliminados,
        "permisos_cambiados": permisos_cambiados,
        "ejecutables_inesperados": ejecutables_inesperados,
        "total_base": len(base), "total_actual": len(actual),
        "cambios": len(nuevos) + len(modificados) + len(eliminados)
                   + len(permisos_cambiados) + len(ejecutables_inesperados),
    }


def verify_copy_against_manifest(conn, *, activo_id: str, copia_ref: str,
                                 root: Path) -> dict:
    """Verifica que la copia coincide con el manifiesto base (E4: segundo
    inventario al final de la auditoría)."""
    diff = compare_baseline(conn, activo_id=activo_id, copia_ref=copia_ref, root=root)
    return {"integro": diff["cambios"] == 0, **diff}
