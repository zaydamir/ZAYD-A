"""Registro de auditoría inmutable (doc 01 §3.6; doc 12 §3.12).

Append-only con hash encadenado SHA-256 por entrada:
    hash_n = SHA-256(hash_{n-1} || contenido_canónico_n)
El contenido canónico es JSON ordenado con: seq, fecha_hora, usuario_id,
acción, objeto_tipo, objeto_id, resultado, origen, sesion_id, detalle.

Cobertura (doc 01 §3.6): inicios de sesión, cambios de rol, autorizaciones,
trabajos, evidencias, exportaciones, configuración. Las correcciones se
añaden como entradas nuevas que referencian a la anterior; nunca se edita
ni se borra una entrada. La verificación de integridad recorre la cadena y
detecta cualquier alteración (prueba de manipulación en `tests/`).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid

from . import clock

GENESIS_HASH = "0" * 64


def _canonical(seq: int, fecha_hora: str, usuario_id, accion: str, objeto_tipo: str,
               objeto_id, resultado: str, origen: str, sesion_id, detalle: str,
               hash_anterior: str) -> str:
    payload = {
        "seq": seq,
        "fecha_hora": fecha_hora,
        "usuario_id": usuario_id,
        "accion": accion,
        "objeto_tipo": objeto_tipo,
        "objeto_id": objeto_id,
        "resultado": resultado,
        "origen": origen,
        "sesion_id": sesion_id,
        "detalle": detalle,
        "hash_anterior": hash_anterior,
    }
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def append(conn: sqlite3.Connection, *, accion: str, objeto_tipo: str,
           objeto_id: str | None = None, usuario_id: str | None = None,
           resultado: str = "EXITO", origen: str = "cli-local",
           sesion_id: str | None = None, detalle: str = "") -> dict:
    """Añade una entrada. Nunca edita ni borra. Devuelve la entrada creada."""
    row = conn.execute("SELECT MAX(seq) AS m FROM registro_auditoria").fetchone()
    seq = (row["m"] or 0) + 1
    if seq == 1:
        hash_anterior = GENESIS_HASH
    else:
        prev = conn.execute(
            "SELECT hash_encadenado FROM registro_auditoria WHERE seq = ?", (seq - 1,)
        ).fetchone()
        hash_anterior = prev["hash_encadenado"]
    fecha_hora = clock.now().isoformat()
    canon = _canonical(seq, fecha_hora, usuario_id, accion, objeto_tipo, objeto_id,
                       resultado, origen, sesion_id, detalle, hash_anterior)
    hash_encadenado = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    entry_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO registro_auditoria (id, seq, fecha_hora, usuario_id, accion,"
        " objeto_tipo, objeto_id, resultado, origen, sesion_id, detalle,"
        " hash_anterior, hash_encadenado) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (entry_id, seq, fecha_hora, usuario_id, accion, objeto_tipo, objeto_id,
         resultado, origen, sesion_id, detalle, hash_anterior, hash_encadenado),
    )
    conn.commit()
    return {"id": entry_id, "seq": seq, "fecha_hora": fecha_hora,
            "hash_encadenado": hash_encadenado}


def verify_chain(conn: sqlite3.Connection) -> dict:
    """Verifica la cadena completa. Devuelve {'ok': bool, 'entradas': n,
    'primera_rota': seq|None, 'motivo': str|None}."""
    rows = conn.execute(
        "SELECT * FROM registro_auditoria ORDER BY seq ASC"
    ).fetchall()
    esperado_anterior = GENESIS_HASH
    for r in rows:
        if r["hash_anterior"] != esperado_anterior:
            return {"ok": False, "entradas": len(rows), "primera_rota": r["seq"],
                    "motivo": "hash_anterior no coincide con el hash de la entrada anterior"}
        canon = _canonical(r["seq"], r["fecha_hora"], r["usuario_id"], r["accion"],
                           r["objeto_tipo"], r["objeto_id"], r["resultado"],
                           r["origen"], r["sesion_id"], r["detalle"], r["hash_anterior"])
        if hashlib.sha256(canon.encode("utf-8")).hexdigest() != r["hash_encadenado"]:
            return {"ok": False, "entradas": len(rows), "primera_rota": r["seq"],
                    "motivo": "hash_encadenado no corresponde al contenido de la entrada"}
        esperado_anterior = r["hash_encadenado"]
    return {"ok": True, "entradas": len(rows), "primera_rota": None, "motivo": None}


def list_entries(conn: sqlite3.Connection, limit: int = 50) -> list[dict]:
    rows = conn.execute(
        "SELECT seq, fecha_hora, usuario_id, accion, objeto_tipo, objeto_id,"
        " resultado, origen, detalle FROM registro_auditoria"
        " ORDER BY seq DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]
