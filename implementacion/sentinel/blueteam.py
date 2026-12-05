"""Lógica de negocio Blue Team (doc 08; doc 12 §3.5, §3.6, §3.9; lab 04 A–E,
lab 06 plantilla EVID-XXX; doc 14 entregables 2.1–2.8).

- Hallazgos: SOSPECHOSO → EN_REVISIÓN → CONFIRMADO / FALSO_POSITIVO /
  NO_CONCLUYENTE. CONFIRMADO exige doble técnica (§4.1 del doc 08).
- Incidentes: ABIERTO → INVESTIGANDO → CONTENIDO → RESUELTO /
  FALSO_POSITIVO. Transiciones con fecha/usuario/motivo en nota + registro
  inmutable. RESUELTO exige verificación. No se borran incidencias.
- Línea de tiempo, cuarentena (copia sin ejecutar), secretos redactados,
  flujos A–E como trabajos de pipeline.

NOTA: el doc 12 §3.9 usa EN_INVESTIGACION/CERRADO para incidentes; el
doc 08 §7 (diseño propio de Blue Team) y la orden de trabajo usan
INVESTIGANDO/FALSO_POSITIVO. Se sigue el doc 08.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path

from . import approvals, audit_log, clock, engines, evidence, integrity, jobs, rbac
from .errors import PermissionDenied, ValidationError

HALLAZGO_ESTADOS = ["SOSPECHOSO", "EN_REVISION", "CONFIRMADO",
                    "FALSO_POSITIVO", "NO_CONCLUYENTE", "RESUELTO"]
HALLAZGO_TIPOS = ["SECRETO_EXPUESTO", "WEBSHELL", "BACKDOOR",
                  "CODIGO_SOSPECHOSO", "DEPENDENCIA_VULNERABLE",
                  "MISCONFIGURACION", "ACCESO_NO_AUTORIZADO",
                  "ARCHIVO_MODIFICADO", "OTRO"]
GRAVEDADES = ["CRITICA", "ALTA", "MEDIA", "BAJA", "INFORMATIVA"]

INCIDENTE_ESTADOS = ["ABIERTO", "INVESTIGANDO", "CONTENIDO", "RESUELTO",
                     "FALSO_POSITIVO"]
INCIDENTE_TRANSICIONES = {
    "ABIERTO": ["INVESTIGANDO"],
    "INVESTIGANDO": ["CONTENIDO", "FALSO_POSITIVO"],
    "CONTENIDO": ["RESUELTO", "INVESTIGANDO"],
    "RESUELTO": [],
    "FALSO_POSITIVO": [],
}

TIMELINE_TIPOS = ["DETECCION", "CONFIRMACION", "FALSO_POSITIVO",
                  "INCIDENCIA_CREADA", "CAMBIO_ESTADO", "CORRECCION",
                  "INCIDENCIA_CERRADA", "ALERTA"]
TIMELINE_COLORES = {
    "DETECCION": "#EF4444", "CONFIRMACION": "#EF4444",
    "FALSO_POSITIVO": "#94A3B8", "INCIDENCIA_CREADA": "#EF4444",
    "CAMBIO_ESTADO": "#FACC15", "CORRECCION": "#38BDF8",
    "INCIDENCIA_CERRADA": "#22C55E", "ALERTA": "#FACC15",
}

SECRETO_ESTADOS = ["VIGENTE", "REVOCADO", "FALSO_POSITIVO",
                   "NO_SE_PUDO_DETERMINAR"]


def _code(conn, table: str, prefix: str) -> str:
    year = clock.now().year
    n = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"] + 1
    return f"{prefix}-{year}-{n:03d}"


def _code_seq(conn, table: str, prefix: str) -> str:
    n = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"] + 1
    return f"{prefix}-{n:03d}"


# ------------------------------------------------------------- línea de tiempo

def add_timeline_event(conn, *, auditoria_id: str | None = None, tipo: str,
                       titulo: str, actor: str, gravedad: str | None = None,
                       hallazgo_codigo: str | None = None,
                       evidencia_codigo: str | None = None,
                       incidente_codigo: str | None = None) -> dict:
    if tipo not in TIMELINE_TIPOS:
        raise ValidationError(f"Tipo de evento desconocido: {tipo}")
    now = clock.now().isoformat()
    event_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO timeline (id, auditoria_id, tipo, titulo, actor, gravedad,"
        " hallazgo_codigo, evidencia_codigo, incidente_codigo, creado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (event_id, auditoria_id, tipo, titulo, actor, gravedad,
         hallazgo_codigo, evidencia_codigo, incidente_codigo, now))
    conn.commit()
    return {"id": event_id, "tipo": tipo, "titulo": titulo, "actor": actor,
            "color": TIMELINE_COLORES[tipo], "creado_en": now,
            "hallazgo_codigo": hallazgo_codigo,
            "evidencia_codigo": evidencia_codigo,
            "incidente_codigo": incidente_codigo}


def list_timeline(conn, *, auditoria_id: str | None = None,
                  tipo: str | None = None, gravedad: str | None = None,
                  limit: int = 100) -> list[dict]:
    query = "SELECT * FROM timeline WHERE 1=1"
    params: list = []
    if auditoria_id:
        query += " AND auditoria_id=?"; params.append(auditoria_id)
    if tipo:
        query += " AND tipo=?"; params.append(tipo)
    if gravedad:
        query += " AND gravedad=?"; params.append(gravedad)
    query += " ORDER BY creado_en DESC, id DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["color"] = TIMELINE_COLORES.get(d["tipo"], "#94A3B8")
        out.append(d)
    return out


# ------------------------------------------------------------- hallazgos

def get_finding(conn, hallazgo_id: str) -> dict:
    row = conn.execute("SELECT * FROM hallazgos WHERE id = ?",
                       (hallazgo_id,)).fetchone()
    if row is None:
        raise ValidationError("Hallazgo desconocido.")
    return dict(row)


def list_findings(conn, *, auditoria_id: str | None = None,
                  estado: str | None = None, tipo: str | None = None) -> list[dict]:
    query = "SELECT * FROM hallazgos WHERE 1=1"
    params: list = []
    if auditoria_id:
        query += " AND auditoria_id=?"; params.append(auditoria_id)
    if estado:
        query += " AND estado=?"; params.append(estado)
    if tipo:
        query += " AND tipo=?"; params.append(tipo)
    query += " ORDER BY creado_en"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def list_evidences(conn, hallazgo_id: str) -> list[dict]:
    rows = conn.execute("SELECT * FROM evidencias WHERE hallazgo_id=?"
                        " ORDER BY creado_en", (hallazgo_id,)).fetchall()
    return [dict(r) for r in rows]


def create_finding(conn, *, actor_id: str | None, auditoria_id: str,
                   prueba_id: str | None, tipo: str, titulo: str,
                   descripcion: str, gravedad: str, confianza: str = "MEDIA",
                   matriz_id: str | None = None, explotabilidad: str = "",
                   impacto: str = "", evidencia: dict) -> dict:
    """Crea un hallazgo SOSPECHOSO con su primera evidencia (obligatoria:
    sin evidencia con SHA-256 no existe el hallazgo, doc 12 §3.5)."""
    if tipo not in HALLAZGO_TIPOS:
        raise ValidationError(f"Tipo de hallazgo desconocido: {tipo}")
    if gravedad not in GRAVEDADES:
        raise ValidationError(f"Gravedad desconocida: {gravedad}")
    if not evidencia.get("archivo") or not evidencia.get("sha256_archivo"):
        raise ValidationError("La evidencia exige archivo y sha256_archivo.")
    now = clock.now().isoformat()
    hallazgo_id = str(uuid.uuid4())
    codigo = _code(conn, "hallazgos", "HAL")
    conn.execute(
        "INSERT INTO hallazgos (id, codigo, auditoria_id, prueba_id, tipo,"
        " matriz_id, titulo, descripcion, gravedad, confianza, explotabilidad,"
        " impacto, estado, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (hallazgo_id, codigo, auditoria_id, prueba_id, tipo, matriz_id,
         titulo, descripcion, gravedad, confianza, explotabilidad, impacto,
         "SOSPECHOSO", now, now))
    ev = add_evidence(conn, hallazgo_id=hallazgo_id, actor_id=actor_id, **evidencia)
    conn.commit()
    audit_log.append(conn, accion="hallazgo.crear", objeto_tipo="Hallazgo",
                     objeto_id=hallazgo_id, usuario_id=actor_id,
                     detalle=f"{codigo} {tipo} {gravedad} matriz={matriz_id or '-'}")
    add_timeline_event(conn, auditoria_id=auditoria_id, tipo="DETECCION",
                       titulo=f"{titulo} ({codigo})",
                       actor=evidencia.get("herramienta", "sistema"),
                       gravedad=gravedad, hallazgo_codigo=codigo,
                       evidencia_codigo=ev["codigo"])
    return get_finding(conn, hallazgo_id)


def add_evidence(conn, *, hallazgo_id: str, actor_id: str | None = None,
                 archivo: str, sha256_archivo: str, herramienta: str,
                 version_herramienta: str = "", lineas: str | None = None,
                 commit: str | None = None, fragmento: str | None = None,
                 salida_herramienta_ref: str = "", regla_firma: str | None = None,
                 manifiesto_ref: str = "", custodiado_por: str | None = None) -> dict:
    now = clock.now().isoformat()
    evidencia_id = str(uuid.uuid4())
    codigo = _code_seq(conn, "evidencias", "EVID")
    conn.execute(
        "INSERT INTO evidencias (id, codigo, hallazgo_id, archivo, lineas,"
        " sha256_archivo, \"commit\", fragmento, salida_herramienta_ref,"
        " herramienta, version_herramienta, regla_firma, manifiesto_ref,"
        " custodiado_por, creado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (evidencia_id, codigo, hallazgo_id, archivo, lineas, sha256_archivo,
         commit, fragmento, salida_herramienta_ref, herramienta,
         version_herramienta, regla_firma, manifiesto_ref,
         custodiado_por or actor_id, now))
    conn.commit()
    return {"id": evidencia_id, "codigo": codigo, "hallazgo_id": hallazgo_id,
            "archivo": archivo, "sha256_archivo": sha256_archivo,
            "herramienta": herramienta}


def review_finding(conn, *, actor_id: str, hallazgo_id: str) -> dict:
    """A5 / revisión manual: SOSPECHOSO → EN_REVISION."""
    rbac.require(conn, actor_id, "hallazgo.confirmar")
    h = get_finding(conn, hallazgo_id)
    if h["estado"] != "SOSPECHOSO":
        raise ValidationError(
            f"Solo un hallazgo SOSPECHOSO pasa a EN_REVISION (está {h['estado']}).")
    now = clock.now().isoformat()
    conn.execute("UPDATE hallazgos SET estado='EN_REVISION', actualizado_en=?"
                 " WHERE id=?", (now, hallazgo_id))
    conn.commit()
    audit_log.append(conn, accion="hallazgo.revisar", objeto_tipo="Hallazgo",
                     objeto_id=hallazgo_id, usuario_id=actor_id,
                     detalle=f"{h['codigo']} SOSPECHOSO → EN_REVISION")
    return get_finding(conn, hallazgo_id)


def decide_finding(conn, *, actor_id: str, hallazgo_id: str, decision: str,
                   segunda_tecnica: str | None = None,
                   contexto_descartado: str | None = None,
                   motivo: str | None = None,
                   solucion_recomendada: str | None = None) -> dict:
    """Decisión manual sobre un hallazgo EN_REVISION.
    CONFIRMADO exige doble técnica (§4.1): segunda técnica independiente
    registrada + descarte de uso legítimo + al menos una evidencia."""
    rbac.require(conn, actor_id, "hallazgo.confirmar")
    if decision not in ("CONFIRMADO", "FALSO_POSITIVO", "NO_CONCLUYENTE"):
        raise ValidationError(f"Decisión desconocida: {decision}")
    h = get_finding(conn, hallazgo_id)
    if h["estado"] != "EN_REVISION":
        raise ValidationError(
            f"Solo un hallazgo EN_REVISION se decide (está {h['estado']}).")
    evidencias = list_evidences(conn, hallazgo_id)
    if not evidencias:
        raise ValidationError("Sin evidencia no hay hallazgo que decidir.")
    now = clock.now().isoformat()
    if decision == "CONFIRMADO":
        if not segunda_tecnica or not segunda_tecnica.strip():
            raise ValidationError(
                "CONFIRMADO exige segunda_tecnica: una técnica independiente registrada.")
        if not contexto_descartado or not contexto_descartado.strip():
            raise ValidationError(
                "CONFIRMADO exige contexto_descartado: por qué no es un script de build,"
                " un ejemplo o un test.")
        herramientas = {e["herramienta"].lower() for e in evidencias}
        if (len(herramientas) < 2
                and segunda_tecnica.strip().lower() in herramientas):
            raise ValidationError(
                "Doble técnica: la segunda técnica debe ser independiente de la "
                f"herramienta que detectó ({', '.join(sorted(herramientas))}).")
        conn.execute(
            "UPDATE hallazgos SET estado='CONFIRMADO', segunda_tecnica=?,"
            " contexto_descartado=?, solucion_recomendada=?, actualizado_en=?"
            " WHERE id=?",
            (segunda_tecnica, contexto_descartado, solucion_recomendada, now,
             hallazgo_id))
        add_timeline_event(conn, auditoria_id=h["auditoria_id"],
                           tipo="CONFIRMACION",
                           titulo=f"Hallazgo confirmado por doble técnica ({h['codigo']})",
                           actor="analista", gravedad=h["gravedad"],
                           hallazgo_codigo=h["codigo"])
    elif decision == "FALSO_POSITIVO":
        if not motivo or not motivo.strip():
            raise ValidationError("FALSO_POSITIVO exige motivo registrado.")
        conn.execute("UPDATE hallazgos SET estado='FALSO_POSITIVO',"
                     " actualizado_en=? WHERE id=?", (now, hallazgo_id))
        _register_false_positive(conn, actor_id=actor_id, hallazgo_id=hallazgo_id,
                                 herramienta=evidencias[0]["herramienta"],
                                 regla=evidencias[0].get("regla_firma"),
                                 archivo=evidencias[0]["archivo"], motivo=motivo)
        add_timeline_event(conn, auditoria_id=h["auditoria_id"],
                           tipo="FALSO_POSITIVO",
                           titulo=f"Descartado: {motivo} ({h['codigo']})",
                           actor="analista", hallazgo_codigo=h["codigo"])
    else:  # NO_CONCLUYENTE
        if not motivo or not motivo.strip():
            raise ValidationError("NO_CONCLUYENTE exige motivo registrado.")
        conn.execute("UPDATE hallazgos SET estado='NO_CONCLUYENTE',"
                     " actualizado_en=? WHERE id=?", (now, hallazgo_id))
    conn.commit()
    audit_log.append(conn, accion="hallazgo.decidir", objeto_tipo="Hallazgo",
                     objeto_id=hallazgo_id, usuario_id=actor_id,
                     detalle=f"{h['codigo']} EN_REVISION → {decision}"
                             + (f" ({motivo})" if motivo else ""))
    return get_finding(conn, hallazgo_id)


def _register_false_positive(conn, *, actor_id: str, hallazgo_id: str,
                             herramienta: str | None, regla: str | None,
                             archivo: str, motivo: str) -> dict:
    fp_id = str(uuid.uuid4())
    codigo = _code_seq(conn, "falsos_positivos", "FP")
    now = clock.now().isoformat()
    conn.execute(
        "INSERT INTO falsos_positivos (id, codigo, herramienta, regla, archivo,"
        " motivo, hallazgo_id, fecha, analista_id) VALUES (?,?,?,?,?,?,?,?,?)",
        (fp_id, codigo, herramienta, regla, archivo, motivo, hallazgo_id,
         now, actor_id))
    conn.commit()
    return {"id": fp_id, "codigo": codigo}


def list_false_positives(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM falsos_positivos ORDER BY fecha").fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------- incidentes

def get_incident(conn, incidente_id: str) -> dict:
    row = conn.execute("SELECT * FROM incidentes WHERE id = ?",
                       (incidente_id,)).fetchone()
    if row is None:
        raise ValidationError("Incidente desconocido.")
    return dict(row)


def list_incidents(conn, *, estado: str | None = None,
                   activo_id: str | None = None) -> list[dict]:
    query = "SELECT * FROM incidentes WHERE 1=1"
    params: list = []
    if estado:
        query += " AND estado=?"; params.append(estado)
    if activo_id:
        query += " AND activo_id=?"; params.append(activo_id)
    query += " ORDER BY fecha_apertura"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def incident_findings(conn, incidente_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT h.* FROM hallazgos h JOIN incidente_hallazgo ih"
        " ON ih.hallazgo_id = h.id WHERE ih.incidente_id=? ORDER BY h.creado_en",
        (incidente_id,)).fetchall()
    return [dict(r) for r in rows]


def incident_notes(conn, incidente_id: str) -> list[dict]:
    rows = conn.execute("SELECT * FROM incidente_nota WHERE incidente_id=?"
                        " ORDER BY fecha_hora", (incidente_id,)).fetchall()
    return [dict(r) for r in rows]


def create_incident_from_finding(conn, *, actor_id: str, hallazgo_id: str,
                                 responsable_id: str | None = None,
                                 titulo: str | None = None) -> dict:
    """Doc 08 §8 paso 4: un hallazgo CONFIRMADO se convierte en incidencia
    INC-XXX en estado ABIERTO, con su EVID-XXX enlazada."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    h = get_finding(conn, hallazgo_id)
    if h["estado"] != "CONFIRMADO":
        raise ValidationError(
            f"Solo un hallazgo CONFIRMADO crea incidencia (está {h['estado']}).")
    now = clock.now().isoformat()
    incidente_id = str(uuid.uuid4())
    codigo = _code(conn, "incidentes", "INC")
    responsable = responsable_id or actor_id
    conn.execute(
        "INSERT INTO incidentes (id, codigo, titulo, descripcion, gravedad,"
        " estado, activo_id, responsable_id, origen, fecha_apertura,"
        " creado_en, actualizado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (incidente_id, codigo, titulo or h["titulo"], h["descripcion"],
         h["gravedad"], "ABIERTO", None, responsable, "HALLAZGO", now, now, now))
    conn.execute("INSERT INTO incidente_hallazgo (incidente_id, hallazgo_id,"
                 " creado_en) VALUES (?,?,?)", (incidente_id, hallazgo_id, now))
    conn.execute("INSERT INTO incidente_nota (id, incidente_id, autor_id,"
                 " fecha_hora, texto) VALUES (?,?,?,?,?)",
                 (str(uuid.uuid4()), incidente_id, actor_id, now,
                  f"Incidencia creada desde {h['codigo']} (matriz {h['matriz_id'] or '-'})."))
    conn.commit()
    audit_log.append(conn, accion="incidente.crear", objeto_tipo="Incidente",
                     objeto_id=incidente_id, usuario_id=actor_id,
                     detalle=f"{codigo} desde {h['codigo']} ABIERTO")
    add_timeline_event(conn, auditoria_id=h["auditoria_id"],
                       tipo="INCIDENCIA_CREADA",
                       titulo=f"Incidencia {codigo} creada desde {h['codigo']}",
                       actor="sistema", gravedad=h["gravedad"],
                       hallazgo_codigo=h["codigo"], incidente_codigo=codigo)
    return get_incident(conn, incidente_id)


def transition_incident(conn, *, actor_id: str, incidente_id: str,
                        nuevo_estado: str, motivo: str,
                        verificacion_ok: bool = False,
                        verificacion_detalle: str = "") -> dict:
    """Transición de incidente con fecha/usuario/motivo en nota + registro
    inmutable. RESUELTO exige verificación (doc 08 §7). Sin borrado."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    if nuevo_estado not in INCIDENTE_ESTADOS:
        raise ValidationError(f"Estado de incidente desconocido: {nuevo_estado}")
    if not motivo or not motivo.strip():
        raise ValidationError("Toda transición exige motivo registrado.")
    inc = get_incident(conn, incidente_id)
    actual = inc["estado"]
    if nuevo_estado not in INCIDENTE_TRANSICIONES.get(actual, []):
        raise ValidationError(
            f"Transición no permitida: {actual} → {nuevo_estado}.")
    if nuevo_estado == "RESUELTO" and not verificacion_ok:
        raise ValidationError(
            "RESUELTO exige verificación: la corrección debe estar verificada"
            " según el protocolo (doc 08 §8 paso 8).")
    now = clock.now().isoformat()
    fecha_cierre = now if nuevo_estado in ("RESUELTO", "FALSO_POSITIVO") else inc["fecha_cierre"]
    resolucion = None
    if nuevo_estado == "RESUELTO":
        resolucion = f"{motivo} Verificación: {verificacion_detalle or 'verificada'}"
    elif nuevo_estado == "FALSO_POSITIVO":
        resolucion = motivo
    conn.execute(
        "UPDATE incidentes SET estado=?, fecha_cierre=?, resolucion=?,"
        " actualizado_en=? WHERE id=?",
        (nuevo_estado, fecha_cierre, resolucion, now, incidente_id))
    texto = f"{actual} → {nuevo_estado}: {motivo}"
    if nuevo_estado == "RESUELTO":
        texto += f" Verificación: {verificacion_detalle or 'verificada'}"
    conn.execute("INSERT INTO incidente_nota (id, incidente_id, autor_id,"
                 " fecha_hora, texto) VALUES (?,?,?,?,?)",
                 (str(uuid.uuid4()), incidente_id, actor_id, now, texto))
    conn.commit()
    audit_log.append(conn, accion="incidente.transicion", objeto_tipo="Incidente",
                     objeto_id=incidente_id, usuario_id=actor_id,
                     detalle=f"{inc['codigo']} {texto}")
    tipo_evento = ("INCIDENCIA_CERRADA" if nuevo_estado == "RESUELTO"
                   else "FALSO_POSITIVO" if nuevo_estado == "FALSO_POSITIVO"
                   else "CAMBIO_ESTADO")
    aud_row = conn.execute(
        "SELECT h.auditoria_id FROM hallazgos h JOIN incidente_hallazgo ih"
        " ON ih.hallazgo_id = h.id WHERE ih.incidente_id=? LIMIT 1",
        (incidente_id,)).fetchone()
    add_timeline_event(conn, auditoria_id=aud_row["auditoria_id"] if aud_row else None,
                       tipo=tipo_evento,
                       titulo=f"{inc['codigo']} pasó a {nuevo_estado}",
                       actor="responsable", gravedad=inc["gravedad"],
                       incidente_codigo=inc["codigo"])
    return get_incident(conn, incidente_id)


# ------------------------------------------------------------- cuarentena

def quarantine_file(conn, *, actor_id: str, hallazgo_id: str,
                    evidencia_id: str | None, archivo_origen: Path,
                    evidence_base: Path, motivo: str) -> dict:
    """Copia el archivo sospechoso a 02-cuarentena/ SIN ejecutarlo.
    El original nunca se mueve ni se borra aquí: solo se aísla una copia."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    if not motivo or not motivo.strip():
        raise ValidationError("La cuarentena exige motivo registrado.")
    h = get_finding(conn, hallazgo_id)
    archivo_origen = Path(archivo_origen)
    if not archivo_origen.is_file():
        raise ValidationError(f"Archivo inexistente: {archivo_origen}")
    content = archivo_origen.read_bytes()  # solo lectura, sin ejecución
    digest = hashlib.sha256(content).hexdigest()
    now = clock.now().isoformat()
    cuarentena_id = str(uuid.uuid4())
    codigo = _code(conn, "cuarentena", "CUA")
    rel = f"{codigo}/{archivo_origen.name}"
    stored = evidence.store_evidence(conn, Path(evidence_base), zone="02-cuarentena",
                                     relative_path=rel, content=content,
                                     actor_id=actor_id)
    conn.execute(
        "INSERT INTO cuarentena (id, codigo, hallazgo_id, evidencia_id,"
        " archivo_origen, archivo_cuarentena, sha256, estado, fecha_ingreso,"
        " autorizado_por, motivo, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (cuarentena_id, codigo, hallazgo_id, evidencia_id,
         str(archivo_origen), stored["ruta"], digest, "EN_CUARENTENA",
         now, actor_id, motivo, now, now))
    if evidencia_id:
        conn.execute("UPDATE evidencias SET cuarentena_ref=? WHERE id=?",
                     (stored["ruta"], evidencia_id))
    conn.commit()
    audit_log.append(conn, accion="cuarentena.ingresar", objeto_tipo="Cuarentena",
                     objeto_id=cuarentena_id, usuario_id=actor_id,
                     detalle=f"{codigo} {h['codigo']} sha256={digest[:16]}…")
    add_timeline_event(conn, auditoria_id=h["auditoria_id"], tipo="CORRECCION",
                       titulo=f"Archivo aislado en cuarentena ({codigo})",
                       actor="sistema", hallazgo_codigo=h["codigo"])
    return {"id": cuarentena_id, "codigo": codigo, "hallazgo_id": hallazgo_id,
            "archivo_cuarentena": stored["ruta"], "sha256": digest,
            "estado": "EN_CUARENTENA"}


def list_quarantine(conn, *, estado: str | None = None) -> list[dict]:
    query = "SELECT * FROM cuarentena WHERE 1=1"
    params: list = []
    if estado:
        query += " AND estado=?"; params.append(estado)
    query += " ORDER BY fecha_ingreso"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def quarantine_delete(conn, *, actor_id: str, cuarentena_id: str,
                      evidence_base: Path, motivo: str) -> dict:
    """Eliminación de la copia en cuarentena, solo manual y con autorización
    registrada (motivo + actor). Nunca automática."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    if not motivo or not motivo.strip():
        raise ValidationError("Eliminar de cuarentena exige motivo registrado.")
    row = conn.execute("SELECT * FROM cuarentena WHERE id = ?",
                       (cuarentena_id,)).fetchone()
    if row is None:
        raise ValidationError("Entrada de cuarentena desconocida.")
    if row["estado"] != "EN_CUARENTENA":
        raise ValidationError(f"Ya está {row['estado']}: no se puede eliminar.")
    target = Path(evidence_base) / row["archivo_cuarentena"]
    if target.exists():
        target.unlink()
    now = clock.now().isoformat()
    conn.execute("UPDATE cuarentena SET estado='ELIMINADO', fecha_salida=?,"
                 " autorizado_por=?, motivo=?, actualizado_en=? WHERE id=?",
                 (now, actor_id, motivo, now, cuarentena_id))
    conn.commit()
    audit_log.append(conn, accion="cuarentena.eliminar", objeto_tipo="Cuarentena",
                     objeto_id=cuarentena_id, usuario_id=actor_id,
                     detalle=f"{row['codigo']} eliminado con autorización: {motivo}")
    return dict(conn.execute("SELECT * FROM cuarentena WHERE id=?",
                             (cuarentena_id,)).fetchone())


def quarantine_restore(conn, *, actor_id: str, cuarentena_id: str,
                       motivo: str) -> dict:
    """Restaurar como falso positivo: solo si el hallazgo asociado está
    FALSO_POSITIVO. El original nunca se movió, así que no hay copia que
    devolver: se registra la salida de cuarentena."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    if not motivo or not motivo.strip():
        raise ValidationError("Restaurar exige motivo registrado.")
    row = conn.execute("SELECT * FROM cuarentena WHERE id = ?",
                       (cuarentena_id,)).fetchone()
    if row is None:
        raise ValidationError("Entrada de cuarentena desconocida.")
    if row["estado"] != "EN_CUARENTENA":
        raise ValidationError(f"Ya está {row['estado']}: no se puede restaurar.")
    h = get_finding(conn, row["hallazgo_id"])
    if h["estado"] != "FALSO_POSITIVO":
        raise ValidationError(
            "Solo se restaura un archivo cuyo hallazgo es FALSO_POSITIVO "
            f"(está {h['estado']}).")
    now = clock.now().isoformat()
    conn.execute("UPDATE cuarentena SET estado='RESTAURADO', fecha_salida=?,"
                 " autorizado_por=?, motivo=?, actualizado_en=? WHERE id=?",
                 (now, actor_id, motivo, now, cuarentena_id))
    conn.commit()
    audit_log.append(conn, accion="cuarentena.restaurar", objeto_tipo="Cuarentena",
                     objeto_id=cuarentena_id, usuario_id=actor_id,
                     detalle=f"{row['codigo']} restaurado como falso positivo: {motivo}")
    return dict(conn.execute("SELECT * FROM cuarentena WHERE id=?",
                             (cuarentena_id,)).fetchone())


# ------------------------------------------------------------- secretos

def classify_secret(conn, *, actor_id: str, secreto_id: str, estado: str,
                    motivo: str, fecha_rotacion: str | None = None) -> dict:
    """Clasificación de un secreto (lab 04 B2): VIGENTE / REVOCADO /
    FALSO_POSITIVO / NO_SE_PUDO_DETERMINAR. Nunca muestra el valor."""
    rbac.require(conn, actor_id, "hallazgo.confirmar")
    if estado not in SECRETO_ESTADOS:
        raise ValidationError(f"Estado de secreto desconocido: {estado}")
    if not motivo or not motivo.strip():
        raise ValidationError("Clasificar un secreto exige motivo registrado.")
    row = conn.execute("SELECT * FROM secretos WHERE id = ?",
                       (secreto_id,)).fetchone()
    if row is None:
        raise ValidationError("Secreto desconocido.")
    now = clock.now().isoformat()
    conn.execute("UPDATE secretos SET estado=?, fecha_rotacion=?,"
                 " actualizado_en=? WHERE id=?",
                 (estado, fecha_rotacion, now, secreto_id))
    if estado == "FALSO_POSITIVO":
        _register_false_positive(conn, actor_id=actor_id,
                                 hallazgo_id=row["hallazgo_id"],
                                 herramienta="Gitleaks/Trivy",
                                 regla=row["regla"], archivo=row["archivo"],
                                 motivo=motivo)
    conn.commit()
    audit_log.append(conn, accion="secreto.clasificar", objeto_tipo="Secreto",
                     objeto_id=secreto_id, usuario_id=actor_id,
                     detalle=f"{row['tipo_secreto']} en {row['archivo']} → {estado}: {motivo}")
    if estado == "REVOCADO":
        h = get_finding(conn, row["hallazgo_id"])
        add_timeline_event(conn, auditoria_id=h["auditoria_id"], tipo="CORRECCION",
                           titulo=f"Secreto rotado y verificado ({h['codigo']})",
                           actor="propietario", hallazgo_codigo=h["codigo"])
    return dict(conn.execute("SELECT * FROM secretos WHERE id=?",
                             (secreto_id,)).fetchone())


def list_secrets(conn, *, estado: str | None = None) -> list[dict]:
    query = ("SELECT id, hallazgo_id, tipo_secreto, archivo, linea, regla,"
             " muestra_redactada, sha256_valor, estado, fecha_rotacion,"
             " creado_en FROM secretos WHERE 1=1")
    params: list = []
    if estado:
        query += " AND estado=?"; params.append(estado)
    query += " ORDER BY creado_en"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


# ------------------------------------------------------- ingesta de motores

def _relative_to_root(archivo: str, target_root: Path | None) -> str:
    if target_root is None:
        return archivo
    try:
        return str(Path(archivo).relative_to(Path(target_root)))
    except ValueError:
        return archivo


def _sha256_for_finding(archivo: str, target_root: Path | None,
                        fragmento: str | None) -> str:
    """SHA-256 del archivo evidenciado si existe; si el hallazgo viene de
    la historia Git o de un manifiesto (el archivo no está en el árbol),
    hash del fragmento redactado, documentado como tal."""
    if target_root is not None:
        p = Path(target_root) / archivo
        if p.is_file():
            return integrity.sha256_file(p)
    p = Path(archivo)
    if p.is_file():
        return integrity.sha256_file(p)
    return hashlib.sha256((fragmento or archivo).encode("utf-8")).hexdigest()


def _find_matching_false_positive(conn, *, herramienta: str, regla: str | None,
                                  archivo: str, sha256: str) -> dict | None:
    """Fase 3 (doc 14, criterio 3.1/3.5): un falso positivo registrado no
    reaparece como sospechoso en el siguiente escaneo del mismo activo
    SIN CAMBIOS. Coincidencia exacta de herramienta + regla + archivo y
    el mismo SHA-256 que tenía el archivo cuando se descartó. Si el
    archivo cambió (hash distinto), el hallazgo vuelve a aparecer."""
    rows = conn.execute(
        "SELECT * FROM falsos_positivos WHERE herramienta=? AND archivo=?",
        (herramienta, archivo)).fetchall()
    for row in rows:
        fp = dict(row)
        if (fp["regla"] or "") != (regla or ""):
            continue
        if not fp.get("hallazgo_id"):
            continue
        evs = conn.execute(
            "SELECT sha256_archivo FROM evidencias WHERE hallazgo_id=?",
            (fp["hallazgo_id"],)).fetchall()
        if any(e["sha256_archivo"] == sha256 for e in evs):
            return dict(fp)
    return None


def ingest_engine_result(conn, *, actor_id: str | None, auditoria_id: str,
                         prueba_id: str | None, result: dict,
                         evidence_base: Path, manifiesto_ref: str = "",
                         target_root: Path | None = None) -> dict:
    """Normalización (doc 13 §4): convierte la salida de un motor en
    hallazgos SOSPECHOSO + evidencias. Si dos herramientas detectan lo
    mismo, un solo hallazgo con dos evidencias (doble técnica documentada).

    Fase 3: (1) un falso positivo registrado con el mismo archivo y el
    mismo hash NO genera hallazgo nuevo (se cuenta como suprimido);
    (2) una evidencia idéntica (misma herramienta + misma regla) sobre
    el mismo hallazgo NO se duplica (corrige Fase 2 §6.1: la doble
    ejecución de YARA-X en el flujo A duplicaba evidencias y eventos)."""
    now = clock.now().isoformat()
    # La salida bruta ya viene redactada por el runner; se archiva íntegra.
    salida_ref = ""
    if result.get("salida_bruta"):
        stored = evidence.store_evidence(
            conn, Path(evidence_base), zone="01-analisis",
            relative_path=f"{result['motor']}-{prueba_id[:8] if prueba_id else 'sin-prueba'}.json",
            content=result["salida_bruta"].encode("utf-8"), actor_id=actor_id)
        salida_ref = stored["ruta"]
    nuevos, evidencias_nuevas, codigos = 0, 0, []
    suprimidos, deduplicadas = 0, 0
    for f in result.get("hallazgos", []):
        archivo_rel = _relative_to_root(f["archivo"], target_root)
        sha = _sha256_for_finding(archivo_rel, target_root, f.get("fragmento"))
        fp = _find_matching_false_positive(
            conn, herramienta=f["herramienta"],
            regla=f.get("regla_firma"), archivo=archivo_rel, sha256=sha)
        if fp is not None:
            suprimidos += 1
            audit_log.append(conn, accion="bh.falso_positivo.suprimir",
                             objeto_tipo="Hallazgo", objeto_id=None,
                             usuario_id=actor_id,
                             detalle=f"Suprimido por {fp['codigo']}: "
                                     f"{f['herramienta']} {f.get('regla_firma') or '-'} "
                                     f"en {archivo_rel} (hash sin cambios)")
            continue
        # Deduplicación: mismo archivo + mismo tipo en la misma auditoría.
        existing = conn.execute(
            "SELECT * FROM hallazgos WHERE auditoria_id=? AND tipo=?"
            " AND estado IN ('SOSPECHOSO','EN_REVISION') ORDER BY creado_en",
            (auditoria_id, f["tipo"])).fetchall()
        hallazgo = None
        for cand in existing:
            evs = list_evidences(conn, cand["id"])
            if any(e["archivo"] == archivo_rel for e in evs):
                hallazgo = dict(cand)
                break
        ev_data = {
            "archivo": archivo_rel,
            "sha256_archivo": sha,
            "herramienta": f["herramienta"],
            "version_herramienta": f.get("version_herramienta") or "",
            "lineas": f.get("lineas"),
            "fragmento": f.get("fragmento"),
            "salida_herramienta_ref": salida_ref,
            "regla_firma": f.get("regla_firma"),
            "manifiesto_ref": manifiesto_ref,
            "custodiado_por": actor_id,
        }
        if hallazgo is None:
            hallazgo = create_finding(
                conn, actor_id=actor_id, auditoria_id=auditoria_id,
                prueba_id=prueba_id, tipo=f["tipo"],
                titulo=f"{f['tipo']}: {archivo_rel}",
                descripcion=(f.get("fragmento") or
                             f"Detectado por {f['herramienta']} "
                             f"(regla {f.get('regla_firma') or '-'})"),
                gravedad=f.get("gravedad", "MEDIA"),
                confianza=f.get("confianza", "MEDIA"),
                matriz_id=f.get("matriz_id"), evidencia=ev_data)
            nuevos += 1
            codigos.append(hallazgo["codigo"])
            evidencias_nuevas += 1
        else:
            # Deduplicación de evidencias (Fase 2 §6.1): la misma
            # herramienta con la misma regla no añade otra evidencia
            # idéntica al mismo hallazgo.
            evs = list_evidences(conn, hallazgo["id"])
            duplicada = any(
                e["herramienta"] == f["herramienta"]
                and (e.get("regla_firma") or "") == (f.get("regla_firma") or "")
                for e in evs)
            if duplicada:
                deduplicadas += 1
                continue
            add_evidence(conn, hallazgo_id=hallazgo["id"], actor_id=actor_id,
                         **ev_data)
            add_timeline_event(conn, auditoria_id=auditoria_id, tipo="DETECCION",
                               titulo=f"Segunda técnica: {f['herramienta']} confirma "
                                      f"{hallazgo['codigo']}",
                               actor=f["herramienta"], gravedad=hallazgo["gravedad"],
                               hallazgo_codigo=hallazgo["codigo"])
            evidencias_nuevas += 1
        if f.get("secreto"):
            sec = f["secreto"]
            conn.execute(
                "INSERT INTO secretos (id, hallazgo_id, tipo_secreto, archivo,"
                " linea, regla, muestra_redactada, sha256_valor, estado,"
                " creado_en, actualizado_en) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), hallazgo["id"], sec["tipo_secreto"],
                 archivo_rel, f.get("lineas"), sec.get("regla", ""),
                 sec["muestra_redactada"], sec["sha256_valor"],
                 "NO_SE_PUDO_DETERMINAR", now, now))
    conn.commit()
    return {"hallazgos_nuevos": nuevos, "evidencias_nuevas": evidencias_nuevas,
            "hallazgo_codigos": codigos, "salida_ref": salida_ref,
            "suprimidos_falso_positivo": suprimidos,
            "evidencias_deduplicadas": deduplicadas}


# ------------------------------------------------------------- flujos A–E

# (paso_pipeline, motor, descripción). A5 (revisión manual) NO es un trabajo:
# es el comando de revisión del analista. B/C/D/E documental se materializa
# como lista de verificación que entrega el módulo y cumplimenta el propietario.
FLOW_DEFINITIONS: dict[str, list[tuple[str, str, str]]] = {
    "A": [
        ("INVENTARIO", "inventario", "A1 Inventario y anomalías de archivos"),
        ("SECRETOS", "Gitleaks", "A2 Secretos en código e historia Git"),
        ("SAST", "Semgrep", "A3 Análisis estático"),
        ("FIRMAS", "YARA-X", "A4 Firmas YARA-X"),
        ("MALWARE", "ClamAV", "A4 Malware conocido (ClamAV)"),
        ("FIRMAS", "YARA-X", "A6 Ejecutables y binarios"),
        ("INVENTARIO", "integridad", "E4/A1 Segundo inventario SHA-256"),
    ],
    "B": [
        ("SECRETOS", "documental", "B1 Lista de verificación por plataforma"),
        ("SECRETOS", "documental", "B2 Clasificación de secretos"),
        ("SECRETOS", "documental", "B3 Sesiones persistentes"),
    ],
    "C": [
        ("INVENTARIO", "inventario", "C1 Inventario de automatizaciones"),
        ("INVENTARIO", "integridad", "C2 Permisos de archivos y .gitignore"),
        ("INVENTARIO", "documental", "C3 Configuración del servidor"),
        ("INVENTARIO", "documental", "C4 Integraciones externas"),
    ],
    "D": [
        ("INVENTARIO", "documental", "D1 Inventario de endpoints y APIs"),
        ("INVENTARIO", "documental", "D2 Autorizaciones y políticas RLS"),
        ("INVENTARIO", "documental", "D3 Base de datos: solo esquema"),
        ("DEPENDENCIAS", "Trivy", "D4 Dependencias: SBOM, CVE, lockfile"),
    ],
    "E": [
        ("SECRETOS", "Gitleaks", "E1/E3 Historial Git y secretos en el despliegue"),
        ("INVENTARIO", "documental", "E2 Automatizaciones de despliegue"),
        ("INVENTARIO", "integridad", "E4 Cambios no autorizados"),
    ],
}

FLOW_STEP_MOTOR_VERSION = {
    "inventario": "integridad 1.0.0",
    "integridad": "integridad 1.0.0",
    "documental": "checklist 1.0.0",
}

CHECKLISTS = {
    "B1 Lista de verificación por plataforma": """# Lista de verificación B1 (documental, la cumplimenta el Propietario)

GitHub: colaboradores y permisos; GitHub Apps; claves de despliegue y tokens;
protección de la rama principal; webhooks (¿algún dominio desconocido?).
Vercel: miembros y roles; dominios; variables de entorno (SOLO NOMBRES);
integraciones; despliegues recientes no realizados por el propietario.
Supabase: miembros; usuarios de Auth; última rotación de claves API;
Edge Functions; políticas RLS; recuperación de contraseña.
Sin valores secretos en la respuesta.
""",
    "B2 Clasificación de secretos": """# Lista de verificación B2 (documental)

Para cada secreto detectado (ver secretos en el módulo): clasificar
VIGENTE / REVOCADO / FALSO_POSITIVO. Todo secreto VIGENTE se rota de
inmediato (procedimiento R-01) antes de continuar. Registrar fecha de rotación.
""",
    "B3 Sesiones persistentes": """# Lista de verificación B3 (documental)

Listar sesiones activas y tokens personales en cada plataforma (por el
Propietario). Revocar las no reconocidas o antiguas. Registrar la fecha de
revocación en la ficha de evidencia correspondiente.
""",
    "C3 Configuración del servidor": """# Lista de verificación C3 (documental)

Revisar vercel.json, encabezados de seguridad, redirecciones y reescrituras;
CORS y dominios permitidos; variables de entorno declaradas (nombres) y su uso.
""",
    "C4 Integraciones externas": """# Lista de verificación C4 (documental)

Listar integraciones y servicios externos: dominio, tipo de credencial
(solo el tipo), y si el código valida sus respuestas. Marcar las que reciban
datos sensibles o ejecuten código en el cliente.
""",
    "D1 Inventario de endpoints y APIs": """# Lista de verificación D1 (documental)

Inventariar endpoints (Edge Functions, llamadas fetch, rutas de API):
método, autenticación exigida, datos que recibe y devuelve. Marcar los
endpoints sin autenticación que escriban o devuelvan datos sensibles.
""",
    "D2 Autorizaciones y políticas RLS": """# Lista de verificación D2 (documental)

Revisar políticas RLS tabla por tabla; uso de service_role (solo servidor,
nunca cliente); configuración de Auth (proveedores, registro abierto/cerrado).
""",
    "D3 Base de datos: solo esquema": """# Lista de verificación D3 (documental)

Revisar el esquema declarado en las migraciones: tablas, columnas, claves,
funciones y triggers. NO se accede a la base de datos viva.
""",
    "E2 Automatizaciones de despliegue": """# Lista de verificación E2 (documental)

Revisar workflows de GitHub Actions (push, pull_request, schedule):
¿descargan código de orígenes no fijados? ¿ejecutan secretos en pasos no
controlados? Revisar la configuración de despliegue de Vercel.
""",
}


def submit_flow(conn, *, actor_id: str, flujo: str, auditoria_id: str,
                autorizacion_id: str, entrada_ref: str, dominio: str) -> list[dict]:
    """Lanza un flujo A–E como trabajos de pipeline (el usuario solicita;
    el sistema ejecuta). A5 es revisión manual: no genera trabajo."""
    if flujo not in FLOW_DEFINITIONS:
        raise ValidationError(f"Flujo desconocido: {flujo} (A–E).")
    created = []
    for paso, motor, descripcion in FLOW_DEFINITIONS[flujo]:
        if motor in FLOW_STEP_MOTOR_VERSION:
            version = FLOW_STEP_MOTOR_VERSION[motor]
        else:
            version = f"{motor} {engines.ENGINE_SPECS[motor]['version_fijada']}"
        job = jobs.submit_job(
            conn, actor_id=actor_id, auditoria_id=auditoria_id,
            autorizacion_id=autorizacion_id, motor=motor, nombre=descripcion,
            paso_pipeline=paso, entrada_ref=entrada_ref, dominio=dominio,
            version_motor=version, demo=0)
        created.append(job)
    return created


def _run_inventario(conn, job: dict, evidence_base: Path) -> dict:
    """A1/C1: inventario de archivos + anomalías (ocultos, ejecutables
    inesperados, binarios, nombres confusos). Solo lectura."""
    target = Path(job["entrada_ref"])
    entries = integrity._walk(target)
    listing = json.dumps(entries, indent=2, ensure_ascii=False)
    stored = evidence.store_evidence(
        conn, Path(evidence_base), zone="01-analisis",
        relative_path=f"inventario-{job['codigo']}.json",
        content=listing.encode("utf-8"), actor_id=None)
    findings = []
    for e in entries:
        rel = e["ruta_relativa"]
        name = Path(rel).name
        if name.startswith("."):
            findings.append({"herramienta": "integridad",
                             "version_herramienta": "1.0.0",
                             "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-27",
                             "archivo": rel, "regla_firma": "archivo-oculto",
                             "gravedad": "MEDIA", "confianza": "MEDIA",
                             "fragmento": "Archivo oculto (punto inicial)."})
        if e["es_ejecutable"] and Path(rel).suffix.lower() in integrity.DATA_EXTENSIONS:
            findings.append({"herramienta": "integridad",
                             "version_herramienta": "1.0.0",
                             "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-05",
                             "archivo": rel, "regla_firma": "ejecutable-inesperado",
                             "gravedad": "ALTA", "confianza": "MEDIA",
                             "fragmento": f"Bit de ejecución en archivo de datos ({e['permisos']})."})
        if Path(rel).suffix.lower() in {".exe", ".dll", ".so", ".wasm"}:
            findings.append({"herramienta": "integridad",
                             "version_herramienta": "1.0.0",
                             "tipo": "CODIGO_SOSPECHOSO", "matriz_id": "BD-28",
                             "archivo": rel, "regla_firma": "binario-inesperado",
                             "gravedad": "ALTA", "confianza": "MEDIA",
                             "fragmento": "Binario sin justificación en proyecto web."})
    return {"motor": "integridad", "version": "1.0.0", "objetivo": str(target),
            "estado": "OK", "hallazgos": findings, "duracion_s": 0.0,
            "codigo_salida": 0, "salida_bruta": listing,
            "mensaje": f"inventario: {len(entries)} archivos, {len(findings)} anomalías"}


def _run_integridad(conn, job: dict) -> dict:
    """E4/A1: compara la copia contra su manifiesto base. Si aún no hay
    base (primera pasada: ingesta), la crea y lo documenta: no hay cambios
    que comparar hasta la siguiente pasada."""
    target = Path(job["entrada_ref"])
    aud = conn.execute("SELECT activo_id FROM auditorias WHERE id=?",
                       (job["auditoria_id"],)).fetchone()
    copia_ref = target.name
    try:
        diff = integrity.compare_baseline(conn, activo_id=aud["activo_id"],
                                          copia_ref=copia_ref, root=target)
    except ValidationError as e:
        if "Sin manifiesto base" not in str(e):
            raise
        base = integrity.build_baseline(conn, actor_id=None,
                                        activo_id=aud["activo_id"],
                                        copia_ref=copia_ref, root=target)
        return {"motor": "integridad", "version": "1.0.0",
                "objetivo": str(target), "estado": "OK", "hallazgos": [],
                "duracion_s": 0.0, "codigo_salida": 0,
                "salida_bruta": json.dumps(base, ensure_ascii=False),
                "mensaje": f"integridad: base creada ({base['archivos']} archivos);"
                           " sin comparación en la primera pasada"}
    findings = []
    for rel in diff["modificados"]:
        findings.append({"herramienta": "integridad", "version_herramienta": "1.0.0",
                         "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-26",
                         "archivo": rel, "regla_firma": "hash-distinto",
                         "gravedad": "ALTA", "confianza": "MEDIA",
                         "fragmento": "Hash distinto al manifiesto base."})
    for rel in diff["nuevos"]:
        findings.append({"herramienta": "integridad", "version_herramienta": "1.0.0",
                         "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-26",
                         "archivo": rel, "regla_firma": "archivo-nuevo",
                         "gravedad": "MEDIA", "confianza": "MEDIA",
                         "fragmento": "Archivo nuevo, no está en el manifiesto base."})
    for rel in diff["eliminados"]:
        findings.append({"herramienta": "integridad", "version_herramienta": "1.0.0",
                         "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-26",
                         "archivo": rel, "regla_firma": "archivo-eliminado",
                         "gravedad": "MEDIA", "confianza": "MEDIA",
                         "fragmento": "Archivo eliminado respecto al manifiesto base."})
    for rel in diff["ejecutables_inesperados"]:
        findings.append({"herramienta": "integridad", "version_herramienta": "1.0.0",
                         "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-05",
                         "archivo": rel, "regla_firma": "ejecutable-inesperado",
                         "gravedad": "ALTA", "confianza": "MEDIA",
                         "fragmento": "Permiso de ejecución inesperado en archivo de datos."})
    return {"motor": "integridad", "version": "1.0.0", "objetivo": str(target),
            "estado": "OK", "hallazgos": findings, "duracion_s": 0.0,
            "codigo_salida": 0,
            "salida_bruta": json.dumps(diff, indent=2, ensure_ascii=False),
            "mensaje": f"integridad: {diff['cambios']} cambio(s) contra la base"}


def _run_documental(conn, job: dict, evidence_base: Path) -> dict:
    """Pasos documentales (B, C3/C4, D1–D3, E2): el módulo entrega la lista
    de verificación; el propietario la devuelve cumplimentada sin secretos."""
    descripcion = job["nombre"]
    texto = CHECKLISTS.get(descripcion, f"# Lista de verificación\n\n{descripcion}\n")
    stored = evidence.store_evidence(
        conn, Path(evidence_base), zone="03-informes",
        relative_path=f"checklist-{job['codigo']}.md",
        content=texto.encode("utf-8"), actor_id=None)
    return {"motor": "documental", "version": "1.0.0",
            "objetivo": job["entrada_ref"], "estado": "OK", "hallazgos": [],
            "duracion_s": 0.0, "codigo_salida": 0, "salida_bruta": texto,
            "mensaje": f"checklist entregada en {stored['ruta']}"}


def run_flow_job(conn, job_id: str, *, tools_dir: Path | None = None,
                 evidence_base: Path, rules_paths: dict | None = None) -> dict:
    """El SISTEMA ejecuta el siguiente trabajo Blue Team en cola.
    Re-valida la autorización antes de ejecutar (como jobs.run_next_job).
    Los trabajos del esqueleto DEMO de Fase 1 no pasan por aquí."""
    job = jobs.get_job(conn, job_id)
    if job["estado"] != "EN_COLA":
        raise ValidationError(f"El trabajo está {job['estado']}, no EN_COLA.")
    if job["motor"] == "esqueleto-demo":
        raise ValidationError("Trabajo DEMO de Fase 1: usa job-run, no bt-flow-run.")
    now = clock.now()
    aut = approvals.get_authorization(conn, job["autorizacion_id"])
    aud = conn.execute("SELECT activo_id FROM auditorias WHERE id=?",
                       (job["auditoria_id"],)).fetchone()
    dominio = aut["dominios_autorizados"][0] if aut["dominios_autorizados"] else ""
    allowed, motivo = approvals.execution_allowed(
        conn, job["autorizacion_id"], activo_id=aud["activo_id"],
        paso=job["paso_pipeline"], dominio=dominio)
    if not allowed:
        jobs.finish_job(conn, job, "CANCELADO",
                        f"Ejecución no permitida: {motivo} (no se reintenta)")
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="DENEGADO", detalle=motivo)
        return jobs.get_job(conn, job["id"])
    conn.execute("UPDATE trabajos SET estado='EN_EJECUCION', iniciada_en=? WHERE id=?",
                 (now.isoformat(), job["id"]))
    conn.commit()
    motor = job["motor"]
    try:
        if motor == "documental":
            result = _run_documental(conn, job, evidence_base)
        elif motor == "inventario":
            result = _run_inventario(conn, job, evidence_base)
        elif motor == "integridad":
            result = _run_integridad(conn, job)
        elif motor in engines.ENGINE_SPECS:
            rules = (rules_paths or {}).get(motor)
            result = engines.run_engine(motor, job["entrada_ref"],
                                        tools_dir=tools_dir, rules_path=rules)
        else:
            raise ValidationError(f"Motor desconocido en el trabajo: {motor}")
    except Exception as e:  # error transitorio o de ejecución: FALLIDO
        jobs.finish_job(conn, job, "FALLIDO", str(e))
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="FALLO", detalle=str(e))
        return jobs.get_job(conn, job["id"])
    if result["estado"] == "MOTOR_NO_DISPONIBLE":
        jobs.finish_job(conn, job, "FALLIDO",
                        f"MOTOR_NO_DISPONIBLE: {result['mensaje']}")
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="FALLO",
                         detalle=result["mensaje"])
        return jobs.get_job(conn, job["id"])
    if result["estado"] == "ERROR":
        jobs.finish_job(conn, job, "FALLIDO", result["mensaje"])
        audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                         objeto_id=job["id"], resultado="FALLO",
                         detalle=result["mensaje"])
        return jobs.get_job(conn, job["id"])
    resumen = ingest_engine_result(
        conn, actor_id=None, auditoria_id=job["auditoria_id"],
        prueba_id=job["id"], result=result, evidence_base=Path(evidence_base),
        target_root=Path(job["entrada_ref"]))
    salida_ref = resumen["salida_ref"]
    jobs.finish_job(conn, job, "COMPLETADO", None, salida_ref=salida_ref)
    audit_log.append(conn, accion="trabajo.ejecutar", objeto_tipo="Trabajo",
                     objeto_id=job["id"],
                     detalle=f"{job['codigo']} {motor}: "
                             f"{resumen['hallazgos_nuevos']} hallazgo(s) nuevo(s), "
                             f"{resumen['evidencias_nuevas']} evidencia(s)")
    return jobs.get_job(conn, job["id"])


def run_next_flow_job(conn, *, tools_dir: Path | None = None,
                      evidence_base: Path, rules_paths: dict | None = None) -> dict | None:
    """Ejecuta el siguiente trabajo Blue Team en cola (motor distinto del
    esqueleto DEMO). Devuelve None si no hay trabajos Blue Team en cola."""
    row = conn.execute(
        "SELECT * FROM trabajos WHERE estado='EN_COLA' AND motor != 'esqueleto-demo'"
        " ORDER BY creado_en ASC LIMIT 1").fetchone()
    if row is None:
        return None
    return run_flow_job(conn, row["id"], tools_dir=tools_dir,
                        evidence_base=evidence_base, rules_paths=rules_paths)
