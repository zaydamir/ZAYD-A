"""Almacenamiento seguro de evidencias (doc 01 §3.7).

Zonas heredadas del laboratorio, dentro de `data/evidencias/`:
- 00-custodia/   copia forense en solo lectura + manifiesto SHA-256
- 01-analisis/   salidas por herramienta y fecha
- 02-cuarentena/ copias aisladas, sin ejecución
- 03-informes/   fichas de evidencia, sin secretos
- 04-herramientas/ binarios fijados por versión y SHA (vacío en Fase 1)

Reglas: cada archivo guardado lleva su SHA-256 en el manifiesto; cada
lectura se verifica contra el manifiesto. Las evidencias nunca contienen
valores de secretos: solo tipo, ubicación, muestra redactada y hash.
En Fase 1 no hay herramientas de análisis: la zona se crea y se prueba con
fichas DEMO-SIMULADO.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import audit_log, clock

ZONES = ["00-custodia", "01-analisis", "02-cuarentena", "03-informes",
         "04-herramientas"]


def init_evidence_store(base: Path) -> Path:
    base = Path(base)
    for zone in ZONES:
        (base / zone).mkdir(parents=True, exist_ok=True)
    manifest = base / "00-custodia" / "MANIFIESTO-SHA256.txt"
    if not manifest.exists():
        manifest.write_text("# Manifiesto SHA-256 — SENTINEL PRO Fase 1\n"
                            "# Formato: <sha256>  <ruta relativa>\n",
                            encoding="utf-8")
    return base


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def store_evidence(conn, base: Path, *, zone: str, relative_path: str,
                   content: bytes, actor_id: str | None = None) -> dict:
    """Guarda una evidencia y actualiza el manifiesto. Sin secretos reales:
    el llamador es responsable de redactar el contenido antes de llamar."""
    if zone not in ZONES:
        raise ValueError(f"Zona desconocida: {zone}")
    target = Path(base) / zone / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    digest = sha256_file(target)
    manifest = Path(base) / "00-custodia" / "MANIFIESTO-SHA256.txt"
    rel = str(Path(zone) / relative_path)
    lines = manifest.read_text(encoding="utf-8").splitlines()
    lines = [ln for ln in lines if not ln.endswith(f"  {rel}")]
    lines.append(f"{digest}  {rel}")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    audit_log.append(conn, accion="evidencia.guardar", objeto_tipo="Evidencia",
                     usuario_id=actor_id, detalle=f"{rel} sha256={digest[:16]}…")
    return {"ruta": rel, "sha256": digest}


def verify_evidence(base: Path, relative_path: str) -> dict:
    """Verifica un archivo contra el manifiesto. Devuelve ok/False."""
    manifest = Path(base) / "00-custodia" / "MANIFIESTO-SHA256.txt"
    entries = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        digest, _, rel = line.partition("  ")
        entries[rel] = digest
    target = Path(base) / relative_path
    if relative_path not in entries:
        return {"ok": False, "motivo": "sin entrada en el manifiesto"}
    if not target.exists():
        return {"ok": False, "motivo": "archivo no existe"}
    actual = sha256_file(target)
    if actual != entries[relative_path]:
        return {"ok": False, "motivo": "hash distinto al manifiesto",
                "esperado": entries[relative_path], "actual": actual}
    return {"ok": True, "sha256": actual}


def verify_manifest(base: Path) -> dict:
    """Verifica TODAS las entradas del manifiesto."""
    manifest = Path(base) / "00-custodia" / "MANIFIESTO-SHA256.txt"
    bad = []
    total = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        total += 1
        _, _, rel = line.partition("  ")
        r = verify_evidence(base, rel)
        if not r["ok"]:
            bad.append({"ruta": rel, "motivo": r["motivo"]})
    return {"ok": not bad, "entradas": total, "rotas": bad}
