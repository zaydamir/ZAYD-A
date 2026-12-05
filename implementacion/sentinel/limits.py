"""Controles de recursos y recuperación (control 04, adaptado a la Fase 1).

Wazuh NO existe en esta fase (componente de la Fase 6). Estos controles
cubren los componentes locales de fundación:
- Límites por componente (CPU cuota %, memoria MB, disco MB) en `config.py`.
- Degradación segura: al superar un límite, el componente degrada su función
  (deja de aceptar trabajo nuevo) en lugar de tumbar la plataforma.
- Disco de evidencias: aviso 70 %, bloqueo de ingesta 85 %, emergencia 90 %.
- Duración máxima por prueba: 60 min (config).
- Reintentos de trabajo: 3 (config).

La medición real de CPU/RAM por proceso corresponde a la fase de despliegue;
en esta fase local los límites se aplican como cuotas declaradas y como
controles de volumen (tamaño de evidencias, número de trabajos en curso,
tamaño de respuesta 5 MB), con registro de cada superación.
"""
from __future__ import annotations

import shutil
from pathlib import Path

from . import audit_log, config


def component_limits() -> dict:
    """Límites declarados por componente (control 04 §3, adaptado)."""
    return {name: {"cpu_cuota_pct": cpu, "memoria_max_mb": mem,
                   "disco_max_mb": disk}
            for name, (cpu, mem, disk) in config.RESOURCE_LIMITS.items()}


def disk_status(path: Path) -> dict:
    """Uso de disco del volumen que contiene `path` (usa el padre existente)."""
    p = Path(path)
    while not p.exists():
        p = p.parent
    usage = shutil.disk_usage(p)
    pct = round(100 * usage.used / usage.total, 1)
    state = "OK"
    if pct >= config.DISK_EMERGENCY_PCT:
        state = "EMERGENCIA"
    elif pct >= config.DISK_BLOCK_INGEST_PCT:
        state = "BLOQUEO_INGESTA"
    elif pct >= config.DISK_WARN_PCT:
        state = "AVISO"
    return {"usado_pct": pct, "usado_gb": round(usage.used / 1e9, 2),
            "total_gb": round(usage.total / 1e9, 2), "estado": state}


def evidence_dir_size_mb(path: Path) -> float:
    if not path.exists():
        return 0.0
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return total / (1024 * 1024)


def check_ingest_allowed(conn, evidence_dir: Path) -> dict:
    """¿Se pueden ingerir evidencias nuevas? Degradación segura: al 85 % de
    disco se bloquea la ingesta (se registra); la plataforma sigue
    respondiendo y consultando lo ya guardado."""
    status = disk_status(evidence_dir)
    size_mb = evidence_dir_size_mb(evidence_dir)
    limit_mb = config.RESOURCE_LIMITS["evidencias"][2]
    if status["estado"] in ("BLOQUEO_INGESTA", "EMERGENCIA"):
        audit_log.append(conn, accion="limite.disco_bloqueo",
                         objeto_tipo="Evidencia", resultado="DENEGADO",
                         detalle=f"disco {status['usado_pct']}% estado={status['estado']}")
        return {"permitido": False, "motivo": f"Disco al {status['usado_pct']}%: ingesta bloqueada",
                "disco": status, "evidencias_mb": round(size_mb, 2)}
    if size_mb > limit_mb:
        return {"permitido": False,
                "motivo": f"Directorio de evidencias supera {limit_mb} MB",
                "disco": status, "evidencias_mb": round(size_mb, 2)}
    return {"permitido": True, "motivo": "", "disco": status,
            "evidencias_mb": round(size_mb, 2)}


def resource_report(evidence_dir: Path) -> dict:
    return {"limites_componentes": component_limits(),
            "disco": disk_status(evidence_dir),
            "evidencias_mb": round(evidence_dir_size_mb(evidence_dir), 2),
            "trabajo_max_min": config.JOB_MAX_DURATION.total_seconds() / 60,
            "trabajo_max_reintentos": config.JOB_MAX_RETRIES,
            "trabajos_max_concurrentes": config.JOB_MAX_CONCURRENT,
            "respuesta_max_mb": config.EGRESS_MAX_RESPONSE_BYTES / (1024 * 1024),
            "wazuh": "NO INSTALADO — componente de la Fase 6"}
