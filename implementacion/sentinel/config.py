# SENTINEL PRO — Fase 1 (Fundación y seguridad): parámetros fijos aprobados.
#
# Fuente: ORDEN MAESTRA (2026-12-04), docs de diseño corregidos en Fase 0
# (01, 10, 12) y controles aprobados 01–04. Ningún valor de este archivo se
# cambia sin decisión expresa del Propietario; cada cambio queda en el
# registro inmutable (acción `configuracion.cambiar`).
from __future__ import annotations

from datetime import timedelta

# --- Autenticación (control 03 §7; doc 01 §8.1) ---
PASSWORD_MIN_LENGTH = 12
PASSWORD_HASH_ALGORITHM = "Argon2id"
# Argon2id (OWASP, primera opción recomendada): 19 MiB, 2 iteraciones, 1 hilo.
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST_KIB = 19 * 1024
ARGON2_PARALLELISM = 1
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

# Bloqueo por intentos fallidos (control 03 §6; doc 01 §8.1)
LOCKOUT_AFTER_CONSECUTIVE_FAILURES = 5
LOCKOUT_DURATION = timedelta(minutes=15)
LOCKOUT_AFTER_ACCUMULATED_FAILURES_1H = 10
LOCKOUT_ACCUMULATED_DURATION = timedelta(hours=1)

# --- Sesiones (control 03 §3; doc 12 §3.13 — 13 campos, ni uno más) ---
SESSION_ABSOLUTE_LIFETIME = timedelta(hours=8)
SESSION_MAX_INACTIVITY = timedelta(minutes=30)
SESSION_ROTATION_INTERVAL = timedelta(minutes=60)
SESSION_TOKEN_ENTROPY_BITS = 256  # >= 128 bits exigidos; se usan 256
MFA_STEP_UP_WINDOW = timedelta(minutes=15)  # step-up TOTP para autorizar
MFA_TOTP_PERIOD_SECONDS = 30
MFA_TOTP_TOLERANCE_STEPS = 1  # ±1 paso
MFA_RECOVERY_CODES = 8

# --- Trabajos / ejecutor (doc 01 §3.4; doc 14 §3.2) ---
JOB_MAX_RETRIES = 3  # solo por error transitorio; nunca por autorización
JOB_MAX_DURATION = timedelta(minutes=60)  # máximo por prueba
JOB_MAX_CONCURRENT = 2  # esqueleto local de Fase 1; configurable por el Propietario

# --- Verificación de propiedad (control 02 §3; doc 12 §3.1) ---
VERIFICATION_TOKEN_LIFETIME = timedelta(days=7)   # token de un solo uso
VERIFICATION_VALIDITY = timedelta(days=90)        # verificación verificada
VERIFICATION_MAX_FAILED_ATTEMPTS = 3
VERIFICATION_BLOCK_DURATION = timedelta(hours=24)
VERIFICATION_RENEWAL_WARNING = timedelta(days=14)  # aviso antes de caducar

# --- Salidas de red permitidas S-1 a S-6 (control 01 §2; doc 01 §6) ---
# En esta fase son SOLO inventario / allow-list en configuración.
# No se realiza ninguna llamada de red real.
ALLOWED_EGRESS = {
    "S-1": "Orígenes de actualización de firmas y bases de CVE",
    "S-2": "Verificación de propiedad V-1 por HTTP(S)",
    "S-3": "Verificación de propiedad V-2 por DNS",
    "S-4": "Despliegue temporal aislado de Red Team",
    "S-5": "Comprobación de filtraciones por k-anonimato (solo con autorización expresa del Propietario)",
    "S-6": "npm audit en solo lectura (BD-25)",
}
# Orígenes S-1/S-5/S-6 de la lista A global. Los valores son identificadores
# de origen, NO URLs vivas: la lista A inicial con URLs y fingerprints se
# fija por decisión del Propietario (control 02 §7.3) y queda PENDIENTE.
LIST_A_ORIGINS = [
    "freshclam (ClamAV)",
    "trivy-cve-db",
    "yara-rules (commit fijado)",
    "seclists (commit fijado)",
    "npm-registry (npm audit, solo lectura)",
]
# S-5 exige autorización expresa del Propietario en cada uso.
S5_REQUIRES_OWNER_AUTHORIZATION = True

# --- Límites de red por petición del ejecutor (control 01 §3.5) ---
EGRESS_CONNECT_TIMEOUT_SECONDS = 10
EGRESS_TOTAL_TIMEOUT_SECONDS = 30
EGRESS_MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB
EGRESS_MAX_REDIRECTS_DEFAULT = 0
EGRESS_MAX_REDIRECTS_S2 = 2
EGRESS_RETRIES = 0

# --- Límites de recursos, fase 1 (control 04 §3–§4, adaptado) ---
# Wazuh NO existe en esta fase (es componente de la Fase 6). Estos límites
# cubren los componentes locales de fundación y su degradación segura.
RESOURCE_LIMITS = {
    # componente: (cpu_cuota_pct, memoria_max_mb, disco_max_mb)
    "backend": (100, 512, 1024),
    "motor": (100, 512, 1024),
    "cola": (50, 256, 512),
    "registro": (50, 256, 2048),
    "evidencias": (50, 256, 2048),
}
DISK_WARN_PCT = 70   # aviso al Propietario
DISK_BLOCK_INGEST_PCT = 85  # bloqueo de ingesta de evidencias nuevas
DISK_EMERGENCY_PCT = 90     # rotación forzada de lo más antiguo (con registro)
EVIDENCE_RETENTION_DAYS = 365  # mínimo 1 año (doc 12 §6)

# --- Roles (doc 12 §3.8; conjunto A, F0-H04) ---
ROLES = ["PROPIETARIO", "ADMINISTRADOR", "ANALISTA", "VERIFICADOR", "LECTOR"]
MFA_REQUIRED_ROLES = ["PROPIETARIO", "ADMINISTRADOR", "ANALISTA"]

# Zona horaria de registro: America/Bogota (control 01 §5).
TIMEZONE = "America/Bogota"
