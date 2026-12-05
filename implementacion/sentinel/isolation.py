"""Aislamiento del laboratorio (doc 01 §2, §5, §6, §8.9).

Límites declarados entre componentes, impuestos en configuración y
verificados por pruebas (no solo documentados):

1. El motor nunca pide datos al backend ni tiene credenciales: el módulo
   `jobs` (ejecutor) no importa `auth` ni `secrets_store`; recibe todo lo
   necesario con el trabajo. La prueba `test_isolation.py` lo comprueba.
2. Separación de procesos/redes declarada: en esta fase local, backend,
   motor y registro son módulos separados del mismo proceso de CLI con
   interfaces explícitas (ver `MODULE_CALLS`); en despliegue real van en
   procesos/máquinas separados. La separación lógica existe desde el día 1.
3. Almacenamiento local aislado: todo vive bajo `data/` en la carpeta del
   proyecto (base de datos, evidencias, secretos, fixtures). Nada sale de
   ahí; no hay conexión a Vercel, Supabase, GitHub ni a ningún sistema real.
4. El ejecutor solo acepta destinos de la allow-list S-1–S-6 como
   configuración (`ssrf.validate_destination`); sin llamadas de red reales
   en esta fase.
"""
from __future__ import annotations

# Qué módulo puede llamar a qué (origen → destinos permitidos).
# El ejecutor (jobs) NO puede llamar a auth ni a secrets_store.
MODULE_CALLS = {
    "cli": ["auth", "assets", "approvals", "jobs", "audit_log", "evidence",
            "limits", "rbac", "db", "secrets_store", "fixtures", "redteam",
            "hydra"],
    "server": ["auth", "audit_log", "db"],
    "auth": ["audit_log", "crypto", "rbac", "secrets_store", "clock", "config"],
    "assets": ["audit_log", "crypto", "rbac", "fixtures", "clock", "config",
               "third_party"],
    "approvals": ["audit_log", "auth", "assets", "rbac", "clock", "config",
                  "third_party"],
    "third_party": ["audit_log", "rbac", "clock"],
    "jobs": ["approvals", "audit_log", "rbac", "ssrf", "clock", "config"],
    "redteam": ["approvals", "audit_log", "blueteam", "clock", "config",
                "engines", "evidence", "jobs", "rbac", "hydra"],
    "hydra": ["approvals", "audit_log", "clock", "config", "third_party"],
    "ssrf": ["config"],
    "audit_log": ["clock"],
    "evidence": ["audit_log", "clock"],
    "limits": ["config"],
}

FORBIDDEN_IMPORTS = {
    # módulo: importaciones prohibidas
    "jobs": ["sentinel.auth", "sentinel.secrets_store", "sentinel.db"],
    "redteam": ["sentinel.auth", "sentinel.secrets_store", "sentinel.db"],
    "hydra": ["sentinel.auth", "sentinel.secrets_store", "sentinel.db"],
    "ssrf": ["sentinel.auth", "sentinel.db", "socket", "urllib.request",
             "requests", "http.client"],
    "fixtures": ["socket", "urllib.request", "requests", "http.client"],
}


def check_module_isolation(module_name: str, imported: set[str]) -> list[str]:
    """Devuelve las importaciones prohibidas encontradas (vacío = correcto)."""
    banned = FORBIDDEN_IMPORTS.get(module_name, [])
    return [imp for imp in banned if imp in imported]
