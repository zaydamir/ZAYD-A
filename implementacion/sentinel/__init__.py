"""SENTINEL PRO — Fase 1 (Fundación y seguridad).

Esqueleto funcional local: autenticación Argon2id + TOTP, RBAC, sesiones
seguras, registro inmutable con hash encadenado, activos con verificación
de propiedad (fixtures locales), aprobación en 9 pasos, cola de trabajos
con ejecutor esqueleto DEMO-SIMULADO, controles SSRF y de recursos.
Sin motores de análisis, sin red real, sin despliegue.
"""
from __future__ import annotations

__version__ = "1.0.0-fase1"
