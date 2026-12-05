"""Errores propios de SENTINEL PRO (Fase 1)."""
from __future__ import annotations


class SentinelError(Exception):
    """Error de negocio; el mensaje nunca incluye secretos ni tokens."""


class AuthError(SentinelError):
    pass


class PermissionDenied(SentinelError):
    pass


class NotFound(SentinelError):
    pass


class ValidationError(SentinelError):
    pass


class SessionExpired(SentinelError):
    pass


class SessionRevoked(SentinelError):
    pass


class AccountLocked(SentinelError):
    pass


class StepUpRequired(SentinelError):
    """La acción sensible exige MFA verificado en los últimos 15 minutos."""
