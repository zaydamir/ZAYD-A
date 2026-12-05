"""Reloj inyectable: la producción usa la hora real; las pruebas congelan el
tiempo para comprobar expiraciones (SES-01, SES-02, DST-09) sin esperar."""
from __future__ import annotations

from datetime import datetime, timezone

_frozen: datetime | None = None


def now() -> datetime:
    if _frozen is not None:
        return _frozen
    return datetime.now(timezone.utc)


def freeze(dt: datetime) -> None:
    global _frozen
    _frozen = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def unfreeze() -> None:
    global _frozen
    _frozen = None
