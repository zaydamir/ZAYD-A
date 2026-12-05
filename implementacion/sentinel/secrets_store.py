"""Almacén local de secretos de la propia plataforma (doc 14, entregable 1.5).

En producción los secretos viven en un gestor de secretos externo, nunca en
el repo ni en archivos sin cifrar. En esta fase LOCAL el almacén es un
directorio dentro de la carpeta del proyecto (`data/secrets/`) con archivos
de permiso 0600, fuera del código y fuera de los informes. Es un marcador
de posición documentado, no un gestor de secretos de producción.

Contenido: secretos TOTP de los usuarios y códigos de recuperación (hash).
NUNCA: contraseñas, tokens de verificación completos ni credenciales reales
de ningún sistema (SENTINEL no guarda credenciales reales en ningún sitio).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


class SecretsStore:
    def __init__(self, base: Path):
        self.base = Path(base)
        self.base.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base, 0o700)

    def _path(self, name: str) -> Path:
        safe = "".join(c for c in name if c.isalnum() or c in "-_")
        return self.base / f"{safe}.json"

    def put(self, name: str, data: dict) -> None:
        p = self._path(name)
        p.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(p, 0o600)

    def get(self, name: str) -> dict | None:
        p = self._path(name)
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def delete(self, name: str) -> None:
        p = self._path(name)
        if p.exists():
            p.unlink()

    # --- TOTP ---
    def set_totp_secret(self, user_id: str, secret_b32: str) -> None:
        self.put(f"totp-{user_id}", {"secret_b32": secret_b32})

    def get_totp_secret(self, user_id: str) -> str | None:
        data = self.get(f"totp-{user_id}")
        return data["secret_b32"] if data else None

    def set_recovery_codes(self, user_id: str, codes: list[str]) -> None:
        hashed = [hashlib.sha256(c.encode()).hexdigest() for c in codes]
        self.put(f"recovery-{user_id}", {"hashes": hashed})

    def use_recovery_code(self, user_id: str, code: str) -> bool:
        data = self.get(f"recovery-{user_id}")
        if not data:
            return False
        h = hashlib.sha256(code.encode()).hexdigest()
        if h in data["hashes"]:
            data["hashes"].remove(h)
            self.put(f"recovery-{user_id}", data)
            return True
        return False
