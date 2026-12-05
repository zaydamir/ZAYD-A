"""Anfitrión de FIXTURES LOCALES para la verificación de propiedad.

SENTINEL PRO nunca hace llamadas de red a dominios reales en esta fase.
Para probar V-1 y V-2 sin red existe este anfitrión local: un directorio
dentro de la carpeta del proyecto (`data/fixtures/`) que simula lo que el
propietario del dominio publicaría:

- V-1: el archivo `sentinel-verify-<TOKEN>.txt` que el dominio serviría.
- V-2: el registro TXT `sentinel-verify=<TOKEN>` que el DNS publicaría.

Todo lo que hay aquí es DEMO-SIMULADO y está separado de los datos reales.
Los dominios de fixture usan el sufijo `.local` y no existen en DNS real.
"""
from __future__ import annotations

import json
from pathlib import Path


class FixtureHost:
    """Simula la publicación del token por parte del titular del dominio."""

    def __init__(self, base: Path):
        self.base = Path(base)
        self.base.mkdir(parents=True, exist_ok=True)

    def _path(self, dominio: str) -> Path:
        safe = "".join(c for c in dominio if c.isalnum() or c in "-._")
        return self.base / f"{safe}.json"

    def publish_v1_file(self, dominio: str, token: str) -> None:
        """El titular publica el archivo de verificación V-1 (simulado)."""
        self._write(dominio, {"v1_file_content": token})

    def publish_v2_txt(self, dominio: str, token: str) -> None:
        """El titular publica el registro TXT de verificación V-2 (simulado)."""
        self._write(dominio, {"v2_txt_value": f"sentinel-verify={token}"})

    def _write(self, dominio: str, patch: dict) -> None:
        p = self._path(dominio)
        data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        data.update(patch)
        p.write_text(json.dumps(data), encoding="utf-8")

    def read_v1_file(self, dominio: str) -> str | None:
        p = self._path(dominio)
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8")).get("v1_file_content")

    def read_v2_txt(self, dominio: str) -> str | None:
        p = self._path(dominio)
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8")).get("v2_txt_value")

    def clear(self, dominio: str) -> None:
        p = self._path(dominio)
        if p.exists():
            p.unlink()
