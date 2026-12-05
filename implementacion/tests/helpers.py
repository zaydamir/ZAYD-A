"""Ayudas comunes para las pruebas locales de la Fase 1.

Todo es local: base de datos temporal, secretos temporales, fixtures
locales. Ninguna prueba toca la red ni ningún sistema real.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel import auth, clock, crypto, db  # noqa: E402
from sentinel.fixtures import FixtureHost  # noqa: E402
from sentinel.secrets_store import SecretsStore  # noqa: E402

BASE_TIME = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)

TEST_PASSWORDS = {
    "PROPIETARIO": "Demo-Propietario-2026",
    "ADMINISTRADOR": "Demo-Administrador-2026",
    "ANALISTA": "Demo-Analista-2026",
    "VERIFICADOR": "Demo-Verificador-2026",
    "LECTOR": "Demo-Lector-2026",
}


class SentinelTestCase(unittest.TestCase):
    def setUp(self):
        clock.freeze(BASE_TIME)
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name)
        self.conn = db.init_db(self.data / "sentinel.db")
        self.secrets = SecretsStore(self.data / "secrets")
        self.fixtures = FixtureHost(self.data / "fixtures")
        self.users = {}
        for rol, pwd in TEST_PASSWORDS.items():
            u = auth.create_user(
                self.conn, self.secrets,
                nombre=f"{rol.title()} Test", correo=f"{rol.lower()}@test.local",
                password=pwd, rol=rol)
            self.users[rol] = u
            if rol in ("PROPIETARIO", "ADMINISTRADOR", "ANALISTA"):
                res = auth.setup_mfa(self.conn, self.secrets, user_id=u["id"])
                self.users[rol]["_mfa_secret"] = res["secret"]

    def tearDown(self):
        clock.unfreeze()
        self.conn.close()
        self.tmp.cleanup()

    def advance(self, **kwargs):
        """Avanza el reloj congelado (p. ej. minutes=31)."""
        clock.freeze(clock.now() + timedelta(**kwargs))

    def login(self, rol: str, mfa: bool = True) -> dict:
        u = self.users[rol]
        code = None
        if mfa and "_mfa_secret" in u:
            code = crypto.totp_code(u["_mfa_secret"])
        return auth.login(
            self.conn, self.secrets, correo=u["correo"],
            password=TEST_PASSWORDS[rol], dispositivo="test",
            ip_origen="127.0.0.1", mfa_code=code)

    def session_for(self, rol: str) -> dict:
        """Sesión válida del rol (con MFA si lo exige)."""
        res = self.login(rol)
        return auth.validate_token(self.conn, res["token"])

    def step_up(self, sesion: dict, rol: str) -> None:
        code = crypto.totp_code(self.users[rol]["_mfa_secret"])
        auth.verify_step_up(self.conn, self.secrets, sesion_id=sesion["id"],
                            user_id=sesion["usuario_id"], code=code)
