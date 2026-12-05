"""Pruebas de autenticación y sesiones (control 03; pruebas SES-01 a SES-12)."""
import unittest

from helpers import SentinelTestCase, TEST_PASSWORDS
from sentinel import auth, clock, crypto
from sentinel.errors import (AccountLocked, AuthError, SessionExpired,
                             SessionRevoked, StepUpRequired)


class TestPasswords(SentinelTestCase):
    def test_argon2id_hash_and_verify(self):
        h = crypto.hash_password("Contrasena-Segura-123")
        self.assertTrue(h.startswith("$argon2id$"))
        self.assertTrue(crypto.verify_password(h, "Contrasena-Segura-123"))
        self.assertFalse(crypto.verify_password(h, "Contrasena-Segura-124"))

    def test_min_length_12(self):
        with self.assertRaises(ValueError):
            crypto.hash_password("corta123")

    def test_login_ok_owner_with_mfa(self):
        res = self.login("PROPIETARIO")
        self.assertIn("token", res)
        self.assertEqual(res["usuario"]["rol"], "PROPIETARIO")

    def test_login_wrong_password(self):
        with self.assertRaises(AuthError):
            auth.login(self.conn, self.secrets, correo="lector@test.local",
                       password="incorrecta-123", dispositivo="t", ip_origen="127.0.0.1")

    def test_mfa_required_for_owner(self):
        # Sin código MFA, el Propietario no puede iniciar sesión.
        with self.assertRaises(AuthError):
            auth.login(self.conn, self.secrets, correo="propietario@test.local",
                       password=TEST_PASSWORDS["PROPIETARIO"], dispositivo="t",
                       ip_origen="127.0.0.1", mfa_code=None)

    def test_lector_no_mfa_needed(self):
        res = self.login("LECTOR", mfa=False)
        self.assertIn("token", res)


class TestLockout(SentinelTestCase):
    def test_five_failures_lock_15_min(self):
        # SES-09: 5 intentos fallidos seguidos → bloqueo de 15 min.
        for _ in range(5):
            with self.assertRaises(AuthError):
                auth.login(self.conn, self.secrets, correo="lector@test.local",
                           password="mala-contrasena", dispositivo="t",
                           ip_origen="127.0.0.1")
        with self.assertRaises(AccountLocked):
            auth.login(self.conn, self.secrets, correo="lector@test.local",
                       password=TEST_PASSWORDS["LECTOR"], dispositivo="t",
                       ip_origen="127.0.0.1")
        self.advance(minutes=16)
        res = self.login("LECTOR", mfa=False)
        self.assertIn("token", res)


class TestSessionLifecycle(SentinelTestCase):
    def test_inactivity_30_min_expires(self):
        # SES-01: 31 min sin actividad → EXPIRADA.
        res = self.login("LECTOR", mfa=False)
        self.advance(minutes=31)
        with self.assertRaises(SessionExpired):
            auth.validate_token(self.conn, res["token"])
        row = self.conn.execute("SELECT estado FROM sesiones WHERE id=?",
                                (res["sesion_id"],)).fetchone()
        self.assertEqual(row["estado"], "EXPIRADA")

    def test_activity_within_30_min_keeps_alive(self):
        res = self.login("LECTOR", mfa=False)
        self.advance(minutes=20)
        auth.validate_token(self.conn, res["token"])
        self.advance(minutes=20)
        auth.validate_token(self.conn, res["token"])  # sigue viva

    def test_absolute_8h_expiry_despite_activity(self):
        # SES-02: 8 h con actividad continua → expira por tope absoluto.
        # (La rotación cada 60 min cambia el identificador: se usa el nuevo.)
        res = self.login("LECTOR", mfa=False)
        token = res["token"]
        for _ in range(15):  # actividad cada 30 min
            self.advance(minutes=30)
            ses = auth.validate_token(self.conn, token)
            if ses.get("token_rotado"):
                token = ses["token_rotado"]
        self.advance(minutes=30)  # 8 h exactas
        with self.assertRaises(SessionExpired):
            auth.validate_token(self.conn, token)

    def test_logout_token_reuse_denied(self):
        # SES-03: cerrar sesión y reutilizar el token → rechazo.
        res = self.login("LECTOR", mfa=False)
        auth.logout(self.conn, res["token"])
        with self.assertRaises((SessionExpired, SessionRevoked)):
            auth.validate_token(self.conn, res["token"])

    def test_revoke_from_another_session(self):
        # SES-04: revocar una sesión desde otra → deja de funcionar.
        res1 = self.login("LECTOR", mfa=False)
        res2 = self.login("LECTOR", mfa=False)
        ses2 = auth.validate_token(self.conn, res2["token"])
        auth.revoke_session(self.conn, actor_id=ses2["usuario_id"],
                            sesion_id=res1["sesion_id"], motivo="prueba")
        with self.assertRaises(SessionRevoked):
            auth.validate_token(self.conn, res1["token"])
        # La otra sesión sigue viva.
        auth.validate_token(self.conn, res2["token"])

    def test_password_change_revokes_all(self):
        # SES-05: cambiar la contraseña → todas las sesiones REVOCADA.
        res = self.login("LECTOR", mfa=False)
        auth.change_password(self.conn, self.secrets,
                             user_id=res["usuario"]["id"],
                             old_password=TEST_PASSWORDS["LECTOR"],
                             new_password="Nueva-Contrasena-2026")
        with self.assertRaises(SessionRevoked):
            auth.validate_token(self.conn, res["token"])

    def test_role_change_revokes_all(self):
        # SES-06: cambiar el rol → todas las sesiones REVOCADA.
        owner = self.session_for("PROPIETARIO")
        res = self.login("LECTOR", mfa=False)
        auth.change_role(self.conn, actor_id=owner["usuario_id"],
                         user_id=res["usuario"]["id"], nuevo_rol="VERIFICADOR")
        with self.assertRaises(SessionRevoked):
            auth.validate_token(self.conn, res["token"])

    def test_rotation_60_min(self):
        # SES-11: a los 60 min el identificador rota; el anterior se rechaza.
        # (Se mantiene actividad cada 20 min para no expirar por inactividad.)
        res = self.login("LECTOR", mfa=False)
        token = res["token"]
        for _ in range(2):
            self.advance(minutes=20)
            ses = auth.validate_token(self.conn, token)
            self.assertIsNone(ses["token_rotado"])
        self.advance(minutes=20)  # 60 min desde la creación del identificador
        ses = auth.validate_token(self.conn, token)
        self.assertIsNotNone(ses["token_rotado"])
        with self.assertRaises(SessionRevoked):
            auth.validate_token(self.conn, token)
        auth.validate_token(self.conn, ses["token_rotado"])  # el nuevo vale

    def test_revoked_session_cannot_resume(self):
        # SES-12: una sesión REVOCADA no se reanuda.
        res = self.login("LECTOR", mfa=False)
        ses = auth.validate_token(self.conn, res["token"])
        auth.revoke_session(self.conn, actor_id=ses["usuario_id"],
                            sesion_id=res["sesion_id"], motivo="prueba")
        with self.assertRaises(SessionRevoked):
            auth.validate_token(self.conn, res["token"])
        with self.assertRaises(AuthError):
            auth.revoke_session(self.conn, actor_id=ses["usuario_id"],
                                sesion_id=res["sesion_id"], motivo="otra vez")

    def test_step_up_window_15_min(self):
        # SES-07: el MFA del inicio de sesión vale 15 min; después, autorizar
        # exige verificar el segundo factor de nuevo.
        ses = self.session_for("PROPIETARIO")
        self.assertTrue(auth.step_up_ok(self.conn, ses["id"]))
        self.advance(minutes=16)
        self.assertFalse(auth.step_up_ok(self.conn, ses["id"]))
        with self.assertRaises(StepUpRequired):
            auth.require_step_up(self.conn, ses["id"])
        self.step_up(ses, "PROPIETARIO")
        self.assertTrue(auth.step_up_ok(self.conn, ses["id"]))


if __name__ == "__main__":
    unittest.main()
