"""Pruebas de activos y verificación de propiedad (control 02; DST-01–DST-10)."""
import unittest

from helpers import SentinelTestCase
from sentinel import assets
from sentinel.errors import ValidationError


class TestAssets(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.session_for("PROPIETARIO")
        self.owner_id = self.owner["usuario_id"]
        self.asset = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="demo-activo",
            tipo="SITIO_WEB", ubicacion="https://demo-activo.local",
            propietario_id=self.owner_id)

    def test_register_starts_unverified(self):
        self.assertEqual(self.asset["estado_verificacion"], "SIN_VERIFICAR")
        self.assertFalse(assets.is_auditable(self.conn, self.asset["id"]))

    def test_v1_success(self):
        # DST-01: V-1 con el archivo correcto → VERIFICADO.
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok["token"])
        a = assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok["token"])
        self.assertEqual(a["estado_verificacion"], "VERIFICADO")
        self.assertIsNotNone(a["verificacion_caduca_en"])
        self.assertTrue(assets.is_auditable(self.conn, self.asset["id"]))
        # El token completo nunca queda guardado: solo su hash (y ya se borró).
        self.assertIsNone(a["token_verificacion_hash"])

    def test_v1_wrong_content_fails(self):
        # DST-02: V-1 con contenido que no coincide → SIN_VERIFICAR.
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", "token-distinto")
        with self.assertRaises(ValidationError):
            assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok["token"])
        a = assets.get_asset(self.conn, self.asset["id"])
        self.assertEqual(a["estado_verificacion"], "SIN_VERIFICAR")
        self.assertEqual(a["intentos_fallidos_verificacion"], 1)

    def test_three_failures_block_24h(self):
        # DST-03: tres intentos fallidos → bloqueo de 24 h.
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        for _ in range(3):
            with self.assertRaises(ValidationError):
                assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                                 asset_id=self.asset["id"], token="token-malo")
        a = assets.get_asset(self.conn, self.asset["id"])
        self.assertEqual(a["estado_verificacion"], "BLOQUEADO_VERIFICACION")
        with self.assertRaises(ValidationError):
            assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok["token"])
        # Tras 24 h, el bloqueo se levanta al intentar de nuevo.
        self.advance(hours=25)
        tok2 = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok2["token"])
        a = assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok2["token"])
        self.assertEqual(a["estado_verificacion"], "VERIFICADO")

    def test_v2_success(self):
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-2")
        self.fixtures.publish_v2_txt("demo-activo.local", tok["token"])
        a = assets.verify_v2(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok["token"])
        self.assertEqual(a["estado_verificacion"], "VERIFICADO")

    def test_v3_same_person_pending(self):
        # DST-04: V-3 con declarante = revisor → no se verifica.
        with self.assertRaises(ValidationError):
            assets.verify_v3(self.conn, actor_id=self.owner_id,
                             asset_id=self.asset["id"],
                             declarante_id=self.owner_id, revisor_id=self.owner_id,
                             referencia_documento="DOC-1", declaracion="Soy el titular")
        a = assets.get_asset(self.conn, self.asset["id"])
        self.assertEqual(a["estado_verificacion"], "SIN_VERIFICAR")

    def test_v3_two_people_ok(self):
        a = assets.verify_v3(self.conn, actor_id=self.owner_id,
                             asset_id=self.asset["id"],
                             declarante_id=self.owner_id,
                             revisor_id=self.users["ADMINISTRADOR"]["id"],
                             referencia_documento="DOC-1", declaracion="Soy el titular")
        self.assertEqual(a["estado_verificacion"], "VERIFICADO")
        self.assertEqual(a["metodo_verificacion"], "V-3")

    def test_suspicious_mark_requires_v3(self):
        # DST-05: dominio de marca conocida exige V-3.
        asset = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="marca",
            tipo="SITIO_WEB", ubicacion="https://google.ejemplo.local",
            propietario_id=self.owner_id)
        with self.assertRaises(ValidationError):
            assets.issue_verification_token(
                self.conn, actor_id=self.owner_id, asset_id=asset["id"], metodo="V-1")

    def test_token_expires_7_days(self):
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.advance(days=8)
        with self.assertRaises(ValidationError):
            assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                             asset_id=self.asset["id"], token=tok["token"])

    def test_verification_expires_90_days(self):
        # DST-09: verificación caducada 90 días sin renovar → EXCLUIDO.
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok["token"])
        assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                         asset_id=self.asset["id"], token=tok["token"])
        self.advance(days=91)
        afectados = assets.expire_verifications(self.conn)
        self.assertIn(self.asset["id"], afectados)
        a = assets.get_asset(self.conn, self.asset["id"])
        self.assertEqual(a["estado_verificacion"], "EXCLUIDO")
        self.assertEqual(a["motivo_exclusion"], "Verificación caducada")
        self.assertFalse(assets.is_auditable(self.conn, self.asset["id"]))

    def test_excluded_asset_not_auditable(self):
        assets.exclude_asset(self.conn, actor_id=self.owner_id,
                             asset_id=self.asset["id"], motivo="prueba")
        self.assertFalse(assets.is_auditable(self.conn, self.asset["id"]))

    def test_lector_cannot_register_asset(self):
        from sentinel.errors import PermissionDenied
        lector = self.users["LECTOR"]
        with self.assertRaises(PermissionDenied):
            assets.register_asset(self.conn, actor_id=lector["id"], nombre="x",
                                  tipo="SITIO_WEB", ubicacion="https://x.local",
                                  propietario_id=lector["id"])


if __name__ == "__main__":
    unittest.main()
