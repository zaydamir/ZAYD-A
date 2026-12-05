"""Pruebas del modelo de autorización DC-01 (activos de terceros)."""
import unittest
from datetime import timedelta

from helpers import SentinelTestCase
from sentinel import approvals, assets, auth, clock, jobs, third_party
from sentinel.errors import PermissionDenied, ValidationError


class TestThirdParty(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.session_for("PROPIETARIO")
        self.owner_id = self.owner["usuario_id"]
        self.analyst = self.session_for("ANALISTA")
        self.analyst_id = self.analyst["usuario_id"]
        self.asset = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="sitio-amigo",
            tipo="SITIO_WEB", ubicacion="https://sitio-amigo.local",
            propietario_id=self.owner_id, origen="TERCERO")

    def _window(self):
        now = clock.now()
        return now, now + timedelta(hours=5)

    def _registro(self, vence_en_dias=30):
        return third_party.create_registro(
            self.conn, actor_id=self.owner_id, activo_id=self.asset["id"],
            autorizador_nombre="Amigo Dueño", relacion="DUENO",
            contacto="amigo@ejemplo.local", alcance="SECRETOS, DEPENDENCIAS",
            fecha_vencimiento=clock.now() + timedelta(days=vence_en_dias))

    def _approved(self):
        sol = approvals.create_request(
            self.conn, actor_id=self.analyst_id, activo_id=self.asset["id"],
            titulo="Auditoría amigo", alcance="Solo sitio-amigo.local",
            pruebas_propuestas=["SECRETOS"])
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["sitio-amigo.local"], ventana_inicio=vi,
            ventana_fin=vf)
        self.step_up(self.owner, "PROPIETARIO")
        aut = approvals.approve(self.conn, self.secrets, actor_id=self.owner_id,
                                solicitud_id=sol["id"], sesion_id=self.owner["id"])
        return sol, aut

    def test_third_party_not_auditable_without_registro(self):
        # Sin registro válido y vigente, NO hay pruebas activas.
        self.assertFalse(assets.is_auditable(self.conn, self.asset["id"]))
        with self.assertRaises(ValidationError):
            approvals.create_request(
                self.conn, actor_id=self.analyst_id, activo_id=self.asset["id"],
                titulo="x", alcance="x", pruebas_propuestas=["SECRETOS"])

    def test_registro_makes_auditable(self):
        r = self._registro()
        self.assertEqual(r["estado"], "VIGENTE")
        self.assertEqual(len(r["hash"]), 64)
        self.assertTrue(third_party.verify_registro_hash(self.conn, r["id"]))
        self.assertTrue(assets.is_auditable(self.conn, self.asset["id"]))

    def test_only_owner_creates_registro(self):
        with self.assertRaises(PermissionDenied):
            third_party.create_registro(
                self.conn, actor_id=self.analyst_id, activo_id=self.asset["id"],
                autorizador_nombre="X", relacion="DUENO", contacto=None,
                alcance="SECRETOS",
                fecha_vencimiento=clock.now() + timedelta(days=30))

    def test_registro_only_for_third_party_assets(self):
        propio = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="propio",
            tipo="SITIO_WEB", ubicacion="https://propio.local",
            propietario_id=self.owner_id, origen="PROPIO")
        with self.assertRaises(ValidationError):
            third_party.create_registro(
                self.conn, actor_id=self.owner_id, activo_id=propio["id"],
                autorizador_nombre="Yo", relacion="DUENO", contacto=None,
                alcance="SECRETOS",
                fecha_vencimiento=clock.now() + timedelta(days=30))

    def test_job_blocked_without_registro_even_with_aut(self):
        # La AUT interna sola NO basta para un activo de tercero: el trabajo
        # se bloquea en el ejecutor si el registro vence o se revoca.
        r = self._registro()
        sol, aut = self._approved()
        # Se revoca el registro después de aprobar: el trabajo ya no se ejecuta.
        third_party.revoke_registro(self.conn, actor_id=self.owner_id,
                                    registro_id=r["id"], motivo="retirada")
        with self.assertRaises(PermissionDenied):
            jobs.submit_job(self.conn, actor_id=self.analyst_id,
                            auditoria_id=sol["auditoria_id"],
                            autorizacion_id=aut["id"], motor="esqueleto-demo",
                            nombre="x", paso_pipeline="SECRETOS",
                            entrada_ref="demo://copia", dominio="sitio-amigo.local")

    def test_job_allowed_with_both_authorizations(self):
        self._registro()
        sol, aut = self._approved()
        job = jobs.submit_job(self.conn, actor_id=self.analyst_id,
                              auditoria_id=sol["auditoria_id"],
                              autorizacion_id=aut["id"], motor="esqueleto-demo",
                              nombre="x", paso_pipeline="SECRETOS",
                              entrada_ref="demo://copia", dominio="sitio-amigo.local")
        self.assertEqual(job["estado"], "EN_COLA")
        done = jobs.run_next_job(self.conn)
        self.assertEqual(done["estado"], "COMPLETADO")

    def test_expired_registro_blocks(self):
        self._registro(vence_en_dias=10)
        self.advance(days=11)
        afectados = third_party.expire_registros(self.conn)
        self.assertEqual(len(afectados), 1)
        self.assertFalse(assets.is_auditable(self.conn, self.asset["id"]))
        self.assertFalse(third_party.has_valid_registro(self.conn, self.asset["id"]))

    def test_revoked_registro_cannot_resume(self):
        r = self._registro()
        third_party.revoke_registro(self.conn, actor_id=self.owner_id,
                                    registro_id=r["id"], motivo="prueba")
        with self.assertRaises(ValidationError):
            third_party.revoke_registro(self.conn, actor_id=self.owner_id,
                                        registro_id=r["id"], motivo="otra vez")
        self.assertFalse(third_party.has_valid_registro(self.conn, self.asset["id"]))

    def test_registro_hash_detects_tamper(self):
        r = self._registro()
        self.conn.execute("UPDATE registros_autorizacion SET alcance='TODO'"
                          " WHERE id=?", (r["id"],))
        self.conn.commit()
        self.assertFalse(third_party.verify_registro_hash(self.conn, r["id"]))

    def test_own_asset_unchanged_by_dc01(self):
        # Un activo propio sigue exigiendo verificación de propiedad, sin registro.
        propio = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="propio",
            tipo="SITIO_WEB", ubicacion="https://propio.local",
            propietario_id=self.owner_id, origen="PROPIO")
        self.assertFalse(assets.is_auditable(self.conn, propio["id"]))
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=propio["id"], metodo="V-1")
        self.fixtures.publish_v1_file("propio.local", tok["token"])
        assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                         asset_id=propio["id"], token=tok["token"])
        self.assertTrue(assets.is_auditable(self.conn, propio["id"]))


if __name__ == "__main__":
    unittest.main()
