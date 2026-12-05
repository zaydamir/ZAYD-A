"""Pruebas del sistema de aprobación en 9 pasos y de la cola de trabajos."""
import unittest
from datetime import timedelta

from helpers import SentinelTestCase
from sentinel import approvals, assets, auth, clock, jobs
from sentinel.errors import PermissionDenied, StepUpRequired, ValidationError


class ApprovalFlow(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.session_for("PROPIETARIO")
        self.owner_id = self.owner["usuario_id"]
        self.analyst = self.session_for("ANALISTA")
        self.analyst_id = self.analyst["usuario_id"]
        self.asset = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="demo-activo",
            tipo="SITIO_WEB", ubicacion="https://demo-activo.local",
            propietario_id=self.owner_id)
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok["token"])
        assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                         asset_id=self.asset["id"], token=tok["token"])

    def _window(self):
        now = clock.now()
        return now, now + timedelta(hours=5)

    def _request(self):
        return approvals.create_request(
            self.conn, actor_id=self.analyst_id, activo_id=self.asset["id"],
            titulo="Auditoría demo", alcance="Solo demo-activo.local",
            pruebas_propuestas=["SECRETOS", "DEPENDENCIAS"])

    def _approved(self):
        sol = self._request()
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        self.step_up(self.owner, "PROPIETARIO")
        aut = approvals.approve(self.conn, self.secrets, actor_id=self.owner_id,
                                solicitud_id=sol["id"], sesion_id=self.owner["id"])
        return sol, aut

    def test_full_flow_to_consumed(self):
        sol, aut = self._approved()
        self.assertEqual(aut["estado"], "VIGENTE")
        sol2 = approvals.get_request(self.conn, sol["id"])
        self.assertEqual(sol2["estado"], "APROBADA")
        aud = self.conn.execute("SELECT * FROM auditorias WHERE id=?",
                                (sol["auditoria_id"],)).fetchone()
        self.assertEqual(aud["estado"], "APROBADA")
        # Solicitar/lanzar un trabajo cubierto por la autorización.
        job = jobs.submit_job(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            autorizacion_id=aut["id"], motor="esqueleto-demo",
            nombre="secretos-demo", paso_pipeline="SECRETOS",
            entrada_ref="demo://copia", dominio="demo-activo.local")
        self.assertEqual(job["estado"], "EN_COLA")
        self.assertEqual(job["demo"], 1)
        # El sistema ejecuta: DEMO-SIMULADO, sin análisis real.
        done = jobs.run_next_job(self.conn)
        self.assertEqual(done["estado"], "COMPLETADO")
        aut2 = approvals.get_authorization(self.conn, aut["id"])
        self.assertEqual(aut2["estado"], "CONSUMIDA")

    def test_analyst_cannot_approve(self):
        sol = self._request()
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        with self.assertRaises(PermissionDenied):
            approvals.approve(self.conn, self.secrets, actor_id=self.analyst_id,
                              solicitud_id=sol["id"], sesion_id=self.analyst["id"])

    def test_approve_without_step_up_denied(self):
        sol = self._request()
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        # El MFA del inicio de sesión caduca a los 15 min: pasado ese tiempo,
        # aprobar exige verificar el segundo factor de nuevo (SES-07).
        self.advance(minutes=16)
        with self.assertRaises(StepUpRequired):
            approvals.approve(self.conn, self.secrets, actor_id=self.owner_id,
                              solicitud_id=sol["id"], sesion_id=self.owner["id"])

    def test_deny_flow(self):
        sol = self._request()
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        aut = approvals.deny(self.conn, actor_id=self.owner_id,
                             solicitud_id=sol["id"], motivo="alcance excesivo")
        self.assertEqual(aut["estado"], "DENEGADA")
        self.assertEqual(approvals.get_request(self.conn, sol["id"])["estado"], "RECHAZADA")

    def test_no_job_without_approval(self):
        # Sin solicitud APROBADA no hay camino para ejecutar una prueba.
        sol = self._request()  # PROPUESTA, sin revisión ni aprobación
        aut = self.conn.execute("SELECT * FROM autorizaciones WHERE solicitud_id=?",
                                (sol["id"],)).fetchone()
        with self.assertRaises(PermissionDenied):
            jobs.submit_job(self.conn, actor_id=self.analyst_id,
                            auditoria_id=sol["auditoria_id"],
                            autorizacion_id=aut["id"], motor="esqueleto-demo",
                            nombre="x", paso_pipeline="SECRETOS",
                            entrada_ref="demo://copia", dominio="demo-activo.local")

    def test_authorization_not_extensible(self):
        # Cambiar el paso o el dominio invalida la autorización.
        sol, aut = self._approved()
        with self.assertRaises(PermissionDenied):
            jobs.submit_job(self.conn, actor_id=self.analyst_id,
                            auditoria_id=sol["auditoria_id"],
                            autorizacion_id=aut["id"], motor="esqueleto-demo",
                            nombre="x", paso_pipeline="SAST",  # no permitido
                            entrada_ref="demo://copia", dominio="demo-activo.local")
        with self.assertRaises(PermissionDenied):
            jobs.submit_job(self.conn, actor_id=self.analyst_id,
                            auditoria_id=sol["auditoria_id"],
                            autorizacion_id=aut["id"], motor="esqueleto-demo",
                            nombre="x", paso_pipeline="SECRETOS",
                            entrada_ref="demo://copia", dominio="otro.local")

    def test_window_expiry_cancels(self):
        sol, aut = self._approved()
        self.advance(hours=6)  # ventana 1–5 h vencida
        afectados = approvals.expire_windows(self.conn)
        self.assertIn(sol["id"], afectados)
        self.assertEqual(approvals.get_request(self.conn, sol["id"])["estado"], "CANCELADA")
        self.assertEqual(approvals.get_authorization(self.conn, aut["id"])["estado"], "EXPIRADA")

    def test_revoke_cancels_pending_jobs(self):
        sol, aut = self._approved()
        job = jobs.submit_job(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            autorizacion_id=aut["id"], motor="esqueleto-demo",
            nombre="secretos-demo", paso_pipeline="SECRETOS",
            entrada_ref="demo://copia", dominio="demo-activo.local")
        approvals.revoke(self.conn, actor_id=self.owner_id,
                         solicitud_id=sol["id"], motivo="sospecha")
        self.assertEqual(jobs.get_job(self.conn, job["id"])["estado"], "CANCELADO")
        self.assertEqual(approvals.get_request(self.conn, sol["id"])["estado"], "REVOCADA")

    def test_emergency_stop_no_resume(self):
        sol, aut = self._approved()
        jobs.submit_job(self.conn, actor_id=self.analyst_id,
                        auditoria_id=sol["auditoria_id"],
                        autorizacion_id=aut["id"], motor="esqueleto-demo",
                        nombre="secretos-demo", paso_pipeline="SECRETOS",
                        entrada_ref="demo://copia", dominio="demo-activo.local")
        res = approvals.emergency_stop(self.conn, actor_id=self.owner_id,
                                       motivo="prueba de emergencia")
        self.assertEqual(res["solicitudes_revocadas"], 1)
        self.assertEqual(res["trabajos_cancelados"], 1)
        self.assertEqual(approvals.get_request(self.conn, sol["id"])["estado"], "REVOCADA")
        # No existe función de reanudación.
        self.assertFalse(hasattr(approvals, "emergency_resume"))
        self.assertFalse(hasattr(approvals, "resume"))

    def test_lector_cannot_create_request(self):
        lector = self.users["LECTOR"]
        with self.assertRaises(PermissionDenied):
            approvals.create_request(self.conn, actor_id=lector["id"],
                                     activo_id=self.asset["id"], titulo="x",
                                     alcance="x", pruebas_propuestas=["SECRETOS"])

    def test_unverified_asset_rejected(self):
        asset2 = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="sin-verificar",
            tipo="SITIO_WEB", ubicacion="https://sin-verificar.local",
            propietario_id=self.owner_id)
        with self.assertRaises(ValidationError):
            approvals.create_request(self.conn, actor_id=self.analyst_id,
                                     activo_id=asset2["id"], titulo="x",
                                     alcance="x", pruebas_propuestas=["SECRETOS"])


if __name__ == "__main__":
    unittest.main()
