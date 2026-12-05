"""Pruebas de la Fase 4 — Red Team controlado (doc 07; doc 14 4.1–4.6; DC-02).

Solo fixtures locales: el servicio de prueba (fixture_app.py) en
127.0.0.1 y la copia ficticia (copia-app/). Ninguna prueba toca la red,
la copia forense, ORACULOTIPS ni ningun sistema real.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from datetime import timedelta
from pathlib import Path
from unittest import mock

from helpers import SentinelTestCase
from sentinel import approvals, assets, auth, blueteam, clock, db, hydra, redteam
from sentinel.errors import PermissionDenied, ValidationError

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIXTURE_APP = HERE / "fixtures_fase4" / "fixture_app.py"
COPIA_APP = HERE / "fixtures_fase4" / "copia-app"
DICCCIONARIO = HERE / "fixtures_fase4" / "diccionario-prueba.txt"
HYDRA_BIN = ROOT / "tools" / "hydra" / "bin" / "hydra"


class FixtureAppMixin:
    """Levanta el servicio de prueba local una vez por clase."""

    @classmethod
    def setUpClass(cls):
        cls._proc = subprocess.Popen(
            [sys.executable, str(FIXTURE_APP), "--port", "0"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        linea = cls._proc.stdout.readline()
        assert linea.startswith("LISTEN 127.0.0.1:"), linea
        cls.puerto = int(linea.strip().rsplit(":", 1)[1])
        cls.base_url = f"http://127.0.0.1:{cls.puerto}"
        for _ in range(50):
            try:
                with urllib.request.urlopen(cls.base_url + "/", timeout=1):
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("El fixture no arranco.")

    @classmethod
    def tearDownClass(cls):
        cls._proc.terminate()
        try:
            cls._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls._proc.kill()


class RedTeamTestCase(FixtureAppMixin, SentinelTestCase):
    # El mixin va PRIMERO en las bases: si no, TestCase.setUpClass
    # (heredado por SentinelTestCase) tapa al setUpClass del mixin.
    def setUp(self):
        super().setUp()
        self.evidence_base = self.data / "evidencias"
        from sentinel import evidence as ev_mod
        ev_mod.init_evidence_store(self.evidence_base)
        self._preparar_autorizacion()

    def _preparar_autorizacion(self):
        """Activo propio verificado V-1 + solicitud REDTEAM aprobada."""
        prop = self.session_for("PROPIETARIO")
        self.propietario_id = prop["usuario_id"]
        activo = assets.register_asset(
            self.conn, actor_id=self.propietario_id, nombre="fixture-local",
            tipo="SITIO_WEB", ubicacion=self.base_url,
            propietario_id=self.propietario_id)
        self.activo_id = activo["id"]
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.propietario_id, asset_id=self.activo_id,
            metodo="V-1")
        token = tok["token"]
        self.fixtures.publish_v1_file("127.0.0.1", token)
        assets.verify_v1(self.conn, self.fixtures, actor_id=self.propietario_id,
                         asset_id=self.activo_id, token=token)
        ana = self.session_for("ANALISTA")
        self.analista_id = ana["usuario_id"]
        sol = approvals.create_request(
            self.conn, actor_id=self.analista_id, activo_id=self.activo_id,
            titulo="Pruebas Fase 4", alcance="Solo fixture local",
            pruebas_propuestas=["REDTEAM"])
        self.solicitud_id = sol["id"]
        self.auditoria_id = sol["auditoria_id"]
        inicio = clock.now() - timedelta(hours=1)
        fin = clock.now() + timedelta(hours=5)
        approvals.submit_for_review(
            self.conn, actor_id=self.analista_id, solicitud_id=self.solicitud_id,
            dominios_autorizados=["127.0.0.1"], ventana_inicio=inicio,
            ventana_fin=fin)
        ses_prop = self.session_for("PROPIETARIO")
        self.step_up(ses_prop, "PROPIETARIO")
        aut = approvals.approve(
            self.conn, self.secrets, actor_id=self.propietario_id,
            solicitud_id=self.solicitud_id, sesion_id=ses_prop["id"],
            motivo="Alcance revisado (fixture local)")
        self.autorizacion_id = aut["id"]

    def _crear_prueba(self, categoria, *, actor="ANALISTA", expresa=False,
                      motivo="", objetivo=None, entrada=None):
        actor_id = (self.propietario_id if actor == "PROPIETARIO"
                    else self.analista_id)
        return redteam.create_prueba(
            self.conn, actor_id=actor_id, auditoria_id=self.auditoria_id,
            activo_id=self.activo_id, autorizacion_id=self.autorizacion_id,
            categoria=categoria, objetivo=objetivo or self.base_url,
            dominio="127.0.0.1", entrada_ref=entrada,
            autorizacion_expresa=expresa, motivo_expresa=motivo)

    def _ejecutar(self, categoria, **kwargs):
        prueba = self._crear_prueba(categoria, **kwargs)
        hecho = redteam.run_next_redteam_job(
            self.conn, evidence_base=self.evidence_base)
        self.assertIsNotNone(hecho)
        self.assertEqual(hecho["estado"], "COMPLETADO")
        return redteam.get_prueba(self.conn, prueba["id"])

    def _hallazgos_rt(self, prueba):
        todos = blueteam.list_findings(self.conn, auditoria_id=self.auditoria_id)
        return [h for h in todos if h.get("rt_codigo") == prueba["codigo"]]


class TestCatalogo(RedTeamTestCase):
    def test_catalogo_completo_once_categorias(self):
        cat = redteam.list_catalog()
        self.assertEqual(len(cat), 11)
        self.assertEqual([c["id"] for c in cat],
                         [f"RT-{i:02d}" for i in range(1, 12)])

    def test_reparto_estados_y_expresa(self):
        cat = {c["id"]: c for c in redteam.list_catalog()}
        self.assertEqual(cat["RT-05"]["estado_por_defecto"], "Bloqueada por defecto")
        self.assertEqual(cat["RT-06"]["estado_por_defecto"], "Bloqueada por defecto")
        self.assertEqual(cat["RT-08"]["estado_por_defecto"], "Permitida")
        for cid in ("RT-03", "RT-04", "RT-05", "RT-06", "RT-11"):
            self.assertTrue(cat[cid]["requiere_autorizacion_expresa"], cid)
        for cid in ("RT-01", "RT-02", "RT-07", "RT-08", "RT-09", "RT-10"):
            self.assertFalse(cat[cid]["requiere_autorizacion_expresa"], cid)

    def test_fuera_de_catalogo_rechazado(self):
        with self.assertRaises(ValidationError):
            redteam.get_categoria("RT-99")
        with self.assertRaises(ValidationError):
            self._crear_prueba("RT-99")

    def test_bloqueada_sin_expresa_denegada(self):
        with self.assertRaises(PermissionDenied):
            self._crear_prueba("RT-05")
        with self.assertRaises(PermissionDenied):
            self._crear_prueba("RT-06")

    def test_expresa_solo_propietario_con_motivo(self):
        with self.assertRaises(PermissionDenied):
            self._crear_prueba("RT-03", actor="ANALISTA", expresa=True,
                               motivo="Lo pido yo")
        with self.assertRaises(PermissionDenied):
            self._crear_prueba("RT-03", actor="PROPIETARIO", expresa=True,
                               motivo="")
        p = self._crear_prueba("RT-03", actor="PROPIETARIO", expresa=True,
                               motivo="Autorizacion expresa escrita 2026-12-04")
        self.assertEqual(p["autorizacion_expresa"], 1)

    def test_objetivo_no_local_rechazado(self):
        with self.assertRaises(ValidationError):
            self._crear_prueba("RT-01", objetivo="https://example.com")
        with self.assertRaises(ValidationError):
            self._crear_prueba("RT-10", objetivo=str(COPIA_APP),
                               entrada="/no/existe")


class TestTecnicasHttp(RedTeamTestCase):
    def test_rt01_sqli_encuentra_debilidad(self):
        p = self._ejecutar("RT-01")
        self.assertEqual(p["estado"], "COMPLETADA")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "ALTA")
        self.assertEqual(h[0]["tipo"], "CODIGO_SOSPECHOSO")

    def test_rt02_xss_sin_hallazgo_control_sano(self):
        p = self._ejecutar("RT-02")
        self.assertEqual(p["resumen"]["hallazgos"], 0)
        self.assertEqual(self._hallazgos_rt(p), [])
        self.assertIn("SIN HALLAZGO",
                      p["resumen"]["observaciones"][0]["resultado"])

    def test_rt03_bac_encuentra_debilidad(self):
        p = self._ejecutar("RT-03", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "CRITICA")
        self.assertEqual(h[0]["tipo"], "ACCESO_NO_AUTORIZADO")

    def test_rt04_idor_encuentra_debilidad(self):
        p = self._ejecutar("RT-04", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "ALTA")

    def test_rt05_manual_sin_enumeracion(self):
        p = self._ejecutar("RT-05", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        self.assertEqual(p["resumen"]["hallazgos"], 0)
        self.assertEqual(self._hallazgos_rt(p), [])

    def test_rt06_sesiones_cookie_sin_httponly_y_revocacion_ok(self):
        p = self._ejecutar("RT-06", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)  # solo la cookie; la revocacion funciona
        self.assertEqual(h[0]["gravedad"], "ALTA")
        resultados = [o["resultado"] for o in p["resumen"]["observaciones"]]
        self.assertIn("SIN HALLAZGO", resultados)

    def test_rt07_api_sin_limite_de_ritmo(self):
        p = self._ejecutar("RT-07")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "MEDIA")

    def test_rt08_sin_csp(self):
        p = self._ejecutar("RT-08")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "MEDIA")

    def test_rt09_backup_expuesto_env_no(self):
        p = self._ejecutar("RT-09")
        h = self._hallazgos_rt(p)
        self.assertEqual(len(h), 1)
        self.assertIn("/backup.zip", h[0]["titulo"])


class TestTecnicasCopia(RedTeamTestCase):
    def test_rt10_trivy_encuentra_cve_lodash(self):
        p = self._ejecutar("RT-10", objetivo=str(COPIA_APP),
                           entrada=str(COPIA_APP))
        h = self._hallazgos_rt(p)
        # Trivy agrupa las CVE del mismo archivo en un hallazgo con varias
        # evidencias (deduplicacion Blue Team por tipo+archivo): la
        # gravedad del hallazgo es la de la primera CVE (MEDIA); las HIGH
        # estan en las evidencias (regla_firma = CVE).
        self.assertGreaterEqual(len(h), 1)
        reglas = set()
        for x in h:
            for ev in blueteam.list_evidences(self.conn, x["id"]):
                reglas.add(ev.get("regla_firma") or "")
        self.assertTrue(any(r.startswith("CVE-") for r in reglas), reglas)
        self.assertIn("CVE-2021-23337", reglas)  # HIGH en lodash 4.17.20
        self.assertIn("CVE-2026-4800", reglas)  # HIGH en lodash 4.17.20

    def test_rt11_persistencia_no_documentada(self):
        p = self._ejecutar("RT-11", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04",
                           objetivo=str(COPIA_APP), entrada=str(COPIA_APP))
        h = self._hallazgos_rt(p)
        matrices = {x["matriz_id"] for x in h}
        self.assertEqual(matrices, {"BD-11", "BD-12"})
        self.assertEqual(len(h), 2)


class TestGatesEjecucion(RedTeamTestCase):
    def test_sin_autorizacion_vigente_no_se_ejecuta(self):
        # La revocacion cancela los trabajos en cola (gate en revoke).
        p = self._crear_prueba("RT-01")
        approvals.revoke(self.conn, actor_id=self.propietario_id,
                         solicitud_id=self.solicitud_id, motivo="Prueba")
        job = self.conn.execute(
            "SELECT * FROM trabajos WHERE id=?", (p["trabajo_id"],)).fetchone()
        self.assertEqual(job["estado"], "CANCELADO")
        self.assertIsNone(redteam.run_next_redteam_job(
            self.conn, evidence_base=self.evidence_base))

    def test_ventana_vencida_no_se_ejecuta_en_run(self):
        # Re-validacion en el ejecutor: la ventana vence antes de correr.
        p = self._crear_prueba("RT-01")
        self.advance(hours=6)  # la ventana termina en BASE+5h
        hecho = redteam.run_next_redteam_job(
            self.conn, evidence_base=self.evidence_base)
        self.assertEqual(hecho["estado"], "CANCELADO")
        self.assertEqual(redteam.get_prueba(self.conn, p["id"])["estado"],
                         "CANCELADA")

    def test_pausa_si_no_empieza_en_10_min(self):
        p = self._crear_prueba("RT-01")
        self.advance(minutes=11)
        hecho = redteam.run_next_redteam_job(
            self.conn, evidence_base=self.evidence_base)
        self.assertEqual(hecho["estado"], "CANCELADO")
        self.assertIn("10 min", hecho["mensaje_error"])
        self.assertEqual(redteam.get_prueba(self.conn, p["id"])["estado"],
                         "PAUSADA_ESPERA")

    def test_interruptor_emergencia_cancela_prueba_en_cola(self):
        p = self._crear_prueba("RT-01")
        approvals.emergency_stop(self.conn, actor_id=self.propietario_id,
                                 motivo="Parada de prueba")
        job = self.conn.execute(
            "SELECT * FROM trabajos WHERE id=?", (p["trabajo_id"],)).fetchone()
        self.assertEqual(job["estado"], "CANCELADO")

    def test_hallazgo_rt_se_promueve_a_incidente(self):
        p = self._ejecutar("RT-01")
        h = self._hallazgos_rt(p)[0]
        blueteam.review_finding(self.conn, actor_id=self.analista_id,
                                hallazgo_id=h["id"])
        blueteam.decide_finding(
            self.conn, actor_id=self.analista_id, hallazgo_id=h["id"],
            decision="CONFIRMADO", segunda_tecnica="Observacion manual RT-01",
            contexto_descartado="Fixture sintetico de prueba, no es codigo real.")
        inc = blueteam.create_incident_from_finding(
            self.conn, actor_id=self.analista_id, hallazgo_id=h["id"])
        self.assertEqual(inc["estado"], "ABIERTO")

    def test_reporte_lleva_etiqueta_realidad(self):
        p = self._ejecutar("RT-01")
        rep = redteam.prueba_report(self.conn, p["id"])
        self.assertEqual(rep["etiqueta_realidad"], "REAL")
        self.assertEqual(len(rep["hallazgos"]), 1)

    def test_migracion_fase4_idempotente(self):
        antes = db.migrate_fase4(self.conn)
        despues = db.migrate_fase4(self.conn)
        self.assertEqual(despues, [])
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(hallazgos)")}
        self.assertIn("rt_codigo", cols)
        tablas = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("pruebas_rt", tablas)
        self.assertIn("ejecuciones_hydra", tablas)


class TestHydra(RedTeamTestCase):
    def test_version_y_modulos(self):
        self.assertIsNotNone(HYDRA_BIN)
        if not HYDRA_BIN.is_file():
            self.skipTest("Hydra no instalado en este entorno")
        self.assertEqual(hydra.hydra_version(HYDRA_BIN), "9.9")
        self.assertTrue(hydra.modulo_disponible(HYDRA_BIN, "http-post-form"))
        self.assertTrue(hydra.modulo_disponible(HYDRA_BIN, "ssh"))

    def test_validar_objetivo_bloquea_no_local(self):
        with self.assertRaises(ValidationError):
            hydra.validar_objetivo(
                self.conn, objetivo="https://staging.ejemplo.com/login",
                protocolo="http-post-form", cuentas_prueba=["prueba-01"],
                autorizacion_id=self.autorizacion_id, activo_id=self.activo_id,
                dominio="127.0.0.1", intentos_por_minuto=30,
                diccionario=DICCCIONARIO)

    def test_validar_objetivo_bloquea_protocolo_fuera_de_lista(self):
        with self.assertRaises(ValidationError):
            hydra.validar_objetivo(
                self.conn, objetivo=self.base_url + "/login",
                protocolo="ftp", cuentas_prueba=["prueba-01"],
                autorizacion_id=self.autorizacion_id, activo_id=self.activo_id,
                dominio="127.0.0.1", intentos_por_minuto=30,
                diccionario=DICCCIONARIO)

    def test_validar_objetivo_bloquea_sin_autorizacion(self):
        approvals.revoke(self.conn, actor_id=self.propietario_id,
                         solicitud_id=self.solicitud_id, motivo="Prueba")
        with self.assertRaises(PermissionDenied):
            hydra.validar_objetivo(
                self.conn, objetivo=self.base_url + "/login",
                protocolo="http-post-form", cuentas_prueba=["prueba-01"],
                autorizacion_id=self.autorizacion_id, activo_id=self.activo_id,
                dominio="127.0.0.1", intentos_por_minuto=30,
                diccionario=DICCCIONARIO)

    def test_validar_objetivo_bloquea_rate_fuera_de_rango(self):
        with self.assertRaises(ValidationError):
            hydra.validar_objetivo(
                self.conn, objetivo=self.base_url + "/login",
                protocolo="http-post-form", cuentas_prueba=["prueba-01"],
                autorizacion_id=self.autorizacion_id, activo_id=self.activo_id,
                dominio="127.0.0.1", intentos_por_minuto=500,
                diccionario=DICCCIONARIO)

    def test_parseo_solo_booleano_nunca_la_clave(self):
        salida = ("[22][http-post-form] host: 127.0.0.1 "
                  "login: prueba-01 password: prueba123\n"
                  "[STATUS] 10 tries in 00:00h\n")
        res = hydra._parsear_resultado(salida, ["prueba-01", "prueba-02"])
        self.assertEqual(res, {"prueba-01": "No resiste",
                               "prueba-02": "Resiste"})
        self.assertNotIn("prueba123", json.dumps(res))

    def test_hydra_real_contra_fixture(self):
        if not HYDRA_BIN.is_file():
            self.skipTest("Hydra no instalado en este entorno")
        p = self._ejecutar("RT-05", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "mini.txt"
            wl.write_text("prueba123\n123456\npassword\n", encoding="utf-8")
            out = redteam.ejecutar_hydra_en_prueba(
                self.conn, actor_id=self.analista_id, prueba_rt_id=p["id"],
                binary=HYDRA_BIN, objetivo=self.base_url + "/login",
                protocolo="http-post-form", cuentas_prueba=["prueba-01", "prueba-02"],
                diccionario=wl, intentos_por_minuto=60,
                evidence_base=self.evidence_base)
        self.assertEqual(out["resultados"],
                         {"prueba-01": "No resiste", "prueba-02": "Resiste"})
        # La clave debil NO queda en la base de datos ni en las evidencias.
        db_bytes = Path(self.data / "sentinel.db").read_bytes()
        self.assertNotIn(b"prueba123", db_bytes)
        for f in self.evidence_base.rglob("hydra-*.json"):
            self.assertNotIn("prueba123", f.read_text(encoding="utf-8"))
        h = self._hallazgos_rt(redteam.get_prueba(self.conn, p["id"]))
        self.assertEqual(len(h), 1)
        self.assertIn("prueba-01", h[0]["titulo"])

    def test_hydra_falso_binario_parsea_sin_guardar_clave(self):
        with tempfile.TemporaryDirectory() as tmp:
            falso = Path(tmp) / "hydra"
            falso.write_text(
                "#!/bin/sh\n"
                "echo '[22][http-post-form] host: 127.0.0.1 login: prueba-01 password: SECRETO-FALSO-123'\n"
                "echo '[STATUS] 3 tries in 00:00h'\n", encoding="utf-8")
            os.chmod(falso, 0o755)
            p = self._ejecutar("RT-05", actor="PROPIETARIO", expresa=True,
                               motivo="Autorizacion expresa escrita 2026-12-04")
            # El binario falso dice version distinta: se rechaza.
            with self.assertRaises(ValidationError):
                redteam.ejecutar_hydra_en_prueba(
                    self.conn, actor_id=self.analista_id, prueba_rt_id=p["id"],
                    binary=falso, objetivo=self.base_url + "/login",
                    protocolo="http-post-form", cuentas_prueba=["prueba-01"],
                    diccionario=DICCCIONARIO, intentos_por_minuto=30,
                    evidence_base=self.evidence_base)


class TestLimitadorV01(RedTeamTestCase):
    """Regresiones del limitador de velocidad de Hydra (V-01).

    V-01: el código usaba `-w` (tiempo de espera de respuesta) como si
    fuera una pausa entre intentos; el ritmo efectivo fue ~467/min frente
    al tope de 60/min. La corrección usa `-t 1 -c N` (-c es la pausa por
    intento en todos los hilos) y una comprobación previa que bloquea la
    ejecución si el límite no puede garantizarse.
    """

    def test_parametros_garantizan_el_limite_en_todo_el_rango(self):
        for limite in (1, 2, 5, 30, 59, 60, 61, 119, 120):
            tareas, espera = hydra._parametros_ritmo(limite)
            self.assertEqual(tareas, 1, f"límite {limite}")
            self.assertGreaterEqual(espera, 1, f"límite {limite}")
            garantizado = hydra._ritmo_garantizado(tareas, espera)
            self.assertLessEqual(
                garantizado, limite,
                f"límite {limite}: -t {tareas} -c {espera} garantiza "
                f"{garantizado}/min")

    def test_precheck_bloquea_parametros_incumplibles(self):
        # -t 2 -c 1 garantiza 120/min: no puede garantizar 30/min.
        with self.assertRaises(ValidationError):
            hydra.verificar_ritmo_garantizable(2, 1, 30)
        # -t 1 -c 1 garantiza 60/min: no puede garantizar 30/min.
        with self.assertRaises(ValidationError):
            hydra.verificar_ritmo_garantizable(1, 1, 30)
        # Parámetros inválidos también bloquean.
        with self.assertRaises(ValidationError):
            hydra.verificar_ritmo_garantizable(0, 1, 60)
        with self.assertRaises(ValidationError):
            hydra.verificar_ritmo_garantizable(1, 0, 60)
        # Parámetros que sí garantizan el límite no bloquean.
        hydra.verificar_ritmo_garantizable(1, 1, 60)
        hydra.verificar_ritmo_garantizable(1, 2, 30)
        hydra.verificar_ritmo_garantizable(1, 60, 1)

    def test_ritmo_efectivo_excluye_la_rafaga_inicial(self):
        # 20 intentos en 2 invocaciones durante 40 s: (20-2)/40*60 = 27/min.
        self.assertEqual(hydra.ritmo_efectivo(20, 2, 40.0), 27.0)
        # Sin intentos medibles no hay ritmo que medir.
        self.assertEqual(hydra.ritmo_efectivo(1, 1, 5.0), 0.0)
        self.assertEqual(hydra.ritmo_efectivo(0, 0, 0.0), 0.0)
        # El ritmo ingenuo (20/2,57*60 ≈ 467/min) es el error de V-01: la
        # medida correcta excluye la ráfaga inicial.
        self.assertLess(hydra.ritmo_efectivo(20, 2, 2.57), 467.0)

    def test_ejecutar_bloquea_si_no_puede_garantizar(self):
        p = self._ejecutar("RT-05", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        antes = self.conn.execute(
            "SELECT COUNT(*) AS c FROM ejecuciones_hydra").fetchone()["c"]
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "mini.txt"
            wl.write_text("prueba123\n123456\npassword\n", encoding="utf-8")
            # Parámetros saboteados: -t 2 -c 1 garantiza 120/min, no 30/min.
            with mock.patch.object(hydra, "_parametros_ritmo",
                                  return_value=(2, 1)):
                with self.assertRaises(ValidationError):
                    redteam.ejecutar_hydra_en_prueba(
                        self.conn, actor_id=self.analista_id,
                        prueba_rt_id=p["id"],
                        binary=HYDRA_BIN, objetivo=self.base_url + "/login",
                        protocolo="http-post-form",
                        cuentas_prueba=["prueba-01", "prueba-02"],
                        diccionario=wl, intentos_por_minuto=30,
                        evidence_base=self.evidence_base)
        despues = self.conn.execute(
            "SELECT COUNT(*) AS c FROM ejecuciones_hydra").fetchone()["c"]
        self.assertEqual(antes, despues, "No debe registrarse ninguna ejecución")

    def test_hydra_real_ritmo_efectivo_dentro_del_limite(self):
        if not HYDRA_BIN.is_file():
            self.skipTest("Hydra no instalado en este entorno")
        p = self._ejecutar("RT-05", actor="PROPIETARIO", expresa=True,
                           motivo="Autorizacion expresa escrita 2026-12-04")
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "mini.txt"
            wl.write_text("prueba123\n123456\npassword\n", encoding="utf-8")
            out = redteam.ejecutar_hydra_en_prueba(
                self.conn, actor_id=self.analista_id, prueba_rt_id=p["id"],
                binary=HYDRA_BIN, objetivo=self.base_url + "/login",
                protocolo="http-post-form", cuentas_prueba=["prueba-01", "prueba-02"],
                diccionario=wl, intentos_por_minuto=60,
                evidence_base=self.evidence_base)
        self.assertEqual(out["resultados"],
                         {"prueba-01": "No resiste", "prueba-02": "Resiste"})
        ejec = out["ejecucion"]
        # Ritmo configurado 60/min; el efectivo debe quedar dentro del
        # límite con la tolerancia documentada (sin la ráfaga inicial).
        self.assertEqual(ejec["intentos_por_minuto"], 60)
        self.assertGreater(ejec["ritmo_efectivo_por_minuto"], 0.0)
        self.assertLessEqual(ejec["ritmo_efectivo_por_minuto"], 60.0)
        # Duración mínima coherente: 6 intentos en 2 invocaciones, 4
        # pausas de 1 s como mínimo estructural (V-01: 2,57 s delataba
        # que no había pausa).
        self.assertGreaterEqual(ejec["duracion_s"], 4.0)
        # La clave débil NO queda en la base de datos ni en las evidencias.
        db_bytes = Path(self.data / "sentinel.db").read_bytes()
        self.assertNotIn(b"prueba123", db_bytes)
        evidencias = list(self.evidence_base.rglob("hydra-*.json"))
        self.assertTrue(evidencias)
        for f in evidencias:
            texto = f.read_text(encoding="utf-8")
            self.assertNotIn("prueba123", texto)
            self.assertIn("ritmo_efectivo_por_minuto", texto)


class TestAislamientoFase4(SentinelTestCase):
    def test_redteam_e_hydra_sin_imports_prohibidos(self):
        import ast
        from sentinel import isolation
        for modulo in ("redteam", "hydra"):
            src = ROOT / "sentinel" / f"{modulo}.py"
            tree = ast.parse(src.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        imported.add(node.module)
            bad = isolation.check_module_isolation(modulo, imported)
            self.assertEqual(bad, [], f"Imports prohibidos en {modulo}: {bad}")

    def test_modulos_en_tabla_de_llamadas(self):
        from sentinel import isolation
        self.assertIn("redteam", isolation.MODULE_CALLS)
        self.assertIn("hydra", isolation.MODULE_CALLS)
        self.assertNotIn("auth", isolation.MODULE_CALLS["redteam"])
        self.assertNotIn("auth", isolation.MODULE_CALLS["hydra"])


if __name__ == "__main__":
    unittest.main()
