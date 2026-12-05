"""Pruebas del Backdoor Hunter (Fase 3): catálogo BD-01..BD-30, clasificación,
escaneos BH, correcciones con doble técnica, supresión de falsos positivos,
deduplicación de evidencias y acceso de solo lectura a cuarentena.

Todo con fixtures sintéticos locales; ninguna prueba toca la red ni ningún
sistema real. Los motores reales (Semgrep/YARA-X) se ejecutan solo en la
prueba de reglas, sobre tests/fixtures_fase3 y en solo lectura.
"""
import json
import shutil
import stat
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from helpers import SentinelTestCase
from sentinel import approvals, assets, auth, backdoor, blueteam, clock, db, engines, evidence, integrity
from sentinel.errors import PermissionDenied, ValidationError
from test_engines_runners import FAKES, FIXTURES as FIXTURES_FASE2

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FIXTURES_FASE3 = HERE / "fixtures_fase3"
REAL_SEMGREP_RULES = REPO / "tools" / "rules" / "sentinel-semgrep.yaml"
REAL_YARA_RULES = REPO / "tools" / "rules" / "sentinel-core.yar"
VENV_BIN = REPO / ".venv" / "bin"


class CatalogoCase(unittest.TestCase):
    """El catálogo BD-01..BD-30 (doc 09 §3) es la autoridad de clasificación."""

    def test_catalogo_tiene_30_entradas_con_todos_los_campos(self):
        self.assertEqual(len(backdoor.BD_CATALOGO), 30)
        for bd in (f"BD-{i:02d}" for i in range(1, 31)):
            entry = backdoor.BD_CATALOGO[bd]
            for campo in ("nombre", "categoria", "senales", "herramienta",
                          "tecnica", "gravedad", "confianza", "procedimiento", "tipo"):
                self.assertIn(campo, entry, f"{bd} sin {campo}")
            self.assertIn(entry["gravedad"], ("CRITICA", "ALTA", "MEDIA", "BAJA"))
            self.assertIn(entry["procedimiento"], backdoor.PROCEDIMIENTOS)

    def test_catalogo_reparto_de_severidad_11_18_1(self):
        conteo = {}
        for entry in backdoor.BD_CATALOGO.values():
            conteo[entry["gravedad"]] = conteo.get(entry["gravedad"], 0) + 1
        self.assertEqual(conteo.get("CRITICA"), 11)
        self.assertEqual(conteo.get("ALTA"), 18)
        self.assertEqual(conteo.get("MEDIA"), 1)
        # BD-27 (archivo oculto) es la única MEDIA del catálogo.
        self.assertEqual(backdoor.BD_CATALOGO["BD-27"]["gravedad"], "MEDIA")

    def test_plazos_por_gravedad(self):
        self.assertEqual(backdoor.PLAZOS_DIAS, {"CRITICA": 0, "ALTA": 2,
                                                "MEDIA": 7, "BAJA": 30})

    def test_tabla_regla_a_bd_apunta_a_bd_validos(self):
        for (herramienta, regla), bd in backdoor.REGLA_A_BD.items():
            self.assertIn(bd, backdoor.BD_CATALOGO, f"{herramienta}/{regla} → {bd}")

    def test_infer_bd_id_reglas_exactas_fase3(self):
        casos = [
            (("YARA-X", "SENTINEL_Miner_CoinHive"), "BD-09"),
            (("YARA-X", "SENTINEL_Webshell_PHP_Eval"), "BD-01"),
            (("YARA-X", "SENTINEL_Obfuscation_Base64Eval"), "BD-02"),
            (("YARA-X", "SENTINEL_Persistence_Cron_Startup"), "BD-13"),
            (("YARA-X", "SENTINEL_Secret_AWS_Example_Pattern"), "BD-16"),
            (("Semgrep", "sentinel-js-child-process"), "BD-03"),
            (("Semgrep", "sentinel-js-exfil-fetch"), "BD-07"),
            (("Semgrep", "sentinel-js-exfil-axios"), "BD-07"),
            (("Semgrep", "sentinel-js-obfuscation"), "BD-02"),
            (("Semgrep", "sentinel-js-encoded-url"), "BD-08"),
            (("Semgrep", "sentinel-js-redirect"), "BD-10"),
            (("Semgrep", "sentinel-sw-fetch"), "BD-14"),
            (("Semgrep", "sentinel-js-settimeout-string"), "BD-04"),
            (("Semgrep", "sentinel-js-eval"), "BD-04"),
            (("Semgrep", "sentinel-aws-key"), "BD-16"),
            (("ClamAV", "Eicar-Test-Signature"), "BD-28"),
        ]
        for (herramienta, regla), esperado in casos:
            self.assertEqual(
                backdoor.infer_bd_id(herramienta=herramienta, regla_firma=regla,
                                     tipo="CODIGO_SOSPECHOSO", matriz_id=None),
                esperado, f"{herramienta}/{regla}")

    def test_infer_bd_id_heuristica_y_matriz(self):
        # Reglas antiguas sin entrada exacta: heurística por nombre.
        self.assertEqual(backdoor.infer_bd_id(
            herramienta="YARA-X", regla_firma="webshell_php",
            tipo="WEBSHELL", matriz_id=None), "BD-01")
        self.assertEqual(backdoor.infer_bd_id(
            herramienta="YARA-X", regla_firma="malware_generic",
            tipo="CODIGO_SOSPECHOSO", matriz_id=None), "BD-28")
        self.assertEqual(backdoor.infer_bd_id(
            herramienta="Semgrep", regla_firma="javascript.lang.security.audit.eval-detected",
            tipo="CODIGO_SOSPECHOSO", matriz_id=None),
            "BD-04")
        # La matriz declarada por el motor manda cuando la regla no se conoce.
        self.assertEqual(backdoor.infer_bd_id(
            herramienta="FooTool", regla_firma="regla-x", tipo="OTRO",
            matriz_id="BD-05"), "BD-05")
        # Sin pista alguna: no se inventa clasificación.
        self.assertIsNone(backdoor.infer_bd_id(
            herramienta="FooTool", regla_firma="regla-x", tipo="OTRO",
            matriz_id=None))


class BackdoorCase(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.session_for("PROPIETARIO")
        self.owner_id = self.owner["usuario_id"]
        self.analyst = self.session_for("ANALISTA")
        self.analyst_id = self.analyst["usuario_id"]
        self.verifier = self.session_for("VERIFICADOR")
        self.verifier_id = self.verifier["usuario_id"]
        self.lector = self.session_for("LECTOR")
        self.lector_id = self.lector["usuario_id"]
        self.asset = assets.register_asset(
            self.conn, actor_id=self.owner_id, nombre="demo-activo",
            tipo="SITIO_WEB", ubicacion="https://demo-activo.local",
            propietario_id=self.owner_id)
        tok = assets.issue_verification_token(
            self.conn, actor_id=self.owner_id, asset_id=self.asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok["token"])
        assets.verify_v1(self.conn, self.fixtures, actor_id=self.owner_id,
                         asset_id=self.asset["id"], token=tok["token"])
        # Herramientas falsas (imitan la salida real de cada motor).
        self.tools = Path(self.tmp.name) / "tools"
        self.tools.mkdir()
        for name, script in FAKES.items():
            p = self.tools / name
            p.write_text(script, encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.yara_rules = Path(self.tmp.name) / "yara-rules"
        self.yara_rules.mkdir()
        (self.yara_rules / "webshells.yar").write_text("rule webshell_php { condition: true }\n")
        self.semgrep_rules = Path(self.tmp.name) / "semgrep-rules"
        self.semgrep_rules.mkdir()
        (self.semgrep_rules / "js.yaml").write_text("rules: []\n")
        self.rules = {"YARA-X": self.yara_rules, "Semgrep": self.semgrep_rules}
        # Copia de los fixtures de Fase 3 (se puede mutar sin tocar el repo).
        self.copy = Path(self.tmp.name) / "copia-fase3"
        shutil.copytree(FIXTURES_FASE3, self.copy)
        self.evidence_base = Path(self.tmp.name) / "evidencias"
        evidence.init_evidence_store(self.evidence_base)

    def _window(self):
        now = clock.now()
        return now, now + timedelta(hours=5)

    def _approved(self, pasos=None):
        pasos = pasos or ["SECRETOS", "DEPENDENCIAS", "SAST", "FIRMAS",
                          "MALWARE", "INVENTARIO"]
        sol = approvals.create_request(
            self.conn, actor_id=self.analyst_id, activo_id=self.asset["id"],
            titulo="Auditoría Backdoor Hunter demo", alcance="Solo demo-activo.local",
            pruebas_propuestas=pasos)
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        self.step_up(self.owner, "PROPIETARIO")
        aut = approvals.approve(
            self.conn, self.secrets, actor_id=self.owner_id,
            solicitud_id=sol["id"], sesion_id=self.owner["id"])
        return sol, aut

    def _evidencia(self, archivo="obfuscated.js", herramienta="Semgrep",
                   regla="sentinel-js-obfuscation"):
        return {"archivo": archivo,
                "sha256_archivo": integrity.sha256_file(self.copy / archivo),
                "herramienta": herramienta, "version_herramienta": "1.188.0",
                "lineas": "7", "fragmento": "eval(atob(payload));",
                "salida_herramienta_ref": "01-analisis/semgrep.json",
                "regla_firma": regla, "manifiesto_ref": "MANIFIESTO-SHA256.txt"}

    def _hallazgo(self, **kw):
        args = {"auditoria_id": self._aud_id, "prueba_id": None,
                "tipo": "CODIGO_SOSPECHOSO",
                "titulo": "Código sospechoso en obfuscated.js",
                "descripcion": "eval() sobre atob() (fixture de prueba).",
                "gravedad": "MEDIA", "confianza": "MEDIA", "matriz_id": "BD-28",
                "evidencia": self._evidencia()}
        args.update(kw)
        return blueteam.create_finding(self.conn, actor_id=self.analyst_id, **args)

    def _confirmed(self, segunda="revisión manual del flujo de datos"):
        h = self._hallazgo()
        backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                  hallazgo_id=h["id"], etiqueta_realidad="DEMO-SIMULADO")
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        return blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="CONFIRMADO", segunda_tecnica=segunda,
            contexto_descartado="No es build ni test: archivo JS en raíz sin justificación.")

    def _scan(self, demo=True):
        sol, aut = self._approved()
        scan = backdoor.create_scan(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            activo_id=self.asset["id"], autorizacion_id=aut["id"],
            entrada_ref=str(self.copy), dominio="demo-activo.local", demo=demo)
        return scan, sol, aut

    def _ingest_result(self, archivo, herramienta, regla, matriz_id, tipo="CODIGO_SOSPECHOSO"):
        result = {"motor": herramienta, "version": "1.0.0", "estado": "OK",
                  "hallazgos": [{"herramienta": herramienta,
                                 "version_herramienta": "1.0.0", "tipo": tipo,
                                 "matriz_id": matriz_id, "archivo": str(self.copy / archivo),
                                 "regla_firma": regla, "gravedad": "ALTA",
                                 "fragmento": "fragmento de prueba"}],
                  "salida_bruta": json.dumps({"regla": regla})}
        return blueteam.ingest_engine_result(
            self.conn, actor_id=self.analyst_id, auditoria_id=self._aud_id,
            prueba_id=None, result=result, evidence_base=self.evidence_base,
            target_root=self.copy)

    # ---------------------------------------------------------- clasificación

    def test_clasificar_obfuscation_corrige_matriz_y_plazo(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()  # matriz BD-28, gravedad MEDIA
        out = backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                        hallazgo_id=h["id"],
                                        etiqueta_realidad="DEMO-SIMULADO")
        self.assertEqual(out["matriz_id"], "BD-02")
        self.assertEqual(out["gravedad"], "ALTA")
        self.assertEqual(out["confianza"], "MEDIA")
        self.assertEqual(out["procedimiento"], "R-02")
        self.assertEqual(out["prioridad"], "48 horas")
        self.assertEqual(out["fecha_limite"][:10],
                         (clock.now() + timedelta(days=2)).isoformat()[:10])
        self.assertTrue(out["bh_codigo"].startswith("BH-2026-"))
        self.assertEqual(out["etiqueta_realidad"], "DEMO-SIMULADO")
        self.assertEqual(out["estado_verificacion"], "PENDIENTE")
        self.assertEqual(out["estado"], "SOSPECHOSO")  # clasificar no decide

    def test_clasificar_webshell_critica_mismo_dia(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo(
            tipo="WEBSHELL", matriz_id="BD-01", gravedad="ALTA",
            evidencia=self._evidencia(archivo="obfuscated.js", herramienta="YARA-X",
                                      regla="SENTINEL_Webshell_PHP_Eval"))
        out = backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                        hallazgo_id=h["id"])
        self.assertEqual(out["matriz_id"], "BD-01")
        self.assertEqual(out["gravedad"], "CRITICA")
        self.assertEqual(out["prioridad"], "Inmediato (mismo día)")
        self.assertEqual(out["fecha_limite"][:10], clock.now().isoformat()[:10])

    def test_clasificar_prefiere_la_deteccion_mas_especifica(self):
        # obfuscated.js dispara eval (BD-04) y ofuscación (BD-02): gana BD-02.
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        blueteam.add_evidence(
            self.conn, hallazgo_id=h["id"], actor_id=self.analyst_id,
            **self._evidencia(regla="sentinel-js-eval"))
        out = backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                        hallazgo_id=h["id"])
        self.assertEqual(out["matriz_id"], "BD-02")

    def test_clasificar_sin_evidencia_conocida_falla(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        # Sin matriz declarada y con herramienta/regla desconocidas, el
        # clasificador no inventa un BD.
        h = self._hallazgo(matriz_id=None,
                           evidencia=self._evidencia(herramienta="FooTool", regla="regla-x"))
        with self.assertRaises(ValidationError):
            backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                      hallazgo_id=h["id"])

    def test_clasificar_requiere_permiso_y_no_reclasifica_decidido(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        with self.assertRaises(PermissionDenied):
            backdoor.classify_finding(self.conn, actor_id=self.lector_id,
                                      hallazgo_id=h["id"])
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        blueteam.decide_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
                                decision="NO_CONCLUYENTE", motivo="Falta contexto.")
        with self.assertRaises(ValidationError):
            backdoor.classify_finding(self.conn, actor_id=self.analyst_id,
                                      hallazgo_id=h["id"])

    def test_ficha_bh_completa_con_cadena_de_custodia(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ficha = backdoor.get_bh_ficha(self.conn, h["id"])
        self.assertTrue(ficha["ficha_completa"])
        for campo in ("bh_codigo", "hallazgo_codigo", "matriz_id", "tipo_catalogo",
                      "estado", "etiqueta_realidad", "ubicacion", "fecha", "hash",
                      "gravedad", "confianza", "procedimiento_recomendado",
                      "prioridad", "fecha_limite", "estado_verificacion",
                      "evidencias", "segunda_tecnica", "contexto_descartado",
                      "cadena_custodia", "correcciones"):
            self.assertIn(campo, ficha, f"ficha sin {campo}")
        self.assertEqual(ficha["matriz_id"], "BD-02")
        self.assertEqual(ficha["procedimiento_recomendado"], "R-02")
        self.assertEqual(len(ficha["evidencias"]), 1)
        self.assertTrue(ficha["evidencias"][0]["sha256_archivo"])
        self.assertEqual(ficha["cadena_custodia"]["manifiesto_ref"],
                         "MANIFIESTO-SHA256.txt")

    # ---------------------------------------------------------- escaneos

    def test_escaneo_end_to_end_motores_falsos_y_estaticas(self):
        scan, sol, aut = self._scan()
        self.assertEqual(scan["estado"], "EN_CURSO")
        self.assertTrue(scan["codigo"].startswith("ESC-2026-"))
        out = backdoor.run_bh_scan(
            self.conn, actor_id=self.analyst_id, escaneo_id=scan["id"],
            tools_dir=self.tools, evidence_base=self.evidence_base,
            rules_paths=self.rules)
        self.assertEqual(out["estado"], "CERRADO")
        resumen = out["resumen"]
        self.assertEqual(resumen["trabajos_enviados"], 11)  # A (7) + D (4)
        self.assertEqual(resumen["trabajos_completados"], 11)
        self.assertEqual(resumen["trabajos_fallidos"], [])
        self.assertEqual(resumen["etiqueta_realidad"], "DEMO-SIMULADO")
        # Semgrep falso (eval en obfuscated.js) + estáticas BD-11/12/25.
        por_bd = resumen["por_bd"]
        for bd in ("BD-04", "BD-11", "BD-12", "BD-25"):
            self.assertIn(bd, por_bd, f"falta {bd} en {por_bd}")
        self.assertEqual(resumen["sin_clasificar"], [])
        self.assertEqual(len(resumen["clasificados"]), resumen["hallazgos_total"])
        self.assertGreaterEqual(resumen["hallazgos_total"], 4)
        # La doble ejecución de YARA-X en el flujo A no duplica evidencias.
        hallazgos = blueteam.list_findings(self.conn, auditoria_id=sol["auditoria_id"])
        for h in hallazgos:
            evs = blueteam.list_evidences(self.conn, h["id"])
            pares = [(e["herramienta"], e.get("regla_firma") or "") for e in evs]
            self.assertEqual(len(pares), len(set(pares)),
                             f"evidencia duplicada en {h['codigo']}")

    def test_escaneo_informe_cierre_nunca_afirma_limpieza_absoluta(self):
        scan, _, _ = self._scan()
        backdoor.run_bh_scan(
            self.conn, actor_id=self.analyst_id, escaneo_id=scan["id"],
            tools_dir=self.tools, evidence_base=self.evidence_base,
            rules_paths=self.rules)
        informe = backdoor.scan_report(self.conn, scan["id"])
        self.assertIn("NO afirma limpieza absoluta", informe["declaracion_cierre"])
        self.assertIn("CERRADO", informe["escaneo"]["estado"])
        self.assertEqual(informe["escaneo"]["codigo"], scan["codigo"])

    def test_escaneo_requiere_permiso(self):
        sol, aut = self._approved()
        with self.assertRaises(PermissionDenied):
            backdoor.create_scan(
                self.conn, actor_id=self.lector_id, auditoria_id=sol["auditoria_id"],
                activo_id=self.asset["id"], autorizacion_id=aut["id"],
                entrada_ref=str(self.copy), dominio="demo-activo.local")

    def test_comprobaciones_estaticas_bd11_bd12_bd25(self):
        res = backdoor.bh_static_checks(self.copy)
        por_bd = {f["matriz_id"] for f in res["hallazgos"]}
        self.assertEqual(por_bd, {"BD-11", "BD-12", "BD-25"})
        archivos = {f["archivo"] for f in res["hallazgos"]}
        self.assertIn("lifecycle/package.json", archivos)
        self.assertIn("package-lock.json", archivos)
        self.assertIn(".github/workflows/deploy.yml", archivos)

    # ---------------------------------------------------------- correcciones

    def test_correccion_y_verificacion_resuelve_hallazgo(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        corr = backdoor.register_correction(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            procedimiento="R-02", accion="Se eliminó el eval() y se reescribió el módulo.")
        self.assertEqual(corr["estado"], "PENDIENTE")
        self.assertTrue(corr["codigo"].startswith("COR-2026-"))
        out = backdoor.verify_correction(
            self.conn, actor_id=self.verifier_id, correccion_id=corr["id"],
            resultado="VERIFICADO", tecnica_reescaneo="Semgrep sentinel-js-obfuscation",
            segunda_tecnica="YARA-X SENTINEL_Obfuscation_Base64Eval",
            detalle="Re-escaneo limpio: sin eval ni atob en el archivo.")
        self.assertEqual(out["estado"], "VERIFICADO")
        self.assertEqual(out["verificador_id"], self.verifier_id)
        h2 = blueteam.get_finding(self.conn, h["id"])
        self.assertEqual(h2["estado"], "RESUELTO")
        self.assertEqual(h2["estado_verificacion"], "VERIFICADO")

    def test_correccion_solo_sobre_confirmado_y_una_por_ficha(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        with self.assertRaises(ValidationError):
            backdoor.register_correction(
                self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
                procedimiento="R-02", accion="Eliminar.")
        h2 = self._confirmed()
        backdoor.register_correction(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h2["id"],
            procedimiento="R-02", accion="Eliminar el eval().")
        with self.assertRaises(ValidationError):
            backdoor.register_correction(
                self.conn, actor_id=self.analyst_id, hallazgo_id=h2["id"],
                procedimiento="R-02", accion="Otra corrección.")

    def test_verificacion_rechazada_mantiene_confirmado(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        corr = backdoor.register_correction(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            procedimiento="R-02", accion="Eliminar el eval().")
        backdoor.verify_correction(
            self.conn, actor_id=self.verifier_id, correccion_id=corr["id"],
            resultado="RECHAZADO", tecnica_reescaneo="Semgrep",
            segunda_tecnica="revisión manual",
            detalle="El re-escaneo sigue encontrando eval() en la línea 7.")
        h2 = blueteam.get_finding(self.conn, h["id"])
        self.assertEqual(h2["estado"], "CONFIRMADO")
        self.assertEqual(h2["estado_verificacion"], "RECHAZADO")

    def test_quien_corrige_no_verifica_su_correccion(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        corr = backdoor.register_correction(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            procedimiento="R-02", accion="Eliminar el eval().",
            responsable_id=self.verifier_id)
        with self.assertRaises(ValidationError):
            backdoor.verify_correction(
                self.conn, actor_id=self.verifier_id, correccion_id=corr["id"],
                resultado="VERIFICADO", tecnica_reescaneo="Semgrep",
                segunda_tecnica="revisión manual", detalle="Limpio.")

    def test_correccion_y_verificacion_requieren_permiso(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        with self.assertRaises(PermissionDenied):
            backdoor.register_correction(
                self.conn, actor_id=self.lector_id, hallazgo_id=h["id"],
                procedimiento="R-02", accion="Eliminar.")
        corr = backdoor.register_correction(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            procedimiento="R-02", accion="Eliminar el eval().")
        # El analista no tiene verificacion.reejecutar.
        with self.assertRaises(PermissionDenied):
            backdoor.verify_correction(
                self.conn, actor_id=self.analyst_id, correccion_id=corr["id"],
                resultado="VERIFICADO", tecnica_reescaneo="Semgrep",
                segunda_tecnica="revisión manual", detalle="Limpio.")

    # ------------------------------------------------- falsos positivos y dedup

    def test_falso_positivo_suprimido_y_reaparece_si_cambia_archivo(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        res1 = self._ingest_result("obfuscated.js", "YARA-X", "webshell_php", "BD-01",
                                   tipo="WEBSHELL")
        self.assertEqual(res1["hallazgos_nuevos"], 1)
        h = blueteam.list_findings(self.conn, auditoria_id=self._aud_id)[0]
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        blueteam.decide_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
                                decision="FALSO_POSITIVO",
                                motivo="El eval() es de un test de ejemplo, no de producción.")
        res2 = self._ingest_result("obfuscated.js", "YARA-X", "webshell_php", "BD-01",
                                   tipo="WEBSHELL")
        self.assertEqual(res2["suprimidos_falso_positivo"], 1)
        self.assertEqual(res2["hallazgos_nuevos"], 0)
        self.assertEqual(len(blueteam.list_findings(
            self.conn, auditoria_id=self._aud_id)), 1)
        # El archivo cambia → el hallazgo vuelve a aparecer.
        (self.copy / "obfuscated.js").write_text(
            "// FIXTURE SINTETICO modificado\neval($_GET['cmd']);\n", encoding="utf-8")
        res3 = self._ingest_result("obfuscated.js", "YARA-X", "webshell_php", "BD-01",
                                   tipo="WEBSHELL")
        self.assertEqual(res3["hallazgos_nuevos"], 1)
        self.assertEqual(res3["suprimidos_falso_positivo"], 0)

    def test_evidencia_duplicada_no_se_duplica_segunda_tecnica_si(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        res1 = self._ingest_result("obfuscated.js", "YARA-X", "webshell_php", "BD-01",
                                   tipo="WEBSHELL")
        self.assertEqual(res1["evidencias_nuevas"], 1)
        res2 = self._ingest_result("obfuscated.js", "YARA-X", "webshell_php", "BD-01",
                                   tipo="WEBSHELL")
        self.assertEqual(res2["hallazgos_nuevos"], 0)
        self.assertEqual(res2["evidencias_deduplicadas"], 1)
        h = blueteam.list_findings(self.conn, auditoria_id=self._aud_id)[0]
        self.assertEqual(len(blueteam.list_evidences(self.conn, h["id"])), 1)
        # Otra herramienta sobre el mismo archivo SÍ añade evidencia (doble técnica).
        res3 = self._ingest_result("obfuscated.js", "Semgrep", "sentinel-js-eval",
                                   "BD-04", tipo="WEBSHELL")
        self.assertEqual(res3["evidencias_nuevas"], 1)
        self.assertEqual(len(blueteam.list_evidences(self.conn, h["id"])), 2)

    # ---------------------------------------------------------- cuarentena

    def test_cuarentena_solo_lectura_registra_cada_consulta(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ev = blueteam.list_evidences(self.conn, h["id"])[0]
        cua = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            evidencia_id=ev["id"], archivo_origen=self.copy / "obfuscated.js",
            evidence_base=self.evidence_base, motivo="Aislar el archivo sospechoso.")
        self.assertEqual(cua["estado"], "EN_CUARENTENA")
        # El original sigue intacto: la cuarentena es una copia, nunca un borrado.
        self.assertTrue((self.copy / "obfuscated.js").is_file())
        detalle = backdoor.quarantine_detail(self.conn, actor_id=self.analyst_id,
                                             cuarentena_id=cua["id"])
        self.assertEqual(detalle["id"], cua["id"])
        self.assertEqual(detalle["hallazgo_id"], h["id"])
        self.assertEqual(detalle["ficha"]["hallazgo_codigo"], h["codigo"])
        backdoor.quarantine_detail(self.conn, actor_id=self.verifier_id,
                                   cuarentena_id=cua["id"])
        accesos = backdoor.list_quarantine_access(self.conn, cua["id"])
        self.assertEqual(len(accesos), 2)
        self.assertEqual({a["accion"] for a in accesos}, {"CONSULTA"})
        self.assertEqual({a["actor_id"] for a in accesos},
                         {self.analyst_id, self.verifier_id})

    def test_cuarentena_consulta_requiere_permiso(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ev = blueteam.list_evidences(self.conn, h["id"])[0]
        cua = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            evidencia_id=ev["id"], archivo_origen=self.copy / "obfuscated.js",
            evidence_base=self.evidence_base, motivo="Aislar el archivo sospechoso.")
        with self.assertRaises(PermissionDenied):
            backdoor.quarantine_detail(self.conn, actor_id=self.lector_id,
                                       cuarentena_id=cua["id"])


class ReglasRealesCase(unittest.TestCase):
    """Las reglas nuevas de Fase 3, validadas con los motores REALES
    sobre los fixtures sintéticos (solo lectura)."""

    def test_semgrep_reglas_reales_detectan_cada_fixture(self):
        res = engines.run_engine("Semgrep", FIXTURES_FASE3,
                                 tools_dir=VENV_BIN,
                                 rules_path=REAL_SEMGREP_RULES)
        self.assertEqual(res["estado"], "OK", res.get("mensaje"))
        # Semgrep antepone el prefijo de la ruta del archivo de reglas al
        # check_id (home.hatch...rules.sentinel-js-eval): el parser guarda
        # el check_id íntegro; la comparación usa el nombre corto.
        reglas = {f["regla_firma"].split(".")[-1] for f in res["hallazgos"]}
        esperadas = {"sentinel-js-child-process", "sentinel-js-encoded-url",
                     "sentinel-js-exfil-fetch", "sentinel-js-eval",
                     "sentinel-js-obfuscation", "sentinel-js-redirect",
                     "sentinel-js-settimeout-string", "sentinel-sw-fetch"}
        self.assertTrue(esperadas <= reglas, f"faltan {esperadas - reglas} en {reglas}")
        por_bd = {f["matriz_id"] for f in res["hallazgos"]}
        self.assertTrue({"BD-02", "BD-03", "BD-04", "BD-07", "BD-08", "BD-10", "BD-14"}
                        <= por_bd, f"faltan BD en {por_bd}")

    def test_yara_regla_minero_real(self):
        res = engines.run_engine("YARA-X", FIXTURES_FASE3 / "miner.js",
                                 tools_dir=REPO / "tools",
                                 rules_path=REAL_YARA_RULES)
        self.assertEqual(res["estado"], "OK", res.get("mensaje"))
        reglas = {f["regla_firma"] for f in res["hallazgos"]}
        self.assertIn("SENTINEL_Miner_CoinHive", reglas)
        self.assertTrue(all(f["matriz_id"] == "BD-09" for f in res["hallazgos"]
                            if f["regla_firma"] == "SENTINEL_Miner_CoinHive"))

    def test_archivo_limpio_sin_detecciones(self):
        limpio = Path(__file__).resolve().parent / "fixtures_fase2" / "clean.js"
        res_s = engines.run_engine("Semgrep", limpio, tools_dir=VENV_BIN,
                                   rules_path=REAL_SEMGREP_RULES)
        self.assertEqual(res_s["hallazgos"], [])
        res_y = engines.run_engine("YARA-X", limpio, tools_dir=REPO / "tools",
                                   rules_path=REAL_YARA_RULES)
        self.assertEqual(res_y["hallazgos"], [])


class MigracionFase3(unittest.TestCase):
    def test_migracion_crea_tablas_y_columnas(self):
        tmp = Path(tempfile.mkdtemp())
        conn = db.init_db(tmp / "sentinel.db")
        for tabla in ("escaneos_bh", "correcciones", "cuarentena_accesos"):
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM sqlite_master WHERE type='table' AND name=?",
                (tabla,)).fetchone()
            self.assertEqual(row["c"], 1, f"falta la tabla {tabla}")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(hallazgos)")}
        for col in ("bh_codigo", "procedimiento", "prioridad", "fecha_limite",
                    "estado_verificacion", "etiqueta_realidad"):
            self.assertIn(col, cols, f"falta la columna hallazgos.{col}")
        conn.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
