"""Pruebas de la lógica de negocio Blue Team (Fase 2): hallazgos con doble
técnica, incidentes, línea de tiempo, cuarentena, integridad, secretos
redactados y flujos A–E como trabajos de pipeline.

Todo con fixtures sintéticos locales; ninguna prueba toca la red ni ningún
sistema real. Los motores se imitan con los binarios falsos de
test_engines_runners.
"""
import json
import shutil
import sqlite3
import stat
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from helpers import SentinelTestCase
from sentinel import approvals, assets, auth, blueteam, clock, db, engines, evidence, integrity, jobs
from sentinel.errors import PermissionDenied, ValidationError
from test_engines_runners import FAKES, FIXTURES

SECRET_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"


class BlueTeamCase(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.session_for("PROPIETARIO")
        self.owner_id = self.owner["usuario_id"]
        self.analyst = self.session_for("ANALISTA")
        self.analyst_id = self.analyst["usuario_id"]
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
        # Copia de fixture (se puede mutar sin tocar los fixtures del repo).
        # Solo archivos de nivel superior: outputs/ son muestras de salida
        # para los parsers, no parte de la copia auditada.
        self.copy = Path(self.tmp.name) / "copia-fixture"
        self.copy.mkdir()
        for f in FIXTURES.iterdir():
            if f.is_file():
                shutil.copy(f, self.copy / f.name)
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
            titulo="Auditoría Blue Team demo", alcance="Solo demo-activo.local",
            pruebas_propuestas=pasos)
        vi, vf = self._window()
        approvals.submit_for_review(
            self.conn, actor_id=self.analyst_id, solicitud_id=sol["id"],
            dominios_autorizados=["demo-activo.local"], ventana_inicio=vi, ventana_fin=vf)
        self.step_up(self.owner, "PROPIETARIO")
        aut = approvals.approve(self.conn, self.secrets, actor_id=self.owner_id,
                                solicitud_id=sol["id"], sesion_id=self.owner["id"])
        return sol, aut

    def _evidencia(self, archivo="webshell_test.php", herramienta="YARA-X",
                   regla="webshell_php"):
        return {"archivo": archivo,
                "sha256_archivo": integrity.sha256_file(self.copy / archivo),
                "herramienta": herramienta, "version_herramienta": "1.25.0",
                "lineas": "3", "fragmento": "eval($_GET['cmd']);",
                "salida_herramienta_ref": "01-analisis/yara.json",
                "regla_firma": regla, "manifiesto_ref": "MANIFIESTO-SHA256.txt"}

    def _hallazgo(self, **kw):
        args = {"auditoria_id": self._aud_id, "prueba_id": None,
                "tipo": "WEBSHELL", "titulo": "Webshell en webshell_test.php",
                "descripcion": "Patrón de webshell (fixture de prueba).",
                "gravedad": "ALTA", "confianza": "MEDIA", "matriz_id": "BD-01",
                "evidencia": self._evidencia()}
        args.update(kw)
        return blueteam.create_finding(self.conn, actor_id=self.analyst_id, **args)

    def _confirmed(self, segunda="revisión manual del flujo de datos"):
        h = self._hallazgo()
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        return blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="CONFIRMADO", segunda_tecnica=segunda,
            contexto_descartado="No es build ni test: archivo PHP en raíz sin justificación.")

    # ---------------------------------------------------------- hallazgos

    def test_create_finding_requires_evidence_hash(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        ev = self._evidencia()
        del ev["sha256_archivo"]
        with self.assertRaises(ValidationError):
            blueteam.create_finding(self.conn, actor_id=self.analyst_id,
                                    auditoria_id=self._aud_id, prueba_id=None,
                                    tipo="WEBSHELL", titulo="x", descripcion="x",
                                    gravedad="ALTA", evidencia=ev)

    def test_finding_lifecycle_sospechoso_en_revision(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        self.assertEqual(h["estado"], "SOSPECHOSO")
        self.assertTrue(h["codigo"].startswith("HAL-"))
        evs = blueteam.list_evidences(self.conn, h["id"])
        self.assertEqual(len(evs), 1)
        self.assertTrue(evs[0]["codigo"].startswith("EVID-"))
        h2 = blueteam.review_finding(self.conn, actor_id=self.analyst_id,
                                     hallazgo_id=h["id"])
        self.assertEqual(h2["estado"], "EN_REVISION")
        with self.assertRaises(ValidationError):
            blueteam.review_finding(self.conn, actor_id=self.analyst_id,
                                    hallazgo_id=h["id"])

    def test_review_requires_permission(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        with self.assertRaises(PermissionDenied):
            blueteam.review_finding(self.conn, actor_id=self.lector_id,
                                    hallazgo_id=h["id"])

    def test_double_technique_required(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        # Sin segunda técnica: no se confirma.
        with self.assertRaises(ValidationError):
            blueteam.decide_finding(self.conn, actor_id=self.analyst_id,
                                    hallazgo_id=h["id"], decision="CONFIRMADO")
        # Sin descarte de uso legítimo: no se confirma.
        with self.assertRaises(ValidationError):
            blueteam.decide_finding(self.conn, actor_id=self.analyst_id,
                                    hallazgo_id=h["id"], decision="CONFIRMADO",
                                    segunda_tecnica="ClamAV")
        # Segunda técnica = la misma herramienta que detectó: no vale.
        with self.assertRaises(ValidationError):
            blueteam.decide_finding(self.conn, actor_id=self.analyst_id,
                                    hallazgo_id=h["id"], decision="CONFIRMADO",
                                    segunda_tecnica="YARA-X",
                                    contexto_descartado="No es build.")
        # Segunda técnica independiente (revisión manual): sí.
        done = blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="CONFIRMADO", segunda_tecnica="revisión manual del flujo",
            contexto_descartado="No es build ni test.")
        self.assertEqual(done["estado"], "CONFIRMADO")
        self.assertEqual(done["segunda_tecnica"], "revisión manual del flujo")

    def test_double_technique_two_tools(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        # Segunda evidencia de otra herramienta (ClamAV) sobre el mismo archivo.
        blueteam.add_evidence(self.conn, hallazgo_id=h["id"], actor_id=self.analyst_id,
                              archivo="webshell_test.php",
                              sha256_archivo=integrity.sha256_file(self.copy / "webshell_test.php"),
                              herramienta="ClamAV", version_herramienta="1.5.5",
                              regla_firma="PHP.Webshell-1")
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        done = blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="CONFIRMADO", segunda_tecnica="ClamAV",
            contexto_descartado="No es build ni test.")
        self.assertEqual(done["estado"], "CONFIRMADO")

    def test_decide_false_positive_registers_fp(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        with self.assertRaises(ValidationError):
            blueteam.decide_finding(self.conn, actor_id=self.analyst_id,
                                    hallazgo_id=h["id"], decision="FALSO_POSITIVO")
        done = blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="FALSO_POSITIVO", motivo="Script de build legítimo.")
        self.assertEqual(done["estado"], "FALSO_POSITIVO")
        fps = blueteam.list_false_positives(self.conn)
        self.assertEqual(len(fps), 1)
        self.assertTrue(fps[0]["codigo"].startswith("FP-"))
        self.assertEqual(fps[0]["motivo"], "Script de build legítimo.")

    def test_decide_no_concluyente(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        done = blueteam.decide_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            decision="NO_CONCLUYENTE", motivo="Falta la segunda técnica.")
        self.assertEqual(done["estado"], "NO_CONCLUYENTE")

    # ---------------------------------------------------------- incidentes

    def test_incident_full_cycle(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        inc = blueteam.create_incident_from_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        self.assertEqual(inc["estado"], "ABIERTO")
        self.assertTrue(inc["codigo"].startswith("INC-"))
        self.assertEqual(inc["origen"], "HALLAZGO")
        self.assertEqual(len(blueteam.incident_findings(self.conn, inc["id"])), 1)
        # RESUELTO sin verificación: no se puede.
        blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                     incidente_id=inc["id"], nuevo_estado="INVESTIGANDO",
                                     motivo="Alcance en revisión.")
        blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                     incidente_id=inc["id"], nuevo_estado="CONTENIDO",
                                     motivo="Archivo en cuarentena.")
        with self.assertRaises(ValidationError):
            blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                         incidente_id=inc["id"], nuevo_estado="RESUELTO",
                                         motivo="Corregido.")
        done = blueteam.transition_incident(
            self.conn, actor_id=self.analyst_id, incidente_id=inc["id"],
            nuevo_estado="RESUELTO", motivo="Archivo eliminado y re-escaneado.",
            verificacion_ok=True, verificacion_detalle="Re-escaneo limpio con YARA-X + ClamAV.")
        self.assertEqual(done["estado"], "RESUELTO")
        self.assertIsNotNone(done["fecha_cierre"])
        notes = blueteam.incident_notes(self.conn, inc["id"])
        self.assertEqual(len(notes), 4)  # creación + 3 transiciones
        self.assertIn("INVESTIGANDO", notes[1]["texto"])
        # Terminal: no admite más transiciones.
        with self.assertRaises(ValidationError):
            blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                         incidente_id=inc["id"], nuevo_estado="INVESTIGANDO",
                                         motivo="Reabrir.")
        # La línea de tiempo recoge el ciclo completo.
        tl = blueteam.list_timeline(self.conn, auditoria_id=self._aud_id)
        tipos = [e["tipo"] for e in tl]
        self.assertIn("DETECCION", tipos)
        self.assertIn("CONFIRMACION", tipos)
        self.assertIn("INCIDENCIA_CREADA", tipos)
        self.assertIn("INCIDENCIA_CERRADA", tipos)

    def test_incident_invalid_transitions(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        inc = blueteam.create_incident_from_finding(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])
        with self.assertRaises(ValidationError):
            blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                         incidente_id=inc["id"], nuevo_estado="RESUELTO",
                                         motivo="Salto no permitido.")
        with self.assertRaises(ValidationError):
            blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                         incidente_id=inc["id"], nuevo_estado="INVESTIGANDO",
                                         motivo="")
        # FALSO_POSITIVO es terminal.
        blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                     incidente_id=inc["id"], nuevo_estado="INVESTIGANDO",
                                     motivo="Investigando.")
        fp = blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                          incidente_id=inc["id"], nuevo_estado="FALSO_POSITIVO",
                                          motivo="No era una amenaza real.")
        self.assertEqual(fp["estado"], "FALSO_POSITIVO")
        with self.assertRaises(ValidationError):
            blueteam.transition_incident(self.conn, actor_id=self.analyst_id,
                                         incidente_id=inc["id"], nuevo_estado="CONTENIDO",
                                         motivo="Tarde.")

    def test_incident_requires_confirmed_finding(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._hallazgo()
        with self.assertRaises(ValidationError):
            blueteam.create_incident_from_finding(
                self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"])

    # ---------------------------------------------------------- cuarentena

    def test_quarantine_copies_without_executing(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ev = blueteam.list_evidences(self.conn, h["id"])[0]
        original = (self.copy / "webshell_test.php").read_bytes()
        q = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            evidencia_id=ev["id"], archivo_origen=self.copy / "webshell_test.php",
            evidence_base=self.evidence_base, motivo="Webshell confirmado.")
        self.assertEqual(q["estado"], "EN_CUARENTENA")
        self.assertTrue(q["codigo"].startswith("CUA-"))
        copia = self.evidence_base / q["archivo_cuarentena"]
        self.assertTrue(copia.exists())
        self.assertEqual(copia.read_bytes(), original)
        # El original sigue intacto (la cuarentena copia, no mueve).
        self.assertEqual((self.copy / "webshell_test.php").read_bytes(), original)
        ev2 = blueteam.list_evidences(self.conn, h["id"])[0]
        self.assertEqual(ev2["cuarentena_ref"], q["archivo_cuarentena"])

    def test_quarantine_delete_requires_motivo_and_removes_copy(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ev = blueteam.list_evidences(self.conn, h["id"])[0]
        q = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            evidencia_id=ev["id"], archivo_origen=self.copy / "webshell_test.php",
            evidence_base=self.evidence_base, motivo="Webshell confirmado.")
        with self.assertRaises(ValidationError):
            blueteam.quarantine_delete(self.conn, actor_id=self.analyst_id,
                                       cuarentena_id=q["id"],
                                       evidence_base=self.evidence_base, motivo="")
        done = blueteam.quarantine_delete(
            self.conn, actor_id=self.analyst_id, cuarentena_id=q["id"],
            evidence_base=self.evidence_base, motivo="Eliminado con autorización.")
        self.assertEqual(done["estado"], "ELIMINADO")
        self.assertFalse((self.evidence_base / q["archivo_cuarentena"]).exists())

    def test_quarantine_restore_only_false_positive(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        h = self._confirmed()
        ev = blueteam.list_evidences(self.conn, h["id"])[0]
        q = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h["id"],
            evidencia_id=ev["id"], archivo_origen=self.copy / "webshell_test.php",
            evidence_base=self.evidence_base, motivo="Webshell confirmado.")
        with self.assertRaises(ValidationError):
            blueteam.quarantine_restore(self.conn, actor_id=self.analyst_id,
                                        cuarentena_id=q["id"],
                                        motivo="Era falso positivo.")
        # El hallazgo pasa a FALSO_POSITIVO por otra vía: se crea uno nuevo.
        h2 = self._hallazgo()
        blueteam.review_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h2["id"])
        blueteam.decide_finding(self.conn, actor_id=self.analyst_id, hallazgo_id=h2["id"],
                                decision="FALSO_POSITIVO", motivo="Script de build.")
        q2 = blueteam.quarantine_file(
            self.conn, actor_id=self.analyst_id, hallazgo_id=h2["id"],
            evidencia_id=None, archivo_origen=self.copy / "clean.js",
            evidence_base=self.evidence_base, motivo="Precaución.")
        done = blueteam.quarantine_restore(self.conn, actor_id=self.analyst_id,
                                           cuarentena_id=q2["id"],
                                           motivo="Falso positivo confirmado.")
        self.assertEqual(done["estado"], "RESTAURADO")

    # ---------------------------------------------------------- integridad

    def test_integrity_detects_changes(self):
        base = integrity.build_baseline(self.conn, actor_id=self.analyst_id,
                                        activo_id=self.asset["id"],
                                        copia_ref=self.copy.name, root=self.copy)
        self.assertGreater(base["archivos"], 0)
        # Modificar, añadir, eliminar y dar +x a un .json.
        (self.copy / "clean.js").write_text("// modificado\n")
        (self.copy / "nuevo.txt").write_text("nuevo\n")
        (self.copy / "eicar.txt").unlink()
        p = self.copy / "package.json"
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        diff = integrity.compare_baseline(self.conn, activo_id=self.asset["id"],
                                          copia_ref=self.copy.name, root=self.copy)
        self.assertIn("clean.js", diff["modificados"])
        self.assertIn("nuevo.txt", diff["nuevos"])
        self.assertIn("eicar.txt", diff["eliminados"])
        self.assertIn("package.json", diff["ejecutables_inesperados"])
        self.assertGreater(diff["cambios"], 0)
        ver = integrity.verify_copy_against_manifest(
            self.conn, activo_id=self.asset["id"], copia_ref=self.copy.name,
            root=self.copy)
        self.assertFalse(ver["integro"])

    def test_integrity_no_changes(self):
        integrity.build_baseline(self.conn, actor_id=self.analyst_id,
                                 activo_id=self.asset["id"],
                                 copia_ref=self.copy.name, root=self.copy)
        diff = integrity.compare_baseline(self.conn, activo_id=self.asset["id"],
                                          copia_ref=self.copy.name, root=self.copy)
        self.assertEqual(diff["cambios"], 0)
        ver = integrity.verify_copy_against_manifest(
            self.conn, activo_id=self.asset["id"], copia_ref=self.copy.name,
            root=self.copy)
        self.assertTrue(ver["integro"])

    # ---------------------------------------------------------- secretos

    def test_secret_redacted_and_classified(self):
        sol, aut = self._approved()
        result = engines.run_engine("Gitleaks", self.copy, tools_dir=self.tools)
        resumen = blueteam.ingest_engine_result(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            prueba_id=None, result=result, evidence_base=self.evidence_base,
            target_root=self.copy)
        self.assertEqual(resumen["hallazgos_nuevos"], 1)
        secretos = blueteam.list_secrets(self.conn)
        self.assertEqual(len(secretos), 1)
        s = secretos[0]
        self.assertEqual(s["muestra_redactada"], "AKIA…MPLE")
        self.assertEqual(s["estado"], "NO_SE_PUDO_DETERMINAR")
        # El valor completo no está en ninguna tabla relevante.
        hallazgo_id = self.conn.execute(
            "SELECT id FROM hallazgos WHERE codigo=?",
            (resumen["hallazgo_codigos"][0],)).fetchone()["id"]
        dump = json.dumps([dict(r) for r in
                           self.conn.execute("SELECT * FROM secretos").fetchall()])
        dump += json.dumps(blueteam.list_findings(self.conn))
        dump += json.dumps(blueteam.list_evidences(self.conn, hallazgo_id))
        self.assertNotIn(SECRET_EXAMPLE, dump)
        done = blueteam.classify_secret(
            self.conn, actor_id=self.analyst_id, secreto_id=s["id"],
            estado="REVOCADO", motivo="Rotado por el Propietario.",
            fecha_rotacion=clock.now().isoformat())
        self.assertEqual(done["estado"], "REVOCADO")
        self.assertIsNotNone(done["fecha_rotacion"])

    # ---------------------------------------------------------- ingesta

    def test_ingest_merges_two_tools_one_finding(self):
        sol, aut = self._approved()
        r1 = engines.run_engine("YARA-X", self.copy, tools_dir=self.tools,
                                rules_path=self.yara_rules)
        r2 = engines.run_engine("ClamAV", self.copy, tools_dir=self.tools)
        # ClamAV falso solo marca EICAR; se simula la segunda técnica de
        # YARA-X con una salida ClamAV sobre el mismo webshell.
        r2["hallazgos"] = [{"herramienta": "ClamAV", "version_herramienta": "1.5.5",
                            "tipo": "WEBSHELL", "matriz_id": "BD-01",
                            "archivo": str(self.copy / "webshell_test.php"),
                            "lineas": None, "fragmento": "PHP.Webshell-1",
                            "regla_firma": "PHP.Webshell-1", "gravedad": "MEDIA",
                            "confianza": "MEDIA", "secreto": None}]
        b1 = blueteam.ingest_engine_result(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            prueba_id=None, result=r1, evidence_base=self.evidence_base,
            target_root=self.copy)
        b2 = blueteam.ingest_engine_result(
            self.conn, actor_id=self.analyst_id, auditoria_id=sol["auditoria_id"],
            prueba_id=None, result=r2, evidence_base=self.evidence_base,
            target_root=self.copy)
        self.assertEqual(b1["hallazgos_nuevos"], 1)
        self.assertEqual(b2["hallazgos_nuevos"], 0)  # fusionado
        self.assertEqual(b2["evidencias_nuevas"], 1)
        hallazgos = blueteam.list_findings(self.conn, auditoria_id=sol["auditoria_id"])
        self.assertEqual(len(hallazgos), 1)
        evs = blueteam.list_evidences(self.conn, hallazgos[0]["id"])
        self.assertEqual(len(evs), 2)
        self.assertEqual({e["herramienta"] for e in evs}, {"YARA-X", "ClamAV"})

    # ---------------------------------------------------------- flujos A–E

    def test_flow_a_end_to_end_with_fake_engines(self):
        sol, aut = self._approved()
        jobs_created = blueteam.submit_flow(
            self.conn, actor_id=self.analyst_id, flujo="A",
            auditoria_id=sol["auditoria_id"], autorizacion_id=aut["id"],
            entrada_ref=str(self.copy), dominio="demo-activo.local")
        self.assertEqual(len(jobs_created), 7)
        # job-run (esqueleto DEMO) NO consume trabajos Blue Team.
        self.assertIsNone(jobs.run_next_job(self.conn))
        # El sistema ejecuta los trabajos Blue Team en orden.
        while True:
            done = blueteam.run_next_flow_job(
                self.conn, tools_dir=self.tools, evidence_base=self.evidence_base,
                rules_paths=self.rules)
            if done is None:
                break
            self.assertEqual(done["estado"], "COMPLETADO", done)
        hallazgos = blueteam.list_findings(self.conn, auditoria_id=sol["auditoria_id"])
        tipos = {h["tipo"] for h in hallazgos}
        self.assertIn("SECRETO_EXPUESTO", tipos)   # Gitleaks
        self.assertIn("WEBSHELL", tipos)           # YARA-X
        self.assertIn("CODIGO_SOSPECHOSO", tipos)  # Semgrep / ClamAV (EICAR)
        matrices = {h["matriz_id"] for h in hallazgos}
        self.assertIn("BD-01", matrices)
        self.assertIn("BD-04", matrices)
        self.assertIn("BD-16", matrices)
        # Todos SOSPECHOSO: ningún hallazgo se confirma sin doble técnica.
        self.assertTrue(all(h["estado"] == "SOSPECHOSO" for h in hallazgos))
        # La autorización se consumió al completar el último trabajo.
        aut2 = approvals.get_authorization(self.conn, aut["id"])
        self.assertEqual(aut2["estado"], "CONSUMIDA")

    def test_flow_job_without_authorization_cancelled(self):
        sol, aut = self._approved()
        created = blueteam.submit_flow(
            self.conn, actor_id=self.analyst_id, flujo="B",
            auditoria_id=sol["auditoria_id"], autorizacion_id=aut["id"],
            entrada_ref=str(self.copy), dominio="demo-activo.local")
        self.assertEqual(len(created), 3)
        # La ventana (5 h) vence: el ejecutor re-valida y cancela el trabajo.
        self.advance(hours=6)
        done = blueteam.run_next_flow_job(
            self.conn, tools_dir=self.tools, evidence_base=self.evidence_base)
        self.assertEqual(done["estado"], "CANCELADO")
        self.assertIn("Ejecución no permitida", done["mensaje_error"])

    def test_flow_job_motor_no_disponible_fails(self):
        sol, aut = self._approved()
        created = blueteam.submit_flow(
            self.conn, actor_id=self.analyst_id, flujo="E",
            auditoria_id=sol["auditoria_id"], autorizacion_id=aut["id"],
            entrada_ref=str(self.copy), dominio="demo-activo.local")
        vacio = Path(self.tmp.name) / "sin-motores"
        vacio.mkdir()
        done = blueteam.run_next_flow_job(
            self.conn, tools_dir=vacio, evidence_base=self.evidence_base)
        self.assertEqual(done["estado"], "FALLIDO")
        self.assertIn("MOTOR_NO_DISPONIBLE", done["mensaje_error"])

    def test_flow_b_delivers_checklists(self):
        sol, aut = self._approved()
        blueteam.submit_flow(
            self.conn, actor_id=self.analyst_id, flujo="B",
            auditoria_id=sol["auditoria_id"], autorizacion_id=aut["id"],
            entrada_ref=str(self.copy), dominio="demo-activo.local")
        while blueteam.run_next_flow_job(
                self.conn, tools_dir=self.tools,
                evidence_base=self.evidence_base) is not None:
            pass
        checklists = list((self.evidence_base / "03-informes").glob("checklist-*.md"))
        self.assertEqual(len(checklists), 3)
        texto = "".join(c.read_text() for c in checklists)
        self.assertIn("GitHub", texto)
        self.assertIn("Vercel", texto)
        self.assertIn("Supabase", texto)

    def test_timeline_filters(self):
        self._aud_id = self._approved()[0]["auditoria_id"]
        self._confirmed()
        det = blueteam.list_timeline(self.conn, tipo="DETECCION")
        self.assertTrue(all(e["tipo"] == "DETECCION" for e in det))
        self.assertGreaterEqual(len(det), 1)
        conf = blueteam.list_timeline(self.conn, tipo="CONFIRMACION")
        self.assertEqual(len(conf), 1)
        self.assertEqual(conf[0]["color"], "#EF4444")


class MigrationFase2(unittest.TestCase):
    def test_migrate_from_phase1_skeleton_preserves_data(self):
        """Una BD creada con el esquema esqueleto de Fase 1 migra a los
        campos completos del doc 12 sin perder filas, y es idempotente."""
        tmp = tempfile.TemporaryDirectory()
        path = Path(tmp.name) / "vieja.db"
        conn = sqlite3.connect(str(path))
        conn.execute(
            "CREATE TABLE hallazgos (id TEXT PRIMARY KEY, codigo TEXT UNIQUE,"
            " auditoria_id TEXT, prueba_id TEXT, tipo TEXT, titulo TEXT,"
            " descripcion TEXT, gravedad TEXT, confianza TEXT, estado TEXT,"
            " segunda_tecnica TEXT, creado_en TEXT, actualizado_en TEXT)")
        conn.execute(
            "CREATE TABLE evidencias (id TEXT PRIMARY KEY, codigo TEXT UNIQUE,"
            " hallazgo_id TEXT, archivo TEXT, sha256_archivo TEXT,"
            " herramienta TEXT, version_herramienta TEXT, manifiesto_ref TEXT,"
            " creado_en TEXT)")
        conn.execute(
            "CREATE TABLE incidentes (id TEXT PRIMARY KEY, codigo TEXT UNIQUE,"
            " titulo TEXT, descripcion TEXT, gravedad TEXT, estado TEXT,"
            " activo_id TEXT, responsable_id TEXT, origen TEXT,"
            " fecha_apertura TEXT, fecha_cierre TEXT, creado_en TEXT)")
        conn.execute(
            "CREATE TABLE motores (id TEXT PRIMARY KEY, nombre TEXT UNIQUE,"
            " categoria TEXT, version_fijada TEXT, digest_sha TEXT, estado TEXT,"
            " configuracion TEXT, creado_en TEXT, actualizado_en TEXT)")
        conn.execute("INSERT INTO hallazgos (id, codigo, tipo, titulo, estado)"
                     " VALUES ('h1', 'HAL-2026-001', 'WEBSHELL', 'viejo', 'SOSPECHOSO')")
        conn.commit()
        added = db.migrate_fase2(conn)
        self.assertIn("hallazgos.matriz_id", added)
        self.assertIn("evidencias.lineas", added)
        self.assertIn("incidentes.resolucion", added)
        self.assertIn("motores.ultima_actualizacion_firmas", added)
        row = conn.execute("SELECT * FROM hallazgos WHERE id='h1'").fetchone()
        self.assertEqual(row[5], "viejo")  # la fila sobrevive
        # Idempotente: segunda pasada no añade nada.
        self.assertEqual(db.migrate_fase2(conn), [])
        conn.close()
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
