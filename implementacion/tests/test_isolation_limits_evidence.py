"""Pruebas de aislamiento, límites de recursos y evidencias."""
import ast
import unittest
from pathlib import Path

from helpers import SentinelTestCase
from sentinel import evidence, isolation, jobs, limits


class TestIsolation(SentinelTestCase):
    def test_executor_never_imports_auth_or_secrets(self):
        """El motor nunca pide datos al backend ni tiene credenciales."""
        src = Path(__file__).resolve().parent.parent / "sentinel" / "jobs.py"
        tree = ast.parse(src.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module)
        bad = isolation.check_module_isolation("jobs", imported)
        self.assertEqual(bad, [], f"Importaciones prohibidas en jobs: {bad}")

    def test_ssrf_module_has_no_network_imports(self):
        src = Path(__file__).resolve().parent.parent / "sentinel" / "ssrf.py"
        tree = ast.parse(src.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module)
        bad = isolation.check_module_isolation("ssrf", imported)
        self.assertEqual(bad, [], f"Importaciones de red en ssrf: {bad}")

    def test_module_call_table_declared(self):
        self.assertIn("jobs", isolation.MODULE_CALLS)
        self.assertNotIn("auth", isolation.MODULE_CALLS["jobs"])
        self.assertNotIn("secrets_store", isolation.MODULE_CALLS["jobs"])


class TestLimits(SentinelTestCase):
    def test_component_limits_declared(self):
        lim = limits.component_limits()
        self.assertEqual(set(lim.keys()),
                         {"backend", "motor", "cola", "registro", "evidencias"})
        for v in lim.values():
            self.assertIn("cpu_cuota_pct", v)
            self.assertIn("memoria_max_mb", v)

    def test_wazuh_not_installed(self):
        report = limits.resource_report(self.data / "evidencias")
        self.assertIn("NO INSTALADO", report["wazuh"])
        self.assertEqual(report["trabajo_max_min"], 60)
        self.assertEqual(report["trabajo_max_reintentos"], 3)

    def test_disk_status(self):
        status = limits.disk_status(self.data)
        self.assertIn(status["estado"], ("OK", "AVISO", "BLOQUEO_INGESTA", "EMERGENCIA"))
        self.assertLess(status["usado_pct"], 100)


class TestEvidence(SentinelTestCase):
    def test_store_and_verify_manifest(self):
        base = evidence.init_evidence_store(self.data / "evidencias")
        r = evidence.store_evidence(
            self.conn, base, zone="03-informes", relative_path="ficha-demo.md",
            content=b"# Ficha DEMO-SIMULADO\nSin secretos.\n",
            actor_id=self.users["PROPIETARIO"]["id"])
        self.assertEqual(len(r["sha256"]), 64)
        v = evidence.verify_evidence(base, "03-informes/ficha-demo.md")
        self.assertTrue(v["ok"])
        m = evidence.verify_manifest(base)
        self.assertTrue(m["ok"])
        self.assertEqual(m["entradas"], 1)

    def test_evidence_tamper_detected(self):
        base = evidence.init_evidence_store(self.data / "evidencias")
        evidence.store_evidence(self.conn, base, zone="03-informes",
                                relative_path="ficha.md", content=b"original")
        target = base / "03-informes" / "ficha.md"
        target.write_bytes(b"manipulado")
        v = evidence.verify_evidence(base, "03-informes/ficha.md")
        self.assertFalse(v["ok"])
        m = evidence.verify_manifest(base)
        self.assertFalse(m["ok"])
        self.assertEqual(len(m["rotas"]), 1)

    def test_zones_created(self):
        base = evidence.init_evidence_store(self.data / "evidencias")
        for zone in evidence.ZONES:
            self.assertTrue((base / zone).is_dir(), zone)


class TestJobRetries(SentinelTestCase):
    def test_retry_limit_three(self):
        # Un trabajo FALLIDO por error transitorio se reintenta 3 veces como máximo.
        # (Se simula el fallo insertando el trabajo en FALLIDO directamente,
        # porque el ejecutor esqueleto no produce fallos transitorios reales.)
        import uuid
        from datetime import datetime, timezone
        from sentinel import approvals, assets
        owner = self.session_for("PROPIETARIO")
        asset = assets.register_asset(
            self.conn, actor_id=owner["usuario_id"], nombre="a", tipo="SITIO_WEB",
            ubicacion="https://demo-activo.local", propietario_id=owner["usuario_id"])
        tok = assets.issue_verification_token(
            self.conn, actor_id=owner["usuario_id"], asset_id=asset["id"], metodo="V-1")
        self.fixtures.publish_v1_file("demo-activo.local", tok["token"])
        assets.verify_v1(self.conn, self.fixtures, actor_id=owner["usuario_id"],
                         asset_id=asset["id"], token=tok["token"])
        sol = approvals.create_request(
            self.conn, actor_id=owner["usuario_id"], activo_id=asset["id"],
            titulo="t", alcance="a", pruebas_propuestas=["SECRETOS"])
        aut = self.conn.execute("SELECT id FROM autorizaciones WHERE solicitud_id=?",
                                (sol["id"],)).fetchone()
        now = datetime.now(timezone.utc).isoformat()
        job_id = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO trabajos (id, codigo, auditoria_id, autorizacion_id,"
            " motor, nombre, paso_pipeline, estado, entrada_ref, version_motor,"
            " intentos, demo, creado_en, mensaje_error)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (job_id, "TRB-2026-001", sol["auditoria_id"], aut["id"],
             "esqueleto-demo", "x", "SECRETOS", "FALLIDO", "demo://x",
             "esqueleto-demo 0.1.0", 3, 1, now, "error transitorio simulado"))
        self.conn.commit()
        with self.assertRaises(Exception):
            jobs.retry_failed_job(self.conn, actor_id=owner["usuario_id"], job_id=job_id)


if __name__ == "__main__":
    unittest.main()
