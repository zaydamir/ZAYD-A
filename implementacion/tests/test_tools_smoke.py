#!/usr/bin/env python3
"""Pruebas de humo de los motores de analisis defensivo (Fase 2, Blue Team).

Cada motor instalado debe responder a --version/help y detectar lo esperado
en fixtures SINTETICOS creados por la propia prueba en un directorio
temporal. Nada aqui toca la copia forense, ORACULOTIPS ni codigo real.
Ningun secreto es real: AKIAIOSFODNN7EXAMPLE es el ejemplo de la
documentacion de AWS y el token ghp_... es inventado.

Los motores PENDIENTE (ClamAV: sin binario >= 1.5.5) quedan marcados con
skip y con el motivo, sin inventar detecciones. Si el binario aparece,
la prueba lo exige.

Uso:  .venv/bin/python tests/run_tests.py [-v]
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMPL = HERE.parent
TOOLS = IMPL / "tools"
VENV_BIN = IMPL / ".venv" / "bin"

EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # Ejemplo de la documentacion de AWS, no real.
FAKE_GHP = "ghp_0123456789abcdefghij0123456789abcdef"  # Token inventado, no real.

MANIFEST = IMPL / "MANIFIESTO-HERRAMIENTAS.md"


def run(cmd, cwd=None, timeout=300):
    return subprocess.run(
        [str(c) for c in cmd], cwd=cwd, capture_output=True, text=True,
        timeout=timeout)


class ToolsSmokeTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fx = Path(self.tmp.name)
        (self.fx / "clean.txt").write_text(
            "Hello, this is a clean synthetic test file.\nNothing suspicious here.\n")
        (self.fx / "eicar.txt").write_text(EICAR + "\n")
        (self.fx / "webshell.php").write_text(
            "<?php\n// FIXTURE SINTETICO DE PRUEBA - no es malware real\n"
            "if (isset($_REQUEST['cmd'])) { system($_REQUEST['cmd']); }\n"
            "eval(base64_decode($_POST['x']));\n?>\n")
        (self.fx / "secret.txt").write_text(
            f"aws_access_key_id = {FAKE_AWS_KEY}\n"
            "# FIXTURE SINTETICO - clave de ejemplo de la documentacion de AWS, no real\n")
        (self.fx / "faketoken.txt").write_text(
            f"github_token = \"{FAKE_GHP}\"\n# FIXTURE SINTETICO - token falso, no real\n")
        (self.fx / "vuln.js").write_text(
            "// FIXTURE SINTETICO DE PRUEBA\n"
            "const userInput = req.query.q;\n"
            "eval(userInput);\n"
            f"const token = \"{FAKE_AWS_KEY}\";\n")
        repo = self.fx / "gitrepo"
        repo.mkdir()
        run(["git", "init", "-q", "."], cwd=repo)
        run(["git", "config", "user.email", "test@example.local"], cwd=repo)
        run(["git", "config", "user.name", "Fixture"], cwd=repo)
        (repo / "faketoken.txt").write_text(
            f"github_token = \"{FAKE_GHP}\"\n")
        run(["git", "add", "."], cwd=repo)
        run(["git", "commit", "-qm", "fixture"], cwd=repo)
        proj = self.fx / "nodeproj"
        proj.mkdir()
        (proj / "package.json").write_text(
            '{"name": "fixture", "version": "1.0.0", '
            '"dependencies": {"lodash": "4.17.20"}}')
        # Trivy solo resuelve dependencias npm con lockfile: sin
        # package-lock.json informa "Number of language-specific files
        # num=0" y no reporta CVE (verificado 2026-12-04 con DB real).
        (proj / "package-lock.json").write_text(
            '{"name": "fixture", "version": "1.0.0", "lockfileVersion": 2, '
            '"requires": true, "packages": {"": {"name": "fixture", '
            '"version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}, '
            '"node_modules/lodash": {"version": "4.17.20", "resolved": '
            '"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", '
            '"integrity": "sha512-TEST"}}}')

    def tearDown(self):
        self.tmp.cleanup()

    # ---------- YARA-X ----------
    def test_yara_version(self):
        yr = TOOLS / "yara-x" / "yr"
        self.assertTrue(yr.is_file(), "falta tools/yara-x/yr")
        res = run([yr, "--version"])
        self.assertIn("1.25.0", res.stdout + res.stderr)

    def test_yara_detects_webshell_and_secret(self):
        rules = TOOLS / "rules" / "sentinel-core.yar"
        yr = TOOLS / "yara-x" / "yr"
        res = run([yr, "scan", rules, self.fx / "webshell.php"])
        self.assertIn("SENTINEL_Webshell_PHP_Eval", res.stdout)
        self.assertIn("SENTINEL_Obfuscation_Base64Eval", res.stdout)
        res = run([yr, "scan", rules, self.fx / "vuln.js"])
        self.assertIn("SENTINEL_Webshell_JS_Eval", res.stdout)
        res = run([yr, "scan", rules, self.fx / "secret.txt"])
        self.assertIn("SENTINEL_Secret_AWS_Example_Pattern", res.stdout)

    def test_yara_clean_file_no_match(self):
        rules = TOOLS / "rules" / "sentinel-core.yar"
        yr = TOOLS / "yara-x" / "yr"
        res = run([yr, "scan", rules, self.fx / "clean.txt"])
        self.assertEqual(res.stdout.strip(), "")

    # ---------- Gitleaks ----------
    def test_gitleaks_version(self):
        gl = TOOLS / "gitleaks" / "gitleaks"
        self.assertTrue(gl.is_file(), "falta tools/gitleaks/gitleaks")
        res = run([gl, "version"])
        self.assertIn("8.30.1", res.stdout + res.stderr)

    def test_gitleaks_detects_fake_token_dir_and_git(self):
        gl = TOOLS / "gitleaks" / "gitleaks"
        report = self.fx / "gl.json"
        res = run([gl, "dir", self.fx, "-r", report, "-f", "json",
                   "--no-banner", "--no-color"])
        self.assertEqual(res.returncode, 1, "gitleaks debe salir 1 con leaks")
        findings = json.loads(report.read_text())
        self.assertTrue(any(f["RuleID"] == "github-pat" for f in findings))
        report2 = self.fx / "gl2.json"
        res = run([gl, "git", self.fx / "gitrepo", "-r", report2, "-f", "json",
                   "--no-banner", "--no-color"])
        self.assertEqual(res.returncode, 1, "gitleaks git debe salir 1 con leaks")
        findings = json.loads(report2.read_text())
        self.assertTrue(any(f["RuleID"] == "github-pat" for f in findings))

    def test_gitleaks_clean_dir_no_leak(self):
        gl = TOOLS / "gitleaks" / "gitleaks"
        clean = self.fx / "onlyclean"
        clean.mkdir()
        (clean / "clean.txt").write_text("nada sospechoso\n")
        res = run([gl, "dir", clean, "--no-banner", "--no-color"])
        self.assertEqual(res.returncode, 0, "sin leaks debe salir 0")

    # ---------- Semgrep ----------
    def test_semgrep_version(self):
        sg = VENV_BIN / "semgrep"
        self.assertTrue(sg.is_file(), "falta .venv/bin/semgrep")
        res = run([sg, "--version"])
        self.assertIn("1.188.0", res.stdout + res.stderr)

    def test_semgrep_detects_eval_and_aws_pattern(self):
        sg = VENV_BIN / "semgrep"
        cfg = TOOLS / "rules" / "sentinel-semgrep.yaml"
        out = self.fx / "semgrep.json"
        res = run([sg, "--config", cfg, "--json", "--quiet", "-o", out, self.fx])
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        data = json.loads(out.read_text())
        ids = {r["check_id"] for r in data["results"]}
        self.assertIn("tools.rules.sentinel-js-eval", ids)
        self.assertIn("tools.rules.sentinel-aws-key", ids)

    def test_semgrep_clean_file_no_results(self):
        sg = VENV_BIN / "semgrep"
        cfg = TOOLS / "rules" / "sentinel-semgrep.yaml"
        out = self.fx / "semgrep-clean.json"
        res = run([sg, "--config", cfg, "--json", "--quiet", "-o", out,
                   self.fx / "clean.txt"])
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        data = json.loads(out.read_text())
        self.assertEqual(data["results"], [])

    # ---------- Trivy ----------
    def test_trivy_version(self):
        tr = TOOLS / "trivy" / "trivy"
        self.assertTrue(tr.is_file(), "falta tools/trivy/trivy")
        res = run([tr, "--version"])
        self.assertIn("0.77.0", res.stdout + res.stderr)

    def test_trivy_secret_detects_fake_token(self):
        tr = TOOLS / "trivy" / "trivy"
        out = self.fx / "trivy-secret.json"
        res = run([tr, "fs", "--scanners", "secret", "--skip-db-update",
                   "--skip-java-db-update", "--format", "json", "-o", out, self.fx])
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        data = json.loads(out.read_text())
        rules = [s.get("RuleID") for r in data.get("Results", [])
                 for s in r.get("Secrets", [])]
        self.assertIn("github-pat", rules)

    def test_trivy_vuln_needs_db(self):
        """CVE de dependencias: exige la DB descargada; si no esta, skip.

        La DB se descarga en la primera ejecucion desde el origen oficial.
        Sin DB no se inventa ningun resultado de vulnerabilidades.
        """
        tr = TOOLS / "trivy" / "trivy"
        cache = Path(os.path.expanduser("~/.cache/trivy/db"))
        if not (cache / "trivy.db").exists() and not (cache / "metadata.json").exists():
            self.skipTest("DB de vulnerabilidades de Trivy no descargada aun; "
                          "sin DB no se pueden comprobar CVE (ver MANIFIESTO).")
        out = self.fx / "trivy-vuln.json"
        res = run([tr, "fs", "--scanners", "vuln", "--skip-db-update",
                   "--skip-java-db-update", "--format", "json", "-o", out,
                   self.fx / "nodeproj"])
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        data = json.loads(out.read_text())
        # lodash 4.17.20 tiene CVE conocidas; si la DB esta al dia debe
        # aparecer al menos una vulnerabilidad.
        vulns = [v for r in data.get("Results", [])
                 for v in r.get("Vulnerabilities", [])]
        self.assertTrue(len(vulns) > 0,
                        "se esperaba >= 1 CVE para lodash 4.17.20")

    # ---------- ClamAV (PENDIENTE) ----------
    def test_clamav_pending_or_operational(self):
        """ClamAV: PENDIENTE hasta tener binario >= 1.5.5.

        Si el binario existe, debe ser >= 1.5.5 y detectar EICAR.
        Si no existe, el manifiesto debe registrarlo como PENDIENTE.
        """
        clamscan = TOOLS / "clamav" / "bin" / "clamscan"
        if not clamscan.is_file():
            text = MANIFEST.read_text()
            self.assertIn("ClamAV", text)
            self.assertIn("PENDIENTE", text)
            self.skipTest("ClamAV PENDIENTE: sin binario >= 1.5.5 en esta "
                          "maquina (apt max 1.5.4; compilacion desde fuente "
                          "no completada). Ver tools/clamav/README.md.")
        res = run([clamscan, "--version"])
        self.assertIn("1.5.5", res.stdout + res.stderr)
        db = TOOLS / "clamav" / "db"
        res = run([clamscan, f"--database={db}", "--no-summary",
                   self.fx / "eicar.txt"])
        self.assertIn("Eicar-Signature", res.stdout + res.stderr)
        res = run([clamscan, f"--database={db}", "--no-summary",
                   self.fx / "clean.txt"])
        self.assertNotIn("FOUND", res.stdout + res.stderr)

    # ---------- Manifiesto ----------
    def test_manifest_lists_all_engines(self):
        self.assertTrue(MANIFEST.is_file(), "falta MANIFIESTO-HERRAMIENTAS.md")
        text = MANIFEST.read_text()
        for motor in ("YARA-X", "ClamAV", "Semgrep", "Gitleaks", "Trivy"):
            self.assertIn(motor, text, f"el manifiesto no lista {motor}")
        for version in ("1.25.0", "1.188.0", "8.30.1", "0.77.0"):
            self.assertIn(version, text, f"el manifiesto no registra {version}")
        self.assertIn("OPERATIVO", text)
        self.assertIn("PENDIENTE", text)


if __name__ == "__main__":
    unittest.main()
