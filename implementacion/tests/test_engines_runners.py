"""Pruebas de los runners de motores Blue Team (Fase 2).

Los motores reales los instala otro agente en implementacion/tools/;
aquí se usan binarios FALSOS (scripts locales) que imitan la salida de
cada motor sobre los fixtures sintéticos de tests/fixtures_fase2/.
Ninguna prueba toca la red ni ningún sistema real.
"""
import json
import os
import shutil
import stat
import unittest
from pathlib import Path

from helpers import SentinelTestCase
from sentinel import engines

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures_fase2"
OUTPUTS = FIXTURES / "outputs"

FAKE_CLAMSCAN = '''#!/usr/bin/env python3
import sys
from pathlib import Path
if "--version" in sys.argv:
    print("ClamAV 1.5.5/27000/Mon Jan 1 00:00:00 2024")
    sys.exit(0)
target = Path(sys.argv[-1])
found = False
for p in sorted(target.rglob("*")):
    if p.is_file():
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        if "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in text:
            print(f"{p}: Eicar-Test-Signature FOUND")
            found = True
sys.exit(1 if found else 0)
'''

FAKE_YR = '''#!/usr/bin/env python3
import sys
from pathlib import Path
if "--version" in sys.argv:
    print("yr 1.25.0")
    sys.exit(0)
target = Path(sys.argv[-1])
for p in sorted(target.rglob("*")):
    if p.is_file():
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        if "eval($_GET" in text:
            print(f"webshell_php {p}")
sys.exit(0)
'''

FAKE_SEMGREP = '''#!/usr/bin/env python3
import sys, json
from pathlib import Path
if "--version" in sys.argv:
    print("1.188.0")
    sys.exit(0)
target = Path(sys.argv[-1])
results = []
for p in sorted(target.rglob("*.js")):
    try:
        lines = p.read_text(errors="ignore").splitlines()
    except OSError:
        continue
    for i, line in enumerate(lines, 1):
        if "eval(" in line:
            results.append({"check_id": "javascript.lang.security.audit.eval-detected",
                            "path": str(p), "start": {"line": i, "col": 1},
                            "end": {"line": i, "col": 10},
                            "extra": {"message": "eval() detectado",
                                      "severity": "WARNING"}})
print(json.dumps({"results": results}))
sys.exit(0)
'''

FAKE_GITLEAKS = '''#!/usr/bin/env python3
import sys, json
from pathlib import Path
if sys.argv[1:2] == ["version"]:
    print("v8.30.1")
    sys.exit(0)
args = sys.argv[1:]
report = args[args.index("--report-path") + 1]
source = args[args.index("--source") + 1]
findings = []
for p in sorted(Path(source).rglob("*")):
    if p.is_file():
        try:
            lines = p.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            if "AKIAIOSFODNN7EXAMPLE" in line:
                findings.append({"RuleID": "aws-access-key", "File": str(p),
                                 "StartLine": i, "EndLine": i,
                                 "Secret": "AKIAIOSFODNN7EXAMPLE", "Commit": ""})
Path(report).write_text(json.dumps(findings))
sys.exit(1 if findings else 0)
'''

FAKE_TRIVY = '''#!/usr/bin/env python3
import sys, json
from pathlib import Path
if "--version" in sys.argv:
    print("Version: 0.77.0")
    sys.exit(0)
args = sys.argv[1:]
out = args[args.index("--output") + 1]
target = Path(args[-1])
data = {"Results": []}
if (target / "package.json").exists():
    data["Results"].append({"Target": "package.json", "Class": "lang-pkgs",
        "Type": "npm",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2020-8203",
                             "PkgName": "lodash", "InstalledVersion": "4.17.20",
                             "FixedVersion": "4.17.21", "Severity": "HIGH",
                             "Title": "Prototype Pollution in lodash"}],
        "Secrets": [], "Misconfigurations": []})
Path(out).write_text(json.dumps(data))
sys.exit(0)
'''

FAKES = {
    "clamscan": FAKE_CLAMSCAN,
    "yr": FAKE_YR,
    "semgrep": FAKE_SEMGREP,
    "gitleaks": FAKE_GITLEAKS,
    "trivy": FAKE_TRIVY,
}


class EngineRunners(SentinelTestCase):
    def setUp(self):
        super().setUp()
        self.tools = Path(self.tmp.name) / "tools"
        self.tools.mkdir()
        self.empty_tools = Path(self.tmp.name) / "tools-vacio"
        self.empty_tools.mkdir()
        for name, script in FAKES.items():
            p = self.tools / name
            p.write_text(script, encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.yara_rules = Path(self.tmp.name) / "yara-rules"
        self.yara_rules.mkdir()
        (self.yara_rules / "webshells.yar").write_text(
            'rule webshell_php { strings: $a = "eval($_GET" condition: $a }\n')
        self.semgrep_rules = Path(self.tmp.name) / "semgrep-rules"
        self.semgrep_rules.mkdir()
        (self.semgrep_rules / "js.yaml").write_text("rules: []\n")
        # Objetivo de los runners: solo los archivos de nivel superior
        # (sin outputs/, cuyas muestras JSON contienen el secreto de ejemplo).
        self.target = Path(self.tmp.name) / "objetivo"
        self.target.mkdir()
        for f in FIXTURES.iterdir():
            if f.is_file():
                shutil.copy(f, self.target / f.name)

    def test_locate_missing_engine(self):
        self.assertIsNone(engines.locate_tool("ClamAV", tools_dir=self.empty_tools))

    def test_runner_no_engine_motor_no_disponible(self):
        result = engines.run_engine("ClamAV", self.target, tools_dir=self.empty_tools)
        self.assertEqual(result["estado"], "MOTOR_NO_DISPONIBLE")
        self.assertEqual(result["hallazgos"], [])
        self.assertIsNone(result["version"])

    def test_runner_wazuh_no_disponible(self):
        result = engines.run_engine("Wazuh", self.target, tools_dir=self.tools)
        self.assertEqual(result["estado"], "MOTOR_NO_DISPONIBLE")
        self.assertIn("Fase 6", result["mensaje"])

    def test_runner_clamav_detects_eicar(self):
        result = engines.run_engine("ClamAV", self.target, tools_dir=self.tools)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["version"], "1.5.5")
        self.assertTrue(result["version_ok"])
        self.assertEqual(len(result["hallazgos"]), 1)
        f = result["hallazgos"][0]
        self.assertEqual(f["tipo"], "CODIGO_SOSPECHOSO")
        self.assertEqual(f["matriz_id"], "BD-28")
        self.assertTrue(f["archivo"].endswith("eicar.txt"))
        self.assertEqual(f["regla_firma"], "Eicar-Test-Signature")

    def test_runner_clamav_clean_no_findings(self):
        clean = Path(self.tmp.name) / "limpio"
        clean.mkdir()
        shutil.copy(FIXTURES / "clean.js", clean / "clean.js")
        result = engines.run_engine("ClamAV", clean, tools_dir=self.tools)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["hallazgos"], [])

    def test_runner_yarax_detects_webshell(self):
        result = engines.run_engine("YARA-X", self.target, tools_dir=self.tools,
                                    rules_path=self.yara_rules)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["version"], "1.25.0")
        self.assertEqual(len(result["hallazgos"]), 1)
        f = result["hallazgos"][0]
        self.assertEqual(f["tipo"], "WEBSHELL")
        self.assertEqual(f["matriz_id"], "BD-01")
        self.assertTrue(f["archivo"].endswith("webshell_test.php"))

    def test_runner_yarax_without_rules_errors(self):
        result = engines.run_engine("YARA-X", self.target, tools_dir=self.tools)
        self.assertEqual(result["estado"], "ERROR")
        self.assertIn("Reglas YARA", result["mensaje"])

    def test_runner_semgrep_detects_eval(self):
        result = engines.run_engine("Semgrep", self.target, tools_dir=self.tools,
                                    rules_path=self.semgrep_rules)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["version"], "1.188.0")
        self.assertEqual(len(result["hallazgos"]), 1)
        f = result["hallazgos"][0]
        self.assertEqual(f["tipo"], "CODIGO_SOSPECHOSO")
        self.assertEqual(f["matriz_id"], "BD-04")
        self.assertTrue(f["archivo"].endswith("eval_test.js"))

    def test_runner_gitleaks_redacts_secret(self):
        result = engines.run_engine("Gitleaks", self.target, tools_dir=self.tools)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["version"], "8.30.1")
        self.assertEqual(len(result["hallazgos"]), 1)
        f = result["hallazgos"][0]
        self.assertEqual(f["tipo"], "SECRETO_EXPUESTO")
        self.assertEqual(f["matriz_id"], "BD-16")
        self.assertEqual(f["secreto"]["muestra_redactada"], "AKIA…MPLE")
        # El valor completo no aparece en NINGUNA parte del resultado.
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(result, ensure_ascii=False))

    def test_runner_trivy_cve(self):
        result = engines.run_engine("Trivy", self.target, tools_dir=self.tools)
        self.assertEqual(result["estado"], "OK")
        self.assertEqual(result["version"], "0.77.0")
        self.assertEqual(len(result["hallazgos"]), 1)
        f = result["hallazgos"][0]
        self.assertEqual(f["tipo"], "DEPENDENCIA_VULNERABLE")
        self.assertEqual(f["matriz_id"], "BD-22")
        self.assertEqual(f["regla_firma"], "CVE-2020-8203")
        self.assertEqual(f["gravedad"], "ALTA")

    def test_version_mismatch_flagged(self):
        viejo = Path(self.tmp.name) / "tools-viejo"
        viejo.mkdir()
        p = viejo / "clamscan"
        p.write_text(FAKE_CLAMSCAN.replace("ClamAV 1.5.5", "ClamAV 1.4.0"))
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        result = engines.run_engine("ClamAV", self.target, tools_dir=viejo)
        self.assertEqual(result["version"], "1.4.0")
        self.assertFalse(result["version_ok"])

    def test_sync_motores(self):
        rows = engines.sync_motores(self.conn, tools_dir=self.tools)
        by_name = {r["nombre"]: r for r in rows}
        self.assertEqual(by_name["ClamAV"]["estado"], "EN_LINEA")
        self.assertEqual(by_name["YARA-X"]["estado"], "EN_LINEA")
        self.assertEqual(by_name["Gitleaks"]["estado"], "EN_LINEA")
        self.assertEqual(by_name["Trivy"]["estado"], "EN_LINEA")
        self.assertEqual(by_name["Semgrep"]["estado"], "EN_LINEA")
        self.assertEqual(by_name["Wazuh"]["estado"], "DESACTIVADO")
        self.assertEqual(by_name["YARA-X"]["version_fijada"], "1.25.0")
        # Sin herramientas instaladas: FUERA_DE_LINEA.
        rows2 = engines.sync_motores(self.conn, tools_dir=self.empty_tools)
        by_name2 = {r["nombre"]: r for r in rows2}
        self.assertEqual(by_name2["ClamAV"]["estado"], "FUERA_DE_LINEA")


class EngineParsers(unittest.TestCase):
    def test_parse_gitleaks_sample(self):
        data = json.loads((OUTPUTS / "gitleaks-sample.json").read_text())
        findings = engines.parse_gitleaks_json(data, "8.30.1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tipo"], "SECRETO_EXPUESTO")
        self.assertEqual(findings[0]["secreto"]["muestra_redactada"], "AKIA…MPLE")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE",
                         json.dumps(findings, ensure_ascii=False))

    def test_parse_trivy_sample(self):
        data = json.loads((OUTPUTS / "trivy-sample.json").read_text())
        findings = engines.parse_trivy_json(data, "0.77.0")
        tipos = [f["tipo"] for f in findings]
        self.assertIn("DEPENDENCIA_VULNERABLE", tipos)
        self.assertIn("SECRETO_EXPUESTO", tipos)
        self.assertIn("MISCONFIGURACION", tipos)
        cve = next(f for f in findings if f["tipo"] == "DEPENDENCIA_VULNERABLE")
        self.assertEqual(cve["regla_firma"], "CVE-2020-8203")
        self.assertEqual(cve["gravedad"], "ALTA")
        sec = next(f for f in findings if f["tipo"] == "SECRETO_EXPUESTO")
        self.assertEqual(sec["secreto"]["muestra_redactada"], "AKIA…MPLE")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE",
                         json.dumps(findings, ensure_ascii=False))

    def test_parse_semgrep_sample(self):
        data = json.loads((OUTPUTS / "semgrep-sample.json").read_text())
        findings = engines.parse_semgrep_json(data, "1.188.0")
        self.assertEqual(len(findings), 2)
        eval_f = next(f for f in findings if "eval" in (f["regla_firma"] or ""))
        self.assertEqual(eval_f["matriz_id"], "BD-04")
        exfil = next(f for f in findings if "fetch" in (f["regla_firma"] or ""))
        self.assertEqual(exfil["matriz_id"], "BD-07")
        self.assertEqual(exfil["gravedad"], "ALTA")

    def test_parse_yarax_and_clamav_text(self):
        y = engines.parse_yarax_output("webshell_php /copia/webshell_test.php\n"
                                       "malware_generic /copia/x.bin\n", "1.25.0")
        self.assertEqual(y[0]["tipo"], "WEBSHELL")
        self.assertEqual(y[1]["tipo"], "CODIGO_SOSPECHOSO")
        c = engines.parse_clamav_output(
            "/copia/eicar.txt: Eicar-Test-Signature FOUND\n"
            "/copia/limpio.txt: OK\n", "1.5.5")
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0]["regla_firma"], "Eicar-Test-Signature")

    def test_redact_secret_value(self):
        muestra, digest = engines.redact_secret_value("AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(muestra, "AKIA…MPLE")
        import hashlib
        self.assertEqual(digest, hashlib.sha256(b"AKIAIOSFODNN7EXAMPLE").hexdigest())
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", muestra)

    def test_redact_output_json(self):
        data = {"Results": [{"Secrets": [{"RuleID": "x", "Secret": "AKIAIOSFODNN7EXAMPLE"}]}]}
        red = engines.redact_output_json(data)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(red))
        self.assertEqual(red["Results"][0]["Secrets"][0]["Secret"], "AKIA…MPLE")


if __name__ == "__main__":
    unittest.main()
