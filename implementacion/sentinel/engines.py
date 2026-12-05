"""Runners de motores Blue Team (doc 08 §4; doc 13; doc 14 entregables 2.2–2.6).

Cada runner localiza su binario a través del manifiesto de herramientas
(`implementacion/MANIFIESTO-HERRAMIENTAS.md`, lo instala otro agente) o,
si aún no existe, buscando en `implementacion/tools/`. Los runners invocan
el binario con la copia auditada como DATO: solo lectura, nunca ejecutan
archivos sospechosos ni código de la copia.

Salida normalizada (doc 13 §4): herramienta, versión real, versión fijada,
objetivo, hallazgos (tipo, matriz BD-XX, ubicación, fragmento redactado),
duración y código de salida. Si el motor no está instalado, el resultado
es estructurado ``MOTOR_NO_DISPONIBLE``: nunca se inventan detecciones.

Wazuh NO se instala en esta fase (componente de la Fase 6, doc 14 §8.2);
su runner queda registrado como DESACTIVADO. Hydra NO se integra aquí
(Fases 4/5, DC-02).
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

from . import config

# Versiones fijadas (doc 13 §2). Nunca tags flotantes.
ENGINE_SPECS = {
    "YARA-X": {
        "binarios": ["yr", "yara-x"],
        "version_fijada": "1.25.0",
        "categoria": "FIRMAS",
        "version_args": ["--version"],
    },
    "ClamAV": {
        "binarios": ["clamscan"],
        "version_fijada": "1.5.5",
        "categoria": "MALWARE",
        "version_args": ["--version"],
    },
    "Semgrep": {
        "binarios": ["semgrep"],
        "version_fijada": "1.188.0",
        "categoria": "SAST",
        "version_args": ["--version"],
    },
    "Gitleaks": {
        "binarios": ["gitleaks"],
        "version_fijada": "v8.30.1",
        "categoria": "SECRETOS",
        "version_args": ["version"],
    },
    "Trivy": {
        "binarios": ["trivy"],
        "version_fijada": "v0.77.0",
        "categoria": "DEPENDENCIAS",
        "version_args": ["--version"],
    },
    "Wazuh": {
        "binarios": [],
        "version_fijada": "4.14.11",
        "categoria": "SIEM",
        "version_args": [],
    },
}

# Directorios de reglas por defecto dentro de tools/ (los instala otro agente).
DEFAULT_RULES_DIRS = {
    "YARA-X": ["yara-rules", "rules"],
    "Semgrep": ["semgrep-rules", "rules"],
}

_VERSION_RE = re.compile(r"v?(\d+\.\d+\.\d+)")
_AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                             re.DOTALL)
# Claves de JSON que nunca se guardan en claro (doc 12 §3.6, lab 06 §2).
# Comparación insensible a mayúsculas: Gitleaks usa "Secret", Trivy "Match".
SECRET_JSON_KEYS = {"secret", "value", "token", "password", "api_key", "apikey", "match"}


def default_tools_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "tools"


def default_manifest_path() -> Path:
    return Path(__file__).resolve().parent.parent / "MANIFIESTO-HERRAMIENTAS.md"


def _manifest_entries(manifest_path: Path | None) -> dict[str, Path]:
    """Lee el manifiesto de herramientas (formato tolerante: tabla Markdown
    o líneas `NOMBRE = ruta`). Devuelve {binario: ruta} solo de rutas que
    existen. Si el manifiesto no existe, devuelve {} (el llamador usa
    tools/ como fallback)."""
    found: dict[str, Path] = {}
    if manifest_path is None:
        manifest_path = default_manifest_path()
    if not Path(manifest_path).exists():
        return found
    for line in Path(manifest_path).read_text(encoding="utf-8").splitlines():
        for spec_name, spec in ENGINE_SPECS.items():
            for binary in spec["binarios"]:
                if binary not in line:
                    continue
                for token in re.split(r"[|,\s=]+", line):
                    token = token.strip().strip("`\"'")
                    if not token or "/" not in token and "\\" not in token:
                        continue
                    p = Path(token)
                    if p.is_file():
                        found[binary] = p
    return found


def locate_tool(engine: str, *, tools_dir: Path | None = None,
                manifest_path: Path | None = None) -> Path | None:
    """Localiza el binario de un motor.

    Precedencia (Fase 2, corrección del coordinador 2026-12-04): un
    ``tools_dir`` explícito es un ámbito aislado y gana al manifiesto —
    sin él, una llamada con un directorio de herramientas de prueba
    encontraría silenciosamente los binarios reales del manifiesto.
    Sin ``tools_dir`` explícito: primero el manifiesto, luego
    ``implementacion/tools/``. Devuelve None si no está instalado."""
    spec = ENGINE_SPECS.get(engine)
    if spec is None:
        raise ValueError(f"Motor desconocido: {engine}")
    if tools_dir is not None:
        base = Path(tools_dir)
        for binary in spec["binarios"]:
            candidate = base / binary
            if candidate.is_file():
                return candidate
            # Subdirectorio por herramienta (tools/yara-x/yr, ...).
            for sub in base.iterdir() if base.is_dir() else []:
                if sub.is_dir():
                    candidate = sub / binary
                    if candidate.is_file():
                        return candidate
                    # Instalación con prefijo estándar (tools/clamav/bin/clamscan).
                    candidate = sub / "bin" / binary
                    if candidate.is_file():
                        return candidate
        return None
    entries = _manifest_entries(manifest_path)
    for binary in spec["binarios"]:
        if binary in entries:
            return entries[binary]
    base = default_tools_dir()
    for binary in spec["binarios"]:
        candidate = base / binary
        if candidate.is_file():
            return candidate
        # Subdirectorio por herramienta (tools/yara-x/yr, ...).
        for sub in base.iterdir() if base.is_dir() else []:
            if sub.is_dir():
                candidate = sub / binary
                if candidate.is_file():
                    return candidate
                # Instalación con prefijo estándar (tools/clamav/bin/clamscan).
                candidate = sub / "bin" / binary
                if candidate.is_file():
                    return candidate
    return None


def tool_version(binary: Path, engine: str, timeout: int = 30) -> str | None:
    """Versión real del binario (`--version` / `version`). None si no se
    puede determinar; nunca inventa una versión."""
    spec = ENGINE_SPECS[engine]
    if not spec["version_args"]:
        return None
    try:
        proc = subprocess.run([str(binary), *spec["version_args"]],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (proc.stdout or "") + (proc.stderr or "")
    m = _VERSION_RE.search(text)
    return m.group(1) if m else None


# ---------------------------------------------------------------- redacción

def redact_secret_value(value: str) -> tuple[str, str]:
    """Muestra redactada `<PRIM>…<ULTI>` + SHA-256 del valor completo.
    El valor completo nunca sale de esta función."""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    if len(value) >= 8:
        muestra = f"{value[:4]}…{value[-4:]}"
    elif len(value) >= 4:
        muestra = f"{value[:2]}…{value[-2:]}"
    else:
        muestra = "…"
    return muestra, digest


def redact_text(text: str) -> str:
    """Redacta patrones de secretos conocidos en texto libre (salidas de
    herramientas antes de archivarlas)."""
    text = _AWS_KEY_RE.sub(lambda m: redact_secret_value(m.group(0))[0], text)
    text = _PRIVATE_KEY_RE.sub("[CLAVE PRIVADA REDACTADA]", text)
    return text


def redact_output_json(obj):
    """Redacta valores de secreto en una estructura JSON (Gitleaks/Trivy)
    antes de archivarla en 01-analisis/. Devuelve una copia redactada."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in SECRET_JSON_KEYS and isinstance(v, str) and len(v) > 4:
                out[k] = redact_secret_value(v)[0]
            else:
                out[k] = redact_output_json(v)
        return out
    if isinstance(obj, list):
        return [redact_output_json(v) for v in obj]
    return obj


# ------------------------------------------------------- normalización

def _finding(*, herramienta: str, version: str | None, tipo: str, matriz_id: str,
             archivo: str, lineas: str | None = None, fragmento: str | None = None,
             regla_firma: str | None = None, gravedad: str = "MEDIA",
             confianza: str = "MEDIA", secreto: dict | None = None) -> dict:
    return {
        "herramienta": herramienta,
        "version_herramienta": version,
        "tipo": tipo,
        "matriz_id": matriz_id,
        "archivo": archivo,
        "lineas": lineas,
        "fragmento": fragmento,
        "regla_firma": regla_firma,
        "gravedad": gravedad,
        "confianza": confianza,  # nunca ALTA por la herramienta sola (doc 13 §4)
        "secreto": secreto,
    }


# Mapeo autoritativo regla YARA-X → BD (doc 09 §3; la clasificación BH
# de Fase 3 lo confirma contra el catálogo). Reglas no listadas: heurística
# anterior (webshell → BD-01, resto → BD-28).
_YARA_RULE_TO_BD = {
    "SENTINEL_Webshell_PHP_Eval": "BD-01",
    "SENTINEL_Webshell_JS_Eval": "BD-01",
    "SENTINEL_Obfuscation_Base64Eval": "BD-02",
    "SENTINEL_Persistence_Cron_Startup": "BD-13",
    "SENTINEL_Secret_AWS_Example_Pattern": "BD-16",
    "SENTINEL_Miner_CoinHive": "BD-09",
}
_BD_MATRIZ_RE = re.compile(r"BD-\d{2}")


def parse_yarax_output(text: str, version: str | None) -> list[dict]:
    """Salida de `yr scan`: una línea por coincidencia, `REGLA ruta`."""
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        regla, archivo = parts
        matriz = _YARA_RULE_TO_BD.get(regla)
        if matriz is None:
            es_webshell = "webshell" in regla.lower()
            matriz = "BD-01" if es_webshell else "BD-28"
        tipo = ("WEBSHELL" if matriz == "BD-01"
                else "SECRETO_EXPUESTO" if matriz == "BD-16"
                else "CODIGO_SOSPECHOSO")
        findings.append(_finding(
            herramienta="YARA-X", version=version,
            tipo=tipo, matriz_id=matriz,
            archivo=archivo, regla_firma=regla, gravedad="ALTA"))
    return findings


def parse_clamav_output(text: str, version: str | None) -> list[dict]:
    """Salida de `clamscan -r --no-summary`: `ruta: FIRMA FOUND`."""
    findings = []
    for line in text.splitlines():
        if "FOUND" not in line:
            continue
        archivo, _, firma = line.partition(": ")
        firma = firma.replace(" FOUND", "").strip()
        es_webshell = "webshell" in firma.lower() or "php" in firma.lower()
        findings.append(_finding(
            herramienta="ClamAV", version=version,
            tipo="WEBSHELL" if es_webshell else "CODIGO_SOSPECHOSO",
            matriz_id="BD-01" if es_webshell else "BD-28",
            archivo=archivo.strip(), regla_firma=firma, gravedad="MEDIA"))
    return findings


def parse_semgrep_json(data: dict, version: str | None) -> list[dict]:
    """Salida SARIF/JSON de Semgrep: `results[]` con regla, archivo y líneas.

    Fase 3: la regla propia lleva su BD en `extra.metadata.bd_matriz`
    (ver tools/rules/sentinel-semgrep.yaml); esa es la primera fuente.
    Sin metadato, la heurística por nombre de regla (compatibilidad con
    salidas de muestras y binarios falsos de las pruebas)."""
    findings = []
    for r in data.get("results", []):
        regla = r.get("check_id", "")
        path = r.get("path", "")
        start = r.get("start", {})
        lineas = str(start.get("line", "")) if start else None
        extra = r.get("extra", {}) or {}
        mensaje = extra.get("message", "")
        metadata = extra.get("metadata") or {}
        regla_lower = regla.lower()
        bd_matriz = metadata.get("bd_matriz")
        if isinstance(bd_matriz, str) and _BD_MATRIZ_RE.fullmatch(bd_matriz):
            matriz = bd_matriz
            tipo_meta = metadata.get("bd_tipo")
            if tipo_meta in ("WEBSHELL", "SECRETO_EXPUESTO", "CODIGO_SOSPECHOSO",
                             "DEPENDENCIA_VULNERABLE", "MISCONFIGURACION",
                             "ACCESO_NO_AUTORIZADO", "ARCHIVO_MODIFICADO",
                             "BACKDOOR", "OTRO"):
                tipo = tipo_meta
            elif matriz == "BD-16":
                tipo = "SECRETO_EXPUESTO"
            else:
                tipo = "CODIGO_SOSPECHOSO"
            gravedad = "CRITICA" if matriz in ("BD-01", "BD-06", "BD-07", "BD-11",
                                                "BD-12", "BD-16", "BD-17", "BD-18",
                                                "BD-19", "BD-21", "BD-24") else "ALTA"
        elif "secret" in regla_lower or "credential" in regla_lower or "aws-key" in regla_lower:
            tipo, gravedad, matriz = "SECRETO_EXPUESTO", "ALTA", "BD-16"
        elif "sw-fetch" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "ALTA", "BD-14"
        elif "exfil" in regla_lower or "fetch" in regla_lower or "axios" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "ALTA", "BD-07"
        elif "redirect" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "ALTA", "BD-10"
        elif "encoded-url" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "ALTA", "BD-08"
        elif "eval" in regla_lower or "function" in regla_lower or "settimeout" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "MEDIA", "BD-04"
        elif "obfuscat" in regla_lower or "base64" in regla_lower:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "MEDIA", "BD-02"
        else:
            tipo, gravedad, matriz = "CODIGO_SOSPECHOSO", "MEDIA", "BD-03"
        findings.append(_finding(
            herramienta="Semgrep", version=version, tipo=tipo, matriz_id=matriz,
            archivo=path, lineas=lineas, fragmento=mensaje or None,
            regla_firma=regla, gravedad=gravedad))
    return findings


def parse_gitleaks_json(data, version: str | None) -> list[dict]:
    """Salida JSON de Gitleaks: un hallazgo por secreto. El valor nunca se
    guarda: solo muestra redactada + hash."""
    if isinstance(data, dict):
        data = data.get("findings", data.get("leaks", []))
    findings = []
    for f in data or []:
        secreto_valor = f.get("Secret", "") or ""
        muestra, digest = redact_secret_value(secreto_valor) if secreto_valor else ("…", "")
        findings.append(_finding(
            herramienta="Gitleaks", version=version,
            tipo="SECRETO_EXPUESTO", matriz_id="BD-17" if f.get("Commit") else "BD-16",
            archivo=f.get("File", ""), lineas=str(f.get("StartLine", "")) or None,
            fragmento=f"Regla {f.get('RuleID', '')}: secreto redactado {muestra}",
            regla_firma=f.get("RuleID", ""), gravedad="ALTA",
            secreto={"tipo_secreto": (f.get("RuleID") or "SECRETO").upper(),
                     "muestra_redactada": muestra, "sha256_valor": digest,
                     "regla": f.get("RuleID", "")}))
    return findings


def _cvss_to_gravedad(severity: str) -> str:
    return {"CRITICAL": "CRITICA", "HIGH": "ALTA", "MEDIUM": "MEDIA",
            "LOW": "BAJA", "UNKNOWN": "INFORMATIVA"}.get(
                (severity or "").upper(), "MEDIA")


def parse_trivy_json(data: dict, version: str | None) -> list[dict]:
    """Salida JSON de `trivy fs`: SBOM/CVE (Results[].Vulnerabilities),
    secretos (Results[].Secrets) y misconfigs (Results[].Misconfigurations)."""
    findings = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append(_finding(
                herramienta="Trivy", version=version,
                tipo="DEPENDENCIA_VULNERABLE", matriz_id="BD-22",
                archivo=target,
                fragmento=f"{vuln.get('PkgName', '')} {vuln.get('InstalledVersion', '')}: "
                          f"{vuln.get('VulnerabilityID', '')} — {vuln.get('Title', '')}",
                regla_firma=vuln.get("VulnerabilityID", ""),
                gravedad=_cvss_to_gravedad(vuln.get("Severity", ""))))
        for secret in result.get("Secrets", []) or []:
            valor = secret.get("Match", "") or ""
            muestra, digest = redact_secret_value(valor) if valor else ("…", "")
            findings.append(_finding(
                herramienta="Trivy", version=version,
                tipo="SECRETO_EXPUESTO", matriz_id="BD-16",
                archivo=target, lineas=str(secret.get("StartLine", "")) or None,
                fragmento=f"Regla {secret.get('RuleID', '')}: secreto redactado {muestra}",
                regla_firma=secret.get("RuleID", ""), gravedad="ALTA",
                secreto={"tipo_secreto": (secret.get("RuleID") or "SECRETO").upper(),
                         "muestra_redactada": muestra, "sha256_valor": digest,
                         "regla": secret.get("RuleID", "")}))
        for misc in result.get("Misconfigurations", []) or []:
            findings.append(_finding(
                herramienta="Trivy", version=version,
                tipo="MISCONFIGURACION", matriz_id="BD-29",
                archivo=target,
                fragmento=f"{misc.get('ID', '')}: {misc.get('Title', '')}",
                regla_firma=misc.get("ID", ""),
                gravedad=_cvss_to_gravedad(misc.get("Severity", ""))))
    return findings


# ---------------------------------------------------------------- runners

def _base_result(engine: str, target: str, version: str | None) -> dict:
    return {
        "motor": engine,
        "version": version,
        "version_fijada": ENGINE_SPECS[engine]["version_fijada"],
        "version_ok": (version is not None and
                       version.lstrip("v") == ENGINE_SPECS[engine]["version_fijada"].lstrip("v")),
        "objetivo": str(target),
        "estado": "OK",
        "hallazgos": [],
        "duracion_s": 0.0,
        "codigo_salida": None,
        "salida_bruta": "",
        "mensaje": "",
    }


def _run(binary: Path, args: list[str], timeout: int) -> tuple[int | None, str, str, float]:
    inicio = time.monotonic()
    try:
        proc = subprocess.run([str(binary), *args], capture_output=True,
                              text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or "", time.monotonic() - inicio
    except subprocess.TimeoutExpired:
        return None, "", "tiempo agotado", time.monotonic() - inicio
    except OSError as e:
        return None, "", str(e), time.monotonic() - inicio


def _default_rules(engine: str, tools_dir: Path | None) -> Path | None:
    base = Path(tools_dir) if tools_dir is not None else default_tools_dir()
    for name in DEFAULT_RULES_DIRS.get(engine, []):
        candidate = base / name
        if candidate.exists():
            return candidate
    return None


def run_engine(engine: str, target: str | Path, *, tools_dir: Path | None = None,
               manifest_path: Path | None = None, rules_path: Path | None = None,
               timeout: int = 300) -> dict:
    """Ejecuta un motor sobre la copia auditada (solo lectura) y devuelve el
    resultado normalizado. Sin binario → MOTOR_NO_DISPONIBLE."""
    target = Path(target)
    if engine not in ENGINE_SPECS:
        raise ValueError(f"Motor desconocido: {engine}")
    if engine == "Wazuh":
        result = _base_result(engine, target, None)
        result.update(estado="MOTOR_NO_DISPONIBLE",
                      mensaje="Wazuh no se instala en esta fase (componente de la Fase 6).")
        return result
    binary = locate_tool(engine, tools_dir=tools_dir, manifest_path=manifest_path)
    version = tool_version(binary, engine) if binary else None
    result = _base_result(engine, target, version)
    if binary is None:
        result.update(estado="MOTOR_NO_DISPONIBLE",
                      mensaje=f"Motor {engine} {ENGINE_SPECS[engine]['version_fijada']} "
                              f"no instalado (sin binario en manifiesto ni en tools/).")
        return result
    if not target.exists():
        result.update(estado="ERROR", mensaje=f"Objetivo inexistente: {target}")
        return result

    if engine == "YARA-X":
        rules = rules_path or _default_rules(engine, tools_dir)
        if rules is None:
            result.update(estado="ERROR",
                          mensaje="Reglas YARA no localizadas (sin rules_path ni tools/yara-rules/).")
            return result
        rc, out, err, dur = _run(binary, ["scan", str(rules), str(target)], timeout)
        result["duracion_s"] = dur
        result["codigo_salida"] = rc
        if rc not in (0, 1):
            result.update(estado="ERROR", mensaje=f"YARA-X falló (rc={rc}): {err.strip()[:300]}")
            return result
        result["hallazgos"] = parse_yarax_output(out, version)
        result["salida_bruta"] = redact_text(out)
    elif engine == "ClamAV":
        rc, out, err, dur = _run(binary, ["-r", "--no-summary", str(target)], timeout)
        result["duracion_s"] = dur
        result["codigo_salida"] = rc
        if rc not in (0, 1):
            result.update(estado="ERROR", mensaje=f"ClamAV falló (rc={rc}): {err.strip()[:300]}")
            return result
        result["hallazgos"] = parse_clamav_output(out, version)
        result["salida_bruta"] = redact_text(out)
    elif engine == "Semgrep":
        rules = rules_path or _default_rules(engine, tools_dir)
        if rules is None:
            result.update(estado="ERROR",
                          mensaje="Reglas Semgrep no localizadas (sin rules_path ni tools/semgrep-rules/).")
            return result
        rc, out, err, dur = _run(binary, ["--json", "--config", str(rules), str(target)], timeout)
        result["duracion_s"] = dur
        result["codigo_salida"] = rc
        if rc not in (0, 1):
            result.update(estado="ERROR", mensaje=f"Semgrep falló (rc={rc}): {err.strip()[:300]}")
            return result
        try:
            data = json.loads(out) if out.strip() else {"results": []}
        except json.JSONDecodeError as e:
            result.update(estado="ERROR", mensaje=f"Salida Semgrep no es JSON: {e}")
            return result
        result["hallazgos"] = parse_semgrep_json(data, version)
        result["salida_bruta"] = json.dumps(redact_output_json(data), ensure_ascii=False)
    elif engine == "Gitleaks":
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            report = tmp.name
        rc, out, err, dur = _run(binary, ["detect", "--no-git", "--report-format", "json",
                                          "--report-path", report, "--source", str(target)], timeout)
        result["duracion_s"] = dur
        result["codigo_salida"] = rc
        data = []
        try:
            raw = Path(report).read_text(encoding="utf-8")
            data = json.loads(raw) if raw.strip() else []
        except (OSError, json.JSONDecodeError):
            data = []
        finally:
            Path(report).unlink(missing_ok=True)
        if rc not in (0, 1):
            result.update(estado="ERROR", mensaje=f"Gitleaks falló (rc={rc}): {err.strip()[:300]}")
            return result
        result["hallazgos"] = parse_gitleaks_json(data, version)
        result["salida_bruta"] = json.dumps(redact_output_json(data), ensure_ascii=False)
    elif engine == "Trivy":
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            report = tmp.name
        rc, out, err, dur = _run(binary, ["fs", "--format", "json",
                                          "--scanners", "vuln,secret,misconfig",
                                          "--output", report, str(target)], timeout)
        result["duracion_s"] = dur
        result["codigo_salida"] = rc
        data = {}
        try:
            raw = Path(report).read_text(encoding="utf-8")
            data = json.loads(raw) if raw.strip() else {}
        except (OSError, json.JSONDecodeError):
            data = {}
        finally:
            Path(report).unlink(missing_ok=True)
        if rc != 0:
            result.update(estado="ERROR", mensaje=f"Trivy falló (rc={rc}): {err.strip()[:300]}")
            return result
        result["hallazgos"] = parse_trivy_json(data, version)
        result["salida_bruta"] = json.dumps(redact_output_json(data), ensure_ascii=False)
    result["mensaje"] = (f"{engine}: {len(result['hallazgos'])} hallazgo(s) "
                         f"en {result['duracion_s']:.1f} s")
    return result


# ------------------------------------------------------- registro de motores

def sync_motores(conn, *, tools_dir: Path | None = None,
                 manifest_path: Path | None = None, actor_id: str | None = None) -> list[dict]:
    """Registra/actualiza los motores en la tabla `motores` con su versión
    fijada y su estado real (EN_LINEA si el binario existe, FUERA_DE_LINEA
    si no; Wazuh siempre DESACTIVADO en esta fase)."""
    from . import audit_log, clock

    rows = []
    now = clock.now().isoformat()
    for nombre, spec in ENGINE_SPECS.items():
        if nombre == "Wazuh":
            estado = "DESACTIVADO"
            digest = None
        else:
            binary = locate_tool(nombre, tools_dir=tools_dir, manifest_path=manifest_path)
            estado = "EN_LINEA" if binary else "FUERA_DE_LINEA"
            digest = None
            if binary:
                digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        existing = conn.execute("SELECT id FROM motores WHERE nombre = ?",
                                (nombre,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE motores SET categoria=?, version_fijada=?, digest_sha=?,"
                " estado=?, actualizado_en=? WHERE nombre=?",
                (spec["categoria"], spec["version_fijada"], digest, estado, now, nombre))
            motor_id = existing["id"]
        else:
            import uuid
            motor_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO motores (id, nombre, categoria, version_fijada,"
                " digest_sha, estado, configuracion, creado_en, actualizado_en)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (motor_id, nombre, spec["categoria"], spec["version_fijada"],
                 digest, estado, json.dumps({"version_args": spec["version_args"]},
                                            ensure_ascii=False), now, now))
        rows.append({"id": motor_id, "nombre": nombre,
                     "version_fijada": spec["version_fijada"], "estado": estado})
    conn.commit()
    audit_log.append(conn, accion="motor.sincronizar", objeto_tipo="Motor",
                     usuario_id=actor_id,
                     detalle="; ".join(f"{r['nombre']}={r['estado']}" for r in rows))
    return rows


def list_motores(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM motores ORDER BY nombre").fetchall()
    return [dict(r) for r in rows]
