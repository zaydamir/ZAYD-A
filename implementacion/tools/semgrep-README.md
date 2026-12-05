# Semgrep CE 1.188.0

- Instalación: pip, SOLO en el venv del proyecto (`.venv/`), nunca global.
- Comando: `.venv/bin/pip install 'semgrep==1.188.0'` (registrado en
  `requirements.txt`).
- Origen: PyPI (`semgrep` 1.188.0).
- Licencia: LGPL-2.1.
- Verificado: 2026-12-04 (`.venv/bin/semgrep --version` → `1.188.0`).
- Uso: `.venv/bin/semgrep --config tools/rules/sentinel-semgrep.yaml --json -o <informe.json> <ruta>`.
- Reglas propias en `../rules/sentinel-semgrep.yaml` (eval, `new Function`,
  patrón AWS). Sin `semgrep login`, sin reglas Pro, sin subir código.
- Nota de RAM: la instalación por pip es pesada (decenas de paquetes,
  entre ellos `cryptography` y el stack OpenTelemetry). En esta máquina
  (8 GB, poca RAM libre) la instalación completó sin errores.
