# rules/ — Reglas propias de SENTINEL PRO (Fase 2)

Reglas escritas y validadas en el laboratorio. No se descargó ninguna
colección externa (YARA Rules queda pendiente de curación con commit
fijado; ver `../MANIFIESTO-HERRAMIENTAS.md`).

## Archivos

- `sentinel-core.yar` — 5 reglas YARA-X (YARA-X 1.25.0):
  - `SENTINEL_Webshell_PHP_Eval` (WEBSHELL, ALTA): `eval/system/shell_exec/passthru` + `$_REQUEST/$_POST/$_GET`.
  - `SENTINEL_Webshell_JS_Eval` (CODIGO_SOSPECHOSO, MEDIA): `eval()/Function()` sobre `req.query/req.body/location`.
  - `SENTINEL_Obfuscation_Base64Eval` (CODIGO_SOSPECHOSO, ALTA): `eval(base64_decode())` o `eval(atob())`.
  - `SENTINEL_Persistence_Cron_Startup` (CODIGO_SOSPECHOSO, MEDIA): `crontab`, `systemctl enable`, clave `Run`, `schtasks /create`.
  - `SENTINEL_Secret_AWS_Example_Pattern` (SECRETO_EXPUESTO, ALTA): patrón `AKIA[0-9A-Z]{16}`.
  - Cada regla lleva en `meta` su `id`, descripción, severidad y `bd_tipo`
    (tipo de Hallazgo al normalizar, según `13-integraciones.md` §4).
  - Validación: `../yara-x/yr scan sentinel-core.yar <objetivo>`.
- `sentinel-semgrep.yaml` — 3 reglas Semgrep CE 1.188.0 propias
  (`eval`, `new Function`, patrón AWS), sin login ni reglas Pro:
  `../../.venv/bin/semgrep --config sentinel-semgrep.yaml <objetivo>`.

## Fixtures de prueba

Las pruebas de humo (`../tests/test_tools_smoke.py`) crean sus propios
fixtures sintéticos en un directorio temporal: archivo limpio, cadena
EICAR estándar, webshell evidente marcado como prueba, secreto falso
`AKIAIOSFODNN7EXAMPLE` (ejemplo de la documentación de AWS) y token
falso `ghp_…` (36 caracteres inventados). Ningún secreto real.
