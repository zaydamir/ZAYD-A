# tools/ — Motores de análisis defensivo (Fases 2 y 3, Blue Team / Backdoor Hunter)

Binarios y reglas de los motores, SOLO dentro del proyecto. Nada aquí
sale a producción ni escanea código real: las pruebas de humo usan
fixtures SINTÉTICOS creados por las pruebas en un directorio temporal.

## Contenido

| Ruta | Motor | Versión | Estado |
|---|---|---|---|
| `yara-x/yr` | YARA-X (CLI `yr`) | 1.25.0 | OPERATIVO |
| `gitleaks/gitleaks` | Gitleaks | v8.30.1 | OPERATIVO |
| `trivy/trivy` | Trivy | v0.77.0 | OPERATIVO (ver nota DB) |
| `../.venv/bin/semgrep` | Semgrep CE (pip, solo en `.venv/`) | 1.188.0 | OPERATIVO |
| `clamav/` | ClamAV (`clamscan`/`freshclam`) | 1.5.5 (compilado desde fuente) | OPERATIVO (firmas main v63, daily v28201, bytecode v339) |
| `rules/` | Reglas propias YARA-X + Semgrep | — | OPERATIVO |

El manifiesto con versión, origen, digest SHA-256, licencia y fecha de
verificación de cada motor está en `../MANIFIESTO-HERRAMIENTAS.md`.

## Contrato para los runners (dominio Blue Team)

- Cada runner invoca el binario por ruta absoluta dentro de `tools/`
  (Semgrep: `.venv/bin/semgrep`).
- Si el binario no existe o no responde a `--version`, el runner debe
  devolver `MOTOR_NO_DISPONIBLE` y NO simular resultados.
- Ningún motor se ejecuta contra la copia forense ni contra código real
  sin la autorización y el alcance aprobados; las pruebas de humo usan
  solo fixtures sintéticos.
- Wazuh (Fase 6) NO está instalado ni lo estará en esta fase. Hydra
  (DC-02) SÍ está instalado desde la Fase 4 (v9.9, `tools/hydra/bin/hydra`;
  ver `MANIFIESTO-HERRAMIENTAS.md`): solo objetivos locales, solo cuentas
  de prueba, lista cerrada {http-post-form, ssh}.

## Notas por motor

- **YARA-X**: reglas propias en `rules/sentinel-core.yar` (6 reglas,
  validadas con `yr scan`). No se descargó ninguna colección externa.
  Fase 3 añade `SENTINEL_Miner_CoinHive` (BD-09).
- **Trivy**: la base de datos de vulnerabilidades se descarga en la
  primera ejecución desde el origen oficial (`mirror.gcr.io/aquasec/trivy-db:2`).
  La caché vive en `~/.cache/trivy` (fuera del proyecto, como hace Trivy
  por defecto). Con `--skip-db-update` solo tras la primera descarga.
- **Semgrep**: instalado con pip SOLO en `.venv/` (`semgrep==1.188.0`,
  registrado en `requirements.txt`). Sin `semgrep login`, sin reglas Pro.
  Reglas propias en `rules/sentinel-semgrep.yaml` (11 reglas: 3 de Fase 2
  + 8 de Fase 3; cada una lleva su BD en `metadata.bd_matriz`).
  Nota Fase 3: `metavariable-regex` ancla al inicio del contenido de la
  metavariable (semántica `re.match`) y `.` no cruza saltos de línea:
  las reglas de exfiltración usan `(?s).*(...).*`.
- **ClamAV**: compilado desde el código fuente oficial 1.5.5 (apt solo
  ofrece 1.5.4). Firmas en `clamav/db/` (main v63, daily v28201,
  bytecode v339). Ver `clamav/README.md` para el procedimiento completo
  de reconstrucción y las rutas compiladas.
