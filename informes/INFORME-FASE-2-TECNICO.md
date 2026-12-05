# INFORME-FASE-2-TECNICO — Zayd-A (antes SENTINEL PRO)

**Proyecto:** Zayd-A — plataforma de ciberseguridad Red Team / Blue Team
(antes SENTINEL PRO; renombre decidido por Lemir el 2026-12-04 17:16.
La carpeta de trabajo sigue siendo `sentinel-pro/` hasta terminar la Fase 2.)
**Fase:** 2 — Blue Team (motor defensivo)
**Fecha:** 2026-12-04
**Autorización:** expresa de Lemir, 2026-12-04 15:38 («Fase 2: Blue Team»).
**Base de diseño:** docs 08 (Blue Team), 01, 12, 04, 09 (interfaz con Fase 3),
13 (motores), 14 (entregables de Fase 2), `controles-pendientes/` (4 controles
aprobados), `MASTER-PROGRESS.md`, laboratorio `laboratorio-ciberseguridad/`
(procedimientos A–E, matriz BD-01–BD-30, plantillas de evidencias).
**Estado:** COMPLETADA. DETENIDO — la Fase 3 requiere autorización expresa.

---

## 1. Qué se hizo

Se amplió el código de la Fase 1 en `~/workspace/your_files/sentinel-pro/implementacion/`
(Python 3.12 stdlib + argon2-cffi; SQLite; CLI local) sin reescribirlo:

- **Motor de análisis defensivo** con los 5 motores del diseño, salida
  normalizada, redacción de secretos y estado `MOTOR_NO_DISPONIBLE` cuando
  el binario no está (nunca se inventan detecciones).
- **Dominio Blue Team:** hallazgos (SOSPECHOSO → EN_REVISION →
  CONFIRMADO / FALSO_POSITIVO / NO_CONCLUYENTE), incidentes (ABIERTO →
  INVESTIGANDO → CONTENIDO → RESUELTO / FALSO_POSITIVO), línea temporal
  (8 tipos de evento), cuarentena (copia a `02-cuarentena/`, sin ejecutar),
  secretos clasificados (VIGENTE / REVOCADO / FALSO_POSITIVO, solo
  redactados), registro de falsos positivos, flujos A–E como trabajos de
  pipeline, manifiesto SHA-256 base y comparación de integridad.
- **23 comandos CLI `bt-*`** + contadores Blue Team en el dashboard.
- **Motores instalados y verificados** solo dentro del entorno del proyecto
  (`implementacion/tools/`, paquetes pip solo en `.venv/`).

**Límite respetado en todo momento:** solo fixtures sintéticos creados
para las pruebas (archivos limpios y archivos con patrones conocidos,
nunca muestras reales sospechosas). Ningún análisis contra la copia
forense (`laboratorio-ciberseguridad/evidencia/repositorio-oraculo/`), ni
ORACULOTIPS, ni ningún sistema real. Sin ejecución de muestras, sin
escaneos de red, sin despliegue, sin gastos, sin GitHub/Vercel/Supabase,
sin credenciales reales.

---

## 2. Archivos creados y modificados

### 2.1 Creados (implementación)

| Archivo | Contenido |
|---|---|
| `implementacion/sentinel/engines.py` | Runners YARA-X / ClamAV / Semgrep / Gitleaks / Trivy + registro Wazuh DESACTIVADO; salida normalizada; `MOTOR_NO_DISPONIBLE` sin binario; redacción de secretos (`<PRIM>…<ULTI>` + SHA-256); `locate_tool` con precedencia: `tools_dir` explícito (ámbito aislado) > manifiesto > `tools/` |
| `implementacion/sentinel/blueteam.py` | Hallazgos, incidentes, línea temporal, cuarentena, secretos, falsos positivos, flujos A–E; CONFIRMADO exige doble técnica + descarte de uso legítimo + evidencia; RESUELTO exige verificación |
| `implementacion/sentinel/integrity.py` | Manifiesto SHA-256 base + comparación de cambios |
| `implementacion/tools/yara-x/yr` | YARA-X 1.25.0 (binario del release oficial) |
| `implementacion/tools/clamav/` | ClamAV 1.5.5 compilado desde fuente oficial (binarios en `bin/`, DB en `db/`, libs en `lib/`); `tools/clamav-install` → `clamav` (symlink por el prefijo de compilación) |
| `implementacion/tools/clamav/db/` | Firmas: main.cvd v63 (3.287.027), daily.cvd v28201 (355.834), bytecode.cvd v339 (80) — `freshclam` 2026-12-04 |
| `implementacion/tools/gitleaks/gitleaks` | Gitleaks v8.30.1 |
| `implementacion/tools/trivy/trivy` | Trivy v0.77.0 |
| `implementacion/tools/rules/sentinel-core.yar` | 5 reglas YARA-X propias validadas (`SENTINEL_Webshell_PHP_Eval`, `SENTINEL_Webshell_JS_Eval`, `SENTINEL_Obfuscation_Base64Eval`, `SENTINEL_Secret_AWS_Example_Pattern`, +1) |
| `implementacion/tools/rules/sentinel-semgrep.yaml` | 3 reglas Semgrep propias (`sentinel-js-eval`, `sentinel-aws-key`, +1) |
| `implementacion/tools/README.md` + READMEs por motor | Origen, versión, verificación y uso de cada motor |
| `implementacion/MANIFIESTO-HERRAMIENTAS.md` | Versión, origen, digest SHA-256, licencia y fecha de verificación de cada motor; estado Trivy DB actualizado 2026-12-04 22:02 UTC |
| `implementacion/tests/test_tools_smoke.py` | 14 pruebas de humo con los motores reales |
| `implementacion/tests/test_engines_runners.py` | 18 pruebas de runners con binarios falsos |
| `implementacion/tests/test_blueteam.py` | 23 pruebas de dominio Blue Team |
| `implementacion/tests/fixtures_fase2/` | 7 fixtures sintéticos: `clean.js`, `eicar.txt` (cadena EICAR estándar), `eval_test.js`, `webshell_test.php` (`eval($_GET['cmd'])`), `secret_test.txt` (clave AWS de ejemplo), `package.json` + `package-lock.json` (lodash 4.17.20) + `outputs/` (3 muestras de salida de herramientas) |

### 2.2 Modificados

| Archivo | Cambio |
|---|---|
| `implementacion/sentinel/db.py` | Esquema completo del doc 12 para hallazgos/evidencias/incidentes/motores + 7 tablas nuevas; migración idempotente `migrate_fase2` (probada desde el esquema esqueleto) |
| `implementacion/sentinel/jobs.py` | Parámetros `version_motor` / `demo`; `finish_job` público; `run_next_job` no toca trabajos de motores reales; `JOB_MAX_CONCURRENT=2` cuenta solo trabajos EN_EJECUCION (antes también EN_COLA, lo que bloqueaba enviar flujos de más de 2 pasos) |
| `implementacion/sentinel/cli.py` | 23 comandos `bt-*`; contadores Blue Team en el dashboard |
| `implementacion/sentinel/engines.py` | **Corrección del coordinador (2026-12-04):** `locate_tool` también busca `sub/bin/<binario>` (instalación con prefijo estándar, caso ClamAV); ver §5.1 |
| `implementacion/tests/test_tools_smoke.py` | **Corrección del coordinador (2026-12-04):** el fixture `nodeproj` incluye `package-lock.json` (Trivy no resuelve npm sin lockfile); ver §5.3 |
| `implementacion/README.md` | Sección «Fase 2 — Blue Team» actualizada (motores operativos, DB de Trivy, uso local paso a paso, 141 pruebas) |
| `implementacion/MANIFIESTO-HERRAMIENTAS.md` | Trivy DB: de PENDIENTE a OPERATIVO con metadatos y CVE verificados (§5.2) |
| `implementacion/requirements.txt` | `semgrep==1.188.0` fijado (solo en `.venv/`) |

### 2.3 No tocados

La copia forense, ORACULOTIPS, `requirements.txt` salvo Semgrep, la
maqueta, los 15 documentos de diseño (salvo lo ya corregido en Fase 1),
ningún secreto real, ningún archivo fuera de `sentinel-pro/implementacion/`
y `sentinel-pro/` (informes).

---

## 3. Dependencias y versiones verificadas

| Motor | Versión instalada | Origen | Digest SHA-256 del artefacto | Licencia | Fecha verif. | Estado |
|---|---|---|---|---|---|---|
| YARA-X | 1.25.0 | github.com/VirusTotal/yara-x (release v1.25.0) | Tarball `d41f47bf…2a3cd8` · binario `yr` `5f50312c…644f3` (sin checksums publicados por el proveedor; digest local registrado) | BSD-3-Clause | 2026-12-04 | OPERATIVO |
| ClamAV | 1.5.5 (compilado desde fuente) | clamav.net (tarball oficial) | Tarball `90284644…81b1e` · PGP verificada (Talos/Cisco, huella `5BAD CA26 … 8083 6771`) · `clamscan` `dd110170…111aae` · `freshclam` `11aab4bd…3d02` · `libclamav.so.12.1.0` `770fd7fc…5617` | GPL-2.0 | 2026-12-04 | OPERATIVO |
| Semgrep CE | 1.188.0 | PyPI (`semgrep==1.188.0`, solo `.venv/`) | n/a (paquete PyPI, versión fijada) | LGPL-2.1 | 2026-12-04 | OPERATIVO |
| Gitleaks | v8.30.1 | github.com/gitleaks/gitleaks (release v8.30.1) | Tarball `551f6fc8…eb` (verificado contra checksums publicados: OK) · binario `88f91962…5509` | MIT | 2026-12-04 | OPERATIVO |
| Trivy | v0.77.0 | github.com/aquasecurity/trivy (release v0.77.0) | Tarball `c9504e6f…9a6` (verificado contra checksums publicados: OK; firmas Sigstore disponibles) · binario `ced1c210…c37` | Apache 2.0 | 2026-12-04 | OPERATIVO |
| YARA Rules (externa) | — (no descargada) | — | — | GPL-2.0 | — | PENDIENTE (curación con commit fijado) |
| Wazuh | 4.14.11 (fijada en diseño) | — | — | PENDIENTE de confirmar | — | NO INSTALADO (Fase 6) |
| THC Hydra | Sin versión fijada (DC-02) | — | — | AGPL-3.0 | — | NO INSTALADO (Fases 4/5) |

**Toolchain de compilación (solo dentro del proyecto):** Rust 1.100.1 vía
rustup local (`tools/downloads/rustup-home/`, apt rustc 1.75 insuficiente
para el `Cargo.lock` v4 de ClamAV); patchelf 0.18.0 (RUNPATH a
`$ORIGIN/../lib`). Cada escaneo ClamAV tarda ~18 s en esta VM (carga de
la DB).

**DB de vulnerabilidades de Trivy:** descargada 2026-12-04 22:02 UTC,
origen `mirror.gcr.io/aquasec/trivy-db:2`, 143,25 MiB; metadatos Version 2,
UpdatedAt 2026-12-04T19:09:31Z, NextUpdate 2026-12-05T19:09:31Z; caché en
`~/.cache/trivy/db/` (por defecto de Trivy, fuera del proyecto).

**Tamaños en disco:** `implementacion/tools/` 1,5 GB; `.venv/` 374 MB;
`sentinel/` 25 módulos Python, 5.688 líneas.

---

## 4. Evidencia de pruebas

### 4.1 Suite completa

```
.venv/bin/python -m unittest discover -s tests
Ran 141 tests in 90.5 s — OK (0 fallos, 0 skips)
Última ejecución: 2026-12-04, después de todos los cambios de código de la fase.
```

| Archivo | Pruebas | Qué cubre |
|---|---|---|
| `test_tools_smoke.py` | 14 | Motores reales: `--version`, detección de webshell/EICAR/clave AWS/token falso/CVE de lodash, archivo limpio sin detecciones, manifiesto completo |
| `test_engines_runners.py` | 18 | Runners con binarios falsos: `MOTOR_NO_DISPONIBLE`, redacción, parsers, aislamiento de `tools_dir` |
| `test_blueteam.py` | 23 | Flujo A de extremo a extremo con motores falsos, doble técnica, incidentes, cuarentena, integridad, secretos, falsos positivos |
| Fase 1 (8 archivos) | 86 | Auth, sesiones, RBAC, registro inmutable, activos, aprobaciones, SSRF, DC-01 |

### 4.2 Motores reales contra fixtures (coordinador, ruta de producción)

```
YARA-X  1.25.0  OK  2 hallazgos: WEBSHELL BD-01, CODIGO_SOSPECHOSO BD-28
ClamAV  1.5.5   OK  1 hallazgo:  CODIGO_SOSPECHOSO BD-28 (Eicar-Signature)
Semgrep 1.188.0 OK  4 hallazgos: CODIGO_SOSPECHOSO BD-04, BD-03 x3
Gitleaks 8.30.1 OK  0 hallazgos (clave AWS de ejemplo en su allow-list)
Trivy   0.77.0  OK  4 hallazgos: DEPENDENCIA_VULNERABLE BD-22
```

Trivy sobre lodash 4.17.20 (`package-lock.json`): CVE-2021-23337 (ALTA,
command injection via template), CVE-2026-4800 (ALTA, arbitrary code
execution via template imports), CVE-2020-28500 (MEDIA, ReDoS),
CVE-2025-13465 (MEDIA, prototype pollution). La CVE-2020-8203, esperada
por el equipo, NO aparece en esta DB: se reportan las 4 CVE reales que la
DB devuelve, sin inventar la esperada.

### 4.3 Humo CLI de extremo a extremo (coordinador, motores reales)

Base de datos temporal en `/tmp` (usuarios demo locales, ya eliminada);
copia auditada: copia de solo lectura de `tests/fixtures_fase2/`.

| Paso | Resultado |
|---|---|
| `init` + `seed-demo` | Roles sembrados; usuarios demo por rol |
| `login` Propietario (Argon2id + TOTP) | Sesión 8 h; step-up MFA vigente 15 min |
| `asset-register` (propio, `fixture2-sintetico.local`) | ACTIVO |
| `asset-token` + `fixture-publish-v1` + `asset-verify` V-1 | VERIFICADO (válido hasta 2027-03-04) |
| `request-create` (pasos INVENTARIO, SECRETOS, SAST, FIRMAS, MALWARE, DEPENDENCIAS) | PROPUESTA |
| `request-review` (lista B + ventana 2026-12-04T22:00 → 2026-12-05T22:00) | EN REVISIÓN |
| `request-approve` (Propietario, paso 6) | AUT-2026-006 VIGENTE |
| `bt-flow-submit` A (7 trabajos) + D (4 trabajos) | 11 trabajos EN_COLA |
| `bt-flow-run` ×13 | 11/11 COMPLETADO (inventario, Gitleaks, Semgrep, YARA-X ×2, ClamAV, integridad, documental ×3, Trivy) |
| Hallazgos | **7**: Semgrep BD-04 ×1 + BD-03 ×3; YARA-X BD-01 (webshell) + BD-28; ClamAV BD-28 (EICAR); Trivy BD-22 (lodash, 1 hallazgo con las 4 CVE como evidencias) |
| `bt-finding-review` + `bt-finding-decide` CONFIRMADO (HAL-2026-011) | Doble técnica: YARA-X + revisión manual del archivo (`eval($_GET['cmd'])`) |
| `bt-incident-create` INC-2026-001 | ABIERTO → INVESTIGANDO → CONTENIDO → **RESUELTO con verificación** |
| `bt-quarantine` (ruta absoluta) | CUA-2026-001/002 EN_CUARENTENA, SHA-256 registrado |
| `bt-integrity-baseline` + `bt-integrity-check` | Baseline 10 archivos; sin cambios |
| `bt-timeline` | 20 eventos (detección, doble técnica, ciclo del incidente, cuarentena) |
| `audit-verify` | **ok=true, 145 entradas, primera_rota=null** |

Evidencias registradas: 22 (por hallazgo: Semgrep 4, YARA-X 6 — incluye
duplicados por la doble ejecución de YARA-X en el flujo A —, ClamAV 2,
Trivy 4). `bt-secret-list` vacío: el registro de secretos solo se alimenta
desde Gitleaks (ver §6.3).

### 4.4 Integridad de la copia forense

```
sha256sum -c MANIFIESTO-SHA256.txt  →  52/52 OK, 0 fallos
find repositorio-oraculo -newer INFORME-FASE-1-EJECUTIVO.md  →  (vacío)
```

La copia forense de la Fase 1 del laboratorio no se tocó: ningún análisis
se ejecutó contra ella y ningún archivo cambió desde el informe de Fase 1.

---

## 5. Errores encontrados y corregidos

### 5.1 `locate_tool` no encontraba ClamAV (defecto de integración, corregido)

- **Síntoma:** `run_engine("ClamAV", fixtures)` → `MOTOR_NO_DISPONIBLE`
  aunque el binario existía y funcionaba (`clamscan --version` → 1.5.5,
  EICAR detectado con la ruta explícita).
- **Causa:** el binario vive en `tools/clamav/bin/clamscan` (instalación con
  prefijo estándar: `bin/`, `db/`, `lib/`…). `locate_tool` solo buscaba
  `tools/<subdir>/<binario>` (un nivel). La prueba de humo lo sorteaba con
  la ruta explícita, por eso no lo detectó.
- **Corrección (coordinador):** en ambas ramas de `locate_tool`
  (`tools_dir` explícito y fallback a `tools/`), probar también
  `sub/bin/<binario>`.
- **Verificación:** `locate_tool("ClamAV")` → `tools/clamav/bin/clamscan`;
  `run_engine` ClamAV OK 1.5.5 con EICAR por la ruta real; hallazgo
  HAL-2026-012 en el flujo A del humo CLI. Suite posterior: 141 OK.

### 5.2 DB de vulnerabilidades de Trivy (descarga estancada, resuelto)

- **Historial:** 2 intentos del agente de motores estancados por el proxy
  (mirror.gcr.io: 63 MB en ~4 min y stop; ghcr.io: ~0,5 MB y stop). Un
  reintento del coordinador llegó al 87 % (124,77 MiB de 143,25 MiB) y
  falló con «no space left on device»: el staging de la descarga iba a
  `/tmp` (tmpfs 512 MB, 388 MB ocupados).
- **Solución:** `TMPDIR=<proyecto>/.tmp-trivy` (disco con espacio) +
  `trivy image --download-db-only` → 100 % (143,25 MiB) en ~90 s, EXIT 0,
  2026-12-04 22:02 UTC. El directorio temporal quedó vacío y se eliminó.
- **Verificación:** metadatos Version 2 / UpdatedAt 2026-12-04T19:09:31Z /
  DownloadedAt 2026-12-04T22:02:31Z; escaneo real con 4 CVE (§4.2); la
  prueba `test_trivy_vuln_needs_db` pasa (antes skip). Manifiesto actualizado.

### 5.3 Fixture de humo de Trivy sin lockfile (premisa errónea del test, corregido)

- **Síntoma:** `test_trivy_vuln_needs_db` falló con DB ya descargada:
  «se esperaba >= 1 CVE para lodash 4.17.20», 0 vulnerabilidades.
- **Causa:** el fixture `nodeproj` del test solo tenía `package.json`.
  Verificado manualmente: Trivy sobre un directorio con solo
  `package.json` informa «Number of language-specific files num=0» y no
  reporta CVE; necesita el lockfile para resolver versiones exactas.
- **Corrección (coordinador):** el fixture incluye ahora un
  `package-lock.json` mínimo con lodash 4.17.20 fijado. Suite: 141 OK.

### 5.4 Defecto previo ya corregido en esta fase (por el coordinador, antes del humo)

`locate_tool` prefería el manifiesto sobre un `tools_dir` explícito, de
modo que pruebas con binarios falsos encontraban silenciosamente los
motores reales (Semgrep 0 hallazgos con `rules: []`; Trivy ERROR sin DB).
Corregido: un `tools_dir` explícito es un ámbito aislado que gana al
manifiesto; sin él, manifiesto primero y luego `tools/`. Los llamadores de
producción pasan `None`, así que el comportamiento de producción no cambia.

---

## 6. Observaciones (no bloquean; quedan registradas)

### 6.1 Duplicación de evidencias y eventos por la doble ejecución de YARA-X

El flujo A ejecuta YARA-X dos veces (A4 firmas, A6 ejecutables/binarios).
Cada pasada crea evidencias para los mismos hallazgos (HAL-2026-011 tiene
2 evidencias YARA-X idénticas; HAL-2026-010 también) y eventos «Segunda
técnica: YARA-X confirma…» duplicados en la línea temporal (igual para
Trivy: 3 eventos «Segunda técnica: Trivy confirma HAL-2026-013», uno por
CVE adicional). No hay pérdida ni invención de datos; es ruido de
trazabilidad. Propuesta: deduplicar evidencias por
(hallazgo, herramienta, regla) en una fase posterior.

### 6.2 Estados de incidente: discrepancia doc 12 §3.9 vs doc 08 §7

Doc 12 usa `EN_INVESTIGACION` / `CERRADO`; doc 08 §7 (y la orden) usan
`INVESTIGANDO` / `FALSO_POSITIVO`. Se siguió doc 08. Queda registrada
para armonizar en la Fase 3.

### 6.3 El registro de secretos solo se alimenta desde Gitleaks

`INSERT INTO secretos` solo ocurre cuando el parser del motor devuelve el
campo `secreto`; hoy solo `parse_gitleaks_json` lo puebla. Los secretos
detectados por Semgrep/YARA-X (clave AWS de ejemplo en `secret_test.txt`)
quedan como hallazgo + evidencia, pero no entran en `secretos`, así que
`bt-secret-list` queda vacío y `bt-secret-classify` no tiene qué clasificar
en ese camino. La clasificación en sí está probada
(`test_secret_redacted_and_classified`, en verde). Propuesta: poblar el
registro también desde Semgrep/YARA-X cuando la regla sea de secreto, en
una fase posterior.

### 6.4 `bt-quarantine` exige ruta absoluta

Pasar el nombre relativo (`webshell_test.php`) falla con «Archivo
inexistente»; funciona con la ruta absoluta en la copia auditada
(`/tmp/audit-copy/webshell_test.php`). Documentado en el README de uso
local. No es un defecto de seguridad (la comprobación `is_file()` es
correcta), solo de ergonomía.

### 6.5 Bloqueo de 24 h por intentos fallidos de verificación V-1 (control funcionando)

Durante el humo CLI, 3 intentos fallidos de `asset-verify` (token mal
extraído por el script del coordinador, no por el sistema) bloquearon el
activo de prueba 24 h («Activo bloqueado por verificación (24 h)»). Es el
control de Fase 1 funcionando como diseñado. Se continuó con un activo
nuevo; el activo bloqueado quedó abandonado en la base temporal eliminada.

### 6.6 Inexactitud en el motivo registrado del humo (dato del smoke, no del código)

En la decisión CONFIRMADO del humo, el motivo registrado cita patrones
(`system($_REQUEST['cmd'])`, `eval(base64_decode())`) que NO están en el
fixture: el contenido verificado de `webshell_test.php` es
`eval($_GET['cmd'])`. La confirmación sigue siendo válida (YARA-X regla
`SENTINEL_Webshell_PHP_Eval` + revisión manual del patrón `eval()`), pero
el texto del motivo es inexacto. La base del humo era temporal y ya se
eliminó; se deja constancia aquí para no arrastrar el dato erróneo.

---

## 7. Estado de seguridad

- **Alcance real ejecutado:** cero sistemas reales. Todo el trabajo se
  hizo sobre fixtures sintéticos y una base de datos temporal con usuarios
  demo (`/tmp`, eliminada al terminar, incluidos sus secretos TOTP
  cifrados y sus tokens de sesión).
- **Secretos:** ningún valor real en código, informes, registros ni
  salidas. La clave AWS es el ejemplo de la documentación de AWS
  (`AKIAIOSFODNN7EXAMPLE`, en la allow-list de Gitleaks); el token `ghp_…`
  es inventado. Los valores detectados se guardan solo como muestra
  redactada `<PRIM>…<ULTI>` + SHA-256. Las salidas brutas de herramientas
  se archivan redactadas (`redact_text` / `redact_output_json`).
- **Controles de Fase 1 ejercidos, no solo probados:** RBAC (solo el
  Propietario aprueba; `hallazgo.confirmar` exigido), step-up MFA de
  15 min para aprobar, verificación V-1 con token de un solo uso y
  bloqueo de 24 h tras intentos fallidos, AUT vigente exigida por activo /
  paso / dominio / ventana en cada trabajo (un flujo con pasos no
  autorizados fue denegado con `PermissionDenied` antes de ejecutar nada),
  registro inmutable verificado (145 entradas, cadena intacta).
- **Sin ejecución de código analizado:** los motores solo leen; la
  cuarentena solo copia; `bt-quarantine-delete`/`restore` son manuales y
  con motivo registrado.
- **Riesgo residual:** falso negativo de un motor (nada detectado ≠
  limpio). Los informes nunca afirman limpieza; muestran hallazgos y
  abstenciones. La cobertura real de firmas depende de las reglas propias
  + las firmas ClamAV; YARA Rules externa sigue pendiente de curación.

---

## 8. Decisiones tomadas y justificación

| Decisión | Justificación |
|---|---|
| `tools_dir` explícito = ámbito aislado | Evita que pruebas con binarios falsos encuentren los motores reales (defecto §5.4) |
| `JOB_MAX_CONCURRENT` cuenta solo EN_EJECUCION | El límite anterior bloqueaba enviar flujos de >2 pasos |
| Estados de incidente según doc 08 | Doc 08 es el diseño Blue Team y la orden; discrepancia registrada (§6.2) |
| Un hallazgo BD-22 por dependencia, 4 CVE como evidencias | Evita hallazgos duplicados por el mismo paquete; ninguna CVE se pierde (§4.3) |
| YARA Rules externa PENDIENTE | No descargar una colección sin curar con commit fijado; reglas propias cubren la fase |
| DB de Trivy en `~/.cache/trivy/db/` | Ubicación por defecto de Trivy; el proyecto no la reubica |
| ClamAV compilado desde fuente (no apt 1.5.4) | El diseño exige ≥1.5.5 (10 CVE altas corregidas en 1.5.5); apt solo ofrece 1.5.4 |
| Semgrep sin `semgrep login`, sin reglas Pro | Solo reglas propias; sin cuentas ni red de reglas externas |

---

## 9. Riesgos pendientes

| ID | Riesgo | Estado |
|---|---|---|
| F2-R01 | YARA Rules externa sin curar (solo reglas propias) | PENDIENTE — curación con commit fijado |
| F2-R02 | DB de Trivy caduca 2026-12-05T19:09:31Z | PENDIENTE — se actualiza sola en el primer escaneo posterior |
| F2-R03 | Falsos negativos presentados como «limpio» (SEN-R13) | ABIERTO — mitigación diseñada; los informes nunca afirman limpieza |
| F2-R04 | Secretos detectados por Semgrep/YARA-X no entran en el registro de secretos (§6.3) | PENDIENTE — poblar desde esos parsers |
| F2-R05 | Duplicación de evidencias/eventos por doble ejecución de YARA-X (§6.1) | PENDIENTE — deduplicar por (hallazgo, herramienta, regla) |
| SEN-R02 | Robo de evidencias con secretos | ABIERTO — mitigación diseñada |
| SEN-R05 | Ejecución de código malicioso analizado | ABIERTO — mitigación diseñada (motores solo leen; cuarentena solo copia) |
| SEN-R07 | Credenciales de la propia herramienta expuestas | ABIERTO — mitigación diseñada |
| SEN-R08 | Informes con datos sensibles filtrados | ABIERTO — mitigación diseñada |
| SEN-R11 | Dependencia comprometida | ABIERTO — mitigación diseñada (versiones fijadas + digests en el manifiesto) |

Pendientes heredados de Fase 0 (sin cambio): licencia de Wazuh por
confirmar, versiones de zxcvbn/Hashcat por fijar, lista A inicial,
evaluación controlada de Betterleaks, máquina dedicada de Wazuh,
registro del primer activo real, auditoría de ORACULOTIPS (BLOQUEADO —
sin autorización), instalación y uso de Hydra (BLOQUEADO — Fases 4/5).

---

## 10. Recomendación

**CONTINUAR.** La Fase 2 está completa y verificada con evidencia local
(141 pruebas en verde + humo CLI con los 5 motores reales + copia forense
intacta 52/52). El próximo paso permitido es la decisión de Lemir sobre la
**Fase 3 — Backdoor Hunter**, por escrito. No se inicia ninguna fase
posterior ni ninguna prueba activa sin su autorización expresa.

---

*Zayd-A (antes SENTINEL PRO) — Fase 2 Blue Team — 2026-12-04. Informes:
`INFORME-FASE-2-EJECUTIVO.md` e `INFORME-FASE-2-TECNICO.md`.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
