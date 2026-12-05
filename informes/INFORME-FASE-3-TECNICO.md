# INFORME TÉCNICO — FASE 3: BACKDOOR HUNTER

**Zayd-A (antes SENTINEL PRO) — Fase 3 Backdoor Hunter**
Fecha: 2026-12-04 · Autorización: Lemir, «Y avanza fase 3» (2026-12-04 17:48)
Base: Fase 1 (fundación) + Fase 2 (Blue Team), extendidas, no reescritas.
Documentos de referencia: orden maestra + plan corregido (doc 14 §5),
diseño del Backdoor Hunter (doc 09), procedimientos A–E y matriz
BD-01..BD-30 del laboratorio (`07-plan-correccion.md`,
`08-protocolo-verificacion.md`). Estado: **COMPLETADA, DETENIDA** —
la Fase 4 requiere autorización expresa de Lemir.

## 1. Qué se construyó

### 1.1 Módulo nuevo `sentinel/backdoor.py` (1.000 líneas, 56.322 bytes)

- **Catálogo `BD_CATALOGO`** (BD-01..BD-30, literal del doc 09 §3):
  11 Crítica / 18 Alta / 1 Media (BD-27, archivo oculto, es la única
  Media). Cada entrada: nombre, categoría, señales, herramienta, técnica,
  gravedad, confianza, procedimiento R-01..R-08, tipo. Plazos
  `PLAZOS_DIAS`: Crítica 0 días, Alta 2, Media 7, Baja 30.
- **Inferencia `infer_bd_id`** (orden: tabla exacta → subcadenas →
  matriz declarada → CVE de Trivy → None, nunca inventa): `REGLA_A_BD`
  (29 entradas exactas herramienta+regla) y `_REGLA_SUBCADENA_BD`
  (12 subcadenas: webshell, miner, malware, coinhive, cryptonight,
  secret, credential, aws-key, github-pat, private-key, eval, obfuscat).
  `_rule_id` normaliza el `check_id` de Semgrep (antepone el prefijo de
  la ruta del archivo de reglas: `tools.rules.sentinel-js-eval`).
- **Clasificación `classify_finding`**: RBAC `hallazgo.confirmar`; solo
  SOSPECHOSO/EN_REVISION; alinea matriz_id/tipo/gravedad/confianza con
  el catálogo (el catálogo es la autoridad), fija procedimiento,
  prioridad (etiqueta de plazo), fecha_límite, código BH-AAAA-NNN,
  etiqueta de realidad y `estado_verificacion='PENDIENTE'`; deja el
  estado intacto (clasificar no decide). Con varias evidencias recoge
  TODOS los BD candidatos y elige el de mayor gravedad; en empate, el
  de menor número BD (la detección más específica, p. ej. BD-02
  ofuscación antes que BD-04 eval genérico). Determinista,
  independiente del orden de las evidencias. `classify_audit_findings`
  clasifica todos los hallazgos de una auditoría y reporta los que no
  se pudieron clasificar (no los inventa).
- **Ficha `get_bh_ficha`**: todos los campos del doc 09 §4.1
  (bh_codigo, hallazgo_codigo, matriz_id, tipo_catalogo, categoría,
  señales, estado, etiqueta_realidad, ubicación, componente, fecha,
  hash, gravedad, confianza, procedimiento_recomendado + nota,
  prioridad, fecha_límite, estado_verificación, evidencias,
  segunda_técnica, contexto_descartado, cadena de custodia
  —manifiesto_ref, custodiado_por, cuarentena—, correcciones) y
  `ficha_completa` booleano.
- **Escaneos `create_scan` / `run_bh_scan` / `scan_report` /
  `list_scans` / `get_scan` / `bh_counts`**: un escaneo BH es una
  auditoría con su AUT (9 pasos), su entrada (copia auditada) y su
  dominio. `run_bh_scan` envía los flujos A (7 trabajos) y D (4
  trabajos) bajo la MISMA AUT (el AUT solo se consume cuando no quedan
  trabajos pendientes de él), ejecuta los trabajos, aplica las
  comprobaciones estáticas, clasifica todos los hallazgos SOSPECHOSO y
  cierra con resumen JSON (trabajos, hallazgos, por_estado, por_gravedad,
  por_bd, clasificados, sin_clasificar, motores, etiqueta). Los trabajos
  FALLIDO (motor no disponible) quedan registrados, no abortan el
  escaneo. `scan_report` incluye la declaración de cierre del lab 08 §5,
  que nunca afirma limpieza absoluta.
- **Comprobaciones estáticas `bh_static_checks`** (BD-11/12/25, solo
  lectura, formato de resultado de motor para ingesta normal):
  BD-12 preinstall/postinstall/prepare con `curl|wget … | sh/bash`
  (recursivo, sin `node_modules`); BD-25 `resolved` del lockfile fuera
  de `https://registry.npmjs.org/` (excepto `git+` con commit de 40 hex);
  BD-11 workflows `.github/workflows/*.yml` que descargan y ejecutan
  código. BD-25 solo revisa el `package-lock.json` raíz (limitación, §6).
- **Correcciones `register_correction` / `verify_correction` /
  `list_corrections` / `get_correction`** (lab 07 §3, lab 08 §1–2): una
  corrección PENDIENTE/VERIFICADA por ficha; solo hallazgos CONFIRMADO;
  procedimiento R-01..R-08 obligatorio; `verify_correction` exige
  `verificacion.reejecutar` (solo VERIFICADOR), técnica re-ejecutada +
  segunda técnica + detalle, y que quien verifica sea distinto de quien
  corrigió (responsable_id). VERIFICADO → hallazgo RESUELTO; RECHAZADO →
  hallazgo sigue CONFIRMADO con `estado_verificacion='RECHAZADO'`. La
  incidencia asociada NO se cierra aquí: su ciclo de vida
  (ABIERTO → INVESTIGANDO → CONTENIDO → RESUELTO) sigue siendo manual
  vía `bt-incident-transition`, con su propio motivo (decisión tomada
  al detectar que el cierre automático saltaba estados).
- **Cuarentena `log_quarantine_access` / `list_quarantine_access` /
  `quarantine_detail`**: la consulta es solo lectura (ficha + hash) y
  queda registrada en `cuarentena_accesos` (actor, fecha, CONSULTA/
  EXPORTAR); exige `incidente.gestionar` (corrección de un hueco
  detectado por las pruebas, §5.2). Nunca ejecuta el archivo, nunca
  auto-elimina.

### 1.2 Migración `migrate_fase3` (`sentinel/db.py`, idempotente)

Tablas nuevas: `escaneos_bh` (ESC-AAAA-NNN, auditoría, activo,
autorización, entrada, dominio, commit, manifiesto, demo, estado,
resumen JSON), `correcciones` (COR-AAAA-NNN, hallazgo, procedimiento,
acción, responsable, estado PENDIENTE/VERIFICADA/RECHAZADA, verificador,
técnica_reescaneo, segunda_técnica, detalle), `cuarentena_accesos`
(cuarentena, actor, fecha, acción). Columnas nuevas en `hallazgos`:
`bh_codigo`, `procedimiento`, `prioridad`, `fecha_limite`,
`estado_verificacion`, `etiqueta_realidad`.

### 1.3 Cambios en `blueteam.py` (ingesta, aditivos)

- **Supresión de falsos positivos** en `ingest_engine_result`
  (`_find_matching_false_positive`): coincide herramienta + regla +
  archivo + el mismo SHA-256 que tenía el archivo cuando se descartó
  (el hash se toma de la primera evidencia del hallazgo descartado).
  Si el archivo cambió, el hallazgo reaparece. La supresión queda en
  el log (`bh.falso_positivo.suprimir`) y se cuenta en el resultado.
- **Deduplicación de evidencias**: la misma herramienta con la misma
  regla no añade otra evidencia al mismo hallazgo (se cuenta en
  `evidencias_deduplicadas`). Corrige el §6.1 de Fase 2: la doble
  ejecución de YARA-X en el flujo A duplicaba evidencias y eventos.
  Una segunda herramienta distinta sí añade evidencia (doble técnica).
- La fusión por (auditoría, tipo, archivo) y el resto de la ingesta no
  cambian; los 141 tests existentes siguen en verde.

### 1.4 Cambios en `engines.py` (parsers, aditivos)

- `parse_semgrep_json` prefiere `extra.metadata.bd_matriz` (validado
  `BD-\d{2}`) y `bd_tipo` cuando están presentes; sin metadato, la
  heurística por nombre de regla (compatibilidad con salidas de muestras
  y binarios falsos). Nuevas ramas: sw-fetch → BD-14 (antes que fetch),
  redirect → BD-10, encoded-url → BD-08, settimeout → BD-04,
  child-process → BD-03 (rama por defecto).
- `parse_yarax_output` con tabla explícita `_YARA_RULE_TO_BD`
  (6 reglas propias) + heurística anterior como fallback
  (webshell → BD-01, resto → BD-28). Tipo SECRETO_EXPUESTO para BD-16.
- No se cambian los mapeos existentes que las pruebas afirman
  (ClamAV Eicar → BD-28, YARA webshell → BD-01, Semgrep eval → BD-04,
  fetch → BD-07, Gitleaks → BD-16, Trivy CVE → BD-22).

### 1.5 Reglas nuevas (validadas con los motores reales, §3)

- `tools/rules/sentinel-semgrep.yaml`: 3 → **11 reglas**. Nuevas:
  `sentinel-js-child-process` (BD-03), `sentinel-js-exfil-fetch` y
  `sentinel-js-exfil-axios` (BD-07), `sentinel-js-obfuscation` (BD-02),
  `sentinel-js-encoded-url` (BD-08), `sentinel-js-redirect` (BD-10),
  `sentinel-sw-fetch` (BD-14, solo `sw.js`/`service-worker.js`),
  `sentinel-js-settimeout-string` (BD-04). Las 3 de Fase 2 llevan ahora
  `bd_matriz` (BD-04, BD-04, BD-16). Digests en
  `MANIFIESTO-HERRAMIENTAS.md` (§ «Reglas propias»).
- `tools/rules/sentinel-core.yar`: 5 → **6 reglas**. Nueva:
  `SENTINEL_Miner_CoinHive` (CoinHive/cryptonight/`\bminer\b`, BD-09).

### 1.6 CLI (`sentinel/cli.py`, 14 comandos `bh-*`)

`bh-catalogo`, `bh-scan-submit` (DEMO-SIMULADO por defecto; `--real`
solo para auditorías reales autorizadas), `bh-scan-run` (con
`--tools-dir`, `--rules-yara`, `--rules-semgrep`), `bh-scan-list/show/
report`, `bh-clasificar`, `bh-clasificar-todos`, `bh-ficha`,
`bh-correccion`, `bh-verificar`, `bh-correcciones`,
`bh-quarantine-show`, `bh-resumen`. Descripción del parser actualizada
a «Fase 1 + Fase 2 + Fase 3».

## 2. Pruebas

**170 pruebas en verde** (`.venv/bin/python tests/run_tests.py`,
~90 s, 0 fallos): 86 Fase 1 + 55 Fase 2 + **29 nuevas de Fase 3**
(`tests/test_backdoor.py`, 588 líneas). Las 141 existentes no se
tocaron y siguen en verde.

Reparto de las 29 nuevas: catálogo (6: 30 entradas con todos los
campos, reparto 11/18/1, plazos, tabla regla→BD, inferencia
exacta/heurística/matriz); clasificación y ficha (6: corrección de
matriz BD-28→BD-02, webshell CRITICA mismo día, preferencia por la
detección más específica, sin evidencia conocida, permiso + no
reclasificar decidido, ficha completa con cadena de custodia);
escaneos (4: end-to-end con motores falsos + estáticas, informe de
cierre, permiso, estáticas BD-11/12/25); correcciones (5: ciclo
completo, solo CONFIRMADO + una por ficha, RECHAZADO mantiene
CONFIRMADO, quien corrige no verifica, permisos); falsos positivos y
dedup (2); cuarentena (2); reglas reales (3: Semgrep real con las 8
reglas nuevas + BD, YARA real minero BD-09, archivo limpio sin
detecciones); migración (1).

Fixtures nuevos `tests/fixtures_fase3/` (9 archivos + 2 subdirectorios,
todos sintéticos y marcados): `exfil.js` (BD-07), `redirect.js` (BD-10),
`obfuscated.js` (BD-02/BD-04), `childproc.js` (BD-03), `miner.js`
(BD-09), `sw.js` (BD-14), `settimeout.js` (BD-04), `encodedurl.js`
(BD-08), `lifecycle/package.json` (BD-12), `package-lock.json` (BD-25),
`.github/workflows/deploy.yml` (BD-11). Humo CLI:
`tests/humo-fase3.sh`.

## 3. Humo extremo a extremo con motores reales

`tests/humo-fase3.sh` (SENTINEL_DATA temporal; usuarios demo; activo
propio verificado V-1; solicitud APR con los 6 pasos; aprobación del
Propietario con step-up MFA; copia auditada = fixtures_fase2 +
fixtures_fase3; reglas reales):

- 11/11 trabajos completados, 0 fallidos (flujos A+D bajo una AUT).
- **16 hallazgos, 16 clasificados, 0 sin clasificar**, en 15 tipos BD:
  BD-01×1, BD-02×1, BD-03×1, BD-04×2, BD-07×1, BD-08×1, BD-09×1,
  BD-10×1, BD-11×1, BD-12×1, BD-14×1, BD-16×1, BD-22×1, BD-25×1,
  BD-28×1. Etiqueta DEMO-SIMULADO.
- Hallazgo HAL-2026-005 (obfuscated.js, BD-02): revisión → CONFIRMADO
  por doble técnica (Semgrep + YARA-X) → cuarentena (copia, original
  intacto) → consulta de cuarentena registrada → corrección R-02 →
  VERIFICADA por el Verificador (persona distinta) → hallazgo RESUELTO,
  ficha BH-2026-005 completa.
- Informe de cierre: «Con las técnicas aplicadas, en la fecha del
  escaneo, no se detectaron hallazgos confirmados pendientes. Esto NO
  afirma limpieza absoluta.» Confirmados abiertos: 0.
- `audit-verify`: ok=true, 101 entradas, cadena intacta.
- Copia forense re-verificada: **52/52 OK** (solo lectura de bytes del
  manifiesto SHA-256; sin git, sin ejecución).

## 4. Decisiones de diseño (registradas aquí; el agente principal las fusiona en MASTER-PROGRESS.md)

- **D1 — El clasificador BH es autoritativo, los parsers no.** Los
  parsers asignan un BD provisional; la clasificación alinea
  matriz/tipo/gravedad/confianza con el catálogo y corrige el hallazgo.
- **D2 — Desempate entre varias evidencias**: mayor gravedad; en
  empate, menor número BD (detección más específica). Determinista.
- **D3 — La etiqueta de realidad se fija en la clasificación**
  (por defecto PENDIENTE; el escaneo la fija a DEMO-SIMULADO/REAL según
  su `demo`). Un hallazgo sin clasificar no tiene etiqueta.
- **D4 — Un AUT para los flujos A+D** del mismo escaneo (el AUT se
  consume solo cuando no quedan trabajos pendientes de él).
- **D5 — La corrección no cierra la incidencia**: el ciclo de vida de
  la incidencia sigue siendo manual (ver §1.1).
- **D6 — BD-12 recursiva, BD-25 solo raíz** (§6).
- **D7 — Deriva de identificadores (§6)**: se mantienen `sentinel-` y
  `SENTINEL_*`.
- **D8 — `quarantine_detail` exige `incidente.gestionar`** (§5.2).

## 5. Errores encontrados y corregidos

### 5.1 `sqlite3.Row` sin `.get` (defecto real, en `blueteam.py`)

`_find_matching_false_positive` llamaba `fp.get("hallazgo_id")` sobre
una `sqlite3.Row`, que no tiene `.get` → AttributeError al re-ingerir
un hallazgo descartado como FP. Corregido: convertir la fila a `dict`
antes de usarla. Detectado por `test_falso_positivo_suprimido_…`.

### 5.2 `quarantine_detail` sin control RBAC (hueco real, en `backdoor.py`)

La función registraba el acceso pero no exigía ningún permiso: el
Lector podía consultar entradas de cuarentena. Corregido: exige
`incidente.gestionar` antes de registrar la consulta (un intento
denegado no queda como CONSULTA). El Lector sigue consultando
dashboard, informes e incidentes (doc 12 §3.8). Detectado por
`test_cuarentena_consulta_requiere_permiso`.

### 5.3 `metavariable-regex` de Semgrep ancla al inicio y no cruza líneas

En Semgrep 1.188.0 la regex se aplica con semántica `re.match` (no
`re.search`) y `.` no cruza saltos de línea. Las dos reglas de
exfiltración no disparaban: primero por falta de `.*` inicial,
después porque el objeto de opciones es multilínea. Corregido con
`(?s).*(localStorage|document\.cookie|sessionStorage).*` en ambas
reglas. Verificado con 7 variantes de regla mínima antes de fijar la
corrección (patrón solo, regex sobre $URL, `.*`, `metavariable-pattern`,
`(?s).*`, `[\s\S]*`). Documentado en `tools/README.md` y en el YAML.

### 5.4 BD-12 solo miraba el `package.json` raíz

La comprobación original leía solo `root/package.json`; el fixture
estaba en `lifecycle/package.json` y no disparaba. Corregido:
recursivo con `rglob`, excluyendo `node_modules` (dependencias
instaladas, no código del activo).

### 5.5 El humo no copiaba `.github` (oculto)

`cp -r tests/fixtures_fase3/*` no expande directorios ocultos: el
workflow BD-11 no llegaba a la copia (15 hallazgos, sin BD-11).
Corregido: `cp -r tests/fixtures_fase3/.` (16 hallazgos, con BD-11).
Las pruebas unitarias usan `shutil.copytree` y no tenían este problema.

### 5.6 Subcadenas de clasificación incompletas

`infer_bd_id` no resolvía `malware_generic` → BD-28 ni
`javascript.lang.security.audit.eval-detected` → BD-04 (la tabla de
subcadenas no tenía «malware», «eval» ni «obfuscat»). Añadidas las tres
subcadenas, espejo de la heurística del parser (Fase 2). Sin ellas,
reglas de terceros con esos nombres no clasificarían.

### 5.7 Supuestos corregidos en las pruebas (no en el producto)

- `run_engine` devuelve estado `"OK"`, no `"COMPLETADO"`.
- `scan_report` no tiene clave `estado` en la raíz: es
  `informe["escaneo"]["estado"]`; `clasificados` y `sin_clasificar`
  son listas de códigos, no conteos.
- La ficha BH usa `hallazgo_codigo`, `tipo_catalogo` y
  `procedimiento_recomendado` (no `codigo`, `tipo`, `procedimiento`);
  `cadena_custodia` es un dict, no una lista.
- `quarantine_detail` devuelve la fila de cuarentena + `ficha` +
  `accesos` (no claves `cuarentena`/`hallazgo`).
- El estado de una entrada en cuarentena es `EN_CUARENTENA`.
- `infer_bd_id` exige `tipo` y `matriz_id` como argumentos.
- Sin matriz declarada y con herramienta/regla desconocidas, el
  clasificador no inventa un BD (ValidationError): el test original
  pasaba `matriz_id="BD-28"` y clasificaba por el fallback, como está
  diseñado.

## 6. Observaciones y pendientes

### 6.1 Semgrep `extra.lines` es «requires login» (verificado)

Ejecución real 2026-12-04 sobre `tests/fixtures_fase2/secret_test.txt`
con la regla `sentinel-aws-key`: `extra.lines == 'requires login'`.
En Semgrep CE 1.188.0 (OSS) el contenido de la línea coincidente no
está disponible sin `semgrep login`, que el diseño prohíbe. Por tanto
el §6.3 de Fase 2 sigue parcialmente abierto: el registro de secretos
se alimenta solo de Gitleaks/Trivy (que sí devuelven el valor para
redactarlo y hashearlo); los secretos detectados por Semgrep/YARA-X
quedan como hallazgo + evidencia, sin entrada en el registro. No se
inventa ningún valor.

### 6.2 Deriva de identificadores (decisión D7)

Se mantienen el prefijo `sentinel-` en el código (módulos, comandos,
prefijos `sentinel-verify-`) y las reglas YARA `SENTINEL_*`:
son identificadores internos y renombrarlos rompería las 170 pruebas
y las referencias entre reglas, parsers y catálogo. El nombre del
proyecto en la interfaz, los informes y la maqueta es Zayd-A. La
alineación completa queda para una fase de implementación futura
autorizada, si Lemir la pide.

### 6.3 Limitaciones conocidas

- **BD-25 solo raíz**: `_check_lockfile` revisa solo el
  `package-lock.json` raíz; un monorepo con varios lockfiles no queda
  cubierto. BD-12 sí es recursiva (§5.4).
- **BD-27 (archivo oculto)**: el inventario marca archivos ocultos;
  en el humo no apareció porque `_walk` lista archivos, no directorios
  (`.github/` como directorio no genera hallazgo; sus archivos sí se
  escanean). La clasificación BD-27 está cubierta por prueba unitaria
  de ingesta directa.
- **Trivy DB**: descargada 2026-12-04 22:02 UTC, caduca
  2026-12-05T19:09:31Z; se renueva sola en el próximo escaneo.
- **Fase 2 §6.2** (redacción incidente: doc 12 vs doc 08): sigue
  abierto, no es de esta fase. **Fase 2 §6.4** (`bt-quarantine` exige
  ruta absoluta): sigue abierto.
- **YARA Rules** (colección externa, curación con commit fijado):
  pendiente desde Fase 2; se usan reglas propias.
- **Betterleaks vs Gitleaks**, **licencia Wazuh**, **lista A**,
  **primer activo real**: pendientes del Propietario.

### 6.4 Límites respetados (verificables)

Sin análisis de la copia forense ni de ORACULOTIPS (auditoría
BLOQUEADA, sin autorización); sin ejecución de muestras sospechosas
reales; sin Wazuh (Fase 6); sin Hydra (Fases 4/5, instalación no
autorizada); sin escaneo de red; sin despliegue; sin gastos; sin
GitHub/Vercel/Supabase; sin credenciales reales. Solo fixtures
sintéticos creados para esta fase. La copia forense solo se
re-verificó por hash (52/52, lectura de bytes, sin git ni ejecución).
No se tocaron los docs 01–15, REGISTRO-CAMBIOS-DISENO.md ni
MASTER-PROGRESS.md (concurrencia DC-04; la fusión la hace el agente
principal).

## 7. Archivos modificados / creados

| Archivo | Cambio |
|---|---|
| `sentinel/backdoor.py` | Nuevo (1.000 líneas): catálogo, inferencia, clasificación, escaneos, estáticas, correcciones, cuarentena |
| `sentinel/db.py` | `migrate_fase3` (3 tablas + 6 columnas) |
| `sentinel/blueteam.py` | Supresión FP + deduplicación de evidencias en la ingesta; corrección `sqlite3.Row` (§5.1) |
| `sentinel/engines.py` | `parse_semgrep_json`: `bd_matriz` preferente + ramas nuevas; `parse_yarax_output`: tabla explícita + fallback |
| `sentinel/cli.py` | 14 comandos `bh-*`; descripción del parser |
| `tools/rules/sentinel-semgrep.yaml` | 3 → 11 reglas (+ `bd_matriz` en las 3 existentes) |
| `tools/rules/sentinel-core.yar` | 5 → 6 reglas (+ `SENTINEL_Miner_CoinHive`) |
| `tests/test_backdoor.py` | Nuevo (588 líneas, 29 pruebas) |
| `tests/fixtures_fase3/` | Nuevo (9 fixtures + `lifecycle/`, `.github/workflows/`) |
| `tests/humo-fase3.sh` | Nuevo (humo CLI con motores reales) |
| `README.md` | Sección Fase 3; pruebas 141 → 170 |
| `tools/README.md` | Reglas 5→6 YARA / 3→11 Semgrep; nota `metavariable-regex` |
| `MANIFIESTO-HERRAMIENTAS.md` | Sección «Reglas propias» con digests SHA-256 |
| `../INFORME-FASE-3-EJECUTIVO.md` | Nuevo (este informe) |
| `../INFORME-FASE-3-TECNICO.md` | Nuevo |
