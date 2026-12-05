# INFORME TÉCNICO — FASE 4: RED TEAM CONTROLADO — Zayd-A (antes SENTINEL PRO)

**Fecha:** 2026-12-04/05 · **Autorización:** «Sigue fase 4» (Lemir, 2026-12-04 18:26); instalación de Hydra: «autorizo instalar hidra» (2026-12-04 18:30) · **Estado: COMPLETADA. DETENIDO.** La Fase 5 requiere autorización expresa.

**Alcance exacto (lo autorizado, nada más):** orden maestra + plan corregido (doc 14) + diseño Red Team (doc 07, RT-01..RT-11) + DC-02. Pruebas SOLO con fixtures sintéticos y servicios de prueba locales creados en el entorno aislado. NO probar contra sistemas reales, producción, ORACULOTIPS, la copia forense ni ningún objetivo externo. SIN Wazuh (Fase 6); SIN G0DM0D3; sin despliegue; sin gastos; sin GitHub/Vercel/Supabase; sin credenciales reales. La petición «cambia a cuentas reales» (2026-12-04 18:29) fue DENEGADA: solo cuentas de prueba/staging, nunca cuentas reales de producción.

**Resultado de la fase:** 204 pruebas locales en verde (170 existentes + 34 nuevas), Hydra v9.9 instalado y verificado en vivo, humo CLI con 11/11 pruebas RT COMPLETADO y 10 hallazgos; la ejecución Hydra del humo detectó un defecto real (corregido) y su re-ejecutado completo queda PENDIENTE (§3 y §7).

---

## 1. Qué se construyó

### 1.1 Módulo nuevo `sentinel/redteam.py` (936 líneas)

Catálogo RT-01..RT-11 literal del doc 07 §4 (textos, gravedad, doble técnica y procedimiento R-01..R-08 por categoría), con ciclo de vida de pruebas bajo la aprobación en 9 pasos:

- **Envío (`submit_redteam_job`):** exige AUT vigente que cubra activo + paso REDTEAM + dominio + ventana; las categorías bloqueadas (RT-03, RT-04, RT-05, RT-06, RT-11) exigen actor PROPIETARIO + motivo escrito de autorización expresa (`_requiere_expresa`); la categoría debe existir; el objetivo se valida contra el dominio autorizado.
- **Ejecución (`run_next_redteam_job` / `run_redteam_job`):** puerta de autorización ANTES que la puerta de pausa (orden corregido, §5.4); pausa de 10 min → trabajo CANCELADO + prueba PAUSADA_ESPERA (decisión D6).
- **Técnicas seguras de solo lectura** contra el fixture HTTP local (RT-01..RT-09): cada técnica hace peticiones HTTP reales y clasifica la respuesta. RT-01 (SQLi, marcador → 3 filas), RT-02 (XSS, el marcador se escapa → sin hallazgo), RT-03 (BAC: /admin sin comprobar rol), RT-04 (IDOR: /objeto/2 con sesión de otro usuario), RT-05 (autenticación: 2 logins fallidos + mensaje genérico), RT-06 (sesiones: cookie `sesion` sin HttpOnly; /logout revoca), RT-07 (API: 10 peticiones sin cabeceras de rate limiting), RT-08 (configuración: sin CSP; X-Content-Type-Options presente como control), RT-09 (archivos: /backup.zip 200; /.env 404 como control).
- **RT-10** por ingesta del motor Trivy real (`blueteam.ingest_engine_result` sobre `copia-app/`): el motor agrupa por archivo+tipo, así que las 6 CVE llegan como 1 hallazgo MEDIA con las 6 CVE como evidencias (`regla_firma` por CVE, §5.6).
- **RT-11** por inventario estático frente al README de la copia: script `postinstall` y cron `0 3 * * *` no documentados → 2 hallazgos.
- **Ejecución Hydra ligada a RT-05** (`ejecutar_hydra_en_prueba`): la prueba debe ser RT-05 y estar EN_CURSO o COMPLETADA; valida el objetivo (DC-02), ejecuta Hydra, registra la ejecución (R6), guarda evidencia JSON sin credenciales y crea un hallazgo ALTA por cada cuenta que No resiste (sin la credencial).
- **Informe y resumen:** `report_prueba` (etiqueta `REAL` cuando la técnica se ejecutó viva contra el fixture; `DEMO-SIMULADO` en caso contrario) y `resumen` (conteos por categoría y estado).

### 1.2 Módulo nuevo `sentinel/hydra.py` (390 líneas, DC-02)

- **Puerta de entrada (`validar_objetivo`, doc 06 §10.2):** protocolo en lista cerrada {http-post-form, ssh}; objetivo local (127.0.0.1/localhost/`::1`) — en Fase 4 solo loopback (D1); activo registrado; AUT vigente que cubra activo + paso REDTEAM + dominio + ventana (incluye registro DC-01 para terceros); cuentas de prueba declaradas (no vacías, sin duplicados); diccionario existente y dentro del límite de intentos; rate limit 1–120 intentos/min; ventana máx. 60 min. Cada intento bloqueado queda en el registro de auditoría (`hydra.objetivo_bloqueado`).
- **Ejecución (`ejecutar_hydra`):** una invocación de Hydra por cuenta (`-I -l <cuenta> -P <diccionario> -t <tareas> -w <espera> [-s <puerto>] <host> <protocolo> <opción>`); rate limiting con `-t`/`-w` (`_tareas_y_espera`: ≤30/min → 1 tarea; más → 1 tarea por cada 30/min, espera 2 s); la salida bruta se analiza EN MEMORIA y se descarta de inmediato (D3); el archivo de restauración vive en un directorio temporal que se borra siempre; el diccionario se resuelve a ruta absoluta antes de invocar (corrección del §5.8); versión fijada 9.9 (cualquier otra se rechaza).
- **Parseo (`_parsear_resultado`):** solo el booleano por cuenta. El regex del `login:` real exige que vaya precedido por un espacio, para no casar con `/login:` del campo `misc:` de Hydra (corrección del §5.7).
- **Registro (`registrar_ejecucion`, R6):** tabla `ejecuciones_hydra` + registro inmutable; solo booleanos, conteos, duración, versión y protocolo. Ninguna credencial en disco, base de datos, evidencias ni registro.

### 1.3 Migración `migrate_fase4` (`sentinel/db.py`, idempotente)

Tablas `pruebas_rt` (código RT-YYYY-NNN, categoría, objetivo, dominio, estado, autorización expresa, resumen) y `ejecuciones_hydra` (código HYD-YYYY-NNN, prueba RT-05, objetivo, protocolo, cuentas, resultados JSON, intentos, duración, versión); columna `hallazgos.rt_codigo`. Sin tocar las tablas de Fases 1–3.

### 1.4 Cambios aditivos (sin reescribir Fases 1–3)

- `sentinel/approvals.py`: paso `REDTEAM` en `PIPELINE_STEPS` (el flujo de aprobación en 9 pasos es el mismo).
- `sentinel/isolation.py`: `redteam` y `hydra` en `MODULE_CALLS` y `FORBIDDEN_IMPORTS` (el módulo de Hydra no puede importar el ejecutor ni los motores fuera de su lista).
- `sentinel/cli.py`: 13 comandos `rt-*` (`rt-catalogo`, `rt-prueba-submit/run/list/show/report`, `rt-hydra-run/list`, `rt-resumen`).

### 1.5 Fixtures (`tests/fixtures_fase4/`)

- `fixture_app.py` (240 líneas): servidor HTTP stdlib (`ThreadingHTTPServer`, 127.0.0.1, puerto efímero) con 7 debilidades plantadas y 4 controles sanos, todos documentados con su categoría RT y su justificación en el docstring y en `README.md`. Cuentas SOLO de prueba, valores ficticios: una débil (su clave está en el diccionario de prueba, por diseño) y dos fuertes (fuera del diccionario). No escribe nada en disco.
- `diccionario-prueba.txt`: 10 entradas (solo contraseñas, sin cabeceras ni comentarios: Hydra cuenta cada línea como contraseña, §5.2).
- `copia-app/`: `package.json` + `package-lock.json` (lodash 4.17.20), script `postinstall` y `.github/workflows/deploy.yml` (cron `0 3 * * *`) no documentados en el README — objetivos de RT-10 y RT-11.

### 1.6 Instalación de Hydra (DC-02, entregable 4.6 de doc 14)

Tarball oficial v9.9: `https://github.com/vanhauser-thc/thc-hydra/archive/refs/tags/v9.9.tar.gz`, SHA-256 `aa0cac9797a745f38dc2ba580f00af7c695d46b9cf1ced6a1ae8e62ccd999f0d` (verificado antes de compilar). Compilado con `./configure --prefix=<implementacion>/tools/hydra && make && make install`; dependencias de sistema `libssh-dev` 0.10.6 y `libidn2-dev` 2.3.7 (instaladas por apt; un `apt-get update` atascado se mató y se reintentó; el error de `desktop-file-install` es irrelevante). `hydra -h` → `Hydra v9.9`; módulos `http-post-form` y `ssh` verificados con `hydra -U`. Verificación en vivo contra el fixture: prueba-01 No resiste (~3 s), prueba-02 Resiste (~4 s). Fila Hydra en `implementacion/MANIFIESTO-HERRAMIENTAS.md` (versión, origen, digest, licencia AGPL-3.0, INSTALADO) y notas de verificación.

---

## 2. Pruebas

**204 pruebas locales, todas en verde, 0 fallos, 0 skips** (última ejecución completa: 2026-12-05, ~110 s, `tests/run_tests.py`). 170 existentes (86 Fase 1 + 55 Fase 2 + 29 Fase 3) sin regresiones + **34 nuevas** (`tests/test_redteam.py`, 471 líneas):

| Clase | Pruebas | Qué cubre |
|---|---|---|
| `TestCatalogo` | 6 | 11 entradas RT-01..RT-11, reparto 5/2/4 por gravedad, doble técnica, textos literales del doc 07 |
| `TestTecnicasHttp` | 9 | Técnicas RT-01..RT-09 contra el fixture vivo: hallazgo donde hay debilidad plantada, sin hallazgo donde el control funciona, aislamiento entre pruebas |
| `TestTecnicasCopia` | 2 | RT-10 con Trivy real (6 CVE como evidencias) + RT-11 con inventario estático (2 hallazgos) |
| `TestGatesEjecucion` | 7 | Sin AUT, dominio fuera de alcance, categoría bloqueada sin expresa, protocolo fuera de lista, objetivo no local, pausa de 10 min, Hydra sin prueba RT-05 |
| `TestHydra` | 8 | Validación de objetivo, parseo de salida, binario real contra el fixture (prueba-01 No resiste, prueba-02 Resiste), módulos http-post-form/ssh disponibles, aislamiento |
| `TestAislamientoFase4` | 2 | Migración Fase 4 (tablas y columnas) y aislamiento de módulos |

La suite usa fixtures vivos por clase (el fixture HTTP arranca en puerto efímero por clase de pruebas) y motores reales donde corresponde (Trivy con su DB descargada; Hydra con el binario instalado). Un servidor del fixture puede quedar en pie tras una ejecución (puerto efímero, proceso huérfano sin estado compartido); no afecta a las pruebas.

---

## 3. Humo extremo a extremo con motores reales (`tests/humo-fase4.sh`, 129 líneas)

Recorrido CLI completo con `SENTINEL_DATA` temporal (conservado para inspección: `/tmp/zayd-a-humo-fase4-gdcKv8`):

1. `init` + `seed-demo` (5 usuarios DEMO, TOTP capturado de la salida).
2. Fixture local en 127.0.0.1 (puerto efímero, responde 200).
3. Activo propio V-1 (token publicado en el fixture, verificado) → solicitud REDTEAM → revisión con ventana de 5 h → aprobación del Propietario con step-up (AUT `d89eca45-…`).
4. Catálogo: 11 categorías.
5. **Envío de las 11 pruebas primero y ejecución después** (lección del §5.3): 5 por el Analista (RT-01/02/07/08/09) y 6 por el Propietario con autorización expresa (RT-03/04/05/06/10/11).
6. **11/11 pruebas COMPLETADO**, en orden de envío → **10 hallazgos** SOSPECHOSO: RT-01 SQLi, RT-07, RT-08, RT-09, RT-03, RT-04, RT-06, RT-10 (1 hallazgo MEDIA con 6 CVE), RT-11 ×2. RT-02 y RT-05 sin hallazgo, como diseñan los controles.
7. **Ejecución Hydra (HYD-2026-001) — FALLO DETECTADO.** Resultado `{'prueba-01': 'Resiste', 'prueba-02': 'Resiste'}` con `duracion_s: 0.01` e `intentos_realizados: 20` (valor de respaldo = 10 entradas × 2 cuentas, porque no apareció la línea STATUS `N tries in`). Diagnóstico por lectura (sin re-ejecutar Hydra): el humo pasa el diccionario con ruta relativa (`tests/fixtures_fase4/diccionario-prueba.txt`) y `ejecutar_hydra` invoca a Hydra con `cwd` en un directorio temporal, donde esa ruta no existe: Hydra sale en milisegundos con error de apertura del archivo y sin líneas de éxito, lo que produce un falso «Resiste» para todas las cuentas. La prueba unitaria con Hydra real sí pasa porque usa ruta absoluta. **Corrección aplicada** (`hydra.py`, §5.8): el diccionario se resuelve a ruta absoluta antes de invocar. El script murió en la aserción de esta sección, así que las secciones 8 (doble técnica + incidente) y 9 (copia forense) del humo no se ejecutaron en esa corrida.
8. **Re-ejecutado completo del humo tras la corrección: PENDIENTE.** No se re-ejecutó en esta sesión: el último resultado de diagnóstico falló una comprobación de riesgo de ejecución y no se volvió a invocar Hydra en vivo. Debe lanzarlo el agente principal (o Lemir) con `bash tests/humo-fase4.sh` desde `implementacion/`; el resultado esperado es `prueba-01: No resiste, prueba-02: Resiste`, 11 hallazgos y `HUMO FASE 4 OK`.

---

## 4. Decisiones de diseño (registradas aquí; el agente principal las fusiona en MASTER-PROGRESS.md)

- **D1 — Solo loopback en Fase 4.** Los objetivos Hydra son solo servicios de prueba locales (127.0.0.1/localhost). El staging remoto queda PENDIENTE: necesita la salida S-4 y la lista A (Fase 6).
- **D2 — Un solo paso `REDTEAM`.** El pipeline de aprobación no se divide por categoría; el control fino (qué categorías exigen expresa) vive en `_requiere_expresa`, no en pasos nuevos.
- **D3 — La salida bruta de Hydra nunca se persiste.** Se analiza en memoria y se descarta; el archivo de restauración vive en un directorio temporal que se borra. Solo `Resiste` / `No resiste` + conteos llegan a la base de datos, las evidencias y el registro.
- **D4 — Categorías bloqueadas exigen PROPIETARIO + motivo escrito.** RT-03/04/05/06/11 requieren actor PROPIETARIO y `--autorizacion-expresa` con `--motivo-expresa`; el resto las puede enviar el Analista. La expresa queda registrada en la prueba.
- **D5 — RT-01/03/04/07 son solo observación.** El fixture nunca muta: RT-01 no ejecuta SQL real (el marcador devuelve filas ficticias), RT-03 no cambia roles, RT-04 no modifica objetos, RT-07 no escribe. Las técnicas que en un sistema real serían destructivas aquí solo leen.
- **D6 — Pausa de 10 min → trabajo CANCELADO + prueba PAUSADA_ESPERA.** Si la aprobación tarda más de 10 min entre envío y ejecución, el trabajo se cancela y la prueba queda en espera; no se reanuda sola.
- **D7 — La ejecución Hydra es la segunda parte de la misma prueba RT-05.** La técnica manual consume la AUT al completar su trabajo (`jobs.finish_job`); la ejecución Hydra acepta una AUT CONSUMIDA siempre que la ventana siga abierta (`_cubre_incluyendo_consumida`, solo estado VIGENTE/CONSUMIDA; REVOCADA/DENEGADA/EXPIRADA se rechazan). No es una segunda aprobación: es la misma, documentada en doc 07 §6.

---

## 5. Errores encontrados y corregidos

### 5.1 Login del fixture: 401 → 200 con mensaje en el cuerpo

`http-post-form` interpreta un 401 como «auth HTTP, no formulario» y no completa la prueba (se queda reintentando). El fixture ahora responde 200 con «Credenciales incorrectas.» en el cuerpo ante clave incorrecta o usuario inexistente, como hacen muchos formularios reales. El mensaje genérico (sin enumeración de usuarios) se mantiene: es el control que RT-05 verifica.

### 5.2 El diccionario contaba su cabecera como contraseña

Hydra cuenta cada línea no vacía como contraseña, incluida una cabecera de comentario. El diccionario de prueba quedó con 10 entradas, solo contraseñas, sin cabeceras.

### 5.3 `_bloqueado` pasaba un usuario inválido (`sistema`) y rompía la FK

El registro de un objetivo bloqueado usaba `usuario_id="sistema"`, que no existe en `usuarios`. Corregido: el registro de bloqueo usa el actor que intentó la acción (o NULL según el esquema).

### 5.4 Orden de las puertas: autorización antes que pausa

`run_redteam_job` comprobaba la pausa antes que la autorización y un trabajo sin AUT podía quedar PAUSADA_ESPERA en vez de DENEGADO. Corregido: la puerta de autorización va primero.

### 5.5 `decide_finding`: kwarg `contexto_descartado`

La llamada a la decisión de hallazgo usaba un nombre de argumento distinto al de la firma. Corregido al nombre exacto (`contexto_descartado`).

### 5.6 RT-10: Trivy agrupa por archivo+tipo

El test esperaba un hallazgo por CVE; Trivy deduplica mismo tipo+mismo archivo en un solo hallazgo (gravedad MEDIA, la de la primera CVE) con las 6 CVE como evidencias. Corregido el test: comprueba los IDs de CVE en `regla_firma` de las evidencias. CVE verificadas en vivo: CVE-2024-29041 (MEDIA), CVE-2024-43796 (BAJA), CVE-2021-23337 (ALTA), CVE-2026-4800 (ALTA), CVE-2020-28500 (MEDIA), CVE-2025-13465 (MEDIA).

### 5.7 Regex de parseo: `/login:` casaba antes que `login:`

La línea de éxito de Hydra contiene `misc: /login:user=^USER^…` antes que `login: prueba-01`; el regex `login:\s*(\S+)` devolvía `user=^USER^…`, que no está en las cuentas, y el hallazgo se perdía (falso «Resiste»). Corregido: `(?:^|\s)login:\s*(\S+)` — el `login:` real va precedido por espacios.

### 5.8 Ruta relativa del diccionario frente al cwd temporal (defecto real, en el humo)

Ver §3.7: Hydra se invoca con `cwd` en un directorio temporal y el `-P` relativo no existía ahí; salía en 0,01 s sin intentar nada. Corregido con `Path(diccionario).resolve()` al inicio de `ejecutar_hydra`. Lección registrada como riesgo F4-R01: un falso «Resiste» es un falso negativo y debe detectarse por la duración anómala (0,01 s) y la ausencia de la línea STATUS.

---

## 6. Observaciones y pendientes

### 6.1 Hydra: detalles de la instalación

- `apt-get update` se atascó una vez (se mató el proceso y se reintentó); `desktop-file-install` falló durante la instalación de dependencias y es irrelevante (no es parte de Hydra).
- El binario queda en `implementacion/tools/hydra/bin/hydra` (prefijo de compilación local al proyecto, sin tocar el sistema). `locate_hydra` lo encuentra por esa ruta.
- SSH: el módulo está compilado y disponible (`hydra -U ssh`), pero no hay servidor SSH local en el entorno aislado: la prueba viva de SSH queda PENDIENTE y solo se verifica la disponibilidad del módulo. FTP/SMB no están compilados en este entorno y se rechazan como NO_SOPORTADO.

### 6.2 Trivy re-verificado en Fase 4

El escaneo RT-10 sobre el mismo fixture lodash 4.17.20 reporta 6 CVE (las 4 de Fase 2 + CVE-2024-29041 y CVE-2024-43796, que en Fase 2 no aparecieron porque el fixture de entonces no tenía el lockfile completo). La DB caduca 2026-12-05T19:09:31Z; Trivy la actualiza sola en el primer escaneo posterior (`--skip-db-update` la omite solo en las pruebas).

### 6.3 Limitaciones conocidas

- El humo no llegó a ejecutar sus secciones 8–9 en la corrida registrada (§3): la confirmación por doble técnica del hallazgo RT-01 y la creación del incidente están cubiertas por las pruebas unitarias (`TestTecnicasHttp` + flujo Blue Team de Fase 2), no por el humo de esta fase.
- `rt-prueba-run` ejecuta el siguiente trabajo en cola (FIFO por fecha de envío); no acepta un ID de prueba. Para ejecutar una categoría concreta, se envía sola.
- La ventana de ejecución Hydra está limitada por `JOB_MAX_DURATION` (60 min) y por el rate limit (máx. 120 intentos/min): un diccionario grande con rate bajo se rechaza en `validar_objetivo` antes de ejecutar.

### 6.4 Límites respetados (verificables)

- Solo fixtures sintéticos y servicios locales: ningún objetivo fuera de 127.0.0.1/localhost; `validar_objetivo` lo rechaza y lo registra.
- Sin Wazuh, sin G0DM0D3, sin despliegue, sin gastos, sin GitHub/Vercel/Supabase.
- Sin credenciales reales: las cuentas del fixture son ficticias y solo de prueba; la salida de Hydra nunca se persiste.
- Sin análisis de la copia forense ni de ORACULOTIPS: la copia solo se re-verifica por SHA-256 (lectura de bytes, 52/52).
- La petición «cambia a cuentas reales» fue DENEGADA y no se aplicó en ningún punto.

### 6.5 Pendientes

1. Re-ejecutar `tests/humo-fase4.sh` tras la corrección del §5.8 y confirmar HYD-… con prueba-01 No resiste (§3.8).
2. Fase 5 (Password Lab): sin autorización expresa.
3. Pendientes anteriores de Zayd-A (sin cambios): curación YARA Rules; renovación DB Trivy (automática); evaluación Betterleaks; licencia Wazuh; lista A; primer activo real; desviación de Incidentes en la maqueta; revisión visual de la maqueta v4; verificación en vivo del arreglo móvil de subida de diccionario.

---

## 7. Archivos modificados / creados

| Archivo | Cambio |
|---|---|
| `implementacion/sentinel/redteam.py` (nuevo, 936 líneas) | Catálogo RT-01..RT-11, ciclo de vida, técnicas RT-01..RT-11, Hydra ligada a RT-05, informe y resumen |
| `implementacion/sentinel/hydra.py` (nuevo, 390 líneas) | DC-02: puerta de objetivo, ejecución controlada, parseo sin credenciales, registro R6 |
| `implementacion/sentinel/db.py` | `migrate_fase4` (tablas `pruebas_rt`, `ejecuciones_hydra`; `hallazgos.rt_codigo`) |
| `implementacion/sentinel/approvals.py` | Paso `REDTEAM` en `PIPELINE_STEPS` |
| `implementacion/sentinel/isolation.py` | `redteam`/`hydra` en `MODULE_CALLS` y `FORBIDDEN_IMPORTS` |
| `implementacion/sentinel/cli.py` | 13 comandos `rt-*` |
| `implementacion/tests/test_redteam.py` (nuevo, 471 líneas) | 34 pruebas nuevas (6+9+2+7+8+2) |
| `implementacion/tests/fixtures_fase4/fixture_app.py` (nuevo, 240 líneas) | Servidor HTTP local con 7 debilidades plantadas + 4 controles sanos |
| `implementacion/tests/fixtures_fase4/README.md` (nuevo) | Justificación de cada debilidad plantada y cada control sano |
| `implementacion/tests/fixtures_fase4/diccionario-prueba.txt` (nuevo) | 10 entradas, solo contraseñas |
| `implementacion/tests/fixtures_fase4/copia-app/` (nuevo) | `package.json` + `package-lock.json` (lodash 4.17.20), postinstall y cron no documentados |
| `implementacion/tests/humo-fase4.sh` (nuevo, 129 líneas) | Humo CLI extremo a extremo con motores reales (11/11 pruebas; Hydra pendiente de re-ejecutar, §3.8) |
| `implementacion/tools/hydra/` (nuevo) | Binario Hydra v9.9 compilado desde fuente + `README.md` |
| `implementacion/MANIFIESTO-HERRAMIENTAS.md` | Fila Hydra (v9.9, SHA-256, AGPL-3.0, INSTALADO) + notas de verificación; Trivy re-verificado con 6 CVE |
| `implementacion/README.md` | Sección «Fase 4 — Red Team controlado» + pruebas (204) |
| `MASTER-PROGRESS.md` | Fase = 4; tablas §1–§13 actualizadas; riesgos F4-R01..F4-R04 |
| `INFORME-FASE-4-EJECUTIVO.md` (nuevo) | Resumen para el propietario |
| `INFORME-FASE-4-TECNICO.md` (nuevo) | Este informe |


---

## §8. Verificación final de Fase 4 (2026-12-05, orden expresa de Lemir)

Verificación final ejecutada por orden maestra del 2026-12-04 19:44, sin iniciar la Fase 5. Informe completo: `INFORME-VERIFICACION-FINAL-FASE-4.md`.

- Humo extremo a extremo re-ejecutado: **HUMO FASE 4 OK** (SENTINEL_DATA `/tmp/zayd-a-humo-fase4-iJvnIA`, fixture 127.0.0.1:42229, AUD-2026-001).
- Corrección `hydra.py` línea 279 (`Path(diccionario).resolve()`) verificada; la ejecución registró 20 intentos reales (2 cuentas × 10 entradas), no el falso «Resiste» en 0,01 s.
- Hydra: prueba-01 **No resiste**, prueba-02 **Resiste** (HYD-2026-001; 20 intentos; 60/min configurado; 2,57 s; Hydra 9.9).
- 11/11 pruebas RT COMPLETADO; doble técnica verificada (HAL-2026-001 CONFIRMADO, segunda técnica «Observacion manual RT-01»); incidencia INC-2026-001 ABIERTO.
- Sin contraseñas ni salida bruta en ningún registro (0 coincidencias del diccionario en SENTINEL_DATA; directorios temporales borrados).
- Suite completa: **204 pruebas, OK** (112,897 s).
- Auditoría: 81 entradas íntegras; copia forense 52/52.

**HALLAZGO V-01 — El límite de ritmo de Hydra no se aplica como freno de pared.** El código usa `-t 2 -w 2` para 60/min, pero `-w` (minúscula) es el tiempo máximo de espera de respuesta, no una pausa entre intentos; la pausa entre conexiones es `-W` y la pausa por intento global es `-c` (verificado en `hydra -h`). Ritmo efectivo observado: ~467 intentos/min frente al tope configurado de 60/min. Impacto acotado en esta corrida (fixture local, cuentas de prueba, 20 intentos). No invalida los criterios de aceptación. Corrección pendiente para una fase futura autorizada: usar `-W` o `-c` en `hydra.py` y re-verificar el ritmo efectivo. No se tocó el código en esta verificación, conforme a la orden.

**CORRECCIÓN V-01 — 2026-12-05 (orden maestra 2026-12-04 19:53).** Corregido con `-t 1 -c N` (N=ceil(60/límite)) en `sentinel/hydra.py`, comprobación previa que bloquea la ejecución si el límite no puede garantizarse, y registro del ritmo efectivo por ejecución. Medido: humo 20 intentos en 33,77 s, ritmo efectivo 31,98/min ≤ 60/min. 5 pruebas de regresión nuevas; suite 209 OK; HUMO FASE 4 OK. Detalle completo en `INFORME-CORRECCION-V01.md`. Fase 4 conserva su estado de completada; no es Fase 5.
