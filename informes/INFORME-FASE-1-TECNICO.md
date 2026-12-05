# INFORME TÉCNICO — Fase 1: Fundación y seguridad (Zayd-A)

**Fecha:** 2026-12-04
**Autorización:** Lemir, 2026-12-04 14:44 («Sí, corrige y empieza Fase 1»)
**Alcance:** orden §3 Fase 1 (bloques 1A + 1B del plan, doc 14 §3). Solo
`~/workspace/your_files/sentinel-pro/implementacion/`.
**Estado:** COMPLETADA. DETENIDO: no se inicia la Fase 2.

---

## 1. Qué se hizo (por área de trabajo)

### 1.1 Arquitectura del proyecto

Estructura de módulos según doc 01 (9 subsistemas), como esqueleto funcional
local: `sentinel/` con 21 módulos. Frontend = CLI local + servidor mínimo en
localhost (solo panel vacío + `/api/status`); backend = servicios en
`auth.py`, `assets.py`, `approvals.py`, `jobs.py`; motor = ejecutor
esqueleto en `jobs.py` (sin herramientas); cola = tabla `trabajos` en
SQLite; autorizaciones = `approvals.py`; registro = `audit_log.py`;
evidencias = `evidence.py`; roles = `rbac.py`; informes = esquema presente,
sin lógica (Fase 6). Los motores de análisis son fases posteriores y NO se
implementaron: no hay YARA-X, ClamAV, Semgrep, Gitleaks, Trivy ni Wazuh en
esta fase.

### 1.2 Aislamiento del laboratorio

- **Límites entre componentes** declarados en `isolation.py`
  (`MODULE_CALLS` y `FORBIDDEN_IMPORTS`) y comprobados por pruebas:
  `jobs` (ejecutor) no importa `auth`, `secrets_store` ni `db`; `ssrf` no
  importa ningún módulo de red (`socket`, `urllib.request`, `requests`,
  `http.client`).
- **El motor nunca pide datos al backend ni tiene credenciales:** recibe
  todo lo necesario con el trabajo (autorización, dominio, entrada).
- **Separación de procesos/redes declarada en configuración:** en esta fase
  local los módulos comparten el proceso de CLI con interfaces explícitas;
  en despliegue real van en procesos/máquinas separados. La separación
  lógica existe desde el día 1.
- **Almacenamiento local aislado:** todo bajo `implementacion/data/`
  (SQLite, secretos, fixtures, evidencias). Nada sale de esa carpeta.

### 1.3 RBAC y separación de responsabilidades

Matriz única en `db.py` (`ROLE_PERMISSIONS`) y `rbac.py`, tomada de doc 12
§3.8 y doc 10 §9. Reglas duras: solo el Propietario aprueba/deniega/revoca
(`OWNER_ONLY`, defensa en profundidad aunque la matriz tuviera un error);
solo el Propietario cambia la lista A; el Lector solo consulta; el
Verificador no solicita/lanza trabajos ni aprueba; el Analista no aprueba ni
cambia roles. Verbos F0-H05: el usuario solicita/lanza, el sistema ejecuta.

### 1.4 Autenticación y sesiones (control 03)

- Argon2id (`argon2-cffi==25.1.0`), parámetros OWASP: 19 MiB, 2 iteraciones,
  1 hilo; contraseña mínima 12 caracteres.
- Bloqueo: 5 fallos seguidos → 15 min; 10 acumulados en 1 h → 1 h.
- Sesión: **exactamente los 13 campos** del control 03 §2 / doc 12 §3.13
  (sin 14.º campo inventado). Identificador opaco de 256 bits; en la base
  de datos solo su hash SHA-256 (tabla `sesion_tokens`); en el registro se
  usa el `id` de la sesión, nunca el identificador.
- Expiración absoluta 8 h, inactividad 30 min, rotación cada 60 min,
  revocación inmediata (usuario / Administrador / sistema). Al cambiar la
  contraseña o el rol, o al bloquear la cuenta: TODAS las sesiones pasan a
  REVOCADA.
- MFA TOTP (RFC 6238, ventana 30 s, tolerancia ±1 paso), obligatorio para
  Propietario, Administrador y Analista; secreto en el almacén local de
  secretos (0600), nunca en la base de datos; 8 códigos de recuperación de
  un solo uso (solo sus hashes). Step-up de 15 min para aprobar: el MFA del
  inicio de sesión cuenta durante 15 min (control 03 §5.3); después, exige
  verificarlo de nuevo.
- Transporte/cookies (control 03 §8): sin despliegue en esta fase, las
  marcas (`HttpOnly`, `Secure`, `SameSite=Lax`, prefijo `__Host-`) están
  documentadas en el diseño y se aplican cuando exista el servidor web real;
  el servidor local mínimo emite las cabeceras `X-Content-Type-Options`,
  `X-Frame-Options` y `Referrer-Policy`.

### 1.5 Registro inmutable

`audit_log.py`: append-only con hash encadenado SHA-256
(`hash_n = SHA-256(hash_{n-1} || contenido_canónico_n)`). Cobertura: inicios
de sesión (incluidos fallidos), cambios de rol, autorizaciones, trabajos,
evidencias, exportaciones, configuración, límites y emergencias. No existe
ninguna función de borrado o edición (comprobado por prueba). Verificación
de integridad en `audit_log.verify_chain` (recorre la cadena y localiza la
primera entrada rota).

### 1.6 Recursos y recuperación (control 04, adaptado)

Wazuh NO existe en esta fase (componente de la Fase 6). Implementado:
límites por componente (backend/motor/cola/registro/evidencias: cuota de CPU
%, memoria MB, disco MB) en `config.py`; duración máxima por prueba 60 min;
reintentos 3; concurrencia máxima 2 trabajos; respuesta máxima 5 MB.
Degradación segura: disco de evidencias con aviso 70 %, bloqueo de ingesta
85 % (registrado, la plataforma sigue respondiendo) y emergencia 90 %.
`limits.py` expone `resource_report()` y `check_ingest_allowed()`.

### 1.7 Verificación de propiedad y alcance (control 02)

Entidad Activo con estado operativo y estado de verificación separados
(doc 12 §3.1). V-1/V-2/V-3 implementados contra **fixtures locales**
(`fixtures.py`, dominios `.local`), nunca contra dominios reales ni con
llamadas de red. Reglas: token de un solo uso, 7 días, se muestra una vez y
solo se guarda su hash; verificación 90 días; aviso 14 días antes; al caducar
sin renovar → EXCLUIDO con motivo «Verificación caducada»; 3 intentos
fallidos → bloqueo 24 h; V-3 con doble responsable (mismo declarante y
revisor → PENDIENTE); marca de sospecha (lista inicial documentada en
`assets.py`) que exige V-3; la verificación NO autoriza pruebas. Lista B por
autorización (coincidencia exacta, sin comodines implícitos); lista A global
solo como inventario (sus URLs y fingerprints los fija el Propietario,
control 02 §7.3 — PENDIENTE).

### 1.9 Modelo de autorización DC-01 (decisión del propietario, 2026-12-04 15:06)

- **Entidad nueva `RegistroAutorizacion`** (doc 12 §3.15, 12 campos con hash
  SHA-256 de integridad): autorizador, relación (DUENO/ADMIN/PROFESOR),
  contacto, alcance, fecha y vencimiento, estado (VIGENTE/EXPIRADA/
  REVOCADA). Distinta de la Autorización interna (AUT-XXX).
- **Activo con campo `origen`** (PROPIO/TERCERO). La verificación de
  propiedad se mantiene para los activos propios.
- **Enforcement en la cola** (`approvals.execution_allowed`, comprobado por
  el ejecutor al solicitar y al ejecutar): propio → basta la AUT vigente;
  tercero → AUT vigente **y** registro válido y vigente. Sin registro
  válido, no hay pruebas activas contra ese activo. El registro lo crea y
  lo revoca solo el Propietario; vence automáticamente y no se reactiva.
- **Documentos actualizados:** 05 §10.5, 10 §1 y §8, 12 §3.1/§3.15/§7,
  control 02 §3.2.8 y §7, `REGISTRO-CORRECCIONES-FASE-0.md` §DC-01
  (incluye el análisis de conflicto con las 14 correcciones de Fase 0: la
  regla «solo se auditan activos propios» queda sustituida por la decisión
  expresa del propietario, con un control más estricto — dos
  autorizaciones — y F0-H01 intacto).
- **Permisos nuevos:** `autorizacion_tercero.gestionar` (solo Propietario),
  `autorizacion_tercero.ver` (Propietario, Administrador, Analista,
  Verificador).

### 1.10 Límites de acceso entre componentes

`isolation.py` + `ssrf.py`: el ejecutor solo acepta destinos de la allow-list
S-1–S-6 **como configuración**, sin llamadas de red reales en esta fase. La
validación SSRF (control 01 §3–§4) decide si un destino estaría permitido:
normalización (§3.1), pertenencia a la allow-list (§3.2), validación de
todas las IP resueltas (§3.3), redirecciones solo en S-2 (máx. 2, mismo
dominio) (§3.4) y límites por petición (§3.5). En Fase 1 la resolución DNS
la aporta el llamador/fixture (IP pública ficticia TEST-NET-3 `203.0.113.10`,
RFC 5737); sin resolución real no hay rebinding posible.

---

## 2. Archivos creados / modificados

### Creados (todos en `implementacion/`)

| Archivo | Líneas* | Contenido |
|---|---|---|
| `sentinel/config.py` | ~110 | Parámetros fijos aprobados |
| `sentinel/errors.py` | ~35 | Errores propios |
| `sentinel/clock.py` | ~20 | Reloj inyectable (pruebas) |
| `sentinel/db.py` | ~230 | Esquema SQLite + matriz RBAC |
| `sentinel/crypto.py` | ~90 | Argon2id, TOTP, tokens opacos |
| `sentinel/secrets_store.py` | ~70 | Almacén local de secretos (0600) |
| `sentinel/audit_log.py` | ~110 | Registro append-only + verificación |
| `sentinel/rbac.py` | ~60 | Matriz y exigencia de permisos |
| `sentinel/auth.py` | ~330 | Usuarios, login, sesiones, MFA, step-up |
| `sentinel/fixtures.py` | ~55 | Anfitrión local V-1/V-2 |
| `sentinel/assets.py` | ~300 | Activo + V-1/V-2/V-3 + origen PROPIO/TERCERO (DC-01) |
| `sentinel/third_party.py` | ~150 | Registros de Autorización de terceros (DC-01) |
| `sentinel/approvals.py` | ~330 | Aprobación en 9 pasos + emergencia |
| `sentinel/jobs.py` | ~190 | Cola + ejecutor esqueleto |
| `sentinel/ssrf.py` | ~180 | Validación SSRF (control 01) |
| `sentinel/isolation.py` | ~45 | Límites entre componentes |
| `sentinel/limits.py` | ~80 | Recursos y degradación segura |
| `sentinel/evidence.py` | ~110 | Evidencias + manifiesto SHA-256 |
| `sentinel/cli.py` | ~480 | CLI local (36 comandos) |
| `sentinel/server.py` | ~110 | Servidor mínimo localhost |
| `sentinel/__init__.py`, `__main__.py` | — | Paquete y punto de entrada |
| `requirements.txt` | 2 | argon2-cffi==25.1.0, bindings==26.2.0 |
| `README.md` | — | Ejecución local, recorrido guiado, decisiones |
| `tests/helpers.py` | ~70 | Base de pruebas (BD temporal, reloj congelado) |
| `tests/test_auth_sessions.py` | ~160 | SES-01 a SES-12, bloqueo, step-up |
| `tests/test_rbac_audit.py` | ~120 | Matriz RBAC + registro y manipulación |
| `tests/test_assets.py` | ~170 | DST-01–DST-05, DST-09, bloqueo 24 h |
| `tests/test_approvals_jobs.py` | ~230 | Flujo 9 pasos, revocación, emergencia |
| `tests/test_ssrf.py` | ~130 | SSRF-01–SSRF-12 (sin red) |
| `tests/test_isolation_limits_evidence.py` | ~190 | Aislamiento, límites, evidencias, reintentos |
| `tests/test_third_party_dc01.py` | ~170 | Modelo de autorización DC-01 (10 pruebas) |
| `tests/run_tests.py` | ~20 | Ejecutor de pruebas |

\* Líneas aproximadas (código + comentarios + docstrings).

### Modificados (fuera de `implementacion/`)

| Archivo | Cambio |
|---|---|
| `MASTER-PROGRESS.md` | Fase actual = 1; autorizaciones, decisiones, riesgos y próximo paso actualizados; corregidos los restos de numeración antigua («rama master» y «fase 7 del plan»); DC-01 registrado |
| `05-diseno-attack-surface.md` §10.5, `10-diseno-aprobacion.md` §1/§8, `12-modelo-datos.md` §3.1/§3.15/§7, `controles-pendientes/02-control-destinos-permitidos.md` §3.2.8/§7 | Cambio DC-01 (modelo de autorización con dos vías; entidad RegistroAutorizacion) |
| `REGISTRO-CORRECCIONES-FASE-0.md` | Sección DC-01 añadida (decisión, cambios, análisis de conflicto con las 14 correcciones) |
| `INFORME-FASE-1-EJECUTIVO.md` | Nuevo (este informe) |
| `INFORME-FASE-1-TECNICO.md` | Nuevo (informe técnico) |

### Comprobación menor: «control pendiente»

Quedaba **1 aparición** en los documentos de diseño corregidos (doc 15,
§ «Correcciones aplicadas», línea 301): es la nota al pie que describe la
propia sustitución realizada en Fase 0 («las referencias a "control
pendiente" se sustituyen por los controles aprobados»). Es un registro
histórico de la corrección, no un resto: **se deja como está** y se documenta
aquí. Los títulos de los 4 documentos de `controles-pendientes/` conservan
«Control pendiente 0X» como nombre de los documentos de diseño de Fase 0;
no se renombran para no romper las referencias que los 15 documentos y el
registro de correcciones hacen a esos títulos.

### No tocado (verificado)

- Copia forense del laboratorio (`laboratorio-ciberseguridad/evidencia/`):
  sin tocar. Sin conexiones a GitHub, Vercel o Supabase. Sin despliegue.
  Sin cambios en ORACULOTIPS ni en otros proyectos.

---

## 3. Evidencias de pruebas locales (resultados reales)

Ejecución: `.venv/bin/python tests/run_tests.py` — **86 pruebas, 86 en verde,
0 fallos** (2026-12-04, ~22 s, Python 3.12.3). Desglose por archivo:

| Archivo | Pruebas | Resultado |
|---|---|---|
| `test_auth_sessions.py` | 16 | OK (Argon2id, mín. 12, MFA, bloqueo 5→15 min, SES-01/02/03/04/05/06/07/11/12) |
| `test_rbac_audit.py` | 12 | OK (matriz 5 roles, owner-only, cadena íntegra, manipulación detectada) |
| `test_assets.py` | 12 | OK (V-1/V-2/V-3, DST-01–05, DST-09, bloqueo 24 h, caducidad 90 días) |
| `test_approvals_jobs.py` | 11 | OK (flujo completo, no extensible, ventana, revocación, emergencia) |
| `test_ssrf.py` | 14 | OK (SSRF-01–05, 06 simulado, 07–10, 12; puertos; inventario S-1–S-6) |
| `test_isolation_limits_evidence.py` | 11 | OK (aislamiento, límites, evidencias, reintentos máx. 3) |
| `test_third_party_dc01.py` | 10 | OK (sin registro no hay pruebas; con registro + AUT sí; revocación y caducidad bloquean; hash detecta manipulación; propio sin cambios) |
| **Total** | **86** | **OK** |

Pruebas de aceptación de los controles, cubiertas:

- **SES-01 a SES-12** (control 03 §9): todas cubiertas salvo SES-08
  (autorizar sin MFA configurado, rol Analista): cubierta indirectamente —
  el login exige MFA configurado para Analista, por lo que no existe sesión
  sin MFA para ese rol; la aprobación exige además step-up (SES-07).
  SES-10 (fijación de sesión): cubierta por diseño — cada login crea un
  identificador nuevo y descarta el previo; no hay sesión anónima previa
  que reutilizar en esta fase local.
- **DST-01 a DST-05, DST-09** (control 02 §6): cubiertas. DST-06 (comodín
  sin declarar): cubierta por `validate_destination` (coincidencia exacta)
  y por `submit_for_review` (la lista B se fija explícita). DST-07 (añadir
  dominio a autorización vigente desde la interfaz): cubierta por
  `test_authorization_not_extensible`. DST-08 (Administrador cambia lista
  A): cubierta por `test_admin_cannot_change_list_a`. DST-10 (elemento
  excluido en auditoría): cubierta por `is_auditable` + rechazo en
  `create_request` (activo EXCLUIDO no es auditable).
- **SSRF-01 a SSRF-12** (control 01 §6): cubiertas como validación de
  destinos sin red real. SSRF-06 (rebinding) se simula aportando dos IP
  resueltas, una privada → rechazo. SSRF-11 (S-4 origen efímero): no
  aplicable en Fase 1 (no hay despliegue temporal; el origen S-4 existe solo
  como inventario en configuración).
- **WZ-01 a WZ-06** (control 04 §8): no aplicables — Wazuh es Fase 6.

**Prueba de humo de extremo a extremo (CLI real, 2026-12-04):** `init` →
`seed-demo` (5 usuarios) → login Propietario con TOTP → `asset-register` →
`asset-token` V-1 → `fixture-publish-v1` → `asset-verify` → VERIFICADO
(90 días) → login Analista → `request-create` → `request-review` →
`step-up` + `request-approve` (Propietario) → `job-submit` → `job-run`
(COMPLETADO, DEMO-SIMULADO) → `audit-verify` → `{"ok": true, "entradas":
22}` → `dashboard` y `limits` correctos → `serve` en localhost responde
`/api/status` con `registro_integro: true`.
**Prueba de humo DC-01 (CLI real, 2026-12-04):** activo TERCERO registrado
→ `request-create` denegado sin registro → `authz-create` (VIGENTE, hash
SHA-256) → `request-create` aceptado (APR-2026-001, PROPUESTA).

**Prueba de manipulación del registro (en pruebas):** alterar el detalle de
una entrada intermedia → `verify_chain` falla con `primera_rota` en esa
entrada; borrar una entrada → la cadena se rompe. Ambas detectadas.

---

## 4. Dependencias y versiones verificadas

| Dependencia | Versión | Origen | Licencia | Verificación |
|---|---|---|---|---|
| Python | 3.12.3 | sistema | PSF | `python3 --version` |
| argon2-cffi | 25.1.0 | PyPI | MIT | `pip freeze` en `.venv` |
| argon2-cffi-bindings | 26.2.0 | PyPI | MIT | `pip freeze` en `.venv` |
| sqlite3, hashlib, hmac, secrets, http.server | stdlib 3.12 | — | PSF | sin instalación |

Instalación: solo dentro de `implementacion/.venv/` (17 MB). Nada instalado
fuera de la carpeta del proyecto. Sin gastos. Herramientas de fases
posteriores (YARA-X 1.25.0, ClamAV ≥1.5.5, Semgrep 1.188.0, Gitleaks
v8.30.1, Trivy v0.77.0, Wazuh 4.14.11) **no instaladas ni verificadas en esta
fase**; sus versiones fijadas siguen en `MASTER-PROGRESS.md` §10.

---

## 5. Decisiones tomadas y justificación

1. **Stack mínimo (stdlib + argon2-cffi).** La única dependencia externa es
   la que exige el parámetro aprobado Argon2id; todo lo demás lo cubre la
   stdlib. Menos dependencias = menos superficie (SEN-R11).
2. **Sesión con 13 campos exactos.** El control 03 §2 define 13 campos; el
   identificador opaco no es un campo de la entidad (vive en `sesion_tokens`
   solo como hash). No se inventó un 14.º campo.
3. **El MFA del inicio de sesión cuenta como step-up durante 15 min.**
   Control 03 §5.3: «el MFA se haya verificado en esta sesión y en los
   últimos 15 minutos». El login con MFA fija `mfa_verificado_en`; pasado
   ese tiempo, aprobar exige verificarlo de nuevo.
4. **Fixtures locales para V-1/V-2.** Sin llamadas de red: el fixture simula
   lo que publicaría el titular del dominio. Los dominios de prueba usan
   `.local` y no existen en DNS real.
5. **Secretos TOTP en almacén local 0600** (`data/secrets/`), como marcador
   documentado del gestor de secretos de producción (doc 14, entregable
   1.5). Las contraseñas de prueba son solo de prueba, locales, y están
   documentadas en el README.
6. **Límites de recursos de Fase 1 adaptados del control 04** (Wazuh no
   existe en esta fase): cuotas declaradas por componente + controles de
   volumen (evidencias, disco, trabajos, respuesta).
7. **El trabajo DEMO-SIMULADO no produce hallazgos.** El ejecutor esqueleto
   registra que funcionó; no inventa resultados de análisis (SEN-R13,
   SEN-R14).
8. **No se renombraron los títulos de `controles-pendientes/`.** Ver §2,
   «Comprobación menor».
9. **DC-01 — Modelo de autorización (decisión del propietario, 2026-12-04
   15:06).** Dos vías: activo propio con V-1/V-2/V-3; activo de tercero
   (amigos, escuela) con Registro de Autorización documentado (12 campos,
   hash SHA-256 de integridad). Enforcement en la cola: propio → basta la
   AUT vigente; tercero → AUT vigente **y** registro vigente. El registro lo
   crea y lo revoca solo el Propietario; vence y se revoca sin reactivación.
   Conflicto con la Fase 0 documentado en `REGISTRO-CORRECCIONES-FASE-0.md`
   §DC-01: la regla «solo se auditan activos propios» queda sustituida por
   la decisión expresa del propietario, con un control más estricto (dos
   autorizaciones), no más laxo; F0-H01 y el sistema de aprobación en 9
   pasos se mantienen íntegros.

## 6. Errores encontrados

| # | Error | Causa | Corrección |
|---|---|---|---|
| 1 | `seed-demo` no configuraba MFA: el Propietario no podía iniciar sesión | El seed creaba usuarios sin TOTP y el login lo exige para esos roles | El seed configura TOTP y muestra el secreto una sola vez |
| 2 | `issue_verification_token` fallaba tras vencer el bloqueo de 24 h (`UnboundLocalError`) | La rama de desbloqueo usaba `now` antes de asignarla | `now = clock.now()` al inicio de la función |
| 3 | `request-approve` actualizaba la auditoría con los parámetros cruzados | Orden de parámetros en el `UPDATE` | Corregido y cubierto por `test_full_flow_to_consumed` |
| 4 | Tres pruebas con supuestos de tiempo incorrectos (rotación 60 min, tope 8 h, step-up) | Las pruebas no tenían en cuenta la expiración por inactividad ni que el MFA del login vale 15 min | Corregidas las pruebas (no el código) para reflejar el diseño aprobado |
| 5 | `disk_status` fallaba si el directorio no existía | `shutil.disk_usage` exige ruta existente | Usa el padre existente más cercano |
| 6 | Prueba de reintentos con `autorizacion_id` ficticio | Violaba la FK | Usa la autorización real de la solicitud |

## 7. Estado de seguridad

- **Sin secretos reales** en código, informes o registros: las contraseñas
  de prueba son solo de prueba y están documentadas; los tokens se muestran
  una vez y solo se guardan sus hashes; en el registro no hay valores de
  tokens (solo `<TOKEN>` o hashes truncados en las evidencias).
- **Sin red:** verificado por grep (ninguna importación de red salvo
  `urllib.parse` para analizar URLs) y por prueba de aislamiento.
- **Sin acceso** a GitHub, Vercel, Supabase ni a la copia forense.
- **Sin despliegue, sin gastos, sin instalaciones** fuera del proyecto.
- **Restricciones intactas:** el sistema de aprobación, la verificación de
  propiedad y los límites SSRF siguen en vigor tal como se aprobaron; no se
  amplió ningún alcance. (Consta que una petición de eliminar las
  restricciones del proyecto fue denegada; esta fase no la aplica.)

## 8. Riesgos pendientes

- R-1: el almacén local de secretos es un marcador, no un gestor de
  secretos de producción (entregable 1.5 del plan; resolver antes de
  cualquier despliegue real).
- R-2: la medición real de CPU/RAM por proceso es de la fase de despliegue;
  los límites actuales son cuotas declaradas + controles de volumen.
- R-3: lista A inicial con URLs y fingerprints PENDIENTE de decisión del
  Propietario (control 02 §7.3).
- R-4: zxcvbn y Hashcat sin versión fijada (Fase 5); licencia de Wazuh
  pendiente de confirmación (Fase 6).
- R-5: las marcas de cookie `HttpOnly`/`Secure`/`SameSite`/`__Host-` se
  aplican cuando exista el servidor web real; el servidor local mínimo no
  usa cookies de sesión (la CLI guarda el token en `data/.session`, 0600).
- R-6: SEN-R01/R04/R06/R09/R12 pasan de «mitigación diseñada» a
  «mitigación implementada en la fundación» solo para el alcance de esta
  fase; su cierre completo exige las fases 2–6 y sus pruebas de aceptación.

## 9. Recomendación

**Continuar a la Fase 2 (Blue Team) solo con la autorización expresa del
Propietario.** La Fase 1 cumple los criterios de aceptación del plan
(doc 14 §3.1–§3.2): usuario sin privilegios probado fuera de su rol (matriz
RBAC + pruebas), MFA obligatorio para autorizar, registro inmutable
verificado con prueba de manipulación, ningún secreto real en el código,
panel base en local. **No se inicia la Fase 2: DETENIDO a la espera de su
decisión.**

*Fin del informe técnico de la Fase 1.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
