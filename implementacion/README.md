# SENTINEL PRO — Fase 1: Fundación y seguridad (implementación local)

**Estado:** Fase 1 implementada y probada en local. **Sin despliegue, sin red
real, sin motores de análisis.** El ejecutor es un esqueleto que solo ejecuta
trabajos DEMO-SIMULADO. Los motores reales (YARA-X, ClamAV, Semgrep, Gitleaks,
Trivy, Wazuh) son fases posteriores y NO están instalados ni implementados.

**Diseño base:** los 15 documentos corregidos en Fase 0 en
`~/workspace/your_files/sentinel-pro/` (docs 01, 03, 10, 12) y los controles
aprobados 01–04 en `controles-pendientes/`.

## Stack elegido (y justificación)

| Decisión | Elección | Justificación |
|---|---|---|
| Lenguaje | Python 3.12 (stdlib) | Sin dependencias innecesarias; `sqlite3`, `hashlib`, `hmac`, `secrets` cubren todo lo de fundación |
| Única dependencia externa | `argon2-cffi==25.1.0` (+ `argon2-cffi-bindings==26.2.0`) | El parámetro aprobado es **Argon2id** (control 03 §7); la stdlib no lo tiene. Instalada SOLO en el venv del proyecto |
| Almacenamiento | SQLite local (`data/sentinel.db`) | Un solo archivo, sin servidor, aislado en la carpeta del proyecto |
| Interfaz | CLI local + servidor mínimo en localhost (solo panel vacío) | Sin despliegue; el panel web completo es trabajo posterior |
| Licencias | `argon2-cffi` MIT; `argon2-cffi-bindings` MIT; resto stdlib (PSF) | Verificadas con `pip show` / `pip freeze` |

El entorno virtual vive en `.venv/` dentro de esta carpeta (17 MB). No se
instaló nada fuera de la carpeta del proyecto.

## Estructura

```
implementacion/
├── README.md                  este archivo
├── requirements.txt           argon2-cffi==25.1.0, argon2-cffi-bindings==26.2.0
├── .venv/                     entorno virtual local (solo dependencia: argon2-cffi)
├── sentinel/                  paquete principal
│   ├── config.py              parámetros fijos aprobados (Argon2id, 12 car., 5→15 min,
│   │                          sesión 8 h/30 min, step-up 15 min, reintentos 3, 60 min,
│   │                          salidas S-1–S-6, límites de recursos)
│   ├── db.py                  esquema SQLite (13 entidades del doc 12; las de fases
│   │                          posteriores existen como esquema, sin lógica)
│   ├── crypto.py              Argon2id, TOTP RFC 6238, tokens opacos, hash SHA-256
│   ├── secrets_store.py       almacén local de secretos (0600, solo TOTP y recovery)
│   ├── audit_log.py           registro append-only con hash encadenado SHA-256
│   ├── rbac.py                matriz de permisos (doc 12 §3.8; doc 10 §9)
│   ├── auth.py                usuarios, login, bloqueo, sesiones (13 campos),
│   │                          rotación 60 min, revocación, step-up MFA
│   ├── assets.py              Activo + verificación V-1/V-2/V-3 (fixtures locales)
│   ├── third_party.py         Registros de Autorización de terceros (DC-01)
│   ├── fixtures.py            anfitrión local que simula la publicación del token
│   ├── approvals.py           aprobación en 9 pasos (APR/AUT/AUD), interruptor
│   │                          de emergencia sin reanudación
│   ├── jobs.py                cola de trabajos + ejecutor esqueleto DEMO-SIMULADO
│   ├── ssrf.py                validación SSRF (control 01, 5 pasos + rangos)
│   ├── limits.py              límites de recursos y degradación segura (control 04)
│   ├── evidence.py            almacén de evidencias + manifiesto SHA-256
│   ├── isolation.py           límites entre componentes (qué puede llamar a qué)
│   ├── cli.py                 CLI local (todos los comandos)
│   └── server.py              servidor mínimo localhost (panel vacío + /api/status)
├── tests/                     86 pruebas unitarias/funcionales locales
│   ├── run_tests.py           ejecutor: .venv/bin/python tests/run_tests.py
│   └── test_*.py              auth/sesiones, RBAC, registro, activos, aprobación,
│                              trabajos, SSRF, aislamiento, límites, evidencias,
│                              terceros (DC-01)
└── data/                      SE CREA AL INICIALIZAR (no se entrega con datos)
    ├── sentinel.db            base de datos local
    ├── secrets/               secretos TOTP (0600)
    ├── fixtures/              fixtures DEMO-SIMULADO
    └── evidencias/            zonas 00-custodia a 04-herramientas
```

## Cómo ejecutar en local (paso a paso, sin despliegue)

```bash
cd ~/workspace/your_files/sentinel-pro/implementacion

# 1. Crear el entorno virtual e instalar la única dependencia
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Inicializar la base de datos local
.venv/bin/python -m sentinel init

# 3. Crear los usuarios de demostración (uno por rol)
.venv/bin/python -m sentinel seed-demo
#    Muestra las contraseñas de prueba (abajo) y los secretos TOTP una vez.

# 4. Iniciar sesión (el Propietario exige MFA; genera el código con tu app
#    autenticadora usando el secreto mostrado por seed-demo)
.venv/bin/python -m sentinel login --correo propietario@demo.local \
    --password Demo-Propietario-2026 --mfa <CODIGO-TOTP>

# 5. Probar el flujo completo (ver "Recorrido guiado" más abajo)
.venv/bin/python -m sentinel dashboard
.venv/bin/python -m sentinel audit-verify
.venv/bin/python -m sentinel limits

# 6. Ejecutar las pruebas (86 pruebas, ~22 s)
.venv/bin/python tests/run_tests.py

# 7. (Opcional) Panel vacío en localhost
.venv/bin/python -m sentinel serve --port 8931
#    http://127.0.0.1:8931/  — panel base, módulos futuros en PENDIENTE
```

## Contraseñas de prueba (SOLO de prueba, locales, DEMO-SIMULADO)

Estas contraseñas existen únicamente en bases de datos locales creadas por
`seed-demo` y en las pruebas. No son credenciales reales de ningún sistema.
No se reutilizan fuera de esta carpeta.

| Rol | Correo | Contraseña de prueba |
|---|---|---|
| Propietario | propietario@demo.local | `Demo-Propietario-2026` |
| Administrador | admin@demo.local | `Demo-Administrador-2026` |
| Analista | analista@demo.local | `Demo-Analista-2026` |
| Verificador | verificador@demo.local | `Demo-Verificador-2026` |
| Lector | lector@demo.local | `Demo-Lector-2026` |

Los secretos TOTP de Propietario, Administrador y Analista los genera
`seed-demo` y los muestra una sola vez por pantalla (no quedan en ningún
informe). Para recuperarlos, borra `data/` y vuelve a ejecutar `seed-demo`.

## Recorrido guiado (flujo completo, con datos DEMO)

### Activo propio (verificación V-1)

```bash
# Como Propietario: registrar un activo y emitir el token V-1
.venv/bin/python -m sentinel asset-register --nombre demo-activo \
    --tipo SITIO_WEB --ubicacion https://demo-activo.local
# → anota el id del activo (ASSET)
.venv/bin/python -m sentinel asset-token --asset-id $ASSET --metodo V-1
# → anota el token (se muestra UNA vez)
.venv/bin/python -m sentinel fixture-publish-v1 --dominio demo-activo.local --token $TOKEN
.venv/bin/python -m sentinel asset-verify --asset-id $ASSET --metodo V-1 --token $TOKEN
# → VERIFICADO (90 días)

# Como Analista: crear la solicitud (pasos 1–3) y enviarla a revisión (4–5)
.venv/bin/python -m sentinel login --correo analista@demo.local \
    --password Demo-Analista-2026 --mfa <CODIGO>
.venv/bin/python -m sentinel request-create --activo-id $ASSET \
    --titulo "Auditoría demo" --alcance "Solo demo-activo.local" \
    --pasos SECRETOS,DEPENDENCIAS
.venv/bin/python -m sentinel request-review --solicitud-id $SOL \
    --dominios demo-activo.local \
    --ventana-inicio 2026-12-04T15:00:00+00:00 \
    --ventana-fin 2026-12-04T20:00:00+00:00

# Como Propietario: step-up MFA y aprobación expresa (paso 6)
.venv/bin/python -m sentinel login --correo propietario@demo.local \
    --password Demo-Propietario-2026 --mfa <CODIGO>
.venv/bin/python -m sentinel step-up --code <CODIGO>
.venv/bin/python -m sentinel request-approve --solicitud-id $SOL --motivo "Alcance revisado"

# Como Analista: solicitar/lanzar el trabajo; el sistema lo ejecuta (DEMO)
.venv/bin/python -m sentinel job-submit --auditoria-id $AUD --autorizacion-id $AUT \
    --nombre secretos-demo --paso SECRETOS --entrada demo://copia \
    --dominio demo-activo.local
.venv/bin/python -m sentinel job-run
.venv/bin/python -m sentinel audit-verify   # cadena íntegra
```

### Activo de tercero (DC-01: amigos, escuela)

```bash
# Como Propietario: registrar el activo como TERCERO (sin verificación V-1/V-2/V-3)
.venv/bin/python -m sentinel asset-register --nombre sitio-amigo \
    --tipo SITIO_WEB --ubicacion https://sitio-amigo.local --origen TERCERO
# Sin registro de autorización, el activo NO es auditable:
#   request-create → ERROR: El activo no está VERIFICADO: no es auditable.

# Como Propietario: crear el Registro de Autorización (lo otorga el tercero)
.venv/bin/python -m sentinel authz-create --asset-id $ASSET \
    --autorizador "Amigo Dueño" --relacion DUENO \
    --contacto amigo@ejemplo.local --alcance "SECRETOS, DEPENDENCIAS" \
    --vencimiento 2027-01-04T00:00:00+00:00
# → VIGENTE, con hash de integridad. Ahora sí: solicitud → revisión →
# aprobación (Propietario, con step-up) → trabajo. Para un activo de tercero
# se exigen LAS DOS: AUT vigente Y registro vigente. Si el registro vence o
# se revoca, los trabajos se bloquean (authz-revoke / authz-expire).
.venv/bin/python -m sentinel authz-list --asset-id $ASSET
```

## Qué NO hace esta fase (límites explícitos)

- No hay motores de análisis (YARA-X, ClamAV, Semgrep, Gitleaks, Trivy): son
  Fase 2 (ver «Fase 2 — Blue Team» abajo). El ejecutor es un esqueleto DEMO-SIMULADO.
- No hay llamadas de red reales: la validación SSRF decide si un destino
  estaría permitido; V-1/V-2 se comprueban contra fixtures locales.
- No hay Wazuh (Fase 6), ni despliegue, ni conexión a GitHub, Vercel o
  Supabase, ni acceso a la copia forense del laboratorio.
- No hay activos reales: todo activo es DEMO-SIMULADO (dominios `.local`).
- El almacén de secretos local (`data/secrets/`, 0600) es un marcador de
  posición documentado; en producción los secretos viven en un gestor de
  secretos externo (doc 14, entregable 1.5).

## Fase 2 — Blue Team (motores del laboratorio)

Módulos nuevos en `sentinel/`: `engines.py` (runners YARA-X, ClamAV,
Semgrep, Gitleaks, Trivy; Wazuh DESACTIVADO), `blueteam.py` (hallazgos con
doble técnica, incidentes, línea de tiempo, cuarentena, secretos
redactados, flujos A–E como trabajos), `integrity.py` (manifiesto SHA-256
base y comparación). Los 5 motores están instalados y OPERATIVOS en
`implementacion/tools/` (ver `MANIFIESTO-HERRAMIENTAS.md` con versión,
origen, digest y licencia de cada uno); sin binario, el runner devuelve
`MOTOR_NO_DISPONIBLE` y nunca inventa detecciones. La DB de
vulnerabilidades de Trivy está descargada (`~/.cache/trivy/db/`,
actualizada 2026-12-04) y verificada con CVE reales en el fixture lodash
4.17.20. Pendiente: curación de la colección externa YARA Rules con commit
fijado (se usan reglas propias en `tools/rules/sentinel-core.yar`).

Comandos (`bt-*`): `bt-motor-sync`, `bt-motor-list`, `bt-flow-submit`
(flujo A–E), `bt-flow-run`, `bt-finding-list/show/review/decide`,
`bt-incident-create/list/show/transition`, `bt-timeline`,
`bt-quarantine/list/delete/restore`, `bt-integrity-baseline/check`,
`bt-secret-list/classify`, `bt-evidence-verify`, `bt-false-positives`.
Los escaneos solo leen copias auditadas (fixtures sintéticos en
`tests/fixtures_fase2/`); nunca se ejecuta código sospechoso ni se analiza
la copia forense, ORACULOTIPS ni ningún sistema real.

Uso local (con datos de prueba; la sesión es del Propietario demo):

```
export SENTINEL_DATA=/tmp/zayd-a-smoke   # nunca usar data/ real para pruebas
.venv/bin/python -m sentinel init && .venv/bin/python -m sentinel seed-demo
.venv/bin/python -m sentinel login --correo propietario@demo.local \
    --password Demo-Propietario-2026 --mfa <CODIGO-TOTP>
.venv/bin/python -m sentinel bt-motor-sync        # registra los 5 motores
.venv/bin/python -m sentinel bt-motor-list        # estado EN_LINEA
# activo propio -> asset-token + asset-verify (V-1) -> request-create ->
# request-review (lista B + ventana) -> request-approve (paso 6, step-up MFA)
.venv/bin/python -m sentinel bt-flow-submit --flujo A --auditoria-id <AUD> \
    --autorizacion-id <AUT> --entrada /tmp/copia-sintetica --dominio <dominio.local>
.venv/bin/python -m sentinel bt-flow-run          # un trabajo por llamada
.venv/bin/python -m sentinel bt-finding-list --auditoria-id <AUD>
# revisión: bt-finding-review -> bt-finding-decide --decision CONFIRMADO
#   --segunda-tecnica <técnica independiente> --contexto <descarte de uso legítimo>
# incidente: bt-incident-create -> bt-incident-transition INVESTIGANDO ->
#   CONTENIDO -> RESUELTO --verificacion ; cuarentena: bt-quarantine
#   (ruta absoluta del archivo en la copia; solo copia, nunca mueve ni ejecuta)
```

Reglas duras: CONFIRMADO exige doble técnica + descarte de uso legítimo;
RESUELTO exige verificación; la cuarentena solo copia (no mueve ni
ejecuta); los secretos solo se guardan redactados (`<PRIM>…<ULTI>` + hash).

## Fase 3 — Backdoor Hunter (cazador de backdoors)

Módulo nuevo en `sentinel/`: `backdoor.py` (catálogo BD-01..BD-30 literal
del doc 09 §3 — 11 Crítica / 18 Alta / 1 Media, con procedimiento R-01..R-08
y plazo por gravedad —, clasificación autoritativa, escaneos BH, correcciones
con verificación independiente por doble técnica, accesos a cuarentena de
solo lectura) y migración `migrate_fase3` en `db.py` (tablas `escaneos_bh`,
`correcciones`, `cuarentena_accesos`; columnas BH en `hallazgos`).
Sobre el motor Blue Team, sin reescribirlo: la ingesta (`blueteam.py`)
ahora suprime falsos positivos registrados (mismo archivo + mismo hash) y
deduplica evidencias idénticas (misma herramienta + misma regla), lo que
corrige el §6.1 de Fase 2 (la doble ejecución de YARA-X en el flujo A
duplicaba evidencias); los parsers (`engines.py`) prefieren el `bd_matriz`
de la metadata de cada regla Semgrep y usan una tabla explícita regla
YARA-X → BD.

Comandos (`bh-*`): `bh-catalogo`, `bh-scan-submit` (por defecto
DEMO-SIMULADO; `--real` solo para auditorías reales autorizadas),
`bh-scan-run` (flujos A+D bajo una sola AUT + comprobaciones estáticas
BD-11/12/25 + clasificación de todos los hallazgos), `bh-scan-list/show/report`,
`bh-clasificar` / `bh-clasificar-todos`, `bh-ficha`, `bh-correccion`,
`bh-verificar` (quien corrigió no verifica su propia corrección),
`bh-correcciones`, `bh-quarantine-show` (solo lectura; cada consulta queda
registrada; exige `incidente.gestionar`), `bh-resumen`. Reglas nuevas:
Semgrep 3 → 11 (child-process BD-03, exfil-fetch/axios BD-07, obfuscation
BD-02, encoded-url BD-08, redirect BD-10, sw-fetch BD-14, settimeout-string
BD-04) y YARA-X 5 → 6 (minero CoinHive BD-09). Humo extremo a extremo con
motores reales: `tests/humo-fase3.sh` (11/11 trabajos, 16 hallazgos,
16 clasificados, 0 sin clasificar; doble técnica, cuarentena, corrección
VERIFICADA por persona distinta, `audit-verify` ok, copia forense 52/52).
Límites: solo fixtures sintéticos (`tests/fixtures_fase3/`); sin Wazuh
(Fase 6), sin Hydra (Fases 4/5), sin análisis de la copia forense ni de
ORACULOTIPS (auditoría BLOQUEADA).

## Fase 4 — Red Team controlado (RT-01..RT-11 + Hydra DC-02)

Módulos nuevos en `sentinel/`: `redteam.py` (catálogo RT-01..RT-11 literal
del doc 07 §4; ciclo de vida de pruebas con los 9 pasos de aprobación;
técnicas seguras de solo lectura RT-01..RT-09 contra el fixture HTTP
local; RT-10 por ingesta del motor Trivy real; RT-11 por inventario
estático frente al README; ejecución de Hydra ligada a RT-05),
`hydra.py` (DC-02: lista cerrada {http-post-form, ssh}, solo objetivos
locales 127.0.0.1/localhost, solo cuentas de prueba, rate limit 1–120
intentos/min, ventana máx. 60 min, salida bruta analizada en memoria y
descartada — solo se guardan `Resiste` / `No resiste` + conteos, sin
credenciales), `db.py` (`migrate_fase4`: tablas `pruebas_rt` y
`ejecuciones_hydra`; `hallazgos.rt_codigo`), `approvals.py` (paso
`REDTEAM` en el pipeline) e `isolation.py` (módulos redteam/hydra en
`MODULE_CALLS` y `FORBIDDEN_IMPORTS`). Comandos (`rt-*`): `rt-catalogo`,
`rt-prueba-submit/run/list/show/report`, `rt-hydra-run/list`,
`rt-resumen`. Fixtures en `tests/fixtures_fase4/`: aplicación HTTP local
con debilidades plantadas y documentadas (RT-01 SQLi→3 filas, RT-03
/admin sin rol, RT-04 IDOR, RT-06 cookie sin HttpOnly, RT-07 sin rate
limit, RT-08 sin CSP, RT-09 /backup.zip; controles que sí funcionan:
RT-02 XSS escapado, RT-05 mensaje genérico, /logout revoca, /.env 404),
diccionario de prueba de 10 entradas y copia de app con lodash 4.17.20
para RT-10/RT-11. Hydra v9.9 instalado y verificado en vivo
(`MANIFIESTO-HERRAMIENTAS.md`).

Decisiones de diseño (D1–D7, detalle en `INFORME-FASE-4-TECNICO.md`):
D1 solo loopback en Fase 4 (staging remoto PENDIENTE, Fase 6); D2 un solo
paso `REDTEAM`; D3 la salida bruta de Hydra nunca se persiste; D4 las
categorías RT-03/04/05/06/11 exigen actor PROPIETARIO + motivo escrito de
autorización expresa; D5 RT-01/03/04/07 son solo observación (el fixture
nunca muta); D6 pausa de 10 min → trabajo CANCELADO + prueba
PAUSADA_ESPERA; D7 la ejecución Hydra es la segunda parte de la misma
prueba RT-05 bajo la misma AUT (una AUT CONSUMIDA con ventana abierta
sigue valiendo para Hydra). Humo extremo a extremo con motores reales:
`tests/humo-fase4.sh` (11/11 pruebas COMPLETADO por CLI; la ejecución
Hydra del humo detectó un defecto real — ruta relativa del diccionario
frente al cwd temporal del subproceso — corregido en `hydra.py`;
**el re-ejecutado completo del humo tras la corrección queda PENDIENTE**,
ver informe técnico §7). Límites: solo fixtures sintéticos y servicios de
prueba locales; sin Wazuh (Fase 6), sin G0DM0D3, sin despliegue, sin
gastos, sin GitHub/Vercel/Supabase, sin credenciales reales, sin probar
contra ORACULOTIPS ni contra la copia forense (solo se re-verifica su
manifiesto SHA-256, lectura de bytes).

## Pruebas

204 pruebas locales (86 de Fase 1 + 55 de Fase 2 + 29 de Fase 3 + 34 de Fase 4), todas en verde
(última ejecución: 2026-12-05, ~110 s):

```
.venv/bin/python tests/run_tests.py
# Ran 204 tests — OK
```

Fase 1 cubre: Argon2id y longitud mínima, bloqueo por intentos, ciclo de
vida de sesión (SES-01 a SES-12), step-up MFA, matriz RBAC completa,
registro inmutable con prueba de manipulación (alterar o borrar una entrada
se detecta), verificación V-1/V-2/V-3 (DST-01 a DST-05, DST-09), bloqueo de
24 h, caducidad de 90 días, flujo de aprobación completo, autorización no
extensible, caducidad de ventana, revocación, interruptor de emergencia,
SSRF-01 a SSRF-12 (adaptadas, sin red), aislamiento de módulos, límites de
recursos, evidencias con manifiesto SHA-256, y el modelo de autorización
DC-01 (10 pruebas: sin registro no hay pruebas activas; con registro + AUT
sí; revocación y caducidad bloquean; hash del registro detecta manipulación;
el activo propio no cambia).

Fase 2 añade 55 pruebas: humo de los 5 motores reales con fixtures
sintéticos (`tests/test_tools_smoke.py`, 14 pruebas: versiones, detección
de webshell/EICAR/clave AWS/token falso/CVE de lodash, archivo limpio sin
detecciones), runners con binarios falsos (`tests/test_engines_runners.py`,
18 pruebas: `MOTOR_NO_DISPONIBLE`, redacción de secretos, parsers),
dominio Blue Team (`tests/test_blueteam.py`, 23 pruebas: flujo A de extremo
a extremo con motores falsos, doble técnica, incidentes, cuarentena,
integridad, secretos redactados y clasificados, falsos positivos).

Fase 3 añade 29 pruebas (`tests/test_backdoor.py`): catálogo BD-01..BD-30
(6 pruebas: 30 entradas, reparto 11/18/1, plazos, tabla regla→BD,
inferencia exacta/heurística/matriz), clasificación y ficha BH (6 pruebas),
escaneo end-to-end con motores falsos + estáticas BD-11/12/25 e informe de
cierre (4 pruebas), correcciones con verificación independiente (5 pruebas),
supresión de falsos positivos y deduplicación de evidencias (2 pruebas),
cuarentena de solo lectura con registro de accesos (2 pruebas), reglas
reales Semgrep/YARA-X contra `tests/fixtures_fase3/` y archivo limpio
(3 pruebas), y migración Fase 3 (1 prueba). Humo CLI extremo a extremo
con motores reales: `tests/humo-fase3.sh`.

Fase 4 añade 34 pruebas (`tests/test_redteam.py`): catálogo RT-01..RT-11
(6 pruebas: 11 entradas, reparto 5/2/4, doble técnica, textos literales
del doc 07), técnicas HTTP contra el fixture vivo (9 pruebas: hallazgo
RT-01/03/04/06/07/08/09, sin hallazgo RT-02/05, aislamiento entre
pruebas), RT-10 con Trivy real + RT-11 con inventario estático (2
pruebas), puertas de ejecución (7 pruebas: sin AUT, dominio fuera de
alcance, categoría bloqueada sin expresa, protocolo fuera de lista,
objetivo no local, pausa de 10 min, Hydra sin prueba RT-05), Hydra
(8 pruebas: validación de objetivo, parseo de salida, binario real
contra el fixture — prueba-01 No resiste, prueba-02 Resiste —,
módulos http-post-form/ssh disponibles, aislamiento), y migración
Fase 4 (1 prueba). Humo CLI extremo a extremo con motores reales:
`tests/humo-fase4.sh` (ver §Fase 4 arriba: 11/11 pruebas por CLI;
re-ejecutado tras la corrección del diccionario, PENDIENTE).

## Decisiones tomadas (resumen)

1. **Stack mínimo (stdlib + argon2-cffi):** la única dependencia externa es
   la que exige el parámetro aprobado Argon2id.
2. **Sesión: 13 campos exactos** (control 03 §2); el identificador opaco
   vive aparte solo como hash SHA-256.
3. **El MFA del inicio de sesión cuenta como step-up durante 15 min**
   (control 03 §5.3: «verificado en esta sesión y en los últimos 15 min»);
   pasado ese tiempo, aprobar exige verificarlo de nuevo.
4. **Fixtures locales para V-1/V-2:** la verificación se prueba sin red;
   el fixture simula lo que publicaría el titular del dominio.
5. **Secretos TOTP en almacén local 0600** (marcador documentado del gestor
   de secretos de producción, entregable 1.5 del plan).
6. **Límites de recursos de la Fase 1** adaptados del control 04 (Wazuh no
   existe en esta fase): cuotas declaradas por componente + control de
   volumen de evidencias y de disco (aviso 70 %, bloqueo 85 %, emergencia
   90 %).
7. **DC-01 — Modelo de autorización (decisión del propietario, 2026-12-04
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
