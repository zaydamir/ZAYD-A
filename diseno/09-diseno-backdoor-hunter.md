# 09 — Diseño de Backdoor Hunter

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Módulo:** Backdoor Hunter (módulo prioritario)
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación, sin ejecución, sin hallazgos reales.
**Documento base:** `laboratorio-ciberseguridad/03-matriz-deteccion-backdoors.md` (matriz BD-01 a BD-30), `06-plantilla-evidencias.md`, `07-plan-correccion.md`, `08-protocolo-verificacion.md`.

> **Regla de etiquetado.** Todo ejemplo de hallazgo o dato en este documento está marcado como **EJEMPLO** o **DEMO-SIMULADO**. No existe ningún hallazgo real. No se inventan vulnerabilidades.
>
> **Regla de no eliminación.** Backdoor Hunter **nunca elimina automáticamente ningún archivo sospechoso**. La eliminación solo la hace una persona, con autorización registrada, después de conservar la evidencia en cuarentena. Esta regla no tiene excepciones.
>
> **Regla de no ejecución.** Un archivo sospechoso **nunca se ejecuta** para confirmarlo. La confirmación es por lectura y análisis, no por detonar el código.

---

## 1. Propósito del módulo

Backdoor Hunter es el módulo prioritario de Zayd-A. Su trabajo es responder una sola pregunta, con evidencia:

> ¿Hay en este activo (repositorio, despliegue, dependencia o configuración) algún mecanismo oculto que permita a un tercero entrar, persistir, ejecutar código o extraer datos sin autorización del propietario?

El módulo **no** ataca, **no** explota y **no** modifica el activo. Lee una copia en solo lectura, aplica motores de detección, exige doble técnica + revisión manual, y produce hallazgos con evidencia trazable.

### 1.1 Qué es una puerta trasera, a efectos de este módulo

Cualquier mecanismo, deliberado o introducido por una dependencia comprometida, que cumpla al menos uno de estos criterios:

1. Ejecuta código o comandos por orden de un tercero (webshell, ejecución remota).
2. Persiste tras un redespliegue, una actualización o un reinicio (cron, workflow, script de ciclo de vida, service worker).
3. Extrae datos, credenciales o tokens hacia un destino no autorizado.
4. Oculta su existencia (ofuscación, archivo oculto, nombre confuso, código minificado sin origen).
5. Amplía accesos (usuario oculto, token sin revocar, recuperación alterada, permisos ampliados).

### 1.2 Alcance del módulo

| Dentro del alcance | Fuera del alcance |
|---|---|
| Código fuente del repositorio (copia forense, solo lectura) | Base de datos viva (sin autorización y sin acceso de lectura, no se audita) |
| Configuración de despliegue y workflows (archivos) | Consolas de GitHub / Vercel / Supabase (solo revisión documental por el propietario) |
| Dependencias y lockfile (SBOM) | Ejecución de código sospechoso |
| Migraciones y esquema de base de datos (archivos) | Eliminación automática de archivos |
| Artefactos de despliegue declarados en el repositorio | Pruebas de explotación (eso es Red Team controlado, con su propia aprobación) |

### 1.3 Relación con el laboratorio

Backdoor Hunter operacionaliza el laboratorio LAB-ORACULO-SEG:

| Elemento del laboratorio | Cómo se convierte en Zayd-A |
|---|---|
| Matriz BD-01 a BD-30 (`03-…`) | Catálogo de reglas del módulo, §3 de este documento |
| Doble técnica + revisión manual (`03-…` §3, `04-…`) | Flujo de trabajo obligatorio, §5 |
| Ficha de evidencia EVID (`06-…`) | Esquema de hallazgo del módulo, §4 |
| Plan de corrección R-01 a R-08 (`07-…`) | Procedimientos recomendados por hallazgo, §3 y §6 |
| Protocolo de verificación (`08-…`) | Verificación de corrección, §6 |
| Plantilla de informe final (`09-…`) | Salida de informes, ver `11-diseno-informes.md` |

---

## 2. Motores de detección

Versiones y veredictos reutilizados del laboratorio — **no se cambian**:

| Motor | Versión | Papel en Backdoor Hunter | Límite declarado |
|---|---|---|---|
| **YARA-X** | 1.25.0 | Motor principal de firmas. Reglas curadas de YARA Rules, sobre todo webshells. Primera técnica de detección. | No detecta puertas traseras a medida sin firma. |
| **YARA Rules** | commit fijado, curada | Conjunto de reglas. Se usa solo la selección curada (webshells, malware, crypto); no el repositorio completo sin revisar. | Reglas sin curar generan ruido y falsos positivos. |
| **ClamAV** | 1.5.5 | Malware conocido por firma. Segunda técnica para BD-01, BD-09, BD-28. Solo ≥ 1.5.5 (parche de nov 2026, 10 CVE altas en el propio escáner). | Solo detecta lo que tiene firma conocida. |
| **Semgrep CE** | 1.188.0 | SAST para JS/TS. Reglas propias de ofuscación, ejecución remota, exfiltración y redirección. | Sin análisis entre archivos: no sigue el flujo de datos a través de varios archivos. |
| **Gitleaks** | v8.30.1 | Secretos en código e historia Git (BD-16, BD-17, BD-18). | Proyecto congelado (solo parches desde may 2026); sin reglas nuevas. Sucesor Betterleaks en vigilancia. |
| **Trivy** | v0.77.0 | SBOM + CVE + misconfig + secretos. Detección de dependencias comprometidas (BD-12, BD-15, BD-22 a BD-25). Versiones fijadas por digest, nunca tags flotantes (lección del incidente de cadena de suministro de mar 2026, versión maliciosa v0.69.4). | No detecta dependencias transitivas sin CVE y sin código sospechoso visible. |
| **Revisión manual** | — | Segunda técnica obligatoria. Descarta uso legítimo (build, test, ejemplo). | Lenta; es el cuello de botella deliberado del flujo. |
| **Manifiesto SHA-256 + `git log`** | — | Detección de archivos modificados, ocultos o fuera de historial (BD-05, BD-26, BD-27). | Requiere un manifiesto base confiable. |
| **Wazuh** | 4.14.11 | **No** es motor de Backdoor Hunter en la fase puntual. Fase 2 del laboratorio: SIEM/FIM continuo (detección de modificaciones y persistencia en el tiempo). Pesado (varios GB de RAM). | No se instala junto al resto en la máquina actual. Componente de la Fase 6 del plan (`14-plan-implementacion.md`). |

### 2.1 Regla de doble técnica

Ninguna herramienta decide sola. Un hallazgo solo pasa a **CONFIRMADO** cuando:

1. Al menos **dos técnicas independientes** coinciden (por ejemplo, YARA-X + revisión manual del flujo, o Gitleaks + Trivy), y
2. la revisión manual **descarta uso legítimo** (script de build, ejemplo de documentación, test), y
3. existe ficha de evidencia completa (§4).

Estados de un hallazgo: `SOSPECHOSO` → `EN REVISIÓN` → `CONFIRMADO` / `FALSO POSITIVO` / `NO CONCLUYENTE`.

---

## 3. Catálogo de detección BD-01 a BD-30

Reutilización literal de la matriz del laboratorio, ampliada con el procedimiento recomendado de corrección (R-01 a R-08 del laboratorio) y la vista de presentación del módulo. Gravedad y confianza son las del laboratorio; no se re-evalúan aquí.

### 3.1 Webshells y código de ejecución remota

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-01 | Webshell JavaScript / Node | Archivo `.js` con `eval(` + lectura de `req.query`/`req.body` + `child_process.exec` | YARA-X (reglas `webshells`) + ClamAV | Coincidencia de firma + revisión del flujo de datos | Crítica | Alta | R-02 (conservar evidencia → eliminar por persona autorizada → buscar variantes → revisar persistencia → redesplegar limpio) |
| BD-02 | Webshell ofuscado | Cadenas largas en base64/hex, `Buffer.from(x,'base64')`, `atob`, `eval(atob(`, variables de una letra, código minificado sin origen | Semgrep (reglas propias) + YARA-X | Patrones de ofuscación + decodificación manual de la cadena (lectura, sin ejecutar) | Alta | Media | R-02; si la cadena decodificada contiene un secreto, R-01 primero (la rotación va antes que la limpieza) |
| BD-03 | Ejecución de comandos | `child_process.exec/spawn`, `execSync`, `Function(`, `vm.runInNewContext`, `require('child_process')` fuera de scripts de build | Semgrep + revisión manual | SAST + inspección de contexto (¿es build o es runtime?) | Alta | Media | R-02 si es malicioso; si es build legítimo, registrar como falso positivo con motivo (ver §4.5) |
| BD-04 | `eval` / constructor `Function` | `eval(`, `new Function(`, `setTimeout`/`setInterval` con cadena | Semgrep + YARA-X | SAST + firma | Alta | Media | R-02 si es malicioso; si es código legítimo documentado, falso positivo registrado |
| BD-05 | Archivo inesperado con permisos de ejecución | `.js`/`.sh`/binario en carpetas de datos, imágenes o `public/`; archivos con bit +x donde no debería haberlo | Inventario + `find -perm` + manifiesto SHA-256 | Comparación contra inventario base | Alta | Alta | R-02 + R-07 (restaurar desde commit limpio y verificar manifiesto) |
| BD-06 | Webshell en Edge Function | Función en `supabase/functions/` que lee parámetros y ejecuta acciones sin autenticación, o con `service_role` embebido | Semgrep + revisión manual | SAST + revisión de autenticación de la función | Crítica | Media | R-03 (cerrar con JWT) + R-01 si hay `service_role` expuesto |

### 3.2 Exfiltración y comunicación encubierta

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-07 | Exfiltración de datos | `fetch`/`axios`/`XMLHttpRequest` a dominios que no son los del proyecto, envío de `localStorage`, cookies o tokens | Semgrep (reglas propias) + revisión manual | SAST + lista de dominios permitidos del proyecto | Crítica | Media | R-02 + R-01 si se exfiltraron secretos; revisar registros con el propietario |
| BD-08 | Dominio / URL codificada | URLs en base64/hex, construcción de URLs por concatenación, dominios con typosquatting | Semgrep + YARA-X | Patrones + decodificación (lectura) | Alta | Media | R-02; verificar el dominio codificado contra la lista de dominios permitidos |
| BD-09 | Minero de criptomonedas | `CoinHive`, `WebAssembly` + `setInterval` + uso intensivo de CPU, `miner`, `cryptonight` | YARA-X (reglas `malware`/`crypto`) + ClamAV | Firma + revisión | Alta | Alta | R-02 + revisar persistencia (BD-11 a BD-15) |
| BD-10 | Redirección maliciosa | `window.location` a dominio externo, `meta refresh` externo, scripts externos no declarados | Semgrep + revisión manual | SAST + lista de orígenes permitidos | Alta | Media | R-02 + R-08 si la redirección está en datos renderizados |

### 3.3 Persistencia

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-11 | Persistencia en despliegue | Cambios en `vercel.json`, `package.json` (`scripts`, `preinstall`/`postinstall`), GitHub Actions (`.github/workflows/`) que descargan o ejecutan código externo | Revisión manual + `git log` + Trivy (misconfig) | Diff contra historial + inspección de scripts de ciclo de vida | Crítica | Alta | R-07 (restaurar desde commit limpio, fijar workflow por SHA, permisos mínimos) |
| BD-12 | Script de ciclo de vida malicioso | `preinstall`/`postinstall` que ejecuta `curl … \| sh` o descarga binarios | Trivy + Semgrep + revisión manual | Inspección de scripts + SBOM | Crítica | Alta | R-04 (eliminar/sustituir paquete) + R-07 |
| BD-13 | Tarea programada / cron oculto | Entradas de cron o de Vercel Cron no documentadas, funciones programadas nuevas | Revisión manual + `git log` | Inventario de automatizaciones vs. documentación del proyecto | Alta | Media | R-07; la eliminación de la tarea la hace una persona con autorización registrada |
| BD-14 | Service Worker malicioso | `sw.js` que intercepta `fetch` y reescribe respuestas, o cachea contenido externo | Semgrep + revisión manual | SAST + revisión del worker | Alta | Media | R-02 + verificar que el worker desplegado es el del commit limpio |
| BD-15 | Dependencia con persistencia | Paquete que instala binarios, modifica archivos fuera de `node_modules` o registra servicios | Trivy (SBOM) + revisión manual | Revisión del paquete + scripts de instalación | Alta | Media | R-04 |

### 3.4 Credenciales y accesos

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-16 | Secreto en el código | Clave API, token, contraseña o `service_role` en texto plano en cualquier archivo | Gitleaks + Trivy (secret) | Regex + entropía, con redacción del valor | Crítica | Alta | R-01 (revocar → generar nuevo → actualizar variables → redesplegar → verificar que el antiguo no funciona) |
| BD-17 | Secreto en la historia Git | Secreto presente en un commit antiguo aunque ya no esté en el árbol actual | Gitleaks (`git`, historia completa) | `git log -p` completo | Crítica | Alta | R-01; la reescritura de la historia (`git filter-repo`) solo con autorización expresa, avisando que cambian los hashes |
| BD-18 | Token en archivo de despliegue | `.vercel/` u otros directorios de herramienta con tokens dentro del repositorio | Gitleaks + inventario | Escaneo de directorios + revisión de `.gitignore` | Crítica | Alta | R-01 + R-07 (sacar el directorio del repo y fijar `.gitignore`) |
| BD-19 | Usuario desconocido | Cuenta en GitHub/Vercel/Supabase que el propietario no reconoce, o con permisos elevados | Revisión documental (procedimiento B del laboratorio) | Lista de verificación en consolas, por el propietario | Crítica | Media | R-06 (revocar acceso → revisar actividad → rotar secretos visibles → revisar recuperación) |
| BD-20 | Sesión persistente / token sin revocar | Token antiguo que sigue válido, clave de servicio sin rotación, sesión sin expiración | Revisión documental (procedimiento B) | Lista de verificación en consolas, por el propietario | Alta | Media | R-06 + R-01 |
| BD-21 | Recuperación de acceso alterada | Email de recuperación cambiado, 2FA desactivado, claves de recuperación regeneradas | Revisión documental (procedimiento B) | Lista de verificación en consolas, por el propietario | Crítica | Media | R-06; el propietario verifica email y 2FA en la consola |

### 3.5 Dependencias comprometidas

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-22 | Dependencia con CVE conocida | Paquete con CVE alta/crítica en la base de datos de Trivy | Trivy (vuln) | Correlación SBOM ↔ base de CVE | Alta | Alta | R-04 (actualizar a versión parcheada; si no hay parche, eliminar o sustituir) |
| BD-23 | Dependencia sospechosa (typosquatting) | Nombre parecido a un paquete legítimo, pocas descargas, autor desconocido, versión reciente sin historial | Trivy (SBOM) + revisión manual | Revisión del paquete en el registro oficial | Alta | Media | R-04 (eliminar, revisar su código en cuarentena sin ejecutar, buscar qué hizo en el build) |
| BD-24 | Dependencia con código malicioso | Paquete que en su instalación ejecuta código, exfiltra variables de entorno o modifica archivos | Trivy + revisión manual | Inspección de `postinstall` y del código del paquete | Crítica | Media | R-04 + R-01 si exfiltró variables de entorno con secretos |
| BD-25 | Lockfile manipulado | `package-lock.json` con hashes que no coinciden con el registro, URLs de descarga alteradas | Revisión manual + `npm audit` (solo lectura, en la fase de ejecución) | Verificación de integridad del lockfile | Alta | Media | R-04 (regenerar lockfile, verificar hashes, re-escanear con Trivy) |

### 3.6 Archivos y despliegue

| ID | Tipo | Señales | Herramienta que lo detecta | Técnica | Gravedad | Confianza | Procedimiento recomendado |
|---|---|---|---|---|---|---|---|
| BD-26 | Archivo modificado sin autorización | Hash distinto al del manifiesto base, fecha de modificación fuera de los commits, autor desconocido en `git log` | Manifiesto SHA-256 + `git log` | Comparación de hashes + historial | Alta | Alta | R-07 |
| BD-27 | Archivo oculto | Nombre con punto inicial, caracteres Unicode confusos, archivo en carpeta que no se lista normalmente | Inventario + `find` | Listado completo vs. listado del repositorio | Media | Alta | R-02 si es malicioso; si es legítimo (ej. `.gitignore`), falso positivo registrado |
| BD-28 | Binario inesperado | Ejecutable, `.exe`, `.dll`, `.so`, `.wasm` sin justificación en un proyecto web estático | Inventario + YARA-X + ClamAV | Listado por tipo + firma | Alta | Alta | R-02 (en cuarentena, sin ejecutar) |
| BD-29 | Configuración de servidor alterada | Encabezados de seguridad eliminados, redirecciones añadidas, dominios permitidos (CORS) ampliados | Revisión manual + `git diff` | Diff de archivos de configuración | Alta | Media | R-07 |
| BD-30 | Contenido inyectado en datos | `data.json` u otros datos con URLs, scripts o HTML inyectados | Semgrep + revisión manual | Revisión de los datos que la app renderiza | Alta | Media | R-08 (eliminar contenido inyectado, revisar cómo entró, validar lo que se renderiza) |

### 3.7 Qué la matriz NO cubre (declarado, heredado del laboratorio)

- Puertas traseras **en tiempo de ejecución** sin rastro en el código (por ejemplo, una integración maliciosa activada solo en la consola): se cubren con revisión documental por el propietario, no con firmas. En el informe se marcan como **NO VERIFICADO**, nunca como limpias.
- Puertas traseras en **dependencias transitivas sin CVE** y sin código sospechoso visible: solo aparecen con revisión manual del paquete.
- Ataques que dependen de **datos vivos** (por ejemplo, un registro en la base de datos que inyecta contenido): el módulo audita código y configuración, no el contenido vivo de la base de datos sin autorización y sin acceso de lectura.
- Puertas traseras **a medida sin firma**: YARA-X y ClamAV no las detectan; la única defensa es la revisión manual y la comparación contra el manifiesto base.


## 4. Esquema de hallazgo

Cada hallazgo de Backdoor Hunter tiene una ficha. Es la adaptación a Zayd-A de la ficha EVID del laboratorio (`06-plantilla-evidencias.md`). Una ficha por hallazgo. Sin ficha completa no hay hallazgo confirmado.

### 4.1 Campos obligatorios

| Campo | Descripción | Ejemplo (DEMO-SIMULADO) |
|---|---|---|
| Identificador | `BH-XXXX` (secuencial por escaneo) + referencia `EVID-XXX` si se exporta al laboratorio | `BH-0042` |
| Título | Nombre corto y descriptivo | `EJEMPLO — Webshell sospechosa en archivo JS` |
| Tipo de matriz | BD-01 a BD-30 | `BD-01` |
| Estado | `SOSPECHOSO` / `EN REVISIÓN` / `CONFIRMADO` / `FALSO POSITIVO` / `NO CONCLUYENTE` | `SOSPECHOSO` |
| Etiqueta de realidad | `REAL` / `DEMO-SIMULADO` / `PENDIENTE` — ver `11-diseno-informes.md` | `DEMO-SIMULADO` |
| **Evidencia** | Qué detectó la herramienta: regla/firma, salida, fragmento relevante | `Regla YARA-X webshells: ejemplo.js:12 — eval(req.query.cmd)` |
| **Ubicación** | Ruta relativa dentro de la copia forense + componente afectado (web / Edge Function / migración / workflow / dependencia / consola) | `EJEMPLO: /api/ejemplo.js, componente web` |
| **Fecha** | Fecha y hora del hallazgo, zona America/Bogota | `2026-12-04 10:00 (America/Bogota)` |
| **Hash** | SHA-256 del archivo sospechoso + commit que lo introdujo (hash + fecha + autor según `git log`) | `sha256:<HASH-EJEMPLO>` |
| **Gravedad** | Crítica / Alta / Media / Baja (según §3) | `Crítica` |
| **Confianza** | Alta / Media / Baja (antes de la revisión manual) | `Alta` |
| **Posible impacto** | Qué podría hacer un atacante con esto, en concreto | `EJEMPLO: ejecución remota de comandos en el servidor` |
| Explotabilidad | Qué necesita un atacante para aprovecharlo: nada / acceso al repo / usuario autenticado / etc. | `Acceso HTTP al archivo` |
| Herramienta(s) que lo detectaron | Nombre + versión | `YARA-X 1.25.0 + ClamAV 1.5.5` |
| Regla / firma | Identificador exacto de la regla | `webshells: ejemplo` |
| Doble técnica | Segunda herramienta o técnica que confirma o descarta | `Revisión manual del flujo de datos` |
| Contexto / uso legítimo descartado | Por qué no es un script de build, un ejemplo o un test | `EJEMPLO: no es build; el archivo está en runtime` |
| **Procedimiento recomendado** | R-01 a R-08 del laboratorio, con pasos concretos | `R-02` |
| Prioridad de reparación | Derivada de la gravedad: Crítica = mismo día; Alta = 48 h; Media = 7 días; Baja = 30 días | `Inmediato (mismo día)` |
| Estado de verificación | `PENDIENTE` / `VERIFICADO` / `RECHAZADO` (ver §6 y `08-protocolo-verificacion.md`) | `PENDIENTE` |
| Cadena de custodia | Manifiesto SHA-256 usado, copia en cuarentena (sí/no, ruta), quién custodió la evidencia, cambios posteriores | `Manifiesto 2026-12-04; cuarentena: sí` |

### 4.2 Regla de secretos en la ficha

En ninguna ficha se escribe un valor real de clave, token o contraseña. Si el hallazgo es un secreto, la ficha incluye **en lugar del valor**:

| Campo | Valor |
|---|---|
| Tipo de secreto | `API_KEY` / `TOKEN` / `PASSWORD` / `SERVICE_ROLE` / `PRIVATE_KEY` / otro |
| Muestra redactada | `<PRIM>…<ULTI>` (primeros 4 y últimos 4 caracteres, resto oculto). Ejemplo ficticio: `sk-l…9f3a` |
| SHA-256 del valor | Hash del valor completo, para reconocerlo si reaparece |
| Estado del secreto | `VIGENTE` / `REVOCADO` / `NO SE PUDO DETERMINAR` |
| Fecha de rotación | Si se rotó (procedimiento R-01) |

### 4.3 Ejemplo completo de ficha (DEMO-SIMULADO)

> **EJEMPLO — DEMO-SIMULADO. No es un hallazgo real.**
>
> | Campo | Valor |
> |---|---|
> | ID | `BH-0042` (DEMO-SIMULADO) |
> | Título | Webshell sospechosa en archivo JS |
> | Tipo | BD-01 |
> | Evidencia | YARA-X 1.25.0, regla `webshells`: coincidencia en `ejemplo.js:12` — `eval(req.query.cmd)` |
> | Ubicación | `EJEMPLO: /api/ejemplo.js` (ruta ficticia) |
> | Fecha | 2026-12-04 10:00 (America/Bogota) |
> | Hash | `sha256:<HASH-EJEMPLO>` |
> | Gravedad | Crítica |
> | Confianza | Alta |
> | Posible impacto | Ejecución remota de comandos por cualquier visitante que conozca el parámetro |
> | Procedimiento recomendado | R-02: conservar en cuarentena, eliminar por persona autorizada, buscar variantes con YARA-X, revisar persistencia, redesplegar desde commit limpio |
> | Estado | SOSPECHOSO (pendiente de doble técnica + revisión manual) |

### 4.4 Priorización

| Gravedad | Plazo máximo de corrección (desde la confirmación) | Orden de trabajo |
|---|---|---|
| Crítica | Inmediato (mismo día) | Primero. Secreto vigente, webshell, `service_role` expuesto, Edge Function sin autenticación |
| Alta | 48 horas | Dependencia con CVE crítica, RLS permisiva, script `postinstall` sospechoso |
| Media | 7 días | Dependencia con CVE alta, archivo modificado, integración no documentada |
| Baja | 30 días | Endurecimiento, limpieza de falsos positivos recurrentes, documentación |

Una corrección por ficha: cada hallazgo tiene su propia corrección y su propia verificación. Un hallazgo sospechoso o no concluyente **no se corrige**: se investiga más.

### 4.5 Falsos positivos

Todo hallazgo descartado se registra igualmente, para no re-investigarlo en el siguiente escaneo:

| Campo | Valor |
|---|---|
| ID | `FP-XXX` |
| Herramienta / regla | Nombre + versión + regla |
| Archivo | Ruta relativa |
| Motivo del descarte | Por qué es uso legítimo (build, test, ejemplo, código documentado) |
| Fecha | Fecha del descarte |
| Analista | Quién lo descartó |

Un falso positivo registrado no vuelve a aparecer como sospechoso en el siguiente escaneo del mismo activo, salvo que el archivo cambie (hash distinto).

---

## 5. Flujo de trabajo del módulo

```
INGESTA → DETECCIÓN → DOBLE TÉCNICA → REVISIÓN MANUAL → HALLAZGO → CORRECCIÓN → VERIFICACIÓN
```

### Paso 1 — Ingesta (copia forense, solo lectura)

1. Se registra el activo (ver `10-diseno-aprobacion.md`: el activo solo se audita con autorización expresa del propietario).
2. Se crea una copia en solo lectura del repositorio o del artefacto (nunca se trabaja sobre el original ni sobre producción).
3. Se genera el manifiesto SHA-256 de la copia y se registra el commit auditado, la fecha de ingesta y quién custodió la copia.
4. Se comprueba que la copia no contiene credenciales reales que vayan a guardarse: los secretos se redactan en el acto (ver §4.2).

**Salida:** copia forense + `MANIFIESTO-SHA256.txt`. **No se ejecuta nada en este paso.**

### Paso 2 — Detección (motores en paralelo, sin ejecución)

1. YARA-X con reglas curadas (webshells, malware, crypto).
2. ClamAV 1.5.5 (malware conocido).
3. Semgrep CE 1.188.0 (SAST JS/TS, reglas propias de ofuscación, ejecución remota, exfiltración, redirección).
4. Gitleaks v8.30.1 (secretos en código e historia Git completa).
5. Trivy v0.77.0 (SBOM + CVE + misconfig + secretos).
6. Inventario + manifiesto SHA-256 + `git log` (archivos inesperados, ocultos, modificados, binarios, lockfile).

Cada coincidencia genera un candidato en estado `SOSPECHOSO` con su ficha parcial (herramienta, regla, ubicación, hash, fecha). **Ningún candidato es un hallazgo todavía.**

### Paso 3 — Doble técnica

1. Cada candidato se confirma o descarta con una **segunda técnica independiente** de la primera (por ejemplo: YARA-X + revisión manual del flujo; Gitleaks + Trivy; Trivy + inspección del paquete).
2. Si la segunda técnica no coincide, el candidato pasa a `NO CONCLUYENTE` y se registra qué falta para decidir. No se fuerza una confirmación.
3. La doble técnica y su resultado quedan escritos en la ficha.

### Paso 4 — Revisión manual

1. Una persona revisa el código o la configuración con contexto: ¿es un script de build? ¿Un ejemplo de documentación? ¿Un test? ¿Código legítimo documentado?
2. Si es uso legítimo, el candidato pasa a `FALSO POSITIVO` y se registra en el registro de falsos positivos (§4.5).
3. Si no se puede descartar el uso legítimo ni confirmarlo, queda en `NO CONCLUYENTE` con su seguimiento escrito.
4. Si se confirma, pasa a `CONFIRMADO` con la ficha completa (§4.1).

### Paso 5 — Hallazgo

1. El hallazgo confirmado se publica en el panel del módulo con su gravedad, confianza, impacto y procedimiento recomendado.
2. Se genera su identificador `BH-XXXX` y se enlaza con su ficha EVID.
3. Los hallazgos críticos se marcan para corrección inmediata (mismo día); el resto según §4.4.

### Paso 6 — Corrección (por persona, con autorización)

1. La corrección la aplica una persona, siguiendo el procedimiento R-01 a R-08 que indica la ficha. **El módulo no corrige solo.**
2. Antes de eliminar un archivo, su copia está en cuarentena (§7) y su ficha está completa.
3. Si la corrección exige reescribir la historia Git, requiere autorización expresa del propietario y se documenta el cambio de hashes.
4. La rotación de un secreto va antes que la limpieza del archivo que lo contenía.
5. Cada corrección se registra con responsable, fecha y procedimiento aplicado (tabla COR ↔ EVID).

### Paso 7 — Verificación (independiente de quien corrigió)

1. La verificación la hace una persona distinta (o una re-ejecución independiente) de quien aplicó la corrección, siempre que sea posible.
2. Se vuelve a ejecutar la técnica que encontró el hallazgo, más una técnica independiente. Si el hallazgo ya no aparece con ninguna de las dos, la corrección está verificada.
3. Verificación por tipo: ver tabla de `08-protocolo-verificacion.md` §2 (por ejemplo, webshell eliminada: YARA-X con la regla que la detectó + ClamAV sobre la copia nueva; criterio: ninguna coincidencia y el archivo no existe en el repo ni en el despliegue).
4. Verificación global al cierre: re-ingesta, comparación de manifiestos, re-escaneo completo, cero hallazgos confirmados abiertos, revisión de que ningún informe contiene secretos reales.
5. Resultado: `VERIFICADO` o `RECHAZADO`. Un rechazo devuelve el hallazgo a corrección con su motivo escrito.

**Cierre del ciclo:** un escaneo se considera cerrado cuando no queda ningún hallazgo confirmado sin corrección verificada, los no concluyentes tienen seguimiento escrito, el manifiesto SHA-256 final está firmado por el custodio y el informe está completo (ver `11-diseno-informes.md`).

---

## 6. Reglas de corrección y verificación (resumen operativo)

Heredadas de `07-plan-correccion.md` y `08-protocolo-verificacion.md`. El detalle completo vive en esos documentos del laboratorio.

| Regla | Contenido |
|---|---|
| Una corrección por ficha | Cada EVID/BH tiene su propia corrección y su propia verificación |
| Nada se borra sin evidencia | Antes de eliminar un archivo, su copia está en cuarentena y su ficha completa |
| La rotación va antes que la limpieza | Un secreto se revoca antes de borrar el archivo que lo contenía |
| No se despliega código nuevo sin verificar | Todo despliegue posterior a una corrección pasa por el protocolo de verificación |
| Reescritura de historia Git | Solo con autorización expresa del propietario |
| Verificador independiente | Quien corrigió no verifica su propia corrección sin segunda comprobación |
| Lo que la verificación NO afirma | No afirma limpieza absoluta. Solo: «con las técnicas aplicadas, en la fecha del escaneo, no se detectaron hallazgos confirmados pendientes» |

---

## 7. Vista de cuarentena (sin ejecución)

La cuarentena es una zona aislada del módulo donde se conservan las copias de los archivos sospechosos **antes** de cualquier corrección. Su propósito es preservar evidencia, no ejecutar nada.

### 7.1 Qué es y qué no es

| Es | No es |
|---|---|
| Una carpeta aislada, solo lectura, con la copia del archivo sospechoso + su ficha + su hash | Un entorno de ejecución: nada de lo que hay en cuarentena se ejecuta, nunca |
| La prueba de que el archivo existía, con su hash y su commit de origen | Una papelera: lo que entra en cuarentena no se borra hasta que la corrección está verificada y el propietario lo autoriza |
| Consultable por el analista y el propietario, con registro de accesos | Un lugar para «probar» el archivo sospechoso |

### 7.2 Contenido de una entrada de cuarentena

| Campo | Valor |
|---|---|
| ID de cuarentena | `Q-XXX` |
| ID de hallazgo | `BH-XXXX` / `EVID-XXX` |
| Archivo original | Ruta relativa en la copia forense |
| SHA-256 | Hash del archivo en el momento de la ingesta |
| Commit de origen | Hash + fecha + autor |
| Fecha de ingreso | Fecha y hora (America/Bogota) |
| Motivo | Tipo BD-XX y regla que lo detectó |
| Estado | `EN CUSTODIA` / `CORRECCIÓN VERIFICADA` / `ELIMINADO POR AUTORIZACIÓN` |
| Accesos | Registro de quién consultó la entrada y cuándo |

### 7.3 Reglas de la vista de cuarentena

1. **Sin ejecución:** la vista no ofrece ningún botón de ejecutar, abrir en navegador, previsualizar con renderizado ni detonar. Solo lectura de texto y descarga de la copia para análisis externo, con registro del acceso.
2. **Sin eliminación automática:** la vista no elimina nada por sí sola. La eliminación de la entrada (tras corrección verificada) la hace una persona con autorización registrada, y queda en el registro.
3. **Sin secretos visibles:** si el archivo contiene un secreto, la vista muestra solo el tipo y la muestra redactada (§4.2), nunca el valor.
4. **Cadena de custodia:** cada acceso, cada copia y cada cambio de estado queda registrado con fecha y responsable.
5. **Retención:** una entrada permanece en cuarentena hasta que su corrección está verificada y el propietario autoriza su eliminación. Si el hallazgo resulta falso positivo, la entrada se marca como tal y se conserva el registro, no el archivo, salvo decisión expresa del propietario.

### 7.4 Diseño de la vista (pantalla)

- **Lista de entradas:** tabla con ID, hallazgo, archivo, tipo BD-XX, gravedad (color: rojo crítico `#FF5268`, ámbar advertencia `#FFB547`, verde protegido `#20D69A` para verificados), fecha de ingreso y estado.
- **Detalle de una entrada:** ficha del hallazgo (§4.1), fragmento relevante redactado, hash, commit de origen, historial de accesos y botones de acción manual: «Marcar corrección verificada» (solo tras verificación), «Solicitar eliminación» (abre el flujo de aprobación, ver `10-diseno-aprobacion.md`), «Exportar ficha» (PDF/JSON, ver `11-diseno-informes.md`).
- **Filtros:** por gravedad, por tipo BD-XX, por estado, por fecha.
- **Sin acciones destructivas en la lista:** ningún botón de la vista elimina, ejecuta o modifica el activo. Las acciones destructivas exigen aprobación expresa y quedan en el registro inmutable.

---

## 8. Diseño de la interfaz del módulo

### 8.1 Tokens de diseño (comunes a Zayd-A)

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la app |
| Paneles | `#071426` | Tarjetas, paneles, tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Texto secundario, metadatos |
| Verde protegido | `#20D69A` | Verificado, protegido, sin hallazgos confirmados |
| Ámbar advertencia | `#FFB547` | Advertencia, en revisión, media |
| Rojo crítico | `#FF5268` | Crítico, confirmado, peligro |
| Acento cian | `#00D9FF` | Enlaces, acciones principales, foco |
| Tipografía | Sistema + `ui-monospace` | Monoespaciada para datos, hashes e identificadores |

### 8.2 Pantallas del módulo

| Pantalla | Contenido |
|---|---|
| Resumen del escaneo | Activo auditado, commit, fecha, motores y versiones usados, conteo por gravedad (críticos / altos / medios / bajos), conteo por estado (sospechosos / en revisión / confirmados / falsos positivos / no concluyentes) |
| Lista de hallazgos | Tabla filtrable por gravedad, tipo BD-XX, estado y fecha; cada fila enlaza a su ficha |
| Ficha de hallazgo | Todos los campos de §4.1, con evidencia, hash, impacto y procedimiento recomendado |
| Cuarentena | §7 |
| Registro de falsos positivos | §4.5 |
| Verificación | Estado de cada corrección (COR ↔ VER), resultado y verificador |

### 8.3 Responsive

El módulo es responsive: iPhone/Android, tablets, escritorio y pantallas grandes. En móvil, las tablas de hallazgos se convierten en tarjetas apiladas con gravedad, título, ubicación y estado; la ficha completa se lee por secciones colapsables. Los hashes y los identificadores se muestran en monoespaciada con corte y botón de copia.

---

## 9. Límites declarados

- Sin acceso a producción no se puede verificar nada real: este diseño no prueba que un activo esté limpio.
- Las firmas no detectan puertas traseras a medida sin firma; Semgrep CE no analiza entre archivos; Gitleaks no recibe nuevas reglas.
- La base de datos viva no se audita en la fase puntual; solo su esquema (migraciones).
- Las consolas solo se auditan por revisión documental del propietario; el módulo no se conecta a ellas.
- La limpieza absoluta no se puede afirmar: el informe solo dirá lo que se verificó con las técnicas aplicadas, en la fecha del escaneo.

---

## 10. Decisiones de diseño (resumen)

1. **Matriz BD-01 a BD-30 reutilizada sin cambios** de gravedad, confianza ni herramienta: el laboratorio ya la validó; Zayd-A la operacionaliza, no la reescribe.
2. **Doble técnica + revisión manual obligatorias:** ninguna herramienta decide sola; el cuello de botella manual es deliberado.
3. **Nunca eliminar automáticamente, nunca ejecutar:** las dos reglas que separan una herramienta de auditoría de una herramienta de ataque.
4. **Cuarentena como custodia, no como papelera:** la evidencia se conserva hasta corrección verificada + autorización del propietario.
5. **Ficha única por hallazgo** con evidencia, ubicación, fecha, hash, gravedad, confianza, impacto y procedimiento recomendado: sin ficha completa no hay hallazgo confirmado.
6. **Wazuh fuera de la fase puntual:** Backdoor Hunter puntual usa los 6 motores del laboratorio; Wazuh es fase 2 del laboratorio (componente de la Fase 6 del plan), monitorización continua.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H15 — YARA Rules: «rama master» corregido a «commit fijado» (§2).
- F0-H02 — Wazuh: «fase 2» / «fase 7» precisados como fase 2 del laboratorio, componente de la Fase 6 del plan (§2, §9).

*Fin del diseño. Solo diseño y documentación. Sin implementación, sin ejecución, sin hallazgos reales.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
