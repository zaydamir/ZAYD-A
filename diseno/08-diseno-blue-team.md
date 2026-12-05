# 08 — Diseño de Blue Team

**Proyecto:** Zayd-A
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin monitorización activa. Sin hallazgos reales.
**Base:** operacionaliza el laboratorio LAB-ORACULO-SEG; reutiliza sus procedimientos A–E (`04-procedimientos-analisis.md`) como base de los flujos de trabajo de este módulo, su matriz de detección BD-01 a BD-30 (`03-matriz-deteccion-backdoors.md`) y su plantilla de evidencias (`06-plantilla-evidencias.md`).

---

## 1. Propósito

Blue Team detecta, investiga y sigue los problemas de seguridad de la página propia: cambios no autorizados, malware, accesos desconocidos y credenciales expuestas. Es el módulo defensivo de Zayd-A: no ataca, observa y registra.

Principio rector: **cada detección produce una evidencia trazable y, si se confirma, una incidencia con responsable y seguimiento hasta su cierre.**

---

## 2. Tokens de diseño

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la página |
| Panel | `#071426` | Tarjetas, formularios y tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Etiquetas, ayuda, fechas |
| Verde protegido | `#20D69A` | Sin cambios / íntegro / resuelto |
| Ámbar advertencia | `#FFB547` | Investigando / contenido / riesgo medio |
| Rojo crítico | `#FF5268` | Cambio detectado / incidente abierto / crítico |
| Acento cian | `#00D9FF` | Enlaces y acciones |

**Tipografía:** fuente de sistema para texto; `ui-monospace` para hashes SHA-256, IDs de evidencia (`EVID-XXX`), IDs de incidente (`INC-XXX`), rutas de archivo y valores técnicos.

**Responsive:** móvil → una columna (línea de tiempo apilada, tablas como tarjetas); tablet → dos columnas; escritorio → panel de funciones a la izquierda, línea de tiempo e incidentes a la derecha.

---

## 3. Funciones del módulo

| # | Función | Qué hace | Origen en el laboratorio |
|---|---|---|---|
| 1 | Detección de cambios en archivos | Compara los archivos de la copia auditada contra el manifiesto SHA-256 base; marca todo archivo nuevo, modificado o eliminado. | Procedimiento A1/A6, BD-26, BD-27 |
| 2 | Análisis de integridad | Verifica hashes, permisos y fechas de modificación; detecta archivos con permisos de ejecución inesperados o con fecha posterior al último commit que los toca. | Procedimiento A1, C2; BD-05, BD-26 |
| 3 | Detección de malware conocido | Escanea la copia con firmas de malware conocido y reglas de webshells; cruza coincidencias entre dos motores. | Procedimiento A4; BD-01, BD-09, BD-28 |
| 4 | Revisión de registros | Revisa los registros (logs) disponibles del proyecto y de las herramientas: accesos, errores, despliegues y cambios de configuración. | Procedimiento B/C/E; revisión documental por el propietario |
| 5 | Investigación de accesos | Revisa quién accedió, desde dónde y a qué, a partir de los registros y de las listas de verificación de consolas. | Procedimiento B; BD-19, BD-20 |
| 6 | Detección de usuarios desconocidos | Compara los usuarios y colaboradores (GitHub, Vercel, Supabase) con la lista conocida por el propietario; marca cualquier cuenta no reconocida. | Procedimiento B1; BD-19 |
| 7 | Análisis de privilegios | Revisa roles y permisos: colaboradores con permisos elevados, políticas RLS permisivas, claves de servicio con acceso excesivo. | Procedimientos B1, D2; BD-19, BD-21 |
| 8 | Revisión de sesiones | Lista sesiones activas y tokens personales en cada plataforma (por el propietario); marca sesiones antiguas o no reconocidas para revocar. | Procedimiento B3; BD-20 |
| 9 | Análisis de dependencias | Genera el SBOM, correlaciona CVE, revisa paquetes sospechosos y la integridad del lockfile. | Procedimiento D4; BD-22 a BD-25 |
| 10 | Detección de credenciales expuestas | Escanea código e historia Git en busca de secretos; clasifica cada secreto (vigente / revocado / falso positivo) y exige rotación inmediata de los vigentes. | Procedimiento A2, B2; BD-16, BD-17, BD-18 |
| 11 | Seguimiento de incidentes | Convierte hallazgos confirmados en incidencias, les asigna estado y responsable, y las sigue hasta el cierre (ver §7 y §8). | `06-plantilla-evidencias.md`, `07-plan-correccion.md` del laboratorio |

---

## 4. Herramientas y papel de cada una

Las 7 herramientas evaluadas en el laboratorio, con el mismo veredicto y la misma versión fijada. No se cambia ninguna.

| Herramienta | Versión fijada | Veredicto | Papel en Blue Team |
|---|---|---|---|
| YARA-X | 1.25.0 | Adoptado (motor principal de firmas) | Motor principal de detección por firmas: webshells, malware, patrones de ofuscación y persistencia (BD-01, BD-02, BD-09, BD-28). Compila y valida los índices de reglas antes de cada escaneo. |
| YARA Rules (curada) | Commit fijado | Adoptado con curación | Colección de reglas, sobre todo webshells. Solo se usan las reglas validadas (las que compilan con YARA-X); se rechaza la colección si lleva más de 12 meses sin commits. |
| ClamAV | 1.5.5 | Adoptado | Detección de malware conocido por firma. Segunda técnica de confirmación junto a YARA-X: un archivo marcado por ambas pasa a revisión prioritaria. Firmas actualizadas con `freshclam` antes de cada escaneo. |
| Semgrep CE | 1.188.0 | Adoptado (con límite declarado) | Análisis estático SAST en JS/TS: `eval(`, `Function(`, `child_process`, exfiltración a dominios no permitidos, URLs codificadas. Límite declarado: sin análisis entre archivos. Salida en SARIF. |
| Gitleaks | v8.30.1 | Adoptado | Detección de secretos en el código y en la historia Git completa. Cada hallazgo se redacta (nunca se muestra el valor) y se clasifica como vigente / revocado / falso positivo. |
| Trivy | v0.77.0 | Adoptado | SBOM (CycloneDX) + correlación de CVE + detección de secretos y de configuraciones incorrectas. Versiones fijadas por digest/SHA, nunca tags flotantes (lección de su incidente de cadena de suministro, mar 2026). |
| Wazuh | 4.14.11 | Opcional, fase 2 del laboratorio (componente de la Fase 6 del plan) | SIEM y FIM continuo: monitorización de integridad de archivos, correlación de registros y alertas en tiempo real. No forma parte de la auditoría puntual (es pesado en RAM); su valor es la vigilancia continua una vez desplegado en una máquina dedicada. |

### 4.1 Regla de confirmación (doble técnica)

Ninguna herramienta decide sola. Un hallazgo solo se marca `CONFIRMADO` cuando cumple la regla del laboratorio (`03-matriz-deteccion-backdoors.md` §3):

1. **Doble técnica:** al menos dos herramientas o técnicas independientes coinciden.
2. **Contexto:** la revisión manual descarta uso legítimo (script de build, ejemplo, test).
3. **Evidencia:** existe ficha `EVID-XXX` con ubicación exacta, hash del archivo y fragmento redactado si contiene un secreto.
4. **Sin ejecución:** el archivo sospechoso nunca se ejecuta para confirmarlo.

Estados de un hallazgo: `SOSPECHOSO` → `EN REVISIÓN` → `CONFIRMADO` / `FALSO POSITIVO` / `NO CONCLUYENTE`.

---

## 5. Flujos de trabajo (procedimientos A–E del laboratorio)

Los procedimientos del laboratorio son la base de los flujos de este módulo. Cada flujo muestra sus pasos, su salida y el estado de ejecución.

### 5.1 Flujo A — Archivos y código

| Paso | Acción | Herramienta | Salida |
|---|---|---|---|
| A1 | Inventario y anomalías de archivos (ejecutables, binarios, ocultos, nombres confusos) | Inventario + manifiesto SHA-256 | Lista de anomalías |
| A2 | Detección de secretos en código e historia Git | Gitleaks + Trivy (secret) | Hallazgos BD-16, BD-17, BD-18 |
| A3 | Análisis estático | Semgrep CE (reglas fijadas + reglas custom) | SARIF con hallazgos clasificados |
| A4 | Firmas y malware conocido | YARA-X + ClamAV | Coincidencias cruzadas, revisión prioritaria |
| A5 | Revisión manual de archivos marcados | Revisión manual (sin ejecutar el código) | Decisión: CONFIRMADO / FALSO POSITIVO / NO CONCLUYENTE |
| A6 | Ejecutables y binarios | YARA-X + ClamAV | Hallazgos BD-05, BD-28 |

### 5.2 Flujo B — Usuarios y accesos

Flujo **documental**: lo ejecuta el propietario en las consolas (GitHub, Vercel, Supabase). El módulo entrega la lista de verificación; el propietario devuelve la lista cumplimentada **sin valores secretos**. El laboratorio no se conecta a ninguna consola.

| Paso | Acción | Salida |
|---|---|---|
| B1 | Lista de verificación por plataforma (colaboradores, apps, claves, webhooks, dominios, variables de entorno por nombre, usuarios de Auth, Edge Functions, políticas RLS, recuperación de acceso) | Lista cumplimentada |
| B2 | Clasificación de secretos (vigente / revocado / falso positivo); rotación inmediata de los vigentes | Secretos rotados y registrados |
| B3 | Sesiones persistentes: listar, revocar las no reconocidas o antiguas, registrar la fecha de revocación | Sesiones revocadas |

### 5.3 Flujo C — Infraestructura

| Paso | Acción | Salida |
|---|---|---|
| C1 | Inventario de automatizaciones (GitHub Actions, crons, tareas programadas) vs. documentación del proyecto | Hallazgos BD-11, BD-13 |
| C2 | Permisos de archivos y revisión de `.gitignore` (debe cubrir `.vercel/`, `.env`, claves) | Hallazgos de permisos |
| C3 | Configuración del servidor: `vercel.json`, encabezados, redirecciones, CORS | Hallazgos BD-29 |
| C4 | Integraciones externas: dominio, tipo de credencial (solo el tipo), validación de respuestas | Inventario de integraciones |

### 5.4 Flujo D — Backend

| Paso | Acción | Salida |
|---|---|---|
| D1 | Inventario de endpoints y APIs (método, autenticación, datos) | Endpoints sin autenticación marcados |
| D2 | Autorizaciones: políticas RLS tabla por tabla, uso de `service_role` (solo servidor, nunca cliente), configuración de Auth | Hallazgos BD-06 |
| D3 | Base de datos: solo esquema (migraciones); **no se accede a la base de datos viva** | Esquema revisado |
| D4 | Dependencias: SBOM con Trivy, CVE altas/críticas, paquetes sospechosos, integridad del lockfile, scripts `preinstall`/`postinstall` | Hallazgos BD-22 a BD-25 |

### 5.5 Flujo E — Despliegue

| Paso | Acción | Salida |
|---|---|---|
| E1 | Historial Git: autores, commits grandes o con mensajes vacíos, commits que añaden y luego borran archivos, ramas y tags desconocidos | Informe de historial |
| E2 | Automatizaciones de despliegue: workflows, descargas de orígenes no fijados, uso de secretos en pasos no controlados | Hallazgos |
| E3 | Secretos en el despliegue: `.vercel/` y `.env*` en `.gitignore` y fuera del historial; verificación del antecedente 2026-12-02 (archivo de identidad de Vercel servido públicamente, ya remediado) | Confirmación de que no quedan copias de ese tipo |
| E4 | Cambios no autorizados: segundo inventario SHA-256 comparado con el manifiesto de ingesta; despliegues recientes vs. commits conocidos | Hallazgos BD-16 a BD-18, BD-26 |

Cada flujo muestra en la interfaz: pasos completados, pasos pendientes, responsable, fecha y salida generada (con enlace a la evidencia).

---

## 6. Vista de línea de tiempo de incidentes

La línea de tiempo es la vista principal de seguimiento. Muestra todos los eventos de seguridad en orden cronológico descendente.

### 6.1 Tipos de evento

| Tipo | Color | Ejemplo (DEMO-SIMULADO) |
|---|---|---|
| Detección | Rojo `#FF5268` | «YARA-X marcó un archivo con una regla de webshell (EJEMPLO)». |
| Confirmación | Rojo `#FF5268` | «Hallazgo confirmado por doble técnica (EJEMPLO)». |
| Falso positivo | Texto tenue `#91A8C0` | «Descartado: script de build legítimo (EJEMPLO)». |
| Incidencia creada | Rojo `#FF5268` | «Incidencia INC-001 creada desde EVID-001 (EJEMPLO)». |
| Cambio de estado | Ámbar `#FFB547` | «INC-001 pasó a Investigando (EJEMPLO)». |
| Corrección aplicada | Cian `#00D9FF` | «Secreto rotado y verificado (EJEMPLO)». |
| Incidencia cerrada | Verde `#20D69A` | «INC-001 resuelta y verificada (EJEMPLO)». |
| Alerta de Wazuh (fase 2 del laboratorio; Fase 6 del plan) | Ámbar `#FFB547` | «Cambio de integridad detectado por FIM (EJEMPLO)». |

### 6.2 Contenido de cada entrada

- Fecha y hora (America/Bogota), tipo de evento, título corto, actor (herramienta, analista o propietario).
- Enlace a la evidencia (`EVID-XXX`) o a la incidencia (`INC-XXX`).
- Filtros: por tipo de evento, por gravedad, por estado de incidencia y por herramienta.
- En móvil, la línea de tiempo es una lista vertical con el marcador de color a la izquierda; en escritorio, alterna a ambos lados de la línea central.

---

## 7. Estados de incidente

| Estado | Insignia | Color | Significado | Transición siguiente |
|---|---|---|---|---|
| `ABIERTO` | `● ABIERTO` | Rojo `#FF5268` | Incidencia creada desde un hallazgo confirmado; aún sin asignar o sin investigar. | → `INVESTIGANDO` |
| `INVESTIGANDO` | `◐ INVESTIGANDO` | Ámbar `#FFB547` | Un responsable está analizando el alcance, el impacto y la causa. | → `CONTENIDO` o → `FALSO POSITIVO` |
| `CONTENIDO` | `◑ CONTENIDO` | Ámbar `#FFB547` | La amenaza está neutralizada temporalmente (secreto rotado, acceso revocado, archivo en cuarentena), pero la corrección definitiva aún no está aplicada o verificada. | → `RESUELTO` |
| `RESUELTO` | `● RESUELTO` | Verde `#20D69A` | Corrección aplicada y verificada según el protocolo de verificación del laboratorio (`08-protocolo-verificacion.md`). | (estado final) |
| `FALSO POSITIVO` | `○ FALSO POSITIVO` | Texto tenue `#91A8C0` | La investigación demostró que no era una amenaza real; queda registrado para no re-investigarlo. | (estado final) |

Reglas:

- Toda transición de estado queda registrada con fecha, usuario y motivo.
- Un incidente `RESUELTO` solo se cierra tras la verificación (no basta con aplicar la corrección).
- Un incidente `FALSO POSITIVO` conserva su ficha y su motivo de descarte en el registro de falsos positivos.
- No se puede borrar una incidencia: solo se puede cambiar su estado con motivo registrado.

---

## 8. Cómo un hallazgo de Blue Team se convierte en incidencia

Flujo completo, de la detección al cierre:

1. **Detección.** Una herramienta (o la revisión manual) marca un archivo, secreto, usuario o configuración. Se crea un hallazgo en estado `SOSPECHOSO` con su ficha `EVID-XXX` (según `06-plantilla-evidencias.md`).
2. **Revisión.** El analista revisa el hallazgo con la segunda técnica (doble técnica, §4.1) y descarta el uso legítimo. El hallazgo pasa a `EN REVISIÓN`.
3. **Decisión.** El analista decide: `CONFIRMADO`, `FALSO POSITIVO` o `NO CONCLUYENTE`.
   - `FALSO POSITIVO`: se registra el motivo y no se crea incidencia.
   - `NO CONCLUYENTE`: queda listado como tal, sin incidencia, hasta que haya más evidencia.
   - `CONFIRMADO`: continúa al paso 4.
4. **Creación de la incidencia.** El sistema crea una incidencia `INC-XXX` enlazada con la ficha `EVID-XXX`, con:
   - Título y descripción del hallazgo.
   - Gravedad (Crítica / Alta / Media / Baja) e impacto.
   - ID de matriz (BD-XX) y herramienta(s) que lo detectaron.
   - Responsable asignado (por defecto, el propietario).
   - Estado inicial: `ABIERTO`.
5. **Investigación.** El responsable pasa la incidencia a `INVESTIGANDO`: determina el alcance (¿qué más está afectado?), la causa y la corrección necesaria.
6. **Contención.** Se aplican medidas temporales (rotación de secretos, revocación de sesiones o accesos, cuarentena del archivo en `02-cuarentena/`). La incidencia pasa a `CONTENIDO`.
7. **Corrección.** Se aplica la corrección definitiva según el plan de corrección del laboratorio (`07-plan-correccion.md`, procedimientos R-01 a R-08 por severidad y plazo).
8. **Verificación y cierre.** Se verifica la corrección según el protocolo de verificación (`08-protocolo-verificacion.md`): verificación por tipo de corrección + verificación global. Si la verificación pasa, la incidencia pasa a `RESUELTO`. Si no pasa, vuelve a `INVESTIGANDO` con el motivo registrado.
9. **Registro.** La incidencia cerrada queda en el historial con su ficha de evidencia, su corrección y su verificación. El Dashboard refleja el cambio en sus recuentos.

**Ejemplo (DEMO-SIMULADO):** «EVID-001 (EJEMPLO: secreto en la historia Git) → INC-001 → secreto rotado (CONTENIDO) → historia reescrita con autorización (RESUELTO, verificado)». Dato ficticio, solo para ilustrar el flujo.

---

## 9. Cuarentena

- Los archivos sospechosos confirmados se copian a `02-cuarentena/` (zona del laboratorio) sin ejecutarlos.
- La vista de cuarentena muestra: archivo, hash SHA-256, fecha de ingreso, evidencia asociada y estado (en cuarentena / eliminado con autorización / restaurado como falso positivo).
- Ningún archivo en cuarentena se ejecuta, se restaura sin revisión ni se elimina sin autorización registrada.

---

## 10. Qué NO hace Blue Team

- No ejecuta código sospechoso para confirmarlo (la confirmación es por lectura y análisis).
- No se conecta a Vercel, Supabase ni GitHub: la revisión de consolas es documental y la hace el propietario (procedimiento B).
- No accede a la base de datos viva (solo a su esquema en las migraciones).
- No muestra valores de secretos: solo tipo, ubicación, muestra redactada y hash (según `06-plantilla-evidencias.md` §2).
- No inventa hallazgos ni incidencias: todo ejemplo va marcado como EJEMPLO o DEMO-SIMULADO.
- No borra evidencias, incidencias ni registros de actividad.

---

## 11. Relación con los demás documentos

| Documento | Relación |
|---|---|
| `04-diseno-dashboard.md` | Recuentos de hallazgos, puertas traseras y credenciales; línea de tiempo resumida en Actividad |
| `05-diseno-attack-surface.md` | Activos verificados y alcance de cada flujo |
| `06-diseno-password-lab.md` | Detección de credenciales expuestas y algoritmos débiles (se cruzan con los flujos A2 y B2) |
| `07-diseno-red-team.md` | Los hallazgos de Red Team se convierten en incidencias de Blue Team por este mismo flujo (§8) |
| Lab `03-matriz-deteccion-backdoors.md` | IDs BD-01 a BD-30 y regla de confirmación |
| Lab `04-procedimientos-analisis.md` | Procedimientos A–E (base de los flujos de §5) |
| Lab `05-matriz-riesgos.md` | IDs de riesgo R-XX asociados a cada evidencia |
| Lab `06-plantilla-evidencias.md` | Ficha EVID-XXX, registro de secretos y registro de falsos positivos |
| Lab `07-plan-correccion.md` | Procedimientos de corrección R-01 a R-08 |
| Lab `08-protocolo-verificacion.md` | Verificación de correcciones y criterios de cierre de incidencias |

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H02 — Wazuh: «fase 2» precisado como fase 2 del laboratorio, componente de la Fase 6 del plan.

*Documento de diseño. Sin implementación, sin monitorización activa, sin hallazgos reales. Todo ejemplo es EJEMPLO o DEMO-SIMULADO.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
