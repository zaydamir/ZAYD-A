# 04 — Diseño del Dashboard principal

**Proyecto:** Zayd-A
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin hallazgos reales: todo dato de ejemplo va marcado como EJEMPLO o DEMO/SIMULADO.
**Base:** operacionaliza el laboratorio LAB-ORACULO-SEG (`03-matriz-deteccion-backdoors.md`, `04-procedimientos-analisis.md`, `06-plantilla-evidencias.md`).

---

## 1. Propósito

El Dashboard es la primera pantalla tras iniciar sesión. Responde en una sola vista:

1. ¿Qué tengo registrado y protegido?
2. ¿Qué se ha auditado y qué falta por auditar?
3. ¿Qué es lo más grave que hay que corregir ahora?
4. ¿Qué está esperando mi aprobación?
5. ¿Los motores de análisis funcionan?

No ejecuta análisis por sí mismo: es una vista de lectura sobre los módulos Dashboard, Attack Surface, Password Lab, Red Team y Blue Team.

---

## 2. Tokens de diseño

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la página |
| Panel | `#071426` | Tarjetas y paneles |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Etiquetas, fechas, texto secundario |
| Azul eléctrico | `#087BFF` | Acción primaria: botón ATACAR, estados activos |
| Acento cian | `#00D9FF` | Enlaces, acciones, datos destacados |
| Azul hielo | `#A8E8FF` | Resaltes, texto de énfasis, detalles luminosos de la mariposa |
| Verde protegido | `#20D69A` | Estado correcto / protegido |
| Ámbar advertencia | `#FFB547` | Riesgo medio / advertencia |
| Rojo crítico | `#FF5268` | Crítico / bloqueado |

**Tipografía:** fuente de sistema para texto; `ui-monospace` para datos, hashes, identificadores (IDs de evidencia `EVID-XXX`, hashes SHA-256, nombres de reglas) y valores técnicos.

**Responsive:** móvil (iPhone/Android) → una columna, todo apilado; tablet → dos columnas; escritorio → rejilla de 12 columnas; pantallas grandes → mismo diseño con ancho máximo centrado de 1440 px.

---

## 3. Regla de veracidad: REAL / DEMO-SIMULADO / PENDIENTE

Esta es la regla central del Dashboard. Ningún número se muestra sin su marca de estado. Las tres marcas son excluyentes y visibles siempre junto al dato.

### 3.1 Marcas visuales

| Estado | Insignia | Color | Texto exacto de la insignia |
|---|---|---|---|
| REAL | `● REAL` | Verde `#20D69A` sobre fondo de panel | `REAL` |
| DEMO-SIMULADO | `◆ DEMO` | Ámbar `#FFB547` sobre fondo de panel | `DEMO-SIMULADO` |
| PENDIENTE | `○ PENDIENTE` | Texto tenue `#91A8C0`, borde punteado `#0E2A44` | `PENDIENTE` |

- La insignia va **siempre** a la derecha del valor numérico o del título de la sección, nunca solo en un pie de página.
- El texto de la insignia es exactamente `REAL`, `DEMO-SIMULADO` o `PENDIENTE` (sin sinónimos como «verificado», «de prueba» o «en espera»).
- Un gráfico, tabla o tarjeta nunca mezcla estados sin marcar cada fila o serie con su insignia.

### 3.2 Definición de cada estado

| Estado | Cuándo se usa | Qué significa |
|---|---|---|
| **REAL** | El dato proviene de una auditoría ejecutada y autorizada sobre material propio (copia forense, consola revisada por el propietario, escaneo con motores fijados en el manifiesto). | El dato es comprobable: existe ficha de evidencia (`EVID-XXX`) o registro de ejecución con fecha, herramienta y versión. |
| **DEMO-SIMULADO** | El dato es un ejemplo para mostrar el diseño, entrenar al usuario o probar la interfaz. | El dato es inventado. No corresponde a ningún hallazgo, sitio ni cuenta real. Debe llevar además la etiqueta `EJEMPLO` en el cuerpo del texto cuando aparece en una narración o descripción. |
| **PENDIENTE** | No existe dato todavía: la auditoría no se ha ejecutado, no se ha autorizado o el motor no ha corrido. | No es cero ni «sin problemas»: es «sin medir». El valor numérico se muestra como `—` (guion), nunca como `0`. |

### 3.3 Reglas de transición

1. `PENDIENTE` → `REAL`: solo cuando la auditoría se ejecuta y se registra su evidencia. Nunca de forma automática ni por estimaciones.
2. `DEMO-SIMULADO` → `REAL`: no existe. Los datos de demostración se descartan y se sustituyen por datos reales nuevos; nunca se «convierten».
3. Un dato `REAL` que queda obsoleto (nueva auditoría pendiente) vuelve a `PENDIENTE` con la fecha de la última medición real conservada junto a él («última medición real: 2026-12-04»).
4. En el estado vacío (sin auditorías), todo es `PENDIENTE` (ver §8).

---

## 4. Estructura de la página (de arriba a abajo)

### 4.1 Cabecera

- Nombre del producto: **Zayd-A**, con el símbolo de la **mariposa tecnológica** (alas de circuitos en azul eléctrico `#087BFF` con detalles cian `#00D9FF` y azul hielo `#A8E8FF`) y el lema «Explora. Prueba. Protege.».
- Indicador **«Modo laboratorio simulado»**: visible en la cabecera siempre que la pantalla muestre datos de demostración (ver §3.1); en la plataforma real con datos reales no aparece.
- Estado de autenticación del usuario (ver §5.7): nombre de usuario, rol (`Propietario` / `Analista` / `Lector`) e insignia de sesión (`Sesión activa` / `MFA activo` / `MFA pendiente`).
- Fecha y hora actuales (zona horaria America/Bogota) y fecha de la última sincronización de datos del Dashboard.
- Botón de acción principal: **ATACAR** (fondo azul eléctrico `#087BFF`, texto `#EAF5FF`): inicia el flujo de ejecución del escenario seleccionado. Si no hay autorización vigente, abre la solicitud de aprobación (9 pasos); nunca ejecuta sin autorización. En la maqueta, ATACAR inicia una simulación de demostración claramente rotulada `DEMO-SIMULADO`. La acción secundaria `Nueva auditoría` abre el flujo de aprobación sin ejecutar nada directamente.

### 4.2 Resumen superior (tarjetas KPI)

Ocho tarjetas en rejilla (4 × 2 en escritorio, 2 × 2 en tablet, 1 × 1 en móvil). Cada tarjeta: etiqueta, valor grande, insignia de estado, y subtexto con fecha o contexto.

| # | Tarjeta | Valor | Subtexto |
|---|---|---|---|
| 1 | Sitios registrados | Nº de sitios/activos registrados en Attack Surface | Nº verificados / Nº sin verificar |
| 2 | Auditorías realizadas | Nº de auditorías completadas | Fecha de la última |
| 3 | Auditorías pendientes | Nº de auditorías solicitadas y no ejecutadas | La más antigua pendiente (fecha) |
| 4 | Vulnerabilidades críticas | Nº de hallazgos confirmados de gravedad Crítica | Enlace a la tabla de hallazgos |
| 5 | Riesgos altos / medios / bajos | Tres cifras en una tarjeta (Alta / Media / Baja) | Total de hallazgos confirmados |
| 6 | Puertas traseras detectadas | Nº de hallazgos confirmados BD-01 a BD-30 (matriz 03) | Desglose por familia (webshell / persistencia / credenciales / dependencias) |
| 7 | Credenciales potencialmente expuestas | Nº de secretos detectados (Gitleaks/Trivy) con estado VIGENTE / REVOCADO | Nº de secretos vigentes sin rotar |
| 8 | Estado de los motores de análisis | Nº de motores operativos / total (7) | Versión y fecha de la última actualización de firmas/reglas |

**Ejemplo (DEMO-SIMULADO):** «Vulnerabilidades críticas: 2 — EJEMPLO. Última auditoría: 2026-12-03». Los valores de ejemplo son ficticios y solo ilustran el diseño.

### 4.3 Gráficos

Tres gráficos en una fila (escritorio); apilados en móvil.

1. **Hallazgos por gravedad (últimas 6 auditorías):** barras apiladas Crítica / Alta / Media / Baja. Cada barra lleva su insignia de estado. Eje de tiempo con fecha de auditoría.
2. **Tendencia de puertas traseras detectadas:** línea temporal por familia (BD-01–BD-30 agrupadas: webshells, persistencia, credenciales, dependencias, archivos/despliegue). Solo puntos REAL; los huecos sin auditoría se muestran como interrupción, no como cero.
3. **Distribución de secretos por tipo:** dona con API_KEY / TOKEN / PASSWORD / SERVICE_ROLE / PRIVATE_KEY / otro (según la tabla de registro de secretos de `06-plantilla-evidencias.md`). Cada segmento muestra el estado (vigente / revocado).

Reglas de los gráficos:

- Sin datos reales, el gráfico muestra el estado vacío (ver §8), no un gráfico con ceros.
- Los datos DEMO-SIMULADOS llevan una banda o marca de agua con el texto `DEMO-SIMULADO` sobre el gráfico.
- Los valores exactos se muestran al pasar el cursor (o al tocar en móvil) con su insignia de estado.

### 4.4 Hallazgos recientes (tabla)

Tabla con las 10 evidencias más recientes, ordenada por fecha descendente.

| Columna | Contenido |
|---|---|
| ID | `EVID-XXX` (monoespaciada, enlace a la ficha) |
| Título | Descripción corta del hallazgo |
| Gravedad | Insignia Crítica / Alta / Media / Baja |
| Matriz | ID BD-XX (enlace a `03-matriz-deteccion-backdoors.md`) |
| Estado | SOSPECHOSO / EN REVISIÓN / CONFIRMADO / FALSO POSITIVO / NO CONCLUYENTE |
| Origen | REAL / DEMO-SIMULADO (insignia) |
| Fecha | AAAA-MM-DD HH:MM (America/Bogota) |
| Herramienta | YARA-X / ClamAV / Semgrep / Gitleaks / Trivy / Revisión manual |

- Filtros: por gravedad, por estado, por origen (REAL / DEMO-SIMULADO) y por herramienta.
- En móvil la tabla se convierte en lista de tarjetas: cada fila es una tarjeta con título, gravedad y estado; el resto de campos se muestra en líneas secundarias.
- Un hallazgo `SOSPECHOSO` o `EN REVISIÓN` nunca se cuenta en las tarjetas KPI de «confirmados».

### 4.5 Cola de aprobaciones pendientes

Lista de las solicitudes que esperan decisión del propietario, en orden de antigüedad. Cada elemento muestra:

- Tipo de solicitud (ej.: `Ejecutar auditoría`, `Incorporar herramienta`, `Desbloquear prueba de Red Team`, `Revisar secreto vigente`, `Publicar informe`).
- Solicitante, fecha de solicitud y descripción corta.
- Nivel de aprobación requerido (ver sistema de aprobación de 9 pasos de Zayd-A).
- Botones: `Aprobar` / `Rechazar` / `Ver detalle`. La aprobación queda registrada con fecha, usuario y motivo.
- Si no hay solicitudes: texto `No hay aprobaciones pendientes.` (no es un error, es un estado válido).

### 4.6 Actividad reciente

Línea de tiempo (las 15 acciones más recientes), con hora, actor y acción:

- Auditorías iniciadas/completadas, evidencias creadas o cambiadas de estado, aprobaciones concedidas o denegadas, motores actualizados, activos registrados o verificados, incidentes abiertos o cerrados.
- Cada entrada enlaza con su registro (evidencia, auditoría, activo o incidente).
- Las acciones de aprobación quedan siempre en el registro de auditoría y no se pueden borrar desde esta vista.

### 4.7 Panel lateral: estado de autenticación y de los motores

Panel fijo a la derecha en escritorio; sección apilada al final en móvil.

**Estado de autenticación:**

| Campo | Contenido |
|---|---|
| Usuario | Nombre y rol |
| Sesión | Activa desde (fecha/hora), dispositivo |
| MFA | Activo / Pendiente de configurar / No disponible |
| Último acceso | Fecha/hora del último inicio de sesión |
| Sesiones activas | Nº de sesiones; enlace a «Revisar sesiones» (Blue Team) |

**Estado de los motores de análisis (7 herramientas del laboratorio):**

| Motor | Versión fijada | Estado | Última actualización |
|---|---|---|---|
| YARA-X (motor principal de firmas) | 1.25.0 | Operativo / Desactualizado / No instalado | Fecha de reglas (commit YARA Rules) |
| YARA Rules (curada, webshells) | commit fijado | Operativo / Desactualizado / Rechazada (>12 meses sin commits) | Fecha del último commit |
| ClamAV | 1.5.5 | Operativo / Firmas desactualizadas / No instalado | Fecha de `freshclam` |
| Semgrep CE (SAST JS/TS) | 1.188.0 | Operativo / No instalado | Conjuntos de reglas fijados |
| Gitleaks (secretos en Git) | v8.30.1 | Operativo / No instalado | — |
| Trivy (SBOM/CVE) | v0.77.0 | Operativo / Base desactualizada / No instalado | Fecha de actualización de la base de CVE |
| Wazuh (fase 2 del laboratorio; componente de la Fase 6 del plan, SIEM/FIM) | 4.14.11 | Operativo / No desplegado (Fase 6 del plan) / No instalado | Fecha de la última sincronización |

- Estado `Operativo` en verde, `Desactualizado` en ámbar, `No instalado` / `Rechazada` en rojo.
- «No desplegado (Fase 6 del plan)» es un estado neutro (texto tenue), no un error: Wazuh es opcional y pesado, y su despliegue requiere decisión expresa.
- Cada motor enlaza con su ficha en el inventario de herramientas (`02-inventario-herramientas.md` del laboratorio).

### 4.8 Última auditoría (bloque resumen)

Bloque destacado bajo el resumen superior:

- ID de auditoría, fecha de inicio y fin, alcance (sitios/activos incluidos), responsable.
- Resultado: hallazgos confirmados por gravedad, falsos positivos descartados, elementos no concluyentes.
- Enlace al informe final de la auditoría (`09-informe-final-auditoria.md` del laboratorio).
- Si no hay auditoría: ver §8 (estado vacío).

---

## 5. Contenido de cada tarjeta KPI (detalle)

### 5.1 Sitios registrados

Cuenta activos del módulo Attack Surface con estado `verificado` o `sin verificar`. Los activos `excluidos` no se cuentan aquí; se muestran aparte en Attack Surface.

### 5.2 Auditorías realizadas / pendientes

- **Realizadas:** auditorías con informe final entregado.
- **Pendientes:** solicitudes aprobadas pero no ejecutadas, o solicitudes en espera de aprobación. Cada pendiente muestra su fecha de solicitud y su estado en la cola de aprobaciones (§4.5).

### 5.3 Vulnerabilidades críticas

Solo hallazgos con estado `CONFIRMADO` y gravedad `Crítica`. Un hallazgo `SOSPECHOSO` crítico no suma aquí; aparece en la tabla de hallazgos recientes con su estado.

### 5.4 Riesgos altos / medios / bajos

Tres cifras de hallazgos `CONFIRMADO` por gravedad Alta / Media / Baja. La suma de las cuatro gravedades (incluida Crítica) es el total de hallazgos confirmados.

### 5.5 Puertas traseras detectadas

Hallazgos `CONFIRMADO` con ID de matriz BD-01 a BD-30. Desglose por familia:

| Familia | IDs |
|---|---|
| Webshells y ejecución remota | BD-01 a BD-06 |
| Exfiltración y comunicación encubierta | BD-07 a BD-10 |
| Persistencia | BD-11 a BD-15 |
| Credenciales y accesos | BD-16 a BD-21 |
| Dependencias comprometidas | BD-22 a BD-25 |
| Archivos y despliegue | BD-26 a BD-30 |

### 5.6 Credenciales potencialmente expuestas

Secretos detectados por Gitleaks y Trivy (procedimiento A2 del laboratorio). Se muestran:

- Total de secretos detectados.
- Nº con estado `VIGENTE` (sin rotar) — en rojo si es mayor que cero.
- Nº con estado `REVOCADO`.
- Nº `FALSO POSITIVO`.

Nunca se muestra el valor del secreto: solo tipo, archivo, línea, muestra redactada (`<PRIM>…<ULTI>`) y hash SHA-256 del valor, según `06-plantilla-evidencias.md` §2. En el Dashboard solo aparece el recuento y el enlace a la ficha.

### 5.7 Estado de autenticación

Ver §4.7. Además, en la cabecera, un indicador compacto:

- Verde: sesión activa + MFA activo.
- Ámbar: sesión activa + MFA pendiente.
- Rojo: sesión expirada o bloqueada (el usuario debe volver a autenticarse).

---

## 6. Diseño responsive

| Ancho | Disposición |
|---|---|
| Móvil (< 640 px) | Una columna. Orden: cabecera → resumen (tarjetas apiladas) → última auditoría → gráficos (apilados) → hallazgos (tarjetas) → aprobaciones → actividad → panel de autenticación/motores. Tablas convertidas en tarjetas. Gráficos a ancho completo con altura reducida. |
| Tablet (640–1024 px) | Dos columnas para tarjetas KPI y gráficos. Hallazgos en tabla con desplazamiento horizontal. Panel lateral apilado al final. |
| Escritorio (1024–1440 px) | Rejilla de 12 columnas: resumen 4 × 2, gráficos en fila de 3, hallazgos a ancho completo, aprobaciones + actividad en dos columnas, panel lateral fijo a la derecha. |
| Pantallas grandes (> 1440 px) | Mismo diseño que escritorio, centrado con ancho máximo de 1440 px. |

- Los valores numéricos grandes nunca se truncan; las etiquetas se abrevian solo si el diseño lo exige y siempre con el valor completo disponible al tocar.
- Todas las acciones (aprobar, ver detalle, nueva auditoría) deben ser alcanzables con el pulgar en móvil: botones de al menos 44 px de alto.

---

## 7. Interacciones y estados de carga

- **Cargando:** cada tarjeta muestra un esqueleto gris (`#071426`) hasta que llegan los datos; nunca muestra un `0` provisional.
- **Error de carga:** la tarjeta muestra `No se pudo cargar este dato.` con botón `Reintentar`. El error no se interpreta como «sin hallazgos».
- **Actualización:** botón `Actualizar` en la cabecera; la fecha de la última sincronización se actualiza siempre que se recargan los datos.
- **Filtros persistentes:** los filtros de la tabla de hallazgos se conservan al cambiar de sección y volver.

---

## 8. Estado vacío (sin auditorías todavía)

Cuando no existe ninguna auditoría realizada ni pendiente:

1. Las tarjetas KPI muestran `—` con insignia `PENDIENTE` (nunca `0`).
2. Los gráficos muestran un panel vacío con el texto: `Aún no hay datos. Ejecuta tu primera auditoría para ver resultados aquí.` y el botón `Solicitar primera auditoría`.
3. La tabla de hallazgos muestra: `No hay hallazgos todavía. Cuando se ejecute una auditoría, sus evidencias aparecerán aquí.`
4. La cola de aprobaciones muestra: `No hay aprobaciones pendientes.`
5. La actividad muestra: `Sin actividad registrada todavía.`
6. El bloque de última auditoría muestra: `No se ha realizado ninguna auditoría todavía.` con el botón `Solicitar primera auditoría`.
7. El panel de motores muestra el estado real de cada motor (instalado o no), porque ese dato sí existe antes de la primera auditoría.
8. El estado vacío no contiene datos de ejemplo: los ejemplos DEMO-SIMULADOS solo aparecen cuando el usuario activa explícitamente el modo de demostración, y entonces toda la página lleva la banda `DEMO-SIMULADO` en la cabecera.

---

## 9. Qué NO hace el Dashboard

- No ejecuta escaneos, análisis ni auditorías (solo muestra resultados y enlaza con los módulos que los ejecutan tras aprobación).
- No muestra valores de secretos, contraseñas ni tokens (solo recuentos y muestras redactadas).
- No inventa hallazgos ni completa datos pendientes con estimaciones.
- No permite borrar evidencias, aprobaciones ni registros de actividad.
- No se conecta a Vercel, Supabase ni GitHub: los datos de consolas llegan por revisión documental del propietario (procedimiento B del laboratorio).

---

## 10. Relación con los demás documentos

| Documento | Relación |
|---|---|
| `05-diseno-attack-surface.md` | Origen de «Sitios registrados» y del alcance de cada auditoría |
| `06-diseno-password-lab.md` | Origen de los recuentos de credenciales y hashes auditados |
| `07-diseno-red-team.md` | Origen de las pruebas ofensivas controladas y sus aprobaciones |
| `08-diseno-blue-team.md` | Origen de los incidentes, la línea de tiempo y la detección continua (Wazuh) |
| Lab `03-matriz-deteccion-backdoors.md` | Familias BD-01 a BD-30 usadas en el desglose de puertas traseras |
| Lab `04-procedimientos-analisis.md` | Procedimientos A–E que producen los datos del Dashboard |
| Lab `06-plantilla-evidencias.md` | Ficha EVID-XXX enlazada desde la tabla de hallazgos |

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H04 — Rol «Solo lectura» unificado a `Lector` (§4.1).
- F0-H02 — Wazuh: «fase 2» precisado como fase 2 del laboratorio, componente de la Fase 6 del plan (§4.7).

*Documento de diseño. Sin implementación, sin escaneos, sin datos reales. Todo ejemplo es EJEMPLO o DEMO-SIMULADO.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
