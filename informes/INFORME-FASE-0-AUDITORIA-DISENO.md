# INFORME — FASE 0: AUDITORÍA DEL DISEÑO DE Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Orden:** ORDEN MAESTRA de Lemir (2026-12-04, `ORDEN_MAESTRA_MUSE_SENTINEL_PRO.txt`) — Gestión autónoma integral, primera tarea: Fase 0, auditoría y preparación.
**Fecha de la auditoría:** 2026-12-04
**Estado:** DISEÑO AUDITADO — Sin implementación. Sin ejecución. Sin hallazgos reales. Este informe es solo revisión y documentación.
**Auditor:** Muse (Zayd), como agente autónomo de la Fase 0. La auditoría es independiente del equipo que escribió el diseño: se leyó el contenido real de cada documento y se verificó por búsqueda y conteo, no solo el informe de cierre.

> **Regla de ejemplos.** Todo ejemplo citado de los documentos es ficticio y va marcado como EJEMPLO o DEMO/SIMULADO en su documento de origen. Ningún hallazgo de este informe es una vulnerabilidad real: los hallazgos son defectos del **diseño** (contradicciones, omisiones, decisiones incompletas).

---

## 1. Resumen ejecutivo

Se auditaron los **15 documentos de diseño** (5.035 líneas, conteo verificado), el informe de cierre, el README de la maqueta y la maqueta HTML (71.005 bytes, 955 líneas). **No falta ningún documento.** El diseño es, en su conjunto, **sólido y honesto**: las versiones de herramientas coinciden con el laboratorio, la matriz BD-01–BD-30 está completa y es fiel a su origen, los 15 riesgos SEN-R01–SEN-R15 están presentes con su gravedad calculada correctamente, no hay secretos reales en ningún documento y la maqueta es autocontenida y está rotulada como demostración.

Pero la auditoría encontró **16 hallazgos, 2 de ellos Críticos**, que impiden autorizar la implementación tal como está:

1. **Crítico (F0-H01):** tres documentos dicen que solo el Propietario puede aprobar autorizaciones y uno (doc 10, el diseño del propio sistema de aprobación) dice que el Administrador también puede. La autoridad de aprobación es el control de seguridad central de la plataforma: no se puede implementar con dos respuestas distintas.
2. **Crítico (F0-H02):** la numeración de fases de la ORDEN MAESTRA y la del plan de implementación (doc 14) no coinciden. Autorizar «la Fase 1» es ambiguo: en la orden es Fundación y seguridad; en el plan es Activos y aprobaciones. Además, el plan no tiene fase de validación y entrega y la orden no tiene fase Wazuh.

Los 5 hallazgos de severidad Alta afectan al interruptor de emergencia (dos reglas contradictorias sobre reanudar), a la taxonomía de roles (dos conjuntos distintos), a quién ejecuta las pruebas, al inventario de conexiones salientes (incompleto) y a la ausencia de la entidad Sesión en el modelo de datos. Los 4 controles pendientes se diseñaron en detalle en esta fase (ver §9 y `controles-pendientes/`).

**Recomendación (§11): NO iniciar la implementación.** Primero deben resolverse los 2 hallazgos Críticos y los 5 Altos con decisiones del propietario, aprobarse los 4 controles diseñados y reconciliarse el plan de fases. La lista ordenada de correcciones previas está en §10.

---

## 2. Documentos revisados y no localizados

### 2.1 Localizados y revisados (16 de 16)

| # | Archivo | Líneas (verificadas) | Contenido | Revisión |
|---|---|---|---|---|
| 1 | `01-arquitectura-tecnica.md` | 418 | Arquitectura en 9 subsistemas, separación, seguridad propia (§8) | Íntegra |
| 2 | `02-diseno-visual.md` | 249 | Identidad, paleta, tipografía, componentes, estados, responsive, accesibilidad | Íntegra |
| 3 | `03-navegacion-pantallas.md` | 261 | Mapa de 10 pantallas + login, rutas, móvil vs escritorio | Íntegra |
| 4 | `04-diseno-dashboard.md` | 310 | Dashboard: KPIs, gráficos, regla de veracidad REAL/DEMO/PENDIENTE | Íntegra |
| 5 | `05-diseno-attack-surface.md` | 288 | Registro de activos, verificación de propiedad V-1/V-2/V-3, alcance, exclusiones, límites | Íntegra |
| 6 | `06-diseno-password-lab.md` | 272 | Diccionarios, auditoría de hashes, resultados, reglas obligatorias | Íntegra |
| 7 | `07-diseno-red-team.md` | 250 | 11 categorías RT-01 a RT-11, bloqueos por defecto, prohibiciones | Íntegra |
| 8 | `08-diseno-blue-team.md` | 246 | 11 funciones, procedimientos A–E, línea de tiempo, cuarentena | Íntegra |
| 9 | `09-diseno-backdoor-hunter.md` | 428 | Matriz BD-01 a BD-30, doble técnica, cuarentena sin ejecución | Íntegra |
| 10 | `10-diseno-aprobacion.md` | 421 | Sistema de aprobación en 9 pasos, alcance exacto, emergencia, roles | Íntegra |
| 11 | `11-diseno-informes.md` | 416 | Informes PDF/JSON, hallazgo de 21 campos, etiquetado obligatorio | Íntegra |
| 12 | `12-modelo-datos.md` | 456 | 12 entidades, relaciones, estados, reglas duras, retención | Íntegra |
| 13 | `13-integraciones.md` | 315 | 10 integraciones, normalización a Hallazgo/Evidencia, orden por fase | Íntegra |
| 14 | `14-plan-implementacion.md` | 443 | 8 fases, 25–35 semanas estimadas, autorizaciones por fase | Íntegra |
| 15 | `15-matriz-riesgos-seguridad.md` | 262 | 15 riesgos SEN-R01 a SEN-R15, mitigaciones, controles pendientes | Íntegra |
| — | `INFORME-Zayd-A.md` | 106 | Informe de cierre del diseño | Íntegro |
| — | `maqueta/README.md` | 21 | Nota de la maqueta | Íntegra |
| — | `sentinel-pro-maqueta.html` | 955 líneas / 71.005 bytes | Maqueta navegable autocontenida | Inspección estática del código (ver §8) |

**Total verificado: 5.035 líneas en los 15 documentos**, exactamente lo que afirma el informe de cierre. Ninguna línea sobra ni falta en el conteo.

### 2.2 Documentos no localizados

**Ninguno.** Los 15 documentos, el informe de cierre, el README de la maqueta y el archivo HTML existen y son legibles. No hubo que reconstruir ni inventar ningún contenido.

### 2.3 Documentos del laboratorio consultados (verificación cruzada)

| Archivo | Uso en esta auditoría |
|---|---|
| `laboratorio-ciberseguridad/02-inventario-herramientas.md` | Versiones y veredictos de herramientas (VP-02) |
| `laboratorio-ciberseguridad/03-matriz-deteccion-backdoors.md` | Origen de BD-01–BD-30 (VP-03) |
| `laboratorio-ciberseguridad/05-matriz-riesgos.md` | Origen de R-01–R-17 y L-01–L-05 (F0-H09) |
| `ORDEN_MAESTRA_MUSE_SENTINEL_PRO.txt` | Fases y controles exigidos por la orden (F0-H02) |

**No se tocó la copia forense de la Fase 1** (`laboratorio-ciberseguridad/evidencia/repositorio-oraculo/`), conforme a la orden. No se accedió a GitHub, Vercel ni Supabase para hacer cambios; la única consulta externa fue la lectura pública de la web para la evaluación de Betterleaks (§10 y `evaluacion-betterleaks-gitleaks.md`).

---

## 3. Cobertura y metodología

### 3.1 Qué se hizo

1. **Lectura íntegra** de los 15 documentos, el informe de cierre y el README de la maqueta.
2. **Inspección estática** del HTML de la maqueta (estructura, 10 vistas, flujo de aprobación, interruptor de emergencia, evaluador de contraseñas, descarga JSON/PDF, rotulado DEMO, recursos externos, escape de contenido).
3. **Verificación por búsqueda y conteo** (grep): versiones de herramientas en los 15 documentos; identificadores BD-01–BD-30, RT-01–RT-11 y SEN-R01–SEN-R15; roles mencionados; tokens de paleta; patrones de secretos.
4. **Verificación cruzada con el laboratorio:** versiones, definiciones BD (muestra BD-25, literal) y riesgos heredados.
5. **Verificación aritmética** de la matriz de gravedad de SEN-R01–SEN-R15 y de los conteos del informe de cierre.
6. **Investigación en la web pública** para Betterleaks (repositorio oficial, prensa especializada y dos benchmarks independientes), sin instalar nada.

### 3.2 Límites de esta auditoría (declarados)

- **La maqueta no se ejecutó en un navegador.** Como subagente no dispongo de navegador en vivo: la maqueta se auditó por inspección estática de su código. La descarga JSON está verificada en código, no en ejecución. El informe de cierre ya declaraba esta misma salvedad («la sesión de prueba no pudo confirmarla visualmente»).
- **No se ejecutó ninguna herramienta** (YARA-X, Gitleaks, Trivy, etc.): la auditoría es documental. Las versiones se verificaron contra el laboratorio y contra la documentación pública, no por ejecución.
- **No se auditó ORACULOTIPS.** Conforme a la orden.
- **Las cifras de Betterleaks del proveedor** se marcan como afirmación del proveedor, no como medición independiente (ver §10).

---

## 4. Hallazgos y contradicciones

Severidad según el riesgo que el defecto introduce en la implementación: **Crítica** = impide autorizar la implementación; **Alta** = debe corregirse antes de implementar la fase afectada; **Media** = debe corregirse antes de aceptar la fase afectada; **Baja** = corrección editorial, sin bloqueo.

### 4.1 Críticos (2)

#### F0-H01 — CRÍTICA — Quién puede aprobar autorizaciones: tres documentos contra uno

| Fuente | Qué dice |
|---|---|
| `01-…` §8.2 (tabla RBAC) | Administrador: «Aprobar autorizaciones (solo el Propietario)» — en la columna **No puede** |
| `03-…` §2.7 (Aprobaciones) | «Aprobar o denegar (solo Propietario); revocar una autorización vigente (solo Propietario)» |
| `12-…` §3.4 (Autorización) | «Solo el Propietario aprueba, deniega o revoca» |
| `12-…` §3.8 (permisos por rol) | Aprobar/denegar/revocar: Propietario ✓; Administrador — |
| **`10-…` §9 (roles)** | Administrador: «Sí, sobre activos de la organización, salvo los que exijan al propietario» |

**Evidencia:** cuatro afirmaciones en tres documentos dicen que solo el Propietario aprueba; el documento que diseña el propio sistema de aprobación dice que el Administrador también puede. La aprobación es el control de seguridad central de Zayd-A (SEN-R01, SEN-R09): una implementación no puede tener dos respuestas.

**Corrección recomendada:** unificar en **solo el Propietario aprueba, deniega y revoca** (la regla de los docs 01, 03 y 12), y corregir `10-…` §9. La alternativa (Administrador aprueba activos de la organización) exigiría además definir qué activos «exigen al propietario», cosa que ningún documento hace. Relacionado: el término «aprobación de mayor nivel» (docs 05, 07, 14) no está definido en ningún documento como un nivel concreto; debe definirse como «el Propietario» en el mismo cambio.

#### F0-H02 — CRÍTICA — Colisión de numeración de fases entre la ORDEN MAESTRA y el plan (doc 14)

| Fase | ORDEN MAESTRA (2026-12-04) | Doc 14 (plan de implementación) |
|---|---|---|
| 0 | **Auditoría y preparación** (esta tarea) | Fundación (autenticación, RBAC, registro) |
| 1 | Fundación y seguridad | Activos + aprobaciones |
| 2 | Blue Team | Blue Team |
| 3 | Backdoor Hunter | Backdoor Hunter |
| 4 | Red Team controlado (omisible) | Red Team controlado |
| 5 | Password Lab | Password Lab |
| 6 | **Integraciones y centro de control** | **Informes PDF/JSON** |
| 7 | **Validación y entrega** | **Wazuh continuo (fase 2)** |

**Evidencia:** las fases 2–5 coinciden; las fases 0, 1, 6 y 7 no. Autorizar «la Fase 1» es ambiguo (Fundación y seguridad según la orden; Activos y aprobaciones según el plan). Además, el plan no tiene fase de validación y entrega, y la orden no tiene fase Wazuh: cada documento deja fuera una pieza que el otro considera necesaria.

**Corrección recomendada:** reconciliar con una tabla de correspondencia única, aprobada por el propietario, antes de autorizar ninguna fase. Propuesta de esta auditoría: mantener la numeración de la **orden** como canónica (es la orden del propietario) y reescribir el doc 14 para que su fase 0 sea «Fundación» dentro de la Fase 1 de la orden, su fase 6 sea «Informes» dentro de la Fase 6 de la orden, y añadir la fase 7 de la orden (Validación y entrega) como fase final, con Wazuh como fase 7 del plan ubicada dentro de la Fase 6 de la orden (integraciones) o como fase separada autorizada aparte. Mientras no exista esa tabla, ninguna autorización de fase es válida por ambigüedad.

### 4.2 Altos (5)

#### F0-H03 — ALTA — Interruptor de emergencia: ¿se puede reanudar o no?

| Fuente | Qué dice |
|---|---|
| `10-…` §3.3 | «Interrumpir la ejecución con el interruptor de emergencia y **reanudarla dentro de la misma ventana, si la propuesta lo permitía**» |
| `10-…` §7.3 (punto 6) | «**No reanuda solo:** reanudar exige una solicitud nueva y una autorización nueva. El interruptor no tiene "revertir"» |
| `10-…` §4 (tabla de estados) | `REVOCADA` es estado final: «si se quiere ejecutar, hay que autorizar de nuevo» |

**Evidencia:** el mismo documento se contradice: §3.3 permite reanudar tras la parada de emergencia y §7.3 + §4 lo prohíben. La maqueta implementa el comportamiento reversible (el interruptor es un checkbox que se puede desactivar libremente), es decir, sigue la versión incorrecta si §7.3 es la regla válida.

**Corrección recomendada:** mantener la regla de §7.3 (sin reanudación; solicitud y autorización nuevas) y corregir §3.3. Corregir la maqueta para que el interruptor, una vez activado, no se pueda desactivar en la misma solicitud. Es un control de seguridad (SEN-R01, SEN-R06, SEN-R09): la versión permisiva no puede quedar en el diseño.

#### F0-H04 — ALTA — Taxonomía de roles: dos conjuntos distintos

| Conjunto | Roles | Documentos |
|---|---|---|
| A | Propietario, Administrador, Analista, **Verificador, Lector** | `01-…` §3.8 y §8.2; `03-…` §2; `12-…` §3.7 y §3.8 |
| B | Propietario, Administrador, Analista, **Auditor (solo lectura), Invitado** | `10-…` §9; `14-…` §2 (entregable 0.3) |

**Evidencia:** «Invitado» no aparece en **ninguno** de los documentos 01–09 (0 menciones). «Auditor (solo lectura)» aparece solo en `10-…` §9. «Verificador» aparece 7 veces y «Lector» 9 veces en los docs 01–09. Y `04-…` §4.1 usa una tercera variante: el rol «Solo lectura» en la cabecera del Dashboard. El RBAC no se puede implementar sin un conjunto único de roles y una sola matriz de permisos.

**Corrección recomendada:** unificar en el conjunto A (Verificador, Lector), que es el de la arquitectura (doc 01), la navegación (doc 03) y el modelo de datos (doc 12), y corregir los docs 10 y 14. Definir en el mismo cambio qué puede ver el Lector y qué puede hacer el Verificador en cada módulo, porque hoy las matrices difieren también en detalle (ver F0-H05).

#### F0-H05 — ALTA — Quién ejecuta las pruebas: nadie, o el Analista

| Fuente | Qué dice |
|---|---|
| `10-…` §9 (tabla de roles) | «Puede ejecutar: **No (la ejecución la hace el sistema)**» — para **todos** los roles |
| `01-…` §8.2 (RBAC) | Analista: «Crear auditorías, **ejecutar trabajos**, redactar evidencias» |
| `12-…` §3.8 (permisos por rol) | «Ejecutar pruebas»: Propietario ✓, Analista ✓ |

**Evidencia:** el doc 10 dice que nadie ejecuta y el sistema lo hace; los docs 01 y 12 conceden el permiso de ejecutar al Analista (y al Propietario en el doc 12). Como está escrito, es una contradicción. La lectura probable es que «ejecutar» significa dos cosas distintas (lanzar/solicitar frente a ejecutar técnicamente), pero el diseño no lo distingue en ningún documento.

**Corrección recomendada:** definir los dos verbos en el doc 01 y usarlos siempre igual: **solicitar/lanzar** (acción del usuario: crear el trabajo en la cola) frente a **ejecutar** (acción del sistema: el motor corre la herramienta). Corregir las tres tablas para que digan lo mismo: el Analista solicita/lanza; el sistema ejecuta; nadie ejecuta directamente una herramienta.

#### F0-H06 — ALTA — Inventario de conexiones salientes incompleto

| Fuente | Qué dice |
|---|---|
| `01-…` §6 y §8.11 (capa 4) | «La única salida de red permitida es la actualización de firmas y bases de CVE» / «el motor no abre conexiones contra el objetivo vivo» |
| `05-…` §4.1 y §12 | V-1 lee por HTTP el archivo de verificación del dominio declarado; V-2 consulta el DNS público. «La verificación V-1/V-2 usa lectura pública (HTTP/DNS) del activo declarado» |
| `07-…` §3 y §7 | Red Team prueba endpoints y rutas por HTTP contra un despliegue temporal aislado |
| `06-…` §5.4 | Comprobación de filtraciones por k-anonimato (envía el prefijo del hash a un servicio externo, solo con autorización expresa) |
| `09-…` §3.5 BD-25 | `npm audit` en solo lectura contra el registro de paquetes |

**Evidencia:** la plataforma emite al menos seis clases de salidas (ver control 01, §2: S-1 a S-6), pero la arquitectura afirma que solo existe una. La afirmación de `01-…` §8.11 capa 4 es falsa tal como está escrita: V-1/V-2 y el despliegue aislado de Red Team son conexiones contra un objetivo vivo (aunque sea declarado y verificado).

**Corrección recomendada:** corregir `01-…` §6 y §8.11 para listar las seis salidas permitidas (S-1 a S-6) y aplicar el control 01 (SSRF) y el control 02 (destinos permitidos) diseñados en esta fase. Sin el inventario completo, la allow-list no se puede implementar.

#### F0-H07 — ALTA — El modelo de datos no tiene entidad Sesión

**Evidencia:** el registro de auditoría de `12-…` §3.12 tiene el campo `sesion_id`; la interfaz de `15-…` §6 muestra «Sesiones activas» con botón de revocación; `03-…` §2.10 permite revocar sesiones desde Configuración; y SEN-R12 exige expiración y revocación de sesiones. Pero `12-…` §3 no define ninguna entidad Sesión: no hay dónde guardar la sesión, su expiración, su revocación ni su segundo factor.

**Corrección recomendada:** añadir la entidad Sesión diseñada en el control 03 (§2) al modelo de datos antes de implementar la fase 0 del plan. Sin ella, SEN-R12 no tiene diseño de almacenamiento y el control de sesiones no se puede implementar.

### 4.3 Medios (6)

#### F0-H08 — MEDIA — Tres vocabularios de estado y campos de verificación ausentes

- **Solicitud de aprobación:** `10-…` §4 usa `PROPUESTA / EN REVISIÓN / APROBADA / RECHAZADA / CANCELADA / EJECUTADA / REVOCADA` (IDs `APR-XXX`).
- **Autorización:** `12-…` §3.4 usa `BORRADOR / PENDIENTE / VIGENTE / DENEGADA / REVOCADA / EXPIRADA / CONSUMIDA` (IDs `AUT-XXX`). El estado `CONSUMIDA` no existe en el doc 10, y el doc 01 §4 paso 9 sí lo usa («la Autorización pasa a CONSUMIDA o EXPIRADA»).
- **Auditoría:** `12-…` §3.2 usa `BORRADOR / PENDIENTE_APROBACION / APROBADA / EN_CURSO / EN_REVISION / CERRADA / CANCELADA` (IDs `AUD-XXX`).
- **Activo:** `05-…` §3 usa `SIN VERIFICAR / VERIFICADO / EXCLUIDO`, mientras que `12-…` §3.1 usa `ACTIVO / EN_REVISION / CON_HALLAZGOS / INACTIVO`. Son dos vocabularios distintos para el mismo objeto.
- **Campos ausentes:** la entidad Activo (`12-…` §3.1) no tiene método de verificación, evidencia de verificación, fecha de caducidad (90 días), hash del token ni contador de intentos fallidos, aunque `05-…` §4 los exige.

**Corrección recomendada:** una tabla de correspondencia `APR ↔ AUT ↔ AUD` con la regla de transición entre los tres objetos, y la ampliación de la entidad Activo diseñada en el control 02 (§3.3). Sin ella, la implementación tendrá tres máquinas de estados que no se hablan.

#### F0-H09 — MEDIA — Herencia de riesgos del laboratorio sin trazabilidad

**Evidencia:** `15-…` §3.10 dice que SEN-R10 a SEN-R15 «vienen de `05-matriz-riesgos.md` del laboratorio», que tiene 22 riesgos (R-01 a R-17 + L-01 a L-05, verificados presentes). Solo 6 de los 22 se heredan, sin tabla que diga cuáles se heredaron, cuáles se excluyeron ni por qué. Los 16 restantes pueden ser inaplicables a la plataforma, pero eso no está documentado: no se puede distinguir «excluido por inaplicable» de «olvidado».

**Corrección recomendada:** añadir a `15-…` una tabla de trazabilidad R/L → SEN-R (o «no aplica, motivo») para los 22 riesgos del laboratorio.

#### F0-H10 — MEDIA — Parámetros de seguridad sin fijar

- Algoritmo de hash de contraseñas: `01-…` §8.1 y `12-…` §3.7 dicen «algoritmo moderno y sal» sin nombrar ninguno. (El doc 06 §5.2 recomienda Argon2id para nuevas implementaciones, pero no se aplica a las contraseñas de la propia plataforma en ningún documento.)
- Longitud y complejidad mínimas de contraseña: remitidas a «Configuración» sin valores por defecto (`01-…` §8.1).
- Intentos fallidos antes del bloqueo: «varios intentos» (`01-…` §8.1), sin número.
- Duraciones de sesión: «tiempo de vida limitado e inactividad máxima» (`01-…` §8.3), sin valores.
- Número de reintentos de un trabajo fallido: «un número fijo de veces» (`01-…` §3.4, `12-…` §3.3), sin número.

**Corrección recomendada:** fijar los valores en el control 03 (Argon2id; 12 caracteres mínimo; 5 intentos → 15 min; sesión 8 h absoluta / 30 min de inactividad; reintentos de trabajo: 3) y aprobarlos con el propietario antes de la fase 0 del plan. Un parámetro «a definir en Configuración» sin valor por defecto es una decisión incompleta, no una decisión delegada.

#### F0-H11 — MEDIA — «Sin escaneo de red activo» sin matizar

**Evidencia:** `01-…` §8.11 capa 5, el informe de cierre (§2.5) y `13-…` §7 afirman que Zayd-A «no hace escaneo de puertos, ni fuzzing, ni explotación» y que los escáneres de red activos están fuera de alcance. Pero el doc 07 diseña pruebas activas (RT-01 SQLi, RT-02 XSS, RT-07 API Security, RT-09 exposición de archivos por HTTP) y el doc 10 §1 exige aprobación para «cualquier escaneo activo contra un activo». La frase es reconciliable si se lee «contra servicios vivos», como dice `13-…` §7 («contra servicios vivos»), pero sin ese matiz se lee como una prohibición total del Red Team activo y contradice los docs 07 y 10.

**Corrección recomendada:** añadir el calificativo «contra servicios vivos» en todos los lugares donde aparece la frase, y declarar explícitamente que las pruebas activas solo se ejecutan contra la copia aislada / despliegue temporal (`07-…` §3).

#### F0-H12 — MEDIA — La maqueta se aparta del diseño en cuatro puntos

Ver la evaluación completa en §8. Resumen:

1. **Paleta distinta:** los 10 tokens CSS de la maqueta difieren de los 10 tokens exactos del doc 02 (ej.: fondo `#060a12` en vez de `#030712`; verde `#2ee06f` en vez de `#20D69A`; cian `#3ec6e0` en vez de `#00D9FF`). El doc 02 §9 afirma que los tokens son «los mismos en los 5 documentos y en la maqueta»: es falso en la maqueta entregada.
2. **Flujo de aprobación sin puertas obligatorias:** el botón de aprobar de la maqueta es un solo clic, sin revisión prueba por prueba, sin confirmación del alcance exacto y sin MFA (exigidos en `10-…` §5). La maqueta no demuestra que el flujo funciona; es solo un prototipo visual.
3. **Interruptor de emergencia reversible:** la maqueta permite desactivar el interruptor tras activarlo, contra `10-…` §7.3 (ver F0-H03).
4. **Insignias con texto distinto:** la maqueta usa las etiquetas separadas `DEMO` y `SIMULADO`; el doc 04 §3 exige el texto exacto `DEMO-SIMULADO`; el doc 02 §5.1 escribe `DEMO / SIMULADO`. Hay tres variantes en juego.

**Corrección recomendada:** corregir la maqueta para usar los tokens exactos del doc 02, el texto de insignia único `DEMO-SIMULADO` y un interruptor sin reversión; y dejar constancia de que la maqueta no implementa las puertas del flujo de aprobación (son diseño, no prototipo funcional).

#### F0-H13 — MEDIA — Licencia de Wazuh sin confirmar; versiones de zxcvbn y Hashcat sin fijar

**Evidencia:** `13-…` §3.7 advierte que la licencia de Wazuh debe confirmarse antes de instalar («el campo de GitHub figura como `NOASSERTION`; el motor es AGPLv3»). `13-…` §2 filas 9–10 fijan zxcvbn y Hashcat como «versión fijada en Configuración», sin valor. La orden exige registrar versión exacta, origen, digest, licencia y fecha de verificación antes de proponer la integración.

**Corrección recomendada:** confirmar la licencia de Wazuh en la documentación oficial y fijar las versiones de zxcvbn y Hashcat (con digest) antes de la fase 5 del plan (Password Lab) y de la fase 7 (Wazuh). Queda registrado en el control 04 (§9) y en el MASTER-PROGRESS.

### 4.4 Bajas (3)

#### F0-H14 — BAJA — El PDF no tiene hash de integridad

El JSON del informe tiene `integrity_sha256` (`11-…` §5.1); el PDF solo tiene «firma visual (ID + fecha)». El diseño resuelve la discrepancia diciendo que «vale el JSON», pero un PDF alterado no se detecta. **Corrección:** incluir en el PDF el hash del JSON correspondiente (o firmar el PDF), o declarar explícitamente que el PDF no es verificable y que la verificación se hace siempre contra el JSON.

#### F0-H15 — BAJA — YARA Rules: «rama master» frente a «commit fijado»

`09-…` §2 dice «rama master, curada»; `01-…` §2, `08-…` §4, `12-…` y `13-…` §3.2 dicen «commit fijado». La regla correcta es el commit fijado (la mayoría de los documentos y la lección de Trivy). **Corrección:** corregir `09-…` §2 a «commit fijado».

#### F0-H16 — BAJA — Resúmenes con nombres distintos y referencias cruzadas incompletas

- `01-…` §3.5 resume los 9 pasos de aprobación con nombres distintos a los de `10-…` §2 («revisión de resultados → cierre → archivo» frente a «REGISTRO → INFORME»).
- `10-…` §7.2 fija «tiempo máximo por prueba: el declarado en la propuesta» sin citar el máximo de 60 minutos por prueba de `05-…` §8.
- `14-…` §4 (fase 2) dice que «los escaneos sobre copia forense se registran como activos autorizados», mientras que `10-…` §1 dice que el análisis estático de la copia ya ingestada no requiere aprobación de ejecución activa (la ingesta sí requiere autorización del propietario). Es reconciliable, pero la frase del plan se presta a confusión.

**Corrección:** unificar los nombres de los 9 pasos en el doc 01 con los del doc 10; citar el máximo de 60 minutos en `10-…` §7.2; precisar la frase de `14-…` §4.

---

## 5. Riesgos SEN-R01 a SEN-R15 — verificación

| ID | Riesgo | Prob. | Impacto | Gravedad declarada | Gravedad verificada | Estado |
|---|---|---|---|---|---|---|
| SEN-R01 | Proxy de ataques contra terceros | Alta | Crítico | Crítica | Crítica ✓ | Mitigación diseñada; control 02 pendiente de aprobación |
| SEN-R02 | Robo de evidencias con secretos | Media | Crítico | Crítica | Crítica ✓ | Mitigación diseñada (redacción en ingesta) |
| SEN-R03 | Escalada por RBAC mal configurado | Media | Crítico | Crítica | Crítica ✓ | Mitigación afectada por F0-H04 y F0-H05 |
| SEN-R04 | SSRF desde el motor | Media | Crítico | Crítica | Crítica ✓ | Mitigación solo declarada; control 01 diseñado en esta fase |
| SEN-R05 | Ejecución de código malicioso analizado | Media | Crítico | Crítica | Crítica ✓ | Mitigación diseñada (no ejecución) |
| SEN-R06 | DoS por colas saturadas | Alta | Alto | Crítica | Crítica ✓ | Mitigación parcial; control 04 diseñado en esta fase |
| SEN-R07 | Credenciales de la propia herramienta expuestas | Media | Alto | Alta | Alta ✓ | Mitigación diseñada |
| SEN-R08 | Informes con datos sensibles filtrados | Media | Alto | Alta | Alta ✓ | Mitigación diseñada |
| SEN-R09 | Aprobación fraudulenta o por error | Media | Crítico | Crítica | Crítica ✓ | Mitigación afectada por F0-H01 y F0-H03 |
| SEN-R10 | Manipulación del registro inmutable | Baja | Crítico | Alta | Alta ✓ | Mitigación diseñada (hash encadenado) |
| SEN-R11 | Dependencia comprometida | Media | Alto | Alta | Alta ✓ | Mitigación diseñada |
| SEN-R12 | Sesión robada o sin expiración | Media | Alto | Alta | Alta ✓ | Mitigación solo declarada; control 03 diseñado en esta fase |
| SEN-R13 | Falsos negativos presentados como «limpio» | Alta | Alto | Crítica | Crítica ✓ | Mitigación diseñada (nunca afirmar limpieza) |
| SEN-R14 | Datos de demostración confundidos con reales | Media | Alto | Alta | Alta ✓ | Mitigación diseñada (etiquetado) |
| SEN-R15 | Acceso desde dispositivo no confiable | Media | Medio | Media | Media ✓ | Mitigación diseñada |

**Conteo verificado:** Crítica 8 · Alta 6 · Media 1 · Baja 0 — coincide con `15-…` §4. La escala de gravedad (§2) se aplicó correctamente en los 15 casos (verificados uno por uno contra la tabla probabilidad × impacto).

**Juicio:** la matriz es completa y aritméticamente correcta. Ningún riesgo de gravedad Crítica queda sin mitigación diseñada, salvo los 4 controles declarados pendientes en `15-…` §5.1, que son exactamente los 4 diseñados en esta fase. Dos mitigaciones (SEN-R03, SEN-R09) quedan debilitadas por los hallazgos F0-H01, F0-H03, F0-H04 y F0-H05 hasta que se corrijan.

---

## 6. Evaluación de la arquitectura (doc 01 + docs 12–14)

**Veredicto: sólida, con 4 huecos que esta fase cierra o señala.**

**Puntos fuertes verificados:**
- 9 subsistemas con responsabilidades claras; el backend orquesta, el motor ejecuta, la cola desacopla; el motor nunca llama al backend para pedir más datos y nunca tiene credenciales.
- Separación total con el objetivo auditado: redes distintas, procesos distintos, copias en solo lectura, sin credenciales de producción.
- Registro inmutable append-only con hash encadenado, con cobertura declarada (inicios de sesión, cambios de rol, autorizaciones, trabajos, evidencias, exportaciones, configuración).
- Doble técnica obligatoria y regla de no ejecución en toda la arquitectura.
- El plan (doc 14) es denegable por fases, con autorización propia por fase y «qué NO se hace» escrito en cada fase. El esfuerzo (25–35 semanas) se declara como orden de magnitud, no como compromiso de fecha.

**Huecos (remiten a hallazgos):**
1. No existe diseño detallado del ejecutor: es el hueco que cubren los controles 01 y 02.
2. No existe entidad Sesión (F0-H07; control 03).
3. No hay decisión de stack ni de alojamiento, y el gestor de secretos de la propia herramienta no se nombra (`14-…` §2, entregable 0.5: «un gestor de secretos», sin nombre ni criterios de elección). Es una decisión pendiente declarada, no un defecto oculto, pero debe resolverse antes de la fase 0 del plan.
4. La colisión de fases con la orden (F0-H02) afecta directamente al plan: el doc 14 debe reescribirse contra la numeración canónica de la orden.

---

## 7. Evaluación de la matriz BD-01 a BD-30 (doc 09)

**Veredicto: completa y fiel a su origen.**

- **Cobertura:** las 30 reglas BD-01 a BD-30 están presentes (conteo verificado por grep: 30 filas en la tabla §3). Familias: webshells BD-01–06, exfiltración BD-07–10, persistencia BD-11–15, credenciales BD-16–21, dependencias BD-22–25, archivos/despliegue BD-26–30 — **idénticas** a las familias del doc 04 §5.5.
- **Fidelidad al laboratorio:** las definiciones coinciden con `03-matriz-deteccion-backdoors.md` del laboratorio (30/30 IDs presentes allí). Muestra verificada: BD-25 («Lockfile manipulado») es **literalmente idéntica** en ambos documentos, incluida la mención a `npm audit` en solo lectura.
- **Distribución:** severidad Crítica 11 · Alta 18 · Media 1 · Baja 0; confianza Alta 24 · Media 6. Herramientas: Semgrep 10, Trivy 9, YARA-X 8, ClamAV 4, Gitleaks 3, revisión manual 4 (una fila puede listar varias).
- **Calidad del diseño:** cada fila tiene señales, herramienta, técnica, gravedad, confianza y procedimiento de corrección R-01–R-08. La doble técnica y la revisión manual son obligatorias para confirmar; la cuarentena no ejecuta ni borra automáticamente; los límites declarados (§3.7: puertas traseras en tiempo de ejecución, dependencias transitivas sin CVE, datos vivos, puertas a medida sin firma) son honestos y se marcan como NO VERIFICADO, nunca como limpios.
- **Observaciones menores:** BD-27 es la única de gravedad Media; ninguna es Baja (coherente con una matriz de puertas traseras). La mención a «rama master» en §2 es el hallazgo F0-H15. `npm audit` (BD-25) es una salida de red que debe entrar en la allow-list (F0-H06; control 01, S-6).

---

## 8. Evaluación de la maqueta

**Archivo:** `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html` — 71.005 bytes, 955 líneas, un solo archivo autocontenido.

**Verificado por inspección estática del código** (sin ejecución en navegador; ver §3.2):

| Aspecto | Resultado |
|---|---|
| 10 pantallas navegables | ✓ Dashboard, Activos, Password Lab, Red Team, Blue Team, Backdoor Hunter, Aprobaciones, Informes, Incidentes, Configuración (mapa `TITLES` con 10 entradas; coinciden con `03-…` §5) |
| Navegación escritorio/móvil | ✓ Barra lateral + barra inferior móvil (`navDesk`, `navMob`); el informe de cierre declara la barra móvil deslizable como patrón elegido |
| Flujo de aprobación | Parcial: existe (pasos, aprobar/cancelar, registro `authLog`), pero sin las puertas obligatorias del diseño (ver F0-H12) |
| Interruptor de emergencia | Existe (`killSwitch`); bloquea la aprobación cuando está activo; **pero es reversible** (ver F0-H03 y F0-H12) |
| Evaluador de contraseñas | Existe (`pwInput`, `pwScoreLbl`, `pwBar`, `pwTips`); es una heurística simple (longitud + clases + lista de 16 comunes + repeticiones/secuencias), **no zxcvbn** como exige `13-…` §3.9. Es un marcador de posición, no el motor diseñado |
| Descarga JSON | ✓ Código presente (Blob + `URL.createObjectURL`); archivo `sentinel-pro-informe-DEMO.json`; el objeto incluye aviso DEMO y `simulado:true`. Verificada en código, no en ejecución |
| Descarga PDF | ✓ Código presente (PDF mínimo generado en el navegador, 1 página); archivo `sentinel-pro-informe-DEMO.pdf` |
| Rotulado DEMO | ✓ Banner DEMO, etiquetas `DEMO` (24) y `SIMULADO` (13) visibles; pero el texto no es el exacto `DEMO-SIMULADO` (ver F0-H12) |
| Autocontenida | ✓ Sin CDN ni scripts externos; la única URL externa es `https://misitio.com` como texto de ejemplo en el formulario |
| Escape de contenido | ✓ Función `esc()` aplicada al contenido derivado del usuario en las vistas de hallazgos, informes e incidentes |
| Registro de activos | ✓ Solo local (añade una fila `DECLARADA — SIN VERIFICAR` / `PENDIENTE`); sin llamadas de red; sin verificación, no pasa al flujo de aprobación |
| Paleta | ✗ Los 9 tokens difieren de los del doc 02 (ver F0-H12) |
| Errores de consola | No verificable por inspección estática; el informe de cierre declara «sin errores de consola», sin evidencia adjunta |

**Juicio:** la maqueta es un buen prototipo de navegación y cumple su regla obligatoria (todo es simulado y va rotulado). No es una prueba de que el flujo de aprobación funcione: no implementa sus puertas obligatorias y su interruptor de emergencia se comporta al revés de lo diseñado. Debe corregirse (F0-H12) antes de usarse como referencia de implementación.

---

## 9. Revisión de los cuatro controles pendientes

Los 4 controles declarados pendientes en `15-…` §5.1 se diseñaron en detalle en esta fase. Están en `controles-pendientes/` (un documento por control). Resumen:

| # | Control | Documento | Contenido del diseño | Riesgo |
|---|---|---|---|---|
| 1 | Protección SSRF del ejecutor | `01-control-ssrf-ejecutor.md` | Inventario completo de 6 salidas (S-1 a S-6); algoritmo de validación en 5 pasos (normalización, allow-list, DNS con pin anti-rebinding, redirecciones, límites por petición); 10 rangos bloqueados (RFC 1918, loopback, link-local, metadatos de nube, formas no canónicas de IP); registro de cada petición; 12 pruebas de aceptación (SSRF-01 a SSRF-12) | SEN-R04 |
| 2 | Destinos permitidos y verificación de propiedad | `02-control-destinos-permitidos.md` | Dos listas (A global de orígenes, B por autorización); reglas de cambio (solo el Propietario cambia la lista A); V-1/V-2/V-3 con sus reglas (token 7 días, verificación 90 días, 3 intentos → bloqueo 24 h, doble responsable en V-3, marca de sospecha); ampliación de la entidad Activo con 8 campos nuevos; 10 pruebas de aceptación (DST-01 a DST-10) | SEN-R01, SEN-R04 |
| 3 | Expiración, revocación y renovación segura de sesiones | `03-control-sesiones.md` | Entidad Sesión nueva (14 campos); duraciones propuestas (8 h absoluta, 30 min inactividad, step-up MFA 15 min); renovación deslizante con tope absoluto y rotación del identificador cada 60 min; revocación inmediata (usuario, Administrador, sistema); MFA TOTP con step-up; algoritmo recomendado Argon2id; 12 pruebas de aceptación (SES-01 a SES-12) | SEN-R12 |
| 4 | Límites de CPU, memoria, almacenamiento y duración para Wazuh | `04-control-limites-wazuh.md` | Máquina dedicada (mínimo 5 vCPU, 8 GB RAM, 50 GB disco); límites por componente (manager 2 GB, indexer 4 GB con heap 2 GB, dashboard 1 GB); retención 30 días; disco: aviso 70 %, bloqueo de ingesta 85 %, borrado de emergencia 90 %; medición previa en 7 pasos (M-1 a M-7); degradación segura; 6 pruebas de aceptación (WZ-01 a WZ-06) | SEN-R06 |

**Regla común a los 4:** ningún control se implementa hasta que su diseño exista y se apruebe (`15-…` §5.1). Los 4 diseños están entregados; su aprobación es decisión del propietario.

---

## 10. Evaluación inicial: Betterleaks frente a Gitleaks

Documento completo: `evaluacion-betterleaks-gitleaks.md`. Resumen:

- **Betterleaks** es el sucesor de Gitleaks por su propio autor (Zach Rice, Aikido Security). Activo (creado 2026-02-03; 417 commits; 3.214 estrellas; v1.9.0 estable 29 sep 2026; v2 en candidata final). Licencia **MIT** (confirmada en el repositorio; una fuente secundaria que dice Apache 2.0 es incorrecta). 463 reglas frente a 222 de Gitleaks.
- **Precisión:** la ventaja del proveedor (98,6 % de recall frente a 70,4 % con entropía, dataset CredData) es una afirmación del proveedor, no una medición independiente. Las dos mediciones independientes muestran **paridad**: 9/10 secretos en ambas (devtoollab.com, sep 2026; cada una falló uno distinto) y 24/24 en ambas (Skillget/ailinter). En falsos positivos sobre el historial de Express, Gitleaks tuvo 0 y Betterleaks 1.8.1 tuvo 5.
- **Compatibilidad:** la línea v1 es un reemplazo directo, pero tres funciones chocan con el diseño y habría que prohibirlas: validación en vivo de secretos, fuentes de red (GitHub/GitLab/Hugging Face/S3/URL) y revocación. Además, en v2 el flag `-v` cambia de significado (verbose → validate): una trampa operativa real.
- **Recomendación: NO sustituir Gitleaks ahora.** Mantener Gitleaks v8.30.1 como detector de referencia y evaluar Betterleaks v1.9.0 en el laboratorio (solo lectura, sin red, validación desactivada) durante la preparación de la fase 2 del plan, decidiendo con datos propios y autorización expresa.

---

## 11. Correcciones recomendadas (ordenadas) y recomendación sobre la implementación

### 11.1 Correcciones previas a cualquier autorización de implementación

| Orden | Corrección | Hallazgo | Quién decide |
|---|---|---|---|
| 1 | Unificar la autoridad de aprobación: solo el Propietario aprueba, deniega y revoca; definir «aprobación de mayor nivel» como el Propietario | F0-H01 | Propietario |
| 2 | Reconciliar la numeración de fases (orden canónica) y añadir la fase de validación y entrega al plan | F0-H02 | Propietario |
| 3 | Resolver el interruptor de emergencia: sin reanudación; corregir `10-…` §3.3 y la maqueta | F0-H03 | Propietario |
| 4 | Unificar la taxonomía de roles (conjunto A: Verificador, Lector) y la matriz de permisos | F0-H04 | Propietario |
| 5 | Definir solicitar/lanzar frente a ejecutar y corregir las tres tablas | F0-H05 | Propietario (con el auditor) |
| 6 | Aprobar los 4 controles diseñados en esta fase (`controles-pendientes/01–04`) | F0-H06, F0-H07 + SEN-R04/R12/R06/R01 | Propietario |
| 7 | Corregir el inventario de salidas en `01-…` §6 y §8.11 (seis salidas S-1 a S-6) | F0-H06 | Auditor (con aprobación del propietario) |
| 8 | Añadir la entidad Sesión y ampliar la entidad Activo en el modelo de datos (doc 12) | F0-H07, F0-H08 | Auditor (con aprobación del propietario) |
| 9 | Tabla de correspondencia APR ↔ AUT ↔ AUD y trazabilidad de riesgos heredados (22 del laboratorio) | F0-H08, F0-H09 | Auditor |
| 10 | Fijar los parámetros sin valor (Argon2id, 12 caracteres, 5 intentos, 8 h / 30 min, 3 reintentos) | F0-H10 | Propietario |
| 11 | Matizar «sin escaneo de red activo» con «contra servicios vivos» en todos los documentos | F0-H11 | Auditor |
| 12 | Corregir la maqueta (tokens exactos, insignia `DEMO-SIMULADO`, interruptor sin reversión) | F0-H12 | Auditor |
| 13 | Confirmar la licencia de Wazuh y fijar versiones de zxcvbn y Hashcat | F0-H13 | Propietario |
| 14 | Correcciones editoriales (hash en el PDF, «commit fijado» en doc 09 §2, nombres de los 9 pasos, 60 min por prueba) | F0-H14–F0-H16 | Auditor |

### 11.2 Recomendación sobre la preparación de la implementación

**NO iniciar la implementación.** El diseño está preparado en su mayor parte, pero no está listo para autorizar la Fase 1 de la orden:

- **Lo que está listo:** la arquitectura, la matriz BD-01–BD-30, el sistema de aprobación en su estructura, los informes, el modelo de datos en su estructura, el plan por fases en su estructura y los 4 controles pendientes ya diseñados.
- **Lo que falta:** las 14 correcciones de §11.1, empezando por las 6 primeras, que son decisiones del propietario. Sin ellas, la implementación empezaría con contradicciones en su control de seguridad central (quién aprueba), en su taxonomía de roles y en la definición misma de qué es «la Fase 1».
- **Próximo paso permitido:** que el propietario decida sobre las correcciones 1–6 y apruebe (o no) los 4 controles diseñados. Con esas decisiones, la Fase 0 quedará cerrada y la Fase 1 de la orden (Fundación y seguridad) podrá autorizarse fase por fase, con el plan reescrito contra la numeración canónica.
- **Lo que sigue sin autorización:** la implementación de cualquier fase, la auditoría de ORACULOTIPS, cualquier prueba activa, cualquier cambio en GitHub/Vercel/Supabase y la sustitución de Gitleaks por Betterleaks.

---

## 12. Punto de detención

Conforme a la ORDEN MAESTRA, al completar la Fase 0 se entrega este informe y **se DETIENE el trabajo**. No se implementa nada, no se instalan herramientas, no se ejecutan pruebas activas, no se modifica ningún repositorio ni servicio y no se audita ORACULOTIPS. La siguiente etapa (Fase 1 de la orden: Fundación y seguridad) requiere autorización expresa de Lemir.

**Entregables de esta fase:**
- `INFORME-FASE-0-AUDITORIA-DISENO.md` (este informe)
- `controles-pendientes/01-control-ssrf-ejecutor.md`
- `controles-pendientes/02-control-destinos-permitidos.md`
- `controles-pendientes/03-control-sesiones.md`
- `controles-pendientes/04-control-limites-wazuh.md`
- `evaluacion-betterleaks-gitleaks.md`
- `MASTER-PROGRESS.md`

---

*Fin del informe de Fase 0. Solo revisión y documentación. Sin implementación.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
