# 14 — Plan de implementación por etapas

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha:** 2026-12-04 (reescrito 2026-12-04 con la numeración canónica de la ORDEN MAESTRA, corrección F0-H02)
**Estado:** DISEÑO — Plan preparado. **Ninguna etapa de implementación ejecutada.** Cada etapa requiere su propia autorización expresa antes de empezar. La Fase 0 (Auditoría y preparación) está completada.
**Documentos de diseño que este plan implementa:** `09-diseno-backdoor-hunter.md`, `10-diseno-aprobacion.md`, `11-diseno-informes.md`, más la arquitectura, la matriz de riesgos y la maqueta (documentos de otros agentes; este plan no los reescribe).

> **Reglas del plan.** (1) Por etapas, en orden: una etapa no empieza hasta que la anterior cumplió sus criterios de aceptación. (2) Cada etapa tiene su propia autorización: autorizar la fase 0 no autoriza la fase 1. (3) El esfuerzo se estima en **orden de magnitud (semanas), no en fechas comprometidas**: son estimaciones de diseño, no un calendario. (4) Cada etapa declara qué **NO** se hace en ella: lo que no está listado como entregable, no se hace.

> **Numeración canónica (F0-H02).** La numeración de fases de este plan es la de la **ORDEN MAESTRA de Lemir (2026-12-04)**, que es la autoridad: Fase 0 = Auditoría y preparación, Fase 1 = Fundación y seguridad, Fase 2 = Blue Team, Fase 3 = Backdoor Hunter, Fase 4 = Red Team controlado, Fase 5 = Password Lab, Fase 6 = Integraciones y centro de control, Fase 7 = Validación y entrega. Wazuh no es una fase propia: es un componente de la Fase 6 (integraciones). La numeración anterior del plan original queda sustituida; la correspondencia está en §1.1.

---

## 1. Orden de las fases (resumen)

| Fase | Nombre | Objetivo en una línea | Esfuerzo estimado (orden de magnitud) | Autorización que necesita |
|---|---|---|---|---|
| 0 | Auditoría y preparación | Auditar el diseño, diseñar los 4 controles pendientes, aplicar las correcciones de la Fase 0 | Completada 2026-12-04 | Autorización de la Fase 0 (dada en la ORDEN MAESTRA) |
| 1 | Fundación y seguridad | Proyecto, autenticación, RBAC, registro inmutable, gestión de secretos; registro de activos con prueba de propiedad y sistema de aprobación en 9 pasos | 6–8 semanas | Autorización de inicio del proyecto |
| 2 | Blue Team (motores del laboratorio) | Análisis estático con los 6 motores del laboratorio sobre copia forense | 4–6 semanas | Autorización de fase 2 |
| 3 | Backdoor Hunter | Módulo prioritario: matriz BD-01 a BD-30, doble técnica, cuarentena | 4–5 semanas | Autorización de fase 3 |
| 4 | Red Team controlado | Pruebas controladas solo con aprobación de alcance exacto | 4–6 semanas | Autorización de fase 4 (la más sensible; autorización expresa por escrito) |
| 5 | Password Lab | Laboratorio de contraseñas (SecLists, zxcvbn 4.4.2, Hashcat v8.1.0, Hydra controlado — DC-02, instalación pendiente de autorización de esta fase) sin credenciales reales | 2–3 semanas | Autorización de fase 5 |
| 6 | Integraciones y centro de control | Informes PDF/JSON + Wazuh continuo en máquina dedicada (como componente) + centro de control | 5–7 semanas | Autorización de fase 6 + decisión sobre infraestructura dedicada (Wazuh) |
| 7 | Validación y entrega | Validación integral, pruebas de aceptación de extremo a extremo y entrega formal | 2–3 semanas | Autorización de fase 7 + aceptación formal del Propietario |

**Esfuerzo total estimado (orden de magnitud): 27–38 semanas** de trabajo de implementación, sin contar revisiones, pruebas de aceptación ni pausas entre fases para autorización, y sin contar la Fase 0 (ya completada). No es un compromiso de fecha: cada fase se estima de nuevo al empezar, con lo aprendido en la anterior.

**Dependencia general:** cada fase depende de que la anterior esté aceptada. La fase 4 (Red Team) depende además de que el sistema de aprobación (fase 1) esté probado con usuarios sin privilegios. La fase 6 depende de una decisión de infraestructura (máquina dedicada para Wazuh) que no existe en las fases 0–5.

### 1.1 Tabla de correspondencia: numeración anterior ↔ numeración canónica

| Numeración anterior (plan original) | Numeración canónica (ORDEN MAESTRA) | Contenido |
|---|---|---|
| (no existía) | **Fase 0 — Auditoría y preparación** | Auditoría del diseño, 4 controles, correcciones de la Fase 0 |
| Fase 0 — Fundación | **Fase 1 — Fundación y seguridad** (bloque 1A) | Proyecto, autenticación, RBAC, registro inmutable, secretos |
| Fase 1 — Activos + aprobaciones | **Fase 1 — Fundación y seguridad** (bloque 1B) | Activos con prueba de propiedad + sistema de aprobación en 9 pasos |
| Fase 2 — Blue Team | **Fase 2 — Blue Team** | Sin cambio de contenido |
| Fase 3 — Backdoor Hunter | **Fase 3 — Backdoor Hunter** | Sin cambio de contenido |
| Fase 4 — Red Team controlado | **Fase 4 — Red Team controlado** | Sin cambio de contenido |
| Fase 5 — Password Lab | **Fase 5 — Password Lab** | Sin cambio de contenido |
| Fase 6 — Informes PDF/JSON | **Fase 6 — Integraciones y centro de control** (bloque 6A) | Informes PDF/JSON |
| Fase 7 — Wazuh continuo (fase 2) | **Fase 6 — Integraciones y centro de control** (bloque 6B, como componente) | Wazuh en máquina dedicada; ya no es una fase propia |
| (no existía) | **Fase 7 — Validación y entrega** | Validación integral y entrega formal |

**Lectura:** las fases 2–5 coinciden en ambas numeraciones. La antigua fase 0 y la antigua fase 1 se fusionan en la Fase 1 canónica (la aprobación es parte de la seguridad de la fundación y debe existir antes que cualquier capacidad de prueba). La antigua fase 6 y la antigua fase 7 se fusionan en la Fase 6 canónica. La Fase 0 y la Fase 7 canónicas son nuevas. Cualquier documento que cite «fase N» sin calificar se refiere a esta numeración canónica; las fases del laboratorio (fase 1 puntual / fase 2 continua) se citan siempre como «fase N del laboratorio».

---

## 2. Fase 0 — Auditoría y preparación

**Objetivo:** auditar el diseño completo antes de autorizar ninguna implementación, diseñar en detalle los 4 controles pendientes y aplicar las correcciones de la auditoría.

**Estado: COMPLETADA 2026-12-04.**

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 0.1 | Informe de auditoría del diseño | `INFORME-FASE-0-AUDITORIA-DISENO.md`: 16 hallazgos (2 críticos, 5 altos, 6 medios, 3 bajos), verificación de los 15 documentos, de la matriz BD-01–BD-30 y de la maqueta |
| 0.2 | Control 01 — Protección SSRF del ejecutor | `controles-pendientes/01-control-ssrf-ejecutor.md`: inventario S-1 a S-6, algoritmo en 5 pasos, 10 rangos bloqueados, pruebas SSRF-01 a SSRF-12. **Aprobado por el Propietario en Fase 0** |
| 0.3 | Control 02 — Destinos permitidos y verificación de propiedad | `controles-pendientes/02-control-destinos-permitidos.md`: listas A y B, V-1/V-2/V-3, ampliación de la entidad Activo, pruebas DST-01 a DST-10. **Aprobado por el Propietario en Fase 0** |
| 0.4 | Control 03 — Sesiones | `controles-pendientes/03-control-sesiones.md`: entidad Sesión, duraciones (8 h / 30 min / 15 min), Argon2id, pruebas SES-01 a SES-12. **Aprobado por el Propietario en Fase 0** |
| 0.5 | Control 04 — Límites de Wazuh | `controles-pendientes/04-control-limites-wazuh.md`: límites por componente, medición previa M-1 a M-7, pruebas WZ-01 a WZ-06. **Aprobado por el Propietario en Fase 0** |
| 0.6 | Evaluación Betterleaks frente a Gitleaks | `evaluacion-betterleaks-gitleaks.md`: recomendación de NO sustituir Gitleaks ahora |
| 0.7 | Correcciones de la Fase 0 aplicadas al diseño | 14 correcciones (F0-H01 a F0-H16) aplicadas a los 15 documentos, al informe de cierre y a la maqueta; registradas en `REGISTRO-CORRECCIONES-FASE-0.md` |
| 0.8 | Progreso maestro | `MASTER-PROGRESS.md`: estado del ciclo completo en 8 fases |

### Criterios de aceptación

- [x] Informe de auditoría entregado, con hallazgos, severidad, evidencia y correcciones.
- [x] Los 4 controles diseñados en detalle y aprobados por el Propietario.
- [x] Las 14 correcciones de la auditoría aplicadas (o registradas como pendientes con su motivo).
- [x] Ninguna implementación, instalación, prueba activa ni cambio en repositorios o servicios.

### Autorización que necesita

Autorización de la Fase 0, dada en la ORDEN MAESTRA. Autorizar esta fase **no** autoriza ninguna fase posterior.

### Qué NO se hace en esta fase

- No se implementa nada, no se instalan herramientas, no se ejecutan pruebas activas.
- No se modifica ningún repositorio ni servicio; no se audita ORACULOTIPS.

---

## 3. Fase 1 — Fundación y seguridad

**Objetivo:** tener un proyecto que funcione, con cuentas, permisos y un registro que no se pueda manipular, y que ningún análisis se ejecute sin pasar por el sistema de aprobación en 9 pasos, antes de construir ninguna capacidad de auditoría.

### 3.1 Bloque 1A — Fundación

#### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 1.1 | Proyecto web adaptable | Estructura del proyecto, responsive (iPhone/Android, tablets, escritorio, pantallas grandes), con los tokens de diseño: fondo `#030712`, paneles `#071426`, borde `#0E2A44`, texto `#EAF5FF`, texto tenue `#91A8C0`, verde `#20D69A`, ámbar `#FFB547`, rojo `#FF5268`, cian `#00D9FF`; tipografía de sistema + `ui-monospace` para datos |
| 1.2 | Autenticación con MFA | Registro e inicio de sesión; MFA obligatorio para autorizar (ver `10-diseno-aprobacion.md` §9); recuperación de cuenta con verificación. Parámetros fijados en Fase 0: Argon2id, 12 caracteres mínimo, 5 intentos fallidos → bloqueo de 15 min, sesión 8 h absoluta / 30 min de inactividad |
| 1.3 | RBAC (roles y permisos) | Roles: Propietario, Administrador, Analista, Verificador, Lector. Matriz de permisos por rol y por módulo. Prueba con usuario sin privilegios |
| 1.4 | Registro inmutable | Registro de solo adición (append-only) con hash de integridad por entrada; registra autenticaciones, cambios de rol, registros de activos y cambios de estado de solicitudes |
| 1.5 | Gestión de secretos de la propia herramienta | Los secretos de Zayd-A (claves de la plataforma, no del usuario) viven en un gestor de secretos, nunca en el repo ni en archivos sin cifrar; rotación documentada |
| 1.6 | Panel base (Dashboard vacío) | Estructura del panel sin datos reales: estados, navegación por módulos, placeholders marcados como PENDIENTE |

#### Dependencias

- Decisión de stack y de alojamiento (sin desplegar en producción todavía; entorno de desarrollo aislado).
- Tokens de diseño y maqueta aprobada (la maqueta la hace otro agente; esta fase la toma como referencia, no la rehace).

#### Riesgos

| Riesgo | Mitigación |
|---|---|
| RBAC mal configurado → escalada de privilegios | Matriz de permisos revisada y probada con usuario sin privilegios antes de aceptar la fase |
| Registro manipulable → se pierde la trazabilidad | Hash de integridad por entrada; verificación periódica del registro |
| Secretos de la herramienta en el repo | Gestor de secretos desde el primer día; revisión con Gitleaks en el propio repo |

#### Criterios de aceptación

- [ ] Un usuario sin privilegios no puede ver ni hacer nada fuera de su rol (probado, no declarado).
- [ ] MFA funciona y es obligatorio para autorizar.
- [ ] El registro es de solo adición: un intento de editar o borrar una entrada queda registrado y no cambia el historial.
- [ ] Ningún secreto real en el repositorio (verificado con Gitleaks).
- [ ] El panel carga en móvil, tablet y escritorio sin errores.

### 3.2 Bloque 1B — Activos y aprobaciones

#### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 1.7 | Registro de activos | Formulario del paso 1 (`10-…` §2): nombre, tipo, identificador, prueba de propiedad, alcance inicial, activos excluidos, responsable, fecha |
| 1.8 | Verificación de propiedad o registro de autorización (DC-01) | Comprobación de propiedad para activos propios, o registro de autorización vigente para activos de terceros (amigos, escuela); rechazo explícito de activos sin autorización y de la lista de excluidos (§8 de `10-…`) |
| 1.9 | Identificación de alcance | Paso 2: componentes dentro/fuera del alcance, técnicas aplicables, limitaciones |
| 1.10 | Motor de propuestas | Paso 3: lista cerrada de pruebas por activo, con técnica, herramienta, impacto y duración |
| 1.11 | Pantalla de riesgos | Paso 4: riesgos de ejecución por prueba, en lenguaje claro |
| 1.12 | Revisión y autorización | Pasos 5–6: revisión prueba por prueba (sin «aceptar todo»), botón `Autorizar expresamente` con confirmación del alcance exacto, botón de cancelación y de revocación |
| 1.13 | Ejecución controlada (esqueleto) | Paso 7: ejecutor que solo ejecuta lo aprobado, solo en su ventana; rechaza lo fuera de alcance. Control SSRF (control 01) y listas de destinos (control 02) aplicados |
| 1.14 | Registro de autorizaciones | Paso 8: registro inmutable de autorizaciones con todos los campos de `10-…` §6 |
| 1.15 | Interruptor de emergencia | Paso 7/§7 de `10-…`: detiene todo, revoca la solicitud, registra la interrupción, no reanuda solo |
| 1.16 | Estados de solicitud | Máquina de estados `PROPUESTA / EN REVISIÓN / APROBADA / RECHAZADA / CANCELADA / EJECUTADA / REVOCADA` con sus transiciones, y correspondencia APR ↔ AUT ↔ AUD (`10-…` §4.2) |

#### Dependencias

- Bloque 1A aceptado (autenticación, RBAC y registro inmutable funcionan).
- Diseño de aprobación (`10-diseno-aprobacion.md`) sin cambios de alcance.

#### Riesgos

| Riesgo | Mitigación |
|---|---|
| Aprobación fraudulenta o por error | MFA obligatorio, confirmación del alcance exacto, revisión prueba por prueba, registro inmutable |
| Autorización que se extiende a más de lo aprobado | Regla de alcance exacto (prueba + activo + ventana) aplicada por el ejecutor, no solo por la pantalla |
| Ventana de tiempo mal gestionada | Caducidad automática a `CANCELADA` al vencer la ventana sin ejecutar |

#### Criterios de aceptación

- [ ] No existe ningún camino en la plataforma para ejecutar una prueba sin una solicitud en estado `APROBADA` (probado intentándolo).
- [ ] Cambiar la prueba, el activo o la ventana invalida la autorización (probado con los 7 ejemplos de `10-…` §3.2).
- [ ] El interruptor de emergencia detiene la ejecución y revoca la solicitud (probado); no se puede desactivar en la misma solicitud.
- [ ] Una solicitud aprobada cuya ventana vence pasa a `CANCELADA` automáticamente.
- [ ] El registro de autorizaciones guarda todos los campos de `10-…` §6 y es inmutable.

### Autorización que necesita

Autorización de inicio del proyecto, por escrito, del propietario. Autorizar esta fase **no** autoriza ninguna fase posterior. Es la fase que crea la frontera de seguridad de toda la plataforma; su aceptación exige una revisión expresa del sistema de aprobación.

### Qué NO se hace en esta fase

- No se construye ningún motor de detección, ningún escaneo ni ninguna prueba.
- No se registra ningún activo real ni se audita nada (salvo activos de demostración marcados `DEMO-SIMULADO`).
- No se despliega en producción ni se conecta a Vercel/Supabase/GitHub.
- No se instala Wazuh.
- No se hace Red Team: el ejecutor de esta fase es un esqueleto que solo ejecuta pruebas de demostración marcadas `DEMO-SIMULADO`.
- No se corrige ni se elimina nada de ningún activo.

---

## 4. Fase 2 — Blue Team (motores del laboratorio)

**Objetivo:** análisis estático Blue Team sobre copia forense en solo lectura, con los 6 motores evaluados en el laboratorio.

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 2.1 | Ingesta forense | Copia en solo lectura + manifiesto SHA-256 + registro de commit, fecha y custodio |
| 2.2 | YARA-X 1.25.0 | Motor principal de firmas, con reglas curadas de YARA Rules (webshells, malware, crypto) |
| 2.3 | ClamAV 1.5.5 | Malware conocido por firma (solo ≥ 1.5.5) |
| 2.4 | Semgrep CE 1.188.0 | SAST JS/TS con reglas propias (ofuscación, ejecución remota, exfiltración, redirección); límite declarado: sin análisis entre archivos |
| 2.5 | Gitleaks v8.30.1 | Secretos en código e historia Git completa, con redacción de valores |
| 2.6 | Trivy v0.77.0 | SBOM + CVE + misconfig + secretos; versiones fijadas por digest, nunca tags flotantes |
| 2.7 | Inventario y manifiesto | Listado completo de archivos, permisos, tipos y hashes; comparación contra el manifiesto base |
| 2.8 | Panel Blue Team | Resultados por motor, por archivo y por severidad, con estado de cada candidato (`SOSPECHOSO` / `EN REVISIÓN` / `CONFIRMADO` / `FALSO POSITIVO` / `NO CONCLUYENTE`) |

### Dependencias

- Fase 1 aceptada. **La ingesta forense requiere autorización del propietario; el análisis estático de la copia ya ingestada no requiere aprobación de ejecución activa** (ver `10-diseno-aprobacion.md` §1).
- Herramientas fijadas por versión y por digest; manifiesto de herramientas y versiones.

### Riesgos

| Riesgo | Mitigación |
|---|---|
| Falsos positivos por reglas sin curar | Solo la selección curada de YARA Rules; registro de falsos positivos |
| Secreto real guardado en un informe o una salida | Redacción obligatoria (§4.2 de `09-…`); revisión de salidas antes de archivarlas |
| Análisis de código malicioso que se ejecuta por error | Los motores leen, no ejecutan; la copia es de solo lectura |
| Trivy con versión comprometida (lección del incidente de mar 2026) | Versiones fijadas por digest/SHA, verificación del digest antes de instalar |

### Criterios de aceptación

- [ ] Los 6 motores funcionan con sus versiones exactas y producen salidas con versión registrada.
- [ ] Un escaneo sobre una copia de demostración (DEMO-SIMULADO) produce candidatos con ficha parcial y ningún hallazgo confirmado sin doble técnica.
- [ ] Ninguna salida de herramienta contiene un secreto real sin redactar.
- [ ] El manifiesto SHA-256 de la ingesta coincide con la copia.

### Autorización que necesita

Autorización de fase 2, por escrito, tras aceptar la fase 1.

### Qué NO se hace en esta fase

- No se ejecuta código sospechoso ni se detona nada.
- No se hace Red Team ni escaneo activo contra el activo vivo.
- No se corrige ni se elimina nada: esta fase detecta; la corrección es un flujo aparte con su propia autorización.
- No se instala Wazuh (componente de la fase 6).

---

## 5. Fase 3 — Backdoor Hunter

**Objetivo:** convertir los motores de la fase 2 en el módulo prioritario Backdoor Hunter, con la matriz BD-01 a BD-30, doble técnica obligatoria, revisión manual y cuarentena.

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 3.1 | Catálogo BD-01 a BD-30 | Las 30 reglas del laboratorio como reglas del módulo, con señales, herramienta, técnica, gravedad, confianza y procedimiento recomendado (`09-…` §3) |
| 3.2 | Flujo en 7 pasos | Ingesta → detección → doble técnica → revisión manual → hallazgo → corrección → verificación (`09-…` §5) |
| 3.3 | Ficha de hallazgo | Todos los campos de `09-…` §4.1: evidencia, ubicación, fecha, hash, gravedad, confianza, impacto, procedimiento recomendado |
| 3.4 | Cuarentena (sin ejecución) | Vista de cuarentena con custodia, cadena de accesos y reglas de §7 de `09-…`; sin botón de ejecutar, sin eliminación automática |
| 3.5 | Registro de falsos positivos | Registro persistente para no re-investigar lo descartado |
| 3.6 | Priorización y plazos | Crítica mismo día / Alta 48 h / Media 7 días / Baja 30 días, con seguimiento por hallazgo |
| 3.7 | Verificación de corrección | Re-escaneo con la técnica que encontró el hallazgo + técnica independiente; verificador distinto de quien corrigió |

### Dependencias

- Fase 2 aceptada (motores funcionando).
- Diseño de Backdoor Hunter (`09-diseno-backdoor-hunter.md`).

### Riesgos

| Riesgo | Mitigación |
|---|---|
| Eliminación automática de un archivo legítimo | Regla de no eliminación automática: la eliminación solo la hace una persona con autorización registrada |
| Hallazgo confirmado por una sola herramienta | Doble técnica obligatoria aplicada por el flujo, no opcional |
| Cuarentena usada como entorno de ejecución | La vista no ofrece ejecutar, previsualizar con renderizado ni detonar; solo lectura |

### Criterios de aceptación

- [ ] Las 30 reglas BD-01 a BD-30 están cargadas y cada una indica su herramienta, su técnica y su procedimiento.
- [ ] Ningún hallazgo pasa a `CONFIRMADO` sin doble técnica + revisión manual + ficha completa (probado).
- [ ] La cuarentena no permite ejecutar nada ni eliminar nada automáticamente (probado).
- [ ] Un falso positivo registrado no reaparece como sospechoso en el siguiente escaneo del mismo activo sin cambios.

### Autorización que necesita

Autorización de fase 3, por escrito, tras aceptar la fase 2.

### Qué NO se hace en esta fase

- No se ejecuta Red Team.
- No se elimina ningún archivo automáticamente ni sin autorización registrada.
- No se audita la base de datos viva ni las consolas (solo revisión documental por el propietario).

---

## 6. Fase 4 — Red Team controlado

**Objetivo:** pruebas controladas de Red Team, solo sobre activos propios, solo con aprobación de alcance exacto, solo dentro de su ventana.

> Esta es la fase más sensible del plan. Su autorización es independiente y expresa, por escrito, y puede denegarse sin afectar a las demás fases. Si se deniega, las fases 0–3, 5 y 6 siguen teniendo valor completo como plataforma Blue Team.

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 4.1 | Catálogo de pruebas Red Team | Lista cerrada de pruebas controladas, cada una con técnica, herramienta, impacto, duración y riesgo; ninguna prueba fuera del catálogo se ejecuta |
| 4.2 | Ejecución bajo aprobación | El ejecutor de la fase 1, ahora completo: solo pruebas aprobadas, solo activo aprobado, solo ventana aprobada |
| 4.3 | Límites de ejecución | Tiempo máximo por prueba (60 minutos) y por solicitud; pausa si una prueba no empieza en 10 minutos; detención al vencer la ventana |
| 4.4 | Registro de ejecución | Cada acción ejecutada en el registro inmutable (qué, sobre qué, cuándo, quién autorizó, resultado) |
| 4.5 | Informe de ejecución | Informe por ejecución (ver `11-diseno-informes.md`), con etiqueta de realidad |
| 4.6 | Hydra controlado — técnica RT-05 (DC-02) | Prueba controlada de robustez de inicio de sesión con Hydra (`06-…` §4.8 y §10, `07-…` §5 RT-05): solo cuentas de prueba en despliegue aislado/staging autorizado, con registro DC-01 vigente, aprobación en 9 pasos, límites de tasa y ventana (máx. 60 min). **Instalación y uso pendientes de la autorización expresa de esta fase (no concedida); al autorizarse, se fija versión exacta + hash en el manifiesto antes de instalar.** |

### Dependencias

- Fase 1 aceptada **y probada** (el sistema de aprobación es la condición previa; sin él, esta fase no empieza).
- Fase 3 aceptada (los hallazgos de Backdoor Hunter informan qué probar, no al revés).
- Autorización expresa por escrito para esta fase, independiente de las anteriores.

### Riesgos

| Riesgo | Mitigación |
|---|---|
| Uso de la plataforma como proxy de ataques contra terceros | Verificación de propiedad + lista de activos excluidos + alcance exacto + registro inmutable |
| Prueba que daña el activo o interrumpe el servicio | Riesgos mostrados antes de autorizar; ventana de mantenimiento; interruptor de emergencia; límites de tiempo |
| Autorización que se extiende a pruebas de mayor impacto | Regla de alcance exacto aplicada por el ejecutor |
| Resultados simulados presentados como reales | Etiquetado REAL / DEMO-SIMULADO / PENDIENTE en cada informe |

### Criterios de aceptación

- [ ] No existe ningún camino para ejecutar una prueba Red Team sin solicitud `APROBADA` con su triple exacto.
- [ ] Una prueba fuera de alcance se detiene y se registra el intento (probado).
- [ ] El interruptor de emergencia detiene una ejecución Red Team en curso (probado).
- [ ] El informe de una ejecución DEMO-SIMULADO lleva su etiqueta en portada, en cada hallazgo y en el nombre del archivo.

### Autorización que necesita

Autorización expresa por escrito para la fase 4, independiente de las fases anteriores, tras aceptar la fase 3. El propietario puede autorizar las fases 0–3 y denegar esta.

### Qué NO se hace en esta fase

- No se ataca ningún activo de terceros ni ningún activo sin autorización registrada (activo propio con verificación, activo de tercero con registro DC-01 vigente).
- No se ejecuta ninguna prueba fuera del catálogo cerrado.
- No se guarda ninguna credencial real obtenida durante una prueba: solo tipo, ubicación, muestra redactada y hash.
- No se explota un hallazgo más allá de lo aprobado: la explotación no es un objetivo; la verificación controlada, sí.

---

## 7. Fase 5 — Password Lab

**Objetivo:** laboratorio de contraseñas para medir la resistencia de credenciales propias, sin usar credenciales reales.

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 5.1 | Medidor de resistencia (zxcvbn 4.4.2) | Evaluación de contraseñas introducidas por el usuario, con estimación de tiempo de ataque y recomendaciones |
| 5.2 | Listas SecLists | Listas de contraseñas comunes para comprobar si una contraseña propia está en ellas (comprobación local, sin enviar la contraseña a ningún servicio) |
| 5.3 | Hashcat v8.1.0 (controlado) | Estimación de resistencia por fuerza bruta sobre hashes de demostración o sobre hashes aportados por el propietario para sus propias credenciales, en entorno aislado |
| 5.4 | Informe de Password Lab | Resultado por contraseña probada: resistencia, tiempo estimado, recomendación; sin guardar la contraseña |
| 5.5 | Hydra controlado (DC-02) | Prueba controlada de robustez de inicio de sesión con Hydra (`06-…` §4.8 y §10): solo cuentas de prueba en despliegue aislado/staging autorizado, con registro DC-01 vigente, aprobación en 9 pasos, límites de tasa y ventana (máx. 60 min). **Instalación y uso pendientes de la autorización expresa de esta fase (no concedida); al autorizarse, se fija versión exacta + hash en el manifiesto antes de instalar.** |

### Dependencias

- Fase 0 aceptada (auditoría) y Fase 1 aceptada (autenticación y RBAC; las pruebas de Password Lab sobre credenciales propias se registran como activos con su autorización).

### Riesgos

| Riesgo | Mitigación |
|---|---|
| Contraseña real guardada o filtrada | Las contraseñas no se guardan; la comprobación es local; el informe guarda solo el resultado, no la contraseña |
| Uso del laboratorio para atacar credenciales de terceros | Solo credenciales propias, con prueba de propiedad; sin listas de objetivos externos |
| Hashcat usado fuera de su alcance | Entorno aislado, límites de tiempo, registro de cada ejecución |
| Hydra usado fuera de su alcance (DC-02) | Solo cuentas de prueba, despliegue aislado/staging autorizado, registro DC-01 vigente, límites de tasa, ventana definida, aprobación en 9 pasos; instalación solo con la autorización expresa de esta fase |

### Criterios de aceptación

- [ ] Ninguna contraseña introducida queda guardada en ningún registro, informe ni base de datos (probado).
- [ ] La comprobación contra SecLists es local, sin enviar la contraseña fuera.
- [ ] El informe de Password Lab no contiene ninguna contraseña.

### Autorización que necesita

Autorización de fase 5, por escrito, tras aceptar la fase 1 (y la fase 0, ya completada).

### Qué NO se hace en esta fase

- No se prueban credenciales de terceros.
- No se guarda, comparte ni exporta ninguna contraseña real.
- No se hace fuerza bruta contra ningún servicio vivo.
- No se instala ni se usa Hydra sin la autorización expresa de esta fase; y aun autorizado, nunca contra cuentas reales ni servicios vivos (DC-02).

---

## 8. Fase 6 — Integraciones y centro de control

**Objetivo:** informes profesionales descargables y monitorización continua (SIEM/FIM) con Wazuh en máquina dedicada, como componentes de la fase de integraciones, más el centro de control que los reúne.

### 8.1 Bloque 6A — Informes PDF/JSON

#### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 6.1 | Generador PDF | Informe en PDF con portada, resumen ejecutivo, detalle técnico, recomendaciones y anexos (`11-…` §4.1). Incluye el hash `integrity_sha256` del JSON correspondiente |
| 6.2 | Generador JSON | Informe en JSON con el esquema de `11-…` §5, `schema_version` y `integrity_sha256` |
| 6.3 | Etiquetado | `REAL` / `DEMO-SIMULADO` / `PENDIENTE` en portada, resumen, cada hallazgo y nombre de archivo |
| 6.4 | Plantilla reutilizada | Plantilla de `09-informe-final-auditoria.md` del laboratorio, ampliada con recomendaciones y anexo de autorizaciones |
| 6.5 | Comparación de informes | Comparar dos informes del mismo activo (nuevos, corregidos y verificados, pendientes) |
| 6.6 | Registro de descargas | Quién descargó, cuándo, qué formato, qué ID de informe |

#### Dependencias

- Fases 2 y 3 aceptadas (hay hallazgos que informar).
- Diseño de informes (`11-diseno-informes.md`).

#### Riesgos

| Riesgo | Mitigación |
|---|---|
| Informe con datos sensibles filtrados | Redacción de secretos; revisión de que ningún informe contiene secretos reales antes de permitir la descarga |
| Resultados simulados presentados como reales | Etiquetado obligatorio aplicado por el generador, no por el usuario |
| Discrepancia PDF/JSON | El JSON es la fuente; el PDF se genera desde el mismo informe e incluye su hash |

#### Criterios de aceptación

- [ ] El PDF y el JSON del mismo informe contienen los mismos hallazgos con los mismos campos.
- [ ] Un informe DEMO-SIMULADO lleva su etiqueta en portada, en cada hallazgo y en el nombre del archivo.
- [ ] Ningún informe generado contiene un secreto real (probado con búsqueda de patrones de secretos).
- [ ] El JSON valida contra el esquema de `11-…` §5.

#### Qué NO se hace en este bloque

- No se inventa ningún hallazgo para rellenar un informe: una plantilla vacía es `PENDIENTE`, no `REAL` con cero hallazgos.
- No se exporta ningún informe sin su etiqueta de realidad.

### 8.2 Bloque 6B — Wazuh continuo (componente, en máquina dedicada)

**Objetivo:** monitorización continua (SIEM/FIM) con Wazuh 4.14.11, en máquina dedicada, como fase 2 del laboratorio.

#### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 6.7 | Decisión de infraestructura | Máquina dedicada (virtual o física) para Wazuh, con recursos suficientes (mínimo 5 vCPU, 8 GB de RAM, 50 GB de disco; control 04 aprobado en Fase 0); decisión documentada por el propietario |
| 6.8 | Despliegue Wazuh 4.14.11 | Instalación en la máquina dedicada, con versiones fijadas y manifiesto; límites del control 04 aplicados |
| 6.9 | FIM continuo | Monitorización de integridad de archivos sobre los activos autorizados: qué cambió, cuándo, con qué hash |
| 6.10 | SIEM continuo | Recogida y correlación de eventos de los activos autorizados, con alertas por severidad |
| 6.11 | Integración con Backdoor Hunter | Las alertas de Wazuh alimentan candidatos de Backdoor Hunter (estado `SOSPECHOSO`), que siguen el mismo flujo de doble técnica + revisión manual |
| 6.12 | Panel continuo | Estado de los agentes, alertas recientes, integridad de archivos, con los tokens de diseño |
| 6.13 | Centro de control | Panel que reúne el estado de todas las integraciones (motores, firmas, Wazuh), sus límites y sus alertas |

#### Dependencias

- Fases 1–3 aceptadas (la monitorización continua solo tiene sentido sobre activos ya registrados y auditados).
- Decisión de infraestructura del propietario: Wazuh no cabe junto al resto en la máquina actual (~7,7 GB) y es el componente más pesado.
- Medición previa M-1 a M-7 del control 04 antes de aceptar el bloque.

#### Riesgos

| Riesgo | Mitigación |
|---|---|
| Recursos insuficientes → Wazuh inestable o incompleto | Máquina dedicada con recursos medidos antes de desplegar; sin atajos |
| Alertas sin revisión → ruido que oculta hallazgos reales | Las alertas entran como candidatos `SOSPECHOSO`, no como hallazgos confirmados; la revisión manual sigue siendo obligatoria |
| Monitorización de activos no autorizados | Solo activos registrados con prueba de propiedad y autorización vigente |

#### Criterios de aceptación

- [ ] Wazuh funciona en su máquina dedicada con los recursos medidos y documentados (M-1 a M-7 en verde).
- [ ] Un cambio de archivo en un activo autorizado genera una alerta FIM con su hash.
- [ ] Una alerta de Wazuh llega a Backdoor Hunter como candidato `SOSPECHOSO` y no como hallazgo confirmado.
- [ ] Ningún activo sin autorización está monitorizado.

### Autorización que necesita

Autorización de fase 6, por escrito, tras aceptar las fases 2 y 3 (bloque 6A) y las fases 1–3 (bloque 6B), **más** la decisión expresa sobre la máquina dedicada (coste y recursos).

### Qué NO se hace en esta fase

- No se instala Wazuh en la máquina actual junto al resto de la plataforma.
- No se monitoriza ningún activo sin autorización vigente.
- No se convierte ninguna alerta en hallazgo confirmado sin doble técnica + revisión manual.

---

## 9. Fase 7 — Validación y entrega

**Objetivo:** validar la plataforma completa de extremo a extremo y entregarla formalmente al Propietario, con la documentación de operación y la aceptación registrada.

### Entregables

| # | Entregable | Descripción |
|---|---|---|
| 7.1 | Validación integral | Recorrido completo del flujo (solicitud → aprobación → ejecución → revisión → informe) con datos de demostración y con un activo real autorizado por el Propietario |
| 7.2 | Pruebas de aceptación de extremo a extremo | Todas las pruebas de aceptación de las fases 1–6 re-ejecutadas en el sistema integrado; controles 01–04 verificados en su fase (SSRF-01 a SSRF-12, DST-01 a DST-10, SES-01 a SES-12, WZ-01 a WZ-06) |
| 7.3 | Prueba con usuario sin privilegios | Cada acción sensible probada con un usuario de cada rol (Propietario, Administrador, Analista, Verificador, Lector); cada intento fuera de rol denegado y registrado |
| 7.4 | Revisión de seguridad propia | Gitleaks sobre el propio repositorio de Zayd-A (cero secretos); verificación del hash encadenado del registro inmutable; revisión de que ningún documento ni informe contiene secretos reales |
| 7.5 | Documentación de entrega | Manual de operación (arranque, actualización de firmas, rotación de secretos, respuesta ante incidentes), plan de respuesta y lista de decisiones pendientes del Propietario |
| 7.6 | Aceptación formal | Acta de aceptación firmada por el Propietario, con el alcance entregado, las limitaciones conocidas y las fases o componentes denegados (si los hay) |

### Dependencias

- Fases 1–6 aceptadas.
- El Propietario decide qué componentes entran en la entrega (la fase 4, Red Team, puede haberse denegado sin romper el plan).

### Riesgos

| Riesgo | Mitigación |
|---|---|
| Entrega con una fase sin aceptar | Sin aceptación de una fase, no hay entrega de esa fase: la entrega es por fase aceptada |
| Documentación que no refleja lo construido | La documentación de entrega se escribe contra el sistema validado, no contra el diseño |
| Aceptación sin revisar los límites | El acta recoge explícitamente las limitaciones (qué no se verifica, qué quedó NO VERIFICADO) |

### Criterios de aceptación

- [ ] El flujo completo funciona de extremo a extremo con los controles 01–04 en verde.
- [ ] Ningún rol puede hacer nada fuera de su matriz de permisos (probado).
- [ ] Cero secretos reales en el repositorio y en los documentos (verificado con Gitleaks).
- [ ] El acta de aceptación está firmada por el Propietario.

### Autorización que necesita

Autorización de fase 7, por escrito, tras aceptar las fases 1–6, más la aceptación formal del Propietario.

### Qué NO se hace en esta fase

- No se añade ninguna capacidad nueva: esta fase valida y entrega, no construye.
- No se audita ningún activo real salvo el que el Propietario autorice expresamente para la validación.

---

## 10. Riesgos transversales del plan

| Riesgo | Fase más expuesta | Mitigación |
|---|---|---|
| Autorizar una fase autoriza implícitamente la siguiente | Todas | Cada fase tiene su propia autorización; el plan lo dice en cada fase |
| Estimaciones tomadas como fechas comprometidas | Todas | El esfuerzo es orden de magnitud en semanas; cada fase se re-estima al empezar |
| Empezar la fase siguiente sin aceptar la anterior | Todas | Criterios de aceptación por fase; sin aceptación, no hay siguiente fase |
| Alcance que crece en mitad de una fase | Todas | Lo que no está listado como entregable, no se hace; el cambio exige una revisión del plan |
| Herramientas que cambian de versión en mitad del plan | 2, 3, 6 | Versiones fijadas por digest; un cambio de versión exige re-proponer y re-verificar |

---

## 11. Decisiones de diseño (resumen)

1. **Orden con fundamento:** auditoría y preparación → fundación y seguridad (incluye aprobación) → Blue Team → Backdoor Hunter → Red Team → Password Lab → integraciones y centro de control (informes + Wazuh) → validación y entrega. La aprobación (fase 1) va antes que cualquier capacidad de prueba; el Red Team (fase 4) va después de que la aprobación esté probada.
2. **La fase 4 es denegable sin romper el plan:** si el propietario deniega el Red Team, Zayd-A sigue siendo una plataforma Blue Team completa.
3. **Wazuh como componente de la Fase 6, en máquina dedicada:** es el componente más pesado y su valor es continuo, no puntual; no cabe en las fases iniciales ni es una fase propia.
4. **Cada fase tiene su autorización:** autorizar una fase no autoriza la siguiente. Es la misma regla de alcance exacto del sistema de aprobación, aplicada al plan.
5. **Esfuerzo en semanas, no en fechas:** 27–38 semanas en orden de magnitud, re-estimadas por fase. Ninguna fecha es un compromiso.
6. **Qué NO se hace, por escrito en cada fase:** el plan se protege del crecimiento de alcance declarando lo excluido en cada etapa.

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H02 — Plan reescrito con la numeración canónica de la ORDEN MAESTRA (Fase 0 = Auditoría y preparación, Fase 1 = Fundación y seguridad, Fase 2 = Blue Team, Fase 3 = Backdoor Hunter, Fase 4 = Red Team controlado, Fase 5 = Password Lab, Fase 6 = Integraciones y centro de control, Fase 7 = Validación y entrega). Wazuh queda dentro de la Fase 6 como componente, no como fase propia. Tabla de correspondencia plan-antiguo ↔ numeración canónica en §1.1. Esfuerzo total re-estimado: 27–38 semanas.
- F0-H16 — Frase de §4 (antes fase 2) precisada: la ingesta forense requiere autorización del propietario; el análisis estático de la copia ya ingestada no requiere aprobación de ejecución activa.
- F0-H04 — Roles unificados en el conjunto A (Propietario, Administrador, Analista, Verificador, Lector) en §3.1.
- F0-H10 — Parámetros fijados en §3.1 (Argon2id, 12 caracteres, 5 intentos → 15 min, sesión 8 h / 30 min) y máximo de 60 minutos por prueba en §6.
- F0-H06/H07 — Controles 01–04 referenciados como aprobados en Fase 0 (§2, §3.2, §8.2, §9).

## Cambios de diseño (DC-02, 2026-12-04)

- Decisión del propietario (2026-12-04 15:32): incluir THC Hydra como capacidad controlada en la Fase 4 (entregable 4.6, técnica RT-05) y en la Fase 5 (entregable 5.5). Detalle en §1 (fila Fase 5), §3.2 (1.8, redacción DC-01), §6 (4.6 y «Qué NO se hace») y §7 (5.5, riesgo y «Qué NO se hace»). **Solo diseño: la instalación y el uso de Hydra quedan pendientes de la autorización expresa de la Fase 4 o la Fase 5, no concedida.**

*Fin del plan. Solo diseño y documentación. Sin ejecutar ninguna etapa.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
