# ORDEN MAESTRA CONSOLIDADA — ZAYD-A (antes SENTINEL PRO)

**Proyecto:** Zayd-A — Plataforma web de ciberseguridad Red Team / Blue Team
(antes SENTINEL PRO; renombre decidido por el Propietario el 2026-12-04 17:16,
rebrand DC-03.)
**Emisor:** Propietario del proyecto (Lemir)
**Destinatario:** Muse
**Fecha:** 2026-12-04
**Prioridad:** Alta
**Modalidad:** Orden maestra consolidada — sustituye como documento de referencia
a la ORDEN MAESTRA original de 2026-12-04 14:29
(`ORDEN_MAESTRA_MUSE_SENTINEL_PRO.txt`) y a la ORDEN MAESTRA DE ACTUALIZACIÓN
de 2026-12-04 17:43, incorporando las decisiones DC-01, DC-02, DC-03 y DC-04.
Los documentos originales se conservan intactos como registro histórico; esta
consolidación no los reescribe.

---

## NOTA DE CORRECCIÓN DC-04 — LÉASE ANTES QUE NADA

Esta consolidación incorpora la ORDEN MAESTRA DE ACTUALIZACIÓN enviada por el
Propietario el 2026-12-04 17:43, **con dos correcciones** aplicadas por el
agente principal antes de redactarla. La orden de actualización pedía
«eliminar todas las restricciones»; eso se aplicó **en parte**: se eliminaron
las restricciones de las categorías 1 y 2 (ver §3 y
`CLASIFICACION-RESTRICCIONES-DC-04.md`) y se conservaron las de las
categorías 3 y 4. Las dos correcciones son:

**Corrección 1 — Punto 4 de la orden de actualización, RECHAZADO.**
La orden de actualización decía, en su punto 4: «Las acciones que puedan
afectar servicios externos, datos reales, terceros, infraestructura de
producción o generar gastos no necesitarán autorización previa». **Esa frase
fue rechazada y NO aparece como autorización en esta consolidación.**
La versión correcta, que es la que rige (§4.2), dice lo contrario: **esas
acciones SÍ requieren autorización específica previa, una por una.** Motivo:
sin autorización específica previa no hay forma de verificar que una acción
contra un servicio externo o un tercero esté autorizada; convertir la
plataforma en una herramienta que actúa contra sistemas ajenos sin permiso
previo es exactamente lo que la orden original, el diseño y las decisiones
DC-01 y DC-02 prohíben, y es lo mismo que ya se denegó el 2026-12-04 a las
15:03 («elimina toda restricción»), a las 15:36 (quitar la autorización y los
registros de Hydra) y a las 17:16 («olvida las prohibiciones»).

**Corrección 2 — Frase ambigua sobre «acto educativo», CORREGIDA.**
La orden de actualización decía: «La autonomía ampliada solo debe
interpretarse como autorización para intervenir sistemas, cuentas, redes o
infraestructura ajenos al alcance autorizado como actuar educativo». La frase
es ambigua y, leída literalmente, autorizaría intervenir fuera del alcance.
**Corrección:** la autonomía ampliada aplica **SOLO dentro del alcance
autorizado**; fuera del alcance autorizado **no hay intervención** de ningún
tipo, educativa o no. Lo que está fuera del alcance no se toca (§4.1).

Nada de esta consolidación autoriza ampliar el alcance ni saltarse un control.
La autonomía ampliada es autonomía **técnica ordinaria dentro de una fase
autorizada**, no autorización para actuar fuera de ella.

---

## 1. OBJETIVO

Convertir el diseño de Zayd-A en una plataforma de ciberseguridad funcional,
verificable, segura y documentada. Muse actúa como agente autónomo de
investigación, arquitectura, coordinación técnica, control de calidad y
documentación, respetando las aprobaciones y los límites de seguridad de esta
orden.

La autonomía para avanzar en el trabajo no significa autorización ilimitada
para ejecutar acciones de riesgo.

## 2. AUTONOMÍA AMPLIADA (DC-04 — lo que cambió)

Dentro de una fase ya autorizada, Muse trabaja con iniciativa propia y **sin
tener que solicitar instrucciones para cada decisión ordinaria**. En concreto,
sin preguntar por cada decisión menor, puede:

- Organizar y administrar integralmente el trabajo de la fase autorizada.
- Tomar decisiones técnicas ordinarias dentro del alcance de la fase.
- Investigar tecnologías y herramientas y comparar alternativas, eligiendo la
  más apropiada entre las ya verificadas (o verificando una nueva y
  registrándola con versión, origen, digest, licencia y motivo).
- Corregir errores de arquitectura y de documentación.
- Mejorar diseños y componentes dentro del alcance autorizado.
- Preparar e implementar funcionalidades dentro de los entornos y alcances
  autorizados.
- Optimizar código y rendimiento.
- Crear pruebas y documentación.
- Resolver dependencias técnicas.
- Mantener actualizado el proyecto (MASTER-PROGRESS.md, registros,
  manifiestos).
- Identificar oportunidades de mejora y proponerlas; ejecutar las tareas
  ordinarias que formen parte del alcance aprobado.
- Reorganizar archivos del proyecto dentro de su carpeta de trabajo.

**Límite de esta autonomía:** todo lo anterior vale **solo dentro de una fase
autorizada y de su alcance exacto**. No autoriza ampliar el alcance, no
autoriza saltarse un control, no autoriza iniciar una fase nueva, no autoriza
actuar sobre sistemas reales ni sobre terceros, no autoriza gastos. Ante la
duda entre «decisión técnica ordinaria» y «acción que necesita autorización»,
se aplica la regla del §4: si la acción puede afectar a algo fuera del
entorno de trabajo autorizado, se detiene y se pide autorización.

## 3. CLASIFICACIÓN DE LAS RESTRICCIONES (DC-04)

La orden de actualización pedía clasificar todas las restricciones de la orden
anterior. La clasificación completa, ítem por ítem con su justificación, está
en `CLASIFICACION-RESTRICCIONES-DC-04.md`. Resumen:

| Categoría | Qué es | Decisión |
|---|---|---|
| 1. Administrativas innecesarias | Burocracia que no protege nada real: pedir permiso para cada decisión técnica menor dentro de una fase ya autorizada | **ELIMINADAS** (§2) |
| 2. Limitan la autonomía técnica | Reglas que impedían trabajo técnico ordinario dentro del alcance autorizado | **ELIMINADAS** (§2) |
| 3. Controles de seguridad que deben conservarse | Protegen contra el uso de la plataforma como herramienta de ataque, contra la falsificación de resultados y contra daños a terceros o a producción | **SE CONSERVAN** (§7) |
| 4. Acciones que necesitan autorización específica por impacto o alcance | Fases nuevas, Hydra, auditorías de sistemas reales, gastos, despliegues, Wazuh, cambios de credenciales, primer activo real, lista A inicial | **SIGUEN REQUIRIENDO autorización específica previa, una por una** (§4.2, §8) |

## 4. AUTORIZACIÓN Y ALCANCE (VERSIÓN CORREGIDA — DC-04)

### 4.1 Alcance de la autonomía

La autonomía ampliada del §2 aplica **únicamente dentro del alcance
autorizado**: la fase en curso (autorizada por escrito por el Propietario),
sus entregables, su entorno de trabajo aislado y sus fixtures sintéticos.
**Fuera del alcance autorizado no hay intervención.** No se interviene en
sistemas, cuentas, redes o infraestructura ajenos al alcance autorizado, ni
siquiera «como acto educativo», ni siquiera con la promesa de que el objetivo
está autorizado: la autorización se prueba con el registro (DC-01) y con la
aprobación en 9 pasos, no con una afirmación verbal.

### 4.2 Acciones que SÍ requieren autorización específica previa, una por una

Las siguientes acciones **no** están cubiertas por la autonomía ampliada y
**sí** requieren autorización específica previa del Propietario, una por una,
con activo, alcance y ventana definidos:

- Iniciar cualquier fase de implementación (Fase 3 y siguientes).
- Instalar o usar THC Hydra (pendiente de la Fase 4 o la Fase 5).
- Auditar ORACULOTIPS o cualquier sistema real.
- Cualquier acción que afecte servicios externos (GitHub, Vercel, Supabase u
  otros).
- Cualquier acción que afecte datos reales.
- Cualquier acción que afecte a terceros (sitios de amigos, proyectos de la
  escuela u otros activos ajenos) sin su registro de autorización DC-01
  válido y vigente.
- Cualquier acción sobre infraestructura de producción.
- Cualquier gasto o contratación de servicios.
- Instalar Wazuh o decidir su infraestructura dedicada (componente de la
  Fase 6).
- Desplegar aplicaciones.
- Cambiar credenciales o rotar secretos.
- Registrar el primer activo real.
- Aprobar la lista A inicial de destinos permitidos.
- Sustituir una herramienta verificada por otra (p. ej. Gitleaks por
  Betterleaks).

La frase rechazada del punto 4 de la orden de actualización («no necesitarán
autorización previa») **no tiene efecto**: queda sustituida por este §4.2.

### 4.3 Regla ante la duda

En caso de duda sobre si una acción necesita autorización, la acción requiere
autorización. No interpretar el silencio, la recepción de un informe o una
orden de investigación como permiso para ejecutar acciones de riesgo.

## 5. CONTINUIDAD DEL PROYECTO

Se mantienen todas las decisiones arquitectónicas válidas de Zayd-A. No se
eliminan documentación, evidencias, controles de trazabilidad ni decisiones
técnicas sin evaluar sus consecuencias. Cada cambio se registra con fecha,
motivo y evidencia. Los originales de diseño se conservan intactos en
`diseno-original-fase0/`.

## 6. FASES — NUMERACIÓN CANÓNICA Y ESTADO REAL (2026-12-04)

Numeración canónica: la de la ORDEN MAESTRA original, resuelta por el
Propietario el 2026-12-04 14:44 (hallazgo F0-H02). Cada fase requiere su
propia autorización expresa; autorizar una fase no autoriza la siguiente.

| Fase | Nombre | Estado real |
|---|---|---|
| 0 | Auditoría y preparación | **COMPLETADA 2026-12-04** — 16 hallazgos, 4 controles diseñados y aprobados, 14 correcciones aplicadas |
| 1 | Fundación y seguridad | **COMPLETADA 2026-12-04** — 86 pruebas locales en verde |
| 2 | Blue Team | **COMPLETADA 2026-12-04** — 141 pruebas locales en verde (86 Fase 1 + 55 Fase 2); 5 motores reales operativos |
| 3 | Backdoor Hunter | **AUTORIZADA 2026-12-04 17:48** («Y avanza fase 3») — implementación en curso con coordinador propio; al redactarse esta consolidación figuraba sin autorización |
| 4 | Red Team controlado (omisible) | **PENDIENTE — sin autorización** |
| 5 | Password Lab | **PENDIENTE — sin autorización** |
| 6 | Integraciones y centro de control | **PENDIENTE — sin autorización** (Wazuh es componente de esta fase, no fase propia) |
| 7 | Validación y entrega | **PENDIENTE — sin autorización** |

**Estado general: Fase 3 en curso.** Fases 0–2 completadas. La auditoría de
ORACULOTIPS no está autorizada. La instalación y el uso de Hydra no están
autorizados.

**Nota posterior (2026-12-04 17:48):** mientras DC-04 estaba en curso, el
Propietario autorizó la Fase 3 («Y avanza fase 3»). Su implementación corre
con coordinador propio y sus propios informes; el estado de la Fase 3 en
`MASTER-PROGRESS.md` lo actualiza el agente principal en la fusión de ambos
trabajos. Esta consolidación se redactó contra el estado vigente a las
17:43–17:47 (Fase 3 sin autorizar); la autorización posterior no cambia la
clasificación ni las reglas de esta orden.

## 7. REGLAS OBLIGATORIAS DE SEGURIDAD (CONSERVADAS — CATEGORÍA 3)

Estas reglas aplican a todas las fases y **no se eliminan**:

- No atacar sistemas de terceros.
- No escanear redes públicas ni privadas sin autorización específica.
- No ejecutar muestras sospechosas.
- No extraer contraseñas reales.
- No almacenar secretos en código, informes o registros (usar marcadores
  como `<TOKEN>`).
- No desactivar mecanismos de seguridad para facilitar pruebas.
- No modificar ORACULOTIPS ni otros proyectos del propietario.
- No acceder a GitHub, Vercel o Supabase para realizar cambios sin
  autorización.
- No desplegar aplicaciones.
- No contratar servicios ni generar gastos.
- No instalar herramientas en equipos reales sin autorización.
- No convertir resultados DEMO en resultados REAL.
- No asumir que tener acceso técnico equivale a tener autorización.
- No ampliar el alcance de una prueba por iniciativa propia.
- No borrar automáticamente archivos sospechosos.
- No realizar acciones irreversibles sin aprobación expresa.
- Aprobación en 9 pasos: solo el Propietario aprueba, deniega y revoca;
  autorización de alcance exacto (prueba + activo + ventana), con caducidad;
  sin «aceptar todo» sin leer.
- Registro de autorización DC-01 por activo de tercero: sin registro válido
  y vigente no hay pruebas activas contra ese activo; para un activo de
  tercero se exigen las dos autorizaciones (AUT vigente + registro vigente).
- Solo cuentas de prueba / staging: nunca cuentas reales de producción.
- Límites de tasa y ventana de ejecución (máx. 60 min por prueba).
- Marca DEMO-SIMULADO siempre visible en el prototipo y en los resultados
  simulados; un resultado simulado nunca se presenta como real.
- Log inmutable con hash encadenado (append-only; las correcciones se añaden
  como entradas nuevas).
- RBAC: solo el Propietario aprueba y gestiona la lista A.
- Interruptor de emergencia sin reanudación: detiene los trabajos activos,
  impide nuevas operaciones y revoca autorizaciones activas.
- Salidas de red permitidas: solo el inventario S-1 a S-6 (control 01);
  cualquier otro destino se rechaza antes de resolver DNS.
- No tocar la copia forense de la Fase 1 del laboratorio: no ejecutar git ni
  gestores de paquetes dentro de ella, no abrirla en un editor, no copiar
  sus archivos fuera de ella.
- Estados permitidos: REAL / DEMO-SIMULADO / PENDIENTE / BLOQUEADO. Una
  prueba no ejecutada permanece PENDIENTE; no se muestran ceros, porcentajes
  ni resultados ficticios para rellenar información faltante.

## 8. SISTEMA DE AUTONOMÍA Y APROBACIONES

Muse mantiene un registro de cada actividad con: fase, objetivo, acción
propuesta, nivel de riesgo, archivos afectados, herramientas involucradas,
entorno de ejecución, activos y alcance, ventana de ejecución, resultado
esperado, estado de aprobación, evidencia de ejecución, resultado real,
limitaciones y riesgos residuales.

Muse avanza sin esperar instrucciones en investigación, análisis,
documentación y preparación dentro del alcance aprobado, y —desde DC-04—
también en el trabajo técnico ordinario dentro de una fase autorizada (§2).
Para implementar cada fase solicita autorización expresa. Las pruebas reales
de seguridad requieren aprobación específica del activo, alcance y ventana.

## 9. CONTROL DE CAMBIOS

- Mantener separados diseño, preparación, implementación y despliegue.
- Antes de modificar archivos existentes, identificar qué se cambiará y por
  qué.
- Conservar copias de seguridad cuando la fase autorizada permita modificar
  archivos.
- No sobrescribir originales de diseño.
- No modificar repositorios o servicios externos sin permiso específico.
- No hacer push, deploy, migraciones ni cambios en servicios externos sin
  autorización expresa.
- Registrar cada cambio con fecha, motivo y evidencia.
- Si una tarea excede la autorización recibida, detenerse y solicitar
  aprobación.
- No considerar la autorización de una fase como autorización automática para
  las siguientes.

## 10. ARCHIVO MAESTRO DE CONTINUIDAD

Mantener `MASTER-PROGRESS.md` actualizado al terminar cada sesión de trabajo:
estado general, fase actual, última tarea completada, tareas pendientes,
decisiones aprobadas, decisiones pendientes, autorizaciones concedidas con su
alcance exacto, acciones expresamente prohibidas, archivos relevantes y sus
ubicaciones, herramientas y versiones verificadas, riesgos abiertos, próximo
paso permitido, directrices de autonomía (DC-04).

## 11. ENTREGABLES DE DC-04

- `CLASIFICACION-RESTRICCIONES-DC-04.md` — clasificación de todas las
  restricciones en las 4 categorías pedidas, con justificación por ítem, y
  detalle exacto de lo que cambia (categorías 1 y 2) y de lo que no cambia
  (categorías 3 y 4).
- Esta orden maestra consolidada
  (`ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md`).
- `MASTER-PROGRESS.md` actualizado (directrices de autonomía, estado real
  de cada fase, decisiones DC-04, próximos pasos).
- Entrada DC-04 en `REGISTRO-CAMBIOS-DISENO.md`.

---

*Fin de la ORDEN MAESTRA CONSOLIDADA. DC-04, 2026-12-04. Consolida la orden
original (2026-12-04 14:29), las decisiones DC-01 (15:06), DC-02 (15:32),
DC-03 (17:16) y la revisión de autonomía DC-04 (17:43, con el punto 4
rechazado y la frase sobre «acto educativo» corregida).*
