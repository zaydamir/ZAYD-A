# MASTER-PROGRESS — Zayd-A (antes SENTINEL PRO)

**Proyecto:** Zayd-A — Plataforma web de ciberseguridad Red Team / Blue Team
(antes SENTINEL PRO; **renombre decidido por Lemir el 2026-12-04 17:16** —
identidad del paquete subido por él; rebrand en curso como DC-03, diseño +
maqueta incluidos. **La carpeta se renombra al terminar la Fase 2** para no
romper el trabajo en curso. No confundir con ZAYDA, el canal de
historia/documentales.)
**Orden:** ORDEN MAESTRA de Lemir (2026-12-04, `ORDEN_MAESTRA_MUSE_SENTINEL_PRO.txt`) — Gestión autónoma integral
**Archivo maestro de continuidad.** Se actualiza al terminar cada sesión de trabajo.
**Última actualización:** 2026-12-05 (Fase 4 completada)

> **Estados permitidos:** `REAL` (ejecutado y comprobado con evidencia) · `DEMO-SIMULADO` (demostración o simulación; nunca es un resultado real) · `PENDIENTE` (no ejecutado, no verificado o sin evidencia suficiente) · `BLOQUEADO` (requiere autorización, no cumple una regla de seguridad o no se ha podido verificar el alcance). Una prueba no ejecutada permanece `PENDIENTE`. No se muestran ceros, porcentajes ni resultados ficticios para rellenar información faltante.

---

## 1. Estado general

| Campo | Valor |
|---|---|
| Estado general | **Fase 4 completada. DETENIDO.** Fase 3 completada 2026-12-04; Fase 4 (Red Team controlado) completada 2026-12-05 (204 pruebas en verde; Hydra v9.9 instalado y verificado en vivo; humo CLI 11/11 pruebas por CLI; re-ejecutado del humo tras la corrección, COMPLETADO 2026-12-05 (HUMO FASE 4 OK: 11/11 pruebas; Hydra prueba-01 No resiste, prueba-02 Resiste; copia forense 52/52) — ver §3); **verificación final COMPLETADA 2026-12-05 (INFORME-VERIFICACION-FINAL-FASE-4.md; 5/5 criterios; hallazgo V-01 documentado: el límite de ritmo -w no frena en pared, ~467/min efectivos vs 60/min configurados; CORREGIDO 2026-12-05, INFORME-CORRECCION-V01.md, ritmo efectivo 31,98/min ≤ 60/min)**; Fase 5 NO autorizada |
| Fase actual | **Fase 4 — Red Team controlado: COMPLETADA (2026-12-05)** |
| Última tarea completada | Implementación de la Fase 4 (Red Team controlado: catálogo RT-01..RT-11, técnicas seguras de solo lectura, Hydra DC-02 controlado, 13 comandos `rt-*`; Hydra v9.9 instalado desde fuente con SHA-256 verificado); **204 pruebas locales en verde (86 Fase 1 + 55 Fase 2 + 29 Fase 3 + 34 Fase 4)**; humo CLI con motores reales (11/11 pruebas COMPLETADO; ejecución Hydra del humo con defecto real detectado y corregido — ruta relativa del diccionario; re-ejecutado COMPLETADO 2026-12-05 (HUMO FASE 4 OK); verificación final COMPLETADA 2026-12-05 (5/5 criterios; hallazgo V-01: límite de ritmo -w no frena en pared; CORREGIDO 2026-12-05, INFORME-CORRECCION-V01.md); copia forense intacta 52/52 |
| Próximo paso permitido | Que el propietario autorice (o no) la Fase 5 (Password Lab), por escrito, fase por fase. Ver §12. |
| Directrices de autonomía (DC-04) | Autonomía técnica ordinaria dentro de una fase autorizada, sin preguntar por cada decisión menor (ver §13). El punto 4 de la orden de actualización (17:43) fue RECHAZADO: las acciones sobre servicios externos, datos reales, terceros, producción o con gasto SÍ requieren autorización específica previa, una por una. |
| Implementación | **Fases 1, 2, 3 y 4 REAL** — `implementacion/` (código + pruebas); Fases 5–7 PENDIENTES — sin autorización |
| Auditoría de ORACULOTIPS | **PENDIENTE** — no autorizada |
| Pruebas activas | **PENDIENTE** — no autorizadas |

---

## 2. Fases — correspondencia entre la orden y el plan de implementación

La auditoría de Fase 0 encontró que la numeración de fases de la ORDEN MAESTRA y la del plan (`14-plan-implementacion.md`) **no coinciden** (hallazgo F0-H02, Crítico). El propietario resolvió el 2026-12-04 14:44: **vale la numeración de su orden como canónica**. Esta tabla es la correspondencia aprobada.

| Fase (orden, canónica) | Contenido (orden) | Fase equivalente en doc 14 | Estado |
|---|---|---|---|
| Fase 0 | Auditoría y preparación | — (no existe en el plan) | **REAL — completada 2026-12-04** |
| Fase 1 | Fundación y seguridad | Fase 0 (Fundación) + Fase 1 (Activos + aprobaciones) | **REAL — completada 2026-12-04** (86 pruebas locales en verde; informes `INFORME-FASE-1-EJECUTIVO.md` e `INFORME-FASE-1-TECNICO.md`) |
| Fase 2 | Blue Team | Fase 2 (Blue Team) | **REAL — completada 2026-12-04** (141 pruebas locales en verde; informes `INFORME-FASE-2-EJECUTIVO.md` e `INFORME-FASE-2-TECNICO.md`; 5 motores operativos; humo CLI de extremo a extremo con motores reales) |
| Fase 3 | Backdoor Hunter | Fase 3 (Backdoor Hunter) | **REAL — completada 2026-12-04** (170 pruebas locales en verde; informes `INFORME-FASE-3-EJECUTIVO.md` e `INFORME-FASE-3-TECNICO.md`; 16/16 hallazgos clasificados en humo con motores reales) |
| Fase 4 | Red Team controlado (omisible) | Fase 4 (Red Team controlado) | **REAL — completada 2026-12-05** (204 pruebas locales en verde; informes `INFORME-FASE-4-EJECUTIVO.md` e `INFORME-FASE-4-TECNICO.md`; Hydra v9.9 instalado y verificado en vivo; humo CLI 11/11 pruebas; re-ejecutado del humo tras corrección, COMPLETADO 2026-12-05 (HUMO FASE 4 OK); verificación final COMPLETADA 2026-12-05 (5/5 criterios; V-01 documentado y corregido 2026-12-05) |
| Fase 5 | Password Lab | Fase 5 (Password Lab) | PENDIENTE — sin autorización |
| Fase 6 | Integraciones y centro de control | Fase 6 (Informes PDF/JSON) + integración de motores | PENDIENTE — sin autorización |
| Fase 7 | Validación y entrega | — (no existe en el plan; el plan pone Wazuh como componente de la Fase 6) | PENDIENTE — sin autorización |
| — | — | Wazuh (componente de la Fase 6, no fase propia) | PENDIENTE — sin fase equivalente en la orden; requiere decisión de infraestructura aparte |

---

## 3. Tareas completadas

| Fecha | Fase | Tarea | Estado | Evidencia |
|---|---|---|---|---|
| 2026-12-04 | Diseño (previo a Fase 0) | Diseño de SENTINEL PRO: 15 documentos + informe de cierre + maqueta | REAL | `~/workspace/your_files/sentinel-pro/` (5.035 líneas) y `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html` |
| 2026-12-04 | Fase 0 | Auditoría independiente del diseño | REAL | `INFORME-FASE-0-AUDITORIA-DISENO.md` |
| 2026-12-04 | Fase 0 | Diseño detallado de los 4 controles pendientes | REAL | `controles-pendientes/01–04` |
| 2026-12-04 | Fase 0 | Evaluación de Betterleaks frente a Gitleaks | REAL | `evaluacion-betterleaks-gitleaks.md` |
| 2026-12-04 | Fase 0 → 1 | Aplicación de las 14 correcciones de la Fase 0 a los 15 documentos (originales intactos en `diseno-original-fase0/`) | REAL | `REGISTRO-CORRECCIONES-FASE-0.md` |
| 2026-12-04 | Fase 1 | Implementación de la Fase 1: arquitectura, RBAC, autenticación Argon2id + TOTP, sesiones (13 campos), registro inmutable con hash encadenado, activos V-1/V-2/V-3, aprobación en 9 pasos, ejecutor esqueleto DEMO-SIMULADO, SSRF S-1–S-6, límites de recursos, evidencias con manifiesto SHA-256 | REAL | `implementacion/` (21 módulos) + `INFORME-FASE-1-TECNICO.md` |
| 2026-12-04 | Fase 1 | Cambio DC-01 (decisión del propietario 15:06): modelo de autorización con dos vías; entidad RegistroAutorizacion (12 campos, hash de integridad); enforcement en la cola (activo de tercero exige AUT vigente + registro vigente); docs 05, 10, 12 y control 02 actualizados | REAL | `implementacion/sentinel/third_party.py` + `REGISTRO-CORRECCIONES-FASE-0.md` §DC-01 |
| 2026-12-04 | Diseño (DC-02) | Inclusión de THC Hydra como capacidad controlada en el diseño (docs 06 §1/§3/§4.2/§4.8/§8/§9/§10, 07 §5/§6/§8, 13 §2/§3.11/§3.12/§5/§6/§9, 14 §1/§3.2/§6/§7) con restricciones no negociables; aclaración de que Hydra no audita repositorios de código; sin instalar | REAL | `REGISTRO-CAMBIOS-DISENO.md` (DC-02) |
| 2026-12-04 | Fase 1 | 86 pruebas locales ejecutadas (86 en verde, 0 fallos) + prueba de manipulación del registro + prueba de humo CLI de extremo a extremo (propio y tercero) | REAL | `implementacion/tests/`; resultados en `INFORME-FASE-1-TECNICO.md` §3 |
| 2026-12-04 | Fase 2 | Autorización expresa del propietario («Fase 2: Blue Team», 15:38) | REAL | Orden en el chat principal; alcance en `INFORME-FASE-2-TECNICO.md` §1 |
| 2026-12-04 | Fase 3 | Autorización expresa del propietario («Y avanza fase 3», 17:48) | REAL | Orden en el chat principal; alcance en `INFORME-FASE-3-TECNICO.md` §1 |
| 2026-12-04 | Fase 2 | Implementación del Blue Team: `sentinel/engines.py` (5 runners + Wazuh desactivado), `sentinel/blueteam.py` (hallazgos, incidentes, línea temporal, cuarentena, secretos, flujos A–E), `sentinel/integrity.py` (manifiesto SHA-256); `sentinel/db.py` (esquema doc 12 + 7 tablas), `sentinel/jobs.py`, `sentinel/cli.py` (23 comandos `bt-*`); `tests/test_blueteam.py` (23), `tests/test_engines_runners.py` (18), `tests/fixtures_fase2/` | REAL | `implementacion/`; `INFORME-FASE-2-TECNICO.md` §2 |
| 2026-12-04 | Fase 3 | Implementación del Backdoor Hunter: `sentinel/backdoor.py` (catálogo BD-01..BD-30, clasificación autoritativa, escaneos BH, correcciones con verificación independiente por doble técnica, cuarentena de solo lectura); `sentinel/db.py` (migración `migrate_fase3`); `sentinel/blueteam.py` (supresión de FP, deduplicación de evidencias); `sentinel/engines.py` (parsers Semgrep/YARA-X con tabla regla→BD); `sentinel/cli.py` (14 comandos `bh-*`); reglas Semgrep 3→11, YARA-X 5→6; `tests/test_backdoor.py` (29), `tests/fixtures_fase3/` (9); decisiones D1–D8 en `INFORME-FASE-3-TECNICO.md` §4 | REAL | `implementacion/`; `INFORME-FASE-3-TECNICO.md` §2 |
| 2026-12-04 | Fase 2 | Motores instalados y verificados en local: YARA-X 1.25.0, ClamAV 1.5.5 (compilado desde fuente, PGP verificada), Semgrep CE 1.188.0, Gitleaks v8.30.1, Trivy v0.77.0; reglas propias `sentinel-core.yar` (5) y `sentinel-semgrep.yaml` (3) | REAL | `implementacion/tools/` + `MANIFIESTO-HERRAMIENTAS.md` |
| 2026-12-04 | Fase 2 | DB de vulnerabilidades de Trivy descargada (143,25 MiB, 2026-12-04 22:02 UTC) y verificada con 4 CVE reales en lodash 4.17.20 | REAL | `~/.cache/trivy/db/`; `INFORME-FASE-2-TECNICO.md` §5.2 |
| 2026-12-04 | Fase 2 | 141 pruebas locales en verde (86 Fase 1 + 55 Fase 2), 0 fallos, 0 skips (~90 s) | REAL | `implementacion/tests/`; `INFORME-FASE-2-TECNICO.md` §4.1 |
| 2026-12-04 | Fase 2 | Humo CLI de extremo a extremo con motores reales: activo propio V-1 → aprobación 9 pasos → flujos A (7 trabajos) y D (4 trabajos), 11/11 COMPLETADO → 7 hallazgos → webshell CONFIRMADO por doble técnica → incidente RESUELTO con verificación → cuarentena → integridad → registro inmutable intacto (145 entradas) | REAL | Base temporal eliminada; `INFORME-FASE-2-TECNICO.md` §4.3 |
| 2026-12-04 | Fase 2 | Correcciones del coordinador: `locate_tool` encontraba ClamAV (`sub/bin/`), fixture de Trivy con lockfile, DB de Trivy descargada | REAL | `INFORME-FASE-2-TECNICO.md` §5 |
| 2026-12-04 | Fase 2 | Copia forense verificada intacta (52/52 OK) tras la fase; ningún análisis contra ella ni contra ORACULOTIPS | REAL | `INFORME-FASE-2-TECNICO.md` §4.4 |
| 2026-12-04 | Renombre | Proyecto renombrado de SENTINEL PRO a **Zayd-A** (decisión del propietario 17:16; rebrand DC-03 en curso; la carpeta se renombra al terminar la Fase 2) | REAL | Nota en MEMORY.md; títulos de los informes de Fase 2 |
| 2026-12-04 | Fase 4 | Autorización expresa del propietario («Sigue fase 4», 18:26) + autorización expresa de instalar Hydra («autorizo instalar hidra», 18:30). Petición «cambia a cuentas reales» (18:29) DENEGADA: solo cuentas de prueba/staging, nunca reales de producción | REAL | Orden en el chat principal; alcance en `INFORME-FASE-4-TECNICO.md` §1 |
| 2026-12-04 | Fase 4 | THC Hydra v9.9 instalado y verificado: tarball oficial con SHA-256 `aa0cac97…f0d`, compilado desde fuente (`libssh-dev` 0.10.6, `libidn2-dev` 2.3.7); módulos `http-post-form` y `ssh` verificados; en vivo contra fixture local: prueba-01 No resiste (~3 s), prueba-02 Resiste (~4 s) | REAL | `implementacion/tools/hydra/` + `MANIFIESTO-HERRAMIENTAS.md` |
| 2026-12-05 | Fase 4 | Implementación del Red Team controlado: `sentinel/redteam.py` (catálogo RT-01..RT-11, ciclo de vida, técnicas seguras RT-01..RT-09, RT-10 por Trivy real, RT-11 por inventario), `sentinel/hydra.py` (DC-02: lista cerrada, solo local, solo cuentas de prueba, rate limit, salida descartada), `sentinel/db.py` (`migrate_fase4`), `sentinel/approvals.py` (paso REDTEAM), `sentinel/isolation.py`; `sentinel/cli.py` (13 comandos `rt-*`); `tests/test_redteam.py` (34), `tests/fixtures_fase4/` (fixture HTTP con 7 debilidades plantadas + 4 controles sanos, diccionario de 10 entradas, copia-app lodash 4.17.20); decisiones D1–D7 en `INFORME-FASE-4-TECNICO.md` §4 | REAL | `implementacion/`; `INFORME-FASE-4-TECNICO.md` §2 |
| 2026-12-05 | Fase 4 | 204 pruebas locales en verde (86 Fase 1 + 55 Fase 2 + 29 Fase 3 + 34 Fase 4), 0 fallos, 0 skips (~110 s) | REAL | `implementacion/tests/`; `INFORME-FASE-4-TECNICO.md` §5 |
| 2026-12-05 | Fase 4 | Humo CLI con motores reales: activo propio V-1 → aprobación 9 pasos → 11/11 pruebas RT COMPLETADO → 10 hallazgos RT → RT-01 CONFIRMADO por doble técnica (incidente creado). La ejecución Hydra del humo (HYD-2026-001) devolvió un falso «Resiste» en 0,01 s: defecto real diagnosticado (ruta relativa del diccionario frente al cwd temporal del subproceso) y corregido en `hydra.py` (`Path.resolve()`). **Re-ejecutado completo del humo tras la corrección: COMPLETADO 2026-12-05** (HUMO FASE 4 OK: 11/11 pruebas COMPLETADO, Hydra prueba-01 No resiste / prueba-02 Resiste, RT-01 CONFIRMADO por doble técnica, auditoría 81 entradas íntegras, copia forense 52/52). Defecto adicional del script detectado en el re-ejecutado: el humo usaba `--contexto-descartado`, flag que el CLI no define (el CLI usa `--contexto`); corregido en `humo-fase4.sh` línea 112. **Verificación final COMPLETADA 2026-12-05** (orden maestra 2026-12-04 19:44; INFORME-VERIFICACION-FINAL-FASE-4.md; 5/5 criterios; suite 204 OK; hallazgo V-01: el límite de ritmo `-w` no frena en pared — ver F4-R05) | REAL | `implementacion/tests/humo-fase4.sh`; `INFORME-FASE-4-TECNICO.md` §7 |
| 2026-12-05 | Fase 4 | Copia forense verificada intacta (52/52 OK) tras la fase; ningún análisis contra ella ni contra ORACULOTIPS | REAL | `INFORME-FASE-4-TECNICO.md` §6 |
| 2026-12-05 | Corrección V-01 | Limitador de velocidad de Hydra corregido (orden maestra 2026-12-04 19:53, prioridad alta): `-t 1 -c N` (N=ceil(60/límite)) en lugar de `-t N -w M`; comprobación previa que bloquea la ejecución si el límite no puede garantizarse; ritmo efectivo registrado por ejecución. Medido: humo 20 intentos en 33,77 s, ritmo efectivo 31,98/min frente al tope de 60/min (antes ~467/min). 5 pruebas de regresión nuevas; suite 209 OK; HUMO FASE 4 OK. Fase 4 conserva su estado de completada; no es Fase 5. | REAL | `INFORME-CORRECCION-V01.md`; `implementacion/sentinel/hydra.py` |
| 2026-12-04 | DC-04 | Revisión de autonomía: clasificación de 64 restricciones en 4 categorías (11 eliminadas, 53 conservadas) + orden maestra consolidada con el punto 4 corregido (rechazado) | REAL | `CLASIFICACION-RESTRICCIONES-DC-04.md` + `ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md` + entrada DC-04 en `REGISTRO-CAMBIOS-DISENO.md` |

---

## 4. Tareas pendientes

| # | Tarea | Fase | Estado | Depende de |
|---|---|---|---|---|
| 1 | Decidir sobre los hallazgos Críticos F0-H01 (quién aprueba) y F0-H02 (numeración de fases) | Fase 0 → 1 | **REAL — resuelto 2026-12-04 14:44** (solo el Propietario aprueba; numeración canónica de la orden) | Decisión del propietario |
| 2 | Decidir sobre los hallazgos Altos F0-H03 a F0-H07 | Fase 0 → 1 | **REAL — resuelto 2026-12-04 14:44** (interruptor sin reanudación, roles conjunto A, verbos solicitar/lanzar frente a ejecutar) | Decisión del propietario |
| 3 | Aprobar (o no) los 4 controles diseñados | Fase 0 → 1 | **REAL — aprobados 2026-12-04 14:44** (SSRF, destinos, sesiones, límites Wazuh como diseñados) | Decisión del propietario |
| 4 | Aplicar las 14 correcciones del informe de Fase 0 (§11.1) | Fase 0 | **REAL — completada** (Parte A) | Decisiones 1–3 |
| 5 | Reescribir el plan (doc 14) contra la numeración canónica de la orden | Fase 0 | **REAL — completada** (Parte A) | Decisión 2 |
| 6 | Confirmar la licencia de Wazuh y fijar versiones de zxcvbn y Hashcat | Fase 0 | PENDIENTE | Decisión del propietario |
| 7 | Evaluar Betterleaks v1.9.0 en el laboratorio (solo lectura, sin red, validación desactivada) | Preparación fase 2 | PENDIENTE | Autorización expresa (evaluación, no sustitución) |
| 8 | Implementación de la Fase 1 (Fundación y seguridad) | Fase 1 | **REAL — completada 2026-12-04** | Autorización expresa (concedida 14:44) |
| 9 | Implementación de las Fases 2–7 | Fases 2–7 | **Fases 2, 3 y 4 REAL — completadas 2026-12-04/05; Fases 5–7 BLOQUEADO** | Autorización expresa por fase |
| 10 | Auditoría de ORACULOTIPS con Zayd-A o con el laboratorio | — | BLOQUEADO | Autorización expresa |
| 11 | Registrar el primer activo (ORACULOTIPS) y completar su verificación de propiedad | Fase 1 | PENDIENTE | Decisión del propietario |
| 12 | Decidir sobre Wazuh (componente de la Fase 6) y su máquina dedicada | Fase 6 | PENDIENTE | Decisión del propietario |
| 13 | Instalar Hydra y usarlo (solo cuentas de prueba, staging autorizado) | Fases 4 / 5 | **REAL — instalado y verificado en Fase 4 (2026-12-04/05)**; uso solo local en Fase 4; staging remoto PENDIENTE (Fase 6) | Autorización expresa de la Fase 4 (concedida 18:26 + 18:30) |
| 14 | Curar la colección YARA Rules con commit fijado (Fase 2 usa reglas propias) | Fase 2 | PENDIENTE | Decisión del propietario |
| 15 | Renovar la DB de Trivy (caduca 2026-12-05T19:09:31Z; se actualiza sola en el primer escaneo posterior) | Fase 2 | PENDIENTE (automático) | — |
| 16 | Poblar el registro de secretos también desde Semgrep/YARA-X (hoy solo Gitleaks) | Fase 2 | PENDIENTE | Decisión del propietario |
| 17 | Deduplicar evidencias/eventos por (hallazgo, herramienta, regla) | Fase 2 | PENDIENTE | Decisión del propietario |
| 18 | Decidir la desviación de navegación de Incidentes en la maqueta (Historial en la maqueta; Escenarios › Blue Team › Incidentes en doc 03) | DC-03 | PENDIENTE | Decisión del propietario |
| 19 | Alinear la deriva de nombres en el código de implementación (`sentinel-verify-`, `SENTINEL_*`) con el diseño rebrandeado (`zayd-a-verify-`) | DC-03 | PENDIENTE | Requiere una fase de implementación autorizada |
| 20 | Renombrar la carpeta `sentinel-pro/` a la de Zayd-A (la Fase 2 ya terminó) | DC-03 | PENDIENTE | Decisión del propietario (ejecución) |
| 21 | Re-ejecutar el humo de Fase 4 (`tests/humo-fase4.sh`) tras la corrección del diccionario relativo en `hydra.py`, y confirmar la ejecución Hydra (prueba-01 No resiste) | Fase 4 | PENDIENTE | Ejecución en la VM (sin autorización adicional: ya está dentro de la Fase 4 autorizada) |

---

## 5. Decisiones aprobadas

| Decisión | Fecha | Alcance exacto |
|---|---|---|
| Solo el Propietario aprueba/deniega/revoca (F0-H01) | 2026-12-04 14:44 | Todas las autorizaciones; también cambia la lista A | «Sí, corrige y empieza Fase 1» |
| Numeración canónica de la orden (F0-H02) | 2026-12-04 14:44 | Fase 1 = Fundación y seguridad; Fase 2 Blue Team; Fase 3 Backdoor Hunter; Fase 4 Red Team; Fase 5 Password Lab; Fase 6 Integraciones y centro de control; Fase 7 Validación y entrega; Wazuh es componente de la Fase 6, no fase propia | «Sí, corrige y empieza Fase 1» |
| 4 controles aprobados como diseñados | 2026-12-04 14:44 | 01 SSRF del ejecutor, 02 destinos permitidos y verificación de propiedad, 03 sesiones, 04 límites de recursos Wazuh | «Sí, corrige y empieza Fase 1» |
| 14 correcciones de la Fase 0 aplicadas | 2026-12-04 14:44 | A los 15 documentos de diseño, con originales intactos en `diseno-original-fase0/` | «Sí, corrige y empieza Fase 1» |
| Parámetros fijos de seguridad | 2026-12-04 14:44 | Argon2id; contraseña mín. 12 caracteres; 5 intentos fallidos → bloqueo 15 min; sesión 8 h absoluta / 30 min inactividad; step-up MFA 15 min; reintentos de trabajo 3; 60 min máx. por prueba; interruptor de emergencia sin reanudación; salidas S-1 a S-6 | Controles 01–04 y docs corregidos |
| Roles únicos (conjunto A) y verbos | 2026-12-04 14:44 | Propietario, Administrador, Analista, Verificador, Lector; el usuario solicita/lanza, el sistema ejecuta | F0-H04, F0-H05 |
| Modelo de autorización DC-01 | 2026-12-04 15:06 | Dos vías: activo propio con verificación V-1/V-2/V-3; activo de tercero (amigos, escuela) con Registro de Autorización documentado, válido y vigente. Para un activo de tercero se exigen las dos autorizaciones (AUT vigente + registro vigente). El sistema de aprobación en 9 pasos sigue obligatorio; solo el Propietario aprueba | Decisión del propietario (amigos + escuela) |
| Inclusión de Hydra en el diseño (DC-02) | 2026-12-04 15:32 | THC Hydra como capacidad controlada del Password Lab y del Red Team (docs 06, 07, 13, 14; sección §10 de entrada de objetivos en doc 06): solo activos con registro DC-01 vigente, solo cuentas de prueba/staging, nunca cuentas reales de producción, con límites de tasa, ventana y aprobación en 9 pasos (solo el Propietario). **Solo diseño: la instalación y el uso NO están autorizados** (pendientes de la Fase 4 o 5). Aclaración: Hydra no audita repositorios de código (Gitleaks/Trivy/Semgrep) | Decisión del propietario (apoyar repositorios/proyectos de amigos, proyecto educativo, no comercial) |
| Autonomía técnica ordinaria dentro de una fase autorizada (DC-04) | 2026-12-04 17:43 | Decisiones técnicas menores sin preguntar: elegir entre herramientas ya verificadas, corregir errores de arquitectura/documentación, reorganizar archivos, optimizar código, crear pruebas y documentación, resolver dependencias, preparar en paralelo la siguiente fase | Orden de actualización §2 + `CLASIFICACION-RESTRICCIONES-DC-04.md` §5 |
| Punto 4 de la orden de actualización RECHAZADO (DC-04) | 2026-12-04 17:43 | Las acciones sobre servicios externos, datos reales, terceros, producción o con gasto SÍ requieren autorización específica previa, una por una. La autonomía ampliada aplica solo dentro del alcance autorizado; fuera de él no hay intervención | Revisión DC-04 del agente principal; `ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md` (nota DC-04) |

*La única autorización de implementación concedida es la de la Fase 1 (ver §7). Autorizar una fase no autoriza la siguiente.*

## 6. Decisiones pendientes del propietario

| # | Decisión | Hallazgo / documento |
|---|---|---|
| 1 | Confirmar la licencia de Wazuh antes de instalar (campo GitHub `NOASSERTION`; motor AGPLv3) | Control 04 §9.4 |
| 2 | Fijar versiones de zxcvbn y Hashcat | Control 03 / Fase 5 |
| 3 | Aprobar la lista inicial de la lista A con URLs y fingerprints verificados | Control 02 §7.3 |
| 4 | Mantener la lista de marcas/entidades que dispara la marca de sospecha | Control 02 §7.4 |
| 5 | Aprobar la evaluación controlada de Betterleaks v1.9.0 (no la sustitución) | `evaluacion-betterleaks-gitleaks.md` §8 |
| 6 | Decidir la máquina dedicada de Wazuh (componente de la Fase 6) | Control 04 §7 |
| 7 | Registrar el primer activo y completar su verificación de propiedad | Informe de cierre §6 |
| 8 | Autorizar cada fase de implementación, empezando por la Fase 2 | Orden §3 y §7 | **Fase 2 autorizada 2026-12-04 15:38 y completada; Fase 3 autorizada 2026-12-04 17:48 y completada 2026-12-04 18:22; Fase 4 autorizada 2026-12-04 18:26 y completada 2026-12-05; Fase 5 pendiente de autorización** |
| 9 | Autorizar la instalación y el uso de Hydra (Fase 4 o Fase 5) | DC-02 (`REGISTRO-CAMBIOS-DISENO.md`) | **REAL — autorizado 2026-12-04 18:30 («autorizo instalar hidra») e instalado en Fase 4; la petición «cambia a cuentas reales» (18:29) fue DENEGADA** |
| 10 | Renombrar la carpeta `sentinel-pro/` a la de Zayd-A (al terminar la Fase 2) | Renombre 2026-12-04 17:16 (DC-03) |

---

## 7. Autorizaciones concedidas (alcance exacto)

| Autorización | Fecha | Alcance exacto | Estado |
|---|---|---|---|
| Fase 0 — Auditoría y preparación | 2026-12-04 | Solo revisión y documentación del diseño existente (15 documentos + maqueta). Diseñar en detalle los 4 controles pendientes. Evaluar Betterleaks frente a Gitleaks en la web pública. **No implementar, no instalar, no ejecutar pruebas activas, no modificar repositorios ni servicios, no auditar ORACULOTIPS.** | REAL — ejecutada y completada |
| Fase 1 — Fundación y seguridad | 2026-12-04 14:44 | Solo lo autorizado en la orden §3 Fase 1 (bloques 1A + 1B del plan): arquitectura, RBAC, autenticación y sesiones, registro inmutable, activos con verificación de propiedad (fixtures locales), aprobación en 9 pasos, ejecutor esqueleto DEMO-SIMULADO, controles SSRF y de recursos. **Sin motores de análisis, sin llamadas de red reales, sin despliegue, sin GitHub/Vercel/Supabase, sin tocar la copia forense, sin auditar ORACULOTIPS.** Autorizar esta fase **no** autoriza la Fase 2 ni ninguna fase posterior. | REAL — ejecutada y completada |
| Fase 2 — Blue Team | 2026-12-04 15:38 | Solo lo autorizado en la orden §3 Fase 2: motor defensivo, inventario de activos autorizados, análisis de archivos y configuraciones, incidentes, línea temporal, evidencias, informes, procedimientos. Motores YARA-X/ClamAV/Semgrep/Gitleaks/Trivy. **SIN Wazuh (Fase 6), SIN Hydra (Fases 4/5), pruebas solo con fixtures sintéticos, NO analizar la copia forense ni ORACULOTIPS.** Autorizar esta fase **no** autoriza la Fase 3 ni ninguna fase posterior. | REAL — ejecutada y completada |
| Fase 3 — Backdoor Hunter | 2026-12-04 17:48 | Solo lo autorizado en la orden §3 Fase 3: catálogo BD-01..BD-30, clasificación autoritativa, escaneos BH, correcciones con verificación independiente, cuarentena de solo lectura. **SIN Wazuh (Fase 6), SIN Hydra (Fases 4/5), pruebas solo con fixtures sintéticos, NO analizar la copia forense ni ORACULOTIPS.** Autorizar esta fase **no** autoriza la Fase 4 ni ninguna fase posterior. | REAL — ejecutada y completada |
| Fase 4 — Red Team controlado | 2026-12-04 18:26 | Solo lo autorizado en la orden §3 Fase 4 + doc 14 §4 + doc 07 (RT-01..RT-11) + DC-02: Red Team controlado con Hydra como capacidad controlada. **Solo fixtures sintéticos y servicios de prueba locales (127.0.0.1) creados en el entorno aislado; SIN Wazuh (Fase 6), SIN G0DM0D3, sin despliegue, sin gastos, sin GitHub/Vercel/Supabase, sin credenciales reales, sin probar contra sistemas reales, producción, ORACULOTIPS ni la copia forense.** Autorizar esta fase **no** autoriza la Fase 5 ni ninguna fase posterior. | REAL — ejecutada y completada |
| Instalación de THC Hydra | 2026-12-04 18:30 | Solo instalar Hydra como la capacidad controlada DC-02 (activos con registro DC-01 vigente, solo cuentas de prueba/staging locales, nunca cuentas reales de producción, rate limits, aprobación en 9 pasos, resultado solo Resiste/No resiste, sin extraer/mostrar/guardar credenciales). La petición «cambia a cuentas reales» (18:29) fue DENEGADA y no forma parte de esta autorización. | REAL — ejecutada (v9.9 instalado y verificado) |
| gh login por flujo de dispositivo (código 3A27-0F5D) | 2026-12-04 13:45 | Solo para completar la copia forense de la Fase 1 del laboratorio (LAB-ORACULO-SEG). No autoriza ninguna otra acción. | REAL — ejecutada (Fase 1 del laboratorio completada 13:48) |

**No existe ninguna otra autorización.** En particular: la Fase 4 fue autorizada 2026-12-04 18:26 y completada 2026-12-05; ninguna fase posterior a la Fase 4 está autorizada; ninguna prueba activa está autorizada; ningún cambio en GitHub, Vercel o Supabase está autorizado; la auditoría de ORACULOTIPS no está autorizada; la sustitución de Gitleaks por Betterleaks no está autorizada; la instalación de Hydra está autorizada y ejecutada (18:30), pero su uso sigue limitado a lo de DC-02: solo cuentas de prueba/staging locales, nunca cuentas reales de producción (la petición de «cambia a cuentas reales» del 2026-12-04 18:29 fue DENEGADA). Una petición de eliminar las restricciones del proyecto (2026-12-04 15:03) fue denegada: el sistema de aprobación, la verificación de propiedad y los límites SSRF siguen en vigor. Una petición de «olvidar las prohibiciones» y hacer todo funcional sin demo ni simulación (2026-12-04 17:16) fue denegada por el mismo motivo: sin registros de autorización ni aprobación no se puede verificar que un link esté autorizado. El punto 4 de la ORDEN MAESTRA DE ACTUALIZACIÓN (2026-12-04 17:43) —que las acciones sobre servicios externos, datos reales, terceros, producción o con gasto «no necesitarán autorización previa»— fue RECHAZADO: esas acciones SÍ requieren autorización específica previa, una por una (DC-04).

---

## 8. Acciones expresamente prohibidas

- Atacar sistemas de terceros.
- Escanear redes públicas ni privadas sin autorización específica.
- Ejecutar muestras sospechosas.
- Extraer contraseñas reales.
- Almacenar secretos en código, informes o registros (usar marcadores como `<TOKEN>`).
- Desactivar mecanismos de seguridad para facilitar pruebas.
- Modificar ORACULOTIPS ni otros proyectos del propietario.
- Acceder a GitHub, Vercel o Supabase para realizar cambios sin autorización.
- Desplegar aplicaciones.
- Contratar servicios ni generar gastos.
- Instalar herramientas en equipos reales sin autorización.
- Convertir resultados DEMO en resultados REAL.
- Asumir que tener acceso técnico equivale a tener autorización.
- Ampliar el alcance de una prueba por iniciativa propia.
- Borrar automáticamente archivos sospechosos.
- Realizar acciones irreversibles sin aprobación expresa.
- Tocar la copia forense de la Fase 1 del laboratorio (`laboratorio-ciberseguridad/evidencia/repositorio-oraculo/`): no ejecutar git ni gestores de paquetes dentro de ella, no abrirla en un editor, no copiar sus archivos fuera de ella.

---

## 9. Archivos relevantes y ubicaciones

| Archivo / carpeta | Ubicación |
|---|---|
| Diseño SENTINEL PRO (15 documentos + cierre) | `~/workspace/your_files/sentinel-pro/` |
| Maqueta navegable (HTML 71 KB) | `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html` |
| README de la maqueta | `~/workspace/your_files/sentinel-pro/maqueta/README.md` |
| Informe de Fase 0 | `~/workspace/your_files/sentinel-pro/INFORME-FASE-0-AUDITORIA-DISENO.md` |
| Control 01 — SSRF del ejecutor | `~/workspace/your_files/sentinel-pro/controles-pendientes/01-control-ssrf-ejecutor.md` |
| Control 02 — Destinos permitidos y verificación de propiedad | `~/workspace/your_files/sentinel-pro/controles-pendientes/02-control-destinos-permitidos.md` |
| Control 03 — Sesiones | `~/workspace/your_files/sentinel-pro/controles-pendientes/03-control-sesiones.md` |
| Control 04 — Límites Wazuh | `~/workspace/your_files/sentinel-pro/controles-pendientes/04-control-limites-wazuh.md` |
| Evaluación Betterleaks vs Gitleaks | `~/workspace/your_files/sentinel-pro/evaluacion-betterleaks-gitleaks.md` |
| Archivo maestro de continuidad | `~/workspace/your_files/sentinel-pro/MASTER-PROGRESS.md` (este archivo) |
| Informe de Fase 1 (ejecutivo) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-1-EJECUTIVO.md` |
| Informe de Fase 1 (técnico) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-1-TECNICO.md` |
| Informe de Fase 2 — Zayd-A (ejecutivo) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-2-EJECUTIVO.md` |
| Informe de Fase 2 — Zayd-A (técnico) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-2-TECNICO.md` |
| Informe de Fase 3 — Zayd-A (ejecutivo) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-3-EJECUTIVO.md` |
| Informe de Fase 3 — Zayd-A (técnico) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-3-TECNICO.md` |
| Informe de Fase 4 — Zayd-A (ejecutivo) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-4-EJECUTIVO.md` |
| Informe de Fase 4 — Zayd-A (técnico) | `~/workspace/your_files/sentinel-pro/INFORME-FASE-4-TECNICO.md` |
| Implementación Fases 1–4 (código + pruebas) | `~/workspace/your_files/sentinel-pro/implementacion/` |
| Manifiesto de herramientas (motores verificados) | `~/workspace/your_files/sentinel-pro/implementacion/MANIFIESTO-HERRAMIENTAS.md` |
| Registro de correcciones (Fase 0 + DC-01) | `~/workspace/your_files/sentinel-pro/REGISTRO-CORRECCIONES-FASE-0.md` |
| Registro de cambios de diseño (DC-02) | `~/workspace/your_files/sentinel-pro/REGISTRO-CAMBIOS-DISENO.md` |
| Laboratorio LAB-ORACULO-SEG (diseño + Fase 1) | `~/workspace/your_files/laboratorio-ciberseguridad/` |
| Orden maestra de gestión autónoma | `~/workspace/user/files/ORDEN_MAESTRA_MUSE_SENTINEL_PRO.txt` |

---

## 10. Herramientas y versiones verificadas

Versiones de referencia del diseño (verificadas contra el laboratorio; no se asume que sean las más recientes). **Las 5 de Fase 2 están instaladas y operativas en local** (ver `implementacion/MANIFIESTO-HERRAMIENTAS.md` con digests).

| Herramienta | Versión fijada | Licencia | Estado de verificación |
|---|---|---|---|
| YARA-X | 1.25.0 (26 nov 2026) | BSD-3-Clause | REAL — instalado y operativo (detecta webshell BD-01 y clave AWS BD-28 en fixtures) |
| YARA Rules (curada) | Commit fijado | GPL-2.0 | PENDIENTE — curación con commit fijado (Fase 2 usa reglas propias) |
| ClamAV | 1.5.5 (18 nov 2026; corrige 10 CVE altas) | GPL-2.0 | REAL — instalado (compilado desde fuente, PGP verificada) y operativo (EICAR); firmas main v63 / daily v28201 / bytecode v339 |
| Semgrep CE | 1.188.0 (3 dic 2026) | LGPL-2.1 | REAL — instalado y operativo (eval BD-04, clave AWS BD-03) |
| Gitleaks | v8.30.1 (21 mar 2026; corrige CVE-2026-63728) | MIT | REAL — instalado y operativo (0 hallazgos en fixtures: la clave AWS de ejemplo está en su allow-list) |
| Trivy | v0.77.0 (1 dic 2026), fijado por digest | Apache 2.0 | REAL — instalado y operativo; DB de vulnerabilidades descargada 2026-12-04 22:02 UTC y verificada con 4 CVE en lodash 4.17.20 (Fase 2); re-verificado en Fase 4 con 6 CVE (RT-10) |
| Wazuh | 4.14.11 (25 nov 2026); línea 5.0 solo candidata (rc2): no usar | **PENDIENTE de confirmar** (GitHub: `NOASSERTION`; motor AGPLv3) | PENDIENTE — confirmar antes de instalar |
| SecLists | Colección, commit fijado | (según repositorio oficial) | REAL — coincide con el laboratorio |
| zxcvbn | **Sin versión fijada** («fijada en Configuración») | (según librería) | PENDIENTE — fijar antes de la fase 5 |
| Hashcat | **Sin versión fijada** («fijada en Configuración») | (según binario) | PENDIENTE — fijar antes de la fase 5 |
| THC Hydra | **9.9** (4 dic 2026), fijado por digest del tarball `aa0cac97…f0d` | AGPL-3.0 | REAL — instalado y operativo en Fase 4 (DC-02: solo local, solo cuentas de prueba, lista cerrada {http-post-form, ssh}); verificado en vivo contra fixture local |
| Betterleaks (candidata, no adoptada) | v1.9.0 estable (29 sep 2026); v2 en candidata final | MIT (confirmado en el repositorio, 2026-12-04) | PENDIENTE — evaluación controlada propuesta, no sustitución |

---

## 11. Riesgos abiertos

| ID | Riesgo | Gravedad | Estado |
|---|---|---|---|
| SEN-R01 | Uso como proxy de ataques contra terceros | Crítica | Mitigación implementada en la fundación (Fase 1): verificación de propiedad + modelo de autorización DC-01 + AUT obligatoria; cierre completo en fases 2–6 |
| SEN-R02 | Robo de evidencias con secretos | Crítica | Abierto — mitigación diseñada |
| SEN-R03 | Escalada por RBAC mal configurado | Crítica | Mitigación implementada en la fundación (Fase 1): matriz RBAC probada con usuarios sin privilegios |
| SEN-R04 | SSRF desde el motor | Crítica | Mitigación implementada en la fundación (Fase 1): validación SSRF S-1–S-6 sin red real; pruebas SSRF-01–12 en verde |
| SEN-R05 | Ejecución de código malicioso analizado | Crítica | Abierto — mitigación diseñada |
| SEN-R06 | DoS por colas saturadas | Crítica | Mitigación implementada en la fundación (Fase 1): límites de recursos y concurrencia; Wazuh (Fase 6) pendiente |
| SEN-R07 | Credenciales de la propia herramienta expuestas | Alta | Abierto — mitigación diseñada |
| SEN-R08 | Informes con datos sensibles filtrados | Alta | Abierto — mitigación diseñada |
| SEN-R09 | Aprobación fraudulenta o por error | Crítica | Mitigación implementada en la fundación (Fase 1): solo el Propietario aprueba + step-up MFA + interruptor sin reanudación |
| SEN-R10 | Manipulación del registro inmutable | Alta | Mitigación implementada en la fundación (Fase 1): hash encadenado SHA-256 + prueba de manipulación en verde |
| SEN-R11 | Dependencia comprometida | Alta | Abierto — mitigación diseñada |
| SEN-R12 | Sesión robada o sin expiración | Alta | Mitigación implementada en la fundación (Fase 1): control 03 completo (8 h / 30 min / rotación 60 min / revocación); pruebas SES-01–12 en verde |
| SEN-R13 | Falsos negativos presentados como «limpio» | Crítica | Abierto — mitigación diseñada |
| SEN-R14 | Datos de demostración confundidos con reales | Alta | Mitigación implementada en la fundación (Fase 1): rótulo DEMO-SIMULADO y separación de datos |
| SEN-R15 | Acceso desde dispositivo no confiable | Media | Abierto — mitigación diseñada |

**Hallazgos de la auditoría de Fase 0 (16):** Críticos 2 (F0-H01, F0-H02) · Altos 5 (F0-H03 a F0-H07) · Medios 6 (F0-H08 a F0-H13) · Bajos 3 (F0-H14 a F0-H16). Detalle en `INFORME-FASE-0-AUDITORIA-DISENO.md` §4.

**Riesgos nuevos de la Fase 2:**

| ID | Riesgo | Gravedad | Estado |
|---|---|---|---|
| F2-R01 | YARA Rules externa sin curar (solo reglas propias) | Media | PENDIENTE — curación con commit fijado |
| F2-R02 | DB de Trivy caduca 2026-12-05T19:09:31Z | Baja | PENDIENTE — se actualiza sola en el primer escaneo posterior |
| F2-R03 | Falsos negativos presentados como «limpio» (SEN-R13) | Crítica | ABIERTO — los informes nunca afirman limpieza |
| F2-R04 | Secretos detectados por Semgrep/YARA-X no entran en el registro de secretos | Media | PENDIENTE — poblar desde esos parsers |
| F2-R05 | Duplicación de evidencias/eventos por doble ejecución de YARA-X en el flujo A | Baja | PENDIENTE — deduplicar por (hallazgo, herramienta, regla) |

**Riesgos nuevos de la Fase 4:**

| ID | Riesgo | Gravedad | Estado |
|---|---|---|---|
| F4-R01 | Falso «Resiste» de Hydra por ruta relativa del diccionario (el subproceso corre en cwd temporal) | Media | **REAL — detectado en el humo (HYD-2026-001, 0,01 s) y corregido** (`Path.resolve()` en `hydra.py`); re-ejecutado del humo COMPLETADO 2026-12-05 (HUMO FASE 4 OK) |
| F4-R02 | Regex de parseo de la salida de Hydra casa con `/login:` del campo `misc:` antes que con el `login:` real | Baja | **REAL — detectado en pruebas y corregido** (regex anclado a `login:` precedido por espacio) |
| F4-R03 | La AUT se consume al completar la primera prueba RT; enviar pruebas de una en una bloquea las siguientes | Baja | **REAL — detectado en el humo y documentado**: las pruebas de una solicitud se envían todas primero y luego se ejecutan (igual que los flujos Blue Team) |
| F4-R04 | DB de Trivy caduca 2026-12-05T19:09:31Z (igual que F2-R02) | Baja | PENDIENTE — se actualiza sola en el primer escaneo posterior |
| F4-R05 | El límite de ritmo de Hydra no frena en pared: `-w` es el tiempo máximo de espera de respuesta, no una pausa entre intentos (la pausa es `-W`; `-c` por intento global). Ritmo efectivo observado ~467/min frente al tope configurado de 60/min | Media | **REAL — detectado en la verificación final 2026-12-05** (HYD-2026-001: 20 intentos en 2,57 s; `hydra -h` confirma la semántica de `-w`/`-W`/`-c`). **CORREGIDO 2026-12-05** (orden maestra V-01): `-t 1 -c N` (N=ceil(60/límite)), pre-check que bloquea si no se garantiza, ritmo efectivo registrado; humo 20 intentos en 33,77 s, ritmo efectivo 31,98/min ≤ 60/min; 5 pruebas de regresión; suite 209 OK. Ver `INFORME-CORRECCION-V01.md` |

---

## 12. Próximo paso permitido

1. La **Fase 4 (Red Team controlado)** fue autorizada 2026-12-04 18:26 y completada 2026-12-05. El propietario autoriza (o no) la **Fase 5 (Password Lab)**, por escrito, fase por fase. Autorizar la Fase 5 no autoriza las fases 6–7.
2. El propietario decide sobre las decisiones pendientes (§6, puntos 1–7 y 10): licencia de Wazuh, versiones de zxcvbn/Hashcat, lista A inicial, lista de marcas de sospecha, evaluación Betterleaks, máquina dedicada de Wazuh (Fase 6), registro del primer activo y renombre de la carpeta a Zayd-A.
3. La Fase 5 requiere autorización expresa; la auditoría de ORACULOTIPS sigue sin autorización.
4. Decisiones DC-04 pendientes del propietario: curación YARA Rules; renovación DB Trivy (caduca 2026-12-05 19:09:31Z); evaluación Betterleaks; licencia Wazuh; lista A; primer activo real; desviación de Incidentes en la maqueta; deriva `sentinel-` en el código; renombre de la carpeta a Zayd-A. Ver `CLASIFICACION-RESTRICCIONES-DC-04.md` §8. (La Fase 4, autorizada 2026-12-04 18:26, ya está fusionada en las tablas de este archivo.)

**No interpretar el silencio, la recepción de este informe o una orden de investigación como permiso para ejecutar acciones de riesgo.**

---

## 13. Directrices de autonomía (DC-04)

Revisión de autonomía del 2026-12-04 17:43 (orden de actualización del
Propietario). Detalle completo en `CLASIFICACION-RESTRICCIONES-DC-04.md`;
orden normativa consolidada en `ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md`.

**Autonomía concedida (dentro de una fase autorizada):** decisiones técnicas
ordinarias sin preguntar por cada decisión menor — elegir entre herramientas
ya verificadas, corregir errores de arquitectura y documentación, reorganizar
archivos del proyecto, optimizar código, crear pruebas y documentación,
resolver dependencias, actualizar versiones por CVE (con digest y licencia
registrados), usar YARA Rules con commit fijado validada contra fixtures,
renovar verificación de activos propios, preparar en paralelo la siguiente
fase.

**No concedido (punto 4 rechazado):** las acciones que afecten servicios
externos, datos reales, terceros, infraestructura de producción o generen
gastos **sí** requieren autorización específica previa, una por una. La
autonomía ampliada aplica **solo dentro del alcance autorizado**; fuera de él
no hay intervención, ni siquiera «como acto educativo».

**Restricciones eliminadas:** 11 (categorías 1 y 2 de la clasificación).
**Controles conservados:** 53 (categorías 3 y 4).

---

*Fin de MASTER-PROGRESS. Actualizado al terminar la Fase 4 (2026-12-05). Fase 4 completada: Hydra v9.9 instalado y verificado, 204 pruebas en verde, humo CLI 11/11 pruebas (re-ejecutado tras corrección, COMPLETADO 2026-12-05, HUMO FASE 4 OK; verificación final COMPLETADA 2026-12-05, 5/5 criterios, hallazgo V-01 documentado y corregido 2026-12-05, INFORME-CORRECCION-V01.md). Incluye el renombre a Zayd-A (2026-12-04 17:16), la autorización de Fase 4 (18:26) y de Hydra (18:30), y la revisión de autonomía DC-04 (17:43, punto 4 rechazado).*



