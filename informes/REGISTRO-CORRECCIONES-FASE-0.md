# Registro de correcciones — Fase 0 de Zayd-A

**Fecha de aplicación:** 2026-12-04
**Autorización:** Lemir, 2026-12-04 14:44 («Sí, corrige y empieza Fase 1»): H01 solo el Propietario aprueba; H02 vale la numeración de su ORDEN MAESTRA (Fase 1 = Fundación y seguridad); los 4 controles pendientes quedan APROBADOS como diseñados.
**Informe de auditoría:** `INFORME-FASE-0-AUDITORIA-DISENO.md` (16 hallazgos F0-H01–F0-H16, 2026-12-04 14:41).
**Alcance de este registro:** los 15 documentos de diseño (`01`–`15`), `INFORME-Zayd-A.md` y la maqueta (`~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html` + `maqueta/README.md`).
**No implementado:** solo diseño y documentación. No se tocó la copia forense en `laboratorio-ciberseguridad/evidencia/`. No se accedió a GitHub, Vercel ni Supabase. No se almacenaron secretos (solo marcadores `<TOKEN>`).

## 0. Copia de seguridad (Paso 0, antes de tocar nada)

- **Ubicación:** `~/workspace/your_files/sentinel-pro/diseno-original-fase0/`
- **Contenido:** los 15 documentos + `INFORME-Zayd-A.md` (16 archivos, 5.141 líneas en total: 5.035 de los 15 documentos + 106 del informe de cierre).
- **Verificación:** `cmp` OK en los 16 archivos en el momento de la copia; sha256 idénticos a los originales. Verificación posterior a las correcciones: `sha256sum diseno-original-fase0/INFORME-Zayd-A.md` = `52643d34521a90514d820d5a382527787bf849593e942e62a709f124570aca9a` (el hash registrado en el momento de la copia); marcas de tiempo de la copia: 2026-12-04 19:45 (hora del sistema), sin modificaciones posteriores. **La copia no debe tocarse.**
- **Líneas tras las correcciones:** 5.363 líneas en los 15 documentos (+328 líneas: tabla de correspondencia de fases, entidad Sesión, tabla de trazabilidad R/L → SEN-R, tablas de correspondencia APR↔AUT↔AUD, notas de corrección).

---

## Corrección 1 — F0-H01: solo el Propietario aprueba, deniega y revoca

**Motivo:** el informe (§4, F0-H01) encontró que `10-diseno-aprobacion.md` §9 decía que el Administrador también puede autorizar, en contradicción con los docs 01, 03 y 12; y que «aprobación de mayor nivel» (docs 05, 07, 14) no estaba definido en ningún documento.
**Evidencia del informe:** «unificar en **solo el Propietario aprueba, deniega y revoca** (la regla de los docs 01, 03 y 12), y corregir `10-…` §9».

| Documento | Cambio |
|---|---|
| `10-diseno-aprobacion.md` §9 | Tabla de roles reescrita al conjunto A; el Administrador **no** autoriza, deniega ni revoca; columna «Puede solicitar/lanzar pruebas» añadida. Definición: ««Aprobación de mayor nivel» significa el Propietario». |
| `05-diseno-attack-surface.md` §8, §11 | «Aprobación de mayor nivel» → «autorización expresa del Propietario»; nota de definición añadida en §8. |
| `07-diseno-red-team.md` §4, §5 (RT-03, RT-04, RT-11), §6, §8 | Todas las menciones de «aprobación de mayor nivel» → «autorización expresa del Propietario»; §6 define el término. |
| `14-plan-implementacion.md` | Reescrito íntegramente con la numeración canónica (ver corrección 2); «aprobación de mayor nivel» definida como el Propietario donde aparecía. |
| `INFORME-Zayd-A.md` §2.6 | «Autorización de mayor nivel» → «autorización expresa del Propietario». |
| `15-matriz-riesgos-seguridad.md` | Sin cambios de fondo por F0-H01 (SEN-R03 ya citaba la separación de funciones); roles unificados en la corrección 4. |

**Estado:** aplicada.

## Corrección 2 — F0-H02: numeración de fases canónica (ORDEN MAESTRA)

**Motivo:** el informe (§4, F0-H02) encontró dos numeraciones en conflicto: la de la orden del propietario y la del plan original (fase 0 = Fundación, fase 7 = Wazuh continuo). Sin una tabla de correspondencia, ninguna autorización de fase era válida por ambigüedad.
**Evidencia del informe:** «mantener la numeración de la **orden** como canónica (es la orden del propietario) y reescribir el doc 14».

| Documento | Cambio |
|---|---|
| `14-plan-implementacion.md` | **Reescrito íntegramente (539 líneas).** Numeración canónica: Fase 0 Auditoría y preparación (COMPLETADA 2026-12-04), Fase 1 Fundación y seguridad (antiguas 0+1 en bloques 1A/1B), Fase 2 Blue Team, Fase 3 Backdoor Hunter, Fase 4 Red Team controlado, Fase 5 Password Lab, Fase 6 Integraciones y centro de control (antiguas 6+7, Wazuh como componente en el bloque 6B), Fase 7 Validación y entrega (NUEVA). §1.1: tabla de correspondencia plan antiguo ↔ numeración canónica. Esfuerzo re-estimado: 27–38 semanas (antes 25–35). §4: frase sobre escaneos precisada (ver corrección 14). |
| `01-arquitectura-tecnica.md` | Referencias de fase actualizadas; Wazuh citado como componente de la Fase 6 del plan (no como fase propia). |
| `03-navegacion-pantallas.md` | Wazuh: fase 2 del laboratorio / componente de la Fase 6 del plan. |
| `08-diseno-blue-team.md` | Wazuh: fase 2 del laboratorio / componente de la Fase 6 del plan. |
| `11-diseno-informes.md` | Referencias de fase actualizadas; Wazuh como componente de la Fase 6. |
| `13-integraciones.md` | Fases del laboratorio distinguidas de las fases del plan; Wazuh como componente de la Fase 6. |
| `15-matriz-riesgos-seguridad.md` | §2, §3.1, §3.3, §3.6, §3.7, §5, §5.1 y §7: todas las referencias de fase a la numeración canónica («Fase 1 del plan», «Fase 2 del plan (Blue Team)», «Fase 6 del plan», «fase 2 del laboratorio» donde corresponde). |
| `INFORME-Zayd-A.md` | §1 (conteos y descripción del doc 14), §2.1, §2.8, §4, §6, §7 (nota de esfuerzo): numeración canónica; «empezando por la fase 0» → «Fase 0 completada, la siguiente es la Fase 1»; «Decidir sobre Wazuh fase 2» → «Wazuh (componente de la Fase 6 del plan)». |

**Convención fijada:** las fases del laboratorio (fase 1 puntual / fase 2 continua) son un eje distinto; se citan siempre como «fase N del laboratorio», nunca como «fase N» a secas.
**Estado:** aplicada.

## Corrección 3 — F0-H03: interruptor de emergencia sin reanudación

**Motivo:** el informe (§4, F0-H03) encontró que `10-…` §3.3 permitía reactivar el interruptor manualmente, en contradicción con §7.3 (sin reanudación; solicitud y autorización nuevas).

| Documento | Cambio |
|---|---|
| `10-diseno-aprobacion.md` §3.3 | Texto unificado con §7.3: sin reanudación; la reanudación exige una solicitud nueva y una autorización nueva. |
| Maqueta (`sentinel-pro-maqueta.html`) | Texto del interruptor actualizado («No se puede desactivar en la misma solicitud»); JS: al activarse, el checkbox queda deshabilitado (`this.disabled = true`) y el registro deja constancia de que la reanudación exige solicitud + autorización nuevas. La rama de desactivación se eliminó. |

**Estado:** aplicada.

## Corrección 4 — F0-H04: taxonomía de roles única (conjunto A)

**Motivo:** el informe (§4, F0-H04) encontró tres conjuntos de roles en juego: conjunto A (Propietario, Administrador, Analista, Verificador, Lector), conjunto B (con «Auditor (solo lectura)» e «Invitado») y la variante «Solo lectura» de `04-…` §4.1. El RBAC no se puede implementar sin un conjunto único.
**Evidencia del informe:** «Invitado» no aparece en ninguno de los documentos 01–09 (0 menciones); «Auditor (solo lectura)» aparece solo en `10-…` §9; «Verificador» 7 veces y «Lector» 9 veces en los docs 01–09.

| Documento | Cambio |
|---|---|
| `10-diseno-aprobacion.md` §9 | Tabla de roles reescrita al conjunto A; eliminados Auditor e Invitado. Definidos qué puede ver el Lector y qué puede hacer el Verificador en cada módulo. |
| `14-plan-implementacion.md` | Roles unificados al conjunto A en todo el plan (entregables y criterios). |
| `04-diseno-dashboard.md` §4.1 | «Solo lectura» → `Lector`. |
| `12-modelo-datos.md` §3.8 | «Solicitar/lanzar pruebas» + definiciones de Lector y Verificador. |
| `15-matriz-riesgos-seguridad.md` §3.3 (SEN-R03) | «(Analista, Auditor, Invitado)» → «(Analista, Verificador, Lector)»; verificación: «Analista intentando autorizar, Verificador intentando solicitar trabajos, Lector intentando ver evidencias». |

**Estado:** aplicada.

## Corrección 5 — F0-H05: los dos verbos, usados siempre igual

**Motivo:** el informe (§4, F0-H05) encontró tres tablas de permisos con verbos distintos para la misma acción. Definición única: *solicitar/lanzar* = acción del usuario (crear el trabajo en la cola); *ejecutar* = acción del sistema (el motor corre la herramienta). Nadie ejecuta directamente una herramienta.

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` §8.2 | Definición única de los dos verbos añadida; «el Analista solicita/lanza trabajos y el sistema los ejecuta». |
| `10-diseno-aprobacion.md` §9 | Tabla de permisos con los verbos unificados. |
| `12-modelo-datos.md` §3.8 | Tabla de permisos con los verbos unificados. |

**Estado:** aplicada.

## Corrección 6 — F0-H06/H07: los 4 controles, aprobados (no reescritos)

**Motivo:** los 4 controles de `controles-pendientes/` (01 SSRF, 02 destinos permitidos, 03 sesiones, 04 límites Wazuh) ya estaban APROBADOS por Lemir el 2026-12-04. No había que reescribirlos; solo verificar que el diseño los referencie correctamente.
**Evidencia:** autorización de Lemir 2026-12-04 14:44 («los 4 controles pendientes quedan APROBADOS como diseñados»).

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` | Referencias a los controles actualizadas a «control aprobado en Fase 0, ver `controles-pendientes/0X`». |
| `12-modelo-datos.md` | Referencias a los controles 02 y 03 actualizadas (ver corrección 8). |
| `15-matriz-riesgos-seguridad.md` §5, §5.1 | §5: las filas de SSRF y destinos permitidos citan ahora los controles 01 y 02 aprobados en Fase 0. §5.1 reescrita: «Controles diseñados y aprobados en Fase 0» (tabla con estado, documento de diseño y fase de implementación de cada uno); la regla «un control pendiente no se implementa» pasa a «un control aprobado se implementa solo en su fase del plan y con la autorización expresa de esa fase». |
| `INFORME-Zayd-A.md` §4, §6 | «4 controles pendientes de diseño detallado» → «diseñados en la Fase 0 y aprobados por el Propietario el 2026-12-04»; en §6, «Aprobar el diseño detallado…» → «ya fueron diseñados y aprobados en la Fase 0; queda autorizar su implementación fase por fase». |

**Estado:** aplicada. Los 4 documentos de control no se modificaron.

## Corrección 7 — F0-H06: inventario de salidas S-1 a S-6

**Motivo:** el informe (§4, F0-H06) encontró que `01-…` §6 y §8.11 no listaban las seis salidas permitidas del ejecutor definidas en el control 01 §2.
**Evidencia:** control 01 §2 — S-1 firmas/CVE, S-2 V-1 HTTP, S-3 V-2 DNS, S-4 despliegue aislado Red Team, S-5 k-anonimato, S-6 npm audit.

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` §6, §8.11 | Las seis salidas permitidas S-1 a S-6 listadas según el control 01 §2. |

**Estado:** aplicada.

## Corrección 8 — F0-H08/F0-H09: entidad Sesión + ampliación de Activo

**Motivo:** el informe (§4, F0-H08/F0-H09) encontró que el modelo de datos no tenía la entidad Sesión del control 03 ni los 8 campos nuevos de Activo del control 02 §3.3.
**Evidencia:** control 03 §2 (Sesión) y control 02 §3.3 (Activo).

| Documento | Cambio |
|---|---|
| `12-modelo-datos.md` §3.3 | Activo ampliado con los 8 campos nuevos del control 02 §3.3 (método de verificación, evidencia, fecha de caducidad 90 días, hash del token, contador de intentos fallidos, etc.). |
| `12-modelo-datos.md` §3.12 | `sesion_id` como clave foránea a Sesión. |
| `12-modelo-datos.md` §3.13 (nueva) | Entidad Sesión completa según el control 03 §2. |
| `12-modelo-datos.md` §3.14 (nueva) | Tabla de correspondencia APR ↔ AUT ↔ AUD con la regla de transición entre los tres objetos (ver corrección 9). |
| `12-modelo-datos.md` §4, §7 | Tabla de estados con Sesión; total de entidades 12 → 13; diagrama ER con la caja Sesión. |

**Discrepancia encontrada (ver Pendientes P-2):** el texto de la tarea decía que el control 03 §2 define **14 campos** para Sesión, pero el control define **13**. Se implementaron los 13 del control; no se inventó un campo 14.
**Estado:** aplicada (con la discrepancia de conteo registrada en P-2).

## Corrección 9 — F0-H08/F0-H09: correspondencia APR ↔ AUT ↔ AUD y trazabilidad R/L → SEN-R

**Motivo:** el informe (§4, F0-H08/F0-H09) encontró que no existía la regla de transición entre los tres objetos de aprobación ni la trazabilidad de los 22 riesgos heredados del laboratorio.

| Documento | Cambio |
|---|---|
| `10-diseno-aprobacion.md` §4.2 (nueva) | Tabla de correspondencia APR ↔ AUT ↔ AUD con la regla de transición entre los tres objetos. §4.1 (diagrama) restaurada tras una edición intermedia que la había consumido (verificado: §4.1 diagrama línea 204, §4.2 correspondencia línea 215). |
| `12-modelo-datos.md` §3.14 (nueva) | Misma tabla de correspondencia APR ↔ AUT ↔ AUD en el modelo de datos. |
| `15-matriz-riesgos-seguridad.md` §3.11 (nueva) | Tabla de trazabilidad para los 22 riesgos del laboratorio (R-01–R-17 + L-01–L-05, leídos de `laboratorio-ciberseguridad/05-matriz-riesgos.md`): 15 heredados (8 directos, 7 parciales) y 7 que no aplican a la plataforma como herramienta (todos ellos riesgos del objetivo auditado, con su detección documentada en la matriz BD o en los procedimientos del laboratorio). Ninguno queda sin clasificar. SEN-R01–SEN-R09 son riesgos propios de la plataforma; SEN-R10–SEN-R15 son los 6 heredados. |

**Estado:** aplicada.

## Corrección 10 — F0-H10: parámetros fijados

**Motivo:** el informe (§4, F0-H10) encontró parámetros «a definir» sin valor: Argon2id; 12 caracteres mínimo; 5 intentos fallidos → bloqueo 15 min; sesión 8 h absoluta / 30 min de inactividad; reintentos de trabajo: 3.
**Valores fijados (del control 03 y del informe):** Argon2id; 12 caracteres mínimo; 5 intentos fallidos → bloqueo de 15 min (10 en 1 h → 1 h + aviso al Propietario); sesión 8 h absoluta / 30 min de inactividad; MFA step-up 15 min; reintentos de trabajo: 3.

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` §8.1, §8.3 | Parámetros fijados (Argon2id, 12 caracteres, 5 → 15 min, 8 h / 30 min, 3 reintentos). |
| `12-modelo-datos.md` §3.7 | Parámetros fijados. |
| `03-navegacion-pantallas.md` | 5 intentos → 15 min. |

**Estado:** aplicada. Verificación final: no queda ningún «a definir» en los docs 01 y 12.

## Corrección 11 — F0-H11: «contra servicios vivos»

**Motivo:** el informe (§4, F0-H11) encontró que «sin escaneo de red activo» podía leerse como una prohibición absoluta, cuando el diseño sí permite escaneos contra la copia aislada / despliegue temporal. La frase correcta es «sin escaneo de red activo **contra servicios vivos**».

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` §8.11 capa 5 | «Sin escaneo de red activo contra servicios vivos». |
| `13-integraciones.md` §7 | Matiz añadido. |
| `INFORME-Zayd-A.md` §2.5 | «Sin escaneo de red activo contra servicios vivos». |
| `07-diseno-red-team.md` §3 | Declaración explícita: las pruebas activas solo se ejecutan contra la copia aislada / despliegue temporal. |

**Estado:** aplicada. Verificación final: todas las apariciones de «sin escaneo de red activo» llevan el matiz.

## Corrección 12 — F0-H12: maqueta

**Motivo:** el informe (§4, F0-H12) encontró 4 desviaciones en la maqueta respecto al diseño: tokens distintos de los del doc 02 §9, insignias separadas DEMO y SIMULADO (el doc 04 §3 exige el texto exacto `DEMO-SIMULADO`; el doc 02 §5.1 escribía `DEMO / SIMULADO`), interruptor de emergencia reversible y ninguna nota de que la maqueta no implementa las puertas del flujo de aprobación.

| Elemento | Cambio |
|---|---|
| Tokens (CSS `:root` y SVG) | Los 10 tokens exactos del doc 02 §9: fondo `#030712`, panel `#071426`, borde `#0E2A44`, texto `#EAF5FF`, tenue `#91A8C0`, verde `#20D69A`, ámbar `#FFB547`, rojo `#FF5268`, cian `#00D9FF`. Los tintes derivados (fondos de estado, etc.) se mantienen como derivados de estos tokens. |
| Insignias | Todas las insignias `DEMO` / `SIMULADO` (HTML y JS generado) pasan al texto único `DEMO-SIMULADO` (34 apariciones). La clase CSS `.tag.sim` se eliminó (sin usos). También se unificaron los sufijos `(DEMO)` → `(DEMO-SIMULADO)`, los nombres de descarga (`sentinel-pro-informe-DEMO-SIMULADO.json/.pdf`) y el aviso `DEMO_NOTICE`. |
| Interruptor de emergencia | Sin reversión: al activarse, el checkbox queda deshabilitado (`this.disabled = true`); el registro deja constancia de que la reanudación exige una solicitud nueva y una autorización nueva. Texto actualizado en la vista de Aprobaciones. |
| Nota visible | Banner superior: «La maqueta no implementa las puertas del flujo de aprobación: aprobar o cancelar aquí es solo una simulación sin efecto; en la plataforma real cada acción exige su paso de aprobación, su registro y su autorización expresa». |
| `maqueta/README.md` | Actualizado: insignia única, tokens exactos, interruptor sin reversión, nota de puertas, y aviso de re-exportación pendiente (ver P-3). |
| `02-diseno-visual.md` §1, §5.1, §5.2, §5.3, §9 | Texto de insignia unificado a `DEMO-SIMULADO` (corrección del lado del diseño, más allá de la maqueta). |

**Estado:** aplicada en el archivo HTML. **Pendiente P-3:** el artefacto web (slug `sentinel-pro-maqueta`) debe re-exportarse desde el HTML corregido.

## Corrección 13 — F0-H13: licencia de Wazuh y versiones de zxcvbn / Hashcat

**Motivo:** el informe (§4, F0-H13) exigía confirmar la licencia de Wazuh en la documentación oficial y fijar las versiones de zxcvbn y Hashcat (con digest cuando corresponda). Verificado con `browser.search` el 2026-12-04, sin instalar nada.

**Fuentes oficiales consultadas:**
- Wazuh: `documentation.wazuh.com` — licencia GPLv2 (servidor/agente), AGPLv3 (motor `src/engine/`), Apache 2.0 (indexer/dashboard). Debe re-confirmarse el archivo LICENSE en el tag exacto 4.14.11 antes de instalar.
- zxcvbn 4.4.2 (Dropbox, npm, MIT, estable desde feb 2017); integridad desde `registry.npmjs.org`: `sha512-Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==`, shasum `28ec17cf09743edcab056ddd8b1b06262cc73c30`.
- Hashcat v8.1.0 (2026-11-30, `hashcat.net` oficial), MIT. **No hay digest SHA-256 en la página oficial de descarga** — solo firma PGP (huella `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`).

| Documento | Cambio |
|---|---|
| `13-integraciones.md` | Licencia de Wazuh confirmada (GPLv2/AGPLv3/Apache 2.0, con la obligación de re-confirmar el LICENSE en el tag 4.14.11); zxcvbn 4.4.2 y Hashcat v8.1.0 fijados con sus digests/huellas; YARA Rules «commit fijado»; fases del laboratorio distinguidas; «contra servicios vivos». |

**Estado:** aplicada, con un pendiente (P-1: digest SHA-256 de Hashcat, que no existe en la fuente oficial y debe registrarse en el manifiesto de herramientas en el momento de la descarga).

## Corrección 14 — F0-H14–F0-H16: editoriales

**Motivo:** el informe (§4, F0-H14–F0-H16) encontró: el PDF sin hash del JSON correspondiente; «rama master» en vez de «commit fijado»; nombres de los 9 pasos distintos entre `01-…` §3.5 y `10-…` §2; falta el máximo de 60 minutos por prueba; frase imprecisa en `14-…` §4 sobre escaneos sobre copia forense.

| Documento | Cambio |
|---|---|
| `11-diseno-informes.md` §4.1, §4.3, §5.1 | El PDF incluye el `integrity_sha256` del JSON correspondiente. |
| `09-diseno-backdoor-hunter.md` §2 | «Rama master» → «commit fijado» (YARA Rules). |
| `13-integraciones.md` §2, §3.2 | «Commit fijado» confirmado para YARA Rules. |
| `01-arquitectura-tecnica.md` §3.5 | Los 9 nombres de paso unificados con `10-diseno-aprobacion.md` §2. |
| `10-diseno-aprobacion.md` §7.2 | Máximo de 60 minutos por prueba citado (ver `05-diseno-attack-surface.md` §8); si se supera, la prueba se detiene y se registra como `INTERRUMPIDA POR TIEMPO`. |
| `14-plan-implementacion.md` §4 | Frase precisada: la ingesta de la copia forense requiere autorización del Propietario; el análisis estático de la copia ya ingestada no requiere aprobación de ejecución activa. |

**Estado:** aplicada.

---

## Documentos sin cambios

| Documento | Motivo |
|---|---|
| `06-diseno-password-lab.md` | Sin cambios: no tiene referencias de fase, ni taxonomía de roles, ni parámetros sin fijar. Sus versiones (zxcvbn/Hashcat) se fijaron en el doc 13, no aquí. |

---

## Archivos modificados (resumen)

| Archivo | Líneas antes → después |
|---|---|
| `01-arquitectura-tecnica.md` | 418 → 432 |
| `02-diseno-visual.md` | 249 → 255 |
| `03-navegacion-pantallas.md` | 261 → 269 |
| `04-diseno-dashboard.md` | 310 → 317 |
| `05-diseno-attack-surface.md` | 288 → 297 |
| `06-diseno-password-lab.md` | 272 → 272 (sin cambios) |
| `07-diseno-red-team.md` | 250 → 259 |
| `08-diseno-blue-team.md` | 246 → 252 |
| `09-diseno-backdoor-hunter.md` | 428 → 435 |
| `10-diseno-aprobacion.md` | 421 → 453 |
| `11-diseno-informes.md` | 416 → 423 |
| `12-modelo-datos.md` | 456 → 532 |
| `13-integraciones.md` | 315 → 324 |
| `14-plan-implementacion.md` | 443 → 539 (reescrito íntegramente) |
| `15-matriz-riesgos-seguridad.md` | 262 → 304 |
| `INFORME-Zayd-A.md` | 106 → 116 (conteos y fases actualizados) |
| `sentinel-pro-maqueta.html` | 955 líneas; 70.510 → 71.063 bytes |
| `maqueta/README.md` | Actualizado (F0-H12) |

**Total:** 5.035 → 5.363 líneas en los 15 documentos.
**Nota al pie:** al final de cada documento modificado se añadió la nota «Correcciones aplicadas (Fase 0, 2026-12-04): F0-Hxx — descripción breve».

---

## Verificación final (2026-12-04)

- «mayor nivel»: solo en las frases de definición (docs 05 §8, 07 §6, 10 §9) y en las notas al pie que describen la corrección; ninguna aparición operativa restante.
- «Auditor (solo lectura)» / «Invitado» como rol: solo en la nota al pie del doc 10 (describe lo eliminado) y en el informe de auditoría.
- «rama master»: solo en notas al pie (docs 09, 13) y en el informe de auditoría.
- «control pendiente» / «pendiente de diseño»: solo en la nota al pie del doc 15 (describe la sustitución).
- «varios intentos» / «número fijo»: solo en el informe de auditoría (evidencia original).
- «DEMO / SIMULADO»: solo en la nota al pie del doc 02 y en el informe de auditoría; la maqueta tiene 34 apariciones de `DEMO-SIMULADO` y 0 de los textos antiguos.
- «fase N del plan» en minúscula: 0 en los documentos de diseño (solo en el informe de auditoría, que usa la numeración antigua en sus recomendaciones, y en dos archivos de seguimiento de la Fase 0 — ver P-4/P-5).
- «sin escaneo de red activo»: todas las apariciones llevan «contra servicios vivos».
- «a definir»: 0 en los docs 01 y 12.
- Tokens antiguos de la maqueta (`#060a12`, `#2ee06f`, `#ff4d5e`, etc.): 0 apariciones.
- Copia de seguridad: intacta (sha256 del informe verificado, marcas de tiempo 2026-12-04 19:45).

---

## Pendientes (con motivo)

### P-1 — Digest SHA-256 de Hashcat (F0-H13)
**Motivo:** la página oficial de descarga de Hashcat v8.1.0 (`hashcat.net`) no publica ningún digest SHA-256; solo firma PGP (huella `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`). No se inventó ningún digest.
**Qué falta:** registrar el digest en el manifiesto de herramientas en el momento de la descarga (antes de instalar, en la Fase 5 del plan). La versión (v8.1.0) y la huella PGP sí quedaron fijadas en el doc 13.

### P-2 — Conteo de campos de Sesión: 13, no 14 (F0-H08)
**Motivo:** el texto de la tarea decía que el control 03 §2 define 14 campos para la entidad Sesión, pero el control define **13**. El doc 12 §3.13 implementa los 13 del control; no se inventó un campo 14.
**Qué falta:** que Lemir (o el autor del control 03) confirme si falta un campo 14 o si el número de la tarea era erróneo. No bloquea el diseño: los 13 campos cubren la sesión (8 h absoluta / 30 min de inactividad, revocación, MFA step-up).

### P-3 — Re-exportar el artefacto web de la maqueta (F0-H12)
**Motivo:** este subagente no tiene herramientas de artefactos; el archivo HTML se corrigió directamente, pero el artefacto web publicado (slug `sentinel-pro-maqueta`) sigue siendo la versión anterior.
**Qué falta:** que el agente principal re-exporte el artefacto desde `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html`. Queda constancia en `maqueta/README.md` y en el informe de cierre.

### P-4 — `MASTER-PROGRESS.md`: restos de la numeración antigua (fuera de alcance)
**Motivo:** `MASTER-PROGRESS.md` es un archivo de seguimiento de la Fase 0, no uno de los 15 documentos de diseño. Su línea 160 dice «Commit fijado (rama master)» (paréntesis histórico sobre la redacción original) y su línea 95 dice «fase 7 del plan» (numeración antigua). No se modificó porque el alcance de la tarea eran los 15 documentos + informe de cierre + maqueta.
**Qué falta:** decisión de Lemir o del agente principal sobre si actualizar ese archivo de seguimiento (o dejarlo como registro histórico de la Fase 0).

### P-5 — `evaluacion-betterleaks-gitleaks.md`: «fase 2 del plan» (fuera de alcance)
**Motivo:** documento de evaluación de la Fase 0, no documento de diseño. Menciona «la fase 2 del plan» con la numeración antigua (líneas 22 y 167). No se modificó por el mismo motivo que P-4.
**Qué falta:** misma decisión que P-4.

---

## Cambio DC-01 — Modelo de autorización (decisión del propietario, 2026-12-04 15:06)

**Motivo:** Lemir probará también sitios de amigos y proyectos de la escuela
(proyecto educativo, no comercial). La verificación de propiedad estricta no
le sirve para esos activos.
**Decisión:** la verificación de propiedad se sustituye por un **modelo de
autorización con dos vías**: (a) activo propio, con verificación de propiedad
V-1/V-2/V-3 como estaba diseñada; (b) activo de tercero (amigos, escuela),
con un **Registro de Autorización** documentado ANTES de cualquier prueba
activa (quién autoriza, relación con el activo —dueño/admin/profesor—,
contacto si lo hay, alcance autorizado, fecha y vencimiento). Sin un registro
válido y vigente, NO hay pruebas activas contra ese activo. El sistema de
aprobación en 9 pasos sigue obligatorio y solo el Propietario aprueba.

| Documento | Cambio |
|---|---|
| `05-diseno-attack-surface.md` §10.5 | Sección nueva: activos de terceros con autorización documentada; el bloqueo de §10.2 se aplica sin registro válido y vigente; con él, se exigen las dos autorizaciones. |
| `10-diseno-aprobacion.md` §1, §8 | «Sin prueba de propiedad no hay registro» → «Sin prueba de propiedad ni registro de autorización no hay registro»; fila de excluidos actualizada (DC-01). |
| `12-modelo-datos.md` §3.1, §3.15, §7 | Activo gana el campo `origen` (`PROPIO` / `TERCERO`) y la regla actualizada; entidad nueva **RegistroAutorizacion** (12 campos, con hash de integridad); total de entidades 13 → 14. |
| `controles-pendientes/02-control-destinos-permitidos.md` §3.2.8, §7 | Regla 8 nueva (activos de terceros) y sección DC-01. |
| `implementacion/` (Fase 1) | Gestión de registros de autorización (crear, consultar, revocar, expiración) + enforcement en la cola de trabajos: activo propio → basta la AUT vigente; activo de tercero → AUT vigente **y** registro válido y vigente. Verificación de propiedad para activos propios sin cambios. |

**Conflictos con las 14 correcciones de Fase 0 (revisados):**
- **Conflicto real, resuelto a favor de DC-01:** la regla «solo se auditan
  activos propios y registrados» (doc 12 §3.1) y «Zayd-A no audita
  activos de terceros» (doc 10 §1, doc 05 §10) quedan **sustituidas** por el
  modelo de dos vías. Es una decisión expresa del propietario (2026-12-04
  15:06) posterior a la Fase 0, y se aplica la versión que preserva la
  autorización previa obligatoria: para un activo de tercero se exigen
  **dos** autorizaciones (AUT interna + registro del tercero), es decir, un
  control más estricto que el anterior, no más laxo.
- **Sin conflicto:** F0-H01 (solo el Propietario aprueba/deniega/revoca) se
  mantiene íntegro — el registro de autorización lo crea solo el Propietario
  y no sustituye a la AUT; F0-H02 (numeración canónica), F0-H03 (interruptor
  sin reanudación), F0-H04/F0-H05 (roles y verbos) y los controles 01, 03 y
  04 no se ven afectados. El control 02 se amplía (regla 8), no se contradice.
- La copia de seguridad `diseno-original-fase0/` **no se toca**.

**Estado:** aplicada (diseño + implementación de Fase 1).

---

*Fin del registro. Solo diseño y documentación. Sin implementación, sin hallazgos reales.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
