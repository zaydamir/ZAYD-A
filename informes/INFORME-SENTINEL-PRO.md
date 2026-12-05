# INFORME — Zayd-A (diseño completo)

**Orden maestra:** Lemir, 2026-12-04 13:55 — Prioridad Alta
**Proyecto:** Zayd-A — Plataforma independiente de ciberseguridad Red Team / Blue Team
**Modalidad:** SOLO diseño y especificación. Sin implementación ni ejecución.
**Fecha de entrega del diseño:** 2026-12-04
**Estado:** DISEÑO ENTREGADO — Implementación y auditoría NO autorizadas. Siguiente etapa requiere autorización expresa de Lemir.

---

## 1. Qué se entregó

15 documentos (5.363 líneas tras las correcciones de la Fase 0; 5.035 en la entrega original) en `~/workspace/your_files/sentinel-pro/` + maqueta navegable:

| # | Archivo | Líneas | Contenido |
|---|---|---|---|
| 1 | `01-arquitectura-tecnica.md` | 432 | Arquitectura modular en 9 subsistemas, separación total con el objetivo, seguridad propia |
| 2 | `02-diseno-visual.md` | 255 | Identidad, paleta, tipografía, componentes, estados, responsive, accesibilidad |
| 3 | `03-navegacion-pantallas.md` | 269 | Mapa completo de 10 pantallas + login, rutas, móvil vs escritorio |
| 4 | `04-diseno-dashboard.md` | 317 | Dashboard: KPIs, gráficos, hallazgos, aprobaciones, motores, estados REAL/DEMO/PENDIENTE |
| 5 | `05-diseno-attack-surface.md` | 297 | Registro de activos, verificación de propiedad (V-1/V-2/V-3), alcance, exclusiones, límites |
| 6 | `06-diseno-password-lab.md` | 272 | Diccionarios, auditoría de hashes de prueba, resultados, reglas obligatorias |
| 7 | `07-diseno-red-team.md` | 259 | 11 categorías RT-01 a RT-11, pruebas bloqueadas por defecto, prohibiciones |
| 8 | `08-diseno-blue-team.md` | 252 | 11 funciones, procedimientos A–E del laboratorio, línea de tiempo de incidentes |
| 9 | `09-diseno-backdoor-hunter.md` | 435 | Matriz BD-01 a BD-30, doble técnica, cuarentena sin ejecución, sin borrado automático |
| 10 | `10-diseno-aprobacion.md` | 453 | Sistema de aprobación en 9 pasos, alcance exacto, emergencia, roles |
| 11 | `11-diseno-informes.md` | 423 | Informes PDF/JSON, hallazgo de 21 campos, etiquetado obligatorio |
| 12 | `12-modelo-datos.md` | 532 | 13 entidades (con Sesión), relaciones, estados, reglas duras, retención |
| 13 | `13-integraciones.md` | 324 | 10 integraciones, normalización a Hallazgo/Evidencia, orden por fase |
| 14 | `14-plan-implementacion.md` | 539 | 8 fases (0–7, numeración canónica de la ORDEN MAESTRA), 27–38 semanas estimadas, autorizaciones por fase |
| 15 | `15-matriz-riesgos-seguridad.md` | 304 | 15 riesgos del propio Zayd-A (SEN-R01 a SEN-R15), mitigaciones, trazabilidad de los 22 riesgos del laboratorio |
| — | `INFORME-Zayd-A.md` | — | Este documento de cierre |
| — | `maqueta/README.md` | — | Nota de la maqueta |

**Maqueta navegable:**
- Artefacto web estático (slug `sentinel-pro-maqueta`): 10 pantallas, flujo de aprobación funcional, interruptor de emergencia, evaluador de fortaleza de contraseñas, descarga de informe JSON de demostración.
- Archivo HTML autocontenido (71 KB): `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html` — se abre en cualquier navegador sin servidor ni instalación.
- Maqueta corregida en la Fase 0 (F0-H12): tokens exactos del doc 02, insignia única `DEMO-SIMULADO`, interruptor de emergencia sin reversión y nota visible de que no implementa las puertas del flujo de aprobación. **El artefacto web (slug `sentinel-pro-maqueta`) debe re-exportarse desde el HTML corregido** (`~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html`).
- Salvedades: la descarga JSON usa Blob estándar (no confirmada visualmente en la sesión de prueba); la barra inferior móvil es deslizable horizontalmente para alcanzar las 10 secciones (patrón elegido, la página no se desborda).

---

## 2. Decisiones de diseño

1. **El laboratorio es la base, no se rehízo.** Zayd-A operacionaliza LAB-ORACULO-SEG: mismas herramientas con mismas versiones y veredictos (YARA-X 1.25.0 motor de firmas, YARA Rules curada, ClamAV ≥1.5.5, Semgrep CE 1.188.0, Gitleaks v8.30.1, Trivy v0.77.0 por digest, Wazuh 4.14.11, fase 2 del laboratorio; componente de la Fase 6 del plan), misma matriz BD-01–BD-30, mismos procedimientos A–E, misma plantilla de evidencias y mismo protocolo de verificación.
2. **La aprobación va antes que cualquier capacidad de prueba.** El sistema de aprobación (9 pasos, alcance exacto prueba + activo + ventana, sin «aceptar todo», MFA obligatorio para autorizar, separación de funciones) es la primera fase del plan; nada se ejecuta sin autorización expresa y acotada.
3. **Veracidad como regla de producto.** Tres marcas excluyentes y siempre visibles junto al dato: `REAL` (verde), `DEMO-SIMULADO` (ámbar), `PENDIENTE` (tenue). Un DEMO nunca se convierte en REAL; un REAL obsoleto vuelve a PENDIENTE; un valor pendiente se muestra como `—`, nunca como `0`.
4. **Doble técnica por hallazgo.** Ninguna herramienta decide sola; cada hallazgo confirmado exige dos técnicas independientes + revisión manual + ficha completa (evidencia, ubicación, fecha, hash SHA-256, gravedad, confianza, impacto, procedimiento).
5. **Anti-proxy en 8 capas.** El motor no puede usarse para atacar terceros: allowlist de dominios autorizados con verificación de propiedad, sin reenvío arbitrario, sin credenciales de terceros, solo copias locales, sin escaneo de red activo contra servicios vivos, autorización acotada con ventana, registro inmutable y RBAC.
6. **Lo peligroso, bloqueado por defecto.** Pruebas que alteran datos, afectan disponibilidad, crean persistencia o comprometen cuentas: bloqueadas; su desbloqueo exige autorización expresa del Propietario + registro + plan de eliminación. Fuerza bruta contra cuentas reales, extracción de contraseñas y explotación indiscriminada: prohibidas y no desbloqueables. Ningún archivo sospechoso se elimina automáticamente.
7. **Password Lab con reglas no desactivables.** Hashes solo locales y expresamente autorizados; sin diccionarios contra logins reales; sin texto plano; sin secretos recuperados visibles; sin bases robadas. Herramientas: SecLists, zxcvbn, Hashcat (solo resistencia de hashes), marco NIST SP 800-63B.
8. **El plan es denegable por fases.** 8 fases (27–38 semanas en orden de magnitud, numeración canónica de la ORDEN MAESTRA: Fase 0 Auditoría y preparación, Fase 1 Fundación y seguridad, Fase 2 Blue Team, Fase 3 Backdoor Hunter, Fase 4 Red Team, Fase 5 Password Lab, Fase 6 Integraciones y centro de control, Fase 7 Validación y entrega); cada fase tiene su propia autorización — autorizar una no autoriza la siguiente. Red Team (Fase 4) puede omitirse sin romper la plataforma; Wazuh es componente de la Fase 6, en máquina dedicada; la fase final es la Fase 7 (Validación y entrega).
9. **Identidad visual única.** Tema oscuro: fondo negro azulado `#030712`, paneles `#071426`, borde `#0E2A44`, texto `#EAF5FF`/`#91A8C0`, verde `#20D69A`, ámbar `#FFB547`, rojo `#FF5268`, cian `#00D9FF` como único acento de interacción. Tipografía de sistema + monoespaciada para datos/hashes/IDs. Móvil primero, accesibilidad AA.

---

## 3. Reutilización del laboratorio

| Material del laboratorio | Dónde se reutiliza en Zayd-A |
|---|---|
| Inventario de 7 herramientas (versiones, licencias, límites) | Docs 08, 13; motores del Dashboard (04) |
| Matriz BD-01–BD-30 | Doc 09 (Backdoor Hunter) |
| Procedimientos A–E | Doc 08 (flujos de Blue Team) |
| Plantilla de evidencias (EVID-XXX) | Docs 09, 11, 12 |
| Plan de corrección R-01–R-08 | Docs 09, 11 |
| Protocolo de verificación | Docs 09, 11 |
| Plantilla de informe final | Doc 11 (ampliada) |
| Matriz de riesgos del laboratorio | Doc 15 (6 riesgos heredados) |
| Copia forense Fase 1 (repo `zaydamir/oraculo`, HEAD `9c4918c2`) | Solo como contexto: el primer activo candidato, sin tocarlo |

---

## 4. Limitaciones principales (declaradas)

- Este diseño no prueba que ningún sitio esté limpio ni que Zayd-A funcione: no hay código, no hay ejecución, no hay datos reales. La maqueta muestra datos simulados rotulados.
- Los 4 controles (bloqueo SSRF en el ejecutor, lista de destinos permitidos, expiración/revocación de sesiones, medición de recursos Wazuh) se diseñaron en la Fase 0 y fueron **aprobados por el Propietario el 2026-12-04** (`controles-pendientes/01–04`). Su implementación requiere la autorización expresa de la fase del plan que corresponda; ningún control se implementa sin su diseño aprobado.
- Semgrep CE no analiza entre archivos; Gitleaks no recibe nuevas reglas; las firmas no detectan puertas traseras a medida sin firma (límites heredados del laboratorio).
- La verificación de propiedad por confirmación manual (V-3) exige doble responsable humano; el laboratorio no la automatiza.
- Las estimaciones de esfuerzo (27–38 semanas, numeración canónica) son órdenes de magnitud, no compromisos de fecha.

---

## 5. Reglas de ejecución cumplidas

- Solo diseño y documentación: nada implementado, instalado, ejecutado ni desplegado; sin conexión a Vercel, Supabase ni GitHub (salvo lectura pública de repositorios de herramientas para el Password Lab).
- No se realizó ninguna prueba contra ORACULOTIPS; no se clonó ni modificó su repositorio; la copia forense de la Fase 1 no se tocó.
- Sin credenciales reales en ningún documento (solo marcadores `<TOKEN>` y muestras ficticias redactadas; verificado por búsqueda de patrones de secretos en los 15 documentos: sin coincidencias).
- Sin vulnerabilidades ni hallazgos reales inventados: todos los ejemplos van marcados EJEMPLO o DEMO/SIMULADO.
- Sin contratación de servicios ni licencias.

---

## 6. Lo que queda pendiente de autorización

1. **Implementación de Zayd-A** (plan de 8 fases canónicas, doc 14): **NO autorizada.** Cada fase requiere su propia autorización expresa. La Fase 0 (Auditoría y preparación) está completada; la siguiente es la Fase 1 (Fundación y seguridad).
2. **Auditoría de ORACULOTIPS con Zayd-A o con el laboratorio:** **NO autorizada.**
3. **Decisiones que solo Lemir puede tomar:**
   - Autorizar (o no) cada fase de implementación, empezando por la Fase 1 (Fundación y seguridad).
   - Registrar el primer activo (ORACULOTIPS) y completar su verificación de propiedad.
   - Decidir sobre Wazuh (componente de la Fase 6 del plan, máquina dedicada).
   - Los 4 controles del doc 15 ya fueron diseñados y aprobados en la Fase 0 (2026-12-04); queda autorizar su implementación fase por fase.
   - Revisar Betterleaks como posible reemplazo de Gitleaks en una revisión futura.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H02 — Plan con la numeración canónica de la ORDEN MAESTRA (8 fases 0–7); Wazuh como componente de la Fase 6; esfuerzo re-estimado 27–38 semanas. Conteos de líneas actualizados (5.363 líneas en los 15 documentos).
- F0-H06/H07 — Los 4 controles quedan registrados como diseñados y aprobados por el Propietario el 2026-12-04 (§4, §6).
- F0-H01 — «Autorización de mayor nivel» sustituida por «autorización expresa del Propietario» (§2.6).
- F0-H11 — «Sin escaneo de red activo» matizado con «contra servicios vivos» (§2.5).
- F0-H12 — Maqueta corregida (tokens exactos, insignia `DEMO-SIMULADO`, interruptor sin reversión, nota de puertas del flujo); el artefacto web (slug `sentinel-pro-maqueta`) debe re-exportarse (§1).

**Fin del diseño. DETENERSE AQUÍ. La siguiente etapa requiere autorización expresa de Lemir.**

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
