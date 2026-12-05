# INFORME-FASE-2-EJECUTIVO — Zayd-A (antes SENTINEL PRO)

**Proyecto:** Zayd-A — plataforma de ciberseguridad Red Team / Blue Team
(antes SENTINEL PRO; renombre decidido por Lemir el 2026-12-04 17:16.
La carpeta de trabajo sigue siendo `sentinel-pro/` hasta terminar la Fase 2.)
**Fase:** 2 — Blue Team (motor defensivo)
**Fecha:** 2026-12-04
**Autorización:** expresa de Lemir, 2026-12-04 15:38 (eligió «Fase 2: Blue Team»).
**Estado:** COMPLETADA. DETENIDO — la Fase 3 requiere autorización expresa de Lemir.

---

## 1. Resumen en una página

La Fase 2 implementa el motor defensivo (Blue Team) de Zayd-A sobre la
fundación de la Fase 1, sin tocarla en lo esencial: cinco motores de
análisis reales instalados y verificados en local, inventario de activos
autorizados, análisis de archivos y configuraciones, gestión de hallazgos
con doble técnica obligatoria, gestión de incidentes, línea temporal,
cuarentena sin ejecución, registro de secretos redactados, manifiesto de
integridad SHA-256 y procedimientos defensivos A–E como trabajos de
pipeline.

**Todo se construyó y probó SOLO con material sintético creado para ese
fin.** No se analizó la copia forense de la Fase 1 del laboratorio, ni
ORACULOTIPS, ni ningún sistema real. La auditoría de ORACULOTIPS sigue SIN
autorización. No hay despliegue, no hay gastos, no hay GitHub/Vercel/
Supabase, no hay credenciales reales (solo marcadores `<TOKEN>`).

**Resultado: 141 pruebas locales en verde (86 de Fase 1 + 55 de Fase 2),
0 fallos, 0 skips.** Los 5 motores están OPERATIVOS, incluida la base de
vulnerabilidades de Trivy, descargada y verificada con CVE reales. La
prueba de humo CLI de extremo a extremo (activo propio → verificación V-1
→ aprobación en 9 pasos → flujos A y D → 7 hallazgos → 1 confirmado por
doble técnica → incidente resuelto con verificación → cuarentena →
integridad → registro inmutable intacto) se ejecutó con éxito y con los
5 motores reales.

**Recomendación: CONTINUAR** — la Fase 2 está completa y probada; el
siguiente paso permitido es que Lemir autorice (o no) la Fase 3
(Backdoor Hunter), por escrito. Nada de lo entregado autoriza por sí mismo
ninguna fase posterior ni ninguna prueba activa.

---

## 2. Qué se entregó

| Entregable (doc 14, Fase 2) | Estado |
|---|---|
| 2.1 Motor de análisis defensivo (5 motores reales + reglas propias) | REAL — operativo |
| 2.2 Inventario de activos autorizados (V-1/V-2/V-3 + DC-01) | REAL — hereda Fase 1; verificado en el smoke |
| 2.3 Análisis de archivos y configuraciones (flujos A–E) | REAL — flujos A y D ejecutados con motores reales; B/C/E documental |
| 2.4 Gestión de incidentes (ciclo completo + verificación de resolución) | REAL — verificado en el smoke |
| 2.5 Línea temporal de eventos | REAL — 20 eventos en el smoke |
| 2.6 Gestión y trazabilidad de evidencias (zonas 01/02 + manifiesto SHA-256) | REAL — 22 evidencias en el smoke |
| 2.7 Informes de hallazgos (este informe + el técnico) | REAL |
| 2.8 Procedimientos defensivos documentados (A–E + README de uso local) | REAL |

**Archivos creados** (en `~/workspace/your_files/sentinel-pro/implementacion/`):
`sentinel/engines.py`, `sentinel/blueteam.py`, `sentinel/integrity.py`,
`tools/` (binarios YARA-X, ClamAV, Gitleaks, Trivy + reglas propias
`sentinel-core.yar` y `sentinel-semgrep.yaml` + READMEs por motor),
`MANIFIESTO-HERRAMIENTAS.md`, `tests/test_tools_smoke.py`,
`tests/test_engines_runners.py`, `tests/test_blueteam.py`,
`tests/fixtures_fase2/` (7 fixtures sintéticos + 3 muestras de salida).

**Archivos modificados:** `sentinel/db.py` (esquema doc 12 completo +
7 tablas nuevas), `sentinel/jobs.py` (parámetros `version_motor`/`demo`;
la concurrencia cuenta solo trabajos EN_EJECUCION), `sentinel/cli.py`
(23 comandos `bt-*` + contadores Blue Team en el dashboard),
`README.md` (sección Fase 2 + uso local + pruebas 141),
`tests/test_tools_smoke.py` (lockfile en el fixture de Trivy; ver §5).

**Informes:** `INFORME-FASE-2-EJECUTIVO.md` (este) e
`INFORME-FASE-2-TECNICO.md`, y `MASTER-PROGRESS.md` actualizado
(fase actual = 2).

---

## 3. Motores verificados (todos OPERATIVOS, 2026-12-04)

| Motor | Versión | Estado | Verificación |
|---|---|---|---|
| YARA-X | 1.25.0 | OPERATIVO | Detecta webshell PHP (BD-01) y clave AWS de ejemplo (BD-28) |
| ClamAV | 1.5.5 (compilado desde fuente, PGP verificada) | OPERATIVO | Detecta EICAR (BD-28); firmas main v63 / daily v28201 / bytecode v339 |
| Semgrep CE | 1.188.0 | OPERATIVO | Detecta `eval()` (BD-04) y patrón de clave AWS (BD-03) |
| Gitleaks | v8.30.1 | OPERATIVO | Sin hallazgos en fixtures (la clave AWS de ejemplo está en su allow-list; la cubren YARA-X y Semgrep por doble técnica) |
| Trivy | v0.77.0 | OPERATIVO | Secretos (token falso `ghp_…`) + **4 CVE reales en lodash 4.17.20** (CVE-2021-23337 y CVE-2026-4800 ALTAS; CVE-2020-28500 y CVE-2025-13465 MEDIAS) |

Detalles (origen, digest SHA-256, licencia, fecha): `MANIFIESTO-HERRAMIENTAS.md`.
NO instalado: Wazuh (componente de la Fase 6) ni THC Hydra (Fases 4/5;
instalación no autorizada).

---

## 4. Evidencia de pruebas

- **Suite completa: 141 pruebas, OK, ~90 s** (última ejecución 2026-12-04,
  después de todos los cambios de código de esta fase).
- **Humo CLI de extremo a extremo (coordinador, motores reales):**
  activo propio verificado V-1 → solicitud → revisión (lista B + ventana)
  → aprobación del Propietario (paso 6, step-up MFA) → flujos A (7 trabajos)
  y D (4 trabajos), los 11 COMPLETADO → **7 hallazgos** (Semgrep 4, YARA-X 2,
  ClamAV 1, Trivy 1) → webshell HAL-2026-011 revisado y **CONFIRMADO por
  doble técnica** (YARA-X + revisión manual) → incidente INC-2026-001
  ABIERTO → INVESTIGANDO → CONTENIDO → **RESUELTO con verificación** →
  cuarentena CUA-2026-001/002 (copia SHA-256 registrada, sin ejecutar) →
  baseline de integridad (10 archivos) sin cambios → línea temporal con
  20 eventos → **`audit-verify`: ok=true, 145 entradas, cadena intacta**.
- **Copia forense intacta:** verificación SHA-256 de la Fase 1 del
  laboratorio: **52/52 OK, 0 fallos**; ningún archivo modificado desde el
  informe de Fase 1.
- **Sin falsos positivos inventados:** el archivo limpio no genera
  hallazgos; un motor ausente devuelve `MOTOR_NO_DISPONIBLE`, nunca
  detecciones simuladas.

---

## 5. Errores encontrados y corregidos en esta fase

1. **`locate_tool` no encontraba ClamAV (defecto de integración).**
   El binario vive en `tools/clamav/bin/clamscan` (instalación con prefijo
   estándar) y la búsqueda solo bajaba un nivel: `run_engine("ClamAV")`
   devolvía `MOTOR_NO_DISPONIBLE` aunque el motor estaba instalado y
   operativo (la prueba de humo lo sorteaba con la ruta explícita).
   **Corregido:** la búsqueda también prueba `sub/bin/<binario>`.
   Verificado: ClamAV OK 1.5.5 con EICAR por la ruta real, y en el flujo A.
2. **DB de vulnerabilidades de Trivy: 3 intentos previos estancados.**
   El proxy detenía la descarga (63 MB y ~0,5 MB) y el primer reintento
   falló por falta de espacio en `/tmp` (tmpfs 512 MB). **Resuelto:**
   `TMPDIR` local al proyecto + `trivy image --download-db-only` —
   descarga completa 143,25 MiB (100 %, EXIT 0) el 2026-12-04 22:02 UTC;
   DB v2 (UpdatedAt 2026-12-04T19:09:31Z). La prueba de humo de CVE, antes
   en skip, ahora pasa con la DB real.
3. **Fixture de humo de Trivy incompleto (premisa errónea del test).**
   Un `package.json` sin `package-lock.json` hace que Trivy informe
   «Number of language-specific files num=0» y no reporte CVE (verificado).
   **Corregido:** el fixture incluye ahora el lockfile; el test pasa.

Observaciones menores (no bloquean; detalle en el informe técnico §6):
la doble ejecución de YARA-X en el flujo A duplica evidencias y eventos de
línea temporal; el registro de secretos solo se alimenta desde Gitleaks
(los secretos detectados por Semgrep/YARA-X quedan como hallazgo +
evidencia, no como registro); `bt-quarantine` exige la ruta absoluta del
archivo; 3 intentos fallidos de verificación V-1 bloquearon un activo de
prueba 24 h (el control de Fase 1 funciona como diseñado).

---

## 6. Estado de seguridad

- **Nada de lo entregado ha tocado un sistema real.** Todos los análisis
  se hicieron sobre fixtures sintéticos en una base de datos temporal
  (`/tmp`, ya eliminada) con usuarios demo locales.
- **Secretos:** ninguno real en código, informes ni registros. Los
  secretos detectados se guardan solo redactados (`<PRIM>…<ULTI>` +
  SHA-256). La clave AWS del fixture es el ejemplo de la documentación
  de AWS; el token `ghp_…` es inventado.
- **Controles de Fase 1 intactos y ejercidos:** solo el Propietario
  aprueba (con step-up MFA de 15 min); verificación de propiedad V-1 con
  token de un solo uso; autorización (AUT) vigente exigida por activo,
  paso, dominio y ventana antes de ejecutar cada trabajo; registro
  inmutable verificado (145 entradas, cadena intacta).
- **Límites respetados:** sin Wazuh, sin Hydra, sin red de análisis, sin
  ejecución de muestras, sin escaneos de red, sin despliegue, sin gastos.
- **Riesgo residual principal:** un motor puede no detectar (falso
  negativo) y eso nunca se presenta como «limpio»: los informes muestran
  hallazgos y abstenciones, no certificados de limpieza.

---

## 7. Decisiones tomadas en esta fase

| Decisión | Justificación |
|---|---|
| `tools_dir` explícito = ámbito aislado (gana al manifiesto) | Evita que pruebas con binarios falsos encuentren silenciosamente los motores reales (defecto encontrado por el coordinador) |
| `JOB_MAX_CONCURRENT` cuenta solo EN_EJECUCION | El límite anterior (EN_COLA + EN_EJECUCION) impedía enviar flujos de más de 2 pasos |
| Estados de incidente según doc 08 (INVESTIGANDO / FALSO_POSITIVO), no doc 12 §3.9 | Doc 08 es el diseño Blue Team y la orden; la discrepancia queda registrada para la Fase 3 |
| Trivy: un hallazgo BD-22 por dependencia, con las 4 CVE como evidencias | Evita 4 hallazgos duplicados por el mismo paquete; ninguna CVE se pierde |
| YARA Rules externa sigue PENDIENTE (curación con commit fijado) | No se descarga una colección sin curar; las reglas propias cubren la fase |
| DB de Trivy en `~/.cache/trivy/db/` (por defecto de Trivy, fuera del proyecto) | Es donde Trivy la busca; el proyecto no la reubica |

---

## 8. Riesgos y pendientes (para Lemir)

| # | Pendiente | Estado |
|---|---|---|
| 1 | Autorizar (o no) la **Fase 3 — Backdoor Hunter** | Decisión del propietario |
| 2 | Curar la colección YARA Rules con commit fijado | PENDIENTE |
| 3 | Renovar la DB de Trivy (caduca 2026-12-05T19:09:31Z; se actualiza sola en el primer escaneo posterior) | PENDIENTE (automático) |
| 4 | Evaluación controlada de Betterleaks v1.9.0 (no sustitución) | PENDIENTE — autorización expresa |
| 5 | Licencia de Wazuh, versiones de zxcvbn/Hashcat, lista A inicial | PENDIENTES de Fase 0 (sin cambio) |
| 6 | Registrar el primer activo real y completar su verificación | PENDIENTE — decisión del propietario |
| 7 | Auditoría de ORACULOTIPS | BLOQUEADO — sin autorización |
| 8 | Instalación y uso de Hydra | BLOQUEADO — Fases 4/5, sin autorización (DC-02) |

**Recomendación final: CONTINUAR.** La Fase 2 está completa, probada con
evidencia local y detenida en el punto autorizado. El próximo paso es la
decisión de Lemir sobre la Fase 3. Ninguna acción posterior se inicia sin
su autorización expresa por escrito.

---

*Zayd-A (antes SENTINEL PRO) — Fase 2 Blue Team — 2026-12-04. Informes:
`INFORME-FASE-2-EJECUTIVO.md` (este) e `INFORME-FASE-2-TECNICO.md`.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
