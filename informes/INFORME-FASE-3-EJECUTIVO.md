# INFORME EJECUTIVO — FASE 3: BACKDOOR HUNTER

**Zayd-A (antes SENTINEL PRO) — Fase 3 Backdoor Hunter**
Fecha: 2026-12-04 · Autorización: Lemir, «Y avanza fase 3» (2026-12-04 17:48)
Estado: **COMPLETADA** · Siguiente fase (Fase 4, Red Team): requiere autorización expresa.

## Qué se construyó

El cazador de backdoors sobre el motor Blue Team de la Fase 2, sin
reescribirlo: ingesta de hallazgos de los 5 motores, clasificación contra
la matriz BD-01..BD-30, confirmación obligatoria por doble técnica,
evidencia con SHA-256, cuarentena sin ejecución, nunca auto-eliminar,
informes de hallazgos y trazabilidad completa en el log inmutable.
Se respetan RBAC (solo el Propietario aprueba), sesiones, DC-01 y la
aprobación en 9 pasos.

- **Catálogo BD-01..BD-30** literal del diseño (doc 09 §3): 11 Crítica,
  18 Alta, 1 Media, cada uno con herramienta, técnica, procedimiento
  R-01..R-08 y plazo (Crítica mismo día, Alta 48 h, Media 7 días).
- **Escaneos BH**: flujos A (motores + inventario) y D (Trivy) bajo una
  sola autorización, comprobaciones estáticas propias (BD-11 workflows,
  BD-12 scripts de ciclo de vida, BD-25 lockfile), clasificación de todos
  los hallazgos y cierre con resumen. Etiqueta DEMO-SIMULADO por defecto;
  `--real` solo para auditorías reales autorizadas.
- **Correcciones**: una por ficha, solo sobre hallazgo CONFIRMADO;
  verificación independiente por doble técnica (re-escaneo + segunda
  técnica) y por persona distinta de quien corrigió. VERIFICADO resuelve
  el hallazgo; RECHAZADO lo devuelve a corrección.
- **Falsos positivos**: un FP registrado no reaparece mientras el archivo
  no cambie (mismo hash); si el archivo cambia, el hallazgo vuelve.
- **Evidencias**: una evidencia idéntica (misma herramienta + misma regla)
  no se duplica; una segunda herramienta distinta sí añade evidencia
  (doble técnica documentada). Corrige el §6.1 de Fase 2.
- **Cuarentena**: consulta de solo lectura; cada acceso queda registrado
  con fecha y responsable; exige `incidente.gestionar` (el Lector no abre
  elementos en cuarentena).
- **Reglas nuevas validadas con los motores reales**: Semgrep 3 → 11
  reglas, YARA-X 5 → 6 reglas (minero CoinHive, BD-09).

## Evidencia (todo local, solo fixtures sintéticos)

- **170 pruebas en verde** (86 Fase 1 + 55 Fase 2 + 29 nuevas de Fase 3),
  ejecutadas con `.venv/bin/python tests/run_tests.py` (~90 s), 0 fallos.
  Las 141 existentes siguen en verde sin cambios.
- **Humo CLI extremo a extremo con motores reales**
  (`tests/humo-fase3.sh`): 11/11 trabajos completados, 0 fallidos;
  16 hallazgos, 16 clasificados, 0 sin clasificar, en 15 tipos BD
  distintos (BD-01, 02, 03, 04×2, 07, 08, 09, 10, 11, 12, 14, 16, 22,
  25, 28); confirmación por doble técnica; cuarentena; corrección
  VERIFICADA por persona distinta; `audit-verify` ok (101 entradas);
  copia forense re-verificada 52/52 OK.
- **Nada analizado fuera del alcance**: la copia forense y ORACULOTIPS
  no se tocaron (solo lectura de bytes del manifiesto, 52/52). Sin Wazuh,
  sin Hydra, sin escaneo de red, sin despliegue, sin gastos, sin
  GitHub/Vercel/Supabase, sin credenciales reales.

## Errores encontrados y corregidos

Durante la fase se encontraron y corrigieron 6 defectos reales (detalle en
el informe técnico §5): `sqlite3.Row` sin `.get` en la supresión de FP;
`quarantine_detail` sin control RBAC; `metavariable-regex` de Semgrep
anclada al inicio y sin cruzar líneas (dos reglas de exfiltración no
disparaban); la comprobación BD-12 solo miraba el `package.json` raíz
(ahora recursiva, sin `node_modules`); el humo no copiaba `.github`
(oculto); y la clasificación de reglas de terceros sin `eval`/`malware`
en la tabla de subcadenas.

## Observaciones

- **Semgrep `extra.lines` es «requires login»** en la edición OSS 1.188.0
  (verificado con ejecución real): el valor del secreto detectado por
  Semgrep no está disponible sin `semgrep login`, que el diseño prohíbe.
  El §6.3 de Fase 2 sigue parcialmente abierto: el registro de secretos
  se alimenta solo de Gitleaks/Trivy; los secretos de Semgrep/YARA-X
  quedan como hallazgo + evidencia.
- **Deriva de identificadores**: se mantienen el prefijo `sentinel-` en
  el código y las reglas YARA `SENTINEL_*` (identificadores internos;
  renombrarlos rompería pruebas y referencias de reglas). El nombre del
  proyecto en interfaz e informes es Zayd-A. Decisión documentada en el
  informe técnico §6.
- **Limitación conocida**: la comprobación BD-25 (lockfile) solo revisa
  el `package-lock.json` raíz; la BD-12 sí es recursiva. Los monorepos
  con varios lockfiles no quedan cubiertos (ver §6).

## Pendientes (no bloquean la entrega)

YARA Rules (curación con commit fijado, pendiente desde Fase 2); renovación
de la DB de Trivy (caduca 2026-12-05 19:09, se renueva sola en el próximo
escaneo); evaluación Betterleaks vs Gitleaks; licencia Wazuh; lista A con
URLs/fingerprints; primer activo real. **La Fase 4 (Red Team) y la
auditoría del laboratorio sobre la copia forense siguen sin autorización.**

## Archivos

- `implementacion/sentinel/backdoor.py` (nuevo, 1.000 líneas)
- `implementacion/sentinel/db.py` (migración `migrate_fase3`)
- `implementacion/sentinel/blueteam.py` (supresión FP + deduplicación)
- `implementacion/sentinel/engines.py` (parsers: `bd_matriz` + tabla YARA)
- `implementacion/sentinel/cli.py` (14 comandos `bh-*`)
- `implementacion/tools/rules/sentinel-semgrep.yaml` (11 reglas)
- `implementacion/tools/rules/sentinel-core.yar` (6 reglas)
- `implementacion/tests/test_backdoor.py` (29 pruebas)
- `implementacion/tests/fixtures_fase3/` (9 fixtures)
- `implementacion/tests/humo-fase3.sh` (humo CLI con motores reales)
- `implementacion/README.md`, `implementacion/tools/README.md`,
  `implementacion/MANIFIESTO-HERRAMIENTAS.md` (actualizados)
