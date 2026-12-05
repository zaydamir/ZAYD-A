# 11 — Diseño de informes

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Módulo:** Informes profesionales descargables (PDF y JSON)
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin hallazgos reales.
**Documento base:** laboratorio `09-informe-final-auditoria.md` (plantilla del informe final), `06-plantilla-evidencias.md` (ficha EVID), `08-protocolo-verificacion.md` (verificación).

> **Regla de etiquetado (obligatoria en cada informe).** Cada hallazgo y cada informe llevan una etiqueta de realidad: `REAL` / `DEMO-SIMULADO` / `PENDIENTE`. **Nunca se inventan vulnerabilidades ni se presentan resultados simulados como hallazgos reales.** Un informe con datos de demostración lo dice en su portada, en su resumen y en cada hallazgo.
>
> **Regla de secretos.** Ningún informe contiene un valor real de clave, token o contraseña. Solo tipo, ubicación, muestra redactada y hash (ver `09-diseno-backdoor-hunter.md` §4.2).

---

## 1. Propósito

El informe es la salida formal de Zayd-A: el documento que el propietario recibe, guarda, comparte con su equipo y usa para corregir. Debe servir para tres lectores distintos:

| Lector | Qué necesita del informe |
|---|---|
| Propietario / directivo | Resumen ejecutivo: qué se auditó, qué se encontró, qué tan grave es, qué hay que hacer primero |
| Analista / técnico | Detalle técnico: evidencia, ubicación, hash, técnica, reproducción segura, solución |
| Auditor externo / seguimiento | Trazabilidad: qué se verificó, con qué herramientas y versiones, qué quedó sin verificar, qué correcciones están verificadas |

Un informe que solo sirve a uno de los tres está incompleto.

---

## 2. Esquema de hallazgo (campos obligatorios)

Cada hallazgo del informe tiene estos campos. Es la ficha EVID del laboratorio (`06-plantilla-evidencias.md`) adaptada al formato de informe de Zayd-A.

| Campo | Descripción | Ejemplo (DEMO-SIMULADO) |
|---|---|---|
| Identificador | `BH-XXXX` (Backdoor Hunter) o `HLG-XXXX` (hallazgo general) + referencia `EVID-XXX` | `BH-0042` |
| Nombre | Título corto y descriptivo | `EJEMPLO — Webshell sospechosa en archivo JS` |
| Categoría | Familia del hallazgo: webshell / ejecución remota / exfiltración / persistencia / credenciales / dependencia / archivo / configuración / datos | `Webshell` |
| Tipo de matriz | BD-01 a BD-30 (si aplica) | `BD-01` |
| Gravedad | Crítica / Alta / Media / Baja | `Crítica` |
| Confianza | Alta / Media / Baja (confianza en que el hallazgo es real) | `Alta` |
| Activo afectado | Activo + componente (web / Edge Function / migración / workflow / dependencia / consola) | `EJEMPLO: sitio web propio, componente web` |
| Evidencia técnica | Regla/firma, herramienta + versión, salida, fragmento relevante (redactado si contiene un secreto) | `YARA-X 1.25.0, regla webshells: ejemplo.js:12` |
| Ubicación | Ruta relativa en la copia forense + línea(s) | `EJEMPLO: /api/ejemplo.js:12` |
| Fecha | Fecha y hora del hallazgo (America/Bogota) | `2026-12-04 10:00` |
| Hash | SHA-256 del archivo + commit que lo introdujo | `sha256:<HASH-EJEMPLO>` |
| Explicación | Qué es el hallazgo, en lenguaje claro: qué hace el código o la configuración y por qué es sospechoso | `EJEMPLO: el archivo ejecuta comandos que recibe por parámetro` |
| Impacto | Qué podría hacer un atacante con esto, en concreto | `EJEMPLO: ejecución remota de comandos` |
| Explotabilidad | Qué necesita un atacante para aprovecharlo | `Acceso HTTP al archivo` |
| Reproducción segura | Cómo reproducir o verificar el hallazgo **sin ejecutar código malicioso y sin atacar**: lectura del fragmento, re-escaneo con la misma regla, revisión del flujo | `Re-escanear con YARA-X 1.25.0, regla webshells; leer el fragmento` |
| Solución | Procedimiento recomendado (R-01 a R-08 del laboratorio) con pasos concretos | `R-02` |
| Prioridad de reparación | Derivada de la gravedad: Crítica = mismo día; Alta = 48 h; Media = 7 días; Baja = 30 días | `Inmediato (mismo día)` |
| Estado de verificación | `PENDIENTE` / `VERIFICADO` / `RECHAZADO` + fecha y verificador | `PENDIENTE` |
| Etiqueta de realidad | `REAL` / `DEMO-SIMULADO` / `PENDIENTE` | `DEMO-SIMULADO` |
| Estado del hallazgo | `SOSPECHOSO` / `EN REVISIÓN` / `CONFIRMADO` / `FALSO POSITIVO` / `NO CONCLUYENTE` | `SOSPECHOSO` |

### 2.1 Ejemplo de hallazgo en el informe (DEMO-SIMULADO)

> **EJEMPLO — DEMO-SIMULADO. No es un hallazgo real.**
>
> **BH-0042 — Webshell sospechosa en archivo JS** · Categoría: Webshell · Tipo: BD-01
>
> | Campo | Valor |
> |---|---|
> | Gravedad | Crítica · Confianza: Alta · Etiqueta: DEMO-SIMULADO |
> | Activo afectado | EJEMPLO: sitio web propio, componente web |
> | Ubicación | EJEMPLO: `/api/ejemplo.js:12` · Hash: `sha256:<HASH-EJEMPLO>` |
> | Fecha | 2026-12-04 10:00 (America/Bogota) |
> | Evidencia técnica | YARA-X 1.25.0, regla `webshells`: coincidencia en la línea 12 |
> | Explicación | El archivo ejecuta comandos que recibe por parámetro. |
> | Impacto | Ejecución remota de comandos por cualquier visitante que conozca el parámetro. |
> | Reproducción segura | Re-escanear con YARA-X 1.25.0, regla `webshells`; leer el fragmento. No ejecutar el archivo. |
> | Solución | R-02: conservar en cuarentena, eliminar por persona autorizada, buscar variantes, revisar persistencia, redesplegar desde commit limpio. |
> | Prioridad de reparación | Inmediato (mismo día) |
> | Estado de verificación | PENDIENTE |

---

## 3. Estructura del informe

Todo informe de Zayd-A tiene tres partes: resumen ejecutivo, detalle técnico y recomendaciones. La plantilla completa está en §7 (reutilización del laboratorio).

### 3.1 Resumen ejecutivo (para el propietario)

| Sección | Contenido |
|---|---|
| Portada | Nombre del informe, activo auditado, fecha, etiqueta de realidad (`REAL` / `DEMO-SIMULADO` / `PENDIENTE`), ID de informe `INF-XXXX` |
| Alcance auditado | Qué se auditó (activo, componentes, commit, fecha de ingesta) y qué **no** se auditó |
| Periodo | Fechas de la auditoría o del escaneo |
| Herramientas y versiones | YARA-X 1.25.0, YARA Rules (curada), ClamAV 1.5.5, Semgrep CE 1.188.0, Gitleaks v8.30.1, Trivy v0.77.0, Wazuh 4.14.11 (si aplica, fase 2 del laboratorio; componente de la Fase 6 del plan) |
| Hallazgos por severidad | Conteo: Críticos __ · Altos __ · Medios __ · Bajos __ · Falsos positivos __ · No concluyentes __ |
| Los 5 hallazgos más graves | Tabla corta: ID, nombre, gravedad, activo, prioridad |
| Conclusión general | Solo lo verificado: «Con las técnicas aplicadas, en la fecha de la auditoría, no se detectaron hallazgos confirmados pendientes» — o la lista de pendientes. **Nunca afirmar limpieza absoluta.** |
| Qué hay que hacer primero | Las correcciones críticas y altas, con su plazo, en una lista ordenada |

### 3.2 Detalle técnico (para el analista)

| Sección | Contenido |
|---|---|
| Metodología | Procedimientos aplicados (ingesta, detección, doble técnica, revisión manual), con referencia al flujo de Backdoor Hunter (`09-diseno-backdoor-hunter.md` §5) |
| Hallazgos confirmados | Una subsección por cada hallazgo confirmado, con todos los campos de §2 |
| Hallazgos no concluyentes | Lista con lo que falta para decidir en cada uno |
| Falsos positivos descartados | Resumen de la tabla de falsos positivos, con motivo del descarte |
| Riesgos no verificados | Todo lo que no se pudo verificar (consolas, datos vivos, integraciones): marcado como **NO VERIFICADO**, nunca como limpio |
| Correcciones aplicadas y verificadas | Tabla COR ↔ VER, con responsable, fecha y resultado |
| Anexos técnicos | Manifiesto SHA-256, manifiesto de herramientas y versiones, salidas de herramientas, índice de fichas de evidencia |

### 3.3 Recomendaciones (para el equipo)

| Sección | Contenido |
|---|---|
| Recomendaciones por prioridad | Agrupadas por plazo (mismo día / 48 h / 7 días / 30 días), cada una con su hallazgo, su procedimiento R-01 a R-08 y su verificación |
| Endurecimiento | Recomendaciones que no nacen de un hallazgo concreto (rotación periódica, fijar versiones por digest, revisar `.gitignore`, MFA) |
| Seguimiento | Qué revisar en el próximo escaneo: no concluyentes pendientes, falsos positivos recurrentes, dependencias con CVE |
| Decisiones pendientes del propietario | Lista explícita de decisiones que solo el propietario puede tomar (por ejemplo, reescribir la historia Git, autorizar Wazuh, componente de la Fase 6 del plan) |

---

## 4. Formatos: PDF vs JSON

Zayd-A genera el mismo informe en dos formatos. El contenido es el mismo; cambia la forma.

### 4.1 Qué contiene el PDF (presentación)

El PDF es el documento para leer, imprimir y compartir con personas.

| Elemento | Diseño |
|---|---|
| Portada | Título, activo, fecha, etiqueta de realidad en grande, ID de informe |
| Estilo | Fondo `#030712` en portada y encabezados, paneles `#071426`, texto `#EAF5FF`, texto tenue `#91A8C0`; gravedad con color (rojo `#FF5268` crítica, ámbar `#FFB547` alta/media, verde `#20D69A` verificado); acento cian `#00D9FF` en enlaces y títulos de sección; monoespaciada (`ui-monospace`) para hashes, identificadores y rutas |
| Resumen ejecutivo | Primera sección, en lenguaje claro, con tabla de hallazgos por severidad y gráfico de conteo |
| Detalle técnico | Una página o sección por hallazgo confirmado, con todos los campos de §2 |
| Tablas | Hallazgos por severidad, correcciones verificadas, riesgos no verificados |
| Anexos | Manifiestos y referencias, sin secretos reales |
| Pie de página | ID de informe, fecha, etiqueta de realidad, número de página, hash `integrity_sha256` del JSON correspondiente |
| Sin datos simulados como reales | Cada hallazgo DEMO-SIMULADO lleva la etiqueta visible junto al título; la portada indica el tipo de informe |

**El PDF no es la fuente de datos:** es una presentación del informe. La fuente estructurada es el JSON (§4.2). Si hay discrepancia, vale el JSON.

### 4.2 Qué contiene el JSON (estructura de datos)

El JSON es la fuente estructurada del informe: legible por máquina, importable por otras herramientas, verificable por hash.

| Elemento | Diseño |
|---|---|
| Un archivo por informe | `INF-XXXX.json`, con el mismo ID que el PDF |
| Estructura fija | El esquema de §5; ningún campo obligatorio puede faltar; los campos desconocidos se rechazan |
| Hashes | SHA-256 de cada archivo de evidencia referenciado; hash del informe completo para verificar integridad |
| Etiquetas | Cada hallazgo y el informe completo llevan `reality_label` (`REAL` / `DEMO-SIMULADO` / `PENDIENTE`) |
| Sin secretos | Ningún valor de secreto real; solo tipo, muestra redactada y hash del valor |
| Versionado | `schema_version` explícita, para que un lector viejo sepa si entiende el archivo |

### 4.3 Comparación rápida

| Aspecto | PDF | JSON |
|---|---|---|
| Para quién | Personas (propietario, equipo, auditor) | Máquinas y analistas (importación, comparación entre escaneos) |
| Contenido | El mismo informe, presentado | El mismo informe, estructurado |
| Hallazgos | Secciones legibles | Arreglo `findings` con todos los campos de §2 |
| Evidencia | Fragmento redactado visible | Mismos campos + hashes + referencias a archivos de salida |
| Verificación de integridad | Hash del JSON correspondiente (`integrity_sha256`), impreso en la portada y en el pie de página del PDF, + firma visual (ID + fecha) | Hash del informe completo (`integrity_sha256`) |
| Uso posterior | Leer, imprimir, archivar | Comparar escaneos, alimentar el panel, auditar el registro |

### 4.4 Descarga

- Ambos formatos se descargan desde la pantalla del informe, con botones separados: `Descargar PDF` y `Descargar JSON`.
- La descarga queda registrada (quién descargó, cuándo, qué formato, qué ID de informe).
- Un informe `DEMO-SIMULADO` descargado lleva la etiqueta en el nombre del archivo (por ejemplo, `INF-0007-DEMO-SIMULADO.pdf`), para que no se confunda con un informe real fuera de la plataforma.

---

## 5. Esquema JSON (ejemplo)

Ejemplo de esquema con datos **DEMO-SIMULADOS**. Ningún valor es real.

```json
{
  "schema_version": "1.0",
  "report_id": "INF-0007",
  "reality_label": "DEMO-SIMULADO",
  "title": "EJEMPLO — Informe de escaneo Backdoor Hunter",
  "generated_at": "2026-12-04T10:00:00-05:00",
  "timezone": "America/Bogota",
  "asset": {
    "name": "EJEMPLO — Sitio web propio",
    "type": "web",
    "identifier": "https://ejemplo.test",
    "commit": "ejemplo-commit-hash",
    "ingest_manifest_sha256": "sha256:<HASH-EJEMPLO>"
  },
  "tools": [
    { "name": "YARA-X", "version": "1.25.0", "role": "firmas, motor principal" },
    { "name": "ClamAV", "version": "1.5.5", "role": "malware conocido" },
    { "name": "Semgrep CE", "version": "1.188.0", "role": "SAST JS/TS" },
    { "name": "Gitleaks", "version": "v8.30.1", "role": "secretos en Git" },
    { "name": "Trivy", "version": "v0.77.0", "role": "SBOM + CVE" }
  ],
  "summary": {
    "critical": 1,
    "high": 0,
    "medium": 0,
    "low": 0,
    "false_positives": 0,
    "inconclusive": 0
  },
  "findings": [
    {
      "id": "BH-0042",
      "evidence_id": "EVID-001",
      "name": "EJEMPLO — Webshell sospechosa en archivo JS",
      "category": "webshell",
      "matrix_id": "BD-01",
      "severity": "critical",
      "confidence": "high",
      "status": "suspected",
      "reality_label": "DEMO-SIMULADO",
      "asset_affected": "EJEMPLO: sitio web propio, componente web",
      "location": "EJEMPLO: /api/ejemplo.js",
      "line": 12,
      "date": "2026-12-04T10:00:00-05:00",
      "file_sha256": "sha256:<HASH-EJEMPLO>",
      "introduced_in_commit": "ejemplo-commit-hash",
      "evidence": "YARA-X 1.25.0, regla webshells: coincidencia en la línea 12",
      "explanation": "EJEMPLO: el archivo ejecuta comandos que recibe por parámetro.",
      "impact": "EJEMPLO: ejecución remota de comandos.",
      "exploitability": "Acceso HTTP al archivo",
      "safe_reproduction": "Re-escanear con YARA-X 1.25.0, regla webshells; leer el fragmento. No ejecutar el archivo.",
      "remediation": {
        "procedure": "R-02",
        "steps": [
          "Conservar la evidencia en cuarentena",
          "Eliminar el archivo por persona autorizada",
          "Buscar variantes con YARA-X",
          "Revisar persistencia",
          "Redesplegar desde commit limpio"
        ]
      },
      "remediation_priority": "same-day",
      "verification_status": "pending",
      "secret": null
    }
  ],
  "inconclusive": [],
  "false_positives": [],
  "unverified": [
    {
      "item": "EJEMPLO: contenido vivo de la base de datos",
      "reason": "No auditado sin autorización y sin acceso de lectura",
      "follow_up": "Auditar el esquema (migraciones) y, con autorización, el contenido"
    }
  ],
  "remediations": [],
  "conclusion": "DEMO-SIMULADO: con las técnicas aplicadas, en la fecha del escaneo, se detectó 1 hallazgo de ejemplo. No afirmar limpieza absoluta.",
  "integrity_sha256": "sha256:<HASH-EJEMPLO>"
}
```

### 5.1 Reglas del esquema

- `reality_label` es obligatorio en el informe y en cada hallazgo. Valores permitidos: `REAL`, `DEMO-SIMULADO`, `PENDIENTE`.
- `severity` usa minúsculas en inglés en el JSON (`critical`, `high`, `medium`, `low`); en el PDF se muestra en español (Crítica, Alta, Media, Baja).
- `secret` es `null` salvo que el hallazgo sea un secreto; en ese caso lleva solo tipo, muestra redactada y hash del valor, nunca el valor.
- `safe_reproduction` nunca describe cómo ejecutar código malicioso ni cómo explotar el hallazgo. Describe cómo verificarlo por lectura y re-escaneo.
- `integrity_sha256` es el hash del informe completo sin ese campo, para verificar que el archivo no se manipuló. **El PDF incluye ese mismo hash** (impreso en la portada y en el pie de página): la verificación de integridad se hace siempre contra el JSON; el PDF por sí solo no es verificable sin su JSON correspondiente.

---

## 6. Regla de etiquetado REAL / DEMO-SIMULADO / PENDIENTE

| Etiqueta | Cuándo se usa | Dónde aparece |
|---|---|---|
| `REAL` | Hallazgo o informe con resultados de un escaneo o auditoría real, ejecutado con autorización, sobre una copia forense real | Portada, resumen, cada hallazgo, nombre de archivo descargado |
| `DEMO-SIMULADO` | Ejemplo, demostración, prueba de la plataforma o datos ficticios. **Nunca** se presenta como hallazgo real | Portada en grande, resumen, cada hallazgo, nombre de archivo (`INF-XXXX-DEMO-SIMULADO.pdf`) |
| `PENDIENTE` | Sección o campo aún sin rellenar porque la ejecución no ocurrió (por ejemplo, una plantilla vacía) | En la sección o campo concreto, y en el resumen si el informe es una plantilla |

**Reglas:**

1. Un informe no puede mezclar etiquetas sin decirlo: si un informe `REAL` incluye un ejemplo, ese ejemplo va marcado `DEMO-SIMULADO` dentro del informe.
2. Un informe `DEMO-SIMULADO` no puede convertirse en `REAL` editando la etiqueta: hay que generar un informe nuevo desde un escaneo real.
3. Una plantilla vacía es `PENDIENTE`, no `REAL` con cero hallazgos. «Cero hallazgos confirmados» solo se afirma tras un escaneo real completo.
4. El sistema impide exportar un informe `DEMO-SIMULADO` sin su etiqueta: la etiqueta forma parte del esquema (§5) y de la portada del PDF.

---

## 7. Plantilla de informe (reutilización del laboratorio)

Plantilla de Zayd-A, basada en `laboratorio-ciberseguridad/09-informe-final-auditoria.md`. Se rellena únicamente con resultados reales de una ejecución autorizada. Las secciones marcadas como PENDIENTE deben rellenarse en la ejecución. **No inventar hallazgos.**

```markdown
# Informe Zayd-A — INF-XXXX

**Activo auditado:** (nombre, tipo, identificador — nunca una credencial)
**Fecha:** (fecha del escaneo o auditoría, America/Bogota)
**Etiqueta de realidad:** REAL / DEMO-SIMULADO / PENDIENTE
**Estado:** PLANTILLA VACÍA / COMPLETO
**Herramientas y versiones:** YARA-X 1.25.0, ClamAV 1.5.5, Semgrep CE 1.188.0,
  Gitleaks v8.30.1, Trivy v0.77.0 (Wazuh 4.14.11 solo si aplica, fase 2 del laboratorio; Fase 6 del plan)

## 1. Resumen ejecutivo

(Pendiente.)
- Alcance auditado:
- Periodo:
- Herramientas y versiones usadas:
- Hallazgos confirmados por severidad: Críticos __ · Altos __ · Medios __ · Bajos __
- Conclusión general: (no afirmar limpieza absoluta)

## 2. Alcance y metodología

(Pendiente.)
- Copia forense: commit auditado, fecha de ingesta, manifiesto SHA-256.
- Procedimientos aplicados: ingesta → detección → doble técnica →
  revisión manual → hallazgo → corrección → verificación.
- Herramientas y versiones.
- Limitaciones (qué no se pudo verificar).

## 3. Hallazgos confirmados

(Pendiente. Una subsección por cada hallazgo confirmado, con todos los
campos de §2 de este documento. Si no hay hallazgos confirmados, escribir:
«No se confirmaron hallazgos con las técnicas aplicadas».)

### 3.1 BH-XXXX — (título)

- Descripción:
- Evidencia:
- Ubicación:
- Gravedad:
- Impacto:
- Confianza:
- Reproducción segura:
- Solución recomendada:
- Estado de la corrección:
- Etiqueta: REAL / DEMO-SIMULADO / PENDIENTE

## 4. Hallazgos no concluyentes

(Pendiente. Listar con lo que falta para decidir en cada uno.)

## 5. Falsos positivos descartados

(Pendiente. Resumen de la tabla de falsos positivos.)

## 6. Riesgos no verificados

(Pendiente. Todo lo que no se pudo verificar: consolas, datos vivos,
integraciones. Marcar como NO VERIFICADO, nunca como limpio.)

| Elemento | Por qué no se verificó | Seguimiento propuesto |
|---|---|---|
| | | |

## 7. Correcciones aplicadas y verificadas

(Pendiente. Tabla COR ↔ VER, con responsable, fecha y resultado.)

## 8. Recomendaciones

(Pendiente. Por prioridad: mismo día / 48 h / 7 días / 30 días;
endurecimiento; seguimiento; decisiones pendientes del propietario.)

## 9. Conclusión

(Pendiente. Solo lo verificado: «Con las técnicas aplicadas, en la fecha
de la auditoría, no se detectaron hallazgos confirmados pendientes» —
o listar los pendientes. No afirmar que el activo está libre de
puertas traseras en términos absolutos.)

## 10. Anexos

- A. Manifiesto SHA-256 de la ingesta y manifiesto final.
- B. Manifiesto de herramientas y versiones.
- C. Salidas de herramientas.
- D. Índice de fichas de evidencia.
- E. Decisiones pendientes del propietario.
- F. Registro de autorizaciones (APR/AUT) de la ejecución.
```

### 7.1 Qué cambia respecto a la plantilla del laboratorio

| Cambio | Motivo |
|---|---|
| Se añade la etiqueta de realidad en portada y por hallazgo | Regla de etiquetado de Zayd-A (§6) |
| Se añade la sección 8 (Recomendaciones) como sección propia | El laboratorio la tenía dispersa; aquí es una parte formal del informe |
| Se añade el anexo F (registro de autorizaciones) | Trazabilidad de la aprobación (ver `10-diseno-aprobacion.md`) |
| Se añade el campo «Reproducción segura» por hallazgo | El informe no debe enseñar a explotar; enseña a verificar sin ejecutar |
| Se añade la versión JSON con el esquema de §5 | El laboratorio solo tenía plantilla en texto; Zayd-A es una plataforma con salida estructurada |

---

## 8. Diseño de la interfaz (pantalla de informes)

| Pantalla | Contenido |
|---|---|
| Lista de informes | Tabla con ID, activo, fecha, etiqueta de realidad, conteo por severidad, estado (plantilla / completo) |
| Detalle de informe | Resumen ejecutivo + detalle técnico + recomendaciones, con la etiqueta visible en todo momento |
| Descarga | Botones `Descargar PDF` y `Descargar JSON`, con registro de la descarga |
| Comparación | Comparar dos informes del mismo activo (qué hallazgos nuevos, cuáles se corrigieron y verificaron, cuáles siguen) |

### 8.1 Tokens de diseño (comunes a Zayd-A)

Fondo `#030712`, paneles `#071426`, borde `#0E2A44`, texto `#EAF5FF`, texto tenue `#91A8C0`, verde protegido `#20D69A`, ámbar advertencia `#FFB547`, rojo crítico `#FF5268`, acento cian `#00D9FF`; tipografía de sistema + `ui-monospace` para datos, hashes e identificadores. Responsive: iPhone/Android, tablets, escritorio y pantallas grandes.

---

## 9. Decisiones de diseño (resumen)

1. **El informe tiene tres lectores** (propietario, analista, auditor) y tres partes (resumen, detalle, recomendaciones): un informe que solo sirve a uno está incompleto.
2. **PDF para personas, JSON para máquinas:** mismo contenido, distinta forma; ante discrepancia, vale el JSON.
3. **Etiquetado obligatorio:** cada informe y cada hallazgo llevan `REAL` / `DEMO-SIMULADO` / `PENDIENTE`, en portada, en el resumen, en cada hallazgo y en el nombre del archivo descargado.
4. **Reproducción segura, no explotación:** el informe enseña a verificar el hallazgo por lectura y re-escaneo, nunca a ejecutarlo ni a explotarlo.
5. **Plantilla reutilizada del laboratorio:** la plantilla de `09-informe-final-auditoria.md` se conserva y se amplía (recomendaciones, anexo de autorizaciones, versión JSON), no se reescribe desde cero.
6. **Nunca afirmar limpieza absoluta:** la conclusión solo afirma lo verificado, con las técnicas aplicadas, en la fecha del escaneo.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H14 — El PDF incluye el hash `integrity_sha256` del JSON correspondiente (portada y pie de página); la verificación se hace siempre contra el JSON (§4.1, §4.3, §5.1).
- F0-H02 — Wazuh: «fase 2» precisado como fase 2 del laboratorio, componente de la Fase 6 del plan (§3.1, §3.3, §7).

*Fin del diseño. Solo diseño y documentación. Sin implementación, sin hallazgos reales.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
