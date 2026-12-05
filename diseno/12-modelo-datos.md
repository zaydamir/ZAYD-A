# 12 — Modelo de datos de Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha de diseño:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin base de datos creada.
**Base:** arquitectura de `01-arquitectura-tecnica.md`, evidencias de `06-plantilla-evidencias.md` del laboratorio.

> **Regla de ejemplos.** Todo ejemplo de hallazgo, dato o evidencia en este documento es ficticio y va marcado como EJEMPLO o DEMO/SIMULADO. Ningún identificador de ejemplo corresponde a un registro real.

---

## 1. Principios del modelo

1. **Trazabilidad total.** Cada registro lleva quién lo creó, cuándo y (cuando procede) quién lo modificó; las modificaciones relevantes quedan en el registro de auditoría, no solo en el registro modificado.
2. **Un Hallazgo siempre tiene Evidencia.** No existe un hallazgo sin al menos una evidencia con hash SHA-256.
3. **Una Prueba solo se ejecuta con Autorización vigente.** La relación Prueba → Autorización es obligatoria y se valida antes de ejecutar.
4. **Una Autorización no se extiende.** Cada autorización cubre un objetivo y unas pruebas concretas; ampliar el alcance exige una autorización nueva.
5. **Sin secretos reales.** El modelo no tiene ningún campo para guardar valores de claves, tokens o contraseñas; los secretos se registran solo como tipo, ubicación, muestra redactada y hash.
6. **Borrado lógico.** Nada se borra físicamente salvo por la política de retención aprobada; el borrado normal es un cambio de estado (`ELIMINADO`) con fecha y responsable.

---

## 2. Diagrama entidad-relación (texto)

```
                    ┌──────────────┐
                    │     Rol      │
                    │ id (PK)      │
                    │ nombre       │
                    │ permisos     │
                    └──────┬───────┘
                           │ 1:N (un Rol lo tienen muchos Usuarios)
                           ▼
                    ┌──────────────┐      ┌──────────────────┐
                    │   Usuario    │      │  Autorización    │
                    │ id (PK)      │      │ id (PK)          │
                    │ nombre       │      │ objetivo         │
                    │ correo       │      │ pruebas_permitidas│
                    │ rol_id (FK)  │      │ ventana_inicio   │
                    │ mfa_activo   │      │ ventana_fin      │
                    │ estado       │      │ estado           │
                    └──────┬───────┘      │ aprobado_por (FK)│
                           │              │ aprobado_en      │
                           │ crea         └────────┬─────────┘
                           │                       │ 1:N (una Autorización
                           ▼                       │ cubre muchas Pruebas)
              ┌────────────────────┐              ▼
              │     Auditoría      │      ┌──────────────┐
              │ id (PK)            │      │    Prueba    │
              │ activo_id (FK)     │◀─────│ id (PK)      │
              │ solicitada_por (FK)│ 1:N   │ auditoria_id │
              │ autorizacion_id(FK)│      │ autorizacion │
              │ estado             │      │  _id (FK)    │
              │ fecha_inicio/fin   │      │ motor        │
              └────────┬───────────┘      │ estado       │
                       │ 1:N              │ resultado    │
                       ▼                  └──────┬───────┘
              ┌──────────────┐                   │ 1:N
              │   Hallazgo   │◀──────────────────┘
              │ id (PK)      │   (una Prueba genera
              │ auditoria_id │    muchos Hallazgos)
              │ prueba_id    │
              │ tipo         │
              │ gravedad     │
              │ confianza    │
              │ estado       │
              └──────┬───────┘
                     │ 1:N
                     ▼
              ┌──────────────┐      ┌──────────────┐
              │   Evidencia  │      │   Incidente  │
              │ id (PK)      │      │ id (PK)      │
              │ hallazgo_id  │      │ titulo       │
              │ archivo      │      │ gravedad     │
              │ linea        │      │ estado       │
              │ sha256       │      │ activo_id(FK)│
              │ herramienta  │      │ responsable  │
              │ version_herr │      └──────┬───────┘
              │ fragmento    │             │ N:M con Hallazgo
              │ (redactado)  │             │ (un Incidente agrupa
              └──────────────┘             │  varios Hallazgos)
                                           ▼
              ┌──────────────┐      ┌──────────────┐
              │    Activo    │      │    Motor     │
              │ id (PK)      │      │ id (PK)      │
              │ nombre       │      │ nombre       │
              │ tipo         │      │ version_fijada│
              │ estado       │      │ estado       │
              │ propietario  │      │ ultima_act_  │
              └──────┬───────┘      │  firmas      │
                     │ 1:N          └──────────────┘
                     ▼
              ┌──────────────┐
              │  Auditoría   │ (ver arriba: un Activo
              │  (1:N)       │  tiene muchas Auditorías)
              └──────────────┘

              ┌──────────────┐
              │    Sesión    │
              │ id (PK)      │
              │ usuario_id   │
              │ estado       │
              │ expira_en    │
              └──────────────┘
              (1 Usuario → N Sesiones)

  Registro de auditoría (append-only, no es una entidad de negocio):
  id · fecha_hora · usuario_id (FK) · accion · objeto_tipo · objeto_id
  · resultado · origen · sesion_id
```

---

## 3. Entidades

### 3.1 Activo

Un sistema propio que puede ser auditado (sitio web, repositorio, base de datos, servicio). Nunca un sistema de terceros.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `nombre` | texto | Nombre del activo (EJEMPLO: `oraculotips-web`) |
| `tipo` | enumeración | `SITIO_WEB` / `REPOSITORIO` / `BASE_DATOS` / `SERVICIO` / `OTRO` |
| `descripcion` | texto | Descripción breve |
| `ubicacion` | texto | Referencia de ubicación (URL pública o ruta del repositorio; nunca credenciales) |
| `propietario_id` | UUID (FK → Usuario) | Propietario responsable del activo |
| `origen` | enumeración | `PROPIO` / `TERCERO` (DC-01, 2026-12-04): propio = del usuario; tercero = de un amigo o de la escuela, con Registro de Autorización (§3.15) |
| `estado` | enumeración | Estado operativo: `ACTIVO` / `INACTIVO` (separado del estado de verificación; ver `estado_verificacion`) |
| `estado_verificacion` | enumeración | Estado de verificación de propiedad (`05-…` §3): `SIN_VERIFICAR` / `VERIFICADO` / `EXCLUIDO` / `BLOQUEADO_VERIFICACION` |
| `metodo_verificacion` | enumeración, nulo | `V-1` / `V-2` / `V-3` (control 02 aprobado en Fase 0, §3.1) |
| `evidencia_verificacion_ref` | texto, nulo | Referencia a la evidencia guardada (URL + hash, o declaración + revisor) |
| `verificado_en` | fecha/hora, nulo | Cuándo se completó la verificación |
| `verificacion_caduca_en` | fecha/hora, nulo | Fecha de caducidad de la verificación (90 días) |
| `token_verificacion_hash` | texto, nulo | Hash del token de un solo uso; nunca el valor |
| `intentos_fallidos_verificacion` | entero | Contador de intentos fallidos (3 consecutivos → bloqueo de 24 h) |
| `motivo_exclusion` | texto, nulo | Motivo cuando el estado de verificación es `EXCLUIDO` |
| `creado_en` | fecha/hora | Creación del registro |
| `creado_por` | UUID (FK → Usuario) | Quién lo registró |
| `actualizado_en` | fecha/hora | Última modificación |
| `eliminado_en` | fecha/hora, nulo | Borrado lógico (nulo si no está eliminado) |

**Relaciones:** 1 Activo → N Auditorías; 1 Activo → N Incidentes; 1 Activo → N Registros de Autorización (§3.15).
**Reglas:** solo se auditan activos propios verificados o activos de terceros con un Registro de Autorización válido y vigente (DC-01, 2026-12-04; ver §3.15). Un activo `INACTIVO` no admite nuevas auditorías. El estado operativo (`estado`) y el estado de verificación (`estado_verificacion`) son dos campos separados: el primero dice si el activo está en uso, el segundo si su propiedad está comprobada (control 02 aprobado en Fase 0, §3.3). Un activo `SIN_VERIFICAR` o `EXCLUIDO` no es auditable aunque su estado operativo sea `ACTIVO`, salvo que sea de origen `TERCERO` y tenga un Registro de Autorización válido y vigente (en ese caso no se exige la verificación de propiedad, que el tercero no puede completar por el usuario). Para un activo `TERCERO`, las pruebas activas exigen **las dos** autorizaciones: la aprobación interna del Propietario (AUT vigente) **y** el Registro de Autorización vigente; la verificación de propiedad se mantiene para los activos `PROPIO`.

### 3.2 Auditoría

Un ciclo completo de análisis sobre un activo, desde la solicitud hasta el informe final.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `AUD-2026-001`) |
| `activo_id` | UUID (FK → Activo) | Activo auditado |
| `solicitada_por` | UUID (FK → Usuario) | Quién la solicitó |
| `autorizacion_id` | UUID (FK → Autorización) | Autorización que la cubre (obligatoria antes de ejecutar) |
| `titulo` | texto | Título de la auditoría |
| `alcance` | texto | Alcance exacto: qué se analiza y qué no |
| `estado` | enumeración | `BORRADOR` / `PENDIENTE_APROBACION` / `APROBADA` / `EN_CURSO` / `EN_REVISION` / `CERRADA` / `CANCELADA` |
| `fecha_solicitud` | fecha/hora | Cuándo se solicitó |
| `fecha_inicio` | fecha/hora, nulo | Cuándo empezó la ejecución |
| `fecha_fin` | fecha/hora, nulo | Cuándo se cerró |
| `manifiesto_sha256` | texto | Hash del manifiesto de la copia forense usada (cuando existe) |
| `informe_id` | UUID (FK → Informe), nulo | Informe final generado (cuando existe) |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Auditoría → N Pruebas; 1 Auditoría → N Hallazgos; 1 Auditoría → 0..1 Informe.
**Reglas:**
- Una Auditoría no pasa a `EN_CURSO` sin una Autorización en estado `VIGENTE`.
- Si la Autorización se revoca o vence durante la ejecución, la Auditoría pasa a `CANCELADA` y sus Pruebas pendientes se cancelan.
- Una Auditoría `CERRADA` no admite nuevas Pruebas ni Hallazgos.

### 3.3 Prueba

Una ejecución concreta de una herramienta (o de un paso del pipeline) dentro de una auditoría.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `auditoria_id` | UUID (FK → Auditoría) | Auditoría a la que pertenece |
| `autorizacion_id` | UUID (FK → Autorización) | Autorización que la cubre (obligatoria) |
| `motor_id` | UUID (FK → Motor) | Motor/herramienta ejecutada |
| `nombre` | texto | Nombre de la prueba (EJEMPLO: `gitleaks-historia-git`) |
| `paso_pipeline` | enumeración | `INGESTA` / `INVENTARIO` / `SECRETOS` / `DEPENDENCIAS` / `SAST` / `FIRMAS` / `MALWARE` / `REVISION_MANUAL` / `CORRELACION` |
| `estado` | enumeración | `PENDIENTE` / `EN_COLA` / `EN_EJECUCION` / `COMPLETADO` / `FALLIDO` / `CANCELADO` |
| `trabajo_id` | texto, nulo | Identificador del trabajo en la cola |
| `entrada_ref` | texto | Referencia a la entrada: ruta de la copia forense + hash del manifiesto |
| `salida_ref` | texto, nulo | Referencia a la salida: ruta del archivo de resultados |
| `version_motor` | texto | Versión exacta del motor usado (EJEMPLO: `YARA-X 1.25.0`) |
| `iniciada_en` / `terminada_en` | fecha/hora, nulo | Tiempos de ejecución |
| `intentos` | entero | Número de intentos (reintentos por error transitorio) |
| `mensaje_error` | texto, nulo | Motivo del fallo, si lo hay |
| `creado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Prueba → N Hallazgos.
**Reglas:**
- Una Prueba solo se ejecuta con una Autorización vigente que cubra ese motor y ese paso; si no la hay, la Prueba no se crea (o se rechaza con `CANCELADO` y motivo).
- Un fallo por autorización no se reintenta; un fallo por error transitorio se reintenta 3 veces.
- Cada Prueba registra la versión exacta del motor; sin versión registrada, el resultado no es válido como evidencia.

### 3.4 Autorización

La aprobación formal que permite ejecutar pruebas sobre un objetivo, con alcance y ventana temporal acotados. Es la puerta de entrada de todo el sistema.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `AUT-2026-001`) |
| `auditoria_id` | UUID (FK → Auditoría) | Auditoría que cubre |
| `activo_id` | UUID (FK → Activo) | Objetivo exacto autorizado |
| `solicitada_por` | UUID (FK → Usuario) | Quién la solicitó |
| `aprobada_por` | UUID (FK → Usuario), nulo | Quién la aprobó (solo Propietario) |
| `aprobada_en` | fecha/hora, nulo | Cuándo se aprobó |
| `pruebas_permitidas` | lista de enumeración | Pasos del pipeline permitidos (mismos valores que `paso_pipeline`) |
| `dominios_autorizados` | lista de texto | Dominios/objetivos exactos cubiertos (coincidencia exacta, sin comodines implícitos) |
| `ventana_inicio` | fecha/hora | Inicio de la ventana temporal |
| `ventana_fin` | fecha/hora | Fin de la ventana temporal |
| `paso_actual` | entero (1–9) | Paso actual del sistema de aprobación en 9 pasos |
| `estado` | enumeración | `BORRADOR` / `PENDIENTE` / `VIGENTE` / `DENEGADA` / `REVOCADA` / `EXPIRADA` / `CONSUMIDA` |
| `motivo_decision` | texto, nulo | Motivo de la aprobación, denegación o revocación |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Autorización → N Pruebas.
**Reglas:**
- Solo el Propietario aprueba, deniega o revoca.
- Una Autorización no se extiende a otras pruebas ni a otros objetivos: cada ampliación es una Autorización nueva.
- Vencida la ventana temporal, la Autorización pasa a `EXPIRADA` y las Pruebas pendientes se cancelan.
- Una Autorización `DENEGADA`, `REVOCADA` o `EXPIRADA` no cubre ninguna Prueba nueva.

### 3.5 Hallazgo

Un resultado de análisis confirmado o en revisión. Es el centro del modelo: todo lo demás existe para producir, evidenciar y resolver hallazgos.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `HAL-2026-001`) |
| `auditoria_id` | UUID (FK → Auditoría) | Auditoría en la que apareció |
| `prueba_id` | UUID (FK → Prueba) | Prueba que lo detectó primero |
| `tipo` | enumeración | `SECRETO_EXPUESTO` / `WEBSHELL` / `BACKDOOR` / `CODIGO_SOSPECHOSO` / `DEPENDENCIA_VULNERABLE` / `MISCONFIGURACION` / `ACCESO_NO_AUTORIZADO` / `ARCHIVO_MODIFICADO` / `OTRO` |
| `matriz_id` | texto, nulo | ID de la matriz de detección (EJEMPLO: `BD-07`) cuando el tipo es puerta trasera |
| `titulo` | texto | Título claro del hallazgo |
| `descripcion` | texto | Qué es y por qué es sospechoso |
| `gravedad` | enumeración | `CRITICA` / `ALTA` / `MEDIA` / `BAJA` / `INFORMATIVA` |
| `confianza` | enumeración | `ALTA` / `MEDIA` / `BAJA` |
| `explotabilidad` | texto | Qué necesita un atacante para aprovecharlo |
| `impacto` | texto | Qué podría hacer un atacante con esto |
| `estado` | enumeración | `SOSPECHOSO` / `EN_REVISION` / `CONFIRMADO` / `FALSO_POSITIVO` / `NO_CONCLUYENTE` / `RESUELTO` |
| `segunda_tecnica` | texto, nulo | Segunda técnica independiente que lo confirma o descarta (obligatoria para `CONFIRMADO`) |
| `contexto_descartado` | texto, nulo | Por qué no es un script de build, un ejemplo o un test |
| `solucion_recomendada` | texto, nulo | Pasos concretos de corrección |
| `resuelto_en` | fecha/hora, nulo | Cuándo se resolvió |
| `resuelto_por` | UUID (FK → Usuario), nulo | Quién lo resolvió |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Hallazgo → N Evidencias (mínimo 1, obligatoria); N Hallazgos → N Incidentes.
**Reglas:**
- Un Hallazgo siempre referencia al menos una Evidencia con hash SHA-256; sin evidencia no existe el hallazgo.
- Un Hallazgo solo pasa a `CONFIRMADO` con una segunda técnica independiente registrada y revisión manual.
- Un Hallazgo marcado `FALSO_POSITIVO` queda registrado para no re-investigarlo en la siguiente auditoría.
- La gravedad y la confianza se fijan por el Analista en revisión manual, no por la herramienta sola.

### 3.6 Evidencia

La prueba documental de un hallazgo: archivo, líneas, hash y salida de la herramienta. Hereda la ficha de `06-plantilla-evidencias.md` del laboratorio.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `EVID-001`) |
| `hallazgo_id` | UUID (FK → Hallazgo) | Hallazgo al que pertenece |
| `archivo` | texto | Ruta relativa dentro de la copia forense |
| `lineas` | texto, nulo | Línea o rango de líneas (EJEMPLO: `12` o `12-18`) |
| `sha256_archivo` | texto (64 hex) | SHA-256 del archivo evidenciado |
| `commit` | texto, nulo | Commit que introdujo el contenido (hash + fecha + autor, si procede) |
| `fragmento` | texto, nulo | Fragmento relevante (código o texto; si contiene un secreto, redactado) |
| `salida_herramienta_ref` | texto | Ruta del archivo de salida en `01-analisis/` |
| `herramienta` | texto | Herramienta que lo detectó (EJEMPLO: `YARA-X`) |
| `version_herramienta` | texto | Versión exacta (EJEMPLO: `1.25.0`) |
| `regla_firma` | texto, nulo | Regla o firma que coincidió |
| `manifiesto_ref` | texto | Manifiesto SHA-256 usado (fecha y ruta) |
| `cuarentena_ref` | texto, nulo | Ruta en `02-cuarentena/` si se aisló una copia |
| `custodiado_por` | UUID (FK → Usuario) | Quién custodia la evidencia |
| `creado_en` | fecha/hora | Trazabilidad |

**Reglas:**
- `sha256_archivo` es obligatorio: sin hash no hay evidencia válida.
- El fragmento nunca contiene un valor real de secreto: si el hallazgo es un secreto, se registra solo tipo, muestra redactada (`<PRIM>…<ULTI>`) y hash del valor (ver `06-plantilla-evidencias.md` §2 del laboratorio).
- La evidencia se verifica contra el manifiesto SHA-256 en cada lectura.
- Si el archivo evidenciado cambia después, la evidencia queda marcada como desactualizada y se registra el cambio.

### 3.7 Usuario

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `nombre` | texto | Nombre completo |
| `correo` | texto único | Correo de acceso |
| `contrasena_hash` | texto | Hash de la contraseña con Argon2id + sal (longitud mínima 12 caracteres); nunca en texto plano (control 03 aprobado en Fase 0, §7) |
| `rol_id` | UUID (FK → Rol) | Rol asignado |
| `mfa_activo` | booleano | MFA activado o no (obligatorio para Propietario, Administrador y Analista) |
| `mfa_metodo` | texto, nulo | Método de MFA (EJEMPLO: `TOTP`) |
| `estado` | enumeración | `ACTIVO` / `BLOQUEADO` / `INACTIVO` |
| `ultimo_acceso_en` | fecha/hora, nulo | Último inicio de sesión |
| `intentos_fallidos` | entero | Intentos fallidos consecutivos (5 consecutivos → bloqueo temporal de 15 min; 10 acumulados en 1 hora → bloqueo de 1 h y aviso al Propietario; control 03 aprobado en Fase 0) |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Usuario → 1 Rol; 1 Usuario → N Auditorías (solicitadas), N Autorizaciones, N Hallazgos (resueltos), N Incidentes.
**Reglas:** cuentas individuales, sin cuentas compartidas; cada acción es atribuible a una persona.

### 3.8 Rol

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `nombre` | texto único | `PROPIETARIO` / `ADMINISTRADOR` / `ANALISTA` / `VERIFICADOR` / `LECTOR` |
| `descripcion` | texto | Qué puede hacer el rol |
| `permisos` | lista de texto | Permisos concretos (EJEMPLO: `auditoria.crear`, `autorizacion.aprobar`, `hallazgo.confirmar`, `informe.exportar`) |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Permisos por rol (resumen):**

| Permiso | Propietario | Administrador | Analista | Verificador | Lector |
|---|---|---|---|---|---|
| Ver Dashboard e informes | ✓ | ✓ | ✓ | ✓ | ✓ |
| Crear auditoría | ✓ | — | ✓ | — | — |
| Solicitar/lanzar pruebas (ejecuta el sistema) | ✓ | — | ✓ | — | — |
| Confirmar/descartar hallazgo | ✓ | — | ✓ | ✓ | — |
| Aprobar/denegar/revocar autorización | ✓ | — | — | — | — |
| Gestionar usuarios y roles | ✓ | ✓ | — | — | — |
| Configurar motores y seguridad | ✓ | ✓ | — | — | — |
| Exportar informes | ✓ | ✓ | ✓ | ✓ | — |
| Registrar/gestionar incidentes | ✓ | ✓ | ✓ | ✓ | — |
| Consultar registro de auditoría | ✓ | ✓ | — | — | — |

**Verbos (F0-H05):** *solicitar/lanzar* es la acción del usuario (crear el trabajo en la cola); *ejecutar* es la acción del sistema (el motor corre la herramienta). Nadie ejecuta directamente una herramienta.

**Qué puede ver el Lector y qué puede hacer el Verificador en cada módulo (F0-H04):** el **Lector** consulta el Dashboard, los informes y los incidentes; no solicita ni lanza trabajos, no ejecuta, no aprueba, no modifica ni exporta. El **Verificador** re-ejecuta verificaciones y revisa evidencias; confirma o descarta hallazgos (con doble técnica) y gestiona alertas de Blue Team; no solicita ni lanza trabajos nuevos, no ejecuta análisis nuevos ni aprueba autorizaciones. Solo el Propietario aprueba, deniega y revoca autorizaciones (F0-H01).

### 3.9 Incidente

Un suceso de seguridad que requiere seguimiento: nace de una alerta, de un hallazgo crítico o de un registro manual.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `INC-2026-001`) |
| `titulo` | texto | Título del incidente |
| `descripcion` | texto | Qué ocurrió o qué se sospecha |
| `gravedad` | enumeración | `CRITICA` / `ALTA` / `MEDIA` / `BAJA` |
| `estado` | enumeración | `ABIERTO` / `EN_INVESTIGACION` / `CONTENIDO` / `RESUELTO` / `CERRADO` |
| `activo_id` | UUID (FK → Activo), nulo | Activo afectado (si lo hay) |
| `responsable_id` | UUID (FK → Usuario) | Responsable del seguimiento |
| `origen` | enumeración | `ALERTA` / `HALLAZGO` / `MANUAL` |
| `fecha_apertura` | fecha/hora | Cuándo se abrió |
| `fecha_cierre` | fecha/hora, nulo | Cuándo se cerró |
| `resolucion` | texto, nulo | Cómo se resolvió |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Incidente → N Hallazgos (a través de tabla de unión `incidente_hallazgo`); 1 Incidente → N notas de cronología (tabla `incidente_nota`: `id`, `incidente_id`, `autor_id`, `fecha_hora`, `texto`).
**Reglas:** un incidente `CERRADO` no admite notas nuevas; la reapertura crea una entrada nueva en la cronología y queda registrada.

### 3.10 Motor

Una herramienta de análisis registrada en la plataforma, con su versión fijada.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `nombre` | texto único | Nombre (EJEMPLO: `YARA-X`, `ClamAV`, `Semgrep`, `Gitleaks`, `Trivy`, `Wazuh`, `zxcvbn`, `Hashcat`) |
| `categoria` | enumeración | `FIRMAS` / `MALWARE` / `SAST` / `SECRETOS` / `DEPENDENCIAS` / `SIEM` / `PASSWORD` |
| `version_fijada` | texto | Versión exacta (EJEMPLO: `1.25.0`) |
| `digest_sha` | texto, nulo | Suma SHA-256 o digest del binario/paquete fijado |
| `estado` | enumeración | `EN_LINEA` / `FUERA_DE_LINEA` / `DESACTIVADO` |
| `ultima_actualizacion_firmas` | fecha/hora, nulo | Última actualización de firmas o reglas |
| `origen_actualizacion` | texto, nulo | Origen permitido de la actualización (allow-list) |
| `configuracion` | texto (JSON) | Configuración del motor (reglas activas, rutas, límites) |
| `creado_en` / `actualizado_en` | fecha/hora | Trazabilidad |

**Relaciones:** 1 Motor → N Pruebas.
**Reglas:** la versión se fija por versión exacta y suma SHA-256; nunca se usan tags flotantes (`latest`); la actualización de firmas solo se hace desde orígenes permitidos.

### 3.11 Informe (entidad de apoyo)

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `codigo` | texto único | Código legible (EJEMPLO: `INF-2026-001`) |
| `auditoria_id` | UUID (FK → Auditoría) | Auditoría de origen |
| `titulo` | texto | Título del informe |
| `estado` | enumeración | `BORRADOR` / `FINAL` |
| `contenido_ref` | texto | Referencia al documento (Markdown + JSON) |
| `generado_por` | UUID (FK → Usuario) | Quién lo generó |
| `generado_en` | fecha/hora | Cuándo se generó |
| `exportaciones` | entero | Número de exportaciones (cada una queda en el registro de auditoría) |

**Regla:** un informe solo incluye hallazgos `CONFIRMADOS` con su evidencia; sin hallazgos confirmados, declara lo verificado y lo NO VERIFICADO.

### 3.12 Registro de auditoría (append-only, no es entidad de negocio)

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `fecha_hora` | fecha/hora | Cuándo ocurrió la acción |
| `usuario_id` | UUID (FK → Usuario), nulo | Quién (nulo solo para intentos de inicio de sesión fallidos sin usuario identificado) |
| `accion` | texto | Acción (EJEMPLO: `sesion.inicio`, `autorizacion.aprobar`, `prueba.ejecutar`, `evidencia.acceder`, `informe.exportar`) |
| `objeto_tipo` | texto | Tipo de objeto afectado (EJEMPLO: `Auditoria`, `Hallazgo`) |
| `objeto_id` | UUID, nulo | Identificador del objeto |
| `resultado` | enumeración | `EXITO` / `FALLO` / `DENEGADO` |
| `origen` | texto | Dirección de origen de la petición |
| `sesion_id` | UUID (FK → Sesion), nulo | Identificador de sesión (referencia a la entidad Sesión, §3.13; en el registro se usa el `id` o un hash truncado, nunca el identificador de sesión en texto plano) |
| `hash_encadenado` | texto | Hash de la entrada anterior + contenido (integridad) |

**Reglas:** append-only (no se edita ni se borra); las correcciones se añaden como entradas nuevas; su integridad se verifica por hash encadenado.

### 3.13 Sesión

Una sesión autenticada de un usuario. Sin esta entidad, la expiración, la revocación y el segundo factor no tienen dónde guardarse (control 03 aprobado en Fase 0, §2; hallazgo F0-H07).

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único de la sesión |
| `usuario_id` | UUID (FK → Usuario) | A quién pertenece |
| `dispositivo` | texto | Descripción del dispositivo (navegador / sistema, según la cabecera; nunca datos biométricos) |
| `ip_origen` | texto | Dirección de origen del inicio de sesión |
| `creada_en` | fecha/hora | Inicio de la sesión |
| `ultima_actividad_en` | fecha/hora | Última petición autenticada |
| `expira_en` | fecha/hora | Expiración absoluta: 8 horas desde `creada_en` |
| `mfa_verificado_en` | fecha/hora, nulo | Cuándo se verificó el segundo factor en esta sesión |
| `metodo_mfa` | texto, nulo | Método usado (ej.: `TOTP`) |
| `estado` | enumeración | `ACTIVA` / `EXPIRADA` / `REVOCADA` / `CERRADA` |
| `revocada_por` | UUID (FK → Usuario), nulo | Quién la revocó (el propio usuario o un Administrador) |
| `motivo_revocacion` | texto, nulo | Motivo registrado |
| `cerrada_en` | fecha/hora, nulo | Cuándo terminó (por expiración, revocación o cierre de sesión) |

**Reglas:**
- Una sesión pertenece a un solo usuario y a un solo dispositivo declarado. Un usuario puede tener varias sesiones activas (móvil + escritorio), cada una con su propio registro.
- El identificador de sesión que viaja en la cookie es un valor aleatorio opaco (mínimo 128 bits de entropía), sin relación derivable con el usuario. Nunca se guarda el identificador en texto plano en el registro de auditoría: en los registros se usa un hash truncado o el `id` de la entidad.
- Inactividad máxima: 30 minutos sin petición autenticada. Ventana de segundo factor (step-up) para autorizar: 15 minutos. Rotación del identificador cada 60 minutos de sesión activa.
- El estado es terminal para `EXPIRADA`, `REVOCADA` y `CERRADA`: una sesión terminada no se reanuda; el usuario inicia una sesión nueva.
- Revocar es inmediato y no se puede deshacer. Al cambiar la contraseña, al cambiar el rol, al desactivar o bloquear la cuenta, y al detectar uso anómalo, **todas** las sesiones del usuario pasan a `REVOCADA`.
- No existe «recordarme» indefinido.

### 3.14 Correspondencia entre solicitud (APR), autorización (AUT) y auditoría (AUD)

Una ejecución pasa por tres objetos con tres vocabularios de estado distintos (F0-H08; la misma tabla vive en `10-diseno-aprobacion.md` §4.2):

| Paso del flujo (9 pasos) | Solicitud `APR-XXX` (`10-…` §4) | Autorización `AUT-XXX` (§3.4) | Auditoría `AUD-XXX` (§3.2) |
|---|---|---|---|
| 1–5. Registro, alcance, propuesta, riesgos, revisión | `PROPUESTA` → `EN REVISIÓN` | `BORRADOR` (se crea con la solicitud) | `BORRADOR` |
| 6. Autorización expresa del Propietario | `APROBADA` | `PENDIENTE` → `VIGENTE` (al aprobarse) | `PENDIENTE_APROBACION` → `APROBADA` |
| 7. Ejecución | `APROBADA` (en ejecución) | `VIGENTE` | `EN_CURSO` |
| 8–9. Registro e informe | `EJECUTADA` | `CONSUMIDA` (o `EXPIRADA` si venció la ventana) | `EN_REVISION` → `CERRADA` |
| Denegación en revisión | `RECHAZADA` | `DENEGADA` | `CANCELADA` |
| Cancelación antes de ejecutar | `CANCELADA` | `DENEGADA` (si nunca se aprobó) o `EXPIRADA` (si venció la ventana sin ejecutar) | `CANCELADA` |
| Revocación (antes o durante la ejecución) | `REVOCADA` | `REVOCADA` | `CANCELADA` (sus pruebas pendientes se cancelan) |

**Regla de transición:** la Solicitud es el objeto que el usuario ve y decide; la Autorización es el objeto que el ejecutor comprueba (vigencia, alcance, ventana); la Auditoría es el objeto que agrupa el trabajo ejecutado. Los tres cambian de estado juntos en cada hito del flujo. Ningún objeto cambia de estado por sí solo: cada cambio queda en el registro inmutable con fecha, responsable y motivo, y el estado `CONSUMIDA` de la autorización solo existe como resultado de una ejecución completada (no se puede fijar a mano).

### 3.15 Registro de Autorización (DC-01, 2026-12-04)

La autorización documentada de un tercero para auditar su activo (amigos,
escuela — proyecto educativo, no comercial). **No confundir con la entidad
Autorización (AUT-XXX, §3.4):** esa es la aprobación interna del
Propietario para ejecutar pruebas; esta es la autorización del titular del
activo de tercero. Para un activo de tercero se exigen **las dos**.

| Campo | Tipo | Descripción |
|---|---|---|
| `id` | UUID (PK) | Identificador único |
| `activo_id` | UUID (FK → Activo) | Activo de tercero autorizado |
| `autorizador_nombre` | texto | Quién autoriza (nombre) |
| `relacion` | enumeración | `DUENO` / `ADMIN` / `PROFESOR` (relación del autorizador con el activo) |
| `contacto` | texto, nulo | Contacto del autorizador si lo hay (correo o teléfono; nunca credenciales) |
| `alcance` | texto | Alcance autorizado: qué pruebas se permiten sobre el activo |
| `fecha_autorizacion` | fecha/hora | Cuándo se otorgó |
| `fecha_vencimiento` | fecha/hora | Cuándo vence; sin registro válido y vigente no hay pruebas activas |
| `estado` | enumeración | `VIGENTE` / `EXPIRADA` / `REVOCADA` |
| `creado_por` | UUID (FK → Usuario) | Quién registró la autorización (solo el Propietario) |
| `hash` | texto | SHA-256 del contenido canónico del registro (integridad; cualquier alteración se detecta) |
| `creado_en` | fecha/hora | Creación del registro |

**Relaciones:** 1 Activo → N Registros de Autorización (el vigente es el que
cubre las pruebas; los anteriores quedan como historial).
**Reglas:**
- Un registro solo es válido si su estado es `VIGENTE` y su
  `fecha_vencimiento` no ha pasado; al vencer pasa a `EXPIRADA`
  automáticamente y las pruebas activas se bloquean.
- La revocación la hace solo el Propietario; es inmediata y queda en el
  registro de auditoría. Un registro `REVOCADA` o `EXPIRADA` no se reactiva.
- El registro es la autorización específica que exige la regla «no atacar
  sistemas de terceros / no escanear sin autorización específica»: sin él,
  un activo de tercero no es auditable.
- El `hash` se calcula sobre el contenido canónico (activo, autorizador,
  relación, alcance, fechas); cualquier cambio posterior exige un registro
  nuevo, no la edición del existente.

---

## 4. Estados posibles (resumen)

| Entidad | Estados |
|---|---|
| Activo | Estado operativo: `ACTIVO`, `INACTIVO`. Estado de verificación: `SIN_VERIFICAR`, `VERIFICADO`, `EXCLUIDO`, `BLOQUEADO_VERIFICACION` |
| Auditoría | `BORRADOR`, `PENDIENTE_APROBACION`, `APROBADA`, `EN_CURSO`, `EN_REVISION`, `CERRADA`, `CANCELADA` |
| Prueba | `PENDIENTE`, `EN_COLA`, `EN_EJECUCION`, `COMPLETADO`, `FALLIDO`, `CANCELADO` |
| Autorización | `BORRADOR`, `PENDIENTE`, `VIGENTE`, `DENEGADA`, `REVOCADA`, `EXPIRADA`, `CONSUMIDA` |
| Hallazgo | `SOSPECHOSO`, `EN_REVISION`, `CONFIRMADO`, `FALSO_POSITIVO`, `NO_CONCLUYENTE`, `RESUELTO` |
| Usuario | `ACTIVO`, `BLOQUEADO`, `INACTIVO` |
| Sesión | `ACTIVA`, `EXPIRADA`, `REVOCADA`, `CERRADA` |
| Incidente | `ABIERTO`, `EN_INVESTIGACION`, `CONTENIDO`, `RESUELTO`, `CERRADO` |
| Motor | `EN_LINEA`, `FUERA_DE_LINEA`, `DESACTIVADO` |
| Informe | `BORRADOR`, `FINAL` |

---

## 5. Reglas de integridad (resumen)

1. **Hallazgo → Evidencia:** todo Hallazgo tiene ≥ 1 Evidencia con `sha256_archivo` obligatorio.
2. **Prueba → Autorización:** toda Prueba referencia una Autorización `VIGENTE` que cubre su paso y su motor; sin ella, la Prueba no se ejecuta.
3. **Autorización no extensible:** una Autorización cubre un solo Activo y las pruebas listadas; cualquier ampliación es una Autorización nueva.
4. **Doble técnica:** un Hallazgo solo llega a `CONFIRMADO` con `segunda_tecnica` registrada y revisión manual.
5. **Sin secretos reales:** ningún campo del modelo guarda valores de claves, tokens o contraseñas.
6. **Borrado lógico:** el borrado normal es un cambio de estado con fecha y responsable; el borrado físico solo lo permite la política de retención.
7. **Auditoría cerrada, inmutable:** una Auditoría `CERRADA` no admite nuevas Pruebas ni Hallazgos; las correcciones se hacen en una Auditoría nueva o en un informe complementario.

---

## 6. Retención y borrado de evidencias

| Dato | Retención | Borrado |
|---|---|---|
| Fichas de evidencia y salidas de herramientas | Mínimo 1 año desde el cierre de la auditoría (o el periodo que fije el Propietario en Configuración) | Borrado lógico primero; borrado físico solo por el Propietario, con registro en el registro de auditoría |
| Copia forense y manifiesto SHA-256 | Mientras la auditoría esté abierta o en revisión; después, según la política de retención | El borrado de la copia forense exige confirmación del Propietario y queda registrado; el manifiesto se conserva como prueba de lo que se analizó |
| Cuarentena | Hasta que el hallazgo asociado se resuelva o se descarte como falso positivo | Igual que la evidencia: borrado lógico, luego físico con registro |
| Informes finales | Conservación indefinida salvo decisión expresa del Propietario | Nunca se borra un informe final sin registrar quién lo borró, cuándo y por qué |
| Registro de auditoría | Conservación indefinida | No se borra; si una norma exige su borrado, se hace por exportación y archivo, con registro del propio borrado |
| Datos de ejemplo (DEMO/SIMULADO) | Sin retención: se pueden borrar en cualquier momento | Borrado inmediato, sin registro obligatorio (no son datos reales) |

**Reglas de retención:**

- El borrado físico de cualquier evidencia exige aprobación del Propietario y queda registrado (quién, qué, cuándo, motivo).
- Antes de borrar una evidencia, se verifica que su hallazgo esté `RESUELTO` o `FALSO_POSITIVO` y que su informe final ya exista.
- El manifiesto SHA-256 se conserva aunque se borre la copia forense: es la prueba de qué se analizó.
- Ningún borrado elimina entradas del registro de auditoría.

---

## 7. Decisiones de modelo (resumen)

1. **14 entidades** (12 de negocio + Informe + Registro de auditoría): Activo, Auditoría, Prueba, Autorización, Hallazgo, Evidencia, Usuario, Rol, Incidente, Motor, Sesión, RegistroAutorizacion (DC-01, 2026-12-04).
2. **El Hallazgo es el centro:** todo Hallazgo tiene Evidencia con SHA-256 obligatorio; sin evidencia no hay hallazgo.
3. **La Autorización es la puerta:** toda Prueba exige una Autorización vigente y acotada; la autorización no se extiende.
4. **Doble técnica obligatoria** para confirmar un hallazgo.
5. **Sin secretos reales en el modelo:** ningún campo guarda valores de claves, tokens o contraseñas.
6. **Borrado lógico por defecto;** el borrado físico lo aprueba el Propietario y queda registrado.
7. **El registro de auditoría es append-only** con hash encadenado y conservación indefinida.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H07 — Entidad Sesión añadida (§3.13, 13 campos según el control 03 §2; ver nota en el registro de correcciones sobre el conteo) y `sesion_id` del registro de auditoría convertido en FK → Sesión (§3.12).
- F0-H08 — Entidad Activo ampliada con los 8 campos nuevos del control 02 §3.3 (`estado_verificacion`, `metodo_verificacion`, `evidencia_verificacion_ref`, `verificado_en`, `verificacion_caduca_en`, `token_verificacion_hash`, `intentos_fallidos_verificacion`, `motivo_exclusion`); estados operativo y de verificación separados (§3.1, §4). Tabla de correspondencia APR ↔ AUT ↔ AUD con regla de transición (§3.14).
- F0-H05 — Verbos unificados: «Ejecutar pruebas» sustituido por «Solicitar/lanzar pruebas (ejecuta el sistema)» (§3.8); definidos qué puede ver el Lector y qué puede hacer el Verificador.
- F0-H10 — Parámetros fijados: Argon2id, 12 caracteres mínimo, 5 intentos fallidos → 15 min, reintentos de trabajo 3 (§3.3, §3.7).
- F0-H04 — Roles unificados en el conjunto A (Propietario, Administrador, Analista, Verificador, Lector) en §3.8.

## Cambio DC-01 — Modelo de autorización (decisión del propietario, 2026-12-04)

- Entidad **RegistroAutorizacion** añadida (§3.15, 12 campos): autorización
  documentada de un tercero (amigos, escuela) con autorizador, relación,
  contacto, alcance, fechas, estado y hash de integridad. Distinta de la
  entidad Autorización interna (AUT-XXX, §3.4).
- Entidad Activo (§3.1): campo nuevo `origen` (`PROPIO` / `TERCERO`) y regla
  actualizada — los activos de terceros son auditables con un Registro de
  Autorización válido y vigente; las pruebas activas exigen las dos
  autorizaciones (AUT vigente + registro vigente).
- Total de entidades: 13 → **14**. La copia de seguridad
  `diseno-original-fase0/` no se toca.

*Documento de diseño. Sin implementación, sin base de datos creada. Los ejemplos de identificadores y códigos son ficticios.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
