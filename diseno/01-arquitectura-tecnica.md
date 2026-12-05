# 01 — Arquitectura técnica de Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha de diseño:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin auditoría ejecutada. Sin hallazgos reales.
**Base:** operacionaliza el diseño del laboratorio LAB-ORACULO-SEG (`~/workspace/your_files/laboratorio-ciberseguridad/`). Todo lo referido a ese laboratorio se reutiliza; aquí no se reevalúan las herramientas.
**Principio rector:** Zayd-A es una plataforma de diseño y orquestación. No ataca, no escanea en vivo, no se conecta a producción y no guarda credenciales reales.

> **Regla de ejemplos.** Todo ejemplo de hallazgo, dato o evidencia en este documento es ficticio y va marcado como EJEMPLO o DEMO/SIMULADO. No se describe ninguna vulnerabilidad real.

---

## 1. Visión general

Zayd-A organiza el trabajo del laboratorio de ciberseguridad en una plataforma web adaptable (móvil, tableta, escritorio) con nueve subsistemas que trabajan juntos pero nunca se mezclan con los sistemas auditados:

| # | Subsistema | Función |
|---|---|---|
| 1 | Frontend web adaptable | Interfaz de usuario: Dashboard, Attack Surface, Password Lab, Red Team, Blue Team, Backdoor Hunter, Aprobaciones, Informes, Incidentes, Configuración |
| 2 | Backend de orquestación | API interna, reglas de negocio, autorización de pruebas, planificación de trabajos |
| 3 | Motor independiente de análisis | Ejecuta las herramientas del laboratorio (YARA-X, ClamAV, Semgrep, Gitleaks, Trivy, Wazuh) sobre copias aisladas |
| 4 | Cola de trabajos | Desacopla la interfaz de la ejecución: cada análisis es un trabajo en cola, con estado, prioridad y reintentos |
| 5 | Gestor de autorizaciones | Sistema de aprobación en 9 pasos: ninguna prueba se ejecuta sin una autorización vigente, firmada y acotada |
| 6 | Registro de auditoría | Registro inmutable (append-only) de cada acción: quién, qué, cuándo, sobre qué, con qué resultado |
| 7 | Almacenamiento seguro de evidencias | Copias forenses en solo lectura, manifiesto SHA-256, cuarentena, cifrado en reposo |
| 8 | Gestión de usuarios y roles | Identidad, autenticación robusta, MFA, control de acceso por roles (RBAC), sesiones |
| 9 | Sistema de informes | Generación de informes PDF/JSON desde hallazgos y evidencias, sin secretos reales |

---

## 2. Diagrama de arquitectura (ASCII)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          USUARIOS (navegador)                              │
│              iPhone / Android · tableta · escritorio · pantalla grande     │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │ HTTPS (TLS 1.2+)
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  FRONTEND WEB ADAPTABLE (01)                                              │
│  Páginas: Dashboard · Activos · Password Lab · Red Team · Blue Team ·     │
│  Backdoor Hunter · Aprobaciones · Informes · Incidentes · Configuración   │
│  Tema oscuro #030712 · rótulo DEMO/SIMULADO siempre visible en datos demo │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │ API interna (JSON, autenticada, CSRF)
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  BACKEND DE ORQUESTACIÓN (02)                                             │
│  ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐   │
│  │ Gestor de          │  │ Cola de trabajos   │  │ Sistema de         │   │
│  │ autorizaciones (05)│  │ (04)               │  │ informes (09)      │   │
│  │ 9 pasos, firmas,   │  │ trabajos con       │  │ PDF/JSON,          │   │
│  │ alcance acotado    │  │ estado y reintentos│  │ plantillas         │   │
│  └────────┬───────────┘  └────────┬───────────┘  └────────┬───────────┘   │
│  ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐   │
│  │ Usuarios y roles   │  │ Registro de        │  │ Almacén de         │   │
│  │ (08) RBAC + MFA    │  │ auditoría (06)     │  │ evidencias (07)    │   │
│  │ sesiones protegidas│  │ append-only        │  │ RO + SHA-256 +     │   │
│  └────────────────────┘  └────────────────────┘  │ cifrado en reposo  │   │
└──────────────────────────────┬──────────────────┴──────────────────────────┘
                               │ trabajos (un solo sentido: el motor
                               │ recibe órdenes, nunca devuelve control)
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  MOTOR INDEPENDIENTE DE ANÁLISIS (03) — proceso aislado, sin red a prod   │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐         │
│  │ YARA-X   │ │ ClamAV   │ │ Semgrep  │ │ Gitleaks │ │ Trivy    │         │
│  │ 1.25.0   │ │ 1.5.5    │ │ CE       │ │ v8.30.1  │ │ v0.77.0  │         │
│  └──────────┘ └──────────┘ │ 1.188.0  │ └──────────┘ └──────────┘         │
│  ┌──────────────────────┐  └──────────┘  ┌──────────────────────┐        │
│  │ YARA Rules (curada)  │                │ Password Lab:        │        │
│  │ webshells, commit    │                │ SecLists · zxcvbn ·  │        │
│  │ fijado               │                │ Hashcat (local)      │        │
│  └──────────────────────┘                └──────────────────────┘        │
│  Wazuh 4.14.11 (Fase 6 del plan, SIEM/FIM continuo, proceso separado)     │
└─────────────────────────────────────────────────────────────────────────────┘
                               ▲
                               │ solo lectura: copia forense + manifiesto
┌─────────────────────────────────────────────────────────────────────────────┐
│  ZONA DE EVIDENCIAS (07)                                                  │
│  00-custodia/ (copia forense RO + MANIFIESTO-SHA256.txt)                  │
│  01-analisis/ (salidas por herramienta y fecha) · 02-cuarentena/ (copias)│
│  03-informes/ (fichas de evidencia, sin secretos) · 04-herramientas/     │
│  (binarios fijados por versión y SHA)                                     │
└─────────────────────────────────────────────────────────────────────────────┘

        ✕ Zayd-A nunca comparte red ni proceso con el sistema auditado
        ✕ Sin salida hacia Vercel / Supabase / GitHub del objetivo
        ▲ Salida controlada: solo las seis salidas permitidas S-1 a S-6 (§6, control 01)
```

---

## 3. Componentes y responsabilidades

### 3.1 Frontend web adaptable (01)

| Responsabilidad | Detalle |
|---|---|
| Presentación | Todas las pantallas de la plataforma; tema oscuro predeterminado con los tokens de diseño de Zayd-A |
| Rótulo de estado | Todo dato de ejemplo o simulado lleva el rótulo DEMO/SIMULADO siempre visible; los datos reales (cuando existan, tras una auditoría autorizada) nunca llevan ese rótulo |
| Sin lógica de seguridad | No decide autorizaciones ni ejecuta análisis; solo pide acciones al backend y muestra sus resultados |
| Acceso | Responsive: iPhone/Android, tabletas, escritorio, pantallas grandes (ver `02-diseno-visual.md`) |

### 3.2 Backend de orquestación (02)

| Responsabilidad | Detalle |
|---|---|
| API interna | Endpoints JSON autenticados; cada llamada pasa por RBAC y por el registro de auditoría |
| Reglas de negocio | Valida que toda prueba tenga autorización vigente; rechaza cualquier ejecución fuera de alcance |
| Planificación | Crea trabajos en la cola, asigna prioridad, gestiona reintentos y cancelaciones |
| Informes | Compone PDF/JSON a partir de hallazgos y evidencias aprobadas |
| Sin ejecución directa | Nunca ejecuta una herramienta de análisis en su propio proceso; delega siempre en el motor (03) a través de la cola |

### 3.3 Motor independiente de análisis (03)

| Responsabilidad | Detalle |
|---|---|
| Ejecución aislada | Corre en proceso (y, en despliegue real, en máquina o contenedor) separado del backend y del frontend |
| Herramientas | YARA-X 1.25.0, YARA Rules curada, ClamAV 1.5.5, Semgrep CE 1.188.0, Gitleaks v8.30.1, Trivy v0.77.0; Wazuh 4.14.11, componente de la Fase 6 del plan (integraciones) |
| Entrada única | Solo lee la copia forense en solo lectura; nunca toca producción ni el sistema auditado vivo |
| Salida | Resultados normalizados al modelo de Hallazgo/Evidencia (ver `12-modelo-datos.md` y `13-integraciones.md`); cada salida registra herramienta, versión y hash del manifiesto usado |
| Doble técnica | Ningún hallazgo se confirma con una sola herramienta: cada familia de hallazgo exige dos técnicas independientes + revisión manual (regla heredada del laboratorio) |

### 3.4 Cola de trabajos (04)

| Responsabilidad | Detalle |
|---|---|
| Desacoplo | La interfaz nunca espera a un análisis: crea el trabajo y sigue; el motor lo toma cuando puede |
| Estados | `PENDIENTE → EN_COLA → EN_EJECUCIÓN → COMPLETADO / FALLIDO / CANCELADO` |
| Reintentos | Un trabajo fallido por error transitorio se reintenta 3 veces; un fallo por autorización no se reintenta |
| Trazabilidad | Cada trabajo guarda: quién lo pidió, autorización asociada, herramienta, versión, entrada (hash del manifiesto), salida, duración |
| Límites | Concurrencia máxima configurable; trabajos pesados (Trivy, Semgrep) no bloquean los ligeros |

### 3.5 Gestor de autorizaciones (05)

| Responsabilidad | Detalle |
|---|---|
| Aprobación en 9 pasos | Flujo obligatorio: REGISTRO → ALCANCE → PROPUESTA → RIESGOS → REVISIÓN → AUTORIZACIÓN → EJECUCIÓN → REGISTRO → INFORME (mismos nombres que en `10-diseno-aprobacion.md` §2) |
| Acotación | Cada autorización define: objetivo exacto, pruebas permitidas, ventana temporal, responsable, revocación |
| Vigencia | Una prueba solo se ejecuta con una autorización vigente; vencida o revocada, la ejecución se rechaza |
| No extensible | Una autorización no se extiende a otras pruebas ni a otros objetivos; cada ampliación es una autorización nueva |
| Firma | La aprobación queda firmada (usuario, fecha, alcance) y registrada en el registro de auditoría |

### 3.6 Registro de auditoría (06)

| Responsabilidad | Detalle |
|---|---|
| Inmutable | Append-only: las entradas no se editan ni se borran; las correcciones se añaden como entradas nuevas que referencian a la anterior |
| Contenido | Usuario, fecha/hora, acción, objeto afectado, resultado, dirección de origen, identificador de sesión |
| Cobertura | Inicio de sesión, cambios de rol, solicitudes y decisiones de autorización, creación y cancelación de trabajos, acceso a evidencias, exportación de informes, cambios de configuración |
| Retención | Conservado según la política de retención definida en `12-modelo-datos.md`; su borrado (si procede) requiere aprobación del propietario y queda registrado |

### 3.7 Almacenamiento seguro de evidencias (07)

| Responsabilidad | Detalle |
|---|---|
| Custodia | Copia forense en solo lectura + manifiesto SHA-256 (zonas heredadas del laboratorio: `00-custodia/` a `04-herramientas/`) |
| Cuarentena | Copias de archivos sospechosos, aisladas, sin ejecución |
| Cifrado | Cifrado en reposo de las evidencias y de los informes que las referencian |
| Sin secretos reales | Las evidencias nunca contienen valores de claves, tokens o contraseñas: solo tipo, ubicación, muestra redactada y hash (regla del laboratorio, §5 de `01-informe-arquitectura.md`) |
| Verificación | Cada lectura de una evidencia se verifica contra el manifiesto SHA-256 |

### 3.8 Gestión de usuarios y roles (08)

| Responsabilidad | Detalle |
|---|---|
| Identidad | Cuentas individuales, sin cuentas compartidas; cada acción es atribuible a una persona |
| Roles | Propietario, Administrador, Analista, Verificador, Lector (ver `12-modelo-datos.md`, entidad Rol) |
| Autenticación | Contraseña robusta + MFA obligatorio para roles con capacidad de aprobar o ejecutar |
| Sesiones | Sesiones con expiración, revocación y registro; sin sesiones permanentes |
| Mínimo privilegio | Cada rol ve y hace solo lo que necesita; el Lector no ejecuta ni aprueba |

### 3.9 Sistema de informes (09)

| Responsabilidad | Detalle |
|---|---|
| Generación | PDF y JSON a partir de hallazgos confirmados y evidencias; plantilla vacía hasta la ejecución (como `09-informe-final-auditoria.md` del laboratorio) |
| Sin hallazgos inventados | Un informe nunca contiene hallazgos que no existan en el modelo de datos con su evidencia asociada |
| Exportación | La exportación queda registrada en el registro de auditoría (quién, qué informe, cuándo) |
| Formato | Markdown + JSON como fuente; PDF como presentación |

---

## 4. Flujo de una auditoría de extremo a extremo

```
1. SOLICITUD
   El Analista crea una Auditoría: objetivo, alcance, pruebas propuestas.
   Estado: BORRADOR. Nada se ejecuta.

2. AUTORIZACIÓN (9 pasos)
   Propietario revisa el alcance → aprueba o rechaza → la autorización
   queda firmada con objetivo exacto, pruebas permitidas y ventana temporal.
   Estado de la Autorización: VIGENTE.

3. INGESTA FORENSE
   El Custodio prepara la copia forense del objetivo autorizado, en solo
   lectura, y genera el manifiesto SHA-256. La copia queda en 00-custodia/.
   Ninguna herramienta escribe sobre ella.

4. PLANIFICACIÓN
   El backend crea trabajos en la cola, uno por herramienta y paso del
   pipeline (secretos → dependencias → SAST → firmas → malware), cada uno
   ligado a la Autorización vigente.

5. EJECUCIÓN (motor aislado)
   El motor toma los trabajos en orden, ejecuta cada herramienta sobre la
   copia forense y devuelve resultados normalizados. La cola registra
   herramienta, versión y hash del manifiesto.

6. REVISIÓN MANUAL (doble técnica)
   El Analista revisa cada coincidencia: la confirma solo si una segunda
   técnica independiente la respalda; si no, la marca como falso positivo
   y la registra para no re-investigarla.

7. EVIDENCIA
   Cada hallazgo confirmado genera una ficha de evidencia (plantilla del
   laboratorio, `06-plantilla-evidencias.md`): archivo, líneas, SHA-256,
   regla, gravedad, confianza, solución recomendada, cadena de custodia.

8. INFORME
   El sistema de informes compone el informe final (PDF/JSON) solo con
   hallazgos confirmados y sus evidencias. Sin hallazgos confirmados, el
   informe dice lo que se verificó y lo que quedó NO VERIFICADO; nunca
   afirma que el objetivo esté limpio.

9. CIERRE Y ARCHIVO
   La Auditoría pasa a CERRADA; la Autorización pasa a CONSUMIDA o
   EXPIRADA; las evidencias quedan archivadas con su retención definida;
   todo queda en el registro de auditoría.
```

**Reglas del flujo:**

- Si la autorización vence o se revoca en mitad de la ejecución, los trabajos pendientes se cancelan y los que están en curso se detienen.
- Si un trabajo falla por error de herramienta, se reintenta; si falla por falta de autorización, no se reintenta.
- Ningún paso se salta: el informe no se genera sin revisión manual previa.

---

## 5. Interfaces entre módulos

| Origen → Destino | Interfaz | Contenido |
|---|---|---|
| Frontend → Backend | API interna JSON autenticada (HTTPS) | Solicitudes de acciones; respuestas con datos y estado |
| Backend → Cola | Creación y consulta de trabajos | Trabajo: id, tipo, autorización, prioridad, estado |
| Cola → Motor | Entrega de trabajos (un solo sentido) | Trabajo + referencia a la copia forense (ruta + hash de manifiesto) |
| Motor → Backend | Devolución de resultados | Resultados normalizados (Hallazgo/Evidencia), con herramienta y versión |
| Backend → Evidencias | Lectura/escritura controlada | Fichas, salidas de herramientas, manifiestos; siempre con verificación SHA-256 |
| Backend → Registro | Escritura append-only | Entradas de auditoría por cada acción relevante |
| Backend → Informes | Datos para componer | Hallazgos confirmados + evidencias + metadatos de la auditoría |
| Gestor de autorizaciones → Backend | Verificación de vigencia | ¿La autorización existe, está vigente y cubre esta prueba? (sí/no) |
| Wazuh (Fase 6 del plan) → Backend | Ingesta de alertas | Alertas de integridad (FIM) y correlación de registros del propio laboratorio |

**Reglas de interfaz:**

- El motor nunca llama al frontend ni al backend para pedir más datos: recibe todo lo necesario con el trabajo.
- El motor nunca tiene credenciales de ningún sistema: no las necesita, porque solo lee copias locales.
- Ninguna interfaz acepta rutas, URLs o comandos arbitrarios del usuario: todos los parámetros se validan contra listas permitidas.

---

## 6. Separación entre Zayd-A y los sistemas auditados

| Regla | Detalle |
|---|---|
| Redes distintas | Zayd-A nunca está en la misma red que el objetivo auditado; no hay ruta de red entre ambos |
| Procesos distintos | El motor de análisis corre en proceso separado del backend; en despliegue real, en máquina o contenedor separado |
| Copias, no sistemas vivos | El análisis se hace sobre copias forenses aisladas, nunca sobre producción ni sobre el sistema vivo |
| Sin credenciales de producción | En el laboratorio no entra ningún secreto real de producción; solo tipo, ubicación, muestra redactada y hash |
| Sin conexiones salientes a producción | El laboratorio no se conecta a Vercel, Supabase ni GitHub del objetivo; la revisión de consolas es documental y la hace el propietario |
| Salida controlada | Las únicas salidas de red permitidas son las seis del inventario S-1 a S-6 (control 01 aprobado en Fase 0, ver `controles-pendientes/01-control-ssrf-ejecutor.md` §2): S-1 actualización de firmas y bases de CVE; S-2 verificación de propiedad V-1 por HTTP(S); S-3 verificación de propiedad V-2 por DNS; S-4 despliegue temporal aislado de Red Team; S-5 comprobación de filtraciones por k-anonimato (solo con autorización expresa del Propietario); S-6 `npm audit` en solo lectura (BD-25). Cualquier otro destino se rechaza antes de resolver DNS. |

---

## 7. Escalabilidad y límites

| Aspecto | Diseño | Límite declarado |
|---|---|---|
| Concurrencia | Cola con trabajadores configurables; un trabajo por herramienta y auditoría a la vez | El motor no ejecuta más trabajos en paralelo que los trabajadores configurados; el exceso espera en cola |
| Tamaño de la copia forense | Inventario por archivo con SHA-256; el manifiesto crece linealmente con el número de archivos | Copias muy grandes se dividen por componente; no hay análisis de una copia mayor que el disco disponible |
| Herramientas pesadas | Wazuh es componente de la Fase 6 del plan (integraciones) y va en máquina dedicada; Trivy y Semgrep se ejecutan de uno en uno | En la máquina actual del laboratorio (~7,7 GB de RAM) Wazuh no convive con el resto (decisión heredada del laboratorio) |
| Retención | Evidencias e informes con retención definida (ver `12-modelo-datos.md`) | El almacenamiento crece con cada auditoría; la limpieza es manual y queda registrada |
| Usuarios | RBAC con roles fijos; sin jerarquías anidadas | La plataforma es para un equipo pequeño; no es multi-inquilino |
| Red | Sin acceso a producción; salida solo a orígenes de firmas | Cualquier origen nuevo requiere aprobación y alta explícita en la allow-list |

**Límites honestos (heredados del laboratorio):**

- Sin acceso a producción no se puede verificar nada real; el diseño no prueba que un sistema esté limpio.
- Las firmas no detectan puertas traseras a medida sin firma; Semgrep CE no analiza entre archivos; Gitleaks no recibe nuevas reglas.
- La limpieza absoluta no se puede afirmar: el informe final solo dice lo que se verificó con las técnicas aplicadas.

---

## 8. Seguridad del propio Zayd-A

Zayd-A guarda evidencias sensibles y orquesta herramientas potentes; su propia seguridad es parte del diseño, no un añadido.

### 8.1 Autenticación robusta y MFA

| Medida | Detalle |
|---|---|
| Contraseñas | Longitud mínima 12 caracteres; hash Argon2id con sal única y parámetros de coste fijados en Configuración y registrados; nunca en texto plano (control 03 aprobado en Fase 0, ver `controles-pendientes/03-control-sesiones.md` §7) |
| MFA | Obligatorio para Propietario, Administrador y Analista; opcional recomendado para Verificador y Lector |
| Bloqueo | Bloqueo temporal de 15 minutos tras 5 intentos fallidos consecutivos de inicio de sesión (10 acumulados en 1 hora → bloqueo de 1 hora y aviso al Propietario); cada intento fallido queda en el registro de auditoría (control 03 aprobado en Fase 0) |
| Recuperación | La recuperación de acceso la hace un Administrador, nunca por enlace automático sin verificación |

### 8.2 Control de acceso por roles (RBAC)

| Rol | Puede | No puede |
|---|---|---|
| Propietario | Todo, incluida la aprobación de autorizaciones y el borrado con registro | — |
| Administrador | Gestionar usuarios, roles, motores y configuración | Aprobar autorizaciones (solo el Propietario) |
| Analista | Crear auditorías, solicitar/lanzar trabajos, redactar evidencias | Aprobar autorizaciones; cambiar roles |
| Verificador | Re-ejecutar verificaciones, revisar evidencias, confirmar o descartar hallazgos con doble técnica | Solicitar/lanzar trabajos nuevos; ejecutar análisis nuevos; aprobar |
| Lector | Consultar Dashboard, informes e incidentes | Solicitar/lanzar, ejecutar, aprobar, modificar, exportar |

- **Verbos (definición única, F0-H05):** *solicitar/lanzar* es la acción del usuario (crear el trabajo en la cola); *ejecutar* es la acción del sistema (el motor corre la herramienta). Ningún usuario ejecuta directamente una herramienta: el Analista solicita/lanza trabajos y el sistema los ejecuta. Las tablas de permisos de `10-diseno-aprobacion.md` §9 y `12-modelo-datos.md` §3.8 usan los mismos verbos.
- Cada endpoint de la API verifica el rol antes de ejecutar la acción; el frontend oculta lo que el rol no puede hacer, pero la decisión real está en el backend.
- Los cambios de rol quedan en el registro de auditoría.

### 8.3 Protección de sesiones

| Medida | Detalle |
|---|---|
| Expiración | Expiración absoluta de 8 horas desde el inicio de la sesión e inactividad máxima de 30 minutos; rotación del identificador de sesión cada 60 minutos; ventana de segundo factor (step-up) de 15 minutos para autorizar (entidad Sesión en `12-modelo-datos.md` §3.13; control 03 aprobado en Fase 0) |
| Revocación | El usuario puede cerrar todas sus sesiones; el Administrador puede revocar la sesión de cualquier usuario |
| Transporte | Solo HTTPS; cookies de sesión con marcas de seguridad (`HttpOnly`, `Secure`, `SameSite`) |
| Sin sesiones permanentes | No existe "recordarme" indefinido |

### 8.4 Cifrado de evidencias

| Medida | Detalle |
|---|---|
| En reposo | Evidencias, fichas e informes cifrados en reposo |
| En tránsito | TLS 1.2 o superior entre navegador y backend, y entre backend y motor |
| Claves | Las claves de cifrado se guardan fuera del almacén de evidencias y se rotan según la política de Configuración; nunca se escriben en un documento de diseño ni en un informe |
| Integridad | Cada evidencia lleva su hash SHA-256; cualquier lectura se verifica contra el manifiesto |

### 8.5 Registro inmutable de acciones

- Append-only: las entradas no se editan ni se borran (ver §3.6).
- Cubre: inicios de sesión, cambios de rol, autorizaciones, trabajos, acceso a evidencias, exportaciones, cambios de configuración.
- El registro mismo está protegido contra modificación: su integridad se verifica periódicamente (hash encadenado por entrada).

### 8.6 Protección CSRF y XSS

| Medida | Detalle |
|---|---|
| CSRF | Tokens anti-CSRF en cada acción que modifica estado; verificación de origen en la API |
| XSS | Todo contenido generado por el usuario o por una herramienta se escapa al mostrarse; nunca se inserta HTML sin escapar en la interfaz |
| Cabeceras | Cabeceras de seguridad: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` |
| Datos de herramientas | La salida de una herramienta (nombres de archivo, fragmentos de código) se trata como contenido no confiable y se escapa antes de mostrarse |

### 8.7 Validación de dominios autorizados

- Cada Auditoría define su lista de dominios y objetivos autorizados; el backend rechaza cualquier objetivo fuera de esa lista.
- La lista se fija en la autorización firmada; no se amplía por petición de la interfaz ni por un trabajo en curso.
- Los dominios se validan por coincidencia exacta (sin comodines implícitos) salvo que la autorización lo declare expresamente.
- Las dos listas de destinos permitidos (A global de orígenes y B por autorización) se definen en el control 02, aprobado en Fase 0 (ver `controles-pendientes/02-control-destinos-permitidos.md`). Solo el Propietario cambia la lista A.

### 8.8 Restricción de conexiones salientes y protección SSRF

| Medida | Detalle |
|---|---|
| Allow-list de salida | Solo las seis salidas permitidas S-1 a S-6 (control 01 aprobado en Fase 0, §2): actualización de firmas y bases de CVE (S-1), verificación V-1 por HTTP(S) (S-2), verificación V-2 por DNS (S-3), despliegue temporal aislado de Red Team (S-4), k-anonimato (S-5, solo con autorización expresa del Propietario) y `npm audit` en solo lectura (S-6). Cualquier otro destino se bloquea |
| Sin reenvío arbitrario | El motor no reenvía peticiones a URLs dadas por el usuario; no existe ningún endpoint de proxy |
| SSRF | Ninguna entrada del usuario se usa como URL de destino; las URLs internas se resuelven solo contra la allow-list y se rechazan las direcciones privadas (RFC 1918, localhost, metadatos de nube). Algoritmo de validación en 5 pasos y 10 rangos bloqueados en el control 01 aprobado en Fase 0 (pruebas de aceptación SSRF-01 a SSRF-12) |
| DNS | Resolución controlada; sin rebinding: la dirección resuelta se valida antes de conectar y queda fijada (pinned) para esa petición |

### 8.9 Aislamiento de procesos y límites de recursos

| Medida | Detalle |
|---|---|
| Procesos separados | Frontend, backend, motor y Wazuh (Fase 6 del plan) corren en procesos separados; el motor no comparte memoria ni credenciales con el backend |
| Sin ejecución de muestras | Los archivos en cuarentena nunca se ejecutan; el análisis es estático y por firmas |
| Límites de recursos | Cada trabajo tiene límite de CPU, memoria y tiempo de ejecución; al superarlo, el trabajo se cancela y queda registrado |
| Tiempo máximo | Ningún trabajo corre indefinidamente: expira por tiempo y libera recursos |

### 8.10 Protección de secretos

- Zayd-A no guarda credenciales reales de producción en ningún sitio (ni en la base de datos, ni en archivos, ni en informes).
- Los secretos propios de la plataforma (claves de cifrado, credenciales de servicio internas) se guardan en un almacén de secretos del entorno, nunca en el código ni en documentos; en los documentos solo aparecen marcadores como `<TOKEN>`.
- Si una herramienta encuentra un posible secreto en la copia forense, se registra solo tipo, ubicación, muestra redactada y hash (regla del laboratorio).

### 8.11 El motor de pruebas no debe poder usarse como proxy de ataques contra terceros

Este es el riesgo central de cualquier plataforma con capacidad de análisis: que alguien la use para atacar sistemas que no le pertenecen. Zayd-A lo impide por diseño, en varias capas:

| Capa | Medida |
|---|---|
| 1. Allowlist de dominios autorizados | El motor solo acepta objetivos que figuran en una autorización vigente y firmada por el Propietario. Cualquier dominio, IP o ruta fuera de esa lista se rechaza antes de ejecutar nada |
| 2. Sin reenvío arbitrario | No existe ningún endpoint, parámetro ni trabajo que reenvíe una petición a una URL libre. El motor no es un proxy: recibe trabajos cerrados (herramienta + copia local) y devuelve resultados |
| 3. Sin credenciales de terceros | El motor no recibe, guarda ni usa credenciales de ningún sistema externo; no hay campo para introducirlas |
| 4. Solo copias locales | El análisis se hace sobre copias forenses locales en solo lectura. Las únicas conexiones que el motor abre son las seis salidas permitidas S-1 a S-6 (§6 y §8.8): la verificación V-1/V-2 y el despliegue temporal aislado de Red Team se hacen contra el activo declarado y verificado, nunca contra un objetivo vivo no autorizado |
| 5. Sin escaneo de red activo contra servicios vivos | Zayd-A no hace escaneo de puertos, ni fuzzing, ni explotación contra servicios vivos. Las pruebas activas (Red Team, doc 07) solo se ejecutan contra la copia aislada o el despliegue temporal, nunca contra servicios vivos; el resto del alcance es el análisis estático y por firmas de copias aisladas |
| 6. Autorización acotada y con ventana | Cada autorización tiene objetivo exacto, pruebas permitidas y ventana temporal; vencida la ventana, el motor rechaza el trabajo |
| 7. Registro de auditoría | Cada trabajo queda registrado con quién lo pidió, qué autorización lo cubre y qué se ejecutó; un uso indebido deja rastro atribuible |
| 8. RBAC | Solo el Analista puede solicitar trabajos y solo el Propietario puede aprobar autorizaciones; el Lector no puede pedir nada |

**Consecuencia:** aunque un usuario autenticado intentara usar Zayd-A para atacar a un tercero, no hay camino técnico para hacerlo: no hay proxy, no hay escaneo de red, no hay credenciales, no hay objetivo libre. El único objetivo posible es el que el Propietario autorizó por escrito.

---

## 9. Decisiones de diseño (resumen)

1. **Nueve subsistemas separados** con responsabilidades claras; el backend orquesta, el motor ejecuta, la cola desacopla.
2. **Separación total con el objetivo auditado:** redes distintas, procesos distintos, copias forenses en solo lectura, sin credenciales de producción.
3. **Autorización en 9 pasos como puerta de entrada:** sin autorización vigente y acotada no hay ejecución.
4. **Doble técnica por hallazgo:** ninguna herramienta decide sola; revisión manual obligatoria.
5. **Registro de auditoría inmutable** (append-only) de todas las acciones relevantes.
6. **El motor no es un proxy:** allowlist de dominios, sin reenvío arbitrario, sin credenciales de terceros, sin escaneo de red activo contra servicios vivos.
7. **Wazuh como componente de la Fase 6 del plan (integraciones)** por consumo de recursos, igual que en el laboratorio.
8. **Límites declarados:** lo que no se puede verificar se documenta como NO VERIFICADO, nunca como limpio.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H05 — Verbos unificados en §3.8/§8.2: *solicitar/lanzar* (usuario) frente a *ejecutar* (sistema); el Analista solicita/lanza, nadie ejecuta directamente una herramienta. Definidos qué puede ver el Lector y qué puede hacer el Verificador.
- F0-H06 — Inventario de salidas corregido en §2, §6 y §8.8: las seis salidas permitidas S-1 a S-6 (control 01 aprobado en Fase 0).
- F0-H02 — Wazuh: «fase 2» corregido a componente de la Fase 6 del plan (integraciones) en §2, §3.3, §5, §7, §8.9 y §9.
- F0-H10 — Parámetros fijados: Argon2id, 12 caracteres mínimo, 5 intentos fallidos → bloqueo de 15 min, sesión 8 h absoluta / 30 min de inactividad, reintentos de trabajo 3 (§3.4, §8.1, §8.3).
- F0-H11 — «Sin escaneo de red activo» matizado con «contra servicios vivos» en §8.11 capa 5 y §9; las pruebas activas solo se ejecutan contra la copia aislada / despliegue temporal.
- F0-H16 — Nombres de los 9 pasos de aprobación unificados con `10-diseno-aprobacion.md` §2 (§3.5).
- F0-H06/H07 — Referencias a los controles 01 (SSRF), 02 (destinos permitidos) y 03 (sesiones) aprobados en Fase 0 (§6, §8.1, §8.3, §8.7, §8.8).

*Documento de diseño. Sin implementación, sin instalación, sin ejecución de auditorías. La ejecución requiere autorización expresa del Propietario.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
