# 03 — Navegación y pantallas de Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha de diseño:** 2026-12-04
**Estado:** DISEÑO — Sin implementación.
**Base:** arquitectura de `01-arquitectura-tecnica.md`, identidad de `02-diseno-visual.md`.

> **Regla de ejemplos.** Todo ejemplo de hallazgo, dato o evidencia en este documento es ficticio y va marcado como EJEMPLO o DEMO/SIMULADO.

> **Rebrand DC-03 (2026-12-04).** Las 10 secciones del diseño original se reorganizan en las **8 pantallas Zayd-A** (Inicio, Escenarios, Configuración, Ejecución, Resultados, Terminal, Historial, Acerca de) más el inicio de sesión. Ningún contenido se elimina: cada módulo anterior tiene su lugar en la tabla de correspondencia del §1.1.

---

## 1. Mapa de navegación (árbol)

```
/ (raíz — redirige a /inicio si hay sesión; si no, a /login)
│
├── /login                          Inicio de sesión (+ MFA)
├── /inicio                         Inicio / Dashboard (botón ATACAR)
│
├── /escenarios                     Escenarios de laboratorio
│   ├── /escenarios                 Lista de escenarios
│   ├── /escenarios/superficie      Superficie de ataque (activos + DC-01)
│   │   ├── /escenarios/superficie/nuevo        Registrar activo
│   │   └── /escenarios/superficie/:id          Detalle del activo
│   │       ├── /escenarios/superficie/:id/area     Superficie de ataque del activo
│   │       └── /escenarios/superficie/:id/historial Historial de auditorías del activo
│   ├── /escenarios/password-lab    Password Lab (fortaleza, SecLists, Hashcat, Hydra)
│   │   ├── /escenarios/password-lab/fortaleza  Medidor de fortaleza (zxcvbn)
│   │   ├── /escenarios/password-lab/listas     Listas SecLists
│   │   ├── /escenarios/password-lab/hashcat    Trabajos de Hashcat (local)
│   │   └── /escenarios/password-lab/hydra      Entrada de objetivos Hydra (DC-02)
│   ├── /escenarios/red-team        Red Team
│   │   ├── /escenarios/red-team/auditorias       Lista de auditorías
│   │   ├── /escenarios/red-team/auditorias/nueva Nueva auditoría (solicitud)
│   │   └── /escenarios/red-team/auditorias/:id   Detalle de auditoría
│   │       ├── /escenarios/red-team/auditorias/:id/trabajos   Trabajos y su estado
│   │       ├── /escenarios/red-team/auditorias/:id/hallazgos  Hallazgos de la auditoría
│   │       └── /escenarios/red-team/auditorias/:id/informe    Informe de la auditoría
│   ├── /escenarios/blue-team       Blue Team
│   │   ├── /escenarios/blue-team/monitoreo     Monitoreo continuo (Wazuh, fase 2 del laboratorio; Fase 6 del plan)
│   │   ├── /escenarios/blue-team/integridad    Integridad de archivos (FIM)
│   │   ├── /escenarios/blue-team/alertas       Alertas y correlación
│   │   └── /escenarios/blue-team/incidentes    Gestión de incidentes
│   └── /escenarios/backdoor-hunter Backdoor Hunter
│       ├── /escenarios/backdoor-hunter/matriz     Matriz de detección (BD-01 a BD-30)
│       ├── /escenarios/backdoor-hunter/hallazgos  Hallazgos de puertas traseras
│       └── /escenarios/backdoor-hunter/evidencias Fichas de evidencia
│
├── /configuracion                  Configuración
│   ├── /configuracion              Resumen de configuración
│   ├── /configuracion/usuarios     Usuarios y roles
│   ├── /configuracion/usuarios/:id Detalle de usuario
│   ├── /configuracion/motores      Motores y herramientas
│   ├── /configuracion/autorizaciones Autorizaciones (plantillas y vigentes)
│   └── /configuracion/seguridad    Seguridad de la plataforma
│
├── /ejecucion                      Ejecución y progreso
│   ├── /ejecucion                  Trabajos en curso, progreso, pausa / reanudación / detención
│   ├── /ejecucion/aprobaciones     Cola de aprobaciones (9 pasos)
│   ├── /ejecucion/aprobaciones/:id Detalle de una solicitud
│   └── /ejecucion/aprobaciones/historial Historial de decisiones
│
├── /resultados                     Resultados e informes
│   ├── /resultados                 Lista de informes y hallazgos
│   ├── /resultados/:id             Detalle del informe
│   └── /resultados/:id/exportar    Exportación PDF / JSON
│
├── /terminal                       Terminal y registro
│   ├── /terminal                   Registro inmutable de auditoría (consulta)
│   └── /terminal/eventos           Eventos en tiempo real del laboratorio
│
├── /historial                      Historial
│   ├── /historial                  Auditorías pasadas, simulaciones y decisiones
│   └── /historial/:id              Detalle de una entrada del historial
│
└── /acerca                         Acerca de / seguridad
    ├── /acerca                     Nombre, versión, propósito, roles, DC-01 / DC-02
    └── /acerca/licencias           Licencias de motores y herramientas
```

### 1.1 Correspondencia con las secciones anteriores (DC-03)

| Sección anterior | Nueva ubicación en Zayd-A |
|---|---|
| Dashboard | **Inicio** (`/inicio`): KPIs, gráficos, hallazgos recientes, aprobaciones pendientes, actividad, estado de motores. El botón protagonista es **ATACAR** (ver §2.1). |
| Activos / Attack Surface | **Escenarios › Superficie de ataque** (`/escenarios/superficie`): registro de activos, verificación V-1/V-2/V-3, tarjeta de registro de autorización DC-01. |
| Password Lab | **Escenarios › Password Lab** (`/escenarios/password-lab`): fortaleza, SecLists, Hashcat y entrada de objetivos Hydra (DC-02). |
| Red Team | **Escenarios › Red Team** (`/escenarios/red-team`): auditorías, trabajos, pipeline de análisis. |
| Blue Team | **Escenarios › Blue Team** (`/escenarios/blue-team`): monitoreo, FIM, alertas y gestión de incidentes. |
| Backdoor Hunter | **Escenarios › Backdoor Hunter** (`/escenarios/backdoor-hunter`): matriz BD-01 a BD-30, hallazgos, evidencias. |
| Aprobaciones | **Ejecución › Aprobaciones** (`/ejecucion/aprobaciones`): cola del flujo de 9 pasos, detalle e historial de decisiones. |
| Informes | **Resultados** (`/resultados`): lista y detalle de informes, exportación PDF / JSON. |
| Incidentes | **Escenarios › Blue Team › Incidentes** (`/escenarios/blue-team/incidentes`): lista, detalle, cronología; los incidentes abiertos se resumen en Inicio. |
| Configuración | **Configuración** (`/configuracion`): usuarios y roles, motores, autorizaciones, seguridad. El registro de auditoría se consulta en **Terminal**. |
| Registro de auditoría (antes en Configuración) | **Terminal** (`/terminal`): consulta del registro inmutable y eventos en tiempo real. |

---

## 2. Pantallas: qué muestra cada una, desde dónde se llega, qué acciones ofrece

### 2.1 Inicio / Dashboard — `/inicio`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Cabecera con la mariposa tecnológica, nombre Zayd-A y lema «Explora. Prueba. Protege.». Indicador visible «Modo laboratorio simulado» cuando la pantalla muestra datos de demostración. KPIs: auditorías activas, hallazgos por gravedad (críticos, altos, medios, bajos), autorizaciones vigentes, trabajos en curso, incidentes abiertos. Gráfico de hallazgos por gravedad y por semana. Últimos hallazgos críticos. Próximas autorizaciones por vencer. Estado de los motores (en línea / fuera de línea). |
| Desde dónde se llega | Es la pantalla inicial tras el inicio de sesión; también desde la barra lateral o el menú inferior. |
| Acciones | **ATACAR** (botón protagonista): inicia el flujo de ejecución del escenario seleccionado. Si no hay autorización vigente para ese escenario, abre la solicitud de aprobación (9 pasos); **nunca ejecuta sin autorización**. En la maqueta, ATACAR inicia una simulación de demostración claramente rotulada `DEMO-SIMULADO`. Ir a un escenario, a un hallazgo, a una aprobación pendiente o a un incidente; solicitar una nueva auditoría; filtrar el periodo del gráfico. |
| Roles | Todos los roles lo ven; el Lector ve solo los resúmenes que su rol permite. |
| Nota | Si no hay datos reales, los KPIs muestran `PENDIENTE` / `Sin datos todavía`; los bloques de ejemplo llevan el rótulo `DEMO-SIMULADO` (ver `02-diseno-visual.md` §5). |

### 2.2 Escenarios — `/escenarios`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Lista de escenarios de laboratorio preconfigurados, cada uno con su objetivo, su alcance y su resultado esperado: Superficie de ataque, Password Lab, Red Team, Blue Team y Backdoor Hunter. Cada escenario indica si requiere autorización vigente y qué módulos usa. |
| Desde dónde se llega | Barra lateral / menú inferior → "Escenarios"; desde Inicio (botón ATACAR o tarjeta de escenario). |
| Acciones | Elegir un escenario y ver su detalle; registrar un activo; solicitar una auditoría; abrir el módulo del escenario. |
| Reglas | Ningún escenario se ejecuta sin autorización vigente; sin registro DC-01 válido no hay pruebas activas contra activos de terceros. |

#### 2.2.1 Superficie de ataque — `/escenarios/superficie`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Lista de activos registrados (sitio web, repositorio, base de datos, servicio): nombre, tipo, estado (protegido / en revisión / con hallazgos), última auditoría, número de hallazgos abiertos. El detalle de un activo muestra su superficie de ataque: componentes expuestos, dependencias conocidas, accesos y su historial de auditorías. Tarjeta de registro de autorización DC-01 para activos de terceros (quién autoriza, relación, alcance, fecha, vencimiento). |
| Desde dónde se llega | Escenarios → "Superficie de ataque"; desde Inicio (clic en un activo); desde una auditoría (su activo). |
| Acciones | Registrar un activo; editar sus datos; ver su superficie de ataque; ver su historial; solicitar una auditoría sobre ese activo; registrar o revocar una autorización DC-01 (solo Propietario). |
| Roles | Analista y superiores registran y editan; Verificador y Lector solo consultan. |

#### 2.2.2 Password Lab — `/escenarios/password-lab`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Tres herramientas en un solo panel: (a) medidor de fortaleza de contraseñas (zxcvbn): puntuación, tiempo estimado de ruptura, recomendaciones; (b) listas SecLists: catálogo de listas disponibles, búsqueda y uso en pruebas autorizadas; (c) trabajos de Hashcat (local): trabajos de comprobación de hashes, estado, resultado. Entrada de objetivos Hydra (DC-02): campos URL, servicio/protocolo, referencia DC-01, alcance/cuentas de prueba, límite de intentos y ventana; sin registro DC-01 válido y vigente el botón queda bloqueado y el formulario explica el motivo. |
| Desde dónde se llega | Escenarios → "Password Lab"; desde un hallazgo de tipo secreto o credencial débil. |
| Acciones | Comprobar la fortaleza de una contraseña (sin guardarla); lanzar un trabajo de Hashcat contra hashes de una auditoría autorizada; consultar listas SecLists; ver el historial de trabajos del laboratorio. |
| Reglas | Las contraseñas comprobadas nunca se guardan; los trabajos de Hashcat solo se ejecutan sobre hashes de una auditoría con autorización vigente y solo en local (ver `13-integraciones.md`). Hydra solo contra cuentas de prueba, con aprobación en 9 pasos (ver `06-diseno-password-lab.md` §4.8 y §10). |

#### 2.2.3 Red Team — `/escenarios/red-team`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Panel de Red Team: auditorías (borrador, en curso, en revisión, cerradas), trabajos en cola con su estado, pipeline de análisis (secretos → dependencias → SAST → firmas → malware) con el progreso de cada paso, hallazgos por auditoría. |
| Desde dónde se llega | Escenarios → "Red Team"; desde Inicio (auditoría activa); desde Superficie de ataque (solicitar auditoría). |
| Acciones | Solicitar una nueva auditoría (crea la solicitud para el flujo de aprobación); ver el detalle de una auditoría y de sus trabajos; cancelar un trabajo; pasar una auditoría a revisión manual; generar su informe. |
| Reglas | Ningún trabajo se ejecuta sin autorización vigente; si la autorización vence, los trabajos se cancelan (ver `01-arquitectura-tecnica.md` §4). |

#### 2.2.4 Blue Team — `/escenarios/blue-team`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Panel de Blue Team: monitoreo continuo, integridad de archivos (FIM) con su línea base, alertas y correlación de registros, estado del SIEM. En las fases 1–5 del plan, sin Wazuh, esta pantalla muestra el estado de la línea base FIM del laboratorio y las alertas registradas manualmente; el monitoreo continuo con Wazuh es fase 2 del laboratorio, componente de la Fase 6 del plan (integraciones). Gestión de incidentes: lista (abierto / en investigación / contenido / resuelto / cerrado), detalle con cronología, hallazgos y evidencias vinculados y acciones tomadas. |
| Desde dónde se llega | Escenarios → "Blue Team"; desde un incidente (su origen de monitoreo); desde Backdoor Hunter (un hallazgo que requiere vigilancia). |
| Acciones | Consultar alertas; marcar una alerta como revisada o como falso positivo; ver la línea base FIM y sus cambios; registrar una alerta manual; registrar un incidente, cambiar su estado, vincular hallazgos y evidencias, cerrarlo con su resolución. |
| Roles | Analista y Verificador gestionan alertas e incidentes; Lector solo consulta. |

#### 2.2.5 Backdoor Hunter — `/escenarios/backdoor-hunter`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Panel de Backdoor Hunter: la matriz de detección de puertas traseras (BD-01 a BD-30, heredada del laboratorio `03-matriz-deteccion-backdoors.md`), hallazgos de puertas traseras con su gravedad y confianza, fichas de evidencia asociadas, y el estado de la doble técnica por hallazgo. |
| Desde dónde se llega | Escenarios → "Backdoor Hunter"; desde Red Team (un hallazgo de tipo puerta trasera); desde Inicio (hallazgo crítico). |
| Acciones | Consultar la matriz por tipo de puerta trasera; abrir una ficha de evidencia; confirmar o descartar un hallazgo (con segunda técnica); registrar un falso positivo. |
| Reglas | Un hallazgo solo se confirma con dos técnicas independientes + revisión manual; todo descarte queda registrado. |

### 2.3 Configuración — `/configuracion`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Resumen de configuración con acceso a sus secciones. |
| Subpantallas | Ver tabla siguiente. |
| Desde dónde se llega | Barra lateral / menú inferior → "Configuración". |
| Roles | Solo Administrador y Propietario; el resto de roles no ve esta sección. |

| Subpantalla | Ruta | Qué muestra | Acciones |
|---|---|---|---|
| Usuarios y roles | `/configuracion/usuarios` | Lista de usuarios, rol, estado, último acceso, MFA activado o no | Crear usuario, cambiar rol, revocar sesiones, activar/desactivar cuenta |
| Motores | `/configuracion/motores` | Herramientas instaladas: nombre, versión fijada, estado, última actualización de firmas/reglas | Actualizar firmas (desde orígenes permitidos), ver la versión fijada, activar/desactivar un motor |
| Autorizaciones | `/configuracion/autorizaciones` | Plantillas de autorización y autorizaciones vigentes, con objetivo, pruebas y ventana | Crear plantilla, revocar una autorización vigente |
| Seguridad | `/configuracion/seguridad` | Políticas: longitud de contraseña, MFA, expiración de sesiones, retención, allow-list de salida | Cambiar políticas (queda registrado) |

### 2.4 Ejecución — `/ejecucion`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Trabajos en curso con su progreso (anillo de progreso y contadores), estado (Preparando / En ejecución / Pausada / Finalizada), gráfica de actividad, y controles Pausar / Reanudar / Detener. El interruptor de emergencia detiene los trabajos, revoca las autorizaciones y se bloquea sin posibilidad de reanudación. Cola de aprobaciones (9 pasos) como subsección. |
| Desde dónde se llega | Barra lateral / menú inferior → "Ejecución"; desde Inicio (botón ATACAR o trabajo en curso); desde Escenarios (un escenario aprobado pasa a ejecución). |
| Acciones | Pausar, reanudar o detener un trabajo; activar el interruptor de emergencia; aprobar o denegar una solicitud (solo Propietario); revocar una autorización vigente (solo Propietario); ver el historial de decisiones. |
| Reglas | Ningún trabajo se ejecuta sin autorización vigente; el interruptor de emergencia no tiene reanudación (ver `10-diseno-aprobacion.md`). En la maqueta, la ejecución es una simulación rotulada `DEMO-SIMULADO`. |

#### 2.4.1 Aprobaciones — `/ejecucion/aprobaciones`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Cola de solicitudes de aprobación con el sistema de 9 pasos: cada solicitud muestra solicitante, objetivo, pruebas pedidas, ventana temporal, paso actual y quién debe decidir. El detalle muestra el alcance completo, el historial de pasos y la decisión. El historial recoge todas las decisiones (aprobadas, denegadas, revocadas, expiradas). |
| Desde dónde se llega | Ejecución → "Aprobaciones"; desde Inicio (aprobaciones pendientes); desde Red Team (una auditoría esperando aprobación). |
| Acciones | Aprobar o denegar (solo Propietario); revocar una autorización vigente (solo Propietario); ver el historial de decisiones; filtrar por estado. |
| Reglas | La aprobación es obligatoria antes de cualquier ejecución; una autorización no se extiende a otras pruebas (ver `01-arquitectura-tecnica.md` §3.5). |

### 2.5 Resultados — `/resultados`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Lista de informes (por auditoría, por periodo, por activo): título, auditoría, fecha, estado (borrador / final), número de hallazgos. El detalle muestra el informe completo: resumen, hallazgos con sus evidencias, lo verificado y lo NO VERIFICADO, y las recomendaciones defensivas (MFA, límites de intentos, bloqueo temporal, contraseñas robustas, monitoreo). |
| Desde dónde se llega | Barra lateral / menú inferior → "Resultados"; desde Red Team (informe de una auditoría); desde Inicio. |
| Acciones | Generar un informe desde una auditoría cerrada; exportar en PDF o JSON; ver el detalle; compartir el enlace interno del informe (solo usuarios autorizados). |
| Reglas | Un informe nunca contiene hallazgos sin evidencia; sin hallazgos confirmados, el informe declara lo verificado y lo NO VERIFICADO. Nunca se muestran credenciales utilizables. |

### 2.6 Terminal — `/terminal`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Consola con eventos del laboratorio y marcas de tiempo, con la etiqueta persistente «LOGS DE DEMOSTRACIÓN» cuando los eventos son simulados. Consulta del registro inmutable de auditoría: filtros por usuario, acción, fecha y objeto; cada entrada muestra fecha/hora, usuario, acción, objeto y resultado. |
| Desde dónde se llega | Barra lateral / menú inferior → "Terminal"; desde Ejecución (eventos de un trabajo); desde Configuración (auditar una decisión). |
| Acciones | Buscar y filtrar el registro; exportar el registro (la exportación queda registrada); limpiar los registros de demostración; pausar el desplazamiento automático. |
| Reglas | El registro de auditoría es inmutable: no se puede borrar ni editar desde esta vista. Los mensajes son didácticos; no son comandos de ataque ni instrucciones de acceso. |

### 2.7 Historial — `/historial`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Lista de simulaciones y auditorías anteriores: fecha, escenario, estado y resumen. Decisiones de aprobación pasadas con su motivo. Datos locales de ejemplo cuando no hay historial real, rotulados `DEMO-SIMULADO`. |
| Desde dónde se llega | Barra lateral / menú inferior → "Historial"; desde un informe o una auditoría cerrada. |
| Acciones | Abrir el detalle de una entrada; filtrar por escenario, estado o fecha; exportar el informe de una entrada. |
| Reglas | Sin conexión a objetivos externos; el historial nunca muestra credenciales. |

### 2.8 Acerca de — `/acerca`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Nombre Zayd-A y versión visual, mariposa tecnológica, lema «Explora. Prueba. Protege.» y propósito académico del laboratorio. Aviso: «Herramienta educativa para laboratorios autorizados. Las demostraciones usan datos ficticios». Roles y permisos, modelo de autorización DC-01, capacidad controlada Hydra (DC-02) y licencias de motores y herramientas. |
| Desde dónde se llega | Barra lateral / menú inferior → "Acerca de". |
| Acciones | Consultar roles, licencias y reglas de seguridad; ver el estado de los controles aprobados. |
| Roles | Todos los roles lo ven. |

### 2.9 Inicio de sesión — `/login`

| Aspecto | Detalle |
|---|---|
| Qué muestra | Formulario de inicio de sesión (usuario y contraseña) y segundo paso de MFA. Mariposa tecnológica y nombre Zayd-A. |
| Acciones | Iniciar sesión; recuperar el acceso (por un Administrador, ver `01-arquitectura-tecnica.md` §8.1). |
| Reglas | Tras 5 intentos fallidos consecutivos, bloqueo temporal de 15 minutos y registro en el registro de auditoría (control 03 aprobado en Fase 0). |

---

## 3. Flujos de navegación habituales

| Flujo | Ruta de pantallas |
|---|---|
| Solicitar y ejecutar una auditoría | Inicio → Escenarios (Red Team) → Nueva auditoría → Ejecución › Aprobaciones (el Propietario aprueba) → Ejecución (trabajos) → Escenarios › Backdoor Hunter (revisión) → Resultados |
| Revisar un hallazgo crítico | Inicio → Escenarios › Backdoor Hunter → Ficha de evidencia → Escenarios › Blue Team › Incidentes (registrar incidente si procede) |
| Comprobar una contraseña | Escenarios › Password Lab → Fortaleza → (resultado, sin guardar la contraseña) |
| Vigilar la integridad | Escenarios › Blue Team → Integridad (FIM) → Alerta → Incidentes |
| Auditar una decisión | Terminal → filtrar por usuario o acción |
| Gestionar un usuario | Configuración → Usuarios y roles → Detalle de usuario → cambiar rol o revocar sesiones |
| Flujo de demostración (maqueta) | Inicio → elegir escenario local → revisar configuración simulada → pulsar ATACAR → ver progreso ficticio → consultar resultados defensivos → guardar informe |

---

## 4. Navegación móvil vs escritorio

### 4.1 Escritorio (≥ 1024 px) — barra lateral

- Barra lateral fija a la izquierda, fondo `#071426`, borde derecho `#0E2A44`.
- Contenido: mariposa tecnológica y nombre Zayd-A arriba, con el lema «Explora. Prueba. Protege.»; navegación principal con icono + etiqueta; sección de usuario abajo (nombre, rol, cerrar sesión).
- El elemento activo se marca con texto cian `#00D9FF` y una barra lateral de 3 px en azul eléctrico `#087BFF`.
- La barra lateral se puede colapsar a iconos; al colapsar, las etiquetas aparecen al pasar el puntero.
- El contenido principal ocupa el resto de la pantalla, con ancho máximo de 1440 px en pantallas grandes.

**Orden de la barra lateral (escritorio):**

1. Inicio
2. Escenarios
3. Ejecución (con contador de aprobaciones pendientes)
4. Resultados
5. Terminal
6. Historial
7. Configuración
8. Acerca de

### 4.2 Móvil (< 640 px) — menú inferior + hamburguesa

- **Menú inferior fijo** con 5 destinos principales: Inicio, Escenarios, Ejecución, Resultados, Terminal. Cada uno con icono + etiqueta corta; el activo, en cian.
- **Hamburguesa** (arriba a la derecha o en el menú inferior como sexto elemento) abre el resto: Configuración, Historial, Acerca de, cerrar sesión.
- Los contadores de pendientes (aprobaciones, incidentes abiertos) aparecen como badges rojos sobre el icono.
- El menú inferior siempre está visible; el contenido tiene relleno inferior para no quedar tapado.
- Las acciones principales de cada pantalla (por ejemplo, ATACAR) aparecen como botón flotante o en la cabecera de la página, con tamaño táctil mínimo de 44 × 44 px.

### 4.3 Tableta (640–1024 px)

- Barra lateral colapsable (iconos) o menú inferior, según la orientación: en horizontal, barra lateral colapsable; en vertical, menú inferior como en móvil.
- Las tablas usan desplazamiento horizontal; las tarjetas se disponen en dos columnas.

### 4.4 Reglas comunes

- La navegación es la misma en todos los tamaños: ningún destino existe solo en escritorio ni solo en móvil; cambia su lugar, no su existencia.
- La ruta actual siempre es visible (título de página + elemento activo en la navegación).
- El usuario puede volver atrás con el botón del navegador; las rutas son URLs reales y compartibles entre usuarios autorizados.
- Las pantallas que un rol no puede ver no aparecen en su navegación (el backend, además, rechaza el acceso).

---

## 5. Decisiones de navegación (resumen)

1. **8 pantallas principales** más inicio de sesión: Inicio, Escenarios, Configuración, Ejecución, Resultados, Terminal, Historial, Acerca de (DC-03).
2. **Rutas limpias y jerárquicas** (`/escenarios/red-team/auditorias/:id/hallazgos`): cada pantalla tiene URL propia y compartible.
3. **El flujo de auditoría cruza 4 pantallas** (Escenarios → Ejecución › Aprobaciones → Escenarios › Backdoor Hunter → Resultados) con enlaces directos entre ellas.
4. **Escritorio: barra lateral fija** con los 8 destinos; **móvil: menú inferior con 5 destinos + hamburguesa** con el resto; **tableta: intermedio**.
5. **Nada se pierde al cambiar de tamaño:** todos los destinos existen en todos los tamaños.
6. **Los contadores de pendientes** (aprobaciones, incidentes) son visibles en la navegación, no solo dentro de la pantalla.
7. **El botón ATACAR** es la acción protagonista de Inicio: abre el flujo de ejecución del escenario seleccionado y nunca ejecuta sin autorización vigente; en la maqueta inicia una simulación rotulada `DEMO-SIMULADO`.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H12 — Texto de insignia unificado a `DEMO-SIMULADO` (§2.1).
- F0-H02 — Wazuh: «fase 2» precisado como fase 2 del laboratorio, componente de la Fase 6 del plan (§1, §2.5).
- F0-H10 — Bloqueo por intentos fallidos fijado: 5 intentos → 15 min (§2.11).

*Documento de diseño. Sin implementación. Las rutas y pantallas descritas son el mapa que seguirá la maqueta y la implementación futura.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
