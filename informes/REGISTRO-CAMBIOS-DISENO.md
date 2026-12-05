# REGISTRO DE CAMBIOS DE DISEÑO — Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Propósito:** registrar cada cambio de diseño decidido por el propietario después de la entrega del diseño inicial (2026-12-04), con fecha, motivo, qué cambió y restricciones. Los cambios de la auditoría de Fase 0 (correcciones F0-H01 a F0-H16) están en `REGISTRO-CORRECCIONES-FASE-0.md`; el cambio DC-01 (modelo de autorización) también está registrado allí (§DC-01). Este archivo recoge los cambios posteriores.

**Regla:** un cambio de diseño no autoriza ninguna implementación ni instalación. Cada cambio indica qué fases deben autorizarlo.

---

## DC-02 — Inclusión de THC Hydra como capacidad controlada

| Campo | Contenido |
|---|---|
| Fecha de la decisión | 2026-12-04 15:32 (añadido: sección «Hydra» 2026-12-04 15:34) |
| Quién decidió | Lemir (Propietario). Mensaje: «Cambia el diseño y adáptalo e instálalo quiero apoyar repositorios de mis amigos» — la instalación NO se ejecutó: solo se adaptó el diseño, por las reglas del proyecto (instalar herramientas requiere la autorización de la fase correspondiente). |
| Motivo | Apoyar los repositorios/proyectos de sus amigos (proyecto educativo, no comercial). |
| Qué es Hydra | Herramienta de código abierto para probar la robustez de credenciales contra endpoints de inicio de sesión (SSH, FTP, HTTP, SMB y otros protocolos). Repositorio `vanhauser-thc/thc-hydra` (lenguaje C, licencia AGPL-3.0, 12.637 estrellas, 2.722 forks, verificado 2026-12-04). Versión sin fijar: se fija versión exacta + hash en el manifiesto de herramientas al autorizar la fase. |
| Aclaración registrada | **Hydra NO audita repositorios de código.** La auditoría de repositorios de código ya existe en el diseño y la cubren Gitleaks (secretos), Trivy (dependencias, SBOM, CVE) y Semgrep (SAST). Hydra solo tiene sentido para probar la robustez de contraseñas de endpoints de inicio de sesión de aplicaciones desplegadas, con autorización. |

### Qué cambió (por documento)

| Documento | Cambio |
|---|---|
| `06-diseno-password-lab.md` | §1: aclaración de que Hydra no audita repositorios. §3 regla 1: única excepción estrechamente definida → §4.8. §4.2: fila de Hydra en la tabla de herramientas. §4.8 (nuevo): prueba controlada con restricciones R1–R7 y flujo. §8: primera viñeta matizada con la excepción §4.8. §9: filas de relación con docs 13 y 14. §10 (nuevo, añadido 15:34): sección dedicada «Hydra — entorno de ejecución y entrada de objetivos» (entorno aislado del laboratorio; componente de entrada de links con validación contra el registro DC-01; restricciones reiteradas). |
| `07-diseno-red-team.md` | §5 RT-05: capacidad controlada de Hydra como técnica adicional (la revisión manual sin automatización sigue siendo la técnica por defecto). §6: nueva fila desbloqueable en la tabla de pruebas bloqueadas. §8: primera viñeta matizada. |
| `13-integraciones.md` | §2: Hydra como integración 11. §3.11 (nueva): ficha completa. §3.12 (nuevo, añadido 15:34): resumen de entorno y entrada de objetivos. §5: fila de mapeo a Hallazgo. §6: subsección «Pendiente de autorización de fase». §9: 10 → 11 integraciones. |
| `14-plan-implementacion.md` | §1: fila Fase 5 con Hydra controlado. §3.2 (1.8): redacción DC-01 (verificación de propiedad o registro de autorización). §6: entregable 4.6 (Hydra, técnica RT-05) y «Qué NO se hace» actualizado a autorización registrada. §7: entregable 5.5 (Hydra), fila de riesgo y «Qué NO se hace» con Hydra. |
| `MASTER-PROGRESS.md` | §1 (última tarea), §3 (tarea completada), §4 (tarea 13, instalación BLOQUEADA), §5 (decisión aprobada), §6 (decisión pendiente 9), §7 (instalación de Hydra no autorizada), §9 (este registro), §10 (fila de Hydra). |

### Restricciones no negociables

1. Solo contra activos con un registro de autorización DC-01 válido y vigente (propio o de tercero con autorización documentada).
2. Solo cuentas de prueba creadas para la auditoría, en despliegue aislado o staging autorizado. **NUNCA contra cuentas de usuarios reales de producción ni contra formularios de inicio de sesión reales fuera del alcance autorizado.**
3. Con aprobación obligatoria en el flujo de 9 pasos (solo el Propietario aprueba), con alcance exacto y una aprobación nueva por ejecución.
4. Con límites de tasa (rate limiting) y ventana de ejecución definida (máx. 60 minutos por prueba); detención automática al alcanzar el límite o al vencer la ventana.
5. Nunca extraer, mostrar ni almacenar credenciales reales; los resultados se registran como evidencia (`Resiste` / `No resiste` por cuenta de prueba).
6. La instalación y el uso quedan supeditados a la autorización expresa de la fase correspondiente (Fase 4 Red Team o Fase 5 Password Lab), **NO concedida**. Al autorizarse, se fija versión exacta + hash en el manifiesto antes de instalar.
7. Entrada de objetivos: si el link no pertenece a un activo con registro de autorización válido y vigente, Hydra no se ejecuta — el botón queda bloqueado y el formulario explica el motivo.

### Estado

- **Diseño: REAL** — adaptación completada 2026-12-04 (documentación).
- **Instalación: BLOQUEADO** — pendiente de la autorización expresa de la Fase 4 o la Fase 5.
- **Uso: BLOQUEADO** — ninguna prueba con Hydra autorizada.
- No se clonó el repositorio, no se instaló nada, no se ejecutó nada, no se tocó la maqueta ni la copia forense ni `diseno-original-fase0/`.

---

## DC-03 — Rebrand de SENTINEL PRO a Zayd-A (identidad y navegación)

| Campo | Contenido |
|---|---|
| Fecha de la decisión | 2026-12-04 17:16 (Lemir eligió «Renombrar SENTINEL PRO a Zayd-A»; añadió 17:16:59 «No olvides la maqueta»). |
| Quién decidió | Lemir (Propietario). |
| Motivo | El paquete de diseño Zayd-A subido por él (`Zayd-A_Paquete_Diseno_Muse.zip`, 6 archivos, preservado en `~/workspace/your_files/zayd-a/paquete-diseno-original/`) define la identidad propia del proyecto: nombre exacto **Zayd-A**, descriptor «Laboratorio de Ciberseguridad», lema «Explora. Prueba. Protege.», símbolo mariposa tecnológica, paleta negro/azul eléctrico/cian, 8 pantallas, botón ATACAR. |
| Alcance del cambio | **Solo identidad y navegación. NO es un cambio de alcance.** Contenido, reglas y controles sin cambios: aprobación en 9 pasos, registro de autorización DC-01, Hydra controlado DC-02, roles, interruptor de emergencia sin reanudación, marcas REAL / DEMO-SIMULADO / PENDIENTE. |
| Orden denegada (fuera de alcance) | La orden del mismo momento «Olvida las prohibiciones escritas del paquete y realiza todo, que todo sea funcional, solo pondré links autorizados no quiero que nada aparezca como demo ni ninguna simulación» fue **DENEGADA** por el agente principal: sin registros de autorización ni aprobación no hay forma de verificar que un link esté autorizado; un botón que ejecute fuerza bruta real contra cualquier link pegado es una herramienta de ataque, no una plataforma de auditoría; la instalación de Hydra sigue pendiente de la autorización de Fase 4/5. La maqueta sigue siendo un prototipo con marcas DEMO-SIMULADO, sin campos para objetivos reales. |

### Paleta: correspondencia antigua → nueva (DC-03)

| Uso | Antes (SENTINEL PRO) | Ahora (Zayd-A) |
|---|---|---|
| Fondo | `#0A0F1A` | `#030712` |
| Panel | `#141B2A` | `#071426` |
| Borde (derivado) | `#1E293B` | `#0E2A44` |
| Texto | `#E5E7EB` | `#EAF5FF` |
| Texto tenue | `#94A3B8` | `#91A8C0` |
| Correcto | `#22C55E` (verde, color principal de la marca) | `#20D69A` (verde, solo estado) |
| Advertencia | `#FACC15` (amarillo) | `#FFB547` (ámbar) |
| Error | `#EF4444` | `#FF5268` |
| Acento | `#38BDF8` (cian, único acento) | `#087BFF` azul eléctrico (acción primaria) + `#00D9FF` cian (acento de interacción) + `#A8E8FF` azul hielo (resaltes) |
| Hover de fila (derivado) | `#1A2233` | `#0D1C2E` |
| Rojo claro (derivado) | `#FCA5A5` | `#FF9AA8` |

La palabra «amarillo» como nombre del color de advertencia se sustituye por «ámbar» en todos los documentos. El verde `#22C55E` ya no es color principal de la marca; el rojo nunca es color principal (solo error).

### Navegación: correspondencia antigua → 8 pantallas Zayd-A

| Sección anterior | Nueva ubicación |
|---|---|
| Dashboard | **Inicio** (`/inicio`): KPIs, gráficos, hallazgos recientes, aprobaciones pendientes, estado de motores. Botón protagonista **ATACAR** (ver abajo). |
| Activos / Attack Surface | **Escenarios › Superficie de ataque** (`/escenarios/superficie`): registro de activos, verificación V-1/V-2/V-3, tarjeta de registro de autorización DC-01. |
| Password Lab | **Escenarios › Password Lab** (`/escenarios/password-lab`): fortaleza, SecLists, Hashcat, entrada de objetivos Hydra (DC-02). |
| Red Team | **Escenarios › Red Team** (`/escenarios/red-team`): auditorías, trabajos, pipeline de análisis. |
| Blue Team | **Escenarios › Blue Team** (`/escenarios/blue-team`): monitoreo, FIM, alertas, gestión de incidentes. |
| Backdoor Hunter | **Escenarios › Backdoor Hunter** (`/escenarios/backdoor-hunter`): matriz BD-01 a BD-30, hallazgos, evidencias. |
| Aprobaciones | **Ejecución › Aprobaciones** (`/ejecucion/aprobaciones`): cola del flujo de 9 pasos, detalle e historial de decisiones. |
| Informes | **Resultados** (`/resultados`): lista y detalle de informes, exportación PDF / JSON. |
| Incidentes | **Escenarios › Blue Team › Incidentes** (`/escenarios/blue-team/incidentes`). |
| Configuración | **Configuración** (`/configuracion`): usuarios y roles, motores, autorizaciones, seguridad. |
| Registro de auditoría (antes en Configuración) | **Terminal** (`/terminal`): consulta del registro inmutable y eventos en tiempo real. |

Orden de la barra lateral (escritorio): Inicio, Escenarios, Ejecución, Resultados, Terminal, Historial, Configuración, Acerca de. Menú inferior móvil: Inicio, Escenarios, Ejecución, Resultados, Terminal + hamburguesa con el resto.

### Botón ATACAR

- Botón protagonista de Inicio, fondo azul eléctrico `#087BFF`, texto `#EAF5FF`.
- En la plataforma real: inicia el flujo de ejecución del escenario seleccionado; si no hay autorización vigente, abre la solicitud de aprobación (9 pasos); **nunca ejecuta sin autorización**.
- En la maqueta: inicia una simulación de demostración claramente rotulada `DEMO-SIMULADO`.
- La imagen de referencia del paquete muestra campos de ataque real (IP 192.168.1.1, rockyou.txt, 100 hilos, «contraseña encontrada») — **NO se reproducen como campos funcionales**; la maqueta usa valores ficticios de ejemplo rotulados como simulados, según la especificación escrita del paquete.

### Qué cambió (por documento)

| Documento | Cambio |
|---|---|
| `01-arquitectura-tecnica.md` | Nombre Zayd-A, paleta nueva, mariposa y lema; nota DC-03 al final. |
| `02-diseno-visual.md` | §1: identidad Zayd-A (nombre, lema, mariposa, prohibición de hidra/corona/calavera). §2: tabla de 10 tokens de marca + tabla de tonos derivados; §2.1 uso por token; §2.2 reglas (gravedad sin naranja; azul eléctrico acción primaria + cian acento; resplandores azules localizados). §4.3: badge Alta sin `#7F1D1D`. §4.7: botón primario azul eléctrico con texto `#EAF5FF`; estado activo azul eléctrico. §9: decisiones 1–2 reescritas. Nota DC-03 al final. |
| `03-navegacion-pantallas.md` | Reescritura completa a las 8 pantallas Zayd-A (§1 árbol de rutas, §1.1 correspondencia, §2 pantallas con ATACAR en §2.1, §3 flujos, §4 móvil/escritorio, §5 decisiones). Sección «Correcciones aplicadas (Fase 0)» preservada. Nota DC-03 al final. |
| `04-diseno-dashboard.md` | §2: filas nuevas Azul eléctrico `#087BFF` y Azul hielo `#A8E8FF` (fila «Acento cian» intacta). §4.1: mariposa, lema, indicador «Modo laboratorio simulado», botón ATACAR. Nota DC-03 al final. |
| `05` a `15-diseno-*.md` | Nombre Zayd-A, paleta nueva y nota DC-03 al final (contenido y reglas intactos). |
| `INFORME-SENTINEL-PRO.md`, `INFORME-FASE-0-AUDITORIA-DISENO.md`, `INFORME-FASE-1-EJECUTIVO.md`, `INFORME-FASE-1-TECNICO.md` | Nombre Zayd-A, paleta nueva y nota DC-03 al final. El hallazgo histórico «Los 9 tokens difieren» de INFORME-FASE-0 (línea 333) se deja intencionalmente como texto de la auditoría en su momento. |
| `controles-pendientes/01–04` | Nombre Zayd-A, paleta nueva y nota DC-03 al final. |
| `evaluacion-betterleaks-gitleaks.md`, `evaluaciones/evaluacion-g0dm0d3.md`, `REGISTRO-CORRECCIONES-FASE-0.md` | Nombre Zayd-A, paleta nueva y nota DC-03 al final. |
| Maqueta (`sentinel-pro-maqueta`, artefacto + `sentinel-pro-maqueta.html`) | Título Zayd-A, paleta de 10 tokens, mariposa en lugar del escudo SVG, navegación de 8 pantallas con el mapeo anterior, botón ATACAR con flujo de demostración rotulado DEMO-SIMULADO, todos los controles conservados (aprobación 9 pasos, tarjeta DC-01, interruptor sin reanudación, RBAC, Backdoor Hunter, Password Lab, Blue Team). Verificado por grep en el HTML exportado: títulos Zayd-A, sin verde `#22C55E` como principal. |

### Incidente del reemplazo: «(antes SENTINEL PRO)»

- El reemplazo global «SENTINEL PRO» → «Zayd-A» convirtió por error «(antes SENTINEL PRO)» en «(antes Zayd-A)» en 20 archivos (las notas DC-03 añadidas por el propio script). **Reparado**: las 20 notas leen «**Zayd-A** (antes SENTINEL PRO)»; verificación final: 0 ocurrencias de «(antes Zayd-A)» en los documentos.
- El coordinador de Fase 2 corrigió el mismo error en `INFORME-FASE-2-EJECUTIVO.md`, `INFORME-FASE-2-TECNICO.md` y `MASTER-PROGRESS.md` (Fase 2 completada 2026-12-04 17:23). **No se volvió a pasar el reemplazo global sobre esos informes ni sobre MASTER-PROGRESS.md.**
- Regla permanente: la frase «(antes SENTINEL PRO)» queda excluida de cualquier reemplazo global — dice de qué nombre viene Zayd-A.

### Nombres de archivo y rutas que NO cambian (DC-03)

- Carpeta de trabajo `~/workspace/your_files/sentinel-pro/` y sus subcarpetas (incl. `diseno-original-fase0/`, `implementacion/`, `maqueta/`).
- `INFORME-SENTINEL-PRO.md` (nombre de archivo histórico).
- Slug del artefacto `sentinel-pro-maqueta` y `~/workspace/your_files/sentinel-pro-maqueta/sentinel-pro-maqueta.html`.
- `MASTER-PROGRESS.md` (lo actualiza el agente principal).

### Nota de deriva implementación ↔ diseño (pendiente de fase autorizada)

- El código de Fase 1 en `implementacion/sentinel/` sigue usando el prefijo `sentinel-verify-` (en `fixtures`, `assets`, `jobs`, `cli.py`) y nombres de paquete `sentinel/` + reglas YARA `SENTINEL_*`, mientras los documentos rebrandeados dicen `zayd-a-verify-`. **No se tocó el código en DC-03** (la Fase 2 estaba en curso por otro agente). La alineación de nombres en la implementación requiere una fase de implementación autorizada futura; no es un error funcional (los identificadores son internos).

### Estado

- **Diseño: REAL** — rebrand completado 2026-12-04 (documentos 01–15, informes de cierre, maqueta, este registro).
- **Implementación: PENDIENTE** — la alineación de nombres en el código queda para una fase autorizada; Fase 3 requiere autorización expresa del Propietario.
- No se instaló nada, no se desplegó, no se publicó, no se tocó GitHub/Vercel/Supabase, no se tocó la copia forense ni `diseno-original-fase0/` ni `implementacion/`.

---

## DC-04 — Revisión de autonomía (clasificación de restricciones + orden consolidada)

| Campo | Contenido |
|---|---|
| Fecha de la decisión | 2026-12-04 17:43 (ORDEN MAESTRA DE ACTUALIZACIÓN del Propietario). |
| Quién decidió | Lemir (Propietario) pidió revisar la orden anterior, eliminar restricciones innecesarias y ampliar la autonomía técnica. El agente principal **aceptó** la autonomía técnica ordinaria y **rechazó** el punto 4 de esa orden. |
| Motivo | Que Muse gestione el trabajo técnico con iniciativa propia, sin tener que solicitar instrucciones para cada decisión ordinaria, dentro de las fases autorizadas. |
| Qué cambió | Clasificación de **64 restricciones** en las 4 categorías pedidas (`CLASIFICACION-RESTRICCIONES-DC-04.md`): **11 eliminadas** (categoría 1: 5 administrativas innecesarias; categoría 2: 6 que limitaban la autonomía técnica) y **53 conservadas** (categoría 3: 34 controles de seguridad; categoría 4: 19 acciones que siguen requiriendo autorización específica, una por una). Nueva orden maestra consolidada (`ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md`) con el punto 4 corregido. `MASTER-PROGRESS.md` actualizado: nueva §13 (directrices de autonomía), decisiones DC-04 en §5, rechazo del punto 4 en §7, tareas pendientes 18–20 en §4, próximos pasos en §12. |
| Lo aceptado | Dentro de una fase autorizada, trabajo técnico ordinario con iniciativa sin preguntar por cada decisión menor: elegir entre herramientas ya verificadas, corregir errores de arquitectura/documentación, reorganizar archivos, optimizar código, crear pruebas y documentación, resolver dependencias, preparar en paralelo la siguiente fase, actualizar versiones por CVE (con digest y licencia registrados), usar YARA Rules con commit fijado validada contra fixtures, renovar verificación de activos propios. |
| Lo rechazado (punto 4) | La frase «Las acciones que puedan afectar servicios externos, datos reales, terceros, infraestructura de producción o generar gastos no necesitarán autorización previa» fue **RECHAZADA**: esas acciones **SÍ** requieren autorización específica previa, una por una (`ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md` §4.2). También se corrigió la frase ambigua «intervenir sistemas ajenos al alcance como acto educativo»: la autonomía ampliada aplica **solo dentro del alcance autorizado**; fuera de él no hay intervención. |
| Correcciones a la clasificación inicial | La clasificación inicial (62 ítems) se revisó ítem por ítem: 9 ítems cambiaron de categoría y 2 se desdoblaron (total 64). Corrección principal: el límite de alcance de la Fase 2 (sin analizar la copia forense ni auditar ORACULOTIPS) NO se eliminó — es el límite de una autorización ya concedida y pasó a la categoría 4 (ítem 4.18). Las reglas de plataforma (roles, sesiones, ejecución vía cola) no limitan la autonomía de Muse y quedaron en la categoría 3. Detalle en `CLASIFICACION-RESTRICCIONES-DC-04.md` §7. |
| Qué NO cambia | Todos los controles de la categoría 3 (aprobación en 9 pasos solo por el Propietario, registro DC-01, solo cuentas de prueba, rate limits, marca DEMO-SIMULADO, log inmutable, RBAC, interruptor sin reanudación, salidas S-1 a S-6) y todas las autorizaciones específicas de la categoría 4 (Fase 4 y siguientes, Hydra, auditoría de ORACULOTIPS, gastos, despliegues, Wazuh, lista A, primer activo real). |
| Nota posterior (17:48) | Mientras DC-04 estaba en curso, el Propietario autorizó la Fase 3 («Y avanza fase 3»). Su implementación corre con coordinador propio y sus propios informes; el estado de la Fase 3 en `MASTER-PROGRESS.md` lo actualiza el agente principal en la fusión de ambos trabajos. La autorización posterior no cambia la clasificación ni las reglas de DC-04. |

### Estado

- **Documentación: REAL** — clasificación, orden consolidada y actualización de MASTER-PROGRESS.md completadas 2026-12-04.
- **Implementación: no aplica** — DC-04 es solo documentación y clasificación. Ninguna fase se inició por DC-04.
- No se instaló nada, no se desplegó, no se publicó, no se tocó GitHub/Vercel/Supabase, no se tocó la copia forense ni `diseno-original-fase0/` ni `implementacion/`, no se renombró ninguna carpeta.
