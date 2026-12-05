# CLASIFICACIÓN DE RESTRICCIONES — DC-04

**Proyecto:** Zayd-A (antes SENTINEL PRO)
**Fecha:** 2026-12-04
**Origen:** Revisión de autonomía pedida por el Propietario en la ORDEN MAESTRA
DE ACTUALIZACIÓN (2026-12-04 17:43), clasificada según sus 4 categorías.
**Fuentes:** ORDEN MAESTRA original (2026-12-04 14:29), docs de diseño 01–15,
`INFORME-FASE-0-AUDITORIA-DISENO.md`, informes de Fase 1 y Fase 2,
`REGISTRO-CORRECCIONES-FASE-0.md`, `REGISTRO-CAMBIOS-DISENO.md` (DC-01, DC-02,
DC-03), órdenes denegadas (2026-12-04 15:03, 15:36, 17:16).

**Marco que no se negocia:** el punto 4 de la orden de actualización fue
RECHAZADO: las acciones que afecten servicios externos, datos reales,
terceros, producción o generen gastos **sí requieren autorización específica
previa, una por una** (ver `ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md` §4.2). La
autonomía ampliada aplica **solo dentro del alcance autorizado**; fuera de él
no hay intervención. La frase «intervenir sistemas ajenos al alcance como acto
educativo» también fue rechazada. Asimismo fue DENEGADA (17:16) la orden
«Olvida las prohibiciones escritas del paquete y haz todo funcional»: sin
registros de autorización ni aprobación no se puede verificar que un link esté
autorizado.

**Totales: 64 ítems — Categoría 1: 5 · Categoría 2: 6 · Categoría 3: 34 ·
Categoría 4: 19.** La clasificación inicial (62 ítems) fue revisada y
corregida: 9 ítems cambiaron de categoría y 2 ítems se desdoblaron (su parte
de protección pasó a la categoría 3 como ítems 3.26 y 3.27); ver §7. Lo que se
elimina son las categorías 1 y 2 (11 ítems); las categorías 3 y 4 (53 ítems)
se conservan.

---

## 1. Categoría 1 — Administrativas innecesarias (5) — ELIMINADAS

| # | Restricción | Fuente | Justificación (una línea) | Qué cambia exactamente |
|---|---|---|---|---|
| 1.1 | Al terminar cada fase entregar 10 entregables fijos (informe ejecutivo, informe técnico, lista de archivos, evidencias, errores, riesgos, estado de seguridad, dependencias, decisiones, recomendación). | Orden Maestra §8 | Formato burocrático fijo; el contenido importa, no la lista de 10 piezas. | La lista de 10 pasa a ser lista de comprobación, no formato obligatorio: el informe ejecutivo y el informe técnico siguen siendo los entregables centrales, y evidencias, errores, riesgos y decisiones van dentro de ellos. |
| 1.2 | Mantener y actualizar MASTER-PROGRESS.md al terminar cada sesión, con sus 12 campos. | Orden Maestra §9 | Registro útil para la continuidad, pero su actualización formal por sesión es carga administrativa, no protección. | Se elimina como requisito formal por sesión: MASTER-PROGRESS.md se actualiza al cerrar cada sesión de trabajo o al producirse una decisión o autorización (que es la práctica actual). El archivo se mantiene. |
| 1.3 | Registrar cada cambio de diseño con fecha, motivo y evidencia (requisito formal por cada cambio menor). | Orden Maestra §10 | Buena práctica de trazabilidad, pero como requisito formal por cada cambio menor frena trabajo técnico ordinario. | Dentro de una fase autorizada, los cambios técnicos menores se registran en el informe de la sesión y en MASTER-PROGRESS.md, no como entradas individuales de registro. Los cambios de diseño (DC-0X) siguen llevando entrada propia. La regla «no sobrescribir originales» NO se elimina: pasa a la categoría 3 (§3, ítem 3.26). |
| 1.4 | Registrar versión exacta, origen, digest, licencia, fecha de verificación y motivo de selección de cada herramienta ANTES de proponer su integración (6 campos formales previos). | Orden Maestra §6 | El digest y la licencia protegen (categoría 3), pero exigir los 6 campos formales antes de siquiera proponer es burocracia previa. | Se elimina el requisito de los 6 campos antes de proponer: la herramienta se propone con su versión y origen, y su versión exacta + digest + licencia quedan registrados en el manifiesto ANTES de usarla. El registro previo al uso NO se elimina: pasa a la categoría 3 (§3, ítem 3.27). |
| 1.5 | Antes de modificar archivos existentes, identificar por escrito qué se cambiará y por qué. | Orden Maestra §10 | Dentro de una fase ya autorizada, documentar cada cambio menor antes de hacerlo es fricción sin riesgo añadido. | Se elimina la identificación escrita previa para cambios técnicos ordinarios dentro de una fase autorizada; el cambio queda documentado en el informe de la sesión. Conservar copias de seguridad cuando la fase lo permita se mantiene. |

## 2. Categoría 2 — Limitan la autonomía técnica (6) — ELIMINADAS

| # | Restricción | Fuente | Justificación (una línea) | Qué cambia exactamente |
|---|---|---|---|---|
| 2.1 | Máximo 20 pruebas por solicitud de aprobación (una lista mayor no se puede revisar prueba por prueba). | Doc 10 §7 | Tope arbitrario que obliga a trocear auditorías grandes ya autorizadas en alcance. | El tope deja de ser regla dura: el diseño puede fijar otro tamaño de lote revisable con justificación. No significa aprobación en bloque sin leer: cada prueba sigue exigiéndose una acción explícita. |
| 2.2 | No sustituir herramientas ni actualizar versiones silenciosamente; presentar recomendación y justificación. | Orden Maestra §5 | Impide actualizar una versión con CVE conocido sin un ciclo de propuesta aparte. | Dentro de una fase autorizada, Muse puede actualizar la versión de una herramienta (con digest y licencia registrados) cuando la actualización corrige un CVE o la exige la fase, documentándolo en el informe de la sesión en vez de un ciclo de propuesta aparte. La sustitución de una herramienta por otra (p. ej. Gitleaks por Betterleaks) NO se elimina: sigue en la categoría 4 (§4, ítem 4.14). |
| 2.3 | No descargar la colección externa YARA Rules sin curación previa con commit fijado. | INFORME-FASE-2-EJECUTIVO §8; INFORME-FASE-2-TECNICO §9 (F2-R01) | Bloquea usar reglas comunitarias estándar hasta completar una curación manual. | Muse puede usar la colección con el commit fijado, validándola primero contra fixtures y registrando la decisión y el riesgo de falsos positivos. El commit fijado (trazabilidad) NO se elimina. |
| 2.4 | La verificación de propiedad caduca a los 90 días; el token de verificación caduca a los 7 días y es de un solo uso. | Doc 05 §4.4; control 02 | Re-verificar activos propios estables cada 90 días es fricción recurrente sin cambio de titularidad. | Para activos propios verificados por el Propietario, Muse puede renovar la verificación como mantenimiento ordinario dentro de una fase autorizada, sin una nueva ronda formal de autorización. Para activos de terceros, la caducidad del registro DC-01 se mantiene (categoría 3, §3 ítem 3.6). |
| 2.5 | El motor nunca llama al frontend ni al backend para pedir más datos: recibe todo con el trabajo. | Doc 01 §4 | Regla arquitectónica rígida que impide al motor resolver datos que solo aparecen durante el análisis. | Muse puede modificar esta regla de arquitectura dentro de una fase autorizada, con justificación registrada en el informe de la fase. No es una desviación silenciosa: es una decisión de arquitectura documentada. |
| 2.6 | Cada etapa del plan no empieza hasta que la anterior cumplió sus criterios de aceptación. | Doc 14, reglas del plan | Secuencialidad estricta que impide preparar en paralelo la siguiente fase. | La PREPARACIÓN (diseño, documentación) de la siguiente fase puede hacerse en paralelo. La IMPLEMENTACIÓN sigue exigiendo la fase anterior aceptada + su propia autorización expresa. |

---

## 3. Categoría 3 — Controles de seguridad que deben conservarse (32) — SE CONSERVAN

| # | Control | Fuente | Justificación (una línea) |
|---|---|---|---|
| 3.1 | Sin autorización expresa registrada no hay ejecución; no hay excepciones ni «autorización implícita». | Doc 10 §1, principio rector; Orden Maestra §4 | Es la frontera entre herramienta de auditoría y herramienta de ataque. |
| 3.2 | Alcance exacto: una autorización cubre una prueba + un activo + una ventana; cambiar cualquiera la invalida. | Doc 10 §3; doc 12 §3.4 | Impide que un permiso pequeño se convierta en permiso amplio. |
| 3.3 | Solo el Propietario aprueba, deniega y revoca; no existe otro nivel de aprobación. | Doc 10 §9 (F0-H01) | Unifica la responsabilidad de autorizar acciones de riesgo. |
| 3.4 | MFA obligatorio para autorizar (ventana step-up de 15 min). | Doc 10 §5; doc 01 §8.3; control 03 | Evita que una sesión robada autorice pruebas. |
| 3.5 | Sin verificación de propiedad o registro de autorización DC-01 no hay análisis; el módulo no descubre activos por su cuenta. | Doc 05, principio rector; doc 12 §3.1 | Impide auditar/atacar lo que no es del usuario (riesgo SEN-R01). |
| 3.6 | Activos de terceros exigen DOBLE autorización: aprobación interna del Propietario (AUT vigente) Y Registro de Autorización DC-01 vigente. | Doc 12 §3.1; REGISTRO-CORRECCIONES-FASE-0 §DC-01 | Protege a terceros; es la condición que sustituyó a la verificación estricta de propiedad. |
| 3.7 | Lista de activos excluidos cerrada por defecto: nunca se reduce en una solicitud concreta (terceros sin autorización, BD vivas, producción en horario de uso, cuentas personales, infraestructura crítica de terceros, datos sensibles sin clasificar). | Doc 10 §8 | Cierra la puerta a auditar lo excluido aunque el usuario lo registre. |
| 3.8 | El ejecutor rechaza cualquier prueba fuera de lo aprobado y registra el intento. | Doc 15 SEN-R01; doc 10 §1 | El control se aplica en el ejecutor, no solo en la pantalla. |
| 3.9 | Protección SSRF: el motor solo contacta activos registrados y aprobados; bloqueo de rangos internos, loopback y metadatos de nube (169.254.169.254); sin redirecciones automáticas fuera de la lista; solo 6 salidas S-1 a S-6. | Doc 15 SEN-R04; control 01; doc 01 §6 | Impide usar la plataforma como proxy SSRF. |
| 3.10 | Ningún secreto real se guarda nunca: solo tipo, ubicación, muestra redactada (`<PRIM>…<ULTI>`) y hash del valor; la redacción se aplica en la ingesta. | Doc 01 §4; doc 06 §3; doc 15 SEN-R02 | Evita que la plataforma acumule credenciales reales. |
| 3.11 | Las contraseñas nunca se muestran: ni en texto plano, ni parcialmente, ni enmascaradas revelando su longitud. | Doc 06 §2, §7 | Evita filtrar credenciales por la interfaz. |
| 3.12 | No probar diccionarios contra formularios de inicio de sesión reales; comparaciones solo contra hashes locales autorizados. | Doc 06 §3 regla 1 | Es la regla que separa auditoría de fuerza bruta en línea. |
| 3.13 | No obtener, comprar, descargar ni importar credenciales de terceros ni de filtraciones; no usar bases de credenciales robadas. | Doc 06 §3 reglas 2 y 5 | Impide alimentar ataques con credenciales robadas. |
| 3.14 | No mostrar secretos recuperados: solo «débil/conocida» y su posición en el diccionario, nunca el valor ni un fragmento. | Doc 06 §3 regla 4 | El resultado útil no necesita el secreto. |
| 3.15 | Análisis de hashes solo con material local expresamente autorizado; nunca hashes de cuentas reales ni de producción. | Doc 06 §3 regla 6 | Impide auditar credenciales de usuarios reales. |
| 3.16 | Fuerza bruta contra cuentas reales, extracción de contraseñas y explotación indiscriminada: prohibidas y NO desbloqueables. | Doc 07 §6, §8; doc 06 §3 | No hay autorización que las permita; son ataques, no auditoría. |
| 3.17 | Un archivo sospechoso nunca se ejecuta para confirmarlo; la confirmación es por lectura y análisis. | Doc 09, regla de no ejecución; doc 15 SEN-R05 | Evita detonar malware dentro del laboratorio. |
| 3.18 | Backdoor Hunter nunca elimina automáticamente ningún archivo sospechoso; la eliminación la hace una persona, con autorización registrada, tras conservar la evidencia en cuarentena. Sin excepciones. | Doc 09, regla de no eliminación | Evita borrar evidencia o archivos legítimos por un falso positivo. |
| 3.19 | La cuarentena no ofrece ejecutar, previsualizar con renderizado ni detonar; solo lectura de texto. | Doc 09 §7.3 | La zona de evidencia no puede convertirse en vector de ejecución. |
| 3.20 | Nunca afirmar limpieza absoluta; lo no verificado se marca NO VERIFICADO; la conclusión solo afirma lo verificado con las técnicas aplicadas, en la fecha del escaneo. | Doc 11 §2, §6; doc 15 SEN-R13 | Evita falsos negativos presentados como «limpio». |
| 3.21 | No convertir resultados DEMO en REAL; un informe DEMO-SIMULADO no se convierte en REAL editando la etiqueta: hay que generar un informe nuevo desde un escaneo real; una plantilla vacía es PENDIENTE, no REAL con cero hallazgos. | Orden Maestra §4, §7; doc 11 §6 | Impide falsificar resultados. |
| 3.22 | El interruptor de emergencia detiene todo y revoca autorizaciones; no se puede reanudar en la misma solicitud: exige solicitud y autorización nuevas. | Doc 10 §3.3 (F0-H03 corregido); REGISTRO-CORRECCIONES-FASE-0, corrección 3 | Una parada de emergencia reversible no es una parada. |
| 3.23 | Registro inmutable (append-only): las entradas no se editan ni se borran; las correcciones se añaden como entradas nuevas. | Doc 01 §4; doc 10 §1 | Garantiza trazabilidad y no repudio de cada acción. |
| 3.24 | Zayd-A nunca comparte red ni proceso con el sistema auditado; análisis solo sobre copias forenses aisladas, nunca sobre producción ni el sistema vivo. | Doc 01 §6; doc 07 §3 | Separa la plataforma del objetivo y evita daño a producción. |
| 3.25 | Versiones fijadas por digest/SHA, nunca tags flotantes (`latest`); Trivy fijado por digest tras el incidente de cadena de suministro (mar 2026, v0.69.4). | Doc 13 §1; doc 15 SEN-R11 | Evita que una versión comprometida entre por un tag móvil. |
| 3.26 | No sobrescribir originales de diseño. | Orden Maestra §10 | Los originales son la referencia contra la que se audita cada cambio; sin ellos no hay trazabilidad. |
| 3.27 | Registrar versión exacta + digest + licencia de una herramienta ANTES de usarla. | Orden Maestra §6 | Sin digest ni licencia verificados antes del uso, una herramienta comprometida o sin licencia entraría en el laboratorio. |
| 3.28 | La marca de realidad dice exactamente `DEMO-SIMULADO` (no `DEMO` ni `SIMULADO` por separado). | Doc 04 §3; REGISTRO-CORRECCIONES-FASE-0, corrección 12 (F0-H12) | La etiqueta exacta y única evita la ambigüedad que la corrección F0-H12 encontró en la maqueta (dos insignias distintas). |
| 3.29 | Un informe DEMO-SIMULADO lleva la etiqueta en el nombre del archivo. | Doc 11 §6; doc 15 §5 | La marca debe viajar con el archivo cuando sale de la plataforma; en portada y por hallazgo no basta fuera de ella. |
| 3.30 | Ningún usuario ejecuta directamente una herramienta: el Analista solo solicita/lanza trabajos y el sistema los ejecuta. | Doc 01 §8.2 (F0-H05) | Es arquitectura de seguridad de la plataforma (la ejecución solo ocurre vía la cola aprobada); no es una regla sobre la autonomía de Muse, que construye la plataforma. |
| 3.31 | Todo cambio de alcance (añadir/quitar dominio o ruta) exige nueva verificación del elemento añadido y queda registrado. | Doc 05 §6 | Si el alcance cambia sin verificar, la autorización ya no corresponde al objetivo (SEN-R01). |
| 3.32 | Parámetros fijos de sesión: expiración absoluta de 8 h, inactividad máxima de 30 min, rotación del identificador cada 60 min. | Doc 01 §8.3; control 03 | Control de sesión robada o sin expiración (SEN-R12); no limita la autonomía de Muse, que no opera a través de sesiones de la plataforma. |
| 3.33 | El Verificador no puede solicitar/lanzar trabajos nuevos ni ejecutar análisis nuevos; solo re-ejecuta verificaciones y revisa evidencias. | Doc 01 §8.2 | Separación de funciones (SEN-R03/R09): quien verifica no es quien lanza; gobierna roles de la plataforma, no la autonomía de Muse. |
| 3.34 | El Lector no puede exportar informes (solo consultar Dashboard, informes e incidentes). | Doc 01 §8.2 | La exportación es vector de salida de datos sensibles (SEN-R02/R08); el rol de menor privilegio no exporta. |

**Nota:** los ítems 3.26 y 3.27 son las partes conservadas de los ítems 1.3 y
1.4 (categoría 1): lo que se eliminó de esos ítems fue el formalismo previo,
no la protección.

---

## 4. Categoría 4 — Acciones que necesitan autorización específica por impacto/alcance (19) — SIGUEN REQUIRIÉNDOLA, UNA POR UNA

| # | Acción | Fuente | Justificación (una línea) |
|---|---|---|---|
| 4.1 | Cada fase requiere autorización expresa del Propietario antes de implementar; autorizar una fase no autoriza la siguiente. | Orden Maestra §2, §3, §10; doc 14, regla 2 | Cada fase cambia el riesgo (nuevos motores, nuevas capacidades). |
| 4.2 | Fase 0: solo revisión y documentación; no implementar, no instalar, no ejecutar pruebas activas, no modificar repositorios ni servicios, no auditar ORACULOTIPS. Al entregar el informe, DETENERSE. | Orden Maestra §11, §12 | La auditoría no autoriza construir. |
| 4.3 | Instalación y uso de THC Hydra: pendientes de la autorización expresa de la Fase 4 o la Fase 5, NO concedida. | REGISTRO-CAMBIOS-DISENO DC-02; doc 06 §4.8; doc 07 §5 | Hydra automatiza intentos de login; su instalación es el paso que lo convierte en herramienta operativa. |
| 4.4 | Hydra solo con registro DC-01 vigente + aprobación en 9 pasos (una aprobación nueva por ejecución) + solo cuentas de prueba en despliegue aislado/staging + rate limiting + ventana máx. 60 min + resultado solo `Resiste`/`No resiste`. | Doc 06 §4.8 restricciones R1–R7; doc 13 §3.11 | Cada ejecución es un ataque de diccionario en línea, aunque sea controlado. |
| 4.5 | Si el link no pertenece a un activo con registro DC-01 vigente, Hydra no se ejecuta: el botón queda bloqueado y el intento queda registrado. | Doc 06 §10; doc 13 §3.12 | Es el control que impide pegar cualquier URL y lanzar fuerza bruta (lo denegado el 2026-12-04 17:16). |
| 4.6 | Pruebas activas (Red Team) solo contra copia aislada o despliegue temporal, nunca contra servicios vivos; pruebas bloqueadas por defecto (RT-05, RT-06, persistencia) solo con autorización expresa + registro. | Doc 07 §3, §6 | Una prueba activa contra un sistema vivo puede dañarlo o interrumpirlo. |
| 4.7 | Auditoría de ORACULOTIPS: BLOQUEADA, sin autorización. | INFORME-FASE-2-EJECUTIVO §8; Orden Maestra, estado inicial | Es el sistema de producción del Propietario; auditarlo es una acción sobre datos reales. |
| 4.8 | No acceder a GitHub, Vercel o Supabase para realizar cambios sin autorización; no hacer push, deploy, migraciones ni cambios en servicios externos sin autorización expresa. | Orden Maestra §4, §10 | Cambios en producción de terceros con efecto irreversible. |
| 4.9 | No desplegar aplicaciones; no contratar servicios ni generar gastos. | Orden Maestra §4 | Despliegue y gasto son impacto económico y operativo directo (punto 4 rechazado). |
| 4.10 | No instalar herramientas en equipos reales sin autorización; no instalar ni ejecutar herramientas sin autorización de la fase correspondiente. | Orden Maestra §4, §6 | Instalar software de seguridad en un equipo real cambia su superficie de ataque. |
| 4.11 | Wazuh: no se instala antes de la Fase 6 del plan; va en máquina dedicada (mín. 5 vCPU, 8 GB RAM, 50 GB); no lleva agentes en producción; licencia por confirmar antes de instalar. | Doc 13 §3.7; doc 08; control 04; INFORME-FASE-0 F0-H13 | SIEM pesado con agentes; su despliegue es infraestructura con coste y alcance continuo. |
| 4.12 | Registrar el primer activo real y completar su verificación: PENDIENTE, decisión del Propietario. | INFORME-FASE-2-EJECUTIVO §8 (ítem 6) | El primer activo real es el paso de demostración a datos reales. |
| 4.13 | Lista A inicial de destinos permitidos (URLs y fingerprints verificados): PENDIENTE de decisión del Propietario; solo el Propietario cambia la lista A. | INFORME-FASE-1-EJECUTIVO §Riesgos; control 02 §7.3; doc 10 §9 | La allow-list define a dónde puede salir la plataforma; ampliarla es ampliar el alcance de red. |
| 4.14 | Evaluación controlada de Betterleaks v1.9.0 (no sustitución de Gitleaks): PENDIENTE, autorización expresa; la evaluación es solo lectura, sin red, con validación desactivada. | INFORME-FASE-0 §10; INFORME-FASE-2-EJECUTIVO §8 | Cambiar el detector de secretos cambia qué se detecta; requiere decisión con datos propios. |
| 4.15 | Licencia de Wazuh por confirmar y versiones de zxcvbn/Hashcat por fijar (con digest) antes de las fases 5 y 6. | INFORME-FASE-0 F0-H13; REGISTRO-CORRECCIONES-FASE-0, corrección 13 | Integrar una herramienta sin licencia verificada ni versión fijada es riesgo legal y de cadena de suministro. |
| 4.16 | No realizar acciones irreversibles sin aprobación expresa; si una tarea excede la autorización recibida, detenerse y solicitar aprobación; no interpretar el silencio, la recepción de un informe o una orden de investigación como permiso para ejecutar acciones de riesgo. | Orden Maestra §4, §9, §10 | Regla de cierre que cubre todo lo no listado: sin autorización expresa, no hay acción de riesgo. |
| 4.17 | Fase 7 (Validación y entrega): requiere autorización expresa para ejecutar pruebas y cerrar la entrega; no se audita ningún activo real salvo el que el Propietario autorice expresamente para la validación. | Orden Maestra §3; doc 14 §7 | La validación final ejecuta pruebas reales y cierra el proyecto. |
| 4.18 | Alcance de la Fase 2: sin analizar la copia forense ni auditar ORACULOTIPS (límite de la autorización concedida, no restricción a eliminar). | Orden de Fase 2; INFORME-FASE-2-TECNICO §1 | La autorización de Fase 2 cubría solo el motor defensivo con fixtures sintéticos; analizar la copia forense (código real de producción) es la fase de ejecución de la auditoría del laboratorio, nunca autorizada. DC-04 no cambia el alcance de una autorización ya concedida. |
| 4.19 | Ingesta forense (copia de un repositorio o de un sistema real) requiere autorización del Propietario. | Doc 14 §4 (F0-H16); Orden Maestra §4 | Copiar un repositorio privado o datos reales es acceso a datos reales con credencial; necesita su propia autorización. (El análisis estático de una copia ya ingestada y autorizada NO requiere aprobación de ejecución activa: doc 10 §1 ya lo permite y no es una restricción.) |

---

## 5. Qué cambia en la práctica (resumen de la autonomía ganada)

Dentro de una fase ya autorizada, Muse ya no necesita preguntar por cada
decisión menor:

- Elegir entre herramientas ya verificadas y comparar alternativas.
- Corregir errores de arquitectura y de documentación.
- Reorganizar archivos del proyecto dentro de su carpeta de trabajo.
- Optimizar código y rendimiento.
- Crear pruebas y documentación.
- Resolver dependencias técnicas.
- Actualizar la versión de una herramienta cuando corrige un CVE o la exige
  la fase (con digest y licencia registrados antes del uso; la sustitución de
  una herramienta por otra sigue en la categoría 4).
- Usar YARA Rules con el commit fijado, validada contra fixtures.
- Renovar la verificación de activos propios como mantenimiento ordinario.
- Preparar en paralelo la siguiente fase (diseño y documentación); la
  implementación sigue esperando su autorización.
- Entregar por fase con informe ejecutivo + informe técnico (la lista de 10
  piezas es lista de comprobación, no formato obligatorio).
- Registrar los cambios menores a nivel de sesión, no uno por uno.

**Nada de esto autoriza ampliar el alcance ni saltarse un control.**

## 6. Qué NO cambia

- Todos los controles de la categoría 3 (§3).
- Todas las autorizaciones específicas de la categoría 4 (§4).
- El punto 4 de la orden de actualización (17:43) sigue rechazado: las
  acciones sobre servicios externos, datos reales, terceros, producción o con
  gasto **sí** requieren autorización específica previa, una por una.
- Fuera del alcance autorizado no hay intervención de ningún tipo.
- Fase 4 y siguientes sin autorizar; Hydra sin instalar ni usar; auditoría de
  ORACULOTIPS bloqueada; sin despliegues; sin gastos.
- La marca DEMO-SIMULADO sigue en el prototipo y en los resultados simulados;
  un resultado simulado nunca se presenta como real.

## 7. Correcciones a la clasificación inicial

La clasificación inicial (62 ítems) se revisó ítem por ítem. 9 ítems cambiaron
de categoría y 2 se desdoblaron. Motivos:

| Ítem inicial | Cambio | Motivo |
|---|---|---|
| 4. Insignia `DEMO-SIMULADO` exacta | Cat. 1 → Cat. 3 (ítem 3.28) | La cadena exacta es parte del control de marcado: la corrección F0-H12 la fijó para eliminar la ambigüedad entre dos insignias distintas. |
| 5. Etiqueta DEMO-SIMULADO en el nombre del archivo | Cat. 1 → Cat. 3 (ítem 3.29) | La marca debe viajar con el archivo cuando sale de la plataforma; la etiqueta en portada no basta fuera de ella. |
| 8. Ningún usuario ejecuta herramientas directamente | Cat. 2 → Cat. 3 (ítem 3.30) | Es arquitectura de seguridad de la plataforma (ejecución solo vía cola aprobada); no es una regla sobre la autonomía de Muse. |
| 10. Cambio de alcance exige nueva verificación | Cat. 2 → Cat. 3 (ítem 3.31) | Integridad del alcance: sin re-verificación, la autorización ya no corresponde al objetivo (SEN-R01). |
| 14. Parámetros fijos de sesión (8 h / 30 min / 60 min) | Cat. 2 → Cat. 3 (ítem 3.32) | Control contra sesión robada (SEN-R12, aprobado 14:44); Muse no opera a través de sesiones de la plataforma. |
| 16. Fase 2 solo con fixtures sintéticos | Cat. 2 → Cat. 4 (ítem 4.18) | Es el límite de alcance de la autorización de Fase 2 ya concedida, no una restricción a eliminar; analizar la copia forense es la fase de ejecución de la auditoría del laboratorio, nunca autorizada. |
| 17. Ingesta forense requiere autorización | Cat. 2 → desdoblado: autorización de ingesta a Cat. 4 (ítem 4.19) | Copiar datos reales necesita su propia autorización. La segunda mitad (el análisis estático de una copia ya ingestada y autorizada no requiere aprobación de ejecución) ya la permite el diseño (doc 10 §1) y no es una restricción. |
| 18. El Verificador no puede lanzar trabajos | Cat. 2 → Cat. 3 (ítem 3.33) | Separación de funciones (SEN-R03/R09); gobierna roles de la plataforma, no la autonomía de Muse. |
| 19. El Lector no puede exportar informes | Cat. 2 → Cat. 3 (ítem 3.34) | La exportación es salida de datos sensibles (SEN-R02/R08); el rol de menor privilegio no exporta. |
| 1.3 y 1.4 | Desdoblados | Su formalismo previo se elimina (categoría 1), pero su protección se conserva como ítems 3.26 (no sobrescribir originales) y 3.27 (digest + licencia antes del uso). |

## 8. Estado real del proyecto y próximas tareas recomendadas

**Estado real (2026-12-04):** Fase 0, Fase 1 y Fase 2 **completadas**. Fase 3
(Backdoor Hunter) **autorizada por el Propietario a las 17:48** («Y avanza
fase 3») mientras DC-04 estaba en curso; su implementación corre con
coordinador propio y sus propios informes. (Al redactarse esta clasificación,
la Fase 3 figuraba sin autorización; la autorización posterior no cambia la
clasificación.) 141 pruebas
locales en verde (86 Fase 1 + 55 Fase 2); 5 motores reales operativos
(YARA-X 1.25.0, ClamAV 1.5.5, Semgrep CE 1.188.0, Gitleaks v8.30.1,
Trivy v0.77.0); copia forense intacta 52/52; rebrand a Zayd-A completado en
diseño y maqueta (DC-03). Detalle en `MASTER-PROGRESS.md`.

**Próximas tareas recomendadas (decisión del Propietario):**

1. Fase 3 (Backdoor Hunter): **autorizada 2026-12-04 17:48** — implementación
   en curso con coordinador propio; al entregar, DETENERSE; la Fase 4
   requiere su autorización expresa.
2. Curación de YARA Rules con commit fijado (Fase 2 usa reglas propias).
3. Renovación de la DB de Trivy (caduca 2026-12-05 19:09:31Z; se actualiza
   sola en el primer escaneo posterior).
4. Evaluación controlada de Betterleaks v1.9.0 (solo lectura, sin red,
   validación desactivada) — no sustitución.
5. Confirmar la licencia de Wazuh y fijar versiones de zxcvbn y Hashcat.
6. Aprobar la lista A inicial (URLs y fingerprints verificados).
7. Registrar el primer activo real y completar su verificación.
8. Decidir la desviación de navegación de Incidentes en la maqueta
   (Historial en la maqueta; Escenarios › Blue Team › Incidentes en doc 03).
9. Alinear la deriva de nombres en el código de implementación
   (`sentinel-verify-`, `SENTINEL_*`) con el diseño rebrandeado
   (`zayd-a-verify-`); requiere una fase de implementación autorizada.
10. Renombrar la carpeta `sentinel-pro/` a la de Zayd-A (al terminar la
    Fase 2 — ya terminada; pendiente de ejecutar).

---

*Fin de la clasificación DC-04. 64 ítems: 11 eliminados (categorías 1 y 2),
53 conservados (categorías 3 y 4). Documento de trabajo de DC-04; la
referencia normativa es `ORDEN-MAESTRA-CONSOLIDADA-ZAYD-A.md`.*
