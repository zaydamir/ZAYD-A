# 07 — Diseño de Red Team (simulación ofensiva controlada)

**Proyecto:** Zayd-A
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin pruebas ejecutadas. Sin ataques reales.
**Base:** operacionaliza el laboratorio LAB-ORACULO-SEG; toda prueba se ejecuta solo sobre una copia aislada del proyecto propio y dentro del alcance verificado en Attack Surface.

---

## 1. Propósito

Red Team simula ataques contra una **copia aislada** de la página propia para encontrar debilidades antes que un atacante real. No es una herramienta de ataque: es un conjunto de pruebas controladas, con autorización previa, alcance cerrado, límites de solicitudes y evidencia documentada.

Principio rector: **cada prueba tiene un objetivo, un entorno aislado, una técnica segura propuesta y una evidencia definida. Lo que no está autorizado, está bloqueado.**

---

## 2. Tokens de diseño

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la página |
| Panel | `#071426` | Tarjetas, formularios y tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Etiquetas, ayuda, fechas |
| Verde protegido | `#20D69A` | Prueba permitida / sin hallazgo / entorno aislado verificado |
| Ámbar advertencia | `#FFB547` | Prueba con restricciones / requiere aprobación |
| Rojo crítico | `#FF5268` | Prueba bloqueada por defecto / hallazgo crítico |
| Acento cian | `#00D9FF` | Enlaces y acciones |

**Tipografía:** fuente de sistema para texto; `ui-monospace` para identificadores de prueba (`RT-XX`), payloads de ejemplo, rutas y valores técnicos. Los payloads de ejemplo son ficticios y van marcados como EJEMPLO.

**Responsive:** móvil → una columna (tabla de categorías como tarjetas, cada categoría expandible); tablet → dos columnas; escritorio → tabla completa + panel de detalle por categoría.

---

## 3. Entorno de ejecución (copia aislada)

Toda prueba de Red Team se ejecuta en una **copia aislada** del proyecto propio, nunca en producción y nunca contra servicios de terceros. El diseño del entorno:

| Elemento | Diseño |
|---|---|
| Origen de la copia | Copia forense en solo lectura del repositorio propio, generada como en el paso 1 de ingesta del laboratorio (`04-procedimientos-analisis.md`), o despliegue temporal aislado a partir de esa copia. |
| Aislamiento de red | La copia no tiene acceso a la base de datos viva, ni a las consolas (Vercel/Supabase/GitHub), ni a servicios externos con credenciales reales. Las credenciales reales se sustituyen por valores ficticios (`<TOKEN>`). |
| Datos | Solo datos ficticios o de prueba. Nunca datos de usuarios reales ni contenido de la base de datos viva. |
| Destrucción | La copia y sus datos se destruyen al terminar la prueba; la evidencia (informe y fichas) se conserva en el módulo, sin secretos ni datos reales. |
| Verificación previa | Antes de ejecutar una prueba, el sistema comprueba: activo `VERIFICADO`, alcance registrado, límites de solicitudes vigentes y aprobación registrada. Si falta algo, la prueba no se inicia. |

**Las pruebas activas solo se ejecutan contra la copia aislada o el despliegue temporal, nunca contra servicios vivos** (F0-H11). El despliegue temporal aislado es una de las seis salidas permitidas S-4 del control 01 aprobado en Fase 0.

---

## 4. Tabla de categorías

| ID | Categoría | Riesgo | Estado por defecto | Requiere autorización expresa del Propietario |
|---|---|---|---|---|
| RT-01 | SQL Injection | Alto | Permitida con restricciones | No (aprobación estándar) |
| RT-02 | XSS (Cross-Site Scripting) | Alto | Permitida con restricciones | No (aprobación estándar) |
| RT-03 | Broken Access Control | Crítico | Permitida con restricciones | Sí |
| RT-04 | IDOR (Insecure Direct Object Reference) | Alto | Permitida con restricciones | Sí |
| RT-05 | Fallos de autenticación | Crítico | **Bloqueada por defecto** | Sí |
| RT-06 | Seguridad de sesiones | Alto | **Bloqueada por defecto** | Sí |
| RT-07 | API Security | Alto | Permitida con restricciones | No (aprobación estándar) |
| RT-08 | Configuraciones inseguras | Medio | Permitida | No (aprobación estándar) |
| RT-09 | Exposición de archivos | Alto | Permitida con restricciones | No (aprobación estándar) |
| RT-10 | Vulnerabilidades de dependencias | Alto | Permitida | No (aprobación estándar) |
| RT-11 | Detección de mecanismos de persistencia | Crítico | Permitida con restricciones | Sí |

- **Permitida:** se puede ejecutar con la aprobación estándar de auditoría.
- **Permitida con restricciones:** se puede ejecutar con aprobación estándar, pero con límites reforzados (solo lectura, sin modificación de datos, ver §5).
- **Bloqueada por defecto:** no se puede ejecutar sin autorización expresa del Propietario + registro (ver §6).

---

## 5. Detalle por categoría

### RT-01 — SQL Injection

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si las entradas de la copia aislada permiten alterar consultas a la base de datos de prueba. |
| Técnica segura propuesta | Enviar entradas de prueba marcadas (ej.: `EJEMPLO: ' OR '1'='1`) solo a los formularios y parámetros de la copia aislada, con la base de datos de prueba. Observar si la respuesta cambia de forma anómala; no extraer datos. |
| Entorno | Copia aislada con base de datos de prueba (datos ficticios). |
| Evidencia que produce | Parámetro afectado, entrada de prueba usada, respuesta observada (sin datos reales), captura de la consulta registrada en el log de la copia, ficha `EVID-XXX` con gravedad y recomendación (uso de consultas parametrizadas). |
| Nivel de riesgo | Alto. |

### RT-02 — XSS (Cross-Site Scripting)

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si las entradas se reflejan sin escapar en las páginas de la copia aislada. |
| Técnica segura propuesta | Enviar marcadores inocuos (ej.: `EJEMPLO: <script>alert('prueba')</script>` en un campo de prueba) y comprobar si el marcador aparece sin escapar en la respuesta. No se ejecuta código en navegadores reales ni se roban sesiones. |
| Entorno | Copia aislada, navegador de pruebas local. |
| Evidencia que produce | Campo afectado, marcador usado, fragmento de la respuesta (redactado), ficha `EVID-XXX` con recomendación (escape de salida, Content Security Policy). |
| Nivel de riesgo | Alto. |

### RT-03 — Broken Access Control

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si un usuario de prueba con rol bajo puede acceder a funciones o datos de un rol superior en la copia aislada. |
| Técnica segura propuesta | Crear dos cuentas de prueba (rol bajo y rol alto) en la copia aislada e intentar acceder con la cuenta de rol bajo a rutas y acciones del rol alto, solo en lectura. Registrar qué accesos se permiten y cuáles se deniegan. |
| Entorno | Copia aislada con cuentas de prueba ficticias. |
| Evidencia que produce | Ruta o acción, rol usado, resultado (permitido/denegado), ficha `EVID-XXX` con recomendación (revisión de políticas RLS y de autorización en cada endpoint). |
| Nivel de riesgo | Crítico. Requiere autorización expresa del Propietario. |

### RT-04 — IDOR (Insecure Direct Object Reference)

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si cambiando un identificador en una URL o parámetro se accede a un objeto de otra cuenta de prueba en la copia aislada. |
| Técnica segura propuesta | Con dos cuentas de prueba (A y B), intentar acceder con la cuenta A a un objeto de la cuenta B cambiando solo el identificador, en lectura y sobre datos ficticios. |
| Entorno | Copia aislada con cuentas y objetos de prueba ficticios. |
| Evidencia que produce | Endpoint, identificador probado, resultado (acceso concedido/denegado), ficha `EVID-XXX` con recomendación (comprobación de propiedad del objeto en cada petición). |
| Nivel de riesgo | Alto. Requiere autorización expresa del Propietario. |

### RT-05 — Fallos de autenticación

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si el flujo de autenticación de la copia aislada tiene debilidades (bloqueo por intentos, enumeración de usuarios, restablecimiento de contraseña). |
| Técnica segura propuesta | Revisar el flujo con cuentas de prueba: intentos fallidos limitados y observados manualmente (pocos intentos, sin automatización), respuesta ante usuario inexistente vs. existente, flujo de restablecimiento con token ficticio. **Sin fuerza bruta, sin diccionarios contra el formulario y sin automatización de intentos** — salvo la capacidad controlada de abajo. |
| Entorno | Copia aislada con cuentas de prueba. |
| Evidencia que produce | Punto débil observado, nº de intentos realizados (manual, limitado), respuesta del sistema, ficha `EVID-XXX` con recomendación (bloqueo progresivo, mensajes genéricos, MFA). |

**Capacidad controlada — THC Hydra (DC-02, 2026-12-04). Solo diseño; Hydra no está instalado y su uso no está autorizado.** Técnica adicional y estrechamente definida dentro de RT-05: prueba automatizada de robustez de inicio de sesión con Hydra, **solo contra cuentas de prueba en el despliegue aislado o staging autorizado**, con registro de autorización DC-01 vigente, aprobación expresa del Propietario en el flujo de 9 pasos, límites de tasa y ventana definida (máx. 60 minutos por prueba). El resultado por cuenta de prueba es solo `Resiste` / `No resiste`, sin extraer, mostrar ni almacenar credenciales. La instalación de Hydra queda pendiente de la autorización expresa de la Fase 4 (o Fase 5), no concedida. **La fuerza bruta contra cuentas reales sigue prohibida y no es desbloqueable (ver §6).** Detalle completo en `06-diseno-password-lab.md` §4.8.
| Nivel de riesgo | Crítico. **Bloqueada por defecto** (ver §6). |

### RT-06 — Seguridad de sesiones

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si las sesiones de la copia aislada se gestionan de forma segura (expiración, revocación, fijación de sesión, atributos de la cookie). |
| Técnica segura propuesta | Revisar con cuentas de prueba: expiración de la sesión, revocación al cerrar sesión, cambio de identificador de sesión tras autenticarse, atributos de la cookie (`HttpOnly`, `Secure`, `SameSite`). Sin robar ni reutilizar sesiones de nadie. |
| Entorno | Copia aislada con cuentas de prueba. |
| Evidencia que produce | Atributo o comportamiento revisado, valor observado, ficha `EVID-XXX` con recomendación. |
| Nivel de riesgo | Alto. **Bloqueada por defecto** (ver §6). |

### RT-07 — API Security

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si los endpoints de la copia aislada exigen autenticación adecuada, limitan el ritmo de peticiones y validan sus entradas. |
| Técnica segura propuesta | Inventariar los endpoints (procedimiento D1 del laboratorio) y probar cada uno con y sin credenciales de prueba, con entradas válidas e inválidas, dentro de los límites de solicitudes del activo. Solo lectura salvo autorización expresa. |
| Entorno | Copia aislada con endpoints de prueba. |
| Evidencia que produce | Endpoint, método, autenticación exigida, resultado de la prueba, ficha `EVID-XXX` con recomendación. |
| Nivel de riesgo | Alto. |

### RT-08 — Configuraciones inseguras

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar encabezados de seguridad, CORS, redirecciones y archivos de configuración de la copia aislada. |
| Técnica segura propuesta | Revisión de la configuración declarada en el repositorio (`vercel.json`, encabezados, CORS) y de las respuestas de la copia aislada (encabezados presentes/ausentes). Sin modificar la configuración. |
| Entorno | Copia aislada y revisión del código. |
| Evidencia que produce | Configuración revisada, valor observado, ficha `EVID-XXX` con recomendación. |
| Nivel de riesgo | Medio. |

### RT-09 — Exposición de archivos

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si la copia aislada expone archivos que no deberían ser públicos (`.env`, `.vercel/`, archivos de respaldo, listados de directorios). |
| Técnica segura propuesta | Solicitar por HTTP las rutas de archivos sensibles conocidos **de la copia aislada** (con valores ficticios) y comprobar si se sirven. Solo rutas declaradas en el alcance; no se recorren directorios ni se adivinan rutas fuera de alcance. |
| Entorno | Copia aislada con archivos ficticios. |
| Evidencia que produce | Ruta solicitada, código de respuesta, ficha `EVID-XXX` con recomendación (revisión de `.gitignore`, reglas de despliegue). Antecedente a verificar: incidente 2026-12-02 del archivo de identidad de Vercel servido públicamente (ya remediado; la prueba confirma que no quedan copias de ese tipo). |
| Nivel de riesgo | Alto. |

### RT-10 — Vulnerabilidades de dependencias

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si las dependencias de la copia aislada tienen CVE conocidas o paquetes sospechosos. |
| Técnica segura propuesta | Generar el SBOM con Trivy y correlacionar con la base de CVE (procedimiento D4 del laboratorio). Revisión manual de paquetes sospechosos en el registro oficial. Sin instalar ni ejecutar paquetes. |
| Entorno | Copia forense en solo lectura (sin ejecución). |
| Evidencia que produce | SBOM, CVE por paquete con severidad, ficha `EVID-XXX` por CVE alta/crítica con recomendación (actualización o sustitución del paquete). |
| Nivel de riesgo | Alto. |

### RT-11 — Detección de mecanismos de persistencia

| Campo | Contenido |
|---|---|
| Objetivo | Comprobar si existen mecanismos de persistencia no documentados en la copia aislada (crons ocultos, scripts de ciclo de vida, workflows que descargan código, service workers maliciosos). |
| Técnica segura propuesta | Inventariar automatizaciones y scripts (procedimientos C1 y E2 del laboratorio) y compararlos con la documentación del proyecto. Revisión de `package.json` (`preinstall`/`postinstall`), workflows de GitHub Actions y crons. Sin ejecutar ningún script ni workflow. |
| Entorno | Copia forense en solo lectura. |
| Evidencia que produce | Automatización o script encontrado, comparación con la documentación, ficha `EVID-XXX` (IDs BD-11 a BD-15) con recomendación. |
| Nivel de riesgo | Crítico. Requiere autorización expresa del Propietario. |

---

## 6. Pruebas bloqueadas por defecto

Las siguientes pruebas **no se pueden ejecutar** sin autorización expresa del Propietario + registro. El botón de ejecución aparece desactivado con el texto `Bloqueada — requiere autorización expresa del Propietario`.

| Prueba bloqueada | Categoría | Motivo del bloqueo | Cómo se desbloquea |
|---|---|---|---|
| Pruebas que alteran datos | RT-01, RT-03, RT-04, RT-07 | Pueden modificar o borrar datos, aunque sean de prueba. | Autorización expresa del Propietario (escrita, con alcance y fecha) + registro en la cola de aprobaciones + copia aislada con datos ficticios regenerables. |
| Pruebas que afectan la disponibilidad | RT-07 (límites de ritmo), cualquier prueba con volumen | Pueden saturar la copia o el entorno y afectar a otras pruebas. | Autorización expresa del Propietario + límites de solicitudes reducidos + ventana horaria definida. |
| Pruebas que crean persistencia | RT-11 (verificación activa), RT-03 | Crear un mecanismo de persistencia, aunque sea de prueba, es indistinguible de una puerta trasera si no se documenta y se elimina. | Autorización expresa del Propietario + plan de eliminación documentado + verificación posterior de que no queda rastro. |
| Pruebas que comprometen cuentas | RT-05, RT-06 | Tocan autenticación y sesiones; un error puede bloquear cuentas o exponer sesiones. | Autorización expresa del Propietario + cuentas de prueba dedicadas + revocación de todas las sesiones de prueba al terminar. |
| Prueba controlada de robustez de inicio de sesión (Hydra, DC-02) | RT-05 | Automatiza intentos contra el formulario de inicio de sesión; solo se admite con cuentas de prueba en despliegue aislado/staging autorizado, sin credenciales reales, con límites de tasa y ventana. | Autorización expresa del Propietario + registro DC-01 vigente + aprobación en 9 pasos + instalación de Hydra autorizada en Fase 4/5 (**pendiente, no concedida**). Sin cualquiera de estos requisitos, la prueba no se ejecuta. |
| Fuerza bruta contra cuentas reales | (prohibida, no desbloqueable) | No hay autorización que la permita: está prohibida por las reglas de Password Lab (`06-diseno-password-lab.md` §3). | No se desbloquea. |
| Extracción de contraseñas | (prohibida, no desbloqueable) | Prohibida por las reglas de Password Lab. | No se desbloquea. |
| Explotación indiscriminada | (prohibida, no desbloqueable) | Probar sin objetivo, sin alcance y sin registro no es una auditoría. | No se desbloquea. |

### Proceso de desbloqueo (para las desbloqueables)

1. El analista crea la solicitud en la cola de aprobaciones: categoría, objetivo, alcance, entorno, límites y plan de eliminación (si aplica).
2. El Propietario aprueba por escrito, con fecha y motivo. Solo el Propietario aprueba, deniega y revoca (F0-H01): «aprobación de mayor nivel» significa siempre el Propietario.
3. La aprobación queda registrada con fecha, usuario y alcance exacto.
4. La prueba se ejecuta solo dentro del alcance aprobado y en la ventana horaria aprobada.
5. Al terminar, el analista registra el resultado y, si la prueba creó persistencia o datos, la eliminación verificada.
6. La aprobación caduca al terminar la prueba: cada ejecución requiere una aprobación nueva.

---

## 7. Flujo de una prueba (de la solicitud a la evidencia)

1. **Solicitud:** el analista elige la categoría, el activo verificado y el objetivo; el sistema comprueba el estado por defecto (permitida / con restricciones / bloqueada).
2. **Aprobación:** si la categoría lo exige o está bloqueada, la solicitud va a la cola de aprobaciones. Sin aprobación, no se ejecuta.
3. **Preparación:** se genera o se verifica la copia aislada; se sustituyen las credenciales reales por valores ficticios; se fijan los límites de solicitudes.
4. **Ejecución:** se ejecuta la técnica segura propuesta, dentro del alcance y de los límites. La prueba se detiene automáticamente al alcanzar un límite o al terminar la ventana horaria.
5. **Evidencia:** cada observación genera o actualiza una ficha `EVID-XXX` (según `06-plantilla-evidencias.md` del laboratorio) con doble técnica cuando aplica (ver matriz 03, regla de confirmación).
6. **Cierre:** se destruye la copia aislada y sus datos; se registra el resultado (hallazgos, falsos positivos, no concluyentes) y se notifica al propietario.

---

## 8. Prohibiciones del módulo

- No hay automatización de fuerza bruta contra cuentas reales. La única automatización de intentos permitida es la prueba controlada de RT-05 (Hydra, DC-02), solo con cuentas de prueba en despliegue autorizado, con DC-01 vigente y aprobación expresa.
- No hay extracción de contraseñas.
- No hay explotación indiscriminada (sin objetivo, sin alcance, sin registro).
- No se prueba producción ni servicios de terceros.
- No se ejecutan payloads que alteren datos, borren información o creen persistencia sin la autorización expresa del Propietario de §6.
- No se usan credenciales reales: solo cuentas de prueba y valores ficticios (`<TOKEN>`).
- No se inventan hallazgos: todo ejemplo va marcado como EJEMPLO o DEMO-SIMULADO.

---

## 9. Relación con los demás documentos

| Documento | Relación |
|---|---|
| `04-diseno-dashboard.md` | La cola de aprobaciones pendientes y los hallazgos confirmados por categoría |
| `05-diseno-attack-surface.md` | Activos verificados, alcance, exclusiones y límites de solicitudes |
| `06-diseno-password-lab.md` | Las reglas que prohíben la fuerza bruta y la extracción de contraseñas |
| `08-diseno-blue-team.md` | Los hallazgos de Red Team se convierten en incidencias de Blue Team para su seguimiento |
| Lab `03-matriz-deteccion-backdoors.md` | IDs BD-01 a BD-30 y regla de confirmación por doble técnica |
| Lab `04-procedimientos-analisis.md` | Procedimientos A–E (base de las técnicas seguras) |
| Lab `06-plantilla-evidencias.md` | Ficha EVID-XXX de cada hallazgo |

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H01 — «Aprobación de mayor nivel» definida como el Propietario y sustituida por «autorización expresa del Propietario» en §4, §5 (RT-03, RT-04, RT-11), §6 y §8.
- F0-H11 — Declarado explícitamente en §3: las pruebas activas solo se ejecutan contra la copia aislada o el despliegue temporal, nunca contra servicios vivos.

## Cambios de diseño (DC-02, 2026-12-04)

- Decisión del propietario (2026-12-04 15:32): incluir THC Hydra como capacidad controlada en RT-05 (prueba de robustez de inicio de sesión). Detalle en §5 (RT-05), §6 (nueva fila desbloqueable) y §8. **Solo diseño: Hydra no está instalado ni integrado; su instalación y uso quedan pendientes de la autorización expresa de la Fase 4 o la Fase 5, no concedida.** La fuerza bruta contra cuentas reales sigue prohibida y no es desbloqueable.

*Documento de diseño. Sin implementación, sin pruebas ejecutadas, sin ataques reales. Todo ejemplo es EJEMPLO o DEMO-SIMULADO.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
