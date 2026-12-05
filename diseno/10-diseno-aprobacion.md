# 10 — Diseño del sistema de aprobación

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Módulo:** Sistema de aprobación
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Característica OBLIGATORIA: ninguna prueba se ejecuta sin aprobación expresa registrada.
**Documento base:** laboratorio `01-informe-arquitectura.md` (roles y registro), `05-matriz-riesgos.md` (riesgos de autorización).

> **Principio rector.** Zayd-A no ejecuta ninguna prueba, ningún escaneo activo y ninguna acción sobre un activo sin una autorización expresa, registrada y de alcance exacto. La autorización es la frontera entre una herramienta de auditoría y una herramienta de ataque. Sin autorización, no hay ejecución. Sin registro, la autorización no existe.

---

## 1. Qué cubre el sistema de aprobación

| Acción que requiere aprobación | Acción que NO requiere aprobación (solo lectura local, sin tocar el activo) |
|---|---|
| Cualquier prueba Red Team controlada (Fase 4 del plan, `14-plan-implementacion.md`) | Leer una copia forense en solo lectura ya autorizada e ingestada |
| Cualquier escaneo activo contra un activo (peticiones, sondeo, verificación de un hallazgo en vivo) | Análisis estático de la copia forense con YARA-X, ClamAV, Semgrep, Gitleaks y Trivy |
| Cualquier verificación que contacte con el activo vivo (llamada sin autenticación, comprobación de un secreto, prueba de una política) | Revisión manual de código y configuración en la copia |
| Cualquier corrección destructiva (eliminar un archivo, revocar un secreto, reescribir historia Git) | Generar un informe a partir de hallazgos ya registrados |
| Cualquier acción en cuarentena que elimine una entrada | Consultar la cuarentena (solo lectura, con registro de acceso) |
| Cualquier uso de Wazuh continuo sobre un activo (fase 2 del laboratorio; componente de la Fase 6 del plan) | Consultar el panel y los informes |

**Regla:** en caso de duda, la acción requiere aprobación. La lista anterior se interpreta de forma restrictiva: lo que no está explícitamente en la columna de la derecha, requiere aprobación.

---

## 2. Flujo en 9 pasos

```
1 REGISTRO → 2 ALCANCE → 3 PROPUESTA → 4 RIESGOS → 5 REVISIÓN → 6 AUTORIZACIÓN
→ 7 EJECUCIÓN → 8 REGISTRO → 9 INFORME
```

### Paso 1 — El usuario registra un activo

El usuario registra el activo que quiere auditar: qué es, dónde está y qué parte entra en el alcance.

| Campo del registro | Descripción | Ejemplo (DEMO-SIMULADO) |
|---|---|---|
| Nombre del activo | Nombre legible | `EJEMPLO — Sitio web propio` |
| Tipo | Web / repositorio / Edge Function / base de datos (esquema) / dependencia / despliegue | `Web` |
| Identificador | URL, nombre de repositorio o identificador interno — nunca una credencial | `https://ejemplo.test` |
| Propiedad | Prueba de propiedad: el usuario declara ser propietario o tener autorización escrita del propietario | `Propietario` |
| Alcance inicial | Qué parte del activo entra (rutas, ramas, funciones) y qué parte queda fuera | `EJEMPLO: solo la rama main` |
| Activos excluidos | Qué queda fuera por defecto (ver §8) | `Base de datos viva` |
| Responsable | Quién registra el activo | `Propietario` |
| Fecha de registro | Fecha y hora (America/Bogota) | `2026-12-04 10:00` |

**Sin prueba de propiedad ni registro de autorización no hay registro.**
El modelo de autorización (DC-01, 2026-12-04) tiene dos vías: (a) activo
propio, con verificación de propiedad V-1/V-2/V-3; (b) activo de un tercero
(amigos, escuela), con un Registro de Autorización documentado, válido y
vigente. Sin una de las dos, Zayd-A no audita el activo (ver
`15-matriz-riesgos-seguridad.md`, riesgo de uso como proxy de ataques, y
`05-diseno-attack-surface.md` §10.5).

### Paso 2 — Zayd-A identifica el alcance

El sistema identifica y muestra el alcance exacto que se va a auditar, a partir del registro:

- Qué componentes del activo existen dentro del alcance declarado (archivos, rutas, funciones, workflows).
- Qué queda fuera del alcance (explícito, no implícito).
- Qué técnicas se pueden aplicar a ese alcance y cuáles no (por ejemplo, sin acceso a la base de datos viva, no se audita su contenido).
- Qué limitaciones tiene la auditoría sobre ese activo (ver §9 de `09-diseno-backdoor-hunter.md`).

El alcance identificado se muestra al usuario **antes** de proponer ninguna prueba. El usuario puede corregir el alcance en este paso; si lo cambia, el flujo vuelve a empezar desde el paso 2.

### Paso 3 — El motor propone las pruebas

El motor propone una lista cerrada de pruebas, cada una con:

| Campo de la propuesta | Descripción |
|---|---|
| ID de prueba | `PRB-XXX` |
| Nombre | Nombre legible de la prueba |
| Tipo | Backdoor Hunter / Red Team controlado / Password Lab / verificación |
| Activo y componente | Exactamente sobre qué se ejecuta |
| Técnica | Cómo se ejecuta (herramienta + versión) |
| Impacto esperado | Qué hace la prueba sobre el activo (lectura / petición / cambio) |
| Duración estimada | Tiempo máximo estimado |
| Riesgo de ejecución | Remite al paso 4 |

El motor **solo propone**; no ejecuta nada. La propuesta es una lista cerrada: lo que no está en la lista no se ejecuta.

### Paso 4 — Se muestran los riesgos de ejecución

Antes de que el usuario revise, el sistema muestra los riesgos de ejecutar cada prueba propuesta:

| Riesgo mostrado | Contenido |
|---|---|
| Qué puede romperse | Qué parte del activo puede verse afectada si la prueba falla |
| Qué datos puede tocar | Qué datos lee, escribe o expone la prueba |
| Qué puede quedar registrado | Qué registros deja la prueba en el activo (logs, accesos) |
| Qué NO hace la prueba | Límites explícitos: no modifica, no elimina, no exfiltra |
| Peor caso | Qué ocurre si la prueba se ejecuta mal o fuera de su ventana |
| Cómo se detiene | Interruptor de emergencia (ver §7) |

Los riesgos se muestran en lenguaje claro, no solo técnico. El usuario debe poder entender qué autoriza antes de autorizarlo.

### Paso 5 — El usuario revisa las pruebas

El usuario revisa la lista propuesta, prueba por prueba. Puede:

- **Aceptar** una prueba (pasa a la lista de autorizables).
- **Rechazar** una prueba (queda fuera; no se ejecuta; queda registrado el rechazo).
- **Modificar el alcance** de una prueba (reduce el activo, la ventana o la intensidad; la prueba modificada vuelve al paso 3 como propuesta nueva).
- **Pedir más información** (el sistema muestra la técnica, la herramienta y el riesgo completo).

La revisión es individual: no hay «aceptar todo» sin leer. El diseño de la pantalla exige una acción explícita por prueba (ver §5).

### Paso 6 — El usuario autoriza expresamente

El usuario autoriza expresamente las pruebas revisadas y aceptadas. La autorización:

- Es **explícita**: un botón de aprobación por solicitud (ver §5), no una casilla pre-marcada ni una autorización implícita por el registro del activo.
- Es **de alcance exacto**: cubre una prueba + un activo + una ventana de tiempo (ver §3).
- Queda **registrada** con todos los campos de §6, en el registro inmutable.
- Tiene **caducidad**: si la ventana de tiempo pasa sin ejecutarse, la autorización caduca y hay que volver a autorizar.

**Sin este paso, el paso 7 no existe.** El motor no puede ejecutar una prueba cuya solicitud no esté en estado `APROBADA`.

### Paso 7 — Se ejecutan exclusivamente las pruebas aprobadas

Se ejecuta **solo** lo aprobado, **solo** sobre el activo aprobado, **solo** dentro de la ventana aprobada:

- El ejecutor recibe la lista cerrada de pruebas aprobadas y rechaza cualquier prueba fuera de ella.
- Cada prueba se ejecuta con su técnica y su herramienta declaradas; si la herramienta o la técnica cambian, la aprobación no vale y hay que volver al paso 3.
- Si una prueba se sale de su alcance (activo distinto, componente distinto, ventana vencida), se detiene y se registra el intento.
- El interruptor de emergencia (§7) puede detener la ejecución en cualquier momento.

### Paso 8 — Se registra cada acción

Cada acción ejecutada queda en el registro inmutable (ver §6):

- Qué prueba se ejecutó, sobre qué activo, cuándo empezó y cuándo terminó, quién la autorizó, qué resultado produjo y qué registros dejó.
- También se registran los intentos no autorizados (prueba fuera de alcance, ventana vencida, interrupción de emergencia).

El registro es de solo adición: no se edita ni se borra. Es la prueba de que solo se ejecutó lo aprobado.

### Paso 9 — Se genera el informe

Se genera el informe de la ejecución (ver `11-diseno-informes.md`):

- Qué se autorizó, qué se ejecutó, qué se encontró y qué no se encontró.
- Cada hallazgo con su etiqueta `REAL` / `DEMO-SIMULADO` / `PENDIENTE`.
- Qué quedó sin verificar y por qué.
- La solicitud pasa a estado `EJECUTADA`.

---

## 3. Regla de alcance exacto

**Una autorización NO se extiende automáticamente a pruebas diferentes o de mayor impacto.**

### 3.1 Definición

Una autorización cubre exactamente un triple:

```
AUTORIZACIÓN = (prueba + activo + ventana de tiempo)
```

| Elemento | Qué significa | Qué lo invalida |
|---|---|---|
| **Prueba** | Una prueba concreta de la lista propuesta, con su técnica y su herramienta declaradas (`PRB-XXX`) | Cambiar la técnica, la herramienta, la intensidad o el método |
| **Activo** | Un activo concreto y un componente concreto dentro de él | Cambiar de activo, de componente, de rama o de ruta |
| **Ventana de tiempo** | Fecha y hora de inicio y de fin (America/Bogota) dentro de las cuales se ejecuta | Ejecutar fuera de la ventana (antes o después) |

Si **cualquiera** de los tres elementos cambia, la autorización **no vale**. Hay que crear una solicitud nueva y volver al paso 3.

### 3.2 Ejemplos de lo que la regla impide

| Situación | ¿Vale la autorización? | Por qué |
|---|---|---|
| Autorizado `PRB-001` (escaneo YARA-X sobre el repo) y se quiere ejecutar `PRB-002` (prueba Red Team sobre la web) | **No** | Prueba diferente |
| Autorizado sobre la rama `main` y se quiere ejecutar sobre la rama `develop` | **No** | Activo/componente diferente |
| Autorizado para el 2026-12-05 de 10:00 a 11:00 y son las 12:00 | **No** | Ventana vencida |
| Autorizado con Semgrep CE 1.188.0 y la herramienta se actualizó a otra versión | **No** | Técnica/herramienta diferente; hay que re-proponer |
| Autorizado un escaneo de lectura y se quiere hacer una prueba que escribe o modifica | **No** | Mayor impacto: una autorización de lectura no cubre una escritura |
| Autorizado sobre el activo A y se quiere ejecutar sobre el activo B, aunque sea del mismo propietario | **No** | Activo diferente |
| Autorizada una prueba y el motor propone una variante «parecida» | **No** | «Parecida» no es «la misma»: la variante es una prueba nueva |

### 3.3 Lo que la regla permite

- Ejecutar la misma prueba, sobre el mismo activo, dentro de la misma ventana, las veces que la propuesta declare (por ejemplo, un re-escaneo tras una corrección, si la propuesta lo incluía).
- Interrumpir la ejecución con el interruptor de emergencia. La interrupción es definitiva para esa solicitud: **no hay reanudación**; reanudar exige una solicitud nueva y una autorización nueva (ver §7.3). El interruptor no tiene «revertir».

---

## 4. Estados de una solicitud

| Estado | Significado | Transiciones posibles | Quién puede ponerlo |
|---|---|---|---|
| `PROPUESTA` | El motor propuso las pruebas; el usuario aún no las revisó | → `EN REVISIÓN` (el usuario abre la revisión) · → `CANCELADA` | Sistema (crea) · Propietario (cancela) |
| `EN REVISIÓN` | El usuario está revisando las pruebas, aceptando o rechazando una por una | → `APROBADA` (autoriza expresamente) · → `RECHAZADA` (rechaza todas) · → `CANCELADA` | Propietario / Aprobador |
| `APROBADA` | Autorización expresa registrada; lista para ejecutar dentro de su ventana | → `EJECUTADA` (se ejecuta) · → `REVOCADA` (se revoca antes de ejecutar) · → `CANCELADA` | Aprobador (aprueba) · Propietario (revoca/cancela) |
| `RECHAZADA` | El usuario rechazó la propuesta | → (estado final; una nueva propuesta exige una solicitud nueva) | Aprobador |
| `CANCELADA` | El usuario o el sistema canceló la solicitud antes de ejecutar | → (estado final) | Propietario / Aprobador / Sistema (ventana vencida sin ejecutar) |
| `EJECUTADA` | Las pruebas aprobadas se ejecutaron y se generó el informe | → (estado final; la verificación de correcciones es un flujo aparte) | Sistema (al completar el paso 9) |
| `REVOCADA` | Una autorización aprobada se revocó antes o durante la ejecución | → (estado final; si se quiere ejecutar, hay que autorizar de nuevo) | Propietario / Aprobador / Sistema (interruptor de emergencia) |

**Reglas de transición:**

- No hay transición de `EJECUTADA` a `APROBADA`: una ejecución terminada no se «re-autoriza»; se crea una solicitud nueva.
- `REVOCADA` durante la ejecución detiene las pruebas restantes inmediatamente (ver §7).
- Una solicitud `APROBADA` cuya ventana vence sin ejecutarse pasa automáticamente a `CANCELADA` por el sistema, con registro del motivo.
- Todo cambio de estado queda en el registro inmutable con fecha, responsable y motivo.

### 4.1 Diagrama de estados

```
PROPUESTA → EN REVISIÓN → APROBADA → EJECUTADA
               ↓              ↓
           RECHAZADA      REVOCADA
               ↓              ↓
           (final)        (final)
PROPUESTA / EN REVISIÓN / APROBADA → CANCELADA (final)
```

### 4.2 Correspondencia entre solicitud (APR), autorización (AUT) y auditoría (AUD)

Una ejecución pasa por tres objetos con tres vocabularios de estado distintos. La correspondencia es única y la transición entre objetos sigue esta regla (F0-H08; la misma tabla vive en `12-modelo-datos.md` §3.14):

| Paso del flujo (9 pasos) | Solicitud `APR-XXX` (`10-…` §4) | Autorización `AUT-XXX` (`12-…` §3.4) | Auditoría `AUD-XXX` (`12-…` §3.2) |
|---|---|---|---|
| 1–5. Registro, alcance, propuesta, riesgos, revisión | `PROPUESTA` → `EN REVISIÓN` | `BORRADOR` (se crea con la solicitud) | `BORRADOR` |
| 6. Autorización expresa del Propietario | `APROBADA` | `PENDIENTE` → `VIGENTE` (al aprobarse) | `PENDIENTE_APROBACION` → `APROBADA` |
| 7. Ejecución | `APROBADA` (en ejecución) | `VIGENTE` | `EN_CURSO` |
| 8–9. Registro e informe | `EJECUTADA` | `CONSUMIDA` (o `EXPIRADA` si venció la ventana) | `EN_REVISION` → `CERRADA` |
| Denegación en revisión | `RECHAZADA` | `DENEGADA` | `CANCELADA` |
| Cancelación antes de ejecutar | `CANCELADA` | `DENEGADA` (si nunca se aprobó) o `EXPIRADA` (si venció la ventana sin ejecutar) | `CANCELADA` |
| Revocación (antes o durante la ejecución) | `REVOCADA` | `REVOCADA` | `CANCELADA` (sus pruebas pendientes se cancelan) |

**Regla de transición:** la Solicitud es el objeto que el usuario ve y decide; la Autorización es el objeto que el ejecutor comprueba (vigencia, alcance, ventana); la Auditoría es el objeto que agrupa el trabajo ejecutado. Los tres cambian de estado juntos en cada hito del flujo: aprobar la solicitud crea la autorización `VIGENTE` y mueve la auditoría a `APROBADA`; ejecutar consume la autorización (`CONSUMIDA`) y cierra la solicitud como `EJECUTADA`; revocar la solicitud revoca la autorización y cancela la auditoría. Ningún objeto cambia de estado por sí solo: cada cambio queda en el registro inmutable con fecha, responsable y motivo, y el estado `CONSUMIDA` de la autorización solo existe como resultado de una ejecución completada (no se puede fijar a mano).



---

## 5. Botones de aprobación y cancelación

### 5.1 Botón de aprobación

| Propiedad | Diseño |
|---|---|
| Texto | `Autorizar expresamente` (no «Aceptar» ni «Continuar»: la palabra «autorizar» debe ser explícita) |
| Ubicación | Al final de la pantalla de revisión, después de la lista de pruebas y de los riesgos; no en la parte superior ni flotante |
| Estado habilitado | Solo cuando el usuario revisó cada prueba de la lista (acción explícita por prueba, §2 paso 5). Si falta una prueba por revisar, el botón está deshabilitado y explica qué falta |
| Confirmación | Al pulsarlo, se abre una confirmación que repite el alcance exacto: pruebas autorizadas, activo, ventana de tiempo. El usuario confirma una segunda vez |
| Efecto | Crea el registro de autorización (§6), cambia la solicitud a `APROBADA` y habilita la ejecución solo dentro de la ventana |
| Accesibilidad | Texto legible, contraste con el fondo `#030712`, color de acento cian `#00D9FF` para la acción principal; nunca verde «protegido» (`#20D69A`), para no confundir autorización con «seguro» |

### 5.2 Botón de cancelación

| Propiedad | Diseño |
|---|---|
| Texto | `Cancelar solicitud` |
| Ubicación | Junto al botón de aprobación, con menor prominencia; también disponible en el detalle de cualquier solicitud en estado `PROPUESTA`, `EN REVISIÓN` o `APROBADA` |
| Efecto | Cambia la solicitud a `CANCELADA`, registra fecha, responsable y motivo (obligatorio: campo de motivo de texto libre) y detiene cualquier ejecución pendiente |
| Sin confirmación engañosa | La cancelación no requiere justificar el motivo más allá de un texto libre; cancelar es siempre posible y siempre gratuito |
| Durante la ejecución | Cancelar una solicitud en ejecución equivale a revocar: detiene las pruebas restantes inmediatamente (ver §7) |

### 5.3 Botón de revocación

Además de la cancelación, existe `Revocar autorización`, disponible mientras la solicitud está en `APROBADA` o durante la ejecución. Su efecto es el mismo que la cancelación en cuanto a detener la ejecución, pero el estado resultante es `REVOCADA` (no `CANCELADA`), para distinguir «se aprobó y luego se retiró» de «nunca se aprobó».

### 5.4 Pantalla de revisión (diseño)

- **Lista de pruebas:** una tarjeta por prueba, con nombre, tipo, activo, técnica, impacto, duración y riesgo. Cada tarjeta tiene sus propios botones `Aceptar esta prueba` / `Rechazar esta prueba`. No hay «aceptar todo».
- **Resumen de riesgos:** sección visible antes del botón de aprobación, con los riesgos del paso 4.
- **Alcance exacto:** sección visible con el triple (prueba + activo + ventana) de cada prueba aceptada.
- **Ventana de tiempo:** selector de inicio y fin con zona horaria America/Bogota explícita.
- **Responsive:** en móvil, las tarjetas se apilan; el botón de aprobación queda al final, tras hacer scroll por todas las pruebas.

---

## 6. Registro de autorizaciones

El registro de autorizaciones es **inmutable** (solo adición, no se edita ni se borra) y forma parte del registro inmutable de la plataforma (Fase 1 del plan, Fundación y seguridad, `14-plan-implementacion.md`).

### 6.1 Campos que guarda cada autorización

| Campo | Descripción | Ejemplo (DEMO-SIMULADO) |
|---|---|---|
| ID de solicitud | `APR-XXX` | `APR-0007` |
| ID de autorización | `AUT-XXX` (una por solicitud aprobada) | `AUT-0007` |
| Fecha de creación de la solicitud | Fecha y hora (America/Bogota) | `2026-12-04 10:00` |
| Fecha de autorización | Fecha y hora en que el usuario autorizó | `2026-12-04 10:15` |
| Usuario que registra el activo | Quién registró el activo | `Propietario (EJEMPLO)` |
| Usuario que autoriza | Quién autorizó (nombre + rol) | `Propietario (EJEMPLO)` |
| Rol del autorizador | Rol con el que autorizó | `Propietario` |
| Activo | Identificador del activo (nunca una credencial) | `EJEMPLO: repo propio` |
| Alcance | Componentes dentro del alcance + componentes fuera | `EJEMPLO: rama main; fuera: base de datos viva` |
| Pruebas autorizadas | Lista cerrada de `PRB-XXX` con técnica y herramienta | `PRB-001 (YARA-X 1.25.0)` |
| Pruebas rechazadas | Lista de `PRB-XXX` rechazadas, con motivo | `PRB-004 (rechazada: mayor impacto)` |
| Ventana de tiempo | Inicio y fin (America/Bogota) | `2026-12-05 10:00 – 11:00` |
| Riesgos mostrados | Versión del texto de riesgos que se mostró al usuario | Hash o referencia del texto mostrado |
| Estado | Ver §4 | `APROBADA` |
| Historial de estados | Cada cambio de estado con fecha, responsable y motivo | `PROPUESTA 10:00 → EN REVISIÓN 10:05 → APROBADA 10:15` |
| Ejecución | Qué se ejecutó, cuándo empezó y terminó cada prueba, resultado | `PRB-001: 10:00–10:12, completada` |
| Interrupciones | Si se activó el interruptor de emergencia, cuándo y por quién | `Ninguna` |
| Informe generado | Referencia al informe del paso 9 | `INF-0007` |
| Hash de integridad | Hash del registro, para detectar manipulación | `sha256:<HASH-EJEMPLO>` |

### 6.2 Qué NO guarda el registro

- Ninguna credencial real, ningún token, ninguna contraseña, ningún secreto. Solo marcadores como `<TOKEN>` si hace falta referirse a uno.
- Ningún resultado simulado presentado como real: los resultados llevan su etiqueta `REAL` / `DEMO-SIMULADO` / `PENDIENTE`.

---

## 7. Límites, tiempo máximo e interruptor de emergencia

### 7.1 Límites de solicitudes

| Límite | Valor de diseño | Motivo |
|---|---|---|
| Solicitudes activas por usuario | Máximo 5 en estado `PROPUESTA`, `EN REVISIÓN` o `APROBADA` a la vez | Evita autorizaciones acumuladas sin revisar |
| Pruebas por solicitud | Máximo 20 | Una lista mayor no se puede revisar prueba por prueba |
| Ventana de tiempo máxima | 4 horas por solicitud | Una ventana mayor es una autorización en blanco; si hace falta más, se crea otra solicitud |
| Ventana de tiempo mínima | 15 minutos | Menos no da tiempo a ejecutar ni a interrumpir con control |
| Antelación mínima | La ventana no puede empezar antes de 15 minutos después de la autorización | Evita autorizar y ejecutar sin pausa de reflexión |
| Caducidad | Si la ventana pasa sin ejecutarse, la solicitud pasa a `CANCELADA` automáticamente | Una autorización no vive para siempre |
| Re-autorización | Una solicitud ejecutada, rechazada, cancelada o revocada no se re-autoriza: se crea una nueva | Evita reutilizar una autorización vieja para un contexto nuevo |

### 7.2 Tiempo máximo de ejecución

| Límite | Valor de diseño |
|---|---|
| Tiempo máximo por prueba | El declarado en la propuesta, con un máximo de 60 minutos por prueba (ver `05-diseno-attack-surface.md` §8); si se supera, la prueba se detiene y se registra como `INTERRUMPIDA POR TIEMPO` |
| Tiempo máximo por solicitud | El fin de la ventana de tiempo: al llegar, se detienen las pruebas restantes, aunque no hayan terminado |
| Tiempo máximo de espera entre pruebas | Si una prueba no empieza en 10 minutos tras la anterior, la ejecución se pausa y se avisa al usuario |

### 7.3 Interruptor de emergencia

El interruptor de emergencia es un control visible y permanente durante toda la ejecución.

**Qué hace exactamente al activarse:**

1. **Detiene inmediatamente** todas las pruebas en curso (sin esperar a que terminen).
2. **Bloquea el inicio** de cualquier prueba restante de la solicitud, aunque esté aprobada y dentro de su ventana.
3. **Cambia la solicitud a `REVOCADA`** (si estaba `APROBADA` o en ejecución), con registro de fecha, responsable y motivo.
4. **Registra la interrupción** en el registro inmutable: qué pruebas se detuvieron, en qué punto, y qué dejaron a medias.
5. **No borra nada:** los resultados parciales ya generados se conservan y se marcan como parciales en el informe; no se presentan como completos.
6. **No reanuda solo:** reanudar exige una solicitud nueva y una autorización nueva. El interruptor no tiene «revertir».
7. **Avisa al usuario:** muestra qué se detuvo y qué quedó pendiente, en lenguaje claro.

**Dónde está:**

- En la pantalla de ejecución, siempre visible, con el texto `Detener todo (emergencia)`, en rojo crítico `#FF5268`.
- En el panel del activo, durante la ventana de ejecución.
- No está escondido en un menú ni requiere más de un toque/clic para activarse.
- Al activarse pide confirmación en una sola pantalla («¿Detener todas las pruebas ahora?») con los botones `Detener todo` y `Volver`; la confirmación no retrasa la detención más de esa pantalla.

---

## 8. Lista de activos excluidos

Estos activos **nunca** entran en el alcance de una autorización, aunque el usuario los registre. Si un usuario intenta registrarlos, el sistema rechaza el registro y explica por qué.

| Activo excluido | Motivo |
|---|---|
| Activos de terceros sin prueba de propiedad ni registro de autorización válido y vigente (DC-01) | Zayd-A no audita lo que no es del usuario sin autorización documentada |
| Bases de datos vivas con datos de usuarios reales | Riesgo de exposición de datos personales; solo se audita el esquema (migraciones) |
| Sistemas de producción en horario de uso, sin ventana de mantenimiento declarada | Riesgo de interrupción del servicio |
| Cuentas personales (correo, redes sociales, banca) | Fuera del propósito de la plataforma |
| Infraestructura crítica de terceros (proveedores, nubes de otros) | Sin propiedad ni autorización, es un ataque |
| Activos con datos sensibles sin clasificar (salud, menores, datos biométricos) | Requieren un régimen de autorización aparte, no cubierto por este diseño |
| Cualquier activo que el propietario haya marcado como excluido en su propio registro | La exclusión del propietario prevalece siempre |

**Regla:** la lista de excluidos es cerrada por defecto y solo se amplía; nunca se reduce en una solicitud concreta.

---

## 9. Quién puede aprobar qué (roles)

| Rol | Puede registrar activos | Puede revisar pruebas | Puede autorizar | Puede revocar / cancelar | Puede solicitar/lanzar pruebas | Puede ver el registro |
|---|---|---|---|---|---|---|
| **Propietario** | Sí (solo los suyos) | Sí | Sí, sobre sus activos | Sí, sobre sus activos | Sí (solicita/lanza; la ejecución la hace el sistema) | Sí, sus autorizaciones |
| **Administrador** | Sí (activos de la organización) | Sí | **No** (solo el Propietario aprueba, deniega y revoca) | Sí | No | Sí, todas |
| **Analista** | No | Sí (revisa y recomienda) | **No** | No | Sí (solicita/lanza; la ejecución la hace el sistema) | Sí, las que se le asignen |
| **Verificador** | No | Sí (revisa evidencias y re-ejecuta verificaciones; confirma o descarta hallazgos con doble técnica) | **No** | No | No | Sí, solo lectura |
| **Lector** | No | No | **No** | No | No | Sí, solo consulta (Dashboard, informes e incidentes) |

**Reglas de roles:**

- **Separación de funciones:** quien propone las pruebas (el motor) no es quien autoriza (el usuario); quien ejecuta (el sistema) no es quien autoriza.
- **El analista recomienda, no autoriza:** un analista puede marcar una prueba como «recomendada» o «no recomendada», pero la autorización la firma el Propietario.
- **Nadie se auto-autoriza una prueba que él mismo propuso fuera del motor:** las propuestas las genera el motor; una persona no puede crear una propuesta y autorizársela a sí misma sin pasar por la revisión del Propietario.
- **MFA obligatorio para autorizar:** la autorización expresa exige un segundo factor (ver `15-matriz-riesgos-seguridad.md`). Sin MFA, el botón de aprobación está deshabilitado.
- **«Aprobación de mayor nivel» significa el Propietario** (F0-H01): no existe ningún otro nivel de aprobación. Solo el Propietario aprueba, deniega y revoca.
- **Verbos (F0-H05):** *solicitar/lanzar* es la acción del usuario (crear el trabajo en la cola); *ejecutar* es la acción del sistema (el motor corre la herramienta). Nadie ejecuta directamente una herramienta.
- **RBAC mal configurado es un riesgo de diseño** (ver `15-…`): los permisos se revisan en la Fase 1 del plan (Fundación y seguridad) y se prueban con un usuario sin privilegios antes de habilitar la aprobación.

---

## 10. Diseño de la interfaz

### 10.1 Tokens de diseño (comunes a Zayd-A)

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la app |
| Paneles | `#071426` | Tarjetas, paneles, tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Texto secundario, metadatos |
| Verde protegido | `#20D69A` | Verificado, protegido (no para el botón de aprobación) |
| Ámbar advertencia | `#FFB547` | En revisión, advertencia |
| Rojo crítico | `#FF5268` | Rechazado, revocado, interruptor de emergencia |
| Acento cian | `#00D9FF` | Acción principal, botón de aprobación, foco |
| Tipografía | Sistema + `ui-monospace` | Monoespaciada para identificadores (`APR-XXX`, `PRB-XXX`), hashes y fechas |

### 10.2 Pantallas

| Pantalla | Contenido |
|---|---|
| Registro de activo | Formulario del paso 1 + prueba de propiedad + lista de excluidos (§8) |
| Alcance identificado | Paso 2: componentes dentro/fuera, técnicas aplicables, limitaciones |
| Propuesta de pruebas | Paso 3: lista cerrada de pruebas con técnica, impacto y duración |
| Riesgos de ejecución | Paso 4: riesgos por prueba, en lenguaje claro |
| Revisión | Paso 5: tarjetas por prueba con aceptar/rechazar, resumen de riesgos, alcance exacto, ventana de tiempo |
| Autorización | Paso 6: botón `Autorizar expresamente` + confirmación con el alcance exacto |
| Ejecución | Paso 7: progreso por prueba, tiempo restante de la ventana, interruptor de emergencia siempre visible |
| Registro | Paso 8: historial inmutable de autorizaciones y cambios de estado, filtrable por activo, estado y fecha |
| Informe | Paso 9: enlace al informe generado (ver `11-diseno-informes.md`) |

### 10.3 Responsive

Responsive: iPhone/Android, tablets, escritorio y pantallas grandes. En móvil, la revisión se hace tarjeta por tarjeta; el botón de aprobación queda al final, tras revisar todas las pruebas. El interruptor de emergencia es visible sin hacer scroll en la pantalla de ejecución.

---

## 11. Decisiones de diseño (resumen)

1. **La autorización es obligatoria y previa:** sin autorización expresa registrada no hay ejecución. No hay excepciones ni «autorización implícita».
2. **Alcance exacto (prueba + activo + ventana):** cambiar cualquiera de los tres invalida la autorización. Es la regla que impide que una autorización pequeña se convierta en un permiso amplio.
3. **No hay «aceptar todo»:** la revisión es prueba por prueba, con acción explícita por cada una.
4. **El botón dice «Autorizar expresamente»:** el lenguaje importa; «aceptar» o «continuar» no bastan.
5. **El interruptor de emergencia detiene todo y no se revierte solo:** reanudar exige una solicitud y una autorización nuevas.
6. **Registro inmutable:** cada autorización, cada cambio de estado y cada acción ejecutada quedan registrados con fecha, responsable y motivo. Sin registro, la autorización no existe.
7. **Roles con separación de funciones:** el analista recomienda, el propietario autoriza, el sistema ejecuta, el verificador revisa, el lector solo consulta.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H01 — Autoridad de aprobación unificada: solo el Propietario aprueba, deniega y revoca (§9); «aprobación de mayor nivel» definida como el Propietario.
- F0-H03 — Interruptor de emergencia sin reanudación: §3.3 corregido para decir lo mismo que §7.3 (solicitud y autorización nuevas).
- F0-H04 — Taxonomía de roles unificada en el conjunto A (Propietario, Administrador, Analista, Verificador, Lector); eliminados Auditor e Invitado (§9).
- F0-H05 — Verbos definidos: *solicitar/lanzar* (usuario) frente a *ejecutar* (sistema); columna «Puede ejecutar» sustituida por «Puede solicitar/lanzar pruebas» (§9).
- F0-H08 — Tabla de correspondencia APR ↔ AUT ↔ AUD con regla de transición (§4.2).
- F0-H16 — Máximo de 60 minutos por prueba citado en §7.2 (ver `05-diseno-attack-surface.md` §8).
- F0-H02 — Referencias de fase actualizadas a la numeración canónica (§1, §6, §9).

*Fin del diseño. Solo diseño y documentación. Sin implementación, sin ejecución, sin pruebas reales.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
