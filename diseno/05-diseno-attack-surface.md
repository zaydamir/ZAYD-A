# 05 — Diseño de Attack Surface

**Proyecto:** Zayd-A
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin descubrimiento activo ni escaneos. Sin hallazgos reales.
**Base:** operacionaliza el laboratorio LAB-ORACULO-SEG; el alcance y la autorización se registran antes de cualquier análisis, como exige el diseño del laboratorio.

---

## 1. Propósito

Attack Surface registra **qué se puede auditar** y **con qué autorización**, antes de que se ejecute cualquier análisis. Su función es delimitar: sin un activo registrado y verificado, ningún módulo de Zayd-A puede incluirlo en una auditoría.

Principio rector: **sin verificación de propiedad o autorización, no hay análisis**. El módulo no descubre activos por su cuenta, no escanea y no prueba nada hasta que el propietario completa la verificación y el alcance queda registrado.

---

## 2. Tokens de diseño

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la página |
| Panel | `#071426` | Tarjetas, formularios y tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Etiquetas, ayuda, fechas |
| Verde protegido | `#20D69A` | Verificado / autorizado |
| Ámbar advertencia | `#FFB547` | Sin verificar / pendiente |
| Rojo crítico | `#FF5268` | Excluido / bloqueado / intento no autorizado |
| Acento cian | `#00D9FF` | Enlaces y acciones |

**Tipografía:** fuente de sistema para texto; `ui-monospace` para dominios, URLs, registros DNS, hashes de verificación y valores técnicos.

**Responsive:** móvil → una columna (formulario arriba, tabla como tarjetas); tablet → dos columnas; escritorio → formulario a la izquierda (4 columnas) y tabla de activos a la derecha (8 columnas).

---

## 3. Estados del activo

Todo activo tiene un único estado, visible siempre con su insignia. Los estados son:

| Estado | Insignia | Color | Significado |
|---|---|---|---|
| `SIN VERIFICAR` | `○ SIN VERIFICAR` | Ámbar `#FFB547` | Registrado pero sin prueba de propiedad/autorización. No auditable. |
| `VERIFICADO` | `● VERIFICADO` | Verde `#20D69A` | Propiedad o autorización comprobada por uno de los métodos de §4. Auditable dentro de su alcance registrado. |
| `EXCLUIDO` | `■ EXCLUIDO` | Rojo `#FF5268` | Fuera de alcance por decisión expresa del propietario, o bloqueado por intento no autorizado. Nunca auditable. |

### 3.1 Transiciones permitidas

| De | A | Quién / cómo |
|---|---|---|
| (nuevo) | `SIN VERIFICAR` | Al registrar el activo en el formulario (§5). |
| `SIN VERIFICAR` | `VERIFICADO` | Tras completar un método de verificación (§4) y registrar la evidencia de verificación. |
| `SIN VERIFICAR` | `EXCLUIDO` | El propietario lo excluye manualmente, con motivo registrado. |
| `VERIFICADO` | `EXCLUIDO` | El propietario lo excluye manualmente, con motivo registrado; o automáticamente si la verificación caduca y no se renueva (ver §4.4). |
| `EXCLUIDO` | `VERIFICADO` | Solo volviendo a completar la verificación desde cero; la exclusión anterior queda en el historial. |
| `VERIFICADO` | `SIN VERIFICAR` | Si cambia el método de verificación o el activo cambia de titular; requiere nueva verificación. |

- No existe transición directa `SIN VERIFICAR` → auditable: la verificación es obligatoria.
- Toda transición queda en el registro de auditoría del módulo (fecha, usuario, motivo).

---

## 4. Verificación de propiedad o autorización

**Regla:** antes de cualquier análisis, el activo debe verificarse. La verificación se ejecuta sobre el activo registrado y su evidencia queda guardada en la ficha del activo.

### 4.1 Métodos de verificación propuestos

| # | Método | Cómo funciona (diseño) | Qué prueba | Evidencia que se guarda |
|---|---|---|---|---|
| V-1 | **Archivo en el sitio** | El sistema genera un archivo de verificación con un token único (ej.: `zayd-a-verify-<TOKEN>.txt`). El propietario lo sube a la raíz pública del sitio (`https://<dominio>/zayd-a-verify-<TOKEN>.txt`). Zayd-A lee esa URL por HTTP(S) y comprueba que el contenido coincide. | Control sobre el contenido publicado del sitio. | URL del archivo, hash SHA-256 del contenido, fecha/hora de la comprobación, resultado. |
| V-2 | **Registro DNS** | El sistema genera un valor único (ej.: `zayd-a-verify=<TOKEN>`). El propietario crea un registro TXT en el DNS del dominio con ese valor. Zayd-A consulta el DNS público y comprueba la coincidencia. | Control sobre el DNS del dominio. | Nombre del registro, valor (token redactado en la vista), fecha/hora de la consulta, resultado. |
| V-3 | **Confirmación manual documentada** | El propietario declara por escrito (formulario con casilla de confirmación y firma de responsable) que es titular del activo o que dispone de autorización expresa del titular, indicando el documento o medio de autorización (ej.: contrato, correo del titular, referencia interna). Un segundo responsable (rol Analista o superior) revisa la declaración y la aprueba. | Declaración formal del propietario, revisada por un segundo responsable. | Texto de la declaración, nombre del declarante, nombre del revisor, fecha/hora, referencia del documento de autorización (sin adjuntar credenciales ni secretos). |

- El usuario elige el método al registrar el activo; puede cambiar de método mientras el activo siga `SIN VERIFICAR`.
- El método V-3 exige doble responsable (declarante + revisor); si el declarante y el revisor son la misma persona, la verificación queda `PENDIENTE` hasta que otra persona la revise.
- Los tokens de verificación son de un solo uso, caducan a los 7 días y nunca se reutilizan entre activos. El valor completo del token solo se muestra una vez, en el momento de generarlo; después solo se guarda su hash.

### 4.2 Qué se verifica y qué no

- Se verifica **propiedad o autorización sobre el dominio o la URL registrada**, no la seguridad del sitio.
- La verificación no autoriza por sí sola ninguna prueba concreta: cada auditoría o prueba de Red Team requiere su propia autorización (ver `07-diseno-red-team.md` y el sistema de aprobación).
- La verificación no se transfiere a subdominios ni a dominios relacionados: cada dominio se registra y se verifica por separado, salvo que el alcance registrado lo incluya explícitamente (ver §6).

### 4.3 Fallo de verificación

- Si la comprobación (V-1 o V-2) no encuentra el archivo o el registro, o el contenido no coincide, el activo permanece `SIN VERIFICAR` y se registra el intento fallido (fecha, método, motivo del fallo).
- Tras 3 intentos fallidos consecutivos con el mismo método, el sistema bloquea nuevos intentos durante 24 horas y lo notifica al propietario.
- La confirmación manual (V-3) rechazada por el revisor deja el activo `SIN VERIFICAR` con el motivo del rechazo registrado.

### 4.4 Caducidad y renovación

- La verificación caduca a los 90 días. 14 días antes de la caducidad, el Dashboard muestra un aviso en ámbar: `Verificación por caducar el AAAA-MM-DD`.
- Si caduca sin renovarse, el activo pasa a `EXCLUIDO` con motivo `Verificación caducada` y deja de ser auditable hasta que se verifique de nuevo.
- La renovación repite el método elegido (o uno nuevo) y genera un nuevo token.

---

## 5. Formulario de registro de activo

Formulario «Registrar activo», con los siguientes campos:

| Campo | Tipo | Obligatorio | Descripción |
|---|---|---|---|
| Tipo de activo | Lista | Sí | `Dominio` / `URL de página` / `Subdominio` / `API propia` / `Repositorio propio` |
| Dominio o URL | Texto (monoespaciada) | Sí | Dominio (`ejemplo.com`) o URL completa (`https://ejemplo.com/ruta`). Se valida el formato; no se aceptan direcciones IP públicas sin justificación documentada. |
| Nombre descriptivo | Texto | Sí | Nombre interno, ej.: `EJEMPLO — Sitio principal de ORACULOTIPS` (ejemplo ficticio). |
| Titular | Texto | Sí | Persona u organización titular del activo. |
| Método de verificación | Lista | Sí | V-1 Archivo en el sitio / V-2 Registro DNS / V-3 Confirmación manual documentada |
| Alcance incluido | Texto multilínea | Sí | Qué partes del activo entran en alcance (ver §6). |
| Exclusiones | Texto multilínea | No | Qué partes quedan fuera (ver §7). |
| Límites de solicitudes | Números | Sí | Máximo de solicitudes por minuto y por día (ver §8). |
| Responsable | Texto | Sí | Persona responsable del activo dentro del equipo. |
| Notas | Texto multilínea | No | Contexto adicional (sin credenciales ni secretos). |

Al enviar el formulario:

1. Se crea el activo en estado `SIN VERIFICAR`.
2. Se genera el token de verificación según el método elegido (V-1 o V-2) o se abre la declaración manual (V-3).
3. Se muestra al usuario el siguiente paso exacto (dónde subir el archivo, qué registro DNS crear, o el formulario de declaración).
4. Se registra la creación en el registro de auditoría del módulo.

**Ejemplo de uso (DEMO-SIMULADO):** dominio `ejemplo.com`, método V-1, alcance «sitio completo». Dato ficticio, solo para ilustrar el formulario.

---

## 6. Registro del alcance

El alcance es el contrato de lo que se puede auditar. Se registra por activo y se muestra en su ficha.

| Elemento | Contenido |
|---|---|
| Activos incluidos | Lista de dominios, subdominios y URLs dentro de alcance. Cada uno se verifica por separado salvo inclusión explícita (ej.: `*.ejemplo.com` solo si el titular lo declara y lo verifica por DNS). |
| Rutas incluidas | Rutas o secciones dentro de alcance (ej.: `/`, `/blog`, `/api/v1`). |
| Servicios incluidos | Servicios asociados al activo (ej.: hosting, CDN, formularios propios). |
| Fecha de inicio del alcance | Fecha desde la que el alcance es válido. |
| Fecha de fin del alcance | Fecha de caducidad de la verificación (90 días, ver §4.4). |
| Cambios de alcance | Todo cambio (añadir o quitar un dominio o ruta) requiere nueva verificación del elemento añadido y queda registrado con fecha y responsable. |

Reglas:

- El alcance nunca se amplía por silencio: añadir un dominio o una ruta exige registro y verificación.
- Una auditoría solo puede incluir activos `VERIFICADO` y rutas dentro de su alcance registrado. El sistema rechaza incluir cualquier otro elemento y lo registra como intento.
- El alcance se muestra en el Dashboard y en cada informe de auditoría, para que el lector sepa exactamente qué se auditó.

---

## 7. Exclusiones

| Elemento | Contenido |
|---|---|
| Rutas excluidas | Rutas que nunca se auditan (ej.: `/admin`, `/pago`, rutas con datos personales). |
| Servicios excluidos | Servicios de terceros integrados en el sitio (analítica, pasarelas de pago, widgets externos): no se auditan salvo autorización expresa del tercero. |
| Datos excluidos | Tipos de datos que nunca se recogen ni se analizan (datos personales de usuarios, credenciales, contenido de bases de datos vivas). |
| Horarios excluidos | Franjas horarias en las que no se ejecuta ninguna prueba (ej.: horas de mayor tráfico del sitio). |

- Las exclusiones se aplican a todos los módulos: Dashboard, Red Team, Blue Team y Password Lab no pueden incluir un elemento excluido en ninguna auditoría o prueba.
- Un intento de incluir un elemento excluido se bloquea y se registra (ver §10).

---

## 8. Límites de solicitudes (rate limits)

Cada activo define sus límites antes de cualquier análisis:

| Límite | Valor por defecto (propuesto) | Descripción |
|---|---|---|
| Solicitudes por minuto | 10 | Máximo de solicitudes HTTP por minuto durante una prueba autorizada. |
| Solicitudes por día | 1.000 | Máximo acumulado por día y por activo. |
| Solicitudes concurrentes | 1 | Sin paralelismo salvo autorización expresa del Propietario. |
| Tamaño máximo de respuesta | 5 MB | Las respuestas mayores se descartan sin procesar. |
| Tiempo máximo por prueba | 60 minutos | La prueba se detiene automáticamente al cumplirse. |

- Los límites se pueden bajar en cualquier momento; subirlos exige autorización expresa del Propietario y queda registrado.
- Al alcanzar un límite, la prueba se detiene de forma ordenada, se registra el motivo (`Límite de solicitudes alcanzado`) y el estado de la prueba pasa a `DETENIDA POR LÍMITE`.
- Los límites se muestran en la ficha del activo y en la pantalla de aprobación de cada prueba.

> **Definición (F0-H01):** «aprobación de mayor nivel» significa siempre **el Propietario**. Solo el Propietario aprueba, deniega y revoca autorizaciones; no existe ningún otro nivel de aprobación por encima del Analista.

---

## 9. Tabla de activos

Tabla principal del módulo, con una fila por activo:

| Columna | Contenido |
|---|---|
| Nombre | Nombre descriptivo (enlace a la ficha del activo) |
| Dominio / URL | Dominio o URL (monoespaciada) |
| Tipo | Dominio / URL / Subdominio / API / Repositorio |
| Estado | `SIN VERIFICAR` / `VERIFICADO` / `EXCLUIDO` (insignia) |
| Método de verificación | V-1 / V-2 / V-3 |
| Alcance | Resumen (nº de rutas incluidas) |
| Límites | Solicitudes/min y solicitudes/día |
| Verificación válida hasta | Fecha de caducidad (o `—` si no está verificado) |
| Última auditoría | Fecha de la última auditoría que incluyó el activo (o `—`) |
| Acciones | `Ver ficha` / `Renovar verificación` / `Excluir` / `Editar alcance` |

- Filtros: por estado, por tipo y por método de verificación.
- En móvil, cada fila se muestra como tarjeta con nombre, dominio, estado y acciones principales.
- La ficha de un activo incluye: datos del formulario, evidencia de verificación, historial de estados, alcance y exclusiones completos, límites, auditorías que lo incluyeron y registro de intentos (fallidos o bloqueados).

---

## 10. Dominio que no es propio: bloqueo + registro de auditoría

Si el usuario intenta registrar un dominio o URL del que no es titular ni tiene autorización:

### 10.1 Detección

- La verificación (V-1 o V-2) falla porque el usuario no puede colocar el archivo ni el registro DNS.
- En V-3, el revisor rechaza la declaración si no hay documento de autorización.
- Además, el sistema marca como sospechoso el registro si el dominio pertenece a una marca conocida, a una entidad pública o a un servicio de terceros, y exige V-3 con documento de autorización en lugar de V-1/V-2.

### 10.2 Bloqueo

1. El activo queda en estado `SIN VERIFICAR` y no puede pasar a `VERIFICADO` por ningún método hasta que se aporte prueba válida.
2. Tras 3 intentos fallidos de verificación, el activo se marca como `BLOQUEADO POR VERIFICACIÓN` (subestado de `SIN VERIFICAR`, en rojo) durante 24 horas: no admite nuevos intentos.
3. El activo no aparece como opción en ninguna auditoría ni prueba mientras no esté `VERIFICADO`.
4. Si se confirma que el dominio pertenece a un tercero sin autorización, el propietario puede pasar el activo a `EXCLUIDO` con motivo `Dominio de tercero sin autorización`.

### 10.3 Registro de auditoría

Cada intento queda registrado con:

| Campo | Valor |
|---|---|
| Fecha y hora | AAAA-MM-DD HH:MM (America/Bogota) |
| Usuario | Quién intentó el registro |
| Dominio o URL | El dominio intentado |
| Método | V-1 / V-2 / V-3 |
| Resultado | `Fallo de verificación` / `Rechazado por revisor` / `Bloqueado` |
| Motivo | Descripción del fallo |
| Acción tomada | `Activo en SIN VERIFICAR` / `Bloqueo 24 h` / `Excluido` |

- El registro de auditoría no se puede borrar ni editar desde la interfaz.
- Los intentos repetidos sobre el mismo dominio de terceros generan una alerta al propietario en el Dashboard.

### 10.4 Qué NO ocurre

- El sistema no ejecuta ningún escaneo, consulta ni prueba contra el dominio no verificado.
- El sistema no contacta con el titular del dominio ni con el proveedor de hosting.
- El sistema no guarda credenciales ni datos del dominio: solo el nombre del dominio, el método intentado y el resultado.

### 10.5 Activos de terceros con autorización documentada (DC-01, 2026-12-04)

**Decisión del propietario (DC-01):** la verificación de propiedad estricta
se sustituye por un **modelo de autorización con dos vías**. Un activo de un
tercero (sitios de amigos, proyectos de la escuela — proyecto educativo, no
comercial) **sí** puede auditarse cuando existe un **Registro de
Autorización** documentado, válido y vigente (entidad
`RegistroAutorizacion`, `12-modelo-datos.md` §3.15): quién autoriza
(nombre), relación con el activo (dueño/admin/profesor), contacto si lo hay,
alcance autorizado (qué pruebas), fecha y vencimiento.

- **Sin** un registro válido y vigente, el bloqueo de §10.2 se aplica
  íntegro: el activo no es auditable y no hay pruebas activas contra él.
- **Con** registro válido y vigente, las pruebas activas exigen **las dos**
  autorizaciones: la aprobación interna del Propietario (AUT vigente, 9
  pasos) **y** el registro de autorización del tercero vigente. La
  verificación de propiedad (V-1/V-2/V-3) se mantiene para los activos
  propios.
- La regla «no atacar sistemas de terceros / no escanear sin autorización
  específica» sigue vigente: el registro de autorización **es** la
  autorización específica, y queda en el registro de auditoría.
- El registro de autorización caduca en su fecha de vencimiento y puede
  revocarse; vencido o revocado, las pruebas activas se bloquean de nuevo.

---

## 11. Pruebas propuestas (vista previa, sin ejecución)

Antes de autorizar cualquier análisis, el módulo muestra las pruebas propuestas para cada activo verificado, en formato de lista (no se ejecutan desde aquí):

| Prueba propuesta | Módulo | Requiere |
|---|---|---|
| Revisión de archivos y código (procedimiento A del laboratorio) | Blue Team | Aprobación de auditoría |
| Revisión de usuarios y accesos (procedimiento B) | Blue Team | Aprobación + revisión documental del propietario |
| Revisión de infraestructura (procedimiento C) | Blue Team | Aprobación de auditoría |
| Revisión de backend y dependencias (procedimiento D) | Blue Team | Aprobación de auditoría |
| Revisión de despliegue e historial Git (procedimiento E) | Blue Team | Aprobación de auditoría |
| Simulación ofensiva controlada por categoría | Red Team | Autorización expresa del Propietario por categoría (ver `07-diseno-red-team.md`) |
| Auditoría de hashes de cuentas de prueba | Password Lab | Material local expresamente autorizado (ver `06-diseno-password-lab.md`) |

Cada prueba propuesta muestra su alcance, sus límites de solicitudes y su nivel de aprobación requerido. La aprobación se concede en el módulo correspondiente, no en Attack Surface.

---

## 12. Qué NO hace Attack Surface

- No descubre activos automáticamente (no hay escaneo de red, ni búsqueda de subdominios, ni rastreo).
- No ejecuta escaneos ni pruebas de ningún tipo.
- No verifica la seguridad del sitio: solo la propiedad o autorización.
- No se conecta a Vercel, Supabase, GitHub ni a ningún proveedor: la verificación V-1/V-2 usa lectura pública (HTTP/DNS) del activo declarado, y V-3 es documental.
- No guarda tokens de verificación completos después de generarlos (solo su hash).
- No inventa activos ni hallazgos: todo activo lo registra un usuario y todo dato de ejemplo va marcado como EJEMPLO o DEMO-SIMULADO.

---

## 13. Relación con los demás documentos

| Documento | Relación |
|---|---|
| `04-diseno-dashboard.md` | «Sitios registrados» y avisos de verificación por caducar |
| `06-diseno-password-lab.md` | Los activos verificados delimitan qué cuentas de prueba se pueden auditar |
| `07-diseno-red-team.md` | Ninguna prueba de Red Team se ejecuta sobre un activo no verificado ni fuera de alcance |
| `08-diseno-blue-team.md` | Los procedimientos A–E se ejecutan solo sobre activos verificados y dentro de alcance |
| Lab `04-procedimientos-analisis.md` | Procedimientos A–E y paso de ingesta forense |
| Lab `06-plantilla-evidencias.md` | Ficha de evidencia y registro de auditoría |

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H01 — «Aprobación de mayor nivel» definida como el Propietario y sustituida por «autorización expresa del Propietario» en §8 y §11.
- F0-H16 — El máximo de 60 minutos por prueba (§8) queda citado en `10-diseno-aprobacion.md` §7.2.

*Documento de diseño. Sin implementación, sin descubrimiento activo, sin escaneos. Todo ejemplo es EJEMPLO o DEMO-SIMULADO.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
