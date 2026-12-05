# 06 — Diseño de Password Lab

**Proyecto:** Zayd-A
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin pruebas contra sistemas reales. Sin credenciales reales.
**Base:** operacionaliza el laboratorio LAB-ORACULO-SEG (detección de secretos BD-16 a BD-18 y procedimiento A2/B2); los hallazgos de este módulo alimentan las fichas de evidencia `EVID-XXX` del laboratorio.

---

## 1. Propósito

Password Lab evalúa la fortaleza de las contraseñas y de las políticas de contraseñas **de cuentas de prueba propias y de material local expresamente autorizado**. No ataca cuentas reales, no prueba credenciales contra ningún servicio y no recupera contraseñas de terceros.

El módulo tiene tres partes:

- **A. Diccionarios** — gestión de listas de contraseñas comunes y comparación local con hashes autorizados.
- **B. Auditoría** — evaluación de hashes, algoritmos y políticas.
- **C. Resultados** — recuentos, riesgos y recomendaciones de corrección.

**Aclaración (DC-02, 2026-12-04): Hydra NO audita repositorios de código.** La auditoría de repositorios de código ya existe en el diseño y la cubren otras herramientas: Gitleaks (secretos en código e historia Git), Trivy (dependencias, SBOM y CVE) y Semgrep (análisis estático SAST) — ver §9 y `13-integraciones.md`. Hydra solo tiene sentido para probar la robustez de contraseñas de endpoints de inicio de sesión de aplicaciones desplegadas, con autorización (ver §4.8). No se usa para revisar código, ni para buscar secretos en repositorios.

---

## 2. Tokens de diseño

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo de la página |
| Panel | `#071426` | Tarjetas, formularios y tablas |
| Borde | `#0E2A44` | Bordes y divisores |
| Texto | `#EAF5FF` | Texto principal |
| Texto tenue | `#91A8C0` | Etiquetas, ayuda, fechas |
| Verde protegido | `#20D69A` | Fortaleza alta / algoritmo seguro / política correcta |
| Ámbar advertencia | `#FFB547` | Fortaleza media / algoritmo mejorable / riesgo medio |
| Rojo crítico | `#FF5268` | Fortaleza baja / algoritmo débil / credencial filtrada |
| Acento cian | `#00D9FF` | Enlaces y acciones |

**Tipografía:** fuente de sistema para texto; `ui-monospace` para hashes, nombres de algoritmos, identificadores de cuentas de prueba y valores técnicos. **Las contraseñas nunca se muestran**: ni en texto plano, ni parcialmente, ni enmascaradas con asteriscos que revelen su longitud exacta en contextos sensibles (ver §7).

**Responsive:** móvil → una columna (pestañas A/B/C apiladas, tablas como tarjetas); tablet → dos columnas; escritorio → tres pestañas con contenido a ancho completo.

---

## 3. Reglas obligatorias del módulo

Esta sección es obligatoria y no se puede desactivar. Toda pantalla del módulo la resume con un enlace a este documento.

1. **No probar diccionarios contra formularios de inicio de sesión reales.** Las comparaciones se hacen solo contra hashes locales autorizados (ver §4.4). Nunca se envía una contraseña candidata a un formulario, API o servicio real. **Única excepción, estrechamente definida: la prueba controlada de §4.8 (Hydra, DC-02)** — solo cuentas de prueba, solo en el despliegue aislado o staging autorizado, con registro de autorización DC-01 vigente, aprobación en 9 pasos, límites de tasa y ventana definida. Cualquier uso fuera de §4.8 sigue prohibido y no es desbloqueable.
2. **No obtener contraseñas de terceros.** No se recogen, compran, descargan ni importan credenciales de otras personas ni de filtraciones ajenas.
3. **No almacenar contraseñas en texto plano.** El módulo no guarda ninguna contraseña en texto plano en ningún momento: ni en base de datos, ni en archivos, ni en registros, ni en informes.
4. **No mostrar secretos recuperados.** Si una comparación encuentra una coincidencia, el resultado muestra solo que la contraseña de la cuenta de prueba es débil o conocida (y su posición en el diccionario), nunca la contraseña misma ni un fragmento de ella.
5. **No usar bases de credenciales robadas.** No se importan ni se consultan bases de datos de credenciales filtradas o robadas. Las listas permitidas son las de contraseñas comunes de dominio público con fines de auditoría (ver §4.2) y las generadas localmente.
6. **Análisis de hashes solo con material local expresamente autorizado.** Solo se analizan hashes de cuentas de prueba creadas para la auditoría o hashes aportados por el propietario con autorización escrita registrada. Nunca hashes de cuentas de usuarios reales ni de sistemas en producción.

El incumplimiento de cualquiera de estas reglas bloquea el módulo: la acción se rechaza, se registra en el registro de auditoría y se notifica al propietario.

---

## 4. Parte A — Diccionarios

### 4.1 Importación de diccionarios

| Campo | Contenido |
|---|---|
| Origen | Nombre de la colección y su fuente pública (ej.: SecLists, ver §4.2). Solo fuentes públicas y lícitas. |
| Archivo | Nombre del archivo importado, tamaño, número de entradas, hash SHA-256 del archivo. |
| Fecha de importación | AAAA-MM-DD HH:MM (America/Bogota). |
| Responsable | Quién importó la colección. |
| Estado | `Activo` / `Archivado` / `Rechazado` (si la fuente no es lícita o el archivo está corrupto). |

- La importación es solo de listas de **contraseñas comunes** (palabras y combinaciones frecuentes), no de pares usuario/contraseña ni de credenciales asociadas a cuentas.
- Cada archivo importado se registra con su hash SHA-256 para detectar modificaciones posteriores.
- El sistema rechaza archivos que contengan direcciones de correo, nombres de usuario asociados a contraseñas o cualquier estructura de credenciales: solo se aceptan listas de una contraseña por línea.

### 4.2 Colecciones y herramientas evaluadas

| Herramienta / colección | Qué es | Qué aporta a Password Lab | Estado en el diseño |
|---|---|---|---|
| **SecLists** | Colección pública y de código abierto de listas usadas en auditorías de seguridad: contraseñas comunes (`rockyou.txt`, top 10 millones, etc.), nombres de usuario, patrones y listas de palabras por idioma. | Base de diccionarios para identificar contraseñas comunes y predecibles. Es la fuente principal de las colecciones del módulo. | A evaluar / adoptar como fuente de diccionarios (solo listas de contraseñas comunes, no credenciales). |
| **zxcvbn** | Estimador de fortaleza de contraseñas de código abierto (original de Dropbox). Analiza la contraseña por patrones (diccionario, fechas, secuencias de teclado, repeticiones, sustituciones l33t) en lugar de solo contar tipos de caracteres, y devuelve una puntuación de 0 a 4 con una estimación del tiempo necesario para adivinarla. | Evaluación de fortaleza realista y explicable: dice *por qué* una contraseña es débil (ej.: «palabra de diccionario + año») y estima el tiempo de adivinanza en varios escenarios (en línea / fuera de línea). Se ejecuta en local, sin enviar la contraseña a ningún servidor. | A evaluar / adoptar como motor de evaluación de fortaleza. |
| **Hashcat** | Herramienta de código abierto para la recuperación de contraseñas a partir de hashes, con soporte de GPU y cientos de modos de hash. Es la referencia estándar para medir cuánto resiste un hash ante un ataque fuera de línea. | Referencia de evaluación: permite estimar el tiempo de ruptura de un hash según su algoritmo y su coste (iteraciones, memoria), y clasificar algoritmos como débiles o adecuados. En Zayd-A se usa solo como **referencia de cálculo y clasificación**, sobre hashes locales autorizados; no se ejecuta contra cuentas ni servicios reales. | A evaluar como referencia de estimación de resistencia de hashes (uso local y autorizado únicamente). |
| **THC Hydra (DC-02)** | Herramienta de código abierto para probar la robustez de credenciales contra endpoints de inicio de sesión (SSH, FTP, HTTP, SMB y otros protocolos). Repositorio `vanhauser-thc/thc-hydra` (lenguaje C, licencia AGPL-3.0, 12.637 estrellas, 2.722 forks, verificado 2026-12-04). **No audita repositorios de código** (eso lo cubren Gitleaks, Trivy y Semgrep). | Prueba controlada de robustez de inicio de sesión: mide si las cuentas de prueba de un despliegue autorizado resisten un ataque de diccionario en línea, dentro de límites de tasa y ventana. Solo contra cuentas de prueba en despliegue aislado o staging autorizado (ver §4.8). | **Incluido en el diseño como capacidad controlada (DC-02, 2026-12-04). Instalación y uso pendientes de la autorización expresa de la fase correspondiente (Fase 4 Red Team o Fase 5 Password Lab), NO concedida.** Versión sin fijar: se fija versión exacta + hash en el manifiesto de herramientas al autorizar la fase. |
| **Herramientas de análisis de políticas de contraseñas** | Herramientas y guías que revisan la política (longitud mínima, listas de contraseñas prohibidas, bloqueo por intentos, caducidad, MFA) frente a buenas prácticas actuales, principalmente NIST SP 800-63B (que recomienda comprobar la contraseña contra listas de contraseñas conocidas y filtradas, priorizar la longitud sobre la complejidad arbitraria y no exigir cambios periódicos sin motivo). | Marco para la revisión de políticas de la parte B: convierte cada requisito de la política en un punto de control verificable con su referencia (NIST SP 800-63B). | A evaluar / adoptar como marco de revisión de políticas. |

### 4.3 Administración de colecciones

- Lista de colecciones con nombre, origen, nº de entradas, fecha de importación y estado.
- Acciones: `Activar` / `Archivar` / `Eliminar` (la eliminación queda registrada; el archivo se borra, no se conserva copia).
- Una colección archivada no se usa en comparaciones nuevas, pero sus resultados anteriores se conservan en el historial.
- Deduplicación: al importar una colección, el sistema informa de cuántas entradas ya existían en otras colecciones activas.

### 4.4 Comparación local con hashes autorizados

Flujo de la comparación:

1. El propietario aporta un archivo local de hashes de cuentas de prueba, con autorización escrita registrada (fecha, responsable, alcance).
2. El sistema identifica el algoritmo de cada hash (ver §5.2) y rechaza los hashes de algoritmos que no puede procesar, indicando el motivo.
3. La comparación se ejecuta **en local**, hash contra diccionario, sin conexión a ningún servicio externo.
4. El resultado por cuenta de prueba es solo: `Coincide con diccionario` / `No coincide`, más la colección y la posición aproximada (ej.: «dentro de las 10.000 más comunes»).
5. La contraseña en texto plano nunca se reconstruye, se muestra ni se guarda: la coincidencia se registra como hecho («la contraseña de la cuenta de prueba X es una de las más comunes»), no como valor.

### 4.5 Identificación de contraseñas comunes

- Cada cuenta de prueba recibe una marca: `Común` (está en las listas de contraseñas más frecuentes), `Patrón predecible` (ver §4.6) o `No encontrada en diccionarios`.
- La marca `Común` incluye el nivel: top 100 / top 1.000 / top 10.000 / top 1 millón / resto de la lista.
- Las cuentas marcadas como `Común` se cuentan como riesgo Alto en los resultados (ver §6).

### 4.6 Evaluación de patrones predecibles

El motor de evaluación (zxcvbn o equivalente) detecta y marca:

| Patrón | Ejemplo (ficticio) | Riesgo |
|---|---|---|
| Palabra de diccionario + año | `verano2024` (EJEMPLO) | Alto |
| Secuencia de teclado | `qwerty123` (EJEMPLO) | Alto |
| Repetición | `aaa111` (EJEMPLO) | Alto |
| Sustitución l33t predecible | `p@ssw0rd` (EJEMPLO) | Alto |
| Fecha (nacimiento, año) | `01011990` (EJEMPLO) | Alto |
| Nombre propio + dígito | `lemir1` (EJEMPLO) | Medio |
| Secuencia numérica | `12345678` (EJEMPLO) | Alto |

- Los ejemplos de esta tabla son ficticios y solo ilustran los patrones; no son contraseñas reales de nadie.
- Cada patrón detectado genera una explicación en lenguaje claro («esta contraseña es una palabra común seguida de un año») y una recomendación.

### 4.7 Estadísticas de fortaleza

Panel de estadísticas de la evaluación en curso:

- Distribución de puntuaciones zxcvbn (0–4) en gráfico de barras.
- Longitud media de las contraseñas evaluadas (sin mostrar ninguna).
- Porcentaje de cuentas con patrón predecible, por tipo de patrón.
- Tiempo estimado de adivinanza (mediana) en escenario fuera de línea con hash lento.
- Todas las cifras llevan su marca de estado (REAL / DEMO-SIMULADO / PENDIENTE) según las reglas del Dashboard (`04-diseno-dashboard.md` §3).

### 4.8 Prueba controlada de robustez de inicio de sesión (THC Hydra — DC-02)

**Estado: SOLO DISEÑO. Hydra no está instalado, no está integrado y su uso no está autorizado.** La instalación y el uso quedan supeditados a la autorización expresa de la fase correspondiente (Fase 4 Red Team o Fase 5 Password Lab), que NO está concedida. Este apartado define la capacidad tal como se diseñó; nada de lo aquí descrito se ejecuta hasta esa autorización.

**Qué es:** Hydra (`vanhauser-thc/thc-hydra`, C, AGPL-3.0) prueba credenciales candidatas contra un endpoint de inicio de sesión. En Zayd-A se usa solo para medir si las **cuentas de prueba** de una aplicación desplegada resisten un ataque de diccionario en línea. **Hydra NO audita repositorios de código** — la revisión de código y secretos la hacen Gitleaks, Trivy y Semgrep (ver §1).

**Restricciones no negociables (todas deben cumplirse a la vez; si falta una, la prueba no se ejecuta):**

| # | Restricción |
|---|---|
| R1 | Solo contra activos con un registro de autorización DC-01 válido y vigente (activo propio con verificación, o activo de tercero —amigos, escuela— con Registro de Autorización documentado). Sin registro vigente, no hay prueba. |
| R2 | Solo cuentas de prueba creadas para la auditoría, en el despliegue aislado o el entorno de staging autorizado. **NUNCA contra cuentas de usuarios reales de producción, ni contra formularios de inicio de sesión reales fuera del alcance autorizado.** |
| R3 | Con aprobación obligatoria en el flujo de 9 pasos (`10-diseno-aprobacion.md`): solo el Propietario aprueba, con alcance exacto (activo + endpoint + cuentas de prueba + ventana). Cada ejecución requiere una aprobación nueva. |
| R4 | Con límites de tasa (rate limiting) y ventana de ejecución definida: máximo de intentos por minuto fijado en la aprobación, duración máxima de 60 minutos por prueba, detención automática al vencer la ventana o al alcanzar el límite. |
| R5 | Nunca extraer, mostrar ni almacenar credenciales reales: el resultado por cuenta de prueba es solo `Resiste` / `No resiste` (la contraseña de la cuenta de prueba es débil o conocida), sin revelar la contraseña, ni un fragmento de ella, ni el hash completo. |
| R6 | Los resultados se registran como evidencia (éxito/fracaso por cuenta de prueba, endpoint, nº de intentos, duración, versión de Hydra) en el registro inmutable; el informe no contiene ninguna credencial. |
| R7 | La instalación de Hydra se hace solo cuando se autorice la fase correspondiente, con versión exacta + hash registrados en el manifiesto de herramientas antes de usarla. |

**Flujo de la prueba controlada:**

1. El propietario registra el activo y su autorización DC-01 (o la verifica, si ya existe y está vigente).
2. El analista crea la solicitud: activo, endpoint de inicio de sesión del staging autorizado, cuentas de prueba, lista de diccionario (solo SecLists u otra colección aprobada), límites de tasa y ventana.
3. El Propietario aprueba expresamente en el flujo de 9 pasos (con step-up MFA).
4. El ejecutor lanza Hydra solo dentro del alcance aprobado y de la ventana; se detiene automáticamente al alcanzar un límite o al vencer la ventana.
5. El resultado por cuenta de prueba es `Resiste` / `No resiste`; las cuentas que no resisten generan un hallazgo de riesgo Alto con su ficha de evidencia (sin la credencial).
6. Al terminar, se revocan las credenciales de las cuentas de prueba usadas y se registra el cierre.

**Qué NO hace esta capacidad:**

- No prueba credenciales contra servicios vivos de producción ni contra cuentas de usuarios reales.
- No audita repositorios de código (Gitleaks, Trivy, Semgrep).
- No extrae, muestra ni almacena credenciales; no usa bases de credenciales robadas.
- No se ejecuta sin registro DC-01 vigente ni sin aprobación en 9 pasos.

---

## 5. Parte B — Auditoría

### 5.1 Evaluación de hashes de cuentas de prueba

| Campo | Contenido |
|---|---|
| Cuenta de prueba | Identificador ficticio de la cuenta (ej.: `prueba-01`), nunca un usuario real. |
| Hash | Hash completo en monoespaciada (el hash no es secreto en sí mismo, pero se muestra truncado en listados: primeros 12 caracteres + `…`). |
| Algoritmo identificado | Ver §5.2. |
| Fortaleza estimada | Puntuación 0–4 (zxcvbn) o `Sin evaluar` si no hay material para evaluarla. |
| Coincidencia con diccionario | Sí / No (ver §4.4). |
| Estado | `Evaluado` / `Pendiente` / `No evaluable`. |

### 5.2 Identificación de algoritmos de hash débiles

Tabla de algoritmos con su clasificación en el diseño:

| Algoritmo | Clasificación | Motivo | Recomendación |
|---|---|---|---|
| MD5 | **Débil — Crítico** | Rápido, sin sal por diseño, vulnerable a colisiones y a tablas rainbow; un ataque fuera de línea lo rompe en segundos con GPU. | Migrar a Argon2id o bcrypt con coste adecuado. |
| SHA-1 | **Débil — Crítico** | Rápido y sin coste de cómputo; colisiones demostradas. | Migrar a Argon2id o bcrypt. |
| SHA-256 / SHA-512 sin sal ni iteraciones | **Débil — Alto** | Hash rápido de propósito general; sin sal ni coste, es vulnerable a diccionario y a rainbow tables. | Migrar a Argon2id, scrypt o bcrypt; nunca usar un hash rápido sin sal para contraseñas. |
| bcrypt (coste ≥ 10) | **Adecuado** | Coste adaptable; resistente a GPU por diseño. Revisar que el coste no sea bajo (coste < 10 = mejorable). | Mantener; subir el coste si es bajo. |
| scrypt | **Adecuado** | Coste de memoria y cómputo; resistente a GPU/ASIC. | Mantener; revisar parámetros. |
| Argon2id | **Adecuado — recomendado** | Ganador del Password Hashing Competition; resistente a GPU y a ataques de canal lateral. | Recomendado para nuevas implementaciones. |
| PBKDF2 (iteraciones ≥ 600.000 para SHA-256, según OWASP) | **Adecuado si el nº de iteraciones es suficiente** | Coste configurable; iteraciones bajas = débil. | Subir iteraciones al mínimo recomendado vigente. |
| Sin sal | **Débil — Crítico** | Dos cuentas con la misma contraseña tienen el mismo hash; permite rainbow tables. | Añadir sal única por contraseña. |
| Sin algoritmo identificable | **No evaluable** | No se puede clasificar sin saber el algoritmo. | Registrar el formato y pedir al propietario la identificación. |

- La clasificación es orientativa y se revisa en cada auditoría con las recomendaciones vigentes (OWASP Password Storage Cheat Sheet, NIST SP 800-63B).
- Un algoritmo débil en una cuenta de prueba es un hallazgo de severidad según la tabla (Crítico/Alto) y genera ficha de evidencia.

### 5.3 Revisión de políticas de contraseñas

Lista de verificación de la política vigente del proyecto auditado (revisión documental, sin probar credenciales):

| Punto de control | Referencia | Estado posible |
|---|---|---|
| Longitud mínima ≥ 8 caracteres (recomendado ≥ 12) | NIST SP 800-63B | Cumple / No cumple / No definido |
| Comprobación contra listas de contraseñas comunes al crear la contraseña | NIST SP 800-63B | Cumple / No cumple / No definido |
| Sin requisitos de complejidad arbitraria (no exigir símbolo + mayúscula + número a la vez) | NIST SP 800-63B | Cumple / No cumple / No definido |
| Sin caducidad periódica obligatoria sin motivo | NIST SP 800-63B | Cumple / No cumple / No definido |
| Bloqueo o retardo tras intentos fallidos | OWASP / NIST | Cumple / No cumple / No definido |
| MFA disponible (y exigido para cuentas privilegiadas) | NIST SP 800-63B | Cumple / No cumple / No definido |
| La contraseña no se almacena ni se transmite en texto plano | OWASP | Cumple / No cumple / No definido |
| Rotación de secretos y claves de servicio documentada | Laboratorio, procedimiento B2 | Cumple / No cumple / No definido |

- Cada punto muestra su evidencia (documento, configuración revisada o declaración del propietario) y su fecha de revisión.
- Los puntos que no cumplen generan recomendaciones en la parte C.

### 5.4 Detección de credenciales potencialmente filtradas

- **Qué se hace:** comprobar si un hash de cuenta de prueba coincide con las listas locales de contraseñas comunes (ver §4.4) y, si el propietario lo autoriza expresamente, consultar un servicio de comprobación de filtraciones por k-anonimato (solo se envía el prefijo del hash, nunca la contraseña ni el hash completo).
- **Qué no se hace:** no se consulta ninguna base de credenciales robadas, no se descargan filtraciones, no se busca a usuarios reales.
- **Resultado:** por cuenta de prueba, `Posible filtración` (coincide con listas de contraseñas conocidas) o `Sin indicios`. Una coincidencia es un hallazgo de riesgo Alto y genera ficha de evidencia con el secreto redactado según `06-plantilla-evidencias.md` §2.

### 5.5 Recomendaciones de mejora

Cada hallazgo de la auditoría genera al menos una recomendación con:

- Descripción del problema en lenguaje claro.
- Acción correctiva concreta (ej.: «migrar los hashes MD5 a Argon2id»).
- Prioridad (Crítica / Alta / Media / Baja) y plazo sugerido.
- Verificación: cómo se comprueba que quedó corregido (remite al protocolo de verificación del laboratorio, `08-protocolo-verificacion.md`).

---

## 6. Parte C — Resultados

Panel de resultados de cada auditoría de Password Lab:

### 6.1 Recuentos principales

| Métrica | Descripción |
|---|---|
| Hashes analizados | Nº de hashes de cuentas de prueba evaluados. |
| Algoritmos identificados | Nº por algoritmo (tabla §5.2), con su clasificación. |
| Algoritmos débiles | Nº de hashes con algoritmo clasificado como débil (Crítico/Alto). |
| Contraseñas comunes | Nº de cuentas de prueba cuya contraseña está en diccionarios. |
| Patrones predecibles | Nº de cuentas con al menos un patrón predecible detectado. |
| Posibles filtraciones | Nº de cuentas con indicio de filtración (§5.4). |
| Cuentas de prueba afectadas | Nº de cuentas con al menos un riesgo (sin duplicar cuentas con varios riesgos). |

### 6.2 Riesgos encontrados

Tabla de riesgos con severidad, cuenta de prueba afectada (identificador ficticio), tipo de riesgo (algoritmo débil / contraseña común / patrón predecible / posible filtración / política incumplida) y estado (Abierto / En corrección / Corregido / Falso positivo).

### 6.3 Recomendaciones de corrección

Lista ordenada por prioridad con la acción, el responsable sugerido, el plazo y el estado. Cada recomendación enlaza con su hallazgo y con su ficha de evidencia.

### 6.4 Exportación del informe

- El informe de la auditoría se exporta en PDF/JSON con los recuentos, los riesgos y las recomendaciones.
- El informe no contiene ninguna contraseña, ningún hash completo ni ningún secreto: solo identificadores de cuentas de prueba, algoritmos, clasificaciones y recuentos.
- Todo informe lleva su marca de estado (REAL / DEMO-SIMULADO / PENDIENTE) según las reglas del Dashboard.

---

## 7. Protección de datos dentro del módulo

| Dato | Cómo se trata |
|---|---|
| Contraseña en texto plano | Nunca se almacena, nunca se muestra, nunca se registra. La evaluación (zxcvbn) se ejecuta en memoria y se descarta. |
| Hash de cuenta de prueba | Se almacena solo con autorización registrada; en listados se muestra truncado (12 caracteres + `…`). |
| Coincidencia con diccionario | Se registra el hecho y la posición en la lista, no la contraseña. |
| Secreto detectado | Solo tipo, archivo, línea, muestra redactada (`<PRIM>…<ULTI>`) y hash SHA-256 del valor (según `06-plantilla-evidencias.md` §2). |
| Informe exportado | Sin contraseñas, sin hashes completos, sin secretos. |
| Registro de auditoría | Registra quién hizo qué y cuándo; nunca registra valores de contraseñas ni de secretos. |

---

## 8. Qué NO hace Password Lab

- No prueba diccionarios contra formularios de inicio de sesión reales ni contra ninguna API (salvo la prueba controlada de §4.8, Hydra — DC-02 — solo cuentas de prueba, solo staging autorizado, con DC-01 vigente y aprobación en 9 pasos).
- No obtiene contraseñas de terceros ni usa bases de credenciales robadas.
- No almacena ni muestra contraseñas en texto plano.
- No muestra secretos recuperados.
- No ejecuta Hashcat contra cuentas reales ni contra servicios: su papel es de referencia para estimar la resistencia de hashes locales autorizados.
- No se conecta a Vercel, Supabase ni GitHub.
- No inventa hallazgos: todo ejemplo va marcado como EJEMPLO o DEMO-SIMULADO.

---

## 9. Relación con los demás documentos

| Documento | Relación |
|---|---|
| `04-diseno-dashboard.md` | Los recuentos de credenciales y la marca REAL / DEMO-SIMULADO / PENDIENTE |
| `05-diseno-attack-surface.md` | El alcance y los activos verificados delimitan qué se puede auditar |
| `07-diseno-red-team.md` | Los fallos de autenticación y de sesiones se prueban en Red Team; Password Lab no los prueba contra sistemas reales (salvo la prueba controlada de Hydra, §4.8, solo cuentas de prueba) |
| `13-integraciones.md` | Hydra como integración 11 (DC-02): prueba controlada de inicio de sesión; instalación pendiente de autorización de fase (Fase 4/5) |
| `14-plan-implementacion.md` | Hydra como capacidad controlada de la Fase 4 (técnica RT-05) y de la Fase 5 (entregable 5.5); instalación pendiente de la autorización de la fase |
| `08-diseno-blue-team.md` | La detección de credenciales expuestas (Gitleaks/Trivy) se cruza con los resultados de este módulo |
| Lab `03-matriz-deteccion-backdoors.md` | BD-16, BD-17, BD-18 (secretos en código, historia Git y despliegue) |
| Lab `04-procedimientos-analisis.md` | Procedimientos A2 (secretos) y B2 (tokens y claves expuestas) |
| Lab `06-plantilla-evidencias.md` | Ficha EVID-XXX y registro de secretos redactado |

---

## 10. Hydra — entorno de ejecución y entrada de objetivos (DC-02)

**Estado: SOLO DISEÑO. Hydra no está instalado, no está integrado y su uso no está autorizado.** La instalación y el uso quedan supeditados a la autorización expresa de la Fase 4 (Red Team) o la Fase 5 (Password Lab), no concedida. Esta sección diseña dónde funciona Hydra y cómo el usuario introduce sus objetivos; nada de lo aquí descrito se ejecuta hasta esa autorización.

### 10.1 Dónde funciona Hydra: el entorno aislado del laboratorio

Hydra se ejecuta únicamente dentro de la **zona aislada del laboratorio**, bajo las mismas reglas de aislamiento que el resto de los motores (ver `01-arquitectura-tecnica.md` y el diseño del laboratorio):

| Elemento | Diseño |
|---|---|
| Zona de ejecución | Zona aislada del laboratorio (sin acceso a producción). El ejecutor de Hydra corre en esa zona; fuera de ella, Hydra no existe como capacidad. |
| Acceso a producción | **Ninguno.** Sin acceso a la base de datos viva, ni a las consolas (Vercel/Supabase/GitHub), ni a ningún servicio con credenciales reales. |
| Salida de red | **Restringida únicamente al objetivo autorizado.** La salida de red del ejecutor pasa por la lista de destinos permitidos (control 02): solo el endpoint del activo autorizado, en su ventana aprobada. Cualquier otro destino se bloquea y se registra el intento. |
| Credenciales | **No se almacenan credenciales reales.** Las contraseñas candidatas proceden solo de las colecciones de diccionario aprobadas (SecLists u otra colección aprobada); las cuentas de prueba son cuentas creadas para la auditoría y sus credenciales no se guardan en texto plano en ningún momento (regla §3.3). |
| Registro de auditoría | **Cada ejecución queda registrada** en el registro inmutable: quién la solicitó, quién la aprobó, activo, endpoint, cuentas de prueba, nº de intentos, duración, resultado (`Resiste` / `No resiste` por cuenta) y versión de Hydra. Sin ese registro, la ejecución no se considera realizada. |
| Aislamiento entre pruebas | Cada ejecución usa su propio trabajo de la cola, con sus límites y su ventana; al terminar, el trabajo se cierra y sus datos temporales se destruyen. |

### 10.2 Componente de entrada de objetivos: dónde el usuario pone los links

La pantalla de Hydra tiene un formulario de entrada de objetivos. El usuario escribe los links (URLs) sobre los que Hydra va a trabajar; el sistema valida cada link antes de permitir la prueba.

**Campos del formulario:**

| Campo | Tipo | Descripción |
|---|---|---|
| Link / URL del objetivo | Texto (URL) | El link del endpoint de inicio de sesión sobre el que Hydra trabajará (ej.: `https://staging.ejemplo.com/login`). Se aceptan URLs `http(s)` y, para servicios sin HTTP, objetivo `host:puerto` (ej.: `EJEMPLO: ssh.ejemplo.com:22`). El link debe pertenecer al alcance registrado de un activo. |
| Servicio / protocolo | Selector (lista cerrada) | `HTTP(S) — formulario`, `SSH`, `FTP`, `SMB`, `Otro (especificar)`. Solo se admiten los protocolos de la lista; la técnica de Hydra se ajusta al protocolo elegido. |
| Referencia al registro de autorización DC-01 | Selector | El registro de autorización que cubre ese activo: muestra quién autoriza, el alcance autorizado y el vencimiento. Para un activo propio, la verificación de propiedad; para un activo de tercero (amigos, escuela), el Registro de Autorización documentado. Sin registro vigente, el campo no se puede completar. |
| Alcance — cuentas de prueba | Lista | Las cuentas de prueba sobre las que se probará (identificadores ficticios, ej.: `prueba-01`, `prueba-02`). Nunca usuarios reales. Solo se admiten cuentas creadas para la auditoría. |
| Límite de intentos | Número | Máximo de intentos por minuto y máximo total de la prueba, fijados en la aprobación. El ejecutor se detiene automáticamente al alcanzar el límite. |
| Ventana de ejecución | Fecha y hora de inicio y fin | La ventana aprobada (máx. 60 minutos por prueba). Al vencer, la ejecución se detiene automáticamente. |
| Diccionario | Selector | La colección de diccionario aprobada para la prueba (SecLists u otra colección aprobada). Solo listas de contraseñas comunes, nunca credenciales. |

**Validación de diseño (qué pasa si el link no está autorizado):**

1. Al enviar el formulario, el sistema comprueba: (a) el link pertenece a un activo registrado; (b) ese activo tiene un registro de autorización DC-01 válido y vigente; (c) el endpoint está dentro del alcance registrado; (d) todos los campos están completos.
2. **Si el link no pertenece a un activo con registro de autorización válido y vigente, Hydra no se ejecuta: el botón `Ejecutar prueba` queda bloqueado (desactivado) y el formulario muestra el motivo exacto**, por ejemplo: «Este link no pertenece a ningún activo con autorización vigente. Registra el activo y su autorización (DC-01) antes de continuar.» El intento queda registrado en el registro de auditoría como intento bloqueado.
3. Si la validación pasa, la solicitud va a la cola de aprobaciones (flujo de 9 pasos). El botón `Ejecutar prueba` solo se activa cuando la solicitud está en estado `APROBADA`; sin aprobación, no hay ejecución.
4. Durante la ejecución, la pantalla muestra el progreso (intentos realizados / límite, tiempo restante de la ventana) y el botón de interruptor de emergencia. Al terminar o al detenerse, muestra el resultado por cuenta de prueba (`Resiste` / `No resiste`) y enlaza con su ficha de evidencia.

**Diseño visual del componente:** usa los tokens de §2 (panel `#071426`, borde `#0E2A44`, verde `#20D69A` para estado válido, rojo `#FF5268` para el motivo de bloqueo, cian `#00D9FF` para acciones). En móvil, una columna (campos apilados, el botón de ejecución a ancho completo); en escritorio, dos columnas (link y protocolo a la izquierda; autorización, alcance y límites a la derecha). Los mensajes de bloqueo se muestran en texto claro, sin códigos crípticos.

### 10.3 Restricciones DC-02 (reiteradas)

- Solo cuentas de prueba en despliegue aislado o staging autorizado; **nunca cuentas de usuarios reales de producción, ni formularios de inicio de sesión reales fuera del alcance autorizado**.
- Solo con registro de autorización DC-01 válido y vigente, y con aprobación obligatoria en el flujo de 9 pasos (**solo el Propietario aprueba**).
- Con límites de tasa y ventana definida; detención automática al alcanzar el límite o al vencer la ventana.
- Nunca extraer, mostrar ni almacenar credenciales reales; los resultados se registran como evidencia (`Resiste` / `No resiste` por cuenta de prueba).
- La instalación y el uso de Hydra quedan supeditados a la autorización expresa de la Fase 4 o la Fase 5, **no concedida**.

---

## Cambios de diseño (DC-02, 2026-12-04)

- Decisión del propietario (2026-12-04 15:32): incluir THC Hydra como capacidad controlada del Password Lab y del Red Team, para apoyar repositorios/proyectos de sus amigos (proyecto educativo, no comercial). Detalle y restricciones en §1, §3 (regla 1), §4.2, §4.8 y §8. **Solo diseño: Hydra no está instalado ni integrado; su instalación y uso quedan pendientes de la autorización expresa de la Fase 4 o la Fase 5, no concedida.**
- Aclaración registrada: Hydra NO audita repositorios de código; esa función la cubren Gitleaks, Trivy y Semgrep.
- Añadido (2026-12-04 15:34, mismo DC-02): sección dedicada §10 «Hydra — entorno de ejecución y entrada de objetivos» (entorno aislado del laboratorio y componente de entrada de links con validación contra el registro DC-01).

*Documento de diseño. Sin implementación, sin pruebas contra sistemas reales, sin credenciales reales. Todo ejemplo es EJEMPLO o DEMO-SIMULADO.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
