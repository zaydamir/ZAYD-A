# 13 — Integraciones de Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha de diseño:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Ninguna herramienta instalada ni integrada.
**Base:** inventario de herramientas de `02-inventario-herramientas.md` del laboratorio LAB-ORACULO-SEG. Las versiones y veredictos se reutilizan tal cual; aquí no se reevalúa ninguna herramienta.

> **Regla de ejemplos.** Todo ejemplo de hallazgo, dato o salida en este documento es ficticio y va marcado como EJEMPLO o DEMO/SIMULADO. Ninguna salida de ejemplo corresponde a un análisis real.

---

## 1. Principios de integración

1. **Local primero.** Todas las integraciones son CLI o API local. Nada se ejecuta en un servicio externo sin autorización expresa del Propietario.
2. **Versiones fijadas.** Cada herramienta se fija por versión exacta y suma SHA-256 o digest; nunca tags flotantes (`latest`). Lección del incidente de cadena de suministro de Trivy (mar 2026).
3. **El motor no sale a producción.** Las integraciones leen la copia forense local; ninguna abre conexiones contra el objetivo vivo.
4. **Salida normalizada.** Cada herramienta devuelve su formato propio; Zayd-A lo normaliza al modelo de Hallazgo/Evidencia (`12-modelo-datos.md`) antes de guardarlo.
5. **Doble técnica.** Ninguna integración confirma un hallazgo por sí sola: la confirmación exige una segunda técnica independiente + revisión manual.
6. **Sin credenciales.** Ninguna integración recibe, guarda ni usa credenciales de producción ni de terceros; en los documentos solo aparecen marcadores como `<TOKEN>`.
7. **Origen de actualización controlado.** Las firmas y bases de datos se actualizan solo desde orígenes permitidos (allow-list); cualquier otro origen se bloquea.

---

## 2. Tabla de integraciones

| # | Herramienta | Categoría | Versión fijada | Qué aporta | Invocación | Fase |
|---|---|---|---|---|---|---|
| 1 | YARA-X | Firmas | 1.25.0 | Motor principal de firmas: detecta patrones de webshells y malware en la copia forense | CLI local `yr` / librería Python `yara-x` | 1 |
| 2 | YARA Rules | Reglas (firmas) | Commit fijado | Colección curada de reglas, sobre todo webshells | Archivos `.yar` compilados por YARA-X | 1 |
| 3 | ClamAV | Malware conocido | 1.5.5 (≥ 1.5.5) | Detección de malware conocido por firma | CLI local `clamscan` / demonio `clamd`; firmas con `freshclam` | 1 |
| 4 | Semgrep CE | SAST | 1.188.0 | Análisis estático de JS/TS/HTML: `eval`, `Function(`, exfiltración, ofuscación, credenciales embebidas | CLI local `semgrep` | 1 |
| 5 | Gitleaks | Secretos | v8.30.1 | Detección de secretos en historia Git y directorios | CLI local `gitleaks git` / `gitleaks dir` | 1 |
| 6 | Trivy | Dependencias / SBOM / CVE | v0.77.0 | SBOM (CycloneDX/SPDX), CVE de dependencias, misconfigs, secretos genéricos | CLI local `trivy fs` | 1 |
| 7 | Wazuh | SIEM / FIM | 4.14.11 | Monitorización continua, integridad de archivos (FIM), correlación de registros del propio laboratorio | Manager + indexer + dashboard (despliegue separado) | 2 |
| 8 | SecLists | Listas de contraseñas | Colección, commit fijado | Listas de contraseñas comunes para el Password Lab | Archivos locales (listas de texto) | 1 |
| 9 | zxcvbn | Fortaleza de contraseñas | 4.4.2 (npm, Dropbox; integridad sha512 `Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==`, verificada 2026-12-04 en registry.npmjs.org; licencia MIT) | Medidor de fortaleza: puntuación, tiempo estimado de ruptura, recomendaciones | Librería local (sin red) | 1 |
| 10 | Hashcat | Comprobación de hashes | v8.1.0 (2026-11-30, hashcat.net; licencia MIT; verificación por firma PGP, huella `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`; digest SHA-256 pendiente de registrar en el manifiesto de herramientas al descargar el binario) | Comprobación de hashes débiles en el Password Lab, solo en local | CLI local `hashcat` | 1 |
| 11 | THC Hydra (DC-02) | Prueba de robustez de inicio de sesión | **Sin versión fijada** — se fija versión exacta + hash en el manifiesto de herramientas al autorizar la fase correspondiente (Fase 4 Red Team o Fase 5 Password Lab). Repositorio `vanhauser-thc/thc-hydra` (C, AGPL-3.0, 12.637 estrellas, 2.722 forks, verificado 2026-12-04) | Prueba controlada de robustez de inicio de sesión: mide si las cuentas de prueba de un despliegue autorizado resisten un ataque de diccionario en línea, con límites de tasa y ventana. **No audita repositorios de código** (eso lo cubren Gitleaks, Trivy y Semgrep) | CLI local `hydra`, solo en la máquina del laboratorio y solo dentro del alcance aprobado | 4 / 5 |

---

## 3. Fichas por integración

### 3.1 YARA-X 1.25.0 — Motor principal de firmas

| Aspecto | Detalle |
|---|---|
| Qué aporta | Escaneo por firmas de toda la copia forense: detecta webshells, malware y patrones descritos por las reglas |
| Invocación | CLI local (`yr`) o librería Python (`yara-x`); el motor de Zayd-A lo ejecuta como trabajo de la cola, con la copia forense como entrada |
| Entrada | Copia forense en solo lectura + reglas compiladas (YARA Rules curadas) |
| Salida | Lista de coincidencias: regla, archivo, posición, metadatos de la regla. Formato propio (texto/JSON según invocación) |
| Normalización | Cada coincidencia se convierte en un Hallazgo `SOSPECHOSO` de tipo `WEBSHELL` o `CODIGO_SOSPECHOSO`, con su Evidencia (archivo, líneas, SHA-256 del archivo, regla, versión `1.25.0`, salida de la herramienta) |
| Versión fijada | 1.25.0 (26 nov 2026). Binario único, multiplataforma. Licencia BSD-3-Clause |
| Límites | Depende de la calidad de las reglas; algunas reglas YARA clásicas usan sintaxis que YARA-X no soporta igual: cada regla se valida con el CLI antes de usarse |
| Qué NO hace | No detecta puertas traseras a medida sin firma; no ejecuta archivos; no se conecta a ningún servicio |

### 3.2 YARA Rules (curada) — Colección de reglas

| Aspecto | Detalle |
|---|---|
| Qué aporta | Las reglas que YARA-X ejecuta, sobre todo `webshells_index.yar` y `malware_index.yar` |
| Invocación | Archivos `.yar` locales compilados por YARA-X; no es un servicio |
| Entrada | Repositorio clonado por commit fijado (sin versiones ni tags) |
| Salida | Reglas compiladas; no produce resultados por sí sola |
| Normalización | No aplica directamente: la normalización la hace YARA-X al ejecutar las reglas |
| Versión fijada | Commit exacto fijado y registrado en el manifiesto de herramientas; se re-verifica `git log -1` antes de usarla y se rechaza si lleva más de 12 meses sin commits |
| Curación | Solo las categorías `webshells`, `malware`, `cve_rules`, `packers`; el resto queda excluido. Cada regla se prueba contra archivos limpios del propio proyecto antes del escaneo real |
| Licencia | GPL-2.0 |

### 3.3 ClamAV 1.5.5 — Malware conocido

| Aspecto | Detalle |
|---|---|
| Qué aporta | Detección de malware conocido por firma en todos los archivos de la copia forense |
| Invocación | CLI local `clamscan` (o demonio `clamd`); actualización de firmas con `freshclam` desde los espejos oficiales (origen permitido en la allow-list) |
| Entrada | Copia forense en solo lectura |
| Salida | Lista de detecciones: archivo + nombre de la firma. Formato propio de `clamscan` |
| Normalización | Cada detección se convierte en un Hallazgo `SOSPECHOSO` de tipo `CODIGO_SOSPECHOSO` o `WEBSHELL`, con su Evidencia (archivo, SHA-256, firma, versión `1.5.5`) |
| Versión fijada | 1.5.5 (18 nov 2026). **Solo 1.5.5 o superior:** la versión corrige 10 CVE altas en el propio escáner. Licencia GPL-2.0 |
| Límites | Solo detecta lo que tiene firma; una puerta trasera a medida o un webshell nuevo pasan desapercibidos. No se usa su YARA interno (desactualizado): el motor de firmas es YARA-X |
| Qué NO hace | No limpia ni pone en cuarentena archivos por sí solo; la cuarentena la gestiona Zayd-A como copias aisladas, sin ejecución |

### 3.4 Semgrep CE 1.188.0 — SAST JS/TS

| Aspecto | Detalle |
|---|---|
| Qué aporta | Análisis estático del código JS/TS/HTML: busca `eval`, `Function(`, `child_process`, exfiltración (`fetch`/`axios` a dominios extraños), ofuscación, credenciales embebidas y patrones de webshell en JavaScript |
| Invocación | CLI local `semgrep`; escanea en local por defecto, el código no se sube |
| Entrada | Copia forense en solo lectura; conjuntos de reglas fijados (registro comunitario revisado + reglas custom del laboratorio) |
| Salida | SARIF (`semgrep.sarif`): regla, archivo, líneas, gravedad, mensaje |
| Normalización | Cada resultado SARIF se convierte en un Hallazgo `SOSPECHOSO` de tipo `CODIGO_SOSPECHOSO` o `SECRETO_EXPUESTO`, con su Evidencia (archivo, líneas, SHA-256, regla, versión `1.188.0`, referencia al SARIF) |
| Versión fijada | 1.188.0 (3 dic 2026). Licencia LGPL-2.1 |
| Límites | **Community Edition solo analiza dentro de una función o un archivo:** no hace análisis entre archivos. Se compensa con reglas custom y revisión manual, y se documenta como limitación. `semgrep login` es opcional y no se usa: no se crea cuenta ni se sube código |
| Qué NO hace | No envía código a terceros; no usa el motor Pro ni las reglas Pro de pago |

### 3.5 Gitleaks v8.30.1 — Secretos en Git

| Aspecto | Detalle |
|---|---|
| Qué aporta | Detección de secretos (contraseñas, claves API, tokens) en la historia completa del repositorio y en directorios; 222 reglas por defecto |
| Invocación | CLI local: `gitleaks git` (historia completa con `git log -p`) y `gitleaks dir` (árbol de trabajo) |
| Entrada | Copia forense del repositorio (historia Git incluida) |
| Salida | JSON (`gitleaks.json`): regla, archivo, línea, tipo de secreto, muestra |
| Normalización | Cada coincidencia se convierte en un Hallazgo `SOSPECHOSO` de tipo `SECRETO_EXPUESTO`, con su Evidencia (archivo, línea, regla, versión `v8.30.1`). **El valor del secreto nunca se guarda:** solo tipo, muestra redactada (`<PRIM>…<ULTI>`) y hash SHA-256 del valor |
| Versión fijada | v8.30.1 (21 mar 2026). Corrige CVE-2026-63728. Licencia MIT |
| Límites | Funcionalidad completa desde may 2026, solo parches de seguridad; no recibe nuevas reglas. Produce falsos positivos (hashes, identificadores largos) que exigen revisión manual. No valida si un secreto sigue vivo: no hace llamadas de red para comprobarlo (y no debe hacerlas) |
| Qué NO hace | No rota secretos (la rotación es responsabilidad del Propietario); no envía nada a ningún servicio |

### 3.6 Trivy v0.77.0 — SBOM, CVE y misconfig

| Aspecto | Detalle |
|---|---|
| Qué aporta | Inventario de dependencias (`package.json` / lockfile), SBOM en CycloneDX/SPDX, CVE conocidas, misconfigs de archivos de despliegue y secretos genéricos |
| Invocación | CLI local: `trivy fs --scanners vuln,secret,misconfig` sobre la copia forense; su base de datos de vulnerabilidades se descarga y actualiza desde el origen oficial (allow-list) |
| Entrada | Copia forense en solo lectura |
| Salida | JSON/SARIF: SBOM + lista de CVE por paquete (con gravedad y referencia) + misconfigs |
| Normalización | Cada CVE se convierte en un Hallazgo `SOSPECHOSO` de tipo `DEPENDENCIA_VULNERABLE`, con su Evidencia (paquete, versión, CVE, gravedad, versión de Trivy `v0.77.0`, referencia al SBOM). El SBOM completo se archiva como evidencia. Los secretos genéricos de Trivy se cruzan con Gitleaks (que es el detector de referencia) |
| Versión fijada | v0.77.0 (1 dic 2026). Licencia Apache 2.0. **Fijada por digest/SHA, nunca por tag flotante** (lección del incidente de cadena de suministro de mar 2026, GHSA-69fq-xp46-6x23) |
| Límites | Las reglas de misconfig apuntan a IaC/Kubernetes/Docker/Terraform: valor limitado para un sitio estático. Solo conoce CVE publicadas: una dependencia comprometida sin CVE no aparece |
| Qué NO hace | No es el detector de secretos principal; no instala ni actualiza dependencias |

### 3.7 Wazuh 4.14.11 — SIEM / FIM continuo (fase 2 del laboratorio; componente de la Fase 6 del plan)

| Aspecto | Detalle |
|---|---|
| Qué aporta | Monitorización continua e integridad de archivos (FIM), correlación de registros y detección de intrusiones en el propio laboratorio |
| Invocación | Despliegue separado (manager + indexer + dashboard) en máquina dedicada; recibe registros de las herramientas CLI (vía syslog/archivo) y guarda la línea base FIM de la copia forense |
| Entrada | Registros del propio laboratorio + línea base FIM de `00-custodia/` |
| Salida | Alertas de integridad y correlación (formato propio de Wazuh) |
| Normalización | Cada alerta se convierte en un registro de alerta de Blue Team y, si procede, en un Hallazgo de tipo `ARCHIVO_MODIFICADO` o en un Incidente; la alerta nunca escribe en la evidencia |
| Versión fijada | 4.14.11 (25 nov 2026). La línea 5.0 está solo como candidata (rc2): no usar. Licencia confirmada en la documentación oficial (documentation.wazuh.com, verificada 2026-12-04): Wazuh es libre y de código abierto; sus componentes se rigen por la GNU General Public License v2 (GPLv2, servidor y agente), la GNU Affero General Public License v3 (AGPLv3, motor en `src/engine/`) y la Apache License 2.0 (indexer y dashboard). Antes de instalar, re-confirmar el archivo `LICENSE` del tag exacto que se despliegue (4.14.11) |
| Límites | El componente más pesado: la instalación todo-en-uno recomienda 4–8 GB de RAM solo para ella; en la máquina actual del laboratorio (~7,7 GB) no convive con el resto. No tiene agente para un sitio estático; su valor es la vigilancia continua, no la auditoría puntual |
| Qué NO hace | No se instala antes de la Fase 6 del plan; no lleva agentes en producción; no audita el sitio vivo |

### 3.8 SecLists — Listas de contraseñas (Password Lab)

| Aspecto | Detalle |
|---|---|
| Qué aporta | Listas de contraseñas comunes para las pruebas del Password Lab |
| Invocación | Archivos locales (listas de texto) leídos por Hashcat o por el Password Lab; no es un servicio |
| Entrada | Colección clonada por commit fijado |
| Salida | Listas de texto plano (contraseñas de ejemplo y comunes) |
| Normalización | No genera hallazgos directamente: las listas son la entrada de los trabajos de Hashcat; el resultado de un trabajo (hash débil confirmado) se registra como Hallazgo de tipo `SECRETO_EXPUESTO` o `ACCESO_NO_AUTORIZADO` según el caso, con su Evidencia |
| Versión fijada | Commit exacto fijado y registrado en el manifiesto de herramientas |
| Límites | Las listas son públicas y conocidas: solo sirven para comprobar contraseñas débiles o comunes, no para romper contraseñas robustas |
| Qué NO hace | No se usa contra sistemas vivos ni contra cuentas reales de terceros; solo contra hashes de una auditoría autorizada, en local |

### 3.9 zxcvbn — Medidor de fortaleza de contraseñas (Password Lab)

| Aspecto | Detalle |
|---|---|
| Qué aporta | Puntuación de fortaleza de una contraseña, tiempo estimado de ruptura y recomendaciones concretas |
| Invocación | Librería local, sin red; se ejecuta en el navegador o en el backend según la pantalla |
| Entrada | La contraseña que el usuario escribe para comprobarla |
| Salida | Puntuación (0–4), tiempo estimado de ruptura, advertencias y sugerencias |
| Normalización | No genera hallazgos: el resultado se muestra al usuario y no se guarda. La contraseña comprobada nunca se almacena ni se registra |
| Versión fijada | 4.4.2 (npm, Dropbox; integridad sha512 `Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==`, verificada 2026-12-04 en registry.npmjs.org; licencia MIT). Última versión estable del proyecto original (feb 2017, sin cambios desde entonces) |
| Qué NO hace | No guarda contraseñas; no envía nada a ningún servicio; no sustituye a una auditoría de credenciales |

### 3.10 Hashcat — Comprobación de hashes (Password Lab)

| Aspecto | Detalle |
|---|---|
| Qué aporta | Comprobación de hashes débiles: verifica si un hash de una auditoría autorizada corresponde a una contraseña común o débil |
| Invocación | CLI local `hashcat`, solo en la máquina del laboratorio, con las listas SecLists como entrada |
| Entrada | Hashes procedentes de una auditoría con autorización vigente (nunca hashes de sistemas vivos ni de terceros) |
| Salida | Hashes confirmados como débiles, con la contraseña encontrada (que se trata como secreto: se registra redactada y se rota) |
| Normalización | Cada hash débil confirmado se registra como Hallazgo de tipo `SECRETO_EXPUESTO` o `ACCESO_NO_AUTORIZADO`, con su Evidencia (hash, método, versión de Hashcat). **La contraseña encontrada nunca se guarda en claro:** solo tipo, muestra redactada y hash |
| Versión fijada | v8.1.0 (2026-11-30, hashcat.net; licencia MIT). Verificación por firma PGP (huella `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`); el digest SHA-256 del binario se registra en el manifiesto de herramientas al descargar, verificando la firma antes de usarlo |
| Límites | Solo corre en local; su uso exige autorización vigente; los trabajos tienen límite de tiempo y recursos |
| Qué NO hace | No se usa contra sistemas vivos, cuentas reales ni hashes de terceros; no es una herramienta de ataque en línea |

### 3.11 THC Hydra — Prueba controlada de robustez de inicio de sesión (DC-02)

| Aspecto | Detalle |
|---|---|
| Qué aporta | Prueba controlada de robustez de inicio de sesión: verifica si las cuentas de prueba de un despliegue autorizado resisten un ataque de diccionario en línea contra su endpoint de inicio de sesión (SSH, FTP, HTTP, SMB y otros protocolos) |
| Invocación | CLI local `hydra`, solo en la máquina del laboratorio, solo dentro del alcance aprobado y de la ventana aprobada |
| Entrada | Activo con registro de autorización DC-01 vigente; endpoint de inicio de sesión del despliegue aislado o staging autorizado; cuentas de prueba creadas para la auditoría; lista de diccionario aprobada (SecLists u otra colección aprobada) |
| Salida | Resultado por cuenta de prueba: `Resiste` / `No resiste`, nº de intentos, duración, versión de Hydra. **Nunca la contraseña, ni un fragmento de ella, ni el hash completo** |
| Normalización | Cada cuenta de prueba que no resiste se registra como Hallazgo de tipo `SECRETO_EXPUESTO` o `ACCESO_NO_AUTORIZADO` (según el caso), con su Evidencia (endpoint, nº de intentos, duración, versión de Hydra). La credencial nunca se guarda: solo el hecho de que la cuenta de prueba es débil |
| Versión fijada | **Sin versión fijada.** Repositorio `vanhauser-thc/thc-hydra` (lenguaje C, licencia AGPL-3.0, 12.637 estrellas, 2.722 forks, verificado 2026-12-04). La versión exacta y su hash se fijan y se registran en el manifiesto de herramientas **antes** de instalar, al autorizarse la fase correspondiente (Fase 4 o Fase 5) |
| Estado | **Solo diseño (DC-02, 2026-12-04). No instalado, no integrado. Instalación y uso pendientes de la autorización expresa de la Fase 4 o la Fase 5, no concedida** |
| Límites | Solo cuentas de prueba en despliegue aislado/staging autorizado; límites de tasa y ventana definidos en la aprobación (máx. 60 minutos por prueba); detención automática al vencer la ventana o al alcanzar el límite; cada ejecución requiere una aprobación nueva en el flujo de 9 pasos |
| Qué NO hace | **No audita repositorios de código** (eso lo cubren Gitleaks, Trivy y Semgrep). No se usa contra servicios vivos de producción, cuentas de usuarios reales ni formularios fuera del alcance autorizado. No extrae, muestra ni almacena credenciales. No usa bases de credenciales robadas |

### 3.12 Hydra — entorno y entrada de objetivos (resumen, DC-02)

Resumen de `06-diseno-password-lab.md` §10 (diseño completo allí). **Solo diseño; Hydra no está instalado.**

- **Dónde funciona:** únicamente en la zona aislada del laboratorio, sin acceso a producción; salida de red restringida únicamente al objetivo autorizado (lista de destinos permitidos, control 02); sin credenciales reales almacenadas; cada ejecución queda registrada en el registro inmutable.
- **Entrada de objetivos:** formulario donde el usuario pone los links (URLs) con campos: link/URL del objetivo, servicio/protocolo (lista cerrada), referencia al registro de autorización DC-01, alcance (cuentas de prueba), límite de intentos, ventana y diccionario. Validación de diseño: si el link no pertenece a un activo con registro de autorización válido y vigente, Hydra no se ejecuta — el botón queda bloqueado y el formulario explica el motivo.
- **Restricciones:** solo cuentas de prueba/staging, nunca cuentas reales de producción; aprobación en 9 pasos (solo el Propietario); límites de tasa y ventana; sin extraer, mostrar ni almacenar credenciales.

---

## 4. Cómo se normalizan los resultados al modelo de Hallazgo/Evidencia

Toda integración, sea cual sea su formato propio, pasa por el mismo proceso de normalización antes de guardarse:

```
Salida propia de la herramienta
   (JSON / SARIF / texto / SBOM / alerta)
        │
        ▼
1. PARSEO — se lee la salida y se extraen: regla/firma, archivo, líneas,
   gravedad propia de la herramienta, mensaje
        │
        ▼
2. MAPEO — se asignan los campos del modelo:
   · tipo de Hallazgo (según la tabla de mapeo de §5)
   · gravedad Zayd-A (CRITICA / ALTA / MEDIA / BAJA / INFORMATIVA)
   · confianza inicial (siempre MEDIA o BAJA hasta la revisión manual;
     ninguna herramienta fija confianza ALTA por sí sola)
   · estado inicial: SOSPECHOSO
        │
        ▼
3. EVIDENCIA — se crea la Evidencia con: archivo, líneas, SHA-256 del
   archivo, herramienta, versión exacta, regla/firma, referencia a la
   salida original en 01-analisis/, manifiesto SHA-256 usado
        │
        ▼
4. REDACCIÓN — si el resultado contiene un posible secreto, se redacta:
   solo tipo, muestra <PRIM>…<ULTI> y hash SHA-256 del valor
        │
        ▼
5. DOBLE TÉCNICA — el Hallazgo queda en SOSPECHOSO hasta que una segunda
   técnica independiente lo confirme y un Analista lo revise; solo
   entonces pasa a CONFIRMADO
```

**Reglas de normalización:**

- La gravedad de la herramienta se conserva como dato, pero la gravedad Zayd-A la fija el Analista en la revisión manual.
- La salida original de la herramienta se archiva íntegra en `01-analisis/` con su versión y su hash; la normalización no la sustituye.
- Si dos herramientas detectan lo mismo, se crea un solo Hallazgo con dos Evidencias (una por herramienta): esa es la doble técnica documentada.
- Los resultados sin archivo ni línea asociados (por ejemplo, una CVE de dependencia) referencian el archivo del manifiesto (`package.json`, `package-lock.json`) y el SBOM.

---

## 5. Tabla de mapeo herramienta → Hallazgo

| Herramienta | Resultado propio | Tipo de Hallazgo | Gravedad inicial (EJEMPLO) |
|---|---|---|---|
| YARA-X | Coincidencia de regla webshell | `WEBSHELL` | ALTA |
| YARA-X | Coincidencia de regla malware | `CODIGO_SOSPECHOSO` | ALTA |
| ClamAV | Detección por firma | `CODIGO_SOSPECHOSO` | MEDIA |
| Semgrep | Regla de `eval` / `Function(` | `CODIGO_SOSPECHOSO` | MEDIA |
| Semgrep | Regla de exfiltración | `CODIGO_SOSPECHOSO` | ALTA |
| Semgrep | Regla de secreto embebido | `SECRETO_EXPUESTO` | ALTA |
| Gitleaks | Secreto en historia Git | `SECRETO_EXPUESTO` | ALTA |
| Gitleaks | Secreto en directorio | `SECRETO_EXPUESTO` | ALTA |
| Trivy | CVE en dependencia | `DEPENDENCIA_VULNERABLE` | Según CVSS (CRITICA/ALTA/MEDIA/BAJA) |
| Trivy | Misconfig | `MISCONFIGURACION` | MEDIA |
| Wazuh | Alerta FIM (archivo modificado) | `ARCHIVO_MODIFICADO` | MEDIA |
| Wazuh | Alerta de correlación | `ACCESO_NO_AUTORIZADO` | Según la regla |
| Hashcat | Hash débil confirmado | `SECRETO_EXPUESTO` | ALTA |
| THC Hydra (DC-02) | Cuenta de prueba que no resiste el ataque de diccionario en línea | `SECRETO_EXPUESTO` o `ACCESO_NO_AUTORIZADO` (según el caso) | ALTA |
| zxcvbn | Contraseña débil (comprobación manual) | — (no genera hallazgo) | — |

> Los valores de gravedad de esta tabla son el punto de partida (EJEMPLO de mapeo); la gravedad definitiva la fija el Analista en la revisión manual.

---

## 6. Orden de incorporación por fase

### Fase 1 del laboratorio — Núcleo del laboratorio (auditoría puntual)

| Orden | Integración | Motivo del orden |
|---|---|---|
| 1 | Gitleaks v8.30.1 | Primero los secretos: si hay un secreto expuesto, se rota antes de seguir (procedimiento R-01 del laboratorio) |
| 2 | Trivy v0.77.0 | SBOM y CVE: el inventario de dependencias alimenta todo lo demás |
| 3 | Semgrep CE 1.188.0 | SAST: análisis estático del código |
| 4 | YARA-X 1.25.0 + YARA Rules curada | Firmas: webshells y malware sobre la copia forense |
| 5 | ClamAV 1.5.5 | Malware conocido: segunda firma que cruza con YARA-X (doble técnica) |
| 6 | SecLists + zxcvbn + Hashcat | Password Lab: fortaleza y comprobación de hashes, sobre los resultados de la auditoría |
| 7 | Normalización y revisión manual | Todas las salidas se normalizan a Hallazgo/Evidencia; la revisión manual confirma con doble técnica |

### Fase 2 del laboratorio — Vigilancia continua

| Orden | Integración | Motivo |
|---|---|---|
| 1 | Wazuh 4.14.11 | SIEM/FIM continuo en máquina dedicada: línea base FIM de la copia forense, correlación de registros del propio laboratorio, alertas a Blue Team |
| 2 | Actualización programada de firmas | `freshclam` (ClamAV), base de CVE (Trivy) y reglas YARA Rules se actualizan desde orígenes permitidos, con registro de cada actualización |

### Fuera de fase (vigilancia, no integración)

| Herramienta | Motivo |
|---|---|
| Betterleaks | Sucesor de Gitleaks en vigilancia; evaluar en la próxima revisión del laboratorio, no forma parte de esta versión |
| YARA clásico (como motor principal) | En modo mantenimiento; se usa YARA-X |
| TruffleHog | No ordenado; Gitleaks cubre el papel y su validación en vivo haría llamadas de red (prohibidas en este diseño) |
| Grype / Syft | Alternativas válidas; Trivy ya cubre SBOM + CVE en un solo binario |

### Pendiente de autorización de fase (diseño, no instalado)

| Herramienta | Motivo |
|---|---|
| THC Hydra (DC-02) | Incluido en el diseño como capacidad controlada (integración 11, ficha §3.11): prueba de robustez de inicio de sesión solo con cuentas de prueba en despliegue aislado/staging autorizado, con registro DC-01 vigente y aprobación en 9 pasos. **No instalado, no integrado.** Su instalación y uso requieren la autorización expresa de la Fase 4 (Red Team) o la Fase 5 (Password Lab), no concedida. Al autorizarse la fase, se fija versión exacta + hash en el manifiesto de herramientas antes de instalar. |

---

## 7. Qué NO se integra

| Prohibido | Motivo |
|---|---|
| Nada que exija credenciales de producción | Zayd-A no guarda ni usa credenciales reales; el laboratorio no se conecta a producción |
| Nada que envíe código a terceros | El código de la copia forense no se sube a ningún servicio (ni SAST en la nube, ni sandbox externo, ni repositorio público) |
| Nada que haga llamadas de red para validar secretos | La validación en vivo de un secreto queda prohibida (ver Gitleaks §3.5) |
| Escáneres de red activos contra servicios vivos | Fuera de alcance: Zayd-A analiza copias aisladas, no hace escaneo de puertos, fuzzing ni explotación |
| Herramientas con tags flotantes o sin versión fijada | La lección del incidente de Trivy: versiones fijadas por digest/SHA, verificación de firma o hash antes de cada uso |
| Servicios de pago sin autorización expresa | Ninguna integración de pago se contrata sin la aprobación del Propietario |

---

## 8. Actualización de firmas y bases de datos

| Origen | Herramienta | Frecuencia de diseño |
|---|---|---|
| Espejos oficiales de ClamAV | `freshclam` | Antes de cada auditoría y cuando lo indique Configuración |
| Base de datos de vulnerabilidades de Trivy | `trivy` (descarga oficial) | Antes de cada auditoría |
| YARA Rules (commit fijado) | Clon por commit | Solo por decisión del Administrador, con re-verificación de actividad (rechazar si > 12 meses sin commits) |
| Listas SecLists (commit fijado) | Clon por commit | Solo por decisión del Administrador |

**Reglas:**

- Cada actualización queda registrada: qué se actualizó, desde qué origen, cuándo, por quién y qué versión o commit quedó fijado.
- La actualización de firmas no modifica la copia forense ni las evidencias existentes.
- Si un origen permitido deja de responder, la auditoría sigue con las firmas que ya tiene y lo documenta; nunca se busca un origen alternativo sin aprobación.

---

## 9. Decisiones de integración (resumen)

1. **11 integraciones:** 7 del laboratorio (YARA-X, YARA Rules, ClamAV, Semgrep, Gitleaks, Trivy, Wazuh) + 4 del Password Lab (SecLists, zxcvbn, Hashcat, **THC Hydra — DC-02, solo diseño, pendiente de autorización de fase para instalar**), con las versiones y veredictos del laboratorio sin cambios.
2. **Todo local:** CLI o API local; nada en servicios externos sin autorización expresa.
3. **Versiones fijadas por digest/SHA,** nunca tags flotantes (lección del incidente de Trivy).
4. **Normalización única:** toda salida se convierte a Hallazgo/Evidencia con SHA-256 obligatorio y redacción de secretos.
5. **Doble técnica:** ninguna integración confirma un hallazgo por sí sola.
6. **Fase 1 del laboratorio: núcleo de auditoría puntual** (Gitleaks → Trivy → Semgrep → YARA-X → ClamAV → Password Lab); **fase 2 del laboratorio: Wazuh** en máquina dedicada (componente de la Fase 6 del plan de implementación).
7. **Qué NO se integra:** nada con credenciales de producción, nada que envíe código a terceros, nada que valide secretos en vivo, nada de escaneo de red activo contra servicios vivos.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H13 — Licencia de Wazuh confirmada en la documentación oficial (GPLv2 servidor/agente, AGPLv3 motor, Apache 2.0 indexer/dashboard; verificada 2026-12-04) (§3.7). Versiones fijadas: zxcvbn 4.4.2 con integridad sha512 verificada en registry.npmjs.org (§2, §3.9); Hashcat v8.1.0 con verificación PGP (§2, §3.10). El digest SHA-256 del binario de Hashcat queda pendiente de registrar en el manifiesto de herramientas al descargar (ver registro de correcciones).
- F0-H15 — YARA Rules: «rama master» corregido a «commit fijado» (§2, §3.2).
- F0-H02 — Fases del laboratorio distinguidas de las fases del plan: «Fase 1/Fase 2 del laboratorio» (Wazuh, componente de la Fase 6 del plan) en §3.7, §6 y §9.
- F0-H11 — «Escaneo de red activo» matizado con «contra servicios vivos» (§7, §9).

## Cambios de diseño (DC-02, 2026-12-04)

- Decisión del propietario (2026-12-04 15:32): incluir THC Hydra como integración 11 (capacidad controlada de prueba de robustez de inicio de sesión). Detalle en §2 (fila 11), §3.11 (ficha), §3.12 (entorno y entrada de objetivos, resumen), §5 (mapeo), §6 (pendiente de autorización de fase) y §9. **Solo diseño: Hydra no está instalado ni integrado; su instalación y uso quedan pendientes de la autorización expresa de la Fase 4 o la Fase 5, no concedida.** La versión se fija (exacta + hash) en el manifiesto de herramientas al autorizar la fase. Hydra no audita repositorios de código (eso lo cubren Gitleaks, Trivy y Semgrep).

*Documento de diseño. Sin implementación, sin instalación, sin ejecución. La incorporación de herramientas requiere autorización expresa del Propietario.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
