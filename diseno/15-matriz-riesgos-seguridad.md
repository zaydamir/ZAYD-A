# 15 — Matriz de riesgos y seguridad del propio Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin hallazgos reales.
**Documento base:** laboratorio `05-matriz-riesgos.md` (17 riesgos del proyecto R-01 a R-17 + 5 riesgos del propio laboratorio L-01 a L-05), `01-informe-arquitectura.md` (zonas, secretos, roles).

> Esta matriz trata a **Zayd-A como objetivo**: la herramienta que busca puertas traseras también puede ser atacada, usada como arma o convertida en la puerta trasera. Cada riesgo se evalúa como si el atacante conociera el diseño. Las mitigaciones son **de diseño** (lo que la plataforma debe tener construido), no promesas de operación.
>
> **Escalas.** Probabilidad: Baja / Media / Alta. Impacto: Bajo / Medio / Alto / Crítico. Gravedad: combinación de ambas (ver §2). Todos los ejemplos de datos son **EJEMPLO** o **DEMO-SIMULADO**.

---

## 1. Cómo leer la matriz

| Campo | Significado |
|---|---|
| Riesgo | Qué puede salir mal con la propia herramienta |
| Probabilidad | Qué tan probable es que ocurra si no se mitiga (Baja / Media / Alta) |
| Impacto | Qué tan grave es si ocurre (Bajo / Medio / Alto / Crítico) |
| Gravedad | Resultado de probabilidad × impacto (ver §2) |
| Mitigación de diseño | Qué debe tener la plataforma construida para impedirlo o contenerlo |
| Verificación | Cómo se comprueba que la mitigación existe y funciona |

---

## 2. Escala de gravedad

| Probabilidad \ Impacto | Bajo | Medio | Alto | Crítico |
|---|---|---|---|---|
| **Baja** | Baja | Baja | Media | Alta |
| **Media** | Baja | Media | Alta | Crítica |
| **Alta** | Media | Alta | Crítica | Crítica |

**Lectura:** la gravedad es una prioridad de diseño, no una predicción. Un riesgo de gravedad Crítica debe tener su mitigación construida en la Fase 1 del plan (`14-plan-implementacion.md`, Fundación y seguridad), antes de que exista ninguna capacidad de prueba.

---

## 3. Matriz completa de riesgos del propio Zayd-A

### 3.1 Uso de Zayd-A como proxy de ataques contra terceros

| Campo | Valor |
|---|---|
| ID | **SEN-R01** |
| Riesgo | Un usuario registra un activo que no es suyo y usa Zayd-A para atacarlo o auditarlo sin autorización: la plataforma se convierte en el proxy del ataque |
| Probabilidad | Alta (es el abuso más obvio de una herramienta de Red Team; sin controles, ocurrirá) |
| Impacto | Crítico (daño a terceros, responsabilidad legal del operador, pérdida de confianza, posible uso delictivo) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Verificación de propiedad obligatoria antes de registrar un activo (Fase 1 del plan, Fundación y seguridad); (2) lista cerrada de activos excluidos (`10-…` §8) que el sistema rechaza; (3) sistema de aprobación en 9 pasos con alcance exacto (prueba + activo + ventana); (4) el ejecutor rechaza cualquier prueba fuera de lo aprobado; (5) registro inmutable de cada acción, con activo, usuario y fecha |
| Verificación | Intentar registrar un activo de terceros sin prueba de propiedad: el registro debe rechazarse. Intentar ejecutar una prueba sobre un activo no aprobado: el ejecutor debe rechazarla y registrar el intento. Revisar el registro: cada ejecución debe tener su autorización `APROBADA` correspondiente |

### 3.2 Robo de evidencias con secretos

| Campo | Valor |
|---|---|
| ID | **SEN-R02** |
| Riesgo | Las fichas de evidencia, la cuarentena y los informes contienen secretos (claves, tokens, `service_role`) de los activos auditados; un atacante que accede a Zayd-A roba los secretos de todos los activos auditados |
| Probabilidad | Media (las evidencias concentran secretos; el robo exige acceso previo, pero el botín es alto) |
| Impacto | Crítico (compromiso de todos los activos auditados a la vez) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Ningún secreto real se guarda nunca: solo tipo, ubicación, muestra redactada (`<PRIM>…<ULTI>`) y hash del valor (regla del laboratorio, `06-…` §2); (2) la redacción se aplica en la ingesta, no al exportar: el valor real no entra en la plataforma; (3) la cuarentena muestra solo tipo y muestra redactada; (4) revisión de que ningún informe contiene secretos reales antes de permitir la descarga (`11-…` §8); (5) acceso a evidencias y cuarentena limitado por rol y registrado |
| Verificación | Buscar patrones de secretos en fichas, salidas de herramientas e informes generados: no debe aparecer ningún valor completo. Intentar acceder a la cuarentena con un rol sin permiso: debe denegarse y registrarse. Revisar el registro de accesos a evidencias |

### 3.3 Escalada de privilegios por RBAC mal configurado

| Campo | Valor |
|---|---|
| ID | **SEN-R03** |
| Riesgo | Un rol con pocos permisos (Analista, Verificador, Lector) consigue autorizar pruebas, ver evidencias de otros activos o cambiar roles, por una matriz de permisos mal configurada o por una comprobación que falta en una pantalla |
| Probabilidad | Media (el RBAC es el fallo de configuración más común; una sola pantalla sin comprobar el rol basta) |
| Impacto | Crítico (el atacante obtiene las capacidades del Propietario o del Administrador) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Matriz de permisos por rol y por módulo, definida en la Fase 1 del plan (Fundación y seguridad) y revisada antes de aceptar la fase; (2) comprobación de permisos en el servidor en cada acción, no solo en la pantalla; (3) separación de funciones: quien propone no autoriza, quien autoriza no ejecuta, el analista recomienda pero no autoriza; (4) MFA obligatorio para autorizar; (5) registro inmutable de cambios de rol |
| Verificación | Probar cada acción sensible con un usuario de cada rol: Analista intentando autorizar, Verificador intentando solicitar trabajos, Lector intentando ver evidencias. Cada intento debe denegarse y registrarse. Revisar que ninguna pantalla expone una acción sin comprobar el rol en el servidor |

### 3.4 SSRF desde el motor

| Campo | Valor |
|---|---|
| ID | **SEN-R04** |
| Riesgo | El motor de Zayd-A (escaneo, verificación, Red Team) recibe una URL o un destino controlado por el atacante y hace peticiones a servicios internos (metadata de la nube, bases de datos internas, paneles de administración) — Server-Side Request Forgery |
| Probabilidad | Media (cualquier motor que hace peticiones a URLs registradas por el usuario es una superficie SSRF) |
| Impacto | Crítico (acceso a servicios internos, robo de credenciales de la nube, compromiso de la infraestructura) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Lista de destinos permitidos: el motor solo contacta con activos registrados y aprobados, nunca con una URL arbitraria; (2) bloqueo de rangos internos (redes privadas, loopback, metadata de nube `169.254.169.254`) en el ejecutor, no solo en la pantalla; (3) el ejecutor resuelve el destino y lo valida antes de cada petición; (4) sin redirecciones seguidas automáticamente a destinos fuera de la lista; (5) registro de cada petición saliente con destino y resultado |
| Verificación | Intentar registrar un activo con destino interno (ejemplo: `http://169.254.169.254/`): debe rechazarse. Intentar una prueba con redirección a un destino interno: debe bloquearse y registrarse. Revisar el registro de peticiones salientes |

### 3.5 Ejecución de código malicioso analizado

| Campo | Valor |
|---|---|
| ID | **SEN-R05** |
| Riesgo | Un archivo sospechoso (webshell, binario, dependencia comprometida) se ejecuta por error dentro de Zayd-A: al previsualizarlo, al escanearlo con una herramienta que lo interpreta, o al abrirlo en la cuarentena |
| Probabilidad | Media (basta un renderizado, una previsualización o una herramienta que ejecute el contenido) |
| Impacto | Crítico (compromiso de la plataforma y, desde ella, de los activos auditados) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Regla de no ejecución: un archivo sospechoso nunca se ejecuta para confirmarlo; la confirmación es por lectura y análisis; (2) copia forense en solo lectura; (3) la cuarentena no ofrece ejecutar, previsualizar con renderizado ni detonar; solo lectura de texto; (4) los motores leen, no ejecutan: YARA-X, ClamAV, Semgrep, Gitleaks y Trivy analizan contenido sin interpretarlo como código; (5) análisis de dependencias en entorno aislado, sin instalar ni ejecutar sus scripts de ciclo de vida |
| Verificación | Revisar la vista de cuarentena: no debe existir ningún botón de ejecutar, abrir en navegador ni previsualizar con renderizado. Revisar el flujo de escaneo: ninguna herramienta ejecuta el contenido analizado. Probar con un archivo de demostración (DEMO-SIMULADO) que la plataforma no lo ejecuta |

### 3.6 Denegación de servicio por colas saturadas

| Campo | Valor |
|---|---|
| ID | **SEN-R06** |
| Riesgo | Un usuario (o varios) satura las colas de escaneo o de ejecución con solicitudes grandes o repetidas, y la plataforma deja de responder para los demás: denegación de servicio por agotamiento de recursos |
| Probabilidad | Alta (sin límites, una sola solicitud grande basta; con Wazuh, el consumo de RAM ya es alto por diseño) |
| Impacto | Alto (plataforma inutilizable, escaneos interrumpidos, pérdida de disponibilidad) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Límites de solicitudes: máximo 5 solicitudes activas por usuario, máximo 20 pruebas por solicitud, ventana máxima de 4 horas (`10-…` §7.1); (2) tiempo máximo por prueba y por solicitud, con detención automática; (3) colas con prioridad y con límite de tamaño; una cola llena rechaza nuevas solicitudes en lugar de acumularlas; (4) Wazuh en máquina dedicada (componente de la Fase 6 del plan), separado del resto, para que su consumo no sature la plataforma; (5) registro de uso por usuario para detectar abuso |
| Verificación | Enviar solicitudes por encima de los límites: deben rechazarse con mensaje claro. Saturar la cola de demostración: la plataforma debe seguir respondiendo para otros usuarios. Medir el consumo de Wazuh en su máquina dedicada antes de aceptar la Fase 6 del plan |

### 3.7 Credenciales de la propia herramienta expuestas

| Campo | Valor |
|---|---|
| ID | **SEN-R07** |
| Riesgo | Las credenciales de Zayd-A (claves de la plataforma, tokens de servicio, claves de base de datos) quedan expuestas en el repositorio, en un informe, en un despliegue o en un archivo de configuración, como le ocurrió al proyecto auditado con su archivo de identidad de Vercel (incidente 2026-12-02) |
| Probabilidad | Media (es el incidente que el laboratorio documentó en el proyecto auditado; sin controles, se repite) |
| Impacto | Alto (acceso a la plataforma, a sus datos y a sus registros; posible manipulación del registro inmutable) |
| Gravedad | **Alta** |
| Mitigación de diseño | (1) Secretos de la plataforma en un gestor de secretos desde la Fase 1 del plan (Fundación y seguridad), nunca en el repo ni en archivos sin cifrar; (2) Gitleaks sobre el propio repositorio de Zayd-A en cada cambio; (3) `.gitignore` revisado y verificado; directorios de herramienta (`.vercel/` y equivalentes) fuera del repositorio; (4) rotación documentada y periódica; (5) ningún secreto real en ningún documento de diseño (solo marcadores como `<TOKEN>`) |
| Verificación | Ejecutar Gitleaks sobre el repositorio de Zayd-A: cero secretos. Revisar que `.vercel/` y equivalentes no están en el repo. Revisar los documentos de diseño: solo marcadores `<TOKEN>`, ningún valor real |

### 3.8 Informes con datos sensibles filtrados

| Campo | Valor |
|---|---|
| ID | **SEN-R08** |
| Riesgo | Un informe PDF o JSON descargado contiene datos sensibles: secretos reales, datos personales de usuarios del activo, o evidencia sin redactar; el informe se comparte y el dato se filtra fuera de la plataforma |
| Probabilidad | Media (un informe es el documento que sale de la plataforma; basta un campo sin redactar) |
| Impacto | Alto (filtración de secretos o de datos personales, con responsabilidad legal) |
| Gravedad | **Alta** |
| Mitigación de diseño | (1) Redacción obligatoria de secretos en la ficha y en el informe (tipo + muestra redactada + hash, nunca el valor); (2) revisión automática de patrones de secretos en el informe antes de permitir la descarga; (3) el JSON y el PDF se generan desde la misma fuente redactada; (4) registro de descargas (quién, cuándo, qué formato, qué informe); (5) etiqueta de realidad en el nombre del archivo descargado, para que un informe DEMO-SIMULADO no se confunda con uno real |
| Verificación | Generar un informe de demostración con un secreto ficticio: el PDF y el JSON deben mostrar solo la muestra redactada. Buscar patrones de secretos en los archivos descargados: cero coincidencias. Revisar el registro de descargas |

### 3.9 Aprobación fraudulenta o por error

| Campo | Valor |
|---|---|
| ID | **SEN-R09** |
| Riesgo | Una autorización se obtiene por engaño (el usuario autoriza sin entender qué autoriza), por error (autoriza la prueba equivocada) o por suplantación (otro usuario autoriza en su nombre); la plataforma ejecuta pruebas que nadie quiso autorizar |
| Probabilidad | Media (la autorización es el control principal; si falla, todo lo demás falla con él) |
| Impacto | Crítico (ejecución no deseada sobre un activo, daño, pérdida de confianza en la plataforma) |
| Gravedad | **Crítica** |
| Mitigación de diseño | (1) Revisión prueba por prueba, sin «aceptar todo»; (2) riesgos mostrados en lenguaje claro antes de autorizar; (3) botón `Autorizar expresamente` con confirmación que repite el alcance exacto (prueba + activo + ventana); (4) MFA obligatorio para autorizar; (5) regla de alcance exacto aplicada por el ejecutor: cambiar la prueba, el activo o la ventana invalida la autorización; (6) revocación y cancelación siempre posibles, con interruptor de emergencia que detiene todo; (7) registro inmutable de cada autorización con quién, cuándo, qué y con qué riesgos mostrados |
| Verificación | Intentar autorizar sin MFA: el botón debe estar deshabilitado. Intentar autorizar sin revisar una prueba: el botón debe estar deshabilitado y explicar qué falta. Autorizar y luego cambiar la prueba: la ejecución debe rechazarse. Activar el interruptor de emergencia durante una ejecución: todo debe detenerse y la solicitud pasar a `REVOCADA` |

### 3.10 Riesgos adicionales heredados del laboratorio

Estos riesgos vienen de `05-matriz-riesgos.md` del laboratorio y se aplican al propio Zayd-A como herramienta. Se resumen aquí; el detalle vive en ese documento.

| ID | Riesgo | Probabilidad | Impacto | Gravedad | Mitigación de diseño |
|---|---|---|---|---|---|
| SEN-R10 | Manipulación del registro inmutable (editar o borrar autorizaciones o ejecuciones) | Baja | Crítico | Alta | Hash de integridad por entrada; verificación periódica; el registro es de solo adición |
| SEN-R11 | Dependencia comprometida en la propia plataforma (cadena de suministro, lección del incidente de Trivy mar 2026, v0.69.4) | Media | Alto | Alta | Versiones fijadas por digest/SHA, nunca tags flotantes; Trivy sobre el propio proyecto; revisión de `postinstall` |
| SEN-R12 | Sesión robada o sin expiración (token de Zayd-A reutilizado por un atacante) | Media | Alto | Alta | Sesiones con expiración; revocación de sesiones; MFA; registro de inicios de sesión |
| SEN-R13 | Falsos negativos presentados como «limpio» (el usuario cree que su activo está limpio porque el informe dice cero hallazgos) | Alta | Alto | Crítica | El informe nunca afirma limpieza absoluta; lista lo no verificado como NO VERIFICADO; la conclusión solo afirma lo verificado con las técnicas aplicadas, en la fecha del escaneo |
| SEN-R14 | Datos de demostración confundidos con datos reales | Media | Alto | Alta | Etiquetado REAL / DEMO-SIMULADO / PENDIENTE en portada, resumen, cada hallazgo y nombre de archivo; un informe DEMO-SIMULADO no se convierte en REAL editando la etiqueta |
| SEN-R15 | Acceso a la plataforma desde un dispositivo no confiable (iPhone/Android sin bloqueo, sesión abierta) | Media | Medio | Media | Cierre de sesión remoto; expiración de sesión; MFA; aviso de sesiones activas |

### 3.11 Trazabilidad de los riesgos heredados del laboratorio (F0-H09)

Los 22 riesgos de `05-matriz-riesgos.md` del laboratorio (R-01 a R-17 + L-01 a L-05) se heredan en Zayd-A como sigue. SEN-R01 a SEN-R09 son riesgos propios de la plataforma (no heredados); SEN-R10 a SEN-R15 son los 6 heredados. Un riesgo «no aplica» es inaplicable a la plataforma como herramienta — no olvidado — y su detección, cuando existe, vive en la matriz BD-01–BD-30 o en los procedimientos del laboratorio.

| Riesgo del laboratorio | Heredado como | Motivo / relación |
|---|---|---|
| R-01 Clave `service_role` expuesta | SEN-R02 (parcial) | La redacción de secretos en evidencias e informes (tipo + muestra + hash, nunca el valor) cubre el secreto cuando aparece en la plataforma; la clave del proyecto auditado en sí es un riesgo del objetivo, no de Zayd-A |
| R-02 Token de Vercel expuesto | SEN-R07 | SEN-R07 cita expresamente el incidente del archivo de identidad de Vercel (2026-12-02) como antecedente |
| R-03 Webshell en una Edge Function | No aplica | Riesgo del objetivo auditado, no de la plataforma; su detección vive en BD-01–BD-06 |
| R-04 Dependencia comprometida (sin CVE) | SEN-R11 | Herencia directa: cadena de suministro de la propia plataforma |
| R-05 Secreto en la historia Git | SEN-R02 | Gitleaks sobre la historia completa + redacción de secretos |
| R-06 Usuario desconocido con acceso | SEN-R03 (parcial) | La gestión de usuarios y el registro de cambios de rol cubren el acceso a Zayd-A; la verificación en las consolas del proyecto auditado es tarea del Propietario, fuera de la plataforma |
| R-07 Script `postinstall` malicioso | SEN-R11 (parcial) | Cadena de suministro; la regla de no ejecución (SEN-R05) cubre además que el script no se ejecute durante el análisis |
| R-08 Workflow de GitHub Actions manipulado | No aplica | Riesgo del objetivo auditado; su detección es revisión manual de workflows (procedimiento C1/E2 del laboratorio) |
| R-09 RLS permisiva o desactivada | No aplica | Riesgo del objetivo auditado (Supabase del proyecto); su detección es revisión de migraciones |
| R-10 Exfiltración desde el cliente | No aplica | Riesgo del objetivo auditado; su detección es Semgrep (dominios permitidos) |
| R-11 Despliegue no autorizado | No aplica | Riesgo del objetivo auditado; su detección es la comparación despliegues ↔ commits en las consolas del proyecto |
| R-12 Archivo modificado sin autorización | SEN-R10 (parcial) | El manifiesto SHA-256 y el registro inmutable cubren la integridad dentro de Zayd-A; la comparación despliegues ↔ commits del proyecto auditado queda fuera |
| R-13 Dependencia con CVE crítica | SEN-R11 | Herencia directa: CVE en dependencias de la propia plataforma |
| R-14 Minero o redirección inyectada | No aplica | Riesgo del objetivo auditado; su detección es YARA-X + ClamAV + Semgrep |
| R-15 Datos inyectados en `data.json` | No aplica | Riesgo del objetivo auditado; su detección es revisión manual de datos |
| R-16 Recuperación de cuenta alterada | SEN-R12 (parcial) | La recuperación de acceso en Zayd-A la hace un Administrador con verificación (01 §8.1) y revoca todas las sesiones; la verificación en consolas externas es del Propietario |
| R-17 Falso positivo que paraliza el proyecto | SEN-R13 (parcial, inverso) | SEN-R13 cubre falsos negativos presentados como «limpio»; el falso positivo que paraliza se mitiga con la misma doble técnica + revisión manual |
| L-01 El laboratorio filtra un secreto | SEN-R02 y SEN-R08 | Herencia directa: redacción en la ingesta y revisión de secretos antes de permitir la descarga |
| L-02 La copia forense se contamina | SEN-R05 (parcial) | Montaje solo lectura y verificación de hashes; SEN-R05 cubre además la no ejecución |
| L-03 Herramienta comprometida | SEN-R11 | Herencia directa (cita el mismo antecedente: Trivy v0.69.4, mar 2026) |
| L-04 Ejecución accidental de una muestra | SEN-R05 | Herencia directa: prohibido ejecutar; cuarentena sin ejecución |
| L-05 Falsa sensación de seguridad | SEN-R13 | Herencia directa: el informe declara lo no verificado; la limpieza absoluta no se afirma |

**Conteo de la trazabilidad:** 22 riesgos del laboratorio — 15 heredados (8 directos, 7 parciales) y 7 que no aplican a la plataforma como herramienta (todos ellos riesgos del objetivo auditado, con su detección documentada en la matriz BD o en los procedimientos del laboratorio). Ninguno queda sin clasificar.

---

## 4. Tabla completa (resumen)

| ID | Riesgo | Prob. | Impacto | Gravedad |
|---|---|---|---|---|
| SEN-R01 | Uso como proxy de ataques contra terceros | Alta | Crítico | **Crítica** |
| SEN-R02 | Robo de evidencias con secretos | Media | Crítico | **Crítica** |
| SEN-R03 | Escalada de privilegios por RBAC mal configurado | Media | Crítico | **Crítica** |
| SEN-R04 | SSRF desde el motor | Media | Crítico | **Crítica** |
| SEN-R05 | Ejecución de código malicioso analizado | Media | Crítico | **Crítica** |
| SEN-R06 | Denegación de servicio por colas saturadas | Alta | Alto | **Crítica** |
| SEN-R07 | Credenciales de la propia herramienta expuestas | Media | Alto | **Alta** |
| SEN-R08 | Informes con datos sensibles filtrados | Media | Alto | **Alta** |
| SEN-R09 | Aprobación fraudulenta o por error | Media | Crítico | **Crítica** |
| SEN-R10 | Manipulación del registro inmutable | Baja | Crítico | **Alta** |
| SEN-R11 | Dependencia comprometida en la propia plataforma | Media | Alto | **Alta** |
| SEN-R12 | Sesión robada o sin expiración | Media | Alto | **Alta** |
| SEN-R13 | Falsos negativos presentados como «limpio» | Alta | Alto | **Crítica** |
| SEN-R14 | Datos de demostración confundidos con datos reales | Media | Alto | **Alta** |
| SEN-R15 | Acceso desde un dispositivo no confiable | Media | Medio | **Media** |

**Conteo por gravedad:** Crítica: 8 · Alta: 6 · Media: 1 · Baja: 0.

---

## 5. Controles ya diseñados en la arquitectura

Estos controles ya existen en el diseño de Zayd-A (en los documentos citados) y son la mitigación de los riesgos anteriores. Esta sección es el índice que demuestra que ningún riesgo de gravedad Crítica queda sin control diseñado.

| Control diseñado | Dónde está diseñado | Riesgos que mitiga |
|---|---|---|
| Verificación de propiedad antes de registrar un activo | `10-diseno-aprobacion.md` §2 paso 1; Fase 1 del plan (Fundación y seguridad) | SEN-R01 |
| Lista cerrada de activos excluidos | `10-…` §8 | SEN-R01, SEN-R04 |
| Sistema de aprobación en 9 pasos | `10-…` §2 | SEN-R01, SEN-R09 |
| Regla de alcance exacto (prueba + activo + ventana) | `10-…` §3 | SEN-R01, SEN-R09 |
| Botón `Autorizar expresamente` + confirmación del alcance | `10-…` §5 | SEN-R09 |
| Botón de cancelación y de revocación | `10-…` §5 | SEN-R09 |
| Interruptor de emergencia | `10-…` §7.3 | SEN-R01, SEN-R06, SEN-R09 |
| Límites de solicitudes, pruebas y ventanas | `10-…` §7.1–7.2 | SEN-R06, SEN-R09 |
| Tiempo máximo de ejecución y detención automática | `10-…` §7.2 | SEN-R06 |
| Registro inmutable con hash de integridad | Fase 1 del plan (`14-…` §3); `10-…` §6 | SEN-R01, SEN-R09, SEN-R10 |
| Registro de autorizaciones (todos los campos) | `10-…` §6 | SEN-R09, SEN-R10 |
| RBAC con separación de funciones + MFA para autorizar | `10-…` §9; Fase 1 del plan | SEN-R03, SEN-R09, SEN-R12 |
| Prueba de RBAC con usuario sin privilegios | Fase 1, criterios de aceptación | SEN-R03 |
| Redacción de secretos (tipo + muestra + hash, nunca el valor) | `09-…` §4.2; `11-…` §6 | SEN-R02, SEN-R07, SEN-R08 |
| Cuarentena sin ejecución ni eliminación automática | `09-…` §7 | SEN-R02, SEN-R05 |
| Regla de no ejecución de código sospechoso | `09-…` §1; `09-…` §7.3 | SEN-R05 |
| Copia forense en solo lectura + manifiesto SHA-256 | `09-…` §5 paso 1; Fase 2 del plan (Blue Team) | SEN-R05, SEN-R13 |
| Doble técnica + revisión manual obligatorias | `09-…` §2.1 y §5 | SEN-R13 |
| Versiones fijadas por digest (lección Trivy mar 2026) | `09-…` §2; Fase 2 del plan (Blue Team) | SEN-R11 |
| Gitleaks sobre el propio repositorio | Fase 1, criterios de aceptación | SEN-R07, SEN-R11 |
| Etiquetado REAL / DEMO-SIMULADO / PENDIENTE | `11-…` §6 | SEN-R13, SEN-R14 |
| Revisión de secretos en informes antes de la descarga | `11-…` §8; Fase 6 del plan (Integraciones y centro de control) | SEN-R02, SEN-R08 |
| Registro de descargas | `11-…` §4.4 | SEN-R08 |
| Wazuh en máquina dedicada (fase 2 del laboratorio; componente de la Fase 6 del plan) | `14-…` §8.2 | SEN-R06 |
| Bloqueo de destinos internos (SSRF) en el ejecutor | Control 01 aprobado en Fase 0 (`controles-pendientes/01-control-ssrf-ejecutor.md`) | SEN-R04 |
| Lista de destinos permitidos en el ejecutor | Control 02 aprobado en Fase 0 (`controles-pendientes/02-control-destinos-permitidos.md`) | SEN-R04 |

### 5.1 Controles diseñados y aprobados en Fase 0

Los 4 controles declarados pendientes en el diseño original se diseñaron en la Fase 0 y fueron **aprobados por el Propietario el 2026-12-04**. Su implementación sigue requiriendo la autorización expresa de la fase del plan que corresponda; ningún control se implementa sin su diseño aprobado.

| Control | Estado | Dónde está diseñado | Se implementa en |
|---|---|---|---|
| Bloqueo de rangos internos y de metadata de nube en el ejecutor (SSRF) | **Aprobado en Fase 0 (2026-12-04)** | `controles-pendientes/01-control-ssrf-ejecutor.md` | Fase 1 del plan (Fundación y seguridad) |
| Lista de destinos permitidos del ejecutor | **Aprobado en Fase 0 (2026-12-04)** | `controles-pendientes/02-control-destinos-permitidos.md` | Fase 1 del plan (Fundación y seguridad) |
| Política de expiración y revocación de sesiones | **Aprobado en Fase 0 (2026-12-04)** | `controles-pendientes/03-control-sesiones.md` | Fase 1 del plan (Fundación y seguridad) |
| Medición de recursos de Wazuh en máquina dedicada | **Aprobado en Fase 0 (2026-12-04)** | `controles-pendientes/04-control-limites-wazuh.md` | Fase 6 del plan (Integraciones y centro de control) |

**Regla:** un control aprobado se implementa solo en su fase del plan y con la autorización expresa de esa fase. No se improvisa en la implementación.

---

## 6. Diseño de la interfaz (seguridad visible)

La seguridad de Zayd-A también se ve: el usuario debe poder comprobarla sin leer este documento.

| Elemento visible | Contenido |
|---|---|
| Panel de seguridad | Estado de los controles: RBAC, MFA, registro inmutable (última verificación de hash), Gitleaks del propio repo, destinos permitidos del ejecutor |
| Registro de actividad | Historial del usuario: inicios de sesión, autorizaciones, descargas, accesos a cuarentena |
| Sesiones activas | Lista de sesiones con dispositivo, fecha y botón de revocación |
| Alertas de seguridad | Avisos cuando algo falla: intento de acceso denegado, intento de ejecución fuera de alcance, hash del registro que no coincide |

### 6.1 Tokens de diseño (comunes a Zayd-A)

Fondo `#030712`, paneles `#071426`, borde `#0E2A44`, texto `#EAF5FF`, texto tenue `#91A8C0`, verde protegido `#20D69A`, ámbar advertencia `#FFB547`, rojo crítico `#FF5268`, acento cian `#00D9FF`; tipografía de sistema + `ui-monospace` para datos, hashes e identificadores. Responsive: iPhone/Android, tablets, escritorio y pantallas grandes.

---

## 7. Decisiones de diseño (resumen)

1. **La herramienta es también un objetivo:** 15 riesgos propios, 8 de gravedad Crítica. Ninguno queda sin mitigación diseñada, salvo 4 controles declarados como pendientes de diseño detallado (§5.1), que no se implementan sin su diseño.
2. **El riesgo mayor es el abuso, no el fallo técnico:** SEN-R01 (proxy de ataques) y SEN-R09 (aprobación fraudulenta o por error) son Críticos porque convierten la herramienta en un arma. Por eso la verificación de propiedad y el sistema de aprobación van en la Fase 1 del plan (Fundación y seguridad), antes que cualquier capacidad de prueba.
3. **Los secretos no entran en la plataforma:** la mitigación de SEN-R02, SEN-R07 y SEN-R08 es la misma — no guardar valores reales — aplicada en la ingesta, en la ficha, en la cuarentena y en el informe.
4. **La no ejecución es un control de seguridad, no solo una regla de auditoría:** SEN-R05 se mitiga porque la plataforma lee y no ejecuta, por diseño, en el escaneo, en la cuarentena y en el análisis de dependencias.
5. **Nunca afirmar limpieza absoluta:** SEN-R13 (falsos negativos presentados como «limpio») es Crítico y se mitiga con el etiquetado, con la lista de lo no verificado y con la conclusión honesta del informe.
6. **Controles visibles:** el usuario puede comprobar el estado de la seguridad desde el panel, sin confiar a ciegas.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H09 — Tabla de trazabilidad R/L → SEN-R (o «no aplica, motivo») para los 22 riesgos del laboratorio añadida en §3.11.
- F0-H04 — Roles unificados en el conjunto A (Propietario, Administrador, Analista, Verificador, Lector) en SEN-R03.
- F0-H06/H07 — Los 4 controles quedan registrados como diseñados y aprobados en Fase 0 (§5, §5.1); las referencias a «control pendiente» / «control a construir» se sustituyen por los controles aprobados en `controles-pendientes/01–04`.
- F0-H02 — Referencias de fase actualizadas a la numeración canónica (Fase 1 = Fundación y seguridad; Wazuh, componente de la Fase 6 del plan) en §2, §3.1, §3.3, §3.6, §3.7, §5, §5.1 y §7.

*Fin del diseño. Solo diseño y documentación. Sin implementación, sin hallazgos reales.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
