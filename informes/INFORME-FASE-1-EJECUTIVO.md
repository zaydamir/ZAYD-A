# INFORME EJECUTIVO — Fase 1: Fundación y seguridad (Zayd-A)

**Fecha:** 2026-12-04
**Autorización:** Lemir, 2026-12-04 14:44 («Sí, corrige y empieza Fase 1»)
**Estado:** FASE 1 COMPLETADA Y PROBADA EN LOCAL. DETENIDO: no se inicia la Fase 2.

## Qué se hizo

Se construyó el esqueleto funcional local de Zayd-A con su frontera de
seguridad completa, sobre los 15 documentos de diseño corregidos en Fase 0:

1. **Proyecto y arquitectura:** módulos separados (frontend/CLI, backend,
   motor, cola, autorizaciones, registro, evidencias, roles, informes) con
   los límites entre componentes declarados y comprobados por pruebas. Todo
   el almacenamiento es local y aislado en la carpeta del proyecto.
2. **Autenticación y sesiones:** Argon2id, contraseña mínima de 12
   caracteres, bloqueo tras 5 intentos fallidos (15 min), sesión de 8 h
   absoluta / 30 min de inactividad, rotación del identificador cada 60 min,
   revocación inmediata, MFA TOTP obligatorio para Propietario, Administrador
   y Analista, y step-up de 15 min para aprobar.
3. **RBAC:** los 5 roles (Propietario, Administrador, Analista, Verificador,
   Lector) con su matriz de permisos. Solo el Propietario aprueba, deniega y
   revoca autorizaciones, y solo él cambia la lista A de destinos.
4. **Registro inmutable:** append-only con hash encadenado SHA-256. Se probó
   la manipulación: alterar o borrar una entrada se detecta.
5. **Activos y verificación de propiedad:** entidad Activo con estado
   operativo y estado de verificación separados; V-1, V-2 y V-3 con sus
   reglas (token de 7 días y un solo uso, verificación de 90 días, 3 intentos
   → bloqueo de 24 h, doble responsable en V-3). Comprobado contra fixtures
   locales, nunca contra dominios reales.
6. **Aprobación en 9 pasos:** solicitud (APR), autorización (AUT) y auditoría
   (AUD) cambian de estado juntas; sin autorización vigente no hay ejecución;
   la autorización no se extiende; la ventana vencida cancela; el interruptor
   de emergencia detiene todo y no reanuda solo.
7. **Ejecutor esqueleto:** la cola de trabajos con 3 reintentos y 60 min
   máximos por prueba; validación SSRF (allow-list S-1–S-6) antes de
   cualquier petición; **sin llamadas de red reales y sin motores de análisis**
   (son fases posteriores).
8. **Recursos y evidencias:** límites por componente, degradación segura
   (aviso 70 %, bloqueo de ingesta 85 %, emergencia 90 % de disco), almacén
   de evidencias con manifiesto SHA-256. Wazuh no instalado (Fase 6).
9. **Modelo de autorización DC-01 (decisión de Lemir, 2026-12-04 15:06):**
   dos vías — activo propio con verificación V-1/V-2/V-3, y activo de
   tercero (amigos, escuela) con Registro de Autorización documentado
   (autorizador, relación, contacto, alcance, fecha y vencimiento). Para un
   activo de tercero se exigen las dos autorizaciones (AUT vigente +
   registro vigente); sin registro válido no hay pruebas activas. El sistema
   de aprobación en 9 pasos sigue obligatorio y solo el Propietario aprueba.
   Documentos 05, 10, 12 y control 02 actualizados; conflicto con la Fase 0
   documentado en `REGISTRO-CORRECCIONES-FASE-0.md` §DC-01.

## Evidencia de pruebas (reales, locales)

- **86 pruebas unitarias/funcionales, 86 en verde, 0 fallos** (última
  ejecución 2026-12-04, ~22 s): `implementacion/tests/run_tests.py`.
- **Prueba de manipulación del registro:** alterar el detalle de una entrada
  y borrar una entrada se detectan (la verificación de la cadena falla en la
  entrada afectada).
- **Prueba de humo de extremo a extremo por CLI:** login con MFA, registro y
  verificación V-1 de un activo demo, solicitud → revisión → aprobación con
  step-up → trabajo lanzado y ejecutado (DEMO-SIMULADO) → registro íntegro
  (22 entradas, `ok: true`).
- **Sin red:** el código no contiene llamadas de red (verificado por grep y
  por prueba de aislamiento de módulos).

## Archivos

- Código y pruebas: `~/workspace/your_files/sentinel-pro/implementacion/`
  (21 módulos, 6 archivos de pruebas, README con el recorrido completo).
- Informe técnico: `INFORME-FASE-1-TECNICO.md` (en esta misma carpeta).
- Progreso actualizado: `MASTER-PROGRESS.md` (fase actual = 1).

## Dependencias y versiones verificadas

- Python 3.12.3, solo stdlib, más **una** dependencia externa:
  `argon2-cffi==25.1.0` (licencia MIT) + `argon2-cffi-bindings==26.2.0`
  (MIT), instalada solo en el venv del proyecto (`.venv/`, 17 MB). Es la
  dependencia que exige el parámetro aprobado Argon2id.
- Sin gastos, sin contratación, sin despliegue, sin instalaciones fuera de
  la carpeta del proyecto.

## Errores encontrados y corregidos durante la fase

1. El seed de demostración no configuraba MFA para los roles que lo exigen:
   el Propietario no podía iniciar sesión. Corregido: el seed configura TOTP
   y muestra el secreto una sola vez.
2. La emisión de un token de verificación tras vencer el bloqueo de 24 h
   fallaba (variable no inicializada). Corregido: al vencer el bloqueo, el
   activo vuelve a SIN_VERIFICAR.
3. Tres pruebas con supuestos de tiempo incorrectos (rotación de sesión y
   step-up): eran errores de las pruebas, no del código; se corrigieron las
   pruebas para reflejar el diseño aprobado (el MFA del inicio de sesión
   vale como step-up durante 15 min).

## Riesgos pendientes

- El almacén de secretos local (`data/secrets/`, permisos 0600) es un
  marcador documentado del gestor de secretos de producción (entregable 1.5
  del plan); no es un gestor de secretos de producción.
- La medición real de CPU/RAM por proceso corresponde a la fase de
  despliegue; en esta fase los límites son cuotas declaradas + controles de
  volumen.
- La lista A inicial con URLs y fingerprints verificados sigue PENDIENTE de
  la decisión del Propietario (control 02 §7.3); en esta fase la lista A es
  solo inventario.
- zxcvbn y Hashcat siguen sin versión fijada (pendiente para la Fase 5);
  la licencia de Wazuh sigue pendiente de confirmación (Fase 6).
- Los datos de demostración están rotulados DEMO-SIMULADO y separados de los
  datos reales; no se registró ningún activo real ni se auditó nada.

## Recomendación

**Continuar a la Fase 2 (Blue Team) solo con la autorización expresa del
Propietario, fase por fase.** La Fase 1 cumple sus criterios de aceptación
del plan (doc 14 §3): usuario sin privilegios probado fuera de su rol, MFA
obligatorio para autorizar, registro inmutable verificado, ningún secreto
real en el repositorio, panel base en local. No se inicia la Fase 2 en este
informe: DETENIDO a la espera de su decisión.

*Fin del informe ejecutivo de la Fase 1.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
