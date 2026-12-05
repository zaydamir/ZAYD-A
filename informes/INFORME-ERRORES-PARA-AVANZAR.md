# INFORME DE ERRORES Y BLOQUEOS PARA AVANZAR — Zayd-A / SENTINEL PRO

**Fecha:** 2026-12-05
**Proyecto:** Zayd-A / SENTINEL PRO
**Propósito:** listar los errores encontrados, su estado, y lo que bloquea el avance del proyecto.
**Fuentes:** `MASTER-PROGRESS.md`, `INFORME-VERIFICACION-FINAL-FASE-4.md`, `INFORME-CORRECCION-V01.md`.

## Estado general

- Fases 1, 2, 3 y 4: REAL (completadas y verificadas).
- Suite completa: 209 pruebas en verde. Humo extremo a extremo: HUMO FASE 4 OK.
- Todos los errores técnicos detectados están corregidos. Lo que falta para avanzar no son correcciones técnicas, sino decisiones del propietario.

## 1. Errores técnicos encontrados — todos corregidos

| ID | Error | Gravedad | Estado | Corrección |
|---|---|---|---|---|
| F4-R01 | Falso «Resiste» de Hydra: el diccionario se pasó con ruta relativa y Hydra corre con cwd temporal; salía en 0,01 s sin intentar nada (HYD-2026-001) | Media | CORREGIDO | `Path.resolve()` en `hydra.py`; humo re-ejecutado OK |
| F4-R02 | El regex de parseo de la salida de Hydra casaba `/login:` del campo `misc:` antes que el `login:` real | Baja | CORREGIDO | Regex anclado a `login:` precedido por espacio |
| F4-R03 | La AUT se consume al completar la primera prueba RT; enviar pruebas de una en una bloquea las siguientes | Baja | CORREGIDO (documentado) | Las pruebas de una solicitud se envían todas primero y luego se ejecutan |
| F4-R05 (V-01) | El límite de ritmo de Hydra no frenaba en pared: `-w` es tiempo de espera de respuesta, no pausa entre intentos; ritmo efectivo ~467/min frente al tope de 60/min | Media | CORREGIDO | `-t 1 -c N`, pre-check que bloquea si no se garantiza, ritmo efectivo registrado; medido 31,98/min ≤ 60/min; 5 pruebas de regresión; ver `INFORME-CORRECCION-V01.md` |
| Humo | El script de humo usaba `--contexto-descartado`, flag que el CLI no define (el CLI usa `--contexto`) | Baja | CORREGIDO | `humo-fase4.sh` línea 112 |

## 2. Riesgos abiertos (no son errores de código, son pendientes)

| ID | Riesgo | Gravedad | Estado |
|---|---|---|---|
| F2-R01 | YARA Rules externa sin curar (Fase 2 usa solo reglas propias) | Media | PENDIENTE — curación con commit fijado |
| F2-R03 | Falsos negativos presentados como «limpio» | Crítica | ABIERTO — los informes nunca afirman limpieza |
| F2-R04 | Secretos detectados por Semgrep/YARA-X no entran en el registro de secretos | Media | PENDIENTE — poblar desde esos parsers |
| F2-R05 | Duplicación de evidencias/eventos por doble ejecución de YARA-X en el flujo A | Baja | PENDIENTE — deduplicar por (hallazgo, herramienta, regla) |
| F4-R04 | DB de Trivy caduca 2026-12-05T19:09:31Z | Baja | PENDIENTE — se actualiza sola en el primer escaneo posterior |

## 3. Bloqueos para avanzar (decisiones del propietario)

Ninguno de estos es un error técnico. Cada uno necesita una autorización o decisión expresa de Lemir:

| Bloqueo | Estado |
|---|---|
| Fase 5 (Password Lab) | PENDIENTE — sin autorización |
| Fase 6 (Integraciones y centro de control; incluye Wazuh como componente) | PENDIENTE — sin autorización; depende de la Fase 5 |
| Fase 7 (Validación y entrega) | PENDIENTE — sin autorización |
| Auditoría de ORACULOTIPS | PENDIENTE — no autorizada |
| Pruebas activas | PENDIENTE — no autorizadas |
| Wazuh: licencia y máquina dedicada | PENDIENTE — decisión de infraestructura aparte |
| Fijar versiones de zxcvbn y Hashcat | PENDIENTE — decisión del propietario |
| Evaluar Betterleaks v1.9.0 en el laboratorio | PENDIENTE — autorización expresa |
| Registrar el primer activo (ORACULOTIPS) y completar su verificación | PENDIENTE — decisión del propietario |
| Curar la colección YARA Rules | PENDIENTE — decisión del propietario |

## 4. Conclusión

No hay ningún error técnico abierto que impida avanzar: los cinco defectos detectados en Fase 4 están corregidos y verificados (suite 209 OK, humo OK). Los riesgos abiertos (F2-R01, F2-R03, F2-R04, F2-R05, F4-R04) son trabajo pendiente, no bloqueos.

El avance del proyecto está detenido por decisiones pendientes del propietario, no por errores. El siguiente paso posible es una decisión expresa sobre cada bloqueo de la sección 3.
