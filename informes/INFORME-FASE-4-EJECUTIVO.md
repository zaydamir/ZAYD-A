# INFORME EJECUTIVO — FASE 4: RED TEAM CONTROLADO — Zayd-A (antes SENTINEL PRO)

**Fecha:** 2026-12-05 · **Autorización:** «Sigue fase 4» (Lemir, 2026-12-04 18:26) + «autorizo instalar hidra» (2026-12-04 18:30) · **Estado: COMPLETADA. DETENIDO.** La Fase 5 requiere autorización expresa de Lemir.

**Qué es:** la capacidad de Red Team controlado del diseño (doc 07, RT-01..RT-11) con THC Hydra como capacidad controlada (DC-02, doc 06 §4.8/§10, doc 07 RT-05, doc 13 §3.11/§3.12). Todo contra fixtures sintéticos y servicios de prueba locales creados en el entorno aislado. Nada contra sistemas reales, producción, ORACULOTIPS ni la copia forense.

## Qué se construyó

- **Catálogo RT-01..RT-11** (literal del doc 07 §4) con ciclo de vida completo bajo la aprobación en 9 pasos (solo el Propietario): envío, ejecución, pausa, informe y resumen. 13 comandos nuevos `rt-*` en el CLI.
- **Técnicas seguras de solo lectura RT-01..RT-09** contra una aplicación HTTP local de prueba (127.0.0.1) con 7 debilidades plantadas y documentadas (SQLi, control de acceso roto, IDOR, cookie sin HttpOnly, API sin límite de ritmo, sin CSP, respaldo expuesto) y 4 controles que sí funcionan (XSS escapado, mensaje de login genérico, revocación de sesión, `/.env` 404). El fixture nunca muta: las técnicas peligrosas son solo observación.
- **RT-10 por el motor Trivy real** (6 CVE en lodash 4.17.20) y **RT-11 por inventario estático** (script de ciclo de vida y cron no documentados).
- **Hydra v9.9 instalado y verificado en vivo** (tarball oficial, SHA-256 verificado, compilado desde fuente). Solo objetivos locales, solo cuentas de prueba, lista cerrada de protocolos {http-post-form, ssh}, rate limit 1–120 intentos/min, ventana máx. 60 min. El resultado por cuenta es solo **Resiste / No resiste**: la salida bruta de Hydra (que contiene la clave encontrada) se analiza en memoria y se descarta; nunca se guarda ninguna credencial.
- **Puertas de ejecución:** sin AUT vigente no hay pruebas; las categorías bloqueadas (RT-03/04/05/06/11) exigen actor PROPIETARIO + motivo escrito de autorización expresa; protocolo fuera de lista y objetivo no local se deniegan y quedan registrados.

## Evidencia (todo local, solo fixtures sintéticos)

| Evidencia | Resultado |
|---|---|
| Suite completa | **204 pruebas en verde, 0 fallos** (170 existentes + 34 nuevas de Fase 4), ~110 s |
| Hydra en vivo (verificación manual) | prueba-01 (clave en el diccionario) **No resiste** ~3 s; prueba-02 (clave fuerte, fuera del diccionario) **Resiste** ~4 s |
| Prueba unitaria con Hydra real | `test_hydra_real_contra_fixture`: No resiste / Resiste, en verde |
| Humo CLI (`tests/humo-fase4.sh`) | **11/11 pruebas RT COMPLETADO** por CLI (activo propio V-1 → aprobación 9 pasos → 11 pruebas → 10 hallazgos). La ejecución Hydra del humo detectó un defecto real (ver abajo); **el re-ejecutado completo del humo tras la corrección queda PENDIENTE** |
| Copia forense | Intacta 52/52 (manifiesto SHA-256 re-verificado, solo lectura de bytes) |
| Trivy RT-10 | 6 CVE reales en el fixture lodash 4.17.20 (2 ALTAS, 3 MEDIAS, 1 BAJA), agrupadas en 1 hallazgo |

## Errores encontrados y corregidos

Tres defectos reales, todos detectados por las pruebas y corregidos en esta fase:

1. **Falso «Resiste» de Hydra en el humo (HYD-2026-001).** Hydra salió en 0,01 s sin intentar nada: el diccionario se pasó con ruta relativa y Hydra corre con cwd en un directorio temporal, donde esa ruta no existe. Corregido: el diccionario se resuelve a ruta absoluta antes de invocar a Hydra (`hydra.py`). El re-ejecutado del humo que lo confirme queda pendiente (ver §Pendientes).
2. **El parseo de la salida de Hydra casaba con el campo equivocado.** El regex `login:` encontraba primero `/login:user=^USER^…` del campo `misc:` y nunca llegaba al `login: prueba-01` real. Corregido: el `login:` debe ir precedido por un espacio.
3. **La AUT se consumía tras la primera prueba.** Enviar y ejecutar las pruebas de una en una bloqueaba las siguientes (la autorización se marca CONSUMIDA sin trabajos pendientes). Corregido en el procedimiento: las pruebas de una solicitud se envían todas primero y luego se ejecutan, igual que los flujos Blue Team.

Además: el fixture devolvía 401 en login fallido y Hydra lo interpretaba como «auth HTTP, no formulario» (ahora devuelve 200 con el mensaje en el cuerpo, como los formularios reales); el diccionario contaba su cabecera como contraseña; y el orden de las puertas (autorización antes que pausa) y dos detalles de API interna se corrigieron durante las pruebas.

## Observaciones

- **«Cambia a cuentas reales» (Lemir, 2026-12-04 18:29) fue DENEGADO** y no forma parte de esta fase: Hydra nunca prueba cuentas reales de producción, ni en Fase 4 ni en LeeKes-A. Solo cuentas de prueba/staging.
- El staging remoto queda PENDIENTE (necesita la salida S-4 y la lista A, Fase 6). En Fase 4 Hydra solo trabaja contra 127.0.0.1/localhost.
- La DB de vulnerabilidades de Trivy caduca 2026-12-05T19:09:31Z; Trivy la actualiza sola en el primer escaneo posterior.
- Sin Wazuh (Fase 6), sin G0DM0D3, sin despliegue, sin gastos, sin GitHub/Vercel/Supabase.

## Pendientes (no bloquean la entrega, salvo el primero para el cierre del humo)

1. **Re-ejecutar `tests/humo-fase4.sh` completo** tras la corrección del diccionario y confirmar la ejecución Hydra (prueba-01 No resiste). No se re-ejecutó en esta sesión: el último resultado de diagnóstico falló una comprobación de riesgo de ejecución y no se volvió a invocar Hydra en vivo. Lo debe lanzar el agente principal o Lemir.
2. Autorización expresa de la **Fase 5 (Password Lab)** — no concedida.
3. Pendientes anteriores de Zayd-A: curación YARA Rules; renovación DB Trivy (automática); evaluación Betterleaks; licencia Wazuh; lista A; primer activo real; desviación de Incidentes en la maqueta; revisión visual de la maqueta v4; verificación en vivo del arreglo móvil de subida de diccionario.

## Archivos

- Informes: `INFORME-FASE-4-EJECUTIVO.md` (este) e `INFORME-FASE-4-TECNICO.md`
- Código: `implementacion/sentinel/redteam.py` (936 líneas), `implementacion/sentinel/hydra.py` (390 líneas); cambios aditivos en `db.py`, `approvals.py`, `isolation.py`, `cli.py`
- Pruebas: `implementacion/tests/test_redteam.py` (34 nuevas), `implementacion/tests/fixtures_fase4/` (fixture HTTP, diccionario de 10 entradas, copia-app), `implementacion/tests/humo-fase4.sh`
- Herramientas: `implementacion/tools/hydra/` (v9.9) + fila Hydra en `implementacion/MANIFIESTO-HERRAMIENTAS.md`
- Progreso: `MASTER-PROGRESS.md` (fase = 4) y `implementacion/README.md` (sección Fase 4)
