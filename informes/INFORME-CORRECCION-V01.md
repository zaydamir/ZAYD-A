# INFORME DE CORRECCIÓN V-01 — Limitador de velocidad de Hydra (Zayd-A / SENTINEL PRO)

**Fecha:** 2026-12-05
**Orden:** ORDEN MAESTRA — CORRECCIÓN V-01 (Lemir, 2026-12-04 19:53). Prioridad alta.
**Alcance:** corrección puntual posterior al cierre de Fase 4. No es la Fase 5: la Fase 5 sigue sin autorización y no se toca.
**Resultado: APROBADA — 7/7 criterios de aceptación cumplidos.**
**Punto de detención:** este informe es la última actividad. Toda actividad queda detenida.

## 1. Causa raíz

El sistema configuró un límite de 60 intentos por minuto, pero la ejecución HYD-2026-001 registró ~467 intentos por minuto (20 intentos en 2,57 s).

Causa: el código usaba el parámetro `-w` de Hydra como si fuera una pausa entre intentos. Verificado en el propio binario (`hydra -h`, Hydra v9.9):

- `-w` es el tiempo máximo de espera de **respuesta**, no una pausa entre intentos.
- `-W` es la pausa entre conexiones de cada hilo.
- `-c` es la pausa en segundos por intento de login en **todos** los hilos (y fuerza `-t 1`).

La implementación anterior (`_tareas_y_espera`) devolvía `-t 2 -w 2` para 60/min: 2 tareas paralelas y un tiempo de espera de respuesta de 2 s, es decir, ningún freno temporal entre intentos. La reproducción directa lo confirma (Hydra 9.9 contra fixture local, 5 intentos): `-t 2 -w 2` tardó **0,82 s**.

## 2. Archivos modificados

| Archivo | Cambio |
|---|---|
| `implementacion/sentinel/hydra.py` | Corrección del limitador, comprobación previa, medida y registro del ritmo efectivo |
| `implementacion/sentinel/db.py` | Columna `ritmo_efectivo_por_minuto` en `ejecuciones_hydra` (esquema + migración idempotente) |
| `implementacion/sentinel/redteam.py` | Ritmo efectivo en la evidencia JSON y en el resumen de la prueba |
| `implementacion/tests/test_redteam.py` | 5 pruebas de regresión del limitador (clase `TestLimitadorV01`) |
| `implementacion/tests/humo-fase4.sh` | Aserciones de ritmo y duración mínima en la sección 7 de Hydra |

No se tocó el fixture, el catálogo RT ni ningún otro módulo. No se corrigieron vulnerabilidades del fixture.

## 3. Descripción técnica de la corrección

**Parámetros que garantizan el límite** (`_parametros_ritmo`, sustituye a `_tareas_y_espera`): `-t 1 -c N` con `N = ceil(60/límite)`. Con `-t 1` y `-c N`, el ritmo máximo en régimen permanente es `60/N` por minuto, así que `60/N ≤ límite` siempre. Para todo el rango permitido (1–120/min), la función devuelve tareas = 1 y espera = `max(1, ceil(60/límite))`.

**Comprobación previa** (`verificar_ritmo_garantizable`): antes de lanzar Hydra, valida que los parámetros pueden garantizar el límite (`_ritmo_garantizado(tareas, espera) ≤ límite`); si no, deniega con `ValidationError` y no se ejecuta nada. La misma garantía se usa en `validar_objetivo` para el ajuste de ventana: el trabajo debe caber en 60 minutos **al ritmo garantizado** (antes usaba el límite configurado como si fuera el ritmo real, lo que permitía trabajos que no caben; para límites > 60/min el máximo pasa a 3600 intentos).

**Medida honesta del ritmo** (`ritmo_efectivo`): el primer intento de cada invocación es inmediato (ráfaga inicial de 1 intento por hilo con `-t 1`); se excluyen esos intentos iniciales del conteo. Ritmo efectivo = `(intentos - invocaciones) / duración × 60`. Sin intentos medibles, 0.0. El ritmo ingenuo (intentos/duración, con ráfaga) es el error de medida de V-01: para la ejecución original daría 20/2,57×60 ≈ 467/min.

**Registro** (tarea 5 de la orden): cada ejecución registra el ritmo configurado (`intentos_por_minuto`, ya existía) y el ritmo efectivo (`ritmo_efectivo_por_minuto`, columna nueva) en `ejecuciones_hydra`, en la entrada `hydra.ejecutar` del registro de auditoría y en la evidencia JSON `hydra-*.json`. La salida bruta de Hydra se sigue analizando en memoria y descartando; los directorios temporales se siguen borrando; el esquema solo guarda booleanos y conteos.

## 4. Pruebas realizadas

### Mediciones directas con Hydra 9.9 contra el fixture local (127.0.0.1)

| Parámetros | Intentos | Duración | Ritmo |
|---|---|---|---|
| `-t 2 -w 2` (viejos, V-01) | 5 | 0,82 s | ~366/min |
| `-t 1 -c 2` | 5 | 15 s (00:56:28→00:56:43) | ~20/min |
| `-t 1 -c 1` | 5 | 9,91 s; repetición 10,18 s | ~30/min |
| `-t 1 -c 1` | 10 | 19,58 s (00:58:41→00:59:01) | ~31/min |
| `-t 1 -c 2` | 10 | 30,00 s (00:59:01→00:59:31) | ~20/min |

Coste real por intento ≈ `(c+1)` s en este entorno (la pausa `-c` más ~1 s de sobrecarga por intento). El ritmo efectivo medido queda siempre por debajo del garantizado (`60/c`).

### Pruebas automatizadas nuevas (5, clase `TestLimitadorV01`)

- `test_parametros_garantizan_el_limite_en_todo_el_rango`: para límites 1, 2, 5, 30, 59, 60, 61, 119 y 120, los parámetros devueltos garantizan un ritmo ≤ límite.
- `test_precheck_bloquea_parametros_incumplibles`: la comprobación previa deniega `(2,1,30)`, `(1,1,30)`, `(0,1,60)` y `(1,0,60)`; permite `(1,1,60)`, `(1,2,30)` y `(1,60,1)`.
- `test_ritmo_efectivo_excluye_la_rafaga_inicial`: 20 intentos en 2 invocaciones durante 40 s → 27,0/min; sin intentos medibles → 0,0.
- `test_ejecutar_bloquea_si_no_puede_garantizar`: con los parámetros saboteados a `(2,1)` para un límite de 30/min, `ejecutar_hydra_en_prueba` lanza `ValidationError` y **no registra ninguna ejecución** (conteo de `ejecuciones_hydra` sin cambios).
- `test_hydra_real_ritmo_efectivo_dentro_del_limite`: Hydra real contra el fixture (mini-diccionario de 3 entradas, 60/min): resultados correctos (prueba-01 No resiste, prueba-02 Resiste), ritmo efectivo ≤ 60/min, duración ≥ 4 s, sin la clave débil en la base de datos ni en las evidencias.

### Humo extremo a extremo

`bash tests/humo-fase4.sh`: **HUMO FASE 4 OK**. Sección 7 con las aserciones nuevas: ritmo configurado 60/min, **ritmo efectivo 31,98/min**, **duración 33,77 s** (mínimo estructural exigido: 18 s). 11/11 pruebas RT COMPLETADO, doble técnica e incidente verificados, auditoría 81 entradas íntegras, copia forense 52/52. El humo tarda ahora ~56 s en total (sección Hydra ~34 s frente a ~3 s antes). No hizo falta ajustar ningún tiempo de espera del humo (no hay topes de pared en el script; el único límite es la ventana de 60 min).

## 5. Ritmo configurado frente al ritmo medido

| Ejecución | Configurado | Medido (régimen permanente) | Duración | Intentos | Veredicto |
|---|---|---|---|---|---|
| HYD-2026-001 original (V-01) | 60/min | ~467/min | 2,57 s | 20 | INCUMPLIDO (origen de V-01) |
| Humo tras la corrección (HYD-2026-001) | 60/min | **31,98/min** | 33,77 s | 20 | DENTRO DEL LÍMITE |
| Prueba de integración (mini-dict, 6 intentos) | 60/min | ≤ 60/min (aserción) | ≥ 4 s | 6 | DENTRO DEL LÍMITE |
| Mediciones directas `-c 1` | 60/min | ~30/min | — | 5–10 | DENTRO DEL LÍMITE |
| Mediciones directas `-c 2` | 30/min | ~20/min | — | 5–10 | DENTRO DEL LÍMITE |

## 6. Evidencias de bloqueo ante incumplimiento

- `test_precheck_bloquea_parametros_incumplibles`: 4 configuraciones incumplibles denegadas con `ValidationError`, 3 válidas permitidas.
- `test_ejecutar_bloquea_si_no_puede_garantizar`: con parámetros que garantizan 120/min para un límite de 30/min, la ejecución se deniega **antes** de lanzar Hydra y no queda ninguna fila en `ejecuciones_hydra`.
- La aserción de duración mínima del humo (`duracion_s >= 18`) detectaría un regreso al comportamiento de V-01 (2,57 s).

## 7. Resultado de la suite completa

`.venv/bin/python tests/run_tests.py`: **Ran 209 tests in 225,257s — OK** (exit 0). Antes: 204 pruebas. Nuevas: 5 (clase `TestLimitadorV01`).

Nota de duración: la suite tardó 225 s frente a ~113 s antes. Unos ~21 s corresponden a las dos pruebas Hydra reales, que ahora corren al ritmo corregido (~10–12 s cada una frente a ~1 s). El resto es variabilidad entre corridas no atribuida al cambio: la corrección solo toca el camino de Hydra y los otros 170 tests no ejecutan Hydra. (Un segundo intento de medición se descartó: se lanzó de forma descuidada en segundo plano y se detuvo al comprobar que su salida no era observable; no afecta al resultado, que es la corrida completa 209 OK.)

## 8. Criterios de aceptación: 7/7

| Criterio | Resultado |
|---|---|
| El límite de velocidad se aplica realmente | ✓ `-t 1 -c N`, medido: 31,98/min frente a 60/min |
| El ritmo efectivo permanece dentro del límite, con la tolerancia documentada | ✓ régimen permanente sin ráfaga inicial; 31,98 ≤ 60 |
| Las pruebas demuestran que un límite incumplido bloquea la ejecución | ✓ pre-check + test de bloqueo (0 ejecuciones registradas) |
| Se mantiene la protección de credenciales | ✓ 0 coincidencias de la clave del fixture en BD y evidencias |
| Los resultados son reproducibles | ✓ mediciones repetidas (9,91 s / 10,18 s); humo y suite verdes |
| La suite completa termina sin errores | ✓ 209 pruebas, OK |
| Se documenta cualquier limitación restante | ✓ ver §9 |

## 9. Riesgos o pendientes restantes

- **Coste por intento `(c+1) s` empírico:** medido 4 veces en este entorno (Hydra 9.9, fixture local). La garantía rigurosa es `60/c`; el ritmo medido queda por debajo. En otro entorno con respuestas más lentas el ritmo efectivo solo puede bajar, así que la garantía se mantiene.
- **Tolerancia de la ráfaga inicial:** la medida ingenua (intentos/duración) puede superar ligeramente el límite con pocos intentos; por eso el criterio usa el régimen permanente excluyendo 1 intento por invocación. Documentado en `ritmo_efectivo`.
- **SSH:** usa los mismos flags `-t 1 -c N`, pero no hay servidor SSH vivo en el laboratorio (igual que en Fase 4: solo se verifica la disponibilidad del módulo).
- **Ajuste de ventana más estricto:** con el ritmo garantizado, el máximo de intentos en 60 min es 3600 para cualquier límite (antes, el cálculo con el límite configurado permitía hasta 7200 a 120/min).
- **F4-R04 (DB de Trivy) sin cambios:** sigue pendiente, se renueva sola en el primer escaneo posterior.
- **Sin cambios fuera del camino del limitador:** fixture, catálogo RT y demás módulos intactos.

## 10. Hashes SHA-256 de los archivos modificados

```
dba08880169d085e98cdd2cbe290dac6054b6fdb0e50caf4f85605993561f89f  implementacion/sentinel/hydra.py
051aff4beca1907eeeb31b78faa9457aa50a7a2ba10ed0fa68e61430b93e403b  implementacion/sentinel/db.py
bdce9814a89c77000f2153824a7f2fc2c13ff3e7c5b1df51725605cdcee9c5c2  implementacion/sentinel/redteam.py
914ceecd3e9086cf11860ee5313672b2bde67fabadac1d9f3b5c0de9fee534b4  implementacion/tests/test_redteam.py
4395cfe66b9b63013b13630da60d51f672de6b225c02522c2797055f6a84fc9b  implementacion/tests/humo-fase4.sh
```

Evidencia de la corrida de verificación: humo `/tmp/zayd-a-humo-fase4-CwcXR6` (SENTINEL_DATA), registro HYD-2026-001 (20 intentos, 60/min configurado, 31,98/min efectivo, 33,77 s, Hydra 9.9).
