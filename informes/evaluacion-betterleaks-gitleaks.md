# Evaluación — Betterleaks como posible alternativa a Gitleaks

**Proyecto:** Zayd-A — Fase 0, auditoría y preparación
**Fecha de la evaluación:** 2026-12-04
**Estado:** EVALUACIÓN — Investigación en la web pública. Sin instalación, sin ejecución, sin sustitución. La recomendación final es del propietario.
**Herramienta actual en el diseño:** Gitleaks v8.30.1 (21 mar 2026), detector de secretos de referencia en Backdoor Hunter (BD-16, BD-17, BD-18) y en Blue Team (procedimiento A2).
**Candidata evaluada:** Betterleaks (repositorio `github.com/betterleaks/betterleaks`), sucesor de Gitleaks por su propio autor.

> **Regla de honestidad.** Las cifras de precisión/recall del proveedor (Aikido / autor del proyecto) se marcan como **afirmación del proveedor**, no como medición independiente. Las únicas mediciones independientes citadas son las de `devtoollab.com` (sep 2026) y las de Skillget/ailinter, con su metodología declarada. Ninguna cifra de este documento proviene de una prueba ejecutada por Zayd-A: no se instaló ni se ejecutó ninguna de las dos herramientas.

---

## 1. Resumen ejecutivo

| Pregunta | Respuesta corta |
|---|---|
| ¿Qué es Betterleaks? | El sucesor de Gitleaks, escrito por su autor original (Zach Rice, hoy en Aikido Security) tras perder el control del repositorio Gitleaks. MIT, un solo binario Go, compatible con la CLI y la configuración de Gitleaks en su línea v1. |
| ¿Está activo? | Sí. Creado el 2026-02-03; 417 commits; 3.214 estrellas; 220 forks; 39 releases; v1.9.0 estable (29 sep 2026); v2 en candidata final / estable reciente (ver §2). No archivado. |
| ¿Detecta mejor? | **Paridad, no superioridad demostrada, en las mediciones independientes.** En el benchmark independiente de `devtoollab.com`, ambos encontraron 9/10 secretos plantados (cada uno falló uno distinto) y Gitleaks tuvo 0 falsos positivos frente a 5 de Betterleaks 1.8.1 en el historial de Express. La ventaja del 98,6 % de recall es una afirmación del proveedor sobre su propio dataset (CredData), no una medición independiente. |
| ¿Licencia? | **MIT** (confirmado en la página del repositorio, 2026-12-04). Una fuente secundaria (CosmicBytez) dice Apache 2.0: es incorrecta. |
| ¿Compatible con Zayd-A? | Parcialmente. La línea v1 es un reemplazo directo (misma CLI, mismo `gitleaks.toml`). Pero tres funciones chocan con el diseño: la validación en vivo de secretos, las fuentes de red (GitHub/GitLab/Hugging Face/S3/URL) y la revocación de credenciales están **prohibidas** por el diseño (`13-…` §3.5 y §7). Solo servirían los subcomandos locales (`git`, `filesystem`, `stdin`) con la validación desactivada. |
| **Recomendación** | **NO sustituir Gitleaks ahora.** Mantener Gitleaks v8.30.1 como detector de referencia. Evaluar Betterleaks v1.9.0 en el laboratorio (solo lectura, sin red, validación desactivada) durante la preparación de la fase 2 del plan, con el corpus del laboratorio, y decidir con datos propios y autorización expresa del propietario. Ver §8. |

---

## 2. Mantenimiento y actividad del proyecto

| Dato | Gitleaks | Betterleaks | Fuente |
|---|---|---|---|
| Autor | Zach Rice (original) | Zach Rice (mismo autor) + 3 mantenedores (RBC, Red Hat, Amazon) | BleepingComputer 2026-03; Help Net Security 2026-03 |
| Estado del proyecto | **Funcionalmente congelado:** solo parches de seguridad desde may 2026; sin reglas nuevas | Activo: creado 2026-02-03; 417 commits; 39 releases | Lab `02-…`; GitHub (consultado 2026-12-04) |
| Última versión estable | v8.30.1 (21 mar 2026); corrige CVE-2026-63728 | v1.9.0 (29 sep 2026) | Lab `02-…`; Open Source Drop / stephane-robert.info |
| Línea v2 | No existe | En candidata final (rc.4 20 oct 2026, rc.5 28 oct 2026); el README ya habla de «stable v2 releases» — verificar la versión exacta en el momento de adoptar | GitHub README (consultado 2026-12-04) |
| Estrellas en GitHub | ~29.466 (sep 2026) | 3.214 (dic 2026) | devtoollab.com; GitHub |
| Licencia | MIT | **MIT** (confirmado en el repositorio) | GitHub (consultado 2026-12-04) |
| Financiación | Comunitaria | Aikido Security emplea al mantenedor y patrocina el desarrollo; la CLI no tiene upsell ni telemetría | Open Source Drop; BleepingComputer |
| Dependencia del proveedor | Ninguna | El proyecto depende de una sola empresa (Aikido) para la financiación del mantenedor principal | Open Source Drop |

**Lectura:** Betterleaks es un proyecto joven (9 meses) pero con actividad real y sostenida, mantenido por el autor original y un equipo de 4 personas. Gitleaks está congelado en funciones pero no abandonado en seguridad (sigue recibiendo parches; v8.30.1 corrige una CVE). La comunidad de Gitleaks es ~9 veces mayor. La juventud de Betterleaks no es motivo para descartarlo, pero sí para no adoptarlo sin medirlo primero.

---

## 3. Cobertura de detección

| Aspecto | Gitleaks v8.30.1 | Betterleaks v1.9.0 |
|---|---|---|
| Reglas por defecto | 222 | 463 (218 con comprobación de clave en vivo) |
| Fuentes de escaneo | Repositorio Git (historia completa), directorio, stdin | Git, directorio, stdin **+ GitHub org/usuario, GitLab, Hugging Face, S3, imágenes de contenedor (v2)** |
| Detección de secretos doblemente codificados | Limitada | Sí, por defecto (SHA1-HULUD y decodificación recursiva optimizada) |
| Filtro de candidatos | Entropía de Shannon | **Token Efficiency** por BPE (ver §4) + filtros Expr (CEL) por contexto (autor, mensaje de commit, ruta) |
| Validación de secretos en vivo | No | Sí, opcional por regla con CEL (Expr), **desactivada por defecto** |
| Análisis de credenciales | No | Opcional (`-a`): identidad, cuenta, permisos |
| Revocación de credenciales | No | Opcional y explícita (`revoke`); los escaneos nunca revocan |
| Redacción de texto | No (como comando) | Sí (`betterleaks redact`) |
| Paralelismo en Git | No | Sí (`--git-workers`, `--jobs` por defecto `4 × GOMAXPROCS`) |
| Motor de regex conmutable | No | Sí (`re2` / `stdlib`) |
| SDK Go | No | Sí (biblioteca integrable) |

**Lectura para Zayd-A:** la cobertura de reglas es mayor (463 frente a 222), pero la diferencia que importa para el laboratorio es otra: las fuentes de red (GitHub, GitLab, Hugging Face, S3, URL) y la validación en vivo **no se pueden usar** en Zayd-A (ver §6). La cobertura usable en el laboratorio es, por tanto, la de los subcomandos locales, donde la diferencia real es el número de reglas y el filtro BPE, no las fuentes.

---

## 4. Precisión y falsos positivos

### 4.1 Afirmación del proveedor (no independiente)

El autor (Rice / Aikido) afirma, sobre el dataset **CredData**, que el filtro por entropía de Shannon alcanza **70,4 % de recall y 21,1 % de precisión**, mientras que el filtro Token Efficiency (BPE) de Betterleaks alcanza **98,6 % de recall y 57,3 % de precisión**. Es una mejora de 28 puntos de recall y 36 puntos de precisión **según el proveedor, sobre su propio dataset**. No es una medición independiente y no debe citarse como un hecho medido por Zayd-A.

### 4.2 Medición independiente 1 — devtoollab.com (sep 2026)

Metodología declarada: repositorio de prueba con 10 secretos plantados (AWS, Postgres, Slack, SendGrid, Stripe, GitHub, RSA) en 4 commits; validación en vivo desactivada; 5 regeneraciones con valores aleatorios nuevos; historial completo de Express (6.425 commits) cronometrado 3 veces en Apple M3 Pro.

| Medida | Gitleaks 8.30.1 | Betterleaks 1.8.1 |
|---|---|---|
| Secretos plantados encontrados | 9/10 (falló Postgres) | 9/10 (falló AWS secret) |
| Ruido (falsos positivos) en el test plantado | 0 | 0 |
| Tiempo mediano en Express (6.425 commits) | 1,08 s | 0,77 s |
| Hallazgos en Express (todos falsos positivos) | **0** | **5** (fixtures de test, un login de ejemplo, una versión de paquete) |

**Lectura:** paridad en detección (cada uno falló un secreto distinto) y **peor comportamiento de Betterleaks en falsos positivos sobre un repositorio real** (5 frente a 0). Betterleaks fue más rápido (0,77 s frente a 1,08 s), pero la velocidad no es el criterio principal del laboratorio: la revisión manual es el cuello de botella deliberado (`09-…` §2).

### 4.3 Medición independiente 2 — Skillget / ailinter

Metodología declarada: 11 fixtures controlados (24 secretos conocidos, 7 lenguajes) y 3 repositorios limpios (Express, React, NestJS — 106 archivos); configuraciones por defecto; Apple Silicon, Go 1.26, gitleaks v8.30.1, betterleaks dev (main).

| Medida | Gitleaks | Betterleaks |
|---|---|---|
| Recall (24 secretos) | 100 % (24/24) | 100 % (24/24) |
| Precisión | 100 % | 100 % |
| Falsos positivos (106 archivos limpios) | 0 | 0 |
| Velocidad | 357 ms | 2.119 ms |

**Lectura:** paridad total en detección y en falsos positivos en este benchmark, con Betterleaks **más lento** que Gitleaks (2.119 ms frente a 357 ms) — lo contrario que en el benchmark anterior. Las mediciones de velocidad varían según la versión, la máquina y el corpus; no son concluyentes.

### 4.4 Conclusión sobre precisión

- No hay evidencia independiente de que Betterleaks detecte mejor que Gitleaks en el uso del laboratorio. Las dos mediciones independientes muestran **paridad** (9/10 y 24/24 en ambos casos, con fallos distintos).
- En falsos positivos, una medición favorece a Gitleaks (0 frente a 5 en Express) y la otra empata (0–0). Ninguna favorece a Betterleaks.
- La ventaja teórica del filtro BPE (98,6 % de recall) es plausible pero no está confirmada por mediciones independientes sobre el tipo de repositorio que audita Zayd-A (código propio, no CredData).

---

## 5. Licencia

| Aspecto | Gitleaks | Betterleaks |
|---|---|---|
| Licencia | MIT | **MIT** (confirmado en `github.com/betterleaks/betterleaks`, consultado 2026-12-04; el repositorio muestra «License: MIT License (MIT)») |
| Nota | — | Una fuente secundaria (CosmicBytez, 2026-03-15) lista «Apache 2.0» en su tabla comparativa. Esa afirmación es **incorrecta** según la fuente primaria (el repositorio). Se registra aquí para que no se propague el error. |
| Coste | Gratuito, sin niveles de pago | Gratuito, sin niveles de pago, sin cuenta, sin telemetría ni comprobación de actualizaciones |

**Lectura:** sin diferencia de licencia. Ambas son MIT y gratuitas.

---

## 6. Compatibilidad con la arquitectura de Zayd-A

| Requisito de Zayd-A | Gitleaks v8.30.1 | Betterleaks v1.9.0 | Veredicto |
|---|---|---|---|
| Un solo binario Go, local, sin servicios | Sí | Sí | Compatible |
| Sin llamadas de red para validar secretos | Sí (no valida) | **Solo si la validación queda desactivada** (lo está por defecto, pero existe y se activa con `-v` / `--validate` o `BETTERLEAKS_VALIDATE=true`) | Compatible con configuración y control |
| Sin escanear fuentes de red (GitHub, S3, URL) | Sí (no las tiene) | **No por defecto:** los subcomandos `github`, `gitlab`, `hf`, `s3`, `url`, `container` hacen peticiones de red. Deben prohibirse por política del ejecutor (allow-list, control 01) | Compatible solo con los subcomandos locales permitidos |
| Sin revocar credenciales | Sí | Sí si no se usa `revoke` (los escaneos nunca revocan por diseño del propio Betterleaks) | Compatible con prohibición expresa |
| Configuración `gitleaks.toml` reutilizable | Sí (nativa) | Sí en v1 (compatible); **no en v2** (cambios de CLI, configuración e informes) | Compatible solo en la línea v1 |
| Salida JSON normalizable a Hallazgo/Evidencia | Sí (`gitleaks.json`) | Sí (JSON; el esquema de informe cambia en v2) | Compatible en v1 |
| Versión fijada por digest, nunca tag flotante | Sí | Sí (binario firmado / imagen por digest) | Compatible |
| Doble técnica con Trivy (secret) | Sí, es la pareja actual (BD-16/17/18) | Sí, la pareja se mantiene; hay que re-validar el cruce porque las reglas cambian (222 → 463) | Requiere re-validación |

### 6.1 Riesgos específicos de Betterleaks para Zayd-A

1. **La trampa del flag `-v` en v2.** En Gitleaks y en Betterleaks v1, `-v` significa *verbose*. En Betterleaks v2, `-v` significa *validate*: un script antiguo que pase `-v` enviaría **todos los secretos encontrados a sus proveedores para comprobarlos**. Es un riesgo operativo real, documentado por el propio proyecto y por Open Source Drop. Si alguna vez se adopta v2, hay que auditar cada invocación y prohibir `-v` en la configuración del ejecutor.
2. **La validación en vivo contradice el diseño.** `13-…` §3.5 y §7 prohíben las llamadas de red para validar secretos. La validación de Betterleaks hace peticiones HTTP directas a cada proveedor. Activarla exigiría una autorización expresa aparte, una revisión SSRF (control 01) y una ampliación de la allow-list (control 02). **Recomendación: prohibida en Zayd-A.**
3. **Las fuentes de red contradicen el diseño.** `01-…` §6 y `13-…` §7 prohíben que el motor contacte con servicios externos salvo orígenes de firmas. Los subcomandos `github`, `gitlab`, `hf`, `s3` y `url` son fuentes de red. **Recomendación: prohibidos en Zayd-A; solo `git`, `filesystem` y `stdin`.**
4. **Cambio de reglas (222 → 463).** Adoptar Betterleaks cambia el detector de referencia de BD-16/17/18 y la línea base de falsos positivos del laboratorio. Habría que re-mediar la doble técnica con Trivy y re-registrar los falsos positivos conocidos. Es un coste de migración, no un impedimento.
5. **Dependencia de un solo patrocinador.** Aikido emplea al mantenedor principal. Si Aikido cambia de estrategia, el proyecto pierde su motor. Gitleaks, congelado, no depende de nadie para seguir funcionando como está.

---

## 7. Facilidad de actualización

| Aspecto | Gitleaks | Betterleaks |
|---|---|---|
| Instalación | Binario único; Homebrew, Docker, releases firmados | Binario único; Homebrew (`brew install betterleaks`), Docker (`ghcr.io/betterleaks/betterleaks:v1`), `go install`, binarios firmados |
| Actualización de reglas | **Congelada:** sin reglas nuevas desde may 2026 (solo parches de seguridad) | Activa: las reglas crecen con el proyecto; 463 reglas en v1.9.0 |
| Migración v1 → v2 | No aplica | **Con ruptura:** cambios de CLI, configuración, informes y SDK; guía de migración oficial; la rama `main` es v2 y el mantenimiento de v1 vive en `v1.x` |
| Fijación por digest | Posible | Posible (imagen por digest; binarios de release) |
| Riesgo de actualización | Bajo (congelado) | Medio (v2 rompe compatibilidad; hay que fijar la línea v1 por digest y planificar la migración a v2 como proyecto aparte) |

**Lectura:** Betterleaks se actualiza mejor (reglas vivas), pero su migración a v2 es un proyecto con ruptura. La recomendación es fijar la línea v1 si se evalúa, y tratar v2 como una adopción futura separada.

---

## 8. Recomendación

**No sustituir Gitleaks por Betterleaks en esta fase.**

### 8.1 Justificación

1. **Sin ventaja demostrada.** Las mediciones independientes muestran paridad en detección y, en un caso, más falsos positivos de Betterleaks. La ventaja del proveedor (98,6 % de recall) no está confirmada por terceros sobre el tipo de repositorio que audita Zayd-A.
2. **Gitleaks sigue siendo válido.** Está congelado en funciones, pero recibe parches de seguridad y su versión fijada (v8.30.1) corrige la CVE conocida. El diseño ya declara su límite («sin reglas nuevas») como limitación aceptada (`09-…` §2, `13-…` §3.5).
3. **Tres funciones de Betterleaks chocan con el diseño** (validación en vivo, fuentes de red, revocación) y habría que prohibirlas por política. La ventaja neta, una vez prohibidas, es solo el número de reglas y el filtro BPE.
4. **Coste de migración real.** Cambiar el detector de referencia obliga a re-validar BD-16/17/18, la doble técnica con Trivy y la línea base de falsos positivos, y a re-escribir la documentación que fija Gitleaks v8.30.1 (docs 08, 09, 13 y el laboratorio).
5. **Riesgo de la línea v2.** La migración v1 → v2 rompe CLI, configuración e informes, con la trampa del flag `-v`. Adoptar ahora la v1 para migrar después a la v2 es pagar dos migraciones.

### 8.2 Qué hacer en su lugar (evaluación controlada)

1. **Mantener Gitleaks v8.30.1** como detector de secretos de referencia en el diseño y en el plan. No cambiar ningún documento.
2. **Evaluar Betterleaks v1.9.0 (fijado por digest) en el laboratorio, en solo lectura, durante la preparación de la fase 2 del plan**, con estas condiciones:
   - Solo subcomandos locales (`git`, `filesystem`); prohibidos `github`, `gitlab`, `hf`, `s3`, `url`, `container`, `validate`, `analyze` y `revoke`.
   - Validación desactivada (sin `BETTERLEAKS_VALIDATE=true`, sin `-v` en v2).
   - Sin red: el escaneo se hace sobre la copia forense local, sin salidas.
   - Corpus de medición: la copia forense del laboratorio (52 archivos, HEAD `9c4918c2`) + un corpus de prueba con secretos plantados y con falsos positivos conocidos (fixtures, logins de ejemplo, hashes).
   - Métricas a registrar: secretos encontrados por cada herramienta, falsos positivos, tiempo, y coincidencia con la doble técnica (Trivy secret).
3. **Decidir con datos propios.** Si la evaluación muestra una ventaja clara y reproducible (más secretos reales, menos falsos positivos), se presenta la sustitución al propietario con los datos, la migración documentada y la actualización de los documentos afectados. Sin ventaja clara, se mantiene Gitleaks y se re-evalúa en la siguiente revisión del laboratorio.
4. **Revisar v2 aparte.** Cuando v2 alcance una versión estable consolidada, evaluarla como adopción separada, con auditoría de cada cambio de CLI y la prohibición expresa del flag `-v` en la configuración del ejecutor.

### 8.3 Decisión que queda pendiente del propietario

- Autorizar (o no) la evaluación controlada del punto 8.2. La evaluación es investigación en solo lectura y no sustituye ninguna herramienta.
- Si la evaluación recomienda sustituir, la sustitución misma requiere autorización expresa aparte, con la migración documentada.

---

## 9. Fuentes consultadas (2026-12-04, web pública)

| Fuente | Qué aporta |
|---|---|
| `github.com/betterleaks/betterleaks` (página del repositorio y README, consultados 2026-12-04) | Licencia MIT; 417 commits; 3.214 estrellas; 220 forks; 39 releases; creado 2026-02-03; validación desactivada por defecto; trampa del flag `-v` en v2; subcomandos y fuentes |
| BleepingComputer, «Betterleaks, a new open-source secrets scanner to replace Gitleaks» (2026-03) | Autor, patrocinio de Aikido, Token Efficiency 98,6 % vs 70,4 % |
| Help Net Security, «Betterleaks: Open-source secrets scanner» (2026-03-19) | Sucesor de Gitleaks, reemplazo directo, equipo de 4 mantenedores |
| Aikido, «5 Gitleaks Alternatives for Better Secrets Scanning in 2026» | Comparativa, reglas CEL, 98,6 % de recall, 4 mantenedores |
| Rafter, «Shannon Entropy Wasn't Enough: Why Betterleaks Replaces Gitleaks» | Detalle del filtro BPE, precisión 21,1 % → 57,3 % (afirmación del proveedor) |
| Open Source Drop, «Betterleaks» (actualizado oct 2026) | v1.9.0 estable (29 sep 2026); 463 reglas; v2 en RC; trampa del flag `-v`; sin telemetría |
| stephane-robert.info, «Betterleaks: detect secrets, then check whether they are still active» | v1.9.0; v2 rc.5 (28 oct 2026); fuentes GitHub/GitLab/HF/S3; digest de imagen |
| devtoollab.com, «Best Secret Scanning Tools in 2026, Tested» (sep 2026) | Benchmark independiente: 9/10 y 9/10; Express 0 FP (Gitleaks) frente a 5 FP (Betterleaks 1.8.1); tiempos |
| Skillget / ailinter | Benchmark: 24/24 en ambas; 0 FP en ambas; tiempos 357 ms frente a 2.119 ms |
| Laboratorio LAB-ORACULO-SEG, `02-inventario-herramientas.md` | Gitleaks v8.30.1 (21 mar 2026), CVE-2026-63728, «solo parches de seguridad» |

---

*Fin de la evaluación. Solo investigación y documentación. Sin instalación, sin ejecución, sin sustitución.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
