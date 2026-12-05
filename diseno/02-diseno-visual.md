# 02 — Diseño visual de Zayd-A

**Proyecto:** Zayd-A — Laboratorio de ciberseguridad Red Team / Blue Team
**Fecha de diseño:** 2026-12-04
**Estado:** DISEÑO — Sin implementación. Sin maqueta (la maqueta navegable la hace otro agente).
**Base:** identidad derivada del laboratorio LAB-ORACULO-SEG y de los tokens de diseño de Zayd-A.

> **Regla de ejemplos.** Todo ejemplo de hallazgo, dato o evidencia en este documento es ficticio y va marcado como EJEMPLO o DEMO-SIMULADO.

---

## 1. Identidad: centro profesional de operaciones de ciberseguridad

**Nombre exacto:** Zayd-A. **Lema:** «Explora. Prueba. Protege.». **Símbolo:** mariposa tecnológica — alas geométricas y angulares con nervaduras de circuitos, en azul eléctrico `#087BFF` con detalles cian `#00D9FF` y azul hielo `#A8E8FF`. No se usa hidra, corona ni calavera; el rojo nunca es color principal (solo error).

Zayd-A se ve y se siente como un centro de operaciones de seguridad (SOC) profesional:

- **Serio y técnico, no decorativo.** La interfaz es una herramienta de trabajo: la información manda, la decoración sobra.
- **Oscuro por defecto.** El tema oscuro es el predeterminado y el único tema de la primera versión; no hay modo claro en el diseño inicial.
- **Densidad controlada.** Mucha información por pantalla, pero con jerarquía clara: lo crítico se ve primero, el detalle está a un clic.
- **Datos, no adornos.** Los números, los hashes y los identificadores se muestran en monoespaciada; el texto narrativo, en tipografía de sistema.
- **Honestidad visual.** Lo que es ejemplo o simulación se ve como ejemplo o simulación: el rótulo DEMO-SIMULADO es siempre visible y no se puede ocultar.

---

## 2. Paleta exacta (tokens de diseño)

Los 10 tokens de la guía de marca Zayd-A (DC-03):

| Token | Valor | Uso |
|---|---|---|
| Fondo | `#030712` | Fondo principal de la aplicación y de las páginas |
| Panel | `#071426` | Fondo de tarjetas, paneles, modales y barras laterales |
| Azul eléctrico | `#087BFF` | Acciones primarias: botón ATACAR, botones primarios, estados activos |
| Cian luminoso | `#00D9FF` | Enlaces, navegación activa, focos, gráficos de acento |
| Azul hielo | `#A8E8FF` | Resaltes, texto de énfasis, detalles luminosos de la mariposa |
| Texto | `#EAF5FF` | Texto principal, títulos, valores |
| Texto tenue | `#91A8C0` | Texto secundario, etiquetas, metadatos, ayudas |
| Verde correcto | `#20D69A` | Estado protegido / seguro / correcto / éxito |
| Ámbar advertencia | `#FFB547` | Advertencia / riesgo medio / atención requerida |
| Rojo error | `#FF5268` | Crítico / error / peligro / acción destructiva |

Tonos derivados (no son tokens de marca; se documentan para no inventarlos en cada documento):

| Tono | Valor | Uso |
|---|---|---|
| Borde | `#0E2A44` | Bordes de tarjetas, separadores, líneas de tablas, contornos de inputs (derivado de `#071426` hacia cian) |
| Hover de fila | `#0D1C2E` | Fondo de fila al pasar el puntero (panel aclarado) |
| Rojo claro | `#FF9AA8` | Texto rojo claro sobre panel, p. ej. badge de gravedad Alta (derivado de `#FF5268`) |

### 2.1 Uso de cada color

| Color | Se usa para | No se usa para |
|---|---|---|
| `#030712` fondo | Fondo de página y de áreas de trabajo | Texto ni elementos interactivos |
| `#071426` panel | Tarjetas, paneles, tablas, menús, modales | Fondo de página (sería demasiado claro) |
| `#087BFF` azul eléctrico | Botón ATACAR, botones primarios, estados activos | Estados de gravedad (nunca sustituye a verde/ámbar/rojo) |
| `#00D9FF` cian | Enlaces, navegación activa, foco, gráficos de acento | Botones primarios (son azul eléctrico) ni estados de gravedad |
| `#A8E8FF` azul hielo | Resaltes y texto de énfasis, detalles de la mariposa | Fondos grandes ni texto de cuerpo |
| `#0E2A44` borde (derivado) | Bordes, divisores, contornos de inputs | Texto (contraste insuficiente) |
| `#EAF5FF` texto | Títulos, valores, contenido principal | Fondos |
| `#91A8C0` tenue | Etiquetas, fechas, metadatos, texto de ayuda | Información crítica (pierde jerarquía) |
| `#20D69A` verde | Protegido, éxito, hallazgo resuelto, autorización vigente, motor en línea | Texto largo ni fondos grandes |
| `#FFB547` ámbar | Advertencia, gravedad media, autorización por vencer, trabajo en espera | Texto sobre fondo claro (no existe en este tema) |
| `#FF5268` rojo | Crítico, error, hallazgo crítico, autorización denegada o revocada, borrar | Elementos neutros ni enlaces |

### 2.2 Reglas de color

1. **La gravedad siempre usa su color:** crítica = rojo, alta = rojo, media = ámbar, baja = tenue, informativa = cian. Nunca se indica gravedad solo con color: siempre va acompañada de texto (la etiqueta dice "Crítica", "Alta", etc.).
2. **El azul eléctrico es el color de la acción primaria; el cian es el acento de interacción.** El botón ATACAR y los botones primarios son azul eléctrico `#087BFF` con texto `#EAF5FF`; los enlaces, la navegación activa y el foco son cian `#00D9FF`. Ningún otro color compite con ellos.
3. **El verde significa "protegido", no "bueno en general".** No se usa verde para confirmar acciones neutras; para eso está el azul eléctrico.
4. **Sin gradientes decorativos.** Los fondos son planos; el único degradado permitido es el de las barras de progreso o gráficos de datos, y siempre dentro de la paleta. Se permiten resplandores azules localizados (marca Zayd-A), sin que toda la pantalla brille.
5. **El rojo de acción destructiva** (borrar, revocar) siempre va acompañado de confirmación.

---

## 3. Tipografía

### 3.1 Familias

| Uso | Familia |
|---|---|
| Texto general, títulos, etiquetas | Tipografía de sistema: `-apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif` |
| Datos, hashes, identificadores, rutas, salidas de herramientas, código | Monoespaciada: `ui-monospace, "SF Mono", "Cascadia Code", "JetBrains Mono", Menlo, Consolas, monospace` |

### 3.2 Jerarquía y tamaños

| Elemento | Tamaño | Peso | Color |
|---|---|---|---|
| Título de página (H1) | 24 px | 700 | `#EAF5FF` |
| Título de sección (H2) | 18 px | 600 | `#EAF5FF` |
| Título de tarjeta (H3) | 15 px | 600 | `#EAF5FF` |
| Texto de cuerpo | 14 px | 400 | `#EAF5FF` |
| Texto secundario / etiqueta | 12 px | 400 | `#91A8C0` |
| Dato monoespaciado (hash, ID, ruta) | 13 px | 400 | `#EAF5FF` en monoespaciada |
| Badge de gravedad | 11 px | 600 | Blanco sobre color de gravedad, o color de gravedad sobre fondo de panel |
| Número grande (KPI) | 32 px | 700 | `#EAF5FF` o color de estado |
| Texto de tabla | 13 px | 400 | `#EAF5FF` |

### 3.3 Reglas tipográficas

- Altura de línea: 1.5 para cuerpo, 1.25 para títulos.
- Los hashes SHA-256 y los identificadores siempre se muestran en monoespaciada y, cuando son largos, se truncan en el medio (`a1b2c3…9f8e7d`) con opción de copiar el valor completo.
- Los números de KPI nunca usan formato decorativo: cifras exactas, sin redondeos engañosos.
- Máximo 2 familias tipográficas en toda la plataforma: sistema y monoespaciada.

---

## 4. Componentes visuales

### 4.1 Tarjetas

- Fondo `#071426`, borde `1px #0E2A44`, radio de esquina 8 px.
- Título en H3 arriba, contenido debajo, acción (si la hay) abajo a la derecha.
- Variantes: tarjeta de KPI (número grande + etiqueta + variación), tarjeta de estado (con borde izquierdo de 3 px en color de estado), tarjeta de hallazgo (con badge de gravedad).

### 4.2 Tablas

- Cabecera: texto tenue 12 px en mayúsculas, fondo de panel, borde inferior `#0E2A44`.
- Filas: 13 px, separadas por borde inferior `#0E2A44`; al pasar el puntero, fondo ligeramente más claro (`#0D1C2E`, derivado del panel).
- Primera columna: identificador o nombre; última columna: acciones.
- Las tablas largas usan paginación o desplazamiento vertical con cabecera fija.
- En móvil, las tablas se convierten en listas de tarjetas (ver §7).

### 4.3 Badges de gravedad

| Gravedad | Fondo | Texto |
|---|---|---|
| Crítica | `#FF5268` | Blanco `#FFFFFF` |
| Alta | `#FF5268` con 20 % de opacidad sobre panel | `#FF9AA8` (derivado del rojo) |
| Media | `#FFB547` | Negro `#111827` |
| Baja | `#0E2A44` | `#91A8C0` |
| Informativa | `#00D9FF` con 20 % de opacidad | `#00D9FF` |

- El badge siempre lleva el texto de la gravedad ("Crítica", "Alta", "Media", "Baja", "Informativa"); nunca es solo un punto de color.
- Los badges de estado usan el mismo sistema: `VIGENTE` (verde), `PENDIENTE` (ámbar), `DENEGADA`/`REVOCADA` (rojo), `EXPIRADA` (tenue), `COMPLETADO` (verde), `EN EJECUCIÓN` (cian), `FALLIDO` (rojo).

### 4.4 Barras

- **Barra de progreso de trabajo:** fondo `#0E2A44`, relleno cian `#00D9FF`; al completarse, verde `#20D69A`; si falla, rojo `#FF5268`.
- **Barra de distribución de gravedad:** segmentos apilados en rojo, ámbar, tenue y verde, con leyenda y cifras.
- **Barra de uso de recursos:** relleno verde hasta 70 %, ámbar de 70 % a 90 %, rojo por encima de 90 %.

### 4.5 Registros en tiempo real

- Lista de eventos con marca de tiempo en monoespaciada, nivel (INFO / ADVERTENCIA / ERROR) con color, y mensaje.
- Los eventos nuevos aparecen arriba; la lista tiene desplazamiento y pausa automática al hacer scroll hacia arriba.
- Cada entrada de registro de auditoría muestra: fecha/hora, usuario, acción, objeto, resultado.

### 4.6 Gráficos

- Gráficos de líneas y barras en cian `#00D9FF` para la serie principal; verde, ámbar y rojo solo para series de estado o gravedad.
- Fondo transparente sobre el panel; ejes y rejilla en `#0E2A44`; etiquetas en `#91A8C0`.
- Sin gráficos 3D, sin efectos de sombra, sin animaciones decorativas.
- Todo gráfico lleva su cifra exacta al lado o al pasar el puntero; el gráfico nunca es la única fuente del dato.

### 4.7 Formularios y controles

- Inputs: fondo `#030712`, borde `#0E2A44`, texto `#EAF5FF`, radio 6 px; al enfocar, borde cian `#00D9FF` y anillo de foco visible.
- Botón primario: fondo azul eléctrico `#087BFF`, texto `#EAF5FF`, peso 600.
- Botón secundario: fondo transparente, borde `#0E2A44`, texto `#EAF5FF`.
- Botón destructivo: fondo rojo `#FF5268`, texto blanco; siempre con confirmación.
- Interruptores y selectores siguen la misma paleta; el estado activo es azul eléctrico.

### 4.8 Modales y confirmaciones

- Fondo de panel `#071426` con borde `#0E2A44`, sombra pronunciada, fondo exterior oscurecido.
- Toda acción destructiva o de aprobación muestra un modal de confirmación con el alcance exacto de lo que se va a hacer.

---

## 5. Reglas de estados: real vs DEMO-SIMULADO vs pendiente

Esta es la regla visual más importante de la plataforma: **el usuario siempre debe saber si lo que ve es real, de ejemplo o está pendiente.**

### 5.1 Rótulo DEMO-SIMULADO

| Regla | Detalle |
|---|---|
| Siempre visible | Todo dato de ejemplo o simulado lleva el rótulo `DEMO-SIMULADO` en un badge visible, en la parte superior de la tarjeta, la tabla o la pantalla que lo contiene |
| No se puede ocultar | No existe ningún ajuste, rol ni modo que oculte el rótulo; forma parte del componente |
| Estilo del rótulo | Badge con borde ámbar `#FFB547`, texto ámbar `#FFB547`, fondo transparente, texto en mayúsculas: `DEMO-SIMULADO` |
| Alcance | El rótulo cubre el bloque completo que es simulado; si una pantalla mezcla datos reales y simulados, cada bloque lleva su propio rótulo |
| Datos reales | Los datos reales (procedentes de una auditoría autorizada y ejecutada) nunca llevan el rótulo DEMO-SIMULADO |

### 5.2 Estados de los objetos

| Estado | Representación |
|---|---|
| Real / verificado | Sin rótulo especial; el dato muestra su fuente (herramienta, versión, fecha) |
| DEMO-SIMULADO | Badge ámbar `DEMO-SIMULADO` siempre visible |
| Pendiente | Badge tenue `PENDIENTE`, texto `#91A8C0`; el contenido muestra "Sin datos todavía" |
| En curso | Badge cian `EN CURSO` con barra de progreso |
| No verificado | Badge tenue `NO VERIFICADO`; nunca se muestra como limpio ni como seguro |
| Error / fallido | Badge rojo `ERROR` o `FALLIDO`, con el motivo visible |

### 5.3 Ejemplo (EJEMPLO / DEMO)

Una tarjeta de hallazgo de ejemplo se ve así (contenido ficticio):

> **Badge:** `DEMO-SIMULADO`
> **Título:** Hallazgo EJEMPLO — Posible secreto en historial Git (ficticio)
> **Gravedad:** Alta · **Confianza:** Media (EJEMPLO)
> **Evidencia:** `EVID-EJEMPLO-001` · SHA-256: `a1b2c3…9f8e7d` (ficticio)

---

## 6. Diseño de pantallas (principios comunes)

- **Cabecera de página:** título H1, subtítulo tenue con el contexto (auditoría, activo, fecha), acciones principales a la derecha.
- **Navegación persistente:** barra lateral en escritorio, menú inferior o hamburguesa en móvil (ver `03-navegacion-pantallas.md`).
- **Contenido en rejilla:** 12 columnas en escritorio, 8 en tableta, 4 en móvil; las tarjetas de KPI ocupan 3 columnas en escritorio y toda la anchura en móvil.
- **Estados vacíos:** cuando no hay datos, la pantalla lo dice ("No hay auditorías todavía") con la acción para crear la primera; nunca se muestra una pantalla vacía sin explicación.
- **Carga y errores:** indicador de carga con texto ("Cargando trabajos…"); los errores muestran el motivo y la acción para reintentar.

---

## 7. Responsive y navegación adaptativa

| Tamaño | Ancho | Navegación | Disposición |
|---|---|---|---|
| Móvil (iPhone/Android) | < 640 px | Menú inferior con 5 destinos principales + hamburguesa para el resto | Una columna; KPI apilados; tablas convertidas en tarjetas |
| Tableta | 640–1024 px | Barra lateral colapsable o menú inferior | Dos columnas; tablas con desplazamiento horizontal |
| Escritorio | 1024–1440 px | Barra lateral fija | Rejilla de 12 columnas; tablas completas |
| Pantalla grande | > 1440 px | Barra lateral fija | Contenido centrado con ancho máximo de 1440 px; más columnas de KPI por fila |

### 7.1 Reglas responsive

- El diseño es móvil primero: se diseña para la pantalla pequeña y se amplía, no al revés.
- Nada se oculta en móvil por ser "secundario": si una acción existe en escritorio, existe en móvil (aunque esté en otro lugar del menú).
- Las tablas en móvil se convierten en tarjetas apiladas con etiqueta y valor por fila.
- Los gráficos se redimensionan; en móvil muestran menos puntos y la cifra exacta al lado.
- Los modales en móvil ocupan casi toda la pantalla.

---

## 8. Accesibilidad

| Requisito | Regla |
|---|---|
| Contraste | Texto `#EAF5FF` sobre `#030712` y `#071426` supera el contraste AA; el texto tenue `#91A8C0` solo se usa para contenido secundario, nunca para información crítica |
| Color no es el único canal | La gravedad y el estado siempre se indican con texto además de color (badges con etiqueta) |
| Focos | Todo elemento interactivo tiene un foco visible: anillo cian `#00D9FF` de 2 px; el foco nunca se elimina |
| Tamaño táctil | Los botones y enlaces táctiles tienen al menos 44 × 44 px en móvil |
| Teclado | Toda la navegación y las acciones principales funcionan con teclado; el orden de tabulación sigue el orden visual |
| Texto | Tamaño mínimo de cuerpo 14 px; el usuario puede ampliar el texto sin romper la disposición |
| Movimiento | Sin animaciones automáticas ni parpadeos; las transiciones son breves (≤ 200 ms) y opcionales |
| Etiquetas | Cada input tiene su etiqueta visible; los iconos que actúan como botón llevan texto alternativo |

---

## 9. Decisiones de diseño (resumen)

1. **Tema oscuro único y predeterminado**, con los 10 tokens exactos de Zayd-A aplicados igual en todos los documentos y en la maqueta.
2. **El azul eléctrico es el color de la acción primaria (botón ATACAR) y el cian el acento de interacción**; verde, ámbar y rojo quedan reservados a estados y gravedad. La mariposa tecnológica y el lema «Explora. Prueba. Protege.» identifican el producto en la cabecera y en Acerca de.
3. **Dos familias tipográficas:** sistema para texto, monoespaciada para datos, hashes e identificadores.
4. **El rótulo DEMO-SIMULADO es siempre visible** y no se puede ocultar; los datos reales nunca lo llevan.
5. **La gravedad y el estado siempre llevan texto además de color** (accesibilidad).
6. **Móvil primero:** una columna y menú inferior en teléfono; barra lateral en escritorio; nada se pierde al cambiar de tamaño.
7. **Sin decoración gratuita:** fondos planos, sin gradientes decorativos, sin gráficos 3D, sin animaciones automáticas.

---

---

## Correcciones aplicadas (Fase 0, 2026-12-04)

- F0-H12 — Texto de insignia unificado a `DEMO-SIMULADO` en §1, §5.1, §5.2, §5.3 y §9 (antes `DEMO / SIMULADO` en el texto del badge; el texto único es el que exige `04-diseno-dashboard.md` §3).

*Documento de diseño. Sin implementación. Los tokens de este documento son los mismos en los 5 documentos de Zayd-A.*

---

## Nota DC-03 — Rebrand a Zayd-A (2026-12-04)

- Nombre del proyecto: **Zayd-A** (antes SENTINEL PRO); lema «Explora. Prueba. Protege.»; símbolo mariposa tecnológica.
- Paleta actualizada a la identidad Zayd-A (fondo `#030712`, paneles `#071426`, azul eléctrico `#087BFF`, cian `#00D9FF`, azul hielo `#A8E8FF`, texto `#EAF5FF`, secundario `#91A8C0`, correcto `#20D69A`, advertencia `#FFB547`, error `#FF5268`).
- Contenido, reglas y controles sin cambios (aprobación en 9 pasos, DC-01, DC-02, roles, marcas REAL / DEMO-SIMULADO / PENDIENTE).
