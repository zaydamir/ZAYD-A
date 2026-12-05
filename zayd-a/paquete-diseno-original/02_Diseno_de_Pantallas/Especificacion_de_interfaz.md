# Zayd-A — Especificación de interfaz

## 1. Inicio / Dashboard
- Barra lateral con logo, nombre y navegación.
- Encabezado “Zayd-A” y lema “Explora. Prueba. Protege.”
- Tarjetas de resumen: laboratorios disponibles, sesiones de demostración, pruebas completadas y duración.
- Panel central para seleccionar un escenario de laboratorio ficticio.
- Mariposa tecnológica grande como elemento visual de marca.
- Botón protagonista: **ATACAR**. En el prototipo inicia únicamente una simulación visual con datos ficticios.
- Indicador visible: “Modo laboratorio simulado”.

## 2. Ataques / Escenarios
Presentar escenarios educativos preconfigurados y no operativos:
- Simulación de autenticación débil.
- Comparación de políticas de contraseñas.
- Demostración de bloqueo por intentos fallidos.
- Prueba de resistencia con conjunto de datos sintético.
Cada escenario explica el objetivo educativo, el alcance local y el resultado esperado. No incluir campos para dominios, IP públicas, servicios de terceros o credenciales reales.

## 3. Configuración
Controles visuales para una simulación:
- Escenario de demostración.
- Conjunto de datos ficticio.
- Intensidad de simulación (baja / media / alta).
- Duración de la animación.
- Activar/desactivar registros ficticios.
- Restablecer demostración.
No presentar parámetros de ejecución reales de fuerza bruta ni instrucciones para optimizar ataques.

## 4. Ejecución / Progreso
- Anillo de progreso animado.
- Estado: Preparando / En simulación / Pausada / Finalizada.
- Contadores ficticios claramente identificados como simulados.
- Gráfica de actividad ilustrativa.
- Botones: “Pausar simulación”, “Reanudar” y “Detener”.
- No mostrar contraseñas reales ni secretos recuperados.

## 5. Resultados
- Resumen del escenario.
- Hallazgos educativos, por ejemplo: “La política permite contraseñas débiles”.
- Recomendaciones defensivas: MFA, límites de intentos, bloqueo temporal, contraseñas robustas y monitoreo.
- Exportación visual de un informe de demostración.
- No mostrar credenciales utilizables.

## 6. Terminal / Registro
- Consola con eventos simulados y marcas de tiempo ficticias.
- Etiqueta persistente “LOGS DE DEMOSTRACIÓN”.
- Botón para limpiar registros.
- Mensajes didácticos, no comandos de ataque ni instrucciones de acceso.

## 7. Historial
- Lista de simulaciones anteriores, fecha, escenario, estado y resumen.
- Datos locales de ejemplo; sin conexión a objetivos externos.

## 8. Acerca de
- Nombre y versión visual.
- Propósito académico.
- Aviso: “Herramienta educativa para laboratorios autorizados. Las demostraciones usan datos ficticios”.

## Componentes compartidos
- Sidebar colapsable.
- Barra superior con estado del laboratorio.
- Tarjetas con borde azul fino.
- Botones primarios azules; secundarios oscuros.
- Modales de confirmación antes de detener o reiniciar una simulación.
- Estados vacíos, carga, error y éxito.
- Diseño responsive: escritorio, tablet y móvil.

## Flujo de demostración
Inicio → elegir escenario local → revisar configuración simulada → pulsar ATACAR → ver progreso ficticio → consultar resultados defensivos → guardar informe.
