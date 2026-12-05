"""Esquema SQLite de SENTINEL PRO — Fase 1.

Cubre las entidades del modelo de datos (doc 12) que la Fase 1 implementa:
Rol, Usuario, Sesión (+ token de sesión aparte, con hash), Activo,
Solicitud (APR), Autorización (AUT), Auditoría (AUD), Trabajo/Prueba,
Registro de auditoría (append-only con hash encadenado), Lista A y el
interruptor de emergencia. Hallazgo, Evidencia, Incidente, Motor e Informe
existen como tablas con sus campos del doc 12 pero SIN lógica de negocio:
son fases posteriores (2 y 6); en esta fase solo se registra su esquema
para que el modelo no se rompa.

El almacenamiento es LOCAL y AISLADO en la carpeta del proyecto
(`data/sentinel.db`). Nada sale de esta carpeta.
"""
from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path

SCHEMA = """
-- Roles fijos (doc 12 §3.8). Sin jerarquías anidadas.
CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    nombre TEXT UNIQUE NOT NULL,
    descripcion TEXT NOT NULL,
    permisos TEXT NOT NULL,          -- JSON: lista de permisos
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usuarios (
    id TEXT PRIMARY KEY,
    nombre TEXT NOT NULL,
    correo TEXT UNIQUE NOT NULL,
    contrasena_hash TEXT NOT NULL,   -- Argon2id + sal; nunca en texto plano
    rol_id TEXT NOT NULL REFERENCES roles(id),
    mfa_activo INTEGER NOT NULL DEFAULT 0,
    mfa_metodo TEXT,                 -- 'TOTP' o NULL
    estado TEXT NOT NULL DEFAULT 'ACTIVO',  -- ACTIVO / BLOQUEADO / INACTIVO
    ultimo_acceso_en TEXT,
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta TEXT,            -- NULL si no hay bloqueo temporal
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Sesión: EXACTAMENTE los 13 campos del control 03 §2 / doc 12 §3.13.
-- El identificador opaco de sesión NO es un campo: vive en sesion_tokens
-- solo como hash SHA-256 (nunca en texto plano).
CREATE TABLE IF NOT EXISTS sesiones (
    id TEXT PRIMARY KEY,
    usuario_id TEXT NOT NULL REFERENCES usuarios(id),
    dispositivo TEXT NOT NULL,
    ip_origen TEXT NOT NULL,
    creada_en TEXT NOT NULL,
    ultima_actividad_en TEXT NOT NULL,
    expira_en TEXT NOT NULL,         -- absoluta: creada_en + 8 h
    mfa_verificado_en TEXT,          -- NULL si no se verificó MFA en la sesión
    metodo_mfa TEXT,                 -- 'TOTP' o NULL
    estado TEXT NOT NULL DEFAULT 'ACTIVA',  -- ACTIVA / EXPIRADA / REVOCADA / CERRADA
    revocada_por TEXT REFERENCES usuarios(id),
    motivo_revocacion TEXT,
    cerrada_en TEXT
);

CREATE TABLE IF NOT EXISTS sesion_tokens (
    token_hash TEXT PRIMARY KEY,     -- SHA-256 del identificador opaco
    sesion_id TEXT NOT NULL REFERENCES sesiones(id),
    creado_en TEXT NOT NULL,
    rotado_en TEXT,                  -- NULL hasta la primera rotación
    valido INTEGER NOT NULL DEFAULT 1
);

-- Activo (doc 12 §3.1 + control 02 §3.3): estado operativo y estado de
-- verificación son dos campos separados.
CREATE TABLE IF NOT EXISTS activos (
    id TEXT PRIMARY KEY,
    nombre TEXT NOT NULL,
    tipo TEXT NOT NULL,              -- SITIO_WEB / REPOSITORIO / BASE_DATOS / SERVICIO / OTRO
    descripcion TEXT NOT NULL DEFAULT '',
    ubicacion TEXT NOT NULL,         -- URL pública o ruta; nunca credenciales
    propietario_id TEXT NOT NULL REFERENCES usuarios(id),
    origen TEXT NOT NULL DEFAULT 'PROPIO',  -- PROPIO / TERCERO (DC-01)
    estado TEXT NOT NULL DEFAULT 'ACTIVO',  -- ACTIVO / INACTIVO
    estado_verificacion TEXT NOT NULL DEFAULT 'SIN_VERIFICAR',
    metodo_verificacion TEXT,        -- V-1 / V-2 / V-3
    evidencia_verificacion_ref TEXT,
    verificado_en TEXT,
    verificacion_caduca_en TEXT,     -- verificado_en + 90 días
    token_verificacion_hash TEXT,    -- hash del token; nunca el valor
    token_verificacion_caduca_en TEXT,  -- token: 7 días, un solo uso
    intentos_fallidos_verificacion INTEGER NOT NULL DEFAULT 0,
    bloqueado_verificacion_hasta TEXT,
    motivo_exclusion TEXT,
    creado_en TEXT NOT NULL,
    creado_por TEXT NOT NULL REFERENCES usuarios(id),
    actualizado_en TEXT NOT NULL,
    eliminado_en TEXT
);

-- Solicitud APR (doc 10 §4; doc 12 §3.14). 9 pasos: paso_actual 1–9.
CREATE TABLE IF NOT EXISTS solicitudes (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,     -- APR-YYYY-NNN
    auditoria_id TEXT REFERENCES auditorias(id),
    activo_id TEXT NOT NULL REFERENCES activos(id),
    solicitada_por TEXT NOT NULL REFERENCES usuarios(id),
    titulo TEXT NOT NULL,
    alcance TEXT NOT NULL,
    pruebas_propuestas TEXT NOT NULL,  -- JSON: lista de pasos de pipeline
    paso_actual INTEGER NOT NULL DEFAULT 1,
    estado TEXT NOT NULL DEFAULT 'PROPUESTA',
    -- PROPUESTA / EN REVISIÓN / APROBADA / RECHAZADA / CANCELADA / EJECUTADA / REVOCADA
    motivo_decision TEXT,
    creada_en TEXT NOT NULL,
    actualizada_en TEXT NOT NULL
);

-- Autorización AUT (doc 12 §3.4). Solo el Propietario aprueba/deniega/revoca.
CREATE TABLE IF NOT EXISTS autorizaciones (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,     -- AUT-YYYY-NNN
    solicitud_id TEXT NOT NULL REFERENCES solicitudes(id),
    auditoria_id TEXT REFERENCES auditorias(id),
    activo_id TEXT NOT NULL REFERENCES activos(id),
    solicitada_por TEXT NOT NULL REFERENCES usuarios(id),
    aprobada_por TEXT REFERENCES usuarios(id),
    aprobada_en TEXT,
    pruebas_permitidas TEXT NOT NULL,  -- JSON
    dominios_autorizados TEXT NOT NULL,  -- JSON: lista B, coincidencia exacta
    ventana_inicio TEXT NOT NULL,
    ventana_fin TEXT NOT NULL,
    paso_actual INTEGER NOT NULL DEFAULT 1,
    estado TEXT NOT NULL DEFAULT 'BORRADOR',
    -- BORRADOR / PENDIENTE / VIGENTE / DENEGADA / REVOCADA / EXPIRADA / CONSUMIDA
    motivo_decision TEXT,
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auditorias (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,     -- AUD-YYYY-NNN
    activo_id TEXT NOT NULL REFERENCES activos(id),
    solicitada_por TEXT NOT NULL REFERENCES usuarios(id),
    autorizacion_id TEXT REFERENCES autorizaciones(id),
    titulo TEXT NOT NULL,
    alcance TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'BORRADOR',
    -- BORRADOR / PENDIENTE_APROBACION / APROBADA / EN_CURSO / EN_REVISION / CERRADA / CANCELADA
    fecha_solicitud TEXT NOT NULL,
    fecha_inicio TEXT,
    fecha_fin TEXT,
    manifiesto_sha256 TEXT,
    informe_id TEXT REFERENCES informes(id),
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Trabajo / Prueba (doc 12 §3.3; cola doc 01 §3.4).
CREATE TABLE IF NOT EXISTS trabajos (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,     -- TRB-YYYY-NNN
    auditoria_id TEXT NOT NULL REFERENCES auditorias(id),
    autorizacion_id TEXT NOT NULL REFERENCES autorizaciones(id),
    motor TEXT NOT NULL,             -- nombre del motor (en Fase 1: 'esqueleto-demo')
    nombre TEXT NOT NULL,
    paso_pipeline TEXT NOT NULL,     -- INGESTA / INVENTARIO / SECRETOS / ...
    estado TEXT NOT NULL DEFAULT 'PENDIENTE',
    -- PENDIENTE / EN_COLA / EN_EJECUCION / COMPLETADO / FALLIDO / CANCELADO
    entrada_ref TEXT NOT NULL,
    salida_ref TEXT,
    version_motor TEXT NOT NULL,
    iniciada_en TEXT,
    terminada_en TEXT,
    intentos INTEGER NOT NULL DEFAULT 0,
    mensaje_error TEXT,
    demo INTEGER NOT NULL DEFAULT 1,  -- 1 = DEMO-SIMULADO (Fase 1: siempre 1)
    creado_en TEXT NOT NULL
);

-- Registro de auditoría append-only (doc 12 §3.12). hash_encadenado =
-- SHA-256(hash_anterior || contenido canónico). Nunca se edita ni se borra.
CREATE TABLE IF NOT EXISTS registro_auditoria (
    id TEXT PRIMARY KEY,
    seq INTEGER UNIQUE NOT NULL,     -- orden total de la cadena
    fecha_hora TEXT NOT NULL,
    usuario_id TEXT REFERENCES usuarios(id),
    accion TEXT NOT NULL,
    objeto_tipo TEXT NOT NULL,
    objeto_id TEXT,
    resultado TEXT NOT NULL,         -- EXITO / FALLO / DENEGADO
    origen TEXT NOT NULL,
    sesion_id TEXT REFERENCES sesiones(id),
    detalle TEXT NOT NULL DEFAULT '',
    hash_anterior TEXT NOT NULL,
    hash_encadenado TEXT NOT NULL
);

-- Lista A global de orígenes (control 02 §2.1). Solo el Propietario cambia.
CREATE TABLE IF NOT EXISTS lista_a (
    id TEXT PRIMARY KEY,
    origen TEXT UNIQUE NOT NULL,     -- identificador de origen (no URL viva)
    descripcion TEXT NOT NULL,
    activo INTEGER NOT NULL DEFAULT 1,
    creado_por TEXT NOT NULL REFERENCES usuarios(id),
    motivo TEXT NOT NULL,
    creado_en TEXT NOT NULL
);

-- Registro de Autorización de terceros (DC-01, 2026-12-04; doc 12 §3.15).
-- Distinto de la Autorización interna (AUT-XXX): este es la autorización
-- del titular del activo de tercero. Sin registro válido y vigente, no hay
-- pruebas activas contra un activo TERCERO.
CREATE TABLE IF NOT EXISTS registros_autorizacion (
    id TEXT PRIMARY KEY,
    activo_id TEXT NOT NULL REFERENCES activos(id),
    autorizador_nombre TEXT NOT NULL,
    relacion TEXT NOT NULL,          -- DUENO / ADMIN / PROFESOR
    contacto TEXT,                   -- correo o teléfono si lo hay; nunca credenciales
    alcance TEXT NOT NULL,           -- qué pruebas se permiten
    fecha_autorizacion TEXT NOT NULL,
    fecha_vencimiento TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'VIGENTE',  -- VIGENTE / EXPIRADA / REVOCADA
    creado_por TEXT NOT NULL REFERENCES usuarios(id),
    hash TEXT NOT NULL,              -- SHA-256 del contenido canónico
    creado_en TEXT NOT NULL
);

-- Interruptor de emergencia (doc 10 §7; doc 14 1.15): sin reanudación.
-- Una fila por activación; activado una vez, no se desactiva en la misma
-- solicitud: solo se registra una nueva normalidad con otra autorización.
CREATE TABLE IF NOT EXISTS interruptor_emergencia (
    id TEXT PRIMARY KEY,
    activado_por TEXT NOT NULL REFERENCES usuarios(id),
    activado_en TEXT NOT NULL,
    motivo TEXT NOT NULL,
    solicitudes_revocadas INTEGER NOT NULL DEFAULT 0,
    trabajos_cancelados INTEGER NOT NULL DEFAULT 0
);

-- Tablas de fases posteriores: esquema presente, sin lógica de negocio.
-- Fase 2 (Blue Team): campos completos del doc 12 §3.5, §3.6, §3.9, §3.10
-- + tablas de apoyo (unión incidente↔hallazgo, notas/cronología,
-- línea de tiempo, cuarentena, inventario base, secretos, falsos positivos).
CREATE TABLE IF NOT EXISTS hallazgos (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- HAL-YYYY-NNN
    auditoria_id TEXT,
    prueba_id TEXT,
    tipo TEXT,                       -- SECRETO_EXPUESTO / WEBSHELL / BACKDOOR /
                                     -- CODIGO_SOSPECHOSO / DEPENDENCIA_VULNERABLE /
                                     -- MISCONFIGURACION / ACCESO_NO_AUTORIZADO /
                                     -- ARCHIVO_MODIFICADO / OTRO
    matriz_id TEXT,                  -- BD-XX cuando el tipo es puerta trasera
    titulo TEXT,
    descripcion TEXT,
    gravedad TEXT,                   -- CRITICA / ALTA / MEDIA / BAJA / INFORMATIVA
    confianza TEXT,                  -- ALTA / MEDIA / BAJA
    explotabilidad TEXT,
    impacto TEXT,
    estado TEXT,                     -- SOSPECHOSO / EN_REVISION / CONFIRMADO /
                                     -- FALSO_POSITIVO / NO_CONCLUYENTE / RESUELTO
    segunda_tecnica TEXT,            -- obligatoria para CONFIRMADO
    contexto_descartado TEXT,        -- por qué no es build / ejemplo / test
    solucion_recomendada TEXT,
    resuelto_en TEXT,
    resuelto_por TEXT,
    creado_en TEXT,
    actualizado_en TEXT
);
CREATE TABLE IF NOT EXISTS evidencias (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- EVID-NNN
    hallazgo_id TEXT,
    archivo TEXT,                    -- ruta relativa dentro de la copia auditada
    lineas TEXT,                     -- '12' o '12-18'
    sha256_archivo TEXT,             -- obligatorio: sin hash no hay evidencia válida
    "commit" TEXT,                    -- hash + fecha + autor, si procede
    fragmento TEXT,                  -- redactado si contiene un secreto
    salida_herramienta_ref TEXT,     -- ruta de la salida en 01-analisis/
    herramienta TEXT,
    version_herramienta TEXT,
    regla_firma TEXT,
    manifiesto_ref TEXT,
    cuarentena_ref TEXT,             -- ruta en 02-cuarentena/ si se aisló
    custodiado_por TEXT,
    creado_en TEXT
);
CREATE TABLE IF NOT EXISTS incidentes (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- INC-YYYY-NNN
    titulo TEXT,
    descripcion TEXT,
    gravedad TEXT,                   -- CRITICA / ALTA / MEDIA / BAJA
    estado TEXT,                     -- ABIERTO / INVESTIGANDO / CONTENIDO /
                                     -- RESUELTO / FALSO_POSITIVO (doc 08 §7)
    activo_id TEXT,
    responsable_id TEXT,
    origen TEXT,                     -- ALERTA / HALLAZGO / MANUAL
    fecha_apertura TEXT,
    fecha_cierre TEXT,
    resolucion TEXT,
    creado_en TEXT,
    actualizado_en TEXT
);
CREATE TABLE IF NOT EXISTS motores (
    id TEXT PRIMARY KEY,
    nombre TEXT UNIQUE,              -- YARA-X, ClamAV, Semgrep, Gitleaks, Trivy, Wazuh
    categoria TEXT,                  -- FIRMAS / MALWARE / SAST / SECRETOS / DEPENDENCIAS / SIEM
    version_fijada TEXT,
    digest_sha TEXT,
    estado TEXT,                     -- EN_LINEA / FUERA_DE_LINEA / DESACTIVADO
    ultima_actualizacion_firmas TEXT,
    origen_actualizacion TEXT,
    configuracion TEXT,              -- JSON
    creado_en TEXT,
    actualizado_en TEXT
);
CREATE TABLE IF NOT EXISTS informes (
    id TEXT PRIMARY KEY, codigo TEXT UNIQUE, auditoria_id TEXT,
    titulo TEXT, estado TEXT, contenido_ref TEXT, generado_por TEXT,
    generado_en TEXT, exportaciones INTEGER NOT NULL DEFAULT 0
);

-- Unión incidente ↔ hallazgo (doc 12 §3.9: un incidente agrupa varios
-- hallazgos; un hallazgo puede estar en varios incidentes).
CREATE TABLE IF NOT EXISTS incidente_hallazgo (
    incidente_id TEXT NOT NULL REFERENCES incidentes(id),
    hallazgo_id TEXT NOT NULL REFERENCES hallazgos(id),
    creado_en TEXT NOT NULL,
    PRIMARY KEY (incidente_id, hallazgo_id)
);

-- Notas de cronología de un incidente (doc 12 §3.9). Cada transición de
-- estado deja aquí su fecha, autor y motivo; el registro inmutable guarda
-- además la entrada de auditoría.
CREATE TABLE IF NOT EXISTS incidente_nota (
    id TEXT PRIMARY KEY,
    incidente_id TEXT NOT NULL REFERENCES incidentes(id),
    autor_id TEXT NOT NULL REFERENCES usuarios(id),
    fecha_hora TEXT NOT NULL,
    texto TEXT NOT NULL
);

-- Línea de tiempo de Blue Team (doc 08 §6): eventos de seguridad en orden
-- cronológico descendente, con tipo/color/actor y enlace EVID-/INC-.
CREATE TABLE IF NOT EXISTS timeline (
    id TEXT PRIMARY KEY,
    auditoria_id TEXT,
    tipo TEXT NOT NULL,              -- DETECCION / CONFIRMACION / FALSO_POSITIVO /
                                     -- INCIDENCIA_CREADA / CAMBIO_ESTADO / CORRECCION /
                                     -- INCIDENCIA_CERRADA / ALERTA
    titulo TEXT NOT NULL,
    actor TEXT NOT NULL,             -- herramienta, analista o propietario
    gravedad TEXT,
    hallazgo_codigo TEXT,
    evidencia_codigo TEXT,
    incidente_codigo TEXT,
    creado_en TEXT NOT NULL
);

-- Cuarentena (doc 08 §9): copias aisladas en 02-cuarentena/, sin ejecución.
CREATE TABLE IF NOT EXISTS cuarentena (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- CUA-YYYY-NNN
    hallazgo_id TEXT NOT NULL REFERENCES hallazgos(id),
    evidencia_id TEXT REFERENCES evidencias(id),
    archivo_origen TEXT NOT NULL,    -- ruta relativa en la copia auditada
    archivo_cuarentena TEXT NOT NULL,  -- ruta relativa en 02-cuarentena/
    sha256 TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'EN_CUARENTENA',
                                     -- EN_CUARENTENA / ELIMINADO / RESTAURADO
    fecha_ingreso TEXT NOT NULL,
    autorizado_por TEXT REFERENCES usuarios(id),
    motivo TEXT NOT NULL,
    fecha_salida TEXT,
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Inventario base SHA-256 por activo/copia auditada (doc 08 función 1–2;
-- doc 14 entregable 2.7). La comparación contra esta base detecta archivos
-- nuevos, modificados, eliminados y permisos de ejecución inesperados.
CREATE TABLE IF NOT EXISTS inventario_base (
    id TEXT PRIMARY KEY,
    activo_id TEXT NOT NULL REFERENCES activos(id),
    copia_ref TEXT NOT NULL,         -- referencia a la copia auditada
    ruta_relativa TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    tamano INTEGER NOT NULL DEFAULT 0,
    permisos TEXT NOT NULL DEFAULT '',  -- modo octal, ej. '0o644'
    es_ejecutable INTEGER NOT NULL DEFAULT 0,
    creado_en TEXT NOT NULL,
    UNIQUE (activo_id, copia_ref, ruta_relativa)
);

-- Secretos detectados (doc 12 §3.6 + lab 06 §2): NUNCA el valor; solo tipo,
-- ubicación, muestra redactada, hash del valor y clasificación.
CREATE TABLE IF NOT EXISTS secretos (
    id TEXT PRIMARY KEY,
    hallazgo_id TEXT NOT NULL REFERENCES hallazgos(id),
    tipo_secreto TEXT NOT NULL,      -- API_KEY / TOKEN / PASSWORD / SERVICE_ROLE /
                                     -- PRIVATE_KEY / otro
    archivo TEXT NOT NULL,
    linea TEXT,
    regla TEXT,
    muestra_redactada TEXT NOT NULL,  -- <PRIM>…<ULTI>
    sha256_valor TEXT NOT NULL,      -- hash del valor completo
    estado TEXT NOT NULL DEFAULT 'NO_SE_PUDO_DETERMINAR',
                                     -- VIGENTE / REVOCADO / FALSO_POSITIVO /
                                     -- NO_SE_PUDO_DETERMINAR
    fecha_rotacion TEXT,
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Registro de falsos positivos (lab 06 §3; doc 14 entregable 3.5): lo
-- descartado queda registrado para no re-investigarlo.
CREATE TABLE IF NOT EXISTS falsos_positivos (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- FP-NNN
    herramienta TEXT,
    regla TEXT,
    archivo TEXT,
    motivo TEXT NOT NULL,
    hallazgo_id TEXT REFERENCES hallazgos(id),
    fecha TEXT NOT NULL,
    analista_id TEXT REFERENCES usuarios(id)
);
"""

# Roles con sus permisos (doc 12 §3.8 + doc 10 §9). La matriz vive aquí y
# en rbac.py (misma fuente de verdad: rbac.py la importa de este módulo).
ROLE_PERMISSIONS = {
    "PROPIETARIO": [
        "dashboard.ver", "informe.ver", "informe.exportar",
        "auditoria.crear", "prueba.solicitar", "hallazgo.confirmar",
        "autorizacion.aprobar", "autorizacion.denegar", "autorizacion.revocar",
        "usuario.gestionar", "rol.gestionar", "configuracion.gestionar",
        "motor.configurar", "incidente.gestionar", "registro.ver",
        "activo.registrar", "activo.verificar", "activo.excluir",
        "lista_a.gestionar", "emergencia.activar", "sesion.revocar_cualquiera",
        "autorizacion_tercero.gestionar", "autorizacion_tercero.ver",
        "redteam.solicitar", "redteam.ver",
    ],
    "ADMINISTRADOR": [
        "dashboard.ver", "informe.ver", "informe.exportar",
        "usuario.gestionar", "rol.gestionar", "configuracion.gestionar",
        "motor.configurar", "incidente.gestionar", "registro.ver",
        "activo.registrar", "sesion.revocar_cualquiera",
        "autorizacion_tercero.ver", "redteam.ver",
    ],
    "ANALISTA": [
        "dashboard.ver", "informe.ver", "informe.exportar",
        "auditoria.crear", "prueba.solicitar", "hallazgo.confirmar",
        "incidente.gestionar", "registro.ver_asignado",
        "autorizacion_tercero.ver", "redteam.solicitar", "redteam.ver",
    ],
    "VERIFICADOR": [
        "dashboard.ver", "informe.ver",
        "hallazgo.confirmar", "verificacion.reejecutar",
        "incidente.gestionar", "registro.ver",
        "autorizacion_tercero.ver", "redteam.ver",
    ],
    "LECTOR": [
        "dashboard.ver", "informe.ver", "incidente.ver", "redteam.ver",
    ],
}

ROLE_DESCRIPTIONS = {
    "PROPIETARIO": "Todo, incluida la aprobación de autorizaciones.",
    "ADMINISTRADOR": "Gestionar usuarios, roles, motores y configuración. No aprueba.",
    "ANALISTA": "Crear auditorías, solicitar/lanzar trabajos, redactar evidencias. No aprueba.",
    "VERIFICADOR": "Re-ejecutar verificaciones, revisar evidencias, confirmar/descartar hallazgos. No solicita trabajos nuevos ni aprueba.",
    "LECTOR": "Consultar Dashboard, informes e incidentes. No solicita, no ejecuta, no aprueba, no modifica, no exporta.",
}


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Columnas añadidas por la Fase 2 a tablas que la Fase 1 creó como
# esqueleto. La migración es idempotente: solo añade la columna que falta,
# sin tocar los datos existentes ni los tests de Fase 1.
FASE2_COLUMNS: dict[str, list[tuple[str, str]]] = {
    "hallazgos": [
        ("matriz_id", "TEXT"), ("explotabilidad", "TEXT"), ("impacto", "TEXT"),
        ("contexto_descartado", "TEXT"), ("solucion_recomendada", "TEXT"),
        ("resuelto_en", "TEXT"), ("resuelto_por", "TEXT"),
    ],
    "evidencias": [
        ("lineas", "TEXT"), ("commit", "TEXT"), ("fragmento", "TEXT"),
        ("salida_herramienta_ref", "TEXT"), ("regla_firma", "TEXT"),
        ("cuarentena_ref", "TEXT"), ("custodiado_por", "TEXT"),
    ],
    "incidentes": [
        ("resolucion", "TEXT"), ("actualizado_en", "TEXT"),
    ],
    "motores": [
        ("ultima_actualizacion_firmas", "TEXT"),
        ("origen_actualizacion", "TEXT"),
    ],
}


def migrate_fase2(conn: sqlite3.Connection) -> list[str]:
    """Amplía el esquema de Fase 1 a los campos completos del doc 12.
    Idempotente y segura: solo ALTER TABLE ADD COLUMN de lo que falta."""
    added: list[str] = []
    for table, columns in FASE2_COLUMNS.items():
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns:
            if name not in existing:
                conn.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" {ddl}')
                added.append(f"{table}.{name}")
    conn.commit()
    return added


def migrate_fase3(conn: sqlite3.Connection) -> list[str]:
    """Fase 3 — Backdoor Hunter (doc 09; doc 14 entregables 3.1–3.7).

    Tablas nuevas: escaneos_bh (escaneo BH con sus motores y resumen),
    correcciones (COR ↔ EVID, una por ficha, con verificación independiente)
    y cuarentena_accesos (cadena de custodia de la vista de cuarentena,
    doc 09 §7.2). Columnas nuevas en hallazgos para la ficha BH (§4.1):
    bh_codigo, procedimiento (R-01..R-08), prioridad, fecha_limite,
    estado_verificacion y etiqueta_realidad. Idempotente."""
    conn.executescript(FASE3_SCHEMA)
    added: list[str] = []
    for table, columns in FASE3_COLUMNS.items():
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns:
            if name not in existing:
                conn.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" {ddl}')
                added.append(f"{table}.{name}")
    conn.commit()
    return added


FASE3_SCHEMA = """
-- Escaneo Backdoor Hunter (doc 09 §5): una pasada de detección +
-- clasificación sobre una copia auditada, bajo una autorización vigente.
CREATE TABLE IF NOT EXISTS escaneos_bh (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- ESC-YYYY-NNN
    auditoria_id TEXT NOT NULL REFERENCES auditorias(id),
    activo_id TEXT NOT NULL REFERENCES activos(id),
    autorizacion_id TEXT NOT NULL REFERENCES autorizaciones(id),
    entrada_ref TEXT NOT NULL,       -- ruta de la copia auditada
    dominio TEXT NOT NULL,
    "commit" TEXT,                    -- commit auditado, si procede
    manifiesto_ref TEXT,
    demo INTEGER NOT NULL DEFAULT 1,  -- 1 = DEMO-SIMULADO (fixtures);
                                     -- 0 = ejecución real sobre copia autorizada
    estado TEXT NOT NULL DEFAULT 'EN_CURSO',  -- EN_CURSO / CERRADO
    fecha_inicio TEXT NOT NULL,
    fecha_fin TEXT,
    creado_por TEXT NOT NULL REFERENCES usuarios(id),
    resumen TEXT,                    -- JSON: conteos, motores, trabajos
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Corrección COR ↔ EVID (lab 07 §4; doc 09 §6): una corrección por ficha,
-- con verificación independiente (verificador distinto de quien corrigió).
CREATE TABLE IF NOT EXISTS correcciones (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- COR-YYYY-NNN
    hallazgo_id TEXT NOT NULL REFERENCES hallazgos(id),
    procedimiento TEXT NOT NULL,     -- R-01..R-08
    accion TEXT NOT NULL,            -- qué se hizo, en concreto
    responsable_id TEXT NOT NULL REFERENCES usuarios(id),
    estado TEXT NOT NULL DEFAULT 'PENDIENTE',
                                     -- PENDIENTE / VERIFICADA / RECHAZADA
    fecha TEXT NOT NULL,             -- fecha de la corrección
    verificador_id TEXT REFERENCES usuarios(id),
    fecha_verificacion TEXT,
    tecnica_reescaneo TEXT,          -- técnica que encontró el hallazgo, re-ejecutada
    segunda_tecnica TEXT,            -- técnica independiente de verificación
    detalle_verificacion TEXT,
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Accesos a la vista de cuarentena (doc 09 §7.2): cada consulta queda
-- registrada con fecha y responsable (cadena de custodia).
CREATE TABLE IF NOT EXISTS cuarentena_accesos (
    id TEXT PRIMARY KEY,
    cuarentena_id TEXT NOT NULL REFERENCES cuarentena(id),
    actor_id TEXT NOT NULL REFERENCES usuarios(id),
    fecha TEXT NOT NULL,
    accion TEXT NOT NULL             -- CONSULTA / EXPORTAR
);
"""

FASE3_COLUMNS: dict[str, list[tuple[str, str]]] = {
    "hallazgos": [
        ("bh_codigo", "TEXT"),       # BH-YYYY-NNN (ficha Backdoor Hunter)
        ("procedimiento", "TEXT"),   # R-01..R-08 del laboratorio
        ("prioridad", "TEXT"),       # Inmediato (mismo día) / 48 horas /
                                     # 7 días / 30 días
        ("fecha_limite", "TEXT"),    # plazo máximo de corrección
        ("estado_verificacion", "TEXT"),  # PENDIENTE / VERIFICADO / RECHAZADO
        ("etiqueta_realidad", "TEXT"),    # REAL / DEMO-SIMULADO / PENDIENTE
    ],
}


def migrate_fase4(conn: sqlite3.Connection) -> list[str]:
    """Fase 4 — Red Team controlado (doc 07; doc 14 entregables 4.1–4.6).

    Tablas nuevas: pruebas_rt (prueba Red Team con su categoria del
    catalogo cerrado, trabajo asociado, autorizacion expresa y resumen) y
    ejecuciones_hydra (cada ejecucion controlada de Hydra, DC-02: solo
    booleanos Resiste/No resiste por cuenta de prueba, nunca credenciales).
    Columna nueva en hallazgos: rt_codigo (RT-YYYY-NNN de la prueba que
    genero el hallazgo, como bh_codigo en Fase 3). Idempotente.
    """
    conn.executescript(FASE4_SCHEMA)
    added: list[str] = []
    for table, columns in FASE4_COLUMNS.items():
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns:
            if name not in existing:
                conn.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" {ddl}')
                added.append(f"{table}.{name}")
    conn.commit()
    return added


FASE4_SCHEMA = """
-- Prueba Red Team (doc 07 §7; doc 14 4.1–4.5): una categoria del catalogo
-- cerrado RT-01..RT-11, un trabajo de la cola, una autorizacion vigente.
CREATE TABLE IF NOT EXISTS pruebas_rt (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- RT-YYYY-NNN
    categoria TEXT NOT NULL,         -- RT-01..RT-11 (catalogo cerrado)
    trabajo_id TEXT NOT NULL REFERENCES trabajos(id),
    auditoria_id TEXT NOT NULL REFERENCES auditorias(id),
    activo_id TEXT NOT NULL REFERENCES activos(id),
    autorizacion_id TEXT NOT NULL REFERENCES autorizaciones(id),
    objetivo TEXT NOT NULL,          -- URL local (RT-01..RT-09) o copia (RT-10/11)
    dominio TEXT NOT NULL,           -- dominio autorizado (lista B)
    entrada_ref TEXT NOT NULL,       -- URL o ruta de la copia auditada
    estado TEXT NOT NULL DEFAULT 'EN_COLA',  -- EN_COLA / EN_CURSO /
                                     -- COMPLETADA / FALLIDA / CANCELADA /
                                     -- PAUSADA_ESPERA
    etiqueta_realidad TEXT NOT NULL DEFAULT 'REAL',  -- REAL / DEMO-SIMULADO
    autorizacion_expresa INTEGER NOT NULL DEFAULT 0,  -- 1 = el Propietario
                                     -- autorizo expresamente la categoria
    motivo_expresa TEXT,             -- motivo escrito del Propietario
    resumen TEXT,                    -- JSON: observaciones, hallazgos, evidencia
    creado_por TEXT NOT NULL REFERENCES usuarios(id),
    creado_en TEXT NOT NULL,
    actualizado_en TEXT NOT NULL
);

-- Ejecucion controlada de Hydra (doc 06 §4.8 R6; doc 14 4.6): ligada a
-- una prueba RT-05. Solo booleanos por cuenta de prueba; NUNCA la
-- credencial encontrada, ni un fragmento de ella, ni su hash.
CREATE TABLE IF NOT EXISTS ejecuciones_hydra (
    id TEXT PRIMARY KEY,
    codigo TEXT UNIQUE,              -- HYD-YYYY-NNN
    prueba_rt_id TEXT NOT NULL REFERENCES pruebas_rt(id),
    objetivo TEXT NOT NULL,          -- URL local del endpoint de login
    protocolo TEXT NOT NULL,         -- http-post-form / ssh
    cuentas_prueba TEXT NOT NULL,    -- JSON: identificadores ficticios
    resultados TEXT NOT NULL,        -- JSON: cuenta -> Resiste / No resiste
    intentos_realizados INTEGER NOT NULL,
    intentos_por_minuto INTEGER NOT NULL,
    ritmo_efectivo_por_minuto REAL NOT NULL DEFAULT 0,  -- ritmo medido en
                                     -- regimen permanente (intentos/min),
                                     -- sin la rafaga inicial (V-01)
    duracion_s REAL NOT NULL,
    version_hydra TEXT NOT NULL,     -- version fijada (9.9)
    creado_en TEXT NOT NULL
);
"""

FASE4_COLUMNS: dict[str, list[tuple[str, str]]] = {
    "hallazgos": [
        ("rt_codigo", "TEXT"),       # RT-YYYY-NNN de la prueba que lo genero
    ],
    "ejecuciones_hydra": [
        # V-01: ritmo efectivo medido por ejecucion (se anade a bases
        # existentes; las nuevas ya la traen en FASE4_SCHEMA).
        ("ritmo_efectivo_por_minuto", "REAL NOT NULL DEFAULT 0"),
    ],
}


def init_db(db_path: Path) -> sqlite3.Connection:
    """Crea el esquema y siembra roles + lista A inicial. Idempotente."""
    from datetime import datetime, timezone

    conn = connect(db_path)
    conn.executescript(SCHEMA)
    migrate_fase2(conn)
    migrate_fase3(conn)
    migrate_fase4(conn)
    now = datetime.now(timezone.utc).isoformat()
    for nombre, permisos in ROLE_PERMISSIONS.items():
        conn.execute(
            "INSERT OR IGNORE INTO roles (id, nombre, descripcion, permisos, creado_en, actualizado_en)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sentinel-rol-{nombre}")),
             nombre, ROLE_DESCRIPTIONS[nombre], _json(permisos), now, now),
        )
    conn.commit()
    return conn


def _json(value) -> str:
    import json

    return json.dumps(value, ensure_ascii=False)
