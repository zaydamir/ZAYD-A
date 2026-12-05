"""Backdoor Hunter (doc 09; doc 14 entregables 3.1–3.7; lab 03, 06, 07, 08).

Capa de cazador de puertas traseras sobre el motor Blue Team (Fase 2):

- Catálogo BD-01 a BD-30 (literal del laboratorio; gravedad y confianza
  son las del laboratorio y no se re-evalúan aquí, doc 09 §3).
- Clasificación autoritativa de hallazgos contra el catálogo (la salida
  de los motores es una primera aproximación; la ficha BH es la que manda).
- Ficha de hallazgo BH-XXXX con todos los campos de doc 09 §4.1:
  evidencia, ubicación, fecha, hash, gravedad, confianza, impacto,
  procedimiento recomendado (R-01..R-08), prioridad y plazo.
- Escaneo en 7 pasos (ingesta → detección → doble técnica → revisión
  manual → hallazgo → corrección → verificación, doc 09 §5).
- Corrección (una por ficha) y verificación independiente (verificador
  distinto de quien corrigió; re-escaneo con la técnica que encontró el
  hallazgo + técnica independiente, lab 08).
- Cuarentena sin ejecución y sin eliminación automática (doc 09 §7):
  la vista solo lee; cada acceso queda registrado.
- Informes de escaneo con la declaración de cierre del lab 08 §5
  (nunca se afirma limpieza absoluta).

Límites: solo fixtures sintéticos o copias auditadas con autorización
vigente. Ningún análisis contra la copia forense ni ORACULOTIPS (la
auditoría sigue BLOQUEADA). Sin ejecución de muestras, sin red, sin
despliegue, sin gastos.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import timedelta
from pathlib import Path

from . import approvals, audit_log, blueteam, clock, rbac
from .errors import PermissionDenied, ValidationError

# ------------------------------------------------------------- catálogo BD

# Catálogo literal del laboratorio (03-matriz-deteccion-backdoors.md),
# reproducido en doc 09 §3. Gravedad y confianza NO se re-evalúan.
# `tipo` es la categoría de hallazgo de Fase 2 a la que pertenece cada BD.
BD_CATALOGO: dict[str, dict] = {
    "BD-01": {"nombre": "Webshell JavaScript / Node", "categoria": "Webshells y ejecución remota",
              "senales": "Archivo .js con eval( + lectura de req.query/req.body + child_process.exec",
              "herramienta": "YARA-X + ClamAV", "tecnica": "Coincidencia de firma + revisión del flujo de datos",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-02", "tipo": "WEBSHELL"},
    "BD-02": {"nombre": "Webshell ofuscado", "categoria": "Webshells y ejecución remota",
              "senales": "Cadenas largas en base64/hex, Buffer.from(x,'base64'), atob, eval(atob(, variables de una letra",
              "herramienta": "Semgrep + YARA-X", "tecnica": "Patrones de ofuscación + decodificación manual (lectura, sin ejecutar)",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "Si la cadena decodificada contiene un secreto, R-01 primero.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-03": {"nombre": "Ejecución de comandos", "categoria": "Webshells y ejecución remota",
              "senales": "child_process.exec/spawn, execSync, Function(, vm.runInNewContext fuera de scripts de build",
              "herramienta": "Semgrep + revisión manual", "tecnica": "SAST + inspección de contexto (¿es build o es runtime?)",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "Si es build legítimo, registrar como falso positivo con motivo.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-04": {"nombre": "eval / constructor Function", "categoria": "Webshells y ejecución remota",
              "senales": "eval(, new Function(, setTimeout/setInterval con cadena",
              "herramienta": "Semgrep + YARA-X", "tecnica": "SAST + firma",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "Si es código legítimo documentado, falso positivo registrado.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-05": {"nombre": "Archivo inesperado con permisos de ejecución", "categoria": "Webshells y ejecución remota",
              "senales": ".js/.sh/binario en carpetas de datos, imágenes o public/; bit +x donde no debería haberlo",
              "herramienta": "Inventario + manifiesto SHA-256", "tecnica": "Comparación contra inventario base",
              "gravedad": "ALTA", "confianza": "ALTA", "procedimiento": "R-02",
              "procedimiento_nota": "R-02 + R-07 (restaurar desde commit limpio y verificar manifiesto).",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-06": {"nombre": "Webshell en Edge Function", "categoria": "Webshells y ejecución remota",
              "senales": "Función en supabase/functions/ que lee parámetros y ejecuta acciones sin autenticación, o con service_role embebido",
              "herramienta": "Semgrep + revisión manual", "tecnica": "SAST + revisión de autenticación de la función",
              "gravedad": "CRITICA", "confianza": "MEDIA", "procedimiento": "R-03",
              "procedimiento_nota": "R-03 + R-01 si hay service_role expuesto.",
              "tipo": "WEBSHELL"},
    "BD-07": {"nombre": "Exfiltración de datos", "categoria": "Exfiltración y comunicación encubierta",
              "senales": "fetch/axios/XMLHttpRequest a dominios que no son los del proyecto, envío de localStorage, cookies o tokens",
              "herramienta": "Semgrep + revisión manual", "tecnica": "SAST + lista de dominios permitidos del proyecto",
              "gravedad": "CRITICA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "R-02 + R-01 si se exfiltraron secretos; revisar registros con el propietario.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-08": {"nombre": "Dominio / URL codificada", "categoria": "Exfiltración y comunicación encubierta",
              "senales": "URLs en base64/hex, construcción de URLs por concatenación, dominios con typosquatting",
              "herramienta": "Semgrep + YARA-X", "tecnica": "Patrones + decodificación (lectura)",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "Verificar el dominio codificado contra la lista de dominios permitidos.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-09": {"nombre": "Minero de criptomonedas", "categoria": "Exfiltración y comunicación encubierta",
              "senales": "CoinHive, WebAssembly + setInterval + uso intensivo de CPU, miner, cryptonight",
              "herramienta": "YARA-X + ClamAV", "tecnica": "Firma + revisión",
              "gravedad": "ALTA", "confianza": "ALTA", "procedimiento": "R-02",
              "procedimiento_nota": "R-02 + revisar persistencia (BD-11 a BD-15).",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-10": {"nombre": "Redirección maliciosa", "categoria": "Exfiltración y comunicación encubierta",
              "senales": "window.location a dominio externo, meta refresh externo, scripts externos no declarados",
              "herramienta": "Semgrep + revisión manual", "tecnica": "SAST + lista de orígenes permitidos",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "R-02 + R-08 si la redirección está en datos renderizados.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-11": {"nombre": "Persistencia en despliegue", "categoria": "Persistencia",
              "senales": "Cambios en vercel.json, package.json (scripts, preinstall/postinstall), GitHub Actions que descargan o ejecutan código externo",
              "herramienta": "Revisión manual + git log + Trivy", "tecnica": "Diff contra historial + inspección de scripts de ciclo de vida",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-07",
              "procedimiento_nota": "Restaurar desde commit limpio, fijar workflow por SHA, permisos mínimos.",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-12": {"nombre": "Script de ciclo de vida malicioso", "categoria": "Persistencia",
              "senales": "preinstall/postinstall que ejecuta curl … | sh o descarga binarios",
              "herramienta": "Trivy + Semgrep + revisión manual", "tecnica": "Inspección de scripts + SBOM",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-04",
              "procedimiento_nota": "R-04 + R-07.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-13": {"nombre": "Tarea programada / cron oculto", "categoria": "Persistencia",
              "senales": "Entradas de cron o de Vercel Cron no documentadas, funciones programadas nuevas",
              "herramienta": "Revisión manual + git log", "tecnica": "Inventario de automatizaciones vs. documentación del proyecto",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-07",
              "procedimiento_nota": "La eliminación de la tarea la hace una persona con autorización registrada.",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-14": {"nombre": "Service Worker malicioso", "categoria": "Persistencia",
              "senales": "sw.js que intercepta fetch y reescribe respuestas, o cachea contenido externo",
              "herramienta": "Semgrep + revisión manual", "tecnica": "SAST + revisión del worker",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-02",
              "procedimiento_nota": "Verificar que el worker desplegado es el del commit limpio.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-15": {"nombre": "Dependencia con persistencia", "categoria": "Persistencia",
              "senales": "Paquete que instala binarios, modifica archivos fuera de node_modules o registra servicios",
              "herramienta": "Trivy (SBOM) + revisión manual", "tecnica": "Revisión del paquete + scripts de instalación",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-04",
              "tipo": "DEPENDENCIA_VULNERABLE"},
    "BD-16": {"nombre": "Secreto en el código", "categoria": "Credenciales y accesos",
              "senales": "Clave API, token, contraseña o service_role en texto plano en cualquier archivo",
              "herramienta": "Gitleaks + Trivy (secret)", "tecnica": "Regex + entropía, con redacción del valor",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-01",
              "tipo": "SECRETO_EXPUESTO"},
    "BD-17": {"nombre": "Secreto en la historia Git", "categoria": "Credenciales y accesos",
              "senales": "Secreto presente en un commit antiguo aunque ya no esté en el árbol actual",
              "herramienta": "Gitleaks (git, historia completa)", "tecnica": "git log -p completo",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-01",
              "procedimiento_nota": "La reescritura de la historia (git filter-repo) solo con autorización expresa.",
              "tipo": "SECRETO_EXPUESTO"},
    "BD-18": {"nombre": "Token en archivo de despliegue", "categoria": "Credenciales y accesos",
              "senales": ".vercel/ u otros directorios de herramienta con tokens dentro del repositorio",
              "herramienta": "Gitleaks + inventario", "tecnica": "Escaneo de directorios + revisión de .gitignore",
              "gravedad": "CRITICA", "confianza": "ALTA", "procedimiento": "R-01",
              "procedimiento_nota": "R-01 + R-07 (sacar el directorio del repo y fijar .gitignore).",
              "tipo": "SECRETO_EXPUESTO"},
    "BD-19": {"nombre": "Usuario desconocido", "categoria": "Credenciales y accesos",
              "senales": "Cuenta en GitHub/Vercel/Supabase que el propietario no reconoce, o con permisos elevados",
              "herramienta": "Revisión documental (procedimiento B)", "tecnica": "Lista de verificación en consolas, por el propietario",
              "gravedad": "CRITICA", "confianza": "MEDIA", "procedimiento": "R-06",
              "tipo": "ACCESO_NO_AUTORIZADO"},
    "BD-20": {"nombre": "Sesión persistente / token sin revocar", "categoria": "Credenciales y accesos",
              "senales": "Token antiguo que sigue válido, clave de servicio sin rotación, sesión sin expiración",
              "herramienta": "Revisión documental (procedimiento B)", "tecnica": "Lista de verificación en consolas, por el propietario",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-06",
              "procedimiento_nota": "R-06 + R-01.",
              "tipo": "ACCESO_NO_AUTORIZADO"},
    "BD-21": {"nombre": "Recuperación de acceso alterada", "categoria": "Credenciales y accesos",
              "senales": "Email de recuperación cambiado, 2FA desactivado, claves de recuperación regeneradas",
              "herramienta": "Revisión documental (procedimiento B)", "tecnica": "Lista de verificación en consolas, por el propietario",
              "gravedad": "CRITICA", "confianza": "MEDIA", "procedimiento": "R-06",
              "procedimiento_nota": "El propietario verifica email y 2FA en la consola.",
              "tipo": "ACCESO_NO_AUTORIZADO"},
    "BD-22": {"nombre": "Dependencia con CVE conocida", "categoria": "Dependencias comprometidas",
              "senales": "Paquete con CVE alta/crítica en la base de datos de Trivy",
              "herramienta": "Trivy (vuln)", "tecnica": "Correlación SBOM ↔ base de CVE",
              "gravedad": "ALTA", "confianza": "ALTA", "procedimiento": "R-04",
              "procedimiento_nota": "Actualizar a versión parcheada; si no hay parche, eliminar o sustituir.",
              "tipo": "DEPENDENCIA_VULNERABLE"},
    "BD-23": {"nombre": "Dependencia sospechosa (typosquatting)", "categoria": "Dependencias comprometidas",
              "senales": "Nombre parecido a un paquete legítimo, pocas descargas, autor desconocido, versión reciente sin historial",
              "herramienta": "Trivy (SBOM) + revisión manual", "tecnica": "Revisión del paquete en el registro oficial",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-04",
              "procedimiento_nota": "Eliminar, revisar su código en cuarentena sin ejecutar, buscar qué hizo en el build.",
              "tipo": "DEPENDENCIA_VULNERABLE"},
    "BD-24": {"nombre": "Dependencia con código malicioso", "categoria": "Dependencias comprometidas",
              "senales": "Paquete que en su instalación ejecuta código, exfiltra variables de entorno o modifica archivos",
              "herramienta": "Trivy + revisión manual", "tecnica": "Inspección de postinstall y del código del paquete",
              "gravedad": "CRITICA", "confianza": "MEDIA", "procedimiento": "R-04",
              "procedimiento_nota": "R-04 + R-01 si exfiltró variables de entorno con secretos.",
              "tipo": "DEPENDENCIA_VULNERABLE"},
    "BD-25": {"nombre": "Lockfile manipulado", "categoria": "Dependencias comprometidas",
              "senales": "package-lock.json con hashes que no coinciden con el registro, URLs de descarga alteradas",
              "herramienta": "Revisión manual + npm audit (solo lectura)", "tecnica": "Verificación de integridad del lockfile",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-04",
              "procedimiento_nota": "Regenerar lockfile, verificar hashes, re-escanear con Trivy.",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-26": {"nombre": "Archivo modificado sin autorización", "categoria": "Archivos y despliegue",
              "senales": "Hash distinto al del manifiesto base, fecha de modificación fuera de los commits, autor desconocido en git log",
              "herramienta": "Manifiesto SHA-256 + git log", "tecnica": "Comparación de hashes + historial",
              "gravedad": "ALTA", "confianza": "ALTA", "procedimiento": "R-07",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-27": {"nombre": "Archivo oculto", "categoria": "Archivos y despliegue",
              "senales": "Nombre con punto inicial, caracteres Unicode confusos, archivo en carpeta que no se lista normalmente",
              "herramienta": "Inventario + find", "tecnica": "Listado completo vs. listado del repositorio",
              "gravedad": "MEDIA", "confianza": "ALTA", "procedimiento": "R-02",
              "procedimiento_nota": "Si es legítimo (ej. .gitignore), falso positivo registrado.",
              "tipo": "ARCHIVO_MODIFICADO"},
    "BD-28": {"nombre": "Binario inesperado", "categoria": "Archivos y despliegue",
              "senales": "Ejecutable, .exe, .dll, .so, .wasm sin justificación en un proyecto web estático",
              "herramienta": "Inventario + YARA-X + ClamAV", "tecnica": "Listado por tipo + firma",
              "gravedad": "ALTA", "confianza": "ALTA", "procedimiento": "R-02",
              "procedimiento_nota": "En cuarentena, sin ejecutar.",
              "tipo": "CODIGO_SOSPECHOSO"},
    "BD-29": {"nombre": "Configuración de servidor alterada", "categoria": "Archivos y despliegue",
              "senales": "Encabezados de seguridad eliminados, redirecciones añadidas, dominios permitidos (CORS) ampliados",
              "herramienta": "Revisión manual + git diff", "tecnica": "Diff de archivos de configuración",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-07",
              "tipo": "MISCONFIGURACION"},
    "BD-30": {"nombre": "Contenido inyectado en datos", "categoria": "Archivos y despliegue",
              "senales": "data.json u otros datos con URLs, scripts o HTML inyectados",
              "herramienta": "Semgrep + revisión manual", "tecnica": "Revisión de los datos que la app renderiza",
              "gravedad": "ALTA", "confianza": "MEDIA", "procedimiento": "R-08",
              "procedimiento_nota": "Eliminar contenido inyectado, revisar cómo entró, validar lo que se renderiza.",
              "tipo": "CODIGO_SOSPECHOSO"},
}

# Plazos de corrección desde la confirmación (lab 07 §1; doc 09 §4.4).
PLAZOS_DIAS = {"CRITICA": 0, "ALTA": 2, "MEDIA": 7, "BAJA": 30}
PLAZO_ETIQUETA = {"CRITICA": "Inmediato (mismo día)", "ALTA": "48 horas",
                  "MEDIA": "7 días", "BAJA": "30 días"}
PROCEDIMIENTOS = [f"R-0{i}" for i in range(1, 9)]
ETIQUETAS_REALIDAD = ["REAL", "DEMO-SIMULADO", "PENDIENTE"]
ESTADOS_VERIFICACION = ["PENDIENTE", "VERIFICADO", "RECHAZADO"]

# Mapeo autoritativo regla/herramienta → BD (doc 09 §3). La salida de los
# motores es una primera aproximación; este mapa es lo que la ficha BH usa.
# Claves exactas (herramienta, regla_firma); las reglas de integridad usan
# el nombre de regla del motor "integridad".
REGLA_A_BD: dict[tuple[str, str], str] = {
    ("YARA-X", "SENTINEL_Webshell_PHP_Eval"): "BD-01",
    ("YARA-X", "SENTINEL_Webshell_JS_Eval"): "BD-01",
    ("YARA-X", "SENTINEL_Obfuscation_Base64Eval"): "BD-02",
    ("YARA-X", "SENTINEL_Persistence_Cron_Startup"): "BD-13",
    ("YARA-X", "SENTINEL_Secret_AWS_Example_Pattern"): "BD-16",
    ("YARA-X", "SENTINEL_Miner_CoinHive"): "BD-09",
    ("Semgrep", "sentinel-js-eval"): "BD-04",
    ("Semgrep", "sentinel-js-function-constructor"): "BD-04",
    ("Semgrep", "sentinel-js-settimeout-string"): "BD-04",
    ("Semgrep", "sentinel-js-child-process"): "BD-03",
    ("Semgrep", "sentinel-js-exfil"): "BD-07",
    ("Semgrep", "sentinel-js-exfil-fetch"): "BD-07",
    ("Semgrep", "sentinel-js-exfil-axios"): "BD-07",
    ("Semgrep", "sentinel-js-obfuscation"): "BD-02",
    ("Semgrep", "sentinel-js-encoded-url"): "BD-08",
    ("Semgrep", "sentinel-js-redirect"): "BD-10",
    ("Semgrep", "sentinel-sw-fetch"): "BD-14",
    ("Semgrep", "sentinel-aws-key"): "BD-16",
    ("ClamAV", "Eicar-Test-Signature"): "BD-28",
    ("ClamAV", "Eicar-Signature"): "BD-28",
    ("integridad", "archivo-oculto"): "BD-27",
    ("integridad", "ejecutable-inesperado"): "BD-05",
    ("integridad", "binario-inesperado"): "BD-28",
    ("integridad", "hash-distinto"): "BD-26",
    ("integridad", "archivo-nuevo"): "BD-26",
    ("integridad", "archivo-eliminado"): "BD-26",
    ("backdoor-checks", "lifecycle-script"): "BD-12",
    ("backdoor-checks", "lockfile-resolved"): "BD-25",
    ("backdoor-checks", "workflow-download-exec"): "BD-11",
}

# Subcadenas de regla → BD (para reglas de terceros con el mismo patrón,
# p. ej. firmas ClamAV PHP.Webshell-* o reglas Gitleaks/Trivy).
# "malware" → BD-28: coincide con la heurística del parser YARA-X
# (regla desconocida → BD-28, código malicioso genérico).
_REGLA_SUBCADENA_BD: list[tuple[str, str]] = [
    ("webshell", "BD-01"),
    ("miner", "BD-09"),
    ("malware", "BD-28"),
    # Espejo de la heurística del parser Semgrep (Fase 2): eval → BD-04,
    # ofuscación → BD-02. Sin ellas, reglas de terceros como
    # "javascript.lang.security.audit.eval-detected" no clasificarían.
    ("eval", "BD-04"),
    ("obfuscat", "BD-02"),
    ("coinhive", "BD-09"),
    ("cryptonight", "BD-09"),
    ("secret", "BD-16"),
    ("credential", "BD-16"),
    ("aws-key", "BD-16"),
    ("github-pat", "BD-16"),
    ("private-key", "BD-16"),
]


def catalog_entry(matriz_id: str) -> dict:
    """Entrada del catálogo BD-XX; error si no existe (doc 14, criterio 3.1)."""
    entry = BD_CATALOGO.get(matriz_id)
    if entry is None:
        raise ValidationError(f"Tipo de matriz desconocido: {matriz_id} (BD-01..BD-30).")
    return entry


def list_catalog(gravedad: str | None = None,
                 herramienta: str | None = None) -> list[dict]:
    out = []
    for bd_id, e in BD_CATALOGO.items():
        if gravedad and e["gravedad"] != gravedad:
            continue
        if herramienta and herramienta.lower() not in e["herramienta"].lower():
            continue
        d = {"id": bd_id, **e}
        out.append(d)
    return out


def _rule_id(regla_firma: str | None) -> str:
    """Normaliza el identificador de regla: Semgrep antepone el prefijo
    de la ruta del archivo de reglas (tools.rules.sentinel-js-eval)."""
    if not regla_firma:
        return ""
    return regla_firma.split(".")[-1].strip().lower()


def infer_bd_id(*, herramienta: str, regla_firma: str | None,
                tipo: str, matriz_id: str | None) -> str | None:
    """Infiere el BD-XX autoritativo para un hallazgo.

    Orden: (1) tabla exacta (herramienta, regla); (2) subcadenas de regla
    conocidas; (3) el matriz_id del propio hallazgo si es un BD válido;
    (4) None (sin clasificar: el llamador decide).
    """
    regla = _rule_id(regla_firma)
    herramienta_norm = (herramienta or "").strip()
    for (h, r), bd in REGLA_A_BD.items():
        if h == herramienta_norm and r.lower() == regla:
            return bd
    if regla:
        for sub, bd in _REGLA_SUBCADENA_BD:
            if sub in regla:
                return bd
    if matriz_id and matriz_id in BD_CATALOGO:
        return matriz_id
    # CVE de Trivy: la regla es el propio CVE.
    if regla_firma and re.fullmatch(r"CVE-\d{4}-\d+", regla_firma.strip()):
        return "BD-22"
    return None


def _bh_code(conn) -> str:
    year = clock.now().year
    n = conn.execute(
        "SELECT COUNT(*) AS c FROM hallazgos WHERE bh_codigo IS NOT NULL"
    ).fetchone()["c"] + 1
    return f"BH-{year}-{n:03d}"


def _componente_de_ruta(archivo: str) -> str:
    """Componente afectado según la ruta (doc 09 §4.1, campo Ubicación)."""
    p = (archivo or "").replace("\\", "/")
    if "supabase/functions/" in p:
        return "Edge Function"
    if ".github/workflows/" in p:
        return "workflow"
    if "supabase/migrations/" in p or p.endswith(".sql"):
        return "migración"
    if p in ("package.json", "package-lock.json") or p.endswith("/package.json") \
            or p.endswith("/package-lock.json"):
        return "dependencia"
    if p.startswith("supabase/"):
        return "migración"
    return "web"


# ------------------------------------------------------------- clasificación

def classify_finding(conn, *, actor_id: str, hallazgo_id: str,
                     etiqueta_realidad: str | None = None) -> dict:
    """Clasificación autoritativa de un hallazgo contra el catálogo BD.

    Alinea matriz_id, tipo, gravedad y confianza con el catálogo (el
    catálogo es la autoridad, doc 09 §3), fija el procedimiento
    recomendado R-01..R-08 con su plazo, asigna el código BH-XXXX y la
    etiqueta de realidad. Solo SOSPECHOSO o EN_REVISION se clasifican.
    """
    rbac.require(conn, actor_id, "hallazgo.confirmar")
    h = blueteam.get_finding(conn, hallazgo_id)
    if h["estado"] not in ("SOSPECHOSO", "EN_REVISION"):
        raise ValidationError(
            f"Solo un hallazgo SOSPECHOSO o EN_REVISION se clasifica "
            f"(está {h['estado']}).")
    if etiqueta_realidad is not None and etiqueta_realidad not in ETIQUETAS_REALIDAD:
        raise ValidationError(f"Etiqueta de realidad desconocida: {etiqueta_realidad}")
    evidencias = blueteam.list_evidences(conn, hallazgo_id)
    if not evidencias:
        raise ValidationError("Sin evidencia no hay hallazgo que clasificar.")
    # Un hallazgo puede tener varias evidencias (doble técnica, varias
    # reglas sobre el mismo archivo): se recogen TODOS los BD candidatos
    # y se elige el de mayor gravedad; en empate, el de menor número BD
    # (la detección más específica de la familia, p. ej. BD-02 ofuscación
    # antes que BD-04 eval genérico). Determinista, independiente del
    # orden de las evidencias.
    candidatos = []
    for ev in evidencias:
        bd_cand = infer_bd_id(herramienta=ev["herramienta"],
                              regla_firma=ev.get("regla_firma"),
                              tipo=h["tipo"], matriz_id=h.get("matriz_id"))
        if bd_cand:
            candidatos.append(bd_cand)
    if not candidatos:
        raise ValidationError(
            "No se pudo clasificar el hallazgo: ninguna evidencia apunta a "
            "un tipo BD-01..BD-30 (herramienta/regla desconocidas).")
    severidad_orden = {"CRITICA": 3, "ALTA": 2, "MEDIA": 1, "BAJA": 0}
    bd = sorted(set(candidatos),
                key=lambda b: (-severidad_orden[BD_CATALOGO[b]["gravedad"]], b))[0]
    entry = catalog_entry(bd)
    now = clock.now()
    plazo_dias = PLAZOS_DIAS[entry["gravedad"]]
    fecha_limite = (now + timedelta(days=plazo_dias)).isoformat()
    bh_codigo = h.get("bh_codigo") or _bh_code(conn)
    etiqueta = etiqueta_realidad or h.get("etiqueta_realidad") or "PENDIENTE"
    cambios = []
    if h.get("matriz_id") != bd:
        cambios.append(f"matriz {h.get('matriz_id') or '-'} → {bd}")
    if h["tipo"] != entry["tipo"]:
        cambios.append(f"tipo {h['tipo']} → {entry['tipo']}")
    if h["gravedad"] != entry["gravedad"]:
        cambios.append(f"gravedad {h['gravedad']} → {entry['gravedad']}")
    if h["confianza"] != entry["confianza"]:
        cambios.append(f"confianza {h['confianza']} → {entry['confianza']}")
    conn.execute(
        "UPDATE hallazgos SET matriz_id=?, tipo=?, gravedad=?, confianza=?,"
        " procedimiento=?, prioridad=?, fecha_limite=?,"
        " estado_verificacion='PENDIENTE', etiqueta_realidad=?,"
        " bh_codigo=?, actualizado_en=? WHERE id=?",
        (bd, entry["tipo"], entry["gravedad"], entry["confianza"],
         entry["procedimiento"], PLAZO_ETIQUETA[entry["gravedad"]],
         fecha_limite, etiqueta, bh_codigo, now.isoformat(), hallazgo_id))
    conn.commit()
    audit_log.append(conn, accion="bh.clasificar", objeto_tipo="Hallazgo",
                     objeto_id=hallazgo_id, usuario_id=actor_id,
                     detalle=f"{bh_codigo} {bd} {entry['nombre']}"
                             + (f" ({'; '.join(cambios)})" if cambios else ""))
    blueteam.add_timeline_event(conn, auditoria_id=h["auditoria_id"],
                                tipo="CAMBIO_ESTADO",
                                titulo=f"Hallazgo clasificado {bh_codigo} ({bd})",
                                actor="analista", gravedad=entry["gravedad"],
                                hallazgo_codigo=h["codigo"])
    return blueteam.get_finding(conn, hallazgo_id)


def classify_audit_findings(conn, *, actor_id: str, auditoria_id: str,
                            etiqueta_realidad: str | None = None) -> dict:
    """Clasifica todos los hallazgos SOSPECHOSO/EN_REVISION de una auditoría.
    Los que no se pueden clasificar se dejan y se reportan."""
    hallazgos = blueteam.list_findings(conn, auditoria_id=auditoria_id)
    clasificados, sin_clasificar = [], []
    for h in hallazgos:
        if h["estado"] not in ("SOSPECHOSO", "EN_REVISION"):
            continue
        try:
            classify_finding(conn, actor_id=actor_id, hallazgo_id=h["id"],
                             etiqueta_realidad=etiqueta_realidad)
            clasificados.append(h["codigo"])
        except ValidationError as e:
            sin_clasificar.append({"codigo": h["codigo"], "motivo": str(e)})
    return {"clasificados": clasificados, "sin_clasificar": sin_clasificar}


# ------------------------------------------------------------- ficha BH

def get_bh_ficha(conn, hallazgo_id: str) -> dict:
    """Ficha completa de un hallazgo (doc 09 §4.1). Sin ficha completa no
    hay hallazgo confirmado: esta función es la que el flujo de decisión
    consulta antes de permitir CONFIRMADO."""
    h = blueteam.get_finding(conn, hallazgo_id)
    evidencias = blueteam.list_evidences(conn, hallazgo_id)
    if not evidencias:
        raise ValidationError("Sin evidencia no hay ficha.")
    bd = h.get("matriz_id")
    entry = BD_CATALOGO.get(bd) if bd else None
    primera = evidencias[0]
    herramientas = sorted({e["herramienta"] for e in evidencias})
    reglas = sorted({e["regla_firma"] for e in evidencias if e.get("regla_firma")})
    cuarentena = blueteam.list_quarantine(conn)
    custodia = [q for q in cuarentena if q["hallazgo_id"] == hallazgo_id]
    correcciones = list_corrections(conn, hallazgo_id=hallazgo_id)
    return {
        "bh_codigo": h.get("bh_codigo"),
        "hallazgo_codigo": h["codigo"],
        "titulo": h["titulo"],
        "descripcion": h["descripcion"],
        "matriz_id": bd,
        "tipo_catalogo": entry["nombre"] if entry else None,
        "categoria": entry["categoria"] if entry else None,
        "senales": entry["senales"] if entry else None,
        "estado": h["estado"],
        "etiqueta_realidad": h.get("etiqueta_realidad") or "PENDIENTE",
        "ubicacion": primera["archivo"],
        "componente": _componente_de_ruta(primera["archivo"]),
        "fecha": h["creado_en"],
        "hash": primera["sha256_archivo"],
        "commit": primera.get("commit"),
        "gravedad": h["gravedad"],
        "confianza": h["confianza"],
        "impacto": h.get("impacto") or "",
        "explotabilidad": h.get("explotabilidad") or "",
        "herramientas": herramientas,
        "reglas": reglas,
        "evidencias": evidencias,
        "segunda_tecnica": h.get("segunda_tecnica"),
        "contexto_descartado": h.get("contexto_descartado"),
        "procedimiento_recomendado": h.get("procedimiento") or (entry["procedimiento"] if entry else None),
        "procedimiento_nota": entry.get("procedimiento_nota") if entry else None,
        "prioridad": h.get("prioridad") or (PLAZO_ETIQUETA[entry["gravedad"]] if entry else None),
        "fecha_limite": h.get("fecha_limite"),
        "estado_verificacion": h.get("estado_verificacion") or "PENDIENTE",
        "cadena_custodia": {
            "manifiesto_ref": primera.get("manifiesto_ref") or "",
            "custodiado_por": primera.get("custodiado_por"),
            "cuarentena": [{"codigo": q["codigo"], "archivo_cuarentena": q["archivo_cuarentena"],
                            "sha256": q["sha256"], "estado": q["estado"],
                            "fecha_ingreso": q["fecha_ingreso"]} for q in custodia],
        },
        "correcciones": correcciones,
        "ficha_completa": bool(
            h.get("bh_codigo") and bd and primera.get("sha256_archivo")
            and h["gravedad"] and h["confianza"] and h.get("procedimiento")),
    }


# ------------------------------------------------------------- escaneos BH

def create_scan(conn, *, actor_id: str, auditoria_id: str, activo_id: str,
                autorizacion_id: str, entrada_ref: str, dominio: str,
                commit: str | None = None, manifiesto_ref: str = "",
                demo: bool = True) -> dict:
    """Crea un escaneo BH EN_CURSO (paso 1: ingesta). La autorización y el
    activo deben existir; la ejecución re-valida la AUT por trabajo."""
    rbac.require(conn, actor_id, "prueba.solicitar")
    aud = conn.execute("SELECT * FROM auditorias WHERE id = ?",
                       (auditoria_id,)).fetchone()
    if aud is None:
        raise ValidationError("Auditoría desconocida.")
    approvals.get_authorization(conn, autorizacion_id)
    now = clock.now().isoformat()
    escaneo_id = str(uuid.uuid4())
    year = clock.now().year
    n = conn.execute("SELECT COUNT(*) AS c FROM escaneos_bh").fetchone()["c"] + 1
    codigo = f"ESC-{year}-{n:03d}"
    conn.execute(
        "INSERT INTO escaneos_bh (id, codigo, auditoria_id, activo_id,"
        " autorizacion_id, entrada_ref, dominio, \"commit\", manifiesto_ref,"
        " demo, estado, fecha_inicio, creado_por, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (escaneo_id, codigo, auditoria_id, activo_id, autorizacion_id,
         entrada_ref, dominio, commit, manifiesto_ref, 1 if demo else 0,
         "EN_CURSO", now, actor_id, now, now))
    conn.commit()
    audit_log.append(conn, accion="bh.escaneo.crear", objeto_tipo="EscaneoBH",
                     objeto_id=escaneo_id, usuario_id=actor_id,
                     detalle=f"{codigo} auditoria={aud['codigo']} demo={1 if demo else 0}")
    return get_scan(conn, escaneo_id)


def get_scan(conn, escaneo_id: str) -> dict:
    row = conn.execute("SELECT * FROM escaneos_bh WHERE id = ?",
                       (escaneo_id,)).fetchone()
    if row is None:
        raise ValidationError("Escaneo desconocido.")
    d = dict(row)
    d["resumen"] = json.loads(d["resumen"]) if d.get("resumen") else None
    return d


def list_scans(conn, *, auditoria_id: str | None = None,
               estado: str | None = None) -> list[dict]:
    query = "SELECT * FROM escaneos_bh WHERE 1=1"
    params: list = []
    if auditoria_id:
        query += " AND auditoria_id=?"; params.append(auditoria_id)
    if estado:
        query += " AND estado=?"; params.append(estado)
    query += " ORDER BY creado_en"
    out = []
    for r in conn.execute(query, params).fetchall():
        d = dict(r)
        d["resumen"] = json.loads(d["resumen"]) if d.get("resumen") else None
        out.append(d)
    return out


# ------------------------------------------------- comprobaciones estáticas BH

_LIFECYCLE_PIPE_RE = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sh|bash)\b")
_LOCKFILE_REGISTRY = "https://registry.npmjs.org/"


def _check_lifecycle_scripts(root: Path) -> list[dict]:
    """BD-12: preinstall/postinstall/prepare que descargan y ejecutan código.
    Recursivo: en un monorepo cada workspace tiene su package.json y un
    preinstall malicioso puede esconderse en cualquiera. Se excluye
    node_modules (dependencias instaladas, no código del activo)."""
    out = []
    for pkg in sorted(root.rglob("package.json")):
        if "node_modules" in pkg.relative_to(root).parts:
            continue
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        scripts = data.get("scripts") or {}
        for name in ("preinstall", "postinstall", "prepare"):
            cmd = scripts.get(name)
            if isinstance(cmd, str) and _LIFECYCLE_PIPE_RE.search(cmd):
                out.append({"herramienta": "backdoor-checks", "version_herramienta": "1.0.0",
                            "tipo": "CODIGO_SOSPECHOSO", "matriz_id": "BD-12",
                            "archivo": str(pkg.relative_to(root)), "lineas": None,
                            "fragmento": f"Script '{name}': {cmd[:120]}",
                            "regla_firma": "lifecycle-script",
                            "gravedad": "CRITICA", "confianza": "ALTA"})
    return out


def _check_lockfile(root: Path) -> list[dict]:
    """BD-25: URLs de descarga del lockfile fuera del registro oficial."""
    out = []
    lock = root / "package-lock.json"
    if not lock.is_file():
        return out
    try:
        data = json.loads(lock.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return out
    entries: list[tuple[str, str]] = []
    packages = data.get("packages") or {}
    for key, val in packages.items():
        if isinstance(val, dict) and val.get("resolved"):
            entries.append((key or "(raíz)", val["resolved"]))
    deps = data.get("dependencies") or {}
    for name, val in deps.items():
        if isinstance(val, dict) and val.get("resolved"):
            entries.append((name, val["resolved"]))
    for name, resolved in entries:
        if resolved.startswith(_LOCKFILE_REGISTRY):
            continue
        if resolved.startswith("git+") and re.search(r"#[0-9a-f]{40}$", resolved):
            continue
        out.append({"herramienta": "backdoor-checks", "version_herramienta": "1.0.0",
                    "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-25",
                    "archivo": "package-lock.json", "lineas": None,
                    "fragmento": f"Paquete '{name}': resolved fuera del registro ({resolved[:100]})",
                    "regla_firma": "lockfile-resolved",
                    "gravedad": "ALTA", "confianza": "MEDIA"})
    return out


def _check_workflows(root: Path) -> list[dict]:
    """BD-11: workflows que descargan código externo y lo ejecutan."""
    out = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return out
    for path in sorted(wf_dir.iterdir()):
        if path.suffix.lower() not in (".yml", ".yaml") or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if _LIFECYCLE_PIPE_RE.search(line):
                rel = str(path.relative_to(root))
                out.append({"herramienta": "backdoor-checks", "version_herramienta": "1.0.0",
                            "tipo": "ARCHIVO_MODIFICADO", "matriz_id": "BD-11",
                            "archivo": rel, "lineas": str(i),
                            "fragmento": f"Workflow descarga y ejecuta código externo: {line.strip()[:120]}",
                            "regla_firma": "workflow-download-exec",
                            "gravedad": "CRITICA", "confianza": "ALTA"})
                break
    return out


def bh_static_checks(target_root: Path | str) -> dict:
    """Comprobaciones estáticas propias de Backdoor Hunter (BD-11/12/25),
    solo lectura de archivos. Devuelve un resultado en el formato de los
    motores, listo para ingerir con blueteam.ingest_engine_result."""
    root = Path(target_root)
    findings = (_check_lifecycle_scripts(root) + _check_lockfile(root)
                + _check_workflows(root))
    return {"motor": "backdoor-checks", "version": "1.0.0",
            "version_fijada": "1.0.0", "version_ok": True,
            "objetivo": str(root), "estado": "OK", "hallazgos": findings,
            "duracion_s": 0.0, "codigo_salida": 0,
            "salida_bruta": json.dumps(
                {"comprobaciones": ["lifecycle-scripts", "lockfile", "workflows"],
                 "hallazgos": len(findings)}, ensure_ascii=False),
            "mensaje": f"backdoor-checks: {len(findings)} hallazgo(s)"}


# ------------------------------------------------------------- ejecución del escaneo

def run_bh_scan(conn, *, actor_id: str, escaneo_id: str,
                tools_dir: Path | None = None, evidence_base: Path,
                rules_paths: dict | None = None) -> dict:
    """Ejecuta un escaneo BH completo (doc 09 §5, pasos 1–5):

    flujos A (motores + inventario) y D (Trivy) como trabajos de pipeline
    bajo la AUT del escaneo → comprobaciones estáticas BH → clasificación
    de todos los hallazgos SOSPECHOSO. Cierra el escaneo con su resumen.
    Los trabajos FALLIDO (motor no disponible) quedan registrados, no
    abortan el escaneo: nunca se inventan detecciones.
    """
    scan = get_scan(conn, escaneo_id)
    if scan["estado"] != "EN_CURSO":
        raise ValidationError(f"El escaneo está {scan['estado']}, no EN_CURSO.")
    entrada = Path(scan["entrada_ref"])
    if not entrada.is_dir():
        raise ValidationError(f"La copia auditada no existe: {entrada}")
    etiqueta = "DEMO-SIMULADO" if scan["demo"] else "REAL"
    trabajos: list[dict] = []
    for flujo in ("A", "D"):
        trabajos.extend(blueteam.submit_flow(
            conn, actor_id=actor_id, flujo=flujo,
            auditoria_id=scan["auditoria_id"],
            autorizacion_id=scan["autorizacion_id"],
            entrada_ref=scan["entrada_ref"], dominio=scan["dominio"]))
    completados, fallidos = 0, []
    while True:
        done = blueteam.run_next_flow_job(
            conn, tools_dir=tools_dir, evidence_base=evidence_base,
            rules_paths=rules_paths)
        if done is None:
            break
        if done["estado"] == "COMPLETADO":
            completados += 1
        else:
            fallidos.append({"codigo": done["codigo"], "motor": done["motor"],
                             "estado": done["estado"],
                             "error": done.get("mensaje_error")})
    static = bh_static_checks(entrada)
    resumen_static = blueteam.ingest_engine_result(
        conn, actor_id=None, auditoria_id=scan["auditoria_id"],
        prueba_id=None, result=static, evidence_base=Path(evidence_base),
        target_root=entrada)
    clasificacion = classify_audit_findings(
        conn, actor_id=actor_id, auditoria_id=scan["auditoria_id"],
        etiqueta_realidad=etiqueta)
    hallazgos = blueteam.list_findings(conn, auditoria_id=scan["auditoria_id"])
    por_estado: dict[str, int] = {}
    por_gravedad: dict[str, int] = {}
    por_bd: dict[str, int] = {}
    for h in hallazgos:
        por_estado[h["estado"]] = por_estado.get(h["estado"], 0) + 1
        por_gravedad[h["gravedad"]] = por_gravedad.get(h["gravedad"], 0) + 1
        if h.get("matriz_id"):
            por_bd[h["matriz_id"]] = por_bd.get(h["matriz_id"], 0) + 1
    motores = sorted({j["motor"] for j in trabajos})
    resumen = {"trabajos_enviados": len(trabajos),
               "trabajos_completados": completados,
               "trabajos_fallidos": fallidos,
               "comprobaciones_estaticas": resumen_static,
               "hallazgos_total": len(hallazgos),
               "por_estado": por_estado, "por_gravedad": por_gravedad,
               "por_bd": por_bd,
               "clasificados": clasificacion["clasificados"],
               "sin_clasificar": clasificacion["sin_clasificar"],
               "motores": motores,
               "etiqueta_realidad": etiqueta}
    now = clock.now().isoformat()
    conn.execute("UPDATE escaneos_bh SET estado='CERRADO', fecha_fin=?,"
                 " resumen=?, actualizado_en=? WHERE id=?",
                 (now, json.dumps(resumen, ensure_ascii=False), now, escaneo_id))
    conn.commit()
    audit_log.append(conn, accion="bh.escaneo.cerrar", objeto_tipo="EscaneoBH",
                     objeto_id=escaneo_id, usuario_id=actor_id,
                     detalle=f"{scan['codigo']} CERRADO: {len(hallazgos)} hallazgo(s),"
                             f" {len(clasificacion['clasificados'])} clasificado(s),"
                             f" {len(fallidos)} trabajo(s) fallido(s)")
    return get_scan(conn, escaneo_id)


def scan_report(conn, escaneo_id: str) -> dict:
    """Informe de escaneo (doc 09 §8.2 + lab 08 §4): conteos, hallazgos
    con sus fichas, correcciones y su verificación, y la declaración de
    cierre — que nunca afirma limpieza absoluta (lab 08 §5)."""
    scan = get_scan(conn, escaneo_id)
    hallazgos = blueteam.list_findings(conn, auditoria_id=scan["auditoria_id"])
    fichas = []
    confirmados_abiertos = 0
    for h in hallazgos:
        ficha = get_bh_ficha(conn, h["id"])
        fichas.append(ficha)
        if h["estado"] == "CONFIRMADO":
            corr = [c for c in ficha["correcciones"] if c["estado"] == "VERIFICADA"]
            if not corr:
                confirmados_abiertos += 1
    no_concluyentes = [f for f in fichas if f["estado"] == "NO_CONCLUYENTE"]
    if scan["estado"] != "CERRADO":
        cierre = "Escaneo en curso: el informe es parcial."
    elif confirmados_abiertos == 0:
        cierre = ("Con las técnicas aplicadas, en la fecha del escaneo, no se "
                  "detectaron hallazgos confirmados pendientes. Esto NO afirma "
                  "limpieza absoluta.")
    else:
        cierre = (f"Quedan {confirmados_abiertos} hallazgo(s) confirmado(s) sin "
                  "corrección verificada. El escaneo NO está cerrado.")
    return {"escaneo": scan, "hallazgos": fichas,
            "confirmados_abiertos": confirmados_abiertos,
            "no_concluyentes_sin_seguimiento": [
                {"bh_codigo": f["bh_codigo"], "titulo": f["titulo"],
                 "seguimiento": f["contexto_descartado"] or "SIN SEGUIMIENTO ESCRITO"}
                for f in no_concluyentes],
            "declaracion_cierre": cierre,
            "no_verificado": ["Base de datos viva", "Consolas (GitHub/Vercel/Supabase)",
                              "Dependencias transitivas sin CVE ni código sospechoso visible",
                              "Puertas traseras a medida sin firma"]}


def bh_counts(conn, *, auditoria_id: str | None = None) -> dict:
    """Contadores Backdoor Hunter para el panel: por estado, por gravedad,
    confirmados abiertos y correcciones pendientes/verificadas."""
    hallazgos = blueteam.list_findings(conn, auditoria_id=auditoria_id)
    por_estado: dict[str, int] = {}
    por_gravedad: dict[str, int] = {}
    confirmados_abiertos = 0
    for h in hallazgos:
        por_estado[h["estado"]] = por_estado.get(h["estado"], 0) + 1
        por_gravedad[h["gravedad"]] = por_gravedad.get(h["gravedad"], 0) + 1
        if h["estado"] == "CONFIRMADO":
            corr = list_corrections(conn, hallazgo_id=h["id"])
            if not any(c["estado"] == "VERIFICADA" for c in corr):
                confirmados_abiertos += 1
    correcciones = list_corrections(conn)
    return {"por_estado": por_estado, "por_gravedad": por_gravedad,
            "confirmados_abiertos": confirmados_abiertos,
            "correcciones_pendientes": sum(1 for c in correcciones if c["estado"] == "PENDIENTE"),
            "correcciones_verificadas": sum(1 for c in correcciones if c["estado"] == "VERIFICADA"),
            "correcciones_rechazadas": sum(1 for c in correcciones if c["estado"] == "RECHAZADA")}


# ------------------------------------------------------------- correcciones

def get_correction(conn, correccion_id: str) -> dict:
    row = conn.execute("SELECT * FROM correcciones WHERE id = ?",
                       (correccion_id,)).fetchone()
    if row is None:
        raise ValidationError("Corrección desconocida.")
    return dict(row)


def list_corrections(conn, *, hallazgo_id: str | None = None,
                     estado: str | None = None) -> list[dict]:
    query = "SELECT * FROM correcciones WHERE 1=1"
    params: list = []
    if hallazgo_id:
        query += " AND hallazgo_id=?"; params.append(hallazgo_id)
    if estado:
        query += " AND estado=?"; params.append(estado)
    query += " ORDER BY creado_en"
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def register_correction(conn, *, actor_id: str, hallazgo_id: str,
                        procedimiento: str, accion: str,
                        responsable_id: str | None = None) -> dict:
    """Registra una corrección (lab 07 §3: una corrección por ficha).
    Solo hallazgos CONFIRMADO. La corrección la aplica una persona; el
    módulo no corrige solo (doc 09 §5 paso 6)."""
    rbac.require(conn, actor_id, "hallazgo.confirmar")
    if procedimiento not in PROCEDIMIENTOS:
        raise ValidationError(f"Procedimiento desconocido: {procedimiento} (R-01..R-08).")
    if not accion or not accion.strip():
        raise ValidationError("La corrección exige describir la acción aplicada.")
    h = blueteam.get_finding(conn, hallazgo_id)
    if h["estado"] != "CONFIRMADO":
        raise ValidationError(
            f"Solo un hallazgo CONFIRMADO se corrige (está {h['estado']}). "
            "Un hallazgo sospechoso o no concluyente no se corrige: se investiga más.")
    abiertas = [c for c in list_corrections(conn, hallazgo_id=hallazgo_id)
                if c["estado"] in ("PENDIENTE", "VERIFICADA")]
    if abiertas:
        raise ValidationError(
            f"El hallazgo ya tiene una corrección {abiertas[0]['estado']} "
            f"({abiertas[0]['codigo']}). Una corrección por ficha.")
    now = clock.now().isoformat()
    correccion_id = str(uuid.uuid4())
    year = clock.now().year
    n = conn.execute("SELECT COUNT(*) AS c FROM correcciones").fetchone()["c"] + 1
    codigo = f"COR-{year}-{n:03d}"
    conn.execute(
        "INSERT INTO correcciones (id, codigo, hallazgo_id, procedimiento,"
        " accion, responsable_id, estado, fecha, creado_en, actualizado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (correccion_id, codigo, hallazgo_id, procedimiento, accion,
         responsable_id or actor_id, "PENDIENTE", now, now, now))
    conn.commit()
    audit_log.append(conn, accion="bh.correccion.registrar", objeto_tipo="Correccion",
                     objeto_id=correccion_id, usuario_id=actor_id,
                     detalle=f"{codigo} {h['codigo']} {procedimiento}: {accion[:120]}")
    blueteam.add_timeline_event(conn, auditoria_id=h["auditoria_id"], tipo="CORRECCION",
                                titulo=f"Corrección registrada ({codigo}, {procedimiento})",
                                actor="responsable", gravedad=h["gravedad"],
                                hallazgo_codigo=h["codigo"])
    return get_correction(conn, correccion_id)


def verify_correction(conn, *, actor_id: str, correccion_id: str,
                      resultado: str, tecnica_reescaneo: str,
                      segunda_tecnica: str, detalle: str) -> dict:
    """Verificación independiente (lab 08 §1–2): se vuelve a ejecutar la
    técnica que encontró el hallazgo + una técnica independiente. Quien
    corrigió NO verifica su propia corrección. VERIFICADO resuelve el
    hallazgo; RECHAZADO lo devuelve a corrección con su motivo."""
    rbac.require(conn, actor_id, "verificacion.reejecutar")
    if resultado not in ("VERIFICADO", "RECHAZADO"):
        raise ValidationError(f"Resultado desconocido: {resultado} (VERIFICADO / RECHAZADO).")
    if not tecnica_reescaneo or not tecnica_reescaneo.strip():
        raise ValidationError("La verificación exige la técnica re-ejecutada.")
    if not segunda_tecnica or not segunda_tecnica.strip():
        raise ValidationError("La verificación exige una segunda técnica independiente.")
    if not detalle or not detalle.strip():
        raise ValidationError("La verificación exige detalle registrado.")
    corr = get_correction(conn, correccion_id)
    if corr["estado"] != "PENDIENTE":
        raise ValidationError(f"La corrección está {corr['estado']}, no PENDIENTE.")
    if actor_id == corr["responsable_id"]:
        raise ValidationError(
            "Quien corrigió no verifica su propia corrección: la verificación "
            "la hace una persona distinta (lab 08 §1).")
    h = blueteam.get_finding(conn, corr["hallazgo_id"])
    now = clock.now().isoformat()
    conn.execute(
        "UPDATE correcciones SET estado=?, verificador_id=?,"
        " fecha_verificacion=?, tecnica_reescaneo=?, segunda_tecnica=?,"
        " detalle_verificacion=?, actualizado_en=? WHERE id=?",
        (resultado, actor_id, now, tecnica_reescaneo, segunda_tecnica,
         detalle, now, correccion_id))
    if resultado == "VERIFICADO":
        conn.execute("UPDATE hallazgos SET estado='RESUELTO', resuelto_en=?,"
                     " resuelto_por=?, estado_verificacion='VERIFICADO',"
                     " actualizado_en=? WHERE id=?",
                     (now, actor_id, now, corr["hallazgo_id"]))
        # La incidencia asociada NO se cierra aquí: su ciclo de vida
        # (ABIERTO → INVESTIGANDO → CONTENIDO → RESUELTO) sigue siendo
        # manual vía bt-incident-transition, con su propio motivo.
    else:
        conn.execute("UPDATE hallazgos SET estado_verificacion='RECHAZADO',"
                     " actualizado_en=? WHERE id=?", (now, corr["hallazgo_id"]))
    conn.commit()
    audit_log.append(conn, accion="bh.correccion.verificar", objeto_tipo="Correccion",
                     objeto_id=correccion_id, usuario_id=actor_id,
                     detalle=f"{corr['codigo']} → {resultado}: {detalle[:200]}")
    blueteam.add_timeline_event(conn, auditoria_id=h["auditoria_id"], tipo="CORRECCION",
                                titulo=f"Corrección {resultado.lower()} ({corr['codigo']})",
                                actor="verificador", gravedad=h["gravedad"],
                                hallazgo_codigo=h["codigo"])
    return get_correction(conn, correccion_id)


# ------------------------------------------------- accesos a la cuarentena

def log_quarantine_access(conn, *, actor_id: str, cuarentena_id: str,
                          accion: str = "CONSULTA") -> dict:
    """Registra un acceso a una entrada de cuarentena (doc 09 §7.2:
    cada acceso queda registrado con fecha y responsable)."""
    row = conn.execute("SELECT * FROM cuarentena WHERE id = ?",
                       (cuarentena_id,)).fetchone()
    if row is None:
        raise ValidationError("Entrada de cuarentena desconocida.")
    if accion not in ("CONSULTA", "EXPORTAR"):
        raise ValidationError(f"Acción de acceso desconocida: {accion}")
    now = clock.now().isoformat()
    acceso_id = str(uuid.uuid4())
    conn.execute("INSERT INTO cuarentena_accesos (id, cuarentena_id, actor_id,"
                 " fecha, accion) VALUES (?,?,?,?,?)",
                 (acceso_id, cuarentena_id, actor_id, now, accion))
    conn.commit()
    audit_log.append(conn, accion="bh.cuarentena.acceso", objeto_tipo="Cuarentena",
                     objeto_id=cuarentena_id, usuario_id=actor_id,
                     detalle=f"{row['codigo']} {accion}")
    return {"id": acceso_id, "cuarentena_id": cuarentena_id,
            "actor_id": actor_id, "fecha": now, "accion": accion}


def list_quarantine_access(conn, cuarentena_id: str) -> list[dict]:
    rows = conn.execute("SELECT * FROM cuarentena_accesos WHERE cuarentena_id=?"
                        " ORDER BY fecha", (cuarentena_id,)).fetchall()
    return [dict(r) for r in rows]


def quarantine_detail(conn, *, actor_id: str, cuarentena_id: str) -> dict:
    """Detalle de una entrada de cuarentena con su ficha BH y su historial
    de accesos. La consulta misma queda registrada (cadena de custodia).
    La vista nunca ejecuta el archivo: solo lectura de la ficha y el hash.
    La consulta exige incidente.gestionar: el Lector consulta informes e
    incidentes, pero no abre elementos en cuarentena (doc 12 §3.8)."""
    rbac.require(conn, actor_id, "incidente.gestionar")
    row = conn.execute("SELECT * FROM cuarentena WHERE id = ?",
                       (cuarentena_id,)).fetchone()
    if row is None:
        raise ValidationError("Entrada de cuarentena desconocida.")
    log_quarantine_access(conn, actor_id=actor_id, cuarentena_id=cuarentena_id)
    d = dict(row)
    d["ficha"] = get_bh_ficha(conn, d["hallazgo_id"])
    d["accesos"] = list_quarantine_access(conn, cuarentena_id)
    return d
