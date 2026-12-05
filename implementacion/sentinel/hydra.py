"""Prueba controlada de robustez de inicio de sesion con THC Hydra (DC-02).

Doc 06 §4.8 y §10; doc 07 §5 RT-05 y §6; doc 13 §3.11/§3.12; doc 14 4.6.

Reglas no negociables (R1–R7), todas deben cumplirse a la vez:
- R1: solo contra activos con registro de autorizacion DC-01 valido y
  vigente (propio verificado, o tercero con Registro de Autorizacion).
- R2: solo cuentas de PRUEBA en despliegue aislado o staging autorizado.
  NUNCA cuentas reales de produccion. **En esta fase, solo servicios de
  prueba LOCALES (127.0.0.1 / localhost) creados como fixtures** — el
  staging remoto queda PENDIENTE (necesita la salida S-4 y la lista A de
  la Fase 6). Decision D1 de Fase 4, documentada en el informe tecnico.
- R3: aprobacion en 9 pasos (solo el Propietario), alcance exacto.
- R4: rate limiting + ventana definida (max. 60 min por prueba).
- R5: NUNCA extraer, mostrar ni almacenar credenciales: el resultado por
  cuenta de prueba es solo `Resiste` / `No resiste`. La salida bruta de
  Hydra (que contiene la clave encontrada) se analiza EN MEMORIA y se
  descarta de inmediato: nunca se escribe en disco, en la base de datos,
  en evidencias ni en el registro. El archivo de restauracion de Hydra
  se crea en un directorio temporal que se borra tras cada ejecucion.
- R6: cada ejecucion queda en el registro inmutable (intentos, ritmo
  configurado y efectivo, duracion, version de Hydra, resultado por
  cuenta) y en la tabla ejecuciones_hydra.
- R7: version exacta + hash en el manifiesto de herramientas (v9.9).

Protocolos de la lista cerrada en esta fase: `http-post-form` (formulario
de inicio de sesion del fixture local) y `ssh` (modulo disponible; sin
servidor SSH local en el entorno aislado, la prueba viva de SSH queda
PENDIENTE y solo se verifica la disponibilidad del modulo). FTP/SMB no
estan compilados en este entorno y se rechazan como NO_SOPORTADO.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
import uuid
from pathlib import Path

from . import approvals, audit_log, clock, config, third_party
from .errors import PermissionDenied, ValidationError

HYDRA_VERSION_FIJADA = "9.9"
HYDRA_BINARY_NAME = "hydra"
# Rate limiting de Fase 4 (R4): maximo 120 intentos/minuto por ejecucion.
HYDRA_MAX_INTENTOS_POR_MINUTO = 120
HYDRA_MIN_INTENTOS_POR_MINUTO = 1
# Protocolos admitidos en esta fase (lista cerrada, doc 06 §10.2).
PROTOCOLOS_PERMITIDOS = {"http-post-form", "ssh"}
# Mensaje de fallo del formulario del fixture (para http-post-form).
# Se fija por objetivo en la ejecucion; el valor por defecto es el del
# fixture local de Fase 4.
FORM_FALLO_POR_DEFECTO = "Credenciales incorrectas"

# El "login:" real va precedido por espacios; "/login:" del campo misc:
# de Hydra no debe casar (ahi vendria "user=^USER^...").
_LINEA_LOGIN_RE = re.compile(r"(?:^|\s)login:\s*(\S+)")


def default_tools_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "tools"


def locate_hydra(*, tools_dir: Path | None = None) -> Path | None:
    """Localiza el binario de Hydra instalado por la Fase 4."""
    base = tools_dir or default_tools_dir()
    for candidato in (base / "hydra" / "bin" / "hydra",
                      base / "hydra" / "hydra",
                      base / "hydra"):
        if candidato.is_file() and os.access(candidato, os.X_OK):
            return candidato
    return None


def hydra_version(binary: Path) -> str | None:
    """Version real del binario (`hydra -h`, primera linea: Hydra vX.Y)."""
    try:
        out = subprocess.run([str(binary), "-h"], capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"Hydra v(\d+\.\d+(?:\.\d+)?)", out.stdout + out.stderr)
    return m.group(1) if m else None


def modulo_disponible(binary: Path, modulo: str) -> bool:
    """¿El modulo esta compilado? (`hydra -U <modulo>`; no prueba nada vivo)."""
    try:
        out = subprocess.run([str(binary), "-U", modulo], capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return f"Help for module {modulo}" in (out.stdout + out.stderr)


def _es_local(url: str) -> bool:
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return False
    return host in ("127.0.0.1", "localhost", "::1")


def _cubre_incluyendo_consumida(conn, autorizacion_id: str, *, activo_id: str,
                               paso: str, dominio: str) -> tuple[bool, str]:
    """¿La autorizacion cubre activo/paso/dominio/ventana aunque ya este
    CONSUMIDA? La usa solo la ejecucion Hydra ligada a una prueba RT-05:
    la tecnica manual de la prueba consume la AUT al completar su trabajo
    (jobs.finish_job), y la ejecucion Hydra es la segunda parte de ESA
    MISMA prueba bajo la MISMA aprobacion en 9 pasos (doc 07 §6: la
    capacidad Hydra se desbloquea con esa aprobacion, no con otra). La
    ventana debe seguir abierta; REVOCADA/DENEGADA/EXPIRADA no valen."""
    aut = approvals.get_authorization(conn, autorizacion_id)
    now = clock.now()
    if aut["estado"] not in ("VIGENTE", "CONSUMIDA"):
        return False, f"Autorización {aut['estado']}"
    from datetime import datetime
    if not (datetime.fromisoformat(aut["ventana_inicio"]) <= now
            <= datetime.fromisoformat(aut["ventana_fin"])):
        return False, "Ventana vencida"
    if aut["activo_id"] != activo_id:
        return False, "Activo distinto al autorizado"
    if paso not in aut["pruebas_permitidas"]:
        return False, "Paso no autorizado"
    if dominio not in aut["dominios_autorizados"]:
        return False, "Dominio no autorizado"
    return True, ""


def validar_objetivo(conn, *, objetivo: str, protocolo: str,
                     cuentas_prueba: list[str], autorizacion_id: str,
                     activo_id: str, dominio: str,
                     intentos_por_minuto: int,
                     diccionario: Path,
                     consumida_ok: bool = False) -> dict:
    """Puerta de entrada de objetivos (doc 06 §10.2). Devuelve el objetivo
    normalizado o deniega con el motivo exacto; el intento bloqueado queda
    registrado en el registro de auditoria.

    Comprobaciones, en orden: protocolo en lista cerrada; objetivo local
    (Fase 4: solo 127.0.0.1/localhost); activo registrado; autorizacion
    interna vigente que cubra activo + paso REDTEAM + dominio + ventana
    (incluye el registro DC-01 para terceros); cuentas de prueba
    declaradas (lista no vacia, sin duplicados); diccionario existente y
    dentro del limite de intentos; rate limit dentro del rango de Fase 4.
    """
    if protocolo not in PROTOCOLOS_PERMITIDOS:
        motivo = (f"Protocolo {protocolo} fuera de la lista cerrada de Fase 4 "
                  f"({sorted(PROTOCOLOS_PERMITIDOS)}).")
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    if not _es_local(objetivo):
        motivo = ("Fase 4: Hydra solo trabaja contra servicios de prueba "
                  "LOCALES (127.0.0.1/localhost). El objetivo no es local.")
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    activo = conn.execute("SELECT * FROM activos WHERE id = ?",
                          (activo_id,)).fetchone()
    if activo is None:
        motivo = "Activo desconocido: registra el activo antes de continuar."
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    permitido, motivo_aut = (
        _cubre_incluyendo_consumida(
            conn, autorizacion_id, activo_id=activo_id, paso="REDTEAM",
            dominio=dominio)
        if consumida_ok else
        approvals.execution_allowed(
            conn, autorizacion_id, activo_id=activo_id, paso="REDTEAM",
            dominio=dominio))
    if not permitido:
        motivo = (f"Sin autorizacion vigente para REDTEAM en {dominio}: "
                  f"{motivo_aut}")
        _bloqueado(conn, objetivo, motivo)
        raise PermissionDenied(motivo)
    if activo["origen"] == "TERCERO" and not third_party.has_valid_registro(conn, activo_id):
        motivo = ("Activo de tercero sin Registro de Autorizacion DC-01 "
                  "valido y vigente: no hay pruebas activas contra el.")
        _bloqueado(conn, objetivo, motivo)
        raise PermissionDenied(motivo)
    if not cuentas_prueba or len(set(cuentas_prueba)) != len(cuentas_prueba):
        motivo = ("Alcance — cuentas de prueba: la lista debe ser no vacia "
                  "y sin duplicados.")
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    if not Path(diccionario).is_file():
        motivo = f"Diccionario inexistente: {diccionario}"
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    n_entradas = sum(1 for _ in Path(diccionario).read_text(
        encoding="utf-8", errors="replace").splitlines() if _.strip())
    total_intentos = n_entradas * len(cuentas_prueba)
    if total_intentos == 0:
        motivo = "Diccionario vacio: no hay intentos que realizar."
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    if not (HYDRA_MIN_INTENTOS_POR_MINUTO
            <= intentos_por_minuto <= HYDRA_MAX_INTENTOS_POR_MINUTO):
        motivo = (f"Limite de intentos fuera de rango de Fase 4 "
                  f"({HYDRA_MIN_INTENTOS_POR_MINUTO}–"
                  f"{HYDRA_MAX_INTENTOS_POR_MINUTO}/min).")
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    # Ajuste de la ventana al ritmo GARANTIZADO (V-01): el ritmo real no
    # supera 60/espera_c (ver _parametros_ritmo); la comprobación anterior
    # usaba el límite configurado como si fuera el ritmo real y permitía
    # trabajos que no caben en la ventana.
    _tareas, _espera_c = _parametros_ritmo(intentos_por_minuto)
    ritmo_maximo = _ritmo_garantizado(_tareas, _espera_c)
    minutos_max = config.JOB_MAX_DURATION.total_seconds() / 60
    if total_intentos > ritmo_maximo * minutos_max:
        motivo = (f"El diccionario ({total_intentos} intentos) excede el "
                  f"limite de la ventana de 60 min al ritmo garantizado "
                  f"({ritmo_maximo:.0f}/min, no al configurado de "
                  f"{intentos_por_minuto}/min).")
        _bloqueado(conn, objetivo, motivo)
        raise ValidationError(motivo)
    return {"objetivo": objetivo, "protocolo": protocolo,
            "cuentas_prueba": list(cuentas_prueba),
            "intentos_totales_max": total_intentos,
            "entradas_diccionario": n_entradas}


def _bloqueado(conn, objetivo: str, motivo: str) -> None:
    audit_log.append(conn, accion="hydra.objetivo_bloqueado",
                     objeto_tipo="Hydra", resultado="DENEGADO",
                     detalle=f"objetivo={objetivo}; {motivo}")


def _parametros_ritmo(intentos_por_minuto: int) -> tuple[int, int]:
    """Parámetros (-t, -c) que GARANTIZAN el límite de ritmo (V-01).

    Hydra 9.9 (`hydra -h`):
    - `-w` es el tiempo máximo de espera de RESPUESTA, no una pausa entre
      intentos.
    - `-W` es la pausa entre conexiones de cada hilo.
    - `-c` es la pausa en segundos por intento de login en TODOS los
      hilos (y fuerza `-t 1`).

    La implementación anterior usaba `-t N -w M` creyendo que `-w` era la
    pausa entre intentos: el ritmo efectivo fue ~467/min frente al tope de
    60/min (V-01, HYD-2026-001: 20 intentos en 2,57 s). Con `-t 1` y
    `-c N`, el ritmo máximo en régimen permanente es 60/N por minuto, así
    que se elige N = ceil(60/límite) para que 60/N ≤ límite siempre.
    Medido en laboratorio (Hydra 9.9 contra fixture local): el coste real
    por intento es ~(N+1) s, así que el ritmo efectivo queda aún por
    debajo del garantizado; ver `ritmo_efectivo`.
    """
    espera_c = max(1, math.ceil(60 / intentos_por_minuto))
    return 1, espera_c


def _ritmo_garantizado(tareas: int, espera_c: int) -> float:
    """Ritmo máximo en régimen permanente (intentos/min) con -t y -c.

    Con -c la pausa es global (fuerza -t 1): 60/espera_c. Si tareas > 1,
    se calcula de forma conservadora como si cada hilo tuviera su propia
    pausa (-W): tareas * 60/espera_c. Con espera_c < 1 no hay garantía
    (ritmo infinito)."""
    if espera_c < 1:
        return float("inf")
    if tareas <= 1:
        return 60.0 / espera_c
    return tareas * 60.0 / espera_c


def verificar_ritmo_garantizable(tareas: int, espera_c: int,
                                 limite: int) -> None:
    """Comprobación previa (V-01): impide ejecutar si los parámetros no
    pueden garantizar el límite configurado. No ejecuta nada: solo valida
    la aritmética del limitador y deniega con el motivo exacto."""
    if tareas < 1 or espera_c < 1:
        raise ValidationError(
            f"Parámetros de ritmo inválidos: -t {tareas} -c {espera_c}.")
    garantizado = _ritmo_garantizado(tareas, espera_c)
    if garantizado > limite:
        raise ValidationError(
            f"El límite de {limite} intentos/min no puede garantizarse "
            f"con -t {tareas} -c {espera_c} "
            f"(ritmo garantizado {garantizado:.1f}/min).")


def ritmo_efectivo(intentos: int, n_invocaciones: int,
                   duracion_s: float) -> float:
    """Ritmo efectivo en régimen permanente (intentos/min).

    El primer intento de cada invocación es inmediato (ráfaga inicial de
    1 intento por hilo con -t 1); se excluyen esos intentos iniciales del
    conteo para no falsear la medida. Si no hay intentos medibles
    (intentos <= invocaciones) o la duración es nula, 0.0.
    """
    medibles = intentos - n_invocaciones
    if medibles <= 0 or duracion_s <= 0:
        return 0.0
    return round(medibles / duracion_s * 60.0, 2)


def _parsear_resultado(salida: str, cuentas: list[str]) -> dict[str, str]:
    """Extrae SOLO el booleano por cuenta de la salida de Hydra.

    La salida contiene la clave encontrada; aqui solo se lee el nombre de
    usuario de cada linea de exito y se descarta el resto de la linea (y
    toda la salida) de inmediato. Nunca se devuelve ni se guarda la clave.
    """
    encontrados = set()
    for linea in salida.splitlines():
        if "login:" in linea and "password:" in linea:
            m = _LINEA_LOGIN_RE.search(linea)
            if m and m.group(1) in cuentas:
                encontrados.add(m.group(1))
    return {c: ("No resiste" if c in encontrados else "Resiste")
            for c in cuentas}


def ejecutar_hydra(conn, *, binary: Path, objetivo: str, protocolo: str,
                   cuentas_prueba: list[str], diccionario: Path,
                   intentos_por_minuto: int,
                   form_fallo: str = FORM_FALLO_POR_DEFECTO,
                   timeout_s: int | None = None) -> dict:
    """Ejecuta Hydra contra el objetivo local, una invocacion por cuenta.

    Devuelve solo: version, objetivo, protocolo, resultado por cuenta
    (Resiste/No resiste), intentos realizados, duracion y rate limit.
    La salida bruta de Hydra se analiza en memoria y se descarta; el
    directorio de trabajo temporal (con el archivo de restauracion) se
    borra siempre, se encuentre o no una clave.
    """
    version = hydra_version(binary)
    if version != HYDRA_VERSION_FIJADA:
        raise ValidationError(
            f"Version de Hydra no fijada: {version} (se exige "
            f"{HYDRA_VERSION_FIJADA}).")
    # El diccionario DEBE ser absoluto: Hydra se ejecuta con cwd en un
    # directorio temporal (para el archivo de restauracion) y una ruta
    # relativa -P no existiria ahi: Hydra saldria en milisegundos sin
    # intentar nada (duracion ~0.01s, 0 lineas de exito) y el resultado
    # seria un falso "Resiste" para todas las cuentas. Lo vio el humo
    # de Fase 4 (HYD-2026-001) y lo corrige esta linea.
    diccionario = Path(diccionario).resolve()
    url = urllib.parse.urlparse(objetivo)
    puerto = url.port
    tareas, espera = _parametros_ritmo(intentos_por_minuto)
    # Comprobación previa (V-01): si los parámetros no pueden garantizar
    # el límite configurado, no se ejecuta nada (ni siquiera se lanza
    # Hydra). La denegación se propaga como ValidationError al llamador.
    verificar_ritmo_garantizable(tareas, espera, intentos_por_minuto)
    if timeout_s is None:
        timeout_s = int(config.JOB_MAX_DURATION.total_seconds())
    resultados: dict[str, str] = {}
    intentos = 0
    inicio = time.monotonic()
    tmp = Path(tempfile.mkdtemp(prefix="zayd-a-hydra-"))
    try:
        for cuenta in cuentas_prueba:
            if protocolo == "http-post-form":
                # V-01: -c (pausa por intento, global) y NO -w (tiempo de
                # espera de respuesta, que no frena el ritmo).
                cmd = [str(binary), "-I", "-l", cuenta, "-P", str(diccionario),
                       "-t", str(tareas), "-c", str(espera)]
                if puerto:
                    cmd += ["-s", str(puerto)]
                cmd += [url.hostname or "127.0.0.1", "http-post-form",
                        f"{url.path or '/login'}:user=^USER^&password=^PASS^"
                        f":F={form_fallo}"]
            elif protocolo == "ssh":
                # V-01: -c (pausa por intento, global) y NO -w.
                cmd = [str(binary), "-I", "-l", cuenta, "-P", str(diccionario),
                       "-t", str(tareas), "-c", str(espera)]
                if puerto:
                    cmd += ["-s", str(puerto)]
                cmd += [url.hostname or "127.0.0.1", "ssh"]
            else:  # Inalcanzable: validar_objetivo ya filtro el protocolo.
                raise ValidationError(f"Protocolo no soportado: {protocolo}")
            restante = timeout_s - (time.monotonic() - inicio)
            if restante <= 0:
                raise ValidationError("Ventana de ejecucion agotada.")
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=min(restante, timeout_s),
                                      cwd=str(tmp))
            except subprocess.TimeoutExpired:
                raise ValidationError("Hydra excedio el tiempo maximo (60 min).")
            salida = proc.stdout + proc.stderr
            # Intentos reales: la ultima linea STATUS de Hydra
            # ("N tries in ..."); si no aparece, el maximo del diccionario.
            m_intentos = re.findall(r"(\d+) tries in", salida)
            intentos += (int(m_intentos[-1]) if m_intentos else sum(
                1 for _ in Path(diccionario).read_text(
                    encoding="utf-8", errors="replace").splitlines()
                if _.strip()))
            resultados.update(_parsear_resultado(salida, [cuenta]))
            del salida  # Descarte inmediato: la salida bruta contiene claves.
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    duracion = round(time.monotonic() - inicio, 2)
    return {"version_hydra": version, "objetivo": objetivo,
            "protocolo": protocolo, "resultados": resultados,
            "intentos_realizados": intentos,
            "intentos_por_minuto": intentos_por_minuto,
            "ritmo_efectivo_por_minuto": ritmo_efectivo(
                intentos, len(cuentas_prueba), duracion),
            "duracion_s": duracion}


def registrar_ejecucion(conn, *, actor_id: str, prueba_rt_id: str,
                        resultado: dict) -> dict:
    """Registra la ejecucion (R6): tabla ejecuciones_hydra + registro
    inmutable. Solo booleanos y conteos: ninguna credencial."""
    now = clock.now().isoformat()
    ejecucion_id = str(uuid.uuid4())
    codigo = (f"HYD-{clock.now().year}-"
              f"{conn.execute('SELECT COUNT(*) AS c FROM ejecuciones_hydra').fetchone()['c'] + 1:03d}")
    conn.execute(
        "INSERT INTO ejecuciones_hydra (id, codigo, prueba_rt_id, objetivo,"
        " protocolo, cuentas_prueba, resultados, intentos_realizados,"
        " intentos_por_minuto, ritmo_efectivo_por_minuto, duracion_s,"
        " version_hydra, creado_en)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ejecucion_id, codigo, prueba_rt_id, resultado["objetivo"],
         resultado["protocolo"], json.dumps(list(resultado["resultados"].keys()),
                                            ensure_ascii=False),
         json.dumps(resultado["resultados"], ensure_ascii=False),
         resultado["intentos_realizados"], resultado["intentos_por_minuto"],
         resultado.get("ritmo_efectivo_por_minuto", 0.0),
         resultado["duracion_s"], resultado["version_hydra"], now))
    conn.commit()
    resumen = ", ".join(f"{c}={r}" for c, r in resultado["resultados"].items())
    audit_log.append(conn, accion="hydra.ejecutar", objeto_tipo="Hydra",
                     objeto_id=ejecucion_id, usuario_id=actor_id,
                     detalle=f"{codigo} {resultado['protocolo']} "
                             f"intentos={resultado['intentos_realizados']} "
                             f"limite={resultado['intentos_por_minuto']}/min "
                             f"ritmo_efectivo="
                             f"{resultado.get('ritmo_efectivo_por_minuto', 0.0)}/min "
                             f"duracion={resultado['duracion_s']}s; {resumen}")
    return get_ejecucion(conn, ejecucion_id)


def get_ejecucion(conn, ejecucion_id: str) -> dict:
    row = conn.execute("SELECT * FROM ejecuciones_hydra WHERE id = ?",
                       (ejecucion_id,)).fetchone()
    if row is None:
        raise ValidationError("Ejecucion Hydra desconocida.")
    d = dict(row)
    d["cuentas_prueba"] = json.loads(d["cuentas_prueba"])
    d["resultados"] = json.loads(d["resultados"])
    return d


def list_ejecuciones(conn, *, prueba_rt_id: str | None = None) -> list[dict]:
    if prueba_rt_id:
        rows = conn.execute(
            "SELECT * FROM ejecuciones_hydra WHERE prueba_rt_id=? ORDER BY creado_en",
            (prueba_rt_id,)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM ejecuciones_hydra ORDER BY creado_en").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["cuentas_prueba"] = json.loads(d["cuentas_prueba"])
        d["resultados"] = json.loads(d["resultados"])
        out.append(d)
    return out
