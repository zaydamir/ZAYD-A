"""CLI local de SENTINEL PRO — Fase 1.

Uso:  python -m sentinel <comando> [opciones]
       (con el entorno virtual del proyecto activado o .venv/bin/python)

La CLI es la interfaz de esta fase: no hay despliegue ni servidor público.
El servidor local (`serve`) es solo para el panel vacío en localhost.
El token de sesión del operador se guarda en `data/.session` (0600, local).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import approvals, assets, audit_log, auth, backdoor, blueteam, clock, config, db, engines, evidence, hydra, integrity, jobs, limits, rbac, redteam, third_party
from .fixtures import FixtureHost
from .secrets_store import SecretsStore

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("SENTINEL_DATA", ROOT / "data"))
DB_PATH = DATA / "sentinel.db"
SESSION_FILE = DATA / ".session"


def _data() -> tuple[sqlite3.Connection, SecretsStore, FixtureHost, Path]:
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "secrets").mkdir(exist_ok=True)
    (DATA / "fixtures").mkdir(exist_ok=True)
    conn = db.init_db(DB_PATH)
    secrets = SecretsStore(DATA / "secrets")
    fixtures = FixtureHost(DATA / "fixtures")
    evidence.init_evidence_store(DATA / "evidencias")
    return conn, secrets, fixtures, DATA


def _save_token(token: str) -> None:
    SESSION_FILE.write_text(token, encoding="utf-8")
    os.chmod(SESSION_FILE, 0o600)


def _load_token() -> str | None:
    return SESSION_FILE.read_text(encoding="utf-8").strip() if SESSION_FILE.exists() else None


def _session(conn) -> dict:
    token = _load_token()
    if not token:
        sys.exit("Sin sesión. Inicia sesión con: python -m sentinel login")
    ses = auth.validate_token(conn, token)
    if ses.get("token_rotado"):
        _save_token(ses["token_rotado"])
        print("[sesión rotada: identificador nuevo guardado]")
    return ses


def _out(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def cmd_init(args) -> None:
    conn, *_ = _data()
    print(f"Base de datos inicializada en {DB_PATH}")
    print("Roles sembrados:", ", ".join(config.ROLES))
    print("Lista A (orígenes S-1/S-5/S-6): solo inventario; las URLs y "
          "fingerprints los fija el Propietario (control 02 §7.3).")


def cmd_seed_demo(args) -> None:
    """Crea usuarios DEMO-SIMULADO (uno por rol) y un activo de fixture.
    Contraseñas SOLO de prueba, locales, documentadas en el README."""
    conn, secrets, fixtures, _ = _data()
    demo = [
        ("Propietario Demo", "propietario@demo.local", "Demo-Propietario-2026", "PROPIETARIO"),
        ("Administrador Demo", "admin@demo.local", "Demo-Administrador-2026", "ADMINISTRADOR"),
        ("Analista Demo", "analista@demo.local", "Demo-Analista-2026", "ANALISTA"),
        ("Verificador Demo", "verificador@demo.local", "Demo-Verificador-2026", "VERIFICADOR"),
        ("Lector Demo", "lector@demo.local", "Demo-Lector-2026", "LECTOR"),
    ]
    created = []
    for nombre, correo, pwd, rol in demo:
        if auth.get_user_by_email(conn, correo):
            continue
        u = auth.create_user(conn, secrets, nombre=nombre, correo=correo,
                             password=pwd, rol=rol)
        created.append({"correo": correo, "rol": rol, "id": u["id"]})
        # MFA obligatorio para Propietario, Administrador y Analista: el seed
        # lo configura y muestra el secreto UNA vez (SOLO demo, local).
        if rol in ("PROPIETARIO", "ADMINISTRADOR", "ANALISTA"):
            res = auth.setup_mfa(conn, secrets, user_id=u["id"])
            print(f"\n[MFA DEMO — {rol}] secreto TOTP (una sola vez): {res['secret']}")
            print(f"  URI: {res['otpauth_uri']}")
            print(f"  Códigos de recuperación: {', '.join(res['recovery_codes'])}")
    print(f"\nUsuarios DEMO creados: {len(created)} (los ya existentes se omiten)")
    _out(created)
    print("Contraseñas de prueba en README.md (SOLO locales, DEMO-SIMULADO).")


def cmd_user_create(args) -> None:
    conn, secrets, *_ = _data()
    ses = _session(conn)
    pwd = args.password or getpass.getpass("Contraseña (mín. 12 caracteres): ")
    u = auth.create_user(conn, secrets, nombre=args.nombre, correo=args.correo,
                         password=pwd, rol=args.rol, creado_por=ses["usuario_id"])
    _out(u)


def cmd_mfa_setup(args) -> None:
    conn, secrets, *_ = _data()
    ses = _session(conn)
    res = auth.setup_mfa(conn, secrets, user_id=ses["usuario_id"])
    print("Secreto TOTP (se muestra UNA sola vez; guárdalo en tu app autenticadora):")
    print("  Secreto:", res["secret"])
    print("  URI:", res["otpauth_uri"])
    print("Códigos de recuperación (un solo uso, guárdalos):")
    for c in res["recovery_codes"]:
        print("  ", c)


def cmd_login(args) -> None:
    conn, secrets, *_ = _data()
    pwd = args.password or getpass.getpass("Contraseña: ")
    res = auth.login(conn, secrets, correo=args.correo, password=pwd,
                     dispositivo=args.dispositivo or "cli-local",
                     ip_origen="127.0.0.1", mfa_code=args.mfa)
    _save_token(res["token"])
    print(f"Sesión iniciada: {res['usuario']['nombre']} ({res['usuario']['rol']})")
    print(f"Expira (absoluta, 8 h): {res['expira_en']}")
    print("Token guardado en data/.session (0600). No lo compartas.")


def cmd_logout(args) -> None:
    conn, *_ = _data()
    token = _load_token()
    if token:
        try:
            auth.logout(conn, token)
        except Exception as e:
            print(f"Aviso: {e}")
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()
    print("Sesión cerrada.")


def cmd_whoami(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(auth.get_user(conn, ses["usuario_id"]))


def cmd_sessions(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(auth.list_sessions(conn, user_id=ses["usuario_id"], actor_id=ses["usuario_id"]))


def cmd_revoke_session(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    auth.revoke_session(conn, actor_id=ses["usuario_id"], sesion_id=args.sesion_id,
                        motivo=args.motivo or "Revocada por el usuario")
    print("Sesión revocada (inmediata, sin reanudación).")


def cmd_step_up(args) -> None:
    conn, secrets, *_ = _data()
    ses = _session(conn)
    code = args.code or getpass.getpass("Código TOTP: ")
    auth.verify_step_up(conn, secrets, sesion_id=ses["id"],
                        user_id=ses["usuario_id"], code=code)
    print("Segundo factor verificado: ventana step-up de 15 min abierta.")


# ---------------------------------------------------------------- activos

def cmd_asset_register(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    a = assets.register_asset(conn, actor_id=ses["usuario_id"], nombre=args.nombre,
                              tipo=args.tipo, ubicacion=args.ubicacion,
                              propietario_id=ses["usuario_id"],
                              descripcion=args.descripcion or "",
                              origen=args.origen)
    _out(a)


def cmd_asset_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    rows = conn.execute("SELECT id, nombre, tipo, ubicacion, estado,"
                        " estado_verificacion, metodo_verificacion,"
                        " verificado_en, verificacion_caduca_en FROM activos"
                        " ORDER BY creado_en").fetchall()
    _out([dict(r) for r in rows])


def cmd_asset_token(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    res = assets.issue_verification_token(conn, actor_id=ses["usuario_id"],
                                          asset_id=args.asset_id, metodo=args.metodo)
    print("Token de un solo uso (se muestra UNA vez; caduca en 7 días):")
    print("  Token:", res["token"])
    print("  Dominio:", res["dominio"], "| Método:", res["metodo"])
    if args.metodo == "V-1":
        print(f"  Publica el archivo: https://{res['dominio']}/sentinel-verify-<TOKEN>.txt")
        print("  (En esta fase, simúlalo con: python -m sentinel fixture-publish-v1)")
    elif args.metodo == "V-2":
        print(f"  Publica el TXT: sentinel-verify=<TOKEN> en {res['dominio']}")
        print("  (En esta fase, simúlalo con: python -m sentinel fixture-publish-v2)")


def cmd_fixture_publish(args) -> None:
    _, _, fixtures, _ = _data()
    dominio = args.dominio
    if args.metodo == "V-1":
        fixtures.publish_v1_file(dominio, args.token)
        print(f"Fixture V-1 publicado para {dominio} (DEMO-SIMULADO, local).")
    else:
        fixtures.publish_v2_txt(dominio, args.token)
        print(f"Fixture V-2 publicado para {dominio} (DEMO-SIMULADO, local).")


def cmd_asset_verify(args) -> None:
    conn, _, fixtures, _ = _data()
    ses = _session(conn)
    if args.metodo == "V-1":
        a = assets.verify_v1(conn, fixtures, actor_id=ses["usuario_id"],
                             asset_id=args.asset_id, token=args.token)
    elif args.metodo == "V-2":
        a = assets.verify_v2(conn, fixtures, actor_id=ses["usuario_id"],
                             asset_id=args.asset_id, token=args.token)
    else:
        a = assets.verify_v3(conn, actor_id=ses["usuario_id"], asset_id=args.asset_id,
                             declarante_id=args.declarante, revisor_id=args.revisor,
                             referencia_documento=args.referencia or "",
                             declaracion=args.declaracion or "")
    print(f"Activo {a['nombre']}: {a['estado_verificacion']} "
          f"(verificación válida hasta {a['verificacion_caduca_en']})")


def cmd_asset_exclude(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    a = assets.exclude_asset(conn, actor_id=ses["usuario_id"], asset_id=args.asset_id,
                             motivo=args.motivo)
    print(f"Activo {a['nombre']}: EXCLUIDO ({a['motivo_exclusion']})")


def cmd_expire_verifications(args) -> None:
    conn, *_ = _data()
    _session(conn)
    afectados = assets.expire_verifications(conn)
    print(f"Verificaciones caducadas (90 días) → EXCLUIDO: {len(afectados)}")
    _out(afectados)


# ------------------------------------------------- registros de autorización (DC-01)

def cmd_authz_create(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    vf = datetime.fromisoformat(args.vencimiento).replace(tzinfo=timezone.utc)
    r = third_party.create_registro(
        conn, actor_id=ses["usuario_id"], activo_id=args.asset_id,
        autorizador_nombre=args.autorizador, relacion=args.relacion,
        contacto=args.contacto, alcance=args.alcance, fecha_vencimiento=vf)
    print("Registro de Autorización creado (DC-01). Hash de integridad:")
    print(f"  {r['hash']}")
    _out(r)


def cmd_authz_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(third_party.list_registros(conn, args.asset_id))


def cmd_authz_revoke(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    r = third_party.revoke_registro(conn, actor_id=ses["usuario_id"],
                                    registro_id=args.registro_id, motivo=args.motivo)
    print(f"Registro {r['id']}: REVOCADA (sin reactivación).")


def cmd_authz_expire(args) -> None:
    conn, *_ = _data()
    _session(conn)
    afectados = third_party.expire_registros(conn)
    print(f"Registros de autorización vencidos → EXPIRADA: {len(afectados)}")
    _out(afectados)


# ------------------------------------------------------------- aprobaciones

def cmd_request_create(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    pasos = [p.strip() for p in args.pasos.split(",") if p.strip()]
    sol = approvals.create_request(conn, actor_id=ses["usuario_id"],
                                   activo_id=args.activo_id, titulo=args.titulo,
                                   alcance=args.alcance, pruebas_propuestas=pasos)
    _out(sol)


def cmd_request_review(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    dominios = [d.strip() for d in args.dominios.split(",") if d.strip()]
    vi = datetime.fromisoformat(args.ventana_inicio).replace(tzinfo=timezone.utc)
    vf = datetime.fromisoformat(args.ventana_fin).replace(tzinfo=timezone.utc)
    sol = approvals.submit_for_review(conn, actor_id=ses["usuario_id"],
                                      solicitud_id=args.solicitud_id,
                                      dominios_autorizados=dominios,
                                      ventana_inicio=vi, ventana_fin=vf)
    _out(sol)


def cmd_request_approve(args) -> None:
    conn, secrets, *_ = _data()
    ses = _session(conn)
    aut = approvals.approve(conn, secrets, actor_id=ses["usuario_id"],
                            solicitud_id=args.solicitud_id, sesion_id=ses["id"],
                            motivo=args.motivo or "")
    print(f"Autorización {aut['codigo']}: {aut['estado']} (ventana "
          f"{aut['ventana_inicio']} → {aut['ventana_fin']})")
    _out(aut)


def cmd_request_deny(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    aut = approvals.deny(conn, actor_id=ses["usuario_id"],
                         solicitud_id=args.solicitud_id, motivo=args.motivo)
    print(f"Autorización {aut['codigo']}: DENEGADA")


def cmd_request_revoke(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    aut = approvals.revoke(conn, actor_id=ses["usuario_id"],
                           solicitud_id=args.solicitud_id, motivo=args.motivo)
    print(f"Autorización {aut['codigo']}: REVOCADA")


def cmd_request_cancel(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    sol = approvals.cancel(conn, actor_id=ses["usuario_id"],
                           solicitud_id=args.solicitud_id, motivo=args.motivo)
    print(f"Solicitud {sol['codigo']}: CANCELADA")


def cmd_request_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    rows = conn.execute("SELECT codigo, activo_id, solicitada_por, titulo,"
                        " paso_actual, estado FROM solicitudes ORDER BY creada_en").fetchall()
    _out([dict(r) for r in rows])


# ---------------------------------------------------------------- trabajos

def cmd_job_submit(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    job = jobs.submit_job(conn, actor_id=ses["usuario_id"],
                          auditoria_id=args.auditoria_id,
                          autorizacion_id=args.autorizacion_id,
                          motor="esqueleto-demo", nombre=args.nombre,
                          paso_pipeline=args.paso, entrada_ref=args.entrada,
                          dominio=args.dominio)
    _out(job)


def cmd_job_run(args) -> None:
    conn, *_ = _data()
    _session(conn)
    job = jobs.run_next_job(conn)
    if job is None:
        pendientes = conn.execute(
            "SELECT COUNT(*) AS c FROM trabajos WHERE estado='EN_COLA'"
            " AND motor != 'esqueleto-demo'").fetchone()["c"]
        if pendientes:
            print(f"No hay trabajos DEMO en cola. Hay {pendientes} trabajo(s) Blue Team:"
                  " usa bt-flow-run.")
        else:
            print("No hay trabajos en cola.")
    else:
        _out(job)


def cmd_job_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(jobs.list_jobs(conn, args.auditoria_id))


def cmd_job_retry(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(jobs.retry_failed_job(conn, actor_id=ses["usuario_id"], job_id=args.job_id))


def cmd_emergency(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    res = approvals.emergency_stop(conn, actor_id=ses["usuario_id"], motivo=args.motivo)
    print("INTERRUPTOR DE EMERGENCIA ACTIVADO (sin reanudación):")
    _out(res)


# ------------------------------------------------------------ registro/límites

def cmd_audit_verify(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(audit_log.verify_chain(conn))


def cmd_audit_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(audit_log.list_entries(conn, limit=args.limit))


def cmd_limits(args) -> None:
    _, _, _, data = _data()
    _out(limits.resource_report(data / "evidencias"))


def cmd_dashboard(args) -> None:
    conn, _, _, data = _data()
    ses = _session(conn)
    user = auth.get_user(conn, ses["usuario_id"])
    n_activos = conn.execute("SELECT COUNT(*) c FROM activos").fetchone()["c"]
    n_ver = conn.execute("SELECT COUNT(*) c FROM activos WHERE estado_verificacion='VERIFICADO'").fetchone()["c"]
    n_sol = conn.execute("SELECT COUNT(*) c FROM solicitudes").fetchone()["c"]
    n_trb = conn.execute("SELECT COUNT(*) c FROM trabajos").fetchone()["c"]
    n_hal = conn.execute("SELECT COUNT(*) c FROM hallazgos").fetchone()["c"]
    n_hal_conf = conn.execute("SELECT COUNT(*) c FROM hallazgos WHERE estado='CONFIRMADO'").fetchone()["c"]
    n_inc = conn.execute("SELECT COUNT(*) c FROM incidentes").fetchone()["c"]
    n_inc_abiertos = conn.execute("SELECT COUNT(*) c FROM incidentes WHERE estado IN ('ABIERTO','INVESTIGANDO','CONTENIDO')").fetchone()["c"]
    chain = audit_log.verify_chain(conn)
    _out({
        "usuario": user["nombre"], "rol": user["rol"],
        "panel": "Dashboard base (Fase 1): estructura sin datos reales",
        "activos_registrados": n_activos, "activos_verificados": n_ver,
        "solicitudes": n_sol, "trabajos": n_trb,
        "blue_team": {"hallazgos": n_hal, "hallazgos_confirmados": n_hal_conf,
                      "incidentes": n_inc, "incidentes_abiertos": n_inc_abiertos},
        "registro_inmutable": {"entradas": chain["entradas"], "integro": chain["ok"]},
        "modulos": {"Blue Team": "ACTIVO (Fase 2)", "Backdoor Hunter": "PENDIENTE (Fase 3)",
                    "Red Team": "PENDIENTE (Fase 4)", "Password Lab": "PENDIENTE (Fase 5)",
                    "Informes": "PENDIENTE (Fase 6)", "Wazuh": "NO INSTALADO (Fase 6)"},
        "etiqueta": "DEMO-SIMULADO donde proceda; los datos reales nunca llevan ese rótulo",
    })


def cmd_serve(args) -> None:
    from .server import run_server
    run_server(port=args.port)


# ------------------------------------------------------------- Blue Team (Fase 2)

def _evidence_base() -> Path:
    return DATA / "evidencias"


def cmd_bt_motor_sync(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(engines.sync_motores(conn, actor_id=ses["usuario_id"]))


def cmd_bt_motor_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(engines.list_motores(conn))


def cmd_bt_flow_submit(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    created = blueteam.submit_flow(
        conn, actor_id=ses["usuario_id"], flujo=args.flujo,
        auditoria_id=args.auditoria_id, autorizacion_id=args.autorizacion_id,
        entrada_ref=args.entrada, dominio=args.dominio)
    print(f"Flujo {args.flujo}: {len(created)} trabajo(s) en cola "
          "(A5, revisión manual, no genera trabajo).")
    _out(created)


def cmd_bt_flow_run(args) -> None:
    conn, *_ = _data()
    _session(conn)
    rules = {}
    if args.rules_yara:
        rules["YARA-X"] = Path(args.rules_yara)
    if args.rules_semgrep:
        rules["Semgrep"] = Path(args.rules_semgrep)
    done = blueteam.run_next_flow_job(conn, evidence_base=_evidence_base(),
                                      rules_paths=rules)
    if done is None:
        print("No hay trabajos Blue Team en cola.")
    else:
        _out(done)


def cmd_bt_finding_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_findings(conn, auditoria_id=args.auditoria_id,
                                estado=args.estado, tipo=args.tipo))


def cmd_bt_finding_show(args) -> None:
    conn, *_ = _data()
    _session(conn)
    h = blueteam.get_finding(conn, args.hallazgo_id)
    h["evidencias"] = blueteam.list_evidences(conn, args.hallazgo_id)
    _out(h)


def cmd_bt_finding_review(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    h = blueteam.review_finding(conn, actor_id=ses["usuario_id"],
                                hallazgo_id=args.hallazgo_id)
    print(f"{h['codigo']}: EN_REVISION (revisión manual A5).")
    _out(h)


def cmd_bt_finding_decide(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    h = blueteam.decide_finding(
        conn, actor_id=ses["usuario_id"], hallazgo_id=args.hallazgo_id,
        decision=args.decision, segunda_tecnica=args.segunda_tecnica,
        contexto_descartado=args.contexto, motivo=args.motivo,
        solucion_recomendada=args.solucion)
    print(f"{h['codigo']}: {h['estado']}")
    _out(h)


def cmd_bt_incident_create(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    inc = blueteam.create_incident_from_finding(
        conn, actor_id=ses["usuario_id"], hallazgo_id=args.hallazgo_id,
        responsable_id=args.responsable_id, titulo=args.titulo)
    print(f"Incidencia {inc['codigo']}: ABIERTO.")
    _out(inc)


def cmd_bt_incident_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_incidents(conn, estado=args.estado,
                                 activo_id=args.activo_id))


def cmd_bt_incident_show(args) -> None:
    conn, *_ = _data()
    _session(conn)
    inc = blueteam.get_incident(conn, args.incidente_id)
    inc["hallazgos"] = blueteam.incident_findings(conn, args.incidente_id)
    inc["notas"] = blueteam.incident_notes(conn, args.incidente_id)
    _out(inc)


def cmd_bt_incident_transition(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    inc = blueteam.transition_incident(
        conn, actor_id=ses["usuario_id"], incidente_id=args.incidente_id,
        nuevo_estado=args.estado, motivo=args.motivo,
        verificacion_ok=args.verificacion,
        verificacion_detalle=args.verificacion_detalle or "")
    print(f"{inc['codigo']}: {inc['estado']}")
    _out(inc)


def cmd_bt_timeline(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_timeline(conn, auditoria_id=args.auditoria_id,
                                tipo=args.tipo, gravedad=args.gravedad,
                                limit=args.limit))


def cmd_bt_quarantine(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    q = blueteam.quarantine_file(
        conn, actor_id=ses["usuario_id"], hallazgo_id=args.hallazgo_id,
        evidencia_id=args.evidencia_id, archivo_origen=Path(args.archivo),
        evidence_base=_evidence_base(), motivo=args.motivo)
    print(f"{q['codigo']}: copia aislada en 02-cuarentena/ (sin ejecutar).")
    _out(q)


def cmd_bt_quarantine_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_quarantine(conn, estado=args.estado))


def cmd_bt_quarantine_delete(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    q = blueteam.quarantine_delete(conn, actor_id=ses["usuario_id"],
                                   cuarentena_id=args.cuarentena_id,
                                   evidence_base=_evidence_base(),
                                   motivo=args.motivo)
    print(f"{q['codigo']}: ELIMINADO (con autorización registrada).")
    _out(q)


def cmd_bt_quarantine_restore(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    q = blueteam.quarantine_restore(conn, actor_id=ses["usuario_id"],
                                    cuarentena_id=args.cuarentena_id,
                                    motivo=args.motivo)
    print(f"{q['codigo']}: RESTAURADO como falso positivo.")
    _out(q)


def cmd_bt_integrity_baseline(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(integrity.build_baseline(conn, actor_id=ses["usuario_id"],
                                  activo_id=args.activo_id,
                                  copia_ref=args.copia_ref, root=Path(args.ruta)))


def cmd_bt_integrity_check(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(integrity.compare_baseline(conn, activo_id=args.activo_id,
                                    copia_ref=args.copia_ref, root=Path(args.ruta)))


def cmd_bt_secret_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_secrets(conn, estado=args.estado))


def cmd_bt_secret_classify(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(blueteam.classify_secret(conn, actor_id=ses["usuario_id"],
                                  secreto_id=args.secreto_id, estado=args.estado,
                                  motivo=args.motivo,
                                  fecha_rotacion=args.fecha_rotacion))


def cmd_bt_evidence_verify(args) -> None:
    conn, _, _, data = _data()
    _session(conn)
    base = data / "evidencias"
    if args.ruta:
        _out(evidence.verify_evidence(base, args.ruta))
    else:
        _out(evidence.verify_manifest(base))


def cmd_bt_false_positives(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(blueteam.list_false_positives(conn))


# ------------------------------------------------- Backdoor Hunter (Fase 3)

def cmd_bh_catalogo(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.list_catalog(gravedad=args.gravedad))


def cmd_bh_scan_submit(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    scan = backdoor.create_scan(
        conn, actor_id=ses["usuario_id"], auditoria_id=args.auditoria_id,
        activo_id=args.activo_id, autorizacion_id=args.autorizacion_id,
        entrada_ref=args.entrada, dominio=args.dominio, demo=not args.real)
    print(f"Escaneo {scan['codigo']} creado (EN_CURSO, "
          f"{'REAL' if args.real else 'DEMO-SIMULADO'}).")
    _out(scan)


def cmd_bh_scan_run(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    rules = {}
    if args.rules_yara:
        rules["YARA-X"] = Path(args.rules_yara)
    if args.rules_semgrep:
        rules["Semgrep"] = Path(args.rules_semgrep)
    tools_dir = Path(args.tools_dir) if args.tools_dir else None
    out = backdoor.run_bh_scan(
        conn, actor_id=ses["usuario_id"], escaneo_id=args.escaneo_id,
        tools_dir=tools_dir, evidence_base=_evidence_base(), rules_paths=rules)
    print(f"Escaneo {out['codigo']} CERRADO: "
          f"{out['resumen']['hallazgos_total']} hallazgo(s), "
          f"{len(out['resumen']['clasificados'])} clasificado(s), "
          f"{len(out['resumen']['sin_clasificar'])} sin clasificar.")
    _out(out)


def cmd_bh_scan_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.list_scans(conn, auditoria_id=args.auditoria_id,
                             estado=args.estado))


def cmd_bh_scan_show(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.get_scan(conn, args.escaneo_id))


def cmd_bh_scan_report(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.scan_report(conn, args.escaneo_id))


def cmd_bh_clasificar(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(backdoor.classify_finding(
        conn, actor_id=ses["usuario_id"], hallazgo_id=args.hallazgo_id,
        etiqueta_realidad=args.etiqueta))


def cmd_bh_clasificar_todos(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    out = backdoor.classify_audit_findings(
        conn, actor_id=ses["usuario_id"], auditoria_id=args.auditoria_id,
        etiqueta_realidad=args.etiqueta)
    print(f"Clasificados: {len(out['clasificados'])}; "
          f"sin clasificar: {len(out['sin_clasificar'])}.")
    _out(out)


def cmd_bh_ficha(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.get_bh_ficha(conn, args.hallazgo_id))


def cmd_bh_correccion(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(backdoor.register_correction(
        conn, actor_id=ses["usuario_id"], hallazgo_id=args.hallazgo_id,
        procedimiento=args.procedimiento, accion=args.accion))


def cmd_bh_verificar(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(backdoor.verify_correction(
        conn, actor_id=ses["usuario_id"], correccion_id=args.correccion_id,
        resultado=args.resultado, tecnica_reescaneo=args.tecnica_reescaneo,
        segunda_tecnica=args.segunda_tecnica, detalle=args.detalle))


def cmd_bh_correcciones(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.list_corrections(conn, hallazgo_id=args.hallazgo_id,
                                  estado=args.estado))


def cmd_bh_quarantine_show(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    _out(backdoor.quarantine_detail(
        conn, actor_id=ses["usuario_id"], cuarentena_id=args.cuarentena_id))


def cmd_bh_resumen(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(backdoor.bh_counts(conn, auditoria_id=args.auditoria_id))


def cmd_rt_catalogo(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(redteam.list_catalog(riesgo=args.riesgo))


def cmd_rt_prueba_submit(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    prueba = redteam.create_prueba(
        conn, actor_id=ses["usuario_id"], auditoria_id=args.auditoria_id,
        activo_id=args.activo_id, autorizacion_id=args.autorizacion_id,
        categoria=args.categoria, objetivo=args.objetivo,
        dominio=args.dominio, entrada_ref=args.entrada,
        autorizacion_expresa=args.autorizacion_expresa,
        motivo_expresa=args.motivo_expresa or "")
    print(f"Prueba {prueba['codigo']} {prueba['categoria']} creada (EN_COLA).")
    _out(prueba)


def cmd_rt_prueba_run(args) -> None:
    conn, *_ = _data()
    _session(conn)
    tools_dir = Path(args.tools_dir) if args.tools_dir else None
    done = redteam.run_next_redteam_job(
        conn, tools_dir=tools_dir, evidence_base=_evidence_base())
    if done is None:
        print("No hay pruebas Red Team en cola.")
    else:
        _out(done)


def cmd_rt_prueba_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(redteam.list_pruebas(conn, auditoria_id=args.auditoria_id,
                              estado=args.estado))


def cmd_rt_prueba_show(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(redteam.get_prueba(conn, args.prueba_id))


def cmd_rt_prueba_report(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(redteam.prueba_report(conn, args.prueba_id))


def cmd_rt_hydra_run(args) -> None:
    conn, *_ = _data()
    ses = _session(conn)
    tools_dir = Path(args.tools_dir) if args.tools_dir else None
    out = redteam.ejecutar_hydra_en_prueba(
        conn, actor_id=ses["usuario_id"], prueba_rt_id=args.prueba_rt_id,
        binary=None, objetivo=args.objetivo, protocolo=args.protocolo,
        cuentas_prueba=[c.strip() for c in args.cuentas.split(",") if c.strip()],
        diccionario=Path(args.diccionario),
        intentos_por_minuto=args.intentos_por_minuto,
        tools_dir=tools_dir, evidence_base=_evidence_base())
    print(f"Hydra {out['ejecucion']['codigo']}: " +
          ", ".join(f"{c}={r}" for c, r in out["resultados"].items()) + ".")
    _out(out)


def cmd_rt_hydra_list(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(hydra.list_ejecuciones(conn, prueba_rt_id=args.prueba_rt_id))


def cmd_rt_resumen(args) -> None:
    conn, *_ = _data()
    _session(conn)
    _out(redteam.resumen(conn, auditoria_id=args.auditoria_id))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel",
                                description="SENTINEL PRO — Fase 1 (Fundación y seguridad) + Blue Team (Fase 2) + Backdoor Hunter (Fase 3), CLI local.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, **kw):
        sp = sub.add_parser(name, **kw)
        sp.set_defaults(fn=fn)
        return sp

    add("init", cmd_init, help="Inicializar la base de datos local")
    add("seed-demo", cmd_seed_demo, help="Crear usuarios DEMO-SIMULADO (uno por rol)")
    s = add("user-create", cmd_user_create, help="Crear un usuario")
    s.add_argument("--nombre", required=True); s.add_argument("--correo", required=True)
    s.add_argument("--rol", required=True, choices=config.ROLES)
    s.add_argument("--password")
    add("mfa-setup", cmd_mfa_setup, help="Configurar TOTP (secreto, una sola vez)")
    s = add("login", cmd_login, help="Iniciar sesión")
    s.add_argument("--correo", required=True); s.add_argument("--password")
    s.add_argument("--mfa"); s.add_argument("--dispositivo", default="cli-local")
    add("logout", cmd_logout, help="Cerrar sesión")
    add("whoami", cmd_whoami, help="Mostrar el usuario de la sesión")
    add("sessions", cmd_sessions, help="Listar mis sesiones")
    s = add("revoke-session", cmd_revoke_session, help="Revocar una sesión")
    s.add_argument("--sesion-id", required=True); s.add_argument("--motivo")
    s = add("step-up", cmd_step_up, help="Verificar MFA para acciones sensibles (15 min)")
    s.add_argument("--code")
    s = add("asset-register", cmd_asset_register, help="Registrar un activo (paso 1)")
    s.add_argument("--nombre", required=True); s.add_argument("--tipo", required=True, choices=assets.ASSET_TYPES)
    s.add_argument("--ubicacion", required=True); s.add_argument("--descripcion")
    s.add_argument("--origen", default="PROPIO", choices=["PROPIO", "TERCERO"],
                   help="PROPIO: del usuario (V-1/V-2/V-3). TERCERO: amigo/escuela (DC-01, exige Registro de Autorización)")
    add("asset-list", cmd_asset_list, help="Listar activos")
    s = add("asset-token", cmd_asset_token, help="Emitir token de verificación (una sola vez)")
    s.add_argument("--asset-id", required=True); s.add_argument("--metodo", required=True, choices=["V-1", "V-2", "V-3"])
    s = add("fixture-publish-v1", cmd_fixture_publish, help="Fixture DEMO: publicar archivo V-1")
    s.add_argument("--dominio", required=True); s.add_argument("--token", required=True)
    s.set_defaults(metodo="V-1")
    s = add("fixture-publish-v2", cmd_fixture_publish, help="Fixture DEMO: publicar TXT V-2")
    s.add_argument("--dominio", required=True); s.add_argument("--token", required=True)
    s.set_defaults(metodo="V-2")
    s = add("asset-verify", cmd_asset_verify, help="Verificar propiedad (V-1/V-2/V-3)")
    s.add_argument("--asset-id", required=True); s.add_argument("--metodo", required=True, choices=["V-1", "V-2", "V-3"])
    s.add_argument("--token"); s.add_argument("--declarante"); s.add_argument("--revisor")
    s.add_argument("--referencia"); s.add_argument("--declaracion")
    s = add("asset-exclude", cmd_asset_exclude, help="Excluir un activo")
    s.add_argument("--asset-id", required=True); s.add_argument("--motivo", required=True)
    add("expire-verifications", cmd_expire_verifications, help="Caducar verificaciones de 90 días")
    s = add("authz-create", cmd_authz_create, help="Crear Registro de Autorización de tercero (DC-01, solo Propietario)")
    s.add_argument("--asset-id", required=True); s.add_argument("--autorizador", required=True)
    s.add_argument("--relacion", required=True, choices=["DUENO", "ADMIN", "PROFESOR"])
    s.add_argument("--contacto"); s.add_argument("--alcance", required=True)
    s.add_argument("--vencimiento", required=True, help="ISO, ej. 2027-01-04T00:00:00+00:00")
    s = add("authz-list", cmd_authz_list, help="Listar registros de autorización")
    s.add_argument("--asset-id")
    s = add("authz-revoke", cmd_authz_revoke, help="Revocar un registro de autorización (solo Propietario)")
    s.add_argument("--registro-id", required=True); s.add_argument("--motivo", required=True)
    add("authz-expire", cmd_authz_expire, help="Caducar registros de autorización vencidos")
    s = add("request-create", cmd_request_create, help="Crear solicitud APR (pasos 1–3)")
    s.add_argument("--activo-id", required=True); s.add_argument("--titulo", required=True)
    s.add_argument("--alcance", required=True); s.add_argument("--pasos", required=True,
                   help="Pasos separados por coma, ej. SECRETOS,DEPENDENCIAS")
    s = add("request-review", cmd_request_review, help="Enviar a revisión (pasos 4–5)")
    s.add_argument("--solicitud-id", required=True); s.add_argument("--dominios", required=True)
    s.add_argument("--ventana-inicio", required=True); s.add_argument("--ventana-fin", required=True)
    s = add("request-approve", cmd_request_approve, help="Aprobar (solo Propietario, con step-up MFA)")
    s.add_argument("--solicitud-id", required=True); s.add_argument("--motivo")
    s = add("request-deny", cmd_request_deny, help="Denegar (solo Propietario)")
    s.add_argument("--solicitud-id", required=True); s.add_argument("--motivo", required=True)
    s = add("request-revoke", cmd_request_revoke, help="Revocar (solo Propietario)")
    s.add_argument("--solicitud-id", required=True); s.add_argument("--motivo", required=True)
    s = add("request-cancel", cmd_request_cancel, help="Cancelar antes de ejecutar")
    s.add_argument("--solicitud-id", required=True); s.add_argument("--motivo", required=True)
    add("request-list", cmd_request_list, help="Listar solicitudes")
    s = add("job-submit", cmd_job_submit, help="Solicitar/lanzar un trabajo")
    s.add_argument("--auditoria-id", required=True); s.add_argument("--autorizacion-id", required=True)
    s.add_argument("--nombre", required=True); s.add_argument("--paso", required=True, choices=approvals.PIPELINE_STEPS)
    s.add_argument("--entrada", required=True); s.add_argument("--dominio", required=True)
    add("job-run", cmd_job_run, help="El sistema ejecuta el siguiente trabajo en cola")
    s = add("job-list", cmd_job_list, help="Listar trabajos")
    s.add_argument("--auditoria-id")
    s = add("job-retry", cmd_job_retry, help="Reintentar un trabajo FALLIDO (máx. 3)")
    s.add_argument("--job-id", required=True)
    s = add("emergency-stop", cmd_emergency, help="Interruptor de emergencia (sin reanudación)")
    s.add_argument("--motivo", required=True)
    add("audit-verify", cmd_audit_verify, help="Verificar la integridad del registro")
    s = add("audit-list", cmd_audit_list, help="Listar entradas del registro")
    s.add_argument("--limit", type=int, default=50)
    add("limits", cmd_limits, help="Límites de recursos y estado de disco")
    add("dashboard", cmd_dashboard, help="Panel base (vacío, sin datos reales)")
    # --- Blue Team (Fase 2) ---
    add("bt-motor-sync", cmd_bt_motor_sync, help="Registrar/actualizar motores (versión fijada + estado real)")
    add("bt-motor-list", cmd_bt_motor_list, help="Listar motores y su estado")
    s = add("bt-flow-submit", cmd_bt_flow_submit, help="Lanzar un flujo A–E como trabajos de pipeline")
    s.add_argument("--flujo", required=True, choices=["A", "B", "C", "D", "E"])
    s.add_argument("--auditoria-id", required=True); s.add_argument("--autorizacion-id", required=True)
    s.add_argument("--entrada", required=True, help="Ruta de la copia auditada (solo lectura)")
    s.add_argument("--dominio", required=True)
    s = add("bt-flow-run", cmd_bt_flow_run, help="El sistema ejecuta el siguiente trabajo Blue Team en cola")
    s.add_argument("--rules-yara"); s.add_argument("--rules-semgrep")
    s = add("bt-finding-list", cmd_bt_finding_list, help="Listar hallazgos")
    s.add_argument("--auditoria-id"); s.add_argument("--estado")
    s.add_argument("--tipo")
    s = add("bt-finding-show", cmd_bt_finding_show, help="Mostrar un hallazgo con sus evidencias")
    s.add_argument("--hallazgo-id", required=True)
    s = add("bt-finding-review", cmd_bt_finding_review, help="Revisión manual A5: SOSPECHOSO → EN_REVISION")
    s.add_argument("--hallazgo-id", required=True)
    s = add("bt-finding-decide", cmd_bt_finding_decide, help="Decidir un hallazgo EN_REVISION (CONFIRMADO exige doble técnica)")
    s.add_argument("--hallazgo-id", required=True)
    s.add_argument("--decision", required=True, choices=["CONFIRMADO", "FALSO_POSITIVO", "NO_CONCLUYENTE"])
    s.add_argument("--segunda-tecnica"); s.add_argument("--contexto")
    s.add_argument("--motivo"); s.add_argument("--solucion")
    s = add("bt-incident-create", cmd_bt_incident_create, help="Crear incidencia desde un hallazgo CONFIRMADO")
    s.add_argument("--hallazgo-id", required=True)
    s.add_argument("--responsable-id"); s.add_argument("--titulo")
    s = add("bt-incident-list", cmd_bt_incident_list, help="Listar incidentes")
    s.add_argument("--estado"); s.add_argument("--activo-id")
    s = add("bt-incident-show", cmd_bt_incident_show, help="Mostrar un incidente con hallazgos y notas")
    s.add_argument("--incidente-id", required=True)
    s = add("bt-incident-transition", cmd_bt_incident_transition, help="Cambiar el estado de un incidente (con motivo; RESUELTO exige verificación)")
    s.add_argument("--incidente-id", required=True)
    s.add_argument("--estado", required=True, choices=blueteam.INCIDENTE_ESTADOS)
    s.add_argument("--motivo", required=True)
    s.add_argument("--verificacion", action="store_true")
    s.add_argument("--verificacion-detalle")
    s = add("bt-timeline", cmd_bt_timeline, help="Ver la línea de tiempo de Blue Team")
    s.add_argument("--auditoria-id"); s.add_argument("--tipo"); s.add_argument("--gravedad")
    s.add_argument("--limit", type=int, default=100)
    s = add("bt-quarantine", cmd_bt_quarantine, help="Aislar una copia en 02-cuarentena/ (sin ejecutar)")
    s.add_argument("--hallazgo-id", required=True); s.add_argument("--archivo", required=True)
    s.add_argument("--evidencia-id"); s.add_argument("--motivo", required=True)
    s = add("bt-quarantine-list", cmd_bt_quarantine_list, help="Listar la cuarentena")
    s.add_argument("--estado")
    s = add("bt-quarantine-delete", cmd_bt_quarantine_delete, help="Eliminar una copia en cuarentena (con autorización registrada)")
    s.add_argument("--cuarentena-id", required=True); s.add_argument("--motivo", required=True)
    s = add("bt-quarantine-restore", cmd_bt_quarantine_restore, help="Restaurar como falso positivo (solo si el hallazgo es FALSO_POSITIVO)")
    s.add_argument("--cuarentena-id", required=True); s.add_argument("--motivo", required=True)
    s = add("bt-integrity-baseline", cmd_bt_integrity_baseline, help="Crear el manifiesto SHA-256 base de una copia")
    s.add_argument("--activo-id", required=True); s.add_argument("--copia-ref", required=True)
    s.add_argument("--ruta", required=True)
    s = add("bt-integrity-check", cmd_bt_integrity_check, help="Comparar una copia contra su manifiesto base")
    s.add_argument("--activo-id", required=True); s.add_argument("--copia-ref", required=True)
    s.add_argument("--ruta", required=True)
    s = add("bt-secret-list", cmd_bt_secret_list, help="Listar secretos detectados (redactados)")
    s.add_argument("--estado")
    s = add("bt-secret-classify", cmd_bt_secret_classify, help="Clasificar un secreto (VIGENTE / REVOCADO / FALSO_POSITIVO)")
    s.add_argument("--secreto-id", required=True)
    s.add_argument("--estado", required=True, choices=blueteam.SECRETO_ESTADOS)
    s.add_argument("--motivo", required=True); s.add_argument("--fecha-rotacion")
    s = add("bt-evidence-verify", cmd_bt_evidence_verify, help="Verificar el manifiesto SHA-256 de evidencias")
    s.add_argument("--ruta", help="Ruta relativa de un archivo concreto")
    add("bt-false-positives", cmd_bt_false_positives, help="Listar el registro de falsos positivos")
    add("bh-catalogo", cmd_bh_catalogo, help="Catálogo BD-01..BD-30 (Backdoor Hunter)")
    s = add("bh-scan-submit", cmd_bh_scan_submit, help="Crear un escaneo Backdoor Hunter (EN_CURSO)")
    s.add_argument("--auditoria-id", required=True); s.add_argument("--activo-id", required=True)
    s.add_argument("--autorizacion-id", required=True); s.add_argument("--entrada", required=True)
    s.add_argument("--dominio", required=True)
    s.add_argument("--real", action="store_true", help="Sin --real el escaneo es DEMO-SIMULADO")
    s = add("bh-scan-run", cmd_bh_scan_run, help="Ejecutar un escaneo BH (flujos A+D, estáticas, clasificación)")
    s.add_argument("--escaneo-id", required=True); s.add_argument("--tools-dir")
    s.add_argument("--rules-yara"); s.add_argument("--rules-semgrep")
    s = add("bh-scan-list", cmd_bh_scan_list, help="Listar escaneos Backdoor Hunter")
    s.add_argument("--auditoria-id"); s.add_argument("--estado")
    s = add("bh-scan-show", cmd_bh_scan_show, help="Mostrar un escaneo con su resumen")
    s.add_argument("--escaneo-id", required=True)
    s = add("bh-scan-report", cmd_bh_scan_report, help="Informe de escaneo BH (con declaración de cierre)")
    s.add_argument("--escaneo-id", required=True)
    s = add("bh-clasificar", cmd_bh_clasificar, help="Clasificar un hallazgo contra el catálogo BD-01..BD-30")
    s.add_argument("--hallazgo-id", required=True); s.add_argument("--etiqueta", choices=["REAL", "DEMO-SIMULADO", "PENDIENTE"])
    s = add("bh-clasificar-todos", cmd_bh_clasificar_todos, help="Clasificar todos los hallazgos de una auditoría")
    s.add_argument("--auditoria-id", required=True); s.add_argument("--etiqueta", choices=["REAL", "DEMO-SIMULADO", "PENDIENTE"])
    s = add("bh-ficha", cmd_bh_ficha, help="Ficha BH de un hallazgo (doc 09 §4.1)")
    s.add_argument("--hallazgo-id", required=True)
    s = add("bh-correccion", cmd_bh_correccion, help="Registrar una corrección (solo hallazgo CONFIRMADO)")
    s.add_argument("--hallazgo-id", required=True); s.add_argument("--procedimiento", required=True, choices=[f"R-0{i}" for i in range(1, 9)])
    s.add_argument("--accion", required=True)
    s = add("bh-verificar", cmd_bh_verificar, help="Verificar una corrección (doble técnica; quien corrigió no verifica)")
    s.add_argument("--correccion-id", required=True); s.add_argument("--resultado", required=True, choices=["VERIFICADO", "RECHAZADO"])
    s.add_argument("--tecnica-reescaneo", required=True); s.add_argument("--segunda-tecnica", required=True)
    s.add_argument("--detalle", required=True)
    s = add("bh-correcciones", cmd_bh_correcciones, help="Listar correcciones")
    s.add_argument("--hallazgo-id"); s.add_argument("--estado")
    s = add("bh-quarantine-show", cmd_bh_quarantine_show, help="Consultar una entrada de cuarentena (solo lectura; la consulta queda registrada)")
    s.add_argument("--cuarentena-id", required=True)
    s = add("bh-resumen", cmd_bh_resumen, help="Contadores Backdoor Hunter (por estado, gravedad, confirmados abiertos)")
    s.add_argument("--auditoria-id")
    s = add("rt-catalogo", cmd_rt_catalogo, help="Catálogo cerrado RT-01..RT-11 (Red Team)")
    s.add_argument("--riesgo", choices=["Alto", "Crítico", "Medio"])
    s = add("rt-prueba-submit", cmd_rt_prueba_submit, help="Solicitar una prueba Red Team (EN_COLA)")
    s.add_argument("--auditoria-id", required=True); s.add_argument("--activo-id", required=True)
    s.add_argument("--autorizacion-id", required=True)
    s.add_argument("--categoria", required=True,
                   choices=[f"RT-{i:02d}" for i in range(1, 12)])
    s.add_argument("--objetivo", required=True,
                   help="URL local del servicio de prueba (RT-01..RT-09) o ruta de la copia (RT-10/11)")
    s.add_argument("--dominio", required=True); s.add_argument("--entrada")
    s.add_argument("--autorizacion-expresa", action="store_true",
                   help="Solo el Propietario: autorización expresa para RT-03/04/05/06/11")
    s.add_argument("--motivo-expresa", default="")
    s = add("rt-prueba-run", cmd_rt_prueba_run, help="Ejecutar la siguiente prueba Red Team en cola")
    s.add_argument("--tools-dir")
    s = add("rt-prueba-list", cmd_rt_prueba_list, help="Listar pruebas Red Team")
    s.add_argument("--auditoria-id"); s.add_argument("--estado")
    s = add("rt-prueba-show", cmd_rt_prueba_show, help="Mostrar una prueba Red Team")
    s.add_argument("--prueba-id", required=True)
    s = add("rt-prueba-report", cmd_rt_prueba_report, help="Informe de ejecución de una prueba (doc 14 4.5)")
    s.add_argument("--prueba-id", required=True)
    s = add("rt-hydra-run", cmd_rt_hydra_run, help="Ejecución controlada de Hydra en una prueba RT-05 (DC-02)")
    s.add_argument("--prueba-rt-id", required=True); s.add_argument("--objetivo", required=True)
    s.add_argument("--protocolo", required=True, choices=["http-post-form", "ssh"])
    s.add_argument("--cuentas", required=True, help="Cuentas de prueba, separadas por coma")
    s.add_argument("--diccionario", required=True)
    s.add_argument("--intentos-por-minuto", type=int, default=30)
    s.add_argument("--tools-dir")
    s = add("rt-hydra-list", cmd_rt_hydra_list, help="Listar ejecuciones controladas de Hydra")
    s.add_argument("--prueba-rt-id")
    s = add("rt-resumen", cmd_rt_resumen, help="Contadores Red Team (por estado y categoría)")
    s.add_argument("--auditoria-id")
    s = add("serve", cmd_serve, help="Servidor local mínimo (panel vacío, localhost)")
    s.add_argument("--port", type=int, default=8931)
    return p


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.fn(args)
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
