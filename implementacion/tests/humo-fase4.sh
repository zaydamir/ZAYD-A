#!/usr/bin/env bash
# Humo extremo a extremo de la Fase 4 (Red Team controlado) con motores
# REALES (Trivy) y Hydra REAL (v9.9) contra fixtures locales.
# Solo fixtures sinteticos (tests/fixtures_fase4/). Nada toca la copia
# forense (solo se re-verifica su manifiesto SHA-256, lectura de bytes,
# sin git ni ejecucion) ni ORACULOTIPS ni ningun sistema real.
# Uso: tests/humo-fase4.sh   (deja SENTINEL_DATA en /tmp para inspeccion)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
export SENTINEL_DATA="$(mktemp -d /tmp/zayd-a-humo-fase4-XXXXXX)"
echo "== SENTINEL_DATA=$SENTINEL_DATA"

# Extrae un campo JSON de una salida que puede tener texto previo.
jget() { "$PY" -c "import json,sys; t=sys.stdin.read(); o=json.loads(t[t.index('{'):]); print(o$1)"; }
totp() { "$PY" -c "import sys; sys.path.insert(0, '.'); from sentinel import crypto; print(crypto.totp_code('$1'))"; }

echo "== 1. init + seed-demo"
"$PY" -m sentinel init >/dev/null
SEED_OUT="$("$PY" -m sentinel seed-demo)"
echo "$SEED_OUT" | grep -E "Usuarios DEMO creados"
MFA_OWNER="$(echo "$SEED_OUT" | grep -A0 "MFA DEMO — PROPIETARIO" | sed 's/.*secreto TOTP (una sola vez): //')"
MFA_ANALISTA="$(echo "$SEED_OUT" | grep -A0 "MFA DEMO — ANALISTA" | sed 's/.*secreto TOTP (una sola vez): //')"
[ -n "$MFA_OWNER" ] && [ -n "$MFA_ANALISTA" ] || { echo "ERROR: no se capturaron los secretos TOTP del seed"; exit 1; }

echo "== 2. fixture local (servicio de prueba 127.0.0.1)"
FIXTURE_LOG="$(mktemp /tmp/zayd-a-humo-fase4-fixture-XXXXXX.log)"
"$PY" tests/fixtures_fase4/fixture_app.py --port 0 >"$FIXTURE_LOG" 2>&1 &
FIXTURE_PID=$!
trap 'kill $FIXTURE_PID 2>/dev/null || true' EXIT
sleep 1
BASE_URL="$(grep -oP 'LISTEN 127.0.0.1:\K[0-9]+' "$FIXTURE_LOG" | head -1)"
[ -n "$BASE_URL" ] || { echo "ERROR: el fixture no arranco"; cat "$FIXTURE_LOG"; exit 1; }
BASE_URL="http://127.0.0.1:$BASE_URL"
echo "fixture=$BASE_URL (pid $FIXTURE_PID)"
curl -s -o /dev/null -w "fixture responde: %{http_code}\n" "$BASE_URL/"

echo "== 3. activo propio V-1 + solicitud REDTEAM aprobada"
"$PY" -m sentinel login --correo propietario@demo.local --password Demo-Propietario-2026 --mfa "$(totp "$MFA_OWNER")" >/dev/null
ASSET_JSON="$("$PY" -m sentinel asset-register --nombre fixture-local --tipo SITIO_WEB --ubicacion "$BASE_URL")"
ASSET_ID="$(echo "$ASSET_JSON" | jget "['id']")"
TOKEN_JSON="$("$PY" -m sentinel asset-token --asset-id "$ASSET_ID" --metodo V-1)"
TOKEN=$(echo "$TOKEN_JSON" | sed -n 's/.*Token: //p' | head -1)
[ -n "$TOKEN" ] || { echo "ERROR: no se capturo el token V-1"; echo "$TOKEN_JSON"; exit 1; }
"$PY" -m sentinel fixture-publish-v1 --dominio 127.0.0.1 --token "$TOKEN" >/dev/null
"$PY" -m sentinel asset-verify --asset-id "$ASSET_ID" --metodo V-1 --token "$TOKEN" >/dev/null
echo "activo verificado V-1 (127.0.0.1)"
"$PY" -m sentinel login --correo analista@demo.local --password Demo-Analista-2026 --mfa "$(totp "$MFA_ANALISTA")" >/dev/null
SOL_JSON="$("$PY" -m sentinel request-create --activo-id "$ASSET_ID" --titulo "Humo Fase 4" --alcance "Solo fixture local" --pasos REDTEAM)"
SOL_ID="$(echo "$SOL_JSON" | jget "['id']")"
AUD_ID="$(echo "$SOL_JSON" | jget "['auditoria_id']")"
echo "solicitud=$SOL_ID auditoria=$AUD_ID"
read -r VI VF <<< "$("$PY" -c "from datetime import datetime, timedelta, timezone; n=datetime.now(timezone.utc); print(n.isoformat(), (n+timedelta(hours=5)).isoformat())")"
"$PY" -m sentinel request-review --solicitud-id "$SOL_ID" --dominios 127.0.0.1 --ventana-inicio "$VI" --ventana-fin "$VF" >/dev/null
"$PY" -m sentinel login --correo propietario@demo.local --password Demo-Propietario-2026 --mfa "$(totp "$MFA_OWNER")" >/dev/null
"$PY" -m sentinel step-up --code "$(totp "$MFA_OWNER")" >/dev/null
AUT_JSON="$("$PY" -m sentinel request-approve --solicitud-id "$SOL_ID")"
AUT_ID="$(echo "$AUT_JSON" | jget "['id']")"
echo "AUT=$AUT_ID"

echo "== 4. catalogo RT-01..RT-11"
"$PY" -m sentinel rt-catalogo | "$PY" -c "import json,sys; d=json.load(sys.stdin); print('categorias:', len(d)); assert len(d)==11"

rt_submit() { # rt_submit <categoria> [args extra...]
  local cat="$1"; shift
  "$PY" -m sentinel rt-prueba-submit --auditoria-id "$AUD_ID" --activo-id "$ASSET_ID" \
    --autorizacion-id "$AUT_ID" --categoria "$cat" --objetivo "$BASE_URL" \
    --dominio 127.0.0.1 "$@" >/dev/null
}
rt_submit_copia() { # rt_submit_copia <categoria> [args extra...]
  local cat="$1"; shift
  "$PY" -m sentinel rt-prueba-submit --auditoria-id "$AUD_ID" --activo-id "$ASSET_ID" \
    --autorizacion-id "$AUT_ID" --categoria "$cat" --objetivo "$COPIA" \
    --dominio 127.0.0.1 --entrada "$COPIA" "$@" >/dev/null
}

# La AUT cubre TODAS las pruebas de la solicitud: se envian primero
# (como los flujos Blue Team) y luego se ejecutan una a una. Enviar y
# ejecutar de una en una consumiria la AUT tras la primera prueba
# (jobs.finish_job marca CONSUMIDA sin trabajos pendientes).
echo "== 5. envio de las 11 pruebas (analista + propietario con expresa)"
"$PY" -m sentinel login --correo analista@demo.local --password Demo-Analista-2026 --mfa "$(totp "$MFA_ANALISTA")" >/dev/null
rt_submit RT-01; rt_submit RT-02; rt_submit RT-07; rt_submit RT-08; rt_submit RT-09
"$PY" -m sentinel login --correo propietario@demo.local --password Demo-Propietario-2026 --mfa "$(totp "$MFA_OWNER")" >/dev/null
EXPRESA=(--autorizacion-expresa --motivo-expresa "Autorizacion expresa escrita 2026-12-04 (humo Fase 4)")
rt_submit RT-03 "${EXPRESA[@]}"; rt_submit RT-04 "${EXPRESA[@]}"
rt_submit RT-06 "${EXPRESA[@]}"
RT05_JSON="$("$PY" -m sentinel rt-prueba-submit --auditoria-id "$AUD_ID" --activo-id "$ASSET_ID" --autorizacion-id "$AUT_ID" --categoria RT-05 --objetivo "$BASE_URL" --dominio 127.0.0.1 "${EXPRESA[@]}")"
RT05_ID="$(echo "$RT05_JSON" | jget "['id']")"
echo "prueba RT-05: $RT05_ID"
COPIA="tests/fixtures_fase4/copia-app"
rt_submit_copia RT-10
rt_submit_copia RT-11 "${EXPRESA[@]}"
echo "11 pruebas en cola"

echo "== 6. ejecucion de las 11 pruebas (una a una, en orden de envio)"
for i in $(seq 1 11); do
  echo "prueba $i: $("$PY" -m sentinel rt-prueba-run | jget "['estado']")"
done

echo "== 7. Hydra controlado (DC-02) en la prueba RT-05"
# V-01: con -t 1 -c 1 (60/min) los 20 intentos tardan ~40 s (antes 2,57 s
# con el limitador roto); la sección es más lenta por diseño.
HYDRA_JSON="$("$PY" -m sentinel rt-hydra-run --prueba-rt-id "$RT05_ID" --objetivo "$BASE_URL/login" --protocolo http-post-form --cuentas prueba-01,prueba-02 --diccionario tests/fixtures_fase4/diccionario-prueba.txt --intentos-por-minuto 60)"
echo "$HYDRA_JSON" | "$PY" -c "import json,sys; t=sys.stdin.read(); o=json.loads(t[t.index('{'):]); print('hydra:', o['resultados']); assert o['resultados']=={'prueba-01':'No resiste','prueba-02':'Resiste'}; e=o['ejecucion']; print('ritmo: configurado', e['intentos_por_minuto'], 'efectivo', e['ritmo_efectivo_por_minuto'], 'duracion', e['duracion_s']); assert e['ritmo_efectivo_por_minuto'] <= 60, e; assert e['duracion_s'] >= 18, e"
"$PY" -m sentinel rt-hydra-list --prueba-rt-id "$RT05_ID" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print('ejecuciones hydra:', len(d)); assert len(d)==1"

echo "== 8. hallazgos, doble tecnica, incidente, informe"
HAL_JSON="$("$PY" -m sentinel bt-finding-list --auditoria-id "$AUD_ID")"
echo "$HAL_JSON" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print('hallazgos RT:', len(d)); assert len(d)==11, d"
HAL_ID="$(echo "$HAL_JSON" | "$PY" -c "import json,sys; d=json.load(sys.stdin); h=[x for x in d if x['titulo'].startswith('RT-01')][0]; print(h['id'])")"
"$PY" -m sentinel bt-finding-review --hallazgo-id "$HAL_ID" >/dev/null
"$PY" -m sentinel bt-finding-decide --hallazgo-id "$HAL_ID" --decision CONFIRMADO --segunda-tecnica "Observacion manual RT-01" --contexto "Fixture sintetico de prueba, no es codigo real." >/dev/null
echo "hallazgo RT-01 CONFIRMADO por doble tecnica"
"$PY" -m sentinel bt-incident-create --hallazgo-id "$HAL_ID" >/dev/null
echo "incidencia creada desde el hallazgo RT-01"
"$PY" -m sentinel rt-prueba-report --prueba-id "$RT05_ID" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print('reporte RT-05 etiqueta:', d['etiqueta_realidad']); assert d['etiqueta_realidad']=='REAL'"
"$PY" -m sentinel rt-resumen --auditoria-id "$AUD_ID"
"$PY" -m sentinel audit-verify

echo "== 9. copia forense intacta (52/52, solo lectura de bytes)"
FORENSIC_EVIDENCIA="$ROOT/../../laboratorio-ciberseguridad/evidencia"
if [ -f "$FORENSIC_EVIDENCIA/MANIFIESTO-SHA256.txt" ]; then
  (cd "$FORENSIC_EVIDENCIA" && sha256sum -c MANIFIESTO-SHA256.txt --quiet && echo "manifiesto 52/52 integro")
else
  echo "manifiesto forense no encontrado en $FORENSIC_EVIDENCIA (omitido)"
fi

echo "== HUMO FASE 4 OK =="
echo "SENTINEL_DATA=$SENTINEL_DATA"
