#!/usr/bin/env bash
# Humo extremo a extremo de la Fase 3 (Backdoor Hunter) con motores REALES.
# Solo fixtures sintéticos (tests/fixtures_fase2 + tests/fixtures_fase3).
# Nada toca la copia forense (solo se re-verifica su manifiesto SHA-256,
# lectura de bytes, sin git ni ejecución) ni ORACULOTIPS.
# Uso: tests/humo-fase3.sh   (deja SENTINEL_DATA en /tmp para inspección)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
export SENTINEL_DATA="$(mktemp -d /tmp/zayd-a-humo-fase3-XXXXXX)"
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

echo "== 2. login propietario + activo V-1"
"$PY" -m sentinel login --correo propietario@demo.local --password Demo-Propietario-2026 --mfa "$(totp "$MFA_OWNER")" >/dev/null
ASSET_JSON="$("$PY" -m sentinel asset-register --nombre demo-activo --tipo SITIO_WEB --ubicacion https://demo-activo.local)"
ASSET_ID="$(echo "$ASSET_JSON" | jget "['id']")"
echo "activo=$ASSET_ID"
TOKEN_JSON="$("$PY" -m sentinel asset-token --asset-id "$ASSET_ID" --metodo V-1)"
TOKEN="$(echo "$TOKEN_JSON" | sed -n 's/^  Token: //p')"
[ -n "$TOKEN" ] || { echo "ERROR: no se capturó el token V-1"; echo "$TOKEN_JSON"; exit 1; }
"$PY" -m sentinel fixture-publish-v1 --dominio demo-activo.local --token "$TOKEN" >/dev/null
"$PY" -m sentinel asset-verify --asset-id "$ASSET_ID" --metodo V-1 --token "$TOKEN" >/dev/null
echo "activo verificado V-1"

echo "== 3. solicitud APR + aprobación del Propietario"
"$PY" -m sentinel login --correo analista@demo.local --password Demo-Analista-2026 --mfa "$(totp "$MFA_ANALISTA")" >/dev/null
SOL_JSON="$("$PY" -m sentinel request-create --activo-id "$ASSET_ID" --titulo "Humo Fase 3" --alcance "Solo demo-activo.local" --pasos SECRETOS,DEPENDENCIAS,SAST,FIRMAS,MALWARE,INVENTARIO)"
SOL_ID="$(echo "$SOL_JSON" | jget "['id']")"
AUD_ID="$(echo "$SOL_JSON" | jget "['auditoria_id']")"
echo "solicitud=$SOL_ID auditoria=$AUD_ID"
read -r VI VF <<< "$("$PY" -c "from datetime import datetime, timedelta, timezone; n=datetime.now(timezone.utc); print(n.isoformat(), (n+timedelta(hours=5)).isoformat())")"
"$PY" -m sentinel request-review --solicitud-id "$SOL_ID" --dominios demo-activo.local --ventana-inicio "$VI" --ventana-fin "$VF" >/dev/null
"$PY" -m sentinel login --correo propietario@demo.local --password Demo-Propietario-2026 --mfa "$(totp "$MFA_OWNER")" >/dev/null
"$PY" -m sentinel step-up --code "$(totp "$MFA_OWNER")" >/dev/null
AUT_JSON="$("$PY" -m sentinel request-approve --solicitud-id "$SOL_ID")"
AUT_ID="$(echo "$AUT_JSON" | jget "['id']")"
echo "AUT=$AUT_ID"
"$PY" -m sentinel login --correo analista@demo.local --password Demo-Analista-2026 --mfa "$(totp "$MFA_ANALISTA")" >/dev/null

echo "== 4. copia auditada (fixtures_fase2 + fixtures_fase3)"
SMOKE_COPY="$(mktemp -d /tmp/zayd-a-humo-fase3-copia-XXXXXX)"
for f in tests/fixtures_fase2/*; do [ -f "$f" ] && cp "$f" "$SMOKE_COPY/"; done
cp -r tests/fixtures_fase3/. "$SMOKE_COPY/"  # el . incluye .github (oculto)
echo "copia=$SMOKE_COPY ($(find "$SMOKE_COPY" -type f | wc -l) archivos)"

echo "== 5. escaneo BH (motores reales, reglas reales)"
SCAN_JSON="$("$PY" -m sentinel bh-scan-submit --auditoria-id "$AUD_ID" --activo-id "$ASSET_ID" --autorizacion-id "$AUT_ID" --entrada "$SMOKE_COPY" --dominio demo-activo.local)"
ESC_ID="$(echo "$SCAN_JSON" | jget "['id']")"
echo "escaneo=$ESC_ID"
RUN_JSON="$("$PY" -m sentinel bh-scan-run --escaneo-id "$ESC_ID" --rules-yara tools/rules/sentinel-core.yar --rules-semgrep tools/rules/sentinel-semgrep.yaml)"
echo "$RUN_JSON" | "$PY" -c "import json,sys; t=sys.stdin.read(); o=json.loads(t[t.index('{'):]); r=o['resumen']; print('trabajos:', r['trabajos_completados'], '/', r['trabajos_enviados'], 'fallidos:', len(r['trabajos_fallidos'])); print('hallazgos:', r['hallazgos_total'], 'clasificados:', len(r['clasificados']), 'sin_clasificar:', len(r['sin_clasificar'])); print('por_bd:', r['por_bd']); print('etiqueta:', r['etiqueta_realidad'])"

echo "== 6. doble técnica + cuarentena + corrección + verificación"
HAL_JSON="$("$PY" -m sentinel bt-finding-list --auditoria-id "$AUD_ID")"
HAL_ID="$(echo "$HAL_JSON" | "$PY" -c "import json,sys; d=json.load(sys.stdin); h=[x for x in d if x['titulo'].endswith('obfuscated.js')][0]; print(h['id'])")"
HAL_COD="$(echo "$HAL_JSON" | "$PY" -c "import json,sys; d=json.load(sys.stdin); h=[x for x in d if x['titulo'].endswith('obfuscated.js')][0]; print(h['codigo'])")"
echo "hallazgo=$HAL_COD ($HAL_ID)"
"$PY" -m sentinel bt-finding-review --hallazgo-id "$HAL_ID" >/dev/null
"$PY" -m sentinel bt-finding-decide --hallazgo-id "$HAL_ID" --decision CONFIRMADO --segunda-tecnica "YARA-X SENTINEL_Obfuscation_Base64Eval" --contexto "Fixture sintético de prueba, no es build ni test." >/dev/null
echo "confirmado por doble técnica"
EVID_ID="$("$PY" -m sentinel bt-finding-show --hallazgo-id "$HAL_ID" | jget "['evidencias'][0]['id']")"
CUA_JSON="$("$PY" -m sentinel bt-quarantine --hallazgo-id "$HAL_ID" --archivo "$SMOKE_COPY/obfuscated.js" --evidencia-id "$EVID_ID" --motivo "Aislar el archivo sospechoso (humo Fase 3).")"
CUA_ID="$(echo "$CUA_JSON" | jget "['id']")"
echo "cuarentena=$CUA_ID"
"$PY" -m sentinel bh-quarantine-show --cuarentena-id "$CUA_ID" >/dev/null
echo "consulta de cuarentena registrada"
COR_JSON="$("$PY" -m sentinel bh-correccion --hallazgo-id "$HAL_ID" --procedimiento R-02 --accion "Se eliminó el eval() y se reescribió el módulo (humo Fase 3).")"
COR_ID="$(echo "$COR_JSON" | jget "['id']")"
echo "corrección=$COR_ID"
"$PY" -m sentinel login --correo verificador@demo.local --password Demo-Verificador-2026 >/dev/null
"$PY" -m sentinel bh-verificar --correccion-id "$COR_ID" --resultado VERIFICADO --tecnica-reescaneo "Semgrep sentinel-js-obfuscation" --segunda-tecnica "YARA-X SENTINEL_Obfuscation_Base64Eval" --detalle "Re-escaneo limpio: sin eval ni atob en el archivo." >/dev/null
echo "corrección VERIFICADA por el Verificador (persona distinta)"
"$PY" -m sentinel login --correo analista@demo.local --password Demo-Analista-2026 --mfa "$(totp "$MFA_ANALISTA")" >/dev/null
"$PY" -m sentinel bh-scan-report --escaneo-id "$ESC_ID" | "$PY" -c "import json,sys; t=sys.stdin.read(); o=json.loads(t[t.index('{'):]); print('cierre:', o['declaracion_cierre']); print('confirmados_abiertos:', o['confirmados_abiertos'])"
"$PY" -m sentinel bh-ficha --hallazgo-id "$HAL_ID" | "$PY" -c "import json,sys; t=sys.stdin.read(); o=json.loads(t[t.index('{'):]); print('ficha:', o['bh_codigo'], o['matriz_id'], 'estado:', o['estado'], 'ficha_completa:', o['ficha_completa'])"
"$PY" -m sentinel audit-verify | "$PY" -c "import json,sys; o=json.load(sys.stdin); print('audit-verify ok:', o['ok'], 'entradas:', o['entradas']); assert o['ok']"

echo "== 7. copia forense intacta (lectura de bytes, sin git ni ejecución)"
EVID="$HOME/workspace/your_files/laboratorio-ciberseguridad/evidencia"
(cd "$EVID" && sha256sum -c MANIFIESTO-SHA256.txt --quiet && echo "forense 52/52 OK")
echo "== HUMO FASE 3 COMPLETO"
