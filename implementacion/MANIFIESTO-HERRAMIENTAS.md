# MANIFIESTO DE HERRAMIENTAS — Zayd-A (antes SENTINEL PRO) (Fases 2–4)

Motores de análisis defensivo verificados e instalados SOLO dentro del
proyecto (`implementacion/tools/`, paquetes pip SOLO en `.venv/`).
Fecha de verificación: **2026-12-04**. Responsable: agente de MOTORES (Fase 2).

Reglas del manifiesto (según `13-integraciones.md` §2): cada herramienta se
fija por versión exacta y suma SHA-256 o digest; nunca tags flotantes.
Si un motor está PENDIENTE, el runner correspondiente debe devolver
`MOTOR_NO_DISPONIBLE` y NO simular resultados.

## Tabla de motores

| Motor | Versión instalada | Origen (URL de release) | Digest SHA-256 del artefacto descargado | Licencia | Fecha verificación | Estado |
|---|---|---|---|---|---|---|
| YARA-X | 1.25.0 | https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz | Tarball: `d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8` · Binario `yr`: `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3` | BSD-3-Clause | 2026-12-04 | **OPERATIVO** |
| ClamAV | 1.5.5 (compilado desde fuente oficial) | Código fuente: https://www.clamav.net/downloads/production/clamav-1.5.5.tar.gz | Tarball fuente: `90284644e5568732c15fc4f4312fd0f09ac14c14e5b29fba3909d4da4e281b1e` · Firma PGP verificada: Good signature de Talos/Cisco, huella `5BAD CA26 65EF 59DC F8A2 3D8B 707F 0DB4 8083 6771` · Binario `clamscan` (tras strip + patchelf): `dd1101701a20dad6f40a56123f0ee9fa048fc7b750e05364ac78843c4a111aae` · Binario `freshclam`: `11aab4bd7b005f45a1932299dd6cecb6a0e67ca436c9ec3ee501d9bf87eb3d02` · `libclamav.so.12.1.0`: `770fd7fc2013e9d3fec6c82832efbb84735bf2d0eab5ee28cd42fe2cd0be5617` | GPL-2.0 | 2026-12-04 | **OPERATIVO** |
| Semgrep CE | 1.188.0 | PyPI (`pip install semgrep==1.188.0`, solo en `.venv/`) | n/a (paquete PyPI; versión fijada en `requirements.txt`) | LGPL-2.1 | 2026-12-04 | **OPERATIVO** |
| Gitleaks | v8.30.1 | https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz | Tarball: `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` (verificado contra `gitleaks_8.30.1_checksums.txt` publicado: OK) · Binario `gitleaks`: `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509` | MIT | 2026-12-04 | **OPERATIVO** |
| Trivy | v0.77.0 | https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz | Tarball: `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` (verificado contra `trivy_0.77.0_checksums.txt` publicado: OK; firmas Sigstore `*.sigstore.json` disponibles en el release) · Binario `trivy`: `ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37` | Apache 2.0 | 2026-12-04 | **OPERATIVO** (binario + escáner de secretos + DB de vulnerabilidades descargada 2026-12-04 22:02 UTC; verificado con CVE reales en fixture lodash 4.17.20) |
| YARA Rules (colección externa) | — (no descargada) | — | — | GPL-2.0 | — | **PENDIENTE** (curación con commit fijado; se usan reglas propias en `tools/rules/sentinel-core.yar`) |
| Wazuh | 4.14.11 (fijada en diseño) | — | — | — | — | **NO INSTALADO** (Fase 6; prohibido en esta fase) |
| THC Hydra | 9.9 (compilado desde fuente oficial) | Código fuente: https://github.com/vanhauser-thc/thc-hydra/archive/refs/tags/v9.9.tar.gz | Tarball: `aa0cac9797a745f38dc2ba580f00af7c695d46b9cf1ced6a1ae8e62ccd999f0d` · Binario `tools/hydra/bin/hydra` | AGPL-3.0 | 2026-12-04 | **INSTALADO** (Fase 4, DC-02: solo local 127.0.0.1, solo cuentas de prueba, lista cerrada {http-post-form, ssh}, rate limit 1–120/min; verificado en vivo contra fixture local: prueba-01 No resiste, prueba-02 Resiste) |

## Notas de verificación

- **YARA-X**: el release 1.25.0 NO publica archivo de checksums; el digest
  registrado es el calculado localmente sobre el artefacto descargado del
  release oficial. Si el proveedor publica checksums, re-verificar contra ellos.
  `yr --version` → `yara-x-cli 1.25.0`. Reglas propias validadas con `yr scan`.
- **Gitleaks**: `gitleaks version` → `8.30.1`. La clave de ejemplo de AWS
  (`AKIAIOSFODNN7EXAMPLE`) está en su allow-list y no la detecta; la cubren
  YARA-X y Semgrep (doble técnica).
- **Trivy**: `trivy --version` → `0.77.0`. Escáner de secretos verificado
  (detecta el token falso `ghp_…` en fixtures sintéticos). **Base de datos
  de vulnerabilidades DESCARGADA 2026-12-04 22:02 UTC** (`trivy image
  --download-db-only`, origen `mirror.gcr.io/aquasec/trivy-db:2`, 143,25 MiB;
  metadatos: Version 2, UpdatedAt 2026-12-04T19:09:31Z, NextUpdate
  2026-12-05T19:09:31Z; caché en `~/.cache/trivy/db/`). Verificado con
  escaneo real sobre el fixture lodash 4.17.20: **4 CVE** (CVE-2021-23337
  ALTA, CVE-2026-4800 ALTA, CVE-2020-28500 MEDIA, CVE-2025-13465 MEDIA).
  La prueba de humo `test_trivy_vuln_needs_db` ya no es skip: pasa con la
  DB real. Nota: Trivy solo resuelve dependencias npm con lockfile — un
  `package.json` sin `package-lock.json` informa "Number of language-specific
  files num=0" y no reporta CVE (verificado 2026-12-04); el fixture de la
  prueba de humo incluye ahora el lockfile.
  **Re-verificado en Fase 4 (2026-12-04, RT-10):** el mismo fixture con
  `package-lock.json` completo reporta **6 CVE** (CVE-2024-29041 MEDIA,
  CVE-2024-43796 BAJA, CVE-2021-23337 ALTA, CVE-2026-4800 ALTA,
  CVE-2020-28500 MEDIA, CVE-2025-13465 MEDIA). El motor agrupa por
  archivo+tipo: un solo hallazgo MEDIA con las 6 CVE como evidencias
  (`regla_firma` por CVE). La DB caduca 2026-12-05T19:09:31Z; Trivy la
  actualiza sola en el primer escaneo posterior (salvo `--skip-db-update`
  en las pruebas).
- **THC Hydra (Fase 4, DC-02 — 2026-12-04)**: tarball oficial v9.9
  (`aa0cac97…f0d`, verificado SHA-256), compilado con
  `./configure --prefix=<proyecto>/tools/hydra && make && make install`
  (dependencias de sistema: `libssh-dev` 0.10.6, `libidn2-dev` 2.3.7).
  `hydra -h` → `Hydra v9.9`; módulos `http-post-form` y `ssh` verificados
  con `hydra -U`. **Verificado en vivo** contra el fixture local
  (`tests/fixtures_fase4/`): prueba-01 (clave en el diccionario) **No
  resiste** en ~3 s; prueba-02 (clave fuerte, fuera del diccionario)
  **Resiste** en ~4 s. Detalle de integración: `http-post-form` interpreta
  un 401 como "auth HTTP, no formulario" y no completa la prueba — el
  fixture devuelve 200 con "Credenciales incorrectas." en el cuerpo, como
  hacen muchos formularios reales. La salida bruta de Hydra (que contiene
  la clave encontrada) se analiza en memoria y se descarta; solo se guarda
  `Resiste` / `No resiste` + conteos. **Límites:** solo 127.0.0.1/localhost,
  solo cuentas de prueba, lista cerrada {http-post-form, ssh}, rate limit
  1–120 intentos/min, ventana máx. 60 min, aprobación en 9 pasos (solo el
  Propietario). El staging remoto queda PENDIENTE (Fase 6, salida S-4 +
  lista A).
- **ClamAV**: `clamscan --version` → `ClamAV 1.5.5`. Compilado desde el
  código fuente oficial verificado por PGP (apt solo ofrece 1.5.4; Debian
  sid 1.4.7). Toolchain: rustc/cargo 1.75.0 de apt insuficientes (el
  `Cargo.lock` v4 exige cargo ≥ 1.78); se instaló Rust 1.100.1 con rustup
  en `tools/downloads/rustup-home/` (local al proyecto). RUNPATH de los
  binarios ajustado a `$ORIGIN/../lib` con patchelf 0.18.0; hay un enlace
  `tools/clamav-install -> clamav` porque varias rutas (sysconfdir,
  certs) quedaron compiladas con el prefijo inicial. Firmas actualizadas
  con `freshclam` el 2026-12-04: main.cvd v63 (3.287.027 firmas),
  daily.cvd v28201 (355.834 firmas), bytecode.cvd v339 (80 firmas).
  `clamscan --database=tools/clamav/db` detecta la cadena EICAR estándar
  (`Eicar-Signature FOUND`) y no marca el fixture limpio. Cada escaneo
  tarda ~18 s (carga de la base de datos en esta VM).
- **Semgrep**: `.venv/bin/semgrep --version` → `1.188.0`. Sin `semgrep login`,
  sin reglas Pro. Reglas propias en `tools/rules/sentinel-semgrep.yaml`.

## Reglas propias (Fase 3, Backdoor Hunter — 2026-12-04)

Reglas escritas y validadas en el proyecto contra fixtures sintéticos
(`tests/fixtures_fase3/`). Digest SHA-256 del archivo de reglas completo:

| Archivo | Reglas | Digest SHA-256 | Validación |
|---|---|---|---|
| `tools/rules/sentinel-core.yar` | 6 YARA-X (5 de Fase 2 + `SENTINEL_Miner_CoinHive`, BD-09) | `ae90dd909156a6008c6f0a1f08cbf5b322876a302d4c27cdc4c3ac73669ac74a` | `yr scan` dispara la regla en `miner.js`; archivo limpio sin detecciones |
| `tools/rules/sentinel-semgrep.yaml` | 11 Semgrep (3 de Fase 2 + 8 de Fase 3: child-process BD-03, exfil-fetch/axios BD-07, obfuscation BD-02, encoded-url BD-08, redirect BD-10, sw-fetch BD-14, settimeout-string BD-04) | `c2060fdacb4fd1a5c7a3644feb543583e23a1c92f76bf12f027fcbc23d35cb38` | `semgrep --validate` (0 errores) + escaneo real de `fixtures_fase3/`: las 8 reglas nuevas disparan; archivo limpio sin detecciones |

Cada regla Semgrep lleva su BD en `metadata.bd_matriz` (el parser lo
prefiere; sin metadato, la heurística por nombre). Nota: en Semgrep 1.188.0
`metavariable-regex` ancla al inicio del contenido de la metavariable y
`.` no cruza saltos de línea: las reglas de exfiltración usan `(?s).*(...).*`.

## Motivos de PENDIENTE — RESUELTOS EN FASE 2 (2026-12-04)

### Trivy — DB de vulnerabilidades DESCARGADA Y VERIFICADA (2026-12-04 22:02 UTC)

- Intentos previos estancados con el proxy (mirror.gcr.io: 63 MB y stop;
  ghcr.io: ~0,5 MB y stop). El primer intento con `TMPDIR` local falló por
  falta de espacio en `/tmp` (tmpfs 512 MB, descarga de 143 MB + staging).
- Solución: `TMPDIR=<proyecto>/.tmp-trivy` (disco con espacio) +
  `trivy image --download-db-only` — descarga completa al 100 % (143,25 MiB)
  en ~90 s, EXIT 0. La DB quedó en `~/.cache/trivy/db/` (fuera del proyecto,
  por defecto de Trivy); el directorio temporal `.tmp-trivy` quedó vacío y
  se eliminó.
- Verificación: escaneo real `trivy fs --scanners vuln` sobre el fixture
  lodash 4.17.20 → 4 CVE (ver arriba). La prueba de humo correspondiente
  pasa; la sección anterior «PENDIENTE (descarga)» queda cerrada.
- Mantenimiento: la DB caduca (NextUpdate 2026-12-05T19:09:31Z); Trivy la
  actualiza sola en el primer escaneo posterior a esa fecha
  (`--skip-db-update` la omite solo en las pruebas).
