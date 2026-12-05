# Fixtures Fase 4 — Red Team controlado

Todos los archivos de esta carpeta son FIXTURES SINTETICOS: no son codigo
real ni malicioso, no contienen credenciales reales y solo se usan contra
el entorno aislado local (127.0.0.1). Nada de aqui toca la copia forense,
ORACULOTIPS ni ningun sistema real.

## fixture_app.py — servicio de prueba local (RT-01..RT-09)

Servidor HTTP minimo (stdlib) en 127.0.0.1 con debilidades PLANTADAS y
documentadas. Cuentas de prueba (valores ficticios, solo locales):

| Cuenta | Clave (ficticia) | Papel |
|---|---|---|
| prueba-01 | prueba123 | Usuario de rol bajo; clave DEBIL (esta en el diccionario de prueba) |
| prueba-02 | k7!Qw9#zX2$mP4v | Usuario de rol bajo; clave fuerte (NO esta en el diccionario) |
| admin | T9#vL4!qR8&wZ1 | Rol alto; clave fuerte (NO esta en el diccionario) |

Debilidades plantadas (la prueba DEBE encontrarlas):

| Categoria | Debilidad | Controles que SI funcionan (sin hallazgo) |
|---|---|---|
| RT-01 | `/buscar?q=' OR '1'='1` devuelve las 3 filas | — |
| RT-03 | `/admin` no comprueba el rol (cualquier sesion entra) | — |
| RT-04 | `/objeto/<id>` no comprueba la propiedad | — |
| RT-06 | Cookie `sesion` sin HttpOnly | `preferencia` SI tiene HttpOnly; `/logout` revoca el token |
| RT-07 | `/api/datos` sin limite de ritmo visible | Exige sesion (401 sin ella) |
| RT-08 | Falta Content-Security-Policy | X-Content-Type-Options: nosniff presente |
| RT-09 | `/backup.zip` se sirve (200) | `/.env` responde 404 |
| RT-02 | — | El marcador XSS sale escapado (sin hallazgo) |
| RT-05 | — | Mensaje generico identico ante usuario inexistente y clave incorrecta |

Justificacion: cada debilidad corresponde a una tecnica segura del doc 07
§5; el fixture existe para que la tecnica pueda demostrar que detecta
(plantada) y que no inventa (controles sanos).

## diccionario-prueba.txt — diccionario de prueba (RT-05 Hydra)

10 contrasenas comunes debiles, sinteticas. Contiene `prueba123` (la clave
debil de `prueba-01`) para que Hydra la encuentre (No resiste) y NO
contiene las claves fuertes de `prueba-02` ni `admin` (Resisten).

## copia-app/ — copia ficticia en disco (RT-10, RT-11)

- RT-10: `package.json` declara lodash 4.17.20 (CVE conocidas) y
  `package-lock.json` lo fija; Trivy debe encontrar las CVE.
- RT-11: `scripts.postinstall` ejecuta `scripts/postinstall.js` en cada
  instalacion, sin documentarlo en el README de la copia.
- RT-11: `.github/workflows/deploy.yml` tiene un cron (`0 3 * * *`) que
  no aparece en el README de la copia.
