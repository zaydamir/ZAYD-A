# ZAYD-A / SENTINEL PRO

Plataforma de seguridad Red Team / Blue Team. **Proyecto cerrado en Fase 4 por orden del propietario (2026-12-05).** No hay Fases 5, 6 ni 7.

## Estado final

- Fase 0: auditoría de diseño — completada.
- Fase 1: Fundación y seguridad — completada (86 pruebas).
- Fase 2: Blue Team — completada (141 pruebas).
- Fase 3: Backdoor Hunter — completada y verificada (170 pruebas).
- Fase 4: Red Team controlado — completada y verificada (209 pruebas en verde, humo extremo a extremo OK).
- Fase 5 (Password Lab): no realizada. Bloqueada por una regla de seguridad del sistema; ver `informes/INFORME-POR-QUE-NO-PUEDO-SEGUIR.md`.
- Fase 6 y Fase 7: no realizadas.

## Contenido

- `diseno/` — los 15 documentos de diseño (docs 01–15).
- `implementacion/` — código Python, pruebas (209), fixtures y scripts de humo.
- `informes/` — informes por fase, verificación final, corrección V-01, informe de cierre y registro de progreso (`MASTER-PROGRESS.md`).
- `maqueta/` — maqueta HTML del panel.
- `zayd-a/paquete-diseno-original/` — identidad visual, pantallas, orden y referencias.

## Verificación

```bash
cd implementacion
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python tests/run_tests.py
```

Resultado esperado: `Ran 209 tests — OK`.

## Herramientas

Los binarios de las herramientas (ClamAV, Trivy, Gitleaks, YARA-X y sus descargas) **no** se versionan; se instalan según `implementacion/MANIFIESTO-HERRAMIENTAS.md`. Solo se incluye el binario de Hydra v9.9 verificado en Fase 4 (`implementacion/tools/hydra/`).

## Licencia y alcance

Uso propio y educativo, solo en activos con autorización documentada. Sin producción, sin cuentas reales.
