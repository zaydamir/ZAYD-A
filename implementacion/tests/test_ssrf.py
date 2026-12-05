"""Pruebas SSRF del ejecutor (control 01; SSRF-01 a SSRF-12 adaptadas a
esta fase: sin llamadas de red reales, solo validación de destinos)."""
import unittest

from helpers import SentinelTestCase
from sentinel import config, ssrf

ALLOW = {"demo-activo.local", "firmas.ejemplo.local"}


class TestSsrf(SentinelTestCase):
    def test_metadata_ip_blocked(self):
        # SSRF-01: destino de metadatos de nube.
        r = ssrf.validate_destination(origin="S-2", url="http://169.254.169.254/",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)

    def test_private_ranges_blocked(self):
        # SSRF-02: rangos privados RFC 1918.
        for url in ("http://10.0.0.5/", "http://192.168.1.1/",
                    "http://172.16.0.9/"):
            r = ssrf.validate_destination(origin="S-2", url=url, allow_list=ALLOW)
            self.assertFalse(r.allowed, url)

    def test_noncanonical_ip_forms_blocked(self):
        # SSRF-03: decimal y hexadecimal de 127.0.0.1.
        for url in ("http://2130706433/", "http://0x7f.0.0.1/",
                    "http://0177.0.0.1/"):
            r = ssrf.validate_destination(origin="S-2", url=url, allow_list=ALLOW)
            self.assertFalse(r.allowed, url)

    def test_ipv4_mapped_ipv6_blocked(self):
        # SSRF-04: ::ffff:127.0.0.1
        r = ssrf.validate_destination(origin="S-2", url="http://[::ffff:127.0.0.1]/",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)

    def test_outside_allowlist_rejected(self):
        # SSRF-07: dominio fuera de la allow-list.
        r = ssrf.validate_destination(origin="S-2",
                                      url="https://otro-dominio.local/x",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)

    def test_embedded_credentials_rejected(self):
        # SSRF-08: credenciales embebidas.
        r = ssrf.validate_destination(origin="S-2",
                                      url="http://usuario:clave@demo-activo.local/",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)

    def test_scheme_rejected(self):
        # SSRF-09: file:// y gopher://.
        for url in ("file:///etc/passwd", "gopher://demo-activo.local/"):
            r = ssrf.validate_destination(origin="S-2", url=url, allow_list=ALLOW)
            self.assertFalse(r.allowed, url)

    def test_allowed_destination_passes(self):
        # SSRF-10 (validación): V-1 en el dominio declarado, IP pública ficticia.
        r = ssrf.validate_destination(
            origin="S-2", url="https://demo-activo.local/sentinel-verify-<TOKEN>.txt",
            allow_list=ALLOW, resolved_ips=["203.0.113.10"])
        self.assertTrue(r.allowed, r.reason)

    def test_resolved_private_ip_blocks(self):
        # SSRF-06 (rebinding simulado): la IP resuelta es privada.
        r = ssrf.validate_destination(
            origin="S-2", url="https://demo-activo.local/x",
            allow_list=ALLOW, resolved_ips=["203.0.113.10", "10.0.0.5"])
        self.assertFalse(r.allowed)

    def test_redirect_policy(self):
        # SSRF-05: redirección a metadatos → bloqueada.
        r = ssrf.validate_redirect(origin="S-2",
                                   from_url="https://demo-activo.local/a",
                                   to_url="http://169.254.169.254/",
                                   allow_list=ALLOW, hops_used=0)
        self.assertFalse(r.allowed)
        # Redirección fuera del dominio verificado → bloqueada.
        r = ssrf.validate_redirect(origin="S-2",
                                   from_url="https://demo-activo.local/a",
                                   to_url="https://firmas.ejemplo.local/b",
                                   allow_list=ALLOW, hops_used=0)
        self.assertFalse(r.allowed)
        # Redirección dentro del mismo dominio → permitida (máx. 2).
        r = ssrf.validate_redirect(origin="S-2",
                                   from_url="https://demo-activo.local/a",
                                   to_url="https://demo-activo.local/b",
                                   allow_list=ALLOW, hops_used=0)
        self.assertTrue(r.allowed)
        # Tercer salto → bloqueado.
        r = ssrf.validate_redirect(origin="S-2",
                                   from_url="https://demo-activo.local/a",
                                   to_url="https://demo-activo.local/b",
                                   allow_list=ALLOW, hops_used=2)
        self.assertFalse(r.allowed)
        # Otros orígenes no siguen redirecciones.
        r = ssrf.validate_redirect(origin="S-1",
                                   from_url="https://firmas.ejemplo.local/a",
                                   to_url="https://firmas.ejemplo.local/b",
                                   allow_list=ALLOW, hops_used=0)
        self.assertFalse(r.allowed)

    def test_response_size_limit(self):
        # SSRF-12: respuestas mayores de 5 MB se descartan.
        self.assertTrue(ssrf.check_response_size(5 * 1024 * 1024))
        self.assertFalse(ssrf.check_response_size(5 * 1024 * 1024 + 1))

    def test_unknown_origin_rejected(self):
        r = ssrf.validate_destination(origin="S-9", url="https://demo-activo.local/",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)

    def test_ports(self):
        r = ssrf.validate_destination(origin="S-2",
                                      url="https://demo-activo.local:8443/",
                                      allow_list=ALLOW)
        self.assertFalse(r.allowed)
        r = ssrf.validate_destination(origin="S-2",
                                      url="https://demo-activo.local:443/",
                                      allow_list=ALLOW)
        self.assertTrue(r.allowed)

    def test_allowlist_inventory_s1_to_s6(self):
        self.assertEqual(set(config.ALLOWED_EGRESS.keys()),
                         {"S-1", "S-2", "S-3", "S-4", "S-5", "S-6"})


if __name__ == "__main__":
    unittest.main()
