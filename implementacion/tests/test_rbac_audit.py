"""Pruebas de RBAC (doc 12 §3.8; doc 10 §9) y del registro inmutable."""
import sqlite3
import unittest

from helpers import SentinelTestCase
from sentinel import audit_log, auth, rbac
from sentinel.errors import PermissionDenied


class TestRbacMatrix(SentinelTestCase):
    def test_owner_has_approve(self):
        owner = self.users["PROPIETARIO"]
        self.assertTrue(rbac.can(self.conn, owner["id"], "autorizacion.aprobar"))

    def test_admin_cannot_approve(self):
        admin = self.users["ADMINISTRADOR"]
        self.assertFalse(rbac.can(self.conn, admin["id"], "autorizacion.aprobar"))
        with self.assertRaises(PermissionDenied):
            rbac.require(self.conn, admin["id"], "autorizacion.aprobar")

    def test_admin_cannot_change_list_a(self):
        admin = self.users["ADMINISTRADOR"]
        self.assertFalse(rbac.can(self.conn, admin["id"], "lista_a.gestionar"))

    def test_analyst_cannot_approve_nor_manage_roles(self):
        a = self.users["ANALISTA"]
        self.assertFalse(rbac.can(self.conn, a["id"], "autorizacion.aprobar"))
        self.assertFalse(rbac.can(self.conn, a["id"], "rol.gestionar"))
        self.assertTrue(rbac.can(self.conn, a["id"], "prueba.solicitar"))

    def test_verifier_cannot_launch_jobs(self):
        v = self.users["VERIFICADOR"]
        self.assertFalse(rbac.can(self.conn, v["id"], "prueba.solicitar"))
        self.assertTrue(rbac.can(self.conn, v["id"], "hallazgo.confirmar"))

    def test_reader_only_reads(self):
        lector = self.users["LECTOR"]
        for perm in ["dashboard.ver", "informe.ver", "incidente.ver"]:
            self.assertTrue(rbac.can(self.conn, lector["id"], perm), perm)
        for perm in ["prueba.solicitar", "autorizacion.aprobar", "informe.exportar",
                     "usuario.gestionar", "activo.registrar", "hallazgo.confirmar"]:
            self.assertFalse(rbac.can(self.conn, lector["id"], perm), perm)

    def test_matrix_covers_five_roles(self):
        m = rbac.matrix()
        self.assertEqual(set(m.keys()),
                         {"PROPIETARIO", "ADMINISTRADOR", "ANALISTA",
                          "VERIFICADOR", "LECTOR"})

    def test_change_role_requires_permission(self):
        lector = self.users["LECTOR"]
        with self.assertRaises(PermissionDenied):
            auth.change_role(self.conn, actor_id=lector["id"],
                             user_id=self.users["VERIFICADOR"]["id"],
                             nuevo_rol="ANALISTA")


class TestAuditLog(SentinelTestCase):
    def test_chain_verifies(self):
        before = audit_log.verify_chain(self.conn)["entradas"]
        audit_log.append(self.conn, accion="prueba.a", objeto_tipo="X")
        audit_log.append(self.conn, accion="prueba.b", objeto_tipo="Y")
        r = audit_log.verify_chain(self.conn)
        self.assertTrue(r["ok"])
        self.assertEqual(r["entradas"], before + 2)

    def test_tamper_detected(self):
        """Prueba de manipulación: alterar una entrada debe detectarse."""
        audit_log.append(self.conn, accion="prueba.a", objeto_tipo="X")
        audit_log.append(self.conn, accion="prueba.b", objeto_tipo="Y")
        audit_log.append(self.conn, accion="prueba.c", objeto_tipo="Z")
        target = self.conn.execute("SELECT MAX(seq) AS m FROM registro_auditoria").fetchone()["m"] - 1
        # Manipulación 1: cambiar el detalle de una entrada intermedia.
        self.conn.execute("UPDATE registro_auditoria SET detalle='manipulado' WHERE seq=?",
                          (target,))
        self.conn.commit()
        r = audit_log.verify_chain(self.conn)
        self.assertFalse(r["ok"])
        self.assertEqual(r["primera_rota"], target)
        # Manipulación 2: borrar esa entrada (la cadena se rompe).
        self.conn.execute("DELETE FROM registro_auditoria WHERE seq=?", (target,))
        self.conn.commit()
        r = audit_log.verify_chain(self.conn)
        self.assertFalse(r["ok"])

    def test_entries_are_append_only_by_design(self):
        # No existe ninguna función de borrado/edición en audit_log.
        self.assertFalse(hasattr(audit_log, "delete"))
        self.assertFalse(hasattr(audit_log, "update"))
        self.assertFalse(hasattr(audit_log, "edit"))

    def test_failed_login_is_logged(self):
        with self.assertRaises(Exception):
            auth.login(self.conn, self.secrets, correo="lector@test.local",
                       password="mala-contrasena", dispositivo="t",
                       ip_origen="127.0.0.1")
        entries = audit_log.list_entries(self.conn, limit=5)
        self.assertTrue(any(e["accion"] == "sesion.inicio_fallido" for e in entries))


if __name__ == "__main__":
    unittest.main()
