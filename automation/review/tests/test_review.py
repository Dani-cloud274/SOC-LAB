import copy
import json
import re
import unittest
from datetime import datetime, timedelta

import pymysql
from werkzeug.security import generate_password_hash

from review_app import create_app
from review_app.domain import (
    DecisionConflict, MissingIncident, ReviewError, UnsupportedTarget,
    decision_label, validate_request,
)
from review_app.repository import Repository


def incident():
    now = datetime(2026, 12, 1, 16, 0)
    return dict(
        id=101, event_id="1900000000.1", manager_name="test.manager",
        agent_id="001", agent_name="soc-endpoint", agent_ip="192.168.56.20",
        rule_id="550", rule_level=7, status="pending", delivery_count=1,
        description="Integrity checksum changed.", file_path="/opt/soc-lab/fim/prueba.txt",
        event_type="modified", event_time=now, received_at=now,
        raw_alert=json.dumps({"id": "1900000000.1", "test": "<script>alert(1)</script>"}),
    )


class MemoryRepository:
    """Route test double; never connects to the user's database."""
    def __init__(self):
        self.item = incident()
        self.decision = None
        self.calls = []

    def health(self):
        return True

    def listing(self, status, page):
        self.calls.append(("listing", status, page))
        visible = status == "all" or status == self.item["status"]
        return ([self.item] if visible else []), {self.item["status"]: 1}, int(visible)

    def detail(self, number):
        if number != self.item["id"]:
            raise MissingIncident("El incidente no existe.")
        return self.item, self.decision, []

    def decide(self, number, decision, reason, analyst):
        target = self.item if number == self.item["id"] else None
        validate_request(target, decision, reason, analyst)
        if self.decision:
            raise DecisionConflict("Ya existe una decision.")
        self.calls.append(("decide", number, decision, reason, analyst))
        self.item["status"] = decision
        self.decision = dict(decision=decision, reason=reason, analyst=analyst,
                             created_at=datetime(2026, 12, 1, 16, 1),
                             expires_at=None, consumed_at=None)
        return 1


class DomainTests(unittest.TestCase):
    def test_valid_decision(self):
        self.assertEqual(validate_request(incident(), "approved", "  Cambio autorizado  ", "dani"), "Cambio autorizado")

    def test_forbidden_targets_and_rules(self):
        for field, value in [("agent_id", "002"), ("agent_ip", "192.168.56.1"),
                             ("agent_name", "other"), ("rule_id", "999")]:
            changed = incident()
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(UnsupportedTarget):
                validate_request(changed, "approved", "Revision valida", "dani")

    def test_invalid_reason_and_decision(self):
        for decision, reason in [("unknown", "Reason"), ("approved", "bad"),
                                 ("approved", "a" * 1001), ("approved", "abc\x00def")]:
            with self.subTest(reason=reason[:10]), self.assertRaises(ReviewError):
                validate_request(incident(), decision, reason, "dani")

    def test_non_pending_conflicts(self):
        changed = incident()
        changed["status"] = "approved"
        with self.assertRaises(DecisionConflict):
            validate_request(changed, "rejected", "Otra decision", "dani")

    def test_expiry_and_consumption_display(self):
        now = datetime(2026, 12, 1, 16, 0)
        self.assertEqual(decision_label(dict(decision="approved", expires_at=now, consumed_at=None), now), "Caducada")
        self.assertEqual(decision_label(dict(decision="approved", expires_at=now + timedelta(minutes=5), consumed_at=None), now), "Aprobada")
        self.assertEqual(decision_label(dict(decision="approved", consumed_at=now), now), "Consumida")
        self.assertEqual(decision_label(dict(decision="rejected"), now), "Rechazada")


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "synthetic-test-password"
        cls.password_hash = generate_password_hash(cls.password)

    def setUp(self):
        self.repo = MemoryRepository()
        self.app = create_app(dict(TESTING=True, SECRET_KEY="test-only-" * 8,
                                   PASSWORD_HASH=self.password_hash, DB_PASSWORD="test-only"), self.repo)
        self.client = self.app.test_client()

    def csrf(self):
        with self.client.session_transaction() as state:
            return state["csrf"]

    def login(self):
        self.client.get("/login")
        return self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password=self.password))

    def form(self, **changes):
        result = dict(csrf=self.csrf(), decision="rejected", reason="Cambio de prueba autorizado", confirm="yes")
        result.update(changes)
        return result

    def test_authentication_required(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/incidents/101").status_code, 302)
        self.assertEqual(self.repo.calls, [])

    def test_login_csrf_required(self):
        response = self.client.post("/login", data=dict(username="dani", password=self.password))
        self.assertEqual(response.status_code, 400)

    def test_bad_password(self):
        self.client.get("/login")
        response = self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password="wrong"))
        self.assertEqual(response.status_code, 401)

    def test_successful_login_rotates_csrf(self):
        self.client.get("/login")
        old = self.csrf()
        response = self.client.post("/login", data=dict(csrf=old, username="dani", password=self.password))
        self.assertEqual(response.status_code, 303)
        self.assertNotEqual(old, self.csrf())
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", response.headers["Set-Cookie"])

    def test_login_rate_limit(self):
        self.client.get("/login")
        for _ in range(5):
            self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password="wrong"))
        response = self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password="wrong"))
        self.assertEqual(response.status_code, 429)

    def test_csrf_blocks_decision(self):
        self.login()
        response = self.client.post("/incidents/101/decision", data=self.form(csrf="invalid"))
        self.assertEqual(response.status_code, 400)
        self.assertFalse(any(call[0] == "decide" for call in self.repo.calls))

    def test_form_referrer_policy_preserves_same_origin(self):
        # Browser form navigation under no-referrer sends Origin: null.
        response = self.client.get("/login")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")

    def test_null_origin_remains_blocked(self):
        self.client.get("/login")
        response = self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password=self.password), headers={"Origin": "null"})
        self.assertEqual(response.status_code, 403)

    def test_login_accepts_matching_browser_origin(self):
        self.client.get("/login")
        response = self.client.post("/login", data=dict(csrf=self.csrf(), username="dani", password=self.password), headers={"Origin": "http://localhost"})
        self.assertEqual(response.status_code, 303)

    def test_foreign_origin_blocked(self):
        self.login()
        response = self.client.post("/incidents/101/decision", data=self.form(), headers={"Origin": "http://attacker.invalid"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.repo.item["status"], "pending")

    def test_target_identity_and_action_cannot_be_submitted(self):
        self.login()
        for field in ("analyst", "target_ip", "action_code"):
            with self.subTest(field=field):
                response = self.client.post("/incidents/101/decision", data=self.form(**{field: "forged"}))
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.repo.item["status"], "pending")

    def test_valid_decision_uses_authenticated_actor(self):
        self.login()
        response = self.client.post("/incidents/101/decision", data=self.form(), headers={"Origin": "http://localhost"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.repo.calls[-1][-1], "dani")
        self.assertEqual(self.repo.item["status"], "rejected")

    def test_repeat_decision_conflicts(self):
        self.login()
        self.client.post("/incidents/101/decision", data=self.form())
        response = self.client.post("/incidents/101/decision", data=self.form(decision="approved"))
        self.assertEqual(response.status_code, 409)

    def test_confirmation_required(self):
        self.login()
        response = self.client.post("/incidents/101/decision", data=self.form(confirm="no"))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.repo.item["status"], "pending")

    def test_untrusted_event_text_is_escaped(self):
        self.login()
        response = self.client.get("/incidents/101")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<script>alert(1)</script>", response.data)
        self.assertIn(b"&lt;script&gt;", response.data)

    def test_filter_and_page_validation(self):
        self.login()
        for path in ("/?status='OR1=1", "/?page=0", "/?page=10001", "/?page=abc"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 400)

    def test_host_allowlist(self):
        self.assertEqual(self.client.get("/login", headers={"Host": "evil.invalid"}).status_code, 400)

    def test_headers_and_logout(self):
        self.login()
        response = self.client.get("/")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout", data={"csrf": self.csrf()}).status_code, 303)
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_health_failure(self):
        self.repo.health = lambda: False
        self.assertEqual(self.client.get("/healthz").status_code, 503)


class FakeCursor:
    def __init__(self, connection):
        self.conn = connection
        self.rowcount = 0
        self.lastrowid = 17

    def __enter__(self): return self
    def __exit__(self, *args): pass

    def execute(self, query, params=()):
        self.conn.calls.append((query, params))
        self.query = query
        if query.startswith("UPDATE"):
            self.rowcount = self.conn.update_count
        if query.startswith("INSERT INTO incident_timeline") and self.conn.fail_audit:
            raise pymysql.err.OperationalError(2006, "synthetic database failure")

    def fetchone(self):
        if "UTC_TIMESTAMP" in self.query:
            return {"now": datetime(2026, 12, 1, 16, 0)}
        return copy.deepcopy(self.conn.item)


class FakeConnection:
    def __init__(self):
        self.item = incident()
        self.calls = []
        self.commits = self.rollbacks = 0
        self.closed = False
        self.update_count = 1
        self.fail_audit = False

    def cursor(self): return FakeCursor(self)
    def commit(self): self.commits += 1
    def rollback(self): self.rollbacks += 1
    def close(self): self.closed = True


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.repo = Repository({"DB_HOST": "test", "DB_PORT": 3306,
                                "DB_USER": "soc_review", "DB_PASSWORD": "synthetic"},
                               connector=lambda **kwargs: self.conn)

    def test_commit_decision_and_timeline_with_same_id(self):
        self.assertEqual(self.repo.decide(101, "approved", "Evento investigado", "dani"), 17)
        self.assertEqual((self.conn.commits, self.conn.rollbacks), (1, 0))
        inserts = [(q, p) for q, p in self.conn.calls if q.startswith("INSERT")]
        self.assertEqual(len(inserts), 2)
        self.assertEqual(inserts[0][1][-1] - inserts[0][1][-2], timedelta(minutes=5))
        self.assertEqual(inserts[1][1][1], 17)
        self.assertTrue(self.conn.closed)

    def test_rollback_if_audit_insert_fails(self):
        self.conn.fail_audit = True
        with self.assertRaises(pymysql.err.OperationalError):
            self.repo.decide(101, "approved", "Evento investigado", "dani")
        self.assertEqual((self.conn.commits, self.conn.rollbacks), (0, 1))
        self.assertTrue(self.conn.closed)

    def test_concurrent_winner_causes_rollback(self):
        self.conn.update_count = 0
        with self.assertRaises(DecisionConflict):
            self.repo.decide(101, "approved", "Evento investigado", "dani")
        self.assertEqual((self.conn.commits, self.conn.rollbacks), (0, 1))
        self.assertFalse(any(q.startswith("INSERT") for q, p in self.conn.calls))

    def test_reason_is_parameter_not_sql(self):
        reason = "Cambio'; DROP TABLE incidents; --"
        self.repo.decide(101, "rejected", reason, "dani")
        for query, params in self.conn.calls:
            self.assertNotIn(reason, query)
        decision_insert = next(p for q, p in self.conn.calls if q.startswith("INSERT INTO incident_decisions"))
        self.assertIn(reason, decision_insert)
        self.assertIsNone(decision_insert[-1])


if __name__ == "__main__":
    unittest.main()
