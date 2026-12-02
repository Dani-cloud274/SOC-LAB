import json
import uuid
from contextlib import contextmanager
import pymysql
from pymysql.cursors import DictCursor
from .protocol import Rejected, ACTOR, stamp, validate_body


def claim_body(row, execution_id):
    if (row["status"], row["decision"], row["action_code"], row["agent_id"], row["agent_name"], row["agent_ip"], row["rule_id"], row["target_agent_id"], row["target_ip"], row["duration_seconds"]) != ("approved", "approved", "isolate_endpoint", "001", "soc-endpoint", "192.168.56.20", "550", "001", "192.168.56.20", 60):
        raise Rejected("outside_policy")
    if row["consumed_at"] is not None:
        raise Rejected("approval_already_used")
    return {"version": 1, "operation": "isolate", "execution_id": execution_id,
            "decision_id": row["id"], "incident_id": row["incident_id"],
            "agent_id": "001", "target_ip": "192.168.56.20", "interface": "enp0s8",
            "duration_seconds": 60, "created_at": stamp(row["created_at"]),
            "expires_at": stamp(row["expires_at"])}


class Repository:
    def __init__(self, password, connector=pymysql.connect):
        self.password, self.connector = password, connector

    @contextmanager
    def connect(self):
        connection = self.connector(host="mariadb", user="soc_executor", password=self.password,
                                   database="soc_lab", charset="utf8mb4", cursorclass=DictCursor,
                                   connect_timeout=3, read_timeout=5, write_timeout=5,
                                   init_command="SET time_zone='+00:00'", autocommit=False)
        try: yield connection
        finally: connection.close()

    def pending(self, after):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM incident_decisions WHERE decision='approved' AND consumed_at IS NULL AND expires_at > UTC_TIMESTAMP(3) AND created_at >= %s ORDER BY id LIMIT 10", (after,))
            return [r["id"] for r in cur.fetchall()]

    def preflight(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM incidents LIMIT 1"); cur.fetchall()
            cur.execute("SELECT id, consumed_at FROM incident_decisions LIMIT 1"); cur.fetchall()
            cur.execute("SELECT decision_id FROM response_executions LIMIT 1"); cur.fetchall()
            cur.execute("UPDATE incident_decisions SET consumed_at=consumed_at WHERE id=0")
            conn.rollback()
            cur.execute("SELECT TABLE_NAME,PRIVILEGE_TYPE FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA=%s AND GRANTEE=%s", ("soc_lab", "'soc_executor'@'%'"))
            actual={(r["TABLE_NAME"],r["PRIVILEGE_TYPE"]) for r in cur.fetchall()}
            expected={("incidents","SELECT"),("incident_decisions","SELECT"),("response_executions","SELECT"),("response_executions","INSERT"),("incident_timeline","INSERT")}
            if actual != expected: raise Rejected("database_table_permissions_mismatch")
            cur.execute("SELECT TABLE_NAME,COLUMN_NAME,PRIVILEGE_TYPE FROM information_schema.COLUMN_PRIVILEGES WHERE TABLE_SCHEMA=%s AND GRANTEE=%s", ("soc_lab", "'soc_executor'@'%'"))
            actual={(r["TABLE_NAME"],r["COLUMN_NAME"],r["PRIVILEGE_TYPE"]) for r in cur.fetchall()}
            expected={("incident_decisions","consumed_at","UPDATE"),("response_executions","phase","UPDATE"),("response_executions","updated_at","UPDATE"),("response_executions","result","UPDATE")}
            if actual != expected: raise Rejected("database_column_permissions_mismatch")

    def open(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM response_executions WHERE phase IN ('claimed','active','uncertain') AND created_at > UTC_TIMESTAMP(3) - INTERVAL 10 MINUTE ORDER BY decision_id LIMIT 20")
            return cur.fetchall()

    def claim(self, number, after):
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT d.*, i.status, i.agent_id, i.agent_name, i.agent_ip, i.rule_id FROM incident_decisions d JOIN incidents i ON i.id=d.incident_id WHERE d.id=%s", (number,))
                    row = cur.fetchone()
                    if not row or row["created_at"] < after:
                        raise Rejected("no_new_approval")
                    body = claim_body(row, uuid.uuid4().hex)
                    cur.execute("SELECT UTC_TIMESTAMP(3) AS now")
                    now = cur.fetchone()["now"]
                    from datetime import timezone
                    validate_body(body, now.replace(tzinfo=timezone.utc))
                    cur.execute("UPDATE incident_decisions SET consumed_at=UTC_TIMESTAMP(3) WHERE id=%s AND decision='approved' AND consumed_at IS NULL AND created_at >= %s AND expires_at > UTC_TIMESTAMP(3)", (number, after))
                    if cur.rowcount != 1:
                        raise Rejected("approval_not_claimed")
                    cur.execute("INSERT INTO response_executions (decision_id,incident_id,execution_id,phase,result) VALUES (%s,%s,%s,'claimed',%s)", (number, row["incident_id"], body["execution_id"], json.dumps({"reason": "Autorizacion consumida; ejecucion reservada."})))
                    self.timeline(cur, row["incident_id"], number, "execution_claimed", {"reason": "Autorizacion consumida una sola vez; ejecucion reservada.", "execution_id": body["execution_id"]})
                conn.commit()
                return body
            except Exception:
                conn.rollback()
                raise

    @staticmethod
    def timeline(cur, incident_id, decision_id, event, result):
        cur.execute("INSERT INTO incident_timeline (incident_id,decision_id,event_type,actor,details) VALUES (%s,%s,%s,%s,%s)", (incident_id, decision_id, event, ACTOR, json.dumps(result, ensure_ascii=False)))

    def record(self, item, phase, result):
        if phase not in ("active", "recovered", "failed", "uncertain"):
            raise Rejected("bad_execution_phase")
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("UPDATE response_executions SET phase=%s, updated_at=UTC_TIMESTAMP(3), result=%s WHERE decision_id=%s AND execution_id=%s AND phase <> %s", (phase, json.dumps(result), item["decision_id"], item["execution_id"], phase))
                    if cur.rowcount:
                        event = {"active": "execution_started", "recovered": "execution_recovered", "failed": "execution_failed", "uncertain": "execution_uncertain"}[phase]
                        self.timeline(cur, item["incident_id"], item["decision_id"], event, result)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
