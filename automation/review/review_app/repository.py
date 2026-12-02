import json
from contextlib import contextmanager
from datetime import timedelta

import pymysql
from pymysql.cursors import DictCursor

from .domain import (
    ACTION, AGENT_ID, TARGET_IP, DURATION, APPROVAL_MINUTES,
    MissingIncident, DecisionConflict, validate_request,
)


class Repository:
    def __init__(self, config, connector=None):
        self.config = config
        self.connector = connector or pymysql.connect

    @contextmanager
    def connection(self):
        connection = self.connector(
            host=self.config["DB_HOST"], port=self.config["DB_PORT"],
            user=self.config["DB_USER"], password=self.config["DB_PASSWORD"],
            database="soc_lab", charset="utf8mb4", cursorclass=DictCursor,
            connect_timeout=3, read_timeout=5, write_timeout=5,
            autocommit=False, init_command="SET time_zone = '+00:00'",
        )
        try:
            yield connection
        finally:
            connection.close()

    def health(self):
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            return cur.fetchone()["ok"] == 1

    def listing(self, status, page):
        where = "" if status == "all" else " WHERE status = %s"
        params = () if status == "all" else (status,)
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT status, COUNT(*) AS n FROM incidents GROUP BY status")
            counts = {row["status"]: row["n"] for row in cur.fetchall()}
            cur.execute("SELECT COUNT(*) AS n FROM incidents" + where, params)
            total = cur.fetchone()["n"]
            cur.execute(
                "SELECT id, event_id, agent_name, rule_id, rule_level, description, "
                "status, event_time, delivery_count FROM incidents" + where
                + " ORDER BY id DESC LIMIT %s OFFSET %s",
                params + (20, (page - 1) * 20),
            )
            return cur.fetchall(), counts, total

    def detail(self, incident_id):
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incidents WHERE id = %s", (incident_id,))
            incident = cur.fetchone()
            if not incident:
                raise MissingIncident("El incidente no existe.")
            cur.execute(
                "SELECT * FROM incident_decisions WHERE incident_id = %s AND action_code = %s",
                (incident_id, ACTION),
            )
            decision = cur.fetchone()
            cur.execute(
                "SELECT * FROM incident_timeline WHERE incident_id = %s "
                "ORDER BY created_at, id LIMIT 200", (incident_id,),
            )
            return incident, decision, cur.fetchall()

    def decide(self, incident_id, decision, reason, analyst):
        try:
            with self.connection() as conn:
                try:
                    with conn.cursor() as cur:
                        cur.execute("SELECT * FROM incidents WHERE id = %s", (incident_id,))
                        incident = cur.fetchone()
                        reason = validate_request(incident, decision, reason, analyst)
                        # The conditional UPDATE serializes concurrent decisions using an
                        # InnoDB row lock. Only UPDATE(status), not a broad table grant, is needed.
                        cur.execute(
                            "UPDATE incidents SET status = %s WHERE id = %s AND status = 'pending'",
                            (decision, incident_id),
                        )
                        if cur.rowcount != 1:
                            raise DecisionConflict("Otra decision ya se ha registrado para este incidente.")
                        cur.execute("SELECT UTC_TIMESTAMP(3) AS now")
                        now = cur.fetchone()["now"]
                        expiry = now + timedelta(minutes=APPROVAL_MINUTES) if decision == "approved" else None
                        cur.execute(
                            "INSERT INTO incident_decisions "
                            "(incident_id, decision, action_code, target_agent_id, target_ip, "
                            "duration_seconds, analyst, reason, created_at, expires_at) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (incident_id, decision, ACTION, AGENT_ID, TARGET_IP,
                             DURATION, analyst, reason, now, expiry),
                        )
                        decision_id = cur.lastrowid
                        details = json.dumps({
                            "decision": decision, "action": ACTION,
                            "target_agent_id": AGENT_ID, "target_ip": TARGET_IP,
                            "duration_seconds": DURATION, "reason": reason,
                            "expires_at_utc": expiry.isoformat(timespec="milliseconds") + "Z" if expiry else None,
                        }, ensure_ascii=False)
                        cur.execute(
                            "INSERT INTO incident_timeline "
                            "(incident_id, decision_id, event_type, actor, details, created_at) "
                            "VALUES (%s,%s,%s,%s,%s,%s)",
                            (incident_id, decision_id, "decision_" + decision, analyst, details, now),
                        )
                    conn.commit()
                    return decision_id
                except Exception:
                    conn.rollback()
                    raise
        except pymysql.err.IntegrityError as error:
            if error.args and error.args[0] == 1062:
                raise DecisionConflict("Ya existe una decision para este incidente y accion.") from None
            raise
