import fcntl
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from .protocol import (Rejected, verified, validate_body, decode, stamp, utcnow,
                       AGENT, IP, IFACE, MANAGER)
from .firewall import Firewall

STATE = Path("/var/lib/soc-lab-response")
SECRET = Path("/etc/soc-lab-response/hmac_key")


def private_read(path):
    info = path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_uid != 0 or info.st_mode & 0o077:
        raise Rejected("unsafe_secret_permissions")
    text = path.read_text().strip()
    if len(text) != 64:
        raise Rejected("bad_secret")
    try: return bytes.fromhex(text)
    except ValueError: raise Rejected("bad_secret") from None


def identity():
    if socket.gethostname() != "soc-endpoint":
        raise Rejected("wrong_endpoint_hostname")
    lines = Path("/var/ossec/etc/client.keys").read_text().splitlines()
    records = [line.split() for line in lines if line.strip()]
    if len(records) != 1 or records[0][:2] != [AGENT, "soc-endpoint"]:
        raise Rejected("wrong_wazuh_identity")
    value = subprocess.run(["/usr/sbin/ip", "-j", "-4", "address", "show", "dev", IFACE], capture_output=True, text=True, timeout=3, check=True)
    links = json.loads(value.stdout)
    if len(links) != 1 or IP not in [a.get("local") for a in links[0].get("addr_info", [])]:
        raise Rejected("wrong_endpoint_address")


def reachable():
    try:
        with socket.create_connection((MANAGER, 1514), timeout=1.5, source_address=(IP, 0)):
            return True
    except OSError:
        return False


@contextmanager
def locked_state():
    info = STATE.lstat()
    if STATE.is_symlink() or not STATE.is_dir() or info.st_uid != 0 or info.st_mode & 0o077:
        raise Rejected("unsafe_state_directory")
    lock = os.open(STATE / "request.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise Rejected("endpoint_busy") from None
    finally:
        os.close(lock)


class Endpoint:
    def __init__(self, path, firewall, probe=reachable, clock=utcnow, monotonic=time.monotonic, boot_id=None):
        self.path, self.firewall, self.probe = Path(path), firewall, probe
        self.clock, self.monotonic = clock, monotonic
        self.boot_id = boot_id or Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def connect(self):
        if self.path.is_symlink(): raise Rejected("unsafe_state_database")
        conn = sqlite3.connect(self.path, timeout=2)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE IF NOT EXISTS requests (decision_id INTEGER PRIMARY KEY, execution_id TEXT UNIQUE NOT NULL, incident_id INTEGER NOT NULL, boot_id TEXT NOT NULL, started_mono REAL NOT NULL, started_at TEXT NOT NULL, phase TEXT NOT NULL)")
        conn.commit()
        return conn

    def handle(self, body):
        validate_body(body, self.clock())
        state = self.firewall.state()
        if body["operation"] == "health":
            return {"ok": True, "phase": "ready" if state is not True else "busy", "agent_id": AGENT, "target_ip": IP, "interface": IFACE, "manager_reachable": self.probe(), "utc": stamp(self.clock())}
        with self.connect() as conn:
            if body["operation"] == "status":
                row = conn.execute("SELECT * FROM requests WHERE execution_id = ?", (body["execution_id"],)).fetchone()
                if row is None:
                    return {"ok": True, "phase": "not_found", "execution_id": body["execution_id"]}
                phase = row["phase"]
                if phase in ("failed", "recovered"):
                    return {"ok": True, "phase": phase, "execution_id": row["execution_id"]}
                # Another active operation must not masquerade as this execution.
                latest = conn.execute("SELECT execution_id FROM requests WHERE boot_id = ? ORDER BY started_mono DESC LIMIT 1", (self.boot_id,)).fetchone()
                newest = latest[0] if latest else None
                active = state is True and newest == row["execution_id"] and row["boot_id"] == self.boot_id
                if active:
                    elapsed = self.monotonic() - row["started_mono"]
                    phase = "active" if elapsed < 65 else "overdue"
                else:
                    phase = "recovered" if self.probe() else "released_unverified"
                conn.execute("UPDATE requests SET phase = ? WHERE execution_id = ?", (phase, row["execution_id"]))
                return {"ok": True, "phase": phase, "execution_id": row["execution_id"], "decision_id": row["decision_id"], "started_at": row["started_at"], "utc": stamp(self.clock())}
            if state is True:
                raise Rejected("endpoint_already_isolated")
            if not self.probe():
                raise Rejected("baseline_connectivity_missing")
            self.firewall.setup()
            # Persistent reservation commits before the firewall mutation. Failure
            # consumes this request; there is never an automatic start retry.
            try:
                conn.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?)", (body["decision_id"], body["execution_id"], body["incident_id"], self.boot_id, self.monotonic(), stamp(self.clock()), "claimed"))
                conn.commit()
            except sqlite3.IntegrityError:
                raise Rejected("approval_already_used") from None
            try:
                validate_body(body, self.clock())
                self.firewall.isolate()
                if self.probe():
                    self.firewall.release()
                    raise Rejected("isolation_probe_failed")
                conn.execute("UPDATE requests SET phase='active' WHERE execution_id=?", (body["execution_id"],))
                return {"ok": True, "phase": "active", "execution_id": body["execution_id"], "decision_id": body["decision_id"], "duration_seconds": 60, "blocked_probe": True, "utc": stamp(self.clock())}
            except Exception:
                # If activation was partial, the kernel timeout still bounds it.
                conn.execute("UPDATE requests SET phase='failed' WHERE execution_id=?", (body["execution_id"],))
                conn.commit()
                raise


def main():
    os.umask(0o077)
    signal.alarm(12)
    try:
        if os.getuid() != 0 or len(sys.argv) != 1:
            raise Rejected("invalid_invocation")
        body = verified(decode(sys.stdin.buffer.read(8193)), private_read(SECRET))
        identity()
        with locked_state():
            result = Endpoint(STATE / "state.sqlite", Firewall()).handle(body)
        print(json.dumps(result, separators=(",", ":")), flush=True)
    except Rejected as error:
        print(json.dumps({"ok": False, "error": str(error)}), flush=True)
        raise SystemExit(2)
    except Exception as error:
        print(json.dumps({"ok": False, "error": "endpoint_error", "type": type(error).__name__}), flush=True)
        raise SystemExit(3)
