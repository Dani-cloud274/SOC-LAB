import argparse
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path
from .protocol import Rejected, signed, canonical, HOST_FINGERPRINT
from .repository import Repository

PRIVATE = Path("/run/secrets")


def log(event, **fields):
    print(json.dumps({"event": event, **fields}, ensure_ascii=False), flush=True)


class Channel:
    def __init__(self, secret, runner=subprocess.run):
        self.secret, self.runner = secret, runner

    def call(self, body):
        command = ["ssh", "-F", "/dev/null", "-T", "-p", "2223", "-i", str(PRIVATE / "id_ed25519"),
                   "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", "UserKnownHostsFile=" + str(PRIVATE / "known_hosts"),
                   "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                   "-o", "IdentityAgent=none", "-o", "HostKeyAlgorithms=ssh-ed25519",
                   "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "-o", "LogLevel=ERROR",
                   "soc-response@10.0.2.2"]
        result = self.runner(command, input=canonical(signed(body, self.secret)).decode()+"\n", capture_output=True, text=True, timeout=15)
        if len(result.stdout) > 8192:
            raise Rejected("oversized_endpoint_response")
        try: answer = json.loads(result.stdout)
        except ValueError: raise Rejected("ssh_endpoint_unavailable") from None
        if not isinstance(answer, dict) or answer.get("ok") not in (True, False):
            raise Rejected("invalid_endpoint_response")
        if answer.get("ok") is not True:
            # Only known, short symbolic errors may be printed/stored.
            code = answer.get("error", "endpoint_rejected")
            if not isinstance(code, str) or not code.replace("_", "").isalnum() or len(code) > 80:
                code = "endpoint_rejected"
            return {"ok": False, "error": code}
        if result.returncode:
            raise Rejected("ssh_failed_after_response")
        if body["operation"] != "health" and answer.get("execution_id") != body["execution_id"]:
            raise Rejected("endpoint_response_mismatch")
        return answer


class Worker:
    def __init__(self, repo, channel):
        self.repo, self.channel = repo, channel

    def dispatch(self, decision, after):
        body = self.repo.claim(decision, after)
        try:
            answer = self.channel.call(body)  # Exactly one start attempt.
            if answer.get("ok") is True and answer.get("phase") == "active" and answer.get("blocked_probe") is True:
                self.repo.record(body, "active", {"reason": "Aislamiento de enp0s8 iniciado durante 60 segundos; prueba TCP bloqueada.", "endpoint": answer})
            elif answer.get("ok") is False:
                self.repo.record(body, "failed", {"reason": "El endpoint rechazo la ejecucion.", "error": answer.get("error")})
            else:
                self.repo.record(body, "uncertain", {"reason": "Respuesta inesperada; se consultara el estado sin reenviar la activacion."})
        except Exception as error:
            self.repo.record(body, "uncertain", {"reason": "No se pudo confirmar la activacion; no se reenvia la orden.", "type": type(error).__name__})
        return body

    def reconcile(self, item):
        try:
            answer = self.channel.call({"version": 1, "operation": "status", "execution_id": item["execution_id"]})
            phase = answer.get("phase")
            if answer.get("ok") is True and phase == "recovered":
                self.repo.record(item, "recovered", {"reason": "Entrada de aislamiento ausente y conexion TCP con el manager recuperada.", "endpoint": answer})
            elif answer.get("ok") is True and phase == "active":
                self.repo.record(item, "active", {"reason": "El endpoint confirma que el aislamiento sigue activo.", "endpoint": answer})
            elif answer.get("ok") is True and phase == "failed":
                self.repo.record(item, "failed", {"reason": "El endpoint registra un intento fallido.", "endpoint": answer})
            else:
                self.repo.record(item, "uncertain", {"reason": "Estado remoto sin confirmar; no se reenvia la activacion.", "endpoint": answer})
        except Exception as error:
            self.repo.record(item, "uncertain", {"reason": "No se puede consultar el estado remoto.", "type": type(error).__name__})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("check", "watch", "execute"))
    parser.add_argument("--decision", type=int)
    args = parser.parse_args()
    secret = bytes.fromhex((PRIVATE / "hmac_key").read_text().strip())
    channel = Channel(secret)
    if args.mode == "check":
        Repository((PRIVATE / "db_password").read_text().strip()).preflight()
        answer = channel.call({"version": 1, "operation": "health"})
        log("endpoint_check", **answer)
        if answer.get("ok") is not True or answer.get("phase") != "ready" or answer.get("manager_reachable") is not True:
            raise SystemExit(1)
        return
    raw_after = os.environ.get("SOC_APPROVED_AFTER", "")
    if not raw_after:
        raise SystemExit("Ejecutor desarmado: falta SOC_APPROVED_AFTER")
    after = datetime.fromisoformat(raw_after)
    if after.tzinfo is not None: raise SystemExit("SOC_APPROVED_AFTER debe ser UTC sin sufijo")
    repo = Repository((PRIVATE / "db_password").read_text().strip())
    worker = Worker(repo, channel)
    if args.mode == "execute":
        if not args.decision or args.decision < 1:
            raise SystemExit("Indica --decision con un ID valido")
        body = worker.dispatch(args.decision, after)
        log("dispatched", decision_id=body["decision_id"], execution_id=body["execution_id"])
        return
    log("watching", approved_after_utc=raw_after)
    while True:
        try:
            for item in repo.open(): worker.reconcile(item)
            for decision in repo.pending(after):
                try:
                    body = worker.dispatch(decision, after)
                    log("dispatched", decision_id=decision, execution_id=body["execution_id"])
                except Rejected as error:
                    log("not_dispatched", decision_id=decision, reason=str(error))
        except Exception as error:
            log("worker_error", type=type(error).__name__)
        time.sleep(3)


if __name__ == "__main__":
    main()
