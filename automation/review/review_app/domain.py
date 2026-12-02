"""Policy for the first SOC-LAB analyst review panel."""
from datetime import datetime, timezone

ACTION = "isolate_endpoint"
AGENT_ID = "001"
AGENT_NAME = "soc-endpoint"
TARGET_IP = "192.168.56.20"
DURATION = 60
APPROVAL_MINUTES = 5


class ReviewError(Exception):
    status_code = 400


class MissingIncident(ReviewError):
    status_code = 404


class DecisionConflict(ReviewError):
    status_code = 409


class UnsupportedTarget(ReviewError):
    status_code = 403


def eligible(incident):
    return (
        incident.get("agent_id") == AGENT_ID
        and incident.get("agent_name") == AGENT_NAME
        and incident.get("agent_ip") == TARGET_IP
        and incident.get("rule_id") == "550"
    )


def validate_request(incident, decision, reason, analyst):
    if incident is None:
        raise MissingIncident("El incidente no existe.")
    if decision not in ("approved", "rejected"):
        raise ReviewError("Selecciona aprobar o rechazar.")
    if not isinstance(reason, str) or not 5 <= len(reason.strip()) <= 1000 or "\x00" in reason:
        raise ReviewError("El motivo debe tener entre 5 y 1000 caracteres.")
    if not isinstance(analyst, str) or not 1 <= len(analyst) <= 128:
        raise ReviewError("La identidad del analista no es valida.")
    if not eligible(incident):
        raise UnsupportedTarget("Este incidente queda fuera de la politica de respuesta del laboratorio.")
    if incident.get("status") != "pending":
        raise DecisionConflict("Este incidente ya no esta pendiente de decision.")
    return reason.strip()


def decision_label(decision, now=None):
    if not decision:
        return "Pendiente"
    if decision["decision"] == "rejected":
        return "Rechazada"
    if decision.get("consumed_at"):
        return "Consumida"
    if decision.get("expires_at") and decision["expires_at"] <= (now or datetime.now(timezone.utc).replace(tzinfo=None)):
        return "Caducada"
    return "Aprobada"
