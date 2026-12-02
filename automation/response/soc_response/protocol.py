import hashlib
import hmac
import json
import re
from datetime import datetime, timezone

HOST_FINGERPRINT = "SHA256:fEwX/nd1XwDmrnsiNa53VqdPna+ePrIbW0osHkV/RTk"
TABLE = "soc_lab_isolation"
SET = "isolated_ifaces"
IFACE = "enp0s8"
AGENT = "001"
IP = "192.168.56.20"
MANAGER = "192.168.56.10"
DURATION = 60
ACTOR = "soc-executor"


class Rejected(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def utcnow():
    return datetime.now(timezone.utc)


def stamp(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", value):
        raise Rejected("bad_timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Rejected("bad_timestamp") from None


def positive(value):
    return type(value) is int and 0 < value < 2**63


def validate_body(body, now=None):
    if not isinstance(body, dict) or type(body.get("version")) is not int or body["version"] != 1:
        raise Rejected("bad_protocol")
    op = body.get("operation")
    base = {"version", "operation"}
    if op == "health":
        if set(body) != base:
            raise Rejected("unexpected_fields")
        return body
    if op not in ("status", "isolate") or not isinstance(body.get("execution_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", body["execution_id"]):
        raise Rejected("bad_operation")
    base.add("execution_id")
    if op == "status":
        if set(body) != base:
            raise Rejected("unexpected_fields")
        return body
    fields = base | {"decision_id", "incident_id", "agent_id", "target_ip", "interface", "duration_seconds", "created_at", "expires_at"}
    if set(body) != fields:
        raise Rejected("unexpected_fields")
    if not positive(body["decision_id"]) or not positive(body["incident_id"]):
        raise Rejected("bad_identifier")
    if (body["agent_id"], body["target_ip"], body["interface"], body["duration_seconds"]) != (AGENT, IP, IFACE, DURATION) or type(body["duration_seconds"]) is not int:
        raise Rejected("outside_policy")
    created, expiry = timestamp(body["created_at"]), timestamp(body["expires_at"])
    now = now or utcnow()
    if (expiry - created).total_seconds() != 300 or not created <= now < expiry:
        raise Rejected("approval_not_current")
    return body


def signed(body, secret):
    return {"body": body, "mac": hmac.new(secret, canonical(body), hashlib.sha256).hexdigest()}


def verified(envelope, secret, now=None):
    if not isinstance(envelope, dict) or set(envelope) != {"body", "mac"}:
        raise Rejected("bad_envelope")
    mac = envelope["mac"]
    if not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac):
        raise Rejected("bad_mac")
    expected = hmac.new(secret, canonical(envelope["body"]), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected):
        raise Rejected("bad_mac")
    return validate_body(envelope["body"], now)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Rejected("duplicate_json_field")
        result[key] = value
    return result


def decode(data):
    if len(data) > 8192:
        raise Rejected("request_too_large")
    try:
        return json.loads(data, object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError):
        raise Rejected("invalid_json") from None
