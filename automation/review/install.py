#!/usr/bin/env python3
"""Install the review panel on SOC-LAB, as dani (Docker runs through sudo)."""
import getpass
import json
import os
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
IMAGE = "soc-lab/review:1.0.0"
MARIADB = "soc-automation-mariadb-1"
PRIVATE = BASE / "private"
REDACT = []


def run(command, *, data=None, capture=False, timeout=None):
    result = subprocess.run(command, input=data, text=True, encoding="utf-8",
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None, timeout=timeout)
    if result.returncode:
        message = (result.stderr or "") if capture else ""
        for secret in REDACT:
            message = message.replace(secret, "[redactado]")
        if message:
            print(message[:1500], file=sys.stderr)
        raise RuntimeError("Un comando de instalacion ha fallado; codigo " + str(result.returncode))
    return result.stdout if capture else ""


def docker(*args, **kwargs):
    return run(["sudo", "docker", *args], **kwargs)


def sql(statement):
    return docker("exec", "-i", MARIADB, "sh", "-c",
                  'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb --user=root --database=soc_lab --batch --skip-column-names',
                  data=statement, capture=True, timeout=20)


def save_secret(name, generate):
    path = PRIVATE / name
    if path.is_symlink():
        raise RuntimeError("El archivo de secretos no puede ser un enlace")
    if path.exists():
        if path.stat().st_uid != os.getuid():
            raise RuntimeError("El propietario de los secretos no coincide con el usuario actual")
        path.chmod(0o600)
        value = path.read_text().strip()
        if not value:
            raise RuntimeError("Hay un archivo de secretos vacio")
        return value
    value = generate()
    with path.open("x", encoding="utf-8") as handle:
        handle.write(value + "\n")
    path.chmod(0o600)
    return value


def choose_hash():
    if not sys.stdin.isatty():
        raise RuntimeError("Ejecuta python3 install.py en una terminal interactiva")
    print("\nCrea la contrasena para el usuario del panel: dani.", flush=True)
    while True:
        password = getpass.getpass("Contrasena nueva (12 a 128 caracteres): ")
        repeated = getpass.getpass("Repite la contrasena: ")
        if 12 <= len(password) <= 128 and password == repeated:
            break
        print("Las contrasenas deben coincidir y tener entre 12 y 128 caracteres.")
    REDACT.append(password)
    value = docker("run", "--rm", "-i", "--network", "none", "--entrypoint", "python", IMAGE,
                   "-c", "import sys; from werkzeug.security import generate_password_hash; print(generate_password_hash(sys.stdin.read()))",
                   data=password, capture=True, timeout=30).strip()
    if not value.startswith("scrypt:"):
        raise RuntimeError("No se pudo generar el hash de la contrasena")
    return value


def install():
    if os.getuid() == 0:
        raise RuntimeError("Ejecuta el instalador como dani: python3 install.py, sin sudo delante")
    os.umask(0o077)
    BASE.chmod(0o700)
    run(["sudo", "-v"])
    print("1/5 Comprobando MariaDB, red y tablas...", flush=True)
    health = docker("inspect", "--format", "{{.State.Health.Status}}", MARIADB,
                    capture=True, timeout=15).strip()
    if health != "healthy":
        raise RuntimeError("MariaDB debe estar healthy antes de continuar")
    docker("network", "inspect", "soc-automation_default", capture=True, timeout=15)
    columns = set(sql(
        "SELECT CONCAT(TABLE_NAME,'.',COLUMN_NAME) FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA='soc_lab';"
    ).splitlines())
    required = {
        "incidents.id", "incidents.status", "incidents.raw_alert", "incidents.agent_ip",
        "incident_decisions.id", "incident_decisions.incident_id", "incident_decisions.action_code",
        "incident_decisions.expires_at", "incident_decisions.consumed_at", "incident_decisions.reason",
        "incident_timeline.id", "incident_timeline.incident_id", "incident_timeline.decision_id",
        "incident_timeline.details", "incident_timeline.actor",
    }
    if required - columns:
        raise RuntimeError("Faltan columnas de la migracion 002: " + ", ".join(sorted(required - columns)))

    print("2/5 Descargando Python y fijando su digest real...", flush=True)
    base_tag = "python:3.13-slim-bookworm"
    docker("pull", base_tag)
    digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}",
                               base_tag, capture=True, timeout=15))
    base_digest = next((value for value in digests if value.startswith("python@sha256:")), None)
    if not base_digest:
        raise RuntimeError("No se ha podido resolver el digest de la imagen oficial Python")

    print("3/5 Construyendo el panel y ejecutando las pruebas incluidas...", flush=True)
    docker("build", "--build-arg", "PYTHON_IMAGE=" + base_digest, "--tag", IMAGE, str(BASE))

    print("4/5 Preparando credenciales locales y permisos limitados...", flush=True)
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    if PRIVATE.is_symlink() or PRIVATE.stat().st_uid != os.getuid():
        raise RuntimeError("La carpeta de secretos debe pertenecer al usuario actual")
    PRIVATE.chmod(0o700)
    db_password = save_secret("db_password", lambda: secrets.token_hex(24))
    if not re.fullmatch(r"[0-9a-f]{48}", db_password):
        raise RuntimeError("El secreto de base de datos tiene un formato inesperado")
    REDACT.append(db_password)
    save_secret("session_key", lambda: secrets.token_hex(32))
    save_secret("password_hash", choose_hash)
    sql(f"""
CREATE USER IF NOT EXISTS 'soc_review'@'%' IDENTIFIED BY '{db_password}';
ALTER USER 'soc_review'@'%' IDENTIFIED BY '{db_password}';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'soc_review'@'%';
GRANT SELECT ON soc_lab.incidents TO 'soc_review'@'%';
GRANT UPDATE (status) ON soc_lab.incidents TO 'soc_review'@'%';
GRANT SELECT, INSERT ON soc_lab.incident_decisions TO 'soc_review'@'%';
GRANT SELECT, INSERT ON soc_lab.incident_timeline TO 'soc_review'@'%';
""")
    docker("run", "--rm", "--network", "soc-automation_default",
           "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "--user", f"{os.getuid()}:{os.getgid()}",
           "--mount", f"type=bind,src={PRIVATE / 'db_password'},dst=/run/secrets/db_password,readonly",
           "--entrypoint", "python", IMAGE, "/app/tests/verify_access.py", timeout=60)
    deployment = BASE / "deployment.env"
    deployment.write_text(f"SOC_REVIEW_UID={os.getuid()}\nSOC_REVIEW_GID={os.getgid()}\n")
    deployment.chmod(0o600)
    packages = docker("run", "--rm", "--network", "none", "--entrypoint", "python", IMAGE,
                      "-m", "pip", "freeze", capture=True, timeout=30).splitlines()
    (BASE / "deployment-manifest.json").write_text(json.dumps({
        "version": "1.0.0", "installed_at_utc": datetime.now(timezone.utc).isoformat(),
        "python_base_image": base_digest, "application_image": IMAGE,
        "python_packages": packages,
    }, indent=2) + "\n")

    print("5/5 Arrancando el panel y esperando el health check...", flush=True)
    compose = ["sudo", "docker", "compose", "--project-directory", str(BASE),
               "--env-file", str(deployment), "-f", str(BASE / "compose.yaml")]
    run(compose + ["config", "--quiet"])
    run(compose + ["up", "-d", "--pull", "never", "--force-recreate", "--wait", "--wait-timeout", "60"])
    print("\nPanel instalado. Usuario: dani")
    print("Acceso mediante tunel SSH: http://localhost:8080")
    print("La contencion aun no esta habilitada; el panel registra decisiones e historial.")


if __name__ == "__main__":
    try:
        install()
    except (RuntimeError, OSError, StopIteration, subprocess.TimeoutExpired) as error:
        print("Instalacion no completada: " + str(error), file=sys.stderr)
        sys.exit(1)
