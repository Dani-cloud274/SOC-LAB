#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from soc_response.protocol import HOST_FINGERPRINT

BASE = Path(__file__).resolve().parent
PRIVATE = BASE / "private"
IMAGE = "soc-lab/response:1.0.0"
MARIADB = "soc-automation-mariadb-1"
REDACT = []


def run(args, data=None, capture=False, timeout=None):
    result = subprocess.run(args, input=data, text=True, capture_output=capture, timeout=timeout)
    if result.returncode:
        error = (result.stderr or "") if capture else ""
        for secret in REDACT: error = error.replace(secret, "[redactado]")
        if error: print(error[:1000], file=sys.stderr)
        raise RuntimeError("Ha fallado " + Path(args[0]).name + "; codigo " + str(result.returncode))
    return result.stdout if capture else ""


def docker(*args, **kwargs):
    return run(["sudo", "docker", *args], **kwargs)


def sql(value):
    return docker("exec", "-i", MARIADB, "sh", "-c", 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb --user=root --database=soc_lab --batch --skip-column-names', data=value, capture=True, timeout=20)


def save(path, text, mode=0o600):
    path = Path(path)
    if path.is_symlink() or (path.exists() and path.stat().st_uid != os.getuid()):
        raise RuntimeError("Archivo de instalacion inseguro: " + path.name)
    path.write_text(text)
    path.chmod(mode)


def secret(name, length):
    path = PRIVATE / name
    if path.is_symlink(): raise RuntimeError("Secreto no permitido")
    if path.exists():
        if path.stat().st_uid != os.getuid(): raise RuntimeError("Propietario del secreto inesperado")
        value = path.read_text().strip()
    else:
        value = secrets.token_hex(length // 2)
    if not re.fullmatch("[0-9a-f]{" + str(length) + "}", value): raise RuntimeError("Secreto con formato inesperado")
    save(path, value + "\n")
    REDACT.append(value)
    return value


def known_host(scan):
    entries = set()
    for line in scan.splitlines():
        if not line or line.startswith("#"): continue
        fields = line.split()
        if len(fields) != 3 or fields[:2] != ["[10.0.2.2]:2223", "ssh-ed25519"]:
            raise RuntimeError("Respuesta SSH inesperada")
        digest = hashlib.sha256(base64.b64decode(fields[2], validate=True)).digest()
        fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        if fingerprint != HOST_FINGERPRINT: raise RuntimeError("La huella SSH no coincide con la verificada en Debian")
        entries.add(line)
    if len(entries) != 1: raise RuntimeError("No se encontro una unica clave SSH del endpoint")
    return entries.pop() + "\n"


def environment(after=""):
    save(BASE / "deployment.env", f"SOC_RESPONSE_UID={os.getuid()}\nSOC_RESPONSE_GID={os.getgid()}\nSOC_APPROVED_AFTER={after}\n")


def compose(*args):
    run(["sudo", "docker", "compose", "--project-directory", str(BASE), "--env-file", str(BASE / "deployment.env"), "-f", str(BASE / "compose.yaml"), *args])


def prepare():
    BASE.chmod(0o700)
    active = docker("ps", "--filter", "name=^/soc-response-executor-1$", "--format", "{{.Names}}", capture=True, timeout=15).strip()
    if active:
        raise RuntimeError("Desarma el ejecutor antes de repetir prepare: python3 setup.py disarm")
    if docker("inspect", "--format", "{{.State.Health.Status}}", MARIADB, capture=True, timeout=15).strip() != "healthy":
        raise RuntimeError("MariaDB debe estar healthy")
    docker("network", "inspect", "soc-automation_default", capture=True, timeout=15)
    if PRIVATE.is_symlink(): raise RuntimeError("Directorio privado no permitido")
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    if PRIVATE.stat().st_uid != os.getuid(): raise RuntimeError("El directorio privado tiene otro propietario")
    PRIVATE.chmod(0o700)
    hmac_key, db_password = secret("hmac_key", 64), secret("db_password", 48)
    key = PRIVATE / "id_ed25519"
    if key.is_symlink() or (key.exists() and key.stat().st_uid != os.getuid()): raise RuntimeError("Clave privada insegura")
    if not key.exists():
        run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "soc-lab-response", "-f", str(key)], capture=True)
    key.chmod(0o600)
    public = run(["ssh-keygen", "-y", "-f", str(key)], capture=True, timeout=10).strip()
    save(PRIVATE / "id_ed25519.pub", public + "\n")
    print("1/4 Verificando la huella SSH del endpoint...", flush=True)
    scan = run(["ssh-keyscan", "-T", "5", "-p", "2223", "-t", "ed25519", "10.0.2.2"], capture=True, timeout=10)
    save(PRIVATE / "known_hosts", known_host(scan))
    print("2/4 Construyendo el ejecutor y ejecutando sus pruebas...", flush=True)
    manifest = json.loads((BASE.parent / "review/deployment-manifest.json").read_text())
    base_image = manifest["python_base_image"]
    if not re.fullmatch(r"python@sha256:[0-9a-f]{64}", base_image): raise RuntimeError("Digest Python inesperado")
    docker("build", "--build-arg", "PYTHON_IMAGE=" + base_image,
           "--build-arg", "APP_UID=" + str(os.getuid()), "--build-arg", "APP_GID=" + str(os.getgid()),
           "--tag", IMAGE, str(BASE))
    print("3/4 Copiando la base y preparando permisos limitados...", flush=True)
    backup_dir = BASE.parent / "backups"
    backup_dir.mkdir(mode=0o700, exist_ok=True)
    backup = backup_dir / ("pre-response-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".sql")
    dump = docker("exec", MARIADB, "sh", "-c", 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb-dump --user=root --single-transaction --databases soc_lab', capture=True, timeout=30)
    if len(dump) < 1000 or "CREATE TABLE" not in dump: raise RuntimeError("Copia SQL incompleta")
    save(backup, dump)
    sql((BASE / "sql/003-response.sql").read_text())
    sql(f"""
CREATE USER IF NOT EXISTS 'soc_executor'@'%' IDENTIFIED BY '{db_password}';
ALTER USER 'soc_executor'@'%' IDENTIFIED BY '{db_password}';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'soc_executor'@'%';
GRANT SELECT ON soc_lab.incidents TO 'soc_executor'@'%';
GRANT SELECT ON soc_lab.incident_decisions TO 'soc_executor'@'%';
GRANT UPDATE (consumed_at) ON soc_lab.incident_decisions TO 'soc_executor'@'%';
GRANT SELECT, INSERT ON soc_lab.response_executions TO 'soc_executor'@'%';
GRANT UPDATE (phase, updated_at, result) ON soc_lab.response_executions TO 'soc_executor'@'%';
GRANT INSERT ON soc_lab.incident_timeline TO 'soc_executor'@'%';
""")
    bundle = BASE / "endpoint-setup.zip"
    if bundle.is_symlink(): raise RuntimeError("Destino de paquete no permitido")
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(BASE / "install_endpoint.py", "endpoint-setup/install_endpoint.py")
        for item in (BASE / "soc_response").glob("*.py"):
            archive.write(item, "endpoint-setup/soc_response/" + item.name)
        archive.writestr("endpoint-setup/hmac_key", hmac_key + "\n")
        archive.writestr("endpoint-setup/controller.pub", public + "\n")
    bundle.chmod(0o600)
    environment()
    versions = docker("run", "--rm", "--network", "none", "--entrypoint", "python", IMAGE, "-c", 'import sys,json,subprocess,importlib.metadata; print(json.dumps({"python":sys.version.split()[0],"PyMySQL":importlib.metadata.version("PyMySQL"),"OpenSSH":subprocess.check_output(["ssh","-V"],stderr=subprocess.STDOUT).decode().strip()}))', capture=True, timeout=20)
    save(BASE / "deployment-manifest.json", json.dumps({"version":"1.0.0","python_base_image":base_image,"endpoint_fingerprint":HOST_FINGERPRINT,"dependencies":json.loads(versions)},indent=2)+"\n")
    print("4/4 Preparacion terminada. Ejecutor DESARMADO; no se ha iniciado aislamiento.")
    print("Copia SQL privada: " + str(backup))
    command = ["scp", "-F", "/dev/null", "-P", "2223", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(PRIVATE / "known_hosts"), str(bundle), "dani@10.0.2.2:/home/dani/soc-response-endpoint.zip"]
    print("\nSiguiente comando, en Ubuntu:\n" + shlex.join(command))
    print("\nLuego, en Debian: python3 -m zipfile -e ~/soc-response-endpoint.zip ~")
    print("sudo python3 ~/endpoint-setup/install_endpoint.py")


def panel(enabled):
    root = BASE.parent / "review"
    module = root / "review_app/__init__.py"
    text = module.read_text()
    if "RESPONSE_ENABLED=" not in text:
        needle = '        REVIEW_USERNAME=os.environ.get("SOC_REVIEW_USER", "dani"),'
        if text.count(needle) != 1: raise RuntimeError("El panel no coincide con la version esperada")
        save(PRIVATE / "panel-before-response.py", text)
        save(module, text.replace(needle, needle + '\n        RESPONSE_ENABLED=os.environ.get("SOC_RESPONSE_ENABLED", "0") == "1",'), 0o644)
    path = root / "compose.yaml"
    text = path.read_text()
    line = '      SOC_RESPONSE_ENABLED: "' + ("1" if enabled else "0") + '"'
    if re.search(r'^      SOC_RESPONSE_ENABLED:.*$', text, flags=re.M):
        text = re.sub(r'^      SOC_RESPONSE_ENABLED:.*$', line, text, flags=re.M)
    else:
        if text.count('      TZ: UTC') != 1: raise RuntimeError("Compose del panel inesperado")
        save(PRIVATE / "panel-compose-before-response.yaml", text)
        text = text.replace('      TZ: UTC', '      TZ: UTC\n' + line)
    save(path, text, 0o644)
    replacements = {
        "index.html": ("Fase de revisión: las decisiones se registran. La ejecución de contención todavía no está habilitada.", "{% if config.RESPONSE_ENABLED %}Respuesta habilitada: las nuevas aprobaciones vigentes autorizan el aislamiento de enp0s8 durante 60 segundos. La administración por NAT se conserva.{% else %}Fase de revisión: las decisiones se registran. La ejecución de contención todavía no está habilitada.{% endif %}"),
        "detail.html": ("La contención todavía no está habilitada. Este panel registra la decisión y su evidencia.", "{% if config.RESPONSE_ENABLED %}Ejecutor habilitado. Aprobar autoriza el aislamiento de enp0s8 durante 60 segundos, con administración por NAT y recuperación automática.{% else %}La contención todavía no está habilitada. Este panel registra la decisión y su evidencia.{% endif %}"),
    }
    for name, (old, new) in replacements.items():
        path = root / "review_app/templates" / name
        text = path.read_text()
        if "config.RESPONSE_ENABLED" not in text:
            if text.count(old) != 1: raise RuntimeError("Plantilla del panel inesperada: " + name)
            text = text.replace(old, new)
        if name == "detail.html" and "execution_claimed" not in text:
            oldmap = "'decision_rejected':'Acción rechazada'"
            if oldmap not in text: raise RuntimeError("Mapa de historial inesperado")
            text = text.replace(oldmap, oldmap + ",'execution_claimed':'Ejecución reservada','execution_started':'Aislamiento iniciado','execution_recovered':'Conectividad recuperada','execution_failed':'Ejecución fallida','execution_uncertain':'Resultado por confirmar'")
        save(path, text, 0o644)
    manifest = json.loads((root / "deployment-manifest.json").read_text())
    docker("build", "--build-arg", "PYTHON_IMAGE=" + manifest["python_base_image"], "--tag", "soc-lab/review:1.0.0", str(root))
    run(["sudo", "docker", "compose", "--project-directory", str(root), "--env-file", str(root / "deployment.env"), "-f", str(root / "compose.yaml"), "up", "-d", "--pull", "never", "--force-recreate", "--wait", "--wait-timeout", "60"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("prepare", "check", "arm", "disarm", "status"))
    mode = parser.parse_args().mode
    if os.getuid() == 0: raise RuntimeError("Ejecuta python3 setup.py como dani, sin sudo delante")
    os.umask(0o077)
    run(["sudo", "-v"])
    if mode == "prepare": prepare()
    elif mode == "check": compose("run", "--rm", "--no-deps", "executor", "check")
    elif mode == "arm":
        compose("run", "--rm", "--no-deps", "executor", "check")
        compose("stop", "executor")
        panel(True)
        after = sql("SELECT UTC_TIMESTAMP(3);").strip().replace(" ", "T")
        datetime.fromisoformat(after)
        environment(after)
        compose("up", "-d", "--pull", "never", "--force-recreate", "executor")
        print("Ejecutor habilitado SOLO para aprobaciones creadas desde " + after + " UTC.")
    elif mode == "disarm":
        compose("stop", "executor")
        environment()
        panel(False)
        print("Ejecutor detenido. Cualquier entrada ya activa mantiene su caducidad de 60 segundos.")
    else:
        compose("ps")
        compose("logs", "--tail", "20", "executor")


if __name__ == "__main__":
    try: main()
    except Exception as error:
        print("Operacion no completada: " + str(error), file=sys.stderr)
        sys.exit(1)
