#!/usr/bin/env python3
"""Run only on Debian, from the controller-generated endpoint-setup bundle."""
import base64
import hashlib
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from soc_response.protocol import HOST_FINGERPRINT
from soc_response.endpoint import identity, Endpoint
from soc_response.firewall import Firewall, POLICY


def run(args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError("Ha fallado " + Path(args[0]).name + "; codigo " + str(result.returncode))
    return result.stdout.strip()


def directory(path, mode):
    path = Path(path)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if path.is_symlink() or not path.is_dir() or info.st_uid != 0:
            raise RuntimeError("Directorio inseguro: " + str(path))
    else:
        path.mkdir(mode=mode)
    path.chmod(mode)
    return path


def write(path, text, mode):
    path = Path(path)
    if path.is_symlink(): raise RuntimeError("Destino no permitido")
    if path.exists() and path.stat().st_uid != 0:
        raise RuntimeError("El destino existente no pertenece a root")
    temporary = path.with_name(path.name + ".soc-install-tmp")
    if temporary.exists() or temporary.is_symlink():
        raise RuntimeError("Hay un archivo temporal pendiente: " + str(temporary))
    with temporary.open("x") as handle: handle.write(text)
    temporary.chmod(mode)
    temporary.replace(path)


def install():
    if os.getuid() != 0: raise RuntimeError("Ejecuta sudo python3 install_endpoint.py")
    os.umask(0o077)
    identity()
    fields = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(fields[1], validate=True)).digest()).decode().rstrip("=")
    if fingerprint != HOST_FINGERPRINT:
        raise RuntimeError("La huella SSH del endpoint ha cambiado")
    secret = (BASE / "hmac_key").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", secret): raise RuntimeError("Secreto de enlace ausente o invalido")
    public = (BASE / "controller.pub").read_text().strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [A-Za-z0-9._-]+)?", public):
        raise RuntimeError("Clave publica del controlador invalida")
    base64.b64decode(public.split()[1], validate=True)
    fw = Firewall()
    state = fw.state()
    if state is True: raise RuntimeError("Espera a que termine el aislamiento antes de instalar")
    run(["/usr/sbin/nft", "--check", "-f", "-"], POLICY)
    root = directory("/opt/soc-lab/response", 0o755)
    library = directory(root / "lib", 0o755)
    package = library / "soc_response"
    if package.exists():
        if package.is_symlink() or package.stat().st_uid != 0: raise RuntimeError("Paquete existente inseguro")
        shutil.rmtree(package)
    shutil.copytree(BASE / "soc_response", package, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for path in package.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    package.chmod(0o755)
    write(root / "policy.nft", POLICY, 0o644)
    directory("/etc/soc-lab-response", 0o700)
    old_secret = Path("/etc/soc-lab-response/hmac_key")
    if old_secret.exists() and old_secret.read_text().strip() != secret:
        raise RuntimeError("El secreto existente es diferente; no se rota automaticamente")
    write(old_secret, secret + "\n", 0o600)
    state_dir = directory("/var/lib/soc-lab-response", 0o700)
    conn = Endpoint(state_dir / "state.sqlite", fw).connect(); conn.close()
    (state_dir / "state.sqlite").chmod(0o600)
    entry = root / "endpoint_main.py"
    write(entry, 'import sys\nsys.path.insert(0,"/opt/soc-lab/response/lib")\nfrom soc_response.endpoint import main\nmain()\n', 0o644)
    wrapper = Path("/usr/local/sbin/soc-lab-response")
    write(wrapper, '#!/bin/sh\nexec /usr/bin/python3 -I /opt/soc-lab/response/endpoint_main.py\n', 0o755)
    try:
        account = pwd.getpwnam("soc-response")
        if account.pw_uid == 0 or account.pw_dir != "/var/lib/soc-response-login" or account.pw_shell != "/bin/sh":
            raise RuntimeError("La cuenta soc-response existente no coincide con esta instalacion")
    except KeyError:
        run(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/var/lib/soc-response-login", "--shell", "/bin/sh", "soc-response"])
        # A random, undisclosed password avoids locked-account SSH differences.
        # Only the restricted public key is provisioned for operational access.
        run(["/usr/sbin/chpasswd"], "soc-response:" + secrets.token_hex(48) + "\n")
    home = directory("/var/lib/soc-response-login", 0o755)
    # sshd reads this file as the login user. Root ownership prevents edits;
    # public readability permits key lookup without granting write access.
    ssh = directory(home / ".ssh", 0o755)
    authorized = 'restrict,from="10.0.2.2",command="sudo -n /usr/local/sbin/soc-lab-response" ' + public + "\n"
    write(ssh / "authorized_keys", authorized, 0o644)
    sudoers = Path("/etc/sudoers.d/soc-lab-response")
    rule = 'soc-response ALL=(root) NOPASSWD: /usr/local/sbin/soc-lab-response ""\n'
    temporary = state_dir / "sudoers-check"
    write(temporary, rule, 0o600)
    run(["/usr/sbin/visudo", "-cf", str(temporary)])
    write(sudoers, rule, 0o440)
    temporary.unlink()
    run(["/usr/sbin/visudo", "-c"])
    run(["/usr/sbin/sshd", "-t"])
    fw.setup()  # Installs only the inert, empty-set policy. No isolation entry.
    print("Endpoint preparado. Politica instalada con conjunto vacio; aislamiento inactivo.")
    print("Identidad y huella verificadas. Clave SSH restringida y secreto privado instalados.")


if __name__ == "__main__":
    try: install()
    except Exception as error:
        print("Instalacion del endpoint no completada: " + str(error), file=sys.stderr)
        sys.exit(1)
