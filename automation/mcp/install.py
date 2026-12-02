#!/usr/bin/env python3
"""Install the read-only reader on Dani's Ubuntu VM. No incident data changes."""
import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import zipfile
from pathlib import Path
from soc_mcp.repository_config import COLUMNS

BASE=Path(__file__).resolve().parent
PRIVATE=BASE/'private'
REDACT=[]

def run(args,data=None,capture=False,timeout=None):
    result=subprocess.run(args,input=data,text=True,capture_output=capture,timeout=timeout)
    if result.returncode:
        error=result.stderr or ''
        for value in REDACT:error=error.replace(value,'[redacted]')
        if capture and error:print(error[:800],file=sys.stderr)
        raise RuntimeError('Fallo en '+Path(args[0]).name+'; codigo '+str(result.returncode))
    return result.stdout if capture else ''

def docker(*args,**kw):return run(['sudo','docker',*args],**kw)

def save(path,text):
    if path.is_symlink() or (path.exists() and path.stat().st_uid!=os.getuid()):raise RuntimeError('Ruta privada insegura: '+path.name)
    path.write_text(text);path.chmod(0o600)

def secret(name):
    p=PRIVATE/name
    if p.is_symlink() or (p.exists() and p.stat().st_uid!=os.getuid()):raise RuntimeError('Secreto inseguro')
    value=p.read_text().strip() if p.exists() else secrets.token_hex(32)
    if not re.fullmatch('[0-9a-f]{64}',value):raise RuntimeError('Formato privado inesperado')
    save(p,value+'\n');REDACT.append(value);return value

def compose(*args):
    run(['sudo','docker','compose','--project-directory',str(BASE),'--env-file',str(BASE/'deployment.env'),'-f',str(BASE/'compose.yaml'),*args])

def install():
    BASE.chmod(0o700)
    if docker('inspect','--format','{{.State.Health.Status}}','soc-automation-mariadb-1',capture=True,timeout=15).strip()!='healthy':
        raise RuntimeError('MariaDB debe estar healthy')
    docker('network','inspect','soc-automation_default',capture=True,timeout=15)
    if not docker('ps','--filter','name=^/soc-mcp-reader-1$','--format','{{.Names}}',capture=True,timeout=15).strip():
        with socket.socket() as test:
            try:test.bind(('127.0.0.1',8090))
            except OSError:raise RuntimeError('El puerto local 8090 esta ocupado') from None
    if PRIVATE.is_symlink():raise RuntimeError('Directorio privado inseguro')
    PRIVATE.mkdir(mode=0o700,exist_ok=True)
    if PRIVATE.stat().st_uid!=os.getuid():raise RuntimeError('Propietario privado inesperado')
    PRIVATE.chmod(0o700)
    password,token=secret('db_password'),secret('mcp_token')
    print('1/4 Construyendo MCP y ejecutando sus pruebas...',flush=True)
    manifest=json.loads((BASE.parent/'review/deployment-manifest.json').read_text())
    image=manifest['python_base_image']
    if not re.fullmatch('python@sha256:[0-9a-f]{64}',image):raise RuntimeError('Digest Python inesperado')
    docker('build','--build-arg','PYTHON_IMAGE='+image,'--tag','soc-lab/mcp:1.0.0',str(BASE))
    print('2/4 Creando acceso SQL solo de lectura...',flush=True)
    grants='\n'.join('GRANT SELECT ('+','.join(cols)+') ON soc_lab.'+table+" TO 'soc_mcp_reader'@'%';" for table,cols in COLUMNS.items())
    sql="CREATE USER IF NOT EXISTS 'soc_mcp_reader'@'%' IDENTIFIED BY '"+password+"';\nALTER USER 'soc_mcp_reader'@'%' IDENTIFIED BY '"+password+"';\nREVOKE ALL PRIVILEGES, GRANT OPTION FROM 'soc_mcp_reader'@'%';\n"+grants
    docker('exec','-i','soc-automation-mariadb-1','sh','-c','MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb --user=root --database=soc_lab',data=sql,capture=True,timeout=20)
    save(BASE/'deployment.env',f'SOC_MCP_UID={os.getuid()}\nSOC_MCP_GID={os.getgid()}\n')
    print('3/4 Arrancando y comprobando protocolo y permisos...',flush=True)
    compose('up','-d','--pull','never','--wait','--wait-timeout','60')
    compose('exec','-T','reader','python','-m','soc_mcp.server','check')
    print('4/4 Preparando cliente privado para Windows...',flush=True)
    target=BASE/'soc-mcp-client.zip'
    if target.is_symlink() or (target.exists() and target.stat().st_uid!=os.getuid()):raise RuntimeError('Paquete privado inseguro')
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('SocLabAssistant/mcp-token.txt',token+'\n')
        for file in sorted((BASE/'windows').iterdir()):
            if file.is_file():z.write(file,'SocLabAssistant/'+file.name)
    target.chmod(0o600)
    versions=docker('exec','soc-mcp-reader-1','python','-c','import json,importlib.metadata as m; print(json.dumps({x:m.version(x) for x in ("mcp","PyMySQL","starlette","uvicorn")}))',capture=True,timeout=15)
    save(BASE/'deployment-manifest.json',json.dumps({'version':'1.0.0','python_base_image':image,'packages':json.loads(versions)},indent=2)+'\n')
    print('MCP instalado y comprobado. Solo escucha en 127.0.0.1:8090 de Ubuntu.')
    print('Paquete PRIVADO para Windows: '+str(target))
    print('El paquete contiene el token: no compartirlo ni subirlo al repositorio.')

def main():
    mode=argparse.ArgumentParser();mode.add_argument('mode',choices=['install','check','status','stop'])
    mode=mode.parse_args().mode
    if os.getuid()==0:raise RuntimeError('Ejecutar como dani, sin sudo delante de Python')
    os.umask(0o077);run(['sudo','-v'])
    if mode=='install':install()
    elif mode=='check':compose('exec','-T','reader','python','-m','soc_mcp.server','check')
    elif mode=='status':compose('ps');compose('logs','--tail','10','reader')
    else:compose('stop','reader')

if __name__=='__main__':
    try:main()
    except Exception as error:
        text=str(error)
        for value in REDACT:text=text.replace(value,'[redacted]')
        print('Instalacion no completada: '+text,file=sys.stderr);sys.exit(1)
