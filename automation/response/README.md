# SOC LAB respuesta limitada v1

> **Nota de esta recopilación:** este README conserva las instrucciones de la entrega inicial del componente. Los ensayos del laboratorio realizados después y el cierre funcional se documentan en el [README principal](../../README.md) y en la [memoria PDF](../../docs/SOC_Lab_Instalacion_y_Seguimiento.pdf). Las referencias históricas a pruebas pendientes no exigen repetirlas para esta publicación.

> **Uso desde este repositorio:** las carpetas de los componentes ya están extraídas. Omite los comandos históricos que descomprimen `soc-*-v1.zip` y sigue la [guía de instalación actual](../../docs/INSTALLATION.md). El [esquema final sin datos](../sql/README.md) proporciona las cuatro tablas para una base nueva; las migraciones 001/002 se mencionan como antecedentes.

Ejecutor para el laboratorio de Dani Fernández. Consume una aprobación del panel,
aisla el tráfico IPv4 e IPv6 de `enp0s8` durante 60 segundos y registra el resultado
en MariaDB y en el historial del incidente. La administración continúa por NAT.

La entrega contiene el código y sus pruebas. La instalación comienza desarmada.
La prueba real de aislamiento y recuperación debe realizarse después de las
comprobaciones de conexión, identidad, permisos y estado del endpoint.

## Alcance fijo

| Campo | Valor |
| --- | --- |
| Agente | `001`, `soc-endpoint`, `192.168.56.20` |
| Regla del incidente | `550` |
| Acción | `isolate_endpoint` |
| Interfaz afectada | `enp0s8` |
| Duración | 60 segundos |
| Vigencia para iniciar | Aprobación de 300 segundos, todavía vigente |
| Canal de administración | Ubuntu → `10.0.2.2:2223` → Debian por NAT |
| Cuenta remota | `soc-response`, clave restringida y comando fijo |
| Consulta de recuperación | TCP desde `192.168.56.20` al manager `192.168.56.10:1514` |

Es aislamiento del segmento del laboratorio. La interfaz NAT y su acceso a
Internet permanecen disponibles. ARP no se filtra mediante esta tabla `inet`.
No equivale a un aislamiento total de todas las interfaces de una máquina real.

## Preparación en Ubuntu

Extraer el ZIP en `/home/dani/soc-lab/automation`. Contiene una carpeta `response`.

```bash
cd ~/soc-lab/automation
python3 -m zipfile -e soc-response-v1.zip .
cd response
python3 setup.py prepare
```

Ejecutar como `dani`, sin sudo delante de Python. El instalador solicita sudo para
Docker. Necesita `ssh-keygen` y `ssh-keyscan`, disponibles con OpenSSH client.
También requiere la instalación previa del panel y su
`review/deployment-manifest.json`, MariaDB healthy y `soc-automation_default`.

`prepare` verifica la huella pública del endpoint, construye la imagen con el
digest Python registrado en el panel y repite las pruebas dentro de Python 3.13.
Después genera una copia SQL privada antes de aplicar `sql/003-response.sql`,
crea el usuario SQL limitado y prepara un paquete privado para Debian. No inicia
el contenedor de vigilancia ni consume aprobaciones.

La imagen añade OpenSSH client desde los repositorios del sistema. PyMySQL está
fijado en 1.2.4; las versiones instaladas y el digest base se registran en
`deployment-manifest.json`. La memoria se limita a 192 MiB, CPU a 0,5 y procesos
a 32; son límites de configuración, no medidas de consumo.

Si ya hay un ejecutor en ejecución, `prepare` se detiene y pide desarmarlo antes.
Reutiliza la clave y secretos existentes; no los rota automáticamente.

## Instalación en Debian

Al terminar, `prepare` imprime el comando SCP exacto. Ejecutarlo en Ubuntu.
La conexión usa la clave de host cuya huella se comprobó previamente en Debian:

```text
SHA256:fEwX/nd1XwDmrnsiNa53VqdPna+ePrIbW0osHkV/RTk
```

La copia usa la cuenta `dani` y puede pedir su contraseña de Debian. No se crea
acceso interactivo para la cuenta del ejecutor.

En Debian:

```bash
python3 -m zipfile -e ~/soc-response-endpoint.zip ~
sudo python3 ~/endpoint-setup/install_endpoint.py
```

El instalador verifica hostname, ID/nombre de Wazuh, IP y huella SSH. Instala
el receptor en `/opt/soc-lab/response`, el secreto root en
`/etc/soc-lab-response` y el registro SQLite root en `/var/lib/soc-lab-response`.
La cuenta SSH puede ejecutar únicamente el receptor mediante sudo, sin argumentos.
No permite PTY, reenvíos ni rc del usuario. Su directorio y authorized_keys
pertenecen a root; las claves públicas son legibles para la búsqueda de sshd.

La política nftables se instala con el conjunto vacío, sin activar aislamiento.
El instalador no modifica `/etc/nftables.conf`, no habilita persistencia de una
entrada activa y no borra reglas de otros administradores.

El paquete generado `endpoint-setup.zip` y su copia en Debian contienen un secreto
de enlace. Conservarlos privadamente durante la instalación. Después de verificar
el enlace se pueden retirar las copias temporales en Debian:

```bash
rm -f ~/endpoint-setup/hmac_key ~/soc-response-endpoint.zip
```

Conservar los secretos operativos instalados. No subir `private/`, paquetes
generados, copias SQL ni archivos de configuración privada a Git o al portfolio.
El ZIP original descargado de esta entrega no contiene secretos de instalación.

## Comprobación antes de habilitar

En Ubuntu:

```bash
cd ~/soc-lab/automation/response
python3 setup.py check
```

La comprobación accede a MariaDB con `soc_executor`, contrasta los permisos de
tabla y columna, y solicita al endpoint una consulta de salud firmada. Debe
mostrar `ok: true`, `phase: ready` y `manager_reachable: true`. No activa el
firewall ni inserta decisiones. La huella equivocada, HMAC incorrecto o un destino
distinto impiden continuar.

## Habilitación y primera prueba real

Con `check` correcto, mantener abierta la sesión SSH de Debian por el puerto NAT
2223 y habilitar desde Ubuntu:

```bash
python3 setup.py arm
```

Este paso actualiza los avisos del panel, reconstruye su imagen y ejecuta sus
pruebas. Registra una fecha UTC de inicio y arranca el vigilante. Solo puede
consumir aprobaciones creadas desde ese momento; la aprobación antigua del caso
5 no dispara una respuesta. Si una nueva aprobación se crea durante la propia
habilitación y queda antes de la fecha de inicio, se ignora y se utiliza otro caso.

Primera prueba, de manera secuencial:

1. Comprobar conectividad por Host Only antes de aprobar y conservar la sesión
   NAT. Se puede mantener `ping 192.168.56.20` desde Ubuntu para observar el corte.
2. Generar un cambio FIM nuevo en Debian y localizar su nuevo incidente.
3. Revisar la evidencia y aprobar conscientemente la contención temporal en el
   panel. La nueva aprobación es una autorización real para esta acción limitada.
4. Verificar `execution_claimed` y `execution_started` en el historial, junto con
   `consumed_at` informado. El receptor verifica que su nueva conexión TCP al
   manager queda bloqueada y devuelve esa observación al ejecutor.
5. Observar el corte del tráfico Host Only, manteniendo la administración NAT.
6. Después de unos 60 segundos comprobar la vuelta de conectividad. El receptor
   confirma que la entrada de bloqueo no está y que puede conectar con el manager;
   se registra `execution_recovered`. El sondeo añade algunos segundos a la
   visualización del resultado, sin renovar el bloqueo.
7. Conservar los tiempos, salida de SQL, capturas e identificadores del ensayo.

No presentar las simulaciones de las pruebas unitarias como evidencia de esa
prueba real. Si falla la comunicación, no reenviar manualmente la activación del
mismo caso: revisar el estado remoto y los registros.

## Consumo y tratamiento de fallos

El ejecutor comprueba estado, acción, identidad y destino exactos. La actualización
condicional de `consumed_at`, el registro único en `response_executions` y la
entrada de historial se confirman juntos en una transacción InnoDB. Un perdedor
en una carrera revierte sin contactar con Debian.

El consumo se confirma antes de enviar la orden. Debian exige además un HMAC
válido, una aprobación vigente y el destino fijo. Guarda la reserva de la decisión
en SQLite antes de añadir la entrada al firewall. Una repetición, incluso después
de acabar el bloqueo o reiniciar el receptor, no inicia una segunda operación.

Es un diseño de **un solo intento de activación**: una aprobación consumida puede
acabar en fallo o resultado incierto si hay una caída antes de actuar. No ofrece
una transacción distribuida exactamente una vez entre SQL, SSH y nftables.

Si se pierde la respuesta SSH, el vigilante solo consulta el estado de ese UUID;
nunca reenvía `isolate`. La caducidad de la entrada de nftables no depende de la
conexión SSH ni de que el contenedor continúe vivo. Los estados abiertos se
reconcilian durante diez minutos desde su reserva; un estado incierto más antiguo
queda para revisión manual. Los administradores root y Docker son de confianza.

La aprobación debe estar vigente al iniciar. Una operación ya iniciada termina
su plazo fijo de 60 segundos aunque la autorización caduque durante ese plazo.

La recuperación registrada prueba ausencia de la entrada y conexión TCP con el
manager. La comprobación de reconexión del agente Wazuh y del resto del tráfico
se conserva como evidencia adicional del ensayo.

## Operación y desarmado

```bash
cd ~/soc-lab/automation/response
python3 setup.py status
python3 setup.py disarm
```

Desarmar detiene el vigilante y cambia el aviso del panel. Una entrada ya activa
conserva su timeout de 60 segundos. No se revocan ni editan decisiones históricas.

Recuperación administrativa anticipada, desde la sesión NAT de Debian, si fuera
necesaria durante el ensayo:

```bash
sudo /usr/sbin/nft delete element inet soc_lab_isolation isolated_ifaces '{ "enp0s8" }'
```

Este comando solo elimina la entrada del laboratorio. No usar `flush ruleset`.
Si la entrada ya caducó, nft puede indicar que no existe; no añadirla de nuevo.

Consultas de seguimiento en MariaDB:

```sql
SELECT decision_id, incident_id, execution_id, phase, created_at, updated_at
FROM response_executions ORDER BY decision_id DESC;
SELECT id, incident_id, decision, created_at, expires_at, consumed_at
FROM incident_decisions ORDER BY id DESC;
SELECT incident_id, decision_id, event_type, actor, created_at
FROM incident_timeline ORDER BY id DESC LIMIT 20;
```

## Validación de esta entrega

39 pruebas unitarias con datos y secretos sintéticos pasan en Python 3.12. Cubren
política fija, firmas, caducidad, identificadores, reservas, repeticiones, fallos de
auditoría, pérdida de respuesta y consultas de reconciliación. Los dobles de nftables
y conexión SQL no acreditan funcionamiento real del kernel ni concurrencia InnoDB.

La construcción Docker repetirá las pruebas en Python 3.13. No se dispone aquí de
Docker, nftables con privilegios ni acceso a las VMs del propietario. El laboratorio
ya ha confirmado nftables 1.1.3, política candidata válida con `--check`, conjunto
de reglas vacío, conexión NAT y huella SSH. Quedan pendientes la instalación y la
prueba integrada de la nueva entrega. La copia SQL todavía necesita una prueba
independiente de restauración.

## Fuentes

- nftables y opción check: https://netfilter.org/projects/nftables/manpage.html
- Caducidad: https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts
- JSON nftables de Debian: https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html
- Restricciones de claves OpenSSH: https://man.openbsd.org/sshd
- PyMySQL: https://pymysql.readthedocs.io/en/latest/user/examples.html
