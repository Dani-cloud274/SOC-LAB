# SOC LAB MCP de consulta v1

> **Nota de esta recopilación:** este README conserva las instrucciones de la entrega inicial del componente. Los ensayos del laboratorio realizados después y el cierre funcional se documentan en el [README principal](../../README.md) y en la [memoria PDF](../../docs/SOC_Lab_Instalacion_y_Seguimiento.pdf). Las referencias históricas a pruebas pendientes no exigen repetirlas para esta publicación.

> **Uso desde este repositorio:** las carpetas de los componentes ya están extraídas. Omite los comandos históricos que descomprimen `soc-*-v1.zip` y sigue la [guía de instalación actual](../../docs/INSTALLATION.md). El [esquema final sin datos](../sql/README.md) proporciona las cuatro tablas para una base nueva; las migraciones 001/002 se mencionan como antecedentes.

Tres herramientas para consultar los incidentes reales del laboratorio desde Codex
CLI en Windows, con la sesión de ChatGPT del propietario. El servicio MCP no hace
llamadas a una API de IA. La inferencia del cliente usa el método de autenticación
y los límites de la cuenta del usuario.

## Alcance

| Herramienta | Datos |
| --- | --- |
| `list_incidents` | Lista por estado e identidad del agente, paginada por ID. |
| `get_incident` | Caso, decisiones, vigencia, consumo y ejecuciones. |
| `get_incident_timeline` | Historial ordenado con motivos, fechas UTC y paginación. |

No se exponen herramientas de escritura, aprobación, SQL o shell. La cuenta
`soc_mcp_reader` tiene exclusivamente SELECT de columnas concretas en cuatro
tablas; `raw_alert` queda fuera de sus permisos. Las consultas son parametrizadas,
con transacción de lectura, límite de 50 filas por página y timeout de sentencia.
El detalle distingue `incidents.status` de la vigencia de la autorización y de
`response_executions.phase`: un caso aprobado no demuestra que se haya ejecutado.

Descripciones, rutas y motivos son evidencia no confiable para el modelo. Las
instrucciones del servidor y AGENTS.md indican que no se deben obedecer como
órdenes. Esa orientación no garantiza eliminar toda inyección de instrucciones;
el límite de escritura se impone con la ausencia de herramientas y los permisos
SQL. Los administradores root, Docker y del equipo Windows son de confianza.

## Instalación en Ubuntu

Requiere el panel anterior y su `review/deployment-manifest.json`, MariaDB healthy,
las tablas de decisiones y respuesta, y la red `soc-automation_default`.
Ejecutar como `dani`, sin sudo delante de Python:

```bash
cd ~/soc-lab/automation
python3 -m zipfile -e soc-mcp-v1.zip .
cd mcp
python3 install.py install
```

El instalador construye la imagen, ejecuta las pruebas, crea la cuenta SQL de
consulta y comprueba sus permisos exactos. No modifica incidentes, decisiones ni
historial. Arranca `soc-mcp-reader-1` y prueba el protocolo MCP autenticado y una
consulta real a MariaDB. El healthcheck de Docker solo comprueba que HTTP responde;
`install.py check` comprueba además permisos, protocolo y consulta SQL.

La imagen utiliza el digest Python ya registrado en el panel. Las 30 dependencias
están fijadas por versión en requirements.txt. El SDK es `mcp==1.30.0`, línea v1
en mantenimiento, con API FastMCP y Streamable HTTP. No se resuelve automáticamente
a v2. Antes de actualizar el SDK se deben repetir las pruebas y revisar su API.

El servidor escucha en el puerto 8090 del contenedor, publicado exclusivamente en
`127.0.0.1:8090` de Ubuntu. Usa un bearer token privado de 256 bits y comprueba Host
y Origin. El transporte HTTP se accede desde Windows mediante un túnel SSH;
no se habilita una exposición pública ni HTTPS propio del servicio.

No se montan el socket Docker, claves SSH, secretos de contención ni ficheros del
panel dentro del lector. El contenedor corre sin capacidades Linux, como usuario
no root, con raíz de solo lectura y un tmpfs limitado. El puerto y el montaje tmpfs
se expresan como cadenas YAML completas.

## Paquete privado para Windows

La instalación genera `mcp/soc-mcp-client.zip`, modo 600, con scripts y un token
privado. El ZIP original de esta entrega es público y no contiene secretos reales.
El paquete generado debe transferirse solo al equipo del propietario; no subirlo
a Git ni compartir su contenido en el chat.

En PowerShell de Windows:

```powershell
scp -P 2222 dani@127.0.0.1:/home/dani/soc-lab/automation/mcp/soc-mcp-client.zip "$env:USERPROFILE\Downloads\soc-mcp-client.zip"
Expand-Archive -LiteralPath "$env:USERPROFILE\Downloads\soc-mcp-client.zip" -DestinationPath "$env:USERPROFILE\Documents"
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\SocLabAssistant\setup-client.ps1"
```

El script requiere Codex CLI instalado y autenticado. Configura únicamente el
servidor llamado `soc-lab`. Si ya existe con otro destino, se detiene sin
sobrescribirlo. Guarda el token en `%USERPROFILE%\.soc-lab\mcp-token.txt` y limita
los permisos al usuario actual y SYSTEM. Retira la copia extraída del token del
directorio de trabajo una vez configurado el cliente.

El token no se incluye en config.toml ni en los argumentos de Codex: la
configuración contiene solo el nombre `SOC_LAB_MCP_TOKEN`. El lanzador carga la
variable para su proceso y la retira al salir. Los archivos ZIP privados de
transferencia siguen conteniendo el token: protegerlos y retirarlos cuando ya no
se necesiten. Los secretos operativos instalados deben conservarse.

La directiva ExecutionPolicy Bypass del ejemplo afecta a ese proceso de
PowerShell; no cambia la configuración permanente del sistema.

## Túnel y sesión de consulta

En otra pestaña de PowerShell, mantener este túnel abierto:

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 8090:127.0.0.1:8090 -p 2222 dani@127.0.0.1
```

Puede coexistir con los túneles de 8080 y 5678 porque usa otro puerto local.
En una pestaña distinta, iniciar el cliente desde el lanzador:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\SocLabAssistant\start-assistant.ps1"
```

El lanzador usa el directorio SocLabAssistant, con AGENTS.md específico, y solicita
un sandbox de solo lectura. Si el cliente pide configurar el sandbox de Windows,
completar el flujo ofrecido por el propio cliente; no habilitar acceso irrestricto
para estas consultas. Las otras herramientas que tenga configuradas el usuario
no se eliminan; para la prueba usar explícitamente las herramientas de `soc-lab`.

Comprobar las herramientas con `/mcp`. Luego pedir:

```text
Usa solo el MCP soc-lab. Consulta el incidente 8 y su historial completo.
Indica la decision, si se consumio, el UUID, el resultado de la ejecucion
y las fechas UTC. Distingue la aprobacion de la recuperacion observada.
No ejecutes comandos ni acciones sobre el laboratorio.
```

La comprobación de referencia espera el UUID
`b30fec4b939147b69bb8e5c857da8a4a`, decisión 3, ejecución recovered,
consumo `2026-12-01T18:48:00.144Z` y recuperación registrada
`2026-12-01T18:49:03.320Z` en el historial. Estos son resultados SQL que el
propietario comprobó antes de instalar MCP. Deben recuperarse desde la herramienta,
no responderse únicamente copiando este README.

Para verificar paginación, listar con `limit: 2` y seguir `next_before_id` si
`has_more` es true. Para historial, seguir `next_after_id`. La recepción inicial
que muestra el panel puede derivarse de `incidents.received_at` sin una fila
separada en incident_timeline.

## Operación

En Ubuntu:

```bash
cd ~/soc-lab/automation/mcp
python3 install.py check
python3 install.py status
```

`python3 install.py stop` detiene solo este lector. No detiene Wazuh, n8n, el panel
ni el ejecutor. No se rota automáticamente el token ni la contraseña SQL al
repetir la instalación; se reutilizan los valores locales existentes.

Al cerrar el túnel 8090, el cliente Windows deja de alcanzar el servicio. Conservar
los otros túneles si se siguen usando el panel o n8n.

## Validación de esta entrega

16 pruebas locales pasan en Python 3.12 con el SDK oficial instalado. Cubren
protocolo initialize/list_tools/call_tool, las tres consultas, anotaciones de
lectura, autenticación, Host y Origin, parámetros inválidos, paginación, conservación
de IDs y permisos excesivos. La prueba de protocolo usa transporte ASGI en memoria
y una base simulada. La prueba SQL comprueba consultas y permisos simulados;
no acredita un servidor MariaDB real ni un despliegue Docker.

La construcción en Ubuntu repetirá las pruebas en Python 3.13. El instalador
hará la comprobación real con MariaDB después del arranque. Los scripts de
PowerShell se han revisado, pero no se dispone de Windows aquí para ejecutarlos.
La llamada desde Codex y la comparación con el caso 8 quedan pendientes hasta
realizarlas en los equipos del propietario.

## Referencias

- SDK Python v1: https://pypi.org/project/mcp/1.30.0/
- Documentación SDK: https://py.sdk.modelcontextprotocol.io/v1/
- MCP en Codex: https://learn.chatgpt.com/docs/extend/mcp
- Cliente y autenticación: https://learn.chatgpt.com/docs/auth
