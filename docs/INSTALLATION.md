# Instalación de los componentes reunidos

## Estado de esta entrega

El código se conserva como se entregó en `soc-review-v1.zip`, `soc-response-v1.zip` y `soc-mcp-v1.zip`. No se han ejecutado instaladores ni nuevas pruebas funcionales durante esta recopilación. La memoria PDF documenta las comprobaciones realizadas por el propietario el 1 y 2 de diciembre de 2026.

La entrega incorpora los tres [archivos recuperados del despliegue](DEPLOYMENT-FILES.md): Compose base, esquema final y script de Wazuh. No se ha repetido una instalación nueva para preparar esta publicación. No se deben ejecutar los instaladores sobre el laboratorio operativo solo para publicar sus archivos.

## Entorno esperado por el código

- Ubuntu con Python 3, sudo, Docker y Docker Compose.
- MariaDB en `soc-automation-mariadb-1`, base `soc_lab` y red `soc-automation_default`.
- Tablas `incidents`, `incident_decisions` e `incident_timeline` ya creadas antes de instalar el panel.
- El despliegue Wazuh y el agente Debian registrados, con las identidades y direcciones del laboratorio.
- Acceso administrativo desde Ubuntu al SSH de Debian en `10.0.2.2:2223`.
- Huella del host Debian configurada en el código de respuesta y contrastada con el equipo propio. La huella incluida pertenece al laboratorio del propietario; no es una huella universal que deba aceptarse en otra máquina.

Los instaladores y la política están ligados al entorno de referencia, usuario `dani`, agente `001` y endpoint `192.168.56.20`. No son un instalador genérico para cualquier red o equipo.

## Orden usado en el laboratorio

### 1. Base e integración

En una instalación nueva, preparar Wazuh, agente y FIM según la memoria. Su red Docker `single-node_default` debe existir antes de levantar el [Compose base](../automation/compose.yaml).

Ese Compose requiere tres valores privados: `MARIADB_ROOT_PASSWORD`, `MARIADB_PASSWORD` y `N8N_ENCRYPTION_KEY`. La [plantilla .env.example](../automation/.env.example) los deja vacíos. Deben completarse solo en un `.env` local que permanezca fuera de Git. Los nombres de proyecto, contenedores y redes son dependencias de los instaladores.

MariaDB crea inicialmente la base `soc_lab` y el usuario `soc_n8n` conforme a esas variables al inicializar un volumen nuevo. El Compose no importa automáticamente el esquema: para una base nueva y vacía, se dispone de [schema.sql](../automation/sql/schema.sql). Su uso y sus límites se explican en [el README SQL](../automation/sql/README.md). La inicialización de usuarios no sustituye la configuración de los permisos adecuados para el workflow.

n8n utiliza SQLite para su estado interno y MariaDB para los incidentes del workflow. El JSON saneado está en `workflows/`, desactivado y sin enlaces a las credenciales locales. Configurar el nodo MySQL para `mariadb:3306`, base `soc_lab`, con la cuenta del entorno propio y su contraseña privada.

El [script Wazuh](../integrations/README.md) se instala en el manager y usa la cabecera `X-SOC-Token`. La credencial Header Auth de n8n y la configuración local del manager deben compartir ese mismo secreto. El token y el `ossec.conf` operativo no se incluyen en el repositorio.

### 2. Panel

Ubicar el código en `~/soc-lab/automation/review` y seguir su README. El comando original es:

```bash
cd ~/soc-lab/automation/review
python3 install.py
```

Se ejecuta como usuario normal; el propio instalador solicita sudo para Docker y pide la contraseña del panel de forma interactiva. Genera archivos privados y `deployment-manifest.json`, que utiliza la preparación posterior del ejecutor y de MCP.

El instalador del panel verifica las columnas existentes; no aplica las migraciones históricas 001/002. Para una base nueva, `automation/sql/schema.sql` proporciona el estado final exportado de las cuatro tablas. No se presenta ese archivo como una reconstrucción de las migraciones originales.

### 3. Respuesta

El código debe quedar en `~/soc-lab/automation/response`, como carpeta hermana de `review`:

```bash
cd ~/soc-lab/automation/response
python3 setup.py prepare
```

La preparación aplica `response/sql/003-response.sql`, genera credenciales y un paquete privado para Debian. Empieza desarmada; no habilita por sí sola el vigilante ni aísla el endpoint. La instalación del receptor en Debian y la habilitación explícita se detallan en el README del componente.

El instalador puede adaptar los avisos del panel al habilitar la respuesta. Las carpetas hermanas y los manifiestos privados generados durante la instalación son dependencias reales; no renombrarlas arbitrariamente.

### 4. MCP

Después de disponer de las tablas de respuesta y del manifiesto del panel:

```bash
cd ~/soc-lab/automation/mcp
python3 install.py install
```

Genera el usuario SQL lector, el token y un paquete privado para Windows. El paquete público contiene los scripts del cliente, pero no su token operativo. La configuración privada de Windows debe realizarse con el paquete generado en la propia instalación.

## Datos de configuración

Cada componente incluye su Compose original y un `deployment.env.example` que solo ilustra las variables de UID/GID y, en respuesta, la fecha de habilitación. Esos ejemplos no contienen secretos ni sustituyen el flujo de los instaladores.

No se debe copiar un `deployment.env` operativo al repositorio. Los directorios `private/`, las claves, los tokens, los manifiestos de despliegue y los paquetes generados permanecen fuera de Git.

Los Dockerfile conservan las comprobaciones de construcción de la entrega inicial. No se repitieron para crear este ZIP. La presencia de su código no significa que se hayan ejecutado en una instalación nueva.

## Consulta de resultados

El README principal resume los resultados finales. Los README de cada componente conservan instrucciones y estados históricos de su primera entrega, con una nota que remite al resultado global. No interpretar una indicación histórica de «pendiente» como una solicitud de repetir las pruebas del laboratorio ya cerrado.
