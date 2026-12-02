# SOC-LAB · Panel de revisión v1.0.0

> **Nota de esta recopilación:** este README conserva las instrucciones de la entrega inicial del componente. Los ensayos del laboratorio realizados después y el cierre funcional se documentan en el [README principal](../../README.md) y en la [memoria PDF](../../docs/SOC_Lab_Instalacion_y_Seguimiento.pdf). Las referencias históricas a pruebas pendientes no exigen repetirlas para esta publicación.

> **Uso desde este repositorio:** las carpetas de los componentes ya están extraídas. Omite los comandos históricos que descomprimen `soc-*-v1.zip` y sigue la [guía de instalación actual](../../docs/INSTALLATION.md). El [esquema final sin datos](../sql/README.md) proporciona las cuatro tablas para una base nueva; las migraciones 001/002 se mencionan como antecedentes.

Panel local para revisar incidentes recibidos desde Wazuh y registrar una decisión
del analista. Complementa el workflow n8n existente, conservando el control de
duplicados y los registros originales.

## Alcance de esta entrega

- Acceso autenticado con el usuario `dani` y una contraseña elegida al instalar.
- Listado paginado de incidentes y filtros por estado.
- Detalle de la alerta original y su historial.
- Una decisión final por incidente y acción: aprobar o rechazar, con motivo.
- Identidad del analista obtenida de la sesión, no de campos editables del formulario.
- Política v1: agente `001` / `soc-endpoint`, IP `192.168.56.20`, regla `550`,
  acción `isolate_endpoint`, duración prevista de 60 segundos y aprobación de 5 minutos.
- Estado del incidente, decisión e historial guardados en la misma transacción.
- Las decisiones no son editables desde el panel. Las aprobaciones caducadas se
  muestran como tales; el estado histórico del incidente sigue siendo `approved`.

**El ejecutor de contención todavía no está implementado.** Aprobar en esta
entrega registra la autorización; no cambia la red ni ejecuta comandos en Debian.
El consumo de un solo uso, la comprobación de caducidad al ejecutar y la recuperación
pertenecen a la siguiente fase. La presencia de `consumed_at` prepara ese contrato;
no acredita por sí sola la prueba funcional de reutilización.

## Requisitos verificados del laboratorio

- Ubuntu SOC-LAB con Docker y Docker Compose.
- Contenedor `soc-automation-mariadb-1` healthy, base `soc_lab` y red
  `soc-automation_default`.
- Migración `sql/002-review.sql` aplicada: tablas `incidents`,
  `incident_decisions` e `incident_timeline`.
- Python 3 del sistema para el instalador.
- Una copia SQL previa. En la sesión del propietario se generó antes de la migración;
  la restauración de esa copia aún debe probarse por separado.

## Instalación en la VM

El ZIP contiene únicamente una carpeta `review`. Extraer en
`/home/dani/soc-lab/automation`.

```bash
cd ~/soc-lab/automation
python3 -m zipfile -e soc-review-v1.zip .
cd review
python3 install.py
```

Ejecutar el instalador como `dani`, **sin `sudo` delante de `python3`**. El propio
instalador solicita sudo para Docker. Sus cinco etapas son visibles:

1. Comprueba la salud de MariaDB, la red y las columnas necesarias.
2. Descarga la imagen oficial `python:3.13-slim-bookworm` y resuelve su digest real.
3. Construye el panel con ese digest y dependencias fijadas; ejecuta las pruebas
   unitarias durante la construcción.
4. Genera credenciales privadas en la VM, pide dos veces la contraseña del panel
   (12–128 caracteres) y crea el usuario SQL limitado `soc_review`.
   Comprueba sus permisos contra la MariaDB real sin modificar incidentes.
5. Arranca únicamente el panel y espera su health check.

La primera construcción necesita Internet desde la VM y puede tardar varios
minutos. La contraseña no muestra caracteres mientras se escribe. No pegarla en
el chat. Repetir el instalador reutiliza los secretos existentes y recrea únicamente
el contenedor del panel para cargar la configuración y la imagen actual.

Si el puerto 8080 está ocupado, Docker indicará un error de publicación; resolver
la colisión antes de reintentar. No es necesario detener Wazuh, n8n ni MariaDB.

## Acceso desde Windows

En una pestaña independiente de PowerShell:

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 8080:127.0.0.1:8080 -p 2222 dani@127.0.0.1
```

Dejar la pestaña abierta y entrar en `http://localhost:8080`. Usuario `dani` y
contraseña creada en el instalador. El túnel queda esperando sin devolver un prompt.
Si otro túnel ya ocupa el puerto local 8080, reutilizarlo o cerrarlo antes.

## Seguridad y límites

- Se publica solo `127.0.0.1:8080` en Ubuntu. El despliegue está diseñado para
  acceso local por SSH; no para exposición pública directa por HTTP.
- Sesión firmada, HttpOnly, SameSite Strict, duración de 30 minutos, protección
  CSRF también en el login, validación de Origin y lista de hosts permitidos.
- El indicador Secure de la cookie está desactivado porque el navegador usa HTTP
  en localhost a través del túnel SSH. Un despliegue público requiere HTTPS y
  revisar esa configuración.
- Cinco intentos de acceso por minuto y dirección, en memoria de un único worker.
  El límite se reinicia al reiniciar el proceso; no es una política distribuida.
- Consultas parametrizadas, destinos y acción definidos en el servidor, motivos
  limitados a 1000 caracteres y textos escapados al renderizar.
- Prevención de decisiones simultáneas mediante UPDATE condicional y transacción,
  más la clave única `(incident_id, action_code)` de la base.
- SQL `soc_review`: SELECT en las tres tablas, INSERT en decisiones e historial,
  UPDATE únicamente de `incidents.status`. Sin UPDATE de decisiones, sin DELETE,
  sin permisos globales ni DDL. El administrador root sigue siendo de confianza:
  el historial no es un registro criptográficamente inmutable.
- Sin acceso al socket Docker, montajes de solo lectura para secretos, filesystem
  de solo lectura, usuario no root, capabilities retiradas y no-new-privileges.
- Límite configurado de memoria: 256 MiB; CPU: 0,5; 64 procesos. No son mediciones
  de consumo real.
- El panel usa una clave de sesión y credenciales nuevas. No reutiliza las
  credenciales de n8n ni guarda la contraseña del analista en texto plano.
- Los archivos de `private/`, `deployment.env` y `deployment-manifest.json`
  quedan fuera de Git y del contexto de construcción. Conservar los secretos
  privadamente para recuperar el acceso; este ZIP no es una copia de la BD ni
  contiene las credenciales de la instalación.

## Corrección del formulario de acceso

La revisión del 1 de diciembre cambia `Referrer-Policy: no-referrer` a
`same-origin`. La política anterior hace que el navegador envíe `Origin: null`
en formularios HTML y el servidor lo rechaza con 403. Se mantienen CSRF,
la validación de Origin y la lista de hosts. La corrección necesita recargar
el formulario desde una petición GET después de recrear el panel.
Referencia: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy#effect_on_the_origin_header

## Pruebas y evidencia

Las pruebas incluidas utilizan alertas y credenciales sintéticas. Cubren acceso,
CSRF, Origin, Host, XSS, identidad/destino adulterados, repetición de decisiones,
caducidad visual, parametrización SQL y protocolo commit/rollback con un doble
de conexión. Ese doble no sustituye una prueba de concurrencia contra MariaDB.

La construcción vuelve a ejecutarlas con Python 3.13 dentro de la imagen.
El instalador incluye además una comprobación contra MariaDB de conexión y
permisos reales; no inserta ni aprueba incidentes durante esa comprobación.

Tras instalar en SOC-LAB, verificar manualmente:

1. Acceder con `dani` y ver los incidentes reales existentes.
2. Abrir un incidente pendiente y contrastar el evento Wazuh, endpoint y archivo.
3. Rechazar un caso de prueba con un motivo identificable.
4. Consultar `incident_decisions`, `incident_timeline` y el estado del incidente.
5. Repetir el POST del mismo caso: debe responder 409 sin una segunda decisión.
6. Aprobar otro caso; verificar fecha y caducidad de cinco minutos. No se ejecuta
   contención en esta fase. Pasado el plazo debe mostrarse `Caducada`.
7. Validar que la recepción n8n conserva el estado decidido cuando reenvía un evento.
8. Reiniciar el panel y confirmar sesión/acceso, decisiones e historial persistentes.

No presentar capturas con datos sintéticos como evidencia del laboratorio real.
Las pruebas de consumo, contención, fallo de destino y reversión siguen pendientes
de la implementación del ejecutor.

## Operación

```bash
cd ~/soc-lab/automation/review
sudo docker compose --env-file deployment.env ps
sudo docker compose --env-file deployment.env logs --tail 40 panel
curl -fsS --max-time 5 http://127.0.0.1:8080/healthz
```

Detener únicamente el panel:

```bash
sudo docker compose --env-file deployment.env stop
```

La base de datos continúa en el despliegue `soc-automation`. Guardar las decisiones
y el historial no depende del filesystem del contenedor del panel.

## Estructura

```text
review/
  compose.yaml
  Dockerfile
  requirements.txt
  install.py
  wsgi.py
  review_app/
    __init__.py
    domain.py
    repository.py
    templates/
    static/style.css
  tests/
    test_review.py
    verify_access.py
```

## Fuentes y dependencias

- Flask: https://flask.palletsprojects.com/en/stable/web-security/
- PyMySQL: https://pymysql.readthedocs.io/en/latest/user/examples.html
- Gunicorn: https://gunicorn.org/
- Python oficial Docker: https://github.com/docker-library/official-images/blob/master/library/python
- MariaDB y restricciones: https://mariadb.com/docs/server/reference/sql-statements/data-definition/constraint

Las versiones exactas están en `requirements.txt`; el instalador registra el digest
de la imagen base y las dependencias instaladas en `deployment-manifest.json`.
Las dependencias conservan sus licencias originales: Flask/Pallets BSD y
PyMySQL/Gunicorn MIT, según sus respectivos proyectos.
