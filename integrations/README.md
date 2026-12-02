# Integración de Wazuh con n8n

[custom-soc-n8n](custom-soc-n8n) es el script extraído del contenedor manager del laboratorio el 2 de diciembre de 2026. Se publica sin modificar su código. No contiene un token literal: recibe el secreto por argumento y lo envía en la cabecera **`X-SOC-Token`**.

## Contrato del script

| Argumento | Uso |
| --- | --- |
| `sys.argv[1]` | Ruta del archivo JSON de la alerta generado por Wazuh. |
| `sys.argv[2]` | Token privado de la integración. |
| `sys.argv[3]` | URL del webhook alcanzable desde el manager. |

Requiere que el JSON de alerta sea un objeto y que el token no esté vacío. Envía el cuerpo original mediante `POST` y solo considera aceptada la entrega si n8n responde HTTP 200 y un objeto JSON con `accepted: true`.

Realiza hasta tres intentos ante fallos de conexión, HTTP 429 o HTTP 5xx. Cada conexión tiene un timeout de cinco segundos. La espera entre intentos es de uno y dos segundos. El registro usa `/var/ossec/logs/integrations.log` y no incluye el token ni el cuerpo de la alerta. La deduplicación del workflow absorbe una entrega repetida si una respuesta se pierde.

## Configuración en el entorno propio

La ubicación utilizada es `/var/ossec/integrations/custom-soc-n8n`, con propietario `root:wazuh` y permisos `0750`. El intérprete del shebang pertenece a Wazuh: `/var/ossec/framework/python/bin/python3`; no se presenta como un programa de consola para Windows.

El manager debe pasarle los tres argumentos anteriores mediante su integración personalizada. La configuración de FIM y del manager se describe en la memoria técnica. Este repositorio no incluye el `ossec.conf` privado del propietario ni su token.

Con este script, la credencial Header Auth del nodo Webhook debe llamarse **`X-SOC-Token`**, con el mismo valor privado configurado en Wazuh. La ruta de producción del workflow es `/webhook/soc-wazuh`. El Compose conecta n8n a la red externa `single-node_default`; la URL configurada en el manager debe usar un nombre alcanzable en esa red, no el `localhost` del navegador de Windows.

El token se configura localmente y no se añade a este script ni a un archivo versionado. No se repitió una entrega de alertas durante la preparación del paquete público.
