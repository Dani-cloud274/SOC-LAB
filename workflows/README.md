# Workflow SOC-LAB: Wazuh a MariaDB

`SOC-LAB-Wazuh-MariaDB.public.json` es la copia para publicar del workflow exportado por el propietario el 2 de diciembre de 2026. Procede del flujo utilizado en el laboratorio; esta copia se ha revisado sin ejecutarla ni modificar la instancia instalada.

## Recorrido

1. **Webhook**: recibe un `POST` en la ruta `soc-wazuh`, con autenticación por cabecera.
2. **Validar y normalizar**: valida el cuerpo de la alerta y normaliza campos y fecha a UTC.
3. **¿Alerta válida?**: dirige las alertas válidas a SQL y las inválidas a la respuesta HTTP 400.
4. **Execute a SQL query**: inserta el incidente o incrementa las entregas del evento existente.
5. **Respuesta OK**: devuelve HTTP 200 con `accepted: true` después de SQL.
6. **Respuesta no válida**: devuelve HTTP 400 con `accepted: false`.

La normalización valida formatos y límites concretos. No sustituye una validación de todos los posibles contenidos de una alerta ni un análisis de seguridad de la instancia de n8n.

## Configuración al importar

La versión utilizada en las pruebas del laboratorio fue n8n **2.49.7**. Se conservan los tipos y versiones de sus seis nodos.

1. Importar el archivo JSON en una instancia propia de n8n.
2. En **Webhook**, seleccionar una credencial **Header Auth** con cabecera **`X-SOC-Token`** y un secreto propio. El [script de Wazuh incluido](../integrations/README.md) utiliza ese nombre de cabecera y recibe el valor secreto por argumento. El JSON público no proporciona el valor ni el enlace a una credencial local.
3. En **Execute a SQL query**, seleccionar una credencial **MySQL** para MariaDB y la base `soc_lab`. En el laboratorio ambos servicios se comunican por una red Docker interna.
4. Disponer de la tabla `incidents` y de una restricción única sobre `(manager_name, event_id)`. El [esquema final sin datos](../automation/sql/README.md) está incluido; su carga en una base nueva y los permisos SQL se configuran por separado.
5. Configurar el emisor Wazuh con la URL de producción correspondiente a la ruta del webhook. La URL debe ser alcanzable desde el contenedor o equipo que envía la alerta.
6. Activar o publicar el workflow solo después de asignar sus credenciales y configurar el emisor. La copia pública tiene `active: false`.

La importación por sí sola no instala MariaDB, no crea tablas ni usuarios y no despliega Wazuh, el panel, el ejecutor o MCP. No se ha realizado una prueba adicional de importación de esta copia saneada.

## Conservación de identificadores

`agent_id` y `event_id` se obtienen de `raw_alert`, se convierten en cadenas JSON mediante `JSON.stringify(String(...))` y se recuperan en el `INSERT` con `JSON_UNQUOTE($4)` y `JSON_UNQUOTE($2)`, respectivamente. Así se conserva `001` y se evita tratar el identificador de evento con punto como un número.

Los doce parámetros mantienen el orden de las doce columnas. Los valores se pasan como parámetros; no se concatenan en el texto SQL.

## Entregas repetidas

La clave única `(manager_name, event_id)` identifica el evento. Ante un duplicado, SQL incrementa `delivery_count` y actualiza `last_received_at`; conserva el incidente y la decisión existentes.

El workflow registra incidentes. La contención se realiza fuera de este flujo mediante el panel, una aprobación vigente y el ejecutor restringido.

## Cambios de la copia pública

- Se han retirado los nombres e IDs de las credenciales locales.
- Se han retirado los identificadores del workflow, de versión, de instancia y del webhook exportados por el despliegue.
- Se han sustituido los IDs internos de los nodos y de la condición por IDs deterministas de esta plantilla.
- Se conserva la ruta `soc-wazuh`, que no es el secreto de autenticación.
- Se conserva el código, la consulta SQL, los parámetros, la configuración de autenticación y las conexiones de los seis nodos.
- La copia queda desactivada y sin datos fijados de ejecuciones (`pinData` vacío).

El archivo original exportado no se ha modificado. No deben añadirse al repositorio credenciales exportadas, tokens, claves SSH, copias SQL privadas ni datos operativos.

Documentación de referencia: [exportar e importar workflows en n8n](https://docs.n8n.io/workflows/export-import/).
