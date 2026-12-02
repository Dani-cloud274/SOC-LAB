# Esquema SQL de SOC-LAB

[schema.sql](schema.sql) contiene las definiciones de las cuatro tablas exportadas de la MariaDB del laboratorio el 2 de diciembre de 2026. No contiene registros, usuarios SQL, contraseñas, permisos, rutinas ni triggers. Se han retirado los valores del contador `AUTO_INCREMENT` de las tres tablas que lo usan; se mantienen columnas, claves, índices, restricciones, tipos y valores por defecto.

| Tabla | Contenido que conserva en una instalación operativa |
| --- | --- |
| `incidents` | Alertas normalizadas y contador de entregas. |
| `incident_decisions` | Decisiones, destino, vigencia y consumo. |
| `incident_timeline` | Historial de decisiones y ejecuciones. |
| `response_executions` | Identidad, fase y resultado de la ejecución. |

## Uso del esquema final

El archivo está destinado a una base `soc_lab` **nueva y vacía**, creada previamente. Sus `CREATE TABLE` no son idempotentes: no ejecutarlo sobre las tablas de un laboratorio en uso. La publicación no requiere importar este archivo en la VM del propietario.

La exportación representa el estado final, no el historial de las migraciones iniciales 001/002. La migración original de respuesta se conserva en [003-response.sql](../response/sql/003-response.sql) porque el instalador la lee desde esa ruta. Como utiliza `CREATE TABLE IF NOT EXISTS`, no crea una segunda tabla cuando ya existe `response_executions` del esquema final.

Los instaladores crean los usuarios específicos del panel, ejecutor y MCP con sus permisos. El usuario inicial `soc_n8n` se configura mediante el Compose y sus variables privadas; sus permisos no se exportan en `schema.sql`.

Esta incorporación se ha revisado estáticamente; no se ha repetido una importación ni una prueba de instalación para preparar el repositorio.
