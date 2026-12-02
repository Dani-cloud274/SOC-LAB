# Archivos recuperados del despliegue

Las tres piezas que faltaban en la primera recopilación ya están incorporadas. Proceden del ZIP `soc-lab-config-revision.zip` aportado por el propietario el 2 de diciembre de 2026.

| Archivo recibido | Archivo publicado | Tratamiento |
| --- | --- | --- |
| `schema.sql` | `automation/sql/schema.sql` | Solo cuatro `CREATE TABLE` y ajustes de sesión. Se añaden comentarios de procedencia y se retiran tres contadores de tabla `AUTO_INCREMENT`; no contiene filas ni usuarios. |
| `compose.yaml` | `automation/compose.yaml` | Conservado sin cambios. Las tres credenciales se referencian mediante variables obligatorias. |
| `custom-soc-n8n` | `integrations/custom-soc-n8n` | Código conservado sin cambios. El token llega por argumento; no hay un token literal. |

Se añade `automation/.env.example` con valores vacíos y documentación del esquema, infraestructura e integración. No se han importado tablas, ejecutado servicios ni enviado alertas para incorporar estos archivos.

## Publicación

Descomprimir el ZIP final y subir a GitHub sus archivos y carpetas conservando su estructura. `README.md` debe quedar en la raíz del repositorio. El ZIP es un medio de entrega, no el formato principal del repositorio.

Los ejemplos `.env.example` y `deployment.env.example` son publicables. Los `.env` operativos, `private/`, manifiestos locales, copias SQL con datos, claves, tokens y paquetes privados generados permanecen fuera del repositorio.

La memoria PDF conserva el registro histórico del laboratorio. El README principal, esta nota y el manifiesto describen la recopilación pública posterior a ese cierre.

## Alcance de la comprobación

Se revisaron la estructura del ZIP recibido, las variables del Compose, las constantes del script, las definiciones SQL, la sintaxis Python, los JSON/YAML, los enlaces Markdown y la integridad del ZIP final. No se ejecutaron nuevas pruebas funcionales.

Esta revisión del paquete local no cubre un historial Git remoto, dependencias futuras ni una recreación completa desde cero. El código de los tres componentes se mantiene como se entregó originalmente; sus README contienen notas históricas. La licencia de distribución, si se añade, debe elegirse expresamente por el titular.
