# Infraestructura

El [Compose base](../automation/compose.yaml) procede de la VM Ubuntu del propietario. Conserva los digests de imagen, servicios, límites de memoria, volúmenes, healthcheck, puertos y redes originales. Las contraseñas y la clave de cifrado se toman de variables obligatorias; sus valores no están incluidos.

La [plantilla de variables](../automation/.env.example) contiene únicamente nombres y valores vacíos. En una instalación nueva debe prepararse un `.env` local privado. El nombre del proyecto es `soc-automation`, que determina los nombres de contenedor y red esperados por los demás instaladores.

n8n conserva su base interna en **SQLite**, dentro del volumen `n8n_data`. MariaDB es el almacén de incidentes de SOC-LAB al que accede el nodo MySQL del workflow; no es la base interna de n8n en este Compose.

MariaDB no publica un puerto en el host. n8n publica `127.0.0.1:5678:5678` y se conecta tanto a la red del proyecto como a la red externa `single-node_default`, que debe existir tras desplegar Wazuh. El Compose no incorpora la creación automática de las tablas de SOC-LAB: véase [el esquema](../automation/sql/README.md).

El despliegue Wazuh de referencia utiliza el repositorio oficial `wazuh-docker`, etiqueta `v4.14.11`. No se duplica aquí ese proyecto ni sus certificados o claves generados. Los ajustes del laboratorio se describen en la memoria PDF. El script específico de envío se encuentra en [integrations/](../integrations/README.md).

Los Compose del panel, ejecutor y MCP están junto a su código bajo `automation/`. Las imágenes y servicios no se han vuelto a construir ni arrancar para preparar esta publicación.
