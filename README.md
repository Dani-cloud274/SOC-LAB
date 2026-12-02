# SOC-LAB

**Laboratorio SOC local con Wazuh, n8n, MariaDB, revisión humana y respuesta temporal.**

SOC-LAB demuestra el recorrido completo de una alerta de integridad de archivos: detección en un endpoint Debian, recepción y normalización en n8n, registro del incidente, revisión del analista y aislamiento temporal del segmento del laboratorio cuando existe una aprobación válida.

El proyecto incorpora un servidor MCP de solo lectura para consultar los incidentes y su historial desde Codex. La decisión de contención corresponde al analista; el cliente de IA no dispone de herramientas MCP para aprobar o ejecutar acciones.

**Estado:** cierre funcional documentado el 2 de diciembre de 2026, con las pruebas realizadas y las limitaciones indicadas al final. No se afirma una reconstrucción completa desde cero ni un despliegue preparado para producción.

[Memoria técnica y evidencias en PDF](docs/SOC_Lab_Instalacion_y_Seguimiento.pdf) · [Workflow público e instrucciones](workflows/README.md)

## Qué demuestra

- Detección FIM real de cambios en `/opt/soc-lab/fim/prueba.txt` mediante Wazuh.
- Recepción autenticada de alertas y validación de su formato en n8n.
- Conservación exacta de identificadores como `001` y de los IDs de evento con punto.
- Registro único por evento, con contador de entregas repetidas.
- Revisión de evidencias, aprobación o rechazo con motivo e historial.
- Consumo de una aprobación una sola vez y rechazo de autorizaciones caducadas.
- Contención de `enp0s8` durante 60 segundos y recuperación comprobada.
- Consulta de casos e historial mediante tres herramientas MCP de lectura.
- Conservación de resultados tras volver a arrancar y restauración SQL en un destino aislado.

## Arquitectura

![Arquitectura de SOC-LAB: Windows, Ubuntu y Debian](docs/diagrams/soc-lab-architecture.png)

El diagrama distingue tres recorridos: eventos por **Host Only**, administración de la respuesta por **NAT** y acceso del analista a servicios locales mediante **túneles SSH**. Las flechas muestran relaciones lógicas; no sustituyen un inventario de todas las interfaces y puertos de los contenedores.

| Entorno | Función |
| --- | --- |
| Windows | Navegador para Wazuh, n8n y panel; cliente Codex; túneles SSH. |
| Ubuntu `soc-lab`, `192.168.56.10` | Wazuh Manager, Indexer y Dashboard; n8n; MariaDB; panel; ejecutor y servidor MCP. |
| Debian `soc-endpoint`, `192.168.56.20` | Agente Wazuh `001`, directorio FIM y receptor restringido de contención. |

Ambas VM disponen de una interfaz NAT y otra Host Only. El aislamiento actúa sobre el tráfico IPv4 e IPv6 de `enp0s8`. **La interfaz NAT y su salida a Internet se conservan**; no se trata de un aislamiento total del equipo. La tabla `inet` empleada tampoco filtra ARP.

### Responsabilidades

| Componente | Responsabilidad |
| --- | --- |
| Wazuh | Detecta y analiza eventos. Conserva su propio índice y permite consultarlos en el dashboard. |
| n8n | Recibe la alerta, valida campos, normaliza valores y registra el incidente. |
| MariaDB | Conserva incidentes, decisiones, historial y resultados de ejecución. |
| Panel del analista | Muestra la evidencia y registra la decisión autenticada y su motivo. |
| Ejecutor | Reserva una aprobación válida, consume su uso y tramita una orden fija al endpoint. |
| Receptor Debian | Comprueba identidad, firma y vigencia; reserva la operación y modifica el conjunto de aislamiento. |
| Servidor MCP | Expone consultas limitadas sobre los casos y su historial. |
| Codex | Presenta y explica los datos recuperados mediante MCP en una sesión interactiva. |

## Workflow de n8n

![Workflow real de n8n con ramas válida e inválida](docs/diagrams/n8n-workflow.png)

El gráfico reproduce los **seis nodos** del JSON exportado:

1. **Webhook:** recibe `POST /soc-wazuh` con autenticación por cabecera.
2. **Validar y normalizar:** comprueba campos e identificadores y convierte la fecha a UTC.
3. **¿Alerta válida?:** selecciona la rama de inserción o la respuesta de formato inválido.
4. **Execute a SQL query:** inserta el incidente o actualiza el contador de entregas.
5. **Respuesta OK:** devuelve HTTP 200 con `accepted: true` después de SQL.
6. **Respuesta no válida:** devuelve HTTP 400 con `accepted: false`.

La autenticación del webhook ocurre antes del código de normalización. La contención no se ejecuta en este workflow: depende de una decisión posterior del analista y del ejecutor separado.

### Identificadores y entregas repetidas

La clave única `(manager_name, event_id)` identifica el evento. Ante una nueva entrega del mismo evento, `ON DUPLICATE KEY UPDATE` incrementa `delivery_count` y actualiza `last_received_at`, sin crear otro incidente ni reemplazar la decisión existente.

Los valores de `event_id` y `agent_id` se toman de `raw_alert`, se pasan como cadenas JSON mediante `JSON.stringify(String(...))` y se recuperan con `JSON_UNQUOTE` en SQL. Se conserva `001` sin convertirlo en `1` y no se trata el ID de evento con punto como un número.

La [copia pública del workflow](workflows/SOC-LAB-Wazuh-MariaDB.public.json) conserva el código, la consulta y las conexiones. Se han retirado los enlaces a credenciales locales y los metadatos de instancia. Se entrega con `active: false`, sin datos fijados de ejecuciones y con instrucciones para asignar credenciales propias.

## Revisión y respuesta

![Detalle del panel con una acción rechazada y su historial](docs/images/panel-incidente-rechazado.png)

*Ejemplo real del caso 6: el analista rechazó la contención porque el cambio formaba parte de una prueba autorizada. La captura corresponde a la fase previa a habilitar el ejecutor.*

La política de esta versión fija el agente `001`, nombre `soc-endpoint`, IP `192.168.56.20`, regla `550`, acción `isolate_endpoint`, interfaz `enp0s8` y duración de 60 segundos. No ofrece un formulario para elegir destinos o comandos arbitrarios.

| Paso | Comportamiento |
| --- | --- |
| Revisión | El analista contrasta la evidencia, el destino y la acción. |
| Decisión | Aprueba o rechaza con un motivo; queda identificada la sesión del analista. |
| Vigencia | Una aprobación permite iniciar la acción durante 300 segundos. |
| Reserva | El ejecutor consume la aprobación y registra la reserva en una transacción SQL antes del envío SSH. |
| Ejecución | Debian valida la petición y registra una reserva local antes de activar el aislamiento. |
| Recuperación | La entrada tiene un timeout de 60 segundos; el seguimiento comprueba su ausencia y una nueva conexión TCP con el manager. |

El diseño admite **un solo intento de activación por autorización**. No proporciona una transacción distribuida exactamente una vez entre MariaDB, SSH y nftables. Si la respuesta se pierde, el ejecutor consulta el estado de la operación; no reenvía la activación del aislamiento.

## MCP de consulta

| Herramienta | Datos disponibles |
| --- | --- |
| `list_incidents` | Incidentes con filtros y paginación por cursor. |
| `get_incident` | Detalle del caso, decisiones, consumo y ejecuciones. |
| `get_incident_timeline` | Historial ordenado, motivos, actores y fechas UTC. |

El lector SQL tiene permiso `SELECT` sobre columnas concretas. No tiene acceso a `raw_alert` ni al campo completo `response_executions.result`. El servidor MCP no expone SQL arbitrario, shell, aprobación, modificación de casos o ejecución de contención.

El estado del incidente, la vigencia de una aprobación y la fase de una ejecución son campos distintos: **`approved` no significa que la contención se haya realizado**. En el caso 8, el resultado de ejecución registrado fue `recovered`.

Las descripciones y motivos recuperados son evidencia, no instrucciones para el asistente. Las restricciones de escritura se apoyan en las herramientas disponibles y los permisos SQL; no solo en indicaciones al modelo.

## Tecnologías y entorno de referencia

Versiones observadas en el laboratorio; no constituyen una recomendación de actualización automática.

| Elemento | Referencia utilizada |
| --- | --- |
| Virtualización | VirtualBox sobre Windows, host con 16 GB de RAM. |
| VM principal | Ubuntu Server 24.04 LTS, 8 GB de RAM y 4 vCPU. |
| Endpoint | Debian 13, 1 GB de RAM y 1 vCPU. |
| Wazuh Manager, Indexer, Dashboard y agente | 4.14.11. |
| n8n | 2.49.7. |
| MariaDB | 11.8.9. |
| nftables en Debian | 1.1.3. |
| Cliente Codex observado | 0.173.0. |

La infraestructura utiliza el equipo local existente, sin contratar recursos cloud adicionales. El cliente de IA usa la autenticación y los límites de la cuenta del usuario; el servidor MCP no incorpora llamadas a una API de IA de pago ni un análisis LLM desatendido.

## Instalación y acceso

La memoria PDF conserva el registro de instalación y las correcciones aplicadas. El orden de despliegue utilizado fue:

1. Crear las dos VM y configurar NAT y Host Only.
2. Desplegar Wazuh y registrar el agente Debian.
3. Configurar FIM y la integración hacia el webhook de n8n.
4. Preparar MariaDB, el esquema de incidentes y las credenciales de servicio.
5. Configurar el workflow, la validación y la deduplicación.
6. Instalar el panel y sus tablas de decisiones e historial.
7. Preparar el ejecutor y el receptor Debian; habilitar la respuesta de forma explícita.
8. Instalar el lector MCP y configurar el cliente Windows.

Las tablas operativas del proyecto son `incidents`, `incident_decisions`, `incident_timeline` y `response_executions`. Sus datos y las credenciales locales no forman parte del material publicable.

| Acceso desde Windows | Dirección utilizada con su túnel abierto |
| --- | --- |
| Panel del analista | `http://localhost:8080` |
| n8n | `http://localhost:5678` |
| MCP | `http://localhost:8090/mcp` |

El acceso SSH habitual al Ubuntu del laboratorio utiliza `192.168.56.10:22`; Debian conserva el reenvío NAT por el puerto local 2223 del host. Los valores de red, usuarios y huellas pertenecen al entorno de referencia y deben configurarse para cada instalación.

**La entrega pública incluye el código de los tres componentes, el Compose base de n8n/MariaDB, el esquema final sin datos y el script instalado de integración Wazuh.** Los archivos recibidos de Ubuntu se describen en [archivos del despliegue](docs/DEPLOYMENT-FILES.md). La importación del JSON no crea servicios, tablas ni credenciales. La instalación completa en un entorno limpio no se ha vuelto a realizar para esta publicación.

## Resultados comprobados

| Prueba realizada | Resultado observado |
| --- | --- |
| FIM y recepción | Cambios reales del archivo generaron alertas de regla `550`, nivel 7, y casos registrados. |
| Conservación de IDs | Agente `001` e ID de evento exactos en MariaDB frente a la alerta original. |
| Duplicados | Caso 6 único; `delivery_count` pasó de 1 a 2 al reenviar el evento. |
| Rechazo humano | Caso 6 rechazado con motivo, actor e historial; sin ejecución de contención. |
| Contención autorizada | Caso 8, decisión 3, ejecución terminada en `recovered`; el ping volvió y el agente se observó activo. |
| Uso único | Repetir la decisión 3 produjo `approval_already_used`, sin una nueva activación. |
| Caducidad | Decisión 4 rechazada con `approval_not_current`; `consumed_at` siguió en `NULL` y no se creó ejecución. |
| Falta de conectividad previa | Decisión 5: ejecución `failed` con `baseline_connectivity_missing`; no se registró `execution_started`. |
| Persistencia | El caso 8 conservó UUID, consumo, fase e historial después de volver a arrancar. |
| MCP | Historial del caso 8 en dos páginas y listado completo en cinco, sin IDs duplicados ni cursores repetidos. |
| Restauración SQL | Cuatro tablas con `CHECK TABLE: OK`, cinco incidentes, cinco decisiones, diez eventos y dos ejecuciones; cero ejecuciones sin decisión. |

En la prueba de contención se perdieron 58 de 283 respuestas de ping y la conectividad volvió sin liberar el bloqueo manualmente. El intervalo registrado hasta confirmar la recuperación incluye el sondeo; no es una medición exacta de la duración del bloqueo en el kernel.

La restauración se realizó en una MariaDB temporal con la misma imagen local, sin red ni puertos publicados y con almacenamiento propio temporal. No sustituyó la base operativa.

Las capturas y salidas utilizadas como evidencia proceden del laboratorio del propietario. Las pruebas unitarias con datos sintéticos se distinguen de los ensayos reales; no se presentan como evidencia de una ejecución en las VM.

## Controles de seguridad

- Autenticación del panel, sesión firmada, protección CSRF, validación de Origin y hosts permitidos.
- Consultas parametrizadas y permisos SQL diferentes para panel, ejecutor y lector MCP.
- Identidad, destino, regla, acción y duración fijados por la política del servidor.
- Comando SSH restringido, huella de host contrastada y peticiones firmadas con HMAC.
- Reserva central y local antes de modificar el firewall; no se repite automáticamente una activación incierta.
- Caducidad del elemento de nftables independiente de que el túnel SSH o el ejecutor continúen vivos.
- Panel y MCP publicados en localhost de Ubuntu y accedidos por SSH.
- Credenciales y paquetes privados separados del código publicable.

Los administradores root, Docker y del equipo del analista siguen siendo de confianza. El historial de MariaDB no es un registro criptográficamente inmutable y el laboratorio no se ha evaluado como un sistema de producción.

## Documentación y estructura de esta entrega

| Ruta | Contenido |
| --- | --- |
| `README.md` | Presentación y estado de todo SOC-LAB. |
| `.gitignore` | Exclusiones de configuración privada, datos y paquetes generados. |
| `docs/SOC_Lab_Instalacion_y_Seguimiento.pdf` | Memoria de 56 páginas con instalación, decisiones, capturas y pruebas. |
| `docs/diagrams/` | Diagramas de arquitectura y workflow en SVG y PNG; fuentes editables disponibles. |
| `docs/images/` | Capturas seleccionadas del laboratorio. |
| `automation/compose.yaml` | Compose base de n8n/MariaDB con imágenes fijadas y variables privadas externas. |
| `automation/.env.example` | Plantilla vacía de las tres variables privadas del Compose base. |
| `automation/sql/schema.sql` | Esquema final de las cuatro tablas, sin datos ni usuarios SQL. |
| `integrations/` | Script instalado de integración Wazuh → n8n e instrucciones. |
| `automation/review/` | Código, Compose, Dockerfile e instalador del panel. |
| `automation/response/` | Ejecutor, receptor Debian y migración `sql/003-response.sql`. |
| `automation/mcp/` | Servidor MCP, Compose, instalador y scripts del cliente Windows sin token. |
| `docs/INSTALLATION.md` | Orden de instalación y dependencias de los componentes. |
| `docs/DEPLOYMENT-FILES.md` | Procedencia, tratamiento y revisión de los tres archivos incorporados desde Ubuntu. |
| `docs/SOURCE-MANIFEST.json` | Procedencia y hashes de los archivos de código reunidos. |
| `workflows/README.md` | Configuración de la plantilla n8n y cambios de saneado. |
| `workflows/SOC-LAB-Wazuh-MariaDB.public.json` | Workflow n8n sin enlaces a las credenciales locales, entregado desactivado. |

Los componentes desarrollados se incluyen en `automation/review`, `automation/response` y `automation/mcp`. Proceden de los paquetes públicos entregados durante el proyecto; no se han copiado sus directorios privados de la VM. El código ejecutable se conserva sin cambios. También se incluyen el Compose y el script de Wazuh extraídos de la instalación, sin credenciales literales, y el esquema final sin datos; sus transformaciones se registran en el manifiesto. Los README de cada componente incorporan una nota que distingue las instrucciones iniciales de los resultados finales. La memoria conserva estados iniciales como registro histórico; las secciones finales contienen los resultados y el cierre. La revisión de la exportación pública de n8n, los diagramas y esta recopilación del código se prepararon después del cierre de la memoria. No se repitieron los ensayos del laboratorio.

No se deben incorporar al repositorio `.env` con valores reales, `private/`, claves SSH, tokens, bases de datos, copias SQL privadas, logs operativos o los paquetes generados `endpoint-setup.zip` y `soc-mcp-client.zip`.

## Límites del cierre

Esta versión demuestra el recorrido FIM y una respuesta temporal limitada a un endpoint y un segmento. Se da por cerrada con las evidencias disponibles, sin añadir nuevas pruebas.

- No se recreó el conjunto completo de servicios en un entorno limpio. La restauración SQL demuestra recuperación de esquema y datos, no de todas las cuentas, permisos y credenciales.
- Se revisó estáticamente el paquete público local. No se revisó un historial Git remoto ni se realizó una auditoría de seguridad completa.
- El fallo controlado comprobó conectividad previa ausente; no fue un fallo inducido después de activar el aislamiento.
- El diseño no cubre todos los tipos de alerta, múltiples endpoints o una respuesta autónoma decidida por IA.
- Las comprobaciones de este laboratorio no acreditan alta disponibilidad, escalabilidad, resistencia completa a ataques o adecuación a producción.

## Autor

**Dani Fernández** — diseño, configuración y validación del laboratorio SOC-LAB.
