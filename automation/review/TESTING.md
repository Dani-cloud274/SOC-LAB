# Validación de la entrega 1.0.0

Fecha: 1 de diciembre de 2026.

- 32 pruebas unitarias: correctas con Python 3.12.
- Prueba HTTP con Gunicorn: login, CSS, alerta escapada, rechazo y formulario cerrado tras decidir: correctos. Datos sintéticos en memoria.
- Configuración Compose analizada y puerto limitado a localhost.
- La imagen se construirá y repetirá las pruebas con Python 3.13 durante la instalación.
- La construcción Docker, los permisos contra MariaDB real y la revisión visual en el navegador de Windows quedan pendientes de la instalación en SOC-LAB. No se dispone aquí de Docker ni de la base del usuario.
- La comprobación de permisos del instalador no inserta ni aprueba incidentes.
- Este paquete no implementa ejecución de contención ni acredita todavía las pruebas de consumo único, recuperación o restauración de copias.

Seguir README.md para la aceptación manual y conservar los resultados reales para el portfolio.

Revisión del formulario: cabecera same-origin y pruebas de login con origen coincidente y rechazo de Origin null. La validación real en el navegador de Windows tras aplicar la corrección sigue pendiente.
