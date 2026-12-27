PROGRAMA DE PUNTOS - GITHUB + CLOUDFLARE

Archivos:
- index.html: página completa (HTML + CSS + JavaScript).
- worker.js: API de Cloudflare Worker.
- schema.sql: tablas de Cloudflare D1.
- wrangler.toml: configuración inicial.

IMPORTANTE:
1) No publiques contraseñas dentro del HTML ni en GitHub.
2) Las contraseñas de compañeros se crean desde el panel de administración.
3) El primer administrador se crea una sola vez mediante /api/setup.
4) Antes de usar con clientes reales, prueba en un entorno privado. El DNI es dato personal: limita el acceso, protege el repositorio y cumple la normativa aplicable.

PASOS CLOUDFLARE
A. Instala Node.js y Wrangler en una computadora:
   npm install -g wrangler
   wrangler login

B. Crea D1:
   npx wrangler d1 create lin-programa-puntos
   Copia el database_id que devuelve y pégalo en wrangler.toml.

C. Crea las tablas:
   npx wrangler d1 execute lin-programa-puntos --remote --file=./schema.sql

D. Configura secretos:
   npx wrangler secret put ADMIN_SETUP_KEY
   (escribe una clave temporal larga, solo para crear el administrador)
   npx wrangler secret put TOKEN_SECRET
   (escribe otra clave aleatoria larga; no la compartas)

E. Edita wrangler.toml:
   PUBLIC_BASE_URL = URL pública exacta de tu GitHub Pages, por ejemplo:
   https://usuario.github.io/repositorio
   SITE_ORIGIN debe ser el origen, por ejemplo:
   https://usuario.github.io
   Si usas dominio propio, coloca ese origen.

F. Publica el Worker:
   npx wrangler deploy

G. Crea el primer administrador (hazlo una sola vez):
   Sustituye WORKER_URL, SETUP_KEY y una contraseña fuerte:
   curl -X POST "https://WORKER_URL/api/setup" \
     -H "Content-Type: application/json" \
     -d '{"setup_key":"SETUP_KEY","name":"Administrador","password":"CONTRASEÑA_FUERTE"}'

H. En index.html, cambia:
   const API_BASE = "https://TU-WORKER.TU-CUENTA.workers.dev";
   por la URL real del Worker. Sube el index.html actualizado a GitHub.

FUNCIONAMIENTO:
- Admin inicia sesión con la contraseña que creó en /api/setup.
- Admin crea compañeros y les asigna contraseñas individuales.
- Todos los compañeros usan el mismo acceso/panel de ventas y ven el mismo registro compartido.
- El QR es un token aleatorio opaco; los datos no están dentro del QR.
- El cliente usa su enlace personal ?token=... para consultar saldo, QR, premios e historial.
- Las compras/canjes quedan asociados al compañero que inició sesión.

LIMITACIONES DE ESTA PRIMERA VERSIÓN:
- El formulario inicial de administrador se hace por /api/setup, no desde la página.
- La gestión avanzada de suspensión/edición de usuarios y clientes, exportaciones y recuperación de contraseñas se puede añadir después.
- Haz pruebas de concurrencia y revisión de seguridad antes de ponerlo en producción. El saldo y los movimientos se escriben en D1; para operación comercial con muchos usuarios conviene reforzar las operaciones con transacciones/controles adicionales y auditoría.
