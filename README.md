# Patitas Mojadas Formosa

Colaboradores de la Ciudad de Formosa y alrededores para reunir animales perdidos con sus familias.

## Arquitectura (todo en un solo contenedor Docker)

- **Backend:** Node.js 22+ puro (cero dependencias npm externas) con `node:sqlite` en modo **WAL** para alta concurrencia.
- **Imágenes:** conversión automática en el celular a **WebP** (eliminando metadatos EXIF/GPS) + validación por *magic bytes* en servidor (máx. 350 KB) guardadas en `/data/uploads`.
- **Mapa real de Ciudad de Formosa + alrededores:** geometría vectorial precompilada de OpenStreetMap (`public/formosa-map-data.js`, 141 KB), 100% offline sin llamadas a APIs externas en tiempo de ejecución, con zoom hasta 22× y etiquetas rotadas de calles.
- **Moderación comunitaria y roles (`admin` y `mod`):**
  - Botón **Reportar publicación** en cada ficha (trol, foto falsa, spam, contenido inapropiado, otro).
  - Auto-ocultado a revisión al acumular 3 denuncias de IPs distintas.
  - Panel oculto al público (`/?admin=1`) con sesiones seguras (`HttpOnly`, `SameSite=Strict`, contraseñas con `scrypt`).

## Despliegue en Dokploy

1. **Volumen persistente (obligatorio):** montar un volumen en `/data` para conservar `patitas.db` y `/data/uploads`.
2. **Puerto del contenedor:** `80` (compatible con la configuración actual de Dokploy).
3. **Variables de entorno recomendadas en Dokploy:**
   - `NODE_ENV=production`
   - `TRUST_PROXY=true` *(obligatorio detrás del proxy inverso Traefik de Dokploy para que el rate-limit y los baneos de IP identifiquen cada vecino real)*
   - `PM_IP_SALT=<cadena-aleatoria-larga>`
   - `PM_ADMIN1_USER=admin1` y `PM_ADMIN1_PASS=<contraseña-fuerte-1>`
   - `PM_ADMIN2_USER=admin2` y `PM_ADMIN2_PASS=<contraseña-fuerte-2>`
   - `PM_MOD1_USER=mod1` y `PM_MOD1_PASS=<contraseña-fuerte-mod>`
   - `PM_AUTOHIDE_REPORTS=3` *(cantidad de denuncias distintas para auto-ocultar a revisión)*

## Desarrollo local y pruebas

```bash
npm start   # Levanta en http://localhost:3000 (crea data/ local)
npm test    # Ejecuta pruebas de API, roles RBAC, WebP, denuncias y ciberseguridad
```
