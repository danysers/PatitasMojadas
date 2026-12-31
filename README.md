# Patitas Mojadas Formosa

Colaboradores de la Ciudad de Formosa y alrededores para reunir animales perdidos con sus familias.

## Arquitectura y ciberseguridad

- **Todo en un solo contenedor (`Node.js 22` + `SQLite WAL` + volumen `/data/uploads`):** cero dependencias npm externas.
- **Canal de datos cifrado (cero `GET /api/*` estáticos):** toda lectura y escritura viaja por `POST /api/rpc` cifrada extremo a extremo con **ECDH (P-256) + HKDF-SHA256 + AES-256-GCM** usando una clave efímera por sesión (junto con HTTPS + HSTS en producción). Cualquier `GET /api/*`, `/admin` o `/login` devuelve `404`.
- **Sin usuarios predecibles (`admin1` eliminado) ni enlaces públicos de admin:** el panel del equipo solo responde en la ruta privada configurada en la variable de entorno `PM_STAFF_PATH`, y en producción solo se crean las cuentas explícitamente definidas por variables de entorno.
- **Imágenes endurecidas:** conversión a **WebP** en cliente (eliminando EXIF/GPS) + verificación por *magic bytes* en servidor (máx. 350 KB).
- **Mapa real offline de Formosa:** geometría vectorial estática de OpenStreetMap (`public/formosa-map-data.js`, 141 KB), zoom hasta 22× con etiquetas rotadas de calles y cero APIs externas en tiempo de ejecución.

## Despliegue en servidor Docker

1. **Volumen persistente (obligatorio):** montar `/data` para conservar `patitas.db` y `/data/uploads`.
2. **Puerto del contenedor:** `80`.
3. **Variables de entorno privadas en el servidor:**
   - `NODE_ENV=production`
   - `TRUST_PROXY=true`
   - `PM_IP_SALT=<cadena-larga-aleatoria>`
   - `PM_STAFF_PATH=/tu-ruta-secreta-personalizada` *(ruta privada para entrar al panel de moderación/equipo)*
   - `PM_SUPER_USER=<tu-usuario-personalizado>` y `PM_SUPER_PASS=<clave-fuerte-1>`
   - `PM_SUPER2_USER=<usuario-socio>` y `PM_SUPER2_PASS=<clave-fuerte-2>`
   - `PM_MOD_USER=<usuario-moderador>` y `PM_MOD_PASS=<clave-fuerte-mod>`
   - `PM_AUTOHIDE_REPORTS=3`

## Desarrollo local y pruebas

```bash
npm start   # http://localhost:3000 (ruta staff local por defecto: /gestion-interna-pmf)
npm test    # Ejecuta pruebas de cifrado ECDH/AES-GCM, cero GET /api/*, WebP y RBAC
```
