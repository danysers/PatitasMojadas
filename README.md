# Patitas Mojadas Formosa

Colaboradores de la Ciudad de Formosa y alrededores para reunir animales perdidos con sus familias.

## Arquitectura y ciberseguridad

- **Un solo contenedor (`Node.js 22` + `SQLite WAL`):** cero dependencias npm externas. SQLite solo guarda texto (~1 KB por ficha; 10.000 fichas ocupan ~10 MB).
- **Fotos en OneDrive (Microsoft Graph API — 0 bytes de imágenes en el disco del servidor):**
  - Las fotos se convierten a **WebP** en el celular (sin metadatos EXIF/GPS), se validan por *magic bytes* en el servidor (máx. 350 KB) y se suben directo a OneDrive.
  - Se sirven mediante proxy seguro con **caché LRU en RAM** (150 fotos recientes, cero disco) para evitar límites de Microsoft Graph, y al eliminar una ficha fraudulenta también se elimina su foto en OneDrive.
- **Canal de datos cifrado (cero `GET /api/*` estáticos):** toda lectura y escritura viaja por `POST /api/rpc` cifrada con **ECDH (P-256) + HKDF-SHA256 + AES-256-GCM** usando una clave efímera por sesión (+ HTTPS/HSTS). Cualquier `GET /api/*`, `/admin` o `/login` devuelve `404`.
- **Sin usuarios predecibles (`admin1` eliminado) ni enlaces públicos de admin:** el panel del equipo solo responde en la ruta privada definida en `PM_STAFF_PATH`.
- **Mapa real offline de Formosa:** geometría vectorial estática de OpenStreetMap (`public/formosa-map-data.js`, 141 KB), zoom hasta 22× con etiquetas rotadas de calles y cero APIs externas en runtime.

## Despliegue en servidor Docker

1. **Volumen persistente mínimo:** montar `/data` (solo guarda `patitas.db`, unos pocos MB de texto).
2. **Puerto del contenedor:** `80`.
3. **Variables de entorno privadas en el servidor:**

```env
NODE_ENV=production
TRUST_PROXY=true
PM_IP_SALT=<cadena-larga-aleatoria>
PM_STAFF_PATH=/tu-ruta-secreta-personalizada
PM_SUPER_USER=<tu-usuario-personalizado>
PM_SUPER_PASS=<clave-fuerte-1>
PM_SUPER2_USER=<usuario-socio>
PM_SUPER2_PASS=<clave-fuerte-2>
PM_MOD_USER=<usuario-moderador>
PM_MOD_PASS=<clave-fuerte-mod>
PM_AUTOHIDE_REPORTS=3
```

### Conexión con OneDrive (elegir A o B en variables de entorno)

**Opción A — OneDrive Personal (cuenta Microsoft / Outlook / Hotmail / Microsoft 365 Personal):**
1. Crear una app en [Microsoft Entra / Azure App Registrations](https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade) (*Accounts in any organizational directory and personal Microsoft accounts*), permiso delegado `Files.ReadWrite` + `offline_access`, y Redirect URI Web `http://localhost:53682/callback`.
2. Ejecutar una sola vez en tu PC: `node scripts/onedrive-auth-helper.mjs <CLIENT_ID> [CLIENT_SECRET]` para obtener el `ONEDRIVE_REFRESH_TOKEN`.
3. Cargar en el servidor:
```env
ONEDRIVE_CLIENT_ID=<client-id>
ONEDRIVE_CLIENT_SECRET=<client-secret-si-aplica>
ONEDRIVE_REFRESH_TOKEN=<refresh-token>
ONEDRIVE_FOLDER=PatitasMojadasFormosa
```

**Opción B — OneDrive Empresarial / SharePoint (Microsoft 365 Business, sin refresh token):**
1. Registrar app en Entra ID con permiso de aplicación `Files.ReadWrite.All` (con consentimiento de admin).
2. Cargar en el servidor:
```env
ONEDRIVE_TENANT_ID=<tenant-id>
ONEDRIVE_CLIENT_ID=<client-id>
ONEDRIVE_CLIENT_SECRET=<client-secret>
ONEDRIVE_USER_ID=<correo-del-buzon-onedrive@tudominio.com>
ONEDRIVE_FOLDER=PatitasMojadasFormosa
```

> Verificación rápida: al abrir `/health`, el JSON responderá `"storage": "onedrive"` cuando esté activo (o `"local"` si faltan variables).

## Desarrollo local y pruebas

```bash
npm start   # http://localhost:3000 (ruta staff local: /gestion-interna-pmf)
npm test    # Ejecuta pruebas de cifrado ECDH/AES-GCM, OneDrive mock, WebP y RBAC
```
