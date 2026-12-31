import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

function normalizeStaffPath(raw) {
  const s = String(raw || '').trim();
  if (!s) return '/gestion-interna-pmf';
  const clean = '/' + s.replace(/^\/+|\/+$/g, '').replace(/[^a-zA-Z0-9/_-]/g, '');
  return clean.length >= 6 ? clean : '/gestion-interna-pmf';
}

export function loadConfig(overrides = {}) {
  const isProd = (overrides.nodeEnv || process.env.NODE_ENV) === 'production';
  const dataDir = path.resolve(overrides.dataDir || process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));
  const uploadsDir = path.join(dataDir, 'uploads');
  const dbPath = path.join(dataDir, 'patitas.db');

  // Ruta privada del panel de equipo (configurable por variable de entorno, nunca ?admin=1)
  const staffPath = normalizeStaffPath(overrides.staffPath || process.env.PM_STAFF_PATH || '/gestion-interna-pmf');

  // Cuentas iniciales: sin usuarios obvios tipo "admin1". En producción SOLO se crean si están en variables de entorno.
  const bootstrapUsers = [];
  const candidates = [
    {
      username: overrides.superUser || process.env.PM_SUPER_USER || (isProd ? '' : 'coord_formosa'),
      password: overrides.superPass || process.env.PM_SUPER_PASS || (isProd ? '' : 'PatitasFsa#2026'),
      role: 'admin',
      displayName: process.env.PM_SUPER_NAME || 'Coordinación General'
    },
    {
      username: overrides.super2User || process.env.PM_SUPER2_USER || '',
      password: overrides.super2Pass || process.env.PM_SUPER2_PASS || '',
      role: 'admin',
      displayName: process.env.PM_SUPER2_NAME || 'Coordinación 2'
    },
    {
      username: overrides.modUser || process.env.PM_MOD_USER || (isProd ? '' : 'refugio_fsa'),
      password: overrides.modPass || process.env.PM_MOD_PASS || (isProd ? '' : 'RefugioFsa#2026'),
      role: 'mod',
      displayName: process.env.PM_MOD_NAME || 'Moderador Refugios'
    }
  ];

  for (const c of candidates) {
    if (c.username && c.password) bootstrapUsers.push(c);
  }

  return {
    isProd,
    host: overrides.host || process.env.HOST || '0.0.0.0',
    port: Number(overrides.port ?? process.env.PORT ?? 3000),
    dataDir,
    uploadsDir,
    dbPath,
    staffPath,
    siteDomain: process.env.SITE_DOMAIN || 'patitasmojadas.codss.com.ar',
    trustProxy: process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1',
    ipSalt: process.env.PM_IP_SALT || crypto.createHash('sha256').update(dataDir + ':pm-formosa').digest('hex'),
    maxJsonBytes: 750 * 1024, // 750 KB (sobre encriptado AES-GCM de fotos WebP <= 350 KB)
    maxImageBytes: 350 * 1024,
    autoHideReportThreshold: Number(process.env.PM_AUTOHIDE_REPORTS || 3),
    sessionTtlMs: 1000 * 60 * 60 * 12,
    bootstrapUsers,
    onedrive: {
      tenantId: overrides.onedrive?.tenantId ?? process.env.ONEDRIVE_TENANT_ID ?? '',
      clientId: overrides.onedrive?.clientId ?? process.env.ONEDRIVE_CLIENT_ID ?? '',
      clientSecret: overrides.onedrive?.clientSecret ?? process.env.ONEDRIVE_CLIENT_SECRET ?? '',
      refreshToken: overrides.onedrive?.refreshToken ?? process.env.ONEDRIVE_REFRESH_TOKEN ?? '',
      driveId: overrides.onedrive?.driveId ?? process.env.ONEDRIVE_DRIVE_ID ?? '',
      userId: overrides.onedrive?.userId ?? process.env.ONEDRIVE_USER_ID ?? '',
      folder: overrides.onedrive?.folder ?? process.env.ONEDRIVE_FOLDER ?? 'PatitasMojadasFormosa',
      ramCacheItems: Number(overrides.onedrive?.ramCacheItems ?? process.env.ONEDRIVE_RAM_CACHE ?? 150),
      authBaseUrl: overrides.onedrive?.authBaseUrl ?? process.env.ONEDRIVE_AUTH_BASE_URL ?? '',
      graphBaseUrl: overrides.onedrive?.graphBaseUrl ?? process.env.ONEDRIVE_GRAPH_BASE_URL ?? ''
    }
  };
}
