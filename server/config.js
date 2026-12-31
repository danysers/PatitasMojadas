import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

export function loadConfig(overrides = {}) {
  const isProd = (overrides.nodeEnv || process.env.NODE_ENV) === 'production';
  const dataDir = path.resolve(overrides.dataDir || process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));
  const uploadsDir = path.join(dataDir, 'uploads');
  const dbPath = path.join(dataDir, 'patitas.db');

  return {
    isProd,
    host: overrides.host || process.env.HOST || '0.0.0.0',
    port: Number(overrides.port ?? process.env.PORT ?? 3000),
    dataDir,
    uploadsDir,
    dbPath,
    siteDomain: process.env.SITE_DOMAIN || 'patitasmojadas.codss.com.ar',
    trustProxy: process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1',
    ipSalt: process.env.PM_IP_SALT || crypto.createHash('sha256').update(dataDir + ':pm-formosa').digest('hex'),
    maxJsonBytes: 600 * 1024, // 600 KB max request body (covers 350 KB WebP in base64 + fields)
    maxImageBytes: 350 * 1024, // 350 KB max decoded image
    autoHideReportThreshold: Number(process.env.PM_AUTOHIDE_REPORTS || 3),
    sessionTtlMs: 1000 * 60 * 60 * 12, // 12 horas
    bootstrapUsers: [
      {
        username: process.env.PM_ADMIN1_USER || 'admin1',
        password: process.env.PM_ADMIN1_PASS || (isProd ? '' : 'patitas1'),
        role: 'admin',
        displayName: process.env.PM_ADMIN1_NAME || 'Superadmin 1'
      },
      {
        username: process.env.PM_ADMIN2_USER || 'admin2',
        password: process.env.PM_ADMIN2_PASS || (isProd ? '' : 'patitas2'),
        role: 'admin',
        displayName: process.env.PM_ADMIN2_NAME || 'Superadmin 2'
      },
      {
        username: process.env.PM_MOD1_USER || 'mod1',
        password: process.env.PM_MOD1_PASS || (isProd ? '' : 'refugio1'),
        role: 'mod',
        displayName: process.env.PM_MOD1_NAME || 'Moderador Refugios'
      }
    ]
  };
}
