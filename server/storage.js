import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// Adaptador de almacenamiento de fotos:
// - Modo 'onedrive': sube WebP/JPEG directo a Microsoft OneDrive vía Graph API (0 bytes en disco del servidor)
//   y usa una caché LRU acotada en RAM (~150 fotos recientes) para no saturar los límites de Graph API.
// - Modo 'local': guarda en DATA_DIR/uploads (solo desarrollo local / CI cuando no hay credenciales OneDrive).

function createLruCache(maxItems = 150) {
  const map = new Map();
  return {
    get(key) {
      if (!map.has(key)) return null;
      const val = map.get(key);
      map.delete(key);
      map.set(key, val);
      return val;
    },
    set(key, val) {
      if (map.has(key)) map.delete(key);
      map.set(key, val);
      if (map.size > maxItems) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) map.delete(oldest);
      }
    },
    delete(key) {
      map.delete(key);
    }
  };
}

export function createStorage(config) {
  const od = config.onedrive || {};
  const useOneDrive = Boolean(
    od.clientId &&
    (od.refreshToken || (od.clientSecret && od.tenantId && (od.driveId || od.userId)))
  );

  if (!useOneDrive) {
    fs.mkdirSync(config.uploadsDir, { recursive: true });
    return {
      mode: 'local',
      async saveImage(buffer, ext, mime) {
        const fileName = `${crypto.randomUUID()}${ext}`;
        fs.writeFileSync(path.join(config.uploadsDir, fileName), buffer);
        return { url: `/uploads/${fileName}`, storageKey: fileName, mime };
      },
      async getImage(fileName) {
        if (!/^[a-f0-9-]{36}\.(webp|jpg)$/.test(fileName)) return null;
        const full = path.join(config.uploadsDir, fileName);
        if (!fs.existsSync(full)) return null;
        const ext = path.extname(fileName).toLowerCase();
        return {
          buffer: fs.readFileSync(full),
          mime: ext === '.webp' ? 'image/webp' : 'image/jpeg'
        };
      },
      async deleteByUrl(photoUrl) {
        if (!photoUrl || !photoUrl.startsWith('/uploads/')) return;
        const fname = path.basename(photoUrl);
        if (!/^[a-f0-9-]{36}\.(webp|jpg)$/.test(fname)) return;
        const full = path.join(config.uploadsDir, fname);
        if (fs.existsSync(full)) {
          try { fs.unlinkSync(full); } catch { /* ignore */ }
        }
      }
    };
  }

  // ==================== MODO ONEDRIVE (MICROSOFT GRAPH API) ====================
  const authBase = (od.authBaseUrl || 'https://login.microsoftonline.com').replace(/\/+$/, '');
  const graphBase = (od.graphBaseUrl || 'https://graph.microsoft.com/v1.0').replace(/\/+$/, '');
  const folder = String(od.folder || 'PatitasMojadasFormosa').replace(/^\/+|\/+$/g, '');
  const cache = createLruCache(Number(od.ramCacheItems || 150));

  let cachedToken = { accessToken: '', expiresAt: 0 };

  function drivePrefix() {
    if (od.driveId) return `${graphBase}/drives/${encodeURIComponent(od.driveId)}`;
    if (od.userId) return `${graphBase}/users/${encodeURIComponent(od.userId)}/drive`;
    return `${graphBase}/me/drive`;
  }

  async function getAccessToken() {
    const now = Date.now();
    if (cachedToken.accessToken && cachedToken.expiresAt - 60_000 > now) {
      return cachedToken.accessToken;
    }

    const tenant = od.tenantId || 'consumers';
    const tokenUrl = `${authBase}/${encodeURIComponent(tenant)}/oauth2/v2.0/token`;
    const form = new URLSearchParams();
    form.set('client_id', od.clientId);
    if (od.clientSecret) form.set('client_secret', od.clientSecret);

    if (od.refreshToken) {
      // OneDrive Personal o Delegado (refresh_token)
      form.set('grant_type', 'refresh_token');
      form.set('refresh_token', od.refreshToken);
      form.set('scope', od.scope || 'offline_access Files.ReadWrite');
    } else {
      // OneDrive Empresarial / SharePoint (client_credentials)
      form.set('grant_type', 'client_credentials');
      form.set('scope', 'https://graph.microsoft.com/.default');
    }

    const res = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw Object.assign(new Error(`Error autenticando con OneDrive (${res.status}): ${txt.slice(0, 120)}`), { status: 502 });
    }
    const json = await res.json();
    if (!json.access_token) {
      throw Object.assign(new Error('OneDrive no devolvió access_token.'), { status: 502 });
    }
    const ttlSec = Math.max(120, Number(json.expires_in || 3600));
    cachedToken = { accessToken: json.access_token, expiresAt: now + ttlSec * 1000 };
    return cachedToken.accessToken;
  }

  return {
    mode: 'onedrive',

    async saveImage(buffer, ext, mime) {
      const token = await getAccessToken();
      const fileName = `${crypto.randomUUID()}${ext}`;
      const uploadPath = folder ? `${folder}/${fileName}` : fileName;
      const encodedPath = uploadPath.split('/').map(encodeURIComponent).join('/');
      const putUrl = `${drivePrefix()}/root:/${encodedPath}:/content`;

      const res = await fetch(putUrl, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': mime
        },
        body: buffer
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        throw Object.assign(new Error(`Error subiendo foto a OneDrive (${res.status}): ${txt.slice(0, 120)}`), { status: 502 });
      }
      const item = await res.json();
      const safeId = String(item.id || '').replace(/[^a-zA-Z0-9._!-]/g, '');
      if (!safeId) throw Object.assign(new Error('OneDrive no devolvió ID de archivo.'), { status: 502 });

      const publicName = `od_${safeId}${ext}`;
      cache.set(publicName, { buffer, mime });
      return { url: `/uploads/${publicName}`, storageKey: safeId, mime };
    },

    async getImage(fileName) {
      if (!/^od_[a-zA-Z0-9._!-]{4,128}\.(webp|jpg)$/.test(fileName)) return null;
      const hit = cache.get(fileName);
      if (hit) return hit;

      const ext = path.extname(fileName).toLowerCase();
      const itemId = fileName.slice(3, -ext.length);
      const token = await getAccessToken();
      const contentUrl = `${drivePrefix()}/items/${encodeURIComponent(itemId)}/content`;

      const res = await fetch(contentUrl, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
        redirect: 'follow'
      });
      if (res.status === 404) return null;
      if (!res.ok) return null;

      const arrBuf = await res.arrayBuffer();
      const buffer = Buffer.from(arrBuf);
      const mime = ext === '.webp' ? 'image/webp' : 'image/jpeg';
      cache.set(fileName, { buffer, mime });
      return { buffer, mime };
    },

    async deleteByUrl(photoUrl) {
      if (!photoUrl || !photoUrl.startsWith('/uploads/od_')) return;
      const fileName = path.basename(photoUrl);
      if (!/^od_[a-zA-Z0-9._!-]{4,128}\.(webp|jpg)$/.test(fileName)) return;
      cache.delete(fileName);

      const ext = path.extname(fileName).toLowerCase();
      const itemId = fileName.slice(3, -ext.length);
      try {
        const token = await getAccessToken();
        await fetch(`${drivePrefix()}/items/${encodeURIComponent(itemId)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` }
        });
      } catch {
        // Silencioso si ya no existía en OneDrive
      }
    }
  };
}
