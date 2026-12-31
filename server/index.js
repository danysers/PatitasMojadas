import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { loadConfig, PUBLIC_DIR } from './config.js';
import { openDatabase } from './db.js';
import {
  applySecurityHeaders,
  cleanPhone,
  cleanText,
  createRateLimiter,
  decodeAndValidateImage,
  generateToken,
  getClientIp,
  hashIp,
  hashPassword,
  isBlockedScraper,
  parseCookies,
  verifyPassword
} from './security.js';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.svg': 'image/svg+xml'
};

const VALID_SPECIES = new Set(['Perro', 'Gato', 'Otro']);
const VALID_SIZES = new Set(['Chico', 'Mediano', 'Grande']);
const VALID_COLORS = new Set(['Marrón', 'Negro', 'Blanco', 'Dorado', 'Manchado', 'Gris']);
const VALID_STATUSES = new Set(['foster', 'shelter', 'lost', 'reunited']);
const VALID_REPORT_REASONS = new Set([
  'Trol / Foto falsa',
  'Spam / Publicidad',
  'Contenido inapropiado',
  'Información falsa o duplicada',
  'Otro'
]);

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload demasiado grande'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error('JSON inválido'), { status: 400 }));
      }
    });
    req.on('error', () => reject(Object.assign(new Error('Error de lectura'), { status: 400 })));
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  applySecurityHeaders(res, false);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendStaticFile(res, filePath, cacheControl = 'public, max-age=300') {
  const ext = path.extname(filePath).toLowerCase();
  const isHtml = ext === '.html';
  applySecurityHeaders(res, isHtml);
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Cache-Control': isHtml ? 'no-cache' : cacheControl
  });
  fs.createReadStream(filePath).pipe(res);
}

export function createAppServer(overrides = {}) {
  const config = loadConfig(overrides);
  const store = openDatabase(config);
  const limiter = createRateLimiter();

  // Caché breve en memoria (5 s) para lectura pública de fichas -> aguanta miles de concurrentes
  let publicListCache = { ts: 0, payload: null };
  function invalidateCache() {
    publicListCache = { ts: 0, payload: null };
  }

  function getAuthUser(req) {
    const cookies = parseCookies(req.headers.cookie || '');
    return store.getSessionUser(cookies.pm_session || '');
  }

  function setSessionCookie(res, token, req, maxAgeSec) {
    const isHttps =
      (req.headers['x-forwarded-proto'] || '').includes('https') ||
      Boolean(req.socket && req.socket.encrypted);
    const parts = [
      `pm_session=${encodeURIComponent(token)}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${maxAgeSec}`
    ];
    if (isHttps) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);
      const method = (req.method || 'GET').toUpperCase();

      // Healthcheck sin bloqueo de bots (Docker / Dokploy / CI)
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true, service: 'Patitas Mojadas Formosa' });
      }

      // Bloqueo de scrapers de IA conocidos
      if (isBlockedScraper(req.headers['user-agent'])) {
        return sendJson(res, 403, { error: 'Acceso automatizado no permitido.' });
      }

      const clientIp = getClientIp(req, config.trustProxy);
      const ipHash = hashIp(clientIp, config.ipSalt);

      // ==================== ARCHIVOS DE FOTOS SUBIDAS (/uploads/...) ====================
      if (method === 'GET' && pathname.startsWith('/uploads/')) {
        const fname = path.basename(pathname);
        if (!/^[a-f0-9-]{36}\.(webp|jpg)$/.test(fname)) {
          return sendJson(res, 404, { error: 'Archivo no encontrado' });
        }
        const full = path.join(config.uploadsDir, fname);
        if (!fs.existsSync(full)) return sendJson(res, 404, { error: 'Archivo no encontrado' });
        return sendStaticFile(res, full, 'public, max-age=604800, immutable');
      }

      // ==================== API REST ====================
      if (pathname.startsWith('/api/')) {
        // Rate limit general de lectura/escritura API
        const rlGeneral = limiter.check(`api:${ipHash}`, 120, 60_000);
        if (!rlGeneral.allowed) {
          return sendJson(res, 429, { error: 'Demasiadas consultas. Esperá unos segundos.' }, { 'Retry-After': String(rlGeneral.retryAfterSec) });
        }

        // ---- GET /api/pets (público, paginado, cero datos privados) ----
        if (method === 'GET' && pathname === '/api/pets') {
          const limit = Number(url.searchParams.get('limit') || 60);
          const offset = Number(url.searchParams.get('offset') || 0);
          const now = Date.now();
          if (limit === 60 && offset === 0 && publicListCache.payload && now - publicListCache.ts < 5000) {
            return sendJson(res, 200, publicListCache.payload);
          }
          const data = store.listPublicPets({ limit, offset });
          const payload = {
            ...data,
            emergencyMode: store.getSetting('emergency_mode', '1') === '1'
          };
          if (limit === 60 && offset === 0) publicListCache = { ts: now, payload };
          return sendJson(res, 200, payload);
        }

        // ---- GET /api/pets/:code (público, cero datos privados) ----
        const petCodeMatch = pathname.match(/^\/api\/pets\/([0-9]+)$/);
        if (method === 'GET' && petCodeMatch) {
          const pet = store.getPublicPetByCode(petCodeMatch[1]);
          if (!pet) return sendJson(res, 404, { error: 'Ficha no encontrada.' });
          return sendJson(res, 200, { pet });
        }

        // ---- POST /api/pets (crear ficha con validación WebP + rate limit + ban check + honeypot) ----
        if (method === 'POST' && pathname === '/api/pets') {
          if (store.isIpBanned(ipHash)) {
            return sendJson(res, 403, { error: 'Tu acceso para publicar fue restringido por moderación.' });
          }
          const rl = limiter.check(`post-pet:${ipHash}`, 6, 3600_000);
          if (!rl.allowed) {
            return sendJson(res, 429, { error: 'Alcanzaste el límite de publicaciones por hora.' }, { 'Retry-After': String(rl.retryAfterSec) });
          }

          const body = await readJsonBody(req, config.maxJsonBytes);
          // Honeypot invisible contra bots
          if (body.website && String(body.website).trim() !== '') {
            return sendJson(res, 201, { ok: true, code: '000' });
          }

          const kind = body.kind === 'lost' ? 'lost' : 'found';
          const species = VALID_SPECIES.has(body.species) ? body.species : 'Perro';
          const size = VALID_SIZES.has(body.size) ? body.size : 'Mediano';
          const color = VALID_COLORS.has(body.color) ? body.color : 'Marrón';
          const status = kind === 'lost'
            ? 'lost'
            : (body.status === 'shelter' ? 'shelter' : 'foster');

          const zone = cleanText(body.zone, 160);
          const nearBarrio = cleanText(body.nearBarrio, 80);
          const phone = cleanPhone(body.reporterPhone);
          const shelterPlace = status === 'shelter' ? cleanText(body.shelterPlace, 120) : '';
          const shelterResponsible = status === 'shelter' ? cleanText(body.shelterResponsible, 90) : '';
          const publicNotes = cleanText(body.publicNotes, 220);
          const hiddenTrait = cleanText(body.hiddenTrait, 220);

          if (!zone) return sendJson(res, 400, { error: 'Indicá la calle, barrio o referencia.' });
          if (!phone || phone.replace(/\D/g, '').length < 6) {
            return sendJson(res, 400, { error: 'Ingresá un WhatsApp válido (queda privado).' });
          }
          if (status === 'shelter' && (!shelterPlace || !shelterResponsible)) {
            return sendJson(res, 400, { error: 'Indicá el nombre del refugio y a nombre de quién quedó.' });
          }

          const imgCheck = decodeAndValidateImage(body.photoDataUrl, config.maxImageBytes);
          if (!imgCheck.ok) return sendJson(res, 400, { error: imgCheck.error });

          const fileName = `${crypto.randomUUID()}${imgCheck.ext}`;
          fs.writeFileSync(path.join(config.uploadsDir, fileName), imgCheck.buffer);

          const coordX = Number.isFinite(Number(body.coordX)) ? Math.max(0, Math.min(2200, Number(body.coordX))) : 1120;
          const coordY = Number.isFinite(Number(body.coordY)) ? Math.max(0, Math.min(2200, Number(body.coordY))) : 1040;

          const created = store.createPet({
            kind,
            species,
            photoUrl: `/uploads/${fileName}`,
            zone,
            nearBarrio,
            coordX,
            coordY,
            size,
            color,
            status,
            shelterPlace,
            shelterResponsible,
            publicNotes,
            hiddenTrait,
            reporterPhone: phone,
            reporterIpHash: ipHash
          });
          invalidateCache();
          return sendJson(res, 201, created);
        }

        // ---- POST /api/pets/:code/claims (enviar reclamo privado sin exponer seña oculta) ----
        const claimMatch = pathname.match(/^\/api\/pets\/([0-9]+)\/claims$/);
        if (method === 'POST' && claimMatch) {
          if (store.isIpBanned(ipHash)) return sendJson(res, 403, { error: 'Acceso restringido.' });
          const rl = limiter.check(`claim:${ipHash}`, 12, 3600_000);
          if (!rl.allowed) return sendJson(res, 429, { error: 'Demasiados intentos. Intentá más tarde.' });

          const pet = store.getInternalPetByCode(claimMatch[1]);
          if (!pet || pet.moderation_status !== 'approved') {
            return sendJson(res, 404, { error: 'Ficha no encontrada.' });
          }

          const body = await readJsonBody(req, config.maxJsonBytes);
          if (body.website && String(body.website).trim() !== '') return sendJson(res, 201, { ok: true });

          const claimantName = cleanText(body.claimantName, 90);
          const claimantPhone = cleanPhone(body.claimantPhone);
          const proofText = cleanText(body.proofText, 300);
          if (!claimantName || !claimantPhone || !proofText) {
            return sendJson(res, 400, { error: 'Completá nombre, WhatsApp y detalle de verificación.' });
          }

          let proofPhotoUrl = '';
          if (body.proofPhotoDataUrl) {
            const check = decodeAndValidateImage(body.proofPhotoDataUrl, config.maxImageBytes);
            if (!check.ok) return sendJson(res, 400, { error: check.error });
            const fname = `${crypto.randomUUID()}${check.ext}`;
            fs.writeFileSync(path.join(config.uploadsDir, fname), check.buffer);
            proofPhotoUrl = `/uploads/${fname}`;
          }

          store.createClaim(pet.id, {
            claimantName,
            claimantPhone,
            proofText,
            proofPhotoUrl,
            ipHash
          });

          // El teléfono nunca se expone en GET /api/pets; solo se entrega un enlace directo wa.me
          // tras completar el formulario con rate-limit y honeypot para que charlen persona a persona.
          const digits = String(pet.reporter_phone || '').replace(/\D/g, '');
          const waDigits = digits ? (digits.startsWith('54') ? digits : `549${digits}`) : '';
          const waMsg = `Hola, soy ${claimantName}. Vi la ficha #${pet.code} en Patitas Mojadas Formosa (${pet.zone}). Te escribo para confirmar un detalle: ${proofText}`;
          const waUrl = waDigits ? `https://wa.me/${waDigits}?text=${encodeURIComponent(waMsg)}` : '';

          return sendJson(res, 201, {
            ok: true,
            waUrl,
            message: '¡Listo! Ya podés abrir WhatsApp para charlar directamente y confirmar con un detalle real si es tu animalito.'
          });
        }

        // ---- POST /api/pets/:code/report (Denuncia comunitaria: trol, spam, foto falsa, otro) ----
        const reportMatch = pathname.match(/^\/api\/pets\/([0-9]+)\/report$/);
        if (method === 'POST' && reportMatch) {
          const rl = limiter.check(`report:${ipHash}`, 10, 3600_000);
          if (!rl.allowed) return sendJson(res, 429, { error: 'Demasiados reportes en poco tiempo.' });

          const pet = store.getInternalPetByCode(reportMatch[1]);
          if (!pet || pet.moderation_status !== 'approved') {
            return sendJson(res, 404, { error: 'Ficha no encontrada.' });
          }

          const body = await readJsonBody(req, 16 * 1024);
          const reason = VALID_REPORT_REASONS.has(body.reason) ? body.reason : 'Otro';
          const details = cleanText(body.details, 220);

          const result = store.addCommunityReport(pet.id, reason, details, ipHash, config.autoHideReportThreshold);
          if (result.duplicate) {
            return sendJson(res, 409, { error: 'Ya enviaste un reporte sobre esta publicación.' });
          }
          if (result.autoHidden) invalidateCache();
          return sendJson(res, 201, {
            ok: true,
            autoHidden: result.autoHidden,
            message: result.autoHidden
              ? 'Gracias. La publicación pasó a revisión automática por múltiples reportes.'
              : 'Gracias. Tu reporte fue enviado al equipo de moderación.'
          });
        }

        // ==================== AUTH (ADMIN & MOD) ====================
        if (method === 'POST' && pathname === '/api/auth/login') {
          const rl = limiter.check(`login:${ipHash}`, 5, 15 * 60_000);
          if (!rl.allowed) {
            return sendJson(res, 429, { error: 'Demasiados intentos fallidos. Esperá 15 minutos.' }, { 'Retry-After': String(rl.retryAfterSec) });
          }
          const body = await readJsonBody(req, 8 * 1024);
          const username = cleanText(body.username, 40).toLowerCase();
          const password = typeof body.password === 'string' ? body.password : '';
          const user = store.getUserByUsername(username);
          if (!user || !verifyPassword(password, user.pass_hash)) {
            return sendJson(res, 401, { error: 'Usuario o contraseña incorrectos.' });
          }
          limiter.resetKey(`login:${ipHash}`);
          const token = generateToken();
          store.createSession(token, user.id, config.sessionTtlMs);
          store.logAudit(user.username, 'login', user.role, '');
          setSessionCookie(res, token, req, Math.floor(config.sessionTtlMs / 1000));
          return sendJson(res, 200, {
            user: { username: user.username, role: user.role, displayName: user.display_name }
          });
        }

        if (method === 'POST' && pathname === '/api/auth/logout') {
          const cookies = parseCookies(req.headers.cookie || '');
          store.deleteSession(cookies.pm_session);
          setSessionCookie(res, '', req, 0);
          return sendJson(res, 200, { ok: true });
        }

        if (method === 'GET' && pathname === '/api/auth/me') {
          const user = getAuthUser(req);
          if (!user) return sendJson(res, 401, { error: 'No autenticado.' });
          return sendJson(res, 200, { user });
        }

        // ==================== RUTAS PROTEGIDAS DE MODERACIÓN Y ADMIN ====================
        if (pathname.startsWith('/api/admin/')) {
          const user = getAuthUser(req);
          if (!user) return sendJson(res, 401, { error: 'Requiere inicio de sesión.' });

          // Dashboard (admin ve también usuarios, IPs baneadas y auditoría; mod ve denuncias, reclamos y fichas)
          if (method === 'GET' && pathname === '/api/admin/dashboard') {
            return sendJson(res, 200, {
              user,
              ...store.getAdminDashboard(user.role === 'admin')
            });
          }

          // Mod o Admin: cambiar estado / moderación de ficha
          const adminPetMatch = pathname.match(/^\/api\/admin\/pets\/([0-9]+)$/);
          if (method === 'PATCH' && adminPetMatch) {
            const petId = Number(adminPetMatch[1]);
            const body = await readJsonBody(req, 8 * 1024);
            if (body.status && VALID_STATUSES.has(body.status)) {
              const kind = body.status === 'lost' ? 'lost' : 'found';
              store.db.prepare('UPDATE pets SET status = ?, kind = ? WHERE id = ?').run(body.status, kind, petId);
              store.logAudit(user.username, 'pet_status', petId, body.status);
            }
            if (body.moderationStatus && ['approved', 'hidden_review', 'deleted'].includes(body.moderationStatus)) {
              store.db.prepare('UPDATE pets SET moderation_status = ? WHERE id = ?').run(body.moderationStatus, petId);
              if (body.moderationStatus === 'approved') {
                store.db.prepare(`UPDATE reports SET status = 'dismissed' WHERE pet_id = ? AND status = 'open'`).run(petId);
                store.db.prepare('UPDATE pets SET reports_count = 0 WHERE id = ?').run(petId);
              } else {
                store.db.prepare(`UPDATE reports SET status = 'resolved' WHERE pet_id = ? AND status = 'open'`).run(petId);
              }
              store.logAudit(user.username, 'pet_moderation', petId, body.moderationStatus);
            }
            invalidateCache();
            return sendJson(res, 200, { ok: true });
          }

          // Mod o Admin: aprobar o rechazar reclamo
          const adminClaimMatch = pathname.match(/^\/api\/admin\/claims\/([0-9]+)$/);
          if (method === 'PATCH' && adminClaimMatch) {
            const claimId = Number(adminClaimMatch[1]);
            const body = await readJsonBody(req, 8 * 1024);
            const claim = store.db.prepare('SELECT * FROM claims WHERE id = ?').get(claimId);
            if (!claim) return sendJson(res, 404, { error: 'Reclamo no encontrado.' });
            if (body.status === 'verified') {
              store.db.prepare(`UPDATE claims SET status = 'verified' WHERE id = ?`).run(claimId);
              store.db.prepare(`UPDATE pets SET status = 'reunited' WHERE id = ?`).run(claim.pet_id);
              store.logAudit(user.username, 'claim_verified', claimId, `pet:${claim.pet_id}`);
              invalidateCache();
            } else if (body.status === 'rejected') {
              store.db.prepare(`UPDATE claims SET status = 'rejected' WHERE id = ?`).run(claimId);
              store.logAudit(user.username, 'claim_rejected', claimId, '');
            }
            return sendJson(res, 200, { ok: true });
          }

          // ==================== ACCIONES SOLO SUPERADMIN (`role === 'admin'`) ====================
          if (user.role !== 'admin') {
            return sendJson(res, 403, { error: 'Esta acción es exclusiva de Superadmin.' });
          }

          if (method === 'PATCH' && pathname === '/api/admin/settings') {
            const body = await readJsonBody(req, 4 * 1024);
            if (typeof body.emergencyMode === 'boolean') {
              store.setSetting('emergency_mode', body.emergencyMode ? '1' : '0');
              store.logAudit(user.username, 'setting_emergency', '', String(body.emergencyMode));
            }
            if (typeof body.premoderationMode === 'boolean') {
              store.setSetting('premoderation_mode', body.premoderationMode ? '1' : '0');
              store.logAudit(user.username, 'setting_premoderation', '', String(body.premoderationMode));
            }
            invalidateCache();
            return sendJson(res, 200, { ok: true });
          }

          if (method === 'POST' && pathname === '/api/admin/users') {
            const body = await readJsonBody(req, 8 * 1024);
            const uname = cleanText(body.username, 32).toLowerCase().replace(/[^a-z0-9._-]/g, '');
            const pass = typeof body.password === 'string' ? body.password : '';
            const role = body.role === 'admin' ? 'admin' : 'mod';
            const displayName = cleanText(body.displayName || uname, 60);
            if (uname.length < 3 || pass.length < 8) {
              return sendJson(res, 400, { error: 'Usuario (mín. 3) y contraseña (mín. 8 caracteres) obligatorios.' });
            }
            try {
              store.db
                .prepare('INSERT INTO users (username, role, display_name, pass_hash, active, created_at) VALUES (?, ?, ?, ?, 1, ?)')
                .run(uname, role, displayName, hashPassword(pass), Date.now());
              store.logAudit(user.username, 'create_user', uname, role);
              return sendJson(res, 201, { ok: true });
            } catch {
              return sendJson(res, 409, { error: 'Ese nombre de usuario ya existe.' });
            }
          }

          const toggleUserMatch = pathname.match(/^\/api\/admin\/users\/([0-9]+)$/);
          if (method === 'PATCH' && toggleUserMatch) {
            const uid = Number(toggleUserMatch[1]);
            if (uid === user.id) return sendJson(res, 400, { error: 'No podés desactivar tu propia cuenta.' });
            const body = await readJsonBody(req, 4 * 1024);
            const active = body.active ? 1 : 0;
            store.db.prepare('UPDATE users SET active = ? WHERE id = ?').run(active, uid);
            if (!active) store.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(uid);
            store.logAudit(user.username, active ? 'enable_user' : 'disable_user', uid, '');
            return sendJson(res, 200, { ok: true });
          }

          if (method === 'POST' && pathname === '/api/admin/bans') {
            const body = await readJsonBody(req, 4 * 1024);
            const targetHash = cleanText(body.ipHash, 64);
            if (!targetHash) return sendJson(res, 400, { error: 'Hash de IP faltante.' });
            store.banIp(targetHash, cleanText(body.reason, 120), user.username);
            return sendJson(res, 201, { ok: true });
          }

          const unbanMatch = pathname.match(/^\/api\/admin\/bans\/([a-f0-9]+)$/);
          if (method === 'DELETE' && unbanMatch) {
            store.unbanIp(unbanMatch[1], user.username);
            return sendJson(res, 200, { ok: true });
          }

          return sendJson(res, 404, { error: 'Endpoint admin no encontrado.' });
        }

        return sendJson(res, 404, { error: 'Endpoint no encontrado.' });
      }

      // ==================== ARCHIVOS ESTÁTICOS (/public) ====================
      if (method !== 'GET' && method !== 'HEAD') {
        return sendJson(res, 405, { error: 'Método no permitido.' });
      }
      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const resolved = path.resolve(PUBLIC_DIR, rel);
      if (!resolved.startsWith(PUBLIC_DIR)) {
        return sendJson(res, 403, { error: 'Acceso denegado.' });
      }
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        const cache = rel === 'formosa-map-data.js' ? 'public, max-age=86400' : 'public, max-age=300';
        return sendStaticFile(res, resolved, cache);
      }
      return sendStaticFile(res, path.join(PUBLIC_DIR, 'index.html'), 'no-cache');
    } catch (err) {
      const status = err && err.status ? err.status : 500;
      if (status >= 500) console.error('[server error]', err);
      sendJson(res, status, { error: status >= 500 ? 'Error interno del servidor.' : err.message });
    }
  });

  return { server, store, config };
}

// Arranque directo si se ejecuta como proceso principal
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { server, config } = createAppServer();
  server.listen(config.port, config.host, () => {
    console.log(`Patitas Mojadas Formosa listo en http://${config.host}:${config.port} (data: ${config.dataDir})`);
  });
}
