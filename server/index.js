import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { loadConfig, PUBLIC_DIR } from './config.js';
import { openDatabase } from './db.js';
import { createCryptoChannel } from './crypto-channel.js';
import { createStorage } from './storage.js';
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

function isHttpsRequest(req) {
  return (
    (req.headers['x-forwarded-proto'] || '').includes('https') ||
    Boolean(req.socket && req.socket.encrypted)
  );
}

function sendJson(req, res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  applySecurityHeaders(res, false);
  if (isHttpsRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendStaticFile(req, res, filePath, cacheControl = 'public, max-age=300') {
  const ext = path.extname(filePath).toLowerCase();
  const isHtml = ext === '.html';
  applySecurityHeaders(res, isHtml);
  if (isHttpsRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Cache-Control': isHtml ? 'no-cache' : cacheControl
  });
  fs.createReadStream(filePath).pipe(res);
}

function sendIndexHtml(req, res, isStaffPortal = false) {
  const htmlPath = path.join(PUBLIC_DIR, 'index.html');
  let html = fs.readFileSync(htmlPath, 'utf8');
  if (isStaffPortal) {
    html = html.replace('<body>', '<body data-portal="staff">');
  }
  applySecurityHeaders(res, true);
  if (isHttpsRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(html);
}

function appendCookie(res, cookieStr) {
  const prev = res.getHeader('Set-Cookie');
  if (!prev) res.setHeader('Set-Cookie', [cookieStr]);
  else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
  else res.setHeader('Set-Cookie', [String(prev), cookieStr]);
}

export function createAppServer(overrides = {}) {
  const config = loadConfig(overrides);
  const store = openDatabase(config);
  const storage = createStorage(config);
  const limiter = createRateLimiter();
  const channel = createCryptoChannel();

  let publicListCache = { ts: 0, payload: null };
  function invalidateCache() {
    publicListCache = { ts: 0, payload: null };
  }

  function getAuthUser(req) {
    const cookies = parseCookies(req.headers.cookie || '');
    return store.getSessionUser(cookies.pm_session || '');
  }

  function setCookie(req, res, name, value, maxAgeSec) {
    const parts = [
      `${name}=${encodeURIComponent(value)}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${maxAgeSec}`
    ];
    if (isHttpsRequest(req)) parts.push('Secure');
    appendCookie(res, parts.join('; '));
  }

  // ==================== DESPACHADOR RPC ENCRIPTADO (SOLO POST + AES-256-GCM) ====================
  async function handleRpcAction(action, params, { req, res, ipHash }) {
    const p = params && typeof params === 'object' ? params : {};

    // ---- Lectura pública de fichas (paginada, cero datos privados) ----
    if (action === 'pets.list') {
      const limit = Number(p.limit || 60);
      const offset = Number(p.offset || 0);
      const now = Date.now();
      if (limit === 60 && offset === 0 && publicListCache.payload && now - publicListCache.ts < 5000) {
        return { status: 200, data: publicListCache.payload };
      }
      const data = store.listPublicPets({ limit, offset });
      const payload = {
        ...data,
        emergencyMode: store.getSetting('emergency_mode', '1') === '1'
      };
      if (limit === 60 && offset === 0) publicListCache = { ts: now, payload };
      return { status: 200, data: payload };
    }

    if (action === 'pets.get') {
      const code = String(p.code || '').replace(/^#/, '').trim();
      if (!/^\d+$/.test(code)) return { status: 400, data: { error: 'Código inválido.' } };
      const pet = store.getPublicPetByCode(code);
      if (!pet) return { status: 404, data: { error: 'Ficha no encontrada.' } };
      return { status: 200, data: { pet } };
    }

    // ---- Crear ficha ----
    if (action === 'pets.create') {
      if (store.isIpBanned(ipHash)) {
        return { status: 403, data: { error: 'Tu acceso para publicar fue restringido por moderación.' } };
      }
      const rl = limiter.check(`post-pet:${ipHash}`, 6, 3600_000);
      if (!rl.allowed) {
        return { status: 429, data: { error: 'Alcanzaste el límite de publicaciones por hora.' } };
      }
      if (p.website && String(p.website).trim() !== '') {
        return { status: 201, data: { ok: true, pet: { code: '000' } } };
      }

      const kind = p.kind === 'lost' ? 'lost' : 'found';
      const species = VALID_SPECIES.has(p.species) ? p.species : 'Perro';
      const size = VALID_SIZES.has(p.size) ? p.size : 'Mediano';
      const color = VALID_COLORS.has(p.color) ? p.color : 'Marrón';
      const status = kind === 'lost' ? 'lost' : (p.status === 'shelter' ? 'shelter' : 'foster');

      const zone = cleanText(p.zone, 160);
      const nearBarrio = cleanText(p.nearBarrio, 80);
      const phone = cleanPhone(p.reporterPhone);
      const shelterPlace = status === 'shelter' ? cleanText(p.shelterPlace, 120) : '';
      const shelterResponsible = status === 'shelter' ? cleanText(p.shelterResponsible, 90) : '';
      const publicNotes = cleanText(p.publicNotes, 220);
      const hiddenTrait = cleanText(p.hiddenTrait, 220);

      if (!zone) return { status: 400, data: { error: 'Indicá la calle, barrio o referencia.' } };
      if (!phone || phone.replace(/\D/g, '').length < 6) {
        return { status: 400, data: { error: 'Ingresá un WhatsApp válido (queda privado).' } };
      }
      if (status === 'shelter' && (!shelterPlace || !shelterResponsible)) {
        return { status: 400, data: { error: 'Indicá el nombre del refugio y a nombre de quién quedó.' } };
      }

      const imgCheck = decodeAndValidateImage(p.photoDataUrl, config.maxImageBytes);
      if (!imgCheck.ok) return { status: 400, data: { error: imgCheck.error } };

      const savedImg = await storage.saveImage(imgCheck.buffer, imgCheck.ext, imgCheck.mime);

      const coordX = Number.isFinite(Number(p.coordX)) ? Math.max(0, Math.min(2200, Number(p.coordX))) : 1120;
      const coordY = Number.isFinite(Number(p.coordY)) ? Math.max(0, Math.min(2200, Number(p.coordY))) : 1040;

      const created = store.createPet({
        kind,
        species,
        photoUrl: savedImg.url,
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
      return { status: 201, data: created };
    }

    // ---- Contacto persona a persona ----
    if (action === 'pets.claim') {
      if (store.isIpBanned(ipHash)) return { status: 403, data: { error: 'Acceso restringido.' } };
      const rl = limiter.check(`claim:${ipHash}`, 12, 3600_000);
      if (!rl.allowed) return { status: 429, data: { error: 'Demasiados intentos. Intentá más tarde.' } };

      const code = String(p.code || '').replace(/^#/, '').trim();
      const pet = store.getInternalPetByCode(code);
      if (!pet || pet.moderation_status !== 'approved') {
        return { status: 404, data: { error: 'Ficha no encontrada.' } };
      }
      if (p.website && String(p.website).trim() !== '') return { status: 201, data: { ok: true } };

      const claimantName = cleanText(p.claimantName, 90);
      const claimantPhone = cleanPhone(p.claimantPhone);
      const proofText = cleanText(p.proofText, 300);
      if (!claimantName || !claimantPhone || !proofText) {
        return { status: 400, data: { error: 'Completá nombre, WhatsApp y el dato real para consultar.' } };
      }

      let proofPhotoUrl = '';
      if (p.proofPhotoDataUrl) {
        const check = decodeAndValidateImage(p.proofPhotoDataUrl, config.maxImageBytes);
        if (!check.ok) return { status: 400, data: { error: check.error } };
        const savedProof = await storage.saveImage(check.buffer, check.ext, check.mime);
        proofPhotoUrl = savedProof.url;
      }

      store.createClaim(pet.id, { claimantName, claimantPhone, proofText, proofPhotoUrl, ipHash });

      const digits = String(pet.reporter_phone || '').replace(/\D/g, '');
      const waDigits = digits ? (digits.startsWith('54') ? digits : `549${digits}`) : '';
      const waMsg = `Hola, soy ${claimantName}. Vi la ficha #${pet.code} en Patitas Mojadas Formosa (${pet.zone}). Te escribo para confirmar un detalle: ${proofText}`;
      const waUrl = waDigits ? `https://wa.me/${waDigits}?text=${encodeURIComponent(waMsg)}` : '';

      return {
        status: 201,
        data: {
          ok: true,
          waUrl,
          message: '¡Listo! Ya podés abrir WhatsApp para charlar directamente y confirmar con un detalle real si es tu animalito.'
        }
      };
    }

    // ---- Denuncia comunitaria ----
    if (action === 'pets.report') {
      const rl = limiter.check(`report:${ipHash}`, 10, 3600_000);
      if (!rl.allowed) return { status: 429, data: { error: 'Demasiados reportes en poco tiempo.' } };

      const code = String(p.code || '').replace(/^#/, '').trim();
      const pet = store.getInternalPetByCode(code);
      if (!pet || pet.moderation_status !== 'approved') {
        return { status: 404, data: { error: 'Ficha no encontrada.' } };
      }

      const reason = VALID_REPORT_REASONS.has(p.reason) ? p.reason : 'Otro';
      const details = cleanText(p.details, 220);
      const result = store.addCommunityReport(pet.id, reason, details, ipHash, config.autoHideReportThreshold);
      if (result.duplicate) {
        return { status: 409, data: { error: 'Ya enviaste un reporte sobre esta publicación.' } };
      }
      if (result.autoHidden) invalidateCache();
      return {
        status: 201,
        data: {
          ok: true,
          autoHidden: result.autoHidden,
          message: result.autoHidden
            ? 'Gracias. La publicación pasó a revisión automática por múltiples reportes.'
            : 'Gracias. Tu reporte fue enviado al equipo de moderación.'
        }
      };
    }

    // ---- Autenticación del equipo ----
    if (action === 'auth.login') {
      const rl = limiter.check(`login:${ipHash}`, 5, 15 * 60_000);
      if (!rl.allowed) {
        return { status: 429, data: { error: 'Demasiados intentos fallidos. Esperá 15 minutos.' } };
      }
      const username = cleanText(p.username, 40).toLowerCase();
      const password = typeof p.password === 'string' ? p.password : '';
      const user = store.getUserByUsername(username);
      if (!user || !verifyPassword(password, user.pass_hash)) {
        return { status: 401, data: { error: 'Usuario o contraseña incorrectos.' } };
      }
      limiter.resetKey(`login:${ipHash}`);
      const token = generateToken();
      store.createSession(token, user.id, config.sessionTtlMs);
      store.logAudit(user.username, 'login', user.role, '');
      setCookie(req, res, 'pm_session', token, Math.floor(config.sessionTtlMs / 1000));
      return {
        status: 200,
        data: { user: { username: user.username, role: user.role, displayName: user.display_name } }
      };
    }

    if (action === 'auth.logout') {
      const cookies = parseCookies(req.headers.cookie || '');
      store.deleteSession(cookies.pm_session);
      setCookie(req, res, 'pm_session', '', 0);
      return { status: 200, data: { ok: true } };
    }

    if (action === 'auth.me') {
      const user = getAuthUser(req);
      if (!user) return { status: 401, data: { error: 'No autenticado.' } };
      return { status: 200, data: { user } };
    }

    // ==================== ACCIONES PROTEGIDAS DE MODERACIÓN Y SUPERADMIN ====================
    if (action.startsWith('admin.')) {
      const user = getAuthUser(req);
      if (!user) return { status: 401, data: { error: 'Requiere inicio de sesión.' } };

      if (action === 'admin.dashboard') {
        return {
          status: 200,
          data: { user, ...store.getAdminDashboard(user.role === 'admin') }
        };
      }

      if (action === 'admin.updatePet') {
        const petId = Number(p.petId);
        if (!Number.isInteger(petId) || petId <= 0) return { status: 400, data: { error: 'ID inválido.' } };
        if (p.status && VALID_STATUSES.has(p.status)) {
          const kind = p.status === 'lost' ? 'lost' : 'found';
          store.db.prepare('UPDATE pets SET status = ?, kind = ? WHERE id = ?').run(p.status, kind, petId);
          store.logAudit(user.username, 'pet_status', petId, p.status);
        }
        if (p.moderationStatus && ['approved', 'hidden_review', 'deleted'].includes(p.moderationStatus)) {
          const existingRow = store.db.prepare('SELECT photo_url FROM pets WHERE id = ?').get(petId);
          store.db.prepare('UPDATE pets SET moderation_status = ? WHERE id = ?').run(p.moderationStatus, petId);
          if (p.moderationStatus === 'approved') {
            store.db.prepare(`UPDATE reports SET status = 'dismissed' WHERE pet_id = ? AND status = 'open'`).run(petId);
            store.db.prepare('UPDATE pets SET reports_count = 0 WHERE id = ?').run(petId);
          } else {
            store.db.prepare(`UPDATE reports SET status = 'resolved' WHERE pet_id = ? AND status = 'open'`).run(petId);
            if (p.moderationStatus === 'deleted' && existingRow && existingRow.photo_url) {
              storage.deleteByUrl(existingRow.photo_url).catch(() => {});
            }
          }
          store.logAudit(user.username, 'pet_moderation', petId, p.moderationStatus);
        }
        invalidateCache();
        return { status: 200, data: { ok: true } };
      }

      if (action === 'admin.updateClaim') {
        const claimId = Number(p.claimId);
        const claim = store.db.prepare('SELECT * FROM claims WHERE id = ?').get(claimId);
        if (!claim) return { status: 404, data: { error: 'Reclamo no encontrado.' } };
        if (p.status === 'verified') {
          store.db.prepare(`UPDATE claims SET status = 'verified' WHERE id = ?`).run(claimId);
          store.db.prepare(`UPDATE pets SET status = 'reunited' WHERE id = ?`).run(claim.pet_id);
          store.logAudit(user.username, 'claim_verified', claimId, `pet:${claim.pet_id}`);
          invalidateCache();
        } else if (p.status === 'rejected') {
          store.db.prepare(`UPDATE claims SET status = 'rejected' WHERE id = ?`).run(claimId);
          store.logAudit(user.username, 'claim_rejected', claimId, '');
        }
        return { status: 200, data: { ok: true } };
      }

      // Solo Superadmin
      if (user.role !== 'admin') {
        return { status: 403, data: { error: 'Esta acción es exclusiva de Superadmin.' } };
      }

      if (action === 'admin.settings') {
        if (typeof p.emergencyMode === 'boolean') {
          store.setSetting('emergency_mode', p.emergencyMode ? '1' : '0');
          store.logAudit(user.username, 'setting_emergency', '', String(p.emergencyMode));
        }
        if (typeof p.premoderationMode === 'boolean') {
          store.setSetting('premoderation_mode', p.premoderationMode ? '1' : '0');
          store.logAudit(user.username, 'setting_premoderation', '', String(p.premoderationMode));
        }
        invalidateCache();
        return { status: 200, data: { ok: true } };
      }

      if (action === 'admin.createUser') {
        const uname = cleanText(p.username, 32).toLowerCase().replace(/[^a-z0-9._-]/g, '');
        const pass = typeof p.password === 'string' ? p.password : '';
        const role = p.role === 'admin' ? 'admin' : 'mod';
        const displayName = cleanText(p.displayName || uname, 60);
        if (uname.length < 3 || pass.length < 8) {
          return { status: 400, data: { error: 'Usuario (mín. 3) y contraseña (mín. 8 caracteres) obligatorios.' } };
        }
        try {
          store.db
            .prepare('INSERT INTO users (username, role, display_name, pass_hash, active, created_at) VALUES (?, ?, ?, ?, 1, ?)')
            .run(uname, role, displayName, hashPassword(pass), Date.now());
          store.logAudit(user.username, 'create_user', uname, role);
          return { status: 201, data: { ok: true } };
        } catch {
          return { status: 409, data: { error: 'Ese nombre de usuario ya existe.' } };
        }
      }

      if (action === 'admin.toggleUser') {
        const uid = Number(p.userId);
        if (uid === user.id) return { status: 400, data: { error: 'No podés desactivar tu propia cuenta.' } };
        const active = p.active ? 1 : 0;
        store.db.prepare('UPDATE users SET active = ? WHERE id = ?').run(active, uid);
        if (!active) store.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(uid);
        store.logAudit(user.username, active ? 'enable_user' : 'disable_user', uid, '');
        return { status: 200, data: { ok: true } };
      }

      if (action === 'admin.banIp') {
        const targetHash = cleanText(p.ipHash, 64);
        if (!targetHash) return { status: 400, data: { error: 'Hash de IP faltante.' } };
        store.banIp(targetHash, cleanText(p.reason, 120), user.username);
        return { status: 201, data: { ok: true } };
      }

      if (action === 'admin.unbanIp') {
        const targetHash = cleanText(p.ipHash, 64);
        store.unbanIp(targetHash, user.username);
        return { status: 200, data: { ok: true } };
      }
    }

    return { status: 404, data: { error: 'Acción no encontrada.' } };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);
      const method = (req.method || 'GET').toUpperCase();

      // Healthcheck mínimo (Docker / CI)
      if (method === 'GET' && pathname === '/health') {
        return sendJson(req, res, 200, { ok: true, service: 'Patitas Mojadas Formosa', storage: storage.mode });
      }

      // Bloqueo de scrapers de IA
      if (isBlockedScraper(req.headers['user-agent'])) {
        return sendJson(req, res, 403, { error: 'Acceso automatizado no permitido.' });
      }

      const clientIp = getClientIp(req, config.trustProxy);
      const ipHash = hashIp(clientIp, config.ipSalt);

      // ==================== IMÁGENES SUBIDAS (/uploads/... vía OneDrive o local) ====================
      if (method === 'GET' && pathname.startsWith('/uploads/')) {
        const fname = path.basename(pathname);
        const img = await storage.getImage(fname);
        if (!img) return sendJson(req, res, 404, { error: 'Archivo no encontrado' });
        applySecurityHeaders(res, false);
        if (isHttpsRequest(req)) {
          res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }
        res.writeHead(200, {
          'Content-Type': img.mime,
          'Cache-Control': 'public, max-age=604800, immutable',
          'Content-Length': String(img.buffer.length)
        });
        res.end(img.buffer);
        return;
      }

      // ==================== API: SOLO POST ENCRIPTADO (CERO GET /api/*) ====================
      if (pathname.startsWith('/api/')) {
        if (method !== 'POST') {
          // Bloquea cualquier método GET/PUT/DELETE estático sobre /api/*
          return sendJson(req, res, 404, { error: 'No encontrado.' });
        }

        const rlGeneral = limiter.check(`api:${ipHash}`, 140, 60_000);
        if (!rlGeneral.allowed) {
          return sendJson(req, res, 429, { error: 'Demasiadas consultas. Esperá unos segundos.' }, { 'Retry-After': String(rlGeneral.retryAfterSec) });
        }

        // Paso 1: Handshake ECDH P-256 para establecer clave AES-256-GCM efímera por sesión
        if (pathname === '/api/handshake') {
          const body = await readJsonBody(req, 8 * 1024);
          const { sid, serverPubJwk } = channel.handshake(body.pub);
          setCookie(req, res, 'pm_chan', sid, 1800);
          return sendJson(req, res, 200, { pub: serverPubJwk });
        }

        // Paso 2: Canal RPC completamente cifrado (petición + respuesta en AES-256-GCM)
        if (pathname === '/api/rpc') {
          const cookies = parseCookies(req.headers.cookie || '');
          const sid = cookies.pm_chan || '';
          if (!sid) return sendJson(req, res, 440, { error: 'Canal no inicializado.' });

          const envelope = await readJsonBody(req, config.maxJsonBytes);
          const decrypted = channel.decrypt(sid, envelope.iv, envelope.ct);
          const action = typeof decrypted.action === 'string' ? decrypted.action : '';
          const result = await handleRpcAction(action, decrypted.params, { req, res, ipHash });
          const sealed = channel.encrypt(sid, result.data);
          return sendJson(req, res, result.status, sealed);
        }

        return sendJson(req, res, 404, { error: 'No encontrado.' });
      }

      // ==================== RUTA PRIVADA DE EQUIPO (CONFIGURABLE POR ENV PM_STAFF_PATH) ====================
      if (method === 'GET' && pathname === config.staffPath) {
        return sendIndexHtml(req, res, true);
      }

      // Bloquear rutas obvias de escaneo (/admin, /wp-admin, /login)
      if (method === 'GET' && /^\/(admin|wp-admin|wp-login|login|panel)(\/|$)/i.test(pathname)) {
        return sendJson(req, res, 404, { error: 'No encontrado.' });
      }

      // ==================== ARCHIVOS ESTÁTICOS (/public) ====================
      if (method !== 'GET' && method !== 'HEAD') {
        return sendJson(req, res, 405, { error: 'Método no permitido.' });
      }
      if (pathname === '/' || pathname === '/index.html') {
        return sendIndexHtml(req, res, false);
      }
      const rel = pathname.replace(/^\/+/, '');
      const resolved = path.resolve(PUBLIC_DIR, rel);
      if (!resolved.startsWith(PUBLIC_DIR)) {
        return sendJson(req, res, 403, { error: 'Acceso denegado.' });
      }
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        const cache = rel === 'formosa-map-data.js' ? 'public, max-age=86400' : 'public, max-age=300';
        return sendStaticFile(req, res, resolved, cache);
      }
      return sendJson(req, res, 404, { error: 'No encontrado.' });
    } catch (err) {
      const status = err && err.status ? err.status : 500;
      if (status >= 500) console.error('[server error]', err);
      sendJson(req, res, status, { error: status >= 500 ? 'Error interno del servidor.' : err.message });
    }
  });

  return { server, store, storage, config };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { server, storage, config } = createAppServer();
  server.listen(config.port, config.host, () => {
    console.log(`Patitas Mojadas Formosa listo en http://${config.host}:${config.port} (storage: ${storage.mode})`);
  });
}
