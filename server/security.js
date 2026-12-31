import crypto from 'node:crypto';

// Bots de IA y scrapers masivos conocidos bloqueados a nivel servidor (sin afectar healthchecks ni navegadores)
const BLOCKED_BOT_RE = /\b(GPTBot|ChatGPT-User|CCBot|Bytespider|ClaudeBot|anthropic-ai|PerplexityBot|Amazonbot|Omgilibot|FacebookBot|Diffbot|Scrapy|AhrefsBot|SemrushBot|MJ12bot|DotBot|DataForSeoBot|ImagesiftBot|Meta-ExternalAgent)\b/i;

export function isBlockedScraper(userAgent = '') {
  return BLOCKED_BOT_RE.test(String(userAgent || ''));
}

export function getClientIp(req, trustProxy = false) {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      return xff.split(',')[0].trim();
    }
    const xri = req.headers['x-real-ip'];
    if (typeof xri === 'string' && xri.trim()) return xri.trim();
  }
  return (req.socket && req.socket.remoteAddress) || '127.0.0.1';
}

export function hashIp(ip, salt) {
  return crypto.createHmac('sha256', salt).update(String(ip || '')).digest('hex').slice(0, 32);
}

// Hash seguro con scrypt + salt aleatorio por usuario
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hexKey] = parts;
  const keyBuf = Buffer.from(hexKey, 'hex');
  const testBuf = crypto.scryptSync(String(password || ''), salt, 64);
  if (keyBuf.length !== testBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, testBuf);
}

export function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

export function parseCookies(header = '') {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

// Rate limiter en memoria con ventana deslizante y limpieza automática
export function createRateLimiter() {
  const buckets = new Map();
  let lastSweep = Date.now();

  function sweep(now) {
    if (now - lastSweep < 60_000) return;
    lastSweep = now;
    for (const [key, entry] of buckets.entries()) {
      if (entry.resetAt <= now) buckets.delete(key);
    }
  }

  return {
    check(key, limit, windowMs) {
      const now = Date.now();
      sweep(now);
      let entry = buckets.get(key);
      if (!entry || entry.resetAt <= now) {
        entry = { count: 0, resetAt: now + windowMs };
        buckets.set(key, entry);
      }
      entry.count += 1;
      const remaining = Math.max(0, limit - entry.count);
      return {
        allowed: entry.count <= limit,
        remaining,
        retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
      };
    },
    resetKey(key) {
      buckets.delete(key);
    }
  };
}

// Validación real de imágenes por magic bytes (solo WebP o JPEG fallback), rechazando scripts/archivos falsos
export function decodeAndValidateImage(dataUrl, maxBytes = 350 * 1024) {
  if (typeof dataUrl !== 'string') return { ok: false, error: 'Formato de imagen inválido.' };
  const match = dataUrl.match(/^data:(image\/webp|image\/jpeg);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    return { ok: false, error: 'Solo se aceptan fotos convertidas a WebP o JPEG.' };
  }
  const declaredMime = match[1];
  const base64 = match[2];
  // Verificación rápida de tamaño antes de asignar Buffer grande
  const estimatedBytes = Math.floor((base64.length * 3) / 4);
  if (estimatedBytes > maxBytes) {
    return { ok: false, error: `La foto supera el máximo permitido (${Math.round(maxBytes / 1024)} KB).` };
  }
  const buf = Buffer.from(base64, 'base64');
  if (buf.length < 12 || buf.length > maxBytes) {
    return { ok: false, error: 'Tamaño de imagen fuera de rango.' };
  }

  const isWebP =
    buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 && // RIFF
    buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50; // WEBP
  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;

  if (declaredMime === 'image/webp' && isWebP) {
    return { ok: true, buffer: buf, ext: '.webp', mime: 'image/webp' };
  }
  if (declaredMime === 'image/jpeg' && isJpeg) {
    return { ok: true, buffer: buf, ext: '.jpg', mime: 'image/jpeg' };
  }
  return { ok: false, error: 'El contenido real del archivo no coincide con una imagen válida.' };
}

export function cleanText(val, maxLen = 160) {
  if (typeof val !== 'string') return '';
  return val.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

export function cleanPhone(val) {
  return cleanText(val, 32).replace(/[^\d+\s()-]/g, '').trim();
}

export function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), geolocation=(self), microphone=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  if (isHtml) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
  }
}
