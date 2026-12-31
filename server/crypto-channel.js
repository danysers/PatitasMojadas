import crypto from 'node:crypto';

// Canal efímero por sesión: ECDH (P-256) + HKDF-SHA256 + AES-256-GCM
// La clave simétrica nunca viaja por la red y rota por cada sesión del navegador.

const HKDF_INFO = Buffer.from('patitas-mojadas-formosa-rpc-v1', 'utf8');
const HKDF_SALT = Buffer.from('pmf-ecdh-hkdf-salt-2026', 'utf8');

export function createCryptoChannel({ ttlMs = 30 * 60_000, maxSessions = 5000 } = {}) {
  const channels = new Map();
  let lastSweep = Date.now();

  function sweep(now) {
    if (now - lastSweep < 60_000 && channels.size < maxSessions) return;
    lastSweep = now;
    for (const [sid, entry] of channels.entries()) {
      if (entry.expiresAt <= now) channels.delete(sid);
    }
    if (channels.size >= maxSessions) {
      const oldest = channels.keys().next().value;
      if (oldest) channels.delete(oldest);
    }
  }

  function handshake(clientPubJwk) {
    if (!clientPubJwk || clientPubJwk.kty !== 'EC' || clientPubJwk.crv !== 'P-256' || !clientPubJwk.x || !clientPubJwk.y) {
      throw Object.assign(new Error('Clave pública ECDH inválida.'), { status: 400 });
    }

    const now = Date.now();
    sweep(now);

    const serverPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const clientPubKey = crypto.createPublicKey({ key: clientPubJwk, format: 'jwk' });
    const sharedSecret = crypto.diffieHellman({
      privateKey: serverPair.privateKey,
      publicKey: clientPubKey
    });

    const aesKey = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, HKDF_SALT, HKDF_INFO, 32));
    const serverPubJwk = serverPair.publicKey.export({ format: 'jwk' });
    const sid = crypto.randomBytes(24).toString('hex');

    channels.set(sid, { key: aesKey, expiresAt: now + ttlMs });

    return {
      sid,
      serverPubJwk: { kty: serverPubJwk.kty, crv: serverPubJwk.crv, x: serverPubJwk.x, y: serverPubJwk.y }
    };
  }

  function getKey(sid) {
    const entry = channels.get(sid);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      channels.delete(sid);
      return null;
    }
    entry.expiresAt = Date.now() + ttlMs;
    return entry.key;
  }

  function decrypt(sid, ivB64, ctB64) {
    const key = getKey(sid);
    if (!key) throw Object.assign(new Error('Sesión de canal expirada.'), { status: 440 });
    if (typeof ivB64 !== 'string' || typeof ctB64 !== 'string') {
      throw Object.assign(new Error('Sobre encriptado inválido.'), { status: 400 });
    }
    try {
      const iv = Buffer.from(ivB64, 'base64');
      const raw = Buffer.from(ctB64, 'base64');
      if (iv.length !== 12 || raw.length < 17) throw new Error('bad_len');
      const tag = raw.subarray(raw.length - 16);
      const ciphertext = raw.subarray(0, raw.length - 16);
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(tag);
      const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
      return JSON.parse(plain);
    } catch {
      throw Object.assign(new Error('No se pudo verificar el cifrado del mensaje.'), { status: 400 });
    }
  }

  function encrypt(sid, payloadObj) {
    const key = getKey(sid);
    if (!key) throw Object.assign(new Error('Sesión de canal expirada.'), { status: 440 });
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plain = Buffer.from(JSON.stringify(payloadObj), 'utf8');
    const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      iv: iv.toString('base64'),
      ct: Buffer.concat([enc, tag]).toString('base64')
    };
  }

  return { handshake, decrypt, encrypt };
}
