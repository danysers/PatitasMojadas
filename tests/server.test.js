import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createAppServer } from '../server/index.js';

const HKDF_INFO = Buffer.from('patitas-mojadas-formosa-rpc-v1', 'utf8');
const HKDF_SALT = Buffer.from('pmf-ecdh-hkdf-salt-2026', 'utf8');

const TINY_WEBP_DATA_URL =
  'data:image/webp;base64,' +
  Buffer.from([
    0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00,
    0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
    0x0e, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d,
    0x01, 0x2a, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x34, 0x25
  ]).toString('base64');

async function createEncryptedClient(baseUrl) {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pubJwk = pair.publicKey.export({ format: 'jwk' });
  const hs = await fetch(`${baseUrl}/api/handshake`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pub: { kty: pubJwk.kty, crv: pubJwk.crv, x: pubJwk.x, y: pubJwk.y } })
  });
  assert.equal(hs.status, 200);
  const cookies = new Map();
  const extractCookies = (res) => {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const c of list) {
      const [kv] = c.split(';');
      const idx = kv.indexOf('=');
      if (idx > 0) cookies.set(kv.slice(0, idx), kv.slice(idx + 1));
    }
  };
  extractCookies(hs);
  const { pub: serverPubJwk } = await hs.json();
  const serverPub = crypto.createPublicKey({ key: serverPubJwk, format: 'jwk' });
  const shared = crypto.diffieHellman({ privateKey: pair.privateKey, publicKey: serverPub });
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, HKDF_SALT, HKDF_INFO, 32));

  return {
    async call(action, params = {}) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([cipher.update(Buffer.from(JSON.stringify({ action, params }), 'utf8')), cipher.final()]);
      const ct = Buffer.concat([enc, cipher.getAuthTag()]).toString('base64');
      const cookieHeader = [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');

      const res = await fetch(`${baseUrl}/api/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookieHeader },
        body: JSON.stringify({ iv: iv.toString('base64'), ct })
      });
      extractCookies(res);
      const raw = await res.json();
      assert.ok(typeof raw.iv === 'string' && typeof raw.ct === 'string', 'La respuesta RPC debe venir cifrada en AES-256-GCM');
      const rawBuf = Buffer.from(raw.ct, 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(raw.iv, 'base64'));
      decipher.setAuthTag(rawBuf.subarray(rawBuf.length - 16));
      const plain = Buffer.concat([decipher.update(rawBuf.subarray(0, rawBuf.length - 16)), decipher.final()]).toString('utf8');
      return { status: res.status, data: JSON.parse(plain), raw };
    },
    getCookieHeader() {
      return [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }
  };
}

async function startTestServer() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-test-'));
  const { server, store, config } = createAppServer({
    dataDir: tmpDir,
    port: 0,
    host: '127.0.0.1',
    nodeEnv: 'test',
    staffPath: '/ruta-secreta-fsa'
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    config,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      store.db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

test('Patitas Mojadas Formosa: cero GET /api/*, sin admin1, canal cifrado AES-256-GCM, denuncias y RBAC', async () => {
  const app = await startTestServer();
  try {
    // 1. Healthcheck OK y cero endpoints GET /api/* estáticos expuestos
    const health = await fetch(`${app.baseUrl}/health`);
    assert.equal(health.status, 200);
    for (const p of ['/api/pets', '/api/pets/481', '/api/auth/me', '/api/admin/dashboard', '/admin', '/login']) {
      const r = await fetch(`${app.baseUrl}${p}`);
      assert.equal(r.status, 404, `GET ${p} debe devolver 404`);
    }

    // 2. /?admin=1 NO abre panel de equipo; solo la ruta secreta PM_STAFF_PATH marca data-portal="staff"
    const pubHtml = await (await fetch(`${app.baseUrl}/?admin=1`)).text();
    assert.ok(!pubHtml.includes('data-portal="staff"'), '/?admin=1 no debe activar el portal staff');
    const staffHtml = await (await fetch(`${app.baseUrl}/ruta-secreta-fsa`)).text();
    assert.ok(staffHtml.includes('data-portal="staff"'), 'La ruta privada debe activar el portal staff');

    // 3. Bloqueo de scrapers de IA conocidos
    const botRes = await fetch(`${app.baseUrl}/api/handshake`, {
      method: 'POST',
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; GPTBot/1.0)', 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(botRes.status, 403);

    // 4. Canal cifrado ECDH P-256 + AES-256-GCM
    const client = await createEncryptedClient(app.baseUrl);

    // 5. Texto cifrado manipulado es rechazado (400)
    const tampered = await fetch(`${app.baseUrl}/api/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: client.getCookieHeader() },
      body: JSON.stringify({ iv: Buffer.alloc(12).toString('base64'), ct: Buffer.alloc(32).toString('base64') })
    });
    assert.equal(tampered.status, 400);

    // 6. Validación magic bytes de WebP (rechaza script disfrazado)
    const fakeImg = 'data:image/webp;base64,' + Buffer.from('<script>alert(1)</script>').toString('base64');
    const badImg = await client.call('pets.create', {
      kind: 'found', species: 'Perro', photoDataUrl: fakeImg,
      zone: 'Juan José Silva y Maipú', size: 'Mediano', color: 'Dorado', status: 'foster', reporterPhone: '3704 51-1111'
    });
    assert.equal(badImg.status, 400);

    // 7. Crear ficha válida por RPC cifrado + verificar que datos privados NO salen en pets.list
    const created = await client.call('pets.create', {
      kind: 'found', species: 'Perro', photoDataUrl: TINY_WEBP_DATA_URL,
      zone: 'Juan José Silva y Corrientes', nearBarrio: 'San Martín',
      coordX: 1280, coordY: 1170, size: 'Mediano', color: 'Dorado',
      status: 'shelter', shelterPlace: 'Salón Barrial San Martín', shelterResponsible: 'Carla Méndez',
      publicNotes: 'Muy dócil', hiddenTrait: 'SECRETO_PATITA_99', reporterPhone: '3704 99-8877'
    });
    assert.equal(created.status, 201);
    const code = created.data.pet.code;

    const listRes = await client.call('pets.list', { limit: 60, offset: 0 });
    assert.equal(listRes.status, 200);
    const listStr = JSON.stringify(listRes.data);
    assert.ok(!listStr.includes('SECRETO_PATITA_99'), 'hiddenTrait no debe filtrarse');
    assert.ok(!listStr.includes('3704 99-8877'), 'reporterPhone no debe filtrarse');
    // Y el sobre crudo en red no contiene texto plano legible
    assert.ok(!JSON.stringify(listRes.raw).includes('Juan José Silva'), 'El payload en red debe ir cifrado');

    // 8. Contacto persona a persona devuelve waUrl cifrado en respuesta
    const claimRes = await client.call('pets.claim', {
      code, claimantName: 'Laura', claimantPhone: '3704 42-0000',
      proofText: 'Quiero consultar si tiene una herida chica en la patita'
    });
    assert.equal(claimRes.status, 201);
    assert.ok(claimRes.data.waUrl.startsWith('https://wa.me/5493704998877'));

    // 9. Denuncia comunitaria + deduplicación
    const rep1 = await client.call('pets.report', { code, reason: 'Trol / Foto falsa', details: 'Prueba' });
    assert.equal(rep1.status, 201);
    const repDup = await client.call('pets.report', { code, reason: 'Spam / Publicidad' });
    assert.equal(repDup.status, 409);

    // 10. "admin1" ya NO existe (401)
    const oldAdmin = await client.call('auth.login', { username: 'admin1', password: 'patitas1' });
    assert.equal(oldAdmin.status, 401);

    // 11. RBAC: Moderador vs Superadmin
    const modLogin = await client.call('auth.login', { username: 'refugio_fsa', password: 'RefugioFsa#2026' });
    assert.equal(modLogin.status, 200);
    const modForb = await client.call('admin.settings', { premoderationMode: true });
    assert.equal(modForb.status, 403);

    const superLogin = await client.call('auth.login', { username: 'coord_formosa', password: 'PatitasFsa#2026' });
    assert.equal(superLogin.status, 200);
    const superOk = await client.call('admin.settings', { premoderationMode: true });
    assert.equal(superOk.status, 200);
  } finally {
    await app.close();
  }
});

test('Almacenamiento OneDrive (Microsoft Graph API): sube WebP a OneDrive sin usar disco y elimina al borrar ficha', async () => {
  const storedItems = new Map();
  let deletedIds = [];

  // Mock local de OAuth2 + Microsoft Graph API
  const mockGraph = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      if (req.method === 'POST' && req.url.includes('/oauth2/v2.0/token')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'mock-graph-token-123', expires_in: 3600 }));
        return;
      }
      if (req.headers.authorization !== 'Bearer mock-graph-token-123') {
        res.writeHead(401);
        res.end('unauthorized');
        return;
      }
      if (req.method === 'PUT' && req.url.includes('/root:/PatitasMojadasFormosa/')) {
        const id = `ODITEM${storedItems.size + 1}`;
        storedItems.set(id, buf);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id }));
        return;
      }
      const getMatch = req.url.match(/\/items\/([^/]+)\/content$/);
      if (req.method === 'GET' && getMatch) {
        const data = storedItems.get(getMatch[1]);
        if (!data) { res.writeHead(404); res.end(); return; }
        res.writeHead(200, { 'Content-Type': 'image/webp' });
        res.end(data);
        return;
      }
      const delMatch = req.url.match(/\/items\/([^/]+)$/);
      if (req.method === 'DELETE' && delMatch) {
        storedItems.delete(delMatch[1]);
        deletedIds.push(delMatch[1]);
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((r) => mockGraph.listen(0, '127.0.0.1', r));
  const mockUrl = `http://127.0.0.1:${mockGraph.address().port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-od-test-'));

  const { server, store } = createAppServer({
    dataDir: tmpDir,
    port: 0,
    host: '127.0.0.1',
    nodeEnv: 'test',
    onedrive: {
      clientId: 'test-client-id',
      refreshToken: 'test-refresh-token',
      folder: 'PatitasMojadasFormosa',
      authBaseUrl: mockUrl,
      graphBaseUrl: mockUrl
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const h = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(h.storage, 'onedrive');

    const client = await createEncryptedClient(baseUrl);
    const created = await client.call('pets.create', {
      kind: 'found', species: 'Perro', photoDataUrl: TINY_WEBP_DATA_URL,
      zone: 'Maipú y Juan José Silva', size: 'Mediano', color: 'Dorado', status: 'foster', reporterPhone: '3704 55-9900'
    });
    assert.equal(created.status, 201);
    assert.ok(created.data.pet.photo.startsWith('/uploads/od_ODITEM1.webp'));

    // Confirmar que NO se guardó ninguna foto en el disco local del servidor
    const localFiles = fs.existsSync(path.join(tmpDir, 'uploads')) ? fs.readdirSync(path.join(tmpDir, 'uploads')) : [];
    assert.equal(localFiles.length, 0, 'Con OneDrive activo no deben quedar fotos en disco del servidor');

    // Servir la imagen vía proxy con cabeceras seguras
    const imgRes = await fetch(`${baseUrl}${created.data.pet.photo}`);
    assert.equal(imgRes.status, 200);
    assert.equal(imgRes.headers.get('content-type'), 'image/webp');
    assert.equal(imgRes.headers.get('x-content-type-options'), 'nosniff');

    // Al eliminar la publicación como admin, también se borra en OneDrive
    const login = await client.call('auth.login', { username: 'coord_formosa', password: 'PatitasFsa#2026' });
    assert.equal(login.status, 200);
    const del = await client.call('admin.updatePet', { petId: created.data.pet.id, moderationStatus: 'deleted' });
    assert.equal(del.status, 200);
    await new Promise((r) => setTimeout(r, 60));
    assert.ok(deletedIds.includes('ODITEM1'), 'La foto debe eliminarse también de OneDrive al borrar la ficha');
  } finally {
    await new Promise((r) => server.close(r));
    await new Promise((r) => mockGraph.close(r));
    store.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
