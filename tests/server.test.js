import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAppServer } from '../server/index.js';

// Imagen WebP mínima válida (RIFF....WEBP)
const TINY_WEBP_DATA_URL =
  'data:image/webp;base64,' +
  Buffer.from([
    0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00,
    0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
    0x0e, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d,
    0x01, 0x2a, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x34, 0x25
  ]).toString('base64');

async function startTestServer() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-test-'));
  const { server, store } = createAppServer({
    dataDir: tmpDir,
    port: 0,
    host: '127.0.0.1',
    nodeEnv: 'test'
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      store.db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

test('Patitas Mojadas Formosa: flujo completo, privacidad, WebP, denuncias y RBAC admin/mod', async () => {
  const app = await startTestServer();
  try {
    // 1. Healthcheck y cabeceras de seguridad
    const health = await fetch(`${app.baseUrl}/health`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    const hJson = await health.json();
    assert.equal(hJson.service, 'Patitas Mojadas Formosa');

    // 2. Bloqueo de bots/scrapers de IA conocidos
    const botRes = await fetch(`${app.baseUrl}/api/pets`, {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; GPTBot/1.0)' }
    });
    assert.equal(botRes.status, 403);

    // 3. Validación real de magic bytes (rechaza script disfrazado de WebP)
    const fakeImg = 'data:image/webp;base64,' + Buffer.from('<script>alert(1)</script>').toString('base64');
    const badRes = await fetch(`${app.baseUrl}/api/pets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'found',
        species: 'Perro',
        photoDataUrl: fakeImg,
        zone: 'Juan José Silva y Maipú',
        size: 'Mediano',
        color: 'Dorado',
        status: 'foster',
        reporterPhone: '3704 51-1111'
      })
    });
    assert.equal(badRes.status, 400);

    // 4. Creación de ficha válida (WebP real) + verificación de aislamiento de datos privados
    const createRes = await fetch(`${app.baseUrl}/api/pets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'found',
        species: 'Perro',
        photoDataUrl: TINY_WEBP_DATA_URL,
        zone: 'Juan José Silva y Corrientes',
        nearBarrio: 'San Martín',
        coordX: 1280,
        coordY: 1170,
        size: 'Mediano',
        color: 'Dorado',
        status: 'shelter',
        shelterPlace: 'Salón Barrial San Martín',
        shelterResponsible: 'Carla Méndez',
        publicNotes: 'Muy dócil',
        hiddenTrait: 'SECRETO_COLLAR_VERDE_99',
        reporterPhone: '3704 99-8877'
      })
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.ok(created.pet.code);

    // La API pública JAMÁS debe exponer reporterPhone ni hiddenTrait ni reporterIpHash
    const pubList = await (await fetch(`${app.baseUrl}/api/pets`)).json();
    const serialized = JSON.stringify(pubList);
    assert.ok(!serialized.includes('SECRETO_COLLAR_VERDE_99'), 'hiddenTrait no debe filtrarse al público');
    assert.ok(!serialized.includes('3704 99-8877'), 'reporterPhone no debe filtrarse al público');

    // La foto WebP se sirve con Content-Type image/webp y nosniff
    const imgRes = await fetch(`${app.baseUrl}${created.pet.photo}`);
    assert.equal(imgRes.status, 200);
    assert.equal(imgRes.headers.get('content-type'), 'image/webp');
    assert.equal(imgRes.headers.get('x-content-type-options'), 'nosniff');

    // 4b. Enviar contacto persona a persona -> habilita enlace wa.me sin haber expuesto teléfono en GET público
    const claimRes = await fetch(`${app.baseUrl}/api/pets/${created.pet.code}/claims`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claimantName: 'Laura',
        claimantPhone: '3704 42-0000',
        proofText: 'Quiero consultar si tiene una herida chica en la patita'
      })
    });
    assert.equal(claimRes.status, 201);
    const claimJson = await claimRes.json();
    assert.ok(claimJson.waUrl && claimJson.waUrl.startsWith('https://wa.me/5493704998877'));

    // 5. Denuncia comunitaria + prevención de duplicados desde la misma IP
    const rep1 = await fetch(`${app.baseUrl}/api/pets/${created.pet.code}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Trol / Foto falsa', details: 'Prueba de reporte' })
    });
    assert.equal(rep1.status, 201);

    const repDup = await fetch(`${app.baseUrl}/api/pets/${created.pet.code}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Spam / Publicidad' })
    });
    assert.equal(repDup.status, 409);

    // 6. Sin sesión no se accede a /api/admin/dashboard
    const noAuth = await fetch(`${app.baseUrl}/api/admin/dashboard`);
    assert.equal(noAuth.status, 401);

    // 7. Login como Moderador (`mod1`) -> puede ver dashboard y denuncias, pero NO crear usuarios ni cambiar settings (403)
    const modLogin = await fetch(`${app.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'mod1', password: 'refugio1' })
    });
    assert.equal(modLogin.status, 200);
    const modCookie = modLogin.headers.get('set-cookie').split(';')[0];

    const modDash = await (await fetch(`${app.baseUrl}/api/admin/dashboard`, { headers: { Cookie: modCookie } })).json();
    assert.equal(modDash.user.role, 'mod');
    assert.equal(modDash.reports.length, 1);
    assert.equal(modDash.users, undefined, 'Moderador no recibe lista de cuentas admin');

    const modForbidden = await fetch(`${app.baseUrl}/api/admin/settings`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: modCookie },
      body: JSON.stringify({ premoderationMode: true })
    });
    assert.equal(modForbidden.status, 403);

    // 8. Login como Superadmin (`admin1`) -> puede cambiar settings, crear moderador y ver auditoría
    const adminLogin = await fetch(`${app.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin1', password: 'patitas1' })
    });
    assert.equal(adminLogin.status, 200);
    const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

    const setRes = await fetch(`${app.baseUrl}/api/admin/settings`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ premoderationMode: true })
    });
    assert.equal(setRes.status, 200);

    const newModRes = await fetch(`${app.baseUrl}/api/admin/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ username: 'mod_ana', displayName: 'Ana Voluntaria', role: 'mod', password: 'claveSegura123' })
    });
    assert.equal(newModRes.status, 201);

    const adminDash = await (await fetch(`${app.baseUrl}/api/admin/dashboard`, { headers: { Cookie: adminCookie } })).json();
    assert.ok(adminDash.users.some((u) => u.username === 'mod_ana'));
    assert.ok(adminDash.audit.length >= 2);
  } finally {
    await app.close();
  }
});
