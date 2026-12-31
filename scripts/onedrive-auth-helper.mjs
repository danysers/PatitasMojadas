#!/usr/bin/env node
/* Utilidad local de un solo uso para obtener ONEDRIVE_REFRESH_TOKEN (OneDrive Personal).
   Ejecutar localmente: node scripts/onedrive-auth-helper.mjs <CLIENT_ID> [CLIENT_SECRET]
   Luego pegar el ONEDRIVE_REFRESH_TOKEN en las variables de entorno del servidor (NUNCA en GitHub). */

import http from 'node:http';

const clientId = process.argv[2];
const clientSecret = process.argv[3] || '';
const redirectUri = 'http://localhost:53682/callback';

if (!clientId) {
  console.log('Uso: node scripts/onedrive-auth-helper.mjs <ONEDRIVE_CLIENT_ID> [ONEDRIVE_CLIENT_SECRET]');
  process.exit(1);
}

const authUrl = new URL('https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize');
authUrl.searchParams.set('client_id', clientId);
authUrl.searchParams.set('response_type', 'code');
authUrl.searchParams.set('redirect_uri', redirectUri);
authUrl.searchParams.set('response_mode', 'query');
authUrl.searchParams.set('scope', 'offline_access Files.ReadWrite');

console.log('\n1. En Azure Portal -> App Registrations -> Authentication, agregá Redirect URI Web:', redirectUri);
console.log('2. Abrí este enlace en tu navegador e iniciá sesión con tu cuenta de OneDrive:\n');
console.log(authUrl.toString(), '\n');

const srv = http.createServer(async (req, res) => {
  const u = new URL(req.url, redirectUri);
  if (u.pathname !== '/callback') { res.writeHead(404); res.end(); return; }
  const code = u.searchParams.get('code');
  if (!code) { res.writeHead(400); res.end('Falta code'); return; }

  const form = new URLSearchParams();
  form.set('client_id', clientId);
  if (clientSecret) form.set('client_secret', clientSecret);
  form.set('code', code);
  form.set('redirect_uri', redirectUri);
  form.set('grant_type', 'authorization_code');
  form.set('scope', 'offline_access Files.ReadWrite');

  const tokRes = await fetch('https://login.microsoftonline.com/consumers/oauth2/v2.0/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString()
  });
  const json = await tokRes.json();
  if (!tokRes.ok || !json.refresh_token) {
    console.error('Error obteniendo refresh_token:', json);
    res.writeHead(500);
    res.end('Error obteniendo token. Revisá la terminal.');
    srv.close();
    return;
  }

  console.log('\n=== COPIÁ ESTO EN LAS VARIABLES DE ENTORNO DE TU SERVIDOR (NO EN GITHUB) ===');
  console.log(`ONEDRIVE_CLIENT_ID=${clientId}`);
  if (clientSecret) console.log(`ONEDRIVE_CLIENT_SECRET=${clientSecret}`);
  console.log(`ONEDRIVE_REFRESH_TOKEN=${json.refresh_token}`);
  console.log('ONEDRIVE_FOLDER=PatitasMojadasFormosa\n');

  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Listo. Ya podés cerrar esta pestaña y copiar el ONEDRIVE_REFRESH_TOKEN desde la terminal.');
  srv.close();
});

srv.listen(53682, '127.0.0.1');
