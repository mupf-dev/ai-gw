// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-155 gegen das echte `aigw serve`: Verfahren oauth2-user und user-token (Konzept 20 Stufe 4).
// 1) Server-Formular: oauth2-user (Discovery mcp, Client, Scopes) und user-token, Felderhalt, 422 für DCR ohne
//    Opt-in und für einen Rückfall auf ein Profil ohne oauth2-user, „Wirksam für …“ mit Nutzer.
// 2) Self-Service (eigene Instanz mit OIDC gegen fake-oauth.py): Nutzer ohne Rolle meldet sich an, sieht nur
//    „Meine Verbindungen“, verbindet sich per OAuth (PKCE, state, iss), hinterlegt ein eigenes Token, ruft über
//    /mcp mit seinem API-Key auf (Upstream erhält sein Token), trennt; der Admin sieht die Verbindungen.
// Aufnahmen: echt-mcp-oauth2-user-profil-hell-desktop.png, echt-meine-verbindungen-hell-desktop.png,
// echt-mcp-verbindungen-hell-desktop.png.
import { api, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const SELF = process.env.AIGW_SELF_URL || '';
const FAKE = process.env.AIGW_FAKE_OAUTH_URL || '';
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

async function closeToasts(page) {
  const close = page.getByRole('button', { name: 'Benachrichtigung schließen' });
  while ((await close.count()) > 0) await close.first().click({ timeout: 2000 }).catch(() => {});
}

async function pick(page, scope, name, option) {
  const box = scope.getByRole('combobox', { name, exact: true });
  await box.scrollIntoViewIfNeeded();
  await box.click();
  await page.getByRole('option', { name: option, exact: true }).click();
  await expect(page.getByRole('listbox')).toHaveCount(0);
}

test('MCP-Anmeldung oauth2-user/user-token: Profilformular, Felderhalt, 422 und Wirksam für', async ({ page, request }) => {
  const server = `e155srv${RUN}`;
  await ensure(request, 'organizations', { metadata: { name: 'e155-org' }, spec: {} });
  await ensure(request, 'api-keys', { metadata: { name: 'e155-key' }, spec: { organization: 'e155-org' } });
  await ensure(request, 'users', { metadata: { name: 'e155-bert' }, spec: { displayName: 'Bert (AIGW-155)' } });
  await ensure(request, 'secrets', { metadata: { name: 'e155-gh-app' }, spec: { data: { clientSecret: { value: 'e155-geheim' } } } });
  await useToken(page);
  await gotoReal(page, '/mcp');

  await page.getByTestId('create-mcp-server').click();
  const sd = page.getByTestId('mcp-server-form');
  await sd.getByRole('textbox', { name: 'Name' }).fill(server);
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await pick(page, sd, 'Aktiv', 'aus');
  await pick(page, sd, 'Anmeldung', 'Anmeldeprofil (static, OAuth, Managed Identity)');
  const def = page.getByTestId('mcp-auth-default-editor');
  await pick(page, def, 'Verfahren', 'oauth2-user – je Nutzer per OAuth (Verbinden im Browser)');
  await expect(def.getByTestId('mcp-auth-user-hint')).toBeVisible();
  await def.getByRole('textbox', { name: 'Client-ID' }).fill('Iv1.e155');
  await pick(page, def, 'Secret mit dem Client-Secret', 'e155-gh-app');
  await def.getByRole('textbox', { name: 'Feld' }).first().fill('clientSecret');
  await def.getByRole('textbox', { name: 'Scopes' }).fill('repo\nread:org');
  await closeToasts(page);
  await def.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-oauth2-user-profil-hell-desktop.png` });
  // Pflichtfeld fehlt → Hinweis, nichts gespeichert.
  await def.getByRole('textbox', { name: 'Client-ID' }).fill('');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(def).toContainText('Client-ID angeben');
  expect((await api(request, 'GET', `mcp-servers/${server}`)).status).toBe(404);
  await def.getByRole('textbox', { name: 'Client-ID' }).fill('Iv1.e155');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(sd).toBeHidden();
  const s = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s.body.spec.auth).toEqual({
    method: 'oauth2-user',
    authorizationServer: { discovery: 'mcp' },
    client: { clientId: 'Iv1.e155', auth: 'client-secret', secret: { name: 'e155-gh-app', field: 'clientSecret' } },
    scopes: ['repo', 'read:org'],
  });
  await expect(page.getByTestId('mcp-table').locator('tr', { hasText: server })).toContainText('OAuth je Nutzer');

  // Felderhalt: Profil user-token und unbekannte Felder (per API) überstehen das Bearbeiten.
  const spec = structuredClone(s.body.spec);
  spec.auth.refresh = false;
  spec.authProfiles = { pat: { method: 'user-token', help: 'PAT anlegen', expiresDays: 90 } };
  const put = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server }, spec }, TOKEN, { 'If-Match': s.etag });
  expect(put.status, JSON.stringify(put.body)).toBe(200);
  await page.getByRole('button', { name: `Aktionen für ${server}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(def.getByRole('textbox', { name: 'Client-ID' })).toHaveValue('Iv1.e155');
  await def.getByRole('textbox', { name: 'Scopes' }).fill('repo');
  await sd.getByRole('button', { name: 'Speichern' }).click();
  await expect(sd).toBeHidden();
  const s2 = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s2.body.spec.auth.refresh).toBe(false);
  expect(s2.body.spec.auth.scopes).toEqual(['repo']);
  expect(s2.body.spec.authProfiles.pat).toEqual({ method: 'user-token', help: 'PAT anlegen', expiresDays: 90 });

  // 422: DCR ohne mcp.auth.allow_dynamic_registration, Rückfall auf ein Profil ohne oauth2-user.
  const bad = structuredClone(s2.body.spec);
  bad.auth.client = { registration: 'dcr' };
  const dcr = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server }, spec: bad }, TOKEN, { 'If-Match': '*' });
  expect(dcr.status, JSON.stringify(dcr.body)).toBe(422);
  expect(JSON.stringify(dcr.body)).toContain('allow_dynamic_registration');
  const fb = structuredClone(s2.body.spec);
  fb.authProfiles.m365 = {
    method: 'entra-obo',
    issuer: 'entra-e2e',
    entra: { credential: 'clientSecret', tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47', clientId: '0c2f7a51-6b3e-4d1a-9f2e-7d8c6b5a4e31', secret: { name: 'e155-gh-app', field: 'clientSecret' } },
    scopes: ['api://e2e-mcp/Mail.Read'],
    fallback: 'oauth2-user:pat',
  };
  const fbr = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server }, spec: fb }, TOKEN, { 'If-Match': '*' });
  expect(fbr.status, JSON.stringify(fbr.body)).toBe(422);
  expect(JSON.stringify(fbr.body)).toContain('erwartet oauth2-user');

  // Wirksam für …: mit Nutzer Identität je Nutzer und Zustand der Verbindung.
  const gr = await api(request, 'POST', 'mcp-grants', { metadata: { name: `e155-grant-${RUN}` }, spec: { server, subject: { level: 'organization', target: 'e155-org' } } });
  expect(gr.status, JSON.stringify(gr.body)).toBe(201);
  await page.getByTestId('tab-effective').click();
  const ef = page.getByTestId('mcp-effective-form');
  await pick(page, ef, 'Server', server);
  await ef.getByRole('combobox', { name: 'API-Key' }).fill('e155-key');
  await ef.getByRole('textbox', { name: 'Nutzer' }).fill('e155-bert');
  await page.getByTestId('mcp-effective-run').click();
  await expect(page.getByTestId('mcp-effective-auth')).toContainText('oauth2-user');
  await expect(page.getByTestId('mcp-effective-identity')).toContainText('default#user:e155-bert');
  await expect(page.getByTestId('mcp-effective-connection')).toContainText('nicht verbunden');
  // Reiter Verbindungen (globaler Admin): noch keine.
  await page.getByTestId('tab-connections').click();
  await expect(page.getByTestId('mcp-connections')).toContainText('Keine Verbindungen');

  await del(request, `mcp-grants/e155-grant-${RUN}`);
  await del(request, `mcp-servers/${server}`);
});

test('Self-Service: Verbinden per OAuth, eigenes Token, Aufruf über /mcp, Trennen, Admin-Sicht', async ({ page, request }) => {
  test.skip(!SELF || !FAKE, 'AIGW_SELF_URL/AIGW_FAKE_OAUTH_URL fehlen (run.sh startet die Self-Service-Instanz)');
  const sapi = async (method, path, body, headers = {}) => {
    const res = await request.fetch(`${SELF}/admin/api/v1/${path}`, {
      method,
      headers: { authorization: `Bearer ${TOKEN}`, ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...headers },
      data: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    return { status: res.status(), body: text ? JSON.parse(text) : null };
  };
  const make = async (path, body) => {
    const r = await sapi('POST', path, body);
    expect([201, 409], `${path}: ${JSON.stringify(r.body)}`).toContain(r.status);
    return r;
  };
  await make('organizations', { metadata: { name: 'e155-org' }, spec: {} });
  await make('users', { metadata: { name: 'e155-anna' }, spec: { displayName: 'Anna (AIGW-155)', oidcIssuer: `${FAKE}/oidc`, oidcSubject: 'e155-anna' } });
  await make('secrets', { metadata: { name: 'e155-gh-app' }, spec: { data: { clientSecret: { value: 'e155-geheim' } } } });
  await make('mcp-servers', {
    metadata: { name: 'e155gh' },
    spec: {
      url: `${FAKE}/mcp`,
      auth: { method: 'oauth2-user', client: { clientId: 'e155-client', secret: { name: 'e155-gh-app', field: 'clientSecret' } }, scopes: ['repo'] },
      authProfiles: { pat: { method: 'user-token', help: 'Persönliches Zugriffstoken mit Leserechten anlegen.' } },
    },
  });
  await make('mcp-grants', { metadata: { name: 'e155-org-gh' }, spec: { server: 'e155gh', subject: { level: 'organization', target: 'e155-org' } } });
  const key = await make('api-keys', { metadata: { name: `e155-anna-${RUN}` }, spec: { organization: 'e155-org', user: 'e155-anna' } });
  const secret = key.body.secret;
  expect(secret, JSON.stringify(key.body)).toBeTruthy();
  await page.waitForTimeout(1500);

  // Anmeldung als Nutzer ohne Rolle (Self-Service): nur „Meine Verbindungen“.
  await page.goto(`${SELF}/admin/auth/login?returnTo=${encodeURIComponent('/admin/connections')}`);
  await expect(page.locator('main h1').first()).toHaveText('Meine Verbindungen', { timeout: 15_000 });
  const nav = page.getByTestId('sidebar').getByRole('navigation').getByRole('link');
  await expect(nav).toHaveText([/Meine Verbindungen/]);
  const gh = page.locator('[data-testid="connection-card"][data-server="e155gh"][data-profile="default"]');
  await expect(gh).toContainText('nicht verbunden');

  // Verbinden: Weiterleitung zum Authorization Server und zurück.
  await gh.getByTestId('connection-connect').click();
  await expect(page.getByTestId('connections-notice')).toContainText('Verbunden mit e155gh');
  await expect(gh).toContainText('verbunden');
  await expect(gh).toContainText(FAKE);

  // Eigenes Token hinterlegen (user-token).
  const pat = page.locator('[data-testid="connection-card"][data-server="e155gh"][data-profile="pat"]');
  await pat.getByTestId('connection-token').click();
  const form = page.getByTestId('connection-token-form');
  await form.getByLabel('Token').fill('pat-e155-anna');
  await form.getByRole('button', { name: 'Speichern' }).click();
  await expect(form).toBeHidden();
  await expect(pat).toContainText('verbunden');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-meine-verbindungen-hell-desktop.png` });

  // Aufruf über /mcp mit dem Key von Anna: der Upstream erhält ihr OAuth-Token, nie den Key.
  const headers = { authorization: `Bearer ${secret}`, accept: 'application/json, text/event-stream', 'content-type': 'application/json' };
  const init = await request.post(`${SELF}/mcp/e155gh`, {
    headers,
    data: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } } },
  });
  expect(init.status()).toBe(200);
  const sid = init.headers()['mcp-session-id'];
  const call = await request.post(`${SELF}/mcp/e155gh`, {
    headers: { ...headers, 'mcp-session-id': sid, 'mcp-protocol-version': '2025-11-25' },
    data: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'whoami', arguments: {} } },
  });
  const text = await call.text();
  expect(text).toContain('Bearer at-e155-anna-');
  expect(text).not.toContain(secret);

  // Trennen → wieder „nicht verbunden“; der nächste Aufruf liefert den Verbinden-Link.
  await gh.getByTestId('connection-disconnect').click();
  await page.getByTestId('connection-disconnect-confirm').getByRole('button', { name: 'Trennen' }).click();
  await expect(gh).toContainText('nicht verbunden');
  const after = await request.post(`${SELF}/mcp/e155gh`, {
    headers: { ...headers, 'mcp-session-id': sid, 'mcp-protocol-version': '2025-11-25' },
    data: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'whoami', arguments: {} } },
  });
  const t2 = await after.text();
  expect(t2).toContain('authorization_required');
  expect(t2).toContain(`${SELF}/admin/connect/e155gh?profile=default`);

  // Admin-Sicht (Bootstrap-Token): Reiter Verbindungen mit Annas Token-Verbindung.
  const admin = await page.context().browser().newPage({ viewport: { width: 1440, height: 900 }, locale: 'de-DE' });
  await admin.addInitScript((t) => sessionStorage.setItem('aigw.adminToken', t), TOKEN);
  await admin.goto(`${SELF}/admin/mcp?theme=light`);
  await admin.getByTestId('tab-connections').click();
  const table = admin.getByTestId('mcp-connections-table');
  await expect(table).toContainText('e155-anna');
  await expect(table).toContainText('user-token');
  await admin.screenshot({ path: `${OUT}/screens/echt-mcp-verbindungen-hell-desktop.png` });
  await admin.close();
});
