// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-156 gegen das echte `aigw serve`: Verfahren entra-obo (Konzept 20 §5.3/§6/§14, Stufe 3).
// Profil im Server-Formular anlegen (Aussteller aus auth.jwt.issuers, Gateway-App, delegierte Scopes), Felderhalt
// beim Bearbeiten (fallback/Labels per API), 422 für Scopes außerhalb mcp.auth.token_targets und für den Rückfall
// oauth2-user (Stufe 4), „Wirksam für …“ ohne Nutzer (obo_token_required) und mit Nutzer (Identität je Nutzer).
// Aufnahmen: echt-mcp-obo-profil-hell-desktop.png, echt-mcp-wirksam-obo-hell-desktop.png.
import { api, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e156-org';
const TEAM = 'e156-team';
const KEY = 'e156-key';
const APP = 'e156-gateway-app';
const USER = 'e156-anna';
const TID = '72f988bf-86f1-41af-91ab-2d7cd011db47';
const GW = '0c2f7a51-6b3e-4d1a-9f2e-7d8c6b5a4e31';
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

test.beforeAll(async ({ request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: { displayName: 'AIGW-156 Org' } });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG, displayName: 'AIGW-156 Team' } });
  await ensure(request, 'api-keys', { metadata: { name: KEY }, spec: { organization: ORG, team: TEAM } });
  await ensure(request, 'secrets', { metadata: { name: APP }, spec: { data: { value: { value: 'e156-geheim' } } } });
  await ensure(request, 'users', { metadata: { name: USER }, spec: { displayName: 'Anna (AIGW-156)' } });
});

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

test('MCP-Anmeldung entra-obo: Profilformular, Felderhalt und Wirksam für Nutzer', async ({ page, request }) => {
  const server = `e156srv${RUN}`;
  await useToken(page);
  await gotoReal(page, '/mcp');

  await page.getByTestId('create-mcp-server').click();
  const sd = page.getByTestId('mcp-server-form');
  await sd.getByRole('textbox', { name: 'Name' }).fill(server);
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await pick(page, sd, 'Aktiv', 'aus');
  await pick(page, sd, 'Anmeldung', 'Anmeldeprofil (static, OAuth, Managed Identity)');
  const def = page.getByTestId('mcp-auth-default-editor');
  await pick(page, def, 'Verfahren', 'entra-obo – je Nutzer per Entra On-Behalf-Of');
  await expect(def.getByTestId('mcp-auth-obo-hint')).toBeVisible();
  await def.getByRole('textbox', { name: 'Aussteller' }).fill('entra-e2e');
  await def.getByRole('textbox', { name: 'Tenant-ID' }).fill(TID);
  await def.getByRole('textbox', { name: 'Client-ID der Gateway-App' }).fill(GW);
  await pick(page, def, 'Secret (Client-Secret)', APP);
  await def.getByRole('textbox', { name: 'Delegierte Scopes' }).fill('api://e2e-mcp/Mail.Read\napi://e2e-mcp/Calendars.Read');
  await closeToasts(page);
  // Aufnahme: das OBO-Profilformular.
  await def.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-obo-profil-hell-desktop.png` });
  // Pflichtfeld fehlt → Hinweis im Formular, nichts gespeichert.
  await def.getByRole('textbox', { name: 'Aussteller' }).fill('');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(def).toContainText('Aussteller aus auth.jwt.issuers angeben');
  expect((await api(request, 'GET', `mcp-servers/${server}`)).status).toBe(404);
  await def.getByRole('textbox', { name: 'Aussteller' }).fill('entra-e2e');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(sd).toBeHidden();
  const s = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s.body.spec.auth).toEqual({
    method: 'entra-obo',
    issuer: 'entra-e2e',
    entra: { credential: 'clientSecret', tenantId: TID, clientId: GW, secret: { name: APP } },
    scopes: ['api://e2e-mcp/Mail.Read', 'api://e2e-mcp/Calendars.Read'],
  });
  await expect(page.getByTestId('mcp-table').locator('tr', { hasText: server })).toContainText('Entra OBO je Nutzer');

  // Felderhalt: fallback, audiences und Labels (per API gesetzt) überstehen das Bearbeiten im Formular.
  const spec = structuredClone(s.body.spec);
  spec.auth.fallback = 'none';
  spec.auth.audiences = ['api://ai-gw-e2e'];
  const put = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server, labels: { owner: 'e156' } }, spec }, TOKEN, { 'If-Match': s.etag });
  expect(put.status, JSON.stringify(put.body)).toBe(200);
  await page.getByRole('button', { name: `Aktionen für ${server}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(def.getByRole('textbox', { name: 'Aussteller' })).toHaveValue('entra-e2e');
  await def.getByRole('textbox', { name: 'Delegierte Scopes' }).fill('api://e2e-mcp/Mail.Read');
  await sd.getByRole('button', { name: 'Speichern' }).click();
  await expect(sd).toBeHidden();
  const s2 = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s2.body.metadata.labels).toEqual({ owner: 'e156' });
  expect(s2.body.spec.auth.fallback).toBe('none');
  expect(s2.body.spec.auth.audiences).toEqual(['api://ai-gw-e2e']);
  expect(s2.body.spec.auth.scopes).toEqual(['api://e2e-mcp/Mail.Read']);

  // Wirksam für …: ohne Nutzer reicht der API-Key nicht, mit Nutzer Identität je Nutzer.
  const gr = await api(request, 'POST', 'mcp-grants', { metadata: { name: `e156-grant-${RUN}` }, spec: { server, subject: { level: 'team', target: TEAM } } });
  expect(gr.status, JSON.stringify(gr.body)).toBe(201);
  await page.getByTestId('tab-effective').click();
  const ef = page.getByTestId('mcp-effective-form');
  await pick(page, ef, 'Server', server);
  await ef.getByRole('combobox', { name: 'API-Key' }).fill(KEY);
  await page.getByTestId('mcp-effective-run').click();
  const auth = page.getByTestId('mcp-effective-auth');
  await expect(auth).toContainText('entra-obo');
  await expect(auth).toContainText('obo_token_required');
  await ef.getByRole('textbox', { name: 'Nutzer' }).fill(USER);
  await page.getByTestId('mcp-effective-run').click();
  await expect(auth).toContainText(`je Nutzer · ${USER}`);
  await expect(page.getByTestId('mcp-effective-identity')).toContainText(`default#obo:${USER}`);
  await expect(auth).not.toContainText('obo_token_required');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-wirksam-obo-hell-desktop.png` });

  await del(request, `mcp-grants/e156-grant-${RUN}`);
  await del(request, `mcp-servers/${server}`);
});

test('MCP-Anmeldung entra-obo: Token-Ziele und Rückfall (422)', async ({ request }) => {
  const server = `e156srv2${RUN}`;
  const auth = (patch) => ({
    method: 'entra-obo',
    issuer: 'entra-e2e',
    entra: { credential: 'clientSecret', tenantId: TID, clientId: GW, secret: { name: APP } },
    scopes: ['api://e2e-mcp/Mail.Read'],
    ...patch,
  });
  const post = (a) => api(request, 'POST', 'mcp-servers', { metadata: { name: server }, spec: { url: 'https://mcp.example.org/mcp', enabled: false, auth: a } });
  // E47: Graph-Token des Nutzers nur für Hosts aus mcp.auth.token_targets.
  const graph = await post(auth({ scopes: ['https://graph.microsoft.com/Mail.Read'] }));
  expect(graph.status, JSON.stringify(graph.body)).toBe(422);
  expect(JSON.stringify(graph.body)).toContain('token_targets');
  const fb = await post(auth({ fallback: 'oauth2-user:graph' }));
  expect(fb.status, JSON.stringify(fb.body)).toBe(422);
  expect(JSON.stringify(fb.body)).toContain('kein Profil');
  const ok = await post(auth({}));
  expect(ok.status, JSON.stringify(ok.body)).toBe(201);
  expect(JSON.stringify(ok.body)).not.toContain('e156-geheim');
  await del(request, `mcp-servers/${server}`);
});
