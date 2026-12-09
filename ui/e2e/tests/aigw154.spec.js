// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-154 gegen das echte `aigw serve`: Upstream-Anmeldung der MCP-Server (Konzept 20 §5/§14, Stufe 2).
// Profile am Server (Standardprofil static, benannte Profile static/Managed Identity mit assignableTo) im Formular
// anlegen, Felderhalt beim Bearbeiten (Labels, unbekannte Profilfelder), Reiter „Bindungen“ (Team → Profil),
// „Wirksam für …“ mit Anmeldung, Rechte (Team-Admin nur zuordenbare Profile, eigene Anmeldung nur globaler Admin),
// 422 für Managed-Identity-Scopes außerhalb mcp.auth.token_targets, 409 beim Entfernen eines gebundenen Profils.
// Aufnahmen: echt-mcp-anmeldeprofile-hell-desktop.png, echt-mcp-bindungen-hell-desktop.png,
// echt-mcp-wirksam-anmeldung-hell-desktop.png.
import { api, clean, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e154-org';
const TEAM = 'e154-team';
const KEY = 'e154-key';
const PAT = 'e154-pat';
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

test.beforeAll(async ({ request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: { displayName: 'AIGW-154 Org' } });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG, displayName: 'AIGW-154 Team' } });
  await ensure(request, 'api-keys', { metadata: { name: KEY }, spec: { organization: ORG, team: TEAM } });
  await ensure(request, 'secrets', { metadata: { name: PAT }, spec: { data: { value: { value: 'e154-geheim' }, token: { value: 'e154-ci' } } } });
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
  // Erst weiter, wenn die Auswahlliste geschlossen ist (sonst schließt der nächste Klick nur sie).
  await expect(page.getByRole('listbox')).toHaveCount(0);
}

test('MCP-Anmeldung: Profile, Felderhalt, Bindungen und Wirksam für', async ({ page, request }) => {
  const server = `e154srv${RUN}`;
  const binding = `e154-bind-${RUN}`;
  await useToken(page);
  await gotoReal(page, '/mcp');

  // Server mit Standardprofil (static) und zwei benannten Profilen registrieren.
  await page.getByTestId('create-mcp-server').click();
  const sd = page.getByTestId('mcp-server-form');
  await sd.getByRole('textbox', { name: 'Name' }).fill(server);
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await pick(page, sd, 'Aktiv', 'aus');
  await pick(page, sd, 'Anmeldung', 'Anmeldeprofil (static, OAuth, Managed Identity)');
  const def = page.getByTestId('mcp-auth-default-editor');
  await pick(page, def, 'Secret', PAT);
  await page.getByTestId('mcp-add-profile').click();
  const p1 = page.getByTestId('mcp-profile').nth(0);
  await p1.getByTestId('mcp-profile-name').fill('ci');
  await pick(page, p1, 'Secret', PAT);
  await p1.getByRole('textbox', { name: 'Feld' }).fill('token');
  await p1.getByRole('textbox', { name: 'Zuordenbar an' }).fill(`team:${TEAM}`);
  await page.getByTestId('mcp-add-profile').click();
  const p2 = page.getByTestId('mcp-profile').nth(1);
  await p2.getByTestId('mcp-profile-name').fill('mi');
  await pick(page, p2, 'Verfahren', 'entra-managed-identity – Managed/Workload Identity des Gateways');
  await p2.getByRole('textbox', { name: 'Scope' }).fill('api://e2e-mcp/.default');
  await expect(p2.getByTestId('mcp-auth-ambient-hint')).toBeVisible();
  await closeToasts(page);
  // Aufnahme: die benannten Profile (ci, mi) im Formular.
  await page.getByTestId('mcp-profiles-editor').evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-anmeldeprofile-hell-desktop.png` });
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(sd).toBeHidden();
  const s = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s.body.spec.auth).toEqual({ method: 'static', secret: { name: PAT } });
  expect(s.body.spec.authProfiles).toEqual({
    ci: { method: 'static', secret: { name: PAT, field: 'token' }, assignableTo: [{ level: 'team', target: TEAM }] },
    mi: { method: 'entra-managed-identity', scope: 'api://e2e-mcp/.default' },
  });
  expect(s.body.spec.secret ?? null).toBeNull();

  // Felderhalt: Labels und ein Profilfeld, das das Formular nicht kennt (per API gesetzt), bleiben erhalten.
  const withHeader = structuredClone(s.body.spec);
  withHeader.authProfiles.ci.header = 'x-ci-token';
  const put = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server, labels: { owner: 'e154' } }, spec: withHeader }, TOKEN, { 'If-Match': s.etag });
  expect(put.status, JSON.stringify(put.body)).toBe(200);
  await page.getByRole('button', { name: `Aktionen für ${server}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(page.getByTestId('mcp-profile')).toHaveCount(2);
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp/v2');
  await sd.getByRole('button', { name: 'Speichern' }).click();
  await expect(sd).toBeHidden();
  const s2 = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s2.body.metadata.labels).toEqual({ owner: 'e154' });
  expect(s2.body.spec.url).toBe('https://mcp.example.org/mcp/v2');
  expect(s2.body.spec.authProfiles.ci).toEqual({ method: 'static', secret: { name: PAT, field: 'token' }, header: 'x-ci-token', assignableTo: [{ level: 'team', target: TEAM }] });
  await expect(page.getByTestId('mcp-table').locator('tr', { hasText: server })).toContainText('+2 Profile');

  // Bindung Team → Profil ci.
  await page.getByTestId('tab-bindings').click();
  await page.getByTestId('create-mcp-binding').click();
  const bd = page.getByTestId('mcp-binding-form');
  await bd.getByRole('textbox', { name: 'Name' }).fill(binding);
  await pick(page, bd, 'Server', server);
  await pick(page, bd, 'Für', 'Team');
  await bd.getByRole('combobox', { name: 'Team' }).fill(TEAM);
  // Option mit Hinweis „zuordenbar an …“ (Name beginnt mit Profil und Verfahren).
  await bd.getByRole('combobox', { name: 'Profil', exact: true }).click();
  await page.getByRole('option', { name: /^ci – static/ }).click();
  await page.getByTestId('mcp-binding-form-submit').click();
  await expect(bd).toBeHidden();
  const b = await api(request, 'GET', `mcp-credential-bindings/${binding}`);
  expect(b.body.spec).toEqual({ server, subject: { level: 'team', target: TEAM }, profile: 'ci' });
  const row = page.getByTestId('mcp-bindings-table').locator('tr', { hasText: binding });
  await expect(row).toContainText(`Team · ${TEAM}`);
  await expect(row).toContainText('ci');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-bindungen-hell-desktop.png` });

  // Wirksam für …: Bindung → Profil → Verfahren (mit Team-Freigabe, damit der Server freigegeben ist).
  const gr = await api(request, 'POST', 'mcp-grants', { metadata: { name: `e154-grant-${RUN}` }, spec: { server, subject: { level: 'team', target: TEAM } } });
  expect(gr.status, JSON.stringify(gr.body)).toBe(201);
  await page.getByTestId('tab-effective').click();
  const ef = page.getByTestId('mcp-effective-form');
  await pick(page, ef, 'Server', server);
  await ef.getByRole('combobox', { name: 'API-Key' }).fill(KEY);
  await page.getByTestId('mcp-effective-run').click();
  const auth = page.getByTestId('mcp-effective-auth');
  await expect(auth).toContainText(`Bindung ${binding}`);
  await expect(auth).toContainText('Profil ci');
  await expect(auth).toContainText('static');
  await expect(page.getByTestId('mcp-effective-bindings')).toContainText('gewählt');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-wirksam-anmeldung-hell-desktop.png` });

  // Ein gebundenes Profil lässt sich nicht entfernen (409).
  const s3 = await api(request, 'GET', `mcp-servers/${server}`);
  const without = structuredClone(s3.body.spec);
  delete without.authProfiles.ci;
  const conflict = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: s3.body.metadata, spec: without }, TOKEN, { 'If-Match': s3.etag });
  expect(conflict.status, JSON.stringify(conflict.body)).toBe(409);
  expect(JSON.stringify(conflict.body)).toContain(binding);

  await del(request, `mcp-credential-bindings/${binding}`);
  await del(request, `mcp-grants/e154-grant-${RUN}`);
  await del(request, `mcp-servers/${server}`);
  clean(page);
});

test('MCP-Anmeldung: Rechte der Bindungen und Token-Ziele', async ({ request }) => {
  const server = `e154srv2${RUN}`;
  const base = { url: 'https://mcp.example.org/mcp', enabled: false };
  // E47: Managed Identity nur mit Scope aus mcp.auth.token_targets (run.sh: api://e2e-mcp/ → mcp.example.org).
  const arm = await api(request, 'POST', 'mcp-servers', { metadata: { name: server }, spec: { ...base, auth: { method: 'entra-managed-identity', scope: 'https://management.azure.com/.default' } } });
  expect(arm.status, JSON.stringify(arm.body)).toBe(422);
  expect(JSON.stringify(arm.body)).toContain('token_targets');
  const ok = await api(request, 'POST', 'mcp-servers', {
    metadata: { name: server },
    spec: { ...base, authProfiles: { ci: { method: 'static', secret: { name: PAT }, assignableTo: [{ level: 'team', target: TEAM }] }, other: { method: 'static', secret: { name: PAT }, assignableTo: [{ level: 'organization', target: ORG }] } } },
  });
  expect(ok.status, JSON.stringify(ok.body)).toBe(201);
  // Fehlendes Secret-Feld → 422.
  const badField = await api(request, 'POST', 'mcp-credential-bindings', { metadata: { name: `e154-x-${RUN}` }, spec: { server, subject: { level: 'team', target: TEAM }, auth: { method: 'static', secret: { name: PAT, field: 'fehlt' } } } });
  expect(badField.status, JSON.stringify(badField.body)).toBe(422);

  const ak = await api(request, 'POST', 'admin-api-keys', { name: `e154-ta-${RUN}`, roles: [{ role: 'team-admin', organization: ORG, team: TEAM }] });
  expect(ak.status, JSON.stringify(ak.body)).toBe(201);
  const ta = ak.body.secret;
  const spec = (profile) => ({ server, subject: { level: 'team', target: TEAM }, profile });
  // Team-Admin: zuordenbares Profil ja, nicht zuordenbares nein, eigene Anmeldung nein.
  expect((await api(request, 'POST', 'mcp-credential-bindings', { metadata: { name: `e154-o-${RUN}` }, spec: spec('other') }, ta)).status).toBe(403);
  const inline = { server, subject: { level: 'team', target: TEAM }, auth: { method: 'static', secret: { name: PAT } } };
  expect((await api(request, 'POST', 'mcp-credential-bindings', { metadata: { name: `e154-i-${RUN}` }, spec: inline }, ta)).status).toBe(403);
  const mine = await api(request, 'POST', 'mcp-credential-bindings', { metadata: { name: `e154-c-${RUN}` }, spec: spec('ci') }, ta);
  expect(mine.status, JSON.stringify(mine.body)).toBe(201);
  // Je (Server, Ebene, Ziel) nur eine Bindung.
  expect((await api(request, 'POST', 'mcp-credential-bindings', { metadata: { name: `e154-d-${RUN}` }, spec: spec('ci') })).status).toBe(409);

  await del(request, `mcp-credential-bindings/e154-c-${RUN}`);
  await del(request, `mcp-servers/${server}`);
  await del(request, `admin-api-keys/e154-ta-${RUN}`);
});
