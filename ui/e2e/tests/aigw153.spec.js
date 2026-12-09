// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-153 gegen das echte `aigw serve`: MCP-Freigaben auf den Ebenen global/Organisation/Team/Key mit Modus
// allow (erteilt) bzw. limit (Obergrenze), E37. Anlegen und Bearbeiten im Formular (Felderhalt: Labels,
// requireRun, Modus), Herkunft und Filter in der Tabelle, Reiter „Wirksam für …“ mit Begründung je Tool.
// Aufnahmen: echt-mcp-freigaben-ebenen-hell-desktop.png, echt-mcp-wirksam-hell-desktop.png.
import { api, clean, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e153-org';
const TEAM = 'e153-team';
const KEY = 'e153-key';
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

test.beforeAll(async ({ request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: { displayName: 'AIGW-153 Org' } });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG, displayName: 'AIGW-153 Team' } });
  await ensure(request, 'api-keys', { metadata: { name: KEY }, spec: { organization: ORG, team: TEAM } });
});

/** Benachrichtigungen schließen (sauberere Aufnahmen). */
async function closeToasts(page) {
  const close = page.getByRole('button', { name: 'Benachrichtigung schließen' });
  while ((await close.count()) > 0) await close.first().click({ timeout: 2000 }).catch(() => {});
}

async function pick(page, scope, name, option) {
  await scope.getByRole('combobox', { name, exact: true }).click();
  await page.getByRole('option', { name: option, exact: true }).click();
}

test('MCP-Freigaben: Ebenen und Modus anlegen, bearbeiten, Herkunft, Filter und Wirksam für', async ({ page, request }) => {
  const server = `e153srv${RUN}`;
  const gTeam = `e153-team-${RUN}`;
  const gCeil = `e153-ceiling-${RUN}`;
  const gAll = `e153-everyone-${RUN}`;
  await ensure(request, 'mcp-servers', { metadata: { name: server }, spec: { url: 'https://mcp.example.org/mcp', enabled: false } });
  // Bestand: Team-Freigabe (alle Tools) wie vor AIGW-153.
  const t = await api(request, 'POST', 'mcp-grants', { metadata: { name: gTeam }, spec: { server, subject: { level: 'team', target: TEAM } } });
  expect(t.status, JSON.stringify(t.body)).toBe(201);

  await useToken(page);
  await gotoReal(page, '/mcp');
  await page.getByTestId('tab-grants').click();

  // Obergrenze für die Organisation (nur globaler Admin – hier Bootstrap-Token).
  await page.getByTestId('create-mcp-grant').click();
  const gd = page.getByTestId('mcp-grant-form');
  await gd.getByRole('textbox', { name: 'Name' }).fill(gCeil);
  await pick(page, gd, 'Server', server);
  await pick(page, gd, 'Für', 'Organisation');
  await pick(page, gd, 'Modus', 'Obergrenze (limit) – begrenzt diese Ebene und alles darunter');
  await gd.getByRole('combobox', { name: 'Organisation' }).fill(ORG);
  await gd.getByRole('textbox', { name: 'Tools' }).fill('get_*\nsearch_*');
  await page.getByTestId('mcp-grant-form-submit').click();
  await expect(gd).toBeHidden();
  const c = await api(request, 'GET', `mcp-grants/${gCeil}`);
  expect(c.body.spec).toMatchObject({ server, subject: { level: 'organization', target: ORG }, mode: 'limit', tools: ['get_*', 'search_*'] });

  // Globale Freigabe (ohne Ziel), mit Laufkennungspflicht.
  await page.getByTestId('create-mcp-grant').click();
  await gd.getByRole('textbox', { name: 'Name' }).fill(gAll);
  await pick(page, gd, 'Server', server);
  await pick(page, gd, 'Für', 'Global (alle Keys)');
  await expect(gd.getByRole('combobox', { name: 'Organisation' })).toHaveCount(0);
  await gd.getByRole('textbox', { name: 'Tools' }).fill('search_*\n!search_secret*');
  await pick(page, gd, 'Laufkennung', 'Pflicht (requireRun)');
  await page.getByTestId('mcp-grant-form-submit').click();
  await expect(gd).toBeHidden();
  const g = await api(request, 'GET', `mcp-grants/${gAll}`);
  expect(g.body.spec).toEqual({ server, subject: { level: 'global' }, tools: ['search_*', '!search_secret*'], requireRun: true });

  // Herkunft in der Tabelle: Ebene · Ziel und Kennzeichen erteilt/Obergrenze.
  const table = page.getByTestId('mcp-grants-table');
  await expect(table.locator('tr', { hasText: gCeil })).toContainText(`Organisation · ${ORG}`);
  await expect(table.locator('tr', { hasText: gCeil })).toContainText('Obergrenze');
  await expect(table.locator('tr', { hasText: gAll })).toContainText('Global');
  await expect(table.locator('tr', { hasText: gAll })).toContainText('erteilt');
  await expect(table.locator('tr', { hasText: gTeam })).toContainText(`Team · ${TEAM}`);
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-freigaben-ebenen-hell-desktop.png` });

  // Filter: nur Obergrenzen, dann nur Ebene Global.
  await pick(page, page, 'Modus', 'Obergrenze');
  await expect(table).toContainText(gCeil);
  await expect(table).not.toContainText(gAll);
  await pick(page, page, 'Modus', 'Alle Modi');
  await pick(page, page, 'Ebene', 'Global');
  await expect(table).toContainText(gAll);
  await expect(table).not.toContainText(gCeil);
  await pick(page, page, 'Ebene', 'Alle Ebenen');
  await expect(table).toContainText(gTeam);

  // Bearbeiten: Labels (nicht im Formular), requireRun und Ebene bleiben erhalten.
  const lab = await api(request, 'PUT', `mcp-grants/${gAll}`, { metadata: { name: gAll, labels: { owner: 'e153' } }, spec: g.body.spec }, TOKEN, { 'If-Match': g.etag });
  expect(lab.status, JSON.stringify(lab.body)).toBe(200);
  await page.getByRole('button', { name: `Aktionen für ${gAll}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(gd.getByRole('combobox', { name: 'Für', exact: true })).toContainText('Global');
  await expect(gd.getByRole('combobox', { name: 'Laufkennung', exact: true })).toContainText('Pflicht');
  await gd.getByRole('textbox', { name: 'Tools' }).fill('search_*');
  await gd.getByRole('button', { name: 'Speichern' }).click();
  await expect(gd).toBeHidden();
  const g2 = await api(request, 'GET', `mcp-grants/${gAll}`);
  expect(g2.body.metadata.labels).toEqual({ owner: 'e153' });
  expect(g2.body.spec).toEqual({ server, subject: { level: 'global' }, tools: ['search_*'], requireRun: true });
  // Obergrenze ohne Änderung speichern: Modus bleibt limit.
  await page.getByRole('button', { name: `Aktionen für ${gCeil}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(gd.getByRole('combobox', { name: 'Modus', exact: true })).toContainText('Obergrenze');
  await expect(gd.getByRole('combobox', { name: 'Organisation' })).toHaveValue(ORG);
  await gd.getByRole('button', { name: 'Speichern' }).click();
  await expect(gd).toBeHidden();
  expect((await api(request, 'GET', `mcp-grants/${gCeil}`)).body.spec.mode).toBe('limit');

  // Wirksam für …: Herkunft je Freigabe und Entscheidung je Tool.
  await page.getByTestId('tab-effective').click();
  const ef = page.getByTestId('mcp-effective-form');
  await pick(page, ef, 'Server', server);
  await ef.getByRole('combobox', { name: 'API-Key' }).fill(KEY);
  await ef.getByRole('textbox', { name: 'Tools prüfen' }).fill('search_code, get_issue, create_issue, search_secret_x');
  await page.getByTestId('mcp-effective-run').click();
  const res = page.getByTestId('mcp-effective-result');
  await expect(res).toContainText('Server freigegeben');
  await expect(res).toContainText('nur mit Laufkennung');
  const grants = page.getByTestId('mcp-effective-grants');
  await expect(grants.locator('tr', { hasText: gAll })).toContainText('erteilt');
  await expect(grants.locator('tr', { hasText: gCeil })).toContainText('Obergrenze');
  await expect(grants.locator('tr', { hasText: gTeam })).toContainText('erteilt');
  const tools = page.getByTestId('mcp-effective-tools');
  await expect(tools.locator('li', { hasText: 'search_code' })).toContainText('erlaubt');
  await expect(tools.locator('li', { hasText: 'get_issue' })).toContainText(`erteilt durch ${gTeam}`);
  await expect(tools.locator('li', { hasText: 'create_issue' })).toContainText('nicht erlaubt');
  await expect(tools.locator('li', { hasText: 'create_issue' })).toContainText('Obergrenze Organisation');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-wirksam-hell-desktop.png` });

  for (const n of [gAll, gCeil, gTeam]) await del(request, `mcp-grants/${n}`);
  await del(request, `mcp-servers/${server}`);
  clean(page);
});

test('MCP-Freigaben: Organisations-Grenze ohne globale Rolle verboten, Freigabe außerhalb meldet Hinweis', async ({ request }) => {
  const server = `e153srv2${RUN}`;
  await ensure(request, 'mcp-servers', { metadata: { name: server }, spec: { url: 'https://mcp.example.org/mcp', enabled: false } });
  const ak = await api(request, 'POST', 'admin-api-keys', { name: `e153-oa-${RUN}`, roles: [{ role: 'org-admin', organization: ORG }] });
  expect(ak.status, JSON.stringify(ak.body)).toBe(201);
  const oa = ak.body.secret;
  const lim = { metadata: { name: `e153-l-${RUN}` }, spec: { server, subject: { level: 'organization', target: ORG }, mode: 'limit', tools: ['get_*'] } };
  expect((await api(request, 'POST', 'mcp-grants', lim, oa)).status).toBe(403);
  expect((await api(request, 'POST', 'mcp-grants', lim)).status).toBe(201);
  const allow = { metadata: { name: `e153-a-${RUN}` }, spec: { server, subject: { level: 'organization', target: ORG }, tools: ['create_issue'] } };
  const r = await api(request, 'POST', 'mcp-grants', allow, oa);
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  expect(r.body.warnings?.join(' ')).toContain('Obergrenze');
  await del(request, `mcp-grants/e153-a-${RUN}`);
  await del(request, `mcp-grants/e153-l-${RUN}`);
  await del(request, `mcp-servers/${server}`);
  await del(request, `admin-api-keys/e153-oa-${RUN}`);
});
