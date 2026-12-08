// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-143 gegen das echte `aigw serve`: Phase-16-Felder in der Admin-UI.
// - Regression: Bearbeiten einer Tool-Richtlinie mit `when`/`appliesTo` verliert die Bedingungen nicht.
// - Tool-Richtlinie mit Bedingungen im Formular anlegen, Anzeige als Abzeichen.
// - Plugin-Bindung mit `spec.mcp` (Server-/Tool-Muster) anlegen und bearbeiten.
// - MCP-Freigabe: `requireRun` bleibt beim Bearbeiten erhalten bzw. ist schaltbar.
// - Config-Export: Tool-Richtlinien auswählbar.
// - Läufe: „Laufkennung ausstellen“ – Kennung einmal sichtbar, gültig auf der Datenebene, danach nicht mehr im DOM.
// Ohne CSP-Verstöße und Konsolenfehler.
import { api, clean, ensure, expect, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e143-org';
const TEAM = 'e143-team';
const GROUP = 'e143-model';
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

async function pick(page, scope, name, option) {
  await scope.getByRole('combobox', { name, exact: true }).click();
  await page.getByRole('option', { name: option, exact: true }).click();
}

test.beforeAll(async ({ request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  await ensure(request, 'model-groups', { metadata: { name: GROUP }, spec: {} });
  await ensure(request, 'deployments', { metadata: { name: `${GROUP}-mock` }, spec: { modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true } });
});

test('Tool-Richtlinie bearbeiten: when/appliesTo bleiben erhalten (Regression)', async ({ page, request }) => {
  const name = `e143-keep-${RUN}`;
  const when = { runTainted: true, effect: ['write', 'egress'], source: ['untrusted'] };
  const c = await api(request, 'POST', 'tool-policies', {
    metadata: { name },
    spec: { scope: { level: 'team', target: TEAM }, action: 'require-approval', servers: ['github'], appliesTo: ['mcp'], when },
  });
  expect(c.status, JSON.stringify(c.body)).toBe(201);
  await useToken(page);
  await gotoReal(page, '/tools');
  await page.getByTestId('tab-policies').click();
  const row = page.getByTestId('tool-policies-table').locator('tr', { hasText: name });
  await expect(row.getByTestId('policy-when').first()).toContainText('Lauf tainted');
  await expect(row).toContainText('Wirkung write|egress');
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${name}`) }).click();
  await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
  const form = page.getByTestId('tool-policy-form');
  // Formular zeigt die geladenen Bedingungen.
  await expect(form.getByRole('combobox', { name: 'Lauf tainted', exact: true })).toContainText('ja');
  await expect(form.getByTestId('when-effect-write')).toHaveAttribute('data-state', 'checked');
  await expect(form.getByTestId('applies-mcp')).toHaveAttribute('data-state', 'checked');
  // Nur die Beschreibung ändern und speichern.
  await form.getByLabel('Beschreibung').fill('nur Beschreibung geändert');
  await form.getByRole('button', { name: 'Speichern' }).click();
  await expect(form).toBeHidden();
  const r = await api(request, 'GET', `tool-policies/${name}`);
  expect(r.body.spec.description).toBe('nur Beschreibung geändert');
  expect(r.body.spec.when).toMatchObject(when);
  expect(r.body.spec.appliesTo).toEqual(['mcp']);
  expect(r.body.spec.servers).toEqual(['github']);
  await del(request, `tool-policies/${name}`);
  clean(page);
});

test('Tool-Richtlinie mit Bedingungen im Formular anlegen', async ({ page, request }) => {
  const name = `e143-new-${RUN}`;
  await useToken(page);
  await gotoReal(page, '/tools');
  await page.getByTestId('tab-policies').click();
  await page.getByTestId('create-tool-policy').click();
  const form = page.getByTestId('tool-policy-form');
  await form.getByLabel('Name').fill(name);
  await pick(page, form, 'Aktion', 'sperren – ablehnen (block-reject)');
  await form.getByLabel('Herkunft (MCP-Server)').fill('crm');
  await pick(page, form, 'Laufkennung', 'nur Aufrufe ohne Laufkennung');
  await pick(page, form, 'Lauf sensitive', 'nein');
  await form.getByTestId('when-source-sensitive').click();
  await form.getByTestId('applies-mcp').click();
  await form.getByRole('button', { name: 'Anlegen' }).click();
  await expect(form).toBeHidden();
  const r = await api(request, 'GET', `tool-policies/${name}`);
  expect(r.status).toBe(200);
  expect(r.body.spec.when).toMatchObject({ requireRun: true, runSensitive: false, source: ['sensitive'] });
  expect(r.body.spec.when.runTainted ?? null).toBeNull();
  expect(r.body.spec.appliesTo).toEqual(['mcp']);
  const row = page.getByTestId('tool-policies-table').locator('tr', { hasText: name });
  await expect(row).toContainText('ohne Laufkennung');
  await expect(row).toContainText('Lauf nicht sensitive');
  // Bedingungen wieder entfernen → when entfällt.
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${name}`) }).click();
  await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
  await pick(page, form, 'Laufkennung', 'egal');
  await pick(page, form, 'Lauf sensitive', 'egal');
  await form.getByTestId('when-source-sensitive').click();
  await form.getByTestId('applies-mcp').click();
  await form.getByRole('button', { name: 'Speichern' }).click();
  await expect(form).toBeHidden();
  const r2 = await api(request, 'GET', `tool-policies/${name}`);
  expect(r2.body.spec.when ?? null).toBeNull();
  expect(r2.body.spec.appliesTo ?? []).toEqual([]);
  await del(request, `tool-policies/${name}`);
  clean(page);
});

test('Plugin-Bindung für Tool-Aufrufe (spec.mcp) anlegen und bearbeiten', async ({ page, request }) => {
  const name = `e143-mcp-${RUN}`;
  await useToken(page);
  await gotoReal(page, '/guardrails');
  await page.getByTestId('create-binding').click();
  const dlg = page.getByTestId('binding-form');
  await dlg.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
  await pick(page, dlg, 'Anwendungsbereich', 'Tool-Aufrufe über /mcp (Argumente und Ergebnisse)');
  await dlg.getByTestId('binding-mcp-servers').fill('crm\n!crm-test');
  await dlg.getByTestId('binding-mcp-tools').fill('get_*');
  await page.getByTestId('binding-form-submit').click();
  await expect(dlg).toBeHidden();
  const b = await api(request, 'GET', `plugin-bindings/${name}`);
  expect(b.status, JSON.stringify(b.body)).toBe(200);
  expect(b.body.spec.mcp).toEqual({ servers: ['crm', '!crm-test'], tools: ['get_*'] });
  // Bearbeiten ohne Änderung an mcp: bleibt erhalten; Tabelle zeigt das Abzeichen.
  await gotoReal(page, '/guardrails');
  const row = page.locator('tr', { hasText: name });
  await expect(row.getByTestId('binding-mcp')).toContainText('crm');
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${name}`) }).click();
  await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
  await expect(dlg.getByTestId('binding-mcp-tools')).toHaveValue('get_*');
  await dlg.getByLabel('Reihenfolge').fill('7');
  await page.getByTestId('binding-form-submit').click();
  await expect(dlg).toBeHidden();
  const b2 = await api(request, 'GET', `plugin-bindings/${name}`);
  expect(b2.body.spec.order).toBe(7);
  expect(b2.body.spec.mcp).toEqual({ servers: ['crm', '!crm-test'], tools: ['get_*'] });
  await del(request, `plugin-bindings/${name}`);
  clean(page);
});

test('MCP-Freigabe: requireRun bleibt beim Bearbeiten erhalten', async ({ page, request }) => {
  const server = `e143srv${RUN}`;
  const grant = `e143-grant-${RUN}`;
  await ensure(request, 'mcp-servers', { metadata: { name: server }, spec: { url: 'https://mcp.example.org/mcp', enabled: false } });
  const g = await api(request, 'POST', 'mcp-grants', { metadata: { name: grant }, spec: { server, subject: { level: 'team', target: TEAM }, requireRun: true } });
  expect(g.status, JSON.stringify(g.body)).toBe(201);
  await useToken(page);
  await gotoReal(page, '/mcp');
  await page.getByTestId('tab-grants').click();
  const row = page.getByTestId('mcp-grants-table').locator('tr', { hasText: grant });
  await expect(row).toContainText('nur mit Laufkennung');
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${grant}`) }).click();
  await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
  const form = page.getByTestId('mcp-grant-form');
  await expect(form.getByRole('combobox', { name: 'Laufkennung', exact: true })).toContainText('Pflicht');
  await form.getByLabel('Tools').fill('search_*');
  await form.getByRole('button', { name: 'Speichern' }).click();
  await expect(form).toBeHidden();
  const r = await api(request, 'GET', `mcp-grants/${grant}`);
  expect(r.body.spec.requireRun).toBe(true);
  expect(r.body.spec.tools).toEqual(['search_*']);
  await del(request, `mcp-grants/${grant}`);
  await del(request, `mcp-servers/${server}`);
  clean(page);
});

test('Config-Export: Tool-Richtlinien auswählbar', async ({ page, request }) => {
  const name = `e143-exp-${RUN}`;
  await ensure(request, 'tool-policies', { metadata: { name }, spec: { scope: { level: 'global' }, action: 'block-reject', servers: ['crm'], when: { requireRun: true } } });
  await useToken(page);
  await gotoReal(page, '/config?kinds=ToolPolicy');
  await expect(page.locator('[data-kind="ToolPolicy"]')).toHaveAttribute('data-state', 'checked');
  const r = await request.fetch('/admin/api/v1/config:export?kinds=ToolPolicy', { headers: { authorization: `Bearer ${TOKEN}` } });
  const yaml = await r.text();
  expect(yaml).toContain(name);
  expect(yaml).toContain('requireRun: true');
  await del(request, `tool-policies/${name}`);
  clean(page);
});

test('Läufe: Laufkennung ausstellen – einmal sichtbar, auf der Datenebene gültig', async ({ page, request }) => {
  const key = `e143-key-${RUN}`;
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: key }, spec: { organization: ORG, team: TEAM } });
  expect(k.status).toBe(201);
  const secret = k.body.secret;
  await useToken(page);
  await gotoReal(page, '/runs');
  await page.getByTestId('runs-issue').click();
  const form = page.getByTestId('run-issue-form');
  // Optionale Felder: Label „Team (optional)“.
  await form.getByRole('combobox', { name: /^Team/ }).click();
  await page.getByRole('option', { name: TEAM, exact: true }).click();
  await form.getByRole('combobox', { name: 'API-Key', exact: true }).click();
  await page.getByRole('option', { name: new RegExp(key) }).click();
  await form.getByLabel('Agent').fill(`e143-agent-${RUN}`);
  await form.getByLabel('Subjekt').fill('alice@example.org');
  await pick(page, form, 'Auslöser', 'Ticket');
  await form.getByLabel('Bezug').fill(`E143-${RUN}`);
  await pick(page, form, 'Gültigkeit', '1 Stunde');
  await page.getByTestId('run-issue-form-submit').click();
  const value = page.getByTestId('secret-value');
  await expect(value).toContainText('aigwr1.');
  const token = (await value.textContent()).trim();
  await expect(page.getByTestId('key-created-dialog')).toContainText('startet tainted');
  await page.getByTestId('key-created-dialog').getByRole('checkbox').click();
  await page.getByTestId('key-done').click();
  await expect(page.getByTestId('key-created-dialog')).toBeHidden();
  expect(await page.content()).not.toContain(token);
  // Lauf in der Liste, Audit-Eintrag ohne Kennung.
  await expect(page.getByTestId('runs-table')).toContainText(`E143-${RUN}`);
  const runs = await api(request, 'GET', `runs?triggerRef=E143-${RUN}`);
  expect(runs.body.items[0].tainted).toBe(true);
  expect(runs.body.items[0].apiKey).toBe(key);
  const audit = await api(request, 'GET', 'audit-log?kind=run');
  const entry = audit.body.items.find((e) => e.action === 'issue' && e.objectName === key);
  expect(entry).toBeTruthy();
  expect(JSON.stringify(entry)).not.toContain(token);
  // Die Kennung gilt zusammen mit dem Key auf der Datenebene; eine veränderte Kennung nicht.
  const chat = (run) =>
    request.fetch('/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json', 'x-aigw-run': run },
      data: JSON.stringify({ model: GROUP, messages: [{ role: 'user', content: 'hallo' }] }),
    });
  await expect.poll(async () => (await chat(token)).status(), { timeout: 15_000 }).toBe(200);
  expect((await chat(`${token}x`)).status()).toBe(403);
  const trace = await api(request, 'GET', `runs/${runs.body.items[0].id}`);
  expect(trace.body.agent).toBe(`e143-agent-${RUN}`);
  await page.reload();
  await expect(page.getByTestId('runs-table')).toBeVisible();
  expect(await page.content()).not.toContain(token);
  clean(page);
});
