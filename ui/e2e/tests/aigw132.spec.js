// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-132/136 gegen das echte `aigw serve` (run.sh: mcp.builtin.web_fetch an): Eine Tool-Richtlinie verlangt für den
// eingebauten Server `aigw` eine Freigabe. Der Agent ruft über /mcp mit Laufkennung auf → Antrag (isError, approvalId);
// die Seite „Freigaben“ zeigt Lauf, Agent, Auslöser, Tool, Argumente und SHA-256 der kanonischen Argumente (RFC 8785).
// Läuft der Lauf im Auftrag der anmeldenden Person, gibt es statt der Buttons den Vier-Augen-Hinweis. Freigeben mit
// Kommentar → identischer Aufruf wird genau einmal ausgeführt, danach entsteht ein neuer Antrag; „Erledigt“ filterbar.
// Zweiter Test: Einstufung (source/effect, Regeln je Tool-Muster) im MCP-Server-Formular, Transport builtin sichtbar.
import crypto from 'node:crypto';
import { api, clean, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
test.use({ reducedMotion: 'reduce' });

const RUN = Date.now().toString(36);
const ORG = `e132-org-${RUN}`;
const TEAM = `e132-team-${RUN}`;

async function pick(page, scope, name, option) {
  await scope.getByRole('combobox', { name, exact: true }).click();
  await page.getByRole('option', { name: option, exact: true }).click();
}

/** Minimaler MCP-Client (Streamable HTTP, JSON-Antworten) für die Datenebene. */
async function mcpSession(request, key, run) {
  const headers = { authorization: `Bearer ${key}`, 'x-aigw-run': run, accept: 'application/json', 'content-type': 'application/json', 'mcp-protocol-version': '2025-06-18' };
  const init = await request.fetch('/mcp', {
    method: 'POST',
    headers,
    data: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } } }),
  });
  expect(init.status(), await init.text()).toBe(200);
  const session = init.headers()['mcp-session-id'];
  let id = 1;
  return async (args) => {
    const r = await request.fetch('/mcp', {
      method: 'POST',
      headers: { ...headers, 'mcp-session-id': session },
      data: JSON.stringify({ jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name: 'aigw__web_fetch', arguments: args } }),
    });
    return r.json();
  };
}

async function issueRun(request, key, subject) {
  // Neue Keys gelten erst nach dem Hot Reload – bis dahin 401.
  let body;
  await expect
    .poll(async () => {
      const r = await request.fetch('/v1/runs', {
        method: 'POST',
        headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
        data: JSON.stringify({ agent: 'claude-code', subject, trigger: { kind: 'ticket', ref: `OPS-${RUN}` } }),
      });
      if (r.status() === 201) body = await r.json();
      return r.status();
    }, { timeout: 15_000 })
    .toBe(201);
  return body;
}

test('Freigaben: Antrag über /mcp, Vier-Augen-Hinweis, freigeben mit Kommentar, genau einmal ausgeführt', async ({ page, request }) => {
  // Aufbau: Team, Key, eingebauter Server aigw, Freigabe web_fetch, Richtlinie require-approval auf /mcp.
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: `e132-key-${RUN}` }, spec: { organization: ORG, team: TEAM } });
  expect(k.status).toBe(201);
  const key = k.body.secret;
  if ((await api(request, 'GET', 'mcp-servers/aigw')).status === 404) {
    expect((await api(request, 'POST', 'mcp-servers', { metadata: { name: 'aigw' }, spec: { url: 'builtin:aigw', transport: 'builtin' } })).status).toBe(201);
  }
  await ensure(request, 'mcp-grants', { metadata: { name: `e132-grant-${RUN}` }, spec: { server: 'aigw', subject: { level: 'team', target: TEAM }, tools: ['web_fetch'] } });
  await ensure(request, 'tool-policies', {
    metadata: { name: `e132-approve-${RUN}` },
    spec: { scope: { level: 'team', target: TEAM }, servers: ['aigw'], action: 'require-approval', appliesTo: ['mcp'] },
  });

  const alice = await issueRun(request, key, 'alice');
  const self = await issueRun(request, key, 'bootstrap-admin');
  const callA = await mcpSession(request, key, alice.token);
  const callB = await mcpSession(request, key, self.token);
  const argsA = { url: `https://example.invalid/${RUN}/a`, maxChars: 100 };
  const argsB = { url: `https://example.invalid/${RUN}/b` };
  // Richtlinie gilt nach dem Hot Reload.
  let first;
  await expect
    .poll(async () => {
      first = await callA(argsA);
      return first.result?._meta?.aigw?.code;
    }, { timeout: 15_000 })
    .toBe('approval_required');
  expect(first.result.isError).toBe(true);
  expect(first.result._meta.aigw.status).toBe('pending');
  expect(first.result.content[0].text).toContain('Freigabe ausstehend');
  const idA = first.result._meta.aigw.approvalId;
  // Gleiche Argumente in anderer Reihenfolge → derselbe Antrag.
  const again = await callA({ maxChars: 100, url: argsA.url });
  expect(again.result._meta.aigw.approvalId).toBe(idA);
  const b = await callB(argsB);
  const idB = b.result._meta.aigw.approvalId;
  expect(idB).toBeTruthy();
  const hashA = crypto.createHash('sha256').update(`{"maxChars":100,"url":"${argsA.url}"}`).digest('hex');

  // UI: offene Anträge.
  await useToken(page);
  await gotoReal(page, '/approvals');
  const cardA = page.getByTestId('approval-card').filter({ hasText: `${RUN}/a` });
  const cardB = page.getByTestId('approval-card').filter({ hasText: `${RUN}/b` });
  await expect(cardA.getByTestId('approval-tool')).toHaveText('aigw__web_fetch');
  await expect(cardA.getByTestId('approval-hash')).toHaveText(hashA);
  await expect(cardA.getByTestId('approval-facts')).toContainText(alice.runId);
  await expect(cardA.getByTestId('approval-facts')).toContainText('claude-code');
  await expect(cardA.getByTestId('approval-facts')).toContainText(`OPS-${RUN}`);
  await expect(cardA.getByTestId('approval-expiry')).toContainText('noch');
  // Vier-Augen-Prinzip: Lauf im Auftrag des Bootstrap-Admins → kein Button, Hinweis.
  await expect(cardB.getByTestId('approval-hint')).toContainText('Vier-Augen');
  await expect(cardB.getByTestId('approval-approve')).toHaveCount(0);
  expect((await api(request, 'POST', `approvals/${idB}/approve`, {})).status).toBe(403);
  await page.screenshot({ path: `${OUT}/screens/aigw132-freigaben-offen.png`, fullPage: true });

  // Freigeben mit Kommentar.
  await cardA.getByTestId('approval-approve').click();
  const dlg = page.getByTestId('approval-decide-form');
  await expect(dlg).toContainText(hashA);
  await dlg.getByTestId('approval-comment').fill('passt, einmalig');
  await page.getByTestId('approval-decide-form-submit').click();
  await expect(dlg).toBeHidden();
  await expect(page.getByTestId('approval-card').filter({ hasText: `${RUN}/a` })).toHaveCount(0);
  const ok = await api(request, 'GET', `approvals/${idA}`);
  expect(ok.body).toMatchObject({ status: 'approved', decidedBy: 'bootstrap-admin', comment: 'passt, einmalig' });

  // Agent wiederholt identisch → ausgeführt (web_fetch scheitert am Ziel, aber kein Antrag mehr), genau einmal.
  const exec = await callA(argsA);
  expect(exec.result?._meta?.aigw?.code, JSON.stringify(exec)).not.toBe('approval_required');
  expect((await api(request, 'GET', `approvals/${idA}`)).body.status).toBe('executed');
  const next = await callA(argsA);
  expect(next.result._meta.aigw.status).toBe('pending');
  expect(next.result._meta.aigw.approvalId).not.toBe(idA);

  // Erledigt: Filter „ausgeführt“, Detail mit Kommentar.
  await page.getByTestId('tab-approvals-done').click();
  await pick(page, page.getByTestId('approvals-done-table'), 'Zustand', 'ausgeführt');
  const row = page.getByTestId('approvals-done-table').locator('tbody tr').filter({ hasText: 'aigw__web_fetch' }).first();
  await expect(row).toContainText('ausgeführt');
  await row.click();
  const sheet = page.getByTestId('approval-sheet');
  await expect(sheet).toContainText('passt, einmalig');
  await expect(sheet).toContainText(hashA);
  await page.screenshot({ path: `${OUT}/screens/aigw132-freigaben-erledigt.png`, fullPage: true });
  await page.keyboard.press('Escape');

  // Lauf-Detail: Freigabe-Ereignisse in der Zeitleiste mit Sprung zur Freigabe.
  await gotoReal(page, `/runs/${alice.runId}`);
  const timeline = page.getByTestId('run-timeline');
  for (const kind of ['approval-requested', 'approval-decided', 'approval-executed']) {
    await expect(timeline.locator(`[data-kind="${kind}"]`).first()).toBeVisible();
  }
  await expect(timeline.locator('[data-kind="approval-decided"]').first()).toContainText('Freigegeben von bootstrap-admin');
  await timeline.locator('[data-kind="approval-executed"]').first().getByTestId('run-event-approval').click();
  await expect(page.getByTestId('approval-sheet')).toContainText('passt, einmalig');
  clean(page);
});

test('MCP-Server: Einstufung (Standard und Regeln je Tool-Muster) im Formular, Transport builtin', async ({ page, request }) => {
  const server = `e136-mcp-${RUN}`;
  await useToken(page);
  await gotoReal(page, '/mcp');
  await page.getByTestId('create-mcp-server').click();
  const dlg = page.getByTestId('mcp-server-form');
  // Transport builtin: Name/URL fest, Hinweis.
  await pick(page, dlg, 'Transport', 'eingebaut (Server aigw: web_fetch)');
  await expect(dlg.getByTestId('mcp-builtin-hint')).toBeVisible();
  await expect(dlg.getByTestId('mcp-classification-editor')).toHaveCount(0);
  await pick(page, dlg, 'Transport', 'Streamable HTTP');
  await dlg.getByRole('textbox', { name: 'Name' }).fill(server);
  await dlg.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await pick(page, dlg, 'Quelle (Standard)', 'internal – vertrauenswürdig');
  // Regel ohne Quelle/Wirkung → Fehler.
  await dlg.getByTestId('mcp-class-add-rule').click();
  await dlg.getByTestId('mcp-class-rule-tools').fill('get_*\nlist_*');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(dlg).toContainText('mindestens ein Muster und Quelle oder Wirkung');
  await pick(page, dlg.getByTestId('mcp-class-rule'), 'Wirkung', 'read – nur lesen');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(dlg).toBeHidden();
  const s = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s.body.spec.classification).toMatchObject({ source: 'internal', rules: [{ tools: ['get_*', 'list_*'], effect: 'read' }] });
  expect(s.body.spec.classification.effect ?? null).toBeNull();
  // Tabelle zeigt die Einstufung; der eingebaute Server (aus dem ersten Test) den Transport builtin.
  await page.setViewportSize({ width: 1600, height: 1000 });
  const row = page.getByTestId('mcp-table').locator('tr').filter({ hasText: server });
  await expect(row.getByTestId('mcp-classification')).toContainText('internal');
  await expect(row.getByTestId('mcp-classification')).toContainText('+1 Regel');
  // Bearbeiten lädt die Einstufung.
  await page.getByRole('button', { name: `Aktionen für ${server}` }).click();
  await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
  await expect(dlg.getByTestId('mcp-class-rule-tools')).toHaveValue('get_*\nlist_*');
  await page.screenshot({ path: `${OUT}/screens/aigw136-mcp-einstufung.png`, fullPage: true });
  await page.keyboard.press('Escape');
  await api(request, 'DELETE', `mcp-servers/${server}`, undefined, TOKEN, { 'If-Match': '*' });
  clean(page);
});
