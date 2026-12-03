// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-139 gegen das echte `aigw serve`: Läufe per POST /v1/runs (Auslöser „ticket“ → tainted), LLM-Aufruf mit
// x-aigw-run (Mock-Deployment). Seite „Läufe“ (Suche nach Auslöser-Bezug, Flags als Badges), Lauf-Detail mit
// Zeitleiste (Ereignisse aus run_event und Request-Log, Filter, Sprung zum Log-Detail, Trace-ID, Export NDJSON),
// Sperren eines Laufs (Wirkung 403 auf der Datenebene) und Not-Aus je Key. Ohne CSP-Verstöße und Konsolenfehler.
import { api, clean, ensure, expect, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e139-org';
const TEAM = 'e139-team';
const GROUP = 'e139-model';
let RUN = '';
let KEY = '';
let secret = '';
let traced = { id: '', token: '' };

async function issue(request, ref) {
  const r = await request.fetch('/v1/runs', {
    method: 'POST',
    headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' },
    data: JSON.stringify({ agent: `e139-agent-${RUN}`, subject: 'alice@example.org', trigger: { kind: 'ticket', ref } }),
  });
  return { status: r.status(), body: r.status() === 201 ? await r.json() : null };
}

function chat(request, token) {
  return request.fetch('/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json', 'x-aigw-run': token },
    data: JSON.stringify({ model: GROUP, messages: [{ role: 'user', content: 'hallo' }] }),
  });
}

test.beforeAll(async ({ request }) => {
  RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  KEY = `e139-key-${RUN}`;
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  await ensure(request, 'model-groups', { metadata: { name: GROUP }, spec: {} });
  await ensure(request, 'deployments', { metadata: { name: `${GROUP}-mock` }, spec: { modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true } });
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: KEY }, spec: { organization: ORG, team: TEAM } });
  expect(k.status).toBe(201);
  secret = k.body.secret;
  // Hot Reload des neuen Keys abwarten.
  let first = null;
  await expect
    .poll(async () => {
      first = await issue(request, `E139-${RUN}-1`);
      return first.status;
    }, { timeout: 15_000 })
    .toBe(201);
  traced = { id: first.body.runId, token: first.body.token };
  await expect.poll(async () => (await chat(request, traced.token)).status(), { timeout: 15_000 }).toBe(200);
  // Request-Log wird gepuffert geschrieben: warten, bis der LLM-Aufruf in der Zeitleiste steht.
  await expect
    .poll(async () => ((await api(request, 'GET', `runs/${traced.id}/trace?kind=llm`)).body?.items ?? []).length, { timeout: 20_000 })
    .toBe(1);
});

test('Läufe: Liste mit Suche nach Auslöser und Flags', async ({ page }) => {
  await useToken(page);
  await gotoReal(page, '/runs');
  await page.getByTestId('run-search').fill(`E139-${RUN}-*`);
  await page.getByTestId('run-search').press('Enter');
  const table = page.getByTestId('runs-table');
  await expect(table).toContainText(`E139-${RUN}-1`);
  await expect(table).toContainText(`e139-agent-${RUN}`);
  const row = table.locator('tr', { hasText: `E139-${RUN}-1` });
  await expect(row.getByTestId('run-flags')).toContainText('aktiv');
  await expect(row.getByTestId('run-flags')).toContainText('tainted');
  // Unbekannter Bezug → leerer Zustand.
  await page.getByTestId('run-search').fill(`KEINER-${RUN}`);
  await page.getByTestId('run-search').press('Enter');
  await expect(table).not.toContainText(`E139-${RUN}-1`);
  clean(page);
});

test('Lauf-Detail: Zeitleiste, Filter, Log-Sprung, Trace-ID, Export', async ({ page }) => {
  await useToken(page);
  await gotoReal(page, `/runs/${traced.id}`);
  const detail = page.getByTestId('run-detail');
  await expect(detail.locator('h1')).toHaveText(`e139-agent-${RUN}`);
  const tl = page.getByTestId('run-timeline');
  await expect(tl.locator('[data-kind="issued"]')).toHaveCount(1);
  await expect(tl.locator('[data-kind="tainted"]')).toContainText('Auslöser');
  const llm = tl.locator('[data-kind="llm"]');
  await expect(llm).toHaveCount(1);
  await expect(llm).toContainText(GROUP);
  await expect(llm).toContainText('200');
  // Filter nach Art.
  await page.getByLabel('Art').click();
  await page.getByRole('option', { name: 'LLM-Aufrufe' }).click();
  await expect(tl.locator('[data-kind="issued"]')).toHaveCount(0);
  await expect(tl.locator('[data-kind="llm"]')).toHaveCount(1);
  // Export (NDJSON, auditiert).
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByTestId('run-export').click()]);
  expect(dl.suggestedFilename()).toBe(`aigw-run-${traced.id}.ndjson`);
  // Sprung zum Log-Detail.
  await tl.locator('[data-kind="llm"]').getByTestId('run-event-log').click();
  await expect(page).toHaveURL(/\/logs\?requestId=/);
  await expect(page.getByTestId('logs-card')).toBeVisible();
  // Trace-ID = run_id ohne Bindestriche.
  await gotoReal(page, `/runs/${traced.id}?tab=overview`);
  await expect(page.getByTestId('run-trace-id')).toContainText(traced.id.replace(/-/g, ''));
  await expect(page.getByTestId('run-flag-sources')).toContainText('Auslöser');
  clean(page);
});

test('Läufe: Sperren und Not-Aus', async ({ page, request }) => {
  const a = await issue(request, `E139-${RUN}-2`);
  const b = await issue(request, `E139-${RUN}-3`);
  expect(a.status).toBe(201);
  expect(b.status).toBe(201);
  expect((await chat(request, a.body.token)).status()).toBe(200);
  await useToken(page);
  await gotoReal(page, `/runs?triggerRef=E139-${RUN}-2`);
  const table = page.getByTestId('runs-table');
  const row = table.locator('tr', { hasText: `E139-${RUN}-2` });
  await row.getByTestId('run-revoke').click();
  const dlg = page.getByTestId('run-revoke-dialog');
  await dlg.getByTestId('run-reason').fill('e2e');
  await dlg.getByTestId('confirm-action').click();
  await expect(row.getByTestId('run-flags')).toContainText('gesperrt');
  // Wirkung auf der Datenebene (Sperrliste wird je Instanz im Sekundentakt abgeglichen).
  await expect.poll(async () => (await chat(request, a.body.token)).status(), { timeout: 15_000 }).toBe(403);

  // Not-Aus je Key: sperrt den noch aktiven dritten Lauf.
  await page.getByTestId('runs-kill').click();
  const kill = page.getByTestId('runs-kill-dialog');
  await kill.getByTestId('kill-name').fill(KEY);
  await kill.getByTestId('confirm-action').click();
  await expect(kill).toBeHidden();
  const r = await api(request, 'GET', `runs/${b.body.runId}`);
  expect(r.body.status).toBe('revoked');
  const audit = await api(request, 'GET', 'audit-log?kind=run');
  expect(audit.body.items.map((e) => e.action)).toEqual(expect.arrayContaining(['revoke', 'revoke-all']));
  clean(page, { allow: [/403/] });
});
