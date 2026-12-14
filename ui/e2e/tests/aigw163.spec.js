// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-163 gegen das echte `aigw serve`: LLM-Aufrufe ohne Laufkennung landen in einem automatischen Lauf je
// Gesprächskennung (Header x-aigw-session). Liste mit Filter „Herkunft“, Badge „auto“, kein „Sperren“, Detail mit
// Herkunft und Zeitleiste, die sich live aktualisiert; Sperren über die API → 409. Ohne CSP-Verstöße und
// Konsolenfehler.
import { api, clean, ensure, expect, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e163-org';
const GROUP = 'e163-model';
let RUN = '';
let KEY = '';
let secret = '';
let runId = '';

function chat(request, session) {
  return request.fetch('/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json', 'x-aigw-session': session, 'x-aigw-client': 'e163-client/1.0' },
    data: JSON.stringify({ model: GROUP, messages: [{ role: 'user', content: 'hallo' }] }),
  });
}

const autoRuns = async (request) => (await api(request, 'GET', `runs?origin=auto&apiKey=${KEY}`)).body?.items ?? [];

test.beforeAll(async ({ request }) => {
  RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  KEY = `e163-key-${RUN}`;
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'model-groups', { metadata: { name: GROUP }, spec: {} });
  await ensure(request, 'deployments', { metadata: { name: `${GROUP}-mock` }, spec: { modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true } });
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: KEY }, spec: { organization: ORG } });
  expect(k.status).toBe(201);
  secret = k.body.secret;
  // Hot Reload des neuen Keys abwarten.
  await expect.poll(async () => (await chat(request, `S-${RUN}`)).status(), { timeout: 15_000 }).toBe(200);
  expect((await chat(request, `S-${RUN}`)).status()).toBe(200);
  // Gepuffert geschrieben: warten, bis der Lauf mit beiden Anfragen da ist (gleiche Session → ein Lauf).
  await expect
    .poll(async () => {
      const items = await autoRuns(request);
      return items.length === 1 ? items[0].llmCalls : -1;
    }, { timeout: 20_000 })
    .toBeGreaterThanOrEqual(2);
  runId = (await autoRuns(request))[0].id;
});

test('Automatische Läufe: Liste, Filter Herkunft, kein Sperren, API 409', async ({ page, request }) => {
  const [r] = await autoRuns(request);
  expect(r.origin).toBe('auto');
  expect(r.sessionKind).toBe('conversation');
  expect(r.agent).toBe('e163-client/1.0');
  expect(r.sessionRef).toMatch(/^[0-9a-f]{16}$/);
  expect(JSON.stringify(r)).not.toContain(`S-${RUN}`);
  const rev = await api(request, 'POST', `runs/${runId}/revoke`, {});
  expect(rev.status).toBe(409);

  await useToken(page);
  await gotoReal(page, `/runs?origin=auto&apiKey=${KEY}`);
  const table = page.getByTestId('runs-table');
  const row = table.locator('tr', { hasText: 'e163-client/1.0' });
  await expect(row).toHaveCount(1);
  await expect(row.getByTestId('run-flags')).toContainText('auto');
  await expect(row.getByTestId('run-flags')).toContainText('aktiv');
  await expect(row).toContainText('Gespräch');
  await expect(row.getByTestId('run-revoke')).toHaveCount(0);
  await expect(page.getByTestId('runs-live')).toContainText('Live');
  // Herkunft „mit Laufkennung“ blendet den Auto-Lauf aus.
  await gotoReal(page, `/runs?origin=token&apiKey=${KEY}`);
  await expect(page.getByTestId('runs-table')).not.toContainText('e163-client/1.0');
  clean(page, { allow: [/409/] });
});

test('Automatischer Lauf: Detail mit Herkunft, Zeitleiste live', async ({ page, request }) => {
  await useToken(page);
  await gotoReal(page, `/runs/${runId}`);
  const tl = page.getByTestId('run-timeline');
  await expect(tl.locator('[data-kind="llm"]')).toHaveCount(2, { timeout: 20_000 });
  await expect(tl.locator('[data-kind="issued"]')).toHaveCount(0);
  await expect(page.getByTestId('run-detail-revoke')).toHaveCount(0);
  // Neuer Aufruf derselben Session erscheint ohne Neuladen (Abgleich + Polling).
  expect((await chat(request, `S-${RUN}`)).status()).toBe(200);
  await expect(tl.locator('[data-kind="llm"]')).toHaveCount(3, { timeout: 20_000 });
  await gotoReal(page, `/runs/${runId}?tab=overview`);
  await expect(page.getByTestId('run-origin-info')).toContainText('automatisch je Gespräch');
  clean(page);
});
