// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-177 gegen das echte `aigw serve`: Eine Tool-Richtlinie (block-strip, Ebene Team) entfernt ein Tool aus einer
// Chat-Anfrage. Die Anwendung erfährt das über den Header `x-aigw-notice` (Code, Anzahl, Quelle, Tool-Name); der
// Log-Explorer zeigt den Hinweis im Detail der Anfrage („Hinweise an die Anwendung“). Im Mock-Modus zeigt das
// Detail-Sheet der Logs die Hinweise der Beispieldaten.
import { api, clean, ensure, expect, goto, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.use({ reducedMotion: 'reduce' });

const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const ORG = 'e177-org';
const TEAM = 'e177-team';
const GROUP = 'e177-model';
const DROP = `e177_delete_${RUN}`;
const KEEP = `e177_calc_${RUN}`;

test('Hinweise (Mock): Detail-Sheet der Logs zeigt Hinweise an die Anwendung', async ({ page }) => {
  await goto(page, '/logs');
  const rows = page.getByTestId('logs-table').locator('tbody tr');
  const sheet = page.getByTestId('log-detail');
  // Beispieldaten: etwa jede neunte Chat-Anfrage trägt einen Hinweis – die ersten Zeilen durchsehen.
  await expect(rows.first()).toBeVisible();
  const n = Math.min(40, await rows.count());
  let found = false;
  for (let i = 0; i < n; i++) {
    await rows.nth(i).click();
    await expect(sheet).toBeVisible();
    if ((await sheet.getByTestId('notices').count()) > 0) {
      found = true;
      break;
    }
    await page.keyboard.press('Escape');
    await expect(sheet).toBeHidden();
  }
  expect(found).toBe(true);
  const notices = sheet.getByTestId('notices');
  await expect(notices).toContainText('x-aigw-notice');
  await expect(notices.getByTestId('notice').first()).toContainText(/tools-removed|params-dropped/);
  clean(page);
});

test('Hinweise: entferntes Tool im Header x-aigw-notice und im Log-Detail', async ({ page, request }) => {
  test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  await ensure(request, 'model-groups', { metadata: { name: GROUP }, spec: {} });
  await ensure(request, 'deployments', { metadata: { name: `${GROUP}-mock` }, spec: { modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true } });
  const p = await api(request, 'POST', 'tool-policies', {
    metadata: { name: `e177-strip-${RUN}` },
    spec: { scope: { level: 'team', target: TEAM }, action: 'block-strip', tools: [DROP] },
  });
  expect(p.status, JSON.stringify(p.body)).toBe(201);
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: `e177-key-${RUN}` }, spec: { organization: ORG, team: TEAM } });
  expect(k.status).toBe(201);
  const KEY = `e177-key-${RUN}`;

  const chat = () =>
    request.fetch('/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${k.body.secret}`, 'content-type': 'application/json' },
      data: JSON.stringify({
        model: GROUP,
        messages: [{ role: 'user', content: 'tool bitte' }],
        tools: [DROP, KEEP].map((name) => ({ type: 'function', function: { name, parameters: { type: 'object', properties: {} } } })),
      }),
    });
  // Neue Keys und Richtlinien gelten nach dem Hot Reload.
  let notice = '';
  await expect
    .poll(
      async () => {
        const r = await chat();
        notice = r.headers()['x-aigw-notice'] ?? '';
        return r.status() === 200 && notice.startsWith('tools-removed');
      },
      { timeout: 20_000 },
    )
    .toBe(true);
  expect(notice).toBe(`tools-removed; count=1; source="tool-policy"; items="${DROP}"`);

  // Request-Log (gepuffert geschrieben): der neueste Eintrag trägt den Hinweis.
  await expect
    .poll(async () => ((await api(request, 'GET', `request-logs?key=${KEY}&limit=1`)).body?.items ?? [])[0]?.notices?.[0]?.code, { timeout: 20_000 })
    .toBe('tools-removed');
  await useToken(page);
  await gotoReal(page, `/logs?key=${KEY}&org=${ORG}`);
  const table = page.getByTestId('logs-table');
  await table.locator('tbody tr').first().click();
  const sheet = page.getByTestId('request-detail');
  const notices = sheet.getByTestId('notices');
  await expect(notices).toContainText('tools-removed');
  await expect(notices).toContainText('Tools entfernt (Tool-Richtlinie)');
  await expect(notices).toContainText('tool-policy');
  await expect(notices).toContainText(DROP);
  await page.keyboard.press('Escape');
  clean(page);
});
