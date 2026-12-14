// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-162 gegen das echte `aigw serve` (run.sh: mcp.builtin.web_fetch an): Ein Client ruft über /mcp die Tool-Liste ab.
// Die Seite „Tools“ ist schon offen und zeigt das Tool des eingebauten Servers (`aigw__web_fetch`, Herkunft MCP aigw,
// Gateway-MCP) ohne Neuladen (Live-Aktualisierung). Sperren auf Team-Ebene aus dem Inventar wirkt auf /mcp: das Tool
// fehlt in tools/list, tools/call lehnt mit `tool_blocked` ab; der Aufruf erscheint im Zähler „Aufrufe“/„blockiert“.
// Freigeben hebt die Sperre wieder auf.
import { api, clean, ensure, expect, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
test.use({ reducedMotion: 'reduce' });

const RUN = Date.now().toString(36);
const ORG = `e162-org-${RUN}`;
const TEAM = `e162-team-${RUN}`;
const TOOL = 'aigw__web_fetch';

/** Minimaler MCP-Client (Streamable HTTP, JSON-Antworten). */
async function mcpSession(request, key) {
  const headers = { authorization: `Bearer ${key}`, accept: 'application/json', 'content-type': 'application/json', 'mcp-protocol-version': '2025-06-18', 'x-aigw-client': 'e2e-agent/162' };
  let session;
  // Neue Keys gelten erst nach dem Hot Reload – bis dahin 401.
  await expect
    .poll(async () => {
      const r = await request.fetch('/mcp', {
        method: 'POST',
        headers,
        data: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } } }),
      });
      session = r.headers()['mcp-session-id'];
      return r.status();
    }, { timeout: 15_000 })
    .toBe(200);
  let id = 1;
  return async (method, params = {}) => {
    const r = await request.fetch('/mcp', { method: 'POST', headers: { ...headers, 'mcp-session-id': session }, data: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) });
    return r.json();
  };
}

const names = (res) => (res.result?.tools ?? []).map((t) => t.name);

test('Tools: MCP-Tools aus tools/list live im Inventar, Sperren wirkt auf /mcp', async ({ page, request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  const k = await api(request, 'POST', 'api-keys', { metadata: { name: `e162-key-${RUN}` }, spec: { organization: ORG, team: TEAM } });
  expect(k.status).toBe(201);
  if ((await api(request, 'GET', 'mcp-servers/aigw')).status === 404) {
    expect((await api(request, 'POST', 'mcp-servers', { metadata: { name: 'aigw' }, spec: { url: 'builtin:aigw', transport: 'builtin' } })).status).toBe(201);
  }
  await ensure(request, 'mcp-grants', { metadata: { name: `e162-grant-${RUN}` }, spec: { server: 'aigw', subject: { level: 'team', target: TEAM }, tools: ['web_fetch'] } });

  // Seite zuerst öffnen (Filter Team), dann listet der Client – der Eintrag erscheint ohne Neuladen.
  await useToken(page);
  await gotoReal(page, '/tools');
  await page.getByLabel('Team', { exact: true }).fill(TEAM);
  const table = page.getByTestId('tools-table');
  await expect(page.getByTestId('tools-live')).toHaveText('Pausieren');

  const mcp = await mcpSession(request, k.body.secret);
  await expect.poll(async () => names(await mcp('tools/list')), { timeout: 15_000 }).toContain(TOOL);
  const row = table.locator('tr', { hasText: TOOL });
  await expect(row).toBeVisible({ timeout: 30_000 });
  await expect(row).toContainText('MCP aigw');
  await expect(row).toContainText('Gateway-MCP');
  await expect(row).toContainText('e2e-agent/162');
  await expect(row.getByTestId('tool-calls')).toHaveText('0 Aufrufe');

  // Sperren auf Team-Ebene (aus dem Inventar) wirkt auf /mcp: Liste ohne Tool, Aufruf abgelehnt.
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${TOOL}`) }).click();
  await page.getByRole('menuitem', { name: /Sperren/ }).click();
  const form = page.getByTestId('tool-decision-form');
  await form.getByLabel('Ebene').click();
  await page.getByRole('option', { name: `Team ${TEAM}` }).click();
  await form.getByRole('button', { name: 'Sperren' }).click();
  await expect(row).toContainText('gesperrt');
  await expect.poll(async () => names(await mcp('tools/list')), { timeout: 15_000 }).not.toContain(TOOL);
  const denied = await mcp('tools/call', { name: TOOL, arguments: { url: `https://example.invalid/${RUN}` } });
  expect(denied.error?.data?.code ?? denied.result?._meta?.aigw?.code).toBe('tool_blocked');
  // Der abgelehnte Aufruf zählt (live, ohne Neuladen).
  await expect(row.getByTestId('tool-calls')).toHaveText('1 Aufruf', { timeout: 30_000 });
  await expect(row).toContainText('blockiert'); // ausgeblendete Listungen zählen mit

  // Freigeben auf derselben Ebene: wieder gelistet.
  await row.getByRole('button', { name: new RegExp(`Aktionen für ${TOOL}`) }).click();
  await page.getByRole('menuitem', { name: /Freigeben/ }).click();
  await form.getByLabel('Ebene').click();
  await page.getByRole('option', { name: `Team ${TEAM}` }).click();
  await form.getByRole('button', { name: 'Freigeben' }).click();
  await expect(row).toContainText('freigegeben');
  await expect.poll(async () => names(await mcp('tools/list')), { timeout: 15_000 }).toContain(TOOL);
  clean(page);
});
