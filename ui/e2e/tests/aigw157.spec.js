// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-157 gegen das echte `aigw serve`: Verfahren entra-agent-id und Ebene `agent` (Konzept 20 §5.3/§6/§7.4/§14,
// Stufe 5). Profil im Server-Formular anlegen (Modus, Blueprint, Agenten-Positivliste, Scope), Freigabe und Bindung
// auf Ebene `agent` im Formular, „Wirksam für …“ mit Agent (Bindung agent > api-key, Freigabe schränkt ein,
// Upstream-Identität je Agent), 422 ohne YAML-Opt-in des Blueprints und für einen Agenten ohne Key.
// run.sh gibt den Blueprint 9d4e1b7a-… in mcp.auth.agent_blueprints frei.
// Aufnahmen: echt-mcp-agent-profil-hell-desktop.png, echt-mcp-wirksam-agent-hell-desktop.png.
import { api, ensure, expect, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });

const ORG = 'e157-org';
const TEAM = 'e157-team';
const KEY = 'e157-key';
const OTHER_KEY = 'e157-other';
const CRED = 'e157-blueprint';
const TID = '72f988bf-86f1-41af-91ab-2d7cd011db47';
const BP = '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64';
const AGENT = '7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47';
const TARGET = `entra-e2e/${AGENT}`;
const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const del = (request, path) => api(request, 'DELETE', path, undefined, TOKEN, { 'If-Match': '*' });

test.beforeAll(async ({ request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: { displayName: 'AIGW-157 Org' } });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG, displayName: 'AIGW-157 Team' } });
  await ensure(request, 'api-keys', {
    metadata: { name: KEY },
    spec: { organization: ORG, team: TEAM, workloadIdentities: [{ issuer: 'entra-e2e', subject: AGENT, description: 'Ticket-Agent' }] },
  });
  await ensure(request, 'api-keys', { metadata: { name: OTHER_KEY }, spec: { organization: ORG, team: TEAM } });
  await ensure(request, 'secrets', { metadata: { name: CRED }, spec: { data: { value: { value: 'e157-geheim' } } } });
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

test('MCP-Anmeldung entra-agent-id: Profil, Ebene agent und Wirksam für Agent', async ({ page, request }) => {
  const server = `e157srv${RUN}`;
  await useToken(page);
  await gotoReal(page, '/mcp');

  // Server mit geteiltem Standard und Profil „agent“ (entra-agent-id, mode app).
  await page.getByTestId('create-mcp-server').click();
  const sd = page.getByTestId('mcp-server-form');
  await sd.getByRole('textbox', { name: 'Name' }).fill(server);
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await pick(page, sd, 'Aktiv', 'aus');
  await pick(page, sd, 'Anmeldung', 'Anmeldeprofil (static, OAuth, Managed Identity)');
  const def = page.getByTestId('mcp-auth-default-editor');
  await pick(page, def, 'Verfahren', 'entra-agent-id – Entra Agent ID (Gateway als Agent-Host)');
  await expect(def.getByTestId('mcp-auth-agent-hint')).toBeVisible();
  await def.getByRole('textbox', { name: 'Aussteller' }).fill('entra-e2e');
  await def.getByRole('textbox', { name: 'Agent-Identitäten (App-ID)' }).fill(AGENT);
  await pick(page, def, 'Anmeldung des Blueprints bei Entra', 'Client-Secret (nur Test)');
  await def.getByRole('textbox', { name: 'Tenant-ID' }).fill(TID);
  // AIGW-160: freigegebene Blueprints aus YAML im Formular; unbekannte App-ID → Hinweis.
  await def.getByRole('textbox', { name: 'App-ID des Blueprints' }).fill('fremd');
  await expect(def.getByTestId('mcp-auth-blueprint-status')).toContainText('nicht als Blueprint freigegeben');
  await expect(def.getByTestId('mcp-auth-blueprints')).toContainText(BP);
  await def.getByRole('button', { name: `Blueprint ${BP} übernehmen` }).click();
  await expect(def.getByRole('textbox', { name: 'App-ID des Blueprints' })).toHaveValue(BP);
  await expect(def.getByTestId('mcp-auth-blueprint-status')).toHaveCount(0);
  await pick(page, def, 'Secret (Client-Secret)', CRED);
  // mode app: genau ein /.default-Scope – erst falsch, dann richtig.
  await def.getByRole('textbox', { name: 'Scope' }).fill('api://e2e-mcp/Tickets.Read');
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(def).toContainText('genau ein Scope <ressource>/.default');
  expect((await api(request, 'GET', `mcp-servers/${server}`)).status).toBe(404);
  // AIGW-160: Scope per Auswahl aus mcp.auth.token_targets (Präfix für den Host des Servers).
  const targets = def.getByTestId('mcp-auth-targets');
  await expect(targets).toContainText('api://e2e-mcp/');
  await expect(targets).toContainText('mcp.example.org');
  await targets.getByRole('button', { name: 'Scope api://e2e-mcp/.default übernehmen' }).click();
  await expect(def.getByRole('textbox', { name: 'Scope' })).toHaveValue('api://e2e-mcp/.default');
  await expect(def.getByTestId('mcp-auth-scope-outside')).toHaveCount(0);
  await closeToasts(page);
  await def.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-agent-profil-hell-desktop.png` });
  await page.getByTestId('mcp-server-form-submit').click();
  await expect(sd).toBeHidden();
  const s = await api(request, 'GET', `mcp-servers/${server}`);
  expect(s.body.spec.auth).toEqual({
    method: 'entra-agent-id',
    mode: 'app',
    issuer: 'entra-e2e',
    agents: [AGENT],
    scopes: ['api://e2e-mcp/.default'],
    blueprint: { credential: 'clientSecret', tenantId: TID, clientId: BP, secret: { name: CRED } },
  });
  expect(JSON.stringify(s.body)).not.toContain('e157-geheim');
  await expect(page.getByTestId('mcp-table').locator('tr', { hasText: server })).toContainText('Entra Agent ID');

  // Geteilter Standard für Aufrufe ohne Agent: Profil auf static umstellen, Agent-Profil als benanntes Profil (API).
  const spec = structuredClone(s.body.spec);
  spec.authProfiles = { agent: spec.auth };
  spec.auth = { method: 'static', secret: { name: CRED } };
  const put = await api(request, 'PUT', `mcp-servers/${server}`, { metadata: { name: server }, spec }, TOKEN, { 'If-Match': s.etag });
  expect(put.status, JSON.stringify(put.body)).toBe(200);
  const gr = await api(request, 'POST', 'mcp-grants', { metadata: { name: `e157-team-${RUN}` }, spec: { server, subject: { level: 'team', target: TEAM } } });
  expect(gr.status, JSON.stringify(gr.body)).toBe(201);

  // Freigabe auf Ebene agent im Formular (schränkt ein, kein Modus).
  await page.getByTestId('tab-grants').click();
  await page.getByTestId('create-mcp-grant').click();
  const gd = page.getByTestId('mcp-grant-form');
  await gd.getByRole('textbox', { name: 'Name' }).fill(`e157-agent-${RUN}`);
  await pick(page, gd, 'Server', server);
  await pick(page, gd, 'Für', 'Agent (schränkt den Key für diese Agent-Identität ein)');
  await expect(gd.getByRole('combobox', { name: 'Modus' })).toHaveCount(0);
  await gd.getByRole('combobox', { name: 'Agent-Identität (Aussteller/Kennung)' }).fill(`entra-e2e/${AGENT.toUpperCase()}`);
  await gd.getByRole('textbox', { name: 'Tools' }).fill('get_*\ncreate_ticket');
  await page.getByTestId('mcp-grant-form-submit').click();
  await expect(gd).toContainText('GUID klein');
  await gd.getByRole('combobox', { name: 'Agent-Identität (Aussteller/Kennung)' }).fill(TARGET);
  await page.getByTestId('mcp-grant-form-submit').click();
  await expect(gd).toBeHidden();
  const g = await api(request, 'GET', `mcp-grants/e157-agent-${RUN}`);
  expect(g.body.spec).toEqual({ server, subject: { level: 'agent', target: TARGET }, tools: ['get_*', 'create_ticket'] });
  await expect(page.getByTestId('mcp-grants-table').locator('tr', { hasText: `e157-agent-${RUN}` })).toContainText(`Agent · ${TARGET}`);

  // Bindung auf Ebene agent → Profil agent.
  await page.getByTestId('tab-bindings').click();
  await page.getByTestId('create-mcp-binding').click();
  const bd = page.getByTestId('mcp-binding-form');
  await bd.getByRole('textbox', { name: 'Name' }).fill(`e157-bind-${RUN}`);
  await pick(page, bd, 'Server', server);
  await pick(page, bd, 'Für', 'Agent (gewinnt vor dem Key)');
  await bd.getByRole('combobox', { name: 'Agent-Identität (Aussteller/Kennung)' }).fill(TARGET);
  await bd.getByRole('combobox', { name: 'Profil', exact: true }).click();
  await page.getByRole('option', { name: /^agent – Entra Agent ID/ }).click();
  await page.getByTestId('mcp-binding-form-submit').click();
  await expect(bd).toBeHidden();
  const b = await api(request, 'GET', `mcp-credential-bindings/e157-bind-${RUN}`);
  expect(b.body.spec).toEqual({ server, subject: { level: 'agent', target: TARGET }, profile: 'agent' });

  // Wirksam für …: ohne Agent der geteilte Standard, mit Agent Bindung agent, Identität je Agent, Freigabe schränkt ein.
  await page.getByTestId('tab-effective').click();
  const ef = page.getByTestId('mcp-effective-form');
  await pick(page, ef, 'Server', server);
  await ef.getByRole('combobox', { name: 'API-Key' }).fill(KEY);
  await ef.getByRole('textbox', { name: 'Tools prüfen' }).fill('get_ticket, delete_ticket');
  await page.getByTestId('mcp-effective-run').click();
  const auth = page.getByTestId('mcp-effective-auth');
  await expect(auth).toContainText('static');
  await ef.getByRole('combobox', { name: 'Agent' }).fill(TARGET);
  await page.getByTestId('mcp-effective-run').click();
  await expect(auth).toContainText('entra-agent-id');
  await expect(page.getByTestId('mcp-effective-agent')).toContainText(`als Agent ${AGENT}`);
  await expect(page.getByTestId('mcp-effective-identity')).toContainText(`agent#agent:${AGENT}`);
  await expect(page.getByTestId('mcp-effective-bindings')).toContainText(`Agent · ${TARGET}`);
  await expect(page.getByTestId('mcp-effective-grants')).toContainText('schränkt ein');
  const tools = page.getByTestId('mcp-effective-tools');
  await expect(tools.locator('li', { hasText: 'delete_ticket' })).toContainText('nicht erlaubt');
  await expect(tools.locator('li', { hasText: 'delete_ticket' })).toContainText('Einschränkung Agent');
  await closeToasts(page);
  await page.screenshot({ path: `${OUT}/screens/echt-mcp-wirksam-agent-hell-desktop.png` });
  // Agent, der nicht am Key hängt → 422 (Hinweis im Formular).
  await ef.getByRole('combobox', { name: 'API-Key' }).fill(OTHER_KEY);
  await page.getByTestId('mcp-effective-run').click();
  await expect(ef).toContainText('nicht dem API-Key');

  await del(request, `mcp-servers/${server}`);
});

test('MCP-Anmeldung entra-agent-id: YAML-Opt-in und Ebene agent (422)', async ({ request }) => {
  const server = `e157srv2${RUN}`;
  const auth = (patch) => ({
    method: 'entra-agent-id',
    mode: 'app',
    issuer: 'entra-e2e',
    blueprint: { credential: 'clientSecret', tenantId: TID, clientId: BP, secret: { name: CRED } },
    agents: [AGENT],
    scopes: ['api://e2e-mcp/.default'],
    ...patch,
  });
  const post = (a) => api(request, 'POST', 'mcp-servers', { metadata: { name: server }, spec: { url: 'https://mcp.example.org/mcp', enabled: false, auth: a } });
  // Opt-in verweigert: Blueprint nicht in mcp.auth.agent_blueprints.
  const closed = await post(auth({ blueprint: { credential: 'clientSecret', tenantId: TID, clientId: '11111111-2222-3333-4444-555555555555', secret: { name: CRED } } }));
  expect(closed.status, JSON.stringify(closed.body)).toBe(422);
  expect(JSON.stringify(closed.body)).toContain('agent_blueprints');
  // E47: Scope außerhalb von mcp.auth.token_targets.
  const graph = await post(auth({ scopes: ['https://graph.microsoft.com/.default'] }));
  expect(graph.status, JSON.stringify(graph.body)).toBe(422);
  expect(JSON.stringify(graph.body)).toContain('token_targets');
  const ok = await post(auth({}));
  expect(ok.status, JSON.stringify(ok.body)).toBe(201);
  // Ebene agent: Agent ohne Key → 422.
  const g = await api(request, 'POST', 'mcp-grants', {
    metadata: { name: `e157-unknown-${RUN}` },
    spec: { server, subject: { level: 'agent', target: 'entra-e2e/11111111-2222-3333-4444-555555555555' } },
  });
  expect(g.status, JSON.stringify(g.body)).toBe(422);
  await del(request, `mcp-servers/${server}`);
});

test('MCP-Anmeldung: Vertrauensanker aus YAML im Profilformular (AIGW-160)', async ({ page, request }) => {
  // Lesender Endpunkt: Werte aus run.sh (token_targets, agent_blueprints, DCR aus).
  const pol = await api(request, 'GET', 'mcp/auth-policy');
  expect(pol.status).toBe(200);
  expect(pol.body).toEqual({
    tokenTargets: [{ scopePrefix: 'api://e2e-mcp/', hosts: ['mcp.example.org'] }],
    agentBlueprints: [{ clientId: BP, modes: [], agents: [] }],
    allowDynamicRegistration: false,
  });
  await useToken(page);
  await gotoReal(page, '/mcp');
  await page.getByTestId('create-mcp-server').click();
  const sd = page.getByTestId('mcp-server-form');
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://other.example.net/mcp');
  await pick(page, sd, 'Anmeldung', 'Anmeldeprofil (static, OAuth, Managed Identity)');
  const def = page.getByTestId('mcp-auth-default-editor');
  // entra-obo: Präfix gilt nicht für den Host → als „anderer Host“, freie Eingabe außerhalb → Hinweis.
  await pick(page, def, 'Verfahren', 'entra-obo – je Nutzer per Entra On-Behalf-Of');
  const targets = def.getByTestId('mcp-auth-targets');
  await expect(targets).toContainText('anderer Host');
  await def.getByRole('textbox', { name: 'Delegierte Scopes' }).fill('api://e2e-mcp/Tickets.Read');
  await expect(def.getByTestId('mcp-auth-scope-outside')).toContainText('api://e2e-mcp/Tickets.Read');
  // Passender Host: Präfix übernehmen hängt eine Zeile an.
  await sd.getByRole('textbox', { name: 'URL' }).fill('https://mcp.example.org/mcp');
  await expect(def.getByTestId('mcp-auth-scope-outside')).toHaveCount(0);
  await def.getByRole('textbox', { name: 'Delegierte Scopes' }).fill('');
  await targets.getByRole('button', { name: 'Scope api://e2e-mcp/ übernehmen' }).click();
  await expect(def.getByRole('textbox', { name: 'Delegierte Scopes' })).toHaveValue('api://e2e-mcp/');
  // oauth2-user: DCR laut YAML nicht erlaubt.
  await pick(page, def, 'Verfahren', 'oauth2-user – je Nutzer per OAuth (Verbinden im Browser)');
  await expect(def.getByTestId('mcp-auth-dcr')).toContainText('nicht erlaubt');
  await expect(def.getByTestId('mcp-auth-targets')).toHaveCount(0);
});
