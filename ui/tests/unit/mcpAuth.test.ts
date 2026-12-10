// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests der Anmeldeprofile (AIGW-154): Formular ↔ McpAuth, Felderhalt, Prüfungen. Aufruf: `pnpm run test:unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  addScope,
  authSummary,
  blankAuthForm,
  blueprintStatus,
  checkAuthForm,
  fromAuthForm,
  hostMatches,
  hostOf,
  isAgentTarget,
  parseScopes,
  scopeFromPrefix,
  scopesOutside,
  singleScope,
  targetsFor,
  toAuthForm,
  usesTokenTargets,
  type AuthPolicy,
} from '../../src/lib/mcpAuth.ts';

test('static: Rundreise und Felderhalt unbekannter Felder', () => {
  const base = { method: 'static', secret: { name: 'pat', field: 'token' }, header: 'x-api-key', assignableTo: [{ level: 'team', target: 'platform' }], zukunft: 1 };
  const f = toAuthForm(base);
  assert.equal(f.secret, 'pat');
  assert.equal(f.field, 'token');
  assert.equal(f.assignableTo, 'team:platform');
  const out = fromAuthForm(f, base, true);
  assert.deepEqual(out, base);
  f.field = '';
  assert.deepEqual(fromAuthForm(f, base, true)?.secret, { name: 'pat' });
});

test('Client Credentials generisch und Entra; Wechsel entfernt fremde Felder', () => {
  const generic = {
    method: 'oauth2-client-credentials',
    authorizationServer: { discovery: 'none', tokenEndpoint: 'https://as.example.org/token' },
    client: { clientId: 'gw', auth: 'client-secret', secret: { name: 's', field: 'clientSecret' } },
    scopes: ['a', 'b'],
  };
  const f = toAuthForm(generic);
  assert.equal(f.ccKind, 'generic');
  assert.deepEqual(fromAuthForm(f, generic, false), generic);
  f.ccKind = 'entra';
  f.entraCredential = 'federatedManagedIdentity';
  f.tenantId = 't';
  f.entraClientId = 'c';
  f.miClientId = 'mi';
  f.scopes = 'api://x/.default';
  const e = fromAuthForm(f, generic, false);
  assert.equal(e?.authorizationServer, undefined);
  assert.equal(e?.client, undefined);
  assert.deepEqual(e?.entra, { credential: 'federatedManagedIdentity', tenantId: 't', clientId: 'c', managedIdentityClientId: 'mi' });
  assert.deepEqual(checkAuthForm(f, false), {});
  assert.match(authSummary(e), /Entra federatedManagedIdentity/);
});

test('Prüfungen und Zuordnung', () => {
  const f = blankAuthForm('entra-managed-identity');
  assert.ok(checkAuthForm(f, false).scope);
  f.scope = 'api://x/.default';
  f.assignableTo = 'global:x';
  assert.ok(checkAuthForm(f, true).assignableTo);
  assert.deepEqual(parseScopes('team:a\n organization:b '), [
    { level: 'team', target: 'a' },
    { level: 'organization', target: 'b' },
  ]);
  assert.equal(fromAuthForm(blankAuthForm(''), null, false), null);
  assert.deepEqual(fromAuthForm({ ...f, assignableTo: '' }, null, true), { method: 'entra-managed-identity', scope: 'api://x/.default' });
});

test('entra-obo (AIGW-156): Rundreise, Felderhalt und Prüfungen', () => {
  const base = {
    method: 'entra-obo',
    issuer: 'entra-prod',
    entra: { credential: 'clientSecret', tenantId: 't', clientId: 'gw', secret: { name: 'gw-app', field: 'clientSecret' }, zukunft: true },
    scopes: ['https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'],
    fallback: 'none',
    assignableTo: [{ level: 'team', target: 'support' }],
  };
  const f = toAuthForm(base);
  assert.equal(f.method, 'entra-obo');
  assert.equal(f.oboIssuer, 'entra-prod');
  assert.equal(f.entraClientId, 'gw');
  assert.equal(f.scopes, 'https://graph.microsoft.com/Mail.Read\nhttps://graph.microsoft.com/User.Read');
  // Unbekannte Felder (fallback, entra.zukunft) bleiben erhalten.
  assert.deepEqual(fromAuthForm(f, base, true), base);
  assert.deepEqual(checkAuthForm(f, true), {});
  f.oboAudiences = 'api://ai-gw';
  assert.deepEqual(fromAuthForm(f, base, true)?.audiences, ['api://ai-gw']);
  assert.match(authSummary(base), /Entra OBO je Nutzer/);
  const blank = blankAuthForm('entra-obo');
  const e = checkAuthForm(blank, false);
  assert.ok(e.oboIssuer && e.entraClientId && e.entraSecret && e.scopes, JSON.stringify(e));
  blank.scopes = 'offline_access';
  assert.match(checkAuthForm(blank, false).scopes, /offline_access/);
  // Wechsel von Client Credentials (Entra) auf OBO übernimmt die App-Registrierung, verwirft scope-fremde Felder.
  const cc = { method: 'oauth2-client-credentials', entra: { credential: 'clientSecret', tenantId: 't', clientId: 'gw', secret: { name: 's' } }, scopes: ['api://x/.default'] };
  const g = toAuthForm(cc);
  g.method = 'entra-obo';
  g.oboIssuer = 'entra-prod';
  g.scopes = 'api://x/Read';
  assert.deepEqual(fromAuthForm(g, cc, false), {
    method: 'entra-obo',
    entra: { credential: 'clientSecret', tenantId: 't', clientId: 'gw', secret: { name: 's' } },
    scopes: ['api://x/Read'],
    issuer: 'entra-prod',
  });
});

test('AIGW-155: oauth2-user – Rundreise, Registrierung, Felderhalt und Prüfungen', () => {
  const base = {
    method: 'oauth2-user',
    authorizationServer: { discovery: 'mcp', issuer: 'https://github.com/login/oauth' },
    client: { clientId: 'Iv1.abc', auth: 'client-secret', secret: { name: 'gh-app', field: 'clientSecret' } },
    scopes: ['repo', 'read:org'],
    zukunft: true,
  };
  const f = toAuthForm(base);
  assert.equal(f.method, 'oauth2-user');
  assert.equal(f.discovery, 'mcp');
  assert.equal(f.registration, 'static');
  assert.equal(f.refresh, true);
  assert.deepEqual(fromAuthForm(f, base, false), base);
  assert.deepEqual(checkAuthForm(f, false), {});
  // Manuelle Endpunkte: Authorize und Token Pflicht.
  f.discovery = 'none';
  assert.ok(checkAuthForm(f, false).authorizationEndpoint);
  f.authorizationEndpoint = 'https://as.example.org/authorize';
  f.tokenEndpoint = 'https://as.example.org/token';
  f.refresh = false;
  const manual = fromAuthForm(f, base, false);
  assert.deepEqual(manual?.authorizationServer, { discovery: 'none', issuer: 'https://github.com/login/oauth', authorizationEndpoint: 'https://as.example.org/authorize', tokenEndpoint: 'https://as.example.org/token' });
  assert.equal(manual?.refresh, false);
  // DCR: ohne Client-ID und Secret.
  f.registration = 'dcr';
  const dcr = fromAuthForm(f, base, false);
  assert.deepEqual(dcr?.client, { auth: 'client-secret', registration: 'dcr' });
  assert.deepEqual(checkAuthForm({ ...f, clientId: '' }, false).clientId, undefined);
  assert.equal(authSummary(dcr), 'OAuth je Nutzer · dynamisch registriert');
  assert.equal(authSummary(base), 'OAuth je Nutzer · Iv1.abc');
});

test('AIGW-155: user-token und Rückfall von entra-obo', () => {
  const ut = { method: 'user-token', help: 'PAT anlegen', expiresDays: 90, header: 'x-api-key' };
  const f = toAuthForm(ut);
  assert.equal(f.help, 'PAT anlegen');
  assert.equal(f.expiresDays, '90');
  assert.deepEqual(fromAuthForm(f, ut, false), ut);
  f.expiresDays = '0';
  assert.ok(checkAuthForm(f, false).expiresDays);
  f.expiresDays = '';
  assert.equal(fromAuthForm(f, ut, false)?.expiresDays, undefined);
  assert.equal(authSummary(ut), 'Token je Nutzer (Self-Service)');

  const obo = { method: 'entra-obo', issuer: 'entra-prod', entra: { credential: 'clientSecret', tenantId: 't', clientId: 'gw', secret: { name: 's' } }, scopes: ['api://m365/.default'], fallback: 'oauth2-user:graph-user' };
  const o = toAuthForm(obo);
  assert.equal(o.oboFallback, 'graph-user');
  assert.deepEqual(fromAuthForm(o, obo, false), obo);
  o.oboFallback = '';
  assert.equal(fromAuthForm(o, obo, false)?.fallback, undefined);
  // `fallback: none` bleibt erhalten.
  const none = { ...obo, fallback: 'none' };
  assert.equal(fromAuthForm(toAuthForm(none), none, false)?.fallback, 'none');
});

test('AIGW-157: entra-agent-id – Rundreise, Modus, Prüfungen', () => {
  const app = {
    method: 'entra-agent-id',
    mode: 'app',
    issuer: 'entra-prod',
    blueprint: { credential: 'federatedManagedIdentity', tenantId: 't', clientId: 'bp', managedIdentityClientId: 'mi' },
    agents: ['aaaa-1', 'bbbb-2'],
    scopes: ['api://desk/.default'],
    zukunft: true,
  };
  const f = toAuthForm(app);
  assert.equal(f.agentMode, 'app');
  assert.equal(f.agents, 'aaaa-1\nbbbb-2');
  assert.equal(f.entraClientId, 'bp');
  assert.deepEqual(fromAuthForm(f, app, false), app, 'Felderhalt');
  assert.deepEqual(checkAuthForm(f, false), {});
  assert.equal(authSummary(app), 'Entra Agent ID · autonom · 2 Agenten');
  // app: genau ein /.default-Scope; obo: delegierte Scopes, audiences nur bei obo.
  assert.ok(checkAuthForm({ ...f, scopes: 'api://desk/Read' }, false).scopes);
  assert.ok(checkAuthForm({ ...f, agents: '' }, false).agents);
  assert.ok(checkAuthForm({ ...f, oboIssuer: '' }, false).oboIssuer);
  assert.ok(checkAuthForm({ ...f, entraClientId: '' }, false).entraClientId);
  f.agentMode = 'obo';
  f.scopes = 'api://desk/Tickets.Read';
  f.oboAudiences = 'bp';
  const obo = fromAuthForm(f, app, false);
  assert.equal(obo?.mode, 'obo');
  assert.deepEqual(obo?.audiences, ['bp']);
  assert.deepEqual(checkAuthForm(f, false), {});
  assert.ok(checkAuthForm({ ...f, scopes: 'offline_access' }, false).scopes);
  f.agentMode = 'app';
  assert.equal(fromAuthForm(f, obo, false)?.audiences, undefined);
  // Neues Profil mit Client-Secret des Blueprints.
  const n = { ...blankAuthForm('entra-agent-id'), oboIssuer: 'entra-prod', tenantId: 't', entraClientId: 'bp', entraSecret: 'bp-secret', agents: 'aaaa-1', scopes: 'api://desk/.default' };
  assert.deepEqual(fromAuthForm(n, null, false), {
    method: 'entra-agent-id',
    mode: 'app',
    scopes: ['api://desk/.default'],
    issuer: 'entra-prod',
    agents: ['aaaa-1'],
    blueprint: { credential: 'clientSecret', tenantId: 't', clientId: 'bp', secret: { name: 'bp-secret' } },
  });
});

test('AIGW-157: Ebene agent in assignableTo', () => {
  assert.ok(isAgentTarget('entra-prod/aaaa1111-0000-0000-0000-000000000001'));
  assert.ok(!isAgentTarget('entra-prod/AAAA1111-0000-0000-0000-000000000001'), 'GUID klein');
  assert.ok(!isAgentTarget('ohne-schraegstrich'));
  assert.ok(!isAgentTarget('Entra/x'));
  assert.deepEqual(parseScopes('agent:entra-prod/aaaa1111-0000-0000-0000-000000000001\nteam:platform'), [
    { level: 'agent', target: 'entra-prod/aaaa1111-0000-0000-0000-000000000001' },
    { level: 'team', target: 'platform' },
  ]);
  assert.equal(parseScopes('agent:kaputt'), null);
});

// AIGW-160: Vertrauensanker im Profilformular (Token-Ziele, Blueprints).
const POLICY: AuthPolicy = {
  tokenTargets: [
    { scopePrefix: 'https://graph.microsoft.com/', hosts: ['mcp.contoso.com', '*.tools.contoso.com'] },
    { scopePrefix: 'api://e2e-mcp/', hosts: ['mcp.example.org'] },
  ],
  agentBlueprints: [
    { clientId: '9D4E1B7A-2C6F-4A8E-B3D1-5F0A7C9E2B64', modes: [], agents: [] },
    { clientId: 'bp-obo', modes: ['obo'], agents: ['a1'] },
  ],
  allowDynamicRegistration: false,
};

test('Token-Ziele: Verfahren, Host-Abgleich wie das Gateway', () => {
  assert.equal(usesTokenTargets({ method: 'entra-obo', ccKind: 'generic' }), true);
  assert.equal(usesTokenTargets({ method: 'entra-managed-identity', ccKind: 'generic' }), true);
  assert.equal(usesTokenTargets({ method: 'entra-agent-id', ccKind: 'generic' }), true);
  assert.equal(usesTokenTargets({ method: 'oauth2-client-credentials', ccKind: 'entra' }), true);
  assert.equal(usesTokenTargets({ method: 'oauth2-client-credentials', ccKind: 'generic' }), false);
  assert.equal(usesTokenTargets({ method: 'oauth2-user', ccKind: 'generic' }), false);
  assert.equal(hostOf('https://MCP.contoso.com:8443/mcp?x=1'), 'mcp.contoso.com');
  assert.equal(hostOf('https://u:p@mcp.example.org/'), 'mcp.example.org');
  assert.equal(hostOf('/usr/bin/mcp'), '');
  assert.equal(hostMatches('*.tools.contoso.com', 'a.tools.contoso.com'), true);
  assert.equal(hostMatches('*.tools.contoso.com', 'tools.contoso.com'), false, 'Wildcard nicht die Domain selbst');
  assert.equal(hostMatches('*.tools.contoso.com', 'eviltools.contoso.com'), false);
  assert.equal(hostMatches('mcp.contoso.com', 'MCP.contoso.com.'), true);
  const ts = targetsFor(POLICY, 'mcp.example.org');
  assert.deepEqual(
    ts.map((t) => [t.scopePrefix, t.matches]),
    [
      ['https://graph.microsoft.com/', false],
      ['api://e2e-mcp/', true],
    ],
  );
  assert.ok(targetsFor(POLICY, '').every((t) => t.matches), 'ohne Host: alle');
  assert.deepEqual(targetsFor(null, 'x'), []);
});

test('Token-Ziele: Scope übernehmen und Abweichungen erkennen', () => {
  const f = blankAuthForm('entra-agent-id');
  assert.equal(singleScope(f), true, 'mode app: genau ein Scope');
  f.agentMode = 'obo';
  assert.equal(singleScope(f), false);
  assert.equal(scopeFromPrefix('api://e2e-mcp/', true), 'api://e2e-mcp/.default');
  assert.equal(scopeFromPrefix('api://e2e-mcp/', false), 'api://e2e-mcp/');
  assert.equal(addScope('a', 'b', false), 'a\nb');
  assert.equal(addScope('a\nb', 'b', false), 'a\nb', 'keine Doppelten');
  assert.equal(addScope('alt', 'neu', true), 'neu');
  assert.deepEqual(scopesOutside('api://e2e-mcp/.default\nhttps://graph.microsoft.com/Mail.Read', POLICY, 'mcp.example.org'), ['https://graph.microsoft.com/Mail.Read']);
  assert.deepEqual(scopesOutside('https://graph.microsoft.com/Mail.Read', POLICY, 'x.tools.contoso.com'), []);
  assert.deepEqual(scopesOutside('irgendwas', null, 'x'), [], 'ohne Policy keine Warnung');
});

test('Blueprints: Freigabe und Modus', () => {
  assert.equal(blueprintStatus(POLICY, '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64', 'app'), 'ok', 'Groß/klein egal');
  assert.equal(blueprintStatus(POLICY, 'bp-obo', 'obo'), 'ok');
  assert.equal(blueprintStatus(POLICY, 'bp-obo', 'app'), 'mode');
  assert.equal(blueprintStatus(POLICY, 'fremd', 'app'), 'missing');
  assert.equal(blueprintStatus(null, 'bp-obo', 'app'), 'unknown');
});
