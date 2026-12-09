// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests der Anmeldeprofile (AIGW-154): Formular ↔ McpAuth, Felderhalt, Prüfungen. Aufruf: `pnpm run test:unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { authSummary, blankAuthForm, checkAuthForm, fromAuthForm, parseScopes, toAuthForm } from '../../src/lib/mcpAuth.ts';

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
