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
