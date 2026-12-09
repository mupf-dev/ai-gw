// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests der Budget-Hilfsfunktionen (AIGW-150). Aufruf: `pnpm run test:unit` (node --test, Typen werden entfernt).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blankBudget, fromForm, normalizeWarn, parseAmount, parseWarn, toForm, validateBudget } from '../../src/lib/admin/budget.ts';

test('parseAmount wie Amount::from_str: Komma, Nachkommastellen, > 0, i64-Grenze', () => {
  assert.equal(parseAmount('250'), '250');
  assert.equal(parseAmount(' 12,50 '), '12.5');
  assert.equal(parseAmount('0.000000001'), '0.000000001');
  assert.equal(parseAmount('.5'), '0.5');
  assert.equal(parseAmount('007.10'), '7.1');
  assert.equal(parseAmount('9223372036.854775807'), '9223372036.854775807');
  for (const bad of ['', '0', '0.0', '-5', '1e3', 'abc', '1.0000000001', '9223372036.854775808', '1.2.3', '.']) {
    assert.equal(parseAmount(bad), null, bad);
  }
});

test('Warnschwellen: 1–100, sortiert, eindeutig', () => {
  assert.deepEqual(normalizeWarn([95, 50, 80, 50, 0, 101, 2.5]), [50, 80, 95]);
  assert.equal(parseWarn('80'), 80);
  assert.equal(parseWarn(' 100 % '), 100);
  for (const bad of ['0', '101', '-1', '8.5', '', 'x']) assert.equal(parseWarn(bad), null, bad);
});

test('toForm: Standards des Backends (hardLimit true, strict) und Erhalt der Werte', () => {
  const f = toForm({ amount: '100', period: 'week', warnAtPercent: [90, 50] });
  assert.deepEqual(f, { enabled: true, amount: '100', period: 'week', warn: [50, 90], hardLimit: true, enforcement: 'strict', switchAt: '' });
  assert.equal(toForm({ amount: '1', period: 'day', hardLimit: false, enforcement: 'soft' }).hardLimit, false);
  assert.equal(toForm(null).enabled, false);
  assert.equal(toForm(undefined, 'deployment').period, 'total');
  assert.equal(toForm({ amount: '5', period: 'total', switchAtPercent: 98 }, 'deployment').switchAt, '98');
});

test('validateBudget wie validate::budget / deployment_budget', () => {
  assert.deepEqual(validateBudget(blankBudget()), {});
  const on = { ...blankBudget(), enabled: true };
  assert.ok(validateBudget(on).amount, 'Betrag Pflicht');
  assert.ok(validateBudget({ ...on, amount: '0' }).amount);
  assert.ok(validateBudget({ ...on, amount: '1,0000000001' }).amount);
  assert.deepEqual(validateBudget({ ...on, amount: '10' }), {});
  assert.ok(validateBudget({ ...on, amount: '10', warn: [0] }).warn);
  assert.ok(validateBudget({ ...on, amount: '10', warn: [101] }).warn);
  assert.ok(validateBudget({ ...on, amount: '10', switchAt: '0' }, 'deployment').switchAt);
  assert.ok(validateBudget({ ...on, amount: '10', switchAt: '101' }, 'deployment').switchAt);
  assert.deepEqual(validateBudget({ ...on, amount: '10', switchAt: '98' }, 'deployment'), {});
  // switchAt gibt es nur am Deployment.
  assert.deepEqual(validateBudget({ ...on, amount: '10', switchAt: 'x' }, 'tenant'), {});
});

test('fromForm: alle Felder, ausgeschaltet = null, unbekannte Felder bleiben erhalten', () => {
  const base = { amount: '100', period: 'month' as const, warnAtPercent: [80], hardLimit: true, enforcement: 'soft' as const, futureField: 'x' };
  const f = toForm(base);
  // Unverändert speichern: nichts geht verloren.
  assert.deepEqual(fromForm(f, base, 'tenant'), base);
  // Bearbeiten
  const out = fromForm({ ...f, amount: '12,5', period: 'day', warn: [95, 50, 95], hardLimit: false }, base, 'tenant');
  assert.deepEqual(out, { ...base, amount: '12.5', period: 'day', warnAtPercent: [50, 95], hardLimit: false });
  assert.equal(fromForm({ ...f, enabled: false }, base, 'tenant'), null);
  // Neues Budget ohne Basis
  assert.deepEqual(fromForm({ ...blankBudget(), enabled: true, amount: '250' }, null, 'tenant'), {
    amount: '250',
    period: 'month',
    warnAtPercent: [80],
    enforcement: 'strict',
    hardLimit: true,
  });
});

test('fromForm Deployment: switchAtPercent, kein hardLimit', () => {
  const base = { amount: '0.05', period: 'total' as const, warnAtPercent: [80], switchAtPercent: 98, enforcement: 'soft' as const };
  const f = toForm(base, 'deployment');
  assert.deepEqual(fromForm(f, base, 'deployment'), base);
  const out = fromForm({ ...f, switchAt: '' }, base, 'deployment');
  assert.equal(out?.switchAtPercent, null);
  assert.ok(out && !('hardLimit' in out));
});
