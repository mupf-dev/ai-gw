// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests des TLS-Status (AIGW-148): Anteil hybrider Handshakes, Sortierung, Töne. Aufruf: `pnpm run test:unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { groupRows, isPostQuantum, KEY_EXCHANGE_HINT, KEY_EXCHANGE_LABEL, keyExchangeTone, pqShare } from '../../src/lib/tls.ts';

test('hybride Gruppen erkennen', () => {
  assert.ok(isPostQuantum('X25519MLKEM768'));
  assert.ok(isPostQuantum('SecP256r1MLKEM768'));
  assert.ok(!isPostQuantum('X25519'));
  assert.ok(!isPostQuantum('secp384r1'));
});

test('Anteil und Sortierung', () => {
  const c = { groups: { X25519: 1, X25519MLKEM768: 3, secp256r1: 0 }, postQuantum: 3, total: 4, failed: 0 };
  assert.equal(pqShare(c), 75);
  assert.equal(pqShare({ groups: {}, postQuantum: 0, total: 0, failed: 2 }), null);
  assert.deepEqual(groupRows(c), [
    { group: 'X25519MLKEM768', count: 3, pq: true },
    { group: 'X25519', count: 1, pq: false },
  ]);
  assert.deepEqual(
    groupRows({ groups: { b: 2, a: 2 }, postQuantum: 0, total: 4, failed: 0 }).map((r) => r.group),
    ['a', 'b'],
  );
});

test('Bezeichnungen und Töne für alle Werte', () => {
  for (const kx of ['hybrid-preferred', 'hybrid-only', 'classic'] as const) {
    assert.ok(KEY_EXCHANGE_LABEL[kx] && KEY_EXCHANGE_HINT[kx]);
  }
  assert.equal(keyExchangeTone('classic'), 'warning');
  assert.equal(keyExchangeTone('hybrid-only'), 'accent');
  assert.equal(keyExchangeTone('hybrid-preferred'), 'success');
});
