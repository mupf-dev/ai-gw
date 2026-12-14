// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests der Hinweise an die Anwendung (AIGW-177): Bezeichnungen je Code, Startwert-Hinweise.
// Aufruf: `pnpm run test:unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { NOTICE_LABELS, noticeLabel } from '../../src/lib/notices.ts';
import { startupHint } from '../../src/lib/startupHints.ts';

test('noticeLabel: bekannte Codes mit Klartext, unbekannte unverändert', () => {
  assert.equal(noticeLabel('tools-removed'), 'Tools entfernt (Tool-Richtlinie)');
  assert.equal(noticeLabel('future-code'), 'future-code');
  // Alle Codes des Gateways (aigw_core::notice::NoticeCode, ohne `other`).
  assert.deepEqual(Object.keys(NOTICE_LABELS).sort(), [
    'betas-dropped',
    'content-masked',
    'content-modified',
    'fields-dropped',
    'output-retried',
    'params-changed',
    'params-dropped',
    'reasoning-hidden',
    'tool-call-blocked',
    'tool-choice-changed',
    'tools-hidden',
    'tools-removed',
  ]);
});

test('observe.notices: Hinweise im Bearbeiten-Dialog', () => {
  assert.match(startupHint('observe.notices.headers') ?? '', /x-aigw-notice/);
  assert.match(startupHint('observe.notices.detail') ?? '', /nie Inhalte/);
  assert.match(startupHint('observe.notices.body') ?? '', /aigw_notices/);
});
