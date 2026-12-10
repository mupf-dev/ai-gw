// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Unit-Tests der Startwert-Hinweise (AIGW-149): OpenTelemetry-Inhaltsaufzeichnung mit PII-Hinweis, Auswahlwerte.
// Aufruf: `pnpm run test:unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { OTLP_CONTENT, capturesContent, startupHint } from '../../src/lib/startupHints.ts';

test('observe.otlp.content: Stufen und PII-Hinweis', () => {
  assert.deepEqual([...OTLP_CONTENT], ['off', 'masked', 'full']);
  const hint = startupHint('observe.otlp.content') ?? '';
  assert.match(hint, /personenbezogene Daten \(PII\)/);
  assert.match(hint, /Payload-Modus/);
  assert.equal(startupHint('runs.enabled'), undefined);
});

test('capturesContent: nur masked und full schreiben Inhalte', () => {
  assert.equal(capturesContent('observe.otlp.content', 'off'), false);
  assert.equal(capturesContent('observe.otlp.content', 'masked'), true);
  assert.equal(capturesContent('observe.otlp.content', 'full'), true);
  assert.equal(capturesContent('observe.payload', 'full'), false);
});

test('OTLP-Metriken: Hinweise mit Grenzen', () => {
  assert.match(startupHint('observe.otlp.metrics.interval_ms') ?? '', /1000–3600000/);
  assert.match(startupHint('observe.otlp.metrics.enabled') ?? '', /Semantic Conventions/);
});
