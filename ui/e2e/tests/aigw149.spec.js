// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-149: OpenTelemetry-Startwerte in der Admin-UI (Einstellungen → „Startkonfiguration“). Inhaltsaufzeichnung
// `observe.otlp.content` als Auswahl (off/masked/full) mit PII-Hinweis, OTLP-Metriken als Startup-Overrides.
// Mock-Modus: Override setzen und zurücksetzen. Echt (`aigw serve`): Werte sichtbar und unredigiert, Prüfung wie beim
// Start (ungültige Werte → 422) – ohne gespeicherte Overrides, damit parallele Tests unberührt bleiben.
import { api, clean, expect, goto, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.use({ reducedMotion: 'reduce' });

test('Mock-Modus: Inhaltsaufzeichnung mit PII-Hinweis als Startwert', async ({ page }) => {
  await goto(page, '/settings');
  const card = page.getByTestId('startup-config');
  const row = card.getByTestId('startup-observe.otlp.content');
  await expect(row).toContainText('off');
  await row.getByRole('button', { name: /ändern$/ }).click();
  const dlg = page.getByTestId('startup-form');
  await expect(dlg).toContainText('personenbezogene Daten (PII)');
  await expect(dlg).toContainText('Payload-Modus');
  await dlg.getByRole('combobox', { name: /^Wert/ }).click();
  for (const v of ['off', 'masked', 'full']) await expect(page.getByRole('option', { name: v, exact: true })).toBeVisible();
  await page.getByRole('option', { name: 'masked', exact: true }).click();
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(row.getByTestId('startup-next')).toContainText('masked');
  await expect(card.getByTestId('startup-pending')).toContainText('observe.otlp.content: off → masked');
  await expect(card.getByTestId('startup-observe.otlp.metrics.enabled')).toBeVisible();
  await row.getByRole('button', { name: /zurücksetzen$/ }).click();
  await expect(row.getByTestId('startup-next')).toHaveCount(0);
  clean(page);
});

test('Echt: OTLP-Startwerte sichtbar, ungültige Werte wie beim Start abgelehnt', async ({ page, request }) => {
  test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
  await useToken(page);
  await gotoReal(page, '/settings');
  const card = page.getByTestId('startup-config');
  for (const p of ['observe.otlp.content', 'observe.otlp.metrics.enabled', 'observe.otlp.metrics.interval_ms', 'observe.otlp.metrics.max_series']) {
    await expect(card.getByTestId(`startup-${p}`)).toBeVisible();
  }
  await expect(card.getByTestId('startup-observe.otlp.content')).toContainText('off');

  const eff = await api(request, 'GET', 'config/effective');
  expect(eff.status).toBe(200);
  const f = (p) => eff.body.fields.find((x) => x.path === p);
  expect(f('observe.otlp.content')).toMatchObject({ value: 'off', redacted: false, overridable: true });
  expect(f('observe.otlp.metrics.enabled')).toMatchObject({ value: false, overridable: true });
  expect(f('observe.otlp.metrics.interval_ms')).toMatchObject({ value: 60000 });

  for (const values of [{ 'observe.otlp.content': 'alles' }, { 'observe.otlp.metrics.interval_ms': 10 }]) {
    const res = await api(request, 'PUT', 'config/startup-overrides', { values }, TOKEN, { 'if-match': '*' });
    expect(res.status, JSON.stringify(res.body)).toBe(422);
  }
  clean(page, { allow: [/422/, /Failed to load resource/] });
});
