// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-145 gegen das echte `aigw serve`: Einstellungen → „Startkonfiguration“. Neustartpflichtige Startwerte als
// Startup-Override ändern (Prüfung wie beim Start, „Neustart nötig“ mit aktuell → nächster Start, YAML-Schnipsel),
// per Umgebung festgelegte Werte nicht editierbar (run.sh setzt AIGW_EVENTS__CONCURRENCY), wirksame
// Startkonfiguration durchsuchbar und ohne Geheimnisse (Bootstrap-Token, Query der Datenbank-URL). Zusätzlich im
// Mock-Modus. Overrides wirken erst beim Neustart – parallele Tests gegen denselben Server bleiben unberührt; am
// Ende zurückgesetzt.
import { api, clean, expect, goto, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
test.use({ reducedMotion: 'reduce' });

test('Startkonfiguration: Override speichern, Neustart nötig, Deployment hat Vorrang, ohne Geheimnisse', async ({ page, request }) => {
  await useToken(page);
  await gotoReal(page, '/settings');
  const card = page.getByTestId('startup-config');
  await expect(card).toBeVisible();

  // Per Umgebung gesetzt → durch Deployment festgelegt, kein „Ändern“.
  const locked = card.getByTestId('startup-events.concurrency');
  await expect(locked).toContainText('durch Deployment festgelegt');
  await expect(locked).toContainText('AIGW_EVENTS__CONCURRENCY');
  await expect(locked.getByRole('button', { name: /ändern$/ })).toHaveCount(0);

  // Ungültig wie beim Start abgelehnt, dann gültig gespeichert.
  const row = card.getByTestId('startup-runs.sync_interval_ms');
  await row.getByRole('button', { name: /ändern$/ }).click();
  const dlg = page.getByTestId('startup-form');
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('5');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toContainText('sync_interval_ms');
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('250');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(row.getByTestId('startup-next')).toContainText('250');
  await expect(row).toContainText('UI');
  await expect(card.getByTestId('startup-pending')).toContainText('runs.sync_interval_ms: 1000 → 250');
  await card.getByTestId('startup-yaml').locator('summary').click();
  await expect(card.getByTestId('startup-yaml')).toContainText('sync_interval_ms: 250');

  // Wirksam erst nach Neustart; Herkunft und Redaktion.
  const eff = await api(request, 'GET', 'config/effective');
  expect(eff.status).toBe(200);
  const text = JSON.stringify(eff.body);
  expect(text).not.toContain(TOKEN);
  expect(text).not.toContain('mode=rwc');
  const f = (p) => eff.body.fields.find((x) => x.path === p);
  expect(f('runs.sync_interval_ms')).toMatchObject({ value: 1000, origin: 'default', restartRequired: true, overridable: true });
  expect(f('events.concurrency')).toMatchObject({ origin: 'env', envVar: 'AIGW_EVENTS__CONCURRENCY', locked: true });
  expect(f('store.url')).toMatchObject({ origin: 'yaml', overridable: false });
  const ov = await api(request, 'PUT', 'config/startup-overrides', { values: { 'events.concurrency': 2 } }, TOKEN, { 'if-match': '*' });
  expect(ov.status).toBe(409);

  // Durchsuchbare Liste aller Werte.
  const all = card.getByTestId('effective-config');
  await all.locator('summary').click();
  await all.getByRole('textbox', { name: 'Startkonfiguration durchsuchen' }).fill('store.url');
  await expect(all.getByTestId('eff-store.url')).toContainText('YAML-Datei');
  await expect(all.getByTestId('eff-runs.enabled')).toHaveCount(0);
  await page.screenshot({ path: `${OUT}/screens/echt-startkonfiguration-hell-desktop.png`, fullPage: true });

  // Zurücksetzen: kein Neustart mehr nötig.
  await row.getByRole('button', { name: /zurücksetzen$/ }).click();
  await expect(card.getByTestId('startup-pending')).toHaveCount(0);
  await expect(row).not.toContainText('UI');
  const log = await api(request, 'GET', 'audit-log?limit=20');
  expect(JSON.stringify(log.body)).toContain('startup-overrides');
  clean(page, { allow: [/422/, /Failed to load resource/] });
});

test('Mock-Modus: Startkonfiguration', async ({ page }) => {
  await goto(page, '/settings');
  const card = page.getByTestId('startup-config');
  await expect(card.getByTestId('startup-pending')).toContainText('egress.ports');
  await expect(card.getByTestId('startup-runs.sync_interval_ms')).toContainText('AIGW_RUNS__SYNC_INTERVAL_MS');
  await card.getByTestId('effective-config').locator('summary').click();
  await expect(card.getByTestId('eff-store.url')).toContainText('postgres://db.internal:5432/aigw');
  await page.screenshot({ path: `${OUT}/screens/mock-startkonfiguration-hell-desktop.png`, fullPage: true });
  clean(page);
});
