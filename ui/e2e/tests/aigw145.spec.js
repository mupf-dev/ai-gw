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
  // AIGW-160: Vertrauensanker der MCP-Anmeldung lesbar (unter mcp), aber nie per UI änderbar.
  expect(f('mcp.auth.token_targets')).toMatchObject({
    section: 'mcp',
    origin: 'yaml',
    redacted: false,
    overridable: false,
    value: [{ scope_prefix: 'api://e2e-mcp/', hosts: ['mcp.example.org'] }],
  });
  expect(f('mcp.auth.agent_blueprints')).toMatchObject({ section: 'mcp', redacted: false, overridable: false });
  expect(f('mcp.auth.allow_dynamic_registration')).toMatchObject({ value: false, overridable: false });
  expect(f('mcp.auth.state_ttl_secs')).toMatchObject({ value: 600, overridable: true });
  for (const path of ['mcp.auth.token_targets', 'mcp.auth.agent_blueprints', 'mcp.auth.allow_dynamic_registration']) {
    const r = await api(request, 'PUT', 'config/startup-overrides', { values: { [path]: true } }, TOKEN, { 'if-match': '*' });
    expect(r.status, path).toBe(422);
  }

  // Durchsuchbare Liste aller Werte.
  const all = card.getByTestId('effective-config');
  await all.locator('summary').click();
  await all.getByRole('textbox', { name: 'Startkonfiguration durchsuchen' }).fill('store.url');
  await expect(all.getByTestId('eff-store.url')).toContainText('YAML-Datei');
  await expect(all.getByTestId('eff-runs.enabled')).toHaveCount(0);
  await page.screenshot({ path: `${OUT}/screens/echt-startkonfiguration-hell-desktop.png`, fullPage: true });
  await all.getByRole('textbox', { name: 'Startkonfiguration durchsuchen' }).fill('token_targets');
  await expect(all.getByTestId('eff-mcp.auth.token_targets')).toContainText('api://e2e-mcp/');

  // AIGW-160: Startwerte der MCP-Upstream-Anmeldung – Grenzen wie beim Start, Auswahl beim Enum, leere URL = nicht gesetzt.
  await expect(card).toContainText('MCP: Upstream-Anmeldung');
  await expect(card).toContainText('MCP: Verbindungen je Identität');
  const ttl = card.getByTestId('startup-mcp.auth.state_ttl_secs');
  await ttl.getByRole('button', { name: /ändern$/ }).click();
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('30');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toContainText('state_ttl_secs: 60–3600');
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('300');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(card.getByTestId('startup-pending')).toContainText('mcp.auth.state_ttl_secs: 600 → 300');
  const cc = card.getByTestId('startup-mcp.auth.claims_challenge');
  await cc.getByRole('button', { name: /ändern$/ }).click();
  await dlg.getByRole('combobox', { name: 'Wert', exact: true }).click();
  await page.getByRole('option', { name: 'tool-error', exact: true }).click();
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(card.getByTestId('startup-pending')).toContainText('mcp.auth.claims_challenge: http-401 → tool-error');
  const pbu = card.getByTestId('startup-mcp.auth.public_base_url');
  await pbu.getByRole('button', { name: /ändern$/ }).click();
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('gateway.example.org');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toContainText('public_base_url');
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('https://gw.example.org');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(card.getByTestId('startup-pending')).toContainText('mcp.auth.public_base_url: – → https://gw.example.org');
  await expect(card.getByTestId('startup-mcp.auth.token_targets')).toHaveCount(0);
  for (const r of [ttl, cc, pbu]) {
    await r.getByRole('button', { name: /zurücksetzen$/ }).click();
    await expect(r.getByRole('button', { name: /zurücksetzen$/ })).toHaveCount(0);
  }
  await expect(card.getByTestId('startup-pending')).not.toContainText('mcp.auth');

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
  // AIGW-160: MCP-Startwerte (einer per YAML festgelegt) und Vertrauensanker lesbar.
  await expect(card.getByTestId('startup-mcp.auth.refresh_skew_secs')).toContainText('durch Deployment festgelegt');
  await expect(card.getByTestId('startup-mcp.auth.state_ttl_secs').getByRole('button', { name: /ändern$/ })).toBeVisible();
  await expect(card.getByTestId('eff-mcp.auth.token_targets')).toContainText('https://graph.microsoft.com/');
  await page.screenshot({ path: `${OUT}/screens/mock-startkonfiguration-hell-desktop.png`, fullPage: true });
  clean(page);
});
