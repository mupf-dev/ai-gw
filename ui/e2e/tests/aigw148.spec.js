// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-148 gegen das echte `aigw serve`: Einstellungen → „TLS & Post-Quanten“ zeigt den wirksamen Schlüsselaustausch
// (Standard hybrid-preferred, X25519MLKEM768 zuerst), die Listener (run.sh: Klartext hinter Reverse Proxy) und die
// Handshake-Zähler; `tls.key_exchange` ist als Startwert per UI änderbar (Auswahl, Prüfung wie beim Start, am Ende
// zurückgesetzt). Zusätzlich im Mock-Modus.
import { api, clean, expect, goto, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
test.use({ reducedMotion: 'reduce' });

test('TLS-Status und Startwert tls.key_exchange', async ({ page, request }) => {
  const st = await api(request, 'GET', 'tls');
  expect(st.status).toBe(200);
  expect(st.body).toMatchObject({ keyExchange: 'hybrid-preferred', origin: 'default' });
  expect(st.body.groups[0]).toBe('X25519MLKEM768');
  expect(st.body.listeners.map((l) => l.tls)).not.toContain(true);
  const anon = await api(request, 'GET', 'tls', undefined, 'falsch');
  expect(anon.status).toBe(401);

  await useToken(page);
  await gotoReal(page, '/settings');
  const card = page.getByTestId('tls-status');
  await expect(card.getByTestId('tls-key-exchange')).toContainText('Hybrid bevorzugt');
  await expect(card.getByTestId('tls-key-exchange')).toContainText('Standard');
  await expect(card.getByTestId('tls-groups')).toContainText('1. X25519MLKEM768');
  await expect(card.getByTestId('tls-listeners')).toContainText('Reverse Proxy');
  await expect(card.getByTestId('tls-inbound')).toContainText('Noch keine TLS-Handshakes');

  // Startwert per UI: ungültiger Wert wie beim Start abgelehnt, gültiger gespeichert, dann zurückgesetzt.
  const bad = await api(request, 'PUT', 'config/startup-overrides', { values: { 'tls.key_exchange': 'pq' } }, TOKEN, { 'if-match': '*' });
  expect(bad.status).toBe(422);
  const startup = page.getByTestId('startup-config');
  const row = startup.getByTestId('startup-tls.key_exchange');
  await expect(row).toContainText('hybrid-preferred');
  await row.getByRole('button', { name: /ändern$/ }).click();
  const dlg = page.getByTestId('startup-form');
  await dlg.getByRole('combobox').click();
  await page.getByRole('option', { name: 'hybrid-only' }).click();
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(startup.getByTestId('startup-pending')).toContainText('tls.key_exchange');
  await row.getByRole('button', { name: /zurücksetzen$/ }).click();
  await expect(row).not.toContainText('UI');
  clean(page, { allow: [/422/, /Failed to load resource/] });
});

test('Mock-Modus: TLS-Status', async ({ page }) => {
  await goto(page, '/settings');
  const card = page.getByTestId('tls-status');
  await expect(card.getByTestId('tls-listeners')).toContainText('TLS am Gateway');
  await expect(card.getByTestId('tls-inbound')).toContainText('90 % hybrid');
  await expect(card.getByTestId('tls-outbound')).toContainText('X25519MLKEM768');
  await card.scrollIntoViewIfNeeded();
  await page.screenshot({ path: `${OUT}/screens/mock-tls-status-hell-desktop.png`, fullPage: true });
  clean(page);
});
