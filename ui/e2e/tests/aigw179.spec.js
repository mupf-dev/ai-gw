// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-179 (Mock-Modus): Fähigkeiten einer Modellgruppe für Clients (`spec.modelInfo`) – Anzeige in der
// Detailansicht und Formular mit Prüfung der Token-Grenzen.
import { clean, expect, goto, OUT, test } from './fixtures.js';

test.use({ reducedMotion: 'reduce' });

test('Mock-Modus: Fähigkeiten für Clients einer Modellgruppe', async ({ page }) => {
  await goto(page, '/models/claude-sonnet');
  await expect(page.getByTestId('group-detail')).toBeVisible();
  const view = page.getByTestId('model-info-view');
  await expect(view).toContainText('Claude Sonnet');
  await expect(view).toContainText('low, medium, high');
  await expect(view).toContainText('200.000');

  await page.getByTestId('edit-group').click();
  const dlg = page.getByTestId('group-form-dialog');
  const info = dlg.getByTestId('model-info');
  await expect(info).toBeVisible();
  await expect(info.getByLabel('Anzeigename')).toHaveValue('Claude Sonnet');
  await expect(info.getByLabel('Kontextfenster (Eingabe-Tokens)')).toHaveValue('200000');
  await page.screenshot({ path: `${OUT}/screens/mock-modellinfo-hell-desktop.png`, fullPage: true });

  await info.getByLabel('Max. Ausgabe-Tokens').fill('0');
  await dlg.getByTestId('group-form-submit').click();
  await expect(info).toContainText('Ganze Zahl zwischen 1 und 100 000 000.');
  clean(page);
});
