// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-166/167/173 (Mock-Modus): anbieterspezifische Modellregeln im Formular und in der Detailansicht eines
// Deployments – Anthropic (modelRules, dropSampling), Gemini (thinkingStyle, dropSampling, store; store nur ohne
// api: vertex).
import { clean, expect, goto, OUT, test } from './fixtures.js';

test.use({ reducedMotion: 'reduce' });

test('Mock-Modus: Modellregeln je Anbieter', async ({ page }) => {
  await goto(page, '/deployments/ant-sonnet');
  await expect(page.getByTestId('deployment-detail')).toBeVisible();
  await expect(page.getByTestId('settings-view')).toContainText('Modellregeln');
  await expect(page.getByTestId('settings-view')).toContainText('automatisch (nach Modell)');

  await page.getByTestId('edit-deployment').click();
  const dlg = page.getByTestId('deployment-form-dialog');
  const rules = dlg.getByTestId('settings-modelRules');
  await expect(rules).toBeVisible();
  await expect(rules).toContainText('Sampling verwerfen');
  await page.screenshot({ path: `${OUT}/screens/mock-modellregeln-hell-desktop.png`, fullPage: true });

  await page.keyboard.press('Escape');

  // Gemini/Vertex: Thinking-Stil und Sampling; „store“ nur ohne api: vertex (Mock-Deployment ohne api → sichtbar).
  await goto(page, '/deployments/vertex-ew4-sonnet');
  await page.getByTestId('edit-deployment').click();
  const g = page.getByTestId('deployment-form-dialog').getByTestId('settings-modelRules');
  await expect(g).toContainText('Thinking');
  await expect(g).toContainText('Anfragen bei Google speichern');
  clean(page);
});
