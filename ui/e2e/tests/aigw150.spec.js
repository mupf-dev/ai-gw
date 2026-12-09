// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-150 gegen das echte `aigw serve`: Budgets in der Admin-UI vollständig konfigurierbar.
// - Organisation im Formular mit allen Budgetfeldern anlegen (Betrag, Zeitraum, Warnschwellen, harte Grenze, Durchsetzung).
// - Team bearbeiten: nur Anzeigename ändern → Budget unverändert; harte Grenze aus → enforcement bleibt erhalten.
// - Key über die Seite „Limits & Budgets“ (Bearbeiten) ändern; Validierung wie im Backend; übrige Felder bleiben.
// - Deployment: Durchsetzung strict/soft, Umschalten bei %, Budget ausschalten.
// - Leerzustand mit Hinweis.
// Ohne CSP-Verstöße und Konsolenfehler (außer erwarteten 422).
import { api, clean, ensure, expect, goto, gotoReal, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');
test.use({ reducedMotion: 'reduce' });
test.describe.configure({ mode: 'serial' });

const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`;
const ORG = `e150-org-${RUN}`;
const TEAM = `e150-team-${RUN}`;
const KEY = `e150-key-${RUN}`;
const GROUP = `e150-model-${RUN}`;
const DEP = `e150-dep-${RUN}`;

async function pick(page, scope, name, option) {
  await scope.getByRole('combobox', { name, exact: true }).click();
  await page.getByRole('option', { name: option, exact: typeof option === 'string' }).click();
}

async function addWarn(editor, p) {
  await editor.getByTestId('budget-warn-input').fill(String(p));
  await editor.getByTestId('budget-warn-add').click();
}

test('Leerzustand der Budgetliste mit Hinweis, wo man Budgets anlegt (Mock)', async ({ page }) => {
  await goto(page, '/limits');
  await expect(page.getByTestId('budget-list').getByTestId('budget-row').first()).toBeVisible();
  // Im Mock haben Deployments kein Budget.
  await page.getByTestId('budget-level-deployment').click();
  await expect(page.getByTestId('budget-empty-hint')).toContainText('Budgets legst du am Objekt an');
  clean(page);
});

test('Organisation: Budget mit allen Feldern anlegen', async ({ page, request }) => {
  await useToken(page);
  await gotoReal(page, '/teams?tab=org');
  await page.getByTestId('create-org').click();
  const form = page.getByTestId('entity-form');
  await form.getByRole('textbox', { name: 'Name', exact: true }).fill(ORG);
  const ed = form.getByTestId('budget-editor');
  await expect(ed.getByTestId('budget-amount')).toHaveCount(0);
  await ed.getByTestId('budget-enabled').click();
  await ed.getByTestId('budget-amount').fill('1000,5');
  await pick(page, ed, 'Zeitraum', /^Kalenderwoche/);
  // Standard 80 %; ungültige Schwelle wird abgewiesen, Doppelte/Reihenfolge normalisiert.
  await addWarn(ed, 150);
  await expect(ed).toContainText('Ganze Zahl von 1 bis 100.');
  await addWarn(ed, 95);
  await addWarn(ed, 50);
  await addWarn(ed, 80);
  await expect(ed.getByTestId('budget-warn-chip')).toHaveText(['50 %', '80 %', '95 %']);
  await ed.getByTestId('budget-enforcement-soft').click();
  await page.getByTestId('entity-form-submit').click();
  await expect(form).toBeHidden();
  const o = await api(request, 'GET', `organizations/${ORG}`);
  expect(o.body.spec.budget).toEqual({ amount: '1000.5', period: 'week', warnAtPercent: [50, 80, 95], hardLimit: true, enforcement: 'soft' });
  clean(page);
});

test('Team: Bearbeiten erhält das Budget; harte Grenze aus behält enforcement', async ({ page, request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  const budget = { amount: '200', period: 'week', warnAtPercent: [50, 90], hardLimit: true, enforcement: 'soft' };
  const c = await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG, displayName: 'Vorher', limits: [{ metric: 'requests', limit: 100, window: 'minute' }], budget } });
  expect(c.status, JSON.stringify(c.body)).toBe(201);
  await useToken(page);
  await gotoReal(page, `/teams/${TEAM}`);
  await page.getByTestId('edit-entity').click();
  const form = page.getByTestId('entity-form');
  const ed = form.getByTestId('budget-editor');
  await expect(ed.getByTestId('budget-amount')).toHaveValue('200');
  await expect(ed.getByTestId('budget-warn-chip')).toHaveText(['50 %', '90 %']);
  await expect(ed.getByTestId('budget-enforcement-soft')).toHaveAttribute('data-state', 'checked');
  await form.getByRole('textbox', { name: /Anzeigename/ }).fill('Nachher');
  await page.getByTestId('entity-form-submit').click();
  await expect(form).toBeHidden();
  let t = await api(request, 'GET', `teams/${TEAM}`);
  expect(t.body.spec.displayName).toBe('Nachher');
  expect(t.body.spec.budget).toEqual(budget);
  expect(t.body.spec.limits).toEqual([{ metric: 'requests', limit: 100, window: 'minute' }]);

  // Harte Grenze aus: Durchsetzung ausgeblendet, Wert bleibt gespeichert.
  await page.getByTestId('edit-entity').click();
  await ed.getByTestId('budget-hard').click();
  await expect(ed.getByTestId('budget-enforcement')).toHaveCount(0);
  await page.getByTestId('entity-form-submit').click();
  await expect(form).toBeHidden();
  t = await api(request, 'GET', `teams/${TEAM}`);
  expect(t.body.spec.budget).toEqual({ ...budget, hardLimit: false });
  clean(page);
});

test('Key: über „Limits & Budgets“ bearbeiten, Validierung, übrige Felder bleiben', async ({ page, request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  const spec = {
    organization: ORG,
    budget: { amount: '25', period: 'day', warnAtPercent: [50, 80], hardLimit: true, enforcement: 'soft' },
    limits: [{ metric: 'tokens', limit: 5000, window: 'calendar-month' }],
  };
  const c = await api(request, 'POST', 'api-keys', { metadata: { name: KEY, labels: { owner: 'e150' } }, spec });
  expect(c.status, JSON.stringify(c.body)).toBe(201);
  await useToken(page);
  await gotoReal(page, '/limits');
  await page.getByTestId('budget-level-api-key').click();
  const row = page.getByTestId('budget-list').getByTestId('budget-row').filter({ hasText: KEY });
  await row.getByTestId('budget-edit').click();
  const dlg = page.getByTestId('key-form-dialog');
  const ed = dlg.getByTestId('budget-editor');
  await expect(ed.getByTestId('budget-amount')).toHaveValue('25');
  // Validierung wie im Backend
  await ed.getByTestId('budget-amount').fill('0');
  await page.getByTestId('key-form-submit').click();
  await expect(ed).toContainText('Positive Zahl mit höchstens 9 Nachkommastellen.');
  await ed.getByTestId('budget-amount').fill('30');
  await ed.getByRole('button', { name: 'Warnschwelle 50 % entfernen' }).click();
  await addWarn(ed, 100);
  await page.getByTestId('key-form-submit').click();
  await expect(dlg).toBeHidden();
  const k = await api(request, 'GET', `api-keys/${KEY}`);
  expect(k.body.spec.budget).toEqual({ amount: '30', period: 'day', warnAtPercent: [80, 100], hardLimit: true, enforcement: 'soft' });
  expect(k.body.spec.limits).toEqual(spec.limits);
  expect(k.body.metadata.labels).toEqual({ owner: 'e150' });
  await expect(page.getByTestId('budget-list').getByTestId('budget-row').filter({ hasText: KEY })).toContainText('30');
  clean(page, { allow: [/422/] });
});

test('Deployment: Durchsetzung, Umschalten bei %, Budget ausschalten', async ({ page, request }) => {
  await ensure(request, 'model-groups', { metadata: { name: GROUP }, spec: {} });
  const budget = { amount: '0.5', period: 'total', warnAtPercent: [80], switchAtPercent: 98, enforcement: 'soft' };
  const c = await ensure(request, 'deployments', { metadata: { name: DEP }, spec: { modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true, budget } });
  expect(c.status, JSON.stringify(c.body)).toBe(201);
  await useToken(page);
  // Einstieg über die Budgetliste (Ebene Deployments).
  await gotoReal(page, '/limits');
  await page.getByTestId('budget-level-deployment').click();
  await page.getByTestId('budget-list').getByTestId('budget-row').filter({ hasText: DEP }).getByTestId('budget-edit').click();
  const dlg = page.getByTestId('deployment-form-dialog');
  const ed = dlg.getByTestId('budget-editor');
  await expect(ed.getByTestId('deployment-budget-amount')).toHaveValue('0.5');
  await expect(ed.getByTestId('deployment-budget-switch')).toHaveValue('98');
  await expect(ed.getByTestId('budget-hard')).toHaveCount(0);
  await ed.getByTestId('budget-enforcement-strict').click();
  await page.getByTestId('deployment-form-submit').click();
  await expect(dlg).toBeHidden();
  let d = await api(request, 'GET', `deployments/${DEP}`);
  expect(d.body.spec.budget).toEqual({ amount: '0.5', period: 'total', warnAtPercent: [80], switchAtPercent: 98 });

  await gotoReal(page, `/deployments/${DEP}`);
  await page.getByTestId('edit-deployment').click();
  await dlg.getByTestId('budget-enabled').click();
  await page.getByTestId('deployment-form-submit').click();
  await expect(dlg).toBeHidden();
  d = await api(request, 'GET', `deployments/${DEP}`);
  expect(d.body.spec.budget ?? null).toBeNull();
  expect(d.body.spec).toMatchObject({ modelGroup: GROUP, provider: 'mock', providerModel: 'mock', enabled: true });
  clean(page);
});
