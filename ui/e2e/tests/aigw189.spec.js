// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-189: Nutzerbudgets, -limits, -modelle und -teams in der Admin-UI sichtbar und änderbar.
// - Mock: Nutzerliste zeigt Budget/Modelle, Panel zeigt Limits und Budgetverbrauch, „Limits & Budgets“ hat die Ebene Nutzer.
// - Echt: Nutzer im Formular mit Modellen, Teams, Limit und Budget anlegen; Bearbeiten über „Limits & Budgets“ erhält die übrigen Felder.
import {
  api,
  clean,
  ensure,
  expect,
  goto,
  gotoReal,
  test,
  TOKEN,
  useToken,
} from './fixtures.js';

test.use({ reducedMotion: 'reduce' });
test.describe.configure({ mode: 'serial' });

const RUN = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`;
const ORG = `e189-org-${RUN}`;
const TEAM = `e189-team-${RUN}`;
const USER = `e189-user-${RUN}`;

test('Mock: Nutzerliste, Detailseite und Budgetebene Nutzer', async ({ page }) => {
  await goto(page, '/teams?tab=user');
  const row = page
    .getByTestId('users-table')
    .getByRole('row')
    .filter({ hasText: 'Ben Kaya' });
  await expect(row).toContainText('200');
  await row.click();
  // AIGW-194: Detailseite statt Seitenpanel.
  await expect(page.getByTestId('user-detail')).toBeVisible();
  const s = page.getByTestId('user-settings');
  await expect(s).toContainText('platform');
  await expect(s).toContainText('gpt-4o');
  await expect(page.getByTestId('limit-list')).toContainText('300');
  await expect(page.getByTestId('user-budget').getByTestId('budget-row')).toHaveCount(1);
  await expect(page.getByTestId('invitation')).toBeVisible();
  await page.getByRole('tab', { name: 'Nutzung' }).click();
  await expect(page.getByRole('link', { name: 'Anfragen im Log-Explorer' })).toHaveAttribute('href', /logs\?user=ben/);

  await goto(page, '/limits');
  await page.getByTestId('budget-level-user').click();
  const rows = page.getByTestId('budget-list').getByTestId('budget-row');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('Nutzer');
  await expect(rows.first()).toContainText('ben');
  clean(page);
});

test.describe('gegen aigw serve', () => {
  test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt das Bootstrap-Token)');

  test('Nutzer mit Modellen, Teams, Limit und Budget anlegen und über „Limits & Budgets“ bearbeiten', async ({
    page,
    request,
  }) => {
    await ensure(request, 'organizations', {
      metadata: { name: ORG },
      spec: {},
    });
    await ensure(request, 'teams', {
      metadata: { name: TEAM },
      spec: { organization: ORG },
    });
    await useToken(page);
    await gotoReal(page, '/teams?tab=user');
    await page.getByTestId('create-user').click();
    const form = page.getByTestId('entity-form');
    await form.getByRole('textbox', { name: 'Name', exact: true }).fill(USER);
    await form
      .getByLabel(/Erlaubte Modellgruppen/)
      .fill('gpt-4o, claude-sonnet');
    // Unbekanntes Team wird abgewiesen.
    await form
      .getByLabel(/^Teams/)
      .fill(`${TEAM}, gibt-es-nicht-${RUN}`);
    await page.getByTestId('entity-form-submit').click();
    await expect(form).toContainText('Unbekannte Teams');
    await form.getByLabel(/^Teams/).fill(TEAM);
    const ed = form.getByTestId('entity-budget').getByTestId('budget-editor');
    await ed.getByTestId('budget-enabled').click();
    await ed.getByTestId('budget-amount').fill('75');
    await page.getByTestId('entity-form-submit').click();
    await expect(form).toBeHidden();
    let u = await api(request, 'GET', `users/${USER}`);
    expect(u.body.spec.allowedModels).toEqual(['gpt-4o', 'claude-sonnet']);
    expect(u.body.spec.teams).toEqual([TEAM]);
    expect(u.body.spec.budget.amount).toBe('75');

    // Über die Budgetübersicht bearbeiten: Betrag ändern, übrige Felder bleiben.
    await gotoReal(page, '/limits');
    await page.getByTestId('budget-level-user').click();
    const row = page
      .getByTestId('budget-list')
      .getByTestId('budget-row')
      .filter({ hasText: USER });
    await expect(row).toContainText('75');
    await row.getByTestId('budget-edit').click();
    await expect(
      form.getByTestId('entity-budget').getByTestId('budget-amount'),
    ).toHaveValue('75');
    await form
      .getByTestId('entity-budget')
      .getByTestId('budget-amount')
      .fill('90');
    await page.getByTestId('entity-form-submit').click();
    await expect(form).toBeHidden();
    u = await api(request, 'GET', `users/${USER}`);
    expect(u.body.spec.budget.amount).toBe('90');
    expect(u.body.spec.allowedModels).toEqual(['gpt-4o', 'claude-sonnet']);
    expect(u.body.spec.teams).toEqual([TEAM]);
    await expect(
      page
        .getByTestId('budget-list')
        .getByTestId('budget-row')
        .filter({ hasText: USER }),
    ).toContainText('90');
    clean(page);
  });
});

// AIGW-193: Nutzer als Aufschlüsselung in Kosten (Mock).
test('Mock: Kosten nach Nutzer gruppieren', async ({ page }) => {
  await goto(page, '/costs?groupBy=user');
  await expect(page.getByRole('combobox', { name: 'Gruppieren nach' })).toContainText('Nutzer');
  await expect(page.getByText('ben').first()).toBeVisible();
  clean(page);
});
