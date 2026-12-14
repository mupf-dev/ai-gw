// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Screenshots der Musterseiten (hell/dunkel × Desktop/schmal) für docs/konzept/ux/.
import { clean, expect, goto, OUT, test } from './fixtures.js';

test.use({ reducedMotion: 'reduce' });

const VIEWPORTS = {
  desktop: { width: 1440, height: 900 },
  schmal: { width: 390, height: 844 },
};

const SCENES = [
  { name: 'uebersicht', path: '/', full: true, vp: ['desktop', 'schmal'] },
  { name: 'keys', path: '/keys', full: true, vp: ['desktop', 'schmal'] },
  {
    name: 'key-erstellen',
    path: '/keys',
    vp: ['desktop'],
    act: async (page) => {
      await page.getByTestId('create-key').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('support-bot-eu');
      const dlg = page.getByTestId('key-form-dialog');
      await dlg.getByText('Ausgewählte', { exact: true }).click();
      await dlg.getByText('gpt-4o-mini', { exact: true }).click();
    },
  },
  {
    name: 'key-anzeige',
    path: '/keys',
    vp: ['desktop'],
    act: async (page) => {
      await page.getByTestId('create-key').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('support-bot-eu');
      await page.getByTestId('key-form-submit').click();
      await expect(page.getByTestId('secret-value')).toBeVisible();
    },
  },
  { name: 'modelle', path: '/models', full: true, vp: ['desktop', 'schmal'] },
  { name: 'logs', path: '/logs', vp: ['desktop', 'schmal'] },
  // AIGW-139: Läufe und Lauf-Detail mit Zeitleiste (Mock-Daten inkl. unbekannter Ereignisart).
  { name: 'laeufe', path: '/runs', vp: ['desktop', 'schmal'] },
  { name: 'lauf-detail', path: '/runs/0190c0de-1111-7000-8000-000000000001', full: true, vp: ['desktop', 'schmal'] },
  // AIGW-141: Freigaben (offener Antrag, Entscheidungsdialog) und MCP-Server mit Einstufung für die Website.
  { name: 'freigaben', path: '/approvals', vp: ['desktop', 'schmal'] },
  {
    name: 'freigabe-dialog',
    path: '/approvals',
    vp: ['desktop'],
    act: async (page) => {
      await page.getByTestId('approval-approve').click();
      await page.getByTestId('approval-comment').fill('Diff geprüft, nur Draft-PR – ok.');
    },
  },
  {
    name: 'mcp-einstufung',
    path: '/mcp',
    vp: ['desktop'],
    act: async (page) => {
      await expect(page.getByTestId('mcp-table')).toContainText('jira');
      await page.getByRole('button', { name: 'Aktionen für jira' }).click();
      await page.getByRole('menuitem', { name: 'Bearbeiten' }).click();
      const editor = page.getByTestId('mcp-classification-editor');
      await expect(editor).toBeVisible();
      await editor.scrollIntoViewIfNeeded();
    },
  },
  // AIGW-146: Konfiguration in der Oberfläche (v0.3.0) für die Website – Laufzeit-Einstellungen mit Herkunft,
  // Startkonfiguration (Neustart nötig, durch Deployment festgelegt), Egress, Webhooks, Tool-Richtlinie mit Bedingungen.
  { name: 'einstellungen', path: '/settings', vp: ['desktop'], height: 1100, top: 'runtime-settings', act: async (page) => expect(page.getByTestId('setting-runs.profile')).toContainText('strict') },
  { name: 'startkonfiguration', path: '/settings', vp: ['desktop'], height: 1300, top: 'startup-config', act: async (page) => expect(page.getByTestId('startup-pending')).toContainText('egress.ports') },
  { name: 'egress', path: '/egress', vp: ['desktop'], act: async (page) => expect(page.getByTestId('egress-table')).toContainText('platform-github') },
  { name: 'webhooks', path: '/webhooks', vp: ['desktop'], act: async (page) => expect(page.getByTestId('webhooks-table')).toContainText('ops-approvals') },
  {
    name: 'webhook-formular',
    path: '/webhooks',
    vp: ['desktop'],
    act: async (page) => {
      await expect(page.getByTestId('webhooks-table')).toContainText('ops-approvals');
      await page.getByRole('button', { name: 'Aktionen für ops-approvals' }).click();
      await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
      await expect(page.getByTestId('webhook-form')).toBeVisible();
    },
  },
  {
    // AIGW-162: Inventar mit MCP-Tools hinter /mcp (Herkunft = Server, Gateway-MCP), live, „Zuletzt gesehen“.
    name: 'tools-inventar',
    path: '/tools',
    vp: ['desktop'],
    act: async (page) => {
      const table = page.getByTestId('tools-table');
      await expect(table).toContainText('aigw__web_fetch');
      await expect(table).toContainText('MCP github');
      await expect(table.locator('tr', { hasText: 'github__delete_repo' })).toContainText('gesperrt');
      await expect(page.getByTestId('tools-live')).toHaveText('Pausieren');
    },
  },
  {
    name: 'tool-richtlinie',
    path: '/tools',
    vp: ['desktop'],
    height: 1000,
    act: async (page) => {
      await page.getByTestId('tab-policies').click();
      const row = page.getByTestId('tool-policies-table').locator('tr', { hasText: 'tainted-write-github' });
      await row.getByRole('button', { name: /Aktionen für tainted-write-github/ }).click();
      await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
      const form = page.getByTestId('tool-policy-form');
      await expect(form.getByTestId('when-effect-write')).toHaveAttribute('data-state', 'checked');
      await form.getByTestId('policy-when-fields').scrollIntoViewIfNeeded();
    },
  },
  // AIGW-150: Budgets in der UI – Budget-Formular der Organisation (alle Felder) und Budgetliste mit „Bearbeiten“.
  {
    name: 'budget-formular',
    path: '/teams?tab=org',
    vp: ['desktop'],
    height: 1000,
    act: async (page) => {
      await page.getByRole('button', { name: 'Aktionen für acme', exact: true }).click();
      await page.getByRole('menuitem', { name: /Bearbeiten/ }).click();
      const ed = page.getByTestId('entity-form').getByTestId('budget-editor');
      await expect(ed.getByTestId('budget-warn-chip')).toHaveCount(3);
      await page.getByTestId('entity-budget').scrollIntoViewIfNeeded();
    },
  },
  { name: 'budgets', path: '/limits', vp: ['desktop'], act: async (page) => expect(page.getByTestId('budget-edit').first()).toBeVisible() },
  {
    name: 'log-detail',
    path: '/logs',
    vp: ['desktop', 'schmal'],
    act: async (page) => {
      await page.getByTestId('logs-table').locator('tbody tr').nth(2).click();
      await expect(page.getByTestId('log-detail')).toBeVisible();
    },
  },
  {
    name: 'befehlspalette',
    path: '/',
    vp: ['desktop'],
    act: async (page) => {
      await page.getByTestId('search-button').click();
      await expect(page.getByTestId('command-palette')).toBeVisible();
    },
  },
  {
    name: 'navigation',
    path: '/',
    vp: ['schmal'],
    act: async (page) => {
      await page.getByTestId('menu-button').click();
      await expect(page.getByRole('link', { name: 'Keys', exact: true })).toBeVisible();
    },
  },
  { name: 'design-system', path: '/design', full: true, vp: ['desktop'] },
];

for (const theme of ['hell', 'dunkel']) {
  for (const s of SCENES) {
    for (const vp of s.vp) {
      test(`${s.name} ${theme} ${vp}`, async ({ page }) => {
        await page.setViewportSize(s.height ? { ...VIEWPORTS[vp], height: s.height } : VIEWPORTS[vp]);
        await goto(page, s.path, { theme: theme === 'hell' ? 'light' : 'dark' });
        await page.waitForTimeout(300);
        if (s.act) await s.act(page);
        if (s.top) {
          const el = page.getByTestId(s.top);
          await expect(el).toBeVisible();
          await el.evaluate((e) => {
            e.style.scrollMarginTop = '72px'; // Kopfzeile der App-Shell
            e.scrollIntoView({ block: 'start' });
          });
        }
        await page.waitForTimeout(400);
        await page.screenshot({ path: `${OUT}/screens/${s.name}-${theme}-${vp}.png`, fullPage: !!s.full && !s.act });
        clean(page);
      });
    }
  }
}

