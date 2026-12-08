// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-144 gegen das echte `aigw serve`: Laufzeit-Einstellungen (Einstellungen → „Lauf-Kontrolle & Werkzeuge“: wirksamer
// Wert und Herkunft je Feld, Ändern, Zurücksetzen auf YAML), Seite „Egress“ (Regel je Team anlegen, löschen) und Seite
// „Webhooks“ (Secret-Verweis, Test senden, Webhooks der Startkonfiguration nur lesbar); Audit ohne Geheimnis. Zusätzlich
// die Seiten im Mock-Modus. Ohne CSP-Verstöße. Nur harmlose Felder ändern (andere Tests laufen parallel gegen denselben
// Server): runs.retentionDays.
import { api, clean, ensure, expect, goto, gotoReal, OUT, test, TOKEN, useToken } from './fixtures.js';

test.skip(!TOKEN, 'AIGW_TOKEN fehlt (run.sh setzt ihn)');
test.use({ reducedMotion: 'reduce' });

const RUN = Date.now().toString(36);
const ORG = `e144-org-${RUN}`;
const TEAM = `e144-team-${RUN}`;

async function pick(page, scope, name, option) {
  await scope.getByRole('combobox', { name: new RegExp(`^${name}`) }).click();
  await page.getByRole('option', { name: option, exact: true }).click();
}

test('Lauf-Kontrolle & Werkzeuge: Feld ändern, Herkunft, Zurücksetzen auf YAML', async ({ page, request }) => {
  await useToken(page);
  await gotoReal(page, '/settings');
  const card = page.getByTestId('runtime-settings');
  const row = card.getByTestId('setting-runs.retentionDays');
  await expect(row).toContainText('YAML');
  await expect(row).toContainText('runs.retention_days');
  await expect(card.getByTestId('setting-webFetch.enabled')).toContainText('an'); // run.sh: web_fetch an
  await row.getByRole('button', { name: /ändern$/ }).click();
  const dlg = page.getByTestId('setting-form');
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('45');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toBeHidden();
  await expect(row.getByTestId('setting-value')).toHaveText('45');
  await expect(row).toContainText('UI');
  await expect(row).toContainText('YAML: 30');
  await page.screenshot({ path: `${OUT}/screens/echt-laufzeit-einstellungen-hell-desktop.png`, fullPage: true });
  const eff = await api(request, 'GET', 'gateway-settings:effective');
  const f = eff.body.fields.find((x) => x.path === 'runs.retentionDays');
  expect(f).toMatchObject({ source: 'resource', effective: 45, yaml: 30, yamlKey: 'runs.retention_days' });

  // Ungültiger Wert wie in YAML abgelehnt (approvalTtlSecs < 60).
  await card.getByTestId('setting-runs.approvalTtlSecs').getByRole('button', { name: /ändern$/ }).click();
  await dlg.getByRole('textbox', { name: 'Wert', exact: true }).fill('5');
  await dlg.getByRole('button', { name: 'Speichern' }).click();
  await expect(dlg).toContainText('approval_ttl_secs');
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();

  // Zurücksetzen: wieder Startwert.
  await row.getByRole('button', { name: /zurücksetzen$/ }).click();
  await expect(row.getByTestId('setting-value')).toHaveText('30');
  await expect(row).not.toContainText('UI');
  const log = await api(request, 'GET', 'audit-log?kind=gateway-settings&limit=10');
  expect(log.status).toBe(200);
  expect(log.body.items.length).toBeGreaterThan(0);
  await api(request, 'DELETE', 'gateway-settings/default', undefined, TOKEN, { 'if-match': '*' });
  clean(page, { allow: [/422/, /Failed to load resource/] });
});

test('Egress: Regel je Team anlegen und löschen', async ({ page, request }) => {
  await ensure(request, 'organizations', { metadata: { name: ORG }, spec: {} });
  await ensure(request, 'teams', { metadata: { name: TEAM }, spec: { organization: ORG } });
  await useToken(page);
  await gotoReal(page, '/egress');
  await page.getByTestId('create-egress').click();
  const dlg = page.getByTestId('egress-form');
  await dlg.getByRole('textbox', { name: 'Name', exact: true }).fill(`e144-${RUN}`);
  await dlg.getByRole('textbox', { name: 'Ziel', exact: true }).fill(TEAM);
  await dlg.getByRole('textbox', { name: 'Erlaubte Ziele', exact: true }).fill('pypi.org\n*.pythonhosted.org');
  await dlg.getByRole('textbox', { name: 'Gesperrte Ziele', exact: true }).fill('evil.example');
  await dlg.getByRole('button', { name: 'Anlegen' }).click();
  await expect(dlg).toBeHidden();
  const table = page.getByTestId('egress-table');
  await expect(table).toContainText(`e144-${RUN}`);
  await expect(table).toContainText('evil.example');
  await page.screenshot({ path: `${OUT}/screens/echt-egress-hell-desktop.png`, fullPage: true });
  const r = await api(request, 'GET', `egress-policies/e144-${RUN}`);
  expect(r.body.spec).toMatchObject({ scope: { level: 'team', target: TEAM }, allow: ['pypi.org', '*.pythonhosted.org'], deny: ['evil.example'] });

  // Globale Regel mit Modellgruppen-Ebene gibt es nicht; ungültiges Muster wird abgelehnt.
  await page.getByTestId('create-egress').click();
  await dlg.getByRole('textbox', { name: 'Name', exact: true }).fill(`e144-bad-${RUN}`);
  await pick(page, dlg, 'Ebene', 'Global (alle Keys)');
  await dlg.getByRole('textbox', { name: 'Erlaubte Ziele', exact: true }).fill('a b/c');
  await dlg.getByRole('button', { name: 'Anlegen' }).click();
  await expect(dlg).toContainText('Muster');
  await page.keyboard.press('Escape');

  await table.getByRole('button', { name: `Aktionen für e144-${RUN}` }).click();
  await page.getByRole('menuitem', { name: /Löschen/ }).click();
  await page.getByRole('button', { name: 'Löschen', exact: true }).click();
  await expect(table).not.toContainText(`e144-${RUN}`);
  clean(page);
});

test('Webhooks: Secret-Verweis, Test senden, Startkonfiguration nur lesbar', async ({ page, request }) => {
  const secret = `e144-hmac-${RUN}`;
  await ensure(request, 'secrets', { metadata: { name: secret }, spec: { data: { value: { value: 'e144-sehr-geheim' } } } });
  await useToken(page);
  await gotoReal(page, '/webhooks');
  await expect(page.getByTestId('config-webhooks')).toContainText('Keine Webhooks in der Startkonfiguration');
  await page.getByTestId('create-webhook').click();
  const dlg = page.getByTestId('webhook-form');
  await dlg.getByRole('textbox', { name: 'Name', exact: true }).fill(`e144-${RUN}`);
  await dlg.getByRole('textbox', { name: 'URL', exact: true }).fill('https://hooks.example.org/aigw');
  await dlg.getByLabel('approval.requested').check();
  await dlg.getByLabel('run.policy_denied').check();
  await pick(page, dlg, 'Signatur-Secret', secret);
  await dlg.getByRole('button', { name: 'Anlegen' }).click();
  await expect(dlg).toBeHidden();
  const table = page.getByTestId('webhooks-table');
  await expect(table).toContainText(`e144-${RUN}`);
  await expect(table).toContainText(secret);
  await page.screenshot({ path: `${OUT}/screens/echt-webhooks-hell-desktop.png`, fullPage: true });
  const w = await api(request, 'GET', `webhooks/e144-${RUN}`);
  expect(w.body.spec).toMatchObject({ events: ['approval.requested', 'run.policy_denied'], secret: { secret } });

  // Test senden: Ergebnis als Meldung (Ziel im Test nicht erreichbar → Fehler, aber Antwort 200).
  await table.getByRole('button', { name: `Aktionen für e144-${RUN}` }).click();
  await page.getByRole('menuitem', { name: /Test senden/ }).click();
  await expect(page.getByText(/Testereignis (zugestellt|fehlgeschlagen)/)).toBeVisible({ timeout: 15_000 });

  // Privates Ziel: SSRF-Schutz.
  await page.getByTestId('create-webhook').click();
  await dlg.getByRole('textbox', { name: 'Name', exact: true }).fill(`e144-intern-${RUN}`);
  await dlg.getByRole('textbox', { name: 'URL', exact: true }).fill('http://127.0.0.1:9/x');
  await dlg.getByRole('button', { name: 'Anlegen' }).click();
  await expect(dlg).toContainText('url:');
  await page.keyboard.press('Escape');

  // Audit ohne Geheimnis.
  const log = await api(request, 'GET', 'audit-log?limit=200');
  expect(JSON.stringify(log.body)).not.toContain('e144-sehr-geheim');
  await api(request, 'DELETE', `webhooks/e144-${RUN}`, undefined, TOKEN, { 'if-match': '*' });
  clean(page, { allow: [/422/, /Failed to load resource/] });
});

test('Mock-Modus: Einstellungen, Egress, Webhooks', async ({ page }) => {
  await goto(page, '/settings');
  const row = page.getByTestId('runtime-settings').getByTestId('setting-runs.profile');
  await expect(row.getByTestId('setting-value')).toHaveText('strict');
  await expect(row).toContainText('UI');
  await goto(page, '/egress');
  await expect(page.getByTestId('egress-table')).toContainText('platform-github');
  await goto(page, '/webhooks');
  await expect(page.getByTestId('webhooks-table')).toContainText('ops-approvals');
  await expect(page.getByTestId('config-webhooks')).toContainText('aus Konfigurationsdatei, nur lesbar');
  await page.screenshot({ path: `${OUT}/screens/mock-webhooks-hell-desktop.png`, fullPage: true });
  clean(page);
});
