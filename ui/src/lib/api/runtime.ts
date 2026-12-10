// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Laufzeit-Einstellungen (AIGW-144): GatewaySettings (Name `default`), EgressPolicy, Webhook.
import { api, resource, unwrap, type Schemas } from './client';

type S = Schemas;
export type GatewaySettings = S['GatewaySettings'];
export type GatewaySettingsSpec = S['GatewaySettingsSpec'];
export type SettingField = S['SettingField'];
export type EffectiveSettings = S['EffectiveSettings'];
export type EgressPolicy = S['EgressPolicy'];
export type Webhook = S['Webhook'];
export type ConfigWebhooks = S['ConfigWebhooks'];
export type WebhookTestResult = S['WebhookTestResult'];

export const SETTINGS_NAME = 'default';
const settingsBase = resource<GatewaySettings, S['GatewaySettingsInput']>('gateway-settings');
export const gatewaySettings = {
  ...settingsBase,
  /** Je Feld YAML-Wert, gesetzter und wirksamer Wert, Herkunft. */
  effective: () => unwrap<EffectiveSettings>(api.GET('/admin/api/v1/gateway-settings:effective')),
  /** Speichert die gesetzten Felder (legt `default` an oder ersetzt es). */
  save: (spec: GatewaySettingsSpec, etag: string | null, exists: boolean) =>
    exists
      ? settingsBase.update(SETTINGS_NAME, { metadata: { name: SETTINGS_NAME }, spec }, etag)
      : settingsBase.create({ metadata: { name: SETTINGS_NAME }, spec }),
};

export const egressPolicies = resource<EgressPolicy, S['EgressPolicyInput'], { q?: string; level?: string; target?: string }>('egress-policies');

const webhookBase = resource<Webhook, S['WebhookInput'], { q?: string }>('webhooks');
export const webhooks = {
  ...webhookBase,
  /** Webhooks aus der Startkonfiguration (nur lesbar) und bekannte Ereignistypen. */
  config: () => unwrap<ConfigWebhooks>(api.GET('/admin/api/v1/webhooks:config')),
  /** Testereignis `webhook.test` senden (ein Versuch). */
  test: (name: string) => unwrap<WebhookTestResult>(api.POST('/admin/api/v1/webhooks/{name}/test', { params: { path: { name } } })),
};

/** Gruppen und Beschriftungen der Felder von GatewaySettings (Pfad wie in der Ressource). */
export const SETTING_GROUPS: { title: string; prefix: string }[] = [
  { title: 'Lauf-Kontrolle', prefix: 'runs.' },
  { title: 'Prüfung auf /mcp', prefix: 'mcpGuard.' },
  { title: 'Werkzeug web_fetch', prefix: 'webFetch.' },
  { title: 'Werkzeug approval_status', prefix: 'approvalStatus.' },
  { title: 'Tracing', prefix: 'traces.' },
];

export const SETTING_LABELS: Record<string, string> = {
  'runs.profile': 'Profil',
  'runs.approvalTtlSecs': 'Gültigkeit von Freigabeanträgen (s)',
  'runs.retentionDays': 'Aufbewahrung abgelaufener Läufe (Tage, 0 = unbegrenzt)',
  'runs.taintedWrite': 'Regel tainted + write → Freigabe',
  'mcpGuard.sensitivePii.enabled': 'PII-Maskierung sensibler Ergebnisse',
  'mcpGuard.sensitivePii.config': 'Konfiguration des Plugins pii (JSON)',
  'mcpGuard.injection.enabled': 'Injection-Erkennung',
  'mcpGuard.injection.action': 'Wirkung eines Treffers',
  'mcpGuard.injection.sources': 'Nur Werkzeuge dieser Herkunft (leer = alle)',
  'webFetch.enabled': 'web_fetch anbieten',
  'webFetch.allowDomains': 'Erlaubte Domains (leer = alle öffentlichen)',
  'webFetch.denyDomains': 'Gesperrte Domains',
  'webFetch.allowWhenSensitive': 'Domains auch im Zustand sensitive',
  'webFetch.allowHttp': 'http:// erlauben',
  'webFetch.ports': 'Erlaubte Ports (leer = alle)',
  'webFetch.timeoutSecs': 'Zeitlimit (s, 1–600)',
  'webFetch.maxResponseBytes': 'Größte Antwort (Bytes)',
  'webFetch.maxOutputChars': 'Größte Ausgabe (Zeichen)',
  'webFetch.maxRedirects': 'Weiterleitungen (0–20)',
  'webFetch.contentTypes': 'Erlaubte Content-Types (leer = alle)',
  'webFetch.userAgent': 'User-Agent',
  'approvalStatus.enabled': 'approval_status anbieten',
  'approvalStatus.maxWaitSecs': 'Längstes Warten (s, 0–300)',
  'traces.perRun': 'Ein Trace je Lauf',
};

/** Auswahlwerte für Aufzählungen. */
export const SETTING_ENUMS: Record<string, string[]> = {
  'runs.profile': ['compat', 'strict'],
  'mcpGuard.injection.action': ['signal', 'block'],
};

/** Setzt bzw. entfernt (value = undefined) ein Feld in einer Spezifikation (Punkt-Pfad). */
export function setPath(spec: Record<string, unknown>, path: string, value: unknown): Record<string, unknown> {
  const out = structuredClone(spec);
  const keys = path.split('.');
  let cur = out as Record<string, unknown>;
  for (const k of keys.slice(0, -1)) {
    if (typeof cur[k] !== 'object' || cur[k] === null) cur[k] = {};
    cur = cur[k] as Record<string, unknown>;
  }
  const last = keys[keys.length - 1];
  if (value === undefined) delete cur[last];
  else cur[last] = value;
  return out;
}

/** Wert eines Felds als Text (Anzeige). */
export function showValue(v: unknown): string {
  if (v === null || v === undefined) return '–';
  if (typeof v === 'boolean') return v ? 'an' : 'aus';
  // Listen von Objekten (z. B. mcp.auth.token_targets, AIGW-160) als JSON je Eintrag.
  if (Array.isArray(v)) return v.length ? v.map((x) => (x && typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') : '(leer)';
  if (typeof v === 'object') return Object.keys(v as object).length ? JSON.stringify(v) : '{}';
  return String(v);
}
