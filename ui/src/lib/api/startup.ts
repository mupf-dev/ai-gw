// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Startkonfiguration (AIGW-145): wirksame Werte mit Herkunft (redigiert) und Startup-Overrides – neustartpflichtige
// Startwerte, in der UI geändert und beim nächsten Start übernommen. YAML/Umgebung haben Vorrang.
import { api, unwrap, unwrapVersioned, type Schemas } from './client';
import { OTLP_CONTENT } from '../startupHints';

type S = Schemas;
export type EffectiveConfig = S['EffectiveConfig'];
export type EffectiveField = S['EffectiveField'];
export type StartupOverridesView = S['StartupOverridesView'];
export type OverrideField = S['OverrideField'];
export type Origin = S['Origin'];

export const startupConfig = {
  /** Wirksame Startkonfiguration dieser Instanz (nur globale Admins). */
  effective: () => unwrap<EffectiveConfig>(api.GET('/admin/api/v1/config/effective')),
  /** Änderbare Startwerte: aktuell ↔ beim nächsten Start. */
  overrides: () => unwrapVersioned<StartupOverridesView>(api.GET('/admin/api/v1/config/startup-overrides')),
  /** Ersetzt alle Overrides (If-Match: ETag aus `overrides()`). */
  save: (values: Record<string, unknown>, etag: string | null) =>
    unwrapVersioned<StartupOverridesView>(
      api.PUT('/admin/api/v1/config/startup-overrides', { body: { values } as never, headers: { 'If-Match': etag ?? '*' } } as never),
    ),
};

export const ORIGIN_LABEL: Record<Origin, string> = {
  default: 'Standard',
  yaml: 'YAML-Datei',
  env: 'Umgebung',
  override: 'UI (Start)',
  resource: 'UI (live)',
};

export const GROUP_LABEL: Record<string, string> = {
  runs: 'Lauf-Kontrolle',
  'mcp.builtin.approval_status': 'Werkzeug approval_status',
  mcp: 'MCP-Gateway',
  'mcp.upstream': 'MCP: Verbindungen je Identität',
  'mcp.auth': 'MCP: Upstream-Anmeldung',
  egress: 'Egress-Proxy',
  events: 'Ereignis-Webhooks',
  'observe.otlp': 'OpenTelemetry (OTLP)',
  'observe.notices': 'Hinweise an die Anwendung',
  server: 'Instanz',
  tls: 'TLS (Schlüsselaustausch)',
};

/** Auswahlwerte (Aufzählungen und optionale Wahrheitswerte; `null` = laut Profil). */
export const STARTUP_ENUMS: Record<string, string[]> = {
  'egress.sni': ['require', 'match', 'off'],
  'runs.auto': ['session', 'off'],
  'mcp.auth.claims_challenge': ['http-401', 'tool-error'],
  'tls.key_exchange': ['hybrid-preferred', 'hybrid-only', 'classic'],
  'observe.otlp.content': [...OTLP_CONTENT],
  'observe.notices.detail': ['full', 'codes'],
};
/** Optionale Texte: leer = nicht gesetzt (`null`, z. B. Ursprung von admin.auth.oidc.redirect_url). */
export const NULLABLE_STRING = new Set(['mcp.auth.public_base_url']);
export const NULLABLE_BOOL = new Set(['runs.require_run', 'runs.rules.sensitive_egress']);
export const ROLES = ['llm', 'mcp', 'egress'];
