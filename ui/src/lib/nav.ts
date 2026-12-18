// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Navigationsstruktur und Seitenkatalog der Admin-UI (AIGW-48, AIGW-49). `ready` = Seite vorhanden,
// sonst zeigt die Shell einen Platzhalter mit der Kurzbeschreibung aus diesem Katalog.
// `adminOnly` = nur für globale Admins in Navigation und Befehlspalette.
import type { IconName } from './ui/Icon.svelte';

export type PageId =
  | 'overview'
  | 'playground'
  | 'models'
  | 'providers'
  | 'secrets'
  | 'prices'
  | 'keys'
  | 'admin-keys'
  | 'teams'
  | 'limits'
  | 'guardrails'
  | 'tools'
  | 'cache'
  | 'mcp'
  | 'approvals'
  | 'egress'
  | 'webhooks'
  | 'costs'
  | 'logs'
  | 'runs'
  | 'audit'
  | 'settings'
  | 'config'
  | 'design'
  | 'connections';

export interface Page {
  id: PageId;
  path: string;
  label: string;
  icon: IconName;
  description: string;
  ready: boolean;
  keywords?: string;
  adminOnly?: boolean;
  /** Seite mit echten Daten der Admin-API: ohne Mock-Modus nur angemeldet (sonst Anmelde-Hinweis). */
  needsAuth?: boolean;
  /** Auch für Self-Service-Nutzer ohne Rolle (AIGW-155). */
  selfService?: boolean;
}

export interface NavGroup {
  label?: string;
  items: Page[];
}

const p = (id: PageId, path: string, label: string, icon: IconName, description: string, ready = false, keywords = ''): Page => ({
  id,
  path,
  label,
  icon,
  description,
  ready,
  keywords,
});

export const PAGES: Record<PageId, Page> = {
  overview: { ...p('overview', '/', 'Übersicht', 'home', 'Kennzahlen des Gateways: Requests, Tokens, Kosten, Latenz, Fehler und Cache-Treffer im Zeitverlauf.', true, 'dashboard start kpi'), needsAuth: true },
  playground: { ...p('playground', '/playground', 'Playground', 'play', 'Modellgruppen im Namen eines Keys ausprobieren: Chat mit Streaming, Parameter, Vergleich bis zu drei Modelle nebeneinander, Kennzahlen je Antwort und Code-Beispiele.', true, 'chat test ausprobieren prompt'), needsAuth: true },
  models: { ...p('models', '/models', 'Modelle & Routen', 'route', 'Modellgruppen mit Aliassen, Routing-Strategie, Fallback-Kette und Einstellungen; Deployments je Gruppe mit Priorität, Gewicht und Kapazität.', true, 'routing deployment fallback alias'), needsAuth: true },
  providers: { ...p('providers', '/providers', 'Anbieter', 'plug', 'Anbieter-Zugangsdaten (OpenAI, Azure, Anthropic, Bedrock, Vertex, Ollama, vLLM …): Werte nur schreibbar, nie lesbar; Verwendung durch Deployments.', true, 'provider upstream credentials zugangsdaten secret'), needsAuth: true },
  secrets: { ...p('secrets', '/secrets', 'Secrets', 'lock', 'Geheimnisse für Webhooks, content-safety und MCP-Server: verschlüsselt, Werte nur schreibbar.', true, 'secret geheimnis hmac token webhook'), needsAuth: true },
  prices: { ...p('prices', '/prices', 'Preise', 'coins', 'Versionierte Preise je Anbieter-Modell (pro 1 Mio. Tokens, je Anfrage/Bild); gültige Versionen sind unveränderlich.', true, 'kosten pricing tokens'), needsAuth: true },
  keys: { ...p('keys', '/keys', 'Keys', 'key', 'Virtuelle API-Keys: Erzeugen (Klartext nur einmal), Rotieren, Sperren; erlaubte Modelle, Budgets und Ratenlimits je Key.', true, 'api schlüssel token virtual'), needsAuth: true },
  teams: { ...p('teams', '/teams', 'Teams & Nutzer', 'users', 'Organisationen, Teams und Nutzer mit Rollen (Admin, Org-/Team-Admin, Betrachter, Auditor) und OIDC-Zuordnung.', true, 'rollen oidc org organisation nutzer'), needsAuth: true },
  'admin-keys': { ...p('admin-keys', '/admin-keys', 'Admin-API-Keys', 'lock', 'Zugänge für Automatisierung (GitOps, CI, Monitoring) zur Admin-API mit Rollen und Ablauf; nur globale Admins.', true, 'admin token automation ci'), adminOnly: true, needsAuth: true },
  limits: { ...p('limits', '/limits', 'Limits & Budgets', 'gauge', 'Budgets je Organisation, Team und Key mit Verbrauch im laufenden Zeitraum (Tag/Woche/Monat/gesamt) und Warnschwellen.', true, 'rate budget quota kosten verbrauch'), needsAuth: true },
  guardrails: { ...p('guardrails', '/guardrails', 'Guardrails & Plugins', 'shield', 'Plugin-Bindungen je Ebene (PII, Prompt-Filter, content-safety, Webhooks) mit Reihenfolge, Vererbung, Sperre und Fehlermodus.', true, 'pii moderation wasm webhook plugin bindung failmode'), needsAuth: true },
  tools: { ...p('tools', '/tools', 'Tools', 'puzzle', 'Inventar der Tools, die Anwendungen mitschicken (Herkunft, MCP-Server, Client, Nutzung, geänderte oder verdächtige Beschreibungen) mit Freigeben/Sperren je Ebene und Tool-Richtlinien.', true, 'tool function mcp freigabe sperre inventar richtlinie'), needsAuth: true },
  cache: p('cache', '/cache', 'Cache', 'database', 'Exakter und semantischer Cache: Trefferquote, Ersparnis, TTL-Regeln, Vektorindex und gezieltes Leeren.', false, 'semantic vector ttl'),
  connections: { ...p('connections', '/connections', 'Meine Verbindungen', 'user', 'Eigene Anmeldungen bei MCP-Servern: mit OAuth verbinden, eigenes Token hinterlegen, Status (verbunden, abgelaufen, widerrufen) und Trennen – Tokens bleiben verschlüsselt im Gateway.', true, 'oauth verbinden token self-service github mcp anmeldung'), needsAuth: true, selfService: true },
  mcp: { ...p('mcp', '/mcp', 'MCP-Server', 'network', 'Angebundene MCP-Server mit Verbindungszustand (verbunden, gestört, unbenutzt, deaktiviert), Fehlern und Fehlversuchen.', true, 'tools model context protocol status'), needsAuth: true },
  approvals: { ...p('approvals', '/approvals', 'Freigaben', 'check-circle', 'Freigabeanträge für Tool-Aufrufe von Agenten (Lauf-Kontrolle): Lauf, Agent, Auslöser, Tool, Argumente mit SHA-256; freigeben oder ablehnen im Vier-Augen-Prinzip, genau einmal ausführbar.', true, 'approval freigabe genehmigung vier-augen agent tool lauf pförtner'), needsAuth: true },
  egress: { ...p('egress', '/egress', 'Egress', 'external', 'Zusätzliche Allow-/Denylisten des Egress-Proxys je Ebene (global, Organisation, Team, Key); wirken ohne Neustart zusätzlich zur Startkonfiguration, Sperren gewinnen.', true, 'egress proxy allowlist denylist domain ausgehend'), needsAuth: true },
  webhooks: { ...p('webhooks', '/webhooks', 'Webhooks', 'bell', 'Ereignis-Webhooks (Budget, Tools, Lauf-Kontrolle, Freigaben) mit Signatur-Secret, aktiv/inaktiv und Testversand; Webhooks der Startkonfiguration nur lesbar.', true, 'webhook ereignis event hmac signatur benachrichtigung'), adminOnly: true, needsAuth: true },
  costs: { ...p('costs', '/costs', 'Kosten', 'trend-up', 'Kostenanalyse: Verlauf gestapelt nach Team, Modell, Anbieter oder Key, Vergleich mit der Vorperiode, Kosten je Anfrage und Token, Ersparnis durch Caching, Plugin-Kosten, Budget-Prognosen und Chargeback-Export (CSV/JSON).', true, 'finops kosten chargeback budget prognose export showback ersparnis'), needsAuth: true },
  logs: { ...p('logs', '/logs', 'Logs', 'list', 'Request-Explorer: Filter nach Status, Modell, Key, Team und Zeitraum; Detailansicht mit Request, Response, Fallback-Versuchen und Zeitleiste.', true, 'requests traces explorer'), needsAuth: true },
  runs: { ...p('runs', '/runs', 'Läufe', 'activity', 'Agentenläufe mit Laufkennung: Zustand (tainted/sensitive), Ablehnungen, Sperren und Not-Aus; Zeitleiste je Lauf mit LLM- und Tool-Aufrufen, Egress und Export.', true, 'run lauf agent trace zeitleiste taint not-aus traceability'), needsAuth: true },
  audit: { ...p('audit', '/audit', 'Audit', 'clipboard', 'Änderungsprotokoll der Steuerungsebene: wer hat wann was geändert (Vorher/Nachher), Filter, Export als JSON Lines.', true, 'änderungen protokoll compliance siem'), needsAuth: true },
  settings: p('settings', '/settings', 'Einstellungen', 'settings', 'Anmeldung und Rollen, Lauf-Kontrolle & Werkzeuge (Laufzeit-Einstellungen ohne Neustart), Darstellung, Datenquelle (Mock-Modus), Hinweis auf GitOps (YAML-Import/-Export).', true, 'theme darstellung mock laufzeit profil web_fetch'),
  config: { ...p('config', '/config', 'YAML-Import/-Export', 'file-text', 'Ressourcen als YAML-Manifeste exportieren (gesamt, je Art, Organisation, Team oder Ressource) und mit Trockenlauf, Diff und Bestätigung importieren.', true, 'gitops yaml export import apply diff manifest'), needsAuth: true },
  design: p('design', '/design', 'Design-System', 'sparkles', 'Komponentenübersicht des Design-Systems (Entwicklerseite).', true, 'komponenten tokens ui kit'),
};

export const NAV: NavGroup[] = [
  { items: [PAGES.overview, PAGES.playground] },
  { label: 'Gateway', items: [PAGES.models, PAGES.providers, PAGES.secrets, PAGES.prices, PAGES.guardrails, PAGES.tools, PAGES.cache, PAGES.mcp, PAGES.egress, PAGES.runs, PAGES.approvals, PAGES.webhooks] },
  { label: 'Zugriff', items: [PAGES.keys, PAGES.teams, PAGES.limits, PAGES['admin-keys'], PAGES.connections] },
  { label: 'Beobachten', items: [PAGES.costs, PAGES.logs, PAGES.audit] },
];

export const NAV_FOOTER: Page[] = [PAGES.config, PAGES.settings];

/**
 * Detailseiten (D8/F136): Pfad → Bereichsseite (Navigation, Titel, Anmeldung) und Art des Objekts.
 * Der Name steht URL-kodiert im letzten Segment.
 */
export type DetailKind = 'key' | 'team' | 'organization' | 'user' | 'model-group' | 'deployment' | 'run';
export const DETAIL_ROUTES: { re: RegExp; page: PageId; kind: DetailKind }[] = [
  { re: /^\/keys\/([^/]+)$/, page: 'keys', kind: 'key' },
  { re: /^\/teams\/([^/]+)$/, page: 'teams', kind: 'team' },
  { re: /^\/organizations\/([^/]+)$/, page: 'teams', kind: 'organization' },
  { re: /^\/users\/([^/]+)$/, page: 'teams', kind: 'user' },
  { re: /^\/models\/([^/]+)$/, page: 'models', kind: 'model-group' },
  { re: /^\/deployments\/([^/]+)$/, page: 'models', kind: 'deployment' },
  { re: /^\/runs\/([^/]+)$/, page: 'runs', kind: 'run' },
];

/** Pfad einer Detailseite. */
export function detailPath(kind: DetailKind, name: string): string {
  const base = { key: '/keys', team: '/teams', organization: '/organizations', user: '/users', 'model-group': '/models', deployment: '/deployments', run: '/runs' }[kind];
  return `${base}/${encodeURIComponent(name)}`;
}

export function detailForPath(path: string): { page: Page; kind: DetailKind; name: string } | undefined {
  const clean = path.split('?')[0].replace(/\/+$/, '');
  for (const d of DETAIL_ROUTES) {
    const m = d.re.exec(clean);
    if (m) {
      try {
        return { page: PAGES[d.page], kind: d.kind, name: decodeURIComponent(m[1]) };
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

export function pageForPath(path: string): Page | undefined {
  const clean = path.split('?')[0].replace(/\/+$/, '') || '/';
  return Object.values(PAGES).find((pg) => pg.path === clean) ?? detailForPath(clean)?.page;
}
