// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Läufe der Lauf-Kontrolle (AIGW-129/131) und ihre Zeitleiste (AIGW-139): Liste mit Suche/Filtern, Detail,
// Zeitleiste aus Lauf-Ereignissen und Request-Log (paginiert, Filter nach Art), Export JSON/NDJSON,
// Sperren einzeln und Not-Aus je Key/Team, Ausstellen durch Admins (AIGW-143).
import { api, listPage, unwrap, type Page, type Schemas } from './client';

export type Run = Schemas['Run'];
export type RunDetail = Schemas['RunDetail'];
export type RunTrace = Schemas['RunTrace'];
export type RunTraceEntry = Schemas['RunTraceEntry'];
export type RunStatus = Schemas['RunStatus'];
export type RunOrigin = Schemas['RunOrigin'];
export type AutoSessionKind = Schemas['AutoSessionKind'];

export interface RunQuery {
  apiKey?: string;
  team?: string;
  status?: RunStatus;
  tainted?: boolean;
  sensitive?: boolean;
  denied?: boolean;
  triggerRef?: string;
  agent?: string;
  subject?: string;
  from?: string;
  to?: string;
  /** Herkunft: ausgestellt (`token`) bzw. automatisch (`auto`, AIGW-163). */
  origin?: RunOrigin;
}

/** Zuordnung automatischer Läufe (AIGW-163) für die Anzeige. */
export const SESSION_KIND_LABEL: Record<AutoSessionKind, string> = {
  'mcp-session': 'MCP-Session',
  conversation: 'Gespräch',
  client: 'Key + Client',
};

/** Auslöser bzw. Zuordnung eines Laufs, kurz (Liste, Detail). */
export function runOriginText(r: Pick<Run, 'origin' | 'sessionKind' | 'sessionRef' | 'trigger'>): { title: string; sub: string } {
  if (r.origin === 'auto') {
    return { title: r.sessionKind ? SESSION_KIND_LABEL[r.sessionKind] : 'automatisch', sub: `automatisch${r.sessionRef ? ` · #${r.sessionRef}` : ''}` };
  }
  return { title: r.trigger.ref ?? '–', sub: `${r.trigger.kind}${r.trigger.trusted ? '' : ' · nicht vertrauenswürdig'}` };
}

export const runs = (q: RunQuery, limit = 50, cursor?: string): Promise<Page<Run>> =>
  listPage<Run>('/admin/api/v1/runs', q as Record<string, string | number | boolean | undefined>, limit, cursor);

export const run = (id: string) => unwrap<RunDetail>(api.GET('/admin/api/v1/runs/{id}', { params: { path: { id } } }));

export const runTrace = (id: string, kind?: string, limit = 200, cursor?: string) =>
  unwrap<RunTrace>(
    api.GET('/admin/api/v1/runs/{id}/trace', {
      params: { path: { id }, query: { limit, ...(cursor ? { cursor } : {}), ...(kind ? { kind } : {}) } },
    }),
  );

/** Export der Zeitleiste als Text (Datei-Download im Aufrufer); wird auditiert. */
export const runTraceExport = (id: string, format: 'json' | 'ndjson', kind?: string) =>
  unwrap<string>(
    api.GET('/admin/api/v1/runs/{id}/trace/export', {
      params: { path: { id }, query: { format, ...(kind ? { kind } : {}) } },
      parseAs: 'text',
    }),
  );

export const revokeRun = (id: string, reason?: string) =>
  unwrap<Run>(api.POST('/admin/api/v1/runs/{id}/revoke', { params: { path: { id } }, body: { reason: reason || null } }));

/** Laufkennung für einen API-Key ausstellen (Admin, AIGW-143); `token` steht nur in dieser Antwort. */
export const issueRun = (body: Schemas['IssueRunInput']) => unwrap<Schemas['IssuedRunInfo']>(api.POST('/admin/api/v1/runs', { body }));

export const revokeAllRuns = (target: { apiKey: string } | { team: string }, reason?: string) =>
  unwrap<Schemas['RevokeAllResult']>(api.POST('/admin/api/v1/runs:revoke-all', { body: { ...target, reason: reason || null } }));

/** Zustand für Anzeige (Ton, Text). */
export function runStatus(r: Pick<Run, 'status'>): { tone: 'success' | 'danger' | 'neutral'; label: string } {
  return r.status === 'active' ? { tone: 'success', label: 'aktiv' } : r.status === 'revoked' ? { tone: 'danger', label: 'gesperrt' } : { tone: 'neutral', label: 'abgelaufen' };
}

/** Darstellung je Art der Zeitleiste; unbekannte Arten (neuere Versionen, z. B. Freigaben) generisch. */
export interface KindStyle {
  label: string;
  tone: 'neutral' | 'accent' | 'success' | 'warning' | 'danger' | 'info';
  group: 'run' | 'llm' | 'tool' | 'policy' | 'egress' | 'state' | 'approval' | 'other';
}
const KINDS: Record<string, KindStyle> = {
  issued: { label: 'Ausgestellt', tone: 'accent', group: 'run' },
  revoked: { label: 'Gesperrt', tone: 'danger', group: 'run' },
  tainted: { label: 'tainted', tone: 'warning', group: 'state' },
  sensitive: { label: 'sensitive', tone: 'warning', group: 'state' },
  denied: { label: 'Abgelehnt', tone: 'danger', group: 'policy' },
  'tool-call': { label: 'Tool-Aufruf', tone: 'info', group: 'tool' },
  mcp: { label: 'MCP-Anfrage', tone: 'info', group: 'tool' },
  llm: { label: 'LLM-Aufruf', tone: 'success', group: 'llm' },
  egress: { label: 'Egress', tone: 'neutral', group: 'egress' },
  // AIGW-132: Freigabeanträge (Sprung zur Freigabe über data.approvalId).
  'approval-requested': { label: 'Freigabe beantragt', tone: 'warning', group: 'approval' },
  'approval-decided': { label: 'Freigabe entschieden', tone: 'accent', group: 'approval' },
  'approval-executed': { label: 'Freigabe ausgeführt', tone: 'success', group: 'approval' },
  // AIGW-157: Tool-Aufruf ohne Upstream-Anmeldung (Code, Verfahren, Agent – nie Tokens).
  'mcp.authorization_required': { label: 'Anmeldung nötig', tone: 'warning', group: 'tool' },
};
export function kindStyle(kind: string): KindStyle {
  if (KINDS[kind]) return KINDS[kind];
  if (kind.startsWith('approval')) return { label: kind, tone: 'accent', group: 'approval' };
  return { label: kind, tone: 'neutral', group: 'other' };
}

/** Filtergruppen der Zeitleiste → `kind=` der API (leer = alle). */
export const TRACE_FILTERS: { value: string; label: string; kinds: string }[] = [
  { value: '', label: 'Alle Ereignisse', kinds: '' },
  { value: 'llm', label: 'LLM-Aufrufe', kinds: 'llm' },
  { value: 'tool', label: 'Tool-Aufrufe', kinds: 'tool-call,mcp,denied,mcp.authorization_required' },
  { value: 'policy', label: 'Ablehnungen', kinds: 'denied' },
  { value: 'state', label: 'Zustand & Sperre', kinds: 'issued,tainted,sensitive,revoked' },
  { value: 'egress', label: 'Egress', kinds: 'egress' },
  { value: 'approval', label: 'Freigaben', kinds: 'approval-requested,approval-decided,approval-executed' },
];
