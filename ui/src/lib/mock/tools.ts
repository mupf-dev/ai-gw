// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock-Daten des Tool-Inventars (AIGW-87/162) für die fiktive Acme GmbH: Tools aus LLM-Anfragen (Client) und von
// MCP-Servern hinter /mcp (tools/list, Herkunft = Server, Gateway-MCP) mit Status, Zählern und „zuletzt gesehen“.
// Die Zeitstempel sind relativ zur Ladezeit, damit „vor … s“ in Screenshots lebendig wirkt.
import type { components } from '../api/schema';

type ToolItem = components['schemas']['ToolItem'];

const M = 60_000;
const iso = (t: number) => new Date(t).toISOString();
const id = (n: number) => `0190c0de-5555-7000-8000-${String(n).padStart(12, '0')}`;
const hash = (n: number) => n.toString(16).padStart(32, '0');

export function toolsMock(q: URLSearchParams): { items: ToolItem[]; nextCursor: null } {
  const now = Date.now();
  const mk = (n: number, o: Partial<ToolItem> & Pick<ToolItem, 'name' | 'origin'>): ToolItem => ({
    id: id(n),
    kind: 'function',
    gatewayMcp: false,
    classification: null,
    client: 'claude-code/2.1',
    organization: 'acme',
    team: 'platform',
    apiKey: 'ci-agent',
    firstSeen: iso(now - 3 * 24 * 60 * M),
    lastSeen: iso(now - 2 * M),
    requests: 120,
    calls: 14,
    blocked: 0,
    descriptionHash: hash(n * 7919),
    schemaHash: hash(n * 104729),
    hasDescription: true,
    changed: false,
    changedAt: null,
    suspicious: [],
    status: 'new',
    policy: null,
    observedBy: null,
    ...o,
  });
  const items: ToolItem[] = [
    mk(1, { name: 'aigw__web_fetch', origin: 'aigw', gatewayMcp: true, classification: { source: 'untrusted', effect: 'egress' }, lastSeen: iso(now - 12_000), requests: 342, calls: 57, status: 'approved', policy: 'tools-allow-global' }),
    mk(2, { name: 'github__create_issue', origin: 'github', gatewayMcp: true, classification: { source: 'internal', effect: 'write' }, lastSeen: iso(now - 40_000), requests: 210, calls: 9 }),
    mk(3, { name: 'github__delete_repo', origin: 'github', gatewayMcp: true, classification: { source: 'internal', effect: 'write' }, requests: 210, calls: 1, blocked: 211, status: 'blocked', policy: 'tools-block-global' }),
    mk(4, { name: 'jira__search', origin: 'jira', gatewayMcp: true, classification: { source: 'internal', effect: 'read' }, lastSeen: iso(now - 5 * M), requests: 88, calls: 31, changed: true, changedAt: iso(now - 30 * M) }),
    mk(5, { name: 'get_weather', origin: 'client', client: 'acme-portal/4.2', team: 'web', apiKey: 'portal', lastSeen: iso(now - 18 * M), requests: 1290, calls: 402, status: 'approved', policy: 'tools-allow-team-web' }),
    mk(6, { name: 'mcp__notes__read_note', origin: 'notes', client: 'claude-desktop/1.9', lastSeen: iso(now - 3 * 60 * M), requests: 17, calls: 4, suspicious: ['instruction_override'] }),
  ];
  const status = q.get('status');
  const origin = q.get('origin');
  const text = (q.get('q') ?? '').toLowerCase();
  const team = q.get('team');
  return {
    items: items.filter(
      (t) =>
        (!status || t.status === status || (status === 'changed' && t.changed) || (status === 'suspicious' && t.suspicious.length > 0)) &&
        (!origin || t.origin === origin) &&
        (!team || t.team === team) &&
        (!text || t.name.toLowerCase().includes(text)),
    ),
    nextCursor: null,
  };
}
