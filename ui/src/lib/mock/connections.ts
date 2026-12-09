// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock der Verbindungen je Nutzer (AIGW-155): „Meine Verbindungen“ (oauth2-user, user-token) und die Admin-Sicht.
// Tokens gibt es im Mock nicht – nur Zustände und Zeitpunkte.

type Obj = Record<string, unknown>;
export type MockResult = { status: number; body?: unknown; headers?: Record<string, string> };

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const H = 3600_000;

type Conn = { id: string; user: string; server: string; profile: string; method: string; status: string; issuer?: string; scopes?: string; help?: string; created?: number; used?: number; expires?: number; failures?: number; lastError?: string };

let STATE: Conn[] | null = null;
function conns(): Conn[] {
  if (STATE) return STATE;
  const now = Date.now();
  STATE = [
    { id: '0190c0de-5555-7000-8000-000000000001', user: 'mock-admin', server: 'github', profile: 'default', method: 'oauth2-user', status: 'connected', issuer: 'https://github.com/login/oauth', scopes: 'repo read:org', created: now - 9 * 24 * H, used: now - 0.2 * H, expires: now + 7 * H },
    { id: '0190c0de-5555-7000-8000-000000000002', user: 'mock-admin', server: 'jira', profile: 'default', method: 'user-token', status: 'not-connected', help: 'API-Token unter id.atlassian.com → Sicherheit → API-Token anlegen.' },
    { id: '0190c0de-5555-7000-8000-000000000003', user: 'mock-admin', server: 'm365', profile: 'graph-user', method: 'oauth2-user', status: 'expired', issuer: 'https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0', scopes: 'Mail.Read offline_access', created: now - 40 * 24 * H, used: now - 26 * H, failures: 1, lastError: 'invalid_grant' },
    { id: '0190c0de-5555-7000-8000-000000000004', user: 'anna', server: 'github', profile: 'default', method: 'oauth2-user', status: 'connected', issuer: 'https://github.com/login/oauth', scopes: 'repo', created: now - 3 * 24 * H, used: now - 2 * H, expires: now + 5 * H },
    { id: '0190c0de-5555-7000-8000-000000000005', user: 'bob', server: 'github', profile: 'default', method: 'oauth2-user', status: 'needs-consent', issuer: 'https://github.com/login/oauth', scopes: 'repo', created: now - 12 * 24 * H, used: now - 50 * H, lastError: 'insufficient_scope' },
  ];
  return STATE;
}

const connectUrl = (c: Conn) => `/admin/connect/${encodeURIComponent(c.server)}?profile=${encodeURIComponent(c.profile)}`;

function mine(c: Conn): Obj {
  const out: Obj = { server: c.server, profile: c.profile, method: c.method, status: c.status, connectUrl: connectUrl(c) };
  if (c.help) out.help = c.help;
  if (c.status !== 'not-connected') {
    if (c.issuer) out.issuer = c.issuer;
    if (c.scopes) out.scopes = c.scopes;
    if (c.created) out.connectedAt = iso(c.created);
    if (c.used) out.lastUsedAt = iso(c.used);
    if (c.expires) out.accessExpiresAt = iso(c.expires);
  }
  return out;
}

function admin(c: Conn): Obj {
  return {
    id: c.id,
    user: c.user,
    server: c.server,
    profile: c.profile,
    method: c.method,
    status: c.status,
    issuer: c.issuer,
    scopes: c.scopes,
    refreshable: c.method === 'oauth2-user',
    failures: c.failures ?? 0,
    lastError: c.lastError,
    accessExpiresAt: c.expires ? iso(c.expires) : undefined,
    createdAt: c.created ? iso(c.created) : undefined,
    updatedAt: c.created ? iso(c.created) : undefined,
    lastUsedAt: c.used ? iso(c.used) : undefined,
  };
}

export function connectionsMock(method: string, parts: string[], q: URLSearchParams, text: string): MockResult | null {
  const now = Date.now();
  if (parts[0] === 'me' && parts[1] === 'mcp-connections') {
    const own = conns().filter((c) => c.user === 'mock-admin');
    if (method === 'GET' && !parts[2]) return { status: 200, body: { user: 'mock-admin', items: own.map(mine) } };
    const profile = q.get('profile') ?? 'default';
    const c = own.find((x) => x.server === parts[2] && x.profile === profile);
    if (!c) return { status: 404, body: { type: 'urn:aigw:problem:not-found', title: 'Nicht gefunden', status: 404, code: 'not-found', detail: 'Keine Verbindung' } };
    if (method === 'PUT' && parts[3] === 'token') {
      const b = JSON.parse(text || '{}') as { token?: string };
      if (!b.token?.trim()) return { status: 422, body: { type: 'urn:aigw:problem:validation-failed', title: 'Ungültige Eingabe', status: 422, code: 'validation-failed', detail: 'token: Pflichtfeld' } };
      Object.assign(c, { status: 'connected', created: now, used: undefined, expires: now + 90 * 24 * H });
      return { status: 204 };
    }
    if (method === 'DELETE') {
      Object.assign(c, { status: 'not-connected', created: undefined, used: undefined, expires: undefined, issuer: c.method === 'oauth2-user' ? undefined : c.issuer });
      return { status: 204 };
    }
    return null;
  }
  if (parts[0] === 'mcp-connections') {
    if (method === 'GET' && !parts[1]) {
      const items = conns()
        .filter((c) => c.status !== 'not-connected')
        .filter((c) => (!q.get('server') || c.server === q.get('server')) && (!q.get('user') || c.user === q.get('user')) && (!q.get('status') || c.status === q.get('status')))
        .map(admin);
      return { status: 200, body: { items } };
    }
    if (method === 'DELETE' && parts[1]) {
      const c = conns().find((x) => x.id === parts[1]);
      if (!c) return { status: 404, body: { type: 'urn:aigw:problem:not-found', title: 'Nicht gefunden', status: 404, code: 'not-found', detail: null } };
      c.status = 'revoked';
      return { status: 204 };
    }
  }
  return null;
}
