// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock der Startkonfiguration (AIGW-145): wirksame Werte mit Herkunft (Geheimnisse redigiert) und Startup-Overrides
// (aktuell ↔ beim nächsten Start, „durch Deployment festgelegt“, If-Match). Zustand nur im Speicher.
import type { MockResult } from './runs';
import { OTLP_CONTENT } from '../startupHints';

type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

/** Änderbare Startwerte: [Pfad, Gruppe, Wert ohne Override, Herkunft, Umgebungsvariable]. */
const BASE: [string, string, unknown, string, string?][] = [
  ['runs.enabled', 'runs', true, 'default'],
  ['runs.default_ttl_secs', 'runs', 28800, 'default'],
  ['runs.max_ttl_secs', 'runs', 86400, 'yaml'],
  ['runs.sync_interval_ms', 'runs', 1000, 'env', 'AIGW_RUNS__SYNC_INTERVAL_MS'],
  ['runs.require_run', 'runs', null, 'default'],
  ['runs.rules.sensitive_egress', 'runs', null, 'default'],
  ['runs.auto', 'runs', 'session', 'default'],
  ['runs.auto_idle_secs', 'runs', 1800, 'default'],
  ['mcp.builtin.approval_status.max_waiters', 'mcp.builtin.approval_status', 1000, 'default'],
  ['mcp.builtin.approval_status.max_waiters_per_key', 'mcp.builtin.approval_status', 20, 'default'],
  ['mcp.builtin.approval_status.poll_interval_ms', 'mcp.builtin.approval_status', 1000, 'default'],
  ['egress.enabled', 'egress', false, 'default'],
  ['egress.listen', 'egress', '0.0.0.0:4003', 'default'],
  ['egress.ports', 'egress', [443, 80], 'default'],
  ['egress.sni', 'egress', 'require', 'default'],
  ['egress.max_connections', 'egress', 4096, 'default'],
  ['egress.idle_timeout_secs', 'egress', 300, 'default'],
  ['events.queue_capacity', 'events', 10000, 'default'],
  ['events.concurrency', 'events', 8, 'default'],
  ['events.dedup', 'events', true, 'default'],
  ['observe.otlp.endpoint', 'observe.otlp', '', 'default'],
  ['observe.otlp.traces.enabled', 'observe.otlp', true, 'default'],
  ['observe.otlp.traces.sampling_ratio', 'observe.otlp', 1, 'default'],
  ['server.roles', 'server', ['llm', 'mcp', 'egress'], 'default'],
  // AIGW-180/181: Kosten-Header und LiteLLM-Kompatibilität.
  ['server.data.cost_headers', 'server.data', true, 'default'],
  ['server.data.litellm_compat', 'server.data', true, 'default'],
  // AIGW-160: MCP-Upstream-Anmeldung (Konzept 20, Stufe 3–5).
  ['mcp.upstream.max_identity_connections', 'mcp.upstream', 2000, 'default'],
  ['mcp.upstream.max_identity_connections_per_server', 'mcp.upstream', 500, 'default'],
  ['mcp.upstream.identity_idle_secs', 'mcp.upstream', 300, 'default'],
  ['mcp.max_sessions_per_user', 'mcp', 100, 'default'],
  ['mcp.auth.claims_challenge', 'mcp.auth', 'http-401', 'default'],
  ['mcp.auth.public_base_url', 'mcp.auth', null, 'default'],
  ['mcp.auth.state_ttl_secs', 'mcp.auth', 600, 'default'],
  ['mcp.auth.token_cache_entries', 'mcp.auth', 10000, 'default'],
  ['mcp.auth.refresh_skew_secs', 'mcp.auth', 120, 'yaml'],
  ['mcp.auth.max_refresh_per_minute', 'mcp.auth', 600, 'default'],
  ['tls.key_exchange', 'tls', 'hybrid-preferred', 'default'],
  ['observe.otlp.metrics.enabled', 'observe.otlp', false, 'default'],
  ['observe.otlp.metrics.interval_ms', 'observe.otlp', 60000, 'default'],
  ['observe.otlp.content', 'observe.otlp', 'off', 'default'],
  ['observe.notices.headers', 'observe.notices', true, 'default'],
  ['observe.notices.detail', 'observe.notices', 'full', 'default'],
  ['observe.notices.body', 'observe.notices', false, 'default'],
];

let state: { values: Obj; rev: number } | null = null;
const st = () => (state ??= { values: { 'egress.ports': [443, 8443] }, rev: 2 });
const tag = (rev: number) => `"startup-${rev}"`;
const problem = (status: number, code: string, title: string, detail?: string): MockResult => ({ status, body: { type: `urn:aigw:problem:${code}`, title, status, code, detail: detail ?? null } });
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

function yaml(values: Obj): string {
  const tree: Obj = {};
  for (const [p, v] of Object.entries(values)) {
    const keys = p.split('.');
    let cur = tree;
    for (const k of keys.slice(0, -1)) cur = cur[k] ??= {};
    cur[keys[keys.length - 1]] = v;
  }
  const out: string[] = [];
  const walk = (o: Obj, ind: string) => {
    for (const [k, v] of Object.entries(o)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        out.push(`${ind}${k}:`);
        walk(v, `${ind}  `);
      } else out.push(`${ind}${k}: ${JSON.stringify(v)}`);
    }
  };
  walk(tree, '');
  return out.length ? `${out.join('\n')}\n` : '';
}

function view(): Obj {
  const s = st();
  // Beim „Start“ des Mocks galten die Overrides von Revision 1.
  const started: Obj = { 'egress.ports': [443] };
  const fields = BASE.map(([path, group, base, origin, envVar]) => {
    const locked = origin !== 'default';
    const value = s.values[path];
    const next = !locked && value !== undefined ? value : base;
    const current = !locked && started[path] !== undefined ? started[path] : base;
    return { path, group, base, origin, ...(envVar ? { envVar } : {}), ...(value !== undefined ? { value } : {}), current, next, locked, pendingRestart: !same(current, next) };
  });
  const applied = Object.fromEntries(Object.entries(s.values).filter(([p]) => BASE.some(([q, , , o]) => q === p && o === 'default')));
  return {
    enabled: true,
    revision: s.rev,
    updatedAt: '2026-12-01T09:00:00Z',
    updatedBy: 'user:alice',
    fields,
    pendingRestart: fields.some((f) => f.pendingRestart),
    startup: { enabled: true, revision: 1, applied: started, ignored: [] },
    yaml: yaml(applied),
  };
}

function effective(): Obj {
  const f = (path: string, value: unknown, origin: string, extra: Obj = {}) => ({
    path,
    section: path.split('.')[0],
    value,
    redacted: false,
    origin,
    restartRequired: true,
    overridable: BASE.some(([p]) => p === path),
    locked: origin === 'yaml' || origin === 'env',
    ...extra,
  });
  return {
    fields: [
      f('server.data.listen', '0.0.0.0:4000', 'yaml'),
      f('server.control.listen', '0.0.0.0:4001', 'yaml'),
      f('server.roles', ['llm', 'mcp', 'egress'], 'default'),
      f('store.url', 'postgres://db.internal:5432/aigw', 'env', { redacted: true, envVar: 'AIGW_STORE__URL' }),
      f('store.max_connections', 20, 'yaml'),
      f('secrets.master_key_file', '<redacted>', 'yaml', { redacted: true }),
      f('counters.backend', 'redis', 'yaml'),
      f('counters.redis_url', 'redis://redis:6379/0', 'env', { redacted: true, envVar: 'AIGW_COUNTERS__REDIS_URL' }),
      f('log.level', 'info', 'default'),
      f('runs.enabled', true, 'default'),
      f('runs.profile', 'strict', 'resource', { restartRequired: false }),
      f('runs.max_ttl_secs', 86400, 'yaml'),
      f('runs.sync_interval_ms', 1000, 'env', { envVar: 'AIGW_RUNS__SYNC_INTERVAL_MS' }),
      f('egress.ports', [443], 'override'),
      f('observe.otlp.endpoint', '', 'default'),
      f('observe.otlp.headers', '<redacted>', 'yaml', { redacted: true }),
      f('mcp.max_sessions_per_user', 100, 'default'),
      f('mcp.upstream.identity_idle_secs', 300, 'default'),
      f('mcp.auth.claims_challenge', 'http-401', 'default'),
      f('mcp.auth.public_base_url', null, 'default'),
      f('mcp.auth.state_ttl_secs', 600, 'default'),
      f('mcp.auth.refresh_skew_secs', 120, 'yaml'),
      f('mcp.auth.token_targets', [{ scope_prefix: 'https://graph.microsoft.com/', hosts: ['mcp.contoso.com', '*.mcp.contoso.com'] }], 'yaml'),
      f('mcp.auth.agent_blueprints', [{ client_id: '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64', modes: [], agents: [] }], 'yaml'),
      f('mcp.auth.allow_dynamic_registration', false, 'default'),
      f('tls.key_exchange', 'hybrid-preferred', 'default'),
      f('observe.otlp.content', 'off', 'default'),
      f('observe.notices.headers', true, 'default'),
      f('observe.notices.detail', 'full', 'default'),
      f('observe.notices.body', false, 'default'),
    ],
    startup: view().startup,
  };
}

/** Pfade unter /admin/api/v1/ (ohne Präfix); `null` = nicht zuständig. */
export function startupMock(method: string, parts: string[], text: string, headers: Headers): MockResult | null {
  if (parts[0] !== 'config') return null;
  if (parts[1] === 'effective' && method === 'GET') return { status: 200, body: effective() };
  if (parts[1] !== 'startup-overrides') return null;
  const s = st();
  if (method === 'GET') return { status: 200, body: view(), headers: { ETag: tag(s.rev) } };
  if (method !== 'PUT') return { status: 405 };
  const im = headers.get('If-Match');
  if (!im) return problem(428, 'precondition-required', 'If-Match fehlt');
  if (im !== '*' && im !== tag(s.rev)) return problem(412, 'precondition-failed', 'Veraltet');
  const values = ((JSON.parse(text || '{}') as Obj).values ?? {}) as Obj;
  for (const [p, v] of Object.entries(values)) {
    const b = BASE.find(([q]) => q === p);
    if (!b) return problem(422, 'validation-failed', 'Ungültige Eingabe', `${p}: nicht per Admin-UI änderbar (nur YAML/Umgebung)`);
    if (b[3] !== 'default') return problem(409, 'conflict', 'Konflikt', `${p}: durch Deployment festgelegt – Configuration as Code hat Vorrang`);
    if (typeof b[2] === 'number' && (typeof v !== 'number' || v < 0)) return problem(422, 'validation-failed', 'Ungültige Eingabe', `${p}: Zahl erwartet`);
    if (p === 'observe.otlp.content' && !(OTLP_CONTENT as readonly unknown[]).includes(v)) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'observe.otlp.content: off, masked oder full');
    if (p === 'observe.notices.detail' && v !== 'full' && v !== 'codes') return problem(422, 'validation-failed', 'Ungültige Eingabe', 'observe.notices.detail: full oder codes');
    if (p === 'runs.sync_interval_ms' && ((v as number) < 100 || (v as number) > 60000)) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'runs.sync_interval_ms: 100–60000');
    if (p === 'mcp.auth.state_ttl_secs' && ((v as number) < 60 || (v as number) > 3600)) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'mcp.auth.state_ttl_secs: 60–3600');
    if (p === 'mcp.auth.public_base_url' && v !== null && !/^https?:\/\/[^/?#\s@]+/.test(String(v))) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'mcp.auth.public_base_url: absolute URL der Steuerebene ohne Query/Fragment');
    if (p === 'runs.default_ttl_secs' && (v as number) < 1) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'runs.default_ttl_secs: 1 bis max_ttl_secs');
  }
  if (!same(values, s.values)) {
    s.values = values;
    s.rev += 1;
  }
  return { status: 200, body: view(), headers: { ETag: tag(s.rev) } };
}
