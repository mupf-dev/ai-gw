// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock der Laufzeit-Ressourcen (AIGW-144): GatewaySettings (`default`, wirksame Werte je Feld mit Herkunft),
// EgressPolicy und Webhook (CRUD mit ETag, Webhooks der Startkonfiguration, Testversand). Zustand nur im Speicher.
import type { MockResult } from './runs';

type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const t0 = '2026-11-20T08:00:00Z';
const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
let seq = 0;
const uuid = () => `0190e144-${(++seq).toString(16).padStart(4, '0')}-7000-8000-000000000000`;

/** Startwerte (wie aus aigw.yaml) – Grundlage der Feldansicht. */
const YAML: Obj = {
  runs: { profile: 'compat', approvalTtlSecs: 86400, retentionDays: 30, taintedWrite: false },
  mcpGuard: { sensitivePii: { enabled: false, config: {} }, injection: { enabled: true, action: 'signal', sources: [] } },
  webFetch: {
    enabled: true,
    allowDomains: ['docs.rs', '*.python.org'],
    denyDomains: [],
    allowWhenSensitive: [],
    allowHttp: false,
    ports: [80, 443],
    timeoutSecs: 20,
    maxResponseBytes: 5242880,
    maxOutputChars: 100000,
    maxRedirects: 5,
    contentTypes: ['text/*', 'application/json'],
    userAgent: 'ai-gw-web-fetch/mock',
  },
  approvalStatus: { enabled: true, maxWaitSecs: 60 },
  traces: { perRun: true },
};
const YAML_KEY: Record<string, string> = { runs: 'runs', mcpGuard: 'mcp.guard', webFetch: 'mcp.builtin.web_fetch', approvalStatus: 'mcp.builtin.approval_status', traces: 'observe.otlp.traces' };
const snake = (s: string) => s.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

type Store = Map<string, { obj: Obj; v: number }>;
let db: { settings: Store; egress: Store; webhooks: Store } | null = null;
function store() {
  if (db) return db;
  db = { settings: new Map(), egress: new Map(), webhooks: new Map() };
  const m = (name: string) => ({ name, labels: {}, createdAt: t0, updatedAt: t0 });
  db.settings.set('default', { v: 1, obj: { id: uuid(), metadata: m('default'), spec: { runs: { profile: 'strict' }, webFetch: { denyDomains: ['pastebin.com'] } } } });
  db.egress.set('global-registries', { v: 1, obj: { id: uuid(), metadata: m('global-registries'), spec: { scope: { level: 'global' }, allow: ['pypi.org', 'files.pythonhosted.org', 'registry.npmjs.org'], deny: [], enabled: true, description: 'Paketquellen für alle Agenten' } } });
  db.egress.set('platform-github', { v: 1, obj: { id: uuid(), metadata: m('platform-github'), spec: { scope: { level: 'team', target: 'platform' }, allow: ['github.com', '*.github.com'], deny: ['gist.github.com'], enabled: true } } });
  db.webhooks.set('ops-approvals', { v: 1, obj: { id: uuid(), metadata: m('ops-approvals'), spec: { url: 'https://hooks.acme.example/aigw/approvals', events: ['approval.requested', 'approval.decided'], enabled: true, description: 'Freigaben an Teams' } } });
  return db;
}

const problem = (status: number, code: string, title: string, detail?: string): MockResult => ({ status, body: { type: `urn:aigw:problem:${code}`, title, status, code, detail: detail ?? null } });
const tag = (kind: string, name: string, v: number) => `"mock-${kind}-${name}-${v}"`;

function fields(spec: Obj | undefined): Obj[] {
  const out: Obj[] = [];
  const get = (o: Obj | undefined, path: string[]) => path.reduce<any>((a, k) => (a && typeof a === 'object' ? a[k] : undefined), o); // eslint-disable-line @typescript-eslint/no-explicit-any
  const walk = (o: Obj, path: string[]) => {
    for (const [k, v] of Object.entries(o)) {
      const p = [...path, k];
      if (v && typeof v === 'object' && !Array.isArray(v) && k !== 'config') walk(v, p);
      else {
        const set = get(spec, p);
        const key = p[0] === 'runs' && k === 'taintedWrite' ? 'runs.rules.tainted_write' : `${YAML_KEY[p[0]]}.${p.slice(1).map(snake).join('.')}`;
        out.push({ path: p.join('.'), yamlKey: key, yaml: v, ...(set !== undefined ? { value: set } : {}), effective: set !== undefined ? set : v, source: set !== undefined ? 'resource' : 'yaml' });
      }
    }
  };
  walk(YAML, []);
  // Profil strict schaltet abgeleitete Regeln ein (wie der Server).
  const strict = (get(spec, ['runs', 'profile']) ?? 'compat') === 'strict';
  for (const f of out) {
    if (f.path === 'runs.taintedWrite' && f.source === 'yaml') f.effective = strict;
    if (f.path === 'mcpGuard.sensitivePii.enabled' && f.source === 'yaml') f.effective = strict;
  }
  return out;
}

function crud(kind: 'settings' | 'egress' | 'webhooks', method: string, name: string | undefined, text: string, headers: Headers): MockResult {
  const s = store()[kind];
  const label = { settings: 'GatewaySettings', egress: 'EgressPolicy', webhooks: 'Webhook' }[kind];
  if (!name) {
    if (method === 'GET') return { status: 200, body: { items: [...s.values()].map((e) => e.obj) } };
    const body = JSON.parse(text || '{}') as Obj;
    const n: string = body.metadata?.name || (kind === 'settings' ? 'default' : '');
    if (kind === 'settings' && n !== 'default') return problem(422, 'validation-failed', 'Ungültige Eingabe', 'metadata.name: GatewaySettings heißt immer "default"');
    if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(n)) return problem(422, 'validation-failed', 'Ungültige Eingabe', 'ungültiger Name');
    if (s.has(n)) return problem(409, 'conflict', 'Konflikt', `${label} „${n}“ existiert bereits`);
    const obj = { id: uuid(), metadata: { name: n, labels: body.metadata?.labels ?? {}, createdAt: now(), updatedAt: now() }, spec: body.spec ?? {} };
    s.set(n, { obj, v: 1 });
    return { status: 201, body: obj, headers: { ETag: tag(kind, n, 1) } };
  }
  const e = s.get(name);
  if (!e) return problem(404, 'not-found', 'Nicht gefunden', `${label} „${name}“ existiert nicht`);
  if (method === 'GET') return { status: 200, body: e.obj, headers: { ETag: tag(kind, name, e.v) } };
  const im = headers.get('If-Match');
  if (!im) return problem(428, 'precondition-required', 'If-Match fehlt');
  if (im !== '*' && im !== tag(kind, name, e.v)) return problem(412, 'precondition-failed', 'Veraltet');
  if (method === 'DELETE') {
    s.delete(name);
    return { status: 204 };
  }
  if (method === 'PUT') {
    const body = JSON.parse(text || '{}') as Obj;
    e.obj = { ...e.obj, metadata: { ...e.obj.metadata, labels: body.metadata?.labels ?? {}, updatedAt: now() }, spec: body.spec ?? {} };
    e.v += 1;
    return { status: 200, body: e.obj, headers: { ETag: tag(kind, name, e.v) } };
  }
  return { status: 405 };
}

/** Pfade unter /admin/api/v1/ (ohne Präfix); `null` = nicht zuständig. */
export function runtimeMock(method: string, parts: string[], text: string, headers: Headers): MockResult | null {
  const [a, b, c] = parts;
  if (a === 'gateway-settings:effective') {
    const d = store().settings.get('default');
    return {
      status: 200,
      body: {
        exists: !!d,
        ...(d ? { etag: tag('settings', 'default', d.v) } : {}),
        fields: fields(d?.obj.spec),
        restartOnly: ['runs.enabled', 'runs.max_ttl_secs', 'egress.listen', 'egress.ports', 'events.queue_capacity', 'observe.otlp.*'],
      },
    };
  }
  if (a === 'gateway-settings') return crud('settings', method, b, text, headers);
  if (a === 'egress-policies') return crud('egress', method, b, text, headers);
  if (a === 'webhooks:config')
    return {
      status: 200,
      body: {
        webhooks: [{ name: 'siem', url: 'https://siem.acme.example/ingest/aigw', events: ['budget.*', 'run.policy_denied'], secretSource: 'env' }],
        knownEvents: ['budget.warning', 'budget.exhausted', 'tool.changed', 'tool.suspicious', 'run.policy_denied', 'run.injection_signal', 'approval.requested', 'approval.decided', 'webhook.test'],
        testAvailable: true,
      },
    };
  if (a === 'webhooks' && b && c === 'test' && method === 'POST') {
    const w = store().webhooks.get(b);
    if (!w) return problem(404, 'not-found', 'Nicht gefunden', `Webhook „${b}“ existiert nicht`);
    return { status: 200, body: { ok: true, status: 204, signed: !!w.obj.spec.secret, durationMs: 42 } };
  }
  if (a === 'webhooks') return crud('webhooks', method, b, text, headers);
  return null;
}
