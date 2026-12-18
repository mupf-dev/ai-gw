// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock-Backend der Admin-API (AIGW-49): beantwortet im Mock-Modus dieselben Anfragen wie der Server –
// gleiche Pfade, Körper, ETag/If-Match (412), Cursor-Pagination, Problem Details (RFC 9457) und die
// wichtigsten Prüfungen (Namen, Verweise, Löschsperren, Pflichtfelder der Zugangsdaten). So laufen die
// Verwaltungsseiten im Mock- und im Echtbetrieb über denselben Code. Zustand nur im Speicher (Tab).
// Wird erst im Mock-Modus nachgeladen (eigener Chunk).
import type { components } from '../api/schema';
import { CREDENTIAL_FIELDS, NAME_RE } from '../api/resources';
import { MOCK, MOCK_AGENTS, MODEL_GROUPS, ORGS } from './data';
import { toolsMock } from './tools';

type S = components['schemas'];
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Obj = Record<string, any>;
interface Entry {
  obj: Obj;
  v: number;
}

const KINDS = ['organizations', 'teams', 'users', 'api-keys', 'model-groups', 'deployments', 'provider-credentials', 'prices', 'admin-api-keys'] as const;
type Kind = (typeof KINDS)[number];

class Problem extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly title: string,
    readonly detail?: string,
  ) {
    super(title);
  }
}
const notFound = (kind: string, name: string) => new Problem(404, 'not-found', 'Nicht gefunden', `${kind} „${name}“ existiert nicht`);
const invalid = (detail: string) => new Problem(422, 'validation-failed', 'Ungültige Eingabe', detail);
const conflictP = (detail: string) => new Problem(409, 'conflict', 'Konflikt', detail);

let seq = 0;
const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
const uuid = () => `0190${(++seq).toString(16).padStart(4, '0')}-0000-7000-8000-${Math.random().toString(16).slice(2, 14).padEnd(12, '0')}`;
const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function rand(n: number): string {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map((x) => B62[x % 62]).join('');
}

let db: Record<Kind, Map<string, Entry>> | null = null;

function put(kind: Kind, obj: Obj) {
  const name = kind === 'admin-api-keys' ? obj.name : obj.metadata.name;
  store()[kind].set(name, { obj, v: (store()[kind].get(name)?.v ?? 0) + 1 });
}
const all = (kind: Kind) => [...store()[kind].values()].map((e) => e.obj);
const has = (kind: Kind, name: string | null | undefined) => !!name && store()[kind].has(name);
function entry(kind: Kind, name: string): Entry {
  const e = store()[kind].get(name);
  if (!e) throw notFound(kind, name);
  return e;
}
const etag = (kind: Kind, name: string, e: Entry) => `"mock-${kind}-${name}-${e.v}"`;

function meta(name: string, labels: Record<string, string> = {}, prev?: Obj) {
  const t = now();
  return { name, labels, createdAt: prev?.metadata?.createdAt ?? t, updatedAt: t };
}

// ------------------------------------------------------------------ Beispieldaten

function seed(): Record<Kind, Map<string, Entry>> {
  db = Object.fromEntries(KINDS.map((k) => [k, new Map()])) as Record<Kind, Map<string, Entry>>;
  const t0 = '2026-09-01T08:00:00Z';
  const m = (name: string, labels: Record<string, string> = {}) => ({ name, labels, createdAt: t0, updatedAt: t0 });
  for (const o of ORGS) {
    // AIGW-150: Beispielbudgets (Organisation acme mit allen Feldern) für Limits-Seite und Budget-Formular.
    const orgBudget = o.id === 'acme' ? { amount: '5000', period: 'month', warnAtPercent: [50, 80, 95], hardLimit: true, enforcement: 'strict' } : undefined;
    put('organizations', { id: uuid(), metadata: m(o.id, { plan: o.plan.toLowerCase() }), spec: { displayName: o.name, limits: [], ...(orgBudget ? { budget: orgBudget } : {}) } });
    const teamBudget: Record<string, Obj> = {
      platform: { amount: '1500', period: 'month', warnAtPercent: [80], hardLimit: true, enforcement: 'soft' },
      support: { amount: '50', period: 'day', warnAtPercent: [80, 100], hardLimit: false },
    };
    for (const t of o.teams)
      put('teams', { id: uuid(), metadata: m(t.id), spec: { organization: o.id, displayName: t.name, allowedModels: [], limits: [], ...(teamBudget[t.id] ? { budget: teamBudget[t.id] } : {}) } });
  }
  const users: [string, string, string, S['RoleBinding'][]][] = [
    ['anna', 'Anna Becker', 'a.becker@acme.example', [{ role: 'admin' }]],
    ['ben', 'Ben Kaya', 'b.kaya@acme.example', [{ role: 'team-admin', organization: 'acme', team: 'platform' }]],
    ['carla', 'Carla Nowak', 'c.nowak@acme.example', [{ role: 'org-admin', organization: 'acme' }]],
    ['dieter', 'Dieter Hahn', 'd.hahn@acme.example', [{ role: 'viewer' }]],
  ];
  for (const [name, displayName, email, roles] of users) {
    // AIGW-189: ben mit Nutzerbudget, Limit und Modellliste (über alle seine Keys).
    const extra =
      name === 'ben'
        ? { teams: ['platform'], allowedModels: ['gpt-4o', 'claude-sonnet'], limits: [{ metric: 'requests' as const, limit: 300, window: 'minute' as const }], budget: { amount: '200', period: 'month' as const, warnAtPercent: [80], hardLimit: true } }
        : {};
    put('users', { id: uuid(), metadata: m(name), spec: { displayName, email, oidcIssuer: 'https://idp.acme.example/realms/acme', oidcSubject: `sub-${name}`, roles, ...extra } });
  }
  const PROVIDER: Record<string, S['ProviderKind']> = { azure: 'azure-openai' };
  const prov = (p: string): S['ProviderKind'] => PROVIDER[p] ?? (p as S['ProviderKind']);
  const credFields: Partial<Record<S['ProviderKind'], string[]>> = {
    'azure-openai': ['apiKey'],
    bedrock: ['accessKeyId', 'secretAccessKey'],
    vertex: ['serviceAccountJson'],
    vllm: ['apiKey'],
  };
  for (const p of new Set(MODEL_GROUPS.flatMap((g) => g.deployments.map((d) => prov(d.provider))))) {
    const fields = credFields[p] ?? ['apiKey'];
    put('provider-credentials', { id: uuid(), metadata: m(`${p}-prod`, { env: 'prod' }), spec: { provider: p, fields }, status: { hasSecret: true, keyId: 'a3f1c0de' } });
  }
  const ROUTING: Record<string, S['RoutingStrategy']> = { priority: 'weighted', weighted: 'weighted', latency: 'least-latency', cost: 'cost' };
  for (const g of MODEL_GROUPS) {
    put('model-groups', {
      id: uuid(),
      metadata: m(g.alias, { modality: g.modality }),
      spec: {
        aliases: g.alias === 'gpt-4o' ? ['gpt-4o-latest', 'openai/gpt-4o'] : g.alias === 'claude-sonnet' ? ['anthropic/claude-sonnet'] : [],
        routing: ROUTING[g.strategy],
        fallbacks: g.fallbacks.map((f) => ({ modelGroup: f, on: ['rate-limit', 'unavailable'] })),
        limits: [],
        settings: { retry: { maxAttempts: 2 } },
        // AIGW-179: Fähigkeiten für Clients (GET /v1/models, /model_group/info).
        ...(g.alias === 'claude-sonnet'
          ? { modelInfo: { displayName: 'Claude Sonnet', reasoningEfforts: ['low', 'medium', 'high'] as S['ReasoningEffortLevel'][], maxInputTokens: 200000, maxOutputTokens: 64000 } }
          : {}),
      },
    });
    for (const d of g.deployments) {
      const p = prov(d.provider);
      const settings: Obj = p === 'azure-openai' ? { apiVersion: '2024-10-21' } : p === 'bedrock' ? { region: d.region } : p === 'anthropic' ? { modelRules: 'auto' } : {};
      put('deployments', {
        id: uuid(),
        metadata: m(d.id, { region: d.region }),
        spec: {
          modelGroup: g.alias,
          provider: p,
          providerModel: d.upstreamModel,
          endpoint: p === 'azure-openai' ? `https://acme-${d.region}.openai.azure.com` : p === 'vllm' ? 'https://vllm.rz-nord.acme.example/v1' : null,
          credential: `${p}-prod`,
          priority: d.priority - 1,
          weight: d.weight,
          capacity: { rpm: d.rpmLimit, tpm: null },
          enabled: d.health !== 'down',
          settings,
        },
      });
    }
    const d0 = g.deployments[0];
    if (d0 && g.priceIn > 0) {
      const add = (validFrom: string, k: number) =>
        put('prices', {
          id: uuid(),
          metadata: m(priceName(prov(d0.provider), d0.upstreamModel, validFrom)),
          spec: { provider: prov(d0.provider), model: d0.upstreamModel, validFrom, perMillionTokens: { input: (g.priceIn * k).toFixed(2), output: (g.priceOut * k).toFixed(2) } },
        });
      add('2025-01-01T00:00:00Z', 1.1);
      add('2026-06-01T00:00:00Z', 1);
      if (g.alias === 'gpt-4o') add('2027-01-01T00:00:00Z', 0.9);
    }
  }
  for (const k of MOCK.keys) {
    const limits: S['LimitSpec'][] = [];
    if (k.rpm) limits.push({ metric: 'requests', window: 'minute', limit: k.rpm });
    if (k.tpm) limits.push({ metric: 'tokens', window: 'minute', limit: k.tpm });
    const expiresAt = k.status === 'expired' ? new Date(Date.now() - 86_400_000).toISOString() : k.expiresAt ? new Date(k.expiresAt).toISOString() : null;
    put('api-keys', {
      id: uuid(),
      metadata: { name: k.name, labels: {}, createdAt: new Date(k.createdAt).toISOString(), updatedAt: new Date(k.createdAt).toISOString() },
      spec: {
        organization: store().teams.get(k.teamId)?.obj.spec.organization ?? all('organizations')[0]?.metadata.name ?? '',
        team: k.teamId,
        allowedModels: k.models === 'all' ? [] : k.models,
        budget: k.budgetLimit ? { amount: String(k.budgetLimit), period: 'month', hardLimit: true, warnAtPercent: [80] } : null,
        limits,
        expiresAt,
        metadata: {},
        // AIGW-157: Agent-Identitäten (Microsoft Entra Agent ID) am Support-Bot.
        ...(k.name === 'support-bot-prod' ? { workloadIdentities: MOCK_AGENTS.map((a) => ({ issuer: 'entra-acme', subject: a.id, description: a.description })) } : {}),
      },
      status: { prefix: `${k.prefix.replace(/[^A-Za-z0-9]/g, '').slice(0, 8)}${k.last4}`.padEnd(12, 'x').slice(0, 12), state: k.status === 'revoked' ? 'revoked' : 'active', lastUsedAt: k.lastUsedAt ? new Date(k.lastUsedAt).toISOString() : null },
    });
  }
  const adminKey = (name: string, description: string, roles: S['RoleBinding'][]): S['AdminApiKey'] => ({
    id: uuid(),
    name,
    description,
    prefix: rand(12),
    roles,
    createdBy: 'user:anna',
    createdAt: t0,
    updatedAt: t0,
    expiresAt: '2027-06-30T00:00:00Z',
    lastUsedAt: null,
  });
  put('admin-api-keys', adminKey('gitops-ci', 'GitOps-Pipeline (config:apply)', [{ role: 'admin' }]));
  put('admin-api-keys', adminKey('grafana-readonly', 'Dashboards, nur lesen', [{ role: 'viewer' }]));
  return db;
}
function store() {
  return db ?? seed();
}

function priceName(provider: string | null | undefined, model: string, validFrom: string): string {
  const d = validFrom.replace(/[-:]/g, '').replace(/T(\d{6}).*$/, (_, t: string) => (t === '000000' ? '' : t)).slice(0, 14);
  return `${provider ?? 'any'}-${model.toLowerCase().replace(/[^a-z0-9._-]/g, '-')}-${d}`;
}

// ------------------------------------------------------------------ Prüfungen

function checkName(name: unknown): string {
  if (typeof name !== 'string' || !NAME_RE.test(name)) throw invalid(`ungültiger Name ${JSON.stringify(name)}: erlaubt sind a-z, 0-9, '-', '.', '_' (max. 128, beginnt alphanumerisch)`);
  return name;
}

function groupOf(nameOrAlias: string): string | null {
  for (const g of all('model-groups')) if (g.metadata.name === nameOrAlias || (g.spec.aliases ?? []).includes(nameOrAlias)) return g.metadata.name;
  return null;
}

/** Budget wie aigw_core::validate::budget / deployment_budget (AIGW-150). */
function checkBudget(b: Obj | null | undefined, deployment = false) {
  if (!b) return;
  const a = String(b.amount ?? '').trim();
  if (!/^\d*(\.\d{0,9})?$/.test(a) || !(Number(a) > 0)) throw invalid('budget.amount: muss > 0 sein (ohne Budget weglassen)');
  const bad = ((b.warnAtPercent ?? []) as number[]).find((p) => !Number.isInteger(p) || p < 1 || p > 100);
  if (bad !== undefined) throw invalid(`budget.warnAtPercent: ${bad} liegt nicht in 1–100`);
  if (!['day', 'week', 'month', 'total'].includes(b.period)) throw invalid(`budget.period: unbekannt (${b.period})`);
  if (b.enforcement != null && !['strict', 'soft'].includes(b.enforcement)) throw invalid(`budget.enforcement: unbekannt (${b.enforcement})`);
  const sw = b.switchAtPercent;
  if (deployment && sw != null && (!Number.isInteger(sw) || sw < 1 || sw > 100)) throw invalid(`budget.switchAtPercent: ${sw} liegt nicht in 1–100`);
}

function validate(kind: Kind, name: string, spec: Obj) {
  if (kind === 'organizations' || kind === 'teams' || kind === 'api-keys' || kind === 'deployments') checkBudget(spec.budget, kind === 'deployments');
  const models = (list: string[] | undefined) => {
    for (const x of list ?? []) if (!groupOf(x)) throw invalid(`unbekannte Modellgruppe „${x}“ in allowedModels`);
  };
  switch (kind) {
    case 'teams':
      if (!has('organizations', spec.organization)) throw invalid(`unbekannte Organisation „${spec.organization}“`);
      models(spec.allowedModels);
      break;
    case 'api-keys':
      // F3: Organisation Pflicht, mit Team die des Teams.
      if (!spec.organization || !has('organizations', spec.organization)) throw invalid(`unbekannte Organisation „${spec.organization ?? ''}“`);
      if (spec.team && !has('teams', spec.team)) throw invalid(`unbekanntes Team „${spec.team}“`);
      if (spec.team && store().teams.get(spec.team)?.obj.spec.organization !== spec.organization)
        throw invalid(`Team „${spec.team}“ gehört nicht zur Organisation „${spec.organization}“`);
      if (spec.user && !has('users', spec.user)) throw invalid(`unbekannter Nutzer „${spec.user}“`);
      models(spec.allowedModels);
      break;
    case 'model-groups': {
      for (const a of spec.aliases ?? []) {
        if (a === name) throw invalid('der eigene Name ist kein Alias');
        const owner = groupOf(a);
        if (owner && owner !== name) throw conflictP(`Alias „${a}“ ist bereits Name oder Alias der Gruppe „${owner}“`);
      }
      for (const f of spec.fallbacks ?? []) {
        if (f.modelGroup === name) throw invalid('Fallback auf die Gruppe selbst');
        if (!has('model-groups', f.modelGroup)) throw invalid(`Fallback-Ziel „${f.modelGroup}“ ist keine Modellgruppe (kanonischen Namen verwenden)`);
      }
      break;
    }
    case 'deployments': {
      if (!has('model-groups', spec.modelGroup)) throw invalid(`unbekannte Modellgruppe „${spec.modelGroup}“`);
      if (spec.credential) {
        const c = store()['provider-credentials'].get(spec.credential);
        if (!c) throw invalid(`unbekannte Zugangsdaten „${spec.credential}“`);
        if (c.obj.spec.provider !== spec.provider) throw invalid(`Zugangsdaten „${spec.credential}“ gehören zu ${c.obj.spec.provider}, nicht zu ${spec.provider}`);
      }
      if (['azure-openai', 'vllm', 'openai-compatible'].includes(spec.provider) && !spec.endpoint) throw invalid(`endpoint ist Pflicht für ${spec.provider}`);
      if (spec.endpoint && !/^https:\/\/[^/@\s]+/.test(spec.endpoint)) throw invalid('endpoint: nur https:// ohne Zugangsdaten (Mock: vereinfachte Prüfung)');
      if (spec.weight !== undefined && (spec.weight < 1 || spec.weight > 1_000_000)) throw invalid('weight muss 1–1 000 000 sein');
      if (!spec.providerModel) throw invalid('providerModel fehlt');
      break;
    }
  }
}

function checkCredentialFields(provider: S['ProviderKind'], fields: string[]) {
  const req = CREDENTIAL_FIELDS[provider];
  if (!req) throw invalid(`unbekannter Anbieter ${provider}`);
  if (req.alternatives.length && !req.alternatives.some((a) => a.fields.every((f) => fields.includes(f)))) {
    throw invalid(`Pflichtfelder für ${provider} fehlen: ${req.alternatives.map((a) => a.fields.join(' + ')).join(' oder ')}`);
  }
}

function blockDelete(kind: Kind, name: string) {
  const refs = (k: Kind, f: (o: Obj) => boolean, what: string) => {
    const n = all(k).filter(f).length;
    if (n) throw conflictP(`„${name}“ wird noch verwendet (${n} ${what})`);
  };
  if (kind === 'organizations') refs('teams', (t) => t.spec.organization === name, 'Team(s)');
  if (kind === 'teams') refs('api-keys', (k) => k.spec.team === name, 'API-Key(s)');
  if (kind === 'users') refs('api-keys', (k) => k.spec.user === name, 'API-Key(s)');
  if (kind === 'model-groups') {
    refs('deployments', (d) => d.spec.modelGroup === name, 'Deployment(s)');
    refs('model-groups', (g) => (g.spec.fallbacks ?? []).some((f: Obj) => f.modelGroup === name), 'Fallback-Verweis(e)');
  }
  if (kind === 'provider-credentials') refs('deployments', (d) => d.spec.credential === name, 'Deployment(s)');
  if (kind === 'prices') {
    const p = entry('prices', name).obj;
    if (new Date(p.spec.validFrom) <= new Date()) throw conflictP('Preisversion ist bereits gültig – neue Version anlegen statt löschen');
  }
}

function checkIfMatch(kind: Kind, name: string, e: Entry, headers: Headers) {
  const want = headers.get('If-Match');
  if (!want || want === '*') return;
  if (!want.split(',').map((s) => s.trim()).includes(etag(kind, name, e))) {
    throw new Problem(412, 'precondition-failed', 'Ressource wurde zwischenzeitlich geändert', 'If-Match passt nicht zum aktuellen ETag – neu laden und erneut versuchen');
  }
}

// ------------------------------------------------------------------ Listen

function matches(kind: Kind, o: Obj, q: URLSearchParams): boolean {
  const needle = q.get('q')?.toLowerCase();
  if (needle) {
    const hay = [o.metadata.name, ...(kind === 'model-groups' ? (o.spec.aliases ?? []) : []), kind === 'api-keys' ? o.status.prefix : ''].join(' ').toLowerCase();
    if (!hay.includes(needle)) return false;
  }
  const eq = (param: string, value: unknown) => !q.has(param) || q.get(param) === String(value ?? '');
  switch (kind) {
    case 'teams':
      return eq('organization', o.spec.organization);
    case 'users':
      return !q.has('email') || (o.spec.email ?? '').toLowerCase() === q.get('email')?.toLowerCase();
    case 'api-keys': {
      return eq('team', o.spec.team) && eq('user', o.spec.user) && eq('state', o.status.state) && eq('organization', o.spec.organization);
    }
    case 'deployments':
      return eq('modelGroup', o.spec.modelGroup) && eq('provider', o.spec.provider) && eq('credential', o.spec.credential) && eq('enabled', o.spec.enabled !== false);
    case 'provider-credentials':
      return eq('provider', o.spec.provider);
    case 'prices':
      return eq('model', o.spec.model) && (!q.has('provider') || (q.get('provider') === 'any' ? !o.spec.provider : o.spec.provider === q.get('provider')));
  }
  return true;
}

function list(kind: Kind, q: URLSearchParams) {
  const limit = Math.min(500, Math.max(1, Number(q.get('limit') ?? 50)));
  const cursor = q.get('cursor');
  let items = all(kind)
    .filter((o) => matches(kind, o, q))
    .sort((a, b) => (a.metadata.name < b.metadata.name ? -1 : 1));
  if (cursor) items = items.filter((o) => o.metadata.name > cursor);
  const page = items.slice(0, limit);
  return { items: page, ...(items.length > limit ? { nextCursor: page[page.length - 1].metadata.name } : {}) };
}

// ------------------------------------------------------------------ Schreiben

function stored(kind: Kind, name: string, input: Obj, prev?: Obj): Obj {
  const spec = { ...(input.spec ?? {}) };
  validate(kind, name, spec);
  const base = { id: prev?.id ?? uuid(), metadata: meta(name, input.metadata?.labels ?? {}, prev) };
  switch (kind) {
    case 'api-keys':
      return { ...base, spec, status: prev?.status ?? { prefix: rand(12), state: 'active', lastUsedAt: null } };
    case 'provider-credentials': {
      const data = (spec.data ?? {}) as Record<string, unknown>;
      const fields = Object.keys(data).sort();
      if (!spec.entra) checkCredentialFields(spec.provider, fields);
      else if (!['azure-openai', 'anthropic'].includes(spec.provider)) throw invalid('spec.entra: nur für Anbieter azure-openai und anthropic');
      return { ...base, spec: { provider: spec.provider, ...(spec.entra ? { entra: spec.entra } : {}), fields }, status: { hasSecret: fields.length > 0, keyId: 'a3f1c0de' } };
    }
    case 'deployments':
      return { ...base, spec: { weight: 1, priority: 0, enabled: true, capacity: {}, settings: {}, ...spec } };
    case 'model-groups':
      return { ...base, spec: { aliases: [], fallbacks: [], limits: [], routing: 'weighted', settings: {}, ...spec } };
  }
  return { ...base, spec };
}

function create(kind: Kind, input: Obj): [number, Obj, string] {
  let name = input.metadata?.name;
  if (kind === 'prices' && !name) name = priceName(input.spec?.provider, input.spec?.model ?? '', input.spec?.validFrom ?? '');
  checkName(name);
  if (has(kind, name)) throw conflictP(`„${name}“ existiert bereits`);
  if (kind === 'model-groups' && groupOf(name)) throw conflictP(`„${name}“ ist bereits Alias einer Modellgruppe`);
  const obj = stored(kind, name, input);
  put(kind, obj);
  audit('create', AUDIT_KIND[kind], obj, null, obj);
  const e = entry(kind, name);
  if (kind === 'api-keys') return [201, { key: obj, secret: `sk-aigw-${obj.status.prefix}-${rand(43)}` }, etag(kind, name, e)];
  return [201, obj, etag(kind, name, e)];
}

function update(kind: Kind, name: string, input: Obj, headers: Headers): [number, Obj, string] {
  const e = entry(kind, name);
  checkIfMatch(kind, name, e, headers);
  if (input.metadata?.name && input.metadata.name !== name) throw invalid('Umbenennen ist nicht möglich');
  if (kind === 'prices' && new Date(e.obj.spec.validFrom) <= new Date() && JSON.stringify(input.spec) !== JSON.stringify(e.obj.spec)) {
    throw conflictP('Preisversion ist bereits gültig – nur Labels änderbar, neue Version anlegen');
  }
  const obj = stored(kind, name, input, e.obj);
  audit('update', AUDIT_KIND[kind], obj, e.obj, obj);
  put(kind, obj);
  return [200, obj, etag(kind, name, entry(kind, name))];
}

function patchCredential(name: string, body: Obj, headers: Headers): [number, Obj, string] {
  const e = entry('provider-credentials', name);
  checkIfMatch('provider-credentials', name, e, headers);
  const fields = new Set<string>(e.obj.spec.fields);
  for (const [k, v] of Object.entries((body.spec?.data ?? {}) as Record<string, unknown>)) {
    if (v === null) fields.delete(k);
    else fields.add(k);
  }
  const provider = body.spec?.provider ?? e.obj.spec.provider;
  if (provider !== e.obj.spec.provider && all('deployments').some((d) => d.spec.credential === name)) throw conflictP('Zugangsdaten werden von Deployments verwendet – Anbieterwechsel nicht möglich');
  const list = [...fields].sort();
  checkCredentialFields(provider, list);
  const obj = {
    ...e.obj,
    metadata: { ...meta(name, body.metadata?.labels ?? e.obj.metadata.labels, e.obj) },
    spec: { provider, fields: list },
    status: { hasSecret: list.length > 0, keyId: 'a3f1c0de' },
  };
  put('provider-credentials', obj);
  return [200, obj, etag('provider-credentials', name, entry('provider-credentials', name))];
}

function keyAction(name: string, verb: string, body: Obj, headers: Headers): [number, Obj, string?] {
  const e = entry('api-keys', name);
  checkIfMatch('api-keys', name, e, headers);
  const k = structuredClone(e.obj);
  if (verb === 'suspend' || verb === 'resume' || verb === 'revoke') {
    if (k.status.state === 'revoked') throw conflictP('Key ist endgültig widerrufen');
    if (verb === 'resume' && k.status.state !== 'suspended') throw conflictP('Key ist nicht gesperrt');
    const state = verb === 'revoke' ? 'revoked' : verb === 'suspend' ? 'suspended' : 'active';
    if (k.status.state !== state) {
      audit(verb, 'api-key', k, structuredClone(e.obj), structuredClone({ ...k, status: { ...k.status, state } }));
      k.status.state = state;
      k.metadata.updatedAt = now();
      put('api-keys', k);
    }
    return [200, k, etag('api-keys', name, entry('api-keys', name))];
  }
  if (verb === 'rotate') {
    if (k.status.state !== 'active') throw conflictP('gesperrte/widerrufene Keys lassen sich nicht rotieren');
    const stamp = now().replace(/[-:]/g, '').replace('Z', '');
    const newName = body.name || `${name.replace(/-\d{8}T\d{6}$/, '')}-${stamp}`.toLowerCase();
    const [, created] = create('api-keys', { metadata: { name: newName, labels: k.metadata.labels }, spec: k.spec });
    const grace = Number(body.gracePeriodSeconds ?? 86_400);
    const until = new Date(Date.now() + grace * 1000).toISOString();
    if (!k.spec.expiresAt || k.spec.expiresAt > until) k.spec.expiresAt = until;
    k.metadata.updatedAt = now();
    put('api-keys', k);
    return [201, { newKey: created, previousKey: k }];
  }
  throw notFound('Aktion', verb);
}

function adminKeys(method: string, name: string | undefined, body: Obj): [number, Obj | null] {
  if (!name) {
    if (method === 'GET') return [200, { items: all('admin-api-keys').sort((a, b) => (a.name < b.name ? -1 : 1)) }];
    checkName(body.name);
    if (has('admin-api-keys', body.name)) throw conflictP(`„${body.name}“ existiert bereits`);
    if (!body.roles?.length) throw invalid('mindestens eine Rolle angeben');
    const t = now();
    const key: S['AdminApiKey'] = { id: uuid(), name: body.name, description: body.description ?? null, prefix: rand(12), roles: body.roles, createdBy: 'user:anna', createdAt: t, updatedAt: t, expiresAt: body.expiresAt ?? null, lastUsedAt: null };
    put('admin-api-keys', key);
    return [201, { key, secret: `sk-aigw-admin-${key.prefix}-${rand(43)}` }];
  }
  const e = entry('admin-api-keys', name);
  if (method === 'GET') return [200, e.obj];
  if (method === 'DELETE') {
    store()['admin-api-keys'].delete(name);
    return [204, null];
  }
  if (!body.roles?.length) throw invalid('mindestens eine Rolle angeben');
  const key = { ...e.obj, description: body.description ?? null, roles: body.roles, expiresAt: body.expiresAt ?? null, updatedAt: now() };
  put('admin-api-keys', key);
  return [200, key];
}

function exportYaml(apiKeys: string | null): string {
  const KIND: Partial<Record<Kind, string>> = {
    organizations: 'Organization',
    teams: 'Team',
    users: 'User',
    'provider-credentials': 'ProviderCredential',
    'model-groups': 'ModelGroup',
    deployments: 'Deployment',
    prices: 'Price',
    'api-keys': 'ApiKey',
  };
  const docs: string[] = [];
  for (const [kind, k] of Object.entries(KIND) as [Kind, string][]) {
    if (kind === 'api-keys' && apiKeys === 'ignore') continue;
    for (const o of all(kind)) {
      const spec = kind === 'provider-credentials' ? { provider: o.spec.provider, data: Object.fromEntries(o.spec.fields.map((f: string) => [f, { valueFrom: { env: `AIGW_SECRET_${o.metadata.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_${f.toUpperCase()}` } }])) } : o.spec;
      // JSON ist gültiges YAML (Fluss-Stil) – genügt für den Mock.
      docs.push(`apiVersion: aigw/v1alpha1\nkind: ${k}\nmetadata: ${JSON.stringify({ name: o.metadata.name, labels: o.metadata.labels })}\nspec: ${JSON.stringify(spec)}\n`);
    }
  }
  return `# SymphonAI Mock-Export (Beispieldaten, nicht für echte Gateways)\n${docs.join('---\n')}`;
}

function applyPlan(yaml: string, q: URLSearchParams): S['ApplyReport'] {
  const kinds = [...yaml.matchAll(/^kind:\s*(\S+)\s*$/gm)].map((m) => m[1]);
  const names = [...yaml.matchAll(/^metadata:.*?"?name"?:\s*"?([a-z0-9._-]+)"?/gm)].map((m) => m[1]);
  if (!kinds.length) throw invalid('keine Manifeste gefunden (erwartet: Dokumente mit apiVersion/kind/metadata/spec)');
  const changes: S['Change'][] = kinds.map((kind, i) => ({ kind: kind as S['ResourceKind'], name: names[i] ?? `#${i + 1}`, action: 'unchanged', fields: [] }));
  const summary = { create: 0, update: 0, delete: 0, unchanged: changes.length, retain: 0, skip: 0 };
  return {
    applied: false,
    configVersion: 42,
    plan: {
      baseVersion: 42,
      prune: q.get('prune') === 'true',
      apiKeys: (q.get('apiKeys') as S['ApiKeyMode']) ?? 'include',
      changes,
      summary,
      warnings: ['Mock-Modus: Manifeste werden nur grob gelesen und nicht angewendet.'],
    },
  };
}

// ------------------------------------------------------------------ Audit, Auswertungen, Einladungen (AIGW-77)

const AUDIT_KIND: Record<Kind, string> = {
  organizations: 'organization',
  teams: 'team',
  users: 'user',
  'api-keys': 'api-key',
  'model-groups': 'model-group',
  deployments: 'deployment',
  'provider-credentials': 'provider-credential',
  prices: 'price',
  'admin-api-keys': 'admin-api-key',
};
const auditLog: S['AuditEntry'][] = [];
let configVersion = 42;
function audit(action: string, kind: string, obj: Obj, before: Obj | null, after: Obj | null) {
  configVersion += 1;
  const spec = (after ?? before)?.spec ?? {};
  auditLog.unshift({
    id: uuid(),
    at: new Date().toISOString(),
    actor: 'user:anna',
    action,
    kind,
    objectId: obj.id ?? null,
    objectName: obj.metadata?.name ?? obj.name ?? null,
    configVersion,
    organization: kind === 'organization' ? obj.metadata.name : (spec.organization ?? null),
    team: kind === 'team' ? obj.metadata.name : (spec.team ?? null),
    before: before as never,
    after: after as never,
  });
}
function auditPage(q: URLSearchParams) {
  const list = (p: string) => (q.get(p) ? q.get(p)!.split(',') : null);
  const kinds = list('kind');
  const actions = list('action');
  const obj = q.get('object');
  const items = auditLog.filter((e) => (!kinds || kinds.includes(e.kind)) && (!actions || actions.includes(e.action)) && (!obj || e.objectName === obj || e.objectId === obj));
  const limit = Math.min(500, Number(q.get('limit') ?? 50));
  const start = Number(q.get('cursor') ?? 0);
  const page = items.slice(start, start + limit);
  return { items: page, ...(start + limit < items.length ? { nextCursor: String(start + limit) } : {}) };
}

/** Deterministische Beispiel-Auswertung (Seed aus den Filtern), nur für Detailseiten im Mock-Modus. */
function seeded(s: string) {
  let h = 2166136261;
  for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return () => ((h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0) % 1000) / 1000;
}
function analytics(kind: string, q: URLSearchParams): unknown {
  const r = seeded(q.toString().replace(/(from|to)=[^&]*/g, ''));
  const to = Date.parse(q.get('to') ?? new Date().toISOString());
  const from = Date.parse(q.get('from') ?? new Date(to - 86_400_000).toISOString());
  const kpi = (v: number, ratio = false) => ({ value: v, previous: v * (0.8 + r() * 0.4), deltaPercent: (r() - 0.4) * 30, ...(ratio ? { deltaPoints: (r() - 0.5) * 2 } : {}) });
  if (kind === 'summary') {
    const req = Math.round(500 + r() * 5000);
    return { from: new Date(from).toISOString(), to: new Date(to).toISOString(), previousFrom: new Date(2 * from - to).toISOString(), previousTo: new Date(from).toISOString(), rollups: true, requests: kpi(req), tokens: kpi(req * 900), cost: { ...kpi(req * 0.004), amount: (req * 0.004).toFixed(4) }, latencyP95Ms: kpi(800 + r() * 900), errorRate: kpi(r() * 0.04, true), cacheHitRate: kpi(r() * 0.3, true) };
  }
  if (kind === 'timeseries') {
    const n = 24;
    const step = (to - from) / n;
    const base = q.get('metric') === 'cost' ? 2 : q.get('metric')?.includes('tokens') ? 40_000 : 120;
    const line = (scale: number) => Array.from({ length: n }, (_, i) => ({ t: new Date(from + i * step).toISOString(), v: scale * base * (0.5 + r()) * (1 + Math.sin(i / 3) / 2) }));
    // AIGW-117: mit groupBy mehrere Reihen (Kostenverlauf gestapelt).
    const groups = q.get('groupBy') ? mockGroups(q.get('groupBy')!).slice(0, 5) : [{ key: 'total', name: undefined, share: 1 }];
    const series = groups.map((g) => {
      const points = line(g.share);
      const total = points.reduce((a, p) => a + p.v, 0);
      return { key: g.key, ...(g.name ? { name: g.name } : {}), other: false, total, ...(q.get('metric') === 'cost' ? { totalAmount: total.toFixed(4) } : {}), points };
    });
    return { metric: q.get('metric'), unit: q.get('metric') === 'cost' ? 'currency' : 'count', step: '1h', stepSeconds: 3600, from: new Date(from).toISOString(), to: new Date(to).toISOString(), rollups: true, ...(q.get('groupBy') ? { groupBy: q.get('groupBy') } : {}), series };
  }
  return { dimension: q.get('dimension'), metric: q.get('metric') ?? 'requests', unit: 'count', from: new Date(from).toISOString(), to: new Date(to).toISOString(), rollups: true, items: [] };
}

/** Beispielgruppen je Dimension für die Kostenanalyse im Mock-Modus (Namen aus den Mock-Ressourcen). */
function mockGroups(dim: string): { key: string; name?: string; share: number }[] {
  const names =
    dim === 'team'
      ? all('teams').map((o) => o.metadata.name)
      : dim === 'org'
        ? all('organizations').map((o) => o.metadata.name)
        : dim === 'key'
          ? all('api-keys').map((o) => o.metadata.name)
          : dim === 'user'
            ? all('users').map((o) => o.metadata.name)
          : dim === 'deployment'
            ? all('deployments').map((o) => o.metadata.name)
            : dim === 'provider'
              ? [...new Set(all('deployments').map((o) => o.spec.provider as string))]
              : all('model-groups').map((o) => o.metadata.name);
  return names.map((name, i) => ({ key: name, name: dim === 'provider' || dim === 'model_group' ? undefined : name, share: 1 / (i + 1.5) }));
}

/** Kostenanalyse (AIGW-117) im Mock-Modus: deterministische Beispielwerte. */
function costsMock(kind: string, q: URLSearchParams): Response {
  const r = seeded(q.toString().replace(/(from|to)=[^&]*/g, ''));
  const to = Date.parse(q.get('to') ?? new Date().toISOString());
  const from = Date.parse(q.get('from') ?? new Date(to - 30 * 86_400_000).toISOString());
  const iso = (t: number) => new Date(t).toISOString();
  const fix = (v: number) => v.toFixed(4);
  const delta = (v: number, p: number) => ({ amount: fix(v), previous: fix(p), delta: fix(v - p), deltaPercent: p ? ((v - p) / p) * 100 : null });
  if (kind === 'summary') {
    const total = 1800 + r() * 900;
    const prev = total * (0.75 + r() * 0.4);
    const req = Math.round(total * 160);
    const parts: [string, number][] = [
      ['input', 0.34],
      ['cache_read', 0.04],
      ['cache_write', 0.02],
      ['output', 0.49],
      ['plugins', 0.07],
      ['other', 0.04],
    ];
    return json(200, {
      from: iso(from),
      to: iso(to),
      previousFrom: iso(2 * from - to),
      previousTo: iso(from),
      currency: 'USD',
      rollups: true,
      total: delta(total, prev),
      requests: req,
      previousRequests: Math.round(prev * 160),
      costPerRequest: delta(total / req, prev / Math.round(prev * 160)),
      inputTokens: req * 900,
      outputTokens: req * 220,
      cachedTokens: req * 180,
      cacheWriteTokens: req * 20,
      costPer1kInputTokens: fix((total * 0.4) / (req * 0.9)),
      costPer1kOutputTokens: fix((total * 0.49) / (req * 0.22)),
      breakdown: parts.map(([part, sh]) => ({ part, amount: fix(total * sh), share: sh })),
      savings: { providerCache: fix(total * 0.09), providerCacheTokens: req * 180, gatewayCacheEstimate: fix(total * 0.06), gatewayCacheHits: Math.round(req * 0.05), gatewayCacheHitsUnestimated: 0 },
      plugins: { amount: fix(total * 0.07), inputTokens: req * 60, outputTokens: req * 4, share: 0.07 },
    });
  }
  if (kind === 'breakdown') {
    const dim = q.get('dimension') ?? 'team';
    const groups = mockGroups(dim).slice(0, Number(q.get('limit') ?? 10));
    const sum = groups.reduce((a, g) => a + g.share, 0);
    const total = 1800 + r() * 900;
    const items = groups.map((g) => {
      const v = (total * g.share) / sum;
      const p = v * (0.7 + r() * 0.6);
      const req = Math.round(v * 150);
      return { key: g.key, ...(g.name ? { name: g.name } : {}), cost: delta(v, p), share: g.share / sum, requests: req, inputTokens: req * 900, outputTokens: req * 200, costPerRequest: fix(v / req), pluginCost: fix(v * 0.06) };
    });
    return json(200, { dimension: dim, from: iso(from), to: iso(to), previousFrom: iso(2 * from - to), currency: 'USD', rollups: true, total: delta(total, total * 0.9), items });
  }
  if (kind === 'budgets') {
    const list = budgetList(q.get('level'));
    const target = q.get('target');
    const items = list.items
      .filter((b) => !target || b.targetName === target)
      .map((b) => {
        const used = Number(b.used);
        const amountV = Number(b.amount);
        const rate = (used / 5) * (0.8 + r() * 0.6);
        const projected = used + rate * 25;
        const exceeds = projected > amountV && used < amountV ? Date.now() + ((amountV - used) / rate) * 86_400_000 : null;
        const health = used >= amountV ? 'exhausted' : exceeds ? 'at_risk' : b.percent >= Math.min(...b.warnAtPercent) ? 'warning' : 'ok';
        const start = Date.parse(b.periodStart);
        const end = Date.parse(b.periodEnd ?? new Date().toISOString());
        const burnDown = target
          ? Array.from({ length: 30 }, (_, i) => {
              const t = start + (i + 1) * 86_400_000;
              return t <= Date.now() ? { t: iso(t), spent: fix((used * (i + 1)) / 5) } : { t: iso(Math.min(t, end)), projected: fix(used + (rate * (t - Date.now())) / 86_400_000) };
            })
          : [];
        return {
          budget: b,
          health,
          forecast: { method: 'average', lookbackDays: 7, dailyRate: fix(rate), projected: fix(projected), projectedPercent: Math.floor((projected / amountV) * 100), exceedsAt: exceeds ? iso(exceeds) : null, willExceed: !!exceeds || used >= amountV },
          burnDown,
        };
      });
    return json(200, { timezone: list.timezone, at: list.at, currency: 'USD', rollups: true, items });
  }
  // export
  const dim = q.get('dimension') ?? 'team';
  const rows = mockGroups(dim).map((g) => ({ periodStart: iso(from), periodEnd: iso(to), key: g.key, name: g.name ?? g.key, cost: fix(500 * g.share), requests: Math.round(80_000 * g.share) }));
  if (q.get('format') === 'json') return json(200, { dimension: dim, granularity: q.get('granularity') ?? 'month', from: iso(from), to: iso(to), timezone: 'UTC', currency: 'USD', rows });
  const csv = ['period_start,period_end,dimension,key,name,requests,cost,currency', ...rows.map((x) => `${x.periodStart},${x.periodEnd},${dim},${x.key},${x.name},${x.requests},${x.cost},USD`)].join('\r\n');
  return new Response(`${csv}\r\n`, { status: 200, headers: { 'Content-Type': 'text/csv; charset=utf-8' } });
}

function budgetList(level: string | null) {
  const items: S['BudgetStatus'][] = [];
  const add = (lvl: S['BudgetLevelName'], o: Obj) => {
    const b = o.spec.budget;
    if (!b || (level && level !== lvl)) return;
    const r = seeded(o.metadata.name);
    const pct = Math.round(r() * 100);
    const amount = Number(b.amount);
    items.push({ level: lvl, targetId: o.id, targetName: o.metadata.name, amount: b.amount, period: b.period, used: ((amount * pct) / 100).toFixed(2), remaining: ((amount * (100 - pct)) / 100).toFixed(2), percent: pct, exhausted: pct >= 100, hardLimit: b.hardLimit !== false, warnAtPercent: b.warnAtPercent ?? [80], periodStart: new Date(Date.now() - 86_400_000 * 5).toISOString(), periodEnd: new Date(Date.now() + 86_400_000 * 25).toISOString() });
  };
  for (const o of all('organizations')) add('organization', o);
  for (const o of all('teams')) add('team', o);
  for (const o of all('api-keys')) if (o.status.state === 'active') add('api-key', o);
  for (const o of all('users')) add('user', o);
  if (!level || level === 'deployment')
    for (const o of all('deployments'))
      if (o.spec.budget) {
        const n = items.length;
        add('deployment', o);
        Object.assign(items[n] ?? {}, { level: 'deployment', modelGroup: o.spec.modelGroup, switchAtPercent: o.spec.budget.switchAtPercent ?? null, hardLimit: true });
      }
  return { at: new Date().toISOString(), timezone: 'Europe/Berlin', items };
}

const invites = new Map<string, S['Invitation']>();
function invitation(method: string, user: string): [number, unknown] {
  const u = entry('users', user).obj;
  if (method === 'GET') {
    const i = invites.get(user);
    if (!i) throw notFound('Einladung', user);
    return [200, i];
  }
  if (method === 'DELETE') {
    invites.delete(user);
    return [204, null];
  }
  if (u.spec.oidcSubject) throw conflictP('Nutzer ist bereits mit einer OIDC-Identität verknüpft');
  const now = new Date();
  const inv = { user, createdBy: 'user:anna', createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + 7 * 86_400_000).toISOString(), expired: false };
  invites.set(user, inv);
  return [201, { invitation: inv, url: `${location.origin}/admin/auth/login?invite=${rand(43)}` }];
}

/** Lesende Zusatzpfade im Mock-Modus; `null` = nicht zuständig. */
function extra(method: string, parts: string[], q: URLSearchParams): Response | null {
  const [a, b, c] = parts;
  if (a === 'audit-log' && !b) return json(200, auditPage(q));
  if (a === 'audit-log' && b === 'verify') return json(200, { ok: true, checked: auditLog.length, headSeq: auditLog.length, anchorSeq: 0, unchained: 0, headHash: 'mock', issues: [] });
  if (a === 'analytics' && b) return json(200, analytics(b, q));
  if (a === 'costs' && b) return costsMock(b, q);
  if (a === 'request-logs' && !b) return json(200, { items: [] });
  if (a === 'usage' && b === 'budgets') return json(200, budgetList(q.get('level')));
  if (a === 'usage' && b === 'limit-warnings') return json(200, { counterBackend: 'local', warnings: [] });
  if (a === 'plugins' && !b && method === 'GET')
    return json(200, {
      items: ['cache', 'content-safety', 'header', 'language', 'link-guard', 'pii', 'prompt-filter', 'prompt-leak', 'request-transform', 'schema-guard', 'wasm', 'webhook'].map((name) => ({
        name,
        defaultFailMode: name === 'webhook' ? 'open' : 'closed',
        defaultTimeoutMs: name === 'webhook' ? 200 : name === 'content-safety' ? 3000 : name === 'wasm' ? 100 : name === 'schema-guard' ? 60000 : 1000,
        testable: ['pii', 'prompt-filter', 'link-guard', 'language'].includes(name),
      })),
    });
  // AIGW-162: Tool-Inventar mit Tools aus LLM-Anfragen und von MCP-Servern hinter /mcp (nur lesend).
  if (a === 'tools' && !b && method === 'GET') return json(200, toolsMock(q));
  if (a === 'wasm-modules' && method === 'GET' && !b) return json(200, { items: [], signatureRequired: false, trustedKeys: [], sigstoreIdentities: [], fourEyes: false, pending: [] });
  if (a === 'plugin-bindings' || a === 'wasm-modules' || a === 'tool-policies' || a === 'tools' || a === 'secrets' || a === 'mcp-servers' || a === 'mcp-grants' || a === 'mcp-credential-bindings' || a === 'approvals' || a === 'plugin-bindings:test') return method === 'GET' && !b ? json(200, { items: [] }) : json(403, { type: 'urn:aigw:problem:forbidden', title: 'Im Mock-Modus nicht verfügbar', status: 403, code: 'forbidden', detail: null });
  if (a === 'mcp-servers:status') return json(200, { gatewayEnabled: true, items: [] });
  // AIGW-160: Vertrauensanker der MCP-Upstream-Anmeldung (nur YAML, lesend).
  if (a === 'mcp' && b === 'auth-policy' && method === 'GET')
    return json(200, {
      tokenTargets: [
        { scopePrefix: 'https://graph.microsoft.com/', hosts: ['mcp.contoso.com', '*.mcp.contoso.com'] },
        { scopePrefix: 'api://11111111-2222-3333-4444-555555555555/', hosts: ['tools.example.org'] },
      ],
      agentBlueprints: [{ clientId: '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64', modes: ['app', 'obo'], agents: [] }],
      allowDynamicRegistration: false,
    });
  if (a === 'providers' && !b && method === 'GET') return json(200, providerOverviewMock());
  if (a === 'users' && b && c === 'invitation') {
    const [s, body] = invitation(method, b);
    return json(s, body);
  }
  return null;
}

// ------------------------------------------------------------------ Anbieter-Übersicht (AIGW-84)

function providerOverviewMock() {
  const creds = new Map(all('provider-credentials').map((c) => [c.metadata.name, c]));
  const items = new Map<string, Obj>();
  for (const d of all('deployments').sort((x, y) => (x.metadata.name < y.metadata.name ? -1 : 1))) {
    const c = d.spec.credential ? creds.get(d.spec.credential) : undefined;
    const s = { ...(c?.spec.entra ? { auth: 'entraId', entraCredential: c.spec.entra.credential, entraClientId: c.spec.entra.clientId } : {}), ...(d.spec.settings ?? {}) };
    const fields: string[] = c?.spec.fields ?? [];
    const auth =
      s.auth === 'entraId'
        ? { kind: 'entraId', entraCredential: s.entraCredential, ...(s.entraClientId ? { clientId: s.entraClientId } : {}) }
        : { kind: !c ? 'none' : fields.includes('apiKey') ? 'apiKey' : fields.includes('accessKeyId') ? 'awsAccessKey' : fields.includes('serviceAccountJson') ? 'serviceAccount' : 'credential' };
    const endpoint = d.spec.endpoint?.replace(/\/+$/, '');
    const k = `${d.spec.provider} ${endpoint ?? ''}`;
    const e = items.get(k) ?? { provider: d.spec.provider, ...(endpoint ? { endpoint } : {}), auth: [], modelGroups: [], deployments: [], state: 'ok' };
    const a = { ...auth, ...(d.spec.credential ? { credential: d.spec.credential } : {}) };
    if (!e.auth.some((x: Obj) => JSON.stringify(x) === JSON.stringify(a))) e.auth.push(a);
    if (!e.modelGroups.includes(d.spec.modelGroup)) e.modelGroups.push(d.spec.modelGroup);
    const enabled = d.spec.enabled !== false;
    e.deployments.push({ name: d.metadata.name, modelGroup: d.spec.modelGroup, providerModel: d.spec.providerModel, enabled, auth: a, state: enabled ? 'ok' : 'disabled', breaker: enabled ? 'closed' : undefined, inFlight: 0, healthFailures: 0 });
    items.set(k, e);
  }
  for (const e of items.values()) {
    e.modelGroups.sort();
    e.state = e.deployments.every((d: Obj) => d.state === 'disabled') ? 'disabled' : 'ok';
  }
  return { runtime: true, items: [...items.values()].sort((x, y) => (`${x.provider} ${x.endpoint ?? ''}` < `${y.provider} ${y.endpoint ?? ''}` ? -1 : 1)) };
}

// ------------------------------------------------------------------ Playground (AIGW-54)

function playground(sub: string | undefined, text: string, q: URLSearchParams): Response {
  const key = q.get('key') ?? '';
  if (!all('api-keys').some((k) => k.metadata.name === key)) throw notFound('Key', key);
  if (sub === 'models') {
    const models = all('model-groups').map((g) => ({
      name: g.metadata.name,
      aliases: g.spec.aliases ?? [],
      exposeReasoning: true,
      deployments: all('deployments').filter((d) => d.spec.modelGroup === g.metadata.name).length,
      capabilities: g.spec.capabilities ?? [],
    }));
    return json(200, { key, organization: 'acme', team: null, configVersion: 42, models });
  }
  const body = JSON.parse(text || '{}') as { model?: string; stream?: boolean; messages?: { role: string; content: string }[] };
  const last = body.messages?.filter((m) => m.role === 'user').at(-1)?.content ?? '';
  const answer = `**Mock-Antwort** von \`${body.model}\`:\n\n> ${last}\n\n- Markdown wird sicher dargestellt\n- [Link](https://example.org)\n\n\`\`\`json\n{"ok": true}\n\`\`\``;
  const id = `0190${Math.random().toString(16).slice(2, 10)}-mock-${Date.now().toString(16)}`;
  const headers = { 'x-aigw-request-id': id, 'x-aigw-deployment': `${body.model}-mock`, 'x-aigw-model': 'mock', 'x-aigw-cache': 'miss' };
  const usage = { prompt_tokens: 12, completion_tokens: 34, total_tokens: 46 };
  if (!body.stream) {
    return json(200, { id: 'chatcmpl-mock', object: 'chat.completion', model: body.model, choices: [{ index: 0, message: { role: 'assistant', content: answer }, finish_reason: 'stop' }], usage }, headers);
  }
  const parts = answer.match(/.{1,12}/gs) ?? [];
  const enc = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(c) {
      for (const p of parts) {
        c.enqueue(enc.encode(`data: ${JSON.stringify({ object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: { content: p }, finish_reason: null }] })}\n\n`));
        await new Promise((r) => setTimeout(r, 15));
      }
      c.enqueue(enc.encode(`data: ${JSON.stringify({ object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage })}\n\ndata: [DONE]\n\n`));
      c.close();
    },
  });
  return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream', ...headers } });
}

// ------------------------------------------------------------------ Einstieg

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  if (status === 204 || body === null) return new Response(null, { status: 204 });
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra } });
}

export async function mockFetch(req: Request): Promise<Response> {
  const url = new URL(req.url, location.href);
  const parts = url.pathname.replace(/^\/admin\/api\/v1\//, '').split('/').map(decodeURIComponent);
  const text = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await req.text() : '';
  await new Promise((r) => setTimeout(r, 120));
  try {
    if (parts[0] === 'config:export') {
      return new Response(exportYaml(url.searchParams.get('apiKeys')), { status: 200, headers: { 'Content-Type': 'application/yaml' } });
    }
    if (parts[0] === 'config:apply') return json(200, applyPlan(text, url.searchParams));
    store();
    if (parts[0] === 'playground') return playground(parts[1], text, url.searchParams);
    // AIGW-145: Startkonfiguration und Startup-Overrides.
    if (parts[0] === 'config' && ['effective', 'startup-overrides'].includes(parts[1])) {
      const { startupMock } = await import('./startup');
      const r = startupMock(req.method, parts, text, req.headers);
      if (r) {
        if (r.status >= 400) return new Response(JSON.stringify(r.body ?? {}), { status: r.status, headers: { 'Content-Type': 'application/problem+json' } });
        return json(r.status, r.body ?? null, r.headers);
      }
    }
    // AIGW-148: TLS-Status.
    if (parts[0] === 'tls' && parts.length === 1 && req.method === 'GET') {
      const { tlsMock } = await import('./tls');
      return json(200, tlsMock());
    }
    // AIGW-144: Laufzeit-Einstellungen, Egress-Regeln, Webhooks.
    if (['gateway-settings', 'gateway-settings:effective', 'egress-policies', 'webhooks', 'webhooks:config'].includes(parts[0])) {
      const { runtimeMock } = await import('./runtime');
      const r = runtimeMock(req.method, parts, text, req.headers);
      if (r) {
        if (r.status >= 400) return new Response(JSON.stringify(r.body ?? {}), { status: r.status, headers: { 'Content-Type': 'application/problem+json' } });
        return json(r.status, r.body ?? null, r.headers);
      }
    }
    // AIGW-155: Verbindungen je Nutzer (Self-Service und Admin-Sicht).
    if (parts[0] === 'me' || parts[0] === 'mcp-connections') {
      const { connectionsMock } = await import('./connections');
      const r = connectionsMock(req.method, parts, url.searchParams, text);
      if (r) {
        if (r.status >= 400) return new Response(JSON.stringify(r.body ?? {}), { status: r.status, headers: { 'Content-Type': 'application/problem+json' } });
        if (r.status === 204) return new Response(null, { status: 204 });
        return json(r.status, r.body ?? null, r.headers);
      }
    }
    if (['runs', 'runs:revoke-all', 'approvals', 'mcp-servers', 'mcp-servers:status', 'secrets', 'tool-policies', 'plugin-bindings', 'mcp-grants', 'mcp-credential-bindings'].includes(parts[0])) {
      const { approvalsMock, mcpMock, policyMock, runsMock } = await import('./runs');
      const r =
        parts[0] === 'approvals'
          ? approvalsMock(req.method, parts, url.searchParams, text)
          : parts[0].startsWith('mcp-servers') || parts[0] === 'secrets'
            ? mcpMock(req.method, parts, url.searchParams)
            : ['tool-policies', 'plugin-bindings', 'mcp-grants', 'mcp-credential-bindings'].includes(parts[0])
              ? policyMock(req.method, parts, url.searchParams)
              : runsMock(req.method, parts, url.searchParams, text);
      if (r) {
        if (r.text !== undefined) return new Response(r.text, { status: r.status, headers: { 'Content-Type': r.type ?? 'text/plain' } });
        if (r.status >= 400) return new Response(JSON.stringify(r.body ?? {}), { status: r.status, headers: { 'Content-Type': 'application/problem+json' } });
        return json(r.status, r.body ?? null, r.headers);
      }
    }
    const x = extra(req.method, parts, url.searchParams);
    if (x) return x;
    const body: Obj = text && parts[0] !== 'config:apply' ? JSON.parse(text) : {};
    const kind = parts[0] as Kind;
    if (!KINDS.includes(kind)) throw notFound('Pfad', url.pathname);
    if (kind === 'admin-api-keys') {
      const [s, b] = adminKeys(req.method, parts[1], body);
      return json(s, b);
    }
    const name = parts[1];
    if (!name) {
      if (req.method === 'GET') return json(200, list(kind, url.searchParams));
      const [s, b, tag] = create(kind, body);
      return json(s, b, { ETag: tag });
    }
    if (parts[2]) {
      const [s, b, tag] = keyAction(name, parts[2], body, req.headers);
      return json(s, b, tag ? { ETag: tag } : {});
    }
    switch (req.method) {
      case 'GET': {
        const e = entry(kind, name);
        return json(200, e.obj, { ETag: etag(kind, name, e) });
      }
      case 'PUT': {
        const [s, b, tag] = update(kind, name, body, req.headers);
        return json(s, b, { ETag: tag });
      }
      case 'PATCH': {
        const [s, b, tag] = patchCredential(name, body, req.headers);
        return json(s, b, { ETag: tag });
      }
      case 'DELETE': {
        const e = entry(kind, name);
        checkIfMatch(kind, name, e, req.headers);
        blockDelete(kind, name);
        audit('delete', AUDIT_KIND[kind], e.obj, e.obj, null);
        store()[kind].delete(name);
        return json(204, null);
      }
    }
    throw new Problem(405, 'method-not-allowed', 'Methode nicht erlaubt');
  } catch (e) {
    const p = e instanceof Problem ? e : new Problem(400, 'bad-request', 'Ungültige Anfrage', e instanceof Error ? e.message : String(e));
    return new Response(JSON.stringify({ type: `urn:aigw:problem:${p.code}`, title: p.title, status: p.status, detail: p.detail ?? null, code: p.code }), {
      status: p.status,
      headers: { 'Content-Type': 'application/problem+json' },
    });
  }
}
