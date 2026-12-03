// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock-Daten der Läufe (AIGW-139): drei Läufe (aktiv + tainted, gesperrt, abgelaufen) mit Zeitleiste aus allen
// Ereignisarten – inklusive einer (für diese Version) unbekannten Art, die generisch dargestellt wird.
// Sperren und Not-Aus wirken im Speicher des Tabs.
type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const H = 3_600_000;
const iso = (t: number) => new Date(t).toISOString();
const hex = (id: string) => id.replace(/-/g, '');

function base(): Obj[] {
  const now = Date.now();
  const mk = (id: string, created: number, o: Obj): Obj => ({
    id,
    status: 'active',
    apiKey: 'ci-agent',
    apiKeyId: '0190c0de-0000-7000-8000-0000000000a1',
    team: 'platform',
    organization: 'acme',
    subject: 'alice@example.org',
    agent: 'claude-code',
    trigger: { kind: 'ticket', ref: 'OPS-1234', trusted: false },
    createdAt: iso(created),
    expiresAt: iso(created + 8 * H),
    tainted: false,
    sensitive: false,
    toolCalls: 0,
    llmCalls: 0,
    denied: 0,
    traceId: hex(id),
    ...o,
  });
  return [
    mk('0190c0de-1111-7000-8000-000000000001', now - 0.5 * H, { tainted: true, taintedAt: iso(now - 0.5 * H), toolCalls: 3, llmCalls: 4, denied: 1, lastCallAt: iso(now - 0.1 * H) }),
    mk('0190c0de-1111-7000-8000-000000000002', now - 3 * H, {
      status: 'revoked',
      trigger: { kind: 'mail', ref: '<4711@mail.example.org>', trusted: false },
      tainted: true,
      sensitive: true,
      revokedAt: iso(now - 2.5 * H),
      revokedBy: 'admin@example.org',
      revokeReason: 'Verdacht auf Abfluss',
      toolCalls: 7,
      llmCalls: 9,
      denied: 2,
    }),
    mk('0190c0de-1111-7000-8000-000000000003', now - 30 * H, { status: 'expired', agent: 'release-bot', subject: null, trigger: { kind: 'manual', trusted: true }, team: 'data', llmCalls: 12 }),
  ];
}

let RUNS: Obj[] | null = null;
const runs = () => (RUNS ??= base());

function trace(r: Obj): Obj[] {
  const t0 = Date.parse(r.createdAt);
  const at = (m: number) => iso(t0 + m * 60_000);
  const req = (id: string, m: number, o: Obj = {}): Obj => ({
    id,
    at: at(m),
    endpoint: 'openai-chat',
    apiKey: r.apiKey,
    team: r.team,
    modelGroup: 'gpt-4o',
    provider: 'azure-openai',
    providerModel: 'gpt-4o-2024-11-20',
    status: 200,
    inputTokens: 1840,
    outputTokens: 312,
    cachedTokens: 0,
    cacheWriteTokens: 0,
    reasoningTokens: 0,
    usageEstimated: false,
    cost: '0.0076',
    latencyMs: 1830,
    stream: true,
    clientAborted: false,
    attemptCount: 1,
    hasPayload: false,
    runId: r.id,
    ...o,
  });
  const e = (n: number, kind: string, m: number, o: Obj = {}): Obj => ({ id: `${r.id.slice(0, 24)}${String(n).padStart(12, '0')}`, runId: r.id, at: at(m), kind, source: 'event', ...o });
  const items: Obj[] = [
    e(1, 'issued', 0, { data: { trigger: r.trigger, expiresAt: Date.parse(r.expiresAt) } }),
    ...(r.trigger.trusted ? [] : [e(2, 'tainted', 0, { data: { source: 'trigger' } })]),
    { ...e(3, 'llm', 1, { source: 'request-log', requestId: '0190c0de-2222-7000-8000-000000000001' }), request: req('0190c0de-2222-7000-8000-000000000001', 1) },
    e(4, 'tool-call', 2, { server: 'github', tool: 'get_issue', requestId: '0190c0de-2222-7000-8000-000000000002', data: { source: 'untrusted', effect: 'read', outcome: 'ok' }, request: req('0190c0de-2222-7000-8000-000000000002', 2, { endpoint: 'mcp', modelGroup: null, provider: null, providerModel: null, inputTokens: 0, outputTokens: 0, cost: '0', latencyMs: 412 }) }),
    {
      ...e(5, 'llm', 3, { source: 'request-log', requestId: '0190c0de-2222-7000-8000-000000000003' }),
      request: req('0190c0de-2222-7000-8000-000000000003', 3, { guardrails: [{ plugin: 'pii', category: 'email', action: 'mask', count: 2 }] }),
    },
    e(6, 'egress', 4, { server: 'egress', tool: 'pypi.org:443', data: { method: 'CONNECT', decision: 'allowed', internal: false, bytesUp: 1820, bytesDown: 482113, durationMs: 950 } }),
    e(7, 'denied', 5, { server: 'github', tool: 'create_issue', requestId: '0190c0de-2222-7000-8000-000000000004', data: { decision: 'approval_required', code: 'approval_required', rule: 'builtin:tainted-write', source: 'internal', effect: 'write', tainted: true, sensitive: false } }),
    e(8, 'approval-requested', 6, { server: 'github', tool: 'create_issue', data: { approvalId: 'apr-42', paramsHash: 'sha256:9f2c…' } }),
  ];
  if (r.revokedAt) items.push(e(9, 'revoked', 30, { actor: r.revokedBy, data: { reason: r.revokeReason, scope: 'run' } }));
  return items;
}

function detail(r: Obj): Obj {
  const flagSources = trace(r)
    .filter((x) => x.kind === 'tainted' || x.kind === 'sensitive')
    .map((x) => ({ flag: x.kind, at: x.at, server: x.server, tool: x.tool, source: x.data?.source ?? 'tool' }));
  if (r.sensitive) flagSources.push({ flag: 'sensitive', at: r.createdAt, server: 'sap', tool: 'get_salary', source: 'tool' });
  return { ...r, flagSources, events: [] };
}


export interface MockResult {
  status: number;
  body?: unknown;
  text?: string;
  type?: string;
}

export function runsMock(method: string, parts: string[], q: URLSearchParams, text: string): MockResult {
  const [a, id, sub, sub2] = parts;
  if (a === 'runs:revoke-all' && method === 'POST') {
    const b = JSON.parse(text || '{}') as { apiKey?: string; team?: string; reason?: string };
    const hit = runs().filter((r) => r.status === 'active' && ((b.team && r.team === b.team) || (b.apiKey && r.apiKey === b.apiKey)));
    for (const r of hit) Object.assign(r, { status: 'revoked', revokedAt: iso(Date.now()), revokedBy: 'mock', revokeReason: b.reason ?? null });
    return { status: 200, body: { revoked: hit.length, runIds: hit.map((r) => r.id) } };
  }
  if (!id) {
    const items = runs().filter((r) => {
      if (q.get('status') && r.status !== q.get('status')) return false;
      if (q.get('tainted') === 'true' && !r.tainted) return false;
      if (q.get('sensitive') === 'true' && !r.sensitive) return false;
      if (q.get('denied') === 'true' && !r.denied) return false;
      if (q.get('team') && r.team !== q.get('team')) return false;
      const ref = q.get('triggerRef');
      if (ref && !(ref.endsWith('*') ? (r.trigger.ref ?? '').startsWith(ref.slice(0, -1)) : r.trigger.ref === ref)) return false;
      for (const k of ['agent', 'subject', 'apiKey'] as const) if (q.get(k) && r[k] !== q.get(k)) return false;
      return true;
    });
    return { status: 200, body: { items } };
  }
  const r = runs().find((x) => x.id === id);
  if (!r) return { status: 404, body: { type: 'urn:aigw:problem:not-found', title: 'Nicht gefunden', status: 404, code: 'not-found', detail: `Lauf ${id} nicht gefunden` } };
  if (!sub) return { status: 200, body: detail(r) };
  if (sub === 'revoke' && method === 'POST') {
    if (r.status === 'active') Object.assign(r, { status: 'revoked', revokedAt: iso(Date.now()), revokedBy: 'mock', revokeReason: (JSON.parse(text || '{}') as Obj).reason ?? null });
    return { status: 200, body: r };
  }
  if (sub === 'trace') {
    const kinds = (q.get('kind') ?? '').split(',').filter(Boolean);
    const items = trace(r).filter((x) => !kinds.length || kinds.includes(x.kind));
    if (sub2 === 'export') {
      const fmt = q.get('format') ?? 'ndjson';
      return fmt === 'json'
        ? { status: 200, text: JSON.stringify({ run: r, items }, null, 2), type: 'application/json' }
        : { status: 200, text: [{ id: r.id, runId: r.id, at: r.createdAt, kind: 'run', source: 'run', data: { run: r } }, ...items].map((x) => JSON.stringify(x)).join('\n') + '\n', type: 'application/x-ndjson' };
    }
    return { status: 200, body: { run: r, items } };
  }
  return { status: 405 };
}
