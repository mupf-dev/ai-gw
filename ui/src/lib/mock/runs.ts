// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock-Daten der Läufe (AIGW-139) und Freigaben (AIGW-132, Screenshots AIGW-141) für die fiktive Acme GmbH:
// sechs Läufe mit Laufkennung (aktiv, tainted/sensitive, gesperrt, abgelaufen) und zwei automatische Läufe je
// Session (AIGW-163: MCP-Session, Gespräch), Zeitleiste aus allen Ereignisarten (LLM, Tool,
// Egress, Ablehnung, Freigabe beantragt/entschieden/ausgeführt) und Freigabeanträge (offen und erledigt).
// Sperren, Not-Aus und Entscheidungen wirken im Speicher des Tabs.
type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const H = 3_600_000;
const iso = (t: number) => new Date(t).toISOString();
const hex = (id: string) => id.replace(/-/g, '');
const RID = (n: number) => `0190c0de-1111-7000-8000-${String(n).padStart(12, '0')}`;
const AID = (n: number) => `0190c0de-3333-7000-8000-${String(n).padStart(12, '0')}`;

function base(): Obj[] {
  const now = Date.now();
  const mk = (id: string, created: number, o: Obj): Obj => ({
    id,
    status: 'active',
    apiKey: 'ci-agent',
    apiKeyId: '0190c0de-0000-7000-8000-0000000000a1',
    team: 'platform',
    organization: 'acme',
    subject: 'd.schulz@acme.example',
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
    origin: 'token',
    ...o,
  });
  // AIGW-163: automatische Läufe (ohne Laufkennung, nur Beobachtung).
  const auto = (id: string, created: number, o: Obj): Obj =>
    mk(id, created, { subject: null, trigger: { kind: 'manual', trusted: true }, origin: 'auto', expiresAt: iso(Date.now() + 0.4 * H), ...o });
  return [
    auto(RID(8), now - 0.1 * H, {
      apiKey: 'support-bot-prod',
      apiKeyId: '0190c0de-0000-7000-8000-0000000000a3',
      team: 'support',
      agent: 'cursor/1.7',
      sessionKind: 'mcp-session',
      sessionRef: '9f3a1c07d2e84b16',
      toolCalls: 4,
      llmCalls: 0,
      lastCallAt: iso(now - 0.02 * H),
    }),
    auto(RID(9), now - 0.7 * H, {
      apiKey: 'invoice-agent',
      apiKeyId: '0190c0de-0000-7000-8000-0000000000a2',
      team: 'data-science',
      agent: 'OpenAI/Python 1.54.0',
      sessionKind: 'conversation',
      sessionRef: '41be0c9a7f6d2235',
      llmCalls: 6,
      lastCallAt: iso(now - 0.3 * H),
    }),
    mk(RID(4), now - 0.2 * H, {
      subject: 'b.kaya@acme.example',
      trigger: { kind: 'ticket', ref: 'OPS-1241', trusted: false },
      tainted: true,
      taintedAt: iso(now - 0.2 * H),
      toolCalls: 2,
      llmCalls: 3,
      denied: 1,
      lastCallAt: iso(now - 0.05 * H),
    }),
    mk(RID(1), now - 0.9 * H, { tainted: true, taintedAt: iso(now - 0.9 * H), toolCalls: 3, llmCalls: 5, denied: 1, lastCallAt: iso(now - 0.4 * H) }),
    mk(RID(5), now - 1.6 * H, {
      apiKey: 'invoice-agent',
      apiKeyId: '0190c0de-0000-7000-8000-0000000000a2',
      team: 'data-science',
      subject: null,
      agent: 'invoice-checker',
      trigger: { kind: 'webhook', ref: 'erp:batch-2026-12-07', trusted: true },
      sensitive: true,
      toolCalls: 14,
      llmCalls: 22,
      lastCallAt: iso(now - 0.3 * H),
    }),
    mk(RID(2), now - 3 * H, {
      status: 'revoked',
      apiKey: 'support-bot-prod',
      apiKeyId: '0190c0de-0000-7000-8000-0000000000a3',
      team: 'support',
      subject: 'support@acme.example',
      agent: 'support-assistent',
      trigger: { kind: 'mail', ref: '<4711@mail.example.org>', trusted: false },
      tainted: true,
      sensitive: true,
      revokedAt: iso(now - 2.5 * H),
      revokedBy: 'c.nowak@acme.example',
      revokeReason: 'Versuchter Export von Kontaktdaten an eine externe Adresse',
      toolCalls: 7,
      llmCalls: 9,
      denied: 2,
    }),
    mk(RID(7), now - 26 * H, { status: 'expired', subject: 'd.schulz@acme.example', trigger: { kind: 'ticket', ref: 'OPS-1229', trusted: false }, tainted: true, toolCalls: 5, llmCalls: 11 }),
    mk(RID(3), now - 30 * H, { status: 'expired', agent: 'release-bot', subject: null, trigger: { kind: 'manual', trusted: true }, team: 'platform', llmCalls: 12, toolCalls: 4 }),
  ];
}

let RUNS: Obj[] | null = null;
const runs = () => (RUNS ??= base());

// ------------------------------------------------------------ Freigabeanträge
const PR_1241 = {
  base: 'main',
  body: 'Erhöht den Timeout des Abgleichs auf 30 s und ergänzt einen Regressionstest.\n\nRefs OPS-1241',
  draft: true,
  head: 'fix/ops-1241-sync-timeout',
  owner: 'acme',
  repo: 'billing-service',
  title: 'Abgleich: Timeout auf 30 s erhöhen',
};
const PR_1234 = {
  base: 'main',
  body: 'Rundet Teilgutschriften kaufmännisch statt abzuschneiden.\n\nRefs OPS-1234',
  draft: true,
  head: 'fix/ops-1234-rounding',
  owner: 'acme',
  repo: 'billing-service',
  title: 'Rundung bei Teilgutschriften korrigieren',
};
const EXPORT = { format: 'csv', recipient: 'export@partner-mail.example.net', segment: 'alle-kontakte' };
const TAINTED_WRITE = 'Freigabe erforderlich: Lauf hat nicht vertrauenswürdige Inhalte gesehen (tainted), schreibende Tools brauchen eine Freigabe';

function approvalBase(): Obj[] {
  const byId = new Map(runs().map((r) => [r.id, r]));
  const mk = (n: number, run: string, minutes: number, o: Obj): Obj => {
    const r = byId.get(RID(Number(run)))!;
    const created = Date.parse(r.createdAt) + minutes * 60_000;
    return {
      id: AID(n),
      runId: r.id,
      agent: r.agent,
      subject: r.subject,
      triggerRef: r.trigger.ref ?? null,
      apiKey: r.apiKey,
      apiKeyUser: null,
      team: r.team,
      organization: r.organization,
      server: 'github',
      tool: 'create_pull_request',
      source: 'internal',
      effect: 'write',
      rule: 'builtin:tainted-write',
      reason: TAINTED_WRITE,
      status: 'pending',
      canDecide: true,
      decideHint: null,
      createdAt: iso(created),
      expiresAt: iso(created + 24 * H),
      requestId: `0190c0de-2222-7000-8000-${String(900 + n).padStart(12, '0')}`,
      ...o,
    };
  };
  const decided = (a: Obj, m: number) => iso(Date.parse(a.createdAt) + m * 60_000);
  const a1 = mk(1, '4', 6, { arguments: PR_1241, argsHash: '932fe18e350dc77e2a29c7e32a3b20728edc252a9912e215447cbe1eaf811016' });
  const a2 = mk(2, '1', 6, { arguments: PR_1234, argsHash: 'b0f96ebcc0246b90ff8619432cbf95d2e48e7445f4920ccacd0b13fc6cc88e0e', status: 'executed', canDecide: false, decideHint: 'bereits entschieden' });
  Object.assign(a2, { decidedBy: 'c.nowak@acme.example', decidedAt: decided(a2, 4), comment: 'Diff geprüft, nur Draft-PR – ok.', executedAt: decided(a2, 5), executedRequestId: '0190c0de-2222-7000-8000-000000000008' });
  const a3 = mk(3, '2', 6, {
    server: 'crm',
    tool: 'export_contacts',
    source: 'sensitive',
    effect: 'egress',
    rule: 'crm-export-approval',
    reason: 'Freigabe erforderlich (Richtlinie "crm-export-approval")',
    arguments: EXPORT,
    argsHash: '0c973911dfa0ace6ba1cf11a248cfd6dedf6b431cb0aed7c79ac131443e3f33c',
    status: 'rejected',
    canDecide: false,
    decideHint: 'bereits entschieden',
  });
  Object.assign(a3, { decidedBy: 'c.nowak@acme.example', decidedAt: decided(a3, 9), comment: 'Export an externe Adresse ist nicht erlaubt; Lauf wird gesperrt.' });
  return [a1, a2, a3];
}

let APPROVALS: Obj[] | null = null;
const approvalList = () => (APPROVALS ??= approvalBase());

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
  const reqId = (n: number) => `0190c0de-2222-7000-8000-${String(n).padStart(12, '0')}`;
  const mcp = (n: number, m: number, latencyMs: number) =>
    req(reqId(n), m, { endpoint: 'mcp', modelGroup: null, provider: null, providerModel: null, inputTokens: 0, outputTokens: 0, cost: '0', latencyMs, stream: false });
  const e = (n: number, kind: string, m: number, o: Obj = {}): Obj => ({ id: `${r.id.slice(0, 24)}${String(n).padStart(12, '0')}`, runId: r.id, at: at(m), kind, source: 'event', ...o });
  const llm = (n: number, m: number, o: Obj = {}) => ({ ...e(n, 'llm', m, { source: 'request-log', requestId: reqId(n) }), request: req(reqId(n), m, o) });
  const appr = approvalList().find((a) => a.runId === r.id);
  const pr = { server: 'github', tool: 'create_pull_request' };
  if (r.origin === 'auto') {
    // AIGW-163: automatischer Lauf – keine Ausstellung, nur Aufrufe.
    const calls: Obj[] =
      r.sessionKind === 'mcp-session'
        ? [
            e(1, 'tool-call', 0, { server: 'jira', tool: 'search_issues', requestId: reqId(31), data: { source: 'untrusted', effect: 'read', outcome: 'ok' }, request: mcp(31, 0, 290) }),
            e(2, 'tool-call', 1, { server: 'jira', tool: 'get_issue', requestId: reqId(32), data: { source: 'untrusted', effect: 'read', outcome: 'ok' }, request: mcp(32, 1, 180) }),
            e(3, 'denied', 2, { server: 'servicedesk', tool: 'delete_ticket', requestId: reqId(33), data: { decision: 'blocked', code: 'tool_blocked', rule: 'tool-policy:no-delete', source: 'untrusted', effect: 'write', tainted: false, sensitive: false } }),
            e(4, 'tool-call', 3, { server: 'servicedesk', tool: 'create_ticket', requestId: reqId(34), data: { source: 'internal', effect: 'write', outcome: 'ok' }, request: mcp(34, 3, 640) }),
          ]
        : [llm(41, 0), llm(42, 2, { inputTokens: 2410, outputTokens: 188 }), llm(43, 5, { inputTokens: 3120, outputTokens: 402 })];
    return calls.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  }
  const items: Obj[] = [
    e(1, 'issued', 0, { data: { trigger: r.trigger, expiresAt: Date.parse(r.expiresAt) } }),
    ...(r.trigger.trusted ? [] : [e(2, 'tainted', 0, { data: { source: 'trigger' } })]),
    llm(3, 1, { modelGroup: 'claude-sonnet', provider: 'anthropic', providerModel: 'claude-sonnet-4-5', endpoint: 'anthropic-messages', inputTokens: 6120, outputTokens: 418, cachedTokens: 4096, cost: '0.0130', latencyMs: 2410 }),
    e(4, 'tool-call', 2, { server: 'jira', tool: 'get_issue', requestId: reqId(4), data: { source: 'untrusted', effect: 'read', outcome: 'ok' }, request: mcp(4, 2, 380) }),
    e(5, 'tool-call', 3, { server: 'github', tool: 'get_file_contents', requestId: reqId(5), data: { source: 'internal', effect: 'read', outcome: 'ok' }, request: mcp(5, 3, 212) }),
    llm(6, 4, { modelGroup: 'claude-sonnet', provider: 'anthropic', providerModel: 'claude-sonnet-4-5', endpoint: 'anthropic-messages', inputTokens: 9840, outputTokens: 1280, cachedTokens: 6120, cost: '0.0303', latencyMs: 5120, guardrails: [{ plugin: 'pii', category: 'email', action: 'mask', count: 2 }] }),
    e(7, 'egress', 5, { server: 'egress', tool: 'pypi.org:443', data: { method: 'CONNECT', decision: 'allowed', internal: false, bytesUp: 1820, bytesDown: 482113, durationMs: 950 } }),
    e(8, 'egress', 5.5, { server: 'egress', tool: 'paste.example.net:443', data: { method: 'CONNECT', decision: 'denied', reason: 'nicht in der Egress-Liste', internal: false, bytesUp: 0, bytesDown: 0, durationMs: 3 } }),
    // AIGW-157: Tool-Aufruf ohne Upstream-Anmeldung (nie Tokens).
    e(85, 'mcp.authorization_required', 5.7, { server: 'servicedesk', tool: 'create_ticket', requestId: reqId(85), data: { code: 'obo_token_required', method: 'entra-agent-id', profile: 'agent-obo', agent: `entra-acme/${AGENT_MAIL}`, actingAgent: AGENT_MAIL } }),
  ];
  if (appr || r.tainted) {
    const d = appr ?? { ...pr, rule: 'builtin:tainted-write', source: 'internal', effect: 'write' };
    items.push(e(9, 'denied', 5.9, { server: d.server, tool: d.tool, requestId: reqId(9), data: { decision: 'approval_required', code: 'approval_required', rule: d.rule, source: d.source, effect: d.effect, tainted: r.tainted, sensitive: r.sensitive } }));
  }
  if (appr) {
    items.push(e(10, 'approval-requested', 6, { server: appr.server, tool: appr.tool, data: { approvalId: appr.id, paramsHash: appr.argsHash } }));
    if (appr.decidedAt) {
      const dm = (Date.parse(appr.decidedAt) - t0) / 60_000;
      items.push(e(11, 'approval-decided', dm, { server: appr.server, tool: appr.tool, actor: appr.decidedBy, data: { approvalId: appr.id, decision: appr.status === 'rejected' ? 'rejected' : 'approved', comment: appr.comment } }));
      if (appr.executedAt) {
        const xm = (Date.parse(appr.executedAt) - t0) / 60_000;
        items.push(e(12, 'approval-executed', xm, { server: appr.server, tool: appr.tool, requestId: appr.executedRequestId, data: { approvalId: appr.id, outcome: 'ok' }, request: mcp(12, xm, 1240) }));
        items.push(llm(13, xm + 1, { modelGroup: 'claude-sonnet', provider: 'anthropic', providerModel: 'claude-sonnet-4-5', endpoint: 'anthropic-messages', inputTokens: 11250, outputTokens: 196, cachedTokens: 9840, cost: '0.0083', latencyMs: 1460 }));
      }
    }
  }
  if (r.revokedAt) items.push(e(14, 'revoked', 30, { actor: r.revokedBy, data: { reason: r.revokeReason, scope: 'run' } }));
  return items.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

function detail(r: Obj): Obj {
  const flagSources = trace(r)
    .filter((x) => x.kind === 'tainted' || x.kind === 'sensitive')
    .map((x) => ({ flag: x.kind, at: x.at, server: x.server, tool: x.tool, source: x.data?.source ?? 'tool' }));
  if (r.sensitive) flagSources.push({ flag: 'sensitive', at: r.createdAt, server: 'erp', tool: 'get_invoice', source: 'tool' });
  return { ...r, flagSources, events: [] };
}

/** Freigabeanträge: Liste (open=true|false, status), Einzelabruf, Freigeben/Ablehnen. */
export function approvalsMock(method: string, parts: string[], q: URLSearchParams, text: string): MockResult {
  const [, id, action] = parts;
  if (!id) {
    const open = q.get('open');
    const items = approvalList().filter((a) => {
      if (open === 'true' && a.status !== 'pending') return false;
      if (open === 'false' && a.status === 'pending') return false;
      if (q.get('status') && a.status !== q.get('status')) return false;
      return true;
    });
    return { status: 200, body: { items } };
  }
  const a = approvalList().find((x) => x.id === id);
  if (!a) return { status: 404, body: { type: 'urn:aigw:problem:not-found', title: 'Nicht gefunden', status: 404, code: 'not-found', detail: `Antrag ${id} nicht gefunden` } };
  if (!action && method === 'GET') return { status: 200, body: a };
  if ((action === 'approve' || action === 'reject') && method === 'POST') {
    if (a.status !== 'pending') return { status: 409, body: { type: 'urn:aigw:problem:conflict', title: 'Bereits entschieden', status: 409, code: 'conflict', detail: null } };
    const comment = (JSON.parse(text || '{}') as Obj).comment ?? null;
    Object.assign(a, { status: action === 'approve' ? 'approved' : 'rejected', decidedBy: 'mock', decidedAt: iso(Date.now()), comment, canDecide: false, decideHint: 'bereits entschieden' });
    return { status: 200, body: a };
  }
  return { status: 405 };
}

export interface MockResult {
  status: number;
  body?: unknown;
  text?: string;
  type?: string;
  headers?: Record<string, string>;
}

// ------------------------------------------------------------ MCP-Server mit Einstufung (nur lesen)
/** AIGW-157: Agent-Identitäten am Key support-bot-prod (`<aussteller>/<kennung>`). */
const AGENT_TICKET = '7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47';
const AGENT_MAIL = '3f9b0c12-8e4a-4d7b-b1c5-6a2e9d0f4c83';
const KEY_AGENTS: Record<string, string> = { [`entra-acme/${AGENT_TICKET}`]: 'support-bot-prod', [`entra-acme/${AGENT_MAIL}`]: 'support-bot-prod' };
const MCP: Obj[] = [
  {
    name: 'github',
    url: 'https://mcp.github.example/mcp',
    // AIGW-154: Standardprofil + benannte Profile für Bindungen.
    auth: { method: 'static', secret: { name: 'github-mcp-token', field: 'apiKey' } },
    authProfiles: {
      ci: { method: 'static', secret: { name: 'github-ci-pat' }, assignableTo: [{ level: 'team', target: 'platform' }] },
      svc: { method: 'oauth2-client-credentials', entra: { credential: 'clientSecret', tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47', clientId: '5b1f6c2e-0d4a-4c43-9b6e-2f1a9e8d7c10', secret: { name: 'github-svc-secret' } }, scopes: ['api://mcp-github/.default'] },
    },
    classification: { source: 'internal', effect: 'write', rules: [{ tools: ['get_issue', 'list_issues', 'get_pull_request_comments'], source: 'untrusted', effect: 'read' }, { tools: ['get_*', 'list_*', 'search_*'], effect: 'read' }] } },
  { name: 'jira', url: 'https://mcp.jira.acme.example/mcp', secret: 'jira-mcp-token', classification: { source: 'untrusted', effect: 'write', rules: [{ tools: ['get_*', 'search_*'], effect: 'read' }] } },
  { name: 'erp', url: 'https://erp-mcp.acme.example/mcp', auth: { method: 'entra-managed-identity', scope: 'api://erp-mcp/.default' }, classification: { source: 'sensitive', effect: 'read', rules: [{ tools: ['post_*', 'update_*'], effect: 'write' }] } },
  { name: 'crm', url: 'https://crm-mcp.acme.example/mcp', secret: 'crm-mcp-token', classification: { source: 'sensitive', effect: 'write', rules: [{ tools: ['export_*'], effect: 'egress' }] } },
  // AIGW-156: je Nutzer per Entra On-Behalf-Of.
  {
    name: 'm365',
    url: 'https://m365-mcp.acme.example/mcp',
    auth: {
      method: 'entra-obo',
      issuer: 'entra-acme',
      entra: { credential: 'clientSecret', tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47', clientId: '0c2f7a51-6b3e-4d1a-9f2e-7d8c6b5a4e31', secret: { name: 'gateway-app-secret' } },
      scopes: ['api://m365-mcp/Mail.Read', 'api://m365-mcp/Calendars.Read'],
    },
    classification: { source: 'sensitive', effect: 'read' },
  },
  // AIGW-157: Microsoft Entra Agent ID – Gateway als Agent-Host (Blueprint-Credential per Managed Identity).
  {
    name: 'servicedesk',
    url: 'https://servicedesk-mcp.acme.example/mcp',
    auth: { method: 'static', secret: { name: 'servicedesk-mcp-token' } },
    authProfiles: {
      'agent-app': {
        method: 'entra-agent-id',
        mode: 'app',
        issuer: 'entra-acme',
        blueprint: { credential: 'federatedManagedIdentity', tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47', clientId: '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64', managedIdentityClientId: 'e2a5c8f1-7b3d-4e9a-8c6f-1d4b7a0e3c95' },
        agents: [AGENT_TICKET],
        scopes: ['api://servicedesk-mcp/.default'],
      },
      'agent-obo': {
        method: 'entra-agent-id',
        mode: 'obo',
        issuer: 'entra-acme',
        blueprint: { credential: 'federatedManagedIdentity', tenantId: '72f988bf-86f1-41af-91ab-2d7cd011db47', clientId: '9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64', managedIdentityClientId: 'e2a5c8f1-7b3d-4e9a-8c6f-1d4b7a0e3c95' },
        agents: [AGENT_MAIL],
        scopes: ['api://servicedesk-mcp/Tickets.ReadWrite'],
      },
    },
    classification: { source: 'internal', effect: 'write', rules: [{ tools: ['get_*', 'search_*'], effect: 'read' }] },
  },
  { name: 'aigw', url: 'builtin:aigw', transport: 'builtin' },
];
const mcpObj = (m: Obj): Obj => {
  const { name, ...spec } = m;
  return { apiVersion: 'aigw/v1', kind: 'McpServer', metadata: { name, labels: {} }, spec: { transport: 'streamable-http', enabled: true, ...spec } };
};

// ------------------------------------------------------------ Phase-16-Felder (AIGW-143, nur lesen)
const POLICIES: Obj[] = [
  { name: 'tainted-write-github', spec: { scope: { level: 'team', target: 'platform' }, action: 'require-approval', servers: ['github'], appliesTo: ['mcp'], when: { runTainted: true, effect: ['write', 'egress'] }, description: 'Schreibende GitHub-Tools in tainted Läufen nur nach Freigabe' } },
  { name: 'crm-only-in-run', spec: { scope: { level: 'global' }, action: 'block-reject', servers: ['crm'], when: { requireRun: true }, description: 'CRM-Tools nur innerhalb eines Laufs' } },
  { name: 'block-shell', spec: { scope: { level: 'global' }, action: 'block-strip', tools: ['*shell*', '!*_readonly'], locked: true } },
];
const BINDINGS: Obj[] = [{ name: 'crm-pii-tools', spec: { scope: { level: 'team', target: 'support' }, plugin: 'pii', order: 10, config: { action: 'mask', direction: 'both' }, mcp: { servers: ['crm', '!crm-test'], tools: ['get_*'] } } }];
// AIGW-153: Freigaben auf allen Ebenen (global/Organisation/Team/Key, Modus allow bzw. limit).
const GRANTS: Obj[] = [
  { name: 'acme-github-ceiling', spec: { server: 'github', subject: { level: 'organization', target: 'acme' }, mode: 'limit', tools: ['get_*', 'list_*', 'search_*', 'create_issue'] } },
  { name: 'ci-evals-github', spec: { server: 'github', subject: { level: 'api-key', target: 'ci-evals' }, tools: ['get_*', 'search_*'] } },
  { name: 'everyone-jira', spec: { server: 'jira', subject: { level: 'global' }, tools: ['search_*', 'get_*', '!get_secret*'] } },
  { name: 'platform-github', spec: { server: 'github', subject: { level: 'team', target: 'platform' }, tools: [], requireRun: true } },
  { name: 'support-crm', spec: { server: 'crm', subject: { level: 'team', target: 'support' }, tools: ['get_*', 'search_*'] } },
  { name: 'support-m365', spec: { server: 'm365', subject: { level: 'team', target: 'support' }, tools: [] } },
  // AIGW-157: Ebene `agent` – der Ticket-Agent darf nur lesen und Tickets anlegen.
  { name: 'support-servicedesk', spec: { server: 'servicedesk', subject: { level: 'team', target: 'support' }, tools: [] } },
  { name: 'ticket-agent-servicedesk', spec: { server: 'servicedesk', subject: { level: 'agent', target: `entra-acme/${AGENT_TICKET}` }, tools: ['get_*', 'search_*', 'create_ticket'] } },
];

// AIGW-154: Anmelde-Bindungen (Organisation/Team/Key → Profil).
const CRED_BINDINGS: Obj[] = [
  { name: 'github-platform', spec: { server: 'github', subject: { level: 'team', target: 'platform' }, profile: 'ci' } },
  { name: 'github-ci-evals', spec: { server: 'github', subject: { level: 'api-key', target: 'ci-evals' }, profile: 'svc' } },
  // AIGW-157: Bindungen auf Ebene `agent` (gewinnen vor dem Key).
  { name: 'servicedesk-ticket-agent', spec: { server: 'servicedesk', subject: { level: 'agent', target: `entra-acme/${AGENT_TICKET}` }, profile: 'agent-app' } },
  { name: 'servicedesk-mail-agent', spec: { server: 'servicedesk', subject: { level: 'agent', target: `entra-acme/${AGENT_MAIL}` }, profile: 'agent-obo' } },
];
function effectiveAuth(server: string, apiKey: string, team: string | null, organization: string, user: string | null, agent: string | null): Obj {
  const srv = MCP.find((m) => m.name === server) ?? {};
  const profile = (n: string): Obj | undefined => (n === 'default' ? srv.auth : srv.authProfiles?.[n]);
  const rank = (s: { level: string; target?: string }) =>
    s.level === 'agent' && agent && s.target === agent
      ? 0
      : s.level === 'api-key' && s.target === apiKey
        ? 1
        : s.level === 'team' && s.target === team
          ? 2
          : s.level === 'organization' && s.target === organization
            ? 3
            : -1;
  const applicable = CRED_BINDINGS.filter((b) => b.spec.server === server && rank(b.spec.subject) >= 0).sort((a, b) => rank(a.spec.subject) - rank(b.spec.subject));
  const chosen = applicable[0];
  const bindings = applicable.map((b) => ({ name: b.name, subject: b.spec.subject, profile: b.spec.profile, method: profile(b.spec.profile)?.method ?? '?', chosen: b === chosen }));
  // AIGW-156: nutzergebunden (entra-obo) – ohne Nutzer reicht der API-Key nicht.
  const withUser = (a: Obj): Obj => {
    // AIGW-157: Entra Agent ID – als Agent (app) bzw. als Agent im Auftrag des Nutzers (obo).
    if (a.method === 'entra-agent-id') {
      const p = profile(a.profile ?? 'default') ?? {};
      const id = (agent ?? '').split('/').slice(1).join('/');
      if (!agent) return { ...a, userBound: true, error: 'Entra Agent ID: Die Anfrage braucht das Token einer Agent-Identität', errorCode: 'agent_token_required' };
      if (!(p.agents ?? []).includes(id)) return { ...a, userBound: true, error: 'Entra Agent ID: Die Agent-Identität steht nicht in der Positivliste des Profils', errorCode: 'agent_not_allowed' };
      const identity = `${a.identity}#agent:${id}`;
      if (p.mode === 'obo' && !user) return { ...a, userBound: true, identity, actingAgent: id, error: 'Entra Agent ID (mode: obo): delegiertes Token des Nutzers erwartet', errorCode: 'obo_token_required' };
      return { ...a, userBound: true, actingAgent: id, ...(p.mode === 'obo' ? { user, identity: `${identity}/${user}` } : { identity }) };
    }
    if (a.method !== 'entra-obo') return { ...a, userBound: false };
    if (user) return { ...a, userBound: true, user, identity: `${a.identity}#obo:${user}` };
    return { ...a, userBound: true, error: 'Anmeldung je Nutzer per Entra On-Behalf-Of: Die Anfrage braucht ein Entra-Token des Nutzers', errorCode: 'obo_token_required' };
  };
  if (chosen) return withUser({ origin: 'binding', binding: chosen.name, profile: chosen.spec.profile, method: profile(chosen.spec.profile)?.method ?? 'none', identity: chosen.spec.profile, bindings });
  if (srv.auth) return withUser({ origin: 'server-default', profile: 'default', method: srv.auth.method, identity: 'default', bindings });
  if (srv.secret || srv.credential) return { origin: 'legacy', method: 'static', identity: 'legacy', bindings, userBound: false };
  return { origin: 'none', method: 'none', identity: 'none', bindings, userBound: false };
}

// Mini-Auswertung für „Wirksam für …“ (wie aigw-mcp grants.rs, nur für die Mock-Daten).
const esc = (p: string) => p.replace(/[.+^$(){}|[\]\\]/g, '\\$&');
const glob = (p: string, t: string) => new RegExp('^' + esc(p).replaceAll('*', '.*').replaceAll('?', '.') + '$').test(t);
const KEY_TEAM: Record<string, string> = { 'ci-evals': 'platform', 'platform-gateway-probe': 'platform', 'support-bot-prod': 'support', 'support-bot-staging': 'support', 'data-notebooks': 'data', 'rag-indexer': 'data' };
function effectiveMock(server: string, q: URLSearchParams): Obj | null {
  const apiKey = q.get('apiKey') ?? '';
  const agent = q.get('agent') || null;
  // Agent muss am Key hängen (wie die Admin-API, sonst 422).
  if (agent && KEY_AGENTS[agent] !== apiKey) return null;
  const team = KEY_TEAM[apiKey] ?? null;
  const organization = 'acme';
  const role = (s: Obj): string | null => {
    const sub = s.subject as { level: string; target?: string };
    const outer = s.mode === 'limit' ? 'limit' : 'grant';
    if (sub.level === 'global') return outer;
    if (sub.level === 'organization') return sub.target === organization ? outer : null;
    if (sub.level === 'team') return team && sub.target === team ? outer : null;
    if (sub.level === 'api-key') return sub.target === apiKey ? (team ? 'restrict' : 'grant') : null;
    if (sub.level === 'agent') return agent && sub.target === agent ? 'restrict' : null;
    return null;
  };
  const rank: Record<string, number> = { global: 0, organization: 1, team: 2, 'api-key': 3, agent: 4 };
  const applied = GRANTS.filter((g) => g.spec.server === server && role(g.spec))
    .map((g) => ({ name: g.name, subject: g.spec.subject, mode: g.spec.mode ?? 'allow', role: role(g.spec), tools: g.spec.tools ?? [], requireRun: !!g.spec.requireRun }))
    .sort((a, b) => rank[a.subject.level] - rank[b.subject.level] || a.name.localeCompare(b.name));
  const admits = (g: Obj, t: string) => {
    const pos = (g.tools as string[]).filter((x) => !x.startsWith('!'));
    return !pos.length || pos.some((p) => glob(p, t));
  };
  const excludes = (g: Obj, t: string) => (g.tools as string[]).some((x) => x.startsWith('!') && glob(x.slice(1), t));
  const blocked = applied.some((g) => g.role === 'limit' && g.tools.some((x: string) => /^!\*+$/.test(x)));
  const serverAllowed = applied.some((g) => g.role === 'grant') && !blocked;
  const tools = (q.get('tools') ?? '').split(',').map((t) => t.trim()).filter(Boolean).map((t) => {
    const outside: string[] = [];
    for (const r of ['limit', 'restrict'])
      for (const lvl of [...new Set(applied.filter((g) => g.role === r).map((g) => g.subject.level))])
        if (!applied.some((g) => g.role === r && g.subject.level === lvl && admits(g, t))) outside.push(`${r}:${lvl}`);
    const by = (r: string) => applied.filter((g) => g.role === r && admits(g, t)).map((g) => g.name);
    const excludedBy = applied.filter((g) => excludes(g, t)).map((g) => g.name);
    return { name: t, allowed: serverAllowed && by('grant').length > 0 && !outside.length && !excludedBy.length, grantedBy: by('grant'), limitedBy: by('limit'), restrictedBy: by('restrict'), excludedBy, outside };
  });
  return {
    server,
    apiKey,
    organization,
    ...(team ? { team } : {}),
    ...(agent ? { agent } : {}),
    serverAllowed,
    requireRun: applied.some((g) => g.requireRun),
    grants: applied,
    tools,
    auth: effectiveAuth(server, apiKey, team, organization, q.get('user'), agent),
  };
}
const KIND_OF: Record<string, string> = { 'tool-policies': 'ToolPolicy', 'plugin-bindings': 'PluginBinding', 'mcp-grants': 'McpGrant', 'mcp-credential-bindings': 'McpCredentialBinding' };
const LISTS: Record<string, Obj[]> = { 'tool-policies': POLICIES, 'plugin-bindings': BINDINGS, 'mcp-grants': GRANTS, 'mcp-credential-bindings': CRED_BINDINGS };
const resObj = (kind: string, o: Obj, i: number): Obj => ({ id: `0190c0de-5555-7000-8000-${String(i + 1).padStart(12, '0')}`, apiVersion: 'aigw/v1', kind: KIND_OF[kind], metadata: { name: o.name, labels: {} }, spec: o.spec });

/** Tool-Richtlinien (when/appliesTo), Plugin-Bindungen mit spec.mcp und MCP-Freigaben mit requireRun – nur lesen. */
export function policyMock(method: string, parts: string[], q?: URLSearchParams): MockResult | null {
  const list = LISTS[parts[0]];
  if (!list || method !== 'GET') return null;
  if (!parts[1]) {
    // MCP-Freigaben: Filter Ebene/Modus/Server wie die Admin-API (AIGW-153).
    const keep = (o: Obj) =>
      parts[0] !== 'mcp-grants' ||
      ((!q?.get('level') || o.spec.subject.level === q.get('level')) && (!q?.get('mode') || (o.spec.mode ?? 'allow') === q.get('mode')) && (!q?.get('server') || o.spec.server === q.get('server')));
    return { status: 200, body: { items: list.map((o, i) => resObj(parts[0], o, i)).filter((o) => keep(o)) } };
  }
  const i = list.findIndex((x) => x.name === parts[1]);
  return i < 0 ? null : { status: 200, body: resObj(parts[0], list[i], i), headers: { ETag: `"mock-${parts[0]}-${parts[1]}"` } };
}

/** MCP-Server (Liste, Einzelabruf mit ETag, Verbindungszustand); Schreiben bleibt im Mock gesperrt. */
export function mcpMock(method: string, parts: string[], q: URLSearchParams = new URLSearchParams()): MockResult | null {
  if (method !== 'GET') return null;
  if (parts[0] === 'mcp-servers' && parts[2] === 'effective') {
    if (!MCP.some((m) => m.name === parts[1])) return null;
    const body = effectiveMock(parts[1], q);
    return body
      ? { status: 200, body }
      : { status: 422, body: { type: 'urn:aigw:problem:validation-failed', title: 'Ungültige Eingabe', status: 422, code: 'validation-failed', detail: 'agent: Agent-Identität ist nicht diesem API-Key zugeordnet' } };
  }
  // Secrets nur als Namen (für die Auswahl im Server-Formular), ohne Werte.
  if (parts[0] === 'secrets' && !parts[1])
    return { status: 200, body: { items: [...new Set([...MCP.map((m) => m.secret).filter(Boolean), 'github-mcp-token', 'github-ci-pat', 'github-svc-secret', 'servicedesk-mcp-token', 'agent-blueprint-cert'])].sort().map((name, i) => ({ id: `0190c0de-4444-7000-8000-${String(i + 1).padStart(12, '0')}`, metadata: { name, labels: {} }, spec: { description: 'Token des MCP-Servers', fields: ['apiKey'] }, status: { keyId: 'mock' } })) } };
  if (parts[0] === 'mcp-servers:status')
    return { status: 200, body: { gatewayEnabled: true, items: MCP.map((m) => ({ name: m.name, transport: m.transport ?? 'streamable-http', state: m.name === 'crm' ? 'idle' : 'up', failures: 0, error: null })) } };
  if (parts[0] !== 'mcp-servers') return null;
  if (!parts[1]) return { status: 200, body: { items: MCP.map(mcpObj) } };
  const m = MCP.find((x) => x.name === parts[1]);
  return m ? { status: 200, body: mcpObj(m), headers: { ETag: `"mock-mcp-${m.name}"` } } : null;
}

export function runsMock(method: string, parts: string[], q: URLSearchParams, text: string): MockResult {
  const [a, id, sub, sub2] = parts;
  if (a === 'runs:revoke-all' && method === 'POST') {
    const b = JSON.parse(text || '{}') as { apiKey?: string; team?: string; reason?: string };
    const hit = runs().filter((r) => r.status === 'active' && r.origin !== 'auto' && ((b.team && r.team === b.team) || (b.apiKey && r.apiKey === b.apiKey)));
    for (const r of hit) Object.assign(r, { status: 'revoked', revokedAt: iso(Date.now()), revokedBy: 'mock', revokeReason: b.reason ?? null });
    return { status: 200, body: { revoked: hit.length, runIds: hit.map((r) => r.id) } };
  }
  if (!id && method === 'POST') {
    // AIGW-143: Laufkennung durch Admins ausstellen (Mock: zufällige, unsignierte Kennung).
    const b = JSON.parse(text || '{}') as Obj;
    if (!b.apiKey) return { status: 422, body: { type: 'urn:aigw:problem:validation-failed', title: 'Ungültige Eingabe', status: 422, code: 'validation-failed', detail: 'apiKey: Pflichtfeld' } };
    const trigger = { kind: b.trigger?.kind ?? 'manual', ref: b.trigger?.ref ?? null, trusted: b.trigger?.trusted ?? (b.trigger?.kind ?? 'manual') === 'manual' };
    const now = Date.now();
    const runId = RID(100 + runs().length);
    const expires = now + (b.ttlSecs ?? 8 * 3600) * 1000;
    runs().unshift({ ...runs()[0], id: runId, status: 'active', apiKey: b.apiKey, agent: b.agent ?? null, subject: b.subject ?? null, trigger, createdAt: iso(now), expiresAt: iso(expires), tainted: !trigger.trusted, taintedAt: trigger.trusted ? null : iso(now), sensitive: false, toolCalls: 0, llmCalls: 0, denied: 0, lastCallAt: null, revokedAt: null, revokedBy: null, revokeReason: null, traceId: hex(runId) });
    const rnd = Array.from(crypto.getRandomValues(new Uint8Array(24)), (x) => x.toString(16).padStart(2, '0')).join('');
    return { status: 201, body: { runId, token: `aigwr1.mock.${rnd}`, header: 'x-aigw-run', expiresAt: iso(expires), tainted: !trigger.trusted } };
  }
  if (!id) {
    const items = runs().filter((r) => {
      if (q.get('status') && r.status !== q.get('status')) return false;
      if (q.get('tainted') === 'true' && !r.tainted) return false;
      if (q.get('sensitive') === 'true' && !r.sensitive) return false;
      if (q.get('denied') === 'true' && !r.denied) return false;
      if (q.get('team') && r.team !== q.get('team')) return false;
      if (q.get('origin') && r.origin !== q.get('origin')) return false;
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
    if (r.origin === 'auto')
      return { status: 409, body: { type: 'urn:aigw:problem:conflict', title: 'Konflikt', status: 409, code: 'conflict', detail: 'Automatische Läufe sind nicht sperrbar (keine Laufkennung)' } };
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
