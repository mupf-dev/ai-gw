// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

// Anmeldeprofile der MCP-Server (AIGW-154, Konzept 20 §5; AIGW-156: entra-obo; AIGW-155: oauth2-user, user-token;
// AIGW-157: entra-agent-id):
// Formularzustand ↔ `McpAuth`.
// Felderhalt: Beim Bearbeiten startet `fromAuthForm` mit dem geladenen Profil (gleiches Verfahren) und setzt nur die
// Felder des Formulars – unbekannte Felder (z. B. aus GitOps) bleiben erhalten.

/** Profil, wie es die Admin-API liefert (`method` + Felder des Verfahrens). */
export type AuthJson = Record<string, unknown> & { method?: string };

export type AuthMethod =
  | ''
  | 'static'
  | 'oauth2-client-credentials'
  | 'entra-managed-identity'
  | 'entra-obo'
  | 'oauth2-user'
  | 'user-token'
  | 'entra-agent-id';

export const AUTH_METHODS: { value: AuthMethod; label: string }[] = [
  { value: 'static', label: 'static – geteiltes Geheimnis (Secret)' },
  { value: 'oauth2-client-credentials', label: 'oauth2-client-credentials – Dienstidentität (OAuth/Entra)' },
  { value: 'entra-managed-identity', label: 'entra-managed-identity – Managed/Workload Identity des Gateways' },
  { value: 'entra-obo', label: 'entra-obo – je Nutzer per Entra On-Behalf-Of' },
  { value: 'oauth2-user', label: 'oauth2-user – je Nutzer per OAuth (Verbinden im Browser)' },
  { value: 'user-token', label: 'user-token – eigenes Token des Nutzers (Self-Service)' },
  { value: 'entra-agent-id', label: 'entra-agent-id – Entra Agent ID (Gateway als Agent-Host)' },
];

/** Verfahren mit gespeicherter Verbindung je Nutzer (Seite „Meine Verbindungen“). */
export const isStoredConnection = (m: string | undefined) => m === 'oauth2-user' || m === 'user-token';
export const METHOD_SHORT: Record<string, string> = {
  static: 'static',
  'oauth2-client-credentials': 'Client Credentials',
  'entra-managed-identity': 'Managed Identity',
  'entra-obo': 'Entra OBO (je Nutzer)',
  'oauth2-user': 'OAuth je Nutzer',
  'user-token': 'Token je Nutzer',
  'entra-agent-id': 'Entra Agent ID',
};

/** Ebenen der Bindungen und von `assignableTo` (AIGW-157: `agent` = `<aussteller>/<kennung>`). */
export const BINDING_LEVELS = ['organization', 'team', 'api-key', 'agent'] as const;
/** Ziel der Ebene `agent`: `<aussteller>/<kennung>` (Kennung: GUID klein, wie in workloadIdentities). */
export function isAgentTarget(t: string): boolean {
  const i = t.indexOf('/');
  if (i <= 0) return false;
  const issuer = t.slice(0, i);
  const id = t.slice(i + 1);
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(issuer) || !id || id.trim() !== id) return false;
  // GUIDs klein schreiben (wie die Normalisierung des Gateways).
  const guid = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
  return !(guid.test(id) && id !== id.toLowerCase());
}

export type AuthForm = {
  method: AuthMethod;
  secret: string;
  field: string;
  header: string;
  scheme: '' | 'Bearer' | 'none';
  ccKind: 'generic' | 'entra';
  discovery: 'none' | 'issuer' | 'mcp';
  tokenEndpoint: string;
  issuer: string;
  clientId: string;
  clientAuth: 'client-secret' | 'private-key-jwt' | 'none';
  clientSecret: string;
  clientSecretField: string;
  clientKey: string;
  clientKeyField: string;
  kid: string;
  scopes: string;
  resource: string;
  entraCredential: 'clientSecret' | 'clientCertificate' | 'workloadIdentity' | 'federatedManagedIdentity';
  tenantId: string;
  entraClientId: string;
  authority: string;
  entraSecret: string;
  entraSecretField: string;
  miClientId: string;
  scope: string;
  miKind: 'managed' | 'workload';
  identityClientId: string;
  oboIssuer: string;
  oboAudiences: string;
  oboFallback: string;
  authorizationEndpoint: string;
  revocationEndpoint: string;
  registration: 'static' | 'cimd' | 'dcr';
  refresh: boolean;
  help: string;
  expiresDays: string;
  assignableTo: string;
  agentMode: 'app' | 'obo';
  agents: string;
};

export const blankAuthForm = (method: AuthMethod = ''): AuthForm => ({
  method,
  secret: '',
  field: '',
  header: '',
  scheme: '',
  ccKind: 'generic',
  discovery: 'none',
  tokenEndpoint: '',
  issuer: '',
  clientId: '',
  clientAuth: 'client-secret',
  clientSecret: '',
  clientSecretField: '',
  clientKey: '',
  clientKeyField: '',
  kid: '',
  scopes: '',
  resource: '',
  entraCredential: 'clientSecret',
  tenantId: '',
  entraClientId: '',
  authority: '',
  entraSecret: '',
  entraSecretField: '',
  miClientId: '',
  scope: '',
  miKind: 'managed',
  identityClientId: '',
  oboIssuer: '',
  oboAudiences: '',
  oboFallback: '',
  authorizationEndpoint: '',
  revocationEndpoint: '',
  registration: 'static',
  refresh: true,
  help: '',
  expiresDays: '',
  assignableTo: '',
  agentMode: 'app',
  agents: '',
});

type Ref = { name?: string; field?: string } | undefined;
const o = (v: unknown) => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});
const str = (v: unknown) => (typeof v === 'string' ? v : '');

/** `[{level, target}]` ↔ „team:platform“ je Zeile. */
export const scopesText = (v: unknown) =>
  ((v as { level: string; target?: string }[] | undefined) ?? []).map((s) => `${s.level}:${s.target ?? ''}`).join('\n');
export function parseScopes(s: string): { level: string; target: string }[] | null {
  const out: { level: string; target: string }[] = [];
  for (const l of s.split('\n').map((x) => x.trim()).filter(Boolean)) {
    const i = l.indexOf(':');
    const level = i > 0 ? l.slice(0, i).trim() : '';
    const target = i > 0 ? l.slice(i + 1).trim() : '';
    if (!(BINDING_LEVELS as readonly string[]).includes(level) || !target) return null;
    if (level === 'agent' && !isAgentTarget(target)) return null;
    out.push({ level, target });
  }
  return out;
}

function entraToForm(f: AuthForm, e: Record<string, unknown>) {
  f.entraCredential = (str(e.credential) as AuthForm['entraCredential']) || 'clientSecret';
  f.tenantId = str(e.tenantId);
  f.entraClientId = str(e.clientId);
  f.authority = str(e.authority);
  f.entraSecret = (e.secret as Ref)?.name ?? '';
  f.entraSecretField = (e.secret as Ref)?.field ?? '';
  f.miClientId = str(e.managedIdentityClientId);
}

export function toAuthForm(a: AuthJson | null | undefined): AuthForm {
  const f = blankAuthForm();
  if (!a?.method) return f;
  f.method = a.method as AuthMethod;
  f.header = str(a.header);
  f.scheme = (str(a.scheme) as AuthForm['scheme']) || '';
  f.assignableTo = scopesText(a.assignableTo);
  if (a.method === 'static') {
    const r = a.secret as Ref;
    f.secret = r?.name ?? '';
    f.field = r?.field ?? '';
  } else if (a.method === 'entra-obo') {
    f.scopes = ((a.scopes as string[]) ?? []).join('\n');
    f.oboIssuer = str(a.issuer);
    f.oboAudiences = ((a.audiences as string[]) ?? []).join('\n');
    f.oboFallback = str(a.fallback).startsWith('oauth2-user:') ? str(a.fallback).slice('oauth2-user:'.length) : '';
    entraToForm(f, o(a.entra));
  } else if (a.method === 'entra-agent-id') {
    f.agentMode = str(a.mode) === 'obo' ? 'obo' : 'app';
    f.scopes = ((a.scopes as string[]) ?? []).join('\n');
    f.oboIssuer = str(a.issuer);
    f.oboAudiences = ((a.audiences as string[]) ?? []).join('\n');
    f.agents = ((a.agents as string[]) ?? []).join('\n');
    entraToForm(f, o(a.blueprint));
  } else if (a.method === 'oauth2-user') {
    const s = o(a.authorizationServer);
    const c = o(a.client);
    f.scopes = ((a.scopes as string[]) ?? []).join('\n');
    f.resource = str(a.resource);
    f.refresh = a.refresh !== false;
    f.discovery = (str(s.discovery) as AuthForm['discovery']) || 'mcp';
    f.issuer = str(s.issuer);
    f.tokenEndpoint = str(s.tokenEndpoint);
    f.authorizationEndpoint = str(s.authorizationEndpoint);
    f.revocationEndpoint = str(s.revocationEndpoint);
    f.registration = (str(c.registration) as AuthForm['registration']) || 'static';
    f.clientId = str(c.clientId);
    f.clientAuth = (str(c.auth) as AuthForm['clientAuth']) || 'client-secret';
    f.clientSecret = (c.secret as Ref)?.name ?? '';
    f.clientSecretField = (c.secret as Ref)?.field ?? '';
    f.clientKey = (c.key as Ref)?.name ?? '';
    f.clientKeyField = (c.key as Ref)?.field ?? '';
    f.kid = str(c.kid);
  } else if (a.method === 'user-token') {
    f.help = str(a.help);
    f.expiresDays = a.expiresDays == null ? '' : String(a.expiresDays);
  } else if (a.method === 'oauth2-client-credentials') {
    f.scopes = ((a.scopes as string[]) ?? []).join('\n');
    f.resource = str(a.resource);
    if (a.entra) {
      f.ccKind = 'entra';
      entraToForm(f, o(a.entra));
    } else {
      const s = o(a.authorizationServer);
      const c = o(a.client);
      f.ccKind = 'generic';
      f.discovery = (str(s.discovery) as AuthForm['discovery']) || 'mcp';
      f.tokenEndpoint = str(s.tokenEndpoint);
      f.issuer = str(s.issuer);
      f.clientId = str(c.clientId);
      f.clientAuth = (str(c.auth) as AuthForm['clientAuth']) || 'client-secret';
      f.clientSecret = (c.secret as Ref)?.name ?? '';
      f.clientSecretField = (c.secret as Ref)?.field ?? '';
      f.clientKey = (c.key as Ref)?.name ?? '';
      f.clientKeyField = (c.key as Ref)?.field ?? '';
      f.kid = str(c.kid);
    }
  } else if (a.method === 'entra-managed-identity') {
    f.scope = str(a.scope);
    f.miKind = (str(a.kind) as AuthForm['miKind']) || 'managed';
    f.identityClientId = str(a.clientId);
  }
  return f;
}

const ref = (name: string, field: string) => (field.trim() ? { name, field: field.trim() } : { name });
const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

/** Profil aus dem Formular; `base` = geladenes Profil (Felderhalt bei gleichem Verfahren). */
export function fromAuthForm(f: AuthForm, base: AuthJson | null | undefined, named: boolean): AuthJson | null {
  if (!f.method) return null;
  const out: AuthJson = base?.method === f.method ? { ...base } : { method: f.method };
  const set = (obj: Record<string, unknown>, k: string, v: unknown) => {
    if (v === '' || v == null || (Array.isArray(v) && !v.length)) delete obj[k];
    else obj[k] = v;
  };
  set(out, 'header', f.header.trim());
  set(out, 'scheme', f.scheme);
  if (named) set(out, 'assignableTo', parseScopes(f.assignableTo) ?? []);
  if (f.method === 'static') {
    out.secret = ref(f.secret, f.field);
  } else if (f.method === 'oauth2-client-credentials') {
    set(out, 'scopes', lines(f.scopes));
    if (f.ccKind === 'entra') {
      delete out.authorizationServer;
      delete out.client;
      delete out.resource;
      out.entra = entraFromForm(f, out.entra, set);
    } else {
      delete out.entra;
      set(out, 'resource', f.resource.trim());
      const s: Record<string, unknown> = { ...o(out.authorizationServer), discovery: f.discovery };
      set(s, 'tokenEndpoint', f.discovery === 'none' ? f.tokenEndpoint.trim() : '');
      set(s, 'issuer', f.discovery === 'none' ? '' : f.issuer.trim());
      out.authorizationServer = s;
      const c: Record<string, unknown> = { ...o(out.client), clientId: f.clientId.trim(), auth: f.clientAuth };
      set(c, 'secret', f.clientAuth === 'client-secret' && f.clientSecret ? ref(f.clientSecret, f.clientSecretField) : null);
      set(c, 'key', f.clientAuth === 'private-key-jwt' && f.clientKey ? ref(f.clientKey, f.clientKeyField) : null);
      set(c, 'kid', f.clientAuth === 'private-key-jwt' ? f.kid.trim() : '');
      out.client = c;
    }
  } else if (f.method === 'entra-obo') {
    out.scopes = lines(f.scopes);
    out.issuer = f.oboIssuer.trim();
    set(out, 'audiences', lines(f.oboAudiences));
    if (f.oboFallback.trim()) out.fallback = `oauth2-user:${f.oboFallback.trim()}`;
    else if (str(out.fallback).startsWith('oauth2-user:')) delete out.fallback;
    out.entra = entraFromForm(f, out.entra, set);
  } else if (f.method === 'entra-agent-id') {
    out.mode = f.agentMode;
    out.scopes = lines(f.scopes);
    out.issuer = f.oboIssuer.trim();
    out.agents = lines(f.agents);
    set(out, 'audiences', f.agentMode === 'obo' ? lines(f.oboAudiences) : []);
    out.blueprint = entraFromForm(f, out.blueprint, set);
  } else if (f.method === 'oauth2-user') {
    set(out, 'scopes', lines(f.scopes));
    set(out, 'resource', f.resource.trim());
    set(out, 'refresh', f.refresh ? null : false);
    const s: Record<string, unknown> = { ...o(out.authorizationServer), discovery: f.discovery };
    set(s, 'tokenEndpoint', f.discovery === 'none' ? f.tokenEndpoint.trim() : '');
    set(s, 'authorizationEndpoint', f.discovery === 'none' ? f.authorizationEndpoint.trim() : '');
    set(s, 'issuer', f.issuer.trim());
    set(s, 'revocationEndpoint', f.revocationEndpoint.trim());
    out.authorizationServer = s;
    const dynamic = f.registration !== 'static';
    const c: Record<string, unknown> = { ...o(out.client) };
    set(c, 'registration', dynamic ? f.registration : '');
    set(c, 'clientId', dynamic ? '' : f.clientId.trim());
    c.auth = dynamic && f.clientAuth === 'private-key-jwt' ? 'client-secret' : f.clientAuth;
    if (f.registration === 'cimd') c.auth = 'none';
    set(c, 'secret', !dynamic && f.clientAuth === 'client-secret' && f.clientSecret ? ref(f.clientSecret, f.clientSecretField) : null);
    set(c, 'key', !dynamic && f.clientAuth === 'private-key-jwt' && f.clientKey ? ref(f.clientKey, f.clientKeyField) : null);
    set(c, 'kid', !dynamic && f.clientAuth === 'private-key-jwt' ? f.kid.trim() : '');
    out.client = c;
  } else if (f.method === 'user-token') {
    set(out, 'help', f.help.trim());
    set(out, 'expiresDays', f.expiresDays.trim() ? Number(f.expiresDays.trim()) : null);
  } else {
    out.scope = f.scope.trim();
    set(out, 'clientId', f.identityClientId.trim());
    set(out, 'kind', f.miKind === 'managed' ? '' : f.miKind);
  }
  return out;
}

/** Entra-Block (`entra`) aus dem Formular; `base` = geladener Block (Felderhalt). */
function entraFromForm(
  f: AuthForm,
  base: unknown,
  set: (obj: Record<string, unknown>, k: string, v: unknown) => void,
): Record<string, unknown> {
  const ambient = f.entraCredential === 'workloadIdentity' || f.entraCredential === 'federatedManagedIdentity';
  const e: Record<string, unknown> = { ...o(base), credential: f.entraCredential };
  set(e, 'tenantId', f.tenantId.trim());
  set(e, 'clientId', f.entraClientId.trim());
  set(e, 'authority', ambient ? '' : f.authority.trim());
  set(e, 'secret', ambient || !f.entraSecret ? null : ref(f.entraSecret, f.entraSecretField));
  set(e, 'managedIdentityClientId', f.entraCredential === 'federatedManagedIdentity' ? f.miClientId.trim() : '');
  if (f.entraCredential !== 'clientCertificate') {
    delete e.password;
    delete e.sendX5c;
  }
  return e;
}

/** Prüfungen im Formular (der Server prüft vollständig, 422). Schlüssel wie in `AuthForm`. */
export function checkAuthForm(f: AuthForm, named: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.method) return e;
  if (named && parseScopes(f.assignableTo) === null)
    e.assignableTo = 'Je Zeile „team:name“, „organization:name“, „api-key:name“ oder „agent:aussteller/kennung“.';
  if (f.method === 'static' && !f.secret) e.secret = 'Secret wählen.';
  if (f.method === 'oauth2-client-credentials') {
    if (f.ccKind === 'entra') {
      const ambient = f.entraCredential === 'workloadIdentity' || f.entraCredential === 'federatedManagedIdentity';
      if (f.entraCredential !== 'workloadIdentity' && !f.tenantId.trim()) e.tenantId = 'Tenant-ID angeben.';
      if (f.entraCredential !== 'workloadIdentity' && !f.entraClientId.trim()) e.entraClientId = 'Client-ID angeben.';
      if (!ambient && !f.entraSecret) e.entraSecret = 'Secret wählen.';
      if (f.entraCredential === 'federatedManagedIdentity' && !f.miClientId.trim()) e.miClientId = 'Client-ID der Managed Identity angeben.';
      if (lines(f.scopes).length !== 1) e.scopes = 'Genau ein Scope, z. B. api://<app>/.default.';
    } else {
      if (f.discovery === 'none' && !/^https?:\/\//.test(f.tokenEndpoint.trim())) e.tokenEndpoint = 'URL des Token-Endpunkts angeben.';
      if (f.discovery === 'issuer' && !/^https?:\/\//.test(f.issuer.trim())) e.issuer = 'Issuer-URL angeben.';
      if (!f.clientId.trim()) e.clientId = 'Client-ID angeben.';
      if (f.clientAuth === 'client-secret' && !f.clientSecret) e.clientSecret = 'Secret wählen.';
      if (f.clientAuth === 'private-key-jwt' && !f.clientKey) e.clientKey = 'Secret mit dem Schlüssel wählen.';
    }
  }
  if (f.method === 'oauth2-user') {
    if (f.discovery === 'none') {
      if (!/^https?:\/\//.test(f.authorizationEndpoint.trim())) e.authorizationEndpoint = 'URL des Authorization-Endpunkts angeben.';
      if (!/^https?:\/\//.test(f.tokenEndpoint.trim())) e.tokenEndpoint = 'URL des Token-Endpunkts angeben.';
    }
    if (f.discovery === 'issuer' && !/^https?:\/\//.test(f.issuer.trim())) e.issuer = 'Issuer-URL angeben.';
    if (f.registration === 'static') {
      if (!f.clientId.trim()) e.clientId = 'Client-ID angeben (beim Authorization Server registriert).';
      if (f.clientAuth === 'client-secret' && !f.clientSecret) e.clientSecret = 'Secret wählen.';
      if (f.clientAuth === 'private-key-jwt' && !f.clientKey) e.clientKey = 'Secret mit dem Schlüssel wählen.';
    }
  }
  if (f.method === 'user-token' && f.expiresDays.trim()) {
    const d = Number(f.expiresDays.trim());
    if (!Number.isInteger(d) || d < 1 || d > 3650) e.expiresDays = 'Ganze Zahl 1–3650.';
  }
  if (f.method === 'entra-managed-identity' && !f.scope.trim()) e.scope = 'Scope angeben (muss in mcp.auth.token_targets stehen).';
  if (f.method === 'entra-agent-id') {
    if (!f.oboIssuer.trim()) e.oboIssuer = 'Aussteller aus auth.jwt.issuers angeben (Profil entra).';
    if (f.entraCredential !== 'workloadIdentity' && !f.tenantId.trim()) e.tenantId = 'Tenant-ID angeben.';
    if (!f.entraClientId.trim()) e.entraClientId = 'App-ID des Agent Identity Blueprints angeben.';
    const ambient = f.entraCredential === 'workloadIdentity' || f.entraCredential === 'federatedManagedIdentity';
    if (!ambient && !f.entraSecret) e.entraSecret = 'Secret wählen.';
    if (f.entraCredential === 'federatedManagedIdentity' && !f.miClientId.trim()) e.miClientId = 'Client-ID der Managed Identity angeben.';
    const ag = lines(f.agents);
    if (!ag.length) e.agents = 'Mindestens eine Agent-Identität (App-ID) des Blueprints.';
    else if (ag.some((x) => !/^[A-Za-z0-9._-]{1,256}$/.test(x))) e.agents = 'Je Zeile eine App-ID (GUID).';
    const sc = lines(f.scopes);
    if (f.agentMode === 'app' && (sc.length !== 1 || !sc[0].endsWith('/.default')))
      e.scopes = 'Bei mode app genau ein Scope <ressource>/.default.';
    else if (f.agentMode === 'obo' && !sc.length) e.scopes = 'Mindestens ein delegierter Scope.';
    else if (sc.some((x) => ['offline_access', 'openid', 'profile', 'email'].includes(x.toLowerCase())))
      e.scopes = 'Nur Scopes der Ressource (kein offline_access/openid).';
  }
  if (f.method === 'entra-obo') {
    if (!f.oboIssuer.trim()) e.oboIssuer = 'Aussteller aus auth.jwt.issuers angeben (Profil entra).';
    if (f.entraCredential !== 'workloadIdentity' && !f.tenantId.trim()) e.tenantId = 'Tenant-ID angeben.';
    if (!f.entraClientId.trim()) e.entraClientId = 'Client-ID der Gateway-App angeben.';
    const ambient = f.entraCredential === 'workloadIdentity' || f.entraCredential === 'federatedManagedIdentity';
    if (!ambient && !f.entraSecret) e.entraSecret = 'Secret wählen.';
    if (f.entraCredential === 'federatedManagedIdentity' && !f.miClientId.trim()) e.miClientId = 'Client-ID der Managed Identity angeben.';
    const sc = lines(f.scopes);
    if (!sc.length) e.scopes = 'Mindestens ein delegierter Scope, z. B. https://graph.microsoft.com/Mail.Read.';
    else if (sc.some((x) => ['offline_access', 'openid', 'profile', 'email'].includes(x.toLowerCase())))
      e.scopes = 'Nur Scopes der Ressource (kein offline_access/openid).';
  }
  return e;
}

/** Kurzbeschreibung eines Profils für Tabellen. */
export function authSummary(a: AuthJson | null | undefined): string {
  if (!a?.method) return 'ohne';
  if (a.method === 'static') return `static · Secret ${(a.secret as Ref)?.name ?? '?'}`;
  if (a.method === 'entra-managed-identity') return `Managed Identity · ${str(a.scope)}`;
  if (a.method === 'entra-obo') return `Entra OBO je Nutzer · ${((a.scopes as string[]) ?? []).join(' ')}`;
  if (a.method === 'oauth2-user') {
    const c = o(a.client);
    const reg = str(c.registration);
    return `OAuth je Nutzer · ${reg === 'dcr' ? 'dynamisch registriert' : reg === 'cimd' ? 'Client-Metadaten (CIMD)' : str(c.clientId)}`;
  }
  if (a.method === 'user-token') return 'Token je Nutzer (Self-Service)';
  if (a.method === 'entra-agent-id') {
    const n = ((a.agents as string[]) ?? []).length;
    return `Entra Agent ID · ${str(a.mode) === 'obo' ? 'im Auftrag des Nutzers' : 'autonom'} · ${n} Agent${n === 1 ? '' : 'en'}`;
  }
  if (a.entra) return `Client Credentials · Entra ${str(o(a.entra).credential)}`;
  return `Client Credentials · ${str(o(a.client).clientId)}`;
}

// ------------------------------------------------------------------ Vertrauensanker (AIGW-160)

/** Vertrauensanker der Upstream-Anmeldung aus YAML/Umgebung (`GET /admin/api/v1/mcp/auth-policy`, nur lesend). */
export type AuthPolicy = {
  tokenTargets: { scopePrefix: string; hosts: string[] }[];
  agentBlueprints: { clientId: string; modes: string[]; agents: string[] }[];
  allowDynamicRegistration: boolean;
};

/** Verfahren, deren Scopes in `mcp.auth.token_targets` stehen müssen (Identität des Gateways bzw. OBO). */
export function usesTokenTargets(f: Pick<AuthForm, 'method' | 'ccKind'>): boolean {
  return f.method === 'entra-obo' || f.method === 'entra-managed-identity' || f.method === 'entra-agent-id' || (f.method === 'oauth2-client-credentials' && f.ccKind === 'entra');
}

/** Host einer http(s)-URL (klein, ohne Port); sonst `''`. */
export function hostOf(url: string): string {
  const m = /^https?:\/\/(?:[^/@?#]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(url.trim());
  return m ? m[1].toLowerCase().replace(/\.$/, '') : '';
}

/** Host passt auf einen Eintrag von `hosts` (`*.domain` = jede Subdomain, nicht die Domain selbst) – wie das Gateway. */
export function hostMatches(pattern: string, host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  const p = pattern.toLowerCase();
  if (p.startsWith('*.')) {
    const domain = p.slice(1); // „.domain“
    return h.length > domain.length && h.endsWith(domain);
  }
  return h === p;
}

/** Token-Ziele mit Kennzeichen, ob sie für den Host des Servers gelten (ohne Host: alle passend). */
export function targetsFor(policy: AuthPolicy | null | undefined, host: string): { scopePrefix: string; hosts: string[]; matches: boolean }[] {
  return (policy?.tokenTargets ?? []).map((t) => ({ ...t, matches: !host || t.hosts.some((h) => hostMatches(h, host)) }));
}

/** Verfahren mit genau einem Scope (`.default` der Ressource). */
export function singleScope(f: Pick<AuthForm, 'method' | 'ccKind' | 'agentMode'>): boolean {
  return f.method === 'entra-managed-identity' || (f.method === 'oauth2-client-credentials' && f.ccKind === 'entra') || (f.method === 'entra-agent-id' && f.agentMode === 'app');
}

/** Vorschlag aus einem Präfix: bei genau einem Scope `<präfix>.default`, sonst das Präfix zum Ergänzen. */
export function scopeFromPrefix(prefix: string, single: boolean): string {
  return single && prefix.endsWith('/') ? `${prefix}.default` : prefix;
}

/** Übernimmt einen Scope in das Textfeld: ersetzt bei genau einem Scope, hängt sonst eine Zeile an (ohne Doppelte). */
export function addScope(text: string, scope: string, single: boolean): string {
  if (single) return scope;
  const cur = lines(text);
  if (cur.includes(scope)) return text;
  return [...cur, scope].join('\n');
}

/** Scopes, die mit keinem erlaubten Präfix (für den Host) beginnen – Hinweis vor dem Speichern; das Gateway prüft selbst. */
export function scopesOutside(text: string, policy: AuthPolicy | null | undefined, host: string): string[] {
  if (!policy) return [];
  const ts = targetsFor(policy, host).filter((t) => t.matches);
  return lines(text).filter((s) => !ts.some((t) => s.startsWith(t.scopePrefix)));
}

/** Freigabe des Blueprints (`mcp.auth.agent_blueprints`) für App-ID und Modus. */
export function blueprintStatus(policy: AuthPolicy | null | undefined, clientId: string, mode: string): 'ok' | 'mode' | 'missing' | 'unknown' {
  if (!policy) return 'unknown';
  const id = clientId.trim().toLowerCase();
  const b = policy.agentBlueprints.find((x) => x.clientId.toLowerCase() === id);
  if (!b) return 'missing';
  return !b.modes.length || b.modes.includes(mode) ? 'ok' : 'mode';
}
