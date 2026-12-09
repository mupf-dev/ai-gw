// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

// Anmeldeprofile der MCP-Server (AIGW-154, Konzept 20 §5; AIGW-156: entra-obo): Formularzustand ↔ `McpAuth`.
// Felderhalt: Beim Bearbeiten startet `fromAuthForm` mit dem geladenen Profil (gleiches Verfahren) und setzt nur die
// Felder des Formulars – unbekannte Felder (z. B. aus GitOps) bleiben erhalten.

/** Profil, wie es die Admin-API liefert (`method` + Felder des Verfahrens). */
export type AuthJson = Record<string, unknown> & { method?: string };

export type AuthMethod = '' | 'static' | 'oauth2-client-credentials' | 'entra-managed-identity' | 'entra-obo';

export const AUTH_METHODS: { value: AuthMethod; label: string }[] = [
  { value: 'static', label: 'static – geteiltes Geheimnis (Secret)' },
  { value: 'oauth2-client-credentials', label: 'oauth2-client-credentials – Dienstidentität (OAuth/Entra)' },
  { value: 'entra-managed-identity', label: 'entra-managed-identity – Managed/Workload Identity des Gateways' },
  { value: 'entra-obo', label: 'entra-obo – je Nutzer per Entra On-Behalf-Of' },
];
export const METHOD_SHORT: Record<string, string> = {
  static: 'static',
  'oauth2-client-credentials': 'Client Credentials',
  'entra-managed-identity': 'Managed Identity',
  'entra-obo': 'Entra OBO (je Nutzer)',
};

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
  assignableTo: string;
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
  assignableTo: '',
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
    if (!['organization', 'team', 'api-key'].includes(level) || !target) return null;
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
    entraToForm(f, o(a.entra));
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
    out.entra = entraFromForm(f, out.entra, set);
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
  if (named && parseScopes(f.assignableTo) === null) e.assignableTo = 'Je Zeile „team:name“, „organization:name“ oder „api-key:name“.';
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
  if (f.method === 'entra-managed-identity' && !f.scope.trim()) e.scope = 'Scope angeben (muss in mcp.auth.token_targets stehen).';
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
  if (a.entra) return `Client Credentials · Entra ${str(o(a.entra).credential)}`;
  return `Client Credentials · ${str(o(a.client).clientId)}`;
}
