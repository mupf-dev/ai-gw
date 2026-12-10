<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // MCP-Server (AIGW-41/78/77/52): angebundene Upstreams mit Verbindungszustand (GET /mcp-servers:status: up, down,
  // idle, disabled; letzter Fehler, Fehlversuche) und Freigaben (Rechte: welche Teams/Keys welche Tools nutzen).
  // AIGW-52: Registrieren/Bearbeiten/Löschen von Servern (Transport, URL, Anmeldung nur als Verweis auf ein Secret
  // bzw. Anbieter-Zugangsdaten, Einstellungen) und Freigaben (Team/Key, Tool-Muster mit `!`-Ausschluss).
  // Schreiben: Server = globaler Admin (Katalog), Freigaben im Bereich des Teams (Server prüft, 403).
  // AIGW-153 (E37): Freigaben auf den Ebenen global/Organisation/Team/Key mit Modus allow (erteilt) bzw. limit
  // (Obergrenze); Tabelle mit Herkunft (Ebene, Ziel, Modus) und Filtern, Reiter „Wirksam für …“ (Erklärkette je Tool).
  // AIGW-154 (Konzept 20 §5/§14): Anmeldeprofile am Server (spec.auth = Profil default, spec.authProfiles), Reiter
  // „Bindungen“ (Organisation/Team/Key → Profil) und Anmeldung in „Wirksam für …“. Felderhalt: unbekannte Felder der
  // Profile und Bindungen bleiben beim Speichern erhalten; der Altweg (secret/credential) bleibt, bis ein Profil gewählt wird.
  import { DropdownMenu, Tabs } from 'bits-ui';
  import { untrack } from 'svelte';
  import { listPage } from '../lib/api/client';
  import { CONNECTION_STATE, credentials, mcpAuthPolicy, mcpBindings, mcpEffective, mcpGrants, mcpServers, mcpStatus, NAME_HINT, NAME_RE, revokeUserConnection, secrets, userConnections, type McpBinding, type McpEffective, type McpGrant, type McpServer, type S, type UserConnection } from '../lib/api/resources';
  import McpAuthEditor from '../lib/admin/McpAuthEditor.svelte';
  import { authSummary, type AuthPolicy, blankAuthForm, checkAuthForm, fromAuthForm, isAgentTarget, METHOD_SHORT, toAuthForm, type AuthForm, type AuthJson } from '../lib/mcpAuth';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../lib/admin/ConfirmDialog.svelte';
  import { formErrorOf, handleError, Loader, splitList } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import { Paged } from '../lib/admin/paged.svelte';
  import { catalog, orgOfTeam } from '../lib/context.svelte';
  import { canReadGlobal, canWrite, canWriteSomething, isGlobalAdmin } from '../lib/rbac.svelte';
  import { toast } from '../lib/toast.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import Button from '../lib/ui/Button.svelte';
  import Card from '../lib/ui/Card.svelte';
  import DataTable, { type Column } from '../lib/ui/DataTable.svelte';
  import EmptyState from '../lib/ui/EmptyState.svelte';
  import Field from '../lib/ui/Field.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Input from '../lib/ui/Input.svelte';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import Select from '../lib/ui/Select.svelte';
  import { btn, cx, menuItem, menuSeparator, popover, tabsList, tabsTrigger, textarea } from '../lib/ui/styles';

  let tab = $state('servers');
  const list = new Paged<McpServer>((q, l, c) => listPage(mcpServers.path, q, l, c));
  // Filter der Freigaben (AIGW-153): Ebene und Modus gehen als Query an den Server.
  let gLevelFilter = $state('');
  let gModeFilter = $state('');
  const grants = new Paged<McpGrant>(
    (q, l, c) => listPage(mcpGrants.path, q, l, c),
    () => ({ level: gLevelFilter || undefined, mode: gModeFilter || undefined }),
  );
  let gFirst = true;
  $effect(() => {
    void gLevelFilter;
    void gModeFilter;
    if (gFirst) {
      gFirst = false;
      return;
    }
    untrack(() => void grants.first());
  });
  const bindings = new Paged<McpBinding>((q, l, c) => listPage(mcpBindings.path, q, l, c));
  const status = new Loader(() => mcpStatus());
  const stateOf = (n: string) => status.data?.items.find((s) => s.name === n);
  const TONE: Record<S['McpConnectionState'], 'success' | 'danger' | 'neutral' | 'info'> = { up: 'success', down: 'danger', idle: 'info', disabled: 'neutral' };
  const LABEL: Record<S['McpConnectionState'], string> = { up: 'verbunden', down: 'gestört', idle: 'unbenutzt', disabled: 'deaktiviert' };
  const TRANSPORTS: { value: S['McpTransport']; label: string }[] = [
    { value: 'streamable-http', label: 'Streamable HTTP' },
    { value: 'sse', label: 'SSE (älter)' },
    { value: 'stdio', label: 'stdio (lokales Programm)' },
    { value: 'builtin', label: 'eingebaut (Server aigw: web_fetch)' },
  ];
  // AIGW-130/136: Einstufung der Tools (Lauf-Kontrolle). Leer = Standard untrusted + write (konservativ).
  const SOURCES: { value: '' | S['ToolSource']; label: string }[] = [
    { value: '', label: 'Standard (untrusted)' },
    { value: 'untrusted', label: 'untrusted – fremde Inhalte (setzt tainted)' },
    { value: 'internal', label: 'internal – vertrauenswürdig' },
    { value: 'sensitive', label: 'sensitive – vertraulich (setzt sensitive)' },
  ];
  const EFFECTS: { value: '' | S['ToolEffect']; label: string }[] = [
    { value: '', label: 'Standard (write)' },
    { value: 'read', label: 'read – nur lesen' },
    { value: 'write', label: 'write – ändert Zielsysteme' },
    { value: 'egress', label: 'egress – sendet nach außen' },
  ];
  type RuleRow = { tools: string; source: '' | S['ToolSource']; effect: '' | S['ToolEffect'] };
  const ruleSources = () => SOURCES.map((x) => (x.value ? x : { value: '', label: 'Server-Standard' }));
  const ruleEffects = () => EFFECTS.map((x) => (x.value ? x : { value: '', label: 'Server-Standard' }));
  function onTransport(v: string) {
    if (v !== 'builtin') return;
    // Der eingebaute Server heißt fest „aigw“ mit URL builtin:aigw, ohne Anmeldung (AIGW-133).
    if (!sEdit) sf.name = 'aigw';
    sf.url = 'builtin:aigw';
    sf.auth = '';
    sProfiles = [];
  }
  const canServers = () => canWrite({ kind: 'catalog' });

  function reload() {
    void list.reload();
    void status.reload();
    void grants.reload();
    void bindings.reload();
  }

  // Verweise (nur Namen – Werte sind nie lesbar).
  let refs = $state<{ secrets: string[]; credentials: string[]; keys: string[]; agents: string[] }>({ secrets: [], credentials: [], keys: [], agents: [] });
  // AIGW-160: Vertrauensanker aus YAML (Token-Ziele, Blueprints, DCR) für das Profilformular; `null` = nicht lesbar.
  let authPolicy = $state<AuthPolicy | null>(null);
  let refsLoaded = false;
  async function loadRefs() {
    if (refsLoaded) return;
    refsLoaded = true;
    const names = async (p: Promise<{ metadata: { name: string } }[]>) => (await p.catch(() => [])).map((x) => x.metadata.name);
    type KeyRef = { metadata: { name: string }; spec?: { workloadIdentities?: { issuer: string; subject: string }[] } };
    const keyList = await listPage<KeyRef>('/admin/api/v1/api-keys', {}, 200)
      .then((p) => p.items)
      .catch(() => [] as KeyRef[]);
    const [s, c, pol] = await Promise.all([names(secrets.list()), names(credentials.list()), mcpAuthPolicy().catch(() => null)]);
    authPolicy = pol;
    // AIGW-157: Ziele der Ebene `agent` aus den Workload-Identitäten der Keys (GUIDs klein wie im Gateway).
    const guid = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
    const agents = keyList.flatMap((k) =>
      (k.spec?.workloadIdentities ?? []).map((w) => `${w.issuer}/${guid.test(w.subject) ? w.subject.toLowerCase() : w.subject}`),
    );
    refs = { secrets: s, credentials: c, keys: keyList.map((k) => k.metadata.name), agents };
  }

  /** „k: v“ bzw. „k=v“ je Zeile ↔ Objekt. */
  const toPairs = (o: Record<string, string> | undefined, sep: string) =>
    Object.entries(o ?? {})
      .map(([k, v]) => `${k}${sep}${v}`)
      .join('\n');
  function fromPairs(s: string, sep: string): Record<string, string> | null {
    const out: Record<string, string> = {};
    for (const l of s.split('\n').map((x) => x.trim()).filter(Boolean)) {
      const i = l.indexOf(sep);
      if (i < 1) return null;
      out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
    }
    return out;
  }

  // ------------------------------------------------------------ Server-Formular
  const blankServer = () => ({
    name: '',
    transport: 'streamable-http' as S['McpTransport'],
    url: '',
    enabled: true,
    auth: '' as '' | 'secret' | 'credential' | 'profile',
    secret: '',
    credential: '',
    headers: '',
    credentialHeader: '',
    credentialField: '',
    timeoutMs: '',
    args: '',
    env: '',
    credentialEnv: '',
    cSource: '' as '' | S['ToolSource'],
    cEffect: '' as '' | S['ToolEffect'],
    cRules: [] as RuleRow[],
  });
  let sf = $state(blankServer());
  // AIGW-154: Profil default (spec.auth) und benannte Profile (spec.authProfiles) mit geladenem Stand (Felderhalt).
  let sDefault = $state<AuthForm>(blankAuthForm('static'));
  type ProfileRow = { name: string; form: AuthForm; base: AuthJson | null };
  let sProfiles = $state<ProfileRow[]>([]);
  let sAuthErr = $state<Record<string, string>>({});
  let sProfErr = $state<Record<string, string>[]>([]);
  let sOpen = $state(false);
  let sEdit = $state<string | null>(null);
  let sEtag = $state<string | null>(null);
  let sLoaded = $state<McpServer | null>(null);
  let sBusy = $state(false);
  let sLoading = $state(false);
  let sError = $state<string | null>(null);
  let sErr = $state<Record<string, string>>({});

  async function openServer(name: string | null) {
    sEdit = name;
    sEtag = null;
    sLoaded = null;
    sError = null;
    sErr = {};
    sf = blankServer();
    sDefault = blankAuthForm('static');
    sProfiles = [];
    sAuthErr = {};
    sProfErr = [];
    sOpen = true;
    void loadRefs();
    if (!name) return;
    sLoading = true;
    try {
      const r = await mcpServers.get(name);
      const s = r.data.spec;
      const st = (s.settings ?? {}) as Record<string, unknown>;
      sEtag = r.etag;
      sLoaded = r.data;
      sf = {
        name,
        transport: s.transport ?? 'streamable-http',
        url: s.url,
        enabled: s.enabled !== false,
        auth: s.auth ? 'profile' : s.secret ? 'secret' : s.credential ? 'credential' : '',
        secret: s.secret ?? '',
        credential: s.credential ?? '',
        headers: toPairs(st.headers as Record<string, string>, ': '),
        credentialHeader: String(st.credentialHeader ?? ''),
        credentialField: String(st.credentialField ?? ''),
        timeoutMs: st.timeoutMs == null ? '' : String(st.timeoutMs),
        args: ((st.args as string[]) ?? []).join('\n'),
        env: toPairs(st.env as Record<string, string>, '='),
        credentialEnv: String(st.credentialEnv ?? ''),
        cSource: s.classification?.source ?? '',
        cEffect: s.classification?.effect ?? '',
        cRules: (s.classification?.rules ?? []).map((r) => ({ tools: r.tools.join('\n'), source: r.source ?? '', effect: r.effect ?? '' })),
      };
      const auth = (s as { auth?: AuthJson | null }).auth;
      if (auth) sDefault = toAuthForm(auth);
      const profiles = ((s as { authProfiles?: Record<string, AuthJson> }).authProfiles ?? {}) as Record<string, AuthJson>;
      sProfiles = Object.entries(profiles).map(([n, a]) => ({ name: n, form: toAuthForm(a), base: a }));
    } catch (e) {
      handleError(e, { action: 'MCP-Server laden' });
      sOpen = false;
    } finally {
      sLoading = false;
    }
  }

  const SERVER_FIELDS: Record<string, string> = { 'metadata.name': 'name', url: 'url', transport: 'transport', secret: 'secret', credential: 'credential', classification: 'classification' };
  function serverField(field: string, message: string): boolean {
    const k = SERVER_FIELDS[field] ?? (field.startsWith('classification') ? 'classification' : field.startsWith('spec.auth') || field.startsWith('auth') ? 'auth' : field.startsWith('settings.headers') ? 'headers' : field.startsWith('settings.') ? field.slice(9) : field === 'settings' ? 'settings' : null);
    if (!k) return false;
    sErr = { ...sErr, [k in sf || k === 'classification' ? k : 'headers']: message };
    return true;
  }

  async function submitServer() {
    const e: Record<string, string> = {};
    if (!sEdit && !NAME_RE.test(sf.name)) e.name = 'Ungültiger Name.';
    if (!sEdit && sf.name.includes('__')) e.name = '„__“ ist der Trenner im Tool-Namensraum.';
    const builtin = sf.transport === 'builtin';
    if (builtin) {
      sf.url = 'builtin:aigw';
      sf.auth = '';
      if ((sEdit ?? sf.name) !== 'aigw') e.name = 'Der eingebaute Server heißt fest „aigw“.';
    } else if ((sEdit ?? sf.name) === 'aigw') e.name = '„aigw“ ist für den eingebauten Server reserviert.';
    if (builtin) {
      // URL fest.
    } else if (!sf.url.trim()) e.url = sf.transport === 'stdio' ? 'Absoluten Pfad des Programms angeben.' : 'URL angeben.';
    else if (sf.transport === 'stdio' && !sf.url.startsWith('/')) e.url = 'Absoluter Pfad (Argumente unten).';
    else if (sf.transport !== 'stdio' && !/^https?:\/\//.test(sf.url.trim())) e.url = 'http(s)-URL angeben.';
    if (sf.auth === 'secret' && !sf.secret) e.secret = 'Secret wählen.';
    if (sf.auth === 'credential' && !sf.credential) e.credential = 'Zugangsdaten wählen.';
    // AIGW-154: Profile prüfen (Name, Pflichtfelder je Verfahren; der Server prüft vollständig).
    sAuthErr = sf.auth === 'profile' ? checkAuthForm(sDefault, false) : {};
    sProfErr = sProfiles.map((p, i) => {
      const pe = checkAuthForm(p.form, true);
      if (!NAME_RE.test(p.name)) pe.name = 'Ungültiger Name.';
      else if (p.name === 'default') pe.name = '„default“ ist das Standardprofil.';
      else if (sProfiles.findIndex((x) => x.name === p.name) !== i) pe.name = 'Name doppelt.';
      if (!p.form.method) pe.method = 'Verfahren wählen.';
      return pe;
    });
    if (Object.keys(sAuthErr).length || sProfErr.some((x) => Object.keys(x).length)) e.auth = 'Anmeldeprofile prüfen.';
    const timeout = sf.timeoutMs.trim() ? Number(sf.timeoutMs) : null;
    if (timeout !== null && (!Number.isInteger(timeout) || timeout < 1)) e.timeoutMs = 'Ganze Zahl ≥ 1.';
    const headers = fromPairs(sf.headers, ':');
    if (!headers) e.headers = 'Je Zeile „Header: Wert“.';
    const env = fromPairs(sf.env, '=');
    if (!env) e.env = 'Je Zeile „NAME=Wert“.';
    const rules = sf.cRules.map((r) => ({ tools: splitList(r.tools), source: r.source || null, effect: r.effect || null }));
    if (rules.some((r) => !r.tools.length || (!r.source && !r.effect))) e.classification = 'Je Regel mindestens ein Muster und Quelle oder Wirkung.';
    else if (rules.some((r) => r.tools.some((t) => t.slice(1).includes('!')))) e.classification = '„!“ nur am Anfang eines Musters.';
    const classification: S['ToolClassification'] | null =
      builtin || (!sf.cSource && !sf.cEffect && !rules.length) ? null : { source: sf.cSource || null, effect: sf.cEffect || null, rules };
    sErr = e;
    sError = null;
    if (Object.keys(e).length) return;
    const stdio = sf.transport === 'stdio';
    // Unbekannte Einstellungen bleiben erhalten; bekannte werden aus dem Formular gesetzt.
    const settings: Record<string, unknown> = { ...((sLoaded?.spec.settings ?? {}) as Record<string, unknown>) };
    const put = (k: string, v: unknown) => {
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length) || (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v as object).length)) delete settings[k];
      else settings[k] = v;
    };
    put('headers', stdio ? undefined : headers);
    put('credentialHeader', stdio ? undefined : sf.credentialHeader.trim());
    put('credentialField', sf.credentialField.trim());
    put('timeoutMs', timeout);
    put('args', stdio ? sf.args.split('\n').map((x) => x.trim()).filter(Boolean) : undefined);
    put('env', stdio ? env : undefined);
    put('credentialEnv', stdio ? sf.credentialEnv.trim() : undefined);
    const name = sEdit ?? sf.name;
    const loadedAuth = (sLoaded?.spec as { auth?: AuthJson | null } | undefined)?.auth ?? null;
    const authProfiles = Object.fromEntries(sProfiles.map((p) => [p.name, fromAuthForm(p.form, p.base, true)]));
    const spec = {
      ...(sLoaded?.spec ?? {}),
      url: sf.url.trim(),
      transport: sf.transport,
      enabled: sf.enabled,
      secret: sf.auth === 'secret' ? sf.secret : null,
      credential: sf.auth === 'credential' ? sf.credential : null,
      // Neue Form (§15): spec.auth ersetzt den Altweg, sobald ein Profil gewählt ist.
      auth: sf.auth === 'profile' && !builtin ? fromAuthForm(sDefault, loadedAuth, false) : null,
      authProfiles: builtin || stdio ? {} : authProfiles,
      settings: settings as Record<string, never>,
      classification,
    } as S['McpServerSpec'];
    sBusy = true;
    try {
      if (sEdit) await mcpServers.update(name, { metadata: { name, labels: sLoaded?.metadata.labels ?? {} }, spec }, sEtag);
      else await mcpServers.create({ metadata: { name }, spec });
      sOpen = false;
      toast('success', 'MCP-Server gespeichert', name);
      reload();
    } catch (err) {
      handleError(err, { action: 'MCP-Server speichern', form: (m) => (sError = m), reload: () => sEdit && openServer(sEdit), field: serverField });
    } finally {
      sBusy = false;
    }
  }

  // ------------------------------------------------------------ Freigabe-Formular
  type GrantLevel = 'global' | 'organization' | 'team' | 'api-key' | 'agent';
  type GrantMode = S['McpGrantMode'];
  const GRANT_LEVELS: { value: GrantLevel; label: string }[] = [
    { value: 'global', label: 'Global (alle Keys)' },
    { value: 'organization', label: 'Organisation' },
    { value: 'team', label: 'Team' },
    { value: 'api-key', label: 'API-Key (innerhalb der Team-Freigabe)' },
    { value: 'agent', label: 'Agent (schränkt den Key für diese Agent-Identität ein)' },
  ];
  const LEVEL_LABEL: Record<string, string> = { global: 'Global', organization: 'Organisation', team: 'Team', 'api-key': 'Key', agent: 'Agent' };
  const GRANT_MODES: { value: GrantMode; label: string }[] = [
    { value: 'allow', label: 'Erteilen (allow) – Freigaben der Ebenen werden vereinigt' },
    { value: 'limit', label: 'Obergrenze (limit) – begrenzt diese Ebene und alles darunter' },
  ];
  const ROLE_LABEL: Record<S['McpGrantRole'], string> = { grant: 'erteilt', limit: 'Obergrenze', restrict: 'schränkt ein' };
  const ROLE_TONE: Record<S['McpGrantRole'], 'success' | 'warning' | 'info'> = { grant: 'success', limit: 'warning', restrict: 'info' };
  const blankGrant = () => ({ name: '', server: '', level: 'team' as GrantLevel, mode: 'allow' as GrantMode, target: '', tools: '', requireRun: false });
  const targetLabel = (l: GrantLevel | BindLevel) =>
    l === 'organization' ? 'Organisation' : l === 'team' ? 'Team' : l === 'agent' ? 'Agent-Identität (Aussteller/Kennung)' : 'API-Key';
  /** AIGW-157: Agent-Identitäten der Keys (`<aussteller>/<kennung>`) für Auswahllisten. */
  const agentTargets = $derived(refs.agents);
  let gf = $state(blankGrant());
  let gOpen = $state(false);
  let gEdit = $state<string | null>(null);
  let gEtag = $state<string | null>(null);
  let gLoaded = $state<McpGrant | null>(null);
  let gBusy = $state(false);
  let gLoading = $state(false);
  let gError = $state<string | null>(null);
  let gErr = $state<Record<string, string>>({});
  let serverNames = $state<string[]>([]);

  async function openGrant(name: string | null, server?: string) {
    gEdit = name;
    gEtag = null;
    gLoaded = null;
    gError = null;
    gErr = {};
    gf = { ...blankGrant(), server: server ?? '' };
    gOpen = true;
    void loadRefs();
    mcpServers
      .list()
      .then((l) => (serverNames = l.map((s) => s.metadata.name)))
      .catch(() => {});
    if (!name) return;
    gLoading = true;
    try {
      const r = await mcpGrants.get(name);
      const s = r.data.spec;
      gEtag = r.etag;
      gLoaded = r.data;
      const level: GrantLevel = (['global', 'organization', 'team', 'api-key', 'agent'] as string[]).includes(s.subject.level) ? (s.subject.level as GrantLevel) : 'team';
      gf = { name, server: s.server, level, mode: s.mode ?? 'allow', target: s.subject.target ?? '', tools: (s.tools ?? []).join('\n'), requireRun: !!s.requireRun };
    } catch (e) {
      handleError(e, { action: 'Freigabe laden' });
      gOpen = false;
    } finally {
      gLoading = false;
    }
  }
  const GRANT_FIELDS: Record<string, string> = { 'metadata.name': 'name', server: 'server', 'subject.target': 'target', 'subject.level': 'target', mode: 'mode', tools: 'tools' };
  function grantField(field: string, message: string): boolean {
    const k = GRANT_FIELDS[field];
    if (!k) return false;
    gErr = { ...gErr, [k]: message };
    return true;
  }
  async function submitGrant() {
    const e: Record<string, string> = {};
    if (!gEdit && !NAME_RE.test(gf.name)) e.name = 'Ungültiger Name.';
    if (!gf.server) e.server = 'Server wählen.';
    if (gf.level !== 'global' && !gf.target.trim()) e.target = `${targetLabel(gf.level)} angeben.`;
    else if (gf.level === 'agent' && !isAgentTarget(gf.target.trim())) e.target = 'Form „aussteller/kennung“ (GUID klein), z. B. entra-prod/aaaa1111-….';
    const tools = splitList(gf.tools);
    if (tools.some((t) => t.slice(1).includes('!'))) e.tools = '„!“ nur am Anfang eines Musters.';
    gErr = e;
    gError = null;
    if (Object.keys(e).length) return;
    const name = gEdit ?? gf.name;
    // Geladene Spec übernehmen (AIGW-143): Felder außerhalb des Formulars bleiben erhalten.
    // Ebene global ohne Ziel; Key-Freigaben schränken immer ein (kein `limit`, E37).
    const spec: S['McpGrantSpec'] = {
      ...(gLoaded?.spec ?? {}),
      server: gf.server,
      subject: gf.level === 'global' ? { level: 'global' } : { level: gf.level, target: gf.target.trim() },
      mode: gf.level === 'api-key' || gf.level === 'agent' ? 'allow' : gf.mode,
      tools,
      requireRun: gf.requireRun,
    };
    gBusy = true;
    try {
      const r = gEdit
        ? await mcpGrants.update(name, { metadata: { name, labels: gLoaded?.metadata.labels ?? {} }, spec }, gEtag)
        : await mcpGrants.create({ metadata: { name }, spec });
      gOpen = false;
      // Freigabe außerhalb einer Obergrenze: gespeichert, aber mit Hinweis (E37/§4).
      const warnings = r.data.warnings ?? [];
      if (warnings.length) toast('warning', 'Freigabe gespeichert – Hinweis', warnings.join(' '));
      else toast('success', 'Freigabe gespeichert', name);
      void grants.reload();
    } catch (err) {
      handleError(err, { action: 'Freigabe speichern', form: (m) => (gError = m), reload: () => gEdit && openGrant(gEdit), field: grantField });
    } finally {
      gBusy = false;
    }
  }

  // ------------------------------------------------------------ Bindungen (AIGW-154)
  type BindLevel = 'organization' | 'team' | 'api-key' | 'agent';
  const BIND_LEVELS: { value: BindLevel; label: string }[] = [
    { value: 'agent', label: 'Agent (gewinnt vor dem Key)' },
    { value: 'api-key', label: 'API-Key' },
    { value: 'team', label: 'Team' },
    { value: 'organization', label: 'Organisation' },
  ];
  const blankBinding = () => ({ name: '', server: '', level: 'team' as BindLevel, target: '', profile: '' });
  let bf = $state(blankBinding());
  let bOpen = $state(false);
  let bEdit = $state<string | null>(null);
  let bEtag = $state<string | null>(null);
  let bLoaded = $state<McpBinding | null>(null);
  let bBusy = $state(false);
  let bLoading = $state(false);
  let bError = $state<string | null>(null);
  let bErr = $state<Record<string, string>>({});
  // Profile des gewählten Servers (Name, Verfahren, assignableTo).
  let bProfiles = $state<{ name: string; auth: AuthJson }[]>([]);
  async function loadProfiles(server: string) {
    bProfiles = [];
    if (!server) return;
    try {
      const r = await mcpServers.get(server);
      const sp = r.data.spec as { auth?: AuthJson | null; authProfiles?: Record<string, AuthJson> };
      bProfiles = [...(sp.auth ? [{ name: 'default', auth: sp.auth }] : []), ...Object.entries(sp.authProfiles ?? {}).map(([name, auth]) => ({ name, auth }))];
    } catch {
      bProfiles = [];
    }
  }
  const profileItems = $derived(
    bProfiles.map((p) => {
      const to = (p.auth.assignableTo as { level: string; target?: string }[] | undefined) ?? [];
      return { value: p.name, label: `${p.name} – ${METHOD_SHORT[p.auth.method ?? ''] ?? p.auth.method}`, hint: to.length ? `zuordenbar an ${to.map((x) => `${x.level}:${x.target}`).join(', ')}` : undefined };
    }),
  );
  async function openBinding(name: string | null, server?: string) {
    bEdit = name;
    bEtag = null;
    bLoaded = null;
    bError = null;
    bErr = {};
    bf = { ...blankBinding(), server: server ?? '' };
    bOpen = true;
    void loadRefs();
    mcpServers
      .list()
      .then((l) => (serverNames = l.filter((s) => s.spec.transport !== 'builtin').map((s) => s.metadata.name)))
      .catch(() => {});
    if (server) void loadProfiles(server);
    if (!name) return;
    bLoading = true;
    try {
      const r = await mcpBindings.get(name);
      const sp = r.data.spec;
      bEtag = r.etag;
      bLoaded = r.data;
      bf = { name, server: sp.server, level: (sp.subject.level as BindLevel) ?? 'team', target: sp.subject.target ?? '', profile: sp.profile ?? '' };
      void loadProfiles(sp.server);
    } catch (e) {
      handleError(e, { action: 'Bindung laden' });
      bOpen = false;
    } finally {
      bLoading = false;
    }
  }
  const BIND_FIELDS: Record<string, string> = { 'metadata.name': 'name', server: 'server', profile: 'profile', 'subject.target': 'target', 'subject.level': 'target', subject: 'target' };
  async function submitBinding() {
    const e: Record<string, string> = {};
    const inline = !!bLoaded?.spec.auth;
    if (!bEdit && !NAME_RE.test(bf.name)) e.name = 'Ungültiger Name.';
    if (!bf.server) e.server = 'Server wählen.';
    if (!bf.target.trim()) e.target = 'Ziel angeben.';
    else if (bf.level === 'agent' && !isAgentTarget(bf.target.trim())) e.target = 'Form „aussteller/kennung“ (GUID klein), z. B. entra-prod/aaaa1111-….';
    if (!inline && !bf.profile) e.profile = 'Profil wählen.';
    bErr = e;
    bError = null;
    if (Object.keys(e).length) return;
    const name = bEdit ?? bf.name;
    // Felderhalt: geladene Spec übernehmen; eine eigene Anmeldung (nur API/GitOps) bleibt unverändert.
    const spec = {
      ...(bLoaded?.spec ?? {}),
      server: bf.server,
      subject: { level: bf.level, target: bf.target.trim() },
      ...(inline ? {} : { profile: bf.profile, auth: null }),
    } as S['McpCredentialBindingSpec'];
    bBusy = true;
    try {
      if (bEdit) await mcpBindings.update(name, { metadata: { name, labels: bLoaded?.metadata.labels ?? {} }, spec }, bEtag);
      else await mcpBindings.create({ metadata: { name }, spec });
      bOpen = false;
      toast('success', 'Bindung gespeichert', name);
      void bindings.reload();
    } catch (err) {
      handleError(err, {
        action: 'Bindung speichern',
        form: (m) => (bError = m),
        reload: () => bEdit && openBinding(bEdit),
        field: (f, m) => {
          const k = BIND_FIELDS[f];
          if (!k) return false;
          bErr = { ...bErr, [k]: m };
          return true;
        },
      });
    } finally {
      bBusy = false;
    }
  }
  // Rechte (§4): Organisation = Org-Admin, Team = auch Team-Admin, Key wie der Key; eigene Anmeldung nur globaler Admin.
  const bindingWritable = (b: McpBinding) => {
    const s = b.spec.subject;
    if (b.spec.auth) return canWrite({ kind: 'global' });
    if (s.level === 'organization') return canWrite({ kind: 'in-organization', organization: s.target ?? '' });
    if (s.level === 'team') return canWrite({ kind: 'in-team', organization: orgOfTeam(s.target) ?? '', team: s.target ?? '' });
    return canWriteSomething();
  };

  // ------------------------------------------------------------ Löschen
  let del = $state<{ kind: 'server' | 'grant' | 'binding'; name: string } | null>(null);
  let delOpen = $state(false);
  const DEL_LABEL = { server: 'MCP-Server', grant: 'Freigabe', binding: 'Bindung' } as const;
  async function runDelete(): Promise<string | null> {
    if (!del) return null;
    const res = del.kind === 'server' ? mcpServers : del.kind === 'grant' ? mcpGrants : mcpBindings;
    try {
      const { etag } = await res.get(del.name);
      await res.remove(del.name, etag);
      toast('success', `${DEL_LABEL[del.kind]} gelöscht`, del.name);
      reload();
      return null;
    } catch (e) {
      return formErrorOf(e, `${DEL_LABEL[del.kind]} löschen`);
    }
  }

  // Rechte je Ebene (Konzept 20 §4): global = globaler Admin, Organisation allow = Org-Admin, Organisation limit =
  // nur globaler Admin, Team = Org-Admin, Key = wie der Key (Server prüft, 403).
  const grantWritable = (g: McpGrant) => {
    const s = g.spec.subject;
    if (s.level === 'global') return canWrite({ kind: 'catalog' });
    if (s.level === 'organization') return g.spec.mode === 'limit' ? canWrite({ kind: 'global' }) : canWrite({ kind: 'in-organization', organization: s.target ?? '' });
    if (s.level === 'team') return canWrite({ kind: 'team', organization: orgOfTeam(s.target) ?? '', team: s.target ?? '' });
    return canWriteSomething();
  };

  // ------------------------------------------------------------ Wirksam für … (AIGW-153)
  const ef = $state({ server: '', apiKey: '', tools: '', user: '', agent: '' });
  let eff = $state<McpEffective | null>(null);
  let effBusy = $state(false);
  let effError = $state<string | null>(null);
  function openEffective() {
    void loadRefs();
    if (!serverNames.length)
      mcpServers
        .list()
        .then((l) => (serverNames = l.map((s) => s.metadata.name)))
        .catch(() => {});
  }
  $effect(() => {
    if (tab === 'effective') untrack(openEffective);
    if (tab === 'connections') untrack(loadConns);
  });
  // AIGW-155: Verbindungen je Nutzer (Admin-Sicht).
  let conns = $state<UserConnection[]>([]);
  let connError = $state<string | null>(null);
  async function loadConns() {
    try {
      conns = (await userConnections()).items;
      connError = null;
    } catch (e) {
      connError = formErrorOf(e, 'Verbindungen laden');
    }
  }
  async function revokeConn(c: UserConnection) {
    try {
      await revokeUserConnection(c.id);
      toast('success', 'Verbindung widerrufen', `${c.user} · ${c.server}`);
      await loadConns();
    } catch (e) {
      handleError(e, { action: 'Widerrufen' });
    }
  }
  async function runEffective() {
    effError = null;
    if (!ef.server || !ef.apiKey.trim()) {
      effError = 'Server und API-Key wählen.';
      return;
    }
    effBusy = true;
    try {
      eff = await mcpEffective(ef.server, ef.apiKey.trim(), splitList(ef.tools.replaceAll(',', '\n')).join(','), ef.user.trim(), ef.agent.trim());
    } catch (e) {
      eff = null;
      effError = formErrorOf(e, 'Auswertung');
    } finally {
      effBusy = false;
    }
  }
  const subjectText = (s: S['Scope']) => (s.level === 'global' ? 'Global' : `${LEVEL_LABEL[s.level] ?? s.level} · ${s.target ?? ''}`);

  const columns: Column<McpServer>[] = [
    { id: 'name', label: 'Server', cell: nameCell },
    { id: 'state', label: 'Zustand', cell: stateCell },
    { id: 'transport', label: 'Transport', cell: transportCell, from: 'md' },
    { id: 'auth', label: 'Anmeldung', cell: authCell, from: 'lg' },
    { id: 'class', label: 'Einstufung', cell: classCell, from: 'xl' },
    { id: 'actions', label: 'Aktionen', cell: serverActions, srOnlyLabel: true, align: 'right', class: 'w-10' },
  ];
  const bindingColumns: Column<McpBinding>[] = [
    { id: 'name', label: 'Bindung', cell: bindingNameCell },
    { id: 'subject', label: 'Für', cell: bindingSubjectCell },
    { id: 'profile', label: 'Anmeldung', cell: bindingProfileCell },
    { id: 'actions', label: 'Aktionen', cell: bindingActions, srOnlyLabel: true, align: 'right', class: 'w-10' },
  ];
  const ORIGIN_LABEL: Record<string, string> = { binding: 'Bindung', 'server-default': 'Standardprofil des Servers', legacy: 'Altweg (secret/credential = static)', none: 'ohne Anmeldung' };
  const grantColumns: Column<McpGrant>[] = [
    { id: 'name', label: 'Freigabe', cell: grantNameCell },
    { id: 'subject', label: 'Für', cell: subjectCell },
    { id: 'tools', label: 'Tools', cell: toolsCell, from: 'md' },
    { id: 'actions', label: 'Aktionen', cell: grantActions, srOnlyLabel: true, align: 'right', class: 'w-10' },
  ];
</script>

{#snippet nameCell(m: McpServer)}
  <span class="block font-mono text-sm font-medium">{m.metadata.name}</span>
  <span class="block truncate font-mono text-xs text-fg-muted">{m.spec.url}</span>
{/snippet}
{#snippet stateCell(m: McpServer)}
  {@const st = stateOf(m.metadata.name)}
  {#if st}
    <span class="flex flex-col gap-0.5">
      <span class="flex items-center gap-1.5"><Badge tone={TONE[st.state]} dot>{LABEL[st.state]}</Badge>{#if st.failures}<span class="num text-xs text-fg-muted">{st.failures} Fehlversuche</span>{/if}</span>
      {#if st.error}<span class="max-w-80 truncate text-xs text-danger-fg" title={st.error}>{st.error}</span>{/if}
    </span>
  {:else}<span class="text-sm text-fg-subtle">–</span>{/if}
{/snippet}
{#snippet transportCell(m: McpServer)}<Badge mono>{m.spec.transport ?? 'streamable-http'}</Badge>{/snippet}
{#snippet classCell(m: McpServer)}
  {#if m.spec.transport === 'builtin'}<span class="text-xs text-fg-muted">fest je Werkzeug</span>
  {:else}
    {@const c = m.spec.classification}
    <span class="flex flex-wrap items-center gap-1" data-testid="mcp-classification">
      <Badge mono tone="outline">{c?.source ?? 'untrusted'}</Badge><Badge mono tone={(c?.effect ?? 'write') === 'read' ? 'outline' : 'warning'}>{c?.effect ?? 'write'}</Badge>
      {#if c?.rules?.length}<span class="text-xs text-fg-muted">+{c.rules.length} {c.rules.length === 1 ? 'Regel' : 'Regeln'}</span>{/if}
    </span>
  {/if}
{/snippet}
{#snippet authCell(m: McpServer)}
  {@const sp = m.spec as { auth?: AuthJson | null; authProfiles?: Record<string, AuthJson> }}
  {@const n = Object.keys(sp.authProfiles ?? {}).length}
  <span class="flex flex-col gap-0.5" data-testid="mcp-auth-cell">
    <span class="font-mono text-xs text-fg-muted">{sp.auth ? authSummary(sp.auth) : m.spec.secret ? `Secret ${m.spec.secret}` : m.spec.credential ? `Zugangsdaten ${m.spec.credential}` : 'ohne'}</span>
    {#if n}<span class="text-xs text-fg-subtle">+{n} {n === 1 ? 'Profil' : 'Profile'}</span>{/if}
  </span>
{/snippet}
{#snippet menu(label: string, onedit: () => void, ondelete: () => void, extra: { text: string; run: () => void } | null = null)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger class={btn('ghost', 'icon-sm')} aria-label="Aktionen für {label}"><Icon name="more" /></DropdownMenu.Trigger>
    <DropdownMenu.Portal>
      <DropdownMenu.Content class={cx(popover, 'w-48')} align="end" sideOffset={4}>
        <DropdownMenu.Item class={menuItem} onSelect={onedit}><Icon name="pencil" size={14} /> Bearbeiten</DropdownMenu.Item>
        {#if extra}<DropdownMenu.Item class={menuItem} onSelect={extra.run}><Icon name="key" size={14} /> {extra.text}</DropdownMenu.Item>{/if}
        <DropdownMenu.Separator class={menuSeparator} />
        <DropdownMenu.Item class={cx(menuItem, 'text-danger-fg [&_svg]:text-danger-fg')} onSelect={ondelete}><Icon name="trash" size={14} /> Löschen …</DropdownMenu.Item>
      </DropdownMenu.Content>
    </DropdownMenu.Portal>
  </DropdownMenu.Root>
{/snippet}
{#snippet serverActions(m: McpServer)}
  {#if canServers()}
    {@render menu(
      m.metadata.name,
      () => openServer(m.metadata.name),
      () => {
        del = { kind: 'server', name: m.metadata.name };
        delOpen = true;
      },
      { text: 'Freigabe anlegen', run: () => openGrant(null, m.metadata.name) },
    )}
  {/if}
{/snippet}
{#snippet bindingNameCell(b: McpBinding)}
  <span class="block font-mono text-sm font-medium">{b.metadata.name}</span>
  <span class="block font-mono text-xs text-fg-muted">Server {b.spec.server}</span>
{/snippet}
{#snippet bindingSubjectCell(b: McpBinding)}
  <span class="text-sm" data-testid="mcp-binding-subject">{LEVEL_LABEL[b.spec.subject.level] ?? b.spec.subject.level}{' · '}<span class="font-mono">{b.spec.subject.target}</span></span>
{/snippet}
{#snippet bindingProfileCell(b: McpBinding)}
  {#if b.spec.auth}
    <span class="flex flex-wrap items-center gap-1.5"><Badge tone="warning" icon="lock">eigene Anmeldung</Badge><span class="font-mono text-xs text-fg-muted">{authSummary(b.spec.auth as AuthJson)}</span></span>
  {:else}
    <span class="flex flex-wrap items-center gap-1.5"><span class="text-xs text-fg-muted">Profil</span><Badge mono tone="outline">{b.spec.profile}</Badge></span>
  {/if}
{/snippet}
{#snippet bindingActions(b: McpBinding)}
  {#if bindingWritable(b)}
    {@render menu(
      b.metadata.name,
      () => openBinding(b.metadata.name),
      () => {
        del = { kind: 'binding', name: b.metadata.name };
        delOpen = true;
      },
    )}
  {/if}
{/snippet}
{#snippet grantNameCell(g: McpGrant)}
  <span class="block font-mono text-sm font-medium">{g.metadata.name}</span>
  <span class="block font-mono text-xs text-fg-muted">Server {g.spec.server}</span>
{/snippet}
{#snippet subjectCell(g: McpGrant)}
  <span class="flex flex-wrap items-center gap-1.5 text-sm" data-testid="mcp-grant-subject">
    <span>{LEVEL_LABEL[g.spec.subject.level] ?? g.spec.subject.level}{#if g.spec.subject.target}{' · '}<span class="font-mono">{g.spec.subject.target}</span>{/if}</span>
    {#if g.spec.mode === 'limit'}<Badge tone="warning" icon="lock">Obergrenze</Badge>{:else}<Badge tone="success">erteilt</Badge>{/if}
  </span>
{/snippet}
{#snippet toolsCell(g: McpGrant)}
  <span class="flex flex-wrap gap-1">
    {#each g.spec.tools ?? [] as t (t)}<Badge tone={t.startsWith('!') ? 'danger' : 'outline'} mono>{t}</Badge>{:else}<Badge tone="info">alle Tools</Badge>{/each}
    {#if g.spec.requireRun}<Badge tone="warning" icon="lock">nur mit Laufkennung</Badge>{/if}
  </span>
{/snippet}
{#snippet grantActions(g: McpGrant)}
  {#if grantWritable(g)}
    {@render menu(
      g.metadata.name,
      () => openGrant(g.metadata.name),
      () => {
        del = { kind: 'grant', name: g.metadata.name };
        delOpen = true;
      },
    )}
  {/if}
{/snippet}

<PageHeader title="MCP-Server" description="Angebundene MCP-Server mit Verbindungszustand und Freigaben. Clients erreichen die freigegebenen Tools über /mcp des Gateways.">
  {#snippet actions()}
    <Button icon="refresh" onclick={reload} loading={list.loading || status.loading}>Aktualisieren</Button>
    {#if tab === 'servers' && canServers()}<Button variant="primary" icon="plus" onclick={() => openServer(null)} data-testid="create-mcp-server">Server registrieren</Button>{/if}
    {#if tab === 'grants' && canWriteSomething()}<Button variant="primary" icon="plus" onclick={() => openGrant(null)} data-testid="create-mcp-grant">Freigabe anlegen</Button>{/if}
    {#if tab === 'bindings' && canWriteSomething()}<Button variant="primary" icon="plus" onclick={() => openBinding(null)} data-testid="create-mcp-binding">Bindung anlegen</Button>{/if}
  {/snippet}
</PageHeader>

{#if status.data && !status.data.gatewayEnabled}
  <p class="mb-4 rounded-md border border-info-fg/30 bg-info-bg px-3 py-2 text-sm text-info-fg" role="status">Der MCP-Endpunkt des Gateways ist abgeschaltet – Server werden nicht verbunden.</p>
{/if}
<Tabs.Root bind:value={tab}>
  <Tabs.List class={cx(tabsList, 'mb-4')}>
    <Tabs.Trigger value="servers" class={tabsTrigger} data-testid="tab-servers">Server</Tabs.Trigger>
    <Tabs.Trigger value="grants" class={tabsTrigger} data-testid="tab-grants">Freigaben</Tabs.Trigger>
    <Tabs.Trigger value="bindings" class={tabsTrigger} data-testid="tab-bindings">Bindungen</Tabs.Trigger>
    <Tabs.Trigger value="effective" class={tabsTrigger} data-testid="tab-effective">Wirksam für …</Tabs.Trigger>
    {#if canReadGlobal()}<Tabs.Trigger value="connections" class={tabsTrigger} data-testid="tab-connections">Verbindungen</Tabs.Trigger>{/if}
  </Tabs.List>
  <Tabs.Content value="servers">
    <Card flush>
      <AsyncState loader={list}>
        {#snippet children(rows)}
          <DataTable {rows} {columns} server={list} key={(m) => m.metadata.name} caption="MCP-Server" search={() => ''} searchPlaceholder="Name …" testid="mcp-table">
            {#snippet empty()}<EmptyState icon="network" title="Noch keine MCP-Server" text="„Server registrieren“ bindet einen Upstream-MCP-Server an (oder per GitOps)." />{/snippet}
          </DataTable>
        {/snippet}
      </AsyncState>
    </Card>
  </Tabs.Content>
  <Tabs.Content value="grants">
    <p class="mb-3 max-w-3xl text-sm text-fg-muted">Erteilte Freigaben auf Global, Organisation und Team wirken zusammen (Vereinigung); Obergrenzen begrenzen ihre Ebene und alles darunter; Key-Freigaben schränken ein. Ausschlüsse („!muster“) gelten immer.</p>
    <Card flush>
      <AsyncState loader={grants}>
        {#snippet children(rows)}
          <DataTable {rows} columns={grantColumns} server={grants} key={(g) => g.metadata.name} caption="MCP-Freigaben" search={() => ''} searchPlaceholder="Name …" testid="mcp-grants-table" resetFilters={() => ((gLevelFilter = ''), (gModeFilter = ''))}>
            {#snippet toolbar()}
              <div class="w-44"><Select size="sm" label="Ebene" bind:value={gLevelFilter} items={[{ value: '', label: 'Alle Ebenen' }, ...GRANT_LEVELS.map((l) => ({ value: l.value, label: LEVEL_LABEL[l.value] }))]} /></div>
              <div class="w-44"><Select size="sm" label="Modus" bind:value={gModeFilter} items={[{ value: '', label: 'Alle Modi' }, { value: 'allow', label: 'erteilt' }, { value: 'limit', label: 'Obergrenze' }]} /></div>
            {/snippet}
            {#snippet empty()}<EmptyState icon="key" title="Noch keine Freigaben" text="Ohne Freigabe sieht kein Team und kein Key Tools eines MCP-Servers." />{/snippet}
          </DataTable>
        {/snippet}
      </AsyncState>
    </Card>
  </Tabs.Content>
  <Tabs.Content value="bindings">
    <p class="mb-3 max-w-3xl text-sm text-fg-muted">Eine Bindung ordnet einer Organisation, einem Team oder API-Key ein Anmeldeprofil des Servers zu. Es gilt die spezifischste: API-Key vor Team vor Organisation vor dem Standardprofil des Servers. Profile legt nur der globale Admin am Server an; eingeschränkte Rollen wählen nur Profile, die ihrem Ziel zuordenbar sind.</p>
    <Card flush>
      <AsyncState loader={bindings}>
        {#snippet children(rows)}
          <DataTable {rows} columns={bindingColumns} server={bindings} key={(b) => b.metadata.name} caption="Anmelde-Bindungen" search={() => ''} searchPlaceholder="Name …" testid="mcp-bindings-table">
            {#snippet empty()}<EmptyState icon="key" title="Noch keine Bindungen" text="Ohne Bindung meldet sich das Gateway mit dem Standardprofil des Servers an." />{/snippet}
          </DataTable>
        {/snippet}
      </AsyncState>
    </Card>
  </Tabs.Content>
  <Tabs.Content value="effective">
    <Card>
      <form
        class="grid gap-3 sm:grid-cols-3"
        onsubmit={(e) => {
          e.preventDefault();
          void runEffective();
        }}
        data-testid="mcp-effective-form"
      >
        <Field label="Server" required>
          {#snippet children({ id })}<Select {id} bind:value={ef.server} items={serverNames.map((s) => ({ value: s, label: s }))} />{/snippet}
        </Field>
        <Field label="API-Key" required>
          {#snippet children({ id })}<Input {id} bind:value={ef.apiKey} list="effective-keys" autocomplete="off" />{/snippet}
        </Field>
        <Field label="Tools prüfen" optional hint="Tool-Namen beim Upstream, durch Komma getrennt">
          {#snippet children({ id })}<Input {id} bind:value={ef.tools} autocomplete="off" placeholder="search_code, delete_repo" />{/snippet}
        </Field>
        <Field label="Nutzer" optional hint="Aufruf im Auftrag dieses Nutzers (delegiertes Entra-Token, z. B. für entra-obo)">
          {#snippet children({ id })}<Input {id} bind:value={ef.user} autocomplete="off" placeholder="anna" />{/snippet}
        </Field>
        <Field label="Agent" optional hint="Agent-Identität des Keys (aussteller/kennung): Aufruf mit dem Token dieses Agenten (Ebene agent, entra-agent-id)">
          {#snippet children({ id })}<Input {id} bind:value={ef.agent} list="effective-agents" autocomplete="off" placeholder="entra-prod/aaaa1111-…" />{/snippet}
        </Field>
        <datalist id="effective-keys">{#each refs.keys as k (k)}<option value={k}></option>{/each}</datalist>
        <datalist id="effective-agents">{#each agentTargets as a (a)}<option value={a}></option>{/each}</datalist>
        <div class="flex items-center gap-3 sm:col-span-3">
          <Button type="submit" variant="primary" icon="search" loading={effBusy} data-testid="mcp-effective-run">Auswerten</Button>
          {#if effError}<span class="text-sm text-danger-fg" role="alert">{effError}</span>{/if}
        </div>
      </form>
    </Card>
    {#if eff}
      <div class="mt-4 grid gap-4" data-testid="mcp-effective-result">
        <p class="flex flex-wrap items-center gap-2 text-sm">
          <span class="font-mono">{eff.apiKey}</span>
          <span class="text-fg-muted">(Organisation {eff.organization}{eff.team ? `, Team ${eff.team}` : ', ohne Team'})</span>
          {#if eff.agent}<Badge tone="accent" icon="cpu" mono>{eff.agent}</Badge>{/if}
          {#if eff.serverAllowed}<Badge tone="success" dot>Server freigegeben</Badge>{:else}<Badge tone="danger" dot>Server nicht freigegeben</Badge>{/if}
          {#if eff.requireRun}<Badge tone="warning" icon="lock">nur mit Laufkennung</Badge>{/if}
        </p>
        <Card flush>
          <table class="w-full text-sm" data-testid="mcp-effective-grants">
            <caption class="sr-only">Anwendbare Freigaben</caption>
            <thead class="text-left text-xs text-fg-muted">
              <tr><th class="px-4 py-2 font-medium">Freigabe</th><th class="px-4 py-2 font-medium">Herkunft</th><th class="px-4 py-2 font-medium">Rolle</th><th class="px-4 py-2 font-medium">Tools</th></tr>
            </thead>
            <tbody>
              {#each eff.grants as g (g.name)}
                <tr class="border-t border-line">
                  <td class="px-4 py-2 font-mono">{g.name}</td>
                  <td class="px-4 py-2">{subjectText(g.subject)}</td>
                  <td class="px-4 py-2"><Badge tone={ROLE_TONE[g.role]}>{ROLE_LABEL[g.role]}</Badge></td>
                  <td class="px-4 py-2"><span class="flex flex-wrap gap-1">{#each g.tools as t (t)}<Badge tone={t.startsWith('!') ? 'danger' : 'outline'} mono>{t}</Badge>{:else}<Badge tone="info">alle Tools</Badge>{/each}</span></td>
                </tr>
              {:else}
                <tr><td colspan="4" class="px-4 py-3 text-fg-muted">Keine anwendbare Freigabe – der Key sieht den Server nicht.</td></tr>
              {/each}
            </tbody>
          </table>
        </Card>
        {#if eff.auth}
          {@const a = eff.auth}
          <Card>
            <div class="flex flex-col gap-2 text-sm" data-testid="mcp-effective-auth">
              <p class="flex flex-wrap items-center gap-2">
                <span class="font-medium">Anmeldung:</span>
                {#if a.binding}<span>Bindung <span class="font-mono">{a.binding}</span> →</span>{:else}<span class="text-fg-muted">{ORIGIN_LABEL[a.origin] ?? a.origin}</span>{/if}
                {#if a.profile}<span>Profil <span class="font-mono">{a.profile}</span></span>{/if}
                <Badge mono tone={a.method === 'none' ? 'neutral' : 'info'}>{a.method}</Badge>
                {#if a.actingAgent}<span data-testid="mcp-effective-agent"><Badge tone="outline" icon="cpu">als Agent {a.actingAgent}{a.user ? ` · für ${a.user}` : ''}</Badge></span>{:else if a.userBound}<Badge tone="outline" icon="user">je Nutzer{a.user ? ` · ${a.user}` : ''}</Badge>{/if}
                {#if a.error}<Badge tone="danger">{a.errorCode ? `${a.errorCode}: ` : ''}{a.error}</Badge>{/if}
              </p>
              {#if a.userBound}
                <p class="text-xs text-fg-muted" data-testid="mcp-effective-identity">Upstream-Identität <span class="font-mono">{a.identity}</span>{a.user ? '' : a.method === 'entra-obo' ? ' – ohne Nutzer: Aufruf nur mit API-Key, kein Entra-Token' : ' – ohne Nutzer'}</p>
              {/if}
              {#if a.fallbackFrom}
                <p class="text-xs text-fg-muted">Rückfall von Profil <span class="font-mono">{a.fallbackFrom}</span> (entra-obo) – ohne Entra-Token gilt die gespeicherte Verbindung des Nutzers.</p>
              {/if}
              {#if a.connection}
                <p class="flex items-center gap-2 text-xs text-fg-muted" data-testid="mcp-effective-connection">Verbindung des Nutzers <Badge tone={CONNECTION_STATE[a.connection].tone} dot>{CONNECTION_STATE[a.connection].label}</Badge></p>
              {/if}
              {#if a.bindings.length}
                <ul class="flex flex-col gap-1 text-xs text-fg-muted" data-testid="mcp-effective-bindings">
                  {#each a.bindings as b (b.name)}
                    <li class="flex flex-wrap items-center gap-1.5">
                      {#if b.chosen}<Badge tone="success">gewählt</Badge>{:else}<Badge tone="outline">verdeckt</Badge>{/if}
                      <span>{LEVEL_LABEL[b.subject.level] ?? b.subject.level} · <span class="font-mono">{b.subject.target}</span>: {b.profile ? `Profil ${b.profile}` : 'eigene Anmeldung'} ({b.method})</span>
                    </li>
                  {/each}
                </ul>
              {/if}
            </div>
          </Card>
        {/if}
        {#if eff.tools.length}
          <Card flush>
            <ul class="divide-y divide-line text-sm" data-testid="mcp-effective-tools">
              {#each eff.tools as t (t.name)}
                <li class="flex flex-wrap items-center gap-2 px-4 py-2">
                  <span class="font-mono">{t.name}</span>
                  {#if t.allowed}<Badge tone="success">erlaubt</Badge>{:else}<Badge tone="danger">nicht erlaubt</Badge>{/if}
                  <span class="text-xs text-fg-muted">
                    {#if t.grantedBy.length}erteilt durch {t.grantedBy.join(', ')}{:else}keine Erteilung{/if}{#if t.limitedBy.length}; begrenzt durch {t.limitedBy.join(', ')}{/if}{#if t.restrictedBy.length}; eingeschränkt durch {t.restrictedBy.join(', ')}{/if}{#if t.excludedBy.length}; ausgeschlossen durch {t.excludedBy.join(', ')}{/if}{#if t.outside.length}; außerhalb: {t.outside.map((o) => (o.startsWith('limit:') ? `Obergrenze ${LEVEL_LABEL[o.slice(6)] ?? o.slice(6)}` : `Einschränkung ${LEVEL_LABEL[o.slice(9)] ?? o.slice(9)}`)).join(', ')}{/if}
                  </span>
                </li>
              {/each}
            </ul>
          </Card>
        {/if}
      </div>
    {/if}
  </Tabs.Content>
  <Tabs.Content value="connections">
    <!-- AIGW-155: Verbindungen je Nutzer (oauth2-user, user-token) – nur Metadaten, Widerruf nur globaler Admin. -->
    <Card flush testid="mcp-connections">
      {#if connError}
        <p class="p-4 text-sm text-danger-fg" role="alert">{connError}</p>
      {:else if !conns.length}
        <EmptyState compact icon="user" title="Keine Verbindungen" text="Nutzer verbinden sich selbst unter „Meine Verbindungen“ (Verfahren oauth2-user bzw. user-token)." />
      {:else}
        <div class="overflow-x-auto">
          <table class="w-full text-sm" data-testid="mcp-connections-table">
            <thead class="text-left text-xs text-fg-subtle">
              <tr><th class="px-4 py-2 font-medium">Nutzer</th><th class="px-4 py-2 font-medium">Server · Profil</th><th class="px-4 py-2 font-medium">Verfahren</th><th class="px-4 py-2 font-medium">Status</th><th class="px-4 py-2 font-medium">Zuletzt genutzt</th><th class="px-4 py-2 font-medium">Fehler</th><th class="px-4 py-2"></th></tr>
            </thead>
            <tbody class="divide-y divide-line">
              {#each conns as c (c.id)}
                <tr>
                  <td class="px-4 py-2 font-mono">{c.user}</td>
                  <td class="px-4 py-2"><span class="font-mono">{c.server}</span>{c.profile === 'default' ? '' : ` · ${c.profile}`}</td>
                  <td class="px-4 py-2"><Badge mono tone="info">{c.method}</Badge></td>
                  <td class="px-4 py-2"><Badge tone={CONNECTION_STATE[c.status].tone} dot>{CONNECTION_STATE[c.status].label}</Badge></td>
                  <td class="px-4 py-2 text-fg-muted">{c.lastUsedAt ? new Date(c.lastUsedAt).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' }) : '–'}</td>
                  <td class="px-4 py-2 font-mono text-xs text-fg-muted">{c.lastError ?? ''}</td>
                  <td class="px-4 py-2 text-right">
                    {#if isGlobalAdmin() && c.status !== 'revoked'}<Button size="sm" variant="ghost" icon="ban" onclick={() => revokeConn(c)} data-testid="mcp-connection-revoke">Widerrufen</Button>{/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </Card>
  </Tabs.Content>
</Tabs.Root>

<FormDialog bind:open={sOpen} title={sEdit ? `MCP-Server „${sEdit}“ bearbeiten` : 'MCP-Server registrieren'} size="lg" busy={sBusy} loading={sLoading} error={sError} submitLabel={sEdit ? 'Speichern' : 'Registrieren'} onsubmit={submitServer} testid="mcp-server-form">
  {#if !sEdit}
    <Field label="Name" required hint="{NAME_HINT} Ohne „__“ (Tool-Präfix name__tool)." error={sErr.name}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={sf.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="github" />{/snippet}
    </Field>
  {/if}
  <Field label="Transport" error={sErr.transport}>
    {#snippet children({ id })}<Select {id} bind:value={sf.transport} items={TRANSPORTS} onchange={onTransport} />{/snippet}
  </Field>
  {#if sf.transport === 'builtin'}
    <p class="rounded-md border border-info-fg/30 bg-info-bg px-3 py-2 text-sm text-info-fg sm:col-span-2" data-testid="mcp-builtin-hint">
      Eingebauter Server <span class="font-mono">aigw</span> (URL <span class="font-mono">builtin:aigw</span>): Werkzeug <span class="font-mono">web_fetch</span>, nur wenn der Betreiber es in der Startkonfiguration einschaltet (<span class="font-mono">mcp.builtin.web_fetch.enabled</span>). Einstufung fest: untrusted + egress.
    </p>
  {/if}
  {#if sf.transport !== 'builtin'}
  <Field label={sf.transport === 'stdio' ? 'Programm (absoluter Pfad)' : 'URL'} required error={sErr.url} hint={sf.transport === 'stdio' ? 'Argumente unten' : 'SSRF-Regeln wie Deployments (https, keine privaten Ziele)'} class="sm:col-span-2">
    {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={sf.url} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder={sf.transport === 'stdio' ? '/usr/local/bin/mcp-fs' : 'https://mcp.example.org/mcp'} />{/snippet}
  </Field>
  <Field label="Aktiv">
    {#snippet children({ id })}<Select {id} value={sf.enabled ? 'true' : 'false'} onchange={(v) => (sf.enabled = v === 'true')} items={[{ value: 'true', label: 'an' }, { value: 'false', label: 'aus' }]} />{/snippet}
  </Field>
  {/if}
  {#if sf.transport !== 'builtin'}
  <Field label="Anmeldung" hint="nur als Verweis – Werte bleiben verschlüsselt (F149)" error={sErr.auth}>
    {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={sf.auth} {describedby} {invalid} items={[{ value: '', label: 'ohne' }, ...(sf.transport === 'stdio' ? [] : [{ value: 'profile', label: 'Anmeldeprofil (static, OAuth, Managed Identity)' }]), { value: 'secret', label: 'Secret (Altweg)' }, { value: 'credential', label: 'Anbieter-Zugangsdaten (Altweg)' }]} />{/snippet}
  </Field>
  {#if sf.auth === 'profile'}
    <fieldset class="rounded-md border border-line p-3 sm:col-span-2" data-testid="mcp-auth-default">
      <legend class="px-1 text-sm font-medium">Standardprofil (default)</legend>
      <McpAuthEditor bind:form={sDefault} secrets={refs.secrets} errors={sAuthErr} policy={authPolicy} serverUrl={sf.url} testid="mcp-auth-default-editor" />
    </fieldset>
  {:else if sf.auth === 'secret'}
    <Field label="Secret" required error={sErr.secret} hint={refs.secrets.length ? undefined : 'Noch keine Secrets – unter „Secrets“ anlegen.'}>
      {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={sf.secret} items={refs.secrets.map((s) => ({ value: s, label: s }))} {describedby} {invalid} />{/snippet}
    </Field>
  {:else if sf.auth === 'credential'}
    <Field label="Zugangsdaten" required error={sErr.credential}>
      {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={sf.credential} items={refs.credentials.map((s) => ({ value: s, label: s }))} {describedby} {invalid} />{/snippet}
    </Field>
  {/if}
  {#if sf.auth && sf.auth !== 'profile'}
    <Field label="Feld mit dem Token" optional hint="Standard apiKey" error={sErr.credentialField}>
      {#snippet children({ id, describedby })}<Input {id} bind:value={sf.credentialField} aria-describedby={describedby} placeholder="apiKey" autocomplete="off" />{/snippet}
    </Field>
    {#if sf.transport !== 'stdio'}
      <Field label="Header für das Token" optional hint="Standard authorization (Bearer …)" error={sErr.credentialHeader}>
        {#snippet children({ id, describedby })}<Input {id} bind:value={sf.credentialHeader} aria-describedby={describedby} placeholder="authorization" autocomplete="off" />{/snippet}
      </Field>
    {:else}
      <Field label="Umgebungsvariable für das Token" optional error={sErr.credentialEnv}>
        {#snippet children({ id, describedby })}<Input {id} bind:value={sf.credentialEnv} aria-describedby={describedby} placeholder="GITHUB_TOKEN" autocomplete="off" />{/snippet}
      </Field>
    {/if}
  {/if}
  {/if}
  <Field label="Zeitlimit je Anfrage (ms)" optional error={sErr.timeoutMs} hint="Standard mcp.call_timeout_secs">
    {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={sf.timeoutMs} inputmode="numeric" aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="Standard" />{/snippet}
  </Field>
  {#if sf.transport === 'stdio'}
    <Field label="Argumente" optional hint="eins je Zeile" error={sErr.args} class="sm:col-span-2">
      {#snippet children({ id, describedby })}<textarea {id} class={[textarea, 'min-h-16 font-mono']} bind:value={sf.args} aria-describedby={describedby} spellcheck="false"></textarea>{/snippet}
    </Field>
    <Field label="Umgebung" optional hint="NAME=Wert je Zeile – nicht geheim; Geheimes über die Anmeldung" error={sErr.env} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-16 font-mono']} bind:value={sf.env} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false"></textarea>{/snippet}
    </Field>
  {:else if sf.transport !== 'builtin'}
    <Field label="Weitere Header" optional hint="„Header: Wert“ je Zeile – nicht geheim; Token über die Anmeldung" error={sErr.headers} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-16 font-mono']} bind:value={sf.headers} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false" data-testid="mcp-headers"></textarea>{/snippet}
    </Field>
  {/if}
  {#if sf.transport !== 'builtin' && sf.transport !== 'stdio'}
    <fieldset class="flex flex-col gap-3 rounded-md border border-line p-3 sm:col-span-2" data-testid="mcp-profiles-editor">
      <legend class="px-1 text-sm font-medium">Weitere Anmeldeprofile (für Bindungen)</legend>
      <p class="text-xs text-fg-muted">Bindungen ordnen Organisationen, Teams oder Keys eines dieser Profile zu. „Zuordenbar an“ begrenzt, welchen Zielen eingeschränkte Rollen das Profil zuordnen dürfen.</p>
      {#each sProfiles as p, i (i)}
        <div class="flex flex-col gap-3 rounded-md bg-surface-2 p-3" data-testid="mcp-profile">
          <div class="flex items-end gap-2">
            <Field label="Profilname" required error={sProfErr[i]?.name} class="flex-1">
              {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={p.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="ci" data-testid="mcp-profile-name" />{/snippet}
            </Field>
            <Button variant="ghost" size="sm" icon="trash" aria-label={`Profil ${p.name || i + 1} entfernen`} onclick={() => (sProfiles = sProfiles.filter((_, j) => j !== i))}></Button>
          </div>
          <McpAuthEditor bind:form={p.form} secrets={refs.secrets} named errors={sProfErr[i] ?? {}} policy={authPolicy} serverUrl={sf.url} testid="mcp-profile-editor" />
        </div>
      {/each}
      <div class="flex justify-end">
        <Button size="sm" icon="plus" onclick={() => (sProfiles = [...sProfiles, { name: '', form: blankAuthForm('static'), base: null }])} data-testid="mcp-add-profile">Profil hinzufügen</Button>
      </div>
    </fieldset>
  {/if}
  {#if sf.transport !== 'builtin'}
    <fieldset class="flex flex-col gap-3 rounded-md border border-line p-3 sm:col-span-2" data-testid="mcp-classification-editor">
      <legend class="px-1 text-sm font-medium">Einstufung der Tools (Lauf-Kontrolle)</legend>
      <p class="text-xs text-fg-muted">Regeln der Lauf-Kontrolle entscheiden nach Quelle und Wirkung. Ohne Angabe gilt konservativ <span class="font-mono">untrusted</span> + <span class="font-mono">write</span>. Die erste passende Regel gilt.</p>
      <div class="grid gap-3 sm:grid-cols-2">
        <Field label="Quelle (Standard)">
          {#snippet children({ id })}<Select {id} bind:value={sf.cSource} items={SOURCES} />{/snippet}
        </Field>
        <Field label="Wirkung (Standard)">
          {#snippet children({ id })}<Select {id} bind:value={sf.cEffect} items={EFFECTS} />{/snippet}
        </Field>
      </div>
      {#each sf.cRules as r, i (i)}
        <div class="grid gap-2 rounded-md bg-surface-2 p-2 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end" data-testid="mcp-class-rule">
          <Field label={`Regel ${i + 1}: Tool-Muster`} hint="Glob je Zeile, „!muster“ schließt aus">
            {#snippet children({ id })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={r.tools} spellcheck="false" placeholder={'get_*\nlist_*'} data-testid="mcp-class-rule-tools"></textarea>{/snippet}
          </Field>
          <Field label="Quelle">
            {#snippet children({ id })}<Select {id} bind:value={r.source} items={ruleSources()} />{/snippet}
          </Field>
          <Field label="Wirkung">
            {#snippet children({ id })}<Select {id} bind:value={r.effect} items={ruleEffects()} />{/snippet}
          </Field>
          <Button variant="ghost" size="sm" icon="trash" aria-label={`Regel ${i + 1} entfernen`} onclick={() => (sf.cRules = sf.cRules.filter((_, j) => j !== i))}></Button>
        </div>
      {/each}
      <div class="flex items-center justify-between gap-2">
        {#if sErr.classification}<span class="text-sm text-danger-fg" role="alert">{sErr.classification}</span>{:else}<span></span>{/if}
        <Button size="sm" icon="plus" onclick={() => (sf.cRules = [...sf.cRules, { tools: '', source: '', effect: '' }])} data-testid="mcp-class-add-rule">Regel hinzufügen</Button>
      </div>
    </fieldset>
  {/if}
</FormDialog>

<FormDialog bind:open={gOpen} title={gEdit ? `Freigabe „${gEdit}“ bearbeiten` : 'MCP-Freigabe anlegen'} busy={gBusy} loading={gLoading} error={gError} submitLabel={gEdit ? 'Speichern' : 'Anlegen'} onsubmit={submitGrant} testid="mcp-grant-form">
  {#if !gEdit}
    <Field label="Name" required hint={NAME_HINT} error={gErr.name} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={gf.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="research-github" />{/snippet}
    </Field>
  {/if}
  <Field label="Server" required error={gErr.server}>
    {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={gf.server} items={serverNames.map((s) => ({ value: s, label: s }))} {describedby} {invalid} />{/snippet}
  </Field>
  <Field label="Für">
    {#snippet children({ id })}<Select {id} bind:value={gf.level} items={GRANT_LEVELS} />{/snippet}
  </Field>
  {#if gf.level !== 'api-key' && gf.level !== 'agent'}
    <Field label="Modus" error={gErr.mode} hint={gf.level === 'organization' && gf.mode === 'limit' ? 'Obergrenzen einer Organisation setzt nur der globale Admin.' : undefined} class="sm:col-span-2">
      {#snippet children({ id, describedby })}<Select {id} {describedby} bind:value={gf.mode} items={GRANT_MODES} />{/snippet}
    </Field>
  {/if}
  {#if gf.level !== 'global'}
    <Field label={targetLabel(gf.level)} required error={gErr.target} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={gf.target} list="grant-targets" aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
  {/if}
  <datalist id="grant-targets">{#each gf.level === 'team' ? catalog.teams.map((t) => t.metadata.name) : gf.level === 'organization' ? catalog.orgs.map((o) => o.metadata.name) : gf.level === 'agent' ? agentTargets : refs.keys as t (t)}<option value={t}></option>{/each}</datalist>
  <Field label="Tools" optional hint="Glob-Muster je Zeile (* und ?), „!muster“ schließt aus; leer = alle Tools" error={gErr.tools} class="sm:col-span-2">
    {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-20 font-mono']} bind:value={gf.tools} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false" placeholder={'search_*\n!delete_*'}></textarea>{/snippet}
  </Field>
  <Field label="Laufkennung" hint="„Pflicht“: Tool-Aufrufe dieses Servers nur mit gültiger Laufkennung (Header x-aigw-run); eine anwendbare Freigabe genügt." class="sm:col-span-2">
    {#snippet children({ id, describedby })}<Select {id} {describedby} value={gf.requireRun ? 'true' : 'false'} onchange={(v) => (gf.requireRun = v === 'true')} items={[{ value: 'false', label: 'nicht verlangt' }, { value: 'true', label: 'Pflicht (requireRun)' }]} />{/snippet}
  </Field>
</FormDialog>

<FormDialog bind:open={bOpen} title={bEdit ? `Bindung „${bEdit}“ bearbeiten` : 'Anmelde-Bindung anlegen'} busy={bBusy} loading={bLoading} error={bError} submitLabel={bEdit ? 'Speichern' : 'Anlegen'} onsubmit={submitBinding} testid="mcp-binding-form">
  {#if !bEdit}
    <Field label="Name" required hint={NAME_HINT} error={bErr.name} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={bf.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="github-platform" />{/snippet}
    </Field>
  {/if}
  <Field label="Server" required error={bErr.server}>
    {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={bf.server} items={serverNames.map((s) => ({ value: s, label: s }))} {describedby} {invalid} onchange={(v) => ((bf.profile = ''), void loadProfiles(v))} />{/snippet}
  </Field>
  <Field label="Für">
    {#snippet children({ id })}<Select {id} bind:value={bf.level} items={BIND_LEVELS} />{/snippet}
  </Field>
  <Field label={targetLabel(bf.level)} required error={bErr.target} class="sm:col-span-2">
    {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={bf.target} list="binding-targets" aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
  </Field>
  <datalist id="binding-targets">{#each bf.level === 'team' ? catalog.teams.map((t) => t.metadata.name) : bf.level === 'organization' ? catalog.orgs.map((o) => o.metadata.name) : bf.level === 'agent' ? agentTargets : refs.keys as t (t)}<option value={t}></option>{/each}</datalist>
  {#if bLoaded?.spec.auth}
    <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-sm text-warning-fg sm:col-span-2" data-testid="mcp-binding-inline">Eigene Anmeldung ({authSummary(bLoaded.spec.auth as AuthJson)}) – nur über Admin-API/GitOps änderbar, bleibt beim Speichern erhalten.</p>
  {:else}
    <Field label="Profil" required error={bErr.profile} hint={bf.server && !bProfiles.length ? 'Der Server hat noch keine Anmeldeprofile.' : 'Profile legt der globale Admin am Server an.'} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={bf.profile} items={profileItems} {describedby} {invalid} />{/snippet}
    </Field>
  {/if}
</FormDialog>

<ConfirmDialog bind:open={delOpen} title={del ? `${DEL_LABEL[del.kind]} löschen?` : 'Löschen?'} confirmLabel="Löschen" onconfirm={runDelete}>
  <p>
    „<span class="font-mono text-fg">{del?.name}</span>“ wird gelöscht{del?.kind === 'server' ? '; Clients sehen seine Tools nach dem Hot Reload nicht mehr.' : del?.kind === 'binding' ? '; das Ziel meldet sich danach mit der nächst allgemeineren Bindung bzw. dem Standardprofil an.' : '; die Tools sind für diesen Empfänger nicht mehr sichtbar.'}
  </p>
</ConfirmDialog>
