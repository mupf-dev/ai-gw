<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Anmeldeprofil eines MCP-Servers (AIGW-154, Konzept 20 §5; AIGW-156: entra-obo; AIGW-155: oauth2-user, user-token;
  // AIGW-157: entra-agent-id): Formular je Verfahren. Geheimnisse nur als Verweis auf
  // ein Secret (Name + Feld) – Werte sind nie lesbar. Hinweise zu den Schaltern der Startkonfiguration
  // (mcp.auth.token_targets, upstream.entra.ambient_identity), die die UI bewusst nicht ändern kann.
  // AIGW-160: Die tatsächlich konfigurierten Vertrauensanker (`policy`, GET /mcp/auth-policy, nur YAML) werden gezeigt:
  // erlaubte Token-Ziele (Scope-Präfix → Hosts, Übernahme per Klick, freie Eingabe bleibt), freigegebene Blueprints,
  // DCR erlaubt ja/nein.
  import { addScope, AUTH_METHODS, blueprintStatus, hostOf, scopeFromPrefix, scopesOutside, singleScope, targetsFor, usesTokenTargets, type AuthForm, type AuthPolicy } from '../mcpAuth';
  import Badge from '../ui/Badge.svelte';
  import Button from '../ui/Button.svelte';
  import Field from '../ui/Field.svelte';
  import Input from '../ui/Input.svelte';
  import Select from '../ui/Select.svelte';
  import { textarea } from '../ui/styles';

  let {
    form = $bindable(),
    secrets,
    named = false,
    errors = {},
    allowNone = false,
    testid = 'mcp-auth-editor',
    policy = null,
    serverUrl = '',
  }: {
    form: AuthForm;
    secrets: string[];
    named?: boolean;
    errors?: Record<string, string>;
    allowNone?: boolean;
    testid?: string;
    /** Vertrauensanker aus YAML/Umgebung (AIGW-160); `null` = nicht geladen bzw. kein Leserecht. */
    policy?: AuthPolicy | null;
    /** URL des MCP-Servers (Host für die Token-Ziele). */
    serverUrl?: string;
  } = $props();

  const host = $derived(hostOf(serverUrl));
  /** Scope aus einem Präfix übernehmen (bei genau einem Scope ersetzen, sonst Zeile anhängen). */
  function pickScope(prefix: string) {
    const single = singleScope(form);
    const v = scopeFromPrefix(prefix, single);
    if (form.method === 'entra-managed-identity') form.scope = v;
    else form.scopes = addScope(form.scopes, v, single);
  }

  const secretItems = $derived(secrets.map((s) => ({ value: s, label: s })));
  const methods = $derived(allowNone ? [{ value: '', label: 'ohne Anmeldung' }, ...AUTH_METHODS] : AUTH_METHODS);
  const ambient = $derived(form.entraCredential === 'workloadIdentity' || form.entraCredential === 'federatedManagedIdentity');
  // AIGW-155: Beim Wechsel auf oauth2-user ist Discovery am MCP-Server (RFC 9728) der Standard.
  let prevMethod = form.method;
  $effect(() => {
    const m = form.method;
    if (m !== prevMethod) {
      if (m === 'oauth2-user' && !form.tokenEndpoint && !form.authorizationEndpoint) form.discovery = 'mcp';
      prevMethod = m;
    }
  });
</script>

{#snippet targetsPanel()}
  {#if policy && usesTokenTargets(form)}
    {@const ts = targetsFor(policy, host)}
    {@const single = singleScope(form)}
    {@const outside = scopesOutside(form.method === 'entra-managed-identity' ? form.scope : form.scopes, policy, host)}
    <div class="rounded-md border border-line px-3 py-2 text-xs sm:col-span-2" data-testid="mcp-auth-targets">
      <p class="mb-1 font-medium">
        Erlaubte Token-Ziele <span class="font-mono font-normal text-fg-muted">mcp.auth.token_targets</span>
        <span class="font-normal text-fg-muted">(Startkonfiguration, nur YAML){host ? ` · Server-Host ${host}` : ''}</span>
      </p>
      {#if !ts.length}
        <p class="text-warning-fg" data-testid="mcp-auth-targets-empty">Keine Einträge – das Verfahren ist erst mit einem Eintrag in der Startkonfiguration nutzbar.</p>
      {:else}
        <ul class="flex flex-col gap-1">
          {#each ts as t (t.scopePrefix)}
            <li class="flex flex-wrap items-center gap-x-2 gap-y-1" class:opacity-60={!t.matches} data-testid="mcp-auth-target">
              <span class="font-mono">{t.scopePrefix}</span>
              <span class="text-fg-muted">→ <span class="font-mono">{t.hosts.join(', ')}</span></span>
              {#if t.matches}
                <Button size="sm" variant="ghost" icon="plus" onclick={() => pickScope(t.scopePrefix)} aria-label="Scope {scopeFromPrefix(t.scopePrefix, single)} übernehmen" data-testid="mcp-auth-target-pick">{scopeFromPrefix(t.scopePrefix, single)}</Button>
              {:else}
                <span class="text-fg-muted">(anderer Host)</span>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
      {#if outside.length}
        <p class="mt-1 text-warning-fg" data-testid="mcp-auth-scope-outside">Nicht in token_targets{host ? ` für ${host}` : ''}: <span class="font-mono">{outside.join(', ')}</span> – das Gateway lehnt das Profil ab.</p>
      {/if}
    </div>
  {/if}
{/snippet}

{#snippet blueprintsPanel()}
  {#if policy}
    {@const st = blueprintStatus(policy, form.entraClientId, form.agentMode)}
    <div class="rounded-md border border-line px-3 py-2 text-xs sm:col-span-2" data-testid="mcp-auth-blueprints">
      <p class="mb-1 font-medium">
        Freigegebene Blueprints <span class="font-mono font-normal text-fg-muted">mcp.auth.agent_blueprints</span>
        <span class="font-normal text-fg-muted">(Startkonfiguration, nur YAML)</span>
      </p>
      {#if !policy.agentBlueprints.length}
        <p class="text-warning-fg" data-testid="mcp-auth-blueprints-empty">Keine Blueprints freigegeben – entra-agent-id ist aus.</p>
      {:else}
        <ul class="flex flex-col gap-1">
          {#each policy.agentBlueprints as b (b.clientId)}
            <li class="flex flex-wrap items-center gap-x-2 gap-y-1" data-testid="mcp-auth-blueprint">
              <span class="font-mono">{b.clientId}</span>
              <span class="text-fg-muted">Modi: {b.modes.length ? b.modes.join(', ') : 'app, obo'} · Agenten: {b.agents.length ? b.agents.length : 'alle des Blueprints'}</span>
              <Button size="sm" variant="ghost" icon="plus" onclick={() => (form.entraClientId = b.clientId)} aria-label="Blueprint {b.clientId} übernehmen">übernehmen</Button>
            </li>
          {/each}
        </ul>
      {/if}
      {#if form.entraClientId.trim() && st !== 'ok'}
        <p class="mt-1 text-warning-fg" data-testid="mcp-auth-blueprint-status">
          {st === 'mode' ? `Modus ${form.agentMode} ist für diesen Blueprint nicht freigegeben.` : 'Diese App-ID ist nicht als Blueprint freigegeben – das Gateway lehnt das Profil ab.'}
        </p>
      {/if}
    </div>
  {/if}
{/snippet}

<div class="grid gap-3 sm:grid-cols-2" data-testid={testid}>
  <Field label="Verfahren" class="sm:col-span-2">
    {#snippet children({ id })}<Select {id} bind:value={form.method} items={methods} />{/snippet}
  </Field>

  {#if form.method === 'static'}
    <Field label="Secret" required error={errors.secret} hint={secrets.length ? undefined : 'Noch keine Secrets – unter „Secrets“ anlegen.'}>
      {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.secret} items={secretItems} {describedby} {invalid} />{/snippet}
    </Field>
    <Field label="Feld" optional hint="Standard value">
      {#snippet children({ id })}<Input {id} bind:value={form.field} placeholder="value" autocomplete="off" />{/snippet}
    </Field>
  {:else if form.method === 'oauth2-client-credentials'}
    <Field label="Authorization Server" class="sm:col-span-2">
      {#snippet children({ id })}<Select {id} bind:value={form.ccKind} items={[{ value: 'generic', label: 'OAuth 2.0 (generisch)' }, { value: 'entra', label: 'Microsoft Entra ID' }]} />{/snippet}
    </Field>
    {#if form.ccKind === 'generic'}
      <Field label="Discovery">
        {#snippet children({ id })}<Select {id} bind:value={form.discovery} items={[{ value: 'none', label: 'keine – Token-Endpunkt angeben' }, { value: 'issuer', label: 'Issuer (RFC 8414 / OIDC)' }, { value: 'mcp', label: 'am MCP-Server (RFC 9728)' }]} />{/snippet}
      </Field>
      {#if form.discovery === 'none'}
        <Field label="Token-Endpunkt" required error={errors.tokenEndpoint} hint="SSRF-Regeln wie Upstreams">
          {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.tokenEndpoint} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="https://auth.example.org/oauth/token" autocomplete="off" />{/snippet}
        </Field>
      {:else}
        <Field label="Issuer" required={form.discovery === 'issuer'} optional={form.discovery === 'mcp'} error={errors.issuer}>
          {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.issuer} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="https://auth.example.org" autocomplete="off" />{/snippet}
        </Field>
      {/if}
      <Field label="Client-ID" required error={errors.clientId}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.clientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
      </Field>
      <Field label="Client-Anmeldung">
        {#snippet children({ id })}<Select {id} bind:value={form.clientAuth} items={[{ value: 'client-secret', label: 'Client-Secret' }, { value: 'private-key-jwt', label: 'private_key_jwt (RS256/ES256)' }, { value: 'none', label: 'ohne (öffentlicher Client)' }]} />{/snippet}
      </Field>
      {#if form.clientAuth === 'client-secret'}
        <Field label="Secret mit dem Client-Secret" required error={errors.clientSecret}>
          {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.clientSecret} items={secretItems} {describedby} {invalid} />{/snippet}
        </Field>
        <Field label="Feld" optional hint="Standard value">
          {#snippet children({ id })}<Input {id} bind:value={form.clientSecretField} placeholder="value" autocomplete="off" />{/snippet}
        </Field>
      {:else if form.clientAuth === 'private-key-jwt'}
        <Field label="Secret mit dem Schlüssel (PEM)" required error={errors.clientKey}>
          {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.clientKey} items={secretItems} {describedby} {invalid} />{/snippet}
        </Field>
        <Field label="Feld" optional hint="Standard value">
          {#snippet children({ id })}<Input {id} bind:value={form.clientKeyField} placeholder="privateKey" autocomplete="off" />{/snippet}
        </Field>
        <Field label="Schlüssel-ID (kid)" optional>
          {#snippet children({ id })}<Input {id} bind:value={form.kid} autocomplete="off" />{/snippet}
        </Field>
      {/if}
      <Field label="Resource (RFC 8707)" optional hint="Standard: URL des Servers">
        {#snippet children({ id })}<Input {id} bind:value={form.resource} autocomplete="off" />{/snippet}
      </Field>
    {:else}
      <Field label="Anmeldung bei Entra">
        {#snippet children({ id })}<Select {id} bind:value={form.entraCredential} items={[{ value: 'clientSecret', label: 'Client-Secret' }, { value: 'clientCertificate', label: 'Zertifikat (PEM)' }, { value: 'workloadIdentity', label: 'Workload Identity (AKS)' }, { value: 'federatedManagedIdentity', label: 'Managed Identity als Federated Credential' }]} />{/snippet}
      </Field>
      <Field label="Tenant-ID" required={form.entraCredential !== 'workloadIdentity'} optional={form.entraCredential === 'workloadIdentity'} error={errors.tenantId}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.tenantId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
      </Field>
      <Field label="Client-ID der App-Registrierung" required={form.entraCredential !== 'workloadIdentity'} optional={form.entraCredential === 'workloadIdentity'} error={errors.entraClientId}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.entraClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
      </Field>
      {#if !ambient}
        <Field label="Secret ({form.entraCredential === 'clientCertificate' ? 'Zertifikat + Schlüssel' : 'Client-Secret'})" required error={errors.entraSecret}>
          {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.entraSecret} items={secretItems} {describedby} {invalid} />{/snippet}
        </Field>
        <Field label="Authority" optional hint="Sovereign Clouds, nur https://host">
          {#snippet children({ id })}<Input {id} bind:value={form.authority} placeholder="https://login.microsoftonline.com" autocomplete="off" />{/snippet}
        </Field>
      {:else}
        {#if form.entraCredential === 'federatedManagedIdentity'}
          <Field label="Client-ID der Managed Identity" required error={errors.miClientId}>
            {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.miClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
          </Field>
        {/if}
        <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-xs text-warning-fg sm:col-span-2" data-testid="mcp-auth-ambient-hint">
          Nutzt die Identität des Gateways: nur mit <span class="font-mono">upstream.entra.ambient_identity: true</span> und einem Eintrag in <span class="font-mono">mcp.auth.token_targets</span> (Startkonfiguration).
        </p>
      {/if}
    {/if}
    <Field label="Scopes" optional={form.ccKind === 'generic'} required={form.ccKind === 'entra'} error={errors.scopes} hint={form.ccKind === 'entra' ? 'genau einer, z. B. api://<app>/.default' : 'je Zeile'} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.scopes} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false"></textarea>{/snippet}
    </Field>
    {@render targetsPanel()}
  {:else if form.method === 'entra-obo'}
    <p class="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-fg-muted sm:col-span-2" data-testid="mcp-auth-obo-hint">
      Je Nutzer: Das Entra-Token des Nutzers (Aussteller aus <span class="font-mono">auth.jwt.issuers</span>, <span class="font-mono">aud</span> = Gateway-App) wird per On-Behalf-Of gegen ein Token für die Scopes getauscht – nie weitergereicht. Scopes nur aus <span class="font-mono">mcp.auth.token_targets</span>; Aufrufe nur mit API-Key erhalten <span class="font-mono">obo_token_required</span>.
    </p>
    <Field label="Aussteller" required error={errors.oboIssuer} hint="Name aus auth.jwt.issuers (Profil entra)">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.oboIssuer} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="entra-prod" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Erlaubte Zielgruppen (aud)" optional hint="Standard: Client-ID und api://<Client-ID>">
      {#snippet children({ id })}<Input {id} bind:value={form.oboAudiences} placeholder="api://ai-gw" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Rückfall ohne Entra-Token" optional hint="Profil mit oauth2-user (gespeicherte Verbindung des Nutzers); leer = Fehler obo_token_required" class="sm:col-span-2">
      {#snippet children({ id })}<Input {id} bind:value={form.oboFallback} placeholder="graph-user" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Anmeldung der Gateway-App bei Entra">
      {#snippet children({ id })}<Select {id} bind:value={form.entraCredential} items={[{ value: 'clientSecret', label: 'Client-Secret' }, { value: 'clientCertificate', label: 'Zertifikat (PEM)' }, { value: 'workloadIdentity', label: 'Workload Identity (AKS)' }, { value: 'federatedManagedIdentity', label: 'Managed Identity als Federated Credential' }]} />{/snippet}
    </Field>
    <Field label="Tenant-ID" required={form.entraCredential !== 'workloadIdentity'} optional={form.entraCredential === 'workloadIdentity'} error={errors.tenantId}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.tenantId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
    <Field label="Client-ID der Gateway-App" required error={errors.entraClientId}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.entraClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
    {#if !ambient}
      <Field label="Secret ({form.entraCredential === 'clientCertificate' ? 'Zertifikat + Schlüssel' : 'Client-Secret'})" required error={errors.entraSecret}>
        {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.entraSecret} items={secretItems} {describedby} {invalid} />{/snippet}
      </Field>
      <Field label="Authority" optional hint="Sovereign Clouds, nur https://host">
        {#snippet children({ id })}<Input {id} bind:value={form.authority} placeholder="https://login.microsoftonline.com" autocomplete="off" />{/snippet}
      </Field>
    {:else}
      {#if form.entraCredential === 'federatedManagedIdentity'}
        <Field label="Client-ID der Managed Identity" required error={errors.miClientId}>
          {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.miClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
        </Field>
      {/if}
      <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-xs text-warning-fg sm:col-span-2" data-testid="mcp-auth-ambient-hint">
        Nutzt die Identität des Gateways als Client-Nachweis: nur mit <span class="font-mono">upstream.entra.ambient_identity: true</span>.
      </p>
    {/if}
    <Field label="Delegierte Scopes" required error={errors.scopes} hint="je Zeile, z. B. https://graph.microsoft.com/Mail.Read – alle aus mcp.auth.token_targets" class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.scopes} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false"></textarea>{/snippet}
    </Field>
    {@render targetsPanel()}
  {:else if form.method === 'entra-agent-id'}
    <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-xs text-warning-fg sm:col-span-2" data-testid="mcp-auth-agent-hint">
      Gateway als Agent-Host: SymphonAI hält das Credential des Agent Identity Blueprints und holt für die anmeldende Agent-Identität erst das Blueprint-Token (<span class="font-mono">fmi_path</span>), dann ein Token <em>als</em> Agent. Nur mit Freigabe des Blueprints in <span class="font-mono">mcp.auth.agent_blueprints</span> und Scopes aus <span class="font-mono">mcp.auth.token_targets</span> (Startkonfiguration).
    </p>
    <Field label="Modus">
      {#snippet children({ id })}<Select {id} bind:value={form.agentMode} items={[{ value: 'app', label: 'app – eigenes Token des Agenten (autonom)' }, { value: 'obo', label: 'obo – im Auftrag des Nutzers' }]} />{/snippet}
    </Field>
    <Field label="Aussteller" required error={errors.oboIssuer} hint="Name aus auth.jwt.issuers (Profil entra)">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.oboIssuer} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="entra-prod" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Agent-Identitäten (App-ID)" required error={errors.agents} hint="je Zeile; nur diese Agenten des Blueprints (Positivliste)" class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.agents} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false" placeholder="aaaa1111-2222-3333-4444-555566667777"></textarea>{/snippet}
    </Field>
    <Field label="Anmeldung des Blueprints bei Entra">
      {#snippet children({ id })}<Select {id} bind:value={form.entraCredential} items={[{ value: 'federatedManagedIdentity', label: 'Managed Identity als Federated Credential (empfohlen)' }, { value: 'clientCertificate', label: 'Zertifikat (PEM)' }, { value: 'clientSecret', label: 'Client-Secret (nur Test)' }, { value: 'workloadIdentity', label: 'Workload Identity (AKS)' }]} />{/snippet}
    </Field>
    <Field label="Tenant-ID" required={form.entraCredential !== 'workloadIdentity'} optional={form.entraCredential === 'workloadIdentity'} error={errors.tenantId}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.tenantId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
    <Field label="App-ID des Blueprints" required error={errors.entraClientId}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.entraClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
    {@render blueprintsPanel()}
    {#if !ambient}
      <Field label="Secret ({form.entraCredential === 'clientCertificate' ? 'Zertifikat + Schlüssel' : 'Client-Secret'})" required error={errors.entraSecret}>
        {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.entraSecret} items={secretItems} {describedby} {invalid} />{/snippet}
      </Field>
      <Field label="Authority" optional hint="Sovereign Clouds, nur https://host">
        {#snippet children({ id })}<Input {id} bind:value={form.authority} placeholder="https://login.microsoftonline.com" autocomplete="off" />{/snippet}
      </Field>
    {:else if form.entraCredential === 'federatedManagedIdentity'}
      <Field label="Client-ID der Managed Identity" required error={errors.miClientId} hint="nur mit upstream.entra.ambient_identity: true">
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.miClientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
      </Field>
    {/if}
    {#if form.agentMode === 'obo'}
      <Field label="Erlaubte Zielgruppen (aud)" optional hint="Standard: App-ID des Blueprints und api://<App-ID>" class="sm:col-span-2">
        {#snippet children({ id })}<Input {id} bind:value={form.oboAudiences} autocomplete="off" />{/snippet}
      </Field>
    {/if}
    <Field label={form.agentMode === 'app' ? 'Scope' : 'Delegierte Scopes'} required error={errors.scopes} hint={form.agentMode === 'app' ? 'genau einer, z. B. api://<app>/.default (App-Rechte des Agenten)' : 'je Zeile – alle aus mcp.auth.token_targets'} class="sm:col-span-2">
      {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.scopes} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false"></textarea>{/snippet}
    </Field>
    {@render targetsPanel()}
  {:else if form.method === 'oauth2-user'}
    <p class="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-fg-muted sm:col-span-2" data-testid="mcp-auth-user-hint">
      Je Nutzer: Jede Person verbindet sich einmal im Browser („Meine Verbindungen“, Authorization Code + PKCE). Das Gateway hält Access- und Refresh-Token verschlüsselt und erneuert sie selbst; ohne Verbindung erhält der Client <span class="font-mono">authorization_required</span> mit Verbinden-Link.
    </p>
    <Field label="Discovery">
      {#snippet children({ id })}<Select {id} bind:value={form.discovery} items={[{ value: 'mcp', label: 'am MCP-Server (RFC 9728)' }, { value: 'issuer', label: 'Issuer (RFC 8414 / OIDC)' }, { value: 'none', label: 'keine – Endpunkte angeben' }]} />{/snippet}
    </Field>
    <Field label="Issuer" required={form.discovery === 'issuer'} optional={form.discovery !== 'issuer'} error={errors.issuer} hint={form.discovery === 'none' ? 'für die iss-Prüfung (RFC 9207)' : undefined}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.issuer} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="https://auth.example.org" autocomplete="off" />{/snippet}
    </Field>
    {#if form.discovery === 'none'}
      <Field label="Authorization-Endpunkt" required error={errors.authorizationEndpoint}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.authorizationEndpoint} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="https://auth.example.org/authorize" autocomplete="off" />{/snippet}
      </Field>
      <Field label="Token-Endpunkt" required error={errors.tokenEndpoint}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.tokenEndpoint} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="https://auth.example.org/token" autocomplete="off" />{/snippet}
      </Field>
    {/if}
    <Field label="Revocation-Endpunkt" optional hint="RFC 7009; Standard aus der Discovery">
      {#snippet children({ id })}<Input {id} bind:value={form.revocationEndpoint} autocomplete="off" />{/snippet}
    </Field>
    <Field label="Client-Registrierung">
      {#snippet children({ id })}<Select {id} bind:value={form.registration} items={[{ value: 'static', label: 'vorab registriert (Client-ID)' }, { value: 'cimd', label: 'Client ID Metadata Document' }, { value: 'dcr', label: 'dynamisch (RFC 7591, nur mit Opt-in)' }]} />{/snippet}
    </Field>
    {#if policy}
      <p class="flex flex-wrap items-center gap-2 text-xs text-fg-muted sm:col-span-2" data-testid="mcp-auth-dcr">
        Dynamische Registrierung (<span class="font-mono">mcp.auth.allow_dynamic_registration</span>, nur YAML):
        {#if policy.allowDynamicRegistration}<Badge tone="success">erlaubt</Badge>{:else}<Badge tone={form.registration === 'dcr' ? 'warning' : 'outline'}>nicht erlaubt</Badge>{/if}
      </p>
    {/if}
    {#if form.registration === 'static'}
      <Field label="Client-ID" required error={errors.clientId}>
        {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.clientId} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
      </Field>
      <Field label="Client-Anmeldung">
        {#snippet children({ id })}<Select {id} bind:value={form.clientAuth} items={[{ value: 'client-secret', label: 'Client-Secret' }, { value: 'private-key-jwt', label: 'private_key_jwt (RS256/ES256)' }, { value: 'none', label: 'ohne (öffentlicher Client)' }]} />{/snippet}
      </Field>
      {#if form.clientAuth === 'client-secret'}
        <Field label="Secret mit dem Client-Secret" required error={errors.clientSecret}>
          {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.clientSecret} items={secretItems} {describedby} {invalid} />{/snippet}
        </Field>
        <Field label="Feld" optional hint="Standard value">
          {#snippet children({ id })}<Input {id} bind:value={form.clientSecretField} placeholder="clientSecret" autocomplete="off" />{/snippet}
        </Field>
      {:else if form.clientAuth === 'private-key-jwt'}
        <Field label="Secret mit dem Schlüssel (PEM)" required error={errors.clientKey}>
          {#snippet children({ id, describedby, invalid })}<Select {id} bind:value={form.clientKey} items={secretItems} {describedby} {invalid} />{/snippet}
        </Field>
        <Field label="Feld" optional hint="Standard value">
          {#snippet children({ id })}<Input {id} bind:value={form.clientKeyField} placeholder="privateKey" autocomplete="off" />{/snippet}
        </Field>
      {/if}
    {:else}
      <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-xs text-warning-fg sm:col-span-2" data-testid="mcp-auth-registration-hint">
        {form.registration === 'dcr' ? 'Dynamische Registrierung nur mit mcp.auth.allow_dynamic_registration: true (Startkonfiguration); das Ergebnis bleibt verschlüsselt im Gateway.' : 'Die Client-ID ist <public_base_url>/.well-known/aigw/mcp-client.json – nur, wenn der Authorization Server Client ID Metadata Documents unterstützt.'}
      </p>
    {/if}
    <Field label="Resource (RFC 8707)" optional hint="Standard: URL des Servers">
      {#snippet children({ id })}<Input {id} bind:value={form.resource} autocomplete="off" />{/snippet}
    </Field>
    <Field label="Refresh-Token">
      {#snippet children({ id })}<Select {id} value={form.refresh ? 'yes' : 'no'} onchange={(v: string) => (form.refresh = v === 'yes')} items={[{ value: 'yes', label: 'nutzen (offline_access, falls angeboten)' }, { value: 'no', label: 'nicht anfordern' }]} />{/snippet}
    </Field>
    <Field label="Scopes" optional hint="je Zeile; leer = aus der Challenge bzw. scopes_supported des Servers" class="sm:col-span-2">
      {#snippet children({ id })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.scopes} spellcheck="false" placeholder={'repo\nread:org'}></textarea>{/snippet}
    </Field>
  {:else if form.method === 'user-token'}
    <p class="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-fg-muted sm:col-span-2" data-testid="mcp-auth-user-token-hint">
      Je Nutzer: Jede Person hinterlegt ihr eigenes Token unter „Meine Verbindungen“. Admins können es weder setzen noch lesen.
    </p>
    <Field label="Hinweis für Nutzer" optional hint="z. B. wo das Token angelegt wird (Text oder Link)" class="sm:col-span-2">
      {#snippet children({ id })}<Input {id} bind:value={form.help} placeholder="Persönliches Zugriffstoken mit Leserechten anlegen: https://…" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Gültigkeit (Tage)" optional error={errors.expiresDays} hint="danach „abgelaufen“; leer = unbegrenzt">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.expiresDays} aria-describedby={describedby} aria-invalid={invalid || undefined} inputmode="numeric" autocomplete="off" />{/snippet}
    </Field>
  {:else if form.method === 'entra-managed-identity'}
    <Field label="Scope" required error={errors.scope} hint="muss in mcp.auth.token_targets für den Host des Servers stehen">
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={form.scope} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="api://11111111-2222-3333-4444-555555555555/.default" autocomplete="off" />{/snippet}
    </Field>
    {@render targetsPanel()}
    <Field label="Art">
      {#snippet children({ id })}<Select {id} bind:value={form.miKind} items={[{ value: 'managed', label: 'Managed Identity' }, { value: 'workload', label: 'Workload Identity (AKS)' }]} />{/snippet}
    </Field>
    <Field label="Client-ID (benutzerzugewiesen)" optional>
      {#snippet children({ id })}<Input {id} bind:value={form.identityClientId} autocomplete="off" />{/snippet}
    </Field>
    <p class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-xs text-warning-fg sm:col-span-2" data-testid="mcp-auth-ambient-hint">
      Nur mit <span class="font-mono">upstream.entra.ambient_identity: true</span>; Scopes nur aus <span class="font-mono">mcp.auth.token_targets</span> (Startkonfiguration, nicht über die UI änderbar).
    </p>
  {/if}

  {#if form.method}
    <Field label="Header" optional hint="Standard authorization">
      {#snippet children({ id })}<Input {id} bind:value={form.header} placeholder="authorization" autocomplete="off" />{/snippet}
    </Field>
    <Field label="Schema" optional>
      {#snippet children({ id })}<Select {id} bind:value={form.scheme} items={[{ value: '', label: 'Standard (Bearer bei authorization)' }, { value: 'Bearer', label: 'Bearer' }, { value: 'none', label: 'ohne (Token unverändert)' }]} />{/snippet}
    </Field>
    {#if named}
      <Field label="Zuordenbar an" optional hint="„team:name“, „organization:name“, „api-key:name“, „agent:aussteller/kennung“ je Zeile; leer = jedes Ziel im eigenen Bereich" error={errors.assignableTo} class="sm:col-span-2">
        {#snippet children({ id, describedby, invalid })}<textarea {id} class={[textarea, 'min-h-10 font-mono']} bind:value={form.assignableTo} aria-describedby={describedby} aria-invalid={invalid || undefined} spellcheck="false" placeholder={'team:platform\norganization:acme'}></textarea>{/snippet}
      </Field>
    {/if}
  {/if}
</div>
