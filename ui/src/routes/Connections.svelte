<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // „Meine Verbindungen“ (AIGW-155, Konzept 20 §7.1/§14, E42): eigene Anmeldungen bei MCP-Servern mit den Verfahren
  // oauth2-user (Verbinden im Browser, Authorization Code + PKCE) und user-token (eigenes Token hinterlegen). Tokens
  // sind nie lesbar; „Trennen“ widerruft beim Authorization Server und löscht. Auch für Self-Service-Nutzer ohne Rolle.
  import { CONNECTION_STATE, deleteMyConnection, myConnections, putMyToken, type MyConnection } from '../lib/api/resources';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../lib/admin/ConfirmDialog.svelte';
  import { formErrorOf, handleError, Loader } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import { route } from '../lib/router.svelte';
  import { toast } from '../lib/toast.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import Button from '../lib/ui/Button.svelte';
  import EmptyState from '../lib/ui/EmptyState.svelte';
  import Field from '../lib/ui/Field.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Input from '../lib/ui/Input.svelte';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import { btn, card, cx } from '../lib/ui/styles';

  const list = new Loader(() => myConnections());

  /** Rückmeldungen des Verbinden-Flows (`?connected=`, `?connect_error=`, `?token=`). */
  const ERRORS: Record<string, string> = {
    state: 'Der Vorgang ist abgelaufen oder gehört zu einem anderen Browser – bitte erneut verbinden.',
    user_mismatch: 'Der Vorgang wurde für einen anderen Nutzer gestartet. Bitte als derselbe Nutzer erneut verbinden.',
    session: 'Nicht angemeldet – bitte anmelden und erneut verbinden.',
    access_denied: 'Die Anmeldung wurde beim Anbieter abgelehnt.',
    iss_mismatch: 'Die Antwort stammt nicht vom erwarteten Authorization Server (iss).',
    iss_missing: 'Die Antwort des Authorization Servers ist unvollständig (iss fehlt).',
    token: 'Der Anbieter hat den Code nicht eingetauscht.',
    pkce_unsupported: 'Der Authorization Server unterstützt kein PKCE (S256) – Verbinden nicht möglich.',
    discovery_failed: 'Der Authorization Server des MCP-Servers wurde nicht gefunden (Discovery).',
    profile_changed: 'Die Anmeldung des Servers wurde während des Verbindens geändert – bitte erneut verbinden.',
    unknown_profile: 'Dieser Server bietet keine Anmeldung je Nutzer an.',
  };
  const params = $derived(new URLSearchParams(route.search));
  let notice = $state<{ kind: 'success' | 'danger'; text: string } | null>(null);
  let handled = '';
  $effect(() => {
    const key = route.search;
    if (!key || key === handled) return;
    handled = key;
    const server = params.get('server') ?? '';
    if (params.has('connected')) {
      notice = { kind: 'success', text: `Verbunden mit ${server}.` };
      toast('success', 'Verbunden', server);
    } else if (params.has('connect_error')) {
      const code = params.get('connect_error') ?? '';
      notice = { kind: 'danger', text: `${ERRORS[code] ?? 'Verbinden fehlgeschlagen.'} (${code})` };
    } else if (params.has('token')) {
      openToken({ server, profile: params.get('token') ?? 'default' });
    }
  });

  const when = (s?: string | null) => (s ? new Date(s).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' }) : '–');
  const label = (c: MyConnection) => (c.profile === 'default' ? c.server : `${c.server} · ${c.profile}`);

  // ------------------------------------------------------------ Token hinterlegen (user-token)
  let tokOpen = $state(false);
  let tokFor = $state<{ server: string; profile: string; help?: string | null }>({ server: '', profile: 'default' });
  let tokValue = $state('');
  let tokBusy = $state(false);
  let tokError = $state<string | null>(null);
  let tokErr = $state<Record<string, string>>({});
  function openToken(c: { server: string; profile: string; help?: string | null }) {
    const item = list.data?.items.find((i) => i.server === c.server && i.profile === c.profile);
    tokFor = { ...c, help: c.help ?? item?.help };
    tokValue = '';
    tokError = null;
    tokErr = {};
    tokOpen = true;
  }
  async function saveToken() {
    tokErr = tokValue.trim() ? {} : { token: 'Token angeben.' };
    if (tokErr.token) return;
    tokBusy = true;
    try {
      await putMyToken(tokFor.server, tokFor.profile, tokValue.trim());
      tokValue = '';
      tokOpen = false;
      toast('success', 'Token gespeichert', `${tokFor.server} – verschlüsselt im Gateway`);
      await list.reload();
    } catch (e) {
      tokError = formErrorOf(e, 'Token speichern');
    } finally {
      tokBusy = false;
    }
  }

  // ------------------------------------------------------------ Trennen
  let delOpen = $state(false);
  let delFor = $state<MyConnection | null>(null);
  async function disconnect() {
    if (!delFor) return;
    try {
      await deleteMyConnection(delFor.server, delFor.profile);
      toast('success', 'Getrennt', label(delFor));
      delOpen = false;
      await list.reload();
    } catch (e) {
      handleError(e, { action: 'Trennen' });
    }
  }
</script>

<PageHeader title="Meine Verbindungen" description="Eigene Anmeldungen bei MCP-Servern. Tokens liegen verschlüsselt im Gateway und sind nie lesbar – auch nicht für Admins." />

{#if notice}
  <div
    class={cx('mb-4 flex items-start gap-2 rounded-md border px-3 py-2 text-sm', notice.kind === 'success' ? 'border-success-fg/30 bg-success-bg text-success-fg' : 'border-danger-fg/30 bg-danger-bg text-danger-fg')}
    role={notice.kind === 'danger' ? 'alert' : 'status'}
    data-testid="connections-notice"
  >
    <Icon name={notice.kind === 'success' ? 'check-circle' : 'alert'} size={16} />
    <span class="flex-1">{notice.text}</span>
    <button type="button" class="text-xs underline" onclick={() => (notice = null)}>Schließen</button>
  </div>
{/if}

<AsyncState loader={list}>
  {#snippet children(data)}
    {#if !data.items.length}
      <EmptyState icon="user" title="Keine MCP-Server mit Anmeldung je Nutzer" text="Sobald ein für Sie freigegebener MCP-Server eine persönliche Anmeldung braucht (OAuth oder eigenes Token), erscheint er hier." />
    {:else}
      <ul class="grid gap-4 md:grid-cols-2" data-testid="connections-list">
        {#each data.items as c (c.server + '/' + c.profile)}
          {@const st = CONNECTION_STATE[c.status]}
          <li class={cx(card, 'flex flex-col gap-3 p-4')} data-testid="connection-card" data-server={c.server} data-profile={c.profile}>
            <div class="flex items-start gap-3">
              <div class="grid size-9 shrink-0 place-items-center rounded-md border border-line bg-surface-2 text-fg-muted"><Icon name="network" size={16} /></div>
              <div class="min-w-0 flex-1">
                <p class="truncate font-medium text-fg">{label(c)}</p>
                <p class="text-xs text-fg-muted">{c.method === 'oauth2-user' ? 'Anmeldung per OAuth im Browser' : 'Eigenes Token (z. B. persönlicher Zugriffsschlüssel)'}</p>
              </div>
              <Badge tone={st.tone} dot>{st.label}</Badge>
            </div>
            {#if c.help && c.method === 'user-token'}
              <p class="rounded-md bg-surface-2 px-3 py-2 text-xs text-fg-muted">{c.help}</p>
            {/if}
            {#if c.status !== 'not-connected'}
              <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                {#if c.issuer}<dt class="text-fg-subtle">Anbieter</dt><dd class="truncate font-mono text-fg-muted">{c.issuer}</dd>{/if}
                {#if c.scopes}<dt class="text-fg-subtle">Berechtigungen</dt><dd class="font-mono text-fg-muted">{c.scopes}</dd>{/if}
                <dt class="text-fg-subtle">Verbunden seit</dt><dd class="text-fg-muted">{when(c.connectedAt)}</dd>
                <dt class="text-fg-subtle">Zuletzt genutzt</dt><dd class="text-fg-muted">{when(c.lastUsedAt)}</dd>
                {#if c.accessExpiresAt}<dt class="text-fg-subtle">{c.method === 'oauth2-user' ? 'Token erneuert bis' : 'Gültig bis'}</dt><dd class="text-fg-muted">{when(c.accessExpiresAt)}</dd>{/if}
              </dl>
            {/if}
            <div class="mt-auto flex flex-wrap gap-2">
              {#if c.method === 'oauth2-user'}
                <!-- Ganze Seite: Weiterleitung zum Anbieter (kein Router-Link). -->
                <a class={btn('primary', 'sm')} href={c.connectUrl} target="_self" data-testid="connection-connect">
                  <Icon name="external" size={14} />{c.status === 'connected' ? 'Neu verbinden' : `Mit ${c.server} verbinden`}
                </a>
              {:else}
                <Button variant="primary" size="sm" icon="key" onclick={() => openToken(c)} data-testid="connection-token">{c.status === 'connected' ? 'Token ersetzen' : 'Token hinterlegen'}</Button>
              {/if}
              {#if c.status !== 'not-connected'}
                <Button
                  size="sm"
                  icon="x-circle"
                  onclick={() => {
                    delFor = c;
                    delOpen = true;
                  }}
                  data-testid="connection-disconnect">Trennen</Button
                >
              {/if}
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  {/snippet}
</AsyncState>

<FormDialog bind:open={tokOpen} title="Token hinterlegen – {tokFor.server}" description="Das Token geht direkt an die Steuerebene, wird verschlüsselt gespeichert und ist danach nicht mehr lesbar." busy={tokBusy} error={tokError} onsubmit={saveToken} submitLabel="Speichern" testid="connection-token-form">
  {#if tokFor.help}<p class="rounded-md bg-surface-2 px-3 py-2 text-xs text-fg-muted">{tokFor.help}</p>{/if}
  <Field label="Token" required error={tokErr.token}>
    {#snippet children({ id, describedby, invalid })}<Input {id} type="password" bind:value={tokValue} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" spellcheck={false} />{/snippet}
  </Field>
</FormDialog>

<ConfirmDialog bind:open={delOpen} title="Verbindung trennen?" confirmLabel="Trennen" icon="x-circle" onconfirm={disconnect} testid="connection-disconnect-confirm">
  {#if delFor}
    Die Verbindung zu <strong>{label(delFor)}</strong> wird beim Anbieter widerrufen (falls möglich) und gelöscht. Werkzeuge dieses Servers sind danach erst nach erneutem Verbinden nutzbar.
  {/if}
</ConfirmDialog>
