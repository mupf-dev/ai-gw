<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Webhooks (AIGW-144): Ressourcen `Webhook` – URL, Ereignisauswahl, Signatur-Secret als Verweis auf ein Secret (der
  // Wert ist nie sichtbar), aktiv/inaktiv, „Test senden“. Webhooks aus der Startkonfiguration (events.webhooks)
  // erscheinen zusätzlich, nur lesbar. Wirkt ohne Neustart. Nur globaler admin schreibt.
  import { DropdownMenu } from 'bits-ui';
  import { listAll, listPage } from '../lib/api/client';
  import { NAME_HINT, NAME_RE, secrets, type Secret } from '../lib/api/resources';
  import { webhooks, type Webhook } from '../lib/api/runtime';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../lib/admin/ConfirmDialog.svelte';
  import { formErrorOf, handleError, Loader, splitList } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import { Paged } from '../lib/admin/paged.svelte';
  import { canWrite } from '../lib/rbac.svelte';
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
  import { btn, cx, menuItem, menuSeparator, popover } from '../lib/ui/styles';

  const list = new Paged<Webhook>((q, l, c) => listPage(webhooks.path, q, l, c));
  const cfg = new Loader(() => webhooks.config());
  const writable = $derived(canWrite({ kind: 'global' }));

  let secretList = $state<Secret[]>([]);
  let dlgOpen = $state(false);
  let editName = $state<string | null>(null);
  let etag = $state<string | null>(null);
  const empty = () => ({ name: '', url: '', events: [] as string[], extra: '', secret: '', field: '', enabled: 'true', timeoutMs: '', maxAttempts: '', description: '' });
  let f = $state(empty());
  let busy = $state(false);
  let formError = $state<string | null>(null);
  let errors = $state<Record<string, string>>({});
  const known = $derived(cfg.data?.knownEvents ?? []);

  async function openForm(name: string | null) {
    editName = name;
    formError = null;
    errors = {};
    etag = null;
    f = empty();
    dlgOpen = true;
    try {
      secretList = await listAll<Secret>(secrets.path);
    } catch {
      secretList = [];
    }
    if (name) {
      try {
        const r = await webhooks.get(name);
        etag = r.etag;
        const s = r.data.spec;
        const ev = s.events ?? [];
        f = {
          name,
          url: s.url,
          events: ev.filter((e) => known.includes(e)),
          extra: ev.filter((e) => !known.includes(e)).join('\n'),
          secret: s.secret?.secret ?? '',
          field: s.secret?.field ?? '',
          enabled: s.enabled === false ? 'false' : 'true',
          timeoutMs: s.timeoutMs ? String(s.timeoutMs) : '',
          maxAttempts: s.maxAttempts ? String(s.maxAttempts) : '',
          description: s.description ?? '',
        };
      } catch (e) {
        handleError(e, { action: 'Webhook laden' });
        dlgOpen = false;
      }
    }
  }

  function toggle(ev: string, on: boolean) {
    f.events = on ? [...new Set([...f.events, ev])] : f.events.filter((x) => x !== ev);
  }

  async function submit() {
    const e: Record<string, string> = {};
    if (!editName && !NAME_RE.test(f.name)) e.name = 'Ungültiger Name: a-z, 0-9, „-“, „.“, „_“, beginnt alphanumerisch.';
    if (!/^https?:\/\/\S+$/.test(f.url.trim())) e.url = 'URL mit http(s):// angeben.';
    const num = (v: string) => (v.trim() ? Number(v) : null);
    if (f.timeoutMs.trim() && !(Number(f.timeoutMs) >= 100 && Number(f.timeoutMs) <= 60000)) e.timeoutMs = '100–60000 ms';
    if (f.maxAttempts.trim() && !(Number(f.maxAttempts) >= 1 && Number(f.maxAttempts) <= 20)) e.maxAttempts = '1–20';
    errors = e;
    formError = null;
    if (Object.keys(e).length) return;
    busy = true;
    const input = {
      metadata: { name: editName ?? f.name },
      spec: {
        url: f.url.trim(),
        events: [...f.events, ...splitList(f.extra)],
        secret: f.secret ? { secret: f.secret, ...(f.field.trim() ? { field: f.field.trim() } : {}) } : null,
        enabled: f.enabled === 'true',
        timeoutMs: num(f.timeoutMs),
        maxAttempts: num(f.maxAttempts),
        description: f.description.trim() || null,
      },
    };
    try {
      if (editName) await webhooks.update(editName, input, etag);
      else await webhooks.create(input);
      dlgOpen = false;
      toast('success', 'Webhook gespeichert', `${input.metadata.name} – wirkt ohne Neustart`);
      void list.reload();
    } catch (err) {
      handleError(err, { action: 'Webhook speichern', form: (m) => (formError = m), reload: () => editName && openForm(editName) });
    } finally {
      busy = false;
    }
  }

  async function sendTest(name: string) {
    try {
      const r = await webhooks.test(name);
      if (r.ok) toast('success', 'Testereignis zugestellt', `${name}: Status ${r.status ?? '–'}${r.signed ? ', signiert' : ', unsigniert'} (${r.durationMs} ms)`);
      else toast('danger', 'Testereignis fehlgeschlagen', `${name}: ${r.error ?? `Status ${r.status}`}`);
    } catch (e) {
      handleError(e, { action: 'Test senden' });
    }
  }

  let del = $state<string | null>(null);
  let delOpen = $state(false);
  async function runDelete(): Promise<string | null> {
    if (!del) return null;
    try {
      const { etag: tag } = await webhooks.get(del);
      await webhooks.remove(del, tag);
      toast('success', 'Webhook gelöscht', del);
      void list.reload();
      return null;
    } catch (e) {
      return formErrorOf(e, 'Webhook löschen', () => void list.reload());
    }
  }

  const events = (ev: string[] | undefined) => (ev && ev.length ? ev : ['alle']);
  const columns: Column<Webhook>[] = [
    { id: 'name', label: 'Name', cell: nameCell },
    { id: 'events', label: 'Ereignisse', cell: eventsCell },
    { id: 'secret', label: 'Signatur', cell: secretCell, from: 'md' },
    { id: 'actions', label: 'Aktionen', cell: actionsCell, srOnlyLabel: true, align: 'right', class: 'w-10' },
  ];
</script>

{#snippet nameCell(w: Webhook)}
  <span class="flex items-center gap-2 font-mono text-sm font-medium">{w.metadata.name}{#if w.spec.enabled === false}<Badge tone="outline">inaktiv</Badge>{/if}</span>
  <span class="block truncate font-mono text-xs text-fg-muted">{w.spec.url}</span>
{/snippet}
{#snippet eventsCell(w: Webhook)}<span class="flex flex-wrap gap-1">{#each events(w.spec.events) as x (x)}<Badge mono tone="outline">{x}</Badge>{/each}</span>{/snippet}
{#snippet secretCell(w: Webhook)}
  {#if w.spec.secret}<span class="flex items-center gap-1 text-sm"><Icon name="lock" size={12} /><span class="font-mono">{w.spec.secret.secret}</span></span>{:else}<span class="text-sm text-fg-muted">unsigniert</span>{/if}
{/snippet}
{#snippet actionsCell(w: Webhook)}
  {#if writable}
    <DropdownMenu.Root>
      <DropdownMenu.Trigger class={btn('ghost', 'icon-sm')} aria-label="Aktionen für {w.metadata.name}"><Icon name="more" /></DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content class={cx(popover, 'w-44')} align="end" sideOffset={4}>
          <DropdownMenu.Item class={menuItem} onSelect={() => void sendTest(w.metadata.name)}><Icon name="zap" size={14} /> Test senden</DropdownMenu.Item>
          <DropdownMenu.Item class={menuItem} onSelect={() => openForm(w.metadata.name)}><Icon name="pencil" size={14} /> Bearbeiten</DropdownMenu.Item>
          <DropdownMenu.Separator class={menuSeparator} />
          <DropdownMenu.Item
            class={cx(menuItem, 'text-danger-fg [&_svg]:text-danger-fg')}
            onSelect={() => {
              del = w.metadata.name;
              delOpen = true;
            }}><Icon name="trash" size={14} /> Löschen …</DropdownMenu.Item
          >
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  {/if}
{/snippet}

<PageHeader title="Webhooks" description="Ereignis-Webhooks (Budget, Tools, Lauf-Kontrolle, Freigaben) mit HMAC-Signatur über ein Secret. Wirkt ohne Neustart.">
  {#snippet actions()}
    {#if writable}<Button variant="primary" icon="plus" onclick={() => openForm(null)} data-testid="create-webhook">Webhook anlegen</Button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <Card flush>
    <AsyncState loader={list}>
      {#snippet children(rows)}
        <DataTable {rows} {columns} server={list} key={(w) => w.metadata.name} caption="Webhooks" search={() => ''} searchPlaceholder="Name …" testid="webhooks-table">
          {#snippet empty()}<EmptyState icon="bell" title="Noch keine Webhooks" text="Webhooks melden z. B. Freigabeanträge an Teams/Jira oder Budget-Warnungen an ein Ticketsystem." />{/snippet}
        </DataTable>
      {/snippet}
    </AsyncState>
  </Card>

  <Card title="Aus Konfigurationsdatei" description="events.webhooks der Startkonfiguration – nur lesbar, Änderung per YAML und Neustart." testid="config-webhooks">
    <AsyncState loader={cfg}>
      {#snippet children(c)}
        {#if c.webhooks.length}
          <ul class="divide-y divide-line">
            {#each c.webhooks as w (w.name)}
              <li class="flex flex-wrap items-center gap-2 py-2">
                <span class="font-mono text-sm font-medium">{w.name}</span>
                <Badge tone="outline" icon="lock">aus Konfigurationsdatei, nur lesbar</Badge>
                <span class="min-w-0 flex-1 truncate font-mono text-xs text-fg-muted">{w.url}</span>
                <span class="flex flex-wrap gap-1">{#each events(w.events) as x (x)}<Badge mono tone="outline">{x}</Badge>{/each}</span>
                <span class="text-xs text-fg-muted">{w.secretSource ? `Signatur: ${w.secretSource}` : 'unsigniert'}</span>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="text-sm text-fg-muted">Keine Webhooks in der Startkonfiguration.</p>
        {/if}
      {/snippet}
    </AsyncState>
  </Card>
</div>

<FormDialog bind:open={dlgOpen} title={editName ? `Webhook „${editName}“` : 'Webhook anlegen'} size="lg" {busy} error={formError} submitLabel={editName ? 'Speichern' : 'Anlegen'} onsubmit={submit} testid="webhook-form">
  {#if !editName}
    <Field label="Name" required hint={NAME_HINT} error={errors.name}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={f.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="ops-teams" />{/snippet}
    </Field>
  {/if}
  <Field label="URL" required hint="SSRF-Schutz wie bei Deployments (admin.allow_*_upstreams)" error={errors.url} class={editName ? 'sm:col-span-2' : ''}>
    {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={f.url} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="https://hooks.example.org/aigw" />{/snippet}
  </Field>
  <fieldset class="flex flex-col gap-1 sm:col-span-2">
    <legend class="mb-1 text-sm font-medium text-fg">Ereignisse <span class="text-xs font-normal text-fg-subtle">(keine Auswahl = alle)</span></legend>
    <div class="grid gap-1 sm:grid-cols-2">
      {#each known as ev (ev)}
        <label class="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.events.includes(ev)} onchange={(e) => toggle(ev, e.currentTarget.checked)} /><span class="font-mono">{ev}</span></label>
      {/each}
    </div>
  </fieldset>
  <Field label="Weitere Muster" optional hint="z. B. budget.* oder *; durch Komma/Zeile getrennt" class="sm:col-span-2">
    {#snippet children({ id, describedby })}<Input {id} bind:value={f.extra} aria-describedby={describedby} autocomplete="off" />{/snippet}
  </Field>
  <Field label="Signatur-Secret" optional hint="Verweis auf ein Secret (HMAC, x-aigw-signature); der Wert bleibt verborgen">
    {#snippet children({ id })}<Select {id} bind:value={f.secret} items={[{ value: '', label: 'ohne (unsigniert)' }, ...secretList.map((s) => ({ value: s.metadata.name, label: s.metadata.name, hint: s.spec.fields.join(', ') }))]} />{/snippet}
  </Field>
  <Field label="Feld" optional hint="Standard: value">
    {#snippet children({ id })}<Input {id} bind:value={f.field} autocomplete="off" placeholder="value" disabled={!f.secret} />{/snippet}
  </Field>
  <Field label="Aktiv">
    {#snippet children({ id })}<Select {id} bind:value={f.enabled} items={[{ value: 'true', label: 'aktiv' }, { value: 'false', label: 'inaktiv' }]} />{/snippet}
  </Field>
  <Field label="Zeitlimit je Versuch (ms)" optional hint="Standard 5000" error={errors.timeoutMs}>
    {#snippet children({ id })}<Input {id} bind:value={f.timeoutMs} inputmode="numeric" autocomplete="off" />{/snippet}
  </Field>
  <Field label="Versuche" optional hint="Standard 6" error={errors.maxAttempts}>
    {#snippet children({ id })}<Input {id} bind:value={f.maxAttempts} inputmode="numeric" autocomplete="off" />{/snippet}
  </Field>
  <Field label="Beschreibung" optional>
    {#snippet children({ id })}<Input {id} bind:value={f.description} autocomplete="off" />{/snippet}
  </Field>
</FormDialog>

<ConfirmDialog bind:open={delOpen} title="Webhook löschen?" confirmLabel="Löschen" onconfirm={runDelete}>
  <p>„<span class="font-mono text-fg">{del}</span>“ wird gelöscht. Das verwendete Secret bleibt bestehen.</p>
</ConfirmDialog>
