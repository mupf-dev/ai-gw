<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Egress (AIGW-144): Ressourcen EgressPolicy – zusätzliche Allow-/Denylisten des Egress-Proxys je Ebene (global,
  // Organisation, Team, API-Key). Sie wirken zusätzlich zu egress.allow/deny/teams/keys aus der Startkonfiguration;
  // eine Sperre aus irgendeiner Quelle gewinnt immer. Änderungen wirken ohne Neustart. Rechte: global nur admin,
  // Organisation auch org-admin, Team auch team-admin (der Server prüft).
  import { DropdownMenu } from 'bits-ui';
  import { listPage } from '../lib/api/client';
  import { NAME_HINT, NAME_RE } from '../lib/api/resources';
  import { egressPolicies, type EgressPolicy } from '../lib/api/runtime';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../lib/admin/ConfirmDialog.svelte';
  import { formErrorOf, handleError, splitList } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import { Paged } from '../lib/admin/paged.svelte';
  import { canWriteSomething } from '../lib/rbac.svelte';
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
  import { btn, cx, menuItem, menuSeparator, popover, textarea } from '../lib/ui/styles';

  const list = new Paged<EgressPolicy>((q, l, c) => listPage(egressPolicies.path, q, l, c));
  const writable = $derived(canWriteSomething());
  const LEVELS = [
    { value: 'global', label: 'Global (alle Keys)' },
    { value: 'organization', label: 'Organisation' },
    { value: 'team', label: 'Team' },
    { value: 'api-key', label: 'API-Key' },
  ];
  const levelLabel = (l: string) => LEVELS.find((x) => x.value === l)?.label ?? l;

  let dlgOpen = $state(false);
  let editName = $state<string | null>(null);
  let etag = $state<string | null>(null);
  let f = $state({ name: '', level: 'team', target: '', allow: '', deny: '', enabled: 'true', description: '' });
  let busy = $state(false);
  let formError = $state<string | null>(null);
  let errors = $state<Record<string, string>>({});

  async function openForm(name: string | null) {
    editName = name;
    formError = null;
    errors = {};
    etag = null;
    f = { name: '', level: 'team', target: '', allow: '', deny: '', enabled: 'true', description: '' };
    dlgOpen = true;
    if (name) {
      try {
        const r = await egressPolicies.get(name);
        etag = r.etag;
        const s = r.data.spec;
        f = { name, level: s.scope.level, target: s.scope.target ?? '', allow: (s.allow ?? []).join('\n'), deny: (s.deny ?? []).join('\n'), enabled: s.enabled === false ? 'false' : 'true', description: s.description ?? '' };
      } catch (e) {
        handleError(e, { action: 'Egress-Regel laden' });
        dlgOpen = false;
      }
    }
  }

  const PATTERN = /^[A-Za-z0-9.\-_:*]{1,253}$/;
  async function submit() {
    const e: Record<string, string> = {};
    if (!editName && !NAME_RE.test(f.name)) e.name = 'Ungültiger Name: a-z, 0-9, „-“, „.“, „_“, beginnt alphanumerisch.';
    if (f.level !== 'global' && !f.target.trim()) e.target = 'Ziel angeben (Name).';
    const allow = splitList(f.allow);
    const deny = splitList(f.deny);
    if ([...allow, ...deny].some((p) => !PATTERN.test(p))) e.lists = 'Muster: Buchstaben, Ziffern, . - _ : * (z. B. *.github.com).';
    errors = e;
    formError = null;
    if (Object.keys(e).length) return;
    busy = true;
    const input = {
      metadata: { name: editName ?? f.name },
      spec: {
        scope: f.level === 'global' ? { level: 'global' as const } : { level: f.level as 'team', target: f.target.trim() },
        allow,
        deny,
        enabled: f.enabled === 'true',
        description: f.description.trim() || null,
      },
    };
    try {
      if (editName) await egressPolicies.update(editName, input, etag);
      else await egressPolicies.create(input);
      dlgOpen = false;
      toast('success', 'Egress-Regel gespeichert', `${input.metadata.name} – wirkt ohne Neustart`);
      void list.reload();
    } catch (err) {
      handleError(err, { action: 'Egress-Regel speichern', form: (m) => (formError = m), reload: () => editName && openForm(editName) });
    } finally {
      busy = false;
    }
  }

  let del = $state<string | null>(null);
  let delOpen = $state(false);
  async function runDelete(): Promise<string | null> {
    if (!del) return null;
    try {
      const { etag: tag } = await egressPolicies.get(del);
      await egressPolicies.remove(del, tag);
      toast('success', 'Egress-Regel gelöscht', del);
      void list.reload();
      return null;
    } catch (e) {
      return formErrorOf(e, 'Egress-Regel löschen', () => void list.reload());
    }
  }

  const columns: Column<EgressPolicy>[] = [
    { id: 'name', label: 'Name', cell: nameCell },
    { id: 'scope', label: 'Ebene', cell: scopeCell },
    { id: 'allow', label: 'Erlaubt', cell: allowCell },
    { id: 'deny', label: 'Gesperrt', cell: denyCell },
    { id: 'actions', label: 'Aktionen', cell: actionsCell, srOnlyLabel: true, align: 'right', class: 'w-10' },
  ];
</script>

{#snippet nameCell(p: EgressPolicy)}
  <span class="flex items-center gap-2 font-mono text-sm font-medium">{p.metadata.name}{#if p.spec.enabled === false}<Badge tone="outline">inaktiv</Badge>{/if}</span>
  {#if p.spec.description}<span class="block text-xs text-fg-muted">{p.spec.description}</span>{/if}
{/snippet}
{#snippet scopeCell(p: EgressPolicy)}<span class="text-sm">{levelLabel(p.spec.scope.level)}{#if p.spec.scope.target}<span class="font-mono text-fg-muted"> {p.spec.scope.target}</span>{/if}</span>{/snippet}
{#snippet allowCell(p: EgressPolicy)}<span class="flex flex-wrap gap-1">{#each p.spec.allow ?? [] as x (x)}<Badge mono tone="success">{x}</Badge>{/each}</span>{/snippet}
{#snippet denyCell(p: EgressPolicy)}<span class="flex flex-wrap gap-1">{#each p.spec.deny ?? [] as x (x)}<Badge mono tone="danger">{x}</Badge>{/each}</span>{/snippet}
{#snippet actionsCell(p: EgressPolicy)}
  {#if writable}
    <DropdownMenu.Root>
      <DropdownMenu.Trigger class={btn('ghost', 'icon-sm')} aria-label="Aktionen für {p.metadata.name}"><Icon name="more" /></DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content class={cx(popover, 'w-44')} align="end" sideOffset={4}>
          <DropdownMenu.Item class={menuItem} onSelect={() => openForm(p.metadata.name)}><Icon name="pencil" size={14} /> Bearbeiten</DropdownMenu.Item>
          <DropdownMenu.Separator class={menuSeparator} />
          <DropdownMenu.Item
            class={cx(menuItem, 'text-danger-fg [&_svg]:text-danger-fg')}
            onSelect={() => {
              del = p.metadata.name;
              delOpen = true;
            }}><Icon name="trash" size={14} /> Löschen …</DropdownMenu.Item
          >
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  {/if}
{/snippet}

<PageHeader title="Egress" description="Zusätzliche Allow-/Denylisten des Egress-Proxys je Ebene. Sie ergänzen die Startkonfiguration (egress.allow/deny/teams/keys); eine Sperre gewinnt immer. Wirkt ohne Neustart.">
  {#snippet actions()}
    {#if writable}<Button variant="primary" icon="plus" onclick={() => openForm(null)} data-testid="create-egress">Regel anlegen</Button>{/if}
  {/snippet}
</PageHeader>

<Card flush>
  <AsyncState loader={list}>
    {#snippet children(rows)}
      <DataTable {rows} {columns} server={list} key={(p) => p.metadata.name} caption="Egress-Regeln" search={() => ''} searchPlaceholder="Name …" testid="egress-table">
        {#snippet empty()}<EmptyState icon="external" title="Noch keine Egress-Regeln" text="Ohne Regeln gelten nur die Listen der Startkonfiguration (Standard: alles gesperrt)." />{/snippet}
      </DataTable>
    {/snippet}
  </AsyncState>
</Card>

<FormDialog bind:open={dlgOpen} title={editName ? `Egress-Regel „${editName}“` : 'Egress-Regel anlegen'} {busy} error={formError} submitLabel={editName ? 'Speichern' : 'Anlegen'} onsubmit={submit} testid="egress-form">
  {#if !editName}
    <Field label="Name" required hint={NAME_HINT} error={errors.name}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={f.name} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" placeholder="dev-pypi" />{/snippet}
    </Field>
  {/if}
  <Field label="Ebene" required>
    {#snippet children({ id })}<Select {id} bind:value={f.level} items={LEVELS} />{/snippet}
  </Field>
  {#if f.level !== 'global'}
    <Field label="Ziel" required hint="Name der Organisation, des Teams bzw. API-Keys" error={errors.target}>
      {#snippet children({ id, describedby, invalid })}<Input {id} bind:value={f.target} aria-describedby={describedby} aria-invalid={invalid || undefined} autocomplete="off" />{/snippet}
    </Field>
  {/if}
  <Field label="Aktiv">
    {#snippet children({ id })}<Select {id} bind:value={f.enabled} items={[{ value: 'true', label: 'aktiv' }, { value: 'false', label: 'inaktiv' }]} />{/snippet}
  </Field>
  <Field label="Erlaubte Ziele" hint="Glob je Zeile, z. B. pypi.org oder *.github.com" error={errors.lists} class="sm:col-span-2">
    {#snippet children({ id, describedby })}<textarea {id} class={[textarea, 'min-h-24 font-mono text-sm']} bind:value={f.allow} aria-describedby={describedby}></textarea>{/snippet}
  </Field>
  <Field label="Gesperrte Ziele" hint="Gewinnen gegen jede Freigabe (auch aus YAML)" class="sm:col-span-2">
    {#snippet children({ id, describedby })}<textarea {id} class={[textarea, 'min-h-20 font-mono text-sm']} bind:value={f.deny} aria-describedby={describedby}></textarea>{/snippet}
  </Field>
  <Field label="Beschreibung" optional class="sm:col-span-2">
    {#snippet children({ id })}<Input {id} bind:value={f.description} autocomplete="off" />{/snippet}
  </Field>
</FormDialog>

<ConfirmDialog bind:open={delOpen} title="Egress-Regel löschen?" confirmLabel="Löschen" onconfirm={runDelete}>
  <p>„<span class="font-mono text-fg">{del}</span>“ wird gelöscht; die Listen der Startkonfiguration bleiben.</p>
</ConfirmDialog>
