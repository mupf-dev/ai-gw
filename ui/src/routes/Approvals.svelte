<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Freigaben (AIGW-132/136): Anträge für Tool-Aufrufe, die eine Regel der Lauf-Kontrolle nur mit menschlicher Freigabe
  // erlaubt (require-approval, tainted + write). Offene Anträge mit Lauf, Agent, Auslöser, Tool, lesbaren Argumenten
  // und SHA-256 der kanonischen Argumente (RFC 8785), Ablauf; freigeben/ablehnen mit Kommentar. Erledigte filterbar.
  // Vier-Augen-Prinzip prüft der Server (canDecide/decideHint, sonst 403); ruft der Agent nach der Freigabe mit
  // identischen Argumenten erneut auf, wird genau einmal ausgeführt.
  import { Tabs } from 'bits-ui';
  import { listPage } from '../lib/api/client';
  import { APPROVAL_STATUS, approvals, type Approval, type ApprovalStatus } from '../lib/api/resources';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import { handleError } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import { Paged } from '../lib/admin/paged.svelte';
  import { ago, dateTime } from '../lib/format';
  import { detailPath } from '../lib/nav';
  import { href, route } from '../lib/router.svelte';
  import { auth } from '../lib/session.svelte';
  import { toast } from '../lib/toast.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import Button from '../lib/ui/Button.svelte';
  import Card from '../lib/ui/Card.svelte';
  import CodeBlock from '../lib/ui/CodeBlock.svelte';
  import CopyButton from '../lib/ui/CopyButton.svelte';
  import DataTable, { type Column } from '../lib/ui/DataTable.svelte';
  import EmptyState from '../lib/ui/EmptyState.svelte';
  import Field from '../lib/ui/Field.svelte';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import Select from '../lib/ui/Select.svelte';
  import Sheet from '../lib/ui/Sheet.svelte';
  import { cx, tabsList, tabsTrigger, textarea } from '../lib/ui/styles';

  const params = new URLSearchParams(route.search);
  let tab = $state(params.get('tab') === 'done' ? 'done' : 'open');
  let doneStatus = $state<'' | ApprovalStatus>('');

  const open = new Paged<Approval>((q, l, c) => listPage(approvals.path, { ...q, open: true }, l, c), () => ({}), { pageSize: 25 });
  const done = new Paged<Approval>((q, l, c) => listPage(approvals.path, { ...q, open: false, status: doneStatus || undefined }, l, c), () => ({}), {
    pageSize: 25,
  });

  function reload() {
    void open.reload();
    void done.reload();
  }

  const DONE_FILTER: { value: '' | ApprovalStatus; label: string }[] = [
    { value: '', label: 'alle erledigten' },
    { value: 'executed', label: 'ausgeführt' },
    { value: 'approved', label: 'freigegeben (noch nicht ausgeführt)' },
    { value: 'rejected', label: 'abgelehnt' },
    { value: 'expired', label: 'abgelaufen' },
  ];

  const until = (iso: string) => {
    const t = Date.parse(iso);
    const mins = Math.round((t - Date.now()) / 60_000);
    if (mins <= 0) return 'abgelaufen';
    return mins < 120 ? `noch ${mins} Min.` : `noch ${Math.round(mins / 60)} Std.`;
  };
  const toolName = (a: Approval) => `${a.server}__${a.tool}`;

  // ------------------------------------------------------------ Entscheidung
  let dOpen = $state(false);
  let dApprove = $state(true);
  let dItem = $state<Approval | null>(null);
  let dComment = $state('');
  let dBusy = $state(false);
  let dError = $state<string | null>(null);

  function decide(a: Approval, approve: boolean) {
    dItem = a;
    dApprove = approve;
    dComment = '';
    dError = null;
    dOpen = true;
  }

  async function submitDecision() {
    if (!dItem) return;
    dBusy = true;
    try {
      const r = dApprove ? await approvals.approve(dItem.id, dComment) : await approvals.reject(dItem.id, dComment);
      dOpen = false;
      toast('success', dApprove ? 'Freigegeben' : 'Abgelehnt', `${toolName(r)} · Antrag ${r.id.slice(0, 8)}`);
      reload();
    } catch (e) {
      handleError(e, { action: dApprove ? 'Freigeben' : 'Ablehnen', form: (m) => (dError = m), reload });
    } finally {
      dBusy = false;
    }
  }

  // ------------------------------------------------------------ Detail (erledigte)
  let sheetOpen = $state(false);
  let shown = $state<Approval | null>(null);
  function show(a: Approval) {
    shown = a;
    sheetOpen = true;
  }
  // Direktlink ?id=… (z. B. aus dem Webhook approval.requested).
  const linked = params.get('id');
  if (linked) {
    approvals
      .get(linked)
      .then((a) => {
        if (a.status === 'pending') return;
        tab = 'done';
        show(a);
      })
      .catch((e) => handleError(e, { action: 'Freigabeantrag laden' }));
  }

  const doneColumns: Column<Approval>[] = [
    { id: 'tool', label: 'Tool', cell: toolCell },
    { id: 'status', label: 'Zustand', cell: statusCell },
    { id: 'decided', label: 'Entschieden', cell: decidedCell, from: 'md' },
    { id: 'run', label: 'Lauf', cell: runCell, from: 'lg' },
    { id: 'created', label: 'Antrag', cell: createdCell, from: 'lg' },
  ];
</script>

{#snippet toolCell(a: Approval)}
  <span class="block font-mono text-sm font-medium">{toolName(a)}</span>
  <span class="block font-mono text-xs text-fg-muted" title={a.argsHash}>sha256 {a.argsHash.slice(0, 12)}…</span>
{/snippet}
{#snippet statusCell(a: Approval)}<Badge tone={APPROVAL_STATUS[a.status].tone} dot>{APPROVAL_STATUS[a.status].label}</Badge>{/snippet}
{#snippet decidedCell(a: Approval)}
  {#if a.decidedBy}
    <span class="block text-sm">{a.decidedBy}</span>
    {#if a.comment}<span class="block max-w-72 truncate text-xs text-fg-muted" title={a.comment}>„{a.comment}“</span>{/if}
  {:else}<span class="text-sm text-fg-subtle">–</span>{/if}
{/snippet}
{#snippet runCell(a: Approval)}
  <span class="block text-sm">{a.agent ?? '–'}{a.subject ? ` · ${a.subject}` : ''}</span>
  <span class="block font-mono text-xs text-fg-muted">{a.runId ? a.runId.slice(0, 8) : `Key ${a.apiKey}`}</span>
{/snippet}
{#snippet createdCell(a: Approval)}<span class="text-sm text-fg-muted" title={dateTime(Date.parse(a.createdAt))}>{ago(Date.parse(a.createdAt))}</span>{/snippet}

{#snippet facts(a: Approval)}
  <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm" data-testid="approval-facts">
    <dt class="text-fg-muted">Lauf</dt>
    <dd class="font-mono text-xs leading-5">{#if a.runId}<a class="text-accent-text hover:underline" href={href(detailPath('run', a.runId))} data-testid="approval-run-link">{a.runId}</a>{:else}ohne Laufkennung (an den Key gebunden){/if}</dd>
    <dt class="text-fg-muted">Agent</dt>
    <dd>{a.agent ?? '–'}</dd>
    <dt class="text-fg-muted">Im Auftrag von</dt>
    <dd>{a.subject ?? '–'}</dd>
    <dt class="text-fg-muted">Auslöser</dt>
    <dd class="font-mono text-xs leading-5">{a.triggerRef ?? '–'}</dd>
    <dt class="text-fg-muted">Key</dt>
    <dd><span class="font-mono text-xs">{a.apiKey}</span>{#if a.team}<span class="text-fg-muted"> · Team {a.team}</span>{/if}{#if a.apiKeyUser}<span class="text-fg-muted"> · Inhaber {a.apiKeyUser}</span>{/if}</dd>
    <dt class="text-fg-muted">Regel</dt>
    <dd><span class="font-mono text-xs">{a.rule}</span> <span class="text-fg-muted">– {a.reason}</span></dd>
    <dt class="text-fg-muted">Einstufung</dt>
    <dd class="flex gap-1"><Badge mono tone="outline">{a.source}</Badge><Badge mono tone={a.effect === 'read' ? 'outline' : 'warning'}>{a.effect}</Badge></dd>
    <dt class="text-fg-muted">SHA-256</dt>
    <dd class="flex min-w-0 items-center gap-1"><span class="truncate font-mono text-xs" data-testid="approval-hash">{a.argsHash}</span><CopyButton text={a.argsHash} label="Hash kopieren" /></dd>
  </dl>
{/snippet}

<PageHeader
  title="Freigaben"
  description="Tool-Aufrufe von Agenten, die eine Regel der Lauf-Kontrolle nur mit Freigabe erlaubt. Die Freigabe gilt genau einmal für genau diese Argumente (SHA-256); der Agent wiederholt danach den identischen Aufruf."
>
  {#snippet actions()}
    <Button icon="refresh" onclick={reload} loading={open.loading || done.loading}>Aktualisieren</Button>
  {/snippet}
</PageHeader>

<Tabs.Root bind:value={tab}>
  <Tabs.List class={cx(tabsList, 'mb-4')}>
    <Tabs.Trigger value="open" class={tabsTrigger} data-testid="tab-approvals-open">Offen{open.data?.length ? ` (${open.data.length}${open.hasNext ? '+' : ''})` : ''}</Tabs.Trigger>
    <Tabs.Trigger value="done" class={tabsTrigger} data-testid="tab-approvals-done">Erledigt</Tabs.Trigger>
  </Tabs.List>
  <Tabs.Content value="open">
    <AsyncState loader={open}>
      {#snippet children(rows)}
        {#if rows.length === 0}
          <Card><EmptyState icon="check-circle" title="Keine offenen Freigaben" text="Verlangt eine Regel eine Freigabe, erscheint der Antrag hier (und als Webhook approval.requested)." /></Card>
        {:else}
          <div class="flex flex-col gap-4">
            {#each rows as a (a.id)}
              <Card testid="approval-card">
                <div class="flex flex-col gap-4 lg:flex-row">
                  <div class="min-w-0 flex-1">
                    <div class="mb-3 flex flex-wrap items-center gap-2">
                      <span class="font-mono text-base font-semibold" data-testid="approval-tool">{toolName(a)}</span>
                      <Badge tone="warning" dot>wartet auf Freigabe</Badge>
                      <span class="flex items-center gap-1 text-xs text-fg-muted" title={`Ablauf ${dateTime(Date.parse(a.expiresAt))}`} data-testid="approval-expiry">{until(a.expiresAt)}</span>
                      <span class="text-xs text-fg-subtle">· beantragt {ago(Date.parse(a.createdAt))}</span>
                    </div>
                    {@render facts(a)}
                  </div>
                  <div class="min-w-0 lg:w-1/2">
                    <CodeBlock code={a.arguments} title="Argumente (kanonisch)" maxHeight="max-h-72" />
                  </div>
                </div>
                <div class="mt-4 flex flex-wrap items-center justify-end gap-2 border-t border-line pt-3">
                  {#if a.canDecide && !auth.readOnly}
                    <Button variant="danger" icon="x" onclick={() => decide(a, false)} data-testid="approval-reject">Ablehnen …</Button>
                    <Button variant="primary" icon="check" onclick={() => decide(a, true)} data-testid="approval-approve">Freigeben …</Button>
                  {:else}
                    <span class="text-sm text-fg-muted" data-testid="approval-hint">{a.decideHint ?? 'Keine Berechtigung zum Entscheiden.'}</span>
                  {/if}
                </div>
              </Card>
            {/each}
            {#if open.hasNext || open.hasPrev}
              <div class="flex justify-end gap-2">
                <Button size="sm" disabled={!open.hasPrev} onclick={() => open.prevPage()}>Zurück</Button>
                <Button size="sm" disabled={!open.hasNext} onclick={() => open.nextPage()}>Weiter</Button>
              </div>
            {/if}
          </div>
        {/if}
      {/snippet}
    </AsyncState>
  </Tabs.Content>
  <Tabs.Content value="done">
    <Card flush>
      <AsyncState loader={done}>
        {#snippet children(rows)}
          <DataTable {rows} columns={doneColumns} server={done} key={(a) => a.id} caption="Erledigte Freigaben" onrowclick={show} filtered={!!doneStatus} testid="approvals-done-table">
            {#snippet toolbar()}
              <div class="w-64">
                <Select
                  bind:value={doneStatus}
                  items={DONE_FILTER}
                  label="Zustand"
                  size="sm"
                  onchange={() => void done.first()}
                />
              </div>
            {/snippet}
            {#snippet empty()}<EmptyState icon="clipboard" title="Noch keine erledigten Freigaben" />{/snippet}
          </DataTable>
        {/snippet}
      </AsyncState>
    </Card>
  </Tabs.Content>
</Tabs.Root>

<FormDialog
  bind:open={dOpen}
  title={dApprove ? 'Tool-Aufruf freigeben' : 'Tool-Aufruf ablehnen'}
  description={dItem ? `${toolName(dItem)} · Antrag ${dItem.id}` : ''}
  busy={dBusy}
  error={dError}
  submitLabel={dApprove ? 'Freigeben' : 'Ablehnen'}
  onsubmit={submitDecision}
  testid="approval-decide-form"
>
  {#if dItem}
    <div class="sm:col-span-2">
      <p class="mb-2 text-sm text-fg-muted">
        {dApprove
          ? 'Die Freigabe gilt genau einmal und nur für diese Argumente. Ändert der Agent sie, entsteht ein neuer Antrag.'
          : 'Der Agent erhält die Ablehnung samt Kommentar als Tool-Ergebnis.'}
      </p>
      <CodeBlock code={dItem.arguments} title={`SHA-256 ${dItem.argsHash}`} maxHeight="max-h-48" />
    </div>
  {/if}
  <Field label="Kommentar" optional hint={dApprove ? 'Audit-Log und Webhook approval.decided' : 'sieht auch der Agent'} class="sm:col-span-2">
    {#snippet children({ id, describedby })}<textarea {id} class={[textarea, 'min-h-20']} bind:value={dComment} aria-describedby={describedby} maxlength="2048" data-testid="approval-comment"></textarea>{/snippet}
  </Field>
</FormDialog>

<Sheet bind:open={sheetOpen} title={shown ? `Freigabe ${toolName(shown)}` : ''} size="lg" testid="approval-sheet">
  {#if shown}
    <div class="flex flex-col gap-4">
      <div class="flex flex-wrap items-center gap-2">
        <Badge tone={APPROVAL_STATUS[shown.status].tone} dot>{APPROVAL_STATUS[shown.status].label}</Badge>
        {#if shown.decidedBy}<span class="text-sm text-fg-muted">von {shown.decidedBy}{shown.decidedAt ? ` · ${dateTime(Date.parse(shown.decidedAt))}` : ''}</span>{/if}
      </div>
      {#if shown.comment}<p class="rounded-md border border-line bg-surface-2 px-3 py-2 text-sm">„{shown.comment}“</p>{/if}
      {#if shown.executedAt}<p class="text-sm text-fg-muted">Ausgeführt {dateTime(Date.parse(shown.executedAt))}{shown.executedRequestId ? ` · Request ${shown.executedRequestId}` : ''}</p>{/if}
      {@render facts(shown)}
      <CodeBlock code={shown.arguments} title="Argumente (kanonisch)" />
    </div>
  {/if}
</Sheet>
