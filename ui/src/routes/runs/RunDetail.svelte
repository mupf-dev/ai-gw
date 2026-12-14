<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Lauf-Detail (AIGW-139, /runs/{id}): Zeitleiste aus Lauf-Ereignissen und Request-Log – Ausstellung, Sperre,
  // Zustandswechsel mit Quelle, Ablehnungen, Tool-Aufrufe (Einstufung, Ergebnis, Dauer), LLM-Aufrufe (Modell,
  // Tokens, Kosten, Guardrail-Treffer), Egress-Verbindungen und Arten neuerer Versionen (generisch). Farbig nach
  // Art, Filter, Sprung in den Log-Explorer, Taint-Quellen hervorgehoben, Export JSON/NDJSON (auditiert).
  import { Tabs } from 'bits-ui';
  import { amount } from '../../lib/api/observe';
  import { kindStyle, revokeRun, run as loadRun, runOriginText, runStatus, runTrace, runTraceExport, SESSION_KIND_LABEL, TRACE_FILTERS, type RunDetail, type RunTraceEntry } from '../../lib/api/runs';
  import { autoRefresh } from '../../lib/admin/autoRefresh';
  import AsyncState from '../../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../../lib/admin/ConfirmDialog.svelte';
  import DetailLayout from '../../lib/admin/DetailLayout.svelte';
  import { download, formErrorOf, handleError, Loader } from '../../lib/admin/errors.svelte';
  import { clockTime, dateTime, ms, num, short } from '../../lib/format';
  import { canWriteKey } from '../../lib/rbac.svelte';
  import { href } from '../../lib/router.svelte';
  import { toast } from '../../lib/toast.svelte';
  import Badge from '../../lib/ui/Badge.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import CopyButton from '../../lib/ui/CopyButton.svelte';
  import EmptyState from '../../lib/ui/EmptyState.svelte';
  import Select from '../../lib/ui/Select.svelte';
  import { input } from '../../lib/ui/styles';

  let { name }: { name: string } = $props();

  const detail = new Loader<RunDetail>(() => loadRun(name));

  // Zeitleiste: seitenweise nachladen (älteste zuerst), Filter nach Art.
  let filter = $state('');
  let items = $state<RunTraceEntry[]>([]);
  let next = $state<string | null>(null);
  let loading = $state(false);
  let error = $state<unknown>(null);
  let seq = 0;
  async function load(more = false) {
    const s = ++seq;
    loading = true;
    try {
      const kinds = TRACE_FILTERS.find((x) => x.value === filter)?.kinds || undefined;
      const page = await runTrace(name, kinds, 200, more ? (next ?? undefined) : undefined);
      if (s !== seq) return;
      items = more ? [...items, ...page.items] : page.items;
      next = page.nextCursor ?? null;
      error = null;
    } catch (e) {
      if (s === seq) error = e;
    } finally {
      if (s === seq) loading = false;
    }
  }
  $effect(() => {
    void filter;
    void load();
  });
  // AIGW-163: aktiver Lauf → Zeitleiste und Zähler live (nur solange alle Einträge geladen sind).
  $effect(() =>
    autoRefresh(
      () => {
        void detail.reload();
        void load();
      },
      undefined,
      () => detail.data?.status === 'active' && next === null && !loading,
    ),
  );
  const trace = {
    get data() {
      return error ? null : items;
    },
    get error() {
      return error;
    },
    get loading() {
      return loading;
    },
    reload: () => load(),
  };

  // Taint-Quellen: Server/Tool, die einen Zustand gesetzt haben – an Tool-Aufrufen hervorheben.
  const taintSources = $derived(new Set((detail.data?.flagSources ?? []).filter((f) => f.server || f.tool).map((f) => `${f.server ?? ''}/${f.tool ?? ''}`)));
  const isTaintSource = (e: RunTraceEntry) => e.kind === 'tool-call' && taintSources.has(`${e.server ?? ''}/${e.tool ?? ''}`);

  let exporting = $state(false);
  async function exportTrace(format: 'json' | 'ndjson') {
    exporting = true;
    try {
      const kinds = TRACE_FILTERS.find((x) => x.value === filter)?.kinds || undefined;
      const text = await runTraceExport(name, format, kinds);
      download(`aigw-run-${name}.${format}`, text, format === 'json' ? 'application/json' : 'application/x-ndjson');
    } catch (e) {
      handleError(e, { action: 'Export' });
    } finally {
      exporting = false;
    }
  }

  let revokeOpen = $state(false);
  let reason = $state('');
  async function doRevoke(): Promise<string | null> {
    try {
      await revokeRun(name, reason.trim() || undefined);
      toast('success', 'Lauf gesperrt', 'Weder Tools noch Modelle – auf allen Instanzen innerhalb weniger Sekunden.');
      void detail.reload();
      void load();
      return null;
    } catch (e) {
      return formErrorOf(e, 'Sperren');
    }
  }

  /** Metadaten kompakt (nie Inhalte – die API liefert nur Metadaten). */
  function facts(d: unknown): [string, string][] {
    if (!d || typeof d !== 'object') return [];
    return Object.entries(d as Record<string, unknown>)
      .filter(([, v]) => v !== null && v !== undefined && v !== '')
      .map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)] as [string, string])
      .slice(0, 12);
  }

  /** Antrag eines Freigabe-Ereignisses (AIGW-132). */
  const approvalOf = (e: RunTraceEntry) => (e.kind.startsWith('approval') ? (e.data as { approvalId?: string } | undefined)?.approvalId : undefined);

  function headline(e: RunTraceEntry): string {
    const r = e.request;
    switch (e.kind) {
      case 'issued':
        return 'Laufkennung ausgestellt';
      case 'revoked':
        return `Lauf gesperrt${e.actor ? ` von ${e.actor}` : ''}`;
      case 'tainted':
      case 'sensitive': {
        const src = (e.data as { source?: string } | undefined)?.source;
        return `Zustand ${e.kind} gesetzt – Quelle ${src === 'trigger' ? 'Auslöser' : [e.server, e.tool].filter(Boolean).join(' / ') || src || '–'}`;
      }
      case 'denied':
        return `Abgelehnt: ${[e.server, e.tool].filter(Boolean).join(' / ')}`;
      case 'tool-call':
        return `${e.server ?? ''} / ${e.tool ?? ''}`;
      case 'egress':
        return `Egress ${e.tool ?? ''}`;
      case 'approval-requested':
        return `Freigabe beantragt: ${e.server ?? ''}__${e.tool ?? ''}`;
      case 'approval-decided': {
        const d = (e.data as { decision?: string } | undefined)?.decision;
        return `${d === 'rejected' ? 'Abgelehnt' : 'Freigegeben'}${e.actor ? ` von ${e.actor}` : ''}: ${e.server ?? ''}__${e.tool ?? ''}`;
      }
      case 'approval-executed':
        return `Freigegebener Aufruf ausgeführt: ${e.server ?? ''}__${e.tool ?? ''}`;
      case 'mcp.authorization_required': {
        const d = e.data as { code?: string; actingAgent?: string } | undefined;
        return `Anmeldung nötig (${d?.code ?? '–'}): ${[e.server, e.tool].filter(Boolean).join(' / ')}${d?.actingAgent ? ` · Agent ${d.actingAgent}` : ''}`;
      }
      case 'llm':
        return r?.modelGroup ?? r?.modelRequested ?? 'LLM-Aufruf';
      case 'mcp':
        return 'MCP-Anfrage ohne Tool-Ereignis';
      default:
        return [e.server, e.tool].filter(Boolean).join(' / ') || e.kind;
    }
  }
</script>

<AsyncState loader={detail}>
  {#snippet children(d)}
    {@const st = runStatus(d)}
    <DetailLayout
      back="/runs"
      backLabel="Alle Läufe"
      title={d.agent ?? d.id}
      subtitle="{d.origin === 'auto' ? `automatisch · ${runOriginText(d).title}` : `${d.trigger.kind}${d.trigger.ref ? ` ${d.trigger.ref}` : ''}`} · Key {d.apiKey}{d.team ? ` · Team ${d.team}` : ''} · {d.origin === 'auto' ? 'Beginn' : 'ausgestellt'} {dateTime(Date.parse(d.createdAt))}"
      tabs={[
        { value: 'timeline', label: 'Zeitleiste' },
        { value: 'overview', label: 'Übersicht' },
      ]}
      testid="run-detail"
    >
      {#snippet badge()}
        <Badge tone={st.tone} dot>{st.label}</Badge>
        {#if d.origin === 'auto'}<Badge tone="info" icon="eye">auto</Badge>{/if}
        {#if d.tainted}<Badge tone="warning" icon="alert">tainted</Badge>{/if}
        {#if d.sensitive}<Badge tone="warning" icon="lock">sensitive</Badge>{/if}
        {#if d.denied > 0}<Badge tone="danger" icon="ban">{num(d.denied)} abgelehnt</Badge>{/if}
      {/snippet}
      {#snippet actions()}
        <Button size="sm" icon="download" loading={exporting} onclick={() => exportTrace('ndjson')} data-testid="run-export">Export NDJSON</Button>
        <Button size="sm" variant="ghost" icon="download" disabled={exporting} onclick={() => exportTrace('json')} data-testid="run-export-json">JSON</Button>
        {#if d.status === 'active' && d.origin !== 'auto' && canWriteKey(d.team, d.organization)}
          <Button size="sm" variant="danger" icon="ban" onclick={() => ((reason = ''), (revokeOpen = true))} data-testid="run-detail-revoke">Sperren</Button>
        {/if}
      {/snippet}

      <Tabs.Content value="timeline">
        <Card flush testid="run-timeline-card">
          <div class="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2.5">
            <div class="w-48"><Select size="sm" label="Art" bind:value={filter} items={TRACE_FILTERS.map((x) => ({ value: x.value, label: x.label }))} /></div>
            <span class="text-sm text-fg-muted">{num(items.length)} Einträge{next ? ' (weitere vorhanden)' : ''}</span>
            <a class="ml-auto text-sm text-accent-text hover:underline" href={href(`/logs?runId=${d.id}`)} data-testid="run-logs-link">Alle Anfragen im Log-Explorer</a>
          </div>
          <AsyncState loader={trace}>
            {#snippet children(list)}
              {#if list.length === 0}
                <EmptyState icon="activity" title="Keine Einträge" text={filter ? 'Für diesen Filter gibt es keine Ereignisse.' : 'Zu diesem Lauf sind (noch) keine Ereignisse aufgezeichnet.'} />
              {:else}
                <ol class="divide-y divide-line" data-testid="run-timeline">
                  {#each list as e (e.id + e.kind)}
                    {@const ks = kindStyle(e.kind)}
                    {@const r = e.request}
                    {@const flag = e.kind === 'tainted' || e.kind === 'sensitive'}
                    {@const approvalId = approvalOf(e)}
                    <li class={['flex gap-3 px-3 py-2.5', (flag || isTaintSource(e)) && 'bg-warning-bg/40', e.kind === 'denied' && 'bg-danger-bg/30', e.kind === 'approval-requested' && 'bg-accent-soft/40']} data-testid="run-event" data-kind={e.kind}>
                      <div class="w-20 shrink-0 text-right">
                        <span class="num block text-sm">{clockTime(Date.parse(e.at))}</span>
                        <span class="block text-xs text-fg-subtle">{new Date(e.at).toLocaleDateString('de-DE')}</span>
                      </div>
                      <div class="min-w-0 flex-1">
                        <div class="flex flex-wrap items-center gap-2">
                          <Badge tone={ks.tone} mono>{ks.label}</Badge>
                          <span class={['min-w-0 truncate text-sm', ks.group === 'tool' || ks.group === 'egress' ? 'font-mono' : 'font-medium']}>{headline(e)}</span>
                          {#if isTaintSource(e)}<Badge tone="warning" icon="alert">Taint-Quelle</Badge>{/if}
                          {#if r}
                            <Badge tone={r.status >= 500 ? 'danger' : r.status >= 400 ? 'warning' : 'success'} mono>{r.status}</Badge>
                          {/if}
                        </div>
                        <div class="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-muted">
                          {#if r && e.kind === 'llm'}
                            <span class="num">{short(r.inputTokens)} → {short(r.outputTokens)} Tokens</span>
                            <span class="num">Kosten {amount(r.cost)}</span>
                            <span class="num">{ms(r.latencyMs)}</span>
                            {#if r.provider}<span>{r.provider}{r.providerModel ? ` · ${r.providerModel}` : ''}</span>{/if}
                            {#if r.guardrails?.length}
                              <span class="text-warning-fg">Guardrails: {r.guardrails.map((g) => `${g.plugin}/${g.category} ${g.action} ×${g.count}`).join(', ')}</span>
                            {/if}
                          {:else if r}
                            <span class="num">Dauer {ms(r.latencyMs)}</span>
                            {#if r.errorCode}<span>Fehler {r.errorCode}</span>{/if}
                          {/if}
                          {#each facts(e.data) as [k, v] (k)}
                            <span><span class="text-fg-subtle">{k}</span> <span class="font-mono">{v}</span></span>
                          {/each}
                        </div>
                      </div>
                      {#if approvalId}
                        <a class="shrink-0 self-center text-sm text-accent-text hover:underline" href={href(`/approvals?id=${approvalId}`)} data-testid="run-event-approval">Freigabe</a>
                      {/if}
                      {#if e.requestId}
                        <a class="shrink-0 self-center text-sm text-accent-text hover:underline" href={href(`/logs?requestId=${e.requestId}`)} data-testid="run-event-log">Log-Detail</a>
                      {/if}
                    </li>
                  {/each}
                </ol>
                {#if next}
                  <div class="border-t border-line px-3 py-2.5"><Button size="sm" onclick={() => load(true)} loading={loading} data-testid="run-more">Weitere laden</Button></div>
                {/if}
              {/if}
            {/snippet}
          </AsyncState>
        </Card>
      </Tabs.Content>

      <Tabs.Content value="overview">
        <div class="grid gap-4 lg:grid-cols-2">
          <Card title="Lauf">
            <dl class="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-2 text-sm">
              <dt class="text-fg-muted">Lauf-ID</dt>
              <dd class="flex items-center gap-1 font-mono break-all">{d.id}<CopyButton text={d.id} label="Lauf-ID kopieren" /></dd>
              <dt class="text-fg-muted">Trace-ID</dt>
              <dd class="flex items-center gap-1 font-mono break-all" data-testid="run-trace-id">{d.traceId}<CopyButton text={d.traceId} label="Trace-ID kopieren" /></dd>
              <dt class="text-fg-muted">Agent</dt>
              <dd class="font-mono">{d.agent ?? '–'}</dd>
              <dt class="text-fg-muted">Subjekt</dt>
              <dd>{d.subject ?? '–'}</dd>
              {#if d.origin === 'auto'}
                <dt class="text-fg-muted">Herkunft</dt>
                <dd data-testid="run-origin-info">
                  automatisch je {d.sessionKind ? SESSION_KIND_LABEL[d.sessionKind] : 'Session'}{d.sessionRef ? ` · #${d.sessionRef}` : ''}
                  <span class="block text-xs text-fg-muted">Ohne Laufkennung – nur Beobachtung, nicht sperrbar. Endet nach Leerlauf (runs.auto_idle_secs).</span>
                </dd>
              {:else}
                <dt class="text-fg-muted">Auslöser</dt>
                <dd>{d.trigger.kind}{d.trigger.ref ? ` · ${d.trigger.ref}` : ''} · {d.trigger.trusted ? 'vertrauenswürdig' : 'nicht vertrauenswürdig'}</dd>
              {/if}
              <dt class="text-fg-muted">Key / Team</dt>
              <dd class="font-mono">{d.apiKey}{d.team ? ` · ${d.team}` : ''}{d.organization ? ` · ${d.organization}` : ''}</dd>
              <dt class="text-fg-muted">{d.origin === 'auto' ? 'Endet ohne Aufruf' : 'Gültig bis'}</dt>
              <dd>{dateTime(Date.parse(d.expiresAt))}</dd>
              {#if d.revokedAt}
                <dt class="text-fg-muted">Gesperrt</dt>
                <dd>{dateTime(Date.parse(d.revokedAt))}{d.revokedBy ? ` · ${d.revokedBy}` : ''}{d.revokeReason ? ` · ${d.revokeReason}` : ''}</dd>
              {/if}
              <dt class="text-fg-muted">Aufrufe</dt>
              <dd class="num">{num(d.llmCalls)} LLM · {num(d.toolCalls)} Tools · {num(d.denied)} abgelehnt</dd>
            </dl>
          </Card>
          <Card title="Zustand und Taint-Quellen" testid="run-flag-sources">
            {#if d.flagSources.length === 0}
              <p class="text-sm text-fg-muted">Der Lauf hat weder nicht vertrauenswürdige noch vertrauliche Inhalte gesehen.</p>
            {:else}
              <ul class="space-y-2 text-sm">
                {#each d.flagSources as f, i (i)}
                  <li class="flex flex-wrap items-center gap-2">
                    <Badge tone="warning">{f.flag}</Badge>
                    <span class="font-mono">{f.source === 'trigger' ? 'Auslöser' : [f.server, f.tool].filter(Boolean).join(' / ') || f.source}</span>
                    <span class="text-fg-subtle">{dateTime(Date.parse(f.at))}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </Card>
        </div>
      </Tabs.Content>
    </DetailLayout>
  {/snippet}
</AsyncState>

<ConfirmDialog bind:open={revokeOpen} title="Lauf sperren?" confirmLabel="Lauf sperren" icon="ban" onconfirm={doRevoke} testid="run-revoke-dialog">
  <p class="text-base text-fg-muted">Der Lauf bekommt danach <strong class="text-fg">weder Tools noch Modelle</strong>. Die Sperre ist endgültig und steht im Audit-Log.</p>
  <label class="mt-3 block text-sm font-medium text-fg" for="run-reason-d">Grund (optional)</label>
  <input id="run-reason-d" class={[input, 'mt-1 w-full']} bind:value={reason} maxlength="1024" data-testid="run-reason" />
</ConfirmDialog>
