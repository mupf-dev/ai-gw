<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Läufe (AIGW-136/139): Agentenläufe mit Laufkennung – Suche nach Auslöser-Bezug (z. B. „alle Läufe zu Story X“,
  // Präfix mit *), Agent, Subjekt, Key; Filter Zustand, Flags, Zeitraum; Team/Organisation aus dem Kontext.
  // Flags als Badges, Sperren je Lauf und Not-Aus je Key/Team (mit Bestätigung). Detail mit Zeitleiste: /runs/{id}.
  // AIGW-163: automatische (beobachtete) Läufe je Session gekennzeichnet und filterbar; die Liste aktualisiert sich live.
  import { untrack } from 'svelte';
  import { apiKeys, type ApiKey } from '../lib/api/resources';
  import { issueRun, revokeAllRuns, revokeRun, runOriginText, runs, runStatus, type Run, type RunQuery } from '../lib/api/runs';
  import { autoRefresh } from '../lib/admin/autoRefresh';
  import AsyncState from '../lib/admin/AsyncState.svelte';
  import ConfirmDialog from '../lib/admin/ConfirmDialog.svelte';
  import { formErrorOf } from '../lib/admin/errors.svelte';
  import FormDialog from '../lib/admin/FormDialog.svelte';
  import SecretDialog from '../lib/admin/SecretDialog.svelte';
  import { Paged } from '../lib/admin/paged.svelte';
  import { catalog, ctx } from '../lib/context.svelte';
  import { ago, clockTime, num } from '../lib/format';
  import { canWriteKey, canWriteSomething } from '../lib/rbac.svelte';
  import { href, navigate, route } from '../lib/router.svelte';
  import { toast } from '../lib/toast.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import Button from '../lib/ui/Button.svelte';
  import Card from '../lib/ui/Card.svelte';
  import DataTable, { type Column } from '../lib/ui/DataTable.svelte';
  import EmptyState from '../lib/ui/EmptyState.svelte';
  import Field from '../lib/ui/Field.svelte';
  import Input from '../lib/ui/Input.svelte';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import Select from '../lib/ui/Select.svelte';
  import { input } from '../lib/ui/styles';

  const p = new URLSearchParams(route.search);
  const TEXT = ['triggerRef', 'agent', 'subject', 'apiKey'] as const;
  type TextField = (typeof TEXT)[number];
  let f = $state({
    status: p.get('status') ?? '',
    flag: p.get('flag') ?? '',
    period: p.get('period') ?? '',
    origin: p.get('origin') ?? '',
    ...(Object.fromEntries(TEXT.map((k) => [k, p.get(k) ?? ''])) as Record<TextField, string>),
  });
  let field = $state<TextField>(TEXT.find((k) => p.get(k)) ?? 'triggerRef');
  let text = $state(p.get(field) ?? '');

  const PERIOD_H: Record<string, number> = { '24h': 24, '7d': 24 * 7, '30d': 24 * 30 };
  const query = (): RunQuery => ({
    status: (f.status || undefined) as RunQuery['status'],
    tainted: f.flag === 'tainted' ? true : undefined,
    sensitive: f.flag === 'sensitive' ? true : undefined,
    denied: f.flag === 'denied' ? true : undefined,
    from: PERIOD_H[f.period] ? new Date(Date.now() - PERIOD_H[f.period] * 3_600_000).toISOString() : undefined,
    team: ctx.teamId || undefined,
    origin: (f.origin || undefined) as RunQuery['origin'],
    ...Object.fromEntries(TEXT.map((k) => [k, f[k].trim() || undefined])),
  });
  const list = new Paged<Run>((_q, limit, cursor) => runs(query(), limit, cursor), () => ({}), { pageSize: 50 });
  let first = true;
  $effect(() => {
    void JSON.stringify(f);
    void ctx.teamId;
    if (first) {
      first = false;
      return;
    }
    untrack(() => {
      const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v) as [string, string][]).toString();
      navigate(`/runs${qs ? `?${qs}` : ''}`, true);
      void list.first();
    });
  });
  // Live: erste Seite alle 5 s neu laden (nur bei sichtbarem Tab, nicht während eines Ladevorgangs).
  let live = $state(true);
  $effect(() => autoRefresh(() => list.reload(), undefined, () => live && list.index === 0 && !list.loading));

  function applyText() {
    for (const k of TEXT) f[k] = k === field ? text : '';
  }
  function reset() {
    f = { status: '', flag: '', period: '', origin: '', ...(Object.fromEntries(TEXT.map((k) => [k, ''])) as Record<TextField, string>) };
    text = '';
  }

  const FIELDS: { value: TextField; label: string }[] = [
    { value: 'triggerRef', label: 'Auslöser-Bezug' },
    { value: 'agent', label: 'Agent' },
    { value: 'subject', label: 'Subjekt' },
    { value: 'apiKey', label: 'Key' },
  ];

  // Sperren eines Laufs.
  let target = $state<Run | null>(null);
  let revokeOpen = $state(false);
  let reason = $state('');
  const writable = (r: Run) => canWriteKey(r.team, r.organization);
  function askRevoke(r: Run) {
    target = r;
    reason = '';
    revokeOpen = true;
  }
  async function doRevoke(): Promise<string | null> {
    if (!target) return null;
    try {
      await revokeRun(target.id, reason.trim() || undefined);
      toast('success', 'Lauf gesperrt', 'Weder Tools noch Modelle – auf allen Instanzen innerhalb weniger Sekunden.');
      void list.reload();
      return null;
    } catch (e) {
      return formErrorOf(e, 'Sperren');
    }
  }

  // Not-Aus je Key oder Team.
  let killOpen = $state(false);
  let killKind = $state<'apiKey' | 'team'>('team');
  let killName = $state('');
  let killReason = $state('');
  function askKill() {
    killKind = ctx.teamId ? 'team' : 'apiKey';
    killName = ctx.teamId || '';
    killReason = '';
    killOpen = true;
  }
  async function doKill(): Promise<string | null> {
    const name = killName.trim();
    if (!name) return killKind === 'team' ? 'Team angeben' : 'Key angeben';
    try {
      const r = await revokeAllRuns(killKind === 'team' ? { team: name } : { apiKey: name }, killReason.trim() || undefined);
      toast('success', 'Not-Aus ausgeführt', `${num(r.revoked)} aktive Läufe gesperrt.`);
      void list.reload();
      return null;
    } catch (e) {
      return formErrorOf(e, 'Not-Aus');
    }
  }

  // Laufkennung ausstellen (AIGW-143): für einen gewählten API-Key; die Kennung wird genau einmal angezeigt.
  const TRIGGERS = [
    { value: 'manual', label: 'manuell (vertrauenswürdig)' },
    { value: 'ticket', label: 'Ticket' },
    { value: 'mail', label: 'E-Mail' },
    { value: 'webhook', label: 'Webhook' },
  ];
  const TTLS = [
    { value: '', label: 'Standard (runs.default_ttl_secs)' },
    { value: '900', label: '15 Minuten' },
    { value: '3600', label: '1 Stunde' },
    { value: '28800', label: '8 Stunden' },
    { value: '86400', label: '24 Stunden' },
  ];
  const blankIssue = () => ({ team: ctx.teamId || '', apiKey: '', agent: '', subject: '', kind: 'manual', ref: '', trusted: '', ttl: '' });
  let iOpen = $state(false);
  let iBusy = $state(false);
  let iError = $state<string | null>(null);
  let iErr = $state<Record<string, string>>({});
  let iForm = $state(blankIssue());
  let iKeys = $state<ApiKey[]>([]);
  let issuedToken = $state<string | null>(null);
  let issuedInfo = $state<{ runId: string; expiresAt: string; tainted: boolean } | null>(null);
  const keyItems = $derived(
    iKeys
      .filter((k) => k.status.state === 'active' && (!iForm.team || k.spec.team === iForm.team) && canWriteKey(k.spec.team, k.spec.organization))
      .map((k) => ({ value: k.metadata.name, label: k.metadata.name, hint: k.spec.team ?? k.spec.organization })),
  );
  async function openIssue() {
    iForm = blankIssue();
    iError = null;
    iErr = {};
    iOpen = true;
    try {
      iKeys = await apiKeys.list();
    } catch (e) {
      iError = formErrorOf(e, 'API-Keys laden');
    }
  }
  async function submitIssue() {
    const e: Record<string, string> = {};
    if (!iForm.apiKey) e.apiKey = 'API-Key wählen.';
    iErr = e;
    iError = null;
    if (Object.keys(e).length) return;
    iBusy = true;
    try {
      const r = await issueRun({
        apiKey: iForm.apiKey,
        agent: iForm.agent.trim() || null,
        subject: iForm.subject.trim() || null,
        trigger: {
          kind: iForm.kind as Run['trigger']['kind'],
          ...(iForm.ref.trim() ? { ref: iForm.ref.trim() } : {}),
          ...(iForm.trusted ? { trusted: iForm.trusted === 'true' } : {}),
        },
        ttlSecs: iForm.ttl ? Number(iForm.ttl) : null,
      });
      iOpen = false;
      issuedInfo = { runId: r.runId, expiresAt: r.expiresAt, tainted: r.tainted };
      issuedToken = r.token;
      void list.first();
    } catch (err) {
      iError = formErrorOf(err, 'Laufkennung ausstellen');
    } finally {
      iBusy = false;
    }
  }

  const columns: Column<Run>[] = [
    { id: 'time', label: 'Beginn', cell: timeCell },
    { id: 'status', label: 'Zustand', cell: statusCell },
    { id: 'agent', label: 'Agent / Subjekt', cell: agentCell, from: 'md' },
    { id: 'trigger', label: 'Auslöser / Session', cell: triggerCell },
    { id: 'key', label: 'Key / Team', cell: keyCell, from: 'lg' },
    { id: 'calls', label: 'Aufrufe', cell: callsCell, align: 'right', from: 'sm' },
    { id: 'actions', label: 'Aktionen', cell: actionsCell, align: 'right' },
  ];
</script>

{#snippet timeCell(r: Run)}
  <a href={href(`/runs/${r.id}`)} class="num block text-sm hover:text-accent-text" title={r.id} data-testid="run-link">
    {clockTime(Date.parse(r.createdAt))}<span class="block text-xs text-fg-subtle">{ago(Date.parse(r.createdAt))}</span>
  </a>
{/snippet}
{#snippet statusCell(r: Run)}
  {@const st = runStatus(r)}
  <span class="flex flex-wrap items-center gap-1" data-testid="run-flags">
    <Badge tone={st.tone} dot>{st.label}</Badge>
    {#if r.origin === 'auto'}<Badge tone="info" icon="eye">auto</Badge>{/if}
    {#if r.tainted}<Badge tone="warning" icon="alert">tainted</Badge>{/if}
    {#if r.sensitive}<Badge tone="warning" icon="lock">sensitive</Badge>{/if}
    {#if r.denied > 0}<Badge tone="danger" icon="ban">{num(r.denied)} abgelehnt</Badge>{/if}
  </span>
{/snippet}
{#snippet agentCell(r: Run)}
  <span class="block font-mono text-sm">{r.agent ?? '–'}</span>
  <span class="block text-xs text-fg-muted">{r.subject ?? ''}</span>
{/snippet}
{#snippet triggerCell(r: Run)}
  {@const o = runOriginText(r)}
  <span class={['block text-sm', r.origin !== 'auto' && 'font-mono']}>{o.title}</span>
  <span class="block text-xs text-fg-muted">{o.sub}</span>
{/snippet}
{#snippet keyCell(r: Run)}
  <span class="block font-mono text-sm text-fg-muted">{r.apiKey}</span>
  <span class="block text-xs text-fg-subtle">{r.team ?? r.organization ?? ''}</span>
{/snippet}
{#snippet callsCell(r: Run)}<span class="num text-sm" title="LLM-Anfragen / Tool-Aufrufe">{num(r.llmCalls)} / {num(r.toolCalls)}</span>{/snippet}
{#snippet actionsCell(r: Run)}
  {#if r.status === 'active' && r.origin !== 'auto' && writable(r)}
    <Button size="sm" variant="ghost" icon="ban" onclick={() => askRevoke(r)} data-testid="run-revoke">Sperren</Button>
  {/if}
{/snippet}

<PageHeader title="Läufe" description="Agentenläufe – mit Laufkennung oder automatisch je Session (runs.auto). Zustand, Flags, Aufrufe; jeder Lauf ist über seine Zeitleiste lückenlos nachvollziehbar. Team aus dem Kontext oben.">
  {#snippet actions()}
    <Button variant={live ? 'secondary' : 'ghost'} icon={live ? 'activity' : 'clock'} aria-pressed={live} onclick={() => (live = !live)} data-testid="runs-live">{live ? 'Live' : 'Pausiert'}</Button>
    <Button icon="refresh" onclick={() => list.first()} loading={list.loading}>Aktualisieren</Button>
    {#if canWriteSomething()}
      <Button variant="primary" icon="plus" onclick={openIssue} data-testid="runs-issue">Laufkennung ausstellen</Button>
      <Button variant="danger" icon="ban" onclick={askKill} data-testid="runs-kill">Not-Aus</Button>
    {/if}
  {/snippet}
</PageHeader>

<Card flush testid="runs-card">
  <div class="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2.5" data-testid="run-filters">
    <div class="w-36">
      <Select size="sm" label="Zustand" bind:value={f.status} items={[{ value: '', label: 'Alle Zustände' }, { value: 'active', label: 'aktiv' }, { value: 'revoked', label: 'gesperrt' }, { value: 'expired', label: 'abgelaufen' }]} />
    </div>
    <div class="w-40">
      <Select size="sm" label="Herkunft" bind:value={f.origin} items={[{ value: '', label: 'Alle Läufe' }, { value: 'token', label: 'mit Laufkennung' }, { value: 'auto', label: 'automatisch (Session)' }]} />
    </div>
    <div class="w-40">
      <Select size="sm" label="Flags" bind:value={f.flag} items={[{ value: '', label: 'Flags: alle' }, { value: 'tainted', label: 'tainted' }, { value: 'sensitive', label: 'sensitive' }, { value: 'denied', label: 'mit Ablehnungen' }]} />
    </div>
    <div class="w-36">
      <Select size="sm" label="Zeitraum" bind:value={f.period} items={[{ value: '', label: 'Gesamter Zeitraum' }, { value: '24h', label: 'letzte 24 h' }, { value: '7d', label: 'letzte 7 Tage' }, { value: '30d', label: 'letzte 30 Tage' }]} />
    </div>
    <div class="w-40"><Select size="sm" label="Suchfeld" bind:value={field} items={FIELDS} /></div>
    <input class={[input, 'h-8 w-56 text-sm']} aria-label="Suchwert" placeholder={field === 'triggerRef' ? 'z. B. OPS-1234 oder OPS-*' : 'exakter Wert, Enter'} bind:value={text} onchange={applyText} onkeydown={(e) => e.key === 'Enter' && applyText()} data-testid="run-search" />
    <Button size="sm" variant="ghost" onclick={reset}>Zurücksetzen</Button>
  </div>
  <AsyncState loader={list}>
    {#snippet children(rows)}
      <DataTable {rows} {columns} server={list} filtered={Object.values(f).some(Boolean)} key={(r) => r.id} caption="Läufe" dense testid="runs-table" onrowclick={(r) => navigate(`/runs/${r.id}`)} resetFilters={reset}>
        {#snippet empty()}<EmptyState icon="activity" title="Noch keine Läufe" text="Sobald Anwendungen über das Gateway Modelle oder MCP-Tools aufrufen, erscheint je Session automatisch ein Lauf (runs.auto). Agenten mit eigener Laufkennung (POST /v1/runs, Header x-aigw-run) sind zusätzlich sperrbar." />{/snippet}
      </DataTable>
    {/snippet}
  </AsyncState>
</Card>

<ConfirmDialog bind:open={revokeOpen} title="Lauf sperren?" confirmLabel="Lauf sperren" icon="ban" onconfirm={doRevoke} testid="run-revoke-dialog">
  <p class="text-base text-fg-muted">
    Der Lauf <span class="font-mono text-fg">{target?.agent ?? target?.id}</span>{target?.trigger.ref ? ` (${target.trigger.ref})` : ''} bekommt danach
    <strong class="text-fg">weder Tools noch Modelle</strong>. Die Sperre ist endgültig und steht im Audit-Log.
  </p>
  <label class="mt-3 block text-sm font-medium text-fg" for="run-reason">Grund (optional)</label>
  <input id="run-reason" class={[input, 'mt-1 w-full']} bind:value={reason} maxlength="1024" data-testid="run-reason" />
</ConfirmDialog>

<ConfirmDialog bind:open={killOpen} title="Not-Aus: alle aktiven Läufe sperren?" confirmLabel="Alle Läufe sperren" icon="ban" onconfirm={doKill} testid="runs-kill-dialog">
  <p class="text-base text-fg-muted">Sperrt sofort <strong class="text-fg">alle aktiven Läufe</strong> eines Keys oder Teams. Für „gar nichts mehr“ zusätzlich den Key sperren.</p>
  <div class="mt-3 grid gap-3 sm:grid-cols-[10rem_1fr]">
    <Select label="Ziel" bind:value={killKind} items={[{ value: 'team', label: 'Team' }, { value: 'apiKey', label: 'Key' }]} />
    <div>
      <label class="block text-sm font-medium text-fg" for="kill-name">{killKind === 'team' ? 'Team' : 'Key'} (Name)</label>
      <input id="kill-name" class={[input, 'mt-1 w-full']} bind:value={killName} data-testid="kill-name" />
    </div>
  </div>
  <label class="mt-3 block text-sm font-medium text-fg" for="kill-reason">Grund (optional)</label>
  <input id="kill-reason" class={[input, 'mt-1 w-full']} bind:value={killReason} maxlength="1024" data-testid="kill-reason" />
</ConfirmDialog>

<FormDialog
  bind:open={iOpen}
  title="Laufkennung ausstellen"
  description="Für Agenten ohne eigenen Zugriff auf POST /v1/runs. Die Kennung wird nur einmal angezeigt und gilt zusammen mit dem gewählten API-Key."
  busy={iBusy}
  error={iError}
  submitLabel="Ausstellen"
  onsubmit={submitIssue}
  testid="run-issue-form"
>
  <Field label="Team" optional hint="grenzt die Auswahl der Keys ein">
    {#snippet children({ id })}<Select {id} bind:value={iForm.team} onchange={() => (iForm.apiKey = '')} items={[{ value: '', label: 'Alle Teams' }, ...catalog.teams.map((t) => ({ value: t.metadata.name, label: t.metadata.name }))]} />{/snippet}
  </Field>
  <Field label="API-Key" required error={iErr.apiKey} hint="Der Agent sendet die Kennung zusammen mit diesem Key (nur aktive Keys).">
    {#snippet children({ id, describedby, invalid })}<Select {id} {describedby} {invalid} bind:value={iForm.apiKey} items={keyItems} placeholder={keyItems.length ? 'Key wählen …' : 'kein aktiver Key'} />{/snippet}
  </Field>
  <Field label="Agent" optional hint="Name des Agenten, z. B. claude-code">
    {#snippet children({ id, describedby })}<Input {id} bind:value={iForm.agent} aria-describedby={describedby} maxlength={128} autocomplete="off" placeholder="claude-code" />{/snippet}
  </Field>
  <Field label="Subjekt" optional hint="Mensch, in dessen Auftrag der Lauf läuft (Zuordnung, keine Anmeldung)">
    {#snippet children({ id, describedby })}<Input {id} bind:value={iForm.subject} aria-describedby={describedby} maxlength={256} autocomplete="off" placeholder="alice@example.org" />{/snippet}
  </Field>
  <Field label="Auslöser">
    {#snippet children({ id })}<Select {id} bind:value={iForm.kind} items={TRIGGERS} />{/snippet}
  </Field>
  <Field label="Bezug" optional hint="z. B. Ticket-Schlüssel oder Message-ID (durchsuchbar)">
    {#snippet children({ id, describedby })}<Input {id} bind:value={iForm.ref} aria-describedby={describedby} maxlength={512} autocomplete="off" placeholder="OPS-1234" />{/snippet}
  </Field>
  <Field label="Vertrauenswürdig" hint="Nicht vertrauenswürdige Auslöser starten den Lauf als „tainted“ (schreibende Tools brauchen dann ggf. Freigaben).">
    {#snippet children({ id, describedby })}<Select {id} {describedby} bind:value={iForm.trusted} items={[{ value: '', label: 'Standard (nur „manuell“ ist vertrauenswürdig)' }, { value: 'true', label: 'ja' }, { value: 'false', label: 'nein – Lauf startet tainted' }]} />{/snippet}
  </Field>
  <Field label="Gültigkeit" hint="höchstens runs.max_ttl_secs und nie länger als der Key">
    {#snippet children({ id, describedby })}<Select {id} {describedby} bind:value={iForm.ttl} items={TTLS} />{/snippet}
  </Field>
</FormDialog>

<SecretDialog
  bind:secret={issuedToken}
  title="Laufkennung ausgestellt"
  description={issuedInfo ? `Lauf ${issuedInfo.runId} · gültig bis ${new Date(issuedInfo.expiresAt).toLocaleString('de-DE')}${issuedInfo.tainted ? ' · startet tainted' : ''}` : undefined}
  noun="Laufkennung"
  note="Die Laufkennung wird nicht gespeichert und kann später nicht erneut angezeigt werden. Bei Verlust: neue Kennung ausstellen und die alte sperren."
  snippet={issuedInfo ? { title: 'Als Header senden (zusammen mit dem API-Key)', code: 'x-aigw-run: <Laufkennung>' } : null}
  ondone={() => (issuedInfo = null)}
/>
