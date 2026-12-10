<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // TLS & Post-Quanten (AIGW-148): wirksamer Schlüsselaustausch (`tls.key_exchange`) mit Herkunft, angebotene Gruppen,
  // TLS an den Listenern und ausgehandelte Gruppen seit dem Start dieser Instanz (eingehend/ausgehend). Ändern über
  // YAML, Umgebung (AIGW_TLS__KEY_EXCHANGE) oder die Startkonfiguration (Startup-Override, wirksam beim nächsten Start).
  import { tlsStatus } from '../../lib/api/tls';
  import { ORIGIN_LABEL } from '../../lib/api/startup';
  import AsyncState from '../../lib/admin/AsyncState.svelte';
  import { Loader } from '../../lib/admin/errors.svelte';
  import { num } from '../../lib/format';
  import { groupRows, isPostQuantum, KEY_EXCHANGE_HINT, KEY_EXCHANGE_LABEL, keyExchangeTone, pqShare, type HandshakeCounts } from '../../lib/tls';
  import Badge from '../../lib/ui/Badge.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Card from '../../lib/ui/Card.svelte';

  const st = new Loader(() => tlsStatus.get());
  const LISTENER: Record<string, string> = { data: 'Datenebene', control: 'Steuerebene', combined: 'Daten- und Steuerebene' };
</script>

{#snippet counts(title: string, c: HandshakeCounts, testid: string)}
  {@const share = pqShare(c)}
  <div class="min-w-0 flex-1 rounded-lg border border-line p-3" data-testid={testid}>
    <div class="flex items-center justify-between gap-2">
      <span class="text-sm font-medium">{title}</span>
      {#if share !== null}<Badge tone={share === 100 ? 'success' : share > 0 ? 'info' : 'warning'}>{share} % hybrid</Badge>{/if}
    </div>
    {#if c.total === 0}
      <p class="mt-2 text-sm text-fg-muted">Noch keine TLS-Handshakes seit dem Start.</p>
    {:else}
      <ul class="mt-2 flex flex-col gap-1 text-sm">
        {#each groupRows(c) as r (r.group)}
          <li class="flex items-center justify-between gap-2">
            <span class="font-mono text-xs">{r.group}{#if r.pq}<Badge tone="accent" class="ml-2">PQ</Badge>{/if}</span>
            <span class="num">{num(r.count)}</span>
          </li>
        {/each}
      </ul>
    {/if}
    {#if c.failed > 0}<p class="mt-2 text-sm text-warning-fg">{num(c.failed)} gescheiterte Handshakes</p>{/if}
  </div>
{/snippet}

<Card title="TLS & Post-Quanten" description="Schlüsselaustausch im TLS-Handshake (hybrid X25519MLKEM768 nach ML-KEM/FIPS 203) für TLS-Listener und ausgehende Verbindungen. Zähler je Instanz seit dem Start." testid="tls-status">
  {#snippet actions()}
    <Button icon="refresh" size="sm" onclick={() => st.reload()} aria-label="TLS-Status neu laden">Neu laden</Button>
  {/snippet}
  <AsyncState loader={st}>
    {#snippet children(s)}
      <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-base">
        <dt class="text-fg-muted">Schlüsselaustausch</dt>
        <dd class="flex flex-wrap items-center gap-2" data-testid="tls-key-exchange">
          <Badge tone={keyExchangeTone(s.keyExchange)} icon={s.keyExchange === 'classic' ? 'alert' : 'shield'}>{KEY_EXCHANGE_LABEL[s.keyExchange]}</Badge>
          <span class="font-mono text-xs text-fg-muted">{s.keyExchange}</span>
          <Badge tone="outline">{ORIGIN_LABEL[s.origin]}</Badge>
        </dd>
        <dt class="sr-only">Erläuterung</dt>
        <dd class="col-span-2 text-sm text-fg-muted">{KEY_EXCHANGE_HINT[s.keyExchange]}</dd>
        <dt class="text-fg-muted">Gruppen</dt>
        <dd class="flex flex-wrap gap-1" data-testid="tls-groups">
          {#each s.groups as g, i (g)}<Badge tone={isPostQuantum(g) ? 'accent' : 'neutral'} mono>{i + 1}. {g}</Badge>{/each}
        </dd>
        <dt class="text-fg-muted">Listener</dt>
        <dd class="flex flex-col gap-1 text-sm" data-testid="tls-listeners">
          {#each s.listeners as l (l.listener)}
            <span>
              {LISTENER[l.listener] ?? l.listener}:
              {#if l.tls}<Badge tone="success" icon="lock">TLS am Gateway</Badge> <span class="font-mono text-xs text-fg-muted">{l.keyExchange}</span>{:else}<span class="text-fg-muted">Klartext – TLS am Reverse Proxy</span>{/if}
            </span>
          {/each}
        </dd>
      </dl>
      <div class="mt-4 flex flex-col gap-3 sm:flex-row">
        {@render counts('Eingehend (TLS-Listener)', s.inbound, 'tls-inbound')}
        {@render counts('Ausgehend (Anbieter, MCP, Webhooks …)', s.outbound, 'tls-outbound')}
      </div>
    {/snippet}
  </AsyncState>
</Card>
