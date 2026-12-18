<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Detailseite eines Nutzers (AIGW-194, /users/{name}): Übersicht (Profil, Rollen, Teams, Modelle, Limits,
  // Budgetverbrauch, Keys des Nutzers, Einladung), Nutzung des wirksamen Nutzers (AIGW-193) und Audit-Verlauf.
  import { Tabs } from 'bits-ui';
  import { listPage } from '../../lib/api/client';
  import { apiKeys, users, type ApiKey, type User } from '../../lib/api/resources';
  import AsyncState from '../../lib/admin/AsyncState.svelte';
  import AuditTrail from '../../lib/admin/AuditTrail.svelte';
  import BudgetMeters from '../../lib/admin/BudgetMeters.svelte';
  import DetailLayout from '../../lib/admin/DetailLayout.svelte';
  import { Loader } from '../../lib/admin/errors.svelte';
  import LimitList from '../../lib/admin/LimitList.svelte';
  import UsagePanel from '../../lib/admin/UsagePanel.svelte';
  import { detailPath } from '../../lib/nav';
  import { canAdminWrite } from '../../lib/rbac.svelte';
  import { href } from '../../lib/router.svelte';
  import { bindingLabel } from '../../lib/session.svelte';
  import Badge from '../../lib/ui/Badge.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import { keyStatus } from '../keys/keyState';
  import EntityFormDialog from './EntityFormDialog.svelte';
  import InvitationPanel from './InvitationPanel.svelte';

  let { name }: { name: string } = $props();

  const data = new Loader(async () => {
    const [user, keys] = await Promise.all([users.get(name).then((r) => r.data as User), listPage<ApiKey>(apiKeys.path, { user: name }, 50)]);
    return { user, keys };
  });
  let formOpen = $state(false);
  // Nach dem Speichern neu laden; der Schlüssel erneuert auch die Budgetanzeige.
  let version = $state(0);
</script>

<AsyncState loader={data}>
  {#snippet children({ user, keys })}
    {@const s = user.spec}
    <DetailLayout
      yaml="kinds=User&name={encodeURIComponent(user.metadata.name)}"
      back="/teams?tab=user"
      backLabel="Alle Nutzer"
      title={user.metadata.name}
      subtitle={[s.displayName, s.email].filter(Boolean).join(' · ') || 'Nutzer'}
      tabs={[
        { value: 'overview', label: 'Übersicht' },
        { value: 'usage', label: 'Nutzung' },
        { value: 'audit', label: 'Audit' },
      ]}
      testid="user-detail"
    >
      {#snippet actions()}
        <Button size="sm" icon="key" href={href(`/keys?user=${encodeURIComponent(name)}`)}>Keys</Button>
        {#if canAdminWrite()}<Button size="sm" icon="pencil" onclick={() => (formOpen = true)} data-testid="edit-entity">Bearbeiten</Button>{/if}
      {/snippet}
      <Tabs.Content value="overview" class="flex flex-col gap-4">
        <div class="grid gap-4 lg:grid-cols-2">
          <Card title="Zugriff" description="gilt über alle Keys des Nutzers und für delegierte Anmeldungen">
            <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-base" data-testid="user-settings">
              <dt class="text-fg-muted">Rollen</dt>
              <dd class="flex flex-wrap gap-1">
                {#each s.roles ?? [] as r, i (i)}<Badge tone={r.role === 'admin' && !r.organization && !r.team ? 'accent' : 'neutral'}>{bindingLabel(r)}</Badge>{:else}<span class="text-sm text-fg-muted">nur über IdP-Gruppen</span>{/each}
              </dd>
              <dt class="text-fg-muted">Teams</dt>
              <dd class="flex flex-wrap gap-1">{#each s.teams ?? [] as t (t)}<a href={href(detailPath('team', t))}><Badge mono>{t}</Badge></a>{:else}<span class="text-sm text-fg-muted">keine</span>{/each}</dd>
              <dt class="text-fg-muted">Modelle</dt>
              <dd class="flex flex-wrap gap-1">{#each s.allowedModels ?? [] as m (m)}<a href={href(detailPath('model-group', m))}><Badge mono>{m}</Badge></a>{:else}<Badge tone="outline">Alle Modelle</Badge>{/each}</dd>
              <dt class="text-fg-muted">OIDC</dt>
              <dd>{#if s.oidcSubject}<Badge tone="success" dot>verknüpft</Badge>{:else}<Badge tone="neutral" dot>noch nicht angemeldet</Badge>{/if}</dd>
            </dl>
          </Card>
          <Card title="Limits"><LimitList limits={s.limits ?? []} /></Card>
        </div>
        <Card flush title="Budgetverbrauch" description="laufender Zeitraum">
          {#if s.budget}
            {#key version}<BudgetMeters level="user" {name} testid="user-budget" />{/key}
          {:else}
            <p class="px-4 pb-4 text-sm text-fg-muted">Kein Nutzerbudget – Budgets von Key, Team und Organisation gelten weiter.</p>
          {/if}
        </Card>
        <Card flush title="Keys" description={keys.nextCursor ? 'die ersten 50' : `${keys.items.length} Keys`}>
          {#snippet actions()}<Button size="sm" variant="ghost" iconRight="chevron-right" href={href(`/keys?user=${encodeURIComponent(name)}`)}>Alle</Button>{/snippet}
          <ul class="divide-y divide-line" data-testid="user-keys">
            {#each keys.items as k (k.metadata.name)}
              {@const st = keyStatus(k)}
              <li class="flex items-center gap-3 px-4 py-2">
                <a class="min-w-0 flex-1 truncate font-mono text-sm hover:text-accent-text" href={href(detailPath('key', k.metadata.name))}>{k.metadata.name}</a>
                {#if k.spec.team}<span class="font-mono text-xs text-fg-muted">{k.spec.team}</span>{/if}
                <Badge tone={st.tone} dot>{st.label}</Badge>
              </li>
            {:else}
              <li class="px-4 py-3 text-sm text-fg-muted">Dieser Nutzer besitzt keine Keys.</li>
            {/each}
          </ul>
        </Card>
        <InvitationPanel user={name} linked={!!s.oidcSubject} />
      </Tabs.Content>
      <Tabs.Content value="usage"><UsagePanel filter={{ user: name }} logsQuery="user={encodeURIComponent(name)}" /></Tabs.Content>
      <Tabs.Content value="audit"><Card flush><AuditTrail query={{ kind: 'user', object: name }} showObject={false} /></Card></Tabs.Content>
    </DetailLayout>
  {/snippet}
</AsyncState>

<EntityFormDialog
  bind:open={formOpen}
  kind="user"
  editName={name}
  onsaved={() => {
    version++;
    void data.reload();
  }}
/>
