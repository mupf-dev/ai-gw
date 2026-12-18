<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Limits & Budgets (AIGW-77): Budgetverbrauch aller Ebenen im laufenden Zeitraum (GET /usage/budgets) mit
  // Meter (80 %/95 %) und Hinweise zu ungenau wirkenden Limits (GET /usage/limit-warnings, F29).
  // AIGW-150/189: je Zeile „Bearbeiten“ öffnet das Formular des Trägers (Organisation, Team, Nutzer, Key, Deployment) mit
  // dem Budget-Editor; ohne Schreibrecht bzw. im Nur-YAML-Modus (canWrite) gibt es den Einstieg nicht.
  import { ToggleGroup } from 'bits-ui';
  import { listPage } from '../lib/api/client';
  import { modelGroups, type ModelGroup, type S } from '../lib/api/resources';
  import type { BudgetStatus } from '../lib/api/observe';
  import BudgetMeters from '../lib/admin/BudgetMeters.svelte';
  import LimitWarnings from '../lib/admin/LimitWarnings.svelte';
  import { catalog } from '../lib/context.svelte';
  import { canAdminWrite, canWrite, canWriteSomething } from '../lib/rbac.svelte';
  import { href } from '../lib/router.svelte';
  import { toast } from '../lib/toast.svelte';
  import Card from '../lib/ui/Card.svelte';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import { segment, segmentItem } from '../lib/ui/styles';
  import KeyFormDialog from './keys/KeyFormDialog.svelte';
  import DeploymentFormDialog from './models/DeploymentFormDialog.svelte';
  import EntityFormDialog from './teams/EntityFormDialog.svelte';

  let level = $state<'' | S['BudgetLevelName']>('');
  let meters = $state<ReturnType<typeof BudgetMeters>>();

  let entityOpen = $state(false);
  let entityKind = $state<'org' | 'team' | 'user'>('org');
  let keyOpen = $state(false);
  let depOpen = $state(false);
  let depGroup = $state('');
  let groups = $state<string[]>([]);
  let editName = $state<string | null>(null);

  function canEdit(b: BudgetStatus): boolean {
    switch (b.level) {
      case 'organization':
        return canWrite({ kind: 'organization', organization: b.targetName });
      case 'team': {
        const t = catalog.teams.find((x) => x.metadata.name === b.targetName);
        return !!t && canWrite({ kind: 'team', organization: t.spec.organization, team: b.targetName });
      }
      case 'api-key':
        // Organisation/Team des Keys stehen nicht in der Liste; endgültig entscheidet der Server (403).
        return canWriteSomething();
      case 'deployment':
        return canWrite({ kind: 'catalog' });
      case 'user':
        return canAdminWrite();
    }
    return false;
  }

  async function edit(b: BudgetStatus) {
    editName = b.targetName;
    if (b.level === 'organization' || b.level === 'team') {
      entityKind = b.level === 'organization' ? 'org' : 'team';
      entityOpen = true;
    } else if (b.level === 'user') {
      entityKind = 'user';
      entityOpen = true;
    } else if (b.level === 'api-key') {
      keyOpen = true;
    } else {
      depGroup = b.modelGroup ?? '';
      groups = await listPage<ModelGroup>(modelGroups.path, {}, 500)
        .then((p) => p.items.map((g) => g.metadata.name))
        .catch(() => (depGroup ? [depGroup] : []));
      depOpen = true;
    }
  }
  const saved = () => {
    meters?.reload();
  };
</script>

<PageHeader
  title="Limits & Budgets"
  description="Budgets je Organisation, Team, Key, Nutzer und Deployment mit Verbrauch im laufenden Zeitraum – „Bearbeiten“ öffnet das Formular des Objekts. Ratenlimits werden am jeweiligen Objekt gepflegt (Detailseiten)."
/>

<div class="flex flex-col gap-4">
  <LimitWarnings />
  <Card flush title="Budgets">
    {#snippet actions()}
      <ToggleGroup.Root type="single" value={level} onValueChange={(v) => (level = (v ?? '') as typeof level)} class={segment} aria-label="Ebene">
        <ToggleGroup.Item value="" class={segmentItem}>Alle</ToggleGroup.Item>
        <ToggleGroup.Item value="organization" class={segmentItem} data-testid="budget-level-organization">Organisationen</ToggleGroup.Item>
        <ToggleGroup.Item value="team" class={segmentItem} data-testid="budget-level-team">Teams</ToggleGroup.Item>
        <ToggleGroup.Item value="api-key" class={segmentItem} data-testid="budget-level-api-key">Keys</ToggleGroup.Item>
        <ToggleGroup.Item value="deployment" class={segmentItem} data-testid="budget-level-deployment">Deployments</ToggleGroup.Item>
        <ToggleGroup.Item value="user" class={segmentItem} data-testid="budget-level-user">Nutzer</ToggleGroup.Item>
      </ToggleGroup.Root>
    {/snippet}
    {#key level}
      <BudgetMeters bind:this={meters} level={level || undefined} testid="budget-list" onedit={edit} {canEdit}>
        {#snippet empty()}
          <p class="px-4 pb-4 text-center text-sm text-fg-muted" data-testid="budget-empty-hint">
            Budgets legst du am Objekt an: <a class="text-accent-text hover:underline" href={href('/teams')}>Organisationen, Teams &amp; Nutzer</a> (Bearbeiten → Budget),
            <a class="text-accent-text hover:underline" href={href('/keys')}>Keys</a> und Deployments unter
            <a class="text-accent-text hover:underline" href={href('/models')}>Modelle</a> – oder per YAML/GitOps (<span class="font-mono">spec.budget</span>).
          </p>
        {/snippet}
      </BudgetMeters>
    {/key}
  </Card>
</div>

<EntityFormDialog bind:open={entityOpen} kind={entityKind} {editName} onsaved={saved} />
<KeyFormDialog bind:open={keyOpen} {editName} oncreated={() => {}} onsaved={() => (toast('success', 'Key gespeichert'), saved())} />
<DeploymentFormDialog bind:open={depOpen} {editName} group={depGroup} {groups} onsaved={() => (toast('success', 'Deployment gespeichert'), saved())} />
