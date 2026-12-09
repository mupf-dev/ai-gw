<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Budget-Editor (AIGW-150) für Organisation, Team, Key (`tenant`) und Deployment (`deployment`): an/aus, Betrag,
  // Zeitraum, Warnschwellen (1–100, sortiert, eindeutig), harte Grenze (nur tenant), Durchsetzung strict/soft
  // (nur bei harter Grenze) und „Umschalten bei %“ (nur Deployment). Umwandlung/Prüfung in ./budget.ts;
  // der Aufrufer prüft beim Speichern mit `validateBudget` und übergibt die Fehler über `errors`.
  import { RadioGroup, Switch } from 'bits-ui';
  import Field from '../ui/Field.svelte';
  import Icon from '../ui/Icon.svelte';
  import Input from '../ui/Input.svelte';
  import Select from '../ui/Select.svelte';
  import { btn, input, switchRoot, switchThumb } from '../ui/styles';
  import { normalizeWarn, parseWarn, PERIOD_OPTIONS, type BudgetErrors, type BudgetForm, type BudgetVariant } from './budget';

  let {
    value = $bindable(),
    variant = 'tenant',
    errors = {},
    currency = '',
    testid = 'budget-editor',
  }: { value: BudgetForm; variant?: BudgetVariant; errors?: BudgetErrors; currency?: string; testid?: string } = $props();

  const uid = $props.id();
  let warnInput = $state('');
  let warnError = $state<string | null>(null);

  function addWarn() {
    const n = parseWarn(warnInput);
    if (n === null) {
      warnError = 'Ganze Zahl von 1 bis 100.';
      return;
    }
    warnError = null;
    value.warn = normalizeWarn([...value.warn, n]);
    warnInput = '';
  }
  const removeWarn = (p: number) => (value.warn = value.warn.filter((x) => x !== p));
  const hard = $derived(variant === 'deployment' || value.hardLimit);
  const ENFORCEMENT = [
    { v: 'strict', t: 'strict (empfohlen)', d: 'Reserviert die geschätzten Kosten vor dem Aufruf – auch parallele Anfragen überziehen nicht.' },
    { v: 'soft', t: 'soft', d: 'Prüft nur den bisherigen Verbrauch; gleichzeitige Anfragen können das Budget leicht überschreiten.' },
  ] as const;
</script>

<div class="flex flex-col gap-3" data-testid={testid}>
  <div class="flex items-center gap-3">
    <Switch.Root id="{uid}-on" bind:checked={value.enabled} class={switchRoot} data-testid="budget-enabled"><Switch.Thumb class={switchThumb} /></Switch.Root>
    <label for="{uid}-on" class="text-base">
      Budget festlegen
      <span class="text-sm text-fg-muted">– {value.enabled ? 'Kosten werden je Zeitraum gegen den Betrag gezählt' : 'aus: kein eigenes Budget (Budgets darüber gelten weiter)'}</span>
    </label>
  </div>

  {#if value.enabled}
    <div class="grid gap-3 rounded-lg border border-line bg-surface-2 p-3 sm:grid-cols-2">
      <Field label="Betrag{currency ? ` (${currency})` : ''}" required hint="Je Zeitraum, Abrechnungswährung (billing.currency)." error={errors.amount}>
        {#snippet children({ id, describedby, invalid })}
          <Input {id} bind:value={value.amount} inputmode="decimal" placeholder="z. B. 250" aria-describedby={describedby} aria-invalid={invalid || undefined} data-testid={variant === 'deployment' ? 'deployment-budget-amount' : 'budget-amount'} />
        {/snippet}
      </Field>
      <Field label="Zeitraum" hint={PERIOD_OPTIONS.find((p) => p.value === value.period)?.hint}>
        {#snippet children({ id, describedby })}
          <Select {id} {describedby} bind:value={value.period} items={PERIOD_OPTIONS} />
        {/snippet}
      </Field>

      <fieldset class="flex flex-col gap-1.5 sm:col-span-2" data-testid="budget-warn">
        <legend class="mb-1 text-sm font-medium text-fg">Warnschwellen <span class="text-xs font-normal text-fg-subtle">(Ereignis/Webhook budget.warning je Zeitraum)</span></legend>
        <div class="flex flex-wrap items-center gap-1.5">
          {#each value.warn as p (p)}
            <span class="inline-flex h-7 items-center gap-1 rounded-md border border-line bg-surface pl-2 text-sm num" data-testid="budget-warn-chip">
              {p} %
              <button type="button" class={btn('ghost', 'icon-sm')} aria-label="Warnschwelle {p} % entfernen" onclick={() => removeWarn(p)}><Icon name="x" size={12} /></button>
            </span>
          {:else}
            <span class="text-sm text-fg-muted">keine Warnschwellen</span>
          {/each}
          <span class="inline-flex items-center gap-1.5">
            <input
              class="{input.replace('w-full', 'w-24')} h-7"
              type="text"
              inputmode="numeric"
              aria-label="Warnschwelle in Prozent"
              aria-invalid={!!(warnError || errors.warn) || undefined}
              placeholder="z. B. 90"
              bind:value={warnInput}
              onkeydown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addWarn();
                }
              }}
              data-testid="budget-warn-input"
            />
            <button type="button" class={btn('secondary', 'sm')} onclick={addWarn} data-testid="budget-warn-add"><Icon name="plus" size={14} /> Hinzufügen</button>
          </span>
        </div>
        {#if warnError || errors.warn}<p class="flex items-center gap-1 text-xs text-danger-fg"><Icon name="alert" size={12} />{warnError ?? errors.warn}</p>{/if}
      </fieldset>

      {#if variant === 'tenant'}
        <div class="flex items-center gap-3 sm:col-span-2">
          <Switch.Root id="{uid}-hard" bind:checked={value.hardLimit} class={switchRoot} data-testid="budget-hard"><Switch.Thumb class={switchThumb} /></Switch.Root>
          <label for="{uid}-hard" class="text-base">
            Harte Grenze
            <span class="text-sm text-fg-muted">– {value.hardLimit ? 'bei Erreichen werden Anfragen abgelehnt (429 budget_exceeded)' : 'aus: nur warnen, Anfragen laufen weiter'}</span>
          </label>
        </div>
      {:else}
        <Field label="Umschalten bei %" optional hint="Reserve: ab diesem Verbrauch überspringt das Routing das Deployment (Standard 100)." error={errors.switchAt}>
          {#snippet children({ id, describedby, invalid })}
            <Input {id} bind:value={value.switchAt} inputmode="numeric" placeholder="100" aria-describedby={describedby} aria-invalid={invalid || undefined} data-testid="deployment-budget-switch" />
          {/snippet}
        </Field>
      {/if}

      {#if hard}
        <fieldset class="flex flex-col gap-1.5 sm:col-span-2">
          <legend class="mb-1 text-sm font-medium text-fg">Durchsetzung</legend>
          <RadioGroup.Root bind:value={value.enforcement} class="grid gap-2 sm:grid-cols-2" aria-label="Durchsetzung" data-testid="budget-enforcement">
            {#each ENFORCEMENT as o (o.v)}
              <RadioGroup.Item
                value={o.v}
                class="flex items-start gap-2.5 rounded-lg border border-line bg-surface p-3 text-left hover:border-line-strong data-[state=checked]:border-accent data-[state=checked]:bg-accent-soft"
                data-testid="budget-enforcement-{o.v}"
              >
                {#snippet children({ checked })}
                  <span class={['mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border', checked ? 'border-accent' : 'border-line-strong']}>
                    {#if checked}<span class="size-2 rounded-full bg-accent"></span>{/if}
                  </span>
                  <span>
                    <span class="block text-base font-medium text-fg">{o.t}</span>
                    <span class="block text-sm text-fg-muted">{o.d}</span>
                  </span>
                {/snippet}
              </RadioGroup.Item>
            {/each}
          </RadioGroup.Root>
        </fieldset>
      {/if}
    </div>
  {/if}
</div>
