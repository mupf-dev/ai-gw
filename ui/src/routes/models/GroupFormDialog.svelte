<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Modellgruppe anlegen/bearbeiten (Admin-API §2.2): Aliasse, Routing-Strategie, Fallback-Kette mit Auslösern,
  // Einstellungen (retry, circuitBreaker, healthCheck – vom Server mit dem Parser der Datenebene geprüft).
  import { Checkbox } from 'bits-ui';
  import { untrack } from 'svelte';
  import { FALLBACK_TRIGGERS, modelGroups, NAME_HINT, NAME_RE, ROUTING, type ModelGroup, type S } from '../../lib/api/resources';
  import { handleError, splitList } from '../../lib/admin/errors.svelte';
  import FormError from '../../lib/admin/FormError.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Dialog from '../../lib/ui/Dialog.svelte';
  import Field from '../../lib/ui/Field.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Input from '../../lib/ui/Input.svelte';
  import Select from '../../lib/ui/Select.svelte';
  import { btn, checkbox } from '../../lib/ui/styles';
  import SettingsEditor from './SettingsEditor.svelte';
  import { GROUP_SECTIONS } from './settings';

  let {
    open = $bindable(false),
    editName = null,
    groups,
    onsaved,
  }: { open?: boolean; editName?: string | null; groups: string[]; onsaved: (name: string) => void } = $props();

  // Fähigkeiten (F123): leer = nur Chat.
  const CAPABILITIES: { value: S['ModelCapability']; label: string }[] = [
    { value: 'chat', label: 'Chat' },
    { value: 'embeddings', label: 'Embeddings' },
    { value: 'images', label: 'Bilder' },
    { value: 'audio-transcription', label: 'Transkription' },
    { value: 'audio-speech', label: 'Sprachausgabe' },
  ];
  // Fähigkeiten für Clients (AIGW-179, `modelInfo`): leer/„automatisch“ = Gateway leitet ab bzw. lässt weg.
  const EFFORTS: S['ReasoningEffortLevel'][] = ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'];
  const TRI = [
    { value: 'auto', label: 'Automatisch', hint: 'Vom Gateway abgeleitet (z. B. Claude ab Generation 4) oder nicht angegeben' },
    { value: 'true', label: 'Ja' },
    { value: 'false', label: 'Nein' },
  ];
  const blankInfo = () => ({ displayName: '', reasoning: 'auto', vision: 'auto', tools: 'auto', caching: 'auto', schema: 'auto', efforts: [] as S['ReasoningEffortLevel'][], maxIn: '', maxOut: '' });
  const blank = () => ({ name: '', aliases: '', routing: 'weighted' as S['RoutingStrategy'], fallbacks: [] as S['Fallback'][], capabilities: ['chat'] as S['ModelCapability'][], settings: {} as Record<string, unknown>, info: blankInfo() });
  const tri = (v: boolean | null | undefined) => (v === true ? 'true' : v === false ? 'false' : 'auto');
  const fromTri = (v: string) => (v === 'true' ? true : v === 'false' ? false : undefined);
  const TOKEN_MAX = 100_000_000;
  const tokenErr = (v: string) => v.trim() !== '' && !(/^\d+$/.test(v.trim()) && +v > 0 && +v <= TOKEN_MAX);
  let settingsInvalid = $state(false);
  let form = $state(blank());
  let loaded = $state<ModelGroup | null>(null);
  let etag = $state<string | null>(null);
  let errors = $state<Record<string, string>>({});
  let formError = $state<string | null>(null);
  let busy = $state(false);
  let loading = $state(false);

  $effect(() => {
    if (!open) return;
    const n = editName;
    untrack(() => {
      errors = {};
      formError = null;
      if (n) void load(n);
      else {
        loaded = null;
        etag = null;
        form = blank();
      }
    });
  });

  async function load(name: string) {
    loading = true;
    try {
      const r = await modelGroups.get(name);
      loaded = r.data;
      etag = r.etag;
      const s = r.data.spec;
      form = {
        name,
        aliases: (s.aliases ?? []).join(', '),
        routing: s.routing ?? 'weighted',
        fallbacks: (s.fallbacks ?? []).map((f) => ({ modelGroup: f.modelGroup, on: [...(f.on ?? [])] })),
        capabilities: s.capabilities?.length ? [...s.capabilities] : ['chat'],
        settings: { ...((s.settings ?? {}) as Record<string, unknown>) },
        info: {
          displayName: s.modelInfo?.displayName ?? '',
          reasoning: tri(s.modelInfo?.reasoning),
          vision: tri(s.modelInfo?.vision),
          tools: tri(s.modelInfo?.tools),
          caching: tri(s.modelInfo?.promptCaching),
          schema: tri(s.modelInfo?.responseSchema),
          efforts: [...(s.modelInfo?.reasoningEfforts ?? [])],
          maxIn: s.modelInfo?.maxInputTokens != null ? String(s.modelInfo.maxInputTokens) : '',
          maxOut: s.modelInfo?.maxOutputTokens != null ? String(s.modelInfo.maxOutputTokens) : '',
        },
      };
    } catch (e) {
      handleError(e, { action: 'Modellgruppe laden' });
      open = false;
    } finally {
      loading = false;
    }
  }


  async function submit(ev: SubmitEvent) {
    ev.preventDefault();
    const e: Record<string, string> = {};
    if (!editName && !NAME_RE.test(form.name)) e.name = 'Ungültiger Name: a-z, 0-9, „-“, „.“, „_“, beginnt alphanumerisch.';
    const aliases = splitList(form.aliases);
    if (aliases.some((a) => /[\s\p{Cc}]/u.test(a) || a.length > 256)) e.aliases = 'Aliasse ohne Leer-/Steuerzeichen, max. 256 Zeichen.';
    const settings = $state.snapshot(form.settings);
    if (settingsInvalid) e.settings = 'Einstellungen prüfen (ungültige Zahl bzw. kein gültiges JSON).';
    if (form.fallbacks.some((f) => !f.modelGroup)) e.fallbacks = 'Jeder Fallback braucht eine Ziel-Gruppe.';
    if (!form.capabilities.length) e.capabilities = 'Mindestens eine Fähigkeit wählen.';
    const inf = form.info;
    if (inf.displayName.length > 128) e.displayName = 'Höchstens 128 Zeichen.';
    if (tokenErr(inf.maxIn)) e.maxIn = 'Ganze Zahl zwischen 1 und 100 000 000.';
    if (tokenErr(inf.maxOut)) e.maxOut = 'Ganze Zahl zwischen 1 und 100 000 000.';
    if (inf.reasoning === 'false' && inf.efforts.length) e.efforts = 'Reasoning-Stufen nur mit Reasoning.';
    errors = e;
    formError = null;
    if (Object.keys(e).length) return;
    const name = editName ?? form.name;
    const info: S['ModelGroupInfo'] = {};
    if (inf.displayName.trim()) info.displayName = inf.displayName.trim();
    const r = fromTri(inf.reasoning);
    const v = fromTri(inf.vision);
    const t = fromTri(inf.tools);
    if (r !== undefined) info.reasoning = r;
    if (v !== undefined) info.vision = v;
    if (t !== undefined) info.tools = t;
    const c = fromTri(inf.caching);
    const sc = fromTri(inf.schema);
    if (c !== undefined) info.promptCaching = c;
    if (sc !== undefined) info.responseSchema = sc;
    if (inf.efforts.length) info.reasoningEfforts = EFFORTS.filter((x) => inf.efforts.includes(x));
    if (inf.maxIn.trim()) info.maxInputTokens = +inf.maxIn;
    if (inf.maxOut.trim()) info.maxOutputTokens = +inf.maxOut;
    const spec: S['ModelGroupSpec'] = {
      ...(loaded?.spec ?? {}),
      aliases,
      routing: form.routing,
      fallbacks: form.fallbacks.map((f) => ({ modelGroup: f.modelGroup, on: f.on?.length ? f.on : [] })),
      // Nur Chat = Standard (Feld weglassen).
      capabilities: form.capabilities.length === 1 && form.capabilities[0] === 'chat' ? [] : CAPABILITIES.map((c) => c.value).filter((c) => form.capabilities.includes(c)),
      settings: (settings ?? {}) as S['ModelGroupSpec']['settings'],
      modelInfo: Object.keys(info).length ? info : undefined,
    };
    busy = true;
    try {
      if (editName) await modelGroups.update(name, { metadata: { name, labels: loaded?.metadata.labels ?? {} }, spec }, etag);
      else await modelGroups.create({ metadata: { name }, spec });
      open = false;
      onsaved(name);
    } catch (err) {
      handleError(err, { action: 'Modellgruppe speichern', form: (m) => (formError = m), reload: () => editName && load(editName) });
    } finally {
      busy = false;
    }
  }

  function toggleTrigger(i: number, t: S['FallbackTrigger'], on: boolean) {
    const cur = form.fallbacks[i].on ?? [];
    form.fallbacks[i].on = on ? [...cur, t] : cur.filter((x) => x !== t);
  }
  function move(i: number, d: -1 | 1) {
    const f = [...form.fallbacks];
    [f[i], f[i + d]] = [f[i + d], f[i]];
    form.fallbacks = f;
  }
  const targets = $derived(groups.filter((g) => g !== (editName ?? form.name)));
</script>

<Dialog bind:open title={editName ? `Modellgruppe „${editName}“ bearbeiten` : 'Modellgruppe anlegen'} description="Öffentlicher Modellname; Deployments dahinter werden nach Priorität und Strategie gewählt." size="lg" testid="group-form-dialog">
  {#if loading}
    <div class="h-40 animate-pulse rounded-md bg-skeleton" aria-busy="true"></div>
  {:else}
    <form id="group-form" class="grid gap-5 sm:grid-cols-2" onsubmit={submit} novalidate>
      {#if !editName}
        <Field label="Name" required hint={NAME_HINT} error={errors.name}>
          {#snippet children({ id, describedby, invalid })}
            <Input {id} bind:value={form.name} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="gpt-4o" autocomplete="off" />
          {/snippet}
        </Field>
      {/if}
      <Field label="Routing-Strategie">
        {#snippet children({ id })}
          <Select {id} bind:value={form.routing} items={ROUTING.map((r) => ({ value: r.value, label: r.label, hint: r.hint }))} />
        {/snippet}
      </Field>
      <Field label="Aliasse" optional hint="Weitere Modellnamen der Clients, mit Komma getrennt (z. B. openai/gpt-4o). Namen und Aliasse sind global eindeutig." error={errors.aliases} class="sm:col-span-2">
        {#snippet children({ id, describedby, invalid })}
          <Input {id} bind:value={form.aliases} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="gpt-4o-latest, openai/gpt-4o" autocomplete="off" />
        {/snippet}
      </Field>

      <fieldset class="flex flex-col gap-1.5 sm:col-span-2" data-testid="capabilities">
        <legend class="mb-1.5 text-sm font-medium text-fg">Fähigkeiten <span class="text-xs font-normal text-fg-subtle">(Arten von Anfragen, die die Gruppe annimmt)</span></legend>
        <div class="flex flex-wrap gap-x-4 gap-y-1.5" role="group" aria-label="Fähigkeiten">
          {#each CAPABILITIES as c (c.value)}
            <label class="flex items-center gap-1.5 text-sm">
              <Checkbox.Root
                checked={form.capabilities.includes(c.value)}
                onCheckedChange={(v) => (form.capabilities = v ? [...form.capabilities, c.value] : form.capabilities.filter((x) => x !== c.value))}
                class={checkbox}
              >
                {#snippet children({ checked })}{#if checked}<Icon name="check" size={12} />{/if}{/snippet}
              </Checkbox.Root>
              {c.label}
            </label>
          {/each}
        </div>
        {#if errors.capabilities}<p class="flex items-center gap-1 text-xs text-danger-fg"><Icon name="alert" size={12} />{errors.capabilities}</p>{/if}
      </fieldset>

      <fieldset class="grid gap-3 sm:col-span-2 sm:grid-cols-3" data-testid="model-info">
        <legend class="mb-1.5 text-sm font-medium text-fg">Fähigkeiten für Clients <span class="text-xs font-normal text-fg-subtle">(GET /v1/models und /model_group/info; leer = automatisch bzw. nicht angegeben)</span></legend>
        <Field label="Anzeigename" optional error={errors.displayName} class="sm:col-span-3">
          {#snippet children({ id, describedby, invalid })}
            <Input {id} bind:value={form.info.displayName} aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="Claude Sonnet" autocomplete="off" />
          {/snippet}
        </Field>
        <Field label="Reasoning">
          {#snippet children({ id })}<Select {id} bind:value={form.info.reasoning} items={TRI} />{/snippet}
        </Field>
        <Field label="Bilder (Vision)">
          {#snippet children({ id })}<Select {id} bind:value={form.info.vision} items={TRI} />{/snippet}
        </Field>
        <Field label="Tools">
          {#snippet children({ id })}<Select {id} bind:value={form.info.tools} items={TRI} />{/snippet}
        </Field>
        <Field label="Prompt-Caching">
          {#snippet children({ id })}<Select {id} bind:value={form.info.caching} items={TRI} />{/snippet}
        </Field>
        <Field label="JSON-Schema">
          {#snippet children({ id })}<Select {id} bind:value={form.info.schema} items={TRI} />{/snippet}
        </Field>
        <div class="flex flex-col gap-1.5 sm:col-span-3">
          <span class="text-sm font-medium text-fg">Reasoning-Stufen <span class="text-xs font-normal text-fg-subtle">(keine = nicht angegeben)</span></span>
          <div class="flex flex-wrap gap-x-4 gap-y-1.5" role="group" aria-label="Reasoning-Stufen">
            {#each EFFORTS as ef (ef)}
              <label class="flex items-center gap-1.5 text-sm">
                <Checkbox.Root
                  checked={form.info.efforts.includes(ef)}
                  onCheckedChange={(c) => (form.info.efforts = c ? [...form.info.efforts, ef] : form.info.efforts.filter((x) => x !== ef))}
                  class={checkbox}
                >
                  {#snippet children({ checked })}{#if checked}<Icon name="check" size={12} />{/if}{/snippet}
                </Checkbox.Root>
                {ef}
              </label>
            {/each}
          </div>
          {#if errors.efforts}<p class="flex items-center gap-1 text-xs text-danger-fg"><Icon name="alert" size={12} />{errors.efforts}</p>{/if}
        </div>
        <Field label="Kontextfenster (Eingabe-Tokens)" optional error={errors.maxIn}>
          {#snippet children({ id, describedby, invalid })}
            <Input {id} bind:value={form.info.maxIn} inputmode="numeric" aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="200000" autocomplete="off" />
          {/snippet}
        </Field>
        <Field label="Max. Ausgabe-Tokens" optional error={errors.maxOut}>
          {#snippet children({ id, describedby, invalid })}
            <Input {id} bind:value={form.info.maxOut} inputmode="numeric" aria-describedby={describedby} aria-invalid={invalid || undefined} placeholder="64000" autocomplete="off" />
          {/snippet}
        </Field>
      </fieldset>

      <fieldset class="flex flex-col gap-2 sm:col-span-2" data-testid="fallbacks">
        <legend class="mb-1.5 text-sm font-medium text-fg">Fallback-Kette <span class="text-xs font-normal text-fg-subtle">(in Reihenfolge, ohne Zyklen)</span></legend>
        {#each form.fallbacks as f, i (i)}
          <div class="flex flex-col gap-2 rounded-lg border border-line bg-surface-2 p-2.5">
            <div class="flex items-center gap-2">
              <span class="num w-5 text-sm text-fg-subtle">{i + 1}.</span>
              <div class="min-w-0 flex-1">
                <Select label="Ziel-Gruppe {i + 1}" bind:value={f.modelGroup} items={targets.map((g) => ({ value: g, label: g }))} placeholder="Ziel-Gruppe wählen …" />
              </div>
              <button type="button" class={btn('ghost', 'icon-sm')} aria-label="Fallback {i + 1} nach oben" disabled={i === 0} onclick={() => move(i, -1)}><Icon name="arrow-up" size={14} /></button>
              <button type="button" class={btn('ghost', 'icon-sm')} aria-label="Fallback {i + 1} nach unten" disabled={i === form.fallbacks.length - 1} onclick={() => move(i, 1)}><Icon name="arrow-down" size={14} /></button>
              <button type="button" class={btn('ghost', 'icon-sm')} aria-label="Fallback {i + 1} entfernen" onclick={() => (form.fallbacks = form.fallbacks.filter((_, j) => j !== i))}><Icon name="x" size={14} /></button>
            </div>
            <div class="flex flex-wrap gap-x-4 gap-y-1.5 pl-7" role="group" aria-label="Auslöser für Fallback {i + 1} (keiner = jeder Fehler)">
              {#each FALLBACK_TRIGGERS.filter((t) => t.value !== 'any') as t (t.value)}
                <label class="flex items-center gap-1.5 text-sm">
                  <Checkbox.Root checked={(f.on ?? []).includes(t.value)} onCheckedChange={(c) => toggleTrigger(i, t.value, c)} class={checkbox}>
                    {#snippet children({ checked })}{#if checked}<Icon name="check" size={12} />{/if}{/snippet}
                  </Checkbox.Root>
                  {t.label}
                </label>
              {/each}
            </div>
          </div>
        {/each}
        {#if errors.fallbacks}<p class="flex items-center gap-1 text-xs text-danger-fg"><Icon name="alert" size={12} />{errors.fallbacks}</p>{/if}
        <div>
          <Button size="sm" icon="plus" disabled={targets.length === 0} onclick={() => (form.fallbacks = [...form.fallbacks, { modelGroup: '', on: [] }])}>Fallback hinzufügen</Button>
        </div>
      </fieldset>

      <section class="flex flex-col gap-1.5 sm:col-span-2" aria-label="Einstellungen">
        <h3 class="text-sm font-medium text-fg">Einstellungen <span class="text-xs font-normal text-fg-subtle">(leer = Standard; vom Server mit dem Parser der Datenebene geprüft)</span></h3>
        <SettingsEditor bind:value={form.settings} bind:invalid={settingsInvalid} sections={GROUP_SECTIONS} />
        {#if errors.settings}<p class="flex items-center gap-1 text-xs text-danger-fg"><Icon name="alert" size={12} />{errors.settings}</p>{/if}
      </section>
      <div class="sm:col-span-2"><FormError message={formError} /></div>
    </form>
  {/if}
  {#snippet footer()}
    <Button variant="secondary" onclick={() => (open = false)}>Abbrechen</Button>
    <Button variant="primary" type="submit" form="group-form" icon="check" loading={busy} disabled={busy || loading} data-testid="group-form-submit">
      {editName ? 'Speichern' : 'Anlegen'}
    </Button>
  {/snippet}
</Dialog>
