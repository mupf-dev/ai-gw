<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Startkonfiguration (AIGW-145). Oben die neustartpflichtigen Startwerte, die sich als Startup-Override ändern
  // lassen (wirksam beim nächsten Start): aktuell ↔ beim nächsten Start, „durch Deployment festgelegt“ für Werte aus
  // YAML/Umgebung (Configuration as Code hat Vorrang), Export als YAML-Schnipsel. Darunter die komplette wirksame
  // Startkonfiguration (gruppiert, durchsuchbar) mit Herkunft je Feld; Geheimnisse redigiert der Server.
  // Nur globale Admins (auch lesend).
  import { GROUP_LABEL, NULLABLE_BOOL, NULLABLE_STRING, ORIGIN_LABEL, ROLES, STARTUP_ENUMS, startupConfig, type EffectiveField, type OverrideField, type StartupOverridesView } from '../../lib/api/startup';
  import { showValue } from '../../lib/api/runtime';
  import { startupHint } from '../../lib/startupHints';
  import AsyncState from '../../lib/admin/AsyncState.svelte';
  import { handleError, Loader } from '../../lib/admin/errors.svelte';
  import FormDialog from '../../lib/admin/FormDialog.svelte';
  import { canWrite } from '../../lib/rbac.svelte';
  import { toast } from '../../lib/toast.svelte';
  import Badge from '../../lib/ui/Badge.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import CopyButton from '../../lib/ui/CopyButton.svelte';
  import Field from '../../lib/ui/Field.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Input from '../../lib/ui/Input.svelte';
  import Select from '../../lib/ui/Select.svelte';
  import { textarea } from '../../lib/ui/styles';

  const ov = new Loader(() => startupConfig.overrides());
  const eff = new Loader(() => startupConfig.effective());
  const writable = $derived(canWrite({ kind: 'global' }));

  type Kind = 'bool' | 'nbool' | 'enum' | 'number' | 'string' | 'nstring' | 'list' | 'numbers' | 'roles';
  function kindOf(f: OverrideField): Kind {
    if (NULLABLE_BOOL.has(f.path)) return 'nbool';
    if (NULLABLE_STRING.has(f.path)) return 'nstring';
    if (STARTUP_ENUMS[f.path]) return 'enum';
    if (f.path === 'server.roles') return 'roles';
    const v = f.base as unknown;
    if (typeof v === 'boolean') return 'bool';
    if (typeof v === 'number') return 'number';
    if (Array.isArray(v)) return f.path.endsWith('.ports') ? 'numbers' : 'list';
    return 'string';
  }

  let open = $state(false);
  let cur = $state<OverrideField | null>(null);
  let text = $state('');
  let roles = $state<string[]>([]);
  let busy = $state(false);
  let formError = $state<string | null>(null);

  function edit(f: OverrideField) {
    cur = f;
    formError = null;
    const v = (f.value !== undefined ? f.value : f.next) as unknown;
    const k = kindOf(f);
    roles = k === 'roles' ? [...((v as string[]) ?? [])] : [];
    text =
      k === 'list' || k === 'numbers'
        ? ((v as unknown[]) ?? []).join('\n')
        : k === 'nbool'
          ? v === null || v === undefined
            ? 'profile'
            : v
              ? 'true'
              : 'false'
          : k === 'bool'
            ? v
              ? 'true'
              : 'false'
            : String(v ?? '');
    open = true;
  }

  function parse(f: OverrideField): unknown {
    const k = kindOf(f);
    if (k === 'bool') return text === 'true';
    if (k === 'nbool') return text === 'profile' ? null : text === 'true';
    if (k === 'roles') {
      if (!roles.length) throw new Error('Mindestens eine Rolle');
      return ROLES.filter((r) => roles.includes(r));
    }
    if (k === 'number') {
      const n = Number(text.trim());
      if (text.trim() === '' || !Number.isFinite(n) || n < 0) throw new Error('Zahl ≥ 0 erwartet');
      return n;
    }
    const lines = text.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (k === 'numbers') {
      const ns = lines.map(Number);
      if (ns.some((n) => !Number.isInteger(n) || n < 1 || n > 65535)) throw new Error('Ports 1–65535');
      return ns;
    }
    if (k === 'list') return lines;
    if (k === 'nstring') return text.trim() || null;
    return text.trim();
  }

  /** Alle gespeicherten Overrides, mit `path` gesetzt (`value`) bzw. entfernt (`undefined`). */
  async function write(path: string, value: unknown) {
    const d = ov.data;
    if (!d) return;
    const values: Record<string, unknown> = {};
    for (const f of d.data.fields) if (f.value !== undefined) values[f.path] = f.value;
    if (value === undefined) delete values[path];
    else values[path] = value;
    await startupConfig.save(values, d.etag);
  }

  async function submit() {
    if (!cur) return;
    let value: unknown;
    try {
      value = parse(cur);
    } catch (e) {
      formError = e instanceof Error ? e.message : String(e);
      return;
    }
    busy = true;
    try {
      await write(cur.path, value);
      open = false;
      toast('success', 'Startwert gespeichert', `${cur.path} – wirksam nach dem nächsten Neustart`);
      void ov.reload();
    } catch (e) {
      handleError(e, { action: 'Startwert speichern', form: (m) => (formError = m), reload: () => void ov.reload() });
    } finally {
      busy = false;
    }
  }

  async function reset(f: OverrideField) {
    try {
      await write(f.path, undefined);
      toast('success', 'Override entfernt', `${f.path} – nach dem Neustart gilt wieder ${ORIGIN_LABEL[f.origin]}`);
      void ov.reload();
    } catch (e) {
      handleError(e, { action: 'Override entfernen', reload: () => void ov.reload() });
    }
  }

  function groups(d: StartupOverridesView): { key: string; fields: OverrideField[] }[] {
    const out: { key: string; fields: OverrideField[] }[] = [];
    for (const f of d.fields) {
      let g = out.find((x) => x.key === f.group);
      if (!g) out.push((g = { key: f.group, fields: [] }));
      g.fields.push(f);
    }
    return out;
  }

  let query = $state('');
  function sections(fields: EffectiveField[]): { key: string; fields: EffectiveField[] }[] {
    const q = query.trim().toLowerCase();
    const out: { key: string; fields: EffectiveField[] }[] = [];
    for (const f of fields) {
      if (q && !f.path.toLowerCase().includes(q) && !showValue(f.value).toLowerCase().includes(q) && !ORIGIN_LABEL[f.origin].toLowerCase().includes(q)) continue;
      let s = out.find((x) => x.key === f.section);
      if (!s) out.push((s = { key: f.section, fields: [] }));
      s.fields.push(f);
    }
    return out;
  }

  const originTone = (o: string): 'accent' | 'info' | 'neutral' | 'outline' => (o === 'override' || o === 'resource' ? 'accent' : o === 'env' ? 'info' : o === 'yaml' ? 'neutral' : 'outline');
</script>

<Card
  title="Startkonfiguration"
  description="Neustartpflichtige Startwerte. Änderungen hier gelten ab dem nächsten Start dieser und aller anderen Instanzen; per YAML-Datei oder AIGW_…-Umgebungsvariable gesetzte Werte haben Vorrang (Configuration as Code)."
  testid="startup-config"
>
  <AsyncState loader={ov}>
    {#snippet children(v)}
      {@const d = v.data}
      <div class="flex flex-col gap-4">
        {#if d.startup.error}
          <p class="flex gap-2 rounded-md bg-danger-bg px-3 py-2 text-sm text-danger-fg" data-testid="startup-error" role="alert">
            <Icon name="alert" size={14} class="mt-0.5" />
            <span>Beim letzten Start ungültig – diese Instanz läuft mit den Werten aus YAML/Umgebung: <code class="font-mono">{d.startup.error}</code></span>
          </p>
        {/if}
        {#if d.nextStartError}
          <p class="flex gap-2 rounded-md bg-warning-bg px-3 py-2 text-sm text-warning-fg" data-testid="startup-next-error">
            <Icon name="alert" size={14} class="mt-0.5" />
            <span>Die gespeicherten Overrides wären beim nächsten Start ungültig (Start mit YAML-Werten): <code class="font-mono">{d.nextStartError}</code></span>
          </p>
        {/if}
        {#if !d.enabled}
          <p class="flex gap-2 rounded-md bg-surface-2 px-3 py-2 text-sm text-fg-muted" data-testid="startup-disabled">
            <Icon name="lock" size={14} class="mt-0.5" />
            <span>Nur-YAML für Startwerte (<code class="font-mono">admin.ui_startup_overrides: false</code>): gespeicherte Overrides werden ignoriert, Änderungen sind gesperrt.</span>
          </p>
        {/if}
        {#if d.pendingRestart}
          <div class="rounded-md border border-warning-fg/30 bg-warning-bg px-3 py-2 text-sm text-warning-fg" data-testid="startup-pending">
            <p class="flex items-center gap-2 font-medium"><Icon name="refresh" size={14} /> Neustart nötig</p>
            <ul class="mt-1 flex flex-col gap-0.5 font-mono text-xs">
              {#each d.fields.filter((f) => f.pendingRestart) as f (f.path)}
                <li data-testid="pending-{f.path}">{f.path}: {showValue(f.current)} → {showValue(f.next)}</li>
              {/each}
            </ul>
          </div>
        {/if}

        {#each groups(d) as g (g.key)}
          <section>
            <h3 class="mb-2 text-sm font-semibold">{GROUP_LABEL[g.key] ?? g.key}</h3>
            <ul class="divide-y divide-line rounded-lg border border-line">
              {#each g.fields as f (f.path)}
                <li class="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2" data-testid="startup-{f.path}">
                  <code class="min-w-0 flex-1 font-mono text-sm">{f.path}</code>
                  <div class="flex min-w-0 max-w-full flex-wrap items-center gap-2">
                    <span class="truncate font-mono text-sm" data-testid="startup-current">{showValue(f.current)}</span>
                    {#if f.pendingRestart}
                      <span class="text-xs text-fg-muted" data-testid="startup-next">→ {showValue(f.next)} nach Neustart</span>
                    {/if}
                    {#if f.locked}
                      <Badge tone="outline" icon="lock">durch Deployment festgelegt{f.envVar ? ` (${f.envVar})` : ' (YAML)'}</Badge>
                    {:else if f.value !== undefined}
                      <Badge tone="accent">UI</Badge>
                    {:else}
                      <Badge tone="outline">{ORIGIN_LABEL[f.origin]}</Badge>
                    {/if}
                  </div>
                  {#if writable && d.enabled && !f.locked}
                    <div class="flex gap-1">
                      <Button size="sm" icon="pencil" onclick={() => edit(f)} aria-label="{f.path} ändern">Ändern</Button>
                      {#if f.value !== undefined}
                        <Button size="sm" variant="ghost" icon="refresh" onclick={() => void reset(f)} aria-label="{f.path} zurücksetzen">Zurücksetzen</Button>
                      {/if}
                    </div>
                  {/if}
                </li>
              {/each}
            </ul>
          </section>
        {/each}

        {#if d.yaml}
          <details class="rounded-lg border border-line" data-testid="startup-yaml">
            <summary class="cursor-pointer px-3 py-2 text-sm font-medium">Als YAML übernehmen (für die Deployment-Konfiguration)</summary>
            <div class="flex flex-col gap-2 px-3 pb-3">
              <p class="text-xs text-fg-muted">Overrides sind Betriebszustand und nicht Teil des GitOps-Exports. Für Configuration as Code diesen Ausschnitt in die aigw.yaml übernehmen und die Overrides danach zurücksetzen.</p>
              <pre class="overflow-x-auto rounded-md bg-surface-2 p-2 font-mono text-xs">{d.yaml}</pre>
              <div><CopyButton text={d.yaml} label="YAML kopieren" showLabel /></div>
            </div>
          </details>
        {/if}
      </div>
    {/snippet}
  </AsyncState>

  <details class="mt-4 rounded-lg border border-line" data-testid="effective-config">
    <summary class="cursor-pointer px-3 py-2 text-sm font-medium">Wirksame Startkonfiguration (alle Werte, Herkunft)</summary>
    <div class="flex flex-col gap-3 px-3 pb-3">
      <Input bind:value={query} placeholder="Suchen (Pfad, Wert, Herkunft) …" aria-label="Startkonfiguration durchsuchen" autocomplete="off" />
      <AsyncState loader={eff}>
        {#snippet children(e)}
          {#each sections(e.fields) as s (s.key)}
            <section>
              <h4 class="mb-1 text-xs font-semibold uppercase tracking-wide text-fg-muted">{s.key}</h4>
              <ul class="divide-y divide-line rounded-md border border-line">
                {#each s.fields as f (f.path)}
                  <li class="flex flex-wrap items-center gap-x-3 gap-y-1 px-2 py-1.5 text-sm" data-testid="eff-{f.path}">
                    <code class="min-w-0 flex-1 font-mono text-xs">{f.path}</code>
                    <span class="max-w-full truncate font-mono text-xs" class:text-fg-muted={f.redacted} data-testid="eff-value">{showValue(f.value)}</span>
                    <Badge tone={originTone(f.origin)}>{ORIGIN_LABEL[f.origin]}{f.envVar ? ` ${f.envVar}` : ''}</Badge>
                    {#if f.restartRequired}<Badge tone="outline">Neustart</Badge>{:else}<Badge tone="success">live</Badge>{/if}
                  </li>
                {/each}
              </ul>
            </section>
          {:else}
            <p class="text-sm text-fg-muted">Keine Treffer.</p>
          {/each}
        {/snippet}
      </AsyncState>
    </div>
  </details>
</Card>

<FormDialog bind:open title={cur?.path ?? ''} description={cur ? `Ohne Override: ${showValue(cur.base)} (${ORIGIN_LABEL[cur.origin]}) · wirksam nach Neustart` : ''} {busy} error={formError} submitLabel="Speichern" onsubmit={submit} testid="startup-form">
  {#if cur}
    {@const k = kindOf(cur)}
    {#if k === 'roles'}
      <fieldset class="flex flex-wrap gap-4 sm:col-span-2">
        <legend class="mb-1 text-sm font-medium">Rollen</legend>
        {#each ROLES as r (r)}
          <label class="flex items-center gap-2 text-sm"><input type="checkbox" value={r} bind:group={roles} />{r}</label>
        {/each}
      </fieldset>
    {:else}
      <Field label="Wert" class="sm:col-span-2" hint={startupHint(cur.path) ?? (k === 'list' || k === 'numbers' ? 'Ein Eintrag je Zeile' : k === 'nstring' ? 'Leer = nicht gesetzt (Standard)' : undefined)}>
        {#snippet children({ id, describedby })}
          {#if k === 'bool'}
            <Select {id} bind:value={text} items={[{ value: 'true', label: 'an' }, { value: 'false', label: 'aus' }]} {describedby} />
          {:else if k === 'nbool'}
            <Select {id} bind:value={text} items={[{ value: 'profile', label: 'laut Profil' }, { value: 'true', label: 'an' }, { value: 'false', label: 'aus' }]} {describedby} />
          {:else if k === 'enum'}
            <Select {id} bind:value={text} items={STARTUP_ENUMS[cur!.path].map((v) => ({ value: v, label: v }))} {describedby} />
          {:else if k === 'list' || k === 'numbers'}
            <textarea {id} class={[textarea, 'min-h-28 font-mono text-sm']} bind:value={text} aria-describedby={describedby}></textarea>
          {:else}
            <Input {id} bind:value={text} inputmode={k === 'number' ? 'decimal' : undefined} aria-describedby={describedby} autocomplete="off" />
          {/if}
        {/snippet}
      </Field>
    {/if}
  {/if}
</FormDialog>
