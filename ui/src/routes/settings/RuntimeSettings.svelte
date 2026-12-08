<!-- SPDX-FileCopyrightText: 2026 mupf-dev -->
<!-- SPDX-License-Identifier: FSL-1.1-ALv2 -->
<script lang="ts">
  // Lauf-Kontrolle & Werkzeuge (AIGW-144): Ressource GatewaySettings (`default`). Je Feld wirksamer Wert und Herkunft
  // (YAML-Startkonfiguration bzw. UI/Ressource); Ändern setzt das Feld in der Ressource, „Zurücksetzen“ leert es (dann
  // gilt wieder der YAML-Wert, auch einer aus einer AIGW_…-Umgebungsvariable). Wirkt ohne Neustart auf allen Instanzen.
  // Schreiben nur globaler admin; im Nur-YAML-Modus lehnt der Server Änderungen ab (403 read-only).
  import { gatewaySettings, SETTING_ENUMS, SETTING_GROUPS, SETTING_LABELS, SETTINGS_NAME, setPath, showValue, type SettingField } from '../../lib/api/runtime';
  import AsyncState from '../../lib/admin/AsyncState.svelte';
  import { handleError, Loader } from '../../lib/admin/errors.svelte';
  import FormDialog from '../../lib/admin/FormDialog.svelte';
  import { canWrite } from '../../lib/rbac.svelte';
  import { toast } from '../../lib/toast.svelte';
  import Badge from '../../lib/ui/Badge.svelte';
  import Button from '../../lib/ui/Button.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import Field from '../../lib/ui/Field.svelte';
  import Input from '../../lib/ui/Input.svelte';
  import Select from '../../lib/ui/Select.svelte';
  import { textarea } from '../../lib/ui/styles';

  const eff = new Loader(() => gatewaySettings.effective());
  const writable = $derived(canWrite({ kind: 'global' }));

  type Kind = 'bool' | 'enum' | 'number' | 'string' | 'list' | 'numbers' | 'json';
  function kindOf(f: SettingField): Kind {
    if (SETTING_ENUMS[f.path]) return 'enum';
    const v = f.yaml as unknown;
    if (typeof v === 'boolean') return 'bool';
    if (typeof v === 'number') return 'number';
    if (typeof v === 'string') return 'string';
    if (Array.isArray(v)) return f.path.endsWith('.ports') ? 'numbers' : 'list';
    return 'json';
  }

  let open = $state(false);
  let cur = $state<SettingField | null>(null);
  let text = $state('');
  let busy = $state(false);
  let formError = $state<string | null>(null);

  function edit(f: SettingField) {
    cur = f;
    formError = null;
    const v = f.effective as unknown;
    const k = kindOf(f);
    text = k === 'list' || k === 'numbers' ? (v as unknown[]).join('\n') : k === 'json' ? JSON.stringify(v ?? {}, null, 2) : k === 'bool' ? (v ? 'true' : 'false') : String(v ?? '');
    open = true;
  }

  function parse(f: SettingField): unknown {
    const k = kindOf(f);
    if (k === 'bool') return text === 'true';
    if (k === 'number') {
      const n = Number(text);
      if (!Number.isInteger(n) || n < 0) throw new Error('Ganze Zahl ≥ 0 erwartet');
      return n;
    }
    const lines = text.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (k === 'numbers') {
      const ns = lines.map(Number);
      if (ns.some((n) => !Number.isInteger(n) || n < 1 || n > 65535)) throw new Error('Ports 1–65535');
      return ns;
    }
    if (k === 'list') return lines;
    if (k === 'json') {
      const o = JSON.parse(text || '{}') as unknown;
      if (typeof o !== 'object' || o === null || Array.isArray(o)) throw new Error('JSON-Objekt erwartet');
      return o;
    }
    return text;
  }

  /** Feld setzen (`value`) bzw. auf YAML zurücksetzen (`undefined`). */
  async function write(path: string, value: unknown) {
    const d = eff.data;
    let spec: Record<string, unknown> = {};
    let etag: string | null = null;
    if (d?.exists) {
      const r = await gatewaySettings.get(SETTINGS_NAME);
      spec = r.data.spec as Record<string, unknown>;
      etag = r.etag;
    }
    await gatewaySettings.save(setPath(spec, path, value) as never, etag, !!d?.exists);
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
      toast('success', 'Einstellung gespeichert', `${SETTING_LABELS[cur.path] ?? cur.path} – wirkt ohne Neustart`);
      void eff.reload();
    } catch (e) {
      handleError(e, { action: 'Einstellung speichern', form: (m) => (formError = m), reload: () => void eff.reload() });
    } finally {
      busy = false;
    }
  }

  async function reset(f: SettingField) {
    try {
      await write(f.path, undefined);
      toast('success', 'Auf YAML-Wert zurückgesetzt', SETTING_LABELS[f.path] ?? f.path);
      void eff.reload();
    } catch (e) {
      handleError(e, { action: 'Zurücksetzen', reload: () => void eff.reload() });
    }
  }
</script>

<Card title="Lauf-Kontrolle & Werkzeuge" description="Laufzeit-Einstellungen ohne Neustart (Ressource GatewaySettings). Leere Felder übernehmen den Wert der Startkonfiguration (YAML bzw. AIGW_…-Umgebungsvariable)." testid="runtime-settings">
  <AsyncState loader={eff}>
    {#snippet children(d)}
      <div class="flex flex-col gap-5">
        {#each SETTING_GROUPS as g (g.prefix)}
          <section>
            <h3 class="mb-2 text-sm font-semibold">{g.title}</h3>
            <ul class="divide-y divide-line rounded-lg border border-line">
              {#each d.fields.filter((f) => f.path.startsWith(g.prefix)) as f (f.path)}
                <li class="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2" data-testid="setting-{f.path}">
                  <div class="min-w-0 flex-1">
                    <span class="block text-sm">{SETTING_LABELS[f.path] ?? f.path}</span>
                    <code class="block font-mono text-xs text-fg-subtle">{f.yamlKey}</code>
                  </div>
                  <div class="flex min-w-0 max-w-full items-center gap-2">
                    <span class="truncate font-mono text-sm" data-testid="setting-value">{showValue(f.effective)}</span>
                    {#if f.source === 'resource'}
                      <Badge tone="accent">UI</Badge>
                      <span class="truncate text-xs text-fg-muted">YAML: {showValue(f.yaml)}</span>
                    {:else}
                      <Badge tone="outline">YAML</Badge>
                    {/if}
                  </div>
                  {#if writable}
                    <div class="flex gap-1">
                      <Button size="sm" icon="pencil" onclick={() => edit(f)} aria-label="{SETTING_LABELS[f.path] ?? f.path} ändern">Ändern</Button>
                      {#if f.source === 'resource'}
                        <Button size="sm" variant="ghost" icon="refresh" onclick={() => void reset(f)} aria-label="{SETTING_LABELS[f.path] ?? f.path} auf YAML zurücksetzen">Zurücksetzen</Button>
                      {/if}
                    </div>
                  {/if}
                </li>
              {/each}
            </ul>
          </section>
        {/each}
        <p class="text-xs text-fg-muted">
          Nur mit Neustart änderbar (Startkonfiguration):
          {#each d.restartOnly as k, i (k)}<code class="font-mono">{k}</code>{i < d.restartOnly.length - 1 ? ', ' : ''}{/each}
          – die meisten davon unter „Startkonfiguration“ (wirksam beim nächsten Start).
        </p>
      </div>
    {/snippet}
  </AsyncState>
</Card>

<FormDialog bind:open title={cur ? (SETTING_LABELS[cur.path] ?? cur.path) : ''} description={cur ? `YAML-Wert: ${showValue(cur.yaml)}` : ''} {busy} error={formError} submitLabel="Speichern" onsubmit={submit} testid="setting-form">
  {#if cur}
    {@const k = kindOf(cur)}
    <Field label="Wert" class="sm:col-span-2" hint={k === 'list' || k === 'numbers' ? 'Ein Eintrag je Zeile' : k === 'json' ? 'JSON-Objekt' : undefined}>
      {#snippet children({ id, describedby })}
        {#if k === 'bool'}
          <Select {id} bind:value={text} items={[{ value: 'true', label: 'an' }, { value: 'false', label: 'aus' }]} {describedby} />
        {:else if k === 'enum'}
          <Select {id} bind:value={text} items={SETTING_ENUMS[cur!.path].map((v) => ({ value: v, label: v }))} {describedby} />
        {:else if k === 'list' || k === 'numbers' || k === 'json'}
          <textarea {id} class={[textarea, 'min-h-28 font-mono text-sm']} bind:value={text} aria-describedby={describedby}></textarea>
        {:else}
          <Input {id} bind:value={text} inputmode={k === 'number' ? 'numeric' : undefined} aria-describedby={describedby} autocomplete="off" />
        {/if}
      {/snippet}
    </Field>
  {/if}
</FormDialog>
