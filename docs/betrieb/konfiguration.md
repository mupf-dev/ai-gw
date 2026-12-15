# Konfiguration

SymphonAI trennt zwei Arten von Konfiguration:

| | Startkonfiguration | Ressourcen |
|---|---|---|
| Inhalt | Listener, Datenbank, Zähler-Backend, Master-Key, Logging, Observability, Cache-Speicher, OIDC, SSRF-Freigaben | Organisationen, Teams, Nutzer, API-Keys, Zugangsdaten, Modellgruppen, Deployments, Preise, Plugin-Bindungen, MCP-Server |
| Format | eine YAML-Datei + Umgebungsvariablen | YAML-Manifeste `apiVersion: aigw/v1alpha1` (GitOps) bzw. Admin-API/-UI |
| Ablage | Datei, gelesen beim Start | Datenbank |
| Änderung wirkt | nach Neustart | sofort (Hot Reload über den Konfigurations-Snapshot) |

## 1. Startkonfiguration

Pfad über `aigw serve --config <datei>` oder `AIGW_CONFIG`. Alle Felder sind optional; das
vollständig kommentierte Beispiel mit allen Standardwerten ist
[config/aigw.example.yaml](../../config/aigw.example.yaml). Unbekannte Felder sind ein Fehler
(Tippfehler fallen beim Start auf).

### Umgebungsvariablen

Jeder Wert lässt sich überschreiben: `AIGW_<ABSCHNITT>__<FELD>` (doppelter Unterstrich als
Trenner, auch für tiefere Ebenen; Groß-/Kleinschreibung egal).

```sh
AIGW_STORE__URL=postgres://aigw:geheim@db:5432/aigw
AIGW_STORE__MAX_CONNECTIONS=20
AIGW_COUNTERS__BACKEND=redis
AIGW_OBSERVE__OTLP__ENDPOINT=http://otel-collector:4318
AIGW_ADMIN__ALLOW_PRIVATE_UPSTREAMS=ollama,10.20.0.0/16     # Listen kommagetrennt
AIGW_SECRETS__MASTER_KEY_FILE=/run/secrets/aigw-master-key
```

- Zahlen und Wahrheitswerte (`true/false/1/0/yes/no/on/off`) werden passend zum Feld
  umgewandelt, Listen kommagetrennt.
- Unbekannte Abschnitte/Felder in `AIGW_…__…`-Variablen sind ein Startfehler.
- Variablen **ohne** `__` sind keine Overrides: `AIGW_CONFIG`, `AIGW_LOG` (Log-Filter wie
  `RUST_LOG`), `AIGW_LOG_FORMAT` (`text|json`), `AIGW_MASTER_KEY`, `AIGW_BOOTSTRAP_TOKEN`,
  `AIGW_OIDC_CLIENT_SECRET`, `AIGW_SECRET_*` (GitOps-Verweise).

### Startkonfiguration in der Admin-UI (AIGW-145)

Einstellungen → „Startkonfiguration“ (nur globale `admin`) zeigt die **wirksame
Startkonfiguration** dieser Instanz – jedes Feld mit Wert, Herkunft und Kennzeichen „Neustart“ –
und lässt ausgewählte neustartpflichtige Werte als **Startup-Override** ändern. Admin-API:
`GET /admin/api/v1/config/effective`, `GET|PUT /admin/api/v1/config/startup-overrides`
(`If-Match`).

**Herkunft** je Feld: `default` (eingebaut), `yaml` (Konfigurationsdatei), `env`
(`AIGW_…`-Variable, Name wird angezeigt), `override` (Startup-Override, beim Start übernommen),
`resource` (Ressource `GatewaySettings`, ohne Neustart). **Redaktion nach Positivliste:** Zahlen
und Wahrheitswerte werden immer gezeigt, Texte/Listen/Maps nur bei bekannt unkritischen Feldern
(Listener, Rollen, Profile, Domainlisten …), URLs (`store.url`, `counters.redis_url`,
`observe.otlp.endpoint`, Cache-URLs) ohne Zugangsdaten, Query und Fragment; alles andere
erscheint als `<redacted>` (z. B. `observe.otlp.headers`, `events.webhooks`, Dateipfade von
Schlüsseln).

**Vorrang für Startwerte** (schwach → stark): Standard < Startup-Override < YAML-Datei <
Umgebungsvariable. Configuration as Code gewinnt: Ein per YAML oder `AIGW_…` gesetzter Wert ist
in der UI „durch Deployment festgelegt“ (nicht editierbar, `PUT` → `409`), ein älterer Override
für diesen Wert wird beim Start ignoriert (Log-Hinweis). Für die Laufzeit-Einstellungen
(`GatewaySettings`, unten) gilt dagegen weiter: Ressource > Umgebung > YAML.

Per UI änderbar (wirksam beim **nächsten Start** jeder Instanz – die Overrides liegen in der
Datenbank, Migration 0021):

| Abschnitt | Felder |
|---|---|
| `runs` | `enabled`, `default_ttl_secs`, `max_ttl_secs`, `sync_interval_ms`, `require_run`, `rules.sensitive_egress`, `auto`, `auto_idle_secs` |
| `mcp.builtin.approval_status` | `max_waiters`, `max_waiters_per_key`, `poll_interval_ms` |
| `mcp` (AIGW-160) | `max_sessions_per_user` |
| `mcp.upstream` (AIGW-160) | `max_identity_connections`, `max_identity_connections_per_server`, `identity_idle_secs` |
| `mcp.auth` (AIGW-160) | `claims_challenge` (Auswahl `http-401`/`tool-error`), `public_base_url` (leer = nicht gesetzt, ohne Zugangsdaten), `state_ttl_secs`, `token_cache_entries`, `refresh_skew_secs`, `max_refresh_per_minute` |
| `egress` | `enabled`, `listen`, `ports`, `internal`, `allow_private`, `sni`, `max_connections`, `max_tunnels_per_key`, `handshake_timeout_secs`, `connect_timeout_secs`, `idle_timeout_secs`, `max_duration_secs`, `shutdown_grace_secs` |
| `events` | `queue_capacity`, `concurrency`, `retry_initial_ms`, `retry_max_ms`, `dedup` |
| `observe.otlp` | `endpoint` (ohne Zugangsdaten), `timeout_ms`, `service_name`, `traces.{enabled,sampling_ratio,parent_based,accept_traceparent,propagate,queue_capacity,batch_size,flush_interval_ms}`, `logs.{enabled,include_payload}`, `retry.*`, `metrics.{enabled,interval_ms,max_series}`, `content` (AIGW-149, mit PII-Hinweis) |
| `observe.notices` (AIGW-177) | `headers`, `detail` (Auswahl `full`/`codes`), `body` |
| `server` | `roles` |
| `tls` | `key_exchange` (gilt für Datenebene und ausgehende Verbindungen; der Listener der Steuerebene nimmt nur YAML/Umgebung, AIGW-148) |

**Nie per UI** (Schutz vor Aussperren, E34): `store.*`, `secrets.*` (Master-Key), Listener der
Steuerebene und alles unter `admin.*` (Anmeldung, Bootstrap, Upstream-Regeln),
`mcp.builtin.web_fetch.allow_private_targets` (E31), `egress.allow_private` und `egress.internal` (lockern SSRF-Schutz bzw. Abflusssperre), `observe.otlp.headers` (Geheimnisse),
die **Vertrauensanker der MCP-Upstream-Anmeldung** `mcp.auth.token_targets`,
`mcp.auth.agent_blueprints` und `mcp.auth.allow_dynamic_registration` (Konzept 20, K8/E44 – sie
stehen lesbar unter `mcp` in der wirksamen Startkonfiguration und im Profilformular, `PUT` → `422`)
sowie alle übrigen Felder. Der Egress-Proxy hat keine eigenen Anmeldefelder (Anmeldung wie die
Datenebene).

- **Hinweis:** Wer die vollständige Beispieldatei `config/aigw.example.yaml` übernimmt, legt
  damit jeden Wert per YAML fest – Werte, die in der UI änderbar bleiben sollen, in der Datei
  weglassen (bzw. auskommentieren).
- **Prüfung beim Speichern** mit den Start-Validatoren (`runs`, `mcp.builtin`, `mcp.auth`,
  `mcp.upstream`, `mcp.max_sessions_per_user`, `egress`, `server.roles`, `events`,
  `observe.otlp`, Egress-Adresse ≠ HTTP-Listener) → `422`.
- **Beim Start** liest `aigw serve` die Overrides vor dem Aufbau der Laufzeit. Ungültige oder
  nicht lesbare Overrides **brechen den Start nie ab**: Es gelten die Werte aus YAML/Umgebung,
  mit Warnung im Log, Metrik `aigw_startup_overrides_invalid 1` und Banner in der UI. Scheitert
  der Start der Laufzeit bzw. das Binden des Egress-Listeners mit Overrides, startet `aigw serve`
  erneut mit den YAML-Werten bzw. ohne Egress-Proxy (ebenfalls Warnung). Weitere Metriken:
  `aigw_startup_overrides_applied`, `aigw_startup_overrides_ignored`.
- **„Neustart nötig“**: Die UI vergleicht je Feld den aktuell wirksamen Wert mit dem Wert beim
  nächsten Start (`pendingRestart`).
- **Nur-YAML für Startwerte:** `admin.ui_startup_overrides: false` (Standard `true`) –
  gespeicherte Overrides werden ignoriert, `PUT` → `403`. Der Modus „nur YAML“
  (`gitops.read_only_admin: true`) sperrt das Speichern ebenfalls (`403 read-only`).
- **Kein GitOps-Export** (E34): Overrides sind Betriebszustand einer Installation, keine
  Ressource. Die UI bietet sie stattdessen als YAML-Schnipsel zum Übernehmen in die
  Deployment-Konfiguration an (`yaml` in der Antwort); danach die Overrides zurücksetzen.
- Jede Änderung steht im Audit-Log (`kind: startup-overrides`, geänderte Pfade mit alt/neu).

### Prüfen

```sh
aigw config check -c aigw.yaml          # YAML + Umgebung, unbekannte Felder, Typen, SSRF-Regeln
aigw config validate resources.yaml     # Manifeste offline
aigw config validate resources.yaml -c aigw.yaml   # zusätzlich Verweise/Geheimnisse gegen die DB
```

`config check` öffnet weder Datenbank noch Master-Key und eignet sich für CI und als
Vorabprüfung vor einem Rollout.

### Beispiele

Unter [config/examples/](../../config/examples/) liegt je Thema eine Startkonfiguration
(`aigw.yaml`) und, wo sinnvoll, ein Manifest (`resources.yaml`):

| Verzeichnis | Inhalt |
|---|---|
| `minimal/` | SQLite, ein OpenAI-Zugang, eine Modellgruppe |
| `providers/` | alle Anbieter: OpenAI, Azure OpenAI, Anthropic, AWS Bedrock, Gemini API, Vertex AI, Mistral, Ollama, vLLM; Fallbacks, Gewichte, Prioritäten, Preise |
| `teams-budgets/` | Organisation, Teams, API-Key mit Modellfreigaben, Limits, Budgets (strikt/weich), Budget-Webhook |
| `guardrails/` | PII (global, gesperrt), Prompt-Filter mit unsichtbaren Zeichen und Ausgabe-Regeln (Team), Prompt-Leck/Canary (Team), Azure Content Safety (Organisation) |
| `cache/` | exakter + semantischer Cache mit Redis-Ebene und Embedding-Modellgruppe |
| `mcp/` | MCP-Gateway mit Server und Werkzeugfreigaben je Team |
| `ha-postgres-redis/` | mehrere Instanzen: Postgres, Redis-Zähler, Snapshot-Cache, OTLP |
| `gitops.yaml` | gemischtes GitOps-Beispiel aus [09-gitops.md](../konzept/09-gitops.md) |

Alle Beispiele werden im Test `config_examples_are_valid` (`crates/aigw/src/cli_config.rs`,
Teil von `scripts/check.sh`) geprüft: Startkonfiguration wie `aigw config check`, Manifeste
per Apply in eine frische Datenbank mit den SSRF-Regeln der zugehörigen Startkonfiguration und
anschließendem Snapshot-Aufbau. Wer ein Feld umbenennt, merkt es dort.

### Wichtige Standardwerte und Hinweise

- **Strikte Budgets reservieren vorab:** Bei `budget.enforcement: strict` (Standard) und
  Token-Limits wird vor dem Upstream-Aufruf der mögliche Höchstbetrag reserviert. Fehlt
  `max_tokens` in der Anfrage, gelten **`limits.default_max_tokens: 4096`** Ausgabe-Tokens.
  Bei kleinen Budgets oder Limits führt das zu frühen Ablehnungen – Clients sollten
  `max_tokens` setzen, oder den Wert anpassen ([11-limits-und-budgets.md](../konzept/11-limits-und-budgets.md)).
- **Allokator:** Das Binary nutzt standardmäßig **mimalloc** (weniger CPU je Anfrage, keine
  Arena-Sperren unter Last, [leistung.md](leistung.md) §3.1). Ohne:
  `cargo build --release -p aigw --no-default-features` bzw. im Image
  `--build-arg CARGO_FEATURES=--no-default-features`.
- **Tokenizer-Tabellen (AIGW-95, AIGW-92):** Die Rangtabellen `o200k_base`/`cl100k_base`
  von OpenAI sind **nicht** enthalten (Lizenz ungeklärt). SymphonAI liest sie aus
  `tokenizer.ranks_dir` (`cl100k_base.tiktoken`, `o200k_base.tiktoken`, SHA-256 geprüft; im
  Image `/data/tiktoken`). Bereitstellen mit `aigw tokenizer fetch` (Init-Container,
  `docker run --rm -v aigw-data:/data <image> tokenizer fetch`) oder per Opt-in
  `tokenizer.download_ranks: true` beim Start (über `aigw-outbound`, SSRF-Regeln wie
  Anbieter). Ohne Tabellen gilt die Heuristik (Warnung beim Start). Details:
  [11-limits-und-budgets.md](../konzept/11-limits-und-budgets.md) §8a.
- **Budget je Deployment (AIGW-126):** `Deployment.spec.budget` (`amount`, `period`
  `total|month|week|day`, `warnAtPercent`, `switchAtPercent` 1–100, Standard 100,
  `enforcement` `strict|soft`). Beträge in `billing.currency` wie die Preisliste – Anthropic
  rechnet in USD ab. Erschöpfte Deployments überspringt das Routing ohne Fehler; sind alle
  erschöpft, kommt `429 deployment_budget_exhausted`. Nachladen: Betrag erhöhen (Hot Reload).
  Strategie `routing: budget-balanced` verteilt die Kosten gleichmäßig. Rezept mit vier
  Anthropic-Accounts: [rezept-accounts-rotieren.md](rezept-accounts-rotieren.md).
- **Budgets in der Admin-UI (AIGW-150):** Organisation, Team, Key (Formular „Bearbeiten“ →
  Abschnitt **Budget**) und Deployment bearbeiten alle Felder von `spec.budget`: an/aus, Betrag,
  Zeitraum (`day|week|month|total`), Warnschwellen (1–100, sortiert, ohne Doppelte), harte
  Grenze (`hardLimit`, nur Organisation/Team/Key) und Durchsetzung `strict|soft` (nur bei harter
  Grenze; Deployment zusätzlich „Umschalten bei %“). Beim Speichern bleiben nicht angezeigte
  Felder erhalten. Die Seite **Limits & Budgets** zeigt alle Budgets (auch je Deployment) mit
  Verbrauch; „Bearbeiten“ je Zeile öffnet das Formular des Objekts. Im Nur-YAML-Modus und ohne
  Schreibrecht gibt es keine Schreibaktionen – Budgets dann per YAML/GitOps (`spec.budget`)
  pflegen. Admin-API und GitOps prüfen an Organisation, Team und Key dieselben Regeln wie am
  Deployment: `budget.amount` > 0 (ohne Budget das Feld weglassen), `warnAtPercent` 1–100
  (`422` bzw. Validierungsfehler beim Apply; `?force=true` hebt das nicht auf).
- **Request-Body:** `server.data.max_body_bytes` (32 MiB), Audio `max_audio_bytes` (25 MiB).
- **Abkündigungen der Anbieter:** `server.data.deprecation_headers` (Standard `true`) setzt
  `Deprecation`/`Sunset`/`Link` und `x-aigw-upstream-deprecated`, wenn das Anbieter-Modell oder der
  Endpunkt abgekündigt ist (z. B. OpenAI `whisper-1`, `tts-1`, `/v1/audio/translations`); das Log
  warnt einmal je Ziel (AIGW-168).
- **Kosten je Antwort:** `server.data.cost_headers` (Standard `true`) setzt bei vollständigen
  Antworten `x-aigw-cost` (Dezimalbetrag) und `x-aigw-cost-currency` (`billing.currency`), sofern
  ein Preis bekannt ist (AIGW-180). Bei Streams sind die Header schon gesendet, bevor die
  Kosten feststehen – dort stehen sie im Request-Log (`GET /admin/api/v1/request-logs`) und in der
  Kostenanalyse.
- **LiteLLM-Kompatibilität:** `server.data.litellm_compat` (Standard `true`) bietet
  `GET /model_group/info` (Fähigkeiten der Modellgruppen, Anmeldung wie `/v1/models`),
  `GET /health/liveliness` und `GET /health/readiness` (wie `/healthz`) und – mit
  `cost_headers` und Währung `USD` – `x-litellm-response-cost` (AIGW-179/180/181). Beide Schalter
  sind auch per Umgebungsvariable (`AIGW_SERVER__DATA__COST_HEADERS`,
  `AIGW_SERVER__DATA__LITELLM_COMPAT`) und als Startwert in der Admin-UI änderbar.
- **LiteLLM-kompatible Admin-API** (AIGW-183, E58): `admin.litellm_api.enabled` (Standard
  `false`) bietet `/key/*`, `/user/*`, `/team/*` und `/user/daily/activity` im LiteLLM-Format an der
  Wurzel der Datenebene (Rolle `llm`) – für Clients, die sonst ein LiteLLM verwalten (z. B. den
  Hub eines KI-Desktops). Anmeldung mit einem Admin-API-Key (schreiben: globale Rolle `admin`,
  lesen: globale Leserolle), im Modus „nur YAML“ nur lesend. `admin.litellm_api.organization`
  (Standard `litellm`) ist die Organisation darüber angelegter Keys und Teams. Nur per YAML bzw.
  `AIGW_ADMIN__LITELLM_API__ENABLED`/`…__ORGANIZATION`, nicht als Startwert in der Admin-UI.
  Budgets je Nutzer (`User.spec.budget`, `limits`, `allowedModels`) werden über alle Keys des
  Nutzers durchgesetzt. Details: [rezept-maid.md §5](rezept-maid.md).
- **Fähigkeiten der Modellgruppen** (`spec.modelInfo`, AIGW-179): `displayName`, `reasoning`,
  `reasoningEfforts` (`none|minimal|low|medium|high|xhigh|max`), `vision`, `tools`,
  `maxInputTokens`, `maxOutputTokens` – alles optional, pflegbar per YAML/GitOps und im Formular
  der Modellgruppe. `GET /v1/models` (OpenAI- und Anthropic-Format) und `/model_group/info` geben
  sie als `mode`, `supports_reasoning`, `supported_reasoning_efforts`, `supports_vision`,
  `supports_function_calling`, `max_input_tokens`, `max_output_tokens` aus. Ohne Angabe leitet
  das Gateway nur Sicheres ab: `mode` aus `capabilities`; bei Claude ab Generation 4 (alle
  aktiven Deployments) Reasoning, Bilder und Tools. Reasoning-Stufen und Token-Grenzen werden
  nie geraten.
- **Tags je Anfrage** (AIGW-181): `metadata.tags` (Anthropic/OpenAI) bzw. `tags` (LiteLLM-Stil)
  als Liste oder kommagetrennt; höchstens 16 Tags zu je 64 Zeichen. Sie stehen im Request-Log
  (Filter `?tag=`), und `GET /admin/api/v1/costs/tags` summiert Kosten und Anfragen je Tag (aus
  dem Request-Log, also innerhalb von `observe.retention`).
- **Mock-Anbieter:** `admin.allow_mock: true` ist Standard (Demos, Smoke-Tests). Für
  Produktion `false`, ebenso `admin.ui.mock: false`.

### Rollen der Instanz (`server.roles`, AIGW-135)

`server.roles` (Standard `[llm, mcp, egress]`): `llm` = LLM-Gateway (`/v1/*`), `mcp` =
Tool-Gateway (`/mcp`), `egress` = Egress-Proxy (startet nur mit Rolle **und**
`egress.enabled`). Ohne `llm` antwortet `/v1/*` mit `404 role_disabled` und Routing/Health Checks
starten nicht; ohne `mcp` antwortet `/mcp` mit `404 role_disabled`. ENV
`AIGW_SERVER__ROLES=mcp`. Rolle in `/readyz` (`roles`) und `/metrics`
(`aigw_server_role{role}`). Empfehlung und Rezept für den getrennten Betrieb:
[installation.md](installation.md) §6, Begründung
[19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md).

### MCP-Freigaben auf allen Ebenen (`McpGrant`, AIGW-153)

Freigaben für MCP-Server und -Tools gibt es auf den Ebenen `global` (ohne `target`),
`organization`, `team` und `api-key`. Der Modus trennt Erteilen und Begrenzen (E37):

```yaml
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: everyone-docs}
spec:
  server: docs
  subject: {level: global}
  tools: ["search_*", "get_*"]           # leer = alle; "!muster" schließt aus
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: acme-github-ceiling}
spec:
  server: github
  subject: {level: organization, target: acme}
  mode: limit                            # allow (Standard) | limit
  tools: ["get_*", "search_*", "create_issue"]
```

Auswertung je Key (deterministisch, unabhängig von der Reihenfolge):

- **Erteilt** (`mode: allow`, Standard): Freigaben auf `global`, der Organisation des Keys und
  seinem Team werden **vereinigt**. Keys ohne Team: die Key-Freigabe erteilt ebenfalls.
- **Obergrenze** (`mode: limit`, nur `global`/`organization`/`team`): begrenzt die eigene Ebene
  und alles darunter. Mehrere Grenzen einer Ebene werden vereinigt, die Ebenen geschnitten. Eine
  Grenze allein erteilt nichts; `tools: ["!*"]` sperrt den Server im Bereich ganz.
- **Key-Freigabe** bei Keys mit Team: schränkt weiter ein (Team-Freigabe bleibt nötig).
- **Ausschluss gewinnt:** `!muster` aus jeder anwendbaren Freigabe gilt immer.
- `requireRun` gilt, sobald irgendeine anwendbare Freigabe es verlangt (auch eine Grenze).

Ohne `global`-, `organization`- oder `limit`-Freigaben verhalten sich bestehende Freigaben
unverändert (Migration 0022 setzt `mode: allow`; der Export lässt `mode: allow` weg).

**Rechte (Admin-API, UI):** `global` schreibt nur der globale `admin` (lesen jede wirksame
Rolle); `organization` mit `allow` der `admin` der Organisation und `org-admin`, mit `limit`
**nur der globale `admin`**; `team` der `org-admin` (nicht `team-admin`); `api-key` wie der Key.
Liegt eine erteilende Freigabe vollständig außerhalb einer Obergrenze, wird sie gespeichert und
die Antwort meldet `warnings` (kein `422`). Admin-API-Filter: `level`, `organization`, `team`,
`apiKey`, `mode`, `server`. Löschen einer Organisation entfernt ihre Freigaben mit.

**„Wirksam für …“:** `GET /admin/api/v1/mcp-servers/{name}/effective?apiKey=…&tools=a,b`
(Leserecht auf den Key) zeigt die anwendbaren Freigaben mit ihrer Rolle (`grant`, `limit`,
`restrict`) und je angefragtem Tool die Entscheidung mit Begründung (erteilt durch, begrenzt
durch, ausgeschlossen durch, außerhalb welcher Grenze). In der Admin-UI: MCP-Server → Reiter
**Wirksam für …**; der Reiter **Freigaben** zeigt Ebene, Ziel und Modus und filtert danach.

### MCP-Upstream-Anmeldung (`mcp.auth`, `McpCredentialBinding`, AIGW-154)

Anmeldeprofile am Server (`spec.auth` = Profil `default`, `spec.authProfiles`) und Bindungen je
Organisation, Team oder Key legen fest, mit welcher Identität SymphonAI einen Upstream aufruft
(`static`, `oauth2-client-credentials` generisch oder Entra, `entra-managed-identity`). Details,
Rechte und Fehlerbilder: [mcp-anmeldung.md](mcp-anmeldung.md).

```yaml
mcp:
  auth:
    refresh_skew_secs: 120          # Tokens so lange vor Ablauf erneuern (höchstens halbe Laufzeit)
    token_cache_entries: 10000      # Tokens je Instanz (LRU)
    discovery_cache_secs: 3600      # RFC 9728/8414-Ergebnisse
    max_refresh_per_minute: 600     # Token-Abrufe je Instanz
    token_targets:                  # nur YAML/Umgebung (E47): Scopes der Gateway-Identität ↔ Hosts
      - scope_prefix: "api://11111111-2222-3333-4444-555555555555/"
        hosts: ["m365-mcp.intern.example.org"]
```

`token_targets` gilt für `entra-managed-identity` und Entra-Client-Credentials mit
`workloadIdentity`/`federatedManagedIdentity` (zusätzlich `upstream.entra.ambient_identity:
true`) sowie für **alle** Scopes von `entra-obo` (AIGW-156) und `entra-agent-id` (AIGW-157). Profile außerhalb der Liste lehnen
Admin-API und GitOps mit `422` ab, die Datenebene mit `token_target_not_allowed`. Umgebung z. B.
`AIGW_MCP__AUTH__REFRESH_SKEW_SECS=60`.

**Je Nutzer per Entra On-Behalf-Of (`entra-obo`, AIGW-156):**

```yaml
mcp:
  auth:
    claims_challenge: http-401      # http-401 (Standard): 401 + WWW-Authenticate insufficient_claims | tool-error
  upstream:
    max_identity_connections: 2000          # Upstream-Verbindungen je Nutzer, je Instanz
    max_identity_connections_per_server: 500
    identity_idle_secs: 300                 # Abbau nach Leerlauf (10–86400)
  max_sessions_per_user: 100                # Client-Sessions je wirksamem Nutzer
auth:
  jwt:
    issuers:
      - name: entra-prod
        profile: entra
        # user_issuer: https://login.microsoftonline.com/<tid>/v2.0   # Standard bei entra: wirksamer Nutzer
```

`user_issuer` ist der OIDC-Issuer, unter dem der Nutzer-Claim (`oid`) als
`User.spec.oidcSubject` gesucht wird (wirksamer Nutzer, kein Auto-Provisioning). Ablauf,
Fehlerbilder, Rezept M365/Graph und Abnahme-Checkliste: [mcp-anmeldung.md §7](mcp-anmeldung.md).

**Je Nutzer per OAuth bzw. eigenem Token (`oauth2-user`, `user-token`, AIGW-155):**

```yaml
mcp:
  auth:
    public_base_url: https://gateway.example.org   # Callback, Verbinden-Links, CIMD (Standard: Ursprung von admin.auth.oidc.redirect_url)
    state_ttl_secs: 600                            # Verbinden-Vorgang (state, PKCE-Verifier), 60–3600
    allow_dynamic_registration: false              # client.registration: dcr (RFC 7591) – nur YAML
admin:
  auth:
    oidc:
      self_service: false                          # true: bekannte Nutzer ohne Rolle sehen nur „Meine Verbindungen“
```

Tokens liegen verschlüsselt in der Datenbank (Migration 0024, Master-Key Pflicht). Ablauf,
Self-Service, Fehlerbilder und Rezept „GitHub je Nutzer per OAuth“:
[mcp-anmeldung.md §8](mcp-anmeldung.md). Umgebung z. B.
`AIGW_MCP__AUTH__PUBLIC_BASE_URL=https://gateway.example.org`.

**Agenten: Microsoft Entra Agent ID (`entra-agent-id`, AIGW-157):**

```yaml
mcp:
  auth:
    agent_blueprints:                # YAML-Opt-in (E44); leer = Verfahren gesperrt
      - client_id: "<app-id-blueprint>"
        modes: [app, obo]            # optional, leer = beide
        agents: []                   # optional: Obergrenze der Agent-Identitäten (App-IDs), leer = alle
```

Nur für hier genannte Agent Identity Blueprints darf das Gateway Agent-Host sein (Blueprint-
Credential halten, Tokens als Agent holen). Admin-API und GitOps lehnen andere Profile mit `422`
ab, die Datenebene mit `agent_blueprint_not_allowed`. Die Scopes des Profils müssen in
`token_targets` stehen; für `mode: obo` gehört die App-ID des Blueprints in
`auth.jwt.issuers[].audiences`. Nicht über Umgebungsvariablen oder UI änderbar (Liste). Ablauf,
Ebene `agent`, Rezept und Abnahme-Checkliste: [mcp-anmeldung.md §9](mcp-anmeldung.md).

### Eingebautes web_fetch (`mcp.builtin.web_fetch`, AIGW-133)

Eingebauter MCP-Server `aigw` mit dem Werkzeug `web_fetch` (HTTP(S)-GET, Ausgabe als Text).
Standard **aus**; zusätzlich braucht es die Ressource `McpServer` `aigw`
(`transport: builtin`, `url: builtin:aigw`) und eine `McpGrant`.

```yaml
mcp:
  builtin:
    web_fetch:
      enabled: true
      allow_domains: ["docs.rs", "*.python.org"]   # leer = alle öffentlichen
      deny_domains: ["paste.example.org"]
      allow_when_sensitive: ["docs.rs"]             # Lauf „sensitive“ (AIGW-131)
      # allow_http: false, ports: [80, 443], timeout_secs: 20,
      # max_response_bytes: 5242880, max_output_chars: 100000, max_redirects: 5,
      # content_types: ["text/*", "application/json", ...], allow_private_targets: []
```

Jede Weiterleitung wird einzeln gegen Schema, Port, Domainlisten und SSRF-Regeln geprüft;
private Ziele nur aus `allow_private_targets` (unabhängig von `admin.allow_private_upstreams`).
Keine Cookies oder Client-Header. Alle Felder:
[19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md) „Eingebautes web_fetch“.

### Status von Freigaben (`mcp.builtin.approval_status`, AIGW-140)

Werkzeug `approval_status` des eingebauten Servers `aigw` (`aigw__approval_status` am
aggregierten Endpunkt): Agenten fragen den Status eines **eigenen** Freigabeantrags ab bzw.
warten darauf (Long-Poll), statt den Aufruf blind zu wiederholen. Standard **an** (nur lesend,
fest `internal`/`read`); sichtbar wird es erst mit dem `McpServer` `aigw` und einer `McpGrant`
mit `approval_status`. Wirkt nur mit `runs.enabled`.

```yaml
mcp:
  builtin:
    approval_status:
      enabled: true            # Werkzeug anbieten
      max_wait_secs: 60        # Obergrenze für waitSecs (0–300; größere Werte werden gekürzt)
      max_waiters: 256         # gleichzeitig Wartende je Instanz (darüber: Antwort ohne Warten)
      max_waiters_per_key: 8   # gleichzeitig Wartende je API-Key und Instanz
      poll_interval_ms: 1000   # Fallback-Abfrage (100–10000); NOTIFY weckt sofort
```

ENV z. B. `AIGW_MCP__BUILTIN__APPROVAL_STATUS__MAX_WAIT_SECS=30`. Mehrere Instanzen: Postgres
`LISTEN aigw_approval` weckt Wartende sofort, sonst spätestens nach `poll_interval_ms`. Ablauf
und Rechte: [19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md) §7.7.

### Prüfung von Tool-Argumenten und -Ergebnissen (`mcp.guard`, AIGW-134)

Plugin-Bindungen mit `spec.mcp` (Server-/Tool-Muster) prüfen Argumente und Ergebnisse von
`/mcp tools/call` mit den vorhandenen Guardrails (`pii`, `prompt-filter`, `prompt-leak`,
`content-safety`, `link-guard`, `language`, `webhook`, `wasm`). Zusätzlich eingebaut:

```yaml
mcp:
  guard:
    sensitive_pii:            # PII in Ergebnissen von Werkzeugen mit source: sensitive maskieren
      enabled: null           # null = nach runs.profile (strict: an, compat: aus)
      config: {action: mask}  # Konfiguration des Plugins pii (direction immer output)
    injection:                # Prompt-Injection-Erkennung auf Ergebnissen – nur ein Signal
      enabled: true
      action: signal          # signal | block
      sources: []             # nur diese Einstufungen prüfen; leer = alle
```

Ein Injection-Treffer setzt den Lauf `tainted`, schreibt das Lauf-Ereignis `injection-signal`,
zählt `aigw_mcp_injection_signals_total` und meldet den Webhook `run.injection_signal`;
`block` hält das Ergebnis zusätzlich zurück. Die Entscheidungen der Lauf-Kontrolle bleiben
metadatenbasiert. Details: [19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md) §9.

### Preisvorschläge (Azure Retail Prices, Preiskatalog)

Die Preise-Seite zeigt je Deployment einen Preisvorschlag neben dem aktuellen Preis
(Details [11-limits-und-budgets.md](../konzept/11-limits-und-budgets.md) §4a). Abschnitt
`billing.price_suggestions`:

- Ausgehend nur **`prices.azure.com`** (HTTPS, öffentlich, ohne Anmeldung), und nur wenn jemand
  die Vorschläge abruft bzw. `check_interval_secs > 0` ist. In abgeschotteten Netzen
  `azure.enabled: false` setzen – dann gilt nur der mitgelieferte Katalog.
- Region je Azure-Deployment in `settings.pricing.region` (aus `*.openai.azure.com` nicht
  ablesbar) oder einmal global `azure.default_region`; Bereitstellungsart
  `settings.pricing.deploymentType` (`global`, `data-zone`, `regional`). Weicht der Deployment-
  Name vom Modell ab: `settings.pricing.model: gpt-5.4-mini`.
- Katalog per URL aktualisieren (Standard aus): `catalog.url` + `catalog.format: litellm` für
  die LiteLLM-Datei. Der Host der URL ist – wie `azure.api_url` – von den SSRF-Regeln
  ausgenommen, weil er aus der Startkonfiguration stammt.
- Übernahme nur ausdrücklich (UI „Übernehmen“ bzw. `POST …/price-suggestions:accept`); manuelle
  Preise werden nur nach Bestätigung ersetzt.

```yaml
billing:
  price_suggestions:
    azure:
      default_region: swedencentral
      default_deployment_type: data-zone
    check_interval_secs: 86400   # tägliche Warnung bei Preisänderungen
```

### Kostenanalyse und Chargeback (AIGW-117)

Die Seite „Kosten“ und `GET /admin/api/v1/costs/…` lesen die Rollups (`observe.rollups` muss an
sein; Konzept [07-beobachtung.md](../konzept/07-beobachtung.md) §14). Abschnitt `billing`:

- `currency` (Standard `USD`): Abrechnungswährung als ISO-4217-Code. Nur Beschriftung in
  Kennzahlen und Export – das Gateway rechnet nicht um; Preise (und Budgets) müssen in dieser
  Währung gepflegt sein. Preisvorschläge und Katalog liefern USD.
- `cost_center_key` (Standard `costCenter`): Schlüssel in `spec.metadata` von API-Key, Team
  und Organisation, der die Kostenstelle trägt. Der Chargeback-Export nimmt den Wert vom Key,
  sonst vom Team, sonst von der Organisation; Labels (`metadata.labels`) und weitere Metadaten
  der Objekte erscheinen als Spalten `label.<name>` bzw. `meta.<name>`.

```yaml
billing:
  currency: EUR
  cost_center_key: kostenstelle
---
kind: Team
metadata: {name: platform, labels: {bereich: it}}
spec: {organization: acme, metadata: {kostenstelle: "4711"}}
```

Export per API (CSV, je Monat, nach Team; gestreamt):

```bash
curl -H "Authorization: Bearer $AIGW_ADMIN_TOKEN" -o kosten.csv \
  "https://aigw.example/admin/api/v1/costs/export?dimension=team&granularity=month&from=2026-10-01T00:00:00Z&to=2026-11-01T00:00:00Z"
```

### Azure OpenAI mit Entra ID

Statt eines API-Keys meldet sich das Gateway per Entra ID an – empfohlen über Zugangsdaten
mit `spec.entra` (eine Stelle für alle Deployments, AIGW-84), alternativ wie bisher mit
`settings.auth: entraId` direkt am Deployment (Details in
[06-streaming-und-anbieter.md](../konzept/06-streaming-und-anbieter.md)):

```yaml
kind: ProviderCredential
metadata: {name: foundry-mi}
spec:
  provider: azure-openai          # bzw. anthropic (Claude in Foundry)
  entra:
    credential: managedIdentity   # workloadIdentity | clientSecret | clientCertificate
    clientId: 11111111-2222-3333-4444-555555555555   # benutzerzugewiesene Identität
  # data: {clientSecret: {valueFrom: {env: AZURE_CLIENT_SECRET}}}   # nur Service Principal
---
kind: Deployment
spec: {provider: azure-openai, credential: foundry-mi, …}   # keine entra*-Einstellungen nötig
```

Die Tabelle nennt die Einstellungen der Inline-Variante; mit Zugangsdaten stehen dieselben
Angaben in `spec.entra` (`credential`, `tenantId`, `clientId`, `authority`, `scope`,
`sendX5c`). Die
Admin-UI zeigt unter **Anbieter** je Endpunkt Anmeldeart, Deployments und Zustand – auch für
Inline-Deployments ohne Zugangsdaten.

| Variante | Deployment-Einstellungen | Zugangsdaten / Umgebung |
|---|---|---|
| Service Principal mit Secret | `auth: entraId` | `tenantId`, `clientId`, `clientSecret` |
| Service Principal mit Zertifikat | `auth: entraId`, optional `entraSendX5c: true` (Subject Name + Issuer) | `tenantId`, `clientId`, `clientCertificate` (PEM mit Zertifikat(skette) und RSA-Schlüssel, unverschlüsselt oder `ENCRYPTED PRIVATE KEY`), dazu ggf. `clientCertificatePassword` |
| Workload Identity (AKS) | `auth: entraId`, `entraCredential: workloadIdentity` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_FEDERATED_TOKEN_FILE`, optional `AZURE_AUTHORITY_HOST` (setzt der AKS-Webhook) |
| Managed Identity (VM, AKS-Knoten, App Service, Container Apps, Azure Arc) | `auth: entraId`, `entraCredential: managedIdentity`, optional `entraClientId` (nicht bei Arc) | keine; App Service: `IDENTITY_ENDPOINT`/`IDENTITY_HEADER`; Arc: `IDENTITY_ENDPOINT`/`IMDS_ENDPOINT` (setzt der Arc-Agent) |

- **Workload/Managed Identity freigeben (AIGW-90):** beide Varianten nutzen die Identität des
  Gateway-Prozesses und sind nur mit diesem Schalter erlaubt (Standard `false`):

  ```yaml
  upstream:
    entra:
      ambient_identity: true   # bzw. AIGW_UPSTREAM__ENTRA__AMBIENT_IDENTITY=true
  ```

  Ohne Schalter sind solche Deployments „nicht nutzbar“ (Log: „Deployment nicht nutzbar –
  ausgelassen“ mit dem Schlüssel in der Meldung), beim Start warnt das Log mit allen
  betroffenen Zugangsdaten/Deployments. Service Principals brauchen den Schalter nicht.
- **Verschlüsselter Zertifikatsschlüssel (AIGW-94):** PEM mit `ENCRYPTED PRIVATE KEY`
  (PKCS#8, PBES2/PBKDF2/AES-CBC, z. B. `openssl pkcs8 -topk8 -v2 aes-256-cbc -in key.pem`),
  Passwort im Feld `clientCertificatePassword`. Per Datei in GitOps-Manifesten:

  ```yaml
  kind: ProviderCredential
  metadata: {name: aoai-cert}
  spec:
    provider: azure-openai
    entra: {credential: clientCertificate, tenantId: contoso.onmicrosoft.com,
            clientId: 11111111-2222-3333-4444-555555555555, sendX5c: true}
    data:
      clientCertificate: {valueFrom: {file: /run/secrets/aigw/aoai-cert.pem}}
      clientCertificatePassword: {valueFrom: {file: /run/secrets/aigw/aoai-cert.pass}}
  ```

  (`valueFrom.file` nur unter `gitops.secret_dir`.) Altes OpenSSL-Format
  (`Proc-Type: 4,ENCRYPTED`) und PBES1/3DES werden mit Hinweis abgelehnt – nach PKCS#8
  umwandeln. `sendX5c: true` schickt die Zertifikatskette (`x5c`) mit; nötig, wenn die
  App-Registrierung Zertifikate über Subject Name + Issuer statt Fingerabdruck akzeptiert.
- **Azure Arc (Server außerhalb Azure, AIGW-94):** Der Arc-Agent setzt `IDENTITY_ENDPOINT`
  und `IMDS_ENDPOINT`; SymphonAI beantwortet die Challenge mit der Schlüsseldatei aus
  `/var/opt/azcmagent/tokens` (nur dort, nur `.key`, ≤ 4 KiB). Der Dienstbenutzer von SymphonAI
  braucht Leserechte (Gruppe `himds`), dazu `upstream.entra.ambient_identity: true`. Nur
  systemzugewiesene Identität (`entraClientId` weglassen).
- Sovereign Clouds: `entraAuthority` (z. B. `https://login.microsoftonline.us`) und
  `entraScope` (z. B. `https://cognitiveservices.azure.us/.default`).
- Die Identität braucht auf der Azure-OpenAI-Ressource die Rolle **Cognitive Services OpenAI
  User**; Workload/Managed Identity erhalten nur Cognitive-Services-Scopes.
- Den Metadatendienst (`169.254.169.254`) muss man **nicht** in `admin.allow_private_upstreams`
  freischalten – Managed Identity nimmt genau diesen Host gezielt aus.
- Fehler beim Token-Abruf: 502 `upstream_authentication_error`; die Ursache (z. B.
  `AADSTS7000215` = falsches Secret) steht als Warnung im Log.
- Beispiel: [`config/examples/providers/resources.yaml`](../../config/examples/providers/resources.yaml).
- **Claude in Azure AI Foundry** nutzt dieselben Einstellungen mit `provider: anthropic` und
  `endpoint: https://<ressource>.services.ai.azure.com/anthropic` (Rolle „Cognitive Services
  User“), Beispiel mit GPT und Claude über eine benutzerzugewiesene Managed Identity:
  [`config/examples/providers/resources-azure-foundry.yaml`](../../config/examples/providers/resources-azure-foundry.yaml).
- **Azure Container Apps:** Die App setzt `IDENTITY_ENDPOINT` (`http://localhost:<port>/msi/token`)
  und `IDENTITY_HEADER`; SymphonAI nutzt dann das App-Service-Protokoll (api-version 2019-08-01,
  Header `X-IDENTITY-HEADER`, bei benutzerzugewiesener Identität `client_id` =
  `entraClientId`). `localhost` wird dafür gezielt von den SSRF-Regeln ausgenommen – nichts in
  `admin.allow_private_upstreams` eintragen.

### Workload- und Agent-Identitäten (JWT)

AIGW-115, Konzept [18-workload-identitaeten.md](../konzept/18-workload-identitaeten.md):
Datenebene und MCP-Gateway nehmen neben API-Keys Access-Tokens vertrauenswürdiger Aussteller
an (z. B. **Microsoft Entra Agent ID**). Ohne `auth.jwt.issuers` ist das aus.

```yaml
auth:
  jwt:
    issuers:
      - name: entra-prod                 # Name für workloadIdentities[].issuer am Key
        profile: entra                   # entra | generic
        tenant_id: "<tenant-guid>"       # entra: Pflicht (GUID, nicht common/organizations)
        audiences: ["api://ai-gw", "<client-id>"]   # Pflicht: v1-Tokens = App-ID-URI, v2 = Client-ID
        # authority: https://login.microsoftonline.com   # souveräne Clouds: anpassen (+ issuers)
        # issuers: [...]                 # entra: Standard sts.windows.net/<tid>/ und <authority>/<tid>/v2.0
        # jwks_uri: ...                  # entra: Standard <authority>/<tid>/discovery/v2.0/keys
        # algorithms: [RS256, ES256]     # Teilmenge; none/HS* nie
        # identity_claims: [azp, appid]  # Kennung für die Zuordnung (generic: [sub])
        # user_claim: oid                # Nutzer delegierter Tokens (Attribution, wirksamer Nutzer)
        # user_issuer: <authority>/<tid>/v2.0   # entra-Standard; OIDC-Issuer der verknüpften User (AIGW-156)
        required_roles: [Gateway.Invoke] # optional, App-only (roles)
        # required_scopes: [access_as_user]   # optional, OBO/Agent-User (scp)
        # require_agent: true            # nur Agent-Identitäten (xms_act_fct enthält 11)
      - name: keycloak
        profile: generic
        issuers: ["https://sso.example.org/realms/agents"]   # JWKS per Discovery
        audiences: ["ai-gw"]
    clock_skew_secs: 60          # höchstens 300
    jwks_cache_secs: 3600
    jwks_refresh_min_secs: 30    # Nachladen bei unbekannter kid höchstens so oft
    http_timeout_secs: 10
    max_jwks_bytes: 262144
    max_token_bytes: 16384
    token_cache_entries: 10000   # geprüfte Tokens bis exp (0 = aus)
    # ca_file: /etc/aigw/idp-ca.pem
```

- Zuordnung am Key: `spec.workloadIdentities: [{issuer: entra-prod, subject: <App-ID der
  Agent-Identität>, description: …}]` (UI: Key bearbeiten → „Workload-/Agent-Identitäten“).
  Eine Identität gehört zu höchstens einem Key (`409`); Rotation nimmt sie zum neuen Key mit.
- Antworten: ungültiges/abgelaufenes Token `401 invalid_api_key`; gültiges Token, aber
  Identität keinem aktiven Key zugeordnet bzw. Rolle/Scope/Agent fehlt `403
  identity_not_allowed`. Gründe stehen nur im `debug`-Log (ohne Token).
- Das Token geht nie an Upstreams; im Request-Log steht die Identität (`workload`), nie das
  Token. Widerruf wirkt sofort nur über den Key (Identität entfernen, sperren); das Token
  selbst gilt beim Aussteller bis `exp`.
- Startprüfung: falsche Werte (fehlende `audiences`, `tenant_id` keine GUID, unerlaubtes
  Verfahren, doppelte Namen/Aussteller) brechen den Start ab. ENV-Overrides wie üblich,
  z. B. `AIGW_AUTH__JWT__CLOCK_SKEW_SECS=30`.

### Egress-Proxy (AIGW-138)

Forward-Proxy für den übrigen ausgehenden Verkehr von Agenten/Sandboxes (HTTP `CONNECT` ohne
TLS-Aufbruch und einfaches HTTP-Forwarding) auf eigenem Port. Konzept
[19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md#egress-proxy-aigw-138), Rezept
[rezept-egress-proxy.md](rezept-egress-proxy.md).

```yaml
egress:
  enabled: false               # Standard: aus
  listen: 0.0.0.0:4003
  ports: [443, 80]             # erlaubte Zielports
  allow: []                    # Glob, global; leer = alles verboten
  deny: []                     # Glob, global; Ausschluss gewinnt immer
  teams: {}                    # <Team-Name>: {allow: [...], deny: [...]}
  keys: {}                     # <Key-Name>:  {allow: [...], deny: [...]}
  internal: []                 # interne Ziele (Laufzustand: tainted/sensitive)
  allow_private: []            # private Ziele trotz SSRF-Schutz (Host, *.endung, IP, CIDR)
  sni: require                 # require | match | off – SNI im ClientHello = CONNECT-Ziel
  max_connections: 4096        # gleichzeitige Verbindungen am Listener
  max_tunnels_per_key: 64      # gleichzeitige Tunnel/Weiterleitungen je Key (0 = unbegrenzt)
  handshake_timeout_secs: 10   # Proxy-Anfrage und ClientHello
  connect_timeout_secs: 10     # Namensauflösung + Verbindungsaufbau zum Ziel
  idle_timeout_secs: 300       # ohne Daten in beide Richtungen
  max_duration_secs: 3600      # Höchstdauer je Tunnel/Weiterleitung
  shutdown_grace_secs: 10      # Schonfrist für offene Tunnel beim Beenden
  inspect:                     # TLS-Inspektion: reserviert, enabled: true bricht den Start ab
    enabled: false
```

- Anmeldung mit API-Key (oder Workload-Token) der Datenebene über `Proxy-Authorization`
  (Basic: Passwort = Key; Bearer). Ohne/ungültig `407`.
- Glob: `*` = beliebige Zeichen (auch Punkte), ohne Groß-/Kleinschreibung;
  `*.github.com` passt nicht auf `github.com`. Team-/Key-Regeln erweitern die globalen,
  ein `deny` auf irgendeiner Ebene sperrt.
- Ablehnungen: `403` (Port, Regel, SSRF, sensibler Lauf), `429` (Tunnel je Key), `502`/`504`
  (Ziel). Header `x-aigw-egress-decision` nennt den Grund.
- ENV wie üblich, z. B. `AIGW_EGRESS__ENABLED=true`, `AIGW_EGRESS__LISTEN=0.0.0.0:4003`.
- Zusätzliche Listen ohne Neustart: Ressource `EgressPolicy` (UI „Egress“, AIGW-144, §3
  „Laufzeit-Einstellungen“) – global, je Organisation, Team oder Key; `deny` gewinnt immer.
- Rolle `egress` in `server.roles` folgt mit AIGW-135; bis dahin startet der Listener allein
  über `egress.enabled`.

### Postgres mit TLS (z. B. Azure Database for PostgreSQL)

`store.url` nimmt die libpq-Parameter `sslmode` und `sslrootcert` an (TLS über rustls):

| `sslmode` | Verhalten |
|---|---|
| `disable` | ohne TLS (Azure Flexible Server lehnt das mit `require_secure_transport=on` ab) |
| `prefer` (Standard) | TLS, wenn der Server es anbietet, Zertifikat ungeprüft |
| `require` | nur TLS, Zertifikat **ungeprüft** (Schutz nur gegen passives Mitlesen) |
| `verify-ca` | TLS, Kette geprüft |
| `verify-full` | TLS, Kette **und** Hostname geprüft – empfohlen |

- Geprüft wird gegen die **eingebetteten** Wurzeln (webpki-roots, Mozilla-Liste), nicht gegen
  den Zertifikatsspeicher des Images – im distroless-Image funktioniert `verify-full` daher
  ohne weitere Dateien. Die Wurzeln der aktuellen Kette von Azure Database for PostgreSQL
  (DigiCert Global Root G2, Microsoft RSA/ECC Root Certificate Authority 2017) sind enthalten
  (Test `azure_postgres_roots_are_embedded`). Die alte **DigiCert Global Root CA** (G1) hat
  Mozilla entfernt: Läuft ein Server noch mit dieser Kette, deren PEM als `sslrootcert`
  einhängen (oder auf `sslmode=require` ausweichen).
- Eigene CA (z. B. selbst betriebener Postgres): `sslrootcert=/pfad/ca.pem` – ergänzt die
  eingebetteten Wurzeln.
- Beispiel Azure:
  `AIGW_STORE__URL=postgres://aigw:<passwort>@meinserver.postgres.database.azure.com:5432/aigw?sslmode=verify-full`
  (Flexible Server: Benutzer ohne `@server`-Suffix; Passwort URL-kodiert, z. B. aus einem
  Container-Apps-Secret per Umgebungsvariable). Entra-ID-Anmeldung an Postgres wird noch nicht
  unterstützt.

### TLS und Post-Quanten-Schlüsselaustausch (AIGW-148)

Konzept: [21-post-quanten.md](../konzept/21-post-quanten.md). Der Schlüsselaustausch aller
TLS-Verbindungen über rustls/aws-lc-rs:

```yaml
tls:
  key_exchange: hybrid-preferred   # Standard; hybrid-only | classic
```

| Wert | Gruppen | Wann |
|---|---|---|
| `hybrid-preferred` | `X25519MLKEM768` (ML-KEM-768 + X25519, RFC 10024), dann `X25519`, `secp256r1`, `secp384r1` | Standard: post-quanten-sicher, wo die Gegenstelle es kann, sonst klassisch |
| `hybrid-only` | nur `X25519MLKEM768`, nur TLS 1.3 | Vorgabe „nur PQ“; Gegenstellen ohne ML-KEM scheitern |
| `classic` | `X25519`, `secp256r1`, `secp384r1` | Middleboxes, die große ClientHellos nicht vertragen |

Umgebung `AIGW_TLS__KEY_EXCHANGE=hybrid-only`; per UI als Startwert (Einstellungen →
Startkonfiguration, Neustart nötig). Geltung: alle ausgehenden Verbindungen über den
gemeinsamen Client (Anbieter, MCP-Upstreams und Token-Endpunkte, Webhooks, Guardrail-Dienste,
OIDC/JWKS, OTLP) und die Datenebene. Redis nimmt nur den Wert aus YAML/Umgebung, Postgres
(sqlx) bevorzugt immer `X25519MLKEM768`. Vor `hybrid-only` prüfen, ob alle Anbieter ML-KEM
sprechen: Metrik `aigw_tls_handshakes_total{direction="outbound"}` je `group`.

**TLS direkt am Listener** (optional; ohne bleibt es Klartext hinter dem Reverse Proxy):

```yaml
server:
  data:
    tls:
      cert_file: /etc/aigw/tls/tls.crt   # PEM-Kette, Blatt zuerst
      key_file: /etc/aigw/tls/tls.key    # PEM: PKCS#8, PKCS#1 oder SEC1
  control:
    tls:
      cert_file: /etc/aigw/tls/admin.crt
      key_file: /etc/aigw/tls/admin.key
```

ENV z. B. `AIGW_SERVER__DATA__TLS__CERT_FILE=/etc/aigw/tls/tls.crt`. Beide Dateien oder keine
(sonst bricht der Start bzw. `aigw config check` ab). Bei gemeinsamer Adresse gilt
`server.data.tls`. ALPN `h2`/`http/1.1`, Handshake-Frist = `server.http.header_read_timeout_secs`.
Erneuerte Dateien (cert-manager, ACME) lädt der Listener ohne Neustart (Prüfung höchstens alle
30 s; ein ungültiges neues Paar wird verworfen, das alte bleibt). Über `max_connections` wird
eine TLS-Verbindung ohne Antwort geschlossen. Hinter einem Reverse Proxy entscheidet dessen
TLS-Stack über PQ (nginx/HAProxy mit OpenSSL ≥ 3.5, Envoy, Caddy/Go ≥ 1.24 sprechen
`X25519MLKEM768`).

Sichtbar in Einstellungen → „TLS & Post-Quanten“ (`GET /admin/api/v1/tls`), in `/metrics`
(`aigw_tls_handshakes_total{direction,group}`, `aigw_tls_handshake_failures_total`) und auf
`debug` im Log (Feld `tls_group`).

### Hinweise an die Anwendung (`observe.notices`, AIGW-177)

Greift das Gateway in eine Anfrage oder Antwort ein, ohne sie abzulehnen – entfernt es etwa ein
Tool per Tool-Richtlinie (`block-strip`), verwirft es Parameter bei der Übersetzung für den
Anbieter oder maskiert ein Guardrail Inhalte –, erfährt die Anwendung das über den Header
`x-aigw-notice` (je Hinweis ein Wert):

```text
x-aigw-notice: tools-removed; count=1; source="tool-policy"; items="shell_exec"
x-aigw-notice: params-dropped; count=1; source="anthropic"; items="temperature/top_p/top_k mit Thinking verworfen"
```

Bei `/mcp` stehen die Hinweise zusätzlich in `_meta.aigw.notices` des Ergebnisses
(`tools-hidden` bei `tools/list`, z. B. `content-masked` bei `tools/call`). Codes und Bedeutung:
[Konzept 07 §15](../konzept/07-beobachtung.md). Hinweise enthalten nie Inhalte, nur Namen
(Tools, Parameter, Kategorien) und Zähler.

```yaml
observe:
  notices:
    headers: true      # aus: kein Header/_meta (Request-Log, Metrik, Tracing bleiben)
    detail: full       # codes: ohne Namen
    body: false        # true: Feld aigw_notices in OpenAI-JSON-Antworten (nicht im Stream)
```

Im Log-Explorer zeigt das Detail einer Anfrage die Hinweise („Hinweise an die Anwendung“);
`/metrics` zählt `aigw_notices_total{code}`. Bei Streams gehen nur Hinweise vor dem ersten Byte in
den Header; spätere stehen im Request-Log. Steht ein Reverse Proxy mit CORS davor, muss er
`x-aigw-notice` per `Access-Control-Expose-Headers` freigeben, damit Browser-Clients den Header lesen.

### Verbindungsgrenzen

Je Listener eine Höchstzahl gleichzeitiger Verbindungen, dazu Lese-Timeouts und
HTTP/2-Grenzen für beide Listener (S-32, AIGW-80; `0` = aus bzw. unbegrenzt):

```yaml
server:
  data:
    max_connections: 10000   # darüber: sofort 503 + Schließen
  control:
    max_connections: 1024
  http:
    header_read_timeout_secs: 10    # HTTP/1: erstes Byte bis vollständiger Kopf
    body_read_timeout_secs: 30      # höchste Pause im Anfragekörper
    body_min_bytes_per_sec: 1024    # Mindestrate nach body_read_timeout_secs Vorlauf
    idle_timeout_secs: 120          # Keep-Alive-Leerlauf (> Leerlauf-Timeout des LB)
    http2_max_concurrent_streams: 256
    http2_keepalive_interval_secs: 30
    http2_keepalive_timeout_secs: 20
```

ENV z. B. `AIGW_SERVER__DATA__MAX_CONNECTIONS=20000`,
`AIGW_SERVER__HTTP__IDLE_TIMEOUT_SECS=300`. Laufende Antworten (SSE-Streams) brechen die
Lese-Timeouts nicht ab. `idle_timeout_secs` größer wählen als das Leerlauf-Timeout eines
vorgeschalteten Load Balancers. Limits **je Client-IP** bleiben Aufgabe des Reverse Proxys,
TLS ebenfalls, sofern nicht `server.*.tls` gesetzt ist (oben). Wirkung, Metriken (`aigw_server_*`) und Hinweise: [haertung.md](haertung.md).

### Prompt-Filter und Prompt-Leck (AIGW-109/111/112)

Plugin-Bindungen (Admin-API, GitOps, UI „Guardrails & Plugins“) – Details:
[13-guardrails.md](../konzept/13-guardrails.md) §4 und §4a.

```yaml
plugin: prompt-filter
config:
  direction: request            # Wort-/Regex-Regeln: request (Standard) | response | both
  words: {terms: ["Projekt Falke"], direction: both}   # je Regel überschreibbar
  regex: [{name: ticket, pattern: "INC-\\d{6}", action: flag, direction: response}]
  invisible:                    # unsichtbare Unicode-Zeichen (fehlt = aus)
    action: strip               # strip (Standard) | reject | flag
    allowJoiners: true          # ZWJ/ZWNJ zwischen sichtbaren Nicht-ASCII-Zeichen erlauben
  streamWindowBytes: 256        # Ausgabe-Regeln im Stream: zurückgehaltene Bytes (16–4096)
---
plugin: prompt-leak             # eigene Plugin-Art, empfohlen order 90 (innerste Ausgabeschicht)
config:
  action: block                 # block (200 content_filter/refusal, F160) | flag (zählen, Token entfernen)
  canary: {rotation: request}   # request (Standard, je Anfrage zufällig) | stable (Prompt-Caching)
  verbatim: {ngram: 8, minNgrams: 12, ratio: 0.5, action: flag}   # optional, Standard aus
```

- Injection-Heuristik und Grenzen gelten nur für die Eingabe; Ausgabe-Ablehnungen folgen
  `outputRejectMode` der Bindung (Standard `finish`).
- `prompt-leak` wirkt nur auf Anfragen mit System-/Developer-Prompt. Das Canary-Token steht
  nie in Antworten, Fehlermeldungen oder dem Payload-Log; der Antwort-Cache rechnet den
  Schlüssel ohne Token. `rotation: request` macht Prompt-Caching der Anbieter ab dem
  System-Prompt wirkungslos – deshalb nutzt das Profil „Streng“ `stable`.
- Metrik `aigw_guardrail_hits_total{plugin="prompt-filter",category="invisible_tags|invisible_zero_width|invisible_bidi|invisible_format|invisible_variation",action="strip|reject|flag"}`,
  `{plugin="prompt-leak",category="canary|verbatim",action="block|flag"}`.

### WASM-Plugins

Plugins der Art `wasm` (AIGW-63, [Konzept](../konzept/17-wasm-plugins.md)) laufen in einer
Sandbox mit Grenzen je Aufruf. Module lädt ein globaler `admin` über die Admin-API hoch
(`PUT /admin/api/v1/wasm-modules/{name}?sha256=…`, UI: Guardrails & Plugins → WASM-Module) oder
sie kommen aus Dateien der Startkonfiguration (Weg für den Modus „nur YAML“):

```yaml
wasm:
  default_fuel: 100000000     # CPU-Grenze je Aufruf; Bindung: fuel (≤ max_fuel)
  default_memory_mb: 32       # Bindung: maxMemoryMb (≤ max_memory_mb)
  pool_instances: 256         # gleichzeitige Instanzen (Pooling-Allocator)
  modules:
    - name: keyword-guard
      path: /etc/aigw/plugins/keyword-guard.wasm
      sha256: 9c1e…           # Abweichung bricht den Start ab
      key_id: release-2026    # Signatur (AIGW-101): aigw wasm sign …
      signature: 3q2+7w…
  trusted_keys:               # öffentliche Ed25519-Schlüssel (PEM/Base64); leer = keine Prüfung
    - id: release-2026
      public_key: MCowBQYDK2VwAyEA…
  require_signature: null     # Standard: Pflicht, sobald trusted_keys/sigstore gesetzt; false = Übergang
  sigstore:                   # keyless (AIGW-106): Trust-Root offline, erlaubte Identitäten
    trusted_root: /etc/aigw/sigstore/trusted_root.json
    identities:
      - issuer: 'https://token\.actions\.githubusercontent\.com'
        subject: 'https://github\.com/mupf-dev/plugins/\.github/workflows/release\.yml@refs/tags/v.*'
    require_inclusion_proof: true
  profile: standard           # standard | strict („Streng“: Signatur Pflicht, Vier-Augen an)
  four_eyes: null             # Vier-Augen-Freigabe; null = nach profile (strict: an)
```

Signaturen (AIGW-101): Mit `trusted_keys` müssen Module beim Upload, beim Import aus
`wasm.modules` und vor dem Laden eine gültige Ed25519-Signatur tragen (Format, Werkzeuge
`aigw wasm keygen|sign` und Schlüsselwechsel: [Konzept §3a](../konzept/17-wasm-plugins.md)).

Sigstore (AIGW-106): Mit `sigstore` genügt statt eines eigenen Schlüssels ein Bundle aus
`cosign sign-blob --bundle` (Fulcio-Zertifikat + Rekor-Eintrag), das zu einer der `identities`
passt (`issuer`/`subject` als reguläre Ausdrücke, vollständig verankert). Das Trust-Root wird
nur beim Start gelesen, zur Laufzeit gibt es keine Netzaufrufe. Module aus Dateien:
`wasm.modules[].sigstore_bundle: <Pfad>`. Prüfung offline: `aigw wasm verify-sigstore`. Details,
Grenzen (Rekor v1, kein DSSE): [Konzept §3b](../konzept/17-wasm-plugins.md).

Vier-Augen-Freigabe (AIGW-106): Mit `four_eyes` (bzw. `profile: strict`) werden Uploads über
die Admin-API nur eingereicht und erst aktiv, wenn ein **anderer** globaler `admin` sie freigibt
(`POST /admin/api/v1/wasm-modules/{name}/approve?sha256=…`, UI: Button „Freigeben“). Module aus
`wasm.modules` sind ohne Freigabe aktiv. Ablauf, RBAC, Audit und GitOps:
[Konzept §3c](../konzept/17-wasm-plugins.md). `profile: strict` verlangt `trusted_keys` oder
`sigstore` (sonst Startabbruch) und verbietet `require_signature: false`.

`wasm.enabled: false` (bzw. ein Build ohne Feature `wasm`) lässt Bindungen der Art `wasm`
prüfbar, Aufrufe schlagen aber fehl (→ `failMode`). Kann das System den Adressraum des
Pooling-Allocators nicht reservieren, fällt die Laufzeit mit Warnung auf Instanzen bei Bedarf
zurück (`wasm.pooling: false` erzwingt das).

### Lauf-Kontrolle (AIGW-129/131)

Abschnitt `runs:` (Beispiel in `config/aigw.example.yaml`, Konzept
[19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md)):

| Feld | Standard | Bedeutung |
|---|---|---|
| `enabled` | `true` | `POST /v1/runs` anbieten, `x-aigw-run` prüfen, Regeln auf `/mcp` |
| `default_ttl_secs` / `max_ttl_secs` | `28800` / `86400` | Gültigkeit der Laufkennung |
| `sync_interval_ms` | `1000` | Abgleich der Sperren und Zähler mit der Datenbank |
| `retention_days` | `30` | Aufbewahrung abgelaufener Läufe samt Zeitleiste (`run_event`); `0` = unbegrenzt (AIGW-139) |
| `profile` | `compat` | `strict`: eingebaute Regeln, Laufkennung Pflicht, Tool-Richtlinien auch auf `/mcp` |
| `require_run` | nach Profil | `tools/call` nur mit Laufkennung |
| `rules.tainted_write` / `rules.sensitive_egress` | nach Profil | eingebaute Regeln einzeln |
| `auto` | `session` | Automatische, beobachtete Läufe für Aufrufe ohne Laufkennung (AIGW-163): je MCP-Session, Gesprächskennung bzw. Key + Client; `off` schaltet ab. Erfüllen `require_run` nicht, nicht sperrbar |
| `auto_idle_secs` | `1800` | Leerlauf bis zum Ende eines automatischen Laufs (60 s – 24 h) |
| `approval_ttl_secs` | `86400` | Gültigkeit eines Freigabeantrags (AIGW-132; 60 s – 7 Tage, höchstens bis zum Ablauf des Laufs) |

Die Laufkennung wird mit einem aus dem Master-Key abgeleiteten Schlüssel signiert – alle
Instanzen brauchen denselben Master-Key (wie für die Zugangsdaten ohnehin). Für Claude Code:
`aigw run-token --include-authorization --cache …` als `headersHelper` des MCP-Servers (Ausgabe
`{"x-aigw-run": …, "authorization": …}`); vollständig im
[Rezept Claude Code](rezept-claude-code.md). `POST /v1/runs` bietet auch eine Instanz ohne
Rolle `llm` an (reines Tool-Gateway).

### Structured Output prüfen (`schema-guard`)

Die Plugin-Art `schema-guard` (AIGW-113, [Konzept §13](../konzept/13-guardrails.md)) prüft
Modellantworten gegen das JSON-Schema der Anfrage (OpenAI `response_format` `json_schema`/
`json_object`, Anthropic `output_config.format`, erzwungene Tools). Es ist eine Bindung wie
jede andere (Admin-API `plugin-bindings`, GitOps, UI „Guardrails & Plugins“); die
Konfiguration wird beim Schreiben geprüft (`422` bzw. `aigw config validate`):

```yaml
apiVersion: aigw/v1alpha1
kind: PluginBinding
metadata: {name: structured-output}
spec:
  plugin: schema-guard
  scope: {level: model-group, target: gpt-4o}
  outputRejectMode: error    # 502 schema_validation_failed statt 200 + content_filter
  config:
    action: retry            # flag | reject (Standard) | retry
    maxRetries: 1            # 1–3, nur mit retry
    tools: forced            # off | forced (Standard) | all
    stream: live             # live (Standard: Prüfung am Ende) | buffer (puffern, auch retry)
    invalidSchema: reject    # ungeeignetes Schema der Anfrage: reject (400) | skip
    limits: {maxSchemaBytes: 65536, maxSchemaDepth: 32, maxOutputBytes: 1048576}
```

Hinweise: Wiederholungen (`retry`) sind eigene Modellaufrufe derselben Modellgruppe und werden
wie Plugin-Modellaufrufe abgerechnet (Kosten, Budgets, Token-Limits; `plugin_usage` im
Request-Log), die `usage` der Antwort bleibt die des ersten Aufrufs. `stream: buffer` puffert
**alle** gestreamten Anfragen der betroffenen Kette – Bindung eng fassen. Externe `$ref`
werden nie aufgelöst; Schemas mit externen Verweisen, Rückverweisen in `pattern` oder über den
Grenzen lehnt das Gateway mit `400 response_schema_rejected` ab. Standard-Zeitlimit der
Bindung 60 s (`timeoutMs`), Fehlermodus `closed`.

## 2. Master-Key

Zugangsdaten der Anbieter und `Secret`-Ressourcen liegen AES-256-GCM-verschlüsselt in der
Datenbank. Der Master-Key (32 Byte, hex oder Base64) liegt **nie** in der Datenbank.

```sh
aigw keygen                               # auf stdout (hex)
aigw keygen --format base64
aigw keygen --out /etc/aigw/master-key    # neue Datei, Rechte 0600
```

Quelle beim Start: `secrets.master_key_file` (Vorrang) oder die Variable aus
`secrets.master_key_env` (Standard `AIGW_MASTER_KEY`). Ohne Master-Key startet `aigw serve`
nicht. Er wird auch für den Snapshot-Cache (`snapshot.cache_file`) und den persistierten
semantischen Cache verwendet.

**Aufbewahrung:** getrennt von Datenbank-Backups (wer beides hat, hat alle Zugangsdaten), aber
selbst gesichert – ohne Master-Key sind die gespeicherten Zugangsdaten verloren und müssen neu
eingespielt werden (GitOps: erneutes `apply`).

### Rotation

1. Neuen Key erzeugen: `aigw keygen --out /etc/aigw/master-key.new`.
2. Auf **allen** Instanzen: neuer Key als `secrets.master_key_file`, alter Key in
   `secrets.previous_key_files` (nur zum Entschlüsseln); rollierend neu starten.
3. Einmalig umschlüsseln: `aigw config rekey -c aigw.yaml` – verschlüsselt alle Zugangsdaten
   und Secrets mit fremder Key-ID neu (je Datensatz ein Audit-Eintrag, Akteur `rekey`).
   Laufende Instanzen übernehmen das über den normalen Reload.
4. Erneut ausführen, bis `Neu verschlüsselt: 0` gemeldet wird; dann den alten Key aus
   `previous_key_files` entfernen, rollierend neu starten und den alten Key vernichten.

Der Snapshot-Cache wird mit dem aktuellen Key neu geschrieben; ein alter Cache, der sich nicht
mehr entschlüsseln lässt, wird beim Kaltstart nicht verwendet.

## 3. Ressourcen und GitOps

Ressourcen werden über die Admin-UI/-API oder als YAML gepflegt
([09-gitops.md](../konzept/09-gitops.md)):

```sh
aigw config export -c aigw.yaml --out bestand.yaml
aigw config diff   -c aigw.yaml bestand.yaml --exit-code     # Drift-Erkennung in CI
aigw config apply  -c aigw.yaml bestand.yaml [--prune] [--dry-run]
```

- Geheimnisse stehen nur als Verweis (`valueFrom: {env: AIGW_SECRET_…}` oder `{file: …}`) im
  Manifest. Über die Admin-API (`POST /admin/api/v1/config:apply`) sind Dateien nur aus
  `gitops.secret_dir` erlaubt.
- **Höchstens 1 024 YAML-Dokumente je Datei** (Grenze des YAML-Parsers `serde-saphyr`,
  Fehlermeldung „budget breached: Documents“). Große Bestände auf mehrere Dateien verteilen –
  sinnvoll nach Art oder Team, z. B. `10-organisationen.yaml`, `20-modelle.yaml`,
  `30-keys-team-a.yaml` – und nacheinander anwenden (abhängige Arten zuerst). `--prune` ist
  bei aufgeteilten Beständen **nicht** verwendbar: jede Datei gilt als vollständiger
  Soll-Zustand, `--prune` würde die Ressourcen der anderen Dateien löschen. Gelöschtes dann
  gezielt über die Admin-API/-UI entfernen.
- `gitops.read_only_admin: true` sperrt die Schreibrouten der Admin-API (Modus „nur YAML“).
- API-Keys werden ohne `--api-keys include` weder exportiert noch angewendet (F4).

### Laufzeit-Einstellungen als Ressourcen (AIGW-144)

Einige Startwerte lassen sich ohne Neustart über Ressourcen ändern (Admin-UI „Einstellungen →
Lauf-Kontrolle & Werkzeuge“, „Egress“, „Webhooks“; Admin-API; GitOps). Konzept und Feldliste:
[19-lauf-kontrolle.md §15](../konzept/19-lauf-kontrolle.md#15-laufzeit-einstellungen-als-ressourcen-aigw-144),
Beispiel: [config/examples/runtime-settings/](../../config/examples/runtime-settings/).

**Vorrang** (schwach → stark): eingebauter Standard < YAML-Datei < Umgebungsvariable
`AIGW_<ABSCHNITT>__<FELD>` < gesetztes Feld der Ressource `GatewaySettings`. Ein leeres Feld der
Ressource („Zurücksetzen auf YAML“) lässt wieder den Startwert gelten. Alle YAML-Schlüssel
bleiben per Umgebungsvariable überschreibbar, z. B.:

```sh
AIGW_RUNS__PROFILE=strict
AIGW_RUNS__APPROVAL_TTL_SECS=3600
AIGW_MCP__GUARD__INJECTION__ACTION=block
AIGW_MCP__BUILTIN__WEB_FETCH__ENABLED=true
AIGW_MCP__BUILTIN__WEB_FETCH__DENY_DOMAINS=pastebin.com,paste.example
AIGW_OBSERVE__OTLP__TRACES__PER_RUN=false
```

| Ressource | Inhalt | Rechte |
|---|---|---|
| `GatewaySettings` (`default`) | `runs.{profile,approvalTtlSecs,retentionDays,taintedWrite}`, `mcpGuard.*`, `webFetch.*` (ohne private Ziele), `approvalStatus.{enabled,maxWaitSecs}`, `traces.perRun` | globaler `admin` |
| `EgressPolicy` | `scope` (global/organization/team/api-key), `allow`, `deny`, `enabled` | wie Tool-Richtlinien |
| `Webhook` | `url`, `events`, `secret: {secret, field?}` (Verweis auf `Secret`), `enabled`, `timeoutMs`, `maxAttempts` | globaler `admin` |

```yaml
apiVersion: aigw/v1alpha1
kind: GatewaySettings
metadata: {name: default}
spec:
  runs: {profile: strict, approvalTtlSecs: 14400}
  webFetch: {enabled: true, denyDomains: [pastebin.com]}
---
apiVersion: aigw/v1alpha1
kind: Secret
metadata: {name: ops-webhook-hmac}
spec:
  data: {value: {valueFrom: {env: AIGW_SECRET_OPS_WEBHOOK_HMAC}}}   # nie Klartext im Manifest
---
apiVersion: aigw/v1alpha1
kind: Webhook
metadata: {name: ops-approvals}
spec:
  url: https://hooks.example.org/aigw
  events: [approval.requested, approval.decided]
  secret: {secret: ops-webhook-hmac}
```

- Deklarativ (Configuration as Code): dieselben Manifeste mit `aigw config apply` (z. B. als
  Init-Job vor dem Rollout) oder `POST /admin/api/v1/config:apply`; `config export` enthält sie.
- Modus „nur YAML“ (`gitops.read_only_admin: true`): UI/Admin-API lehnen Änderungen ab (`403
  read-only`); Ressourcen nur per GitOps. Lesen und „Test senden“ bleiben erlaubt.
- `events.webhooks` bleibt gültig; diese Empfänger erscheinen in der UI „aus
  Konfigurationsdatei, nur lesbar“ und gelten zusätzlich zu den Ressourcen.
- Nur mit Neustart änderbar (Startkonfiguration): Listener/Ports (`server.*`, `egress.listen`,
  `egress.ports`), Anmeldung und Grenzen des Egress-Proxys, `runs.enabled`/TTL/Abgleichtakt,
  Warteplätze von `approval_status`, `events.*` (Puffer, Parallelität), OTLP-Exporter. Die
  vollständige Liste liefert `GET /admin/api/v1/gateway-settings:effective` (`restartOnly`);
  viele davon lassen sich als Startup-Override in der UI ändern (siehe
  [Startkonfiguration in der Admin-UI](#startkonfiguration-in-der-admin-ui-aigw-145)).

### Guardrails: Link-Schutz und Sprachen

Plugin-Bindungen sind Ressourcen (Admin-API/-UI oder GitOps); Admin-API und `aigw config
validate|apply` prüfen die Konfiguration (unbekannte Felder, Domains, Sprachcodes → `422`).
Beispiel in `config/examples/guardrails/resources.yaml`, Details in
[13-guardrails.md](../konzept/13-guardrails.md) §11/§12.

```yaml
# AIGW-110: Datenabfluss über Links/Bilder in Antworten verhindern
plugin: link-guard
config:
  allowDomains: [example.com, "*.example.com"]  # "*." = nur Subdomains
  images: block            # Standard: Bilder zu fremden Domains entfernen
  links: allow             # block = auch Links zu fremden Domains
  blockQueryParams: false  # true = fremde URLs mit ?… oder user@host blockieren
  maxPathLength: 100       # optional
  action: strip            # strip | defang | reject | flag
  direction: output        # output | input (Tool-Ergebnisse) | both
---
# AIGW-114: erlaubte/gesperrte Sprachen (ISO 639-1)
plugin: language
config:
  allow: [de, en]          # und/oder deny: [..]
  action: reject           # reject (400 language_not_allowed) | flag
  direction: input         # input | output | both
  roles: [user]
  minChars: 20
  minConfidence: 0.5
```

Das Profil „Streng“ enthält ab Version 2 eine gesperrte `link-guard`-Bindung (Bilder zu fremden
Domains entfernen); `language` ist in keinem Profil.

