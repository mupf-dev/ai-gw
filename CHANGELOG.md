# Changelog

Alle nennenswerten Änderungen an SymphonAI (bis 0.3.0: ai-gw). Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/),
Versionierung nach [Semantic Versioning](https://semver.org/lang/de/). Bis 1.0 können sich
Konfiguration, Manifest-Format (`aigw/v1alpha1`) und Admin-API zwischen Minor-Versionen
inkompatibel ändern; solche Änderungen stehen hier unter „Geändert“ bzw. „Entfernt“.

## [Unreleased]

## [0.15.0] – 2026-12-18

### Hinzugefügt

- **Nutzerbudgets in der Admin-UI** (AIGW-189): Das Nutzerformular (Teams & Nutzer) pflegt
  erlaubte Modellgruppen, Teams, Limits und Budget über alle Keys des Nutzers. Die Nutzerliste
  zeigt Modelle und Budget; Limits, Budgetverbrauch und die Keys des Nutzers (`/keys?user=`)
  zeigt die Nutzer-Detailseite. „Limits & Budgets“ und die Budgetprognose unter „Kosten“ kennen
  die Ebene Nutzer.
- `GET /usage/budgets` und `GET /costs/budgets` mit `level=user` (Leserecht: globale
  Leserolle), mit Prognose (Durchschnitt oder linear) und Burn-down wie bei den anderen Ebenen
  (AIGW-192).
- **Nutzer als Auswertungsdimension** (AIGW-191, Migration 0029): `request_log.user_id` und
  `user_id` als weitere Schlüsselspalte der Rollups. Altdaten werden über die heutige Zuordnung
  der Keys nachgetragen.
- **Kosten und Nutzung je Nutzer** (AIGW-193): Dimension `user` für Zeitreihen, Top-Listen,
  Kostentreiber und den Kosten-Export (Kostenstelle aus den Metadaten des Nutzers), Filter
  `user` für alle Auswertungen und den Log-Explorer. Log-Einträge zeigen den wirksamen Nutzer.
  In der UI: „Gruppieren nach → Nutzer“ unter Kosten, Feld „Nutzer“ und Spalte im Log-Explorer.
- **Nutzer-Detailseite** (AIGW-194, `/users/{name}`): Übersicht mit Rollen, Teams, Modellen,
  Limits, Budgetverbrauch, Keys des Nutzers und Einladung, dazu die Reiter Nutzung (Kosten,
  Anfragen, Tokens des wirksamen Nutzers) und Audit. Sie ersetzt das Seitenpanel der Nutzerliste.

### Geändert

- **Wirksamer Nutzer** (AIGW-191): Meldet sich ein Workload mit einem delegierten Token an und ist
  der Nutzer angelegt (`oidcIssuer`/`oidcSubject`), gelten Nutzerbudget, -limits und
  -modellfreigabe dieses Nutzers statt des Key-Besitzers, und die Anfrage wird ihm zugerechnet.
  Ohne Zuordnung bleibt es beim Besitzer des Keys.
- **Rollout mit Unterbrechung** (Migration 0029): Der Primärschlüssel der Rollup-Tabellen ändert
  sich. Instanzen mit älterer Version können danach keine Rollups mehr schreiben. Bei mehreren
  Instanzen deshalb alle alten Instanzen stoppen, bevor die erste neue startet. Unter SQLite baut
  die Migration beide Rollup-Tabellen neu auf; bei großen Datenbanken dauert der erste Start
  entsprechend länger.

### Sicherheit

- wasmtime 50.0.4 → 50.0.5 (WASM-Plugins; RUSTSEC-2026-0691, -0692, -0693).

## [0.14.0] – 2026-12-15

### Hinzugefügt

- **LiteLLM-kompatible Admin-API** (AIGW-183, E58, `admin.litellm_api.enabled`, Standard aus, nur
  YAML/Umgebung): `/key/generate|update|delete|block|unblock|info`, `/key/{key}/regenerate` und
  `/key/regenerate`, `/user/new|update|info`, `/user/daily/activity`,
  `/team/new|update|info|member_add` im LiteLLM-Format an der Wurzel der Datenebene – ein
  KI-Desktop-Hub verwaltet persönliche Schlüssel, Nutzer, Teams und Budgets ohne Änderung über
  SymphonAI. Anmeldung mit Admin-API-Key (schreiben: globaler `admin`, lesen: globale Leserolle),
  Fehler im LiteLLM-Format, Abweichungen als `x-aigw-notice` (`source="litellm-admin"`).
  Organisation für darüber angelegte Keys und Teams: `admin.litellm_api.organization`.
  Rezept: `docs/betrieb/rezept-maid.md` §5.
- **Budgets, Limits und Modellfreigabe je Nutzer** (AIGW-183): `User.spec` mit `budget`,
  `limits`, `allowedModels`, `metadata` und `teams` (Migration 0028), durchgesetzt über alle Keys
  des Nutzers (Budgetebene und Zählerebene `user`, Webhooks mit `level: user`), pflegbar per
  Admin-API, GitOps und LiteLLM-kompatibler Admin-API.
- **KI-Desktop über weitere Anbieter** (E61): Claude auf **Vertex AI** (`provider: vertex` mit
  Modell `claude-…`, `:rawPredict`/`:streamRawPredict`, Google-Anmeldung, Claude-Regeln);
  Fähigkeiten in der Modellliste auch für **Gemini** (Gemini API, Vertex AI) und die neuen Felder
  `supports_prompt_caching`/`supports_response_schema` (`modelInfo.promptCaching`/`responseSchema`,
  Formular der Modellgruppe). Integrationstests der Desktop-Wege gegen Ersatz-Server für
  Anthropic, Gemini API, Vertex AI (Gemini, Claude), Bedrock und Azure OpenAI
  (`crates/aigw-proxy/tests/desktop_upstreams.rs`). Rezept: `docs/betrieb/rezept-maid.md` §6.
- **Key neu erzeugen ohne neue Identität** (AIGW-183): `Store::regenerate_api_key` ersetzt das
  Geheimnis eines Keys in derselben Zeile (Budgetstand und Auswertung bleiben, Audit `rotate`).

### Geändert

- **Gemini ab 3.6: Prefill mit Hinweis statt Fehler** (E61): Eine letzte Nachricht vom
  Assistenten verwirft das Gateway und meldet `x-aigw-notice: params-dropped`
  (`settings.dropPrefill` übersteuert).
- **Bedrock/Claude: Reasoning** (E61): `reasoning_effort` von OpenAI-Clients wird adaptives
  Thinking, ein Effort (auch `output_config.effort` aus `/v1/messages`) geht als
  `additionalModelRequestFields.output_config.effort` an Claude ab 4.6 statt verworfen zu
  werden; ältere Claude-Modelle bekommen ein Thinking-Budget.

## [0.13.0] – 2026-12-14

### Hinzugefügt

- **Modell-Fähigkeiten in der Modellliste** (AIGW-179, Konzept 10 §11, E57): `GET /v1/models`
  (OpenAI- und Anthropic-Format) trägt `mode`, `supports_reasoning`,
  `supported_reasoning_efforts`, `supports_vision`, `supports_function_calling`,
  `max_input_tokens`, `max_output_tokens` – aus dem neuen optionalen Feld `spec.modelInfo` der
  Modellgruppe (YAML/GitOps, Formular und Detailansicht der Modellgruppe), sonst sicher abgeleitet
  (Claude ab Generation 4: Reasoning, Bilder, Tools) oder weggelassen. `displayName` erscheint als
  Anthropic-`display_name`.
- **LiteLLM-Kompatibilität** (AIGW-179/181, `server.data.litellm_compat`, Standard an):
  `GET /model_group/info` (Fähigkeiten und Anbieter je Modellgruppe im LiteLLM-Format),
  `GET /health/liveliness` und `GET /health/readiness`.
- **Kosten je Antwort** (AIGW-180, `server.data.cost_headers`, Standard an): `x-aigw-cost` und
  `x-aigw-cost-currency` bei vollständigen Antworten, mit `litellm_compat` und Währung `USD` auch
  `x-litellm-response-cost`. Streams: Kosten im Request-Log.
- **Tags je Anfrage** (AIGW-181): `metadata.tags` bzw. `tags` (≤ 16 × ≤ 64 Zeichen) im Request-Log,
  Filter `tag` im Log-Explorer (Admin-API und UI, Tags in der Detailansicht) und
  `GET /admin/api/v1/costs/tags` (Kosten und Anfragen je Tag). Keine Migration (Spalte
  `request_log.metadata`).
- **Rezept „KI-Desktop (MAID) über SymphonAI“** (`docs/betrieb/rezept-maid.md`, AIGW-184).

- **Bedrock: strukturierte Ausgabe** (AIGW-170): `response_format: json_schema` →
  `outputConfig.textFormat` (Schema als String), Tool-`strict` → `toolSpec.strict`; Fähigkeit
  `json_schema` für Bedrock-Deployments. `json_object` bleibt ein Verlust (Converse kennt ihn nicht).
- **Modellregeln für Claude** (AIGW-167, Konzept 06 §3a, E53): Neuere Claude-Modelle (Opus ≥ 4.7,
  Sonnet ≥ 5, Haiku 5.5, Fable/Mythos) lehnen Sampling, Thinking-Budgets, `thinking: disabled`,
  erzwungene Tool-Wahl bzw. Prefill unabhängig von `anthropic-version` mit 400 ab. Das Gateway passt
  Anfragen je Modell an (Sampling verworfen, Budget → `adaptive` + `effort`, `any`/`tool` →
  `auto`, `disabled` → `between_tools` bzw. entfernt) – im Anthropic-Adapter (auch Foundry) und für
  Claude auf Bedrock. Prefill auf diesen Modellen: eigener `400 prefill_not_supported`.
  Einstellungen `modelRules: auto|off`, `modelRulesModel`.
- **Gemini: `store: false`** (AIGW-173, E53): Seit 26.10.2026 speichert Google Anfragen neuer
  Paid-Projekte standardmäßig; der Adapter sendet für die Gemini API `store: false`
  (`settings.store: true` erlaubt das Speichern; Vertex AI kennt das Feld nicht).
- Deployment-Formular und -Detail: Abschnitt **„Modellregeln“** für Anthropic, Bedrock und Gemini.
- Microsoft-Foundry-Scope `https://ai.azure.com/.default` für Workload/Managed Identity erlaubt
  (AIGW-171, E54).
- **`POST /v1/messages/count_tokens`** (AIGW-172): Anthropic-kompatibles Zählen der
  Eingabe-Tokens (Claude Code und die Anthropic-SDKs rufen den Endpunkt auf; bisher `404`).
  Anmeldung, Modellfreigabe und Route wie `/v1/messages`, `max_tokens` ist nicht nötig. Gezählt
  wird mit dem Tokenizer der Modellgruppe (F46) ohne Aufruf beim Anbieter, ohne Limits und ohne
  Kosten; Antwort `{"input_tokens": n}` mit Header `x-aigw-token-count: estimate`. Die Anfrage
  steht im Request-Log.
- **Abkündigungen der Anbieter sichtbar** (AIGW-168): Trifft eine Anfrage ein beim Anbieter
  abgekündigtes Modell oder einen abgekündigten Endpunkt, trägt die Antwort `Deprecation`
  (RFC 9745), `Sunset` (RFC 8594), `Link; rel="deprecation"` und `x-aigw-upstream-deprecated`
  (Ziel, Abschaltdatum, Ersatz); das Log warnt einmal je Ziel. Gepflegte Tabelle mit Quelle:
  OpenAI `/v1/audio/translations` sowie `whisper-1`, `gpt-4o(-mini)-transcribe(-diarize)`
  (Abschaltung 2027-02-26, Ersatz `gpt-transcribe`), `tts-1`, `tts-1-hd`, `gpt-4o-mini-tts`
  (2027-01-06, Ersatz nur über die Realtime-API), Anthropic `claude-opus-4-5-20251101`
  (2027-01-22). Abschaltbar mit `server.data.deprecation_headers: false`.
- **Preiskatalog mit angekündigten Preisänderungen** (AIGW-174): Einträge mit `validFrom` in der
  Zukunft gelten erst ab diesem Tag; der Preisvorschlag nimmt den heute gültigen Preis und weist
  auf die nächste Änderung hin.
- **Hinweise an die Anwendung** (AIGW-177, Konzept 07 §15, E56): Eingriffe des Gateways, die eine
  Anfrage oder Antwort verändern, ohne sie abzulehnen, meldet der Header `x-aigw-notice` (je Hinweis
  ein Wert: `code; count=…; source="…"; items="…"`) – Tools entfernt (`tools-removed`), `tool_choice`
  angepasst, Tool-Aufruf unterbunden, Parameter/Felder bei der Übersetzung verworfen
  (`params-dropped`, `fields-dropped`), `anthropic-beta` verworfen, Inhalte maskiert/verändert
  (Guardrails), Antwort neu angefordert, Parameter durch `request-transform` geändert, Reasoning
  verborgen. Bei `/mcp` zusätzlich `_meta.aigw.notices` in `tools/list` (`tools-hidden`) und
  `tools/call` (z. B. maskierte Ergebnisse). Nie Inhalte, nur Namen und Zähler.
- Steuerung `observe.notices.headers` (Standard an), `observe.notices.detail` (`full`|`codes`) und
  `observe.notices.body` (Feld `aigw_notices` in OpenAI-JSON-Antworten, Standard aus) per YAML,
  Umgebung oder Startup-Override.
- Request-Log und Admin-API: Feld `notices` an Logeinträgen (gespeichert in
  `request_log.metadata`, keine Migration); Log-Explorer „Hinweise an die Anwendung“; Metriken
  `aigw_notices_total{code}`, `aigw_notices_dropped_total`; Span-Attribut `aigw.notices`.

### Geändert

- Rezept Claude Code: `count_tokens` ist eine Schätzung mit dem Tokenizer der Modellgruppe
  (AIGW-184; zuvor stand dort fälschlich eine volle Unterstützung).
- **Gemini nach der Umleitung von 2.5** (AIGW-166, Konzept 06 §3e, E53): Die Gemini API leitet
  `gemini-2.5-pro`/`gemini-2.5-flash` seit 01.12.2026 auf 3.8 Flash bzw. 3.5 Flash-Lite um. Für die
  Gemini API und Gemini 3+ sendet der Adapter jetzt immer `thinkingLevel` (bisher `thinkingBudget`
  für alle „gemini-2…“), verwirft Sampling ab Gemini 3.6, für 3.5 Flash-Lite und die umgeleiteten
  Modelle und reicht `xhigh` an Gemini 4 durch (bisher → `high`); `minimal` nur, wo unterstützt.
  Gemini 2.x auf Vertex AI behält `thinkingBudget`. Einstellungen `thinkingStyle: auto|level|budget`,
  `dropSampling`.
- **Preiskatalog 2026-12-14** (AIGW-174, Preisseiten der Anbieter): neu OpenAI `gpt-6.3-astra`,
  `gpt-6.2-sol`; Anthropic `claude-mythos-5-2`, `claude-fable-5-1`, `claude-mythos-5-1`,
  `claude-fable-5`, `claude-mythos-5`; Gemini `gemini-4-neon`, `gemini-3.6-flash`,
  `gemini-3-flash-preview`, Alias `gemini-embedding`. Korrigiert: `gemini-4-argon` und
  `gemini-4-carbon` kosten 4 $/20 $ (bisher 2 $/10 $). Angekündigt: Gemini 3.8/3.6 Flash ab
  2027-01-01 doppelt so teuer, Gemini 4 ab 2027-01-12 mit Cache-Schreibpreis (1,25 × Eingabe).
  Bestehende `Price`-Ressourcen ändern sich nicht – Vorschläge unter „Preise“ übernehmen.

## [0.12.0] – 2026-12-14

### Hinzugefügt

- **MCP-Tools im Tool-Inventar** (AIGW-162, Konzept 16 §2.5, E51): Was die MCP-Server hinter
  `/mcp` per `tools/list` anbieten, landet im Inventar – Name `<server>__<tool>`, Herkunft = Server,
  „Gateway-MCP“, Client aus `x-aigw-client`/`User-Agent`. Gleicher Weg wie Tools aus LLM-Anfragen:
  Hashes, Änderungserkennung (`tools.on_change`), Injection-Prüfung, Webhooks `tool.changed`/
  `tool.suspicious`. Aufrufe über `/mcp tools/call` zählen beim Eintrag (Aufrufe, blockiert).
- **Seite „Tools“ live:** Das Inventar lädt bei sichtbarem Tab alle 5 s nach (Pausieren möglich);
  Spalte „Zuletzt gesehen“ mit relativer Zeit und Aufrufzähler.
- **Automatische Läufe je Session** (AIGW-163, Konzept 19 §17, E52): Aufrufe ohne Laufkennung
  (`x-aigw-run`) erscheinen unter „Läufe“ – je MCP-Session, je Gesprächskennung einer LLM-Anfrage
  (`x-aigw-session`/`x-session-id`, `metadata.session_id|conversation_id|thread_id`, `user` bzw.
  `metadata.user_id`) oder je Key + Client, mit Zeitleiste aus Tool-Aufrufen, LLM-Anfragen und
  Ablehnungen. `runs.auto: session|off` (Standard `session`) und `runs.auto_idle_secs` (Standard
  1800) per YAML, Umgebung oder Startup-Override. Reine Beobachtung: keine Flags, nicht sperrbar,
  erfüllt `require_run` nicht. Gepuffert geschrieben (Upsert, deterministische Lauf-ID), gespeichert
  wird nur ein Hash der Kennung. Migration 0026 (`run.origin`, `session_kind`, `session_ref`).
- Admin-API: `GET /admin/api/v1/runs?origin=auto|token`, Felder `origin`, `sessionKind`,
  `sessionRef`; Sperren eines Auto-Laufs → `409`.
- Admin-UI „Läufe“: Badge „auto“, Filter „Herkunft“, Liste und Zeitleiste aktiver Läufe
  aktualisieren sich live (alle 5 s bei sichtbarem Tab, abschaltbar).
- Metriken `aigw_runs_auto_started_total`, `aigw_runs_auto_dropped_total`, `aigw_runs_auto_active`.

### Geändert

- **Freigeben/Sperren aus dem Inventar wirkt auf `/mcp`** (AIGW-162, E51): Die Entscheidungs-
  Richtlinien des Inventars (`tools-allow-…`/`tools-block-…`, Label `aigw.io/managed-by:
  tool-inventory`) gelten jetzt auch für `/mcp` – gesperrte Tools fehlen in `tools/list` und
  `tools/call` lehnt mit `tool_blocked` ab, auch mit `runs.enabled: false`. Auf `/mcp` passen sie
  nur mit dem vollen Namen `<server>__<tool>`. Andere Richtlinien ohne `appliesTo`/`when` wirken
  wie bisher nur im Profil `strict` auf `/mcp`; `tools/list` blendet dann auch deren Sperren aus.
  Tools mit `require-approval` bleiben gelistet (Freigabe je Aufruf, AIGW-132).
- Not-Aus (`runs:revoke-all`) sperrt nur ausgestellte Läufe.

## [0.11.0] – 2026-12-10

### Hinzugefügt

- **Startwerte der MCP-Upstream-Anmeldung in der Admin-UI** (AIGW-160, Konzept 20):
  `mcp.upstream.{max_identity_connections,max_identity_connections_per_server,identity_idle_secs}`,
  `mcp.max_sessions_per_user` und `mcp.auth.{claims_challenge,public_base_url,state_ttl_secs,
  token_cache_entries,refresh_skew_secs,max_refresh_per_minute}` sind als Startup-Override änderbar
  (wirksam nach Neustart, Prüfung mit den Start-Validatoren, YAML/Umgebung haben Vorrang).
- **`GET /admin/api/v1/mcp/auth-policy`** (nur lesend, Leserecht auf MCP-Server): erlaubte
  `token_targets`, freigegebene `agent_blueprints` und `allow_dynamic_registration` dieser Instanz.
  Das Profilformular zeigt diese Werte, bietet Scopes per Auswahl aus den Präfixen für den Host des
  Servers an (freie Eingabe bleibt) und markiert Scopes bzw. Blueprints außerhalb der Freigabe.

### Geändert

- Wirksame Startkonfiguration: `mcp.auth.token_targets` und `mcp.auth.agent_blueprints` werden
  unredigiert gezeigt (Hosts, Präfixe und App-IDs sind keine Geheimnisse), `mcp.auth.public_base_url`
  erscheint auch ungesetzt (`null`). Die drei Vertrauensanker bleiben reines YAML (K8/E44).
- **Post-Quanten-Schlüsselaustausch** (AIGW-148, Konzept 21, E49): `tls.key_exchange`
  (`hybrid-preferred` Standard, `hybrid-only`, `classic`) wählt die TLS-Gruppen von
  rustls/aws-lc-rs – hybrid `X25519MLKEM768` (ML-KEM-768 + X25519, RFC 10024) zuerst. Gilt für
  alle ausgehenden Verbindungen (Anbieter, MCP-Upstreams und Token-Endpunkte, Webhooks,
  Guardrail-Dienste, OIDC/JWKS, OTLP), die Datenebene und Redis; Postgres bevorzugt
  `X25519MLKEM768` immer. Per YAML, `AIGW_TLS__KEY_EXCHANGE` und als Startwert in der Admin-UI;
  die Steuerebene nimmt nur YAML/Umgebung.
- **TLS am Listener** (optional): `server.data.tls` / `server.control.tls` mit `cert_file` und
  `key_file` (PEM), ALPN h2/http1.1, Reload erneuerter Zertifikate ohne Neustart.
- **Sichtbarkeit:** Metriken `aigw_tls_handshakes_total{direction,group}` und
  `aigw_tls_handshake_failures_total`, Log-Feld `tls_group` (debug), Admin-API
  `GET /admin/api/v1/tls` und Karte „TLS & Post-Quanten“ unter Einstellungen.
- Ausgehende TLS-Verbindungen bieten `X25519MLKEM768` jetzt **zuerst** an (bisher stand es ohne
  das rustls-Feature `prefer-post-quantum` hinten, der Handshake lief damit klassisch über
  `X25519`). Bei Middleboxes, die große ClientHellos verwerfen: `tls.key_exchange: classic`.
- **OpenTelemetry nach den GenAI-Semantic-Conventions v0.1.0** (AIGW-149, Konzept 22, E50):
  Wurzel-Span mit `gen_ai.request.{stream,temperature,top_p,top_k,frequency_penalty,presence_penalty,seed,choice.count,stop_sequences}`,
  `gen_ai.response.{id,finish_reasons}` (strukturiert) und
  `gen_ai.usage.{cache_read.input_tokens,cache_write.input_tokens,reasoning.output_tokens}`.
- **MCP-Spans nach MCP-Semconv:** Server-Span `tools/call <server>__<tool>` mit `mcp.method.name`,
  `mcp.session.id`, `mcp.protocol.version`, `jsonrpc.request.id`, `gen_ai.operation.name =
  execute_tool`, `gen_ai.tool.name`, `rpc.status_code`; neuer Client-Span je Aufruf beim
  Upstream-MCP-Server.
- **Kontextweitergabe:** `tracestate` wird übernommen und mit `traceparent` weitergegeben;
  MCP-Upstreams erhalten den Kontext zusätzlich in `params._meta` (SEP-414), eingehender Kontext
  aus `params._meta` wird übernommen.
- **OTLP-Metriken** (`observe.otlp.metrics.{enabled,interval_ms,max_series}`, Standard aus):
  `gen_ai.server.*`, `gen_ai.client.inference.*`, `gen_ai.client.embeddings.*`,
  `mcp.server.operation.duration` an `/v1/metrics`; Prometheus-Zähler
  `aigw_otlp_metric_exports_total`, `signal="metrics"` in den OTLP-Fehler-/Wiederholungszählern.
- **Inhaltsaufzeichnung per Opt-in** `observe.otlp.content: off|masked|full`:
  `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.definitions`,
  `gen_ai.tool.call.{arguments,result}` als strukturierte Attribute bzw. Log-Body – je Anfrage
  höchstens im Rahmen des Payload-Modus, `masked` mit der PII-Engine, nie Binärdaten.
- Admin-UI: `observe.otlp.metrics.*` und `observe.otlp.content` (Auswahl mit PII-Hinweis) als
  Startup-Overrides.
- Betriebshandbuch: Beispiel OTel Collector mit Tail-Sampling, Jaeger und Grafana (Tempo,
  Prometheus); Compose-Collector mit Metrik-Pipeline.
- `gen_ai.provider.name` für Mistral ist jetzt `mistral` (Semconv v0.1.0); `gen_ai.system`
  bleibt unverändert (`mistral_ai`).
- MCP-Wurzel-Span heißt `tools/call <server>__<tool>` (vorher `mcp tools/call …`) und trägt
  `gen_ai.operation.name = execute_tool` statt `chat`; OTLP-Logs von MCP-Aufrufen ebenso.
- `observe.otlp.logs.include_payload` ist veraltet (wirkt wie `content: full`, nur für Logs).

## [0.10.0] – 2026-12-10

### Hinzugefügt

- **MCP-Upstream-Anmeldung als Agent mit Microsoft Entra Agent ID** (AIGW-157, Stufe 5 aus
  Konzept 20): Verfahren `entra-agent-id` – SymphonAI ist Agent-Host und hält das Credential eines
  Agent Identity Blueprints (Secret, Zertifikat, Workload Identity oder Managed Identity als FIC).
  Für die anmeldende Agent-Identität (Positivliste `agents`) holt es das Blueprint-Token T1
  (`fmi_path`) und damit ein Token **als** Agent: `mode: app` (eigene App-Rechte des Agenten,
  verlangt das App-Token des Agenten) bzw. `mode: obo` (im Auftrag des Nutzers, Token mit `aud` =
  Blueprint). Nur mit YAML-Opt-in `mcp.auth.agent_blueprints` und Scopes aus
  `mcp.auth.token_targets`; Tokens nur im RAM. **Ebene `agent`** für `McpGrant` (schränkt ein) und
  `McpCredentialBinding` (Reihenfolge agent > api-key > team > organization), Ziel
  `<aussteller>/<kennung>` aus `workloadIdentities`; Migration 0025 (`mcp_grant.subject_text`).
  „Wirksam für …“ mit `?agent=`. Admin-UI: Profilformular, Ebene „Agent“ in Freigaben und
  Bindungen, Agent in „Wirksam für …“. Nur gegen Mock-Entra geprüft.
- **Agent-Attribution:** Request-Log `mcpAuth.agent`/`actingAgent` und Art `agent`,
  OTel-Attribute `aigw.mcp.auth.identity` und `aigw.mcp.auth.agent`.
- Lauf-Ereignis **`mcp.authorization_required`** (Code, Verfahren, Profil, Agent – nie Tokens),
  wenn ein `tools/call` mit Laufkennung an der Upstream-Anmeldung scheitert.
- Metrik **`aigw_mcp_user_connections{server,status}`** (gespeicherte Verbindungen je Nutzer,
  Zählung aus der Datenbank alle 60 s).

### Geändert

- Filter `kind=` der Lauf-Zeitleiste erlaubt zusätzlich `.` und `_`.
- Neue Fehlercodes der MCP-Anmeldung: `agent_token_required`, `agent_not_allowed`,
  `agent_app_token_required` (`-32003` bzw. Tool-Ergebnis) und `agent_blueprint_not_allowed`
  (`-32005`).

## [0.9.0] – 2026-12-09

### Hinzugefügt

- **MCP-Upstream-Anmeldung je Nutzer per OAuth und eigenem Token** (AIGW-155, Stufe 4 aus
  Konzept 20): Verfahren `oauth2-user` – das Gateway ist OAuth-Client (Discovery nach RFC 9728 am
  MCP-Server inkl. `WWW-Authenticate: resource_metadata`, RFC 8414/OIDC, oder manuelle Endpunkte;
  Client vorab registriert, per Client ID Metadata Document oder – nur mit
  `mcp.auth.allow_dynamic_registration` – per DCR nach RFC 7591), Verbinden im Browser mit
  Authorization Code + PKCE S256, `state`, `resource` (RFC 8707) und `iss`-Prüfung (RFC 9207);
  Callback `/admin/auth/mcp/callback`, Einstieg `/admin/connect/{server}?profile=`. Verfahren
  `user-token` – die Person hinterlegt ihr eigenes Token (optional mit `expiresDays`).
  **Token-Speicher** je (Nutzer, Server, Profil) in `mcp_user_token` (Migration 0024,
  AES-256-GCM mit dem Master-Key, AAD an Zeile/Nutzer/Server/Profil), RAM-Cache mit
  Invalidierung (`NOTIFY aigw_mcp_token`), automatischer Refresh genau einmal über alle Instanzen
  (DB-Lease), Backoff und `max_refresh_per_minute`, `invalid_grant` ⇒ abgelaufen, Widerruf nach
  RFC 7009 beim Trennen; Löschen von Nutzer oder Server löscht die Tokens; nie im Export oder
  Audit. Fehlt die Verbindung: Tool-Ergebnis `isError` mit `_meta.aigw = {code:
  authorization_required | connection_expired | consent_required, server, connectUrl}` bzw.
  JSON-RPC `-32007` mit `connectUrl`. **Self-Service:** `admin.auth.oidc.self_service` lässt
  bekannte Nutzer ohne Rolle in die Admin-UI (nur „Meine Verbindungen“); Admin-API
  `/admin/api/v1/me/mcp-connections` (Liste, Token hinterlegen, Trennen) und
  `/admin/api/v1/mcp-connections` (Admins: Status, Widerruf), Discovery-Vorschau
  `POST /admin/api/v1/mcp-servers/{name}/auth:discover`. Admin-UI: Seite „Meine Verbindungen“,
  Profilformulare für beide Verfahren, Reiter „Verbindungen“, Zustand der Verbindung in „Wirksam
  für …“. Audit `mcp-connection` ohne Tokenwerte. Neue Startwerte `mcp.auth.public_base_url`,
  `state_ttl_secs`, `allow_dynamic_registration`. Nur gegen Mock-Authorization-Server geprüft.

### Geändert

- `entra-obo` erlaubt `fallback: oauth2-user:<profil>`: Ohne Entra-Token (Anmeldung per API-Key)
  gilt die gespeicherte Verbindung des wirksamen Nutzers (Konzept 20 §6.3).
- `…/list_changed` nutzergebundener Upstream-Verbindungen geht nur an Client-Sessions derselben
  Upstream-Identität.
- Request-Log: neue Spalte `request_log.mcp_auth` (Verfahren, Profil, Bindung, Art, wirksamer
  Nutzer – den Nutzer sehen nur `admin`/`auditor`); Log-Explorer-API mit `mcpAuth`.
- `oauth2-client-credentials` lehnt `client.registration: cimd|dcr` jetzt mit dem Hinweis „nur bei
  oauth2-user“ ab.

## [0.8.0] – 2026-12-09

### Hinzugefügt

- **MCP-Upstream-Anmeldung je Nutzer per Entra On-Behalf-Of** (AIGW-156, Stufe 3 aus Konzept 20):
  Verfahren `entra-obo` – das eingehende Entra-Token des Nutzers (Aussteller aus
  `auth.jwt.issuers`, `idtyp=user`, `aud` = Gateway-App, prüfbar über `audiences`) wird per OBO
  gegen ein Token für die Scopes des Profils getauscht, nie weitergereicht. Client-Nachweis der
  Gateway-App per Secret, Zertifikat, Workload Identity oder Managed Identity als FIC. Alle
  Scopes nur aus `mcp.auth.token_targets` (E47). OBO-Tokens nur im RAM (LRU je Server, Profil,
  Nutzer und Assertion-Hash, Ablauf beachtet). **Wirksamer Nutzer** (delegiertes Token →
  `User` über `auth.jwt.issuers[].user_issuer` + `oid`, sonst `ApiKey.spec.user`; Nutzer gehören
  jetzt zum Snapshot). Upstream-Verbindungen je (Server, Profil, Nutzer) mit
  `mcp.upstream.max_identity_connections[_per_server]` und Leerlauf-Abbau
  (`identity_idle_secs`); Client-Sessions an Key, Nutzer und Workload-Identität gebunden,
  `mcp.max_sessions_per_user`. Fehler nach §11: `obo_token_required`/`obo_audience_mismatch`
  (`-32003`), `consent_required`/`obo_invalid_grant` (`-32007`), Claims-Challenge als HTTP 401 mit
  `WWW-Authenticate: Bearer … error="insufficient_claims", claims="…"` (`-32001`;
  `mcp.auth.claims_challenge: tool-error` als Alternative); `tools/call` meldet nutzergebundene
  Fehler als Tool-Ergebnis mit `_meta.aigw.code`, aggregiertes `tools/list` mit
  `_meta.aigw.unavailable`. Request-Log-Eintrag mit Anmeldung und Nutzer, Metriken
  `aigw_mcp_upstream_connections{kind="identity"}`, `aigw_mcp_calls_total{status="auth_required"}`.
  Admin-API „Wirksam für …“ mit `?user=` (`userBound`, `errorCode`), Admin-UI-Formular für
  `entra-obo`. Betriebshandbuch: Rezept M365/Graph per OBO und Checkliste für den manuellen
  Abnahmetest – **nicht gegen einen echten Entra-Tenant geprüft** (FIC/Managed Identity beim OBO,
  Claims-Challenge-Details, `resource` bei Entra).

## [0.7.0] – 2026-12-09

### Hinzugefügt

- **MCP-Upstream-Anmeldung mit Profilen und Bindungen** (AIGW-154, Stufe 2 aus Konzept 20):
  `McpServer.spec.auth` (Profil `default`) und `spec.authProfiles` (bis 16 benannte Profile mit
  `assignableTo`) mit den Verfahren `static`, `oauth2-client-credentials` (generisch mit
  Discovery `none|issuer|mcp` nach RFC 9728/8414, Resource Indicator RFC 8707,
  `client_secret_basic|post` oder `private_key_jwt` RS256/ES256; oder Entra mit
  `clientSecret|clientCertificate|workloadIdentity|federatedManagedIdentity`) und
  `entra-managed-identity` (IMDS, `IDENTITY_ENDPOINT`, Azure Arc, Workload Identity). Neue
  Ressource `McpCredentialBinding` (Ebenen `organization`, `team`, `api-key`; Auflösung
  api-key > team > organization > Standardprofil > Altweg), Admin-API
  `/admin/api/v1/mcp-credential-bindings` (Rechte nach Ebene und `assignableTo`, eigene Anmeldung
  nur globaler `admin`, eine Bindung je Ebene), GitOps/Export, „Wirksam für …“ zeigt Bindung →
  Profil → Verfahren. Header werden je Anfrage berechnet, Tokens vor Ablauf erneuert, nach `401`
  des Upstreams genau einmal erneuert und wiederholt; Verbindungen je (Server, Profil).
  Startkonfiguration `mcp.auth` (`token_targets` nur YAML, E47; Cache-, Discovery- und
  Abrufgrenzen). Metriken `aigw_mcp_auth_token_requests_total`,
  `aigw_mcp_auth_token_duration_seconds`, `aigw_mcp_auth_refresh_total`,
  `aigw_mcp_upstream_connections`, `aigw_mcp_calls_total{status="auth_failed"}`. Admin-UI:
  Anmeldeprofile im Server-Formular (Felderhalt), Reiter „Bindungen“, Anmeldung in „Wirksam
  für …“. Betriebshandbuch `docs/betrieb/mcp-anmeldung.md`.
- Crate `aigw-oauth`: gemeinsamer OAuth-Baustein (Entra, Client Credentials, Discovery,
  JWT-Client-Assertion, Token-Cache); `aigw-providers::entra` nutzt ihn ohne Verhaltensänderung.

### Geändert

- Migration 0023 (SQLite und Postgres): `mcp_server.auth`, `mcp_server.auth_profiles`, Tabelle
  `mcp_credential_binding`. Bestehende Server mit `credential`/`secret` funktionieren unverändert
  als `static` und werden unverändert exportiert.

## [0.6.0] – 2026-12-09

### Hinzugefügt

- **MCP-Freigaben auf allen Ebenen** (AIGW-153, Stufe 1 aus Konzept 20, E37): `McpGrant` auf
  `global` (ohne `target`), `organization`, `team` und `api-key`; neues Feld `mode: allow|limit`.
  `allow` erteilt (global, Organisation und Team werden vereinigt), `limit` ist eine Obergrenze
  für die eigene Ebene und alles darunter, Key-Freigaben schränken ein, Ausschlüsse gewinnen
  immer. Rechte je Ebene: global und Organisations-Grenzen nur globaler `admin`,
  Organisations-Freigaben auch `org-admin`. Freigaben außerhalb einer Obergrenze werden mit
  `warnings` gespeichert. Admin-API-Filter `level`, `organization`, `mode`; neuer Endpunkt
  `GET /admin/api/v1/mcp-servers/{name}/effective?apiKey=&tools=` („Wirksam für …“: Herkunft je
  Freigabe, Begründung je Tool). GitOps/Export mit allen Ebenen (`mode: allow` wird nicht
  exportiert). Admin-UI: Ebene und Modus im Freigabe-Formular, Herkunft und Filter in der
  Tabelle, Reiter „Wirksam für …“.

### Geändert

- Migration 0022 (SQLite und Postgres): `mcp_grant.subject_id` darf für `global` leer sein,
  Prüfungen auf Ebene und Modus, Spalte `mode` (Bestand = `allow`, Verhalten unverändert), Index
  (Server, Ebene, Ziel). Die Freigabeliste zeigt eingeschränkten Rollen zusätzlich globale und
  Organisations-Freigaben sowie Freigaben teamloser Keys ihrer Organisation.

## [0.5.0] – 2026-12-09

### Hinzugefügt

- **Budgets in der Admin-UI vollständig konfigurierbar** (AIGW-150): gemeinsamer Budget-Editor für
  Organisation, Team, Key und Deployment – an/aus, Betrag, Zeitraum, Warnschwellen (1–100),
  harte Grenze, Durchsetzung `strict|soft` (mit Erklärung), am Deployment „Umschalten bei %“.
  Nicht angezeigte Felder bleiben beim Speichern erhalten. „Limits & Budgets“: Ebene
  Deployments, „Bearbeiten“ je Zeile (öffnet das Formular des Objekts), Leerzustand mit Hinweis,
  wo Budgets angelegt werden. UI-Unit-Tests (`pnpm run test:unit`, Teil von `scripts/check.sh`).

### Geändert

- **Budgetprüfung an Organisation, Team und Key** (AIGW-150): Admin-API und GitOps lehnen
  `budget.amount` ≤ 0 und `warnAtPercent` außerhalb 1–100 ab (wie bisher schon am Deployment);
  `?force=true` hebt das nicht auf. Solche Werte waren wirkungslos bzw. sperrten sofort.

## [0.4.0] – 2026-12-09

### Geändert

- **Produktname SymphonAI** (AIGW-147, E36): Doku, Admin-UI (Wortmarke, Seitentitel, Anmeldung),
  Start-/Logmeldungen, `aigw --help`, OpenAPI-Titel, Image-Labels, Helm-Beschreibung und Release-Titel heißen
  jetzt SymphonAI. Bezeichner unverändert: Binary `aigw`, `AIGW_*`, `aigw__`, `x-aigw-*`, Metriken,
  Image `ghcr.io/mupf-dev/ai-gw`, Helm-Chart `ai-gw`.

### Sicherheit

- serde/serde_core/serde_derive 1.0.230 (1.0.229 wurde zurückgezogen).

## [0.3.0] – 2026-12-08

### Hinzugefügt

- **Lauf-Kontrolle in der Admin-UI vollständig bearbeitbar** (AIGW-143): Tool-Richtlinien mit
  Bedingungen (`when`: Lauf tainted/sensitive, Laufkennung, Wirkung/Quelle der Einstufung) und
  `appliesTo`; Plugin-Bindungen für Tool-Aufrufe über `/mcp` (`spec.mcp`); `requireRun` an
  MCP-Freigaben; Config-Export mit Art `ToolPolicy`.
- **Laufkennung durch Admins ausstellen** (AIGW-143): `POST /admin/api/v1/runs` (für einen
  gewählten API-Key; Rechte wie Sperren, auditiert ohne Kennung) und Aktion „Laufkennung
  ausstellen“ auf der Seite „Läufe“ – die Kennung wird einmal angezeigt. API/CLI-Weg
  (`POST /v1/runs`, `aigw run-token`) unverändert.
- **Laufzeit-Einstellungen als Ressourcen** (AIGW-144, Migration 0020): `GatewaySettings`
  (Name `default`) überschreibt ohne Neustart und auf allen Instanzen `runs.profile`,
  `approval_ttl_secs`, `retention_days`, `rules.tainted_write`, `mcp.guard.*`,
  `mcp.builtin.web_fetch.*` (ohne private Ziele), `mcp.builtin.approval_status.{enabled,
  max_wait_secs}` und `observe.otlp.traces.per_run`; Vorrang Standard < YAML < `AIGW_…`-Variable
  < Ressource, leeres Feld = Startwert, Prüfung wie beim Start. `EgressPolicy`: zusätzliche
  Allow-/Denylisten des Egress-Proxys je Ebene (global, Organisation, Team, Key; `deny` gewinnt
  immer). `Webhook`: Ereignis-Empfänger mit Ereignisauswahl, Signatur-Secret als Verweis auf ein
  `Secret`, aktiv/inaktiv und Testversand; `events.webhooks` bleibt gültig. Admin-API
  (`/gateway-settings`, `…:effective`, `/egress-policies`, `/webhooks`, `…:config`,
  `…/{name}/test`), GitOps, Audit, Modus „nur YAML“. UI: Einstellungen → „Lauf-Kontrolle &
  Werkzeuge“ (wirksamer Wert und Herkunft je Feld, Zurücksetzen auf YAML), neue Seiten
  „Egress“ und „Webhooks“. Beispiel `config/examples/runtime-settings/`.

- **Startkonfiguration in der Admin-UI** (AIGW-145, Migration 0021): Einstellungen →
  „Startkonfiguration“ zeigt die wirksame Startkonfiguration je Feld mit Herkunft (Standard,
  YAML, Umgebung, Override, Ressource) und Kennzeichen „Neustart“; Geheimnisse und Zugangsdaten
  in URLs werden nach Positivliste redigiert. Neustartpflichtige Werte (`runs.*`-Grenzen,
  `approval_status`-Warteplätze, `egress.*`, `events.*`, `observe.otlp.*`, `server.roles`) lassen
  sich als Startup-Override ändern – wirksam beim nächsten Start, mit Diff „aktuell ↔ nächster
  Start“ und Export als YAML-Schnipsel. Per YAML/Umgebung gesetzte Werte haben Vorrang („durch
  Deployment festgelegt“). Ungültige Overrides → Start mit YAML-Werten und Warnung (Log, Metrik
  `aigw_startup_overrides_invalid`, UI). Admin-API `GET /admin/api/v1/config/effective`,
  `GET|PUT /admin/api/v1/config/startup-overrides`; Schalter `admin.ui_startup_overrides`.

### Geändert

- Ereignis-Webhooks: Der Dispatcher läuft immer (auch ohne `events.webhooks`), damit
  Ressourcen `Webhook` ohne Neustart wirken.

### Behoben

- SQLite: sporadisch `500` („database is locked“) bei gleichzeitigen Schreibvorgängen, z. B.
  `POST /admin/api/v1/runs:revoke-all` neben dem Abgleich der Lauf-Zähler. Transaktionen beginnen
  jetzt mit `BEGIN IMMEDIATE` und warten auf die Schreibsperre (E35).

- Admin-UI: Bearbeiten einer Tool-Richtlinie verwarf `when`/`appliesTo`, Bearbeiten einer
  MCP-Freigabe verwarf `requireRun`. Formulare übernehmen jetzt die geladene Spec und
  überschreiben nur ihre Felder.

## [0.2.1] – 2026-12-08

Erstes veröffentlichtes Release nach 0.1.0. Der Tag `v0.2.0` wurde gesetzt, aber nicht
veröffentlicht: Der Release-Lauf brach in der CI-Prüfung der Kubernetes-Manifeste ab, weil
`scripts/k8s-check.sh` den Image-Tag `0.1.0` fest erwartete (jetzt aus `appVersion` des Charts).
0.2.1 enthält den Stand von 0.2.0 plus diese Korrektur.

### Hinzugefügt

- **Warten auf Freigaben** (AIGW-140): eingebautes Werkzeug `aigw__approval_status`
  (Server `aigw`, fest `internal`/`read`) – Agenten fragen den Status eines eigenen
  Freigabeantrags ab (`{approvalId, waitSecs?}`) bzw. warten bis zur Entscheidung (Long-Poll,
  höchstens `mcp.builtin.approval_status.max_wait_secs`, Standard 60 s), statt den Aufruf
  blind zu wiederholen. Ausgabe ohne Argumente (Status, Kommentar, Zeiten, Tool, Hash,
  Hinweis). Nur Anträge desselben Laufs bzw. Keys (fremde IDs: „nicht gefunden“). Weckrufe im
  Prozess und über Postgres `NOTIFY aigw_approval` (Entscheidung, Ausführung, Sperre),
  Fallback-Abfrage `poll_interval_ms`; Sperre/Not-Aus und Client-Abbruch beenden das Warten;
  Warteplätze je Instanz und Key begrenzt (`max_waiters`, `max_waiters_per_key`). Die Antwort
  `approval_required` nennt das Werkzeug (`_meta.aigw.statusTool`), wenn der Key es sehen
  darf. Claude-Code-Beispiel: Freigabe `approval_status` und Erlaubnisregel
  `mcp__aigw__aigw__approval_status`. Keine Migration.

- **Claude-Code-Anbindung** (AIGW-137): Rezept `docs/betrieb/rezept-claude-code.md` mit
  Beispieldateien `config/examples/claude-code/` (`managed-mcp.json` mit `headersHelper`,
  `managed-settings.json`, Helfer-Skripte, Tool-Gateway-Konfiguration, Einstufungen,
  Tool-Richtlinien inkl. erlaubter harmloser Schreibaktion). `aigw run-token`:
  `--include-authorization` (Header-Ausgabe mit Key), `--api-key-file`, Cache nur bei gleichen
  Angaben mit Dateisperre gegen parallele Läufe, Zeitlimit 8 s. `POST /v1/runs` auch auf
  Instanzen ohne Rolle `llm` (reines Tool-Gateway). e2e-Szenario gegen das echte Binary
  (`crates/aigw/tests/claude_code.rs`).

- **Guardrails auf Tool-Argumente und -Ergebnisse** (AIGW-134): Plugin-Bindungen mit neuem
  Feld `spec.mcp` (Server-/Tool-Muster) prüfen `/mcp tools/call` – Argumente mit den
  Anfrage-, Ergebnisse (`text`, eingebettete Ressourcen, `structuredContent`) mit den
  Antwort-Haken; vorhandene Guardrails inkl. WASM. Ablehnung als Tool-Ergebnis mit `isError`
  und `_meta.aigw.code`. PII-Maskierung der Ergebnisse von `sensitive`-Werkzeugen
  (`mcp.guard.sensitive_pii`, Standard im Profil `strict`). Injection-Erkennung auf
  Ergebnissen als Signal (`mcp.guard.injection`): Lauf `tainted`, Lauf-Ereignis
  `injection-signal`, Metrik `aigw_mcp_injection_signals_total`, Webhook
  `run.injection_signal`, optional `action: block`. Metrik `aigw_mcp_guard_total`.
  Migration 0019 (`plugin_binding.mcp`).

- **Egress-Proxy** (AIGW-138, Abschnitt `egress:`, standardmäßig aus): Forward-Proxy auf
  eigenem Port (`:4003`) für HTTP `CONNECT` (ohne TLS-Aufbruch) und HTTP-Forwarding;
  Anmeldung per `Proxy-Authorization` (API-Key/Token, sonst `407`); Domain-Allow-/Denylist
  (Glob) global, je Team und je Key, Port-Allowlist, SNI-Abgleich gegen Host-Spoofing,
  SSRF-Schutz beim Verbindungsaufbau; Limits (Tunnel je Key, Leerlauf, Höchstdauer), Log je
  Verbindung, Metriken `aigw_egress_*`, geordnetes Herunterfahren; Schnittstelle zur
  Laufkennung (`RunControl`). Rezept für Claude Code, npm, pip, git, curl, docker:
  `docs/betrieb/rezept-egress-proxy.md`.
- **Eingebauter MCP-Server `aigw` mit `web_fetch`** (AIGW-133): Agenten lesen Webseiten nur
  über das Gateway – HTTP(S)-GET mit Zeit-/Größenlimit, Weiterleitungen je Hop SSRF-geprüft,
  Domain-Allow-/Denylist (Glob), Content-Type-Filter, HTML → Text, keine Cookies/Client-Header.
  Ressource `McpServer` mit `transport: builtin` (Name `aigw`, URL `builtin:aigw`), Freigabe
  per `McpGrant`; Werkzeug standardmäßig aus (`mcp.builtin.web_fetch.enabled`). Eingestuft
  `untrusted`/`egress`; `allow_when_sensitive` für Läufe im Zustand `sensitive`.
- **Rollen der Instanz** `server.roles` (AIGW-135): `llm`, `mcp`, `egress` (Standard alle;
  Egress-Proxy zusätzlich nur mit `egress.enabled`). Nur `mcp`:
  `/v1/*` → `404 role_disabled`, keine Health Checks der Deployments; nur `llm`: `/mcp` →
  `404 role_disabled`. Rolle in `/readyz` und `aigw_server_role`. Betriebsempfehlung
  „Tool-Gateway als getrennte Instanz“ (docs/betrieb/installation.md §6).
- **Lauf-Kontrolle (AIGW-129/130/131, [19-lauf-kontrolle.md](docs/konzept/19-lauf-kontrolle.md)):**
  Laufkennung je Agentenlauf (`POST /v1/runs`, Header `x-aigw-run` auf `/mcp` und LLM-Endpunkten,
  signiert mit einem aus dem Master-Key abgeleiteten Schlüssel), Sperren einzeln und als Not-Aus
  je Key/Team (`/admin/api/v1/runs…`, wirksam auf allen Instanzen ≤ 1–2 s), `run_id` in
  Request-Log, Log-Explorer-Filter und OTel; CLI `aigw run-token` (Ausgabe für Claude Codes
  `headersHelper`).
- **Einstufung der MCP-Werkzeuge:** `McpServer.spec.classification` (`source:
  untrusted|internal|sensitive`, `effect: read|write|egress` je Tool-Muster; Standard
  `untrusted` + `write`), angezeigt im Tool-Inventar (`classification`).
- **Laufzustand und Regeln auf `/mcp tools/call`:** Flags `tainted`/`sensitive` (nur setzbar),
  Tool-Richtlinien mit `when` (`runTainted`, `runSensitive`, `effect`, `source`, `requireRun`) und
  `appliesTo` (`llm`/`mcp`), `McpGrant.spec.requireRun`, Profil `runs.profile: strict` mit
  eingebauten Regeln (tainted + write → Freigabe erforderlich, sensitive + egress → gesperrt).
  Ablehnungen: Log, Metrik `aigw_run_policy_denials_total`, Webhook `run.policy_denied`.
  Append-only Ereignisse je Lauf (`run_event`). Migration 0016.
- **Traceability je Lauf** (AIGW-139): Zeitleiste `GET /admin/api/v1/runs/{id}/trace` aus
  Lauf-Ereignissen und Request-Log (LLM-Aufrufe mit Modell, Tokens, Kosten, Guardrail-Treffern;
  Tool-Aufrufe mit Einstufung, Entscheidung, Dauer; Egress; Ablehnungen; Zustandswechsel mit
  Quelle; unbekannte Arten generisch), paginiert und nach Art filterbar; Export JSON/NDJSON
  (`/trace/export`, auditiert); Suche der Läufe zusätzlich nach Zeitraum und Ablehnungen.
  **Ein OTel-Trace je Lauf** (Trace-ID = `run_id`, Lauf-Span bei der Ausstellung, LLM-, MCP-,
  Egress- und Sperr-Spans als Kinder; `observe.otlp.traces.per_run`). Admin-UI: Seite **„Läufe“**
  (Filter, Flags, Sperren, Not-Aus) und Lauf-Detail mit Zeitleiste; Log-Explorer-Suche nach Lauf.
  Migration 0017 (`run_event` append-only per Trigger, Indizes).
- **Freigabe schreibender Tool-Aufrufe, gebunden an den Parameter-Hash** (AIGW-132): Verlangt
  eine Regel auf `/mcp tools/call` eine Freigabe, entsteht ein Antrag (Lauf/Key, Server, Tool,
  Argumente kanonisch nach RFC 8785 + SHA-256, Einstufung, Regel, Ablauf `runs.approval_ttl_secs`,
  Standard 24 h). Der Agent erhält `isError` „Freigabe ausstehend“ mit
  `_meta.aigw.approvalId`; identische Wiederholungen erzeugen keinen zweiten Antrag. Nach der
  Freigabe führt der identische Aufruf **genau einmal** aus (atomar über Instanzen), geänderte
  Argumente brauchen einen neuen Antrag, gesperrte/abgelaufene Läufe führen nie aus.
  Admin-API `/admin/api/v1/approvals` (Liste, Detail, `approve`/`reject` mit Kommentar),
  Vier-Augen-Prinzip (nicht Subjekt des Laufs, nicht Inhaber des Keys), Audit `kind: approval`,
  Webhooks `approval.requested`/`approval.decided`, Metriken `aigw_run_approvals_total{event}`,
  `aigw_run_approvals_deduplicated_total`, Lauf-Ereignisse `approval-requested`,
  `approval-decided`, `approval-executed`. Migration 0018.
- **Admin-UI „Freigaben“** (AIGW-136): offene Anträge mit Lauf, Agent, Auslöser, Tool,
  lesbaren Argumenten, Hash und Ablauf; freigeben/ablehnen mit Kommentar; erledigte filterbar.
  **Einstufung im MCP-Server-Formular** (Quelle/Wirkung als Standard und Regeln je
  Tool-Muster), Transport `builtin` wählbar, Einstufung im Tool-Inventar.

### Geändert

- `runs.retention_days: 0` bewahrt Läufe samt Zeitleiste unbegrenzt auf (bisher Fehler).
- Mit gültiger Laufkennung gehören Anfragen zum OTel-Trace des Laufs; ein eingehender
  `traceparent` steht dann nur als Attribut `aigw.client.traceparent` (abschaltbar mit
  `observe.otlp.traces.per_run: false`).
- Der MCP-Server-Name `aigw` ist für den eingebauten Server reserviert (andere Transporte →
  `422`).
- Ein gesetzter, aber ungültiger Header `x-aigw-run` (falsch, abgelaufen, gesperrt, fremder Key)
  führt zu `403`. Ohne Header und im Profil `compat` (Standard) ändert sich nichts.

### Sicherheit

- wasmtime 50.0.3 → 50.0.4 (WASM-Plugins; RUSTSEC-2026-0648 und weitere wasmtime-/Cranelift-Meldungen).
- serde_json 1.0.154 → 1.0.157 (Stapelüberlauf bei tief verschachteltem JSON, serde-rs/json#1383).

## [0.1.0] – 2026-11-25

Erste öffentliche Version: AI-Gateway, Admin-API und Admin-UI in einem Binary.

### Hinzugefügt

- **Datenebene** (`:4000`): OpenAI-kompatibel (`/v1/chat/completions`, `/v1/responses`,
  `/v1/embeddings`, `/v1/images/generations`, `/v1/audio/*`, `/v1/models`) und Anthropic
  Messages (`/v1/messages`); Übersetzung immer über eine gemeinsame Zwischendarstellung (IR),
  Streaming mit Backpressure, Fehler im Eingangsformat.
- **Anbieter:** OpenAI, Azure OpenAI (API-Key oder Entra ID: Client-Secret,
  Client-Zertifikat, Workload Identity, Managed Identity; Token-Cache je Credential mit
  Erneuerung vor Ablauf, Sovereign Clouds über `entraAuthority`/`entraScope`), Anthropic, AWS Bedrock (SigV4
  oder API-Key), Google Gemini API und Vertex AI (Service-Account), Mistral, Ollama, vLLM,
  generisch OpenAI-kompatibel, eingebauter Mock-Anbieter.
- **Routing:** Modellgruppen mit Aliasen, Strategien (gewichtet, geringste Latenz, geringste
  Last, Kosten), Prioritäten, Retries, Fallbacks zwischen Gruppen, Circuit Breaker, Health
  Checks, Deployment-Kapazität (RPM/TPM), Hot Reload.
- **Mandanten und Zugriff:** Organisationen, Teams, Nutzer, API-Keys (aktiv/gesperrt/
  widerrufen, Ablauf, Rotation), Modellfreigaben, Payload-Richtlinien je Ebene.
- **Limits und Budgets:** Anfrage-/Token-Limits in gleitenden Fenstern und Kalenderzeiträumen
  je Key/Team/Organisation/Modellgruppe; Zähler-Backends `local`, `postgres-sync`, `redis`;
  Kostenrechnung mit Preisen je Modell und Zeitraum, Budgets (strikt mit Reservierung oder
  weich), Warnungen per Webhook; Tokenizer (tiktoken-kompatibel, Hugging Face).
- **Plugins und Guardrails:** Plugin-Kette mit Vererbung/Sperre je Ebene; eingebaut
  `header`, `request-transform`, `pii` (Maskieren, Pseudonymisieren, Ablehnen),
  `prompt-filter` (Wortlisten, Regex, Prompt-Injection), `content-safety` (Azure, OpenAI,
  eigenes Modell), `webhook`, `cache`.
- **Antwort-Cache:** exakt (RAM, optional Redis) und semantisch (eigener HNSW-Index, pgvector
  oder Redis Search).
- **MCP-Gateway** (`/mcp`): MCP-Server hinter dem Gateway, Werkzeugfreigaben je Team/Key.
- **Admin-API** (`:4001`, OpenAPI): CRUD aller Ressourcen mit ETag/If-Match, Cursor-Pagination,
  RFC-9457-Fehler; OIDC-Anmeldung (generisch, Microsoft Entra ID), Sessions, CSRF-Schutz, RBAC
  (`admin`, `org-admin`, `team-admin`, `viewer`, `auditor`, `gitops`), Admin-API-Keys,
  Bootstrap-Token, Einladungen; Audit-Log mit Hash-Kette.
- **Admin-UI** (Svelte 5, eingebettet): Ressourcen-Editoren, Analytics, Log-Explorer,
  Playground, YAML-Import/-Export.
- **GitOps:** `aigw config export|diff|apply|validate`, Modus „nur YAML“.
- **Beobachtung:** Request-Log mit Rollups und Aufbewahrung, Prometheus-Metriken (`/metrics`),
  OpenTelemetry-Traces und -Logs (OTLP/HTTP), JSON-Lines-Export mit Rotation.
- **Datenhaltung:** SQLite (Standard) oder Postgres mit eigenem Migrationssatz je Dialekt,
  verschlüsselte Zugangsdaten (AES-256-GCM, Master-Key), verschlüsselter Snapshot-Cache für
  den Kaltstart ohne Datenbank, `/readyz` mit Zustand `degraded`.
- **Sicherheit:** SSRF-Schutz für alle ausgehenden Verbindungen (nach DNS-Auflösung),
  Body-Limits, rustls mit aws-lc-rs; Sicherheitsreview und Härtungshinweise.
- **Betrieb (AIGW-59):** Container-Image (distroless, nicht-root, schreibgeschütztes Root-FS,
  `HEALTHCHECK`, OCI-Labels, buildx-fähig für amd64/arm64), Docker-Compose-Beispiele
  (SQLite; Postgres + Redis + OpenTelemetry-Collector), Kubernetes-Grundgerüst,
  Betriebshandbuch `docs/betrieb/`, geprüfte Beispielkonfigurationen `config/examples/`,
  Befehle `aigw healthcheck`, `aigw config check` und `aigw config rekey`
  (Master-Key-Rotation), Lizenzübersicht `THIRD-PARTY.md`.
- **Leistung:** mimalloc als Standard-Allokator (abschaltbar mit `--no-default-features`),
  größere Accept-Warteschlange; Messungen in `docs/betrieb/leistung.md`.
- **Verbindungsschutz der Listener** (S-32): Höchstzahl gleichzeitiger Verbindungen je
  Listener (`server.*.max_connections`, darüber sofort `503`), Lese-Timeouts gegen Slowloris
  (Anfragekopf, Pause und Mindestrate des Anfragekörpers), Keep-Alive-Leerlauf, HTTP/2-Grenzen
  (`server.http`); laufende Streams bleiben unberührt. Metriken `aigw_server_*`.
- **Kostenanalyse / FinOps (AIGW-117):** neue Seite „Kosten“ (Navigation, `/costs`,
  Befehlspalette): Kostenverlauf gestapelt nach Team, Organisation, Modellgruppe, Deployment,
  Anbieter oder API-Key (Top 5 + Übrige, Schrittweite wählbar, Tabellen-Alternative), Filter
  wie Analytics, Vergleich mit der Vorperiode (Delta absolut/%), Kosten je Anfrage und je 1000
  Ein-/Ausgabe-Tokens, Aufschlüsselung nach Eingabe/Cache lesen/Cache schreiben/Ausgabe/
  Plugins/Rest, Ersparnis durch Prompt-Caching des Anbieters (exakt) und den Antwort-Cache des
  Gateways (als Schätzung gekennzeichnet), Plugin-Kosten (content-safety, schema-guard)
  getrennt, Kostentreiber mit Drilldown (Filter, Log-Explorer), Budgets mit Prognose bis
  Periodenende (Durchschnitt der letzten N Tage bzw. linear), Warnung bei erwarteter
  Überschreitung und Burn-down, Chargeback-Export. Admin-API `GET /admin/api/v1/costs/{summary,
  breakdown,budgets,export}` mit denselben Sichtregeln wie Analytics; Export als CSV oder JSON
  gestreamt je Abschnitt (gesamt/Tag/Woche/Monat) mit Kostenstelle, Labels und Metadaten.
  Migration 0013 (Rollup-Spalten `cost_input`, `cost_cache_read`, `cost_cache_write`,
  `cost_output`, `cache_read_saved`, `plugin_cost`, `plugin_input_tokens`,
  `plugin_output_tokens`), `RequestRecord.cost_breakdown`. Neue Einstellungen
  `billing.currency` (Standard `USD`, nur Beschriftung) und `billing.cost_center_key`
  (Standard `costCenter`).
- **Workload-/Agent-Identitäten, Microsoft Entra Agent ID (AIGW-115):** Datenebene und
  MCP-Gateway nehmen neben API-Keys Access-Tokens (JWT) vertrauenswürdiger Aussteller an
  (`auth.jwt.issuers`, Profile `entra` und `generic`). Prüfung von Signatur (nur RS256/ES256),
  `iss`, `aud`, `exp`/`nbf`/`iat`, `tid`, optional App-Rollen/Scopes und Agent-Pflicht
  (`xms_act_fct`); JWKS über den Outbound-Baustein mit Cache und gedrosseltem Nachladen bei
  Schlüsselwechsel. Zuordnung über `spec.workloadIdentities` am API-Key (Admin-API, GitOps, UI;
  eindeutig über alle Keys, Rotation nimmt sie mit) – alle Key-Regeln gelten unverändert.
  Attribution (Agent, Art, Nutzer bei OBO, Blueprint) im Request-Log, Log-Explorer, Trace und
  OTLP-Logs; Token nie im Log und nie an Upstreams. Neues Crate `aigw-jwt` (gemeinsame
  JWS-Bausteine auch für den OIDC-Login). Migration 0012 (`api_key.workload_identities`,
  `request_log.workload`). Konzept `docs/konzept/18-workload-identitaeten.md`.
- **Unsichtbare Unicode-Zeichen im `prompt-filter` (AIGW-109):** `invisible: {action:
  strip|reject|flag, allowJoiners}` erkennt Tag-Zeichen (ASCII-Schmuggel), Zero-Width-, Bidi-,
  Formatzeichen und Folgen von Variantenselektoren auf den geprüften Rollen; legitime Fälle
  (Emoji-ZWJ, ZWNJ/ZWJ in persischer und indischen Schriften, Flaggen-Sequenzen, BOM am
  Anfang, einzelne Variantenselektoren) bleiben. Tag-Zeichen sind zusätzlich das
  Injection-Signal `unicode_tags` (auch im Tool-Inventar); Wörter, Regex und Signale prüfen den
  Text ohne unsichtbare Zeichen. Metrik-Kategorien `invisible_<art>`.
- **Wort-/Regex-Regeln auf der Ausgabe (AIGW-111):** `direction: request|response|both`
  (Standard `request`) im `prompt-filter` und je Regel; Antwort und Live-Stream (Puffer
  `streamWindowBytes` über Chunk-Grenzen), Ablehnung wie F160 (`content_filter`/`refusal`,
  `x-aigw-guardrail: prompt-filter`).
- **Plugin `prompt-leak` (AIGW-112):** Canary-Token im System-Prompt (`rotation: request`
  zufällig je Anfrage oder `stable` für Prompt-Caching), Erkennung in Antwort, Stream,
  Tool-Argumenten und Reasoning → blockieren (F160) oder zählen und entfernen; das Token
  erreicht nie Client oder Payload-Log, der Antwort-Cache rechnet ohne Token. Optional
  wörtliche Auszüge des System-Prompts über Wort-N-Gramme (`verbatim`). UI-Formular,
  Admin-/GitOps-Prüfung über die Registry, Beispiel in `config/examples/guardrails/`.
- **Guardrail-Profile v2:** „Basis“ entfernt unsichtbare Zeichen, „Streng“ lehnt sie ab und
  bindet `prompt-leak` (Canary, gesperrt, Order 90).
- **Guardrail `link-guard` (AIGW-110):** verhindert Datenabfluss über Links in Antworten
  (Prompt-Injection-Exfiltration). Erkennt Markdown-Bilder/-Links (auch verschachtelt),
  Referenz-Definitionen, HTML-Tags mit URL-Attributen (`img src/srcset`, `a href`, CSS `url()`,
  Meta-Refresh …) und nackte URLs; URL-Analyse wie im Browser (Entities, `\`, `user@host`,
  Prozent-Kodierung). Konfiguration `allowDomains` (mit `*.`-Wildcards), `images: block|allow`
  (Standard: fremde Bilder blockieren), `links`, `blockQueryParams`, `maxPathLength`, Aktion
  `strip|defang|reject|flag`, `direction` (Eingabe: Tool-Ergebnisse). Stream mit Puffer für
  über Chunk-Grenzen geteilte Links (`streamMaxHoldBytes`), Ablehnung wie F160. Im Profil
  „Streng“ (Version 3) als gesperrte Bindung.
- **Guardrail `language` (AIGW-114):** erlaubte/gesperrte Sprachen (`allow`/`deny`, ISO
  639-1) auf der Eingabe (Rollen wählbar), optional Ausgabe (Stream mit Stichprobe);
  `minChars`, `minConfidence`, Aktion `reject` (`400 language_not_allowed`) oder `flag`.
  Erkennung mit der Crate `whatlang` 0.16 (MIT, 69 Sprachen). Nicht in den Profilen.
- Beide Plugins: Registry, Prüfung in Admin-API/GitOps, Testlauf (`plugin-bindings:test`),
  strukturierte Formulare in der Admin-UI, Zähler/Metrik `aigw_guardrail_hits_total`.
- **Structured Output prüfen (AIGW-113):** neue Plugin-Art `schema-guard` prüft Antworten auf
  `response_format` `json_schema` (OpenAI) bzw. `output_config.format` (Anthropic) gegen das
  Schema, `json_object` auf JSON-Gültigkeit und Argumente erzwungener Tools gegen deren
  Parameterschema. Aktionen `flag` (Header `x-aigw-schema-guard: invalid`), `reject`
  (F160: `content_filter`/`refusal` bzw. `502 schema_validation_failed`) und `retry`
  (`maxRetries` 1–3; Wiederholung über das Gateway mit der endgültigen Anfrage nach allen
  Plugins, abgerechnet als Plugin-Modellaufruf; Ersatz-Antwort durchläuft innere
  Ausgabe-Plugins erneut). Stream: Prüfung am Ende (`live`) oder gepuffert (`buffer`).
  Schema-Schutz: Größe/Tiefe begrenzt, nur interne `$ref`, offline, lineare Regex;
  ungeeignete Schemas `400 response_schema_rejected`. Validator `jsonschema` (MIT) ohne
  Netz-/Dateizugriff. Admin-API/GitOps-Prüfung, UI-Formular, Metrik
  `aigw_guardrail_hits_total{plugin="schema-guard"}`. Doku `13-guardrails.md` §13.
- **Lastvergleich mit LiteLLM (AIGW-102):** `scripts/bench-litellm.sh` misst ai-gw (Image,
  SQLite/Postgres) und LiteLLM-Proxy `v1.108.8` (ohne DB/Postgres, Produktionseinstellungen)
  gegen denselben Fake-Upstream auf denselben Kernen: Aufschlag, Durchsatz/Fehler bei
  10/100/500 Verbindungen (json/stream), CPU je Anfrage, Speicher, Kaltstart, Image-Größe.
  Ergebnisse in `docs/betrieb/leistung.md` §8 und `messwerte/102-*.txt`.
- **Signierte WASM-Module (AIGW-101):** Ed25519-Signatur über
  `aigw-wasm-module-v1:<sha256>` (Schlüssel-ID + Base64). Konfiguration `wasm.trusted_keys`
  (öffentliche Schlüssel: Base64 roh/SPKI oder PEM) und `wasm.require_signature` (Standard:
  Pflicht, sobald Schlüssel gesetzt sind). Prüfung beim Upload (`PUT
  /admin/api/v1/wasm-modules/{name}?keyId=…&signature=…`, `422`), beim Import aus
  `wasm.modules` (`key_id`/`signature`) und vor dem Kompilieren in der Laufzeit (SHA-256 neu
  berechnet). Liste/Abfrage zeigen `signature {keyId, status, loadable}` sowie
  `signatureRequired`/`trustedKeys`; Admin-UI mit Spalte „Signatur“ und Feldern im
  Upload-Dialog. CLI `aigw wasm keygen|pubkey|sign|verify`. Migration 0011 (beide Dialekte),
  Metrik `aigw_wasm_signature_rejected_total`. Doku `17-wasm-plugins.md` §3a, S-37.
- **`concurrency`-Limits werden durchgesetzt (S-12, AIGW-100):** gleichzeitige Anfragen je
  Key, Team, Organisation (optional je Modellgruppe) und je Modellgruppe; atomar über alle
  Ebenen, Freigabe bei Abschluss, Client-Abbruch und Fehler; `429
  concurrency_limit_exceeded` mit `Retry-After: 1`. `local` je Instanz, `redis` im Cluster
  (Lease-Ablauf `counters.concurrency_lease_secs`, Standard 30 s), `postgres-sync` je Instanz.

- **WASM-Plugins (AIGW-63):** Plugin-Art `wasm` führt hochgeladene WebAssembly-Komponenten
  (Component Model, WIT-Welt `aigw:plugin/plugin` in `crates/aigw-wasm/wit/plugin.wit`) in der
  Plugin-Kette aus – Anfrage, Antwort und Stream, Ergebnis weiter/ändern/blockieren/ablehnen,
  JSON-IR und Meta. Neues Crate `aigw-wasm` (wasmtime 50: Cranelift, Pooling-Allocator, Cache
  kompilierter Module nach SHA-256, Instanz je Aufruf). Sandbox: WASI 0.2 ohne Dateisystem,
  Netz und Umgebung; Fuel (CPU), Epoch-Interrupt (Zeit) und Speichergrenze je Aufruf, Fehler →
  `failMode` (Standard `closed`). Module in der Tabelle `wasm_module` (Migration 0009, SQLite +
  Postgres), Teil des Snapshots (inkrementell, Platten-Cache, Hot Reload); Admin-API
  `/admin/api/v1/wasm-modules` (Hochladen mit Pflicht-SHA-256 und `If-Match`, Liste,
  Download, Löschen mit Schutz bei verwendeten Modulen; Schreiben nur globaler `admin`),
  Startkonfiguration `wasm.*` inkl. `wasm.modules` (Dateien), GitOps-Verweis per Name +
  optional SHA-256. Metriken `aigw_wasm_*`. Admin-UI: Reiter „WASM-Module“ unter Guardrails &
  Plugins, Plugin-Art `wasm` im Bindungsformular. Beispiel-Plugin `plugins/keyword-guard`
  (Stichwort-Blocker, Header-Setzer), Test-Plugin `plugins/testkit`,
  `scripts/build-wasm-plugins.sh`. Cargo-Feature `wasm` (Standard an). Konzept:
  `docs/konzept/17-wasm-plugins.md`.
- **Plugin-Fabriken mit Snapshot (AIGW-63):** `PluginFactory::build_in` (Snapshot + wirksames
  Zeitlimit) und `PluginFactory::fingerprint` (Neubau einer Bindung, wenn sich ein
  referenziertes Snapshot-Objekt ändert).
- **tiktoken-Rangtabellen optional (AIGW-95):** Cargo-Feature `embedded-tokenizers`
  (Crates `aigw`, `aigw-tokenizer`; Standard an – Standard-Builds und Images unverändert).
  Ohne das Feature enthält das Binary die Tabellen `o200k_base`/`cl100k_base` nicht; neuer
  Konfig-Abschnitt `tokenizer` mit `ranks_dir` (Originaldateien `*.tiktoken`, SHA-256-Prüfung
  gegen eingebaute Summen) und `download_ranks` (einmaliger Download von
  `openaipublic.blob.core.windows.net` über den gemeinsamen Client mit SSRF-Regeln, Standard
  aus). Fehlen die Tabellen, gilt die Heuristik mit Startwarnung. `scripts/check.sh` baut und
  testet auch die Variante ohne Feature (Tabellen inzwischen ganz entfernt, siehe „Geändert“).

- **RUSTSEC-2026-0459 erneut geprüft (AIGW-64):** weiterhin nicht ohne Ausnahme lösbar –
  sqlx 0.9.0 (neuestes Release) pinnt libsqlite3-sys <0.38, gepatcht ist erst 0.39; Ausnahme
  in `deny.toml` bleibt (Stand dort vermerkt).

- **Entra ID: verschlüsselte Zertifikatsschlüssel, `x5c`, Azure Arc (AIGW-94):**
  `clientCertificate` akzeptiert `ENCRYPTED PRIVATE KEY` (PKCS#8, PBES2/PBKDF2/AES-CBC) mit
  dem Passwort im neuen Zugangsdaten-Feld `clientCertificatePassword` (Wert oder
  `valueFrom.file`/`env`); Fehlermeldungen ohne Geheimnisse. `spec.entra.sendX5c` bzw.
  `settings.entraSendX5c` schickt die Zertifikatskette als `x5c` mit (Subject Name + Issuer).
  Managed Identity unter **Azure Arc** (`IDENTITY_ENDPOINT` + `IMDS_ENDPOINT`, Challenge mit
  Schlüsseldatei nur aus dem Arc-Verzeichnis, S-35); unterliegt
  `upstream.entra.ambient_identity`. Admin-UI: Passwortfeld und Schalter „x5c“ im
  Zugangsdaten-Formular.

- **content-safety mit Entra ID (AIGW-89):** `provider: azure` mit `auth: entraId` und
  `credential` = ProviderCredential mit `spec.entra` (Managed Identity, Workload Identity,
  Client Credentials mit Secret/Zertifikat) – `Authorization: Bearer` statt
  `Ocp-Apim-Subscription-Key`, gleiche Token-Quelle (Cache, Erneuerung) wie Deployments mit
  `auth: entraId`; Endpunkt nur auf Azure-Hosts. `PluginHost::entra_token`. Admin-UI: Zugang
  „Entra ID“ im Plugin-Formular und beim Anwenden des Guardrail-Profils „Streng“
  (`contentSafety.auth`).
- **content-safety prüft Tool-Call-Argumente im Stream (AIGW-89, S-10):** Satzmodus mit
  eigenem Puffer je Tool-Block, Prüfung am Blockende.
- **Kosten und Obergrenze des Prüfmodells (AIGW-89, S-13):** Aufrufe von `content-safety`
  mit `provider: model` zählen für Kosten, Budgets und Token-Limits des Keys
  (`RequestRecord.plugin_usage`/`plugin_cost`, Anteil in `cost`); neue Einstellung
  `maxChecks` (Standard 100 Prüfungen je Anfrage).

- **Preisvorschläge (AIGW-85):** `GET /admin/api/v1/price-suggestions` vergleicht je Deployment
  den aktuellen Preis mit einem Vorschlag aus der Azure Retail Prices API (Azure OpenAI/Foundry,
  je Region und Bereitstellungsart, USD, Zwischenspeicher, fehlertolerant) bzw. dem
  mitgelieferten Preiskatalog (`crates/aigw-billing/catalog/prices.yaml`: OpenAI, Anthropic,
  Mistral, Gemini; optional per URL aktualisierbar, auch im LiteLLM-Format);
  `POST …/price-suggestions:accept` legt neue Preisversionen mit Labels und Audit an, manuelle
  Preise nur mit `overrideManual`. Admin-UI: Abschnitt „Preisvorschläge“ auf der Preise-Seite
  mit Auswahl, Übernahme und Hinweis auf Deployments ohne Preis. Konfiguration
  `billing.price_suggestions`, Deployment-Einstellung `settings.pricing`
  (`region`, `deploymentType`, `model`, `meter`, `source`), optionaler periodischer Abgleich
  mit Warnung (`check_interval_secs`, Standard aus); Pflegehilfe `scripts/price-catalog-check.py`.

- **Tool-Inventar und Tool-Richtlinien (AIGW-87):** Inventar der Tools, die Anwendungen in
  Anfragen mitschicken (OpenAI Chat/Responses, Anthropic Messages): Name, Art, Herkunft
  (`mcp__<server>__<tool>`, `<server>__<tool>`), Client, Organisation/Team/Key, Nutzung und
  Aufrufe durch das Modell, BLAKE3-Hashes von Beschreibung und Schema (Inhalte nur bei
  `payloadMode` `masked`/`full`), gepuffert geschrieben (`tools:`-Konfiguration, Migration
  0008). Änderungen bekannter Tools → Audit, Ereignis `tool.changed`, optional automatische
  Sperre (`tools.on_change: block`); Prompt-Injection-Prüfung der Beschreibungen
  (`tool.suspicious`). Neue Ressource `ToolPolicy` (GitOps, Audit, Snapshot): `allow`,
  `block-strip`, `block-reject`, `observe`, `require-approval` je Ebene, `locked`; Aufrufe
  gesperrter Tools in Antworten werden wie Ausgabe-Ablehnungen gefiltert (JSON und Stream).
  Admin-API `/tool-policies`, `/tools` (Freigeben/Sperren/Bestätigen), UI-Seite „Tools“,
  Metriken `aigw_tool_policy_actions_total`, `aigw_tool_inventory_events_total`. Doku
  `docs/konzept/16-tools.md`.
- **Claude in Azure AI Foundry:** Anthropic-Anbieter mit `settings.auth: entraId`
  (`Authorization: Bearer` statt `x-api-key`, alle Entra-ID-Arten inkl. Managed Identity,
  gemeinsame Token-Quelle mit Azure OpenAI), Zugangsdaten-Alternativen
  `tenantId`+`clientId`+`clientSecret`/`clientCertificate` für `anthropic`; Beispiel
  `config/examples/providers/resources-azure-foundry.yaml` (GPT + Claude, benutzerzugewiesene
  Managed Identity in Azure Container Apps).
- **Standard-Guardrail-Profile (AIGW-86):** „Basis“, „Streng“, „Offen“ versioniert im Binary
  (`crates/aigw-admin/profiles/*.yaml`); `GET /admin/api/v1/guardrail-profiles`,
  `POST /admin/api/v1/guardrail-profiles/{name}:apply` mit Ziel-Scope, Dry-Run-Diff, idempotent,
  Profilwechsel ersetzt Bindungen des alten Profils, Audit je Objekt, Rechte wie
  Plugin-Bindungen; Payload-Logging-Obergrenze an Organisation/Team. UI: Reiter „Profile“ auf
  `/guardrails`, Hinweis ohne aktive Guardrails in Übersicht und Guardrails-Seite.
- Antwort-Header `x-aigw-cache-reason` (`temperature` | `client`) bei `x-aigw-cache: bypass`.
- **Entra ID an den Zugangsdaten (AIGW-84):** `ProviderCredential.spec.entra`
  (`managedIdentity`, `workloadIdentity`, `clientSecret`, `clientCertificate` mit `tenantId`,
  `clientId`, `authority`, `scope`; nur Secret/Zertifikat verschlüsselt in `data`) für
  `azure-openai` und `anthropic`. Deployments mit `credential` übernehmen die Anmeldung,
  eigene Einstellungen haben Vorrang, Inline-Einstellungen bleiben gültig; gemeinsame
  Validierung Admin-API/GitOps, Migration `0007_credential_auth` (beide Dialekte).
  Beispiel `resources-azure-foundry.yaml` nutzt jetzt diese Variante.
- **Anbieter-Übersicht (AIGW-84):** `GET /admin/api/v1/providers` und Admin-UI „Anbieter“:
  je Anbieter + Endpunkt Anmeldeart (API-Key, Entra ID mit Art, …), Deployments,
  Modellgruppen und Zustand dieser Instanz (Circuit Breaker, Health Checks, nicht nutzbare
  Deployments mit Grund) – auch ohne Zugangsdaten. Formular „Zugangsdaten“ mit Anmeldeart
  „Entra ID“.
- Doku und Tests: Managed Identity in Azure Container Apps (`IDENTITY_ENDPOINT`/
  `IDENTITY_HEADER`, benutzerzugewiesen), Postgres mit TLS (`sslmode=require`/`verify-full`,
  eingebettete Wurzeln für Azure Database for PostgreSQL).

- **Container-Image für linux/arm64 (AIGW-91):** Das Dockerfile kompiliert das Binary auf der
  Build-Plattform quer (Cross-GCC aus Debian, `rustup target add`), arm64 braucht daher kein
  QEMU für den Compiler; aws-lc-sys, mimalloc und SQLite bauen ohne Anpassung mit.
  `scripts/build-images.sh` baut amd64 + arm64 (`--load`, optional Tarballs `SAVE_DIR`,
  Smoke `SMOKE=1` mit QEMU/binfmt, Multi-Arch-Manifest `PUSH=…`). arm64-Image unter QEMU mit
  dem vollständigen `container-smoke.sh` und nativ auf einem arm64-Host geprüft.
- `scripts/k8s-check.sh`: `kubectl kustomize` + kubeconform (strikt, Kubernetes 1.34) für
  `deploy/kubernetes`, optional `kubectl apply --dry-run=server`.
- CI: Lizenzübersicht `scripts/third-party.sh --check` und Manifest-Prüfung in jedem Lauf;
  Job „Container-Images (amd64 + arm64)“ manuell bzw. aus dem Release-Workflow (Tarballs als Artefakt).
- **Release-Lieferung (AIGW-119):** Workflow `.github/workflows/release.yml` (Tag `v*`):
  Binaries `ai-gw-<version>-linux-{amd64,arm64}.tar.gz` (glibc, Admin-UI eingebettet),
  Multi-Arch-Image `ghcr.io/mupf-dev/ai-gw` (Tags `<version>`, `<major>.<minor>`, `latest`;
  OCI-Labels und -Annotationen), `SHA256SUMS`, SBOM (CycloneDX), SLSA-Build-Provenance und
  SBOM-Attestierung über Sigstore (`gh attestation verify`), GitHub-Release mit den Notizen
  aus diesem CHANGELOG. Probelauf ohne Veröffentlichung per `workflow_dispatch`; lokal bzw.
  auf der Buildbox `scripts/release-build.sh`, Vorprüfung `scripts/release-notes.sh`.
- **Helm-Chart `deploy/helm/ai-gw` (AIGW-119):** Image, Startkonfiguration als YAML,
  Master-Key und Datenbank-URL aus vorhandenen Secrets (`existingSecret`), Ressourcen,
  Probes (`/readyz`, `/healthz`), PodDisruptionBudget, optional Ingress, ServiceMonitor und
  PVC für SQLite, gehärteter securityContext. Prüfung mit `helm lint`, `helm template` und
  kubeconform in `scripts/k8s-check.sh`, Smoke-Test in kind `scripts/helm-smoke.sh`.
  Doku `docs/betrieb/helm.md`.

- **Budget je Deployment und Account-Rotation (AIGW-126):** `Deployment.spec.budget`
  (`amount`, `period`, `warnAtPercent`, `switchAtPercent`, `enforcement`; Migration 0015 für
  SQLite und Postgres). Erschöpfte Deployments überspringt das Routing ohne Fehler (`strict`
  reserviert die geschätzten Kosten je Versuch), abgerechnet wird nach der Antwort mit den
  tatsächlichen Kosten; sind alle erschöpft: `429 deployment_budget_exhausted`. Nachladen per
  höherem Betrag (Hot Reload). Neue Routing-Strategie **`budget-balanced`** (gleichmäßige
  Verteilung nach Budgetverbrauch in Prozent, „power of two choices“). Budget-Ebene
  `deployment` in `GET /usage/budgets`, `/costs/budgets` (Prognose), Webhook-Ereignissen und
  Metriken (`aigw_deployment_budget_used|amount|used_ratio`); UI: Budgetfelder und Verbrauch am
  Deployment, Strategie in der Modellgruppe, Deployment-Budgets auf der Seite „Kosten“. Rezept
  docs/betrieb/rezept-accounts-rotieren.md.

- **Lastvergleich LiteLLM mit Workern und Redis (AIGW-107):** `scripts/bench-litellm.sh` mit
  den Varianten `aigw-pg-redis`, `litellm-pg-w4`, `litellm-pg-redis-w4`; Ergebnisse in
  docs/betrieb/leistung.md §8.5 (u. a. ≈ 44 Redis-Befehle je Anfrage bei `counters.backend: redis`).
- **e2e:** `ui/e2e/run.sh` nimmt zusätzliche Playwright-Argumente über `E2E_ARGS` (z. B.
  `--repeat-each`); Tool-Inventar-Test (AIGW-87) unabhängig von Reihenfolge und Datenmenge
  (AIGW-121).
- **WASM-Module: Sigstore-Signatur ohne Schlüsselverwaltung und Vier-Augen-Freigabe
  (AIGW-106):** `wasm.sigstore` (Trust-Root `trusted_root.json` offline, erlaubte Identitäten
  mit Issuer/Subjekt als reguläre Ausdrücke) prüft Bundles aus `cosign sign-blob --bundle`
  (Fulcio-Kette, SCT, Rekor-SET und Inclusion-Proof mit Checkpoint) beim Upload, beim Import aus
  `wasm.modules` (`sigstore_bundle`), vor jedem Kompilieren und bei der Freigabe – ohne
  Netzaufrufe zur Laufzeit; eigenes schlankes Crate `aigw-sigstore` (aws-lc-rs,
  rustls-webpki), getestet mit der Sigstore-Konformitätssuite. Upload mit Bundle als
  JSON-Umschlag (`Content-Type: application/json`, `{content, sigstoreBundle}`), UI-Feld
  „Sigstore-Bundle“, CLI `aigw wasm verify-sigstore`. **Vier-Augen-Freigabe** `wasm.four_eyes`
  (Standard im neuen Profil `wasm.profile: strict`, das außerdem eine Signatur erzwingt):
  Uploads antworten mit `202` und warten auf Freigabe durch einen anderen globalen `admin`
  (`POST /admin/api/v1/wasm-modules/{name}/approve?sha256=…`, verwerfen mit `DELETE
  …/{name}/pending`, prüfen mit `GET …/{name}/pending/content`); Admin-Keys zählen als ihr
  Ersteller. UI: Bereich „Wartet auf Freigabe“ mit Buttons „Freigeben“/„Verwerfen“, Herkunft
  (hochgeladen/freigegeben von) je Modul. Audit-Art `wasm-module-approval` (Aktionen `submit`,
  `approve`, `reject`). Migration 0014 (`wasm_module_pending`; `wasm_module.sigstore_bundle`,
  `uploaded_by`, `approved_by`, `approved_at`). Neuer Signaturstatus `identity`, Metrikgründe
  `sigstore`/`identity`.

### Geändert

Gegenüber den Entwicklungsständen auf `main` vor dem ersten Release (für Betreiber von
Vorabständen):

- **Lizenz:** Der Code steht jetzt unter FSL-1.1-ALv2 (Functional Source License, nach zwei Jahren
  je Version Apache-2.0) statt unter AGPL-3.0-or-later. Plugin-Schnittstelle (WIT) und
  Beispiel-Plugins stehen unter Apache-2.0, Rechteinhaber ist mupf-dev. Frühere Stände bleiben unter AGPL.
- **tiktoken-Rangtabellen nicht mehr enthalten (AIGW-92, inkompatibel):** Die Tabellen
  `o200k_base`/`cl100k_base` von OpenAI (Lizenz ungeklärt) liegen nicht mehr im Repository,
  Binary oder Image; Cargo-Feature `embedded-tokenizers` und `LICENSES/MIT.txt` entfallen.
  ai-gw lädt sie aus `tokenizer.ranks_dir` (Image: `/data/tiktoken`); neu
  `aigw tokenizer fetch|verify` (Download/Prüfung mit SHA-256 über `aigw-outbound`, Spiegel per
  `--base-url`), `scripts/fetch-tokenizers.sh`, kustomize-Komponente
  `deploy/kubernetes/components/tiktoken-fetch` bzw. Helm-Wert `tokenizer.fetch.enabled`
  (Init-Container), Compose-Schalter
  `AIGW_TOKENIZER_DOWNLOAD`. Ohne Tabellen schätzt die Heuristik (wie bisher bei fehlenden
  Dateien). `tokenizer.download_ranks` installiert die Tabelle auch, wenn das Verzeichnis nicht
  beschreibbar ist. Tests laufen offline (synthetische Tabelle); exakte Referenztests mit
  `AIGW_TOKENIZER_RANKS_DIR` bzw. `check.sh` mit `AIGW_TOKENIZER_RANKS=fetch` (CI).
- **Admin-Cookies `__Host-` (S-23, AIGW-99, inkompatibel):** Session- und Login-Cookie heißen
  `__Host-aigw-session` bzw. `__Host-aigw-login` (`Path=/`, ohne `Domain`) – Schwester-
  Subdomains können sie nicht mehr setzen (Login-CSRF/Session-Fixierung). Alte
  `__Secure-`-Cookies werden nicht mehr angenommen und bei Login/Logout gelöscht: **alle
  Nutzer melden sich nach dem Update einmal neu an.** OpenAPI-Schema `session` entsprechend.
- **Private Upstreams nur für globale Bindungen (S-22, AIGW-99, inkompatibel):**
  `admin.allow_private_upstreams` gilt für Plugin-Bindungen (`webhook`, `content-safety`) nur
  noch auf den Ebenen `global`/`model-group`; Bindungen auf Organisation/Team/API-Key
  erreichen nur öffentliche Ziele (Prüfung beim Schreiben und nach der Namensauflösung).
  Bestehende Org-/Team-/Key-Bindungen mit privatem Ziel werden beim Kettenaufbau ungültig
  (Log `Plugin-Bindung ungültig`, je `failMode` übersprungen bzw. gesperrt) – auf eine globale
  bzw. Modellgruppen-Bindung umstellen. Namensregeln geben Link-Local (169.254.0.0/16,
  fe80::/10) nie mehr frei. `PluginHost::public_only`, `BuildCtx::level`,
  `OutboundClient::public_only`, `WebhookClient::public_only` neu.
- **Vertex-Token-Endpunkt geprüft (S-21, AIGW-99):** `settings.tokenUrl` und `token_uri` in
  `serviceAccountJson` nur noch `https://oauth2.googleapis.com/token` bzw. `https` unter
  `*.googleapis.com` – sonst `422` (Admin-API) bzw. `issues` (GitOps).
- **Plugins können Anfragen nicht mehr verteuern (S-30, AIGW-99):** Nach den Pre-Plugins
  werden `n` und `max_tokens` auf die bei der Admission zugelassenen Werte begrenzt (Webhook
  `modify`, WASM, `request-transform`); Begrenzung mit `warn`-Log.
- **Bootstrap-Token (S-29, AIGW-99):** Fehlversuche werden gezählt, ab 10 je Minute wird
  jeder weitere um 1 s gebremst (das richtige Token bleibt gültig). Die automatische Abschaltung gilt sofort im Prozess,
  auch wenn das Speichern scheitert (`error`-Log, Wiederholung); der Start holt einen
  fehlenden Abschaltvermerk nach (`aigw_admin::reconcile_bootstrap`).
- **MCP-Grenzen (S-28, AIGW-100, verhaltensändernd):** `initialize`, `tools/list`,
  `resources/*` und `prompts/*` zählen gegen die Limits des Keys (`requests`, `concurrency`;
  `ping` nicht) – Keys mit knappem RPM-Limit brauchen ggf. mehr Spielraum. Neu
  `mcp.max_sessions_per_key` (100), `mcp.max_sessions_per_team` (1000; darüber
  `429 too_many_sessions`) und `mcp.notification_buffer` (64; begrenzte Benachrichtigungskanäle,
  Überlauf wird verworfen und geloggt). `Sessions::create` bekommt das Team, `NoteSink` einen
  begrenzten `mpsc::Sender`.
- **Cache-AAD mit Partition (S-27, AIGW-100):** Warmstart-Einträge des semantischen Caches
  binden ID **und** Partition in die AAD; Migration 0010 (SQLite + Postgres) leert
  `cache_vector` einmalig (Cache wird neu aufgebaut).
- **Route aus derselben Konfigurationsversion wie die Freigabe (S-31, AIGW-100):**
  `ModelRoutes::route_for` (Standard: `route`); `SnapshotRoutes` sucht über den kanonischen
  Namen der freigegebenen Gruppe in der passenden Tabelle (älter → sofortiger Neuaufbau, neuer →
  vorige Tabelle).
- `CounterBackend` hat die neuen Pflichtmethoden `acquire_slots` und `in_flight` (S-12).
- Hinweis `concurrency-not-enforced` entfällt; bei `postgres-sync` meldet
  `GET /usage/limit-warnings` stattdessen `concurrency-per-instance`.

- `PluginHost::chat` bekommt die Sammelstelle `&PluginCalls` (aus `CallInfo::plugin_calls`)
  für die Kostenzurechnung; `CallInfo` hat das neue Feld `plugin_calls` (AIGW-89).

- OpenAI-Antworten ohne Text, Ablehnung und Tool-Aufrufe (z. B. Claude hat `max_tokens`
  komplett für Thinking verbraucht, `finish_reason: length`) haben `content: ""` statt `null`
  – wie OpenAI selbst (AIGW-86).
- **Entra Workload/Managed Identity nur mit Freigabe (AIGW-90, inkompatibel):** Zugangsdaten
  bzw. Deployments mit `managedIdentity`/`workloadIdentity` nutzen die Identität des
  Gateway-Prozesses nur noch mit `upstream.entra.ambient_identity: true` (ENV
  `AIGW_UPSTREAM__ENTRA__AMBIENT_IDENTITY=true`, Standard `false`). Ohne Freigabe sind sie
  „nicht nutzbar“ (Meldung nennt den Schlüssel), beim Start warnt das Log mit den betroffenen
  Objekten. **Bestehende Installationen mit Managed Identity müssen den Schalter setzen.**
- **Rolle `gitops` nicht mehr admin-gleichwertig (S-05, AIGW-90, inkompatibel):**
  `config:apply` mit einem gitops-Key lehnt das Anlegen, Ändern und Löschen von `User` mit
  Rollen oder OIDC-Verknüpfung mit `422` ab (auch `dryRun`, je Nutzer ein Eintrag in `issues`),
  außer mit `gitops.manage_users: true`. Globaler `admin` und CLI unverändert.
- **MCP-Server prüfen ihren Geheimnis-Verweis (AIGW-90):** Admin-API (Anlegen/Ändern) und
  GitOps verlangen, dass `spec.secret` bzw. `spec.credential` existiert und das Token-Feld
  (`settings.credentialField`, Standard `apiKey`, sonst `value`) enthält – sonst `422` mit
  `issues`.

- **Erschöpftes Guthaben als `quota` (AIGW-125):** Anthropic „Your credit balance is too low“,
  „You have reached your specified (workspace) API usage limits“ (HTTP 400) und
  `enforced_spend_limit_reached` (HTTP 429) sowie OpenAI/Azure `billing_hard_limit_reached`,
  `billing_not_active` und „You exceeded your current quota“ gelten als `quota` statt
  `invalid_request`/`rate_limit`: kein Retry auf demselben Konto, Fallback auf das nächste
  Deployment, der Circuit Breaker öffnet sofort.

### Behoben

- Sicherheit: wasmtime 50.0.1 → 50.0.2 (RUSTSEC-2026-0566 bis -0573); `rust-version` auf 1.97 angehoben (Mindestversion von wasmtime 50.0.2).

- **Plugins vergrößern den Prompt nach der Admission (S-38, AIGW-103):** Nach den Pre-Plugins
  wird die Eingabe neu geschätzt; Wachstum wird auf Token-/Eingabe-Limits und harten Budgets
  nachreserviert oder die Anfrage abgelehnt (`429` bzw. Budget-Fehler).
- **Redis-Ausfalltests stabil unter Last (AIGW-94):** `falls_back_and_recovers` und
  `deferred_settles_replayed_after_outage` hingen an Wanduhrzeit: feste `CLIENT PAUSE`-Dauer
  (600/700 ms), 100 ms Zeitlimit und ein 300-ms-Zeitraum. Unter Last (Load > 30, nachgestellt)
  lief das Nachtragen in die Zeitüberschreitung und wurde erneut gebucht (`k2` ≠ 2) bzw. der
  kurze Zeitraum endete schon vor dem Abgleich (`pending` < 2). Jetzt hält ein TCP-Proxy je Test
  den Server an, bis der Test ihn freigibt; Zeitlimit 2 s, Zeitraumende relativ zum Ausfall.
  Aussagen unverändert (alt 2 Fehler in 85 Läufen unter Last, neu 0 in 115).

### Bekannte Einschränkungen

- GitOps-Manifeste: höchstens 1 024 YAML-Dokumente je Datei.

[Unreleased]: https://github.com/mupf-dev/ai-gw/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.15.0
[0.14.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.14.0
[0.13.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.13.0
[0.12.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.12.0
[0.11.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.11.0
[0.10.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.10.0
[0.9.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.9.0
[0.8.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.8.0
[0.7.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.7.0
[0.6.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.6.0
[0.5.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.5.0
[0.4.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.4.0
[0.3.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.3.0
[0.2.1]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.2.1
[0.1.0]: https://github.com/mupf-dev/ai-gw/releases/tag/v0.1.0
