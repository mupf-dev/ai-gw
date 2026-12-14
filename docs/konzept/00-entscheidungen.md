# SymphonAI – Grundsatzentscheidungen

Stand: 2026-11-12 · Status: angenommen

Ziel: eigenes AI-Gateway nach Vorbild von LiteLLM, Kong AI Gateway und Azure AI Gateway (APIM),
mit Fokus auf Effizienz im Hot Path und einer modernen Web-Administration.

| # | Thema | Entscheidung |
|---|---|---|
| E1 | Einordnung | Eigenständiges Produkt (eigenes Repo, eigenes PM-Projekt). So gebaut, dass Plattformen wie cloud-project es einbinden können (API-first, ein Binary, deklarative Konfiguration). cloud-project entscheidet später selbst, ob es SymphonAI verwendet oder neu baut. |
| E2 | Sprache Gateway | Rust (tokio, hyper/axum, tower, rustls). Gateway und Admin-API laufen in einem Binary. |
| E3 | Frontend | Svelte 5 + Vite + Bits UI + Tailwind als statische SPA, eingebettet ins Binary. Design-System angelehnt an das cloud-project-Portal (Variante C). TS-Typen werden aus der OpenAPI-Spezifikation der Admin-API generiert. |
| E4 | Datenhaltung | Konfiguration liegt im RAM (keine DB-Abfrage pro Request). SQLite ist Standard, Postgres optional für HA (Änderungen per LISTEN/NOTIFY an alle Instanzen). YAML-Export und -Import (GitOps). Zähler-Backend als Trait: `local`, `postgres-sync` (Abgleich alle 1–2 s, unscharf) und `redis` (exakt, verteilt). Logs gepuffert und gebündelt in die DB, zusätzlich Export per OTel oder Datei; ClickHouse ggf. später. |
| E5 | MVP-Umfang | Vollausbau, siehe unten. |
| E6 | Lizenz | FSL-1.1-ALv2 (Functional Source License, nach 2 Jahren je Version Apache-2.0); bis 2026-11-22 AGPL-3.0-or-later. Plugin-Schnittstelle (WIT) und Beispiel-Plugins Apache-2.0. Rechteinhaber mupf-dev. |
| E7 | Konfigurationsformat | YAML für Startkonfiguration und GitOps-Ressourcen (gepflegter reiner Rust-Parser, in AIGW-9 gewählt: `serde-saphyr`, siehe [02-datenmodell.md](02-datenmodell.md)); alle Startwerte zusätzlich per Umgebungsvariable `AIGW_…`. Das TOML-Gerüst aus AIGW-8 wird umgestellt. |
| E8 | RUSTSEC-2026-0459 (libsqlite3-sys über sqlx 0.9) | Ausnahme in `deny.toml` akzeptiert (nur lokal mit fremden DB/WAL-Dateien ausnutzbar); Prüftermin 2027-01-31, Entfernen sobald sqlx es zulässt. |
| E9 | Lizenz der Dokumentation | CC-BY-4.0 für `docs/**` und README (wie cloud-project); Code bleibt FSL-1.1-ALv2. |
| E10 | Egress-Werkzeug `web_fetch` (AIGW-133) | Eingebauter MCP-Server `aigw` als Ressource `McpServer` mit `transport: builtin` (Freigaben/Limits/Log wie jeder Server); Werkzeug nur nach Freischaltung in der Startkonfiguration (`mcp.builtin.web_fetch`, Standard aus); je Hop SSRF-geprüft, eigene private Ausnahmen; fest eingestuft `untrusted`/`egress`; eigene einfache HTML→Text-Umwandlung ohne neue Abhängigkeit. |
| E11 | Rollen der Instanz (AIGW-135) | `server.roles` (`llm`, `mcp`, `egress`; Standard alle, der Egress-Proxy braucht zusätzlich `egress.enabled`). Empfehlung: Tool-Gateway als getrennte Instanz desselben Produkts mit eigener DB, eigenem Master-Key und eigenen Keys – Kompromittierung einer Komponente öffnet nicht beide Schutzlinien. |

## MVP-Umfang (E5)

**Proxy und API**
- OpenAI-kompatible Endpunkte: Chat Completions, Responses, Embeddings, Bilder, Audio, Models. Vollständiges SSE-Streaming.
- Anbieter: OpenAI, Anthropic, Azure OpenAI, AWS Bedrock, Google Vertex/Gemini, Mistral, Ollama, vLLM und generische OpenAI-kompatible Endpunkte.
- Übersetzung der Formate (Tools/Function Calling, Vision, Streaming-Events, Usage).

**Routing und Resilienz**
- Lastverteilung (gewichtet, Least-Latency, Least-Busy), Prioritätsgruppen (z. B. PTU vor Pay-as-you-go).
- Fallback-Ketten, Retries mit Backoff, Circuit Breaker, Timeouts, Health Checks.

**Zugriff und Mandanten**
- Organisationen, Teams und Nutzer; virtuelle API-Keys mit Modellfreigaben, Ablauf und Metadaten.
- Admin-UI mit OIDC-Login und Rollen (Admin, Team-Admin, Viewer).

**Limits und Kosten**
- Token- und Request-Limits pro Key, Team und Modell (vgl. Azure `llm-token-limit`).
- Budgets mit Zeitraum, Warnschwellen und harten Grenzen; Preistabelle pro Modell; Kostenabrechnung.

**Erweiterung und Schutz**
- Plugin-Kette (Pre-Request, Post-Response, Stream-Chunk) pro Route, Key oder Team.
- Guardrails: PII-Erkennung und -Maskierung, Prompt-Filter, Regex- und Listen-Regeln, externe Content-Safety-Dienste.
- Cache: exakt (Hash) und semantisch (Embeddings und Vektorsuche).
- MCP-Gateway: MCP-Server registrieren und mit Key- und Team-Rechten freigeben, Tool-Aufrufe protokollieren.

**Beobachtung**
- Request-Log (optional mit Payload, konfigurierbar und maskiert), Prometheus-Metriken, OpenTelemetry-Traces.
- Dashboards im UI: Requests, Tokens, Kosten, Latenz (p50/p95/p99), Fehler und Cache-Trefferquote.

**Admin-UI**
- Dashboards, Verwaltung von Keys, Teams, Modellen, Routen, Policies, Plugins und MCP-Servern.
- Log-Explorer, Playground und YAML-Import/-Export.

## Egress-Proxy (AIGW-138, Phase 16)

- **Eigener Listener** im selben Binary (`egress.listen`, Standard `:4003`), standardmäßig aus;
  eigenes Crate `aigw-egress`. HTTP `CONNECT` ohne TLS-Aufbruch plus einfaches
  HTTP-Forwarding, kein SOCKS.
- **Regeln zunächst in der Startkonfiguration** (`egress.allow/deny`, `teams`, `keys`):
  Ausschluss gewinnt, Standard alles verboten. Ressource `EgressPolicy` (Admin-API, GitOps,
  Audit, Hot Reload) ist Folgeschritt.
- **SNI-Abgleich** im Tunnel, Standard `require` (konservativ); **SSRF-Schutz** über die
  gemeinsame geprüfte Namensauflösung aus `aigw-outbound` (`connect_tcp`), private Ziele nur
  über `egress.allow_private` (getrennt von `admin.allow_private_upstreams`).
- **Laufzuordnung** über den Trait `RunControl` (Run-Token, Zustand, Taint, Ereignisse); bis
  zur Laufkennung `NoRuns`. Laufkennung nie allein über den Benutzernamen.
- **TLS-Inspektion** nicht in der ersten Stufe; Konfigfeld `egress.inspect` reserviert.

## Lauf-Kontrolle (Phase 16, [19-lauf-kontrolle.md](19-lauf-kontrolle.md))

| # | Thema | Entscheidung |
|---|---|---|
| E12 | Grundsatz | Entscheidungen über Tool-Aufrufe deterministisch nach Metadaten (Tool, Einstufung, Laufzustand), nie nach Inhalten. Konservative Standards (ohne Einstufung `untrusted` + `write`). Eigenentwicklung, keine Policy-Engine (OPA o. ä.). |
| E13 | Laufkennung | Zustandslos prüfbares Token (HMAC-SHA-256, Schlüssel aus dem Master-Key abgeleitet, Rotation über frühere Master-Keys), Lauf zusätzlich in der Datenbank. Sperren: `/mcp tools/call` liest den Zustand je Aufruf (sofort), sonst Sperrliste im Speicher mit Abgleich alle `runs.sync_interval_ms` (≤ 1–2 s, ohne Redis). |
| E14 | Laufzustand | Flags `tainted`/`sensitive` nur setzbar; `untrusted` setzt `tainted` vor der Ausführung, `sensitive` setzt nach dem Ergebnis, bevor der Client es sieht; Speicherfehler → fail closed. Auslöser `manual` gilt als vertrauenswürdig, alle anderen standardmäßig nicht. |
| E15 | Rückwärtskompatibilität | Profil `runs.profile: compat` (Standard) ändert nichts; `strict` schaltet eingebaute Regeln, Pflicht zur Laufkennung und Tool-Richtlinien ohne `appliesTo` auch auf `/mcp` ein. Richtlinien mit `when` wirken nur auf `/mcp`. |
| E16 | Nachvollziehbarkeit | Append-only `run_event` je Lauf (nur Metadaten) als Grundlage einer Zeitleiste; `run_id` in Request-Log und OTel beider Ebenen. „Freigabe erforderlich“ vorerst als Tool-Fehler (`_meta.aigw.code = approval_required`), echte Freigabe mit Parameter-Hash folgt (AIGW-132). |
| E17 | Ein Trace je Lauf | OTel-Trace-ID = `run_id` (UUIDv7, 16 Byte), Lauf-Span-ID = untere 8 Byte – deterministisch, ohne Abstimmung zwischen Instanzen, im SIEM direkt über die `run_id` auffindbar. Mit Laufkennung ersetzt der Lauf-Trace einen eingehenden `traceparent` (nur Attribut); abschaltbar mit `observe.otlp.traces.per_run: false` (AIGW-139). |
| E18 | Zeitleiste | Keine neue Ereignistabelle: Die Zeitleiste mischt `run_event` und Request-Log zur Abfragezeit (Keyset über Zeit + UUIDv7); Anfragen mit Ereignis hängen am Ereignis. Unbekannte Ereignisarten werden generisch geliefert/angezeigt, damit neuere Versionen (Freigaben) ältere Sichten nicht brechen. |
| E19 | Unveränderlichkeit und Export | `run_event` per Datenbank-Trigger append-only (nur Aufbewahrung löscht, `runs.retention_days`, `0` = unbegrenzt). Export JSON/NDJSON mit Leserecht des Laufs, jeder Export auditiert. |
| E20 | Freigabe an Parameter-Hash (AIGW-132) | Freigabeantrag gebunden an Lauf (ohne Laufkennung: Key), Server, Tool und SHA-256 der Argumente in kanonischer Form nach RFC 8785 (eigene Implementierung, `serde_json` mit `float_roundtrip` für exakte Zahlen; Abweichung: Ganzzahlen jenseits ±2^53 bleiben exakt). Ausgeführt werden die **gespeicherten** Argumente, die der Mensch gesehen hat. Höchstens ein offener Antrag je Bindung/Tool/Hash (eindeutiger Teilindex). |
| E21 | Genau einmal | Verbrauch per bedingtem `UPDATE … WHERE status = 'approved' AND expires_at > now` in der Datenbank – atomar über alle Instanzen, ohne Redis. Danach erzeugt ein identischer Aufruf einen neuen Antrag. Gesperrter/abgelaufener Lauf führt nie aus (Zustand je Aufruf aus der Datenbank), Freigeben dann `409`. |
| E22 | Vier-Augen-Prinzip | Entscheiden darf, wer Keys im Bereich des Antrags ändern darf (`admin`, `org-admin`, `team-admin`), aber nicht das Subjekt des Laufs und nicht der Inhaber des Keys (`ApiKeySpec.user`); Admin-API-Keys zählen als die Person, die sie angelegt hat (wie AIGW-106). Vergleich ohne Groß-/Kleinschreibung über Nutzername und E-Mail. |
| E23 | Antwort an den Agenten | Kein Warten im Request: Tool-Ergebnis `isError` mit „Freigabe ausstehend“ und `_meta.aigw = {code: approval_required, status: pending|rejected, approvalId, expiresAt}`; Ausführung = identischen Aufruf wiederholen; Status-Abfrage und Warten seit AIGW-140 über das Werkzeug `aigw__approval_status` (E29). Abgelehnte Anträge werden bis zum Ablauf wiedererkannt (kein erneuter Antrag, Kommentar sichtbar). |
| E24 | Benachrichtigung | Webhooks `approval.requested` und `approval.decided` (Teams/Jira über vorhandene Ereignis-Webhooks) **ohne Argumente** – nur Metadaten, Hash und Pfad zur Admin-UI; die Argumente sieht nur, wer in der Admin-API/UI angemeldet ist. Ablauf Standard 24 h (`runs.approval_ttl_secs`), nie länger als der Lauf. |
| E25 | Guardrails auf `/mcp` (AIGW-134) | Keine eigene Guardrail-Konfiguration für Tools: vorhandene `PluginBinding`s mit neuem Feld `spec.mcp` (Server-/Tool-Muster wie `ToolPolicy`, Ebenen global/Organisation/Team/API-Key). Argumente laufen durch die Anfrage-, Ergebnisse durch die Antwort-Haken; Texte als Textteile einer IR-Nachricht, damit alle Guardrails (auch WASM) unverändert wirken. Bindungen ohne `spec.mcp` wirken weiter nur auf LLM-Anfragen (Migration 0019, Spalte `plugin_binding.mcp`). Ablehnungen als Tool-Ergebnis mit `isError` (für das Modell lesbar). |
| E26 | Injection-Erkennung nur als Signal | Heuristik von `prompt-filter` auf jedem Tool-Ergebnis (`mcp.guard.injection`, Standard an, `action: signal`). Treffer setzt den Lauf `tainted` (vor der Auslieferung, fail closed), schreibt `injection-signal`, Metrik, Webhook; `block` optional. **Sicherheitsentscheidungen bleiben metadatenbasiert (E12)** – die Erkennung kann über `tainted` nur verschärfen, nie lockern; was ihr entgeht, ist dadurch nicht erlaubt. |
| E27 | PII-Maskierung sensibler Ergebnisse | Ergebnisse von Werkzeugen mit `source: sensitive` durch das Plugin `pii` (Ausgaberichtung) als innerstes Glied der Kette – Webhooks/externe Prüfer sehen nur Maskiertes. Standard nach Profil: `strict` an, `compat` aus (Rückwärtskompatibilität, E15). |
| E28 | Claude-Code-Anbindung (AIGW-137) | `aigw run-token` ist der `headersHelper`: gibt Laufkennung **und** `authorization` aus (Key aus Datei, nicht in `managed-mcp.json`), Cache nur bei gleichen Angaben, Dateisperre gegen mehrere Läufe bei parallelen Verbindungen; gesperrte Kennungen bleiben im Cache (Not-Aus wird nicht durch einen frischen Lauf umgangen). `POST /v1/runs` auch ohne Rolle `llm`, damit ein getrenntes Tool-Gateway seine Kennungen selbst ausstellt. Coding-Agenten starten `untrusted`; harmlose Schreibaktionen werden erlaubt, indem die eingebaute Regel `tainted_write` durch eine gleichwertige `require-approval`-Richtlinie mit `when` ersetzt und um gezielte `allow`-Richtlinien ergänzt wird (eingebaute Regeln bleiben durch `allow` unaufhebbar). |
| E29 | Warten auf Freigaben (AIGW-140) | Eingebautes Werkzeug `approval_status` (Server `aigw`, fest `internal`/`read`, Standard an, sichtbar nur mit `McpGrant`) statt eines eigenen HTTP-Endpunkts: Agenten erreichen es über denselben MCP-Weg, mit Limits, Request-Log und Rechten wie jedes Werkzeug. Nur Anträge derselben Bindung (Lauf bzw. Key), fremde IDs = „nicht gefunden“. Long-Poll höchstens 60 s (konfigurierbar bis 300 s), geweckt im Prozess und über Postgres `NOTIFY aigw_approval` (Entscheidung, Verbrauch, Sperre), Fallback-Abfrage im Sekundentakt; Warteplätze je Instanz und Key begrenzt (darüber Antwort ohne Warten). Das Werkzeug löst nie eine Freigabe aus und führt nie aus – Ausführung bleibt die Wiederholung des identischen Aufrufs (E23). Keine Migration. |
| E30 | Laufkennung durch Admins (AIGW-143) | Neuer Endpunkt `POST /admin/api/v1/runs` `{apiKey, agent?, subject?, trigger?, ttlSecs?}` statt die Datenebene aus der UI aufzurufen (die UI kennt den Klartext des Keys nicht). Er nutzt dieselbe `RunService`-Instanz wie die Datenebene (gleiche Signatur, Prüfungen, `tainted` im Speicher). Kennung immer an einen **Key** gebunden – „Team“ ist in der UI nur Filter für die Key-Auswahl. Rechte wie Sperren (Keys im Bereich ändern dürfen), nur aktive Keys, Audit `run/issue` ohne Kennung, erlaubt im Modus „nur YAML“ (Betrieb). Formulare übernehmen beim Bearbeiten die geladene Spec (`...loaded.spec`) und überschreiben nur ihre Felder. |
| E31 | Laufzeit-Einstellungen (AIGW-144) | Ressource `GatewaySettings` (genau `default`) überschreibt ausgewählte Startwerte (`runs.profile/approval_ttl_secs/retention_days/rules.tainted_write`, `mcp.guard.*`, `mcp.builtin.web_fetch.*` ohne `allow_private_targets`, `mcp.builtin.approval_status.{enabled,max_wait_secs}`, `observe.otlp.traces.per_run`). Vorrang: Standard < YAML < `AIGW_…`-Variable < gesetztes Feld; leeres Feld = Startwert. Prüfung mit den Start-Validatoren. Übernahme per Snapshot-Abo ohne Neustart; was Listener, Semaphore oder Exporter neu baut, bleibt YAML (AIGW-145). `web_fetch` lässt sich damit von einem globalen `admin` einschalten (bisher nur Betreiber per YAML) – private Ziele bleiben YAML. |
| E32 | Egress-Regeln als Ressource (AIGW-144) | `EgressPolicy` je Ebene global/Organisation/Team/Key ergänzt die YAML-Listen: alle Quellen werden vereinigt, `deny` aus irgendeiner Quelle gewinnt, sonst genügt ein `allow`. Ressourcen können YAML-Sperren nicht aufheben. Rechte wie Tool-Richtlinien, `global` nur globaler `admin`. |
| E33 | Webhooks als Ressource (AIGW-144) | `Webhook` mit URL (SSRF wie Deployments), Ereignisauswahl, Signatur-Secret nur als Verweis auf `Secret` (kein Klartext in Ressource/Audit/Export), aktiv/inaktiv, Testversand `POST …/{name}/test`. `events.webhooks` bleibt gültig und erscheint in der UI nur lesbar. Der Dispatcher läuft immer und liest Ressourcen-Empfänger aus dem Snapshot. |
| E34 | Startup-Overrides (AIGW-145) | Neustartpflichtige Startwerte (`runs.{enabled,default_ttl_secs,max_ttl_secs,sync_interval_ms,require_run,rules.sensitive_egress}`, `mcp.builtin.approval_status.{max_waiters,max_waiters_per_key,poll_interval_ms}`, `egress.*` außer Regeln/Inspektion, `events.*` außer Empfängern, `observe.otlp.*` außer Headern und `traces.per_run`, `server.roles`) in der UI änderbar, gespeichert in der Datenbank (Migration 0021, eine Zeile), wirksam beim nächsten Start. **Vorrang: Standard < Override < YAML < Umgebung** – Configuration as Code gewinnt, festgelegte Werte sind nicht editierbar (`409`). Nie per UI: `store.*`, `secrets.*`, Steuer-Listener, `admin.*`, `web_fetch.allow_private_targets`, `egress.allow_private` und `egress.internal` (lockern SSRF-Schutz bzw. Abflusssperre – wie E31 nur per YAML/Env). Prüfung mit den Start-Validatoren; ungültig beim Start → YAML-Werte + Warnung (Log, Metrik, UI), nie Abbruch. Abschaltbar mit `admin.ui_startup_overrides: false`. **Nicht im GitOps-Export**: Overrides sind Betriebszustand; die UI liefert sie als YAML-Schnipsel für die Deployment-Konfiguration. Anzeige der wirksamen Konfiguration nur für globale Admins, Werte nach Positivliste (sonst `<redacted>`, URLs ohne Zugangsdaten/Query). |
| E35 | SQLite-Transaktionen `BEGIN IMMEDIATE` (AIGW-145) | Alle Schreibtransaktionen unter SQLite nehmen die Schreibsperre sofort und warten bei Konkurrenz über `busy_timeout`. Ein verzögertes `BEGIN` mit erst lesendem, dann schreibendem Zugriff verklemmt sich mit einer parallel schreibenden Verbindung; SQLite bricht dann ohne Warten mit `database is locked` ab (Ursache der sporadischen `500` bei `runs:revoke-all`). Postgres unverändert. |
| E36 | Produktname SymphonAI (AIGW-147) | Das Produkt heißt **SymphonAI** (Unterzeile „AI Gateway“) in Doku, Admin-UI, Hilfe-/Logtexten, OpenAPI-Titel, Image-Labels, Helm-Beschreibung und Release-Titeln. Technische Bezeichner bleiben aus Kompatibilitätsgründen unverändert: Crates/Binary `aigw`, Umgebungsvariablen `AIGW_*`, Werkzeug-Präfix `aigw__`, Header `x-aigw-*`, `urn:aigw:`, Metriknamen, `aigw.yaml`, Manifest `aigw/v1alpha1`, User-Agent `ai-gw/<version>`, `owned_by: ai-gw`, Image `ghcr.io/mupf-dev/ai-gw`, Helm-Chart `ai-gw`, Kubernetes-Namen, Repo-URLs. Begründung: Umbenennen der Bezeichner hätte Konfigurationen, Clients, Dashboards und Deployments gebrochen; Marke und Bezeichner sind damit bewusst entkoppelt. |
| E52 | Automatische Läufe (AIGW-163) | Aufrufe ohne `x-aigw-run` landen standardmäßig (`runs.auto: session`, abschaltbar `off`) in einem **beobachteten Lauf** (`run.origin = auto`): je MCP-Session (`Mcp-Session-Id`), je Gesprächskennung einer LLM-Anfrage (Header `x-aigw-session`/`x-session-id`, `metadata.session_id\|conversation_id\|thread_id`, `user` bzw. Anthropic `metadata.user_id`) oder sonst je Key + Client; Ende nach Leerlauf `runs.auto_idle_secs` (Standard 30 min). Zuordnung nur im Speicher, angelegt gepuffert per Upsert mit dem Abgleich (`runs.sync_interval_ms`) – kein DB-Zugriff im Hot Path. Lauf-ID deterministisch (UUIDv7-Form: Beginn des Leerlauf-Fensters + BLAKE3 aus Key, Art und Kennung), damit Instanzen ohne Abstimmung auf dieselbe ID kommen; Sticky Sessions vermeiden geteilte Läufe an Fenstergrenzen. Gespeichert wird nur ein gekürzter Hash der Kennung, nie Session-ID oder Nutzerkennung. Auto-Läufe sind **reine Beobachtung**: keine Flags, nicht sperrbar (`409`), nicht im Not-Aus, erfüllen `require_run` nicht, ändern keine Entscheidung und tragen keine Lauf-ID im Webhook `run.policy_denied`; Zeitleiste, Zähler und Aufbewahrung wie bei ausgestellten Läufen. Details: [19-lauf-kontrolle.md §17](19-lauf-kontrolle.md#17-automatische-läufe-aigw-163). |

## MCP: Upstream-Anmeldung und Freigaben (AIGW-151/152, [20-mcp-upstream-anmeldung.md](20-mcp-upstream-anmeldung.md))

Status: **entschieden** (freigegeben am 2026-12-09; Umsetzung in Stufen, siehe Kapitel 20 §16).

| # | Thema | Entscheidung |
|---|---|---|
| E37 | Freigabe-Ebenen | `McpGrant` auf `global`, `organization`, `team`, `api-key` (später `agent`). `mode: allow` **erteilt**: Freigaben auf den äußeren Ebenen werden vereinigt. `mode: limit` **begrenzt** die eigene Ebene und alles darunter. Key-Freigaben schränken weiter ein, nur bei Keys ohne Team erteilen sie. Ausschluss gewinnt. Ohne neue Freigaben ist das Verhalten identisch mit heute. Org-Grenzen setzt nur der globale `admin`. |
| E38 | `spec.auth` und Profile | Typisiertes `McpServer.spec.auth` (Profil `default`) plus benannte `spec.authProfiles`, die nur der globale `admin` schreibt. Geheimnisse nur als Verweis auf `Secret`. `credential`/`secret` bleiben als `static` gültig und werden unverändert exportiert. Gemeinsames Crate `aigw-oauth`, in das `aigw-providers::entra` umzieht. |
| E39 | `McpCredentialBinding` | Eine Bindung wählt ein Profil (eingeschränkte Rollen, begrenzt durch `assignableTo`) oder trägt eine eigene Anmeldung (nur globaler `admin`). Auflösung **agent > api-key > team > organization > Server-Standard**, höchstens eine Bindung je Ebene und Ziel. Keine Ebene `user`: Persönliche Zugänge laufen über die Verfahren `oauth2-user` und `user-token`. |
| E40 | Token-Speicher | `mcp_user_token` je (Nutzer, Server, Profil), AES-256-GCM mit dem Master-Key, AAD an Zeile, Nutzer, Server und Profil gebunden. Nicht im Snapshot, nie exportiert. Refresh mit DB-Lease (genau einmal über alle Instanzen). Widerruf nach RFC 7009. Löschen des Nutzers oder Servers löscht die Tokens. OBO- und Agent-Tokens liegen nur im RAM. |
| E41 | OAuth nach MCP-Spezifikation | Discovery per RFC 9728, dann RFC 8414/OIDC. PKCE S256 ist Pflicht, `resource` (RFC 8707) bei generischem OAuth ebenso, `iss` wird geprüft (RFC 9207). Registrierung in der Reihenfolge statisch → CIMD → DCR (DCR nur per YAML-Opt-in). Das Discovery-Ergebnis wird per Vorschau in die Konfiguration übernommen. |
| E42 | Self-Service und Connect-Flow | Verbinden nur mit angemeldeter Browser-Session desselben Nutzers (Schutz vor Phishing und Account-Mix-up). Recht `self` für bekannte Nutzer ohne Admin-Rolle über `admin.auth.oidc.self_service` (Standard aus). Callback unter der Steuerebene. Der Verbinden-Link enthält weder Geheimnis noch Nutzerkennung. |
| E43 | Entra On-Behalf-Of | Das Gateway ist Middle-Tier: Client-Credential per Secret, Zertifikat, Workload Identity oder benutzerzugewiesener MI als FIC. Eingangstoken mit `aud` = Gateway und `idtyp=user`. Cache je (Assertion-Hash, Scopes). Claims-Challenges gehen als `401 insufficient_claims` an den Client, ohne Ausweichen auf App-only. Rückfall auf `oauth2-user` nur, wenn er konfiguriert ist. |
| E44 | Entra Agent ID | „Agent im Auftrag eines Nutzers“ ist `entra-obo` mit Agent-Attribution. „Eigenes Token des Agenten“ gibt es nur, wenn das Gateway das Blueprint-Credential hält (YAML-Opt-in, Agenten-Positivliste, T1 mit `fmi_path`). Sonst handelt das Gateway mit seiner eigenen Identität. Kein Durchreichen. |
| E45 | Sessions je Identität | Der Upstream-Pool hält Verbindungen je (Server, Profil[, Nutzer/Agent]), begrenzt und mit Leerlauf-Abbau. Header werden je Anfrage berechnet (Refresh ohne Neuaufbau). Client-Sessions sind an (Key, wirksamer Nutzer, Agent) gebunden. Wirksamer Nutzer: delegiertes JWT vor `ApiKey.spec.user`, kein Auto-Provisioning. |
| E46 | Fehlende Anmeldung | `tools/call` liefert ein Tool-Ergebnis `isError` mit `_meta.aigw.code = authorization_required` und `connectUrl` (Muster aus E23). Andere Methoden liefern JSON-RPC `-32007`. URL-Elicitation (`mode: url`), wenn der Client sie anmeldet. Nie stiller Rückfall auf eine andere Identität. |
| E47 | Token-Ziele | Entra-Scopes für Managed Identity und OBO nur aus der YAML-Positivliste `mcp.auth.token_targets` (Scope ↔ erlaubte Hosts). Nicht per Admin-API oder UI erweiterbar. Damit gilt die Regel aus AIGW-82/90 weiter: ambiente Identität nicht für beliebige Ressourcen. |
| E48 | Ausbaustufen | 1 Freigaben global/Organisation, 2 `spec.auth` + geteilte Verfahren + Bindungen, 3 `entra-obo` + Sessions je Identität, 4 `oauth2-user` + `user-token` + Self-Service, 5 `entra-agent-id` + Ebene `agent`. Jede Stufe hat einen eigenen Release-Stand und eigene Migrationen ab 0022. |

## Post-Quanten-Kryptografie (AIGW-148, [21-post-quanten.md](21-post-quanten.md))

Status: **entschieden und umgesetzt** (2026-12-10).

| # | Thema | Entscheidung |
|---|---|---|
| E49 | Post-Quanten-Kryptografie (AIGW-148) | Schlüsselaustausch hybrid `X25519MLKEM768` (RFC 10024, ML-KEM nach FIPS 203) über rustls/aws-lc-rs, Standard `tls.key_exchange: hybrid-preferred` (klassischer Rückfall), wählbar `hybrid-only` (nur TLS 1.3) und `classic`; Startwert mit üblichem Vorrang (Umgebung > YAML > UI-Override > Standard), Steuerebene nur YAML/Umgebung (wie E34). Optional TLS am Listener (`server.*.tls`). Keine eigene Krypto: nur Auswahl und Reihenfolge der rustls-Gruppen. Signaturen (WebPKI, JWT, Sigstore) bleiben klassisch, bis IdPs/CAs/Sigstore ML-DSA anbieten; AES-256-GCM und SHA-256/HMAC bleiben. Sichtbarkeit über Metrik, Log und Admin-UI. Details: [21-post-quanten.md](21-post-quanten.md). |

## OpenTelemetry (AIGW-149, [22-opentelemetry.md](22-opentelemetry.md))

Status: **umgesetzt** (2026-12-10, Entwurf zur Durchsicht).

| # | Thema | Entscheidung |
|---|---|---|
| E50 | GenAI-Semconv, OTLP-Metriken, Inhalte | Ausrichtung an den GenAI-Semantic-Conventions v0.1.0 (eigenes Repository `semantic-conventions-genai`); nur dort definierte Attribute und Metriken, `gen_ai.system` bleibt zusätzlich bis zu einem eigenen Breaking Change. Metriken optional als OTLP (`observe.otlp.metrics`, Standard aus) aus dem Request-Log-Ereignis, kumulativ, Kardinalität je Metrik begrenzt; Prometheus bleibt unverändert. Kontext: `traceparent` + `tracestate`, an MCP-Upstreams zusätzlich in `params._meta` (SEP-414), abschaltbar mit `traces.propagate`. **Inhalte nur per Opt-in** (`observe.otlp.content: off\|masked\|full`, Standard `off`) und je Anfrage höchstens im Rahmen des Payload-Modus (`payloadMode`/`payloadModeMax`) – eine Richtlinie für Request-Log und Telemetrie; Maskierung mit der PII-Engine im Export-Task, nie Binärdaten. `logs.include_payload` bleibt als veralteter Schalter (= `full` nur für Logs). |
| E51 | MCP-Tools im Inventar, Inventar-Entscheidungen auf `/mcp` | `tools/list` des Gateways inventarisiert jedes gelistete Tool als `<server>__<tool>` (Herkunft = Server) im bestehenden Inventar – kein zweites Inventar, gleiche Hashes/Änderungserkennung/Injection-Prüfung/Webhooks; `tools.inventory` schaltet beides. Freigeben/Sperren aus dem Inventar (Label `aigw.io/managed-by: tool-inventory`, ohne `appliesTo`/`when`) gilt auch für `/mcp`, dort nur mit dem vollen Namen (ein gleichnamiges Client-Tool sperrt kein Gateway-Tool). Gesperrte Tools fehlen in `tools/list` (nur Richtlinien ohne `when`; der Laufzustand zählt erst beim Aufruf), `tools/call` lehnt ab – auch ohne Lauf-Kontrolle. `require-approval` bleibt sichtbar (Freigabe je Aufruf). Manuelle Richtlinien behalten ihre Semantik (K: kein stiller Wechsel bestehender YAML-Richtlinien). Live-Ansicht per Polling (5 s, sichtbarer Tab) statt SSE: das Inventar schreibt ohnehin gepuffert alle `tools.flush_interval_ms`. |

## Anbieter-APIs Dezember 2026 (AIGW-165, [06-streaming-und-anbieter.md](06-streaming-und-anbieter.md))

Status: **umgesetzt** (2026-12-14, Entwurf zur Durchsicht).

| # | Thema | Entscheidung |
|---|---|---|
| E53 | Parameterregeln je Modell (AIGW-166/167/173) | Das Gateway passt Anfragen an die dokumentierten Regeln des Zielmodells an, statt den `400` des Anbieters durchzureichen: Claude (Anthropic, Foundry, Bedrock) nach Familie/Version aus dem Modellnamen – Sampling verwerfen, Thinking-Budget → `adaptive` + `effort`, `disabled` je Modell entfernen bzw. `between_tools`, erzwungene Tool-Wahl → `auto`; Gemini nach Modell und API – `thinkingLevel` statt `thinkingBudget` (Gemini API, Gemini 3+), Sampling verwerfen ab 3.6 und für die seit 01.12.2026 umgeleiteten 2.5-Modelle. Nur Prefill wird mit eigenem `400 prefill_not_supported` abgelehnt (nicht verlustfrei umbaubar). Jeder Eingriff ist ein Verlust (`Losses`), abschaltbar je Deployment (`modelRules: off`, `thinkingStyle`, `dropSampling`). Gemini API: Standard `store: false` (Datenschutz; seit 26.10.2026 speichert Google sonst bei neuen Projekten). |
| E54 | Azure OpenAI: Standard bleibt `deployment` + `2024-10-21` (AIGW-171) | Kein stiller Wechsel auf die v1-API: er würde URLs bestehender Deployments ändern, ein Abschaltdatum für `2024-10-21` ist nicht veröffentlicht. `apiStyle: v1` bleibt die Empfehlung für neue Deployments; der Foundry-Scope `https://ai.azure.com/.default` ist zusätzlich für Workload/Managed Identity erlaubt, Standard bleibt `cognitiveservices`. Neu bewerten, sobald Microsoft ein Abschaltdatum nennt. |

## Hinweise an die Anwendung (AIGW-177, [07-beobachtung.md](07-beobachtung.md) §15)

Status: **umgesetzt** (2026-12-14, Entwurf zur Durchsicht).

| # | Thema | Entscheidung |
|---|---|---|
| E56 | Rückmeldung bei Eingriffen ohne Ablehnung | Jeder Eingriff des Gateways, der Anfrage oder Antwort verändert, ohne sie abzulehnen (Tools entfernt bzw. ausgeblendet, `tool_choice` angepasst, Tool-Aufruf unterbunden, Parameter/Felder bei der Übersetzung verworfen, `anthropic-beta` verworfen, Inhalte maskiert/verändert, Antwort neu angefordert, Parameter durch Plugin geändert, Reasoning verborgen), wird als **Hinweis** mit festem Code gemeldet: Header `x-aigw-notice` (je Hinweis ein Wert, `code; count=…; source="…"; items="…"`), bei MCP zusätzlich `_meta.aigw.notices` (Namensraum wie E23), optional `aigw_notices` im JSON-Body (OpenAI-Format, Standard aus). Erfasst über eine Sammelstelle je Anfrage (Task-Local-Bereich) – Anbieter-Adapter melden über die vorhandenen Übersetzungsverluste, ohne geänderte Signaturen; Guardrail-Treffer mit verändernden Aktionen werden abgeleitet. Nie Inhalte, nur Namen und Zähler; Detailstufe `observe.notices.detail` (`full`/`codes`), abschaltbar mit `observe.notices.headers: false` – Request-Log (`request_log.metadata.notices`, keine Migration), Metrik `aigw_notices_total{code}` und Span-Attribut `aigw.notices` bleiben. Bestehende Header (`x-aigw-cache`, `x-aigw-fallback`, `x-aigw-guardrail`) bleiben und werden nicht gedoppelt. Nach dem ersten Byte eines Streams anfallende Hinweise (z. B. Maskierung im Stream) stehen nur im Request-Log. |
