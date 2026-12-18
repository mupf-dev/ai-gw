# SymphonAI – Limits, Budgets und Kostenabrechnung (AIGW-30, AIGW-31, AIGW-67)

Stand: 2026-11-13 · Status: umgesetzt (Entwurf zur Durchsicht)
Grundlage: [01-architektur.md](01-architektur.md) §3 Schritt 4 und §8, [05-zaehler.md](05-zaehler.md),
[10-routing.md](10-routing.md)
Code: `crates/aigw-proxy/src/limits/`, `crates/aigw-billing`, `crates/aigw-store/src/budget.rs`,
`crates/aigw-admin/src/usage.rs`

## 1. Überblick

```
Handler ─► Auth ─► Modellfreigabe ─► Limiter::admit ─────────────► Routing (exec) ─► Upstream
                                     │ Budgets prüfen (harte Grenze)   │ je Versuch: Deployment-
                                     │ alle Limits: 1× reserve          │ Kapazität über counters
                                     └► Admission ──► Recorder ─────────┴──► finish (Ende/Abbruch)
                                                                         │ Kosten = Preis × Usage
                                                                         │ Budgets buchen
                                                                         └ Reservierungen settle
```

- **Eine Einhängestelle** im Handler (`handlers::chat_inner`): nach Schlüsselprüfung und
  Modellfreigabe, vor dem Routing, genau ein Aufruf `st.limits.admit(…)`. Die Plugin-Kette
  (AIGW-36) hängt sich unabhängig davor/danach ein.
- **Abschluss** über den bestehenden Recorder-Pfad: Die `Admission` liegt im `Recorder` und wird
  in `Recorder::finish` abgeschlossen – regulär nach dem letzten Byte oder aus `Drop` beim
  Client-Abbruch. Dort entstehen `RequestRecord.cost` (→ Request-Log und Minuten-Rollups, Spalte
  `cost`), die Budgetbuchung und der Abgleich der Reservierungen.
- **Eine Reservierung je Client-Anfrage:** Retries und Fallbacks (AIGW-25) laufen innerhalb
  dieser Reservierung. Nur die Deployment-Kapazität wird je Versuch gezählt (sie beschreibt die
  Last am Deployment).

| Modul | Inhalt |
|---|---|
| `aigw-proxy/src/limits/mod.rs` | `Limiter` (Zähler-Backend, Budgets, Einstellungen), `admit`, `Admission::complete`, Ablehnungen |
| `aigw-proxy/src/limits/plan.rs` | Limits aus dem Snapshot → `LimitCheck`s, Zählerschlüssel |
| `aigw-proxy/src/limits/headers.rs` | `x-ratelimit-*` bzw. `anthropic-ratelimit-*` |
| `aigw-proxy/src/routing/exec.rs` | Deployment-Kapazität je Versuch über `aigw-counters` |
| `aigw-billing` (neues Crate) | Kosten (`cost`), Kalender-Zeiträume (`calendar`), Budgetstände mit Abgleich (`budget`) |
| `aigw-store/src/budget.rs` | `BudgetLedger` für SQLite/Postgres (`budget_usage`) |
| `aigw-admin/src/usage.rs` | `GET /admin/api/v1/usage/budgets` |

**Warum ein eigenes Crate `aigw-billing`?** Die Budget- und Kostenlogik wird von drei Schichten
gebraucht: vom Proxy (prüfen, buchen), von `aigw-store` (implementiert den Ledger) und von der
Admin-API (Zeiträume für die Übersicht). Als Modul im Proxy müsste die Admin-API vom Proxy
abhängen, als Teil von `aigw-store` hinge der Hot Path an sqlx. `aigw-billing` hängt nur an
`aigw-core` (plus `jiff` für Zeitzonen) und hat weder Datenbank- noch HTTP-Code.

## 2. Konfiguration

Limits und Budgets stehen an den Ressourcen (Admin-API/GitOps, Felder aus AIGW-9):

```yaml
apiVersion: aigw/v1alpha1
kind: Team
metadata: {name: research}
spec:
  organization: acme
  limits:
    - {metric: requests, limit: 600, window: minute}          # RPM
    - {metric: tokens, limit: 2000000, window: day}            # TPD (24 h gleitend)
    - {metric: requests, limit: 100000, window: calendar-month} # je Kalendermonat (F25)
    - {metric: tokens, limit: 200000, window: minute, modelGroup: gpt-4o}   # nur für gpt-4o
  budget:
    amount: "500"            # Abrechnungswährung, Festkomma (9 Nachkommastellen)
    period: month            # day | week | month | total
    warnAtPercent: [50, 80, 100]
    hardLimit: true          # false = nur warnen
    enforcement: strict      # strict (Std.): Kosten vorab reservieren | soft (F106)
---
kind: ModelGroup
metadata: {name: gpt-4o}
spec:
  limits: [{metric: tokens, limit: 1000000, window: minute}]      # global für die Gruppe
---
kind: Price
metadata: {name: gpt-4o-2026-10}
spec:
  provider: openai
  model: gpt-4o
  validFrom: "2026-10-01T00:00:00Z"
  perMillionTokens: {input: "2.50", cachedInput: "1.25", output: "10"}
```

Startkonfiguration:

```yaml
counters:
  backend: local              # local | postgres-sync | redis (05-zaehler.md)
limits:
  default_max_tokens: 4096    # Reservierung ohne max_tokens
  response_headers: true      # Rate-Limit-Header auch bei Erfolg (bei 429 immer)
  tokenizer_dir: /etc/aigw/tokenizers   # tokenizer.json für settings.tokenizer: hf:<datei>
billing:
  timezone: UTC               # IANA-Name, z. B. Europe/Berlin
  budget_sync_ms: 1000        # Abgleich mit budget_usage
  price_suggestions: {}       # Preisvorschläge, §4a
```

## 3. Limits (AIGW-30)

### 3.1 Ebenen, Metriken, Schlüssel

| Ebene | Quelle | Zählerschlüssel |
|---|---|---|
| API-Key | `ApiKey.spec.limits` | `key:<id>:<metrik>[:<gruppe>]` |
| Nutzer (AIGW-183, über alle Keys mit `spec.user`) | `User.spec.limits` | `user:<id>:<metrik>[:<gruppe>]` |
| Team | `Team.spec.limits` | `team:<id>:<metrik>[:<gruppe>]` |
| Organisation | `Organization.spec.limits` | `org:<id>:<metrik>[:<gruppe>]` |
| Modellgruppe (global) | `ModelGroup.spec.limits` | `group:<id>:<metrik>` |
| Deployment (Kapazität, §5) | `Deployment.spec.capacity` | `dep:<id>:requests`, `dep:<id>:tokens` |

- Metriken: `requests` (RPM/RPD), `tokens` (TPM/TPD), `input-tokens`, `output-tokens`; Fenster
  gleitend `second`, `minute`, `hour`, `day` (24 h), `30d` (05 §2; früher intern „Monat“) oder
  **Kalenderzeitraum** `calendar-day`, `calendar-week` (ab Montag), `calendar-month` in der
  Zeitzone `billing.timezone` wie die Budgets (F25): fester Zähler ohne Gleiten, der mit dem
  nächsten Zeitraum bei 0 beginnt. Der Zählerschlüssel trägt Art und Beginn des Zeitraums
  (`key:<id>:tokens@calendar-month:<Beginn-ms>`); `Retry-After` und der Reset der
  Rate-Limit-Header zeigen auf das Ende des Zeitraums. Den laufenden Zeitraum je Art hält der
  `Limiter` zwischengespeichert (Umrechnung nur beim Wechsel). Dasselbe Limit in zwei Fenstern sind
  zwei Zähler.
- `modelGroup` an einem Key-/Team-/Org-Limit: Das Limit gilt nur für Anfragen an diese Gruppe
  (Name oder Alias); im Schlüssel steht der kanonische Name. Ohne Snapshot (`AllowAll`) entfallen
  solche Limits.
- Limits gelten für die **angefragte** Modellgruppe; ein Fallback auf eine andere Gruppe
  (AIGW-25) verbraucht kein zusätzliches Kontingent der Fallback-Gruppe.

### 3.1a Gleichzeitige Anfragen (`concurrency`, S-12)

- `metric: concurrency` begrenzt die **gleichzeitig laufenden** Anfragen je Key, Team,
  Organisation (optional nur für eine Modellgruppe, `modelGroup`) und je Modellgruppe global;
  `window` wird ignoriert. Schlüssel `<ebene>:<id>:concurrency[:<gruppe>]`.
- Ablauf in `Limiter::admit`: zuerst die Plätze (`CounterBackend::acquire_slots`, atomar über
  alle Ebenen), dann Budget und Fenster-Limits. Lehnt danach etwas ab, sind die Plätze sofort
  wieder frei. Die Plätze hält die `Admission`: frei mit dem Abschluss (letztes Byte) bzw. beim
  Fallenlassen (Client-Abbruch, Fehler, Panic) – Retries/Fallbacks laufen im selben Platz.
- Ablehnung `429` im Eingangsformat mit Code `concurrency_limit_exceeded`, `Retry-After: 1`,
  ohne `x-ratelimit-*`-Header.
- Gilt auch für das MCP-Gateway (`tools/call`, `initialize`, Listen/Ressourcen/Prompts).
- Backends (05 §3a): `local` exakt je Instanz; `postgres-sync` **je Instanz** (Hinweis
  `concurrency-per-instance` in `GET /usage/limit-warnings` und im Start-Log); `redis` exakt im
  Cluster mit Lease-Ablauf `counters.concurrency_lease_secs` (Standard 30 s).

### 3.2 Reservierung und Abgleich

- Reserviert wird mit **einem** `CounterBackend::reserve` über alle Ebenen: alle oder keines
  (bei Redis atomar in einem Lua-Skript, sonst unter Slot-Sperren, 05 §3).
- Menge je Metrik: `requests` = 1 (nie korrigiert), `tokens` = geschätzte Eingabe +
  `max_tokens`, `input-tokens` = geschätzte Eingabe, `output-tokens` = `max_tokens`.
  Ohne `max_tokens` gilt `limits.default_max_tokens` (Standard 4096). Die Eingabe zählt der
  Tokenizer der Modellgruppe (§9, F46): Texte, Tool-Aufrufe/-Ergebnisse, Reasoning, Namen,
  Tool-Definitionen und Antwort-Schema (als JSON), je Nachricht 3 Tokens, 3 Tokens
  Antworteinleitung, je Bild 765 (`detail: low`: 85).
- **Abgleich** (`settle`) mit der tatsächlichen Usage am Ende der Anfrage, je Metrik mit dem
  passenden Wert (Summe, Eingabe, Ausgabe). Dafür wird die eine Reservierung mit
  `Reservation::split_off` (neu in `aigw-counters`) nach Metrik geteilt. Der Abgleich läuft
  als Tokio-Task, damit `finish` (auch aus `Drop`) nie wartet.
- **Client-Abbruch im Stream:** Der Recorder schätzt die Usage aus dem bis dahin gestreamten
  Text (`usage_estimated = true`); damit wird abgeglichen. **Fehler vor dem Upstream** bzw.
  ohne Antwort: Tokens werden auf 0 korrigiert, die Anfrage zählt für `requests`.
- Ist die Menge größer als das Limit (z. B. `max_tokens` über dem TPM-Limit), wird ohne
  `Retry-After` abgelehnt (Hinweis „max_tokens verringern“) – Warten hilft nicht.

### 3.3 Ablehnung und Header

Status `429`, Fehler im Eingangsformat (`rate_limit_exceeded` bzw. Anthropic
`rate_limit_error`), `Retry-After` in ganzen Sekunden (aufgerundet).

| OpenAI (`/v1/chat/completions`) | Anthropic (`/v1/messages`) |
|---|---|
| `x-ratelimit-limit-requests` / `-tokens` | `anthropic-ratelimit-requests-limit`, `-tokens-limit`, `-input-tokens-limit`, `-output-tokens-limit` |
| `x-ratelimit-remaining-requests` / `-tokens` | `anthropic-ratelimit-…-remaining` |
| `x-ratelimit-reset-requests` / `-tokens` (Dauer, z. B. `6m0s`, `1.5s`, `250ms`) | `anthropic-ratelimit-…-reset` (RFC 3339) |

- Je Metrik meldet der Header das **knappste** Limit (kleinster Rest) über alle Ebenen; OpenAI
  kennt nur `tokens`, dort steht das knappste aus `tokens`/`input-tokens`/`output-tokens`.
- Bei Erfolg: Stand **nach** der Reservierung (abschaltbar mit `limits.response_headers`).
  Bei Ablehnung: nur die abgelehnte Metrik (die übrigen wurden nicht geprüft/gebucht); Reset =
  Wartezeit.
- Gibt es kein Limit, fehlen die Header.

## 4. Kosten (AIGW-31)

- Preis: `Snapshot::price_at(provider, providerModel, Anfragezeitpunkt)` – jüngster Preis mit
  `validFrom ≤ Start der Anfrage`, anbieterspezifisch vor generisch. Ein Preiswechsel wirkt
  damit ab seinem Zeitpunkt, laufende Anfragen behalten den alten Preis.
- Formel (IR-Usage zählt inklusive, 03 §2):

  | Token-Art | Menge | Preis (fehlt → Ersatz) |
  |---|---|---|
  | Eingabe | `input − cache_read − cache_write` | `input` (→ 0) |
  | Cache lesen | `cache_read` | `cachedInput` (→ `input`) |
  | Cache schreiben | `cache_write` | `cacheWrite` (→ `input`) |
  | Ausgabe | `output − reasoning` | `output` (→ 0) |
  | Reasoning | `reasoning` | `reasoning` (→ `output`) |

  plus `perRequest`. Exakt in `i128` gerechnet (Nano-Einheiten × Tokens), erst die Summe wird
  auf ganze Nano-Einheiten abgerundet. Audio-/Bildpreise werden noch nicht angewendet.
- Ergebnis in `RequestRecord.cost` → `request_log.cost`, `usage_rollup.cost` (bestehender Pfad
  AIGW-43). `None` (= 0 in den Rollups), wenn kein Preis hinterlegt ist oder die Anfrage ohne
  Verbrauch scheiterte.
- Gerechnet wird mit dem zuletzt verwendeten Deployment (nach Retries/Fallbacks das, dessen
  Antwort der Client bekam) und der gemeldeten bzw. geschätzten Usage.
- **Aufschlüsselung (AIGW-117):** `aigw_billing::cost_with_breakdown` liefert zusätzlich die
  Kosten je Token-Art (Eingabe, Cache lesen, Cache schreiben, Ausgabe inkl. Reasoning) und die
  Ersparnis durch Prompt-Caching (`cache_read × (input − cachedInput)`) in
  `RequestRecord.cost_breakdown` → Rollups (Migration 0013). Auswertung, Budget-Prognose und
  Chargeback-Export: [07-beobachtung.md](07-beobachtung.md) §14.

## 4a. Preisvorschläge (AIGW-85)

Preise (`Price`) werden weiterhin als Ressource gepflegt; das Gateway schlägt sie nur vor.
Deployments ohne Preis werden mit Kosten 0 gebucht – die Preise-Seite und
`GET /admin/api/v1/price-suggestions` weisen darauf hin.

**Quellen** (Crate `aigw-billing`, Modul `suggest`):

1. **Azure Retail Prices API** (`https://prices.azure.com/api/retail/prices`, öffentlich, ohne
   Anmeldung) für Deployments mit `provider: azure-openai` oder Azure-Endpunkt
   (`*.openai.azure.com`, `*.services.ai.azure.com`, `*.cognitiveservices.azure.com`,
   `*.models.ai.azure.com` …). Abfrage je Region mit `currencyCode=USD` (das Gateway rechnet in
   USD, E-Entscheidung) und `$filter=serviceName eq 'Foundry Models' and armRegionName eq '<region>'
   and type eq 'Consumption'`, Folgeseiten über `NextPageLink` nur auf demselben Host.
   Zwischenspeicher je Region (`cache_ttl_secs`, Standard 24 h); bei Fehlern bleiben ältere
   Daten in Gebrauch, neuer Versuch frühestens nach 60 s. Abruf über `aigw-outbound` mit den
   SSRF-Regeln aus `admin.*`; der Host aus `azure.api_url` ist fest ausgenommen
   (Startkonfiguration des Betreibers, nie aus der Admin-API).
2. **Preiskatalog** `crates/aigw-billing/catalog/prices.yaml` (eigene, gepflegte Datei;
   OpenAI, Anthropic, Mistral, Gemini unter `vertex`) für direkte Anbieter – und als Ersatz,
   wenn Azure nichts liefert (Azure OpenAI → OpenAI-Listenpreis, als „Näherung“ markiert;
   Claude in Foundry wird ohnehin zu Anthropic-Listenpreisen abgerechnet und steht nicht in der
   Retail-API). Optional ersetzt eine Datei per URL den Katalog (`catalog.url`, Format `aigw`
   oder `litellm`, Standard aus). Pflege: `scripts/price-catalog-check.py` zeigt Abweichungen
   gegenüber LiteLLM.

**Zuordnung Deployment → Meter** über `settings.pricing` (alle Felder optional, geprüft in
`aigw_core::validate::deployment_settings`):

| Feld | Bedeutung |
|---|---|
| `source` | `auto` (Standard: Azure bei Azure-Deployments, sonst Katalog), `azure` (nur Azure, kein Ersatz), `catalog`, `none` |
| `region` | Azure-Region (`swedencentral`); sonst aus dem Endpunkt (`<region>.api.cognitive.microsoft.com`, `<name>.<region>.models.ai.azure.com`), sonst `azure.default_region` |
| `deploymentType` | `global` (GlobalStandard), `data-zone` (DataZone Standard), `regional` (Standard); Standard `azure.default_deployment_type` |
| `model` | Basismodell, wenn `providerModel` ein Azure-Deployment-Name ist (`gpt-5.4-mini`, mit Version `gpt-4o-2024-08-06`) |
| `meter` | Modellteil des `skuName`, falls die Heuristik nicht greift (`Llama 4 Maverick 17B`) |

Die `skuName`-Werte der Retail-API sind abgekürzt (`5.4 mini cd Inp Gl`,
`gpt-4o-mini-0718-Outp-regnl`, `o4-mini 0416 Batch Inp Data Zone`). Die Heuristik zerlegt sie in
Modell-Tokens, Bereitstellungsart und Token-Art (`Inp` → `input`, `cd`/`cached` → `cachedInput`,
`Cd Wr` → `cacheWrite`, `Outp`/`Opt` → `output`) und übergeht Batch, Priority Processing,
Fine-Tuning, Realtime/Audio und Long Context. `1K`-Meter werden auf 1 Mio. Tokens umgerechnet
(exakt, ohne Gleitkomma). Ohne Version im Modellnamen gilt die jüngste Version (Hinweis mit den
übrigen Versionen).

**Vergleich und Übernahme.** Der Vorschlag wird mit dem aktuell gültigen Preis verglichen (wie
`price_at`: Anbieter + `providerModel`, spezifisch vor generisch). Status: `missing` (kein
Preis), `unchanged`, `differs`, `conflict` (Deployments mit gleichem Preisschlüssel, aber
unterschiedlicher Region/Bereitstellungsart – Preise gelten je Anbieter und `providerModel`,
deshalb nur einen übernehmen), `no-suggestion`. `POST …/price-suggestions:accept` legt neue
Preisversionen an (`validFrom` = jetzt oder später, nie rückwirkend; Audit je Preis wie
`POST /prices`) mit den Labels `aigw.io/price-source`, `aigw.io/price-region`,
`aigw.io/price-deployment-type`, `aigw.io/price-deployment`. **Manuelle Preise** (ohne Label
`aigw.io/price-source`) haben Vorrang: abweichende werden nur mit `overrideManual: true`
ersetzt, die UI fragt dafür ausdrücklich nach.

**Periodischer Abgleich** (`check_interval_secs`, Standard 0 = aus): Warnung im Log für neu
abweichende oder fehlende Preise, Ergebnis als `lastCheck` in der Antwort.

## 5. Deployment-Kapazität für das Routing

`capacity.rpm`/`capacity.tpm` eines Deployments zählen jetzt über dasselbe `aigw-counters`-Backend
wie die Limits (bisher lokale Minutenfenster in `routing/state.rs`):

- Beim Start **jedes Versuchs** reserviert `exec` `dep:<id>:requests` (1) und
  `dep:<id>:tokens` (geschätzte Eingabe + `max_tokens`) im Minutenfenster. Am Ende des Versuchs
  wird die Token-Reservierung auf die gemeldete Usage korrigiert (Fehler/Abbruch ohne Usage: 0).
- Lehnt der Zähler ab, merkt sich `DeploymentState` die Wartezeit (`capacity_until_ms`, nur
  Atomics) – solange überspringt die Auswahl das Deployment ohne Zählerzugriff (nächste
  Prioritätsgruppe; alle gesperrt → `503 no_deployment_available` mit `Retry-After`). Passt nur
  diese eine Anfrage nicht mehr in die Tokens der Minute, wird das Deployment nur für sie
  ausgelassen.
- Mit `postgres-sync`/`redis` gilt die Kapazität damit für alle Instanzen gemeinsam (vorher je
  Instanz). Ohne konfigurierte Kapazität gibt es keinen Zählerzugriff.
- Änderung gegenüber 10 §3: TPM wird nun vorab mit der Schätzung reserviert statt erst am Ende
  gezählt; das schützt PTU-Deployments besser vor Überbuchung.

## 6. Budgets (AIGW-31)

### 6.1 Zeiträume

`day`, `week` (ab Montag), `month` als Kalenderzeiträume in `billing.timezone` (IANA, Standard
UTC; Sommerzeit über die eingebettete tzdb von `jiff`, ein Tag kann 23/25 h haben); `total` ohne
Ende. Der Beginn des Zeitraums (ms seit Epoche) ist Teil des Schlüssels in `budget_usage` –
neue Zeiträume beginnen damit automatisch bei 0. Gebucht wird in den Zeitraum des
Anfragestarts.

### 6.2 Prüfung, Buchung, Warnungen

- **Vor dem Upstream-Aufruf** prüft `admit` die Budgets von Key, Team und Organisation mit
  `hardLimit: true`: Ist der bekannte Verbrauch ≥ Betrag, folgt `429` mit Code
  `budget_exceeded` (Format des Eingangs) und `Retry-After` bis zum Beginn des nächsten
  Zeitraums (bei `total` ohne `Retry-After`).
- **Nach der Anfrage** bucht `Admission::complete` die Kosten auf alle Budgets des Keys
  (auch ohne harte Grenze).
- **Warnschwellen** (`warnAtPercent`) und das Erreichen des Betrags lösen je Zeitraum, Schwelle
  und Instanz einmal ein `BudgetEvent` aus. Empfänger ist ein `BudgetEventSink`; Standard ist
  das Log (`warn`, Felder level/target/period/percent/used/amount). Mit `events.webhooks`
  gehen die Ereignisse zusätzlich als Webhook hinaus (§6.5, AIGW-61).
- **Reservierung (F106, AIGW-71):** Bei `enforcement: strict` (Standard) reserviert `admit` die
  geschätzten Kosten = (Prompt-Schätzung + `max_tokens` bzw. `limits.default_max_tokens`) ×
  Preis des **teuersten** aktiven Deployments der Gruppe. Abgelehnt (`429 budget_exceeded`) wird,
  wenn Verbrauch ≥ Betrag (`Retry-After` bis Zeitraumende), Verbrauch + Schätzung > Betrag
  („max_tokens verringern“, Zeitraumende) oder Verbrauch + laufende Reservierungen + Schätzung >
  Betrag (`Retry-After: 1`). Im Abschluss wird die Reservierung gegen die tatsächlichen Kosten
  getauscht (`Budgets::settle`, je Budgetstand atomar unter derselben Sperre – sonst könnte ein
  paralleles `reserve` zwischen Freigabe und Buchung überbuchen); Fehler ohne Verbrauch geben sie frei. Ohne Preis wird nichts
  reserviert (nur geprüft). `soft` verhält sich wie vor F106 (Ablehnung erst bei erreichtem
  Verbrauch, gleichzeitige Anfragen können überziehen).
- **Genauigkeit strict:** je Instanz keine Überschreitung, solange die tatsächlichen Kosten die
  Schätzung nicht übersteigen (Schätzung zu niedrig, z. B. Ausgabe > `default_max_tokens` ohne
  `max_tokens`: Überschreitung um die Differenz). Mit `counters.backend: redis` hält ein
  Lua-Skript Verbrauch + Reservierungen aller Instanzen je Budgetstand
  (`aigw:b:{aigw-budget}:<ebene>:<ziel>:<zeitraum>:<beginn>`, Startwert aus dem Ledger, Ablauf
  Zeitraumende + 1 Tag) → im Cluster exakt. Sonst (local, postgres-sync) gleichen sich Instanzen
  im Takt `billing.budget_sync_ms` ab: Überschreitung höchstens um die Kosten, die andere
  Instanzen innerhalb eines Abgleich-Zyklus buchen (fremdes Schreiben + eigenes Rücklesen, also
  ≤ 2 × `budget_sync_ms`; Test `strict_without_shared_overshoot_bounded_by_sync_period`). Redis-Ausfall: lokal weiter (`warn`).
- Bisheriges Verhalten (nur `soft`): Gleichzeitig laufende Anfragen
  können ein Budget um ihre Kosten überschreiten (wie bei LiteLLM). Siehe offene Fragen.

### 6.3 Persistenz und Genauigkeit

- Stand im RAM je (Ebene, Ziel, Zeitraum, Beginn): `synced` (Summe aller Instanzen laut letztem
  Abgleich) + `in_flight` + `pending` (eigene, noch nicht geschriebene Deltas).
- **Abgleich** alle `billing.budget_sync_ms` (Standard 1 s) in einer Transaktion: Deltas
  additiv schreiben (`INSERT … ON CONFLICT DO UPDATE SET amount = budget_usage.amount +
  excluded.amount`, SQLite und Postgres, kein Read-Modify-Write zwischen Instanzen), danach die
  Summen aller geführten Budgets zurücklesen. Beim Herunterfahren wird ein letztes Mal
  geschrieben.
- **Erster Zugriff** auf ein Budget je Zeitraum und Instanz liest den Stand einmal aus der
  Datenbank (Zeitlimit 2 s), damit ein Neustart oder eine neue Instanz nicht bei 0 beginnt.
- **Genauigkeit** wie `postgres-sync` (05 §3.2): je Instanz exakt, im Cluster sieht jede
  Instanz fremden Verbrauch mit bis zu einem Abgleichintervall Verzögerung. Im ungünstigsten
  Fall überschreiten n Instanzen ein Budget innerhalb eines Intervalls um die Kosten der in
  dieser Zeit beendeten Anfragen. Für Budgets (Beträge je Tag/Monat) ist das unkritisch.
- **Ausfall der Datenbank:** lokal weiterzählen (`warn` einmal, danach `debug`), Deltas bleiben
  vorgemerkt und werden beim nächsten erfolgreichen Abgleich nachgeholt (`info`).
- `budget_usage` (Migration 0001) bleibt unverändert, **keine Migration 0004 nötig**.
  `Store::prune_budget_usage(before)` löscht alte Zeiträume (Aufruf durch die Aufbewahrung folgt).

### 6.5 Ereignis-Webhooks (AIGW-61)

Budget-Ereignisse gehen über `aigw_billing::WebhookEvents` (ein `BudgetEventSink`, der
zusätzlich loggt) an den gemeinsamen Ereignis-Zusteller `aigw_webhook::EventDispatcher`. Er ist
für weitere Ereignistypen vorbereitet (`Event {id, kind, data, dedup}`).

```yaml
events:
  queue_capacity: 1024      # Puffer; voll → Ereignis verworfen (Zähler dropped, warn)
  concurrency: 8            # gleichzeitige Zustellungen
  retry_initial_ms: 1000    # Backoff: verdoppelt, Zufallsanteil 50–100 %, Retry-After beachtet
  retry_max_ms: 60000
  dedup: true               # im Cluster nur einmal (Tabelle event_dedup)
  webhooks:
    - name: finance
      url: https://hooks.example.org/aigw      # SSRF-Regeln wie Deployments (admin.allow_*)
      events: [budget.warning, budget.exhausted] # auch budget.* oder *; leer = alle
      secret: {credential: hooks}                # oder {env: NAME} / {file: /pfad}
      timeout_ms: 5000
      max_attempts: 6
```

**Typen und Nutzdaten:** `budget.warning` (`data.percent`) und `budget.exhausted`. Body:

```json
{"id": "<uuidv7>", "type": "budget.warning", "occurredAt": "2026-11-13T10:00:00Z",
 "data": {"level": "team", "targetId": "<id>", "period": "month",
          "periodStartMs": 1793491200000, "periodEndMs": 1796083200000,
          "percent": 80, "amount": "100", "used": "80.5", "hardLimit": true,
          "targetName": "platform", "organization": "acme"}}
```

**Namen (F154):** `targetName` (Organisation, Team bzw. Key) sowie bei Teams `organization` und
bei Keys `team`/`organization` kommen aus dem aktuellen Snapshot; fehlt das Ziel dort (gerade
gelöscht), fehlen die Felder.

**Preise weiterer Endpunkte (AIGW-21-Folge):** `perImage` × erzeugte Bilder,
`perAudioMinute` × Audio-Dauer der Transkription (anteilig je Millisekunde),
`perMillionCharacters` × Zeichen einer Sprachausgabe – zusätzlich zu Token-Preisen und
`perRequest`.

Header: `x-aigw-event-type`, `x-aigw-delivery` (= Ereignis-ID, gleich über Wiederholungen →
Idempotenz beim Empfänger), `x-aigw-attempt`, `x-aigw-signature` (HMAC-SHA256 wie beim Plugin,
siehe [12-plugins.md](12-plugins.md) §5 `webhook`).

**Zustellung:** asynchron (der Hot Path ruft nur `try_send`), 2xx = zugestellt.
Zeitüberschreitung, Verbindungsfehler, 408/425/429/5xx werden wiederholt; nach `max_attempts`
bzw. bei anderen 4xx zählt `aigw_event_webhook_dead_letter_total` (Log `error` mit
Ereignis-ID). Ereignisse werden **nicht** persistiert: Puffer und laufende Wiederholungen gehen
bei einem Absturz verloren; beim geordneten Herunterfahren wird bis zu 5 s weiter zugestellt.
Zähler unter `/metrics`: `aigw_event_webhook_{enqueued,delivered,retries,dead_letter,dropped,
deduplicated,dedup_errors}_total`.

**Deduplizierung im Cluster:** Jede Instanz meldet eine Schwelle je Zeitraum einmal (RAM), nach
einem Neustart oder auf mehreren Instanzen also mehrfach. Deshalb beansprucht die Instanz vor
dem Senden den Schlüssel `budget:<ebene>:<ziel-id>:<zeitraum>:<beginn-ms>:<warning-<p>|exhausted>`
in `event_dedup` (Migration 0006, `INSERT … ON CONFLICT DO NOTHING`, SQLite und Postgres). Nur
die Instanz, deren Zeile angelegt wurde, sendet; die anderen zählen `deduplicated`. Gültig bis
Ende des Zeitraums + 1 Tag (`total`: 100 Jahre); abgelaufene Zeilen löscht der nächste Anspruch.
Ist die Datenbank nicht erreichbar, wird trotzdem gesendet (lieber doppelt als gar nicht,
`dedup_errors`). Grenze: Stirbt die beanspruchende Instanz vor der Zustellung, fällt das
Ereignis aus (höchstens einmal statt mindestens einmal – siehe offene Fragen in AIGW-61).

### 6.4 Admin-Lesezugriff

`GET /admin/api/v1/usage/budgets[?level=organization|team|api-key|deployment|user]` (Berechtigung `Read`;
Nutzerbudgets nur mit globaler Leserolle wie die Nutzerliste, AIGW-189):
alle Budgets (Organisationen, Teams, aktive Keys, Deployments, Nutzer) mit laufendem Zeitraum (RFC 3339), Betrag,
Verbrauch, Rest, Prozent, Schwellen, `hardLimit`, `exhausted` sowie die Zeitzone. Quelle ist
`budget_usage` (hinkt bis zu einem Abgleichintervall hinterher).

```json
{"timezone": "UTC", "at": "2026-11-13T10:00:00Z", "items": [
  {"level": "team", "targetId": "0193…", "targetName": "research", "period": "month",
   "periodStart": "2026-11-01T00:00:00Z", "periodEnd": "2026-12-01T00:00:00Z",
   "amount": "500", "used": "123.45", "remaining": "376.55", "percent": 24,
   "warnAtPercent": [50, 80, 100], "hardLimit": true, "exhausted": false}]}
```

### 6.6 Budget je Deployment (AIGW-126)

`Deployment.spec.budget` (`amount`, `period`, `warnAtPercent`, `switchAtPercent`,
`enforcement`) nutzt dieselben Budgetstände (`Budgets`, `budget_usage`, Redis-Reservierung)
mit der Ebene `deployment` (Ziel = Deployment-ID). Anders als Key/Team/Organisation **lehnt es
keine Anfrage ab**, sondern wirkt im Routing ([10-routing.md](10-routing.md) §3):

- **Auswahl:** Verbrauch ≥ `switchAtPercent` × Betrag → Deployment übersprungen.
- **Versuch:** `strict` reserviert die geschätzten Kosten (geschätzte Eingabe-Tokens +
  `max_tokens` × Preis des Deployments) gegen Betrag × `switchAtPercent`; reicht der Rest
  nicht, nimmt das Routing das nächste Deployment. `soft` prüft nur den Verbrauch.
- **Abrechnung:** nach der Antwort in `Admission::complete` mit den Kosten aus der Preisliste
  (nur die Hauptanfrage, auf das Deployment, das geantwortet hat; fehlgeschlagene Versuche
  kosten nichts); die Reservierung wird dabei getauscht.
- **Alle erschöpft:** `429 deployment_budget_exhausted` (Klasse `quota`).
- **Ereignisse/Webhook:** `budget.warning`/`budget.exhausted` mit `level: deployment`
  (Schwellen relativ zum vollen Betrag).
- **Nachladen:** Betrag erhöhen; erreichte Schwellen werden dabei neu bewertet (sie melden
  beim nächsten Erreichen wieder). Ein Zurücksetzen des Verbrauchs gibt es nicht.
- **Speicher:** Spalte `deployment.budget` (Migration 0015, JSON/JSONB); `budget_usage`
  unverändert.
- **Lesen:** `GET /usage/budgets?level=deployment` (zusätzlich `modelGroup`,
  `switchAtPercent`; Leserecht auf den Katalog), Prognose über `/costs/budgets`.
- **Metriken:** `aigw_deployment_budget_used`, `…_amount`, `…_used_ratio`.

### 6.7 Budget, Limits und Modelle je Nutzer (AIGW-183)

`User.spec` trägt seit Migration 0028 `budget`, `limits`, `allowedModels`, `metadata` und
`teams` (Mitgliedschaft). Sie gelten für **alle** Keys, deren `spec.user` auf den Nutzer zeigt –
zusätzlich zu Key, Team und Organisation. Seit AIGW-191 (Entscheidung AIGW-190) gilt das für den
**wirksamen Nutzer**: Meldet sich ein Workload mit einem delegierten Token an (`idtyp=user` bzw.
Agent im Auftrag eines Nutzers) und ist dieser Nutzer angelegt (`oidcIssuer`/`oidcSubject`),
zählen Budget, Limits und Modellfreigabe dieses Nutzers statt des Key-Besitzers (geteilte Hub-
oder Agenten-Keys). Ohne Zuordnung bleibt es beim Besitzer des Keys:

- **Budget:** Ebene `user` (`budget_usage.level = 'user'`, Ziel = Nutzer-ID), Prüfung, Reservierung
  (`strict`/`soft`), Buchung, Warnungen und Webhooks wie bei den anderen Ebenen; Reihenfolge der
  Prüfung Key → Nutzer → Team → Organisation. Ablehnung `429 budget_exceeded`
  („Budget erschöpft (Nutzer, month) …“).
- **Limits:** Zählerebene `user` (§3.1), auch `concurrency`.
- **Modelle:** `KeyCtx::allows_model` verlangt, dass Key-, Team- **und** Nutzerliste passen
  (leer = alle).
- **Snapshot:** Der Key-Kontext trägt den Nutzer (`KeyCtx.user`); ändert sich ein Nutzer, bindet
  der inkrementelle Snapshot (`apply_patch`) die Kontexte seiner Keys neu.
- **Pflege:** Admin-API (`/admin/api/v1/users`), GitOps (`kind: User`) und die LiteLLM-kompatible
  Admin-API (`/user/new`, `/user/update`, siehe [08-admin-api.md](08-admin-api.md) §LiteLLM).
  Die Grenzprüfung Key ≤ Team ≤ Organisation (§6a) bezieht den Nutzer nicht ein.

## 6a. Grenzen Key ≤ Team ≤ Organisation (AIGW-67)

Code: `aigw_core::validate::bounds` (Regeln, gemeinsam für Admin-API und GitOps),
`crates/aigw-admin/src/bounds.rs` (Rollen, `force`, `cascade`), `aigw-store`
(`WriteExtras`: Kürzungen und Audit in derselben Transaktion), GitOps `plan.rs`
(`check_bounds` in `check_rules`).

### 6a.1 Regeln

| Was | Regel |
|---|---|
| Limits | Ein Limit von Key bzw. Team darf ein **vergleichbares** Limit von Team bzw. Organisation nicht überschreiten. Vergleichbar: gleiche Metrik, gleiches Fenster (`concurrency`: ohne Fenster) und das obere Limit gilt für die Modellgruppe des unteren (gleiche Gruppe – Aliasse werden aufgelöst – oder oben ohne Gruppe). Geprüft wird gegen **alle** Ebenen darüber (ein Key auch direkt gegen die Organisation), gemeldet das engste Limit. |
| Fenster | Verschiedene Fenster werden **nicht** umgerechnet (Key `tokens/hour` gegen Team `tokens/minute` ist kein Verstoß). |
| Gruppenlimits | Oben gruppenbezogen, unten ohne Gruppe → nicht vergleichbar (das untere gilt für mehr Anfragen). Oben ohne Gruppe, unten gruppenbezogen → vergleichbar. |
| Budgets | Nur bei **gleichem Zeitraum** (`day`, `week`, `month`, `total`): Betrag unten ≤ Betrag oben. Keine Umrechnung (Monat ≠ 4 × Woche). Es gibt eine Abrechnungswährung, Beträge sind direkt vergleichbar. `hardLimit`/Warnschwellen werden nicht verglichen. |
| Modelle | Schränkt das Team `allowedModels` ein, muss jede Freigabe des Keys darin liegen (Name oder Alias, kanonisch verglichen). Leere Liste am Key = „alles, was das Team erlaubt“ → immer zulässig. |
| Fehlt etwas | Ohne vergleichbares Limit/Budget oben gibt es keine Grenze; ohne Limit unten gilt zur Laufzeit ohnehin das obere. Keys ohne Team haben keine Grenzen. |

### 6a.2 Admin-API

| Fall | Ergebnis |
|---|---|
| Geschriebenes Objekt (Key, Team) verstößt selbst | `422 validation-failed`, `detail` mit allen Verstößen, `violations[]` (`level`, `name`, `field`, `message`) |
| Team/Organisation wird gesenkt, bestehende Keys/Teams lägen darüber | `409 conflict` mit `violations[]` je betroffenem Objekt |
| … mit `?cascade=clamp` | Betroffene Teams/Keys werden in **derselben Transaktion** auf die neue Grenze gesetzt (Limit = Grenze, Budget = Grenze, nicht erlaubte Modelle entfernt); Audit `clamp` je Objekt (`before`/`after`) |
| … Key verlöre alle Modellfreigaben | auch mit `clamp` `409` (eine leere Liste hieße „alle“ – das wäre eine Erweiterung) |
| `?force=true` | nur **globaler** `admin` (sonst `403`, auch für `admin` einer Organisation); lässt eigene Verstöße und betroffene Objekte zu; zusätzlicher Audit-Eintrag `force` am Objekt mit `{force, violations, affected}` |

- Gilt für `team-admin`, `org-admin`, eingeschränkte `admin` und den globalen `admin` gleich
  (hart); nur `force` unterscheidet.
- Parameter: `POST/PUT /teams…`, `/organizations…` mit `?force=` und `?cascade=reject|clamp`;
  `POST/PUT /api-keys…` mit `?force=` (unbekannte Parameter → `400`).
- **Nur neue Verstöße blockieren:** Betroffene Objekte werden nur gemeldet, wenn der Verstoß
  durch die Änderung entsteht (Prüfung zusätzlich gegen die bisherigen Grenzen). Ältere
  Verstöße (vor AIGW-67 entstanden oder per `force`) blockieren andere Änderungen nicht;
  `clamp` bereinigt sie mit. Das geschriebene Objekt selbst muss immer passen.
- Rotation übernimmt die Spezifikation unverändert (keine neue Prüfung); Sperren/Entsperren
  prüft nicht.

```json
PUT /admin/api/v1/teams/platform   → 409
{"type": "urn:aigw:problem:conflict", "code": "conflict", "status": 409,
 "detail": "1 bestehende(s) Objekt(e) lägen über den neuen Grenzen – anpassen oder ?cascade=clamp verwenden: Key \"ci\": limits[0]: tokens/minute = 5000 überschreitet das Limit von Team \"platform\" (4000)",
 "violations": [{"level": "api-key", "name": "ci", "field": "limits[0]",
                 "message": "tokens/minute = 5000 überschreitet das Limit von Team \"platform\" (4000)"}]}
```

### 6a.3 GitOps

Dieselben Regeln in `check_rules` (Plan, Trockenlauf und Anwenden); alle Verstöße gesammelt
als `Issue`s. Geprüft wird jedes Team/jeder Key, bei dem das Objekt selbst oder eine Ebene
darüber im Manifest steht:

- Objekt im Manifest: Verstoß an seinem Dokument (`limits[0]: …`).
- Bestehendes Objekt außerhalb des Manifests (z. B. Keys bei `--api-keys ignore` oder ohne
  `--prune`): Verstoß am Dokument der geänderten Ebene (`bestehend: Key "ci": …`), aber nur,
  wenn er durch das Manifest neu entsteht.
- Kein `force`, kein `cascade` – das Manifest muss stimmig sein (Keys im Manifest anpassen).

## 7. Messwerte

Release-Build auf der Buildbox (AMD EPYC, geteilt), `cargo test --release -p aigw-proxy --lib
limits::tests::overhead -- --ignored --nocapture`: `admit` + `complete` je Anfrage über `local`,
Current-Thread-Laufzeit, 200 000 Anfragen, ohne Budgets/Preis.

| Fall | je Anfrage |
|---|---|
| ohne Limits (Key ohne Limits) | 0,14 µs |
| 5 Limits auf 4 Ebenen (Key RPM + TPM, Team TPM, Org RPD, Gruppe TPM) | 2,6 µs |

Ziel < 5 µs eingehalten. Den Großteil machen die Zählerschlüssel (Formatierung je Anfrage), die
Slot-Sperren der Engine (05 §6: 0,63 µs) und der Abgleich-Task aus. Budgets kosten im Hot Path
zusätzlich je Budget einen Map-Zugriff und eine Mutex-Sperre (keine I/O).

## 8. Tests

- `aigw-billing`: Kosten (alle Token-Arten, Ersatzpreise, Rundung, Preiswechsel über
  `price_at`), Kalender (UTC, Woche ab Montag, Monatswechsel, Europe/Berlin mit Sommerzeit),
  Budgets (harte Grenze, Warnschwellen einmalig, zwei Instanzen mit gemeinsamem Ledger, neue
  Instanz liest Stand, Ledger-Ausfall mit Nachholen, Bereinigung abgelaufener Zeiträume).
- `aigw-store/tests/budget.rs`: Ledger gegen SQLite und Postgres (additiv, Rücklesen, > 100
  Schlüssel, zwei `Budgets`-Instanzen auf einer Datenbank, Bereinigung).
- `aigw-counters`: `Reservation::split_off`.
- `aigw-proxy` (Unit): Planung (Sortierung, Gruppenbezug über Alias, `concurrency` getrennt
  geplant), `concurrency` (Freigabe bei `complete`/Drop/Abbruch, Ablehnung, parallele Tasks),
  Atomarität über Ebenen, Abgleich je Metrik, zu große Anfrage ohne `Retry-After`, Header.
- `aigw-proxy/tests/limits.rs` (HTTP): `requests` auf jeder Ebene (Key, Team, Org, Gruppe) mit
  429, `Retry-After` und Headern; Atomarität (Team lehnt ab → Key unverändert); Token-Abgleich je
  Metrik; Anthropic-Header und -Fehlerformat; Stream-Abbruch → Abgleich mit geschätzter Usage;
  Retries mit einer Reservierung je Client-Anfrage und Kapazität je Versuch; Kapazität zwischen
  zwei Instanzen über ein Backend; Kosten mit altem/aktuellem/künftigem Preis, Budget mit
  Warnschwelle, Erschöpfung und `budget_exceeded`; Kosten bei Streams; zwei Instanzen mit
  gemeinsamem Limit über Redis (`AIGW_TEST_REDIS_URL`) und `postgres-sync`
  (`AIGW_TEST_POSTGRES_URL`).

## 8a. Token-Zählung (F46, AIGW-71)

Crate `aigw-tokenizer` (Eigenentwicklung, keine fremde Tokenizer-Bibliothek):

| Tokenizer | Umfang | Genauigkeit |
|---|---|---|
| `o200k_base`, `cl100k_base` | BPE wie tiktoken; Rangtabellen = die von OpenAI veröffentlichten `*.tiktoken`, **nicht enthalten**, zur Laufzeit geladen und SHA-256-geprüft (siehe unten, AIGW-92); Pre-Tokenizer als Zustandsautomat | exakt: Token-IDs identisch mit tiktoken 0.14 (436 Fixture-Texte inkl. 400 Zufallstexte) |
| `hf:<datei>` | `tokenizer.json` (BPE mit Merges/byte_fallback/ignore_merges, Unigram; Normalizer Prepend/Replace/Lowercase; Pre-Tokenizer Split/ByteLevel/Metaspace/Digits) | exakt ohne Spezial-Tokens: Llama 3.2, Mistral 7B v0.3, Mistral Nemo, TinyLlama (1744 Vergleiche, `AIGW_TOKENIZER_HF_DIR`) und 6 eingecheckte Mini-Tokenizer |
| `heuristic[:claude\|:gemini]` | Zeichen je Token nach Sprache (EN/DE/Code), CJK/andere Schriften/Emojis getrennt | Schätzung (`generic` −20 %/+35 % von o200k) |

- **Zuordnung:** `settings.tokenizer` der Modellgruppe (`auto` Standard, `o200k_base`,
  `cl100k_base`, `heuristic`, `heuristic:claude`, `heuristic:gemini`, `hf:<datei>` relativ zu
  `limits.tokenizer_dir`, ohne `..`). `auto` nach Anbieter/Modell des ersten Deployments:
  gpt-4o/4.1/5/o-Serie → o200k, gpt-4/3.5/Embeddings → cl100k, Llama 3 → cl100k (Näherung),
  Claude bzw. Anbieter `anthropic` → Heuristik claude, Gemini/Gemma → gemini, sonst generic.
  `hf:`-Dateien werden beim ersten Bedarf im Hintergrund geladen (bis dahin bzw. bei Fehlern:
  `auto`).
- **Nutzung:** Prompt-Schätzung für Token-Limits, Deployment-Kapazität und Budget-Reservierung
  (`Limiter::estimate`); Usage-Schätzung bei Abbruch/fehlender Usage im Recorder (Eingabe =
  Prompt-Schätzung, Ausgabe = gestreamter Text, bis 64 KiB gepuffert, darüber hochgerechnet).
  Andere Endpunkte (Embeddings, Bilder, Audio) schätzen weiter ≈ 4 Bytes je Token.
- **Messwerte** (Release, Buildbox AMD EPYC, `cargo bench -p aigw-tokenizer`): 4 KB Prompt
  (EN/DE/Code gemischt) o200k 36 µs (schnellster Lauf; Median 36–50 µs auf der geteilten Box),
  cl100k 39 µs (Ziel < 50 µs); 64 KB 0,6 ms; 4 KB CJK (lange Stücke, Heap-Pfad) 170 µs;
  Heuristik 4 KB 9 µs. Tabellen laden ≈ 20 ms (beim Start im Hintergrund).
- **Rangtabellen zur Laufzeit (AIGW-95, AIGW-92):** Die Lizenzlage der OpenAI-Dateien ist
  offen ([99-offene-fragen.md](99-offene-fragen.md), „AIGW-92“). SymphonAI enthält sie deshalb
  **weder im Repository noch im Binary oder Image** (früheres Cargo-Feature
  `embedded-tokenizers` entfernt). Das Gateway erwartet in `tokenizer.ranks_dir` die
  Originaldateien `cl100k_base.tiktoken` und `o200k_base.tiktoken` (dieselben Dateien und Namen
  wie tiktoken, Quelle `https://openaipublic.blob.core.windows.net/encodings/`; im Image
  voreingestellt `AIGW_TOKENIZER__RANKS_DIR=/data/tiktoken`). Jede Datei wird gegen die
  eingebaute SHA-256-Summe geprüft (dieselben Summen wie `expected_hash` in tiktoken);
  abweichende Dateien werden abgelehnt. Bereitstellen:

  | Weg | Ablauf |
  |---|---|
  | `aigw tokenizer fetch [--dir …] [--base-url <spiegel>/]` | lädt fehlende Dateien, prüft, legt sie atomar ab (Init-Container, `docker run … tokenizer fetch`); `aigw tokenizer verify` prüft nur |
  | `tokenizer.download_ranks: true` (Opt-in, Standard aus) | lädt fehlende Dateien beim Start im Hintergrund; bis dahin Heuristik; ist das Verzeichnis nicht beschreibbar, nur im Speicher |
  | `scripts/fetch-tokenizers.sh [dir]` | dasselbe mit curl/sha256sum (Entwicklung, CI, ohne Binary) |
  | eigene Ablage | Dateien selbst in `ranks_dir` legen (Volume, Offline-Spiegel) |

  Downloads laufen über den gemeinsamen `OutboundClient` (`aigw-outbound`) mit den SSRF-Regeln
  aus `admin.allow_*_upstreams`, ohne Weiterleitungen, höchstens 16 MiB, 120 s. Fehlen die
  Tabellen (kein `ranks_dir`, Datei fehlt/ungültig, Download gescheitert), zählt
  `Tokenizer::Bpe` mit der Heuristik `generic` und meldet beim Start eine Warnung;
  `Tokenizer::is_exact()` ist dann `false`.
- **Tests ohne Netz:** Format, Prüfsumme, Laden aus dem Verzeichnis, Rückfall und Download
  laufen mit einer synthetischen Tabelle (256 Einzelbytes + einige Paare, eigene Prüfsumme
  über `ranks::parse_tiktoken_unverified`/`install_parsed`). Die exakten Vergleiche mit
  tiktoken (`tests/reference.rs`, Proxy-Test `request_estimate`) brauchen die echten Tabellen
  in `AIGW_TOKENIZER_RANKS_DIR` und überspringen sich sonst mit Hinweis;
  `AIGW_TOKENIZER_REQUIRE_RANKS=1` macht daraus einen Fehler. `scripts/check.sh` mit
  `AIGW_TOKENIZER_RANKS=fetch` (CI) lädt die Tabellen in den Cache und setzt beides.

## 9. Offene Punkte

- Erledigt (AIGW-100, S-12): `concurrency`-Limits werden durchgesetzt (§3.1a).
- Budget-Ereignisse tragen nur die Ziel-ID (kein Name); Anreicherung aus dem Snapshot folgt bei Bedarf.
- Audio-/Bildpreise, sobald die IR-Usage diese Mengen führt.
- Budgets je Nutzer (`user`) und je Modellgruppe sind im Ressourcenmodell nicht vorgesehen.
- Rate-Limit-Header für Budgets (z. B. `x-aigw-budget-remaining`) – bisher nur im Fehlertext.
- AIGW-67: Budgets verschiedener Zeiträume und Limits verschiedener Fenster werden nicht
  verglichen; `force`/`cascade` in GitOps nicht vorgesehen (siehe Fragen im Bericht).
