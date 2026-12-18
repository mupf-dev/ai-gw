# SymphonAI – Beobachtung: Request-Log, Rollups, Payload-Logging, Metriken, Traces (AIGW-43/44/45)

Stand: 2026-11-13 · Status: umgesetzt (Entwurf zur Durchsicht)
Grundlage: [01-architektur.md](01-architektur.md) §1 (Q7, Q8), §3 Schritt 12, §12;
[02-datenmodell.md](02-datenmodell.md) §4

## 1. Überblick

```
Proxy ──record()──► RequestLogger ──try_send──► begrenzter MPSC-Kanal ──► Writer-Task
       (nie wartend)     │ voll/geschlossen: verwerfen,             │ alle 500 ms oder 1000 Einträge
                         ▼ aigw_log_dropped_total + 1               ▼
                                         Aufbereitung (spawn_blocking): Zeilen, Payload
                                         (gefiltert/maskiert), Rollup-Deltas je Minute+Schlüssel
                                                                    ▼
                                  Store: eine Transaktion – request_log, request_payload,
                                  usage_rollup (additiver UPSERT)  ─► Exporter (JSON-Lines …)
Aufbewahrungs-Task: stündlich Rohlogs / Payloads / Rollups nach Frist löschen
```

| Baustein | Ort |
|---|---|
| Ereignis `RequestRecord`, Hook-Trait `RequestObserver`, `PayloadMode`, `RawPayload`, `CacheOutcome`, `SENSITIVE_HEADERS` | `aigw_core::observe` |
| Konfiguration `observe` | `aigw_core::config::ObserveConfig` |
| Logger, Writer, Aufbereitung, Maskierung, Exporter, Aufbewahrung, Zähler | Crate `aigw-observe` |
| Prometheus-Metriken (`GatewayMetrics`, `MetricsObserver`), §11 | `aigw_observe::prom` |
| OTLP-Export: `tracing`-Layer für Traces, `OtlpLogExporter`, §12 | `aigw_observe::otel` |
| Trace-Konventionen (`TRACE_TARGET`, `current_traceparent`, `gen_ai_system`) | `aigw_core::observe` |
| Tabellen, Batch-Schreiben, Löschen, Lesen | `aigw_store::observe` (Schema seit AIGW-73: `migrations/{sqlite,postgres}/0001_init.sql`) |
| Dashboards/Log-Explorer: Abfragen, Stunden-Rollups, §13 | `aigw_store::analytics`, `aigw_admin::analytics` |

**Eigene Crate statt Modul:** Der Proxy hängt nur vom Trait in `aigw-core` ab und bleibt frei von
Datenbank-, Regex- und (ab AIGW-45) OpenTelemetry-Abhängigkeiten. Das Request-Log ist isoliert
testbar und lässt sich austauschen (z. B. reiner Export ohne DB). `aigw-store` kennt das Ereignis
nicht – es bekommt fertige Zeilen und Rollup-Deltas.

## 2. Hot Path

- Der Proxy ruft am Ende jeder Anfrage (letztes Byte an den Client bzw. Abbruch) genau einmal
  `RequestObserver::record(RequestRecord)` auf.
- `RequestLogger::record` = `try_send` in einen begrenzten `tokio::mpsc`-Kanal. Kein Lock, keine
  Allokation, kein I/O; im Fehlerfall (voll/geschlossen) ein `Relaxed`-Inkrement von
  `aigw_log_dropped_total`. Gemessen < 1 µs (siehe §8).
- Payload: `RequestObserver::payload_mode(Option<&KeyCtx>)` sagt dem Proxy nach der
  Schlüsselprüfung, ob (und wie) er Header/Bodies dieser Anfrage mitgeben soll (F30, §5).
  `RawPayload` hält `Bytes` (referenzgezählt, keine Kopie) und den wirksamen Modus. Filtern,
  Kürzen und Maskieren passieren erst im Writer.
- Speicher: Kanal-Kapazität `queue_capacity` (Standard 16 384) × Größe eines Eintrags; Tokio legt
  Blöcke erst bei Bedarf an.

### 2.1 Felder von `RequestRecord`

| Feld | Bedeutung | Spalte `request_log` |
|---|---|---|
| `request_id` | `x-aigw-request-id` (UUIDv7) | `id` |
| `started_at` | Annahme der Anfrage | `at` (Unix-ms) |
| `ingress` | Eingangsformat (`WireFormat`) | `endpoint` (`openai-chat`, `anthropic-messages`) |
| `model_alias`, `model_group` | angefordert bzw. aufgelöst | `model_requested`, `model_group` |
| `deployment_id`, `provider`, `provider_model` | gewähltes Deployment (nach Fallbacks das letzte) | gleichnamig |
| `status`, `error_kind` | HTTP-Status, Fehlerart (`ErrorKind`) | `status`, `error_code` |
| `error_class` | feine Fehlerklasse (`ErrorClass`: `timeout`, `rate_limit`, `content_filter` …; F47) – Klasse des abgelehnten Fehlers bzw. des letzten fehlgeschlagenen Versuchs, sonst aus der Fehlerart | `error_class`; Rollup-Schlüssel |
| `trace_id` | Trace-ID des Wurzel-Spans (F100), auch ohne Sampling; nur bei aktivem Tracing | `trace_id` |
| `parent_request_id` | auslösende Anfrage (F191): beim Embedding-Aufruf des semantischen Caches die Chat-Anfrage | `parent_request_id` |
| `guardrails` | Erkennungen der Guardrail-Plugins (Plugin, Kategorie, Aktion, Anzahl; F161) | `guardrails` (JSON) |
| `usage`, `usage_estimated` | `ir::Usage` (inkl. Cache-Lesen/-Schreiben, Reasoning), geschätzt? | `*_tokens`, `usage_estimated` |
| `cost` | Platzhalter (`Amount`, bis Kostenberechnung) | `cost` (Nano) |
| `ttft`, `duration` | Zeit bis erstes Token, Gesamtdauer | `ttft_ms`, `latency_ms` |
| `stream`, `client_aborted` | Streaming, Client-Abbruch | gleichnamig |
| `cache` | `hit-exact` / `hit-semantic` / `miss` / – | `cache` |
| `api_key_id`, `team_id`, `organization_id` | sobald Auth (AIGW-14) verfügbar | gleichnamig |
| `client_ip` | Client-Adresse | `client_ip` |
| `payload` | `Option<Box<RawPayload>>` | → `request_payload` |

## 3. Batch-Writer

- Liest mit `recv_many` bis zur Batchgröße (`batch_size`, Standard 1000) und schreibt sofort,
  wenn sie erreicht ist; sonst spätestens nach `flush_interval_ms` (Standard 500).
- Aufbereitung (Zeilen, Payload, Rollups) per `spawn_blocking` – Maskierung blockiert keinen
  Runtime-Worker.
- **Eine Transaktion je Batch:** mehrzeilige `INSERT`s (bis 500 Zeilen je Statement) in
  `request_log` (`ON CONFLICT (id) DO NOTHING` – Wiederholungen sind idempotent) und
  `request_payload`, dann die Rollup-Deltas als `UPSERT`.
  - SQLite bekommt anonyme `?`-Platzhalter: Benannte Parameter (`$n`) sucht SQLite beim Parsen
    linear – bei ~13 500 Parametern je Statement quadratisch (gemessen 0,5 s statt 5 ms für
    500 Zeilen). Postgres nutzt `$n`.
- **Fehler der DB** (Q8): bis zu 4 Versuche mit 250 ms / 500 ms / 1 s Pause. Währenddessen liest
  der Writer nicht; der Kanal läuft voll, weitere Einträge werden gezählt verworfen. Danach ist
  der Batch verloren (`aigw_log_write_failed_total`).
- **Rollups exakt bei Wiederholungen (F34, AIGW-73):** Jeder Batch bekommt **eine** ID (UUIDv7),
  gleich für alle Versuche (`Store::write_request_batch_once`). Die Transaktion trägt sie zuerst
  in `observe_batch` ein (`ON CONFLICT DO NOTHING`); ist sie schon vorhanden – der vorige
  Versuch wurde trotz Fehlermeldung committet (z. B. Verbindung beim `COMMIT` abgerissen) –,
  wird nichts geschrieben und der Batch gilt als erledigt. So zählen die additiven Rollups nie
  doppelt. Die Retention löscht Einträge in `observe_batch` nach 7 Tagen.
- **Exporter** bekommen denselben aufbereiteten Batch nach dem DB-Schreiben (nacheinander).
  Fehler → `aigw_log_export_errors_total` + Warnung, kein Wiederholen.
- **Graceful Shutdown** (`ObserveHandle::shutdown`): Signal → Writer schließt den Kanal (neue
  `record()` zählen als verworfen), liest ihn leer, schreibt alles (ohne Wiederholungen),
  ruft `flush()` der Exporter. Begrenzt durch `shutdown_timeout_ms` (Standard 5 s).

## 4. Minuten-Rollups

Schlüssel: (`bucket_start` = Minutenbeginn, `api_key_id`, `team_id`, `organization_id`,
`model_group`, `deployment_id`, `error_class`, `user_id`), fehlende Werte als `''` (`error_class` `''` =
kein Fehler; seit Migration 0004, F47). `user_id` (seit Migration 0029, AIGW-191) ist der
**wirksame Nutzer**: der delegierte Nutzer eines Workload-Tokens, wenn er einem angelegten Nutzer
zugeordnet ist (`oidcIssuer` = `user_issuer`, `oidcSubject` = Nutzer-Claim), sonst der Besitzer des
Keys; dieselbe Zuordnung gilt für Nutzerbudget, -limits und -modelle. Altdaten vor 0029 wurden über
die damalige Zuordnung `api_key.user_id` nachgetragen. Auch `request_log.user_id` trägt ihn. Bucket nach `started_at`. Fehlerklassen vervielfachen
die Zeilen nur für fehlgeschlagene Anfragen.

**Abschaltbar (F33):** `observe.rollups: false` – der Writer berechnet und schreibt keine
Rollups (Rohlog, Export und Metriken laufen weiter); Dashboards und Analytics bleiben leer
(Warnung beim Start; Hinweis in der UI vorgesehen).

Der Writer aggregiert je Batch im Speicher und schreibt je Schlüssel **ein** Delta:

```sql
INSERT INTO usage_rollup (bucket_start, …, requests, …, lat_inf) VALUES (…), (…)
ON CONFLICT (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id,
             error_class, user_id)
DO UPDATE SET requests = usage_rollup.requests + excluded.requests, …
```

Rein additiv → identisch auf SQLite (≥ 3.24) und Postgres, mehrere Instanzen ohne
Read-Modify-Write. Schlüssel werden sortiert geschrieben (gleiche Sperrreihenfolge).

| Spalte | Inhalt |
|---|---|
| `requests`, `errors` | Anfragen; Fehler = Status ≥ 400 oder Fehlerklasse gesetzt |
| `cache_hits` | Treffer im Antwort-Cache (exakt + semantisch) |
| `input_tokens`, `output_tokens`, `cached_tokens`, `cache_write_tokens`, `reasoning_tokens` | Tokens je Art |
| `cost` | Kosten (Nano); bis zur Kostenberechnung der Platzhalter aus `RequestRecord::cost` |
| `latency_ms_sum`, `ttft_ms_sum`, `ttft_count` | Summen für Mittelwerte |
| `estimated`, `aborted` | Anfragen mit geschätzter Usage, Client-Abbrüche |
| `lat_le_25` … `lat_le_60000`, `lat_inf` | Latenz-Histogramm: Anzahl je Bucket (nicht kumulativ), Grenzen 25, 50, 100, 250, 500, 1000, 2500, 5000, 10 000, 30 000, 60 000 ms, +Inf |
| `cost_input`, `cost_cache_read`, `cost_cache_write`, `cost_output` | Kosten der Hauptanfrage je Token-Art (Nano, seit Migration 0013, AIGW-117; §14) |
| `cache_read_saved` | Ersparnis durch Prompt-Caching des Anbieters (Nano) |
| `plugin_cost`, `plugin_input_tokens`, `plugin_output_tokens` | Modellaufrufe von Plugins (Kosten in `cost` enthalten, Tokens nicht in `input/output_tokens`) |

Das JSON-Feld `latency_hist` aus 0001 entfällt: JSON lässt sich nicht portabel additiv
aktualisieren.

## 5. Payload-Logging und Maskierung

`observe.payload` ist der Standard; je Organisation, Team und API-Key überschreibbar über das
Spec-Feld `payloadMode` (F30). Es gilt das spezifischste gesetzte Feld (Key → Team →
Organisation → `observe.payload`); auch ein „strengerer“ Wert unten gewinnt (z. B. Key `off`
trotz Organisation `full`). Ausgewertet wird nach der Schlüsselprüfung
(`RequestObserver::payload_mode(Some(&KeyCtx))`, `aigw_core::observe::effective_payload_mode`);
Anfragen ohne Key (Fehler vor der Anmeldung) folgen dem globalen Wert. Der Modus reist im
`RawPayload` mit und steht in `request_payload.mode`.

**Payload-Richtlinie (S-09, F203, AIGW-79).** Damit ein `team-admin` das Logging für eigene
Keys nicht gegen die Vorgaben der Organisation ab- oder auf `full` hochschalten kann, haben
Organisation und Team zwei weitere Felder:

- `payloadModeMax` – Obergrenze für diese und alle Ebenen darunter; die Stufen sind geordnet
  `off` < `metadata` < `masked` < `full`. Ein Team-Maximum darf das der Organisation nicht
  überschreiten.
- `payloadModeLocked: true` – Teams/Keys darunter dürfen `payloadMode` **nicht setzen** (auch
  nicht absenken); es gilt der Modus der sperrenden Ebene bzw. der darüber, sonst
  `observe.payload`.

Durchsetzung doppelt: beim **Schreiben** (Admin-API und GitOps, gemeinsame Regeln in
`aigw_core::validate::bounds::check_payload`; `422` mit `violations[]` und Meldung
`payloadMode: …`, beim Senken/Sperren oben `409` bzw. `?cascade=clamp`, siehe
[08-admin-api.md](08-admin-api.md)) und zur **Laufzeit** (`KeyCtx::payload_mode`): von oben nach
unten gilt der spezifischste Wert bis zur ersten gesperrten Ebene, das Ergebnis wird auf das
engste `payloadModeMax` begrenzt – auch der globale Standard. So bleiben Altdaten, `?force=true`
und direkte Datenbank-Importe wirkungslos. Setzen dürfen die Felder an der Organisation nur
`admin`, am Team `admin`/`org-admin` (nie `team-admin`). Spalten: Migration
`0006_payload_policy` (beide Dialekte).

| Modus | Gespeichert |
|---|---|
| `off` (Standard) | nichts; der Proxy schneidet nichts mit |
| `metadata` | Größen von Request/Response, Header-**Namen** |
| `masked` | Bodies und Header-Werte maskiert, gekürzt auf `payload_max_bytes` (64 KiB) |
| `full` | Bodies und Header-Werte unverändert (gekürzt) |

- `Authorization`, `Proxy-Authorization`, `api-key`, `x-api-key`, `Cookie`, `Set-Cookie`
  erscheinen **in keinem Modus** – weder Wert noch Name (`aigw_core::observe::SENSITIVE_HEADERS`).
- Ablage in eigener Tabelle `request_payload` (ID = Request-ID, `at`, `mode`, JSON):
  `{"request":{"bytes","body","truncated?","binary?","headers"},"response":{…}}`. Nicht-UTF-8 →
  `binary: true` ohne Inhalt.
- **Maskierung** über den Trait `PayloadMasker` (austauschbar per `ObserveBuilder::masker`).
  Standard ist `PiiMasker` mit der PII-Engine `aigw-pii` – dieselbe Erkennung wie das
  Guardrail-Plugin `pii` (AIGW-37, [13-guardrails.md](13-guardrails.md) §2): E-Mail, Telefon,
  IBAN (Länderlänge + mod 97), Kreditkarte (BIN + Luhn), Steuer-ID, SVNR, Ausweis/Pass,
  IP-Adressen, Zugangsdaten in URLs und API-Keys werden zu `[EMAIL]`, `[PHONE]`, `[IBAN]`,
  `[CARD]`, `[TAX_ID]`, `[SVNR]`, `[ID_CARD]`, `[PASSPORT]`, `[IP]`, `[URL_CREDENTIALS]`,
  `[API_KEY]`. Gierige Treffer werden an Gruppengrenzen verkürzt
  („4111 1111 1111 1111 22“ → „[CARD] 22“). Der frühere `RegexMasker` (nur E-Mail, Karte,
  IBAN) ist entfallen; Falsch-Positive der breiteren Erkennung im Log sind akzeptiert
  (User-Entscheidung 2026-11-13).
- **Kürzen ohne Lecks:** Im Modus `masked` wird zuerst grob auf 4 × `payload_max_bytes` an einem
  harten Trenner (`"`, Zeilenumbruch, `,`, Klammern …) vorgekürzt – dort kann kein maskiertes
  Muster zerschnitten werden –, dann maskiert, dann auf die Zielgröße gekürzt.

## 6. Aufbewahrung

Eigener Task (erster Lauf beim Start, dann alle `sweep_interval_secs`, Standard 1 h):

| Daten | Frist (Standard) | Löschen |
|---|---|---|
| `request_payload` | `payload_days` (7), höchstens so lange wie Rohlogs | `at <` Frist, Häppchen à 10 000 |
| `request_log` | `request_log_days` (30) | `at <` Frist, Häppchen à 10 000 |
| `usage_rollup` | `rollup_days` (400) | `bucket_start <` Frist |

`0` = unbegrenzt. Häppchen: `DELETE … WHERE id IN (SELECT id … WHERE at < $1 LIMIT $2)` (beide
Datenbanken), damit Sperren kurz bleiben.

## 7. Export und Metriken

- `LogExporter` (dyn-kompatibel, `export(&[LogEntry]) -> ExportFuture`, `flush()`), Eintrag =
  `RequestLogRow` + optional `PayloadRow`. OTLP-Logs (§12.4) und künftig Webhook implementieren
  denselben Trait.
- `JsonLinesExporter`: eine JSON-Zeile je Anfrage (Felder wie `request_log` in camelCase,
  inkl. `errorClass`, `traceId`, `parentRequestId`, `guardrails`; optional `payload`),
  angehängt an `observe.jsonl.path`, Flush je Batch, Schreiben per `spawn_blocking`.
  **Rotation (F31, `observe.jsonl.rotate`):** beim Tageswechsel (UTC, `daily`) und/oder bevor
  die Datei `max_size_mb` überschreiten würde, wird sie in `<pfad>.<UTC-Zeitstempel>`
  umbenannt (z. B. `aigw-requests.jsonl.20261113T000001042Z`), mit `gzip` komprimiert
  (`….gz`, flate2/miniz_oxide) und eine neue Datei begonnen; von den rotierten Dateien bleiben
  die `keep` jüngsten (`0` = alle). Nach einem Neustart zählt der Tag der letzten Änderung der
  bestehenden Datei. **SIGHUP** öffnet die Datei neu (`ObserveHandle::reopen`), z. B. nach
  einem externen logrotate.
- OTLP-Logs tragen die Trace-ID im Feld `trace_id` des `LogRecord` (F100) sowie
  `aigw.error_class`, `aigw.parent_request_id` und `aigw.guardrails` (JSON) als Attribute.
- Zähler (`ObserveMetrics::render_prometheus`, `GET /metrics` der Steuerebene): `aigw_log_dropped_total`,
  `aigw_log_written_total`, `aigw_log_write_failed_total`, `aigw_log_batches_total`,
  `aigw_log_export_errors_total`, `aigw_log_purged_total`. Gateway-Metriken: §11.

## 8. Konfiguration

```yaml
observe:
  request_log: true          # Rohlog in DB
  rollups: true              # Minuten-/Stunden-Rollups für Dashboards (F33)
  queue_capacity: 16384
  batch_size: 1000
  flush_interval_ms: 500
  shutdown_timeout_ms: 5000
  payload: "off"             # off | metadata | masked | full  (YAML: "off" quoten); je Org/Team/Key: payloadMode
  payload_max_bytes: 65536
  retention: {request_log_days: 30, payload_days: 7, rollup_days: 400, sweep_interval_secs: 3600}
  jsonl:
    enabled: false
    path: aigw-requests.jsonl
    include_payload: false
    rotate: {daily: false, max_size_mb: 0, keep: 0, gzip: false}   # F31; SIGHUP = neu öffnen
  metrics: {enabled: true, max_model_groups: 200, max_deployments: 500}      # §11
  otlp:                                                                       # §12
    endpoint: ""               # z. B. http://otel-collector:4318 – leer = kein OTLP-Export
    headers: {}                # z. B. {authorization: "Bearer …"} (Werte nicht in Debug-Ausgaben)
    timeout_ms: 10000
    service_name: aigw
    traces:
      enabled: false           # Standard: aus
      sampling_ratio: 1.0      # 0.0–1.0, nach Trace-ID (wenn kein übernommenes Sampling-Flag)
      parent_based: true       # Sampling-Flag eines eingehenden traceparent übernehmen
      accept_traceparent: true # eingehenden W3C-traceparent übernehmen
      propagate: true          # traceparent an den Upstream weitergeben
      per_run: true            # ein Trace je Agentenlauf (AIGW-139, Trace-ID = run_id)
      queue_capacity: 8192
      batch_size: 512
      flush_interval_ms: 1000
    logs: {enabled: false, include_payload: false}   # include_payload veraltet → content
    retry: {max_attempts: 4, initial_backoff_ms: 500, max_backoff_ms: 5000}   # F102
    metrics: {enabled: false, interval_ms: 60000, max_series: 2000}   # OTLP-Metriken, Kap. 22
    content: "off"             # off | masked | full – Inhalte in Spans/Logs (E50), Kap. 22
```

ENV wie üblich, z. B. `AIGW_OBSERVE__PAYLOAD=masked`, `AIGW_OBSERVE__RETENTION__PAYLOAD_DAYS=3`,
`AIGW_OBSERVE__OTLP__ENDPOINT=http://collector:4318`, `AIGW_OBSERVE__OTLP__TRACES__ENABLED=true`,
`AIGW_OBSERVE__OTLP__HEADERS__AUTHORIZATION=…`.

Start im Binary (`crates/aigw/src/runtime.rs` → `observe::start`, Shutdown in
`Runtime::shutdown` nach dem Schließen der Listener; `/metrics` auf der Steuerebene):

```rust
let observe = ObserveBuilder::new(cfg.observe.clone()).store(store.clone()).start();
let observer: Arc<dyn RequestObserver> = observe.observer();   // → ProxyState (Metriken + Log)
// … beim Herunterfahren, nach dem Schließen der Listener:
observe.shutdown().await;
```

## 9. Messwerte

Buildbox (x86-64, 8 vCPU), Release-Profil, `cargo bench -p aigw-observe`.

`record()` im Hot Path (divan, Median / Mittel):

| Fall | Median | Mittel |
|---|---|---|
| Einreihen, Writer liest parallel | 342 ns | 300 ns |
| Kanal voll → verwerfen + zählen (inkl. Freigabe des Eintrags) | 95 ns | 142 ns |
| zum Vergleich: Eintrag erzeugen (außerhalb `record()`) | 880 ns | 1,0 µs |

Writer-Durchsatz (100 000 Einträge, 50 Schlüssel über 3 Minuten, Batch 1000, Zeit bis alles
geschrieben ist):

| Datenbank | Payload `off` | Payload `masked` (~1 KB Request) |
|---|---|---|
| SQLite (Datei) | ≈ 38 800 /s | ≈ 23 300 /s |
| Postgres 17 (Docker, lokal) | ≈ 27 800 /s | ≈ 14 900 /s |

Mehr als genug für das MVP-Ziel; der Writer arbeitet Batches nacheinander ab (Aufbereitung →
DB → Exporter), Pipelining wäre der nächste Schritt, falls nötig.

## 10. Tests

- Einheiten: Maskierung (E-Mail, Luhn, IBAN, Verkürzen, Header in allen Modi, Kürzen, Binär),
  Aggregation je Minute/Schlüssel, Histogramm-Buckets, Prometheus-Text, Konfig + ENV.
- `crates/aigw-observe/tests/observe.rs`: Schreiben bei Batchgröße und nach Intervall,
  Überlauf mit exaktem Drop-Zähler (mit und ohne laufenden Writer, nach Shutdown),
  Shutdown-Flush (1500 Einträge), JSON-Lines-Export ohne DB, Rollup-Szenario inkl. UPSERT über
  Batches, Payload-Ablage und Aufbewahrung gegen SQLite (Speicher, Datei) und Postgres
  (`AIGW_TEST_POSTGRES=docker`).

## 11. Prometheus-Metriken (AIGW-44)

`GET /metrics` der Steuerebene, Textformat 0.0.4 (`text/plain; version=0.0.4`). OpenMetrics
ist (noch) nicht umgesetzt.

### 11.1 Registry

Eigene, schlanke Umsetzung aus Atomics (`aigw_observe::prom::GatewayMetrics`) statt
`prometheus-client`: Die Metrikmenge ist fest, die Labels sind bekannt, und der Hot Path soll
ohne Allokation und ohne Lock auskommen – das lässt sich mit einer zugeschnittenen Struktur
einfacher garantieren als mit einer generischen Family-Map (die je Zugriff einen eigenen
Label-Schlüssel braucht und ein `RwLock` nimmt).

- **Befüllung nur über den `RequestObserver`-Pfad:** `MetricsObserver` sitzt vor dem
  Request-Log (`ObserveHandle::observer()` = Metriken → `RequestLogger`), zählt den
  `RequestRecord` per Referenz und reicht ihn weiter. Einziger neuer Aufruf im Proxy:
  `RequestObserver::request_started()` (Default leer) in `Recorder::new` für
  `aigw_inflight_requests`; zu jedem Aufruf folgt genau ein `record()` (auch bei Abbruch über
  `Drop`).
- **Hot Path:** Hash der Label-Werte (geliehen aus dem Datensatz) → `ArcSwap`-Map
  (`u64` → Einträge mit Vergleich der Rohwerte) → `Relaxed`-Inkremente. Nur die erste Anfrage
  einer neuen Kombination nimmt einen Mutex und veröffentlicht eine neue Map (Copy-on-Write).
- **Kardinalität:** Labels nur `model_group`, `deployment` (Name, F99 – aus dem letzten Versuch;
  eine Umbenennung ergibt eine neue Serie; ohne Versuch die ID), `provider`, `ingress`,
  `status_class` (`1xx` … `5xx`) bzw. `type`/`class`/`result`. **Keine** Key-, Team-, Org- oder
  Nutzer-IDs. `model_group` und `deployment` sind auf `max_model_groups` (200) bzw.
  `max_deployments` (500) unterschiedliche Werte begrenzt; weitere Werte zählen unter `other`.
  Die Map-Einträge (inkl. Aliasse auf `other`) sind zusätzlich gedeckelt; darüber nimmt eine
  neue Kombination jedes Mal den langsamen Pfad (nur bei pathologischer Label-Vielfalt).

### 11.2 Metriken

| Metrik | Typ | Labels | Quelle |
|---|---|---|---|
| `aigw_requests_total` | counter | model_group, deployment, provider, ingress, status_class | `RequestRecord` |
| `aigw_request_duration_seconds` | histogram | wie oben | `duration`; Buckets 0,05 … 300 s |
| `aigw_ttft_seconds` | histogram | wie oben | `ttft` (nur Streams); Buckets 0,01 … 30 s |
| `aigw_tokens_total` | counter | model_group, deployment, provider, ingress, type (`input`, `output`, `cache_read`, `cache_write`, `reasoning`) | `usage` (gemeldet oder geschätzt) |
| `aigw_cost_total` | counter | model_group, deployment, provider, ingress | `cost` – Platzhalter bis AIGW-31 |
| `aigw_stream_client_aborts_total` | counter | model_group, deployment, provider, ingress | `stream && client_aborted` |
| `aigw_upstream_errors_total` | counter | class (`ErrorClass`: `rate_limit`, `timeout`, `connect`, `server_error` …) | jeder fehlgeschlagene Upstream-Versuch aus `RequestRecord::attempts` (Retries, Fallbacks) sowie ein Fehler im Stream nach erfolgreichem Versuch |
| `aigw_upstream_attempts_total` | counter | – | alle Upstream-Versuche (F86) |
| `aigw_upstream_retries_total` | counter | – | erneute Versuche in derselben Modellgruppe (aus `attempts`) |
| `aigw_fallbacks_total` | counter | – | Wechsel auf eine Fallback-Modellgruppe |
| `aigw_deployment_breaker_state` | gauge | model_group, deployment (Name) | Circuit Breaker: 0 geschlossen, 1 offen, 2 halboffen (beim Abruf aus dem Routing, höchstens `max_deployments` Serien) |
| `aigw_deployment_inflight_requests` | gauge | model_group, deployment | offene Upstream-Anfragen dieser Instanz |
| `aigw_deployment_budget_used` / `_amount` / `_used_ratio` | gauge | model_group, deployment | Budget je Deployment (AIGW-126): Verbrauch, Betrag, Anteil |
| `aigw_inflight_requests` | gauge | – | `request_started` − `record` |
| `aigw_snapshot_version` | gauge | – | aktive `config_version` |
| `aigw_snapshot_reload_total` | counter | result (`ok`, `failed`, `check_failed`) | `ReloadMetrics` |
| `aigw_snapshot_stale_seconds` | gauge | – | Zeit seit dem ersten fehlgeschlagenen Abgleich (0 = aktuell) |
| `aigw_snapshot_build_seconds` | gauge | – | Dauer des letzten Neubaus |
| `aigw_counter_backend_degraded` | gauge | – | `CounterBackend::health()` über `GatewayMetrics::set_counter_health` |
| `aigw_counter_replayed_total`, `aigw_counter_replay_dropped_total` | counter | – | Nachtragen nach einem Ausfall des Zähler-Backends (F28): nachgetragene bzw. verworfene Deltas (`CounterBackend::stats()`) |
| `aigw_counter_replay_pending` | gauge | – | noch nicht nachgetragene Deltas |
| `aigw_log_*` | counter | – | Request-Log (§7) |
| `aigw_otlp_spans_exported_total`, `aigw_otlp_spans_dropped_total`, `aigw_otlp_logs_exported_total`, `aigw_otlp_export_errors_total{signal}`, `aigw_otlp_export_retries_total{signal}` | counter | – | OTLP-Export (§12) |
| `aigw_server_connections_active`, `aigw_server_connections_accepted_total`, `aigw_server_connections_rejected_total` | gauge / counter | listener (`data`, `control`) | Client-Verbindungen der Listener; `rejected` = über `server.*.max_connections` mit `503` geschlossen (S-32, AIGW-80, `aigw/src/serve.rs`) |
| `aigw_server_timeouts_total` | counter | listener, kind (`header`, `body`, `idle`, `keepalive`) | wegen Lese-/Leerlauf-Timeout geschlossene Verbindungen (`server.http`, docs/betrieb/haertung.md) |

Tokens, Kosten und Abbrüche werden beim Ausgeben über die Statusklassen summiert.

### 11.3 Kosten im Hot Path

Buildbox (x86-64, 8 vCPU), Release, `cargo bench -p aigw-observe --bench record` (divan):

| Fall | Median | Mittel |
|---|---|---|
| nur Metriken (`GatewayMetrics::observe`, Serie existiert) | 234 ns | 251 ns |
| nur Einreihen ins Request-Log | 212 ns | 280 ns |
| **gesamt** (`request_started` + Metriken + Einreihen) | **316 ns** | 370 ns |

Ziel < 1 µs gesamt eingehalten.

## 12. OpenTelemetry: Traces und Logs (AIGW-45)

### 12.1 Umsetzung und Wire-Format

- **OTLP/HTTP mit Protobuf** (`POST {endpoint}/v1/traces` bzw. `/v1/logs`,
  `content-type: application/x-protobuf`) statt gRPC: wird von allen Collectoren angenommen
  (Port 4318), braucht kein `tonic`/gRPC-Framing und nutzt denselben hyper-util-Client mit
  rustls/aws-lc-rs wie die Upstreams. Klartext-HTTP ist für einen Collector im selben Netz
  bzw. als Sidecar erlaubt.
- **Eigene Umsetzung ohne OpenTelemetry-SDK:** ein kleiner Protobuf-Encoder für genau die
  gesendeten Nachrichten (`otel/proto.rs`, Feldnummern nach `opentelemetry-proto` v1) und ein
  `tracing`-Layer (`otel/trace.rs`). Keine neuen Crates im Abhängigkeitsbaum (hyper,
  hyper-util, hyper-rustls, rustls, tracing-subscriber, arc-swap sind bereits
  Workspace-Abhängigkeiten). Mit `opentelemetry` + `opentelemetry_sdk` + `opentelemetry-otlp`
  + `tracing-opentelemetry` kämen u. a. `opentelemetry-proto`, `prost` und `reqwest` bzw.
  `tonic` hinzu.
- **Kein Export ohne Konfiguration:** `observe.otlp.endpoint` leer oder `traces.enabled: false`
  → der Layer ist eingehängt, aber inaktiv; die Trace-Callsites haben dann das Interesse
  `never` (zusammen mit dem Log-Filter `aigw::otel=off`), der Proxy erhält `Span::none()`.

### 12.2 Spans

Instrumentiert wird nur über `tracing` mit `target: "aigw::otel"`
(`aigw_core::observe::TRACE_TARGET`); Proxy und Adapter kennen kein OpenTelemetry. Besondere
Felder: `otel.name`, `otel.kind`, `otel.status_code`, `otel.status_message`, am Wurzel-Span
`otel.traceparent` (eingehender Header, wird nicht als Attribut exportiert).

```
chat {model}               server   je Anfrage (aigw-proxy), bis zum letzten Byte bzw. Abbruch
├── auth                   internal Schlüsselprüfung (Fehler → Status ERROR, error.type)
├── route                  internal Modell → Route nachschlagen (aigw.model_group); die
│                                   Deployment-Wahl je Versuch steckt im Routing (AIGW-24 ff.)
├── plugins                internal Pre-Plugins (aigw.plugins.phase = request, aigw.plugins.count;
│                                   Reject → Status ERROR), siehe 12-plugins.md
├── chat {provider_model}  client   je Upstream-Versuch inkl. Retries/Fallbacks
│                                   (aigw-providers; bei Streams bis zu
│                                   den Antwort-Headern): server.address/port,
│                                   http.response.status_code, error.type (ErrorClass)
├── plugins                internal Post-Plugins (aigw.plugins.phase = response), nur wenn die
│                                   Kette Antwort-Haken hat; Stream-Haken ohne eigenen Span
└── Ereignis first_token            bei Streams, Attribut aigw.ttft_ms
```

Attribute des Wurzel-Spans (GenAI-Semantic-Conventions): `gen_ai.operation.name` (`chat`),
`gen_ai.system` (veraltet; `openai`, `anthropic`, `az.ai.openai`, `aws.bedrock`, `gcp.vertex_ai`,
`mistral_ai`, sonst der Anbieter-Bezeichner) und zusätzlich der Nachfolger
`gen_ai.provider.name` (F101; gleiche Werte, Azure als `azure.ai.openai`, Mistral seit AIGW-149
als `mistral`), `gen_ai.request.model`,
`gen_ai.request.max_tokens`, `gen_ai.response.model`, `gen_ai.usage.input_tokens`,
`gen_ai.usage.output_tokens`, `http.response.status_code`, `error.type`, dazu
`aigw.request_id`, `aigw.ingress`, `aigw.model_group`, `aigw.deployment` (zuletzt
verwendetes), `aigw.attempts`, `aigw.fallback`, `aigw.stream`, `aigw.ttft_ms`,
`aigw.usage_estimated`, `aigw.client_aborted`. Seit AIGW-149 zusätzlich Parameter,
`gen_ai.response.{id,finish_reasons}`, Cache-/Reasoning-Tokens sowie MCP-Spans nach MCP-Semconv;
Prompt- und Antwortinhalte nur per Opt-in (`observe.otlp.content`, E50) – siehe
[22-opentelemetry.md](22-opentelemetry.md).

### 12.3 Kontext und Sampling

- **Eingehend:** Ein gültiger W3C-`traceparent` (Version 00; `ff`, Null-IDs und Großbuchstaben
  werden verworfen) liefert Trace-ID und Eltern-Span (`accept_traceparent`).
- **Sampling** (Kopf-Sampling am Wurzel-Span, gilt für alle Kind-Spans): Mit übernommenem
  Kontext und `parent_based: true` entscheidet dessen Flag `sampled`; sonst
  `sampling_ratio`, deterministisch nach Trace-ID (untere 63 Bit, wie `TraceIdRatioBased`).
  Nicht gesampelte Spans tragen nur ihren Kontext und werden nicht exportiert.
- **Ausgehend** (`propagate: true`): Der Adapter setzt `traceparent` mit der Span-ID des
  Upstream-Versuchs und dem Sampling-Flag (`aigw_core::observe::current_traceparent`) – je
  Anbieterart (F98): standardmäßig nur an selbst betriebene Ziele (`vllm`, `ollama`,
  `openai-compatible`), nicht an externe Clouds (OpenAI, Azure, Anthropic, Bedrock, Vertex,
  Mistral). Überschreibbar je Deployment bzw. Modellgruppe mit
  `settings.propagateTraceContext: true|false`; `propagate: false` schaltet global ab.
- **Ein Trace je Lauf** (AIGW-139, `per_run: true`): Anfragen mit gültig signierter
  Laufkennung (`x-aigw-run`) gehören zum Trace des Laufs – Trace-ID = `run_id` (32 Hex-Zeichen),
  Eltern-Span = Lauf-Span (Span-ID = untere 8 Byte der `run_id`), der bei der Ausstellung entsteht.
  Ein eingehender `traceparent` wird dann nur als Attribut `aigw.client.traceparent` vermerkt;
  Sampling nach Trace-ID (für alle Spans eines Laufs gleich). Details:
  [19-lauf-kontrolle.md §14](19-lauf-kontrolle.md).
- **Client-Request-ID** (F11): `x-client-request-id` (sonst `x-request-id`) des Clients steht als
  `aigw.client_request_id` am Wurzel-Span und in `request_log.client_request_id`.
- **Export:** fertige Spans per `try_send` in einen begrenzten Kanal (`queue_capacity`); voll →
  verwerfen + `aigw_otlp_spans_dropped_total`. Ein Task sendet Batches (`batch_size`,
  spätestens nach `flush_interval_ms`); Fehler werden gezählt und geloggt.
  Beim Herunterfahren wird der Puffer noch exportiert (höchstens 5 s).
- **Wiederholung (F102, Traces und Logs):** `429`, `502`, `503`, `504`, Verbindungsfehler und
  Zeitlimit werden mit exponentiellem Backoff (Jitter 50–100 %) wiederholt, höchstens
  `observe.otlp.retry.max_attempts` (Standard 4) Versuche, Wartezeit
  `initial_backoff_ms` (500) bis `max_backoff_ms` (5000). `Retry-After` (Sekunden) wird
  beachtet; verlangt der Collector mehr als `max_backoff_ms` (oder ein HTTP-Datum), wird der
  Batch verworfen statt den Export (bei Logs: den Request-Log-Writer) zu blockieren. Zähler
  `aigw_otlp_export_retries_total{signal}`. Andere 4xx/5xx werden nicht wiederholt.
- **HTTP:** gemeinsamer Outbound-Baustein (`aigw-outbound`, 06 §4.1) mit den Vertrauensankern
  aus `upstream.*`, ohne Adressfilter (Collector = Startkonfiguration), keine Weiterleitungen.

### 12.4 Logs

`OtlpLogExporter` (implementiert `LogExporter`, aktiv mit `observe.otlp.logs.enabled`): ein
`LogRecord` je Anfrage aus dem aufbereiteten Request-Log-Batch, `event_name = aigw.request`,
Schweregrad nach Status (`INFO` < 400, `WARN` 4xx, `ERROR` 5xx), Attribute wie §12.2 bzw.
`aigw.*` (Latenz, TTFT, Cache, Key-/Team-/Org-ID, `client.address`). Body = maskierter
Payload als JSON-Text nur mit Inhaltsaufzeichnung (`observe.otlp.content`, veraltet
`logs.include_payload: true`; AIGW-149, [22-opentelemetry.md](22-opentelemetry.md) §7). Fehler zählen wie bei allen
Exportern in `aigw_log_export_errors_total` und zusätzlich in
`aigw_otlp_export_errors_total{signal="logs"}`.

### 12.5 Tests

- `crates/aigw-observe/tests/otlp.rs`: Fake-Collector (axum) mit unabhängigem
  Protobuf-Decoder; Traces durch den echten Proxy mit `Upstream` gegen einen Fake-OpenAI-Server
  (Wurzel- und Kind-Spans, GenAI-Attribute, TTFT-Ereignis, eingehender `traceparent` gesampelt
  und nicht gesampelt, Weitergabe an den Upstream, Fehlerstatus, abgeschaltete Übernahme und
  Weitergabe), Request-Log als OTLP-Logs, Fehlerzählung bei HTTP 500.
- `crates/aigw-observe/tests/otlp.rs` (F102): 503 mit `Retry-After` + 429 → Erfolg im dritten
  Versuch; `Retry-After` über `max_backoff_ms` → sofort verworfen; dauerhaft 503 → genau
  `max_attempts` Versuche; 400 → keine Wiederholung.
- `crates/aigw-observe/tests/otelcol.rs` (F103): **Gegentest gegen den offiziellen Collector**
  `otel/opentelemetry-collector-contrib:0.165.0` (`AIGW_TEST_OTELCOL=docker scripts/check.sh`;
  OTLP/HTTP-Empfänger, file-Exporter als OTLP-JSON). Geprüft wird, was der Collector dekodiert
  hat: Ressource (`service.name`, `telemetry.sdk.name`), Span-Baum (Trace-ID, Eltern-IDs inkl.
  übernommenem `traceparent`, Art SERVER/CLIENT, Kind-Spans auth/route/Upstream-Versuch),
  GenAI-Attribute (`gen_ai.system` + `gen_ai.provider.name`, Usage, Status), Log-Eintrag mit
  `eventName = aigw.request`, Schweregrad und Attributen. Ohne Schalter übersprungen.
- `crates/aigw-observe/tests/otel_callsite.rs`: Callsites abgeschaltet, solange inaktiv.
- `scripts/runtime-smoke.sh`: Binary mit lokalem Fake-Collector (python3) – Traces und Logs
  kommen als Protobuf an; `/metrics` mit Gateway-, Snapshot- und OTLP-Metriken.

## 13. Dashboards und Log-Explorer (AIGW-46)

Lese-API: [08-admin-api.md](08-admin-api.md) §5.11. Hier: Datenbasis, Aggregation, Messwerte.

### 13.1 Datenbasis (Migration `0005_analytics.sql`)

- **Stunden-Rollups** `usage_rollup_hour`: gleiche Spalten und gleicher Schlüssel wie
  `usage_rollup`, Bucket = Stundenbeginn (UTC). Der Writer schreibt im **selben Batch** (eine
  Transaktion) zusätzlich die je Stunde zusammengefassten Deltas als additiven UPSERT –
  `aigw_store`-intern, der Writer in `aigw-observe` bleibt unverändert. Bestehende
  Minuten-Rollups übernimmt die Migration. Aufbewahrung wie Minuten-Rollups (gelöscht wird
  eine Stunde erst, wenn sie ganz vor der Frist liegt).
- **TTFT-Histogramm** `ttft_le_25` … `ttft_inf` in beiden Rollup-Tabellen (Grenzen wie
  Latenz, nur Anfragen mit TTFT, d. h. Streams). Ältere Zeilen haben 0 → `ttft_p95 = null`.
- `request_log.attempts` (JSON-Array der Upstream-Versuche: Modellgruppe, Deployment,
  Fehlerklasse, Upstream-Status, Dauer) und `request_log.client_request_id`
  (`x-request-id`/`x-client-request-id` des Clients; nur sichtbares ASCII, höchstens 128
  Zeichen). Ältere Einträge: leer.
- `request_log.parent_request_id` (F191, AIGW-73: Spalte, Index und Store-Filter
  `LogQuery::parent_request_id`): auslösende Anfrage, z. B. das Embedding des semantischen
  Caches (seit AIGW-76 befüllt; Log-Explorer `parentRequestId`, `cache=cache-embedding`).
- Migration `0004_observe.sql` (AIGW-76, beide Dialekte): `request_log.error_class` (Index
  `(error_class, at)` nur für gesetzte Werte), `request_log.trace_id` (Index nur für gesetzte
  Werte), `request_log.guardrails` (JSON) sowie `error_class` als Schlüsselspalte beider
  Rollup-Tabellen (SQLite: Tabellen neu angelegt und umkopiert, Postgres: Primärschlüssel
  ersetzt) und `payload_mode`/`expose_reasoning` an Organisation, Team, API-Key.
- Indizes: `usage_rollup (api_key_id|organization_id, bucket_start)`, je Dimension auf
  `usage_rollup_hour`, `request_log (organization_id|model_group|deployment_id, at)` und
  `request_log (client_request_id)`.

### 13.2 Abfrage

`Store::query_rollups` zerlegt `[from, to)` in Abschnitte: ganze Stunden aus
`usage_rollup_hour`, angebrochene Stunden am Rand aus `usage_rollup`. Bei Schritten unter
einer Stunde (`1m`, `5m`) nur Minuten. Jeder Abschnitt ist **eine** `GROUP BY`-Abfrage
(`(bucket_start / step) * step`, Gruppenspalte, `SUM` je Zählspalte); die Teilergebnisse
addiert der Store. Ein Dashboard über 7 Tage liest damit ≈ 168 statt ≈ 10 000 Minuten je
Schlüssel.

- **Zeitraum:** Standard die letzten 24 h; höchstens 400 Tage. Ränder werden auf Minuten,
  bei Zeitreihen auf `step` ausgerichtet (an der Epoche, d. h. Tage in UTC).
- **Schrittwahl:** ohne `step` der kleinste aus `1m`, `5m`, `15m`, `1h`, `1d` mit höchstens
  200 Punkten (1 h → `1m`, 6 h → `5m`, 24 h → `15m` (F141), 7 Tage → `1h`, 30 Tage → `1d`); ein
  expliziter `step` darf höchstens 1500 Punkte ergeben (sonst `400`). Punkte sind lückenlos
  (Zähler 0, Quoten/Latenzen `null`).
- **Tage in `billing.timezone` (F143):** `1d` beginnt um Mitternacht der Abrechnungszeitzone
  (wie Budgets und Kalender-Limits; Sommerzeit: 23/25-Stunden-Tage). Abgefragt wird dann in
  Stunden (bzw. 15/1 Minuten, wenn die Zone keinen vollen Stundenversatz hat) und im Speicher
  auf die Tagesgrenzen gefaltet; in UTC unverändert direkt in Tagen.
- **Fehlerklassen (F47):** `groupBy`/`dimension=error_class` und Filter `errorClass` auf
  Rollups und Rohlog.
- **Top-N + „other“:** erst Gesamtsummen je Gruppe im Zeitraum (Rang), dann die Zeitreihe mit
  `CASE WHEN spalte IN (…) THEN … ELSE '__other__' END` als Gruppe – die Datenbank liefert
  höchstens N + 1 Gruppen je Bucket, auch bei Tausenden Keys. Rang: summierbare Kennzahlen
  (Anfragen, Tokens, Kosten, Fehler) nach dem Wert, Quoten und Latenzen nach Anfragen.
- **Anbieter** stehen nicht in den Rollups: Gruppierung und Filter bilden Deployments über die
  **aktuelle** Konfiguration auf Anbieter ab (gelöschte Deployments → `unknown`). Im Rohlog
  steht der Anbieter direkt.
- **Kennzahlen:** `requests`, `tokens` (Eingabe + Ausgabe), `input_tokens`, `output_tokens`,
  `cost`, `errors`, `error_rate`, `cache_hit_rate` (Treffer im Antwort-Cache / Anfragen),
  `latency_avg`, `latency_p50|p95|p99`, `ttft_p95`.
- **KPIs** (`summary`): Zeitraum und gleich lange Vorperiode direkt davor; `deltaPercent` =
  (Wert − Vorwert) / Vorwert · 100, auch für Quoten (relativ); Quoten zusätzlich mit
  `deltaPoints` = (Wert − Vorwert) · 100 in Prozentpunkten (F144); `null` ohne Vorwert.
- **Geltungsbereich (F146/F147):** an eine Organisation gebundene Rollen sehen auch Anfragen
  von Keys ohne Team ihrer Organisation (Filter `team_id IN (…) OR (team_id leer AND
  organization_id IN (…))`); `clientIp` nur für `admin`/`auditor` (08 §5.11).

### 13.3 Perzentile aus Histogrammen

Wie Prometheus `histogram_quantile` (`aigw_store::analytics::histogram_quantile`): Rang
`q · n`, erster Bucket mit kumulierter Anzahl ≥ Rang, darin **linear interpoliert** zwischen
Unter- und Obergrenze (Annahme: gleichverteilt; der erste Bucket beginnt bei 0 ms). Fällt der
Rang in den `+Inf`-Bucket, ist das Ergebnis 60 000 ms (Untergrenze). Die Genauigkeit ist durch
die Bucket-Grenzen beschränkt (z. B. p95 irgendwo in 250–500 ms → Fehler bis ±125 ms). Über
Gruppen und Zeit wird erst summiert, dann das Quantil gebildet (exakt bezüglich der Buckets,
kein Mitteln von Perzentilen).

### 13.4 Messwerte

Buildbox (x86-64, 8 vCPU), Release, `AIGW_ANALYTICS_PERF=1 cargo test --release -p aigw-admin
--test analytics_perf -- --nocapture --test-threads 1`: **1 Mio. Minuten-Rollups** über 7 Tage
(100 Keys, 12 Teams, 6 Modellgruppen, 12 Deployments; ≈ 100 Zeilen je Minute) und **500 000
Rohlogs**, Antwortzeit über HTTP inkl. Rechteprüfung und Namensauflösung, Median aus 5 Läufen.
Postgres 17 im Docker-Container auf derselben Box.

| Abfrage | SQLite (Datei) | Postgres 17 |
|---|---|---|
| `summary` 7 Tage (mit Vorperiode) | 42 ms | 31 ms |
| `timeseries` 7 Tage `requests` (auto → 1h) | 12 ms | 12 ms |
| `timeseries` 7 Tage `cost`, `groupBy=model_group` | 32 ms | 37 ms |
| `timeseries` 7 Tage `latency_p95`, `groupBy=key` (Top 5 von 100) | 63 ms | 48 ms |
| `timeseries` 7 Tage `ttft_p95`, `groupBy=provider` | 56 ms | 34 ms |
| `top` 7 Tage Keys nach Kosten | 20 ms | 19 ms |
| `summary` / `timeseries groupBy=team` 7 Tage, team-scoped viewer | 7 / 8 ms | 13 / 17 ms |
| `timeseries` 24 h `requests` (auto → 5m, nur Minuten-Rollups, ≈ 144 000 Zeilen) | **380 ms** | 79 ms |
| `request-logs` Seite 1 / Seite 2 (Cursor) | 1,8 / 1,6 ms | 7,0 / 3,6 ms |
| `request-logs?status=error` / `modelGroup` + 24 h / `clientRequestId` | 6,7 / 1,7 / 0,8 ms | 5,2 / 3,6 / 2,8 ms |

**Nachmessung AIGW-73** (getrennte Treiber, Postgres mit `UUID`/`TIMESTAMPTZ`, F7): gleiche
Messung, alter Stand (vor AIGW-73) und neuer Stand direkt nacheinander auf der geteilten,
ausgelasteten Buildbox (Absolutwerte daher nur untereinander vergleichbar), Median aus 5 Läufen:

| Abfrage | SQLite alt → neu | Postgres alt → neu |
|---|---|---|
| `summary` 7 Tage | 28,1 → 29,1 ms | 17,5 → 21,1 ms |
| `timeseries` 7 Tage `requests` (1h) | 7,5 → 6,8 ms | 5,1 → 7,6 ms |
| `timeseries` 7 Tage `cost`, `groupBy=model_group` | 30,5 → 27,8 ms | 26,8 → 24,0 ms |
| `timeseries` 7 Tage `latency_p95`, `groupBy=key` | 38,9 → 37,1 ms | 30,1 → 26,8 ms |
| `timeseries` 7 Tage `ttft_p95`, `groupBy=provider` | 27,9 → 27,9 ms | 25,3 → 22,0 ms |
| `top` 7 Tage Keys nach Kosten | 11,6 → 11,7 ms | 13,9 → 10,1 ms |
| `timeseries` 24 h `requests` (5m) | 317,9 → 309,1 ms | 52,8 → 51,8 ms |
| `summary` / `timeseries groupBy=team`, team-scoped | 7,7 / 9,1 → 8,0 / 9,3 ms | 7,5 / 6,6 → 6,1 / 6,6 ms |
| `request-logs` Seite 1 / Seite 2 | 1,5 / 1,7 → 2,0 / 2,3 ms | 2,5 / 2,7 → 2,3 / 2,4 ms |
| `request-logs?status=error` / `modelGroup` + 24 h / `clientRequestId` | 2,2 / 1,7 / 0,7 → 5,0 / 1,8 / 1,5 ms | 4,6 / 3,1 / 1,9 → 3,4 / 2,6 / 2,0 ms |

Ergebnis: im Rahmen der Messschwankung unverändert (Läufe derselben Version streuen auf der
geteilten Box um ±30 %). Postgres gruppiert Zeitreihen nach dem Roh-Bucket (`bucket_start`)
und fasst auf den Schritt im Speicher zusammen; ein erster Versuch mit `date_bin(…)` je Zeile
war bei 24 h/5 min deutlich langsamer (84 statt 56 ms).
| `request-logs` team-scoped | 1,4 ms | 3,5 ms |

Ziel < 200 ms für Dashboard-Abfragen über 7 Tage: eingehalten (Stunden-Rollups). Ohne
Stunden-Rollups lagen dieselben 7-Tage-Abfragen bei rund 0,5–1 s. Summiert werden nur die
Spalten, die die Kennzahl braucht (`RollupQuery::columns`; Zeitreihe 24 h vorher 650 ms
SQLite / 520 ms Postgres). Offen: Schritte unter einer Stunde über 24 h auf SQLite (380 ms) –
möglich wäre eine dritte Stufe mit 5-Minuten-Rollups. Schreiben (Seed): 1 Mio. Rollups in
16 s (SQLite) bzw. 43 s (Postgres) inkl. Stunden-Rollups.

### 13.5 Tests

- `crates/aigw-admin/tests/analytics_api.rs` (SQLite Speicher/Datei, Postgres): Zeitreihen über
  Stunden- und Minuten-Rollups inkl. angebrochener Stunden und doppelt geschriebener Minute,
  Schrittwahl, Kosten exakt, KPIs mit Vorperiode, Top-N + `__other__`, Perzentile, TTFT,
  Anbieter, Rangliste mit Anteil, Fehlerfälle; Geltungsbereiche (team-scoped viewer, org-admin,
  globale Rollen; `403` bei fremdem Team/Key); Log-Explorer mit Cursor (inkl. gleicher
  Zeitpunkte), allen Filtern, Namen, Versuchen; Payload nur `admin`/`auditor`
  (`payloadStatus`, `403`/`404` der Payload-Route); Aufbewahrung der Stunden-Rollups.
- Einheiten: Abschnittszerlegung, Interpolation, Schrittwahl, Status-/Cursor-Parser,
  `ReadPayload` in `rbac.rs`.
- Last: `crates/aigw-admin/tests/analytics_perf.rs` (nur mit `AIGW_ANALYTICS_PERF=1`).

## 14. Kostenanalyse (AIGW-117)

Lese-API: `GET /admin/api/v1/costs/{summary,breakdown,budgets,export}` (OpenAPI-Tag `costs`),
UI-Seite „Kosten“ (`/costs`). Der gestapelte Kostenverlauf nutzt unverändert
`/analytics/timeseries?metric=cost&groupBy=…` (§13.2) – keine zweite Zeitreihen-Abfrage.

### 14.1 Datenbasis (Migration `0013_cost_breakdown.sql`)

- Beide Rollup-Tabellen bekommen acht additive Zählspalten (SQLite `INTEGER`, Postgres
  `BIGINT`, Standard 0): Kosten je Token-Art (`cost_input` = Eingabe ohne Cache,
  `cost_cache_read`, `cost_cache_write`, `cost_output` inkl. Reasoning), `cache_read_saved`,
  `plugin_cost`, `plugin_input_tokens`, `plugin_output_tokens`. Ältere Zeilen behalten 0 – ihre
  Kosten erscheinen als „nicht aufgeschlüsselt“.
- Quelle ist `RequestRecord.cost_breakdown` (`aigw_core::observe::CostBreakdown`), berechnet im
  Abschluss der Limits (`Admission::complete`) mit demselben Preis wie `cost`
  (`aigw_billing::cost_with_breakdown`): Teile je Art abgerundet, die Summe rechnet weiter exakt
  wie bisher. Embedding-Aufrufe des semantischen Caches (F191) werden ebenso aufgeschlüsselt.
- **Ersparnis durch Prompt-Caching des Anbieters** = gelesene Cache-Tokens × (Eingabepreis −
  Cache-Lesepreis), exakt zum Preis der Anfrage; ohne eigenen `cachedInput`-Preis 0.
- **Plugin-Kosten** (`RequestRecord.plugin_cost`/`plugin_usage`, AIGW-89/S-13: Prüfmodell von
  `content-safety`, Wiederholungen von `schema-guard`) stehen damit erstmals getrennt in den
  Rollups.
- Agent-/Workload-Identitäten (AIGW-115) sind immer einem API-Key zugeordnet – Kosten je
  Identität zeigt die Dimension `key`. Eine eigene Rollup-Schlüsselspalte wäre ein Umbau des
  Primärschlüssels beider Tabellen; bewusst nicht ergänzt.
- Indizes: unverändert ausreichend. Kostenabfragen über Tage lesen die Stunden-Rollups mit den
  Dimensionsindizes aus §13.1; Budget-Prognosen filtern je Ebene auf Team/Organisation/Key
  (Index `(…, bucket_start)`).

### 14.2 Kennzahlen (`summary`) und Kostentreiber (`breakdown`)

- Standard-Zeitraum 30 Tage (höchstens 400), Vorperiode gleich lang direkt davor; Filter wie
  Analytics (Name oder ID: `organization`, `team`, `key`, `modelGroup`, `deployment`,
  `provider`).
- `total` und `costPerRequest` als `CostDelta` (Betrag, Vorperiode, Delta absolut, Delta in %);
  Kosten je 1000 Eingabe-Tokens = (Eingabe + Cache lesen + Cache schreiben) / Eingabe-Tokens,
  je 1000 Ausgabe-Tokens = Ausgabe / Ausgabe-Tokens.
- Aufschlüsselung `breakdown`: Eingabe, Cache lesen, Cache schreiben, Ausgabe, Plugins und
  Rest (`other`: Preise je Anfrage, Bild, Audio-Minute, Zeichen, ältere Daten; nie negativ –
  Rundung der Teile). Summe = Gesamtkosten.
- **Ersparnis durch den Antwort-Cache des Gateways (Schätzung):** Treffer haben Usage und
  Kosten 0 (14-cache.md). Geschätzt wird je Modellgruppe: Treffer × (Kosten − Plugin-Kosten) /
  bezahlte Anfragen (Anfragen − Treffer − Fehler) im Zeitraum. Treffer einer Modellgruppe ohne
  bezahlte Anfrage zählen als `gatewayCacheHitsUnestimated`. Die UI kennzeichnet den Wert als
  Schätzung.
- `breakdown?dimension=…` (alle Analytics-Dimensionen außer `error_class`): je Gruppe Kosten mit
  Vorperiode, Anteil, Anfragen, Tokens, Kosten je Anfrage und Plugin-Anteil; absteigend nach
  Kosten, Gruppen nur der Vorperiode ebenfalls (Delta −100 %).

### 14.3 Budgets mit Prognose (`budgets`)

- Liste wie `/usage/budgets` (Leserecht auf das Ziel, Verbrauch aus `budget_usage`) plus
  `health` (`ok`, `warning` ab der ersten Warnschwelle, `at_risk` bei erwarteter
  Überschreitung, `exhausted`) und `forecast`:
  - `method=average` (Standard): Kosten der letzten `lookbackDays` Tage (1–90, Standard 7; auch
    vor dem Periodenbeginn) aus den Rollups, je Ebene **eine** gruppierte Abfrage;
  - `method=linear`: Verbrauch / verstrichene Zeit seit Periodenbeginn.
  - Nutzerbudgets (`level=user`): Durchschnitt und Burn-down über die Rollup-Spalte `user_id`
    (wirksamer Nutzer, seit AIGW-191/192).
  - `projected` = Verbrauch + Rate × Restzeit bis Periodenende (fehlt bei `total`),
    `exceedsAt` = Zeitpunkt, an dem der Betrag erreicht wird, falls vor Periodenende.
- Mit `level` und `target` (Name oder ID) zusätzlich `burnDown`: kumulierte Kosten laut Rollups
  je Kalendertag (Tagesbudgets je Stunde) bis jetzt, danach die Prognose je Abschnitt. Der
  Verlauf stammt aus den Rollups, „verbraucht“ aus dem Ledger – kleine Abweichungen (Abgleich-
  intervall, Aufbewahrung) sind möglich.

### 14.4 Chargeback-Export (`export`)

- `dimension` (Standard `team`), `granularity` `total|day|week|month` (Standard `month`,
  Kalender in `billing.timezone`), `format` `csv|json`, Zeitraum und Filter wie oben.
- Gestreamt: je Abschnitt eine gruppierte Rollup-Abfrage, die Zeilen gehen sofort hinaus
  (Speicher ≈ ein Abschnitt). CSV (RFC 4180, CRLF) mit Kopfzeile `period_start, period_end,
  dimension, key, name, organization, team, cost_center`, dann `label.<name>` und
  `meta.<name>` der **sichtbaren** Objekte der Dimension, dann `requests, input_tokens,
  output_tokens, cached_tokens, cost, plugin_cost, currency`. JSON: Objekt mit `rows`.
  `Content-Disposition: attachment; filename="aigw-kosten-<dimension>-<von>-<bis>.<ext>"`.
- Kostenstelle: `spec.metadata[billing.cost_center_key]` vom Key, sonst Team, sonst
  Organisation. Textfelder, die mit `=`, `+`, `-`, `@`, Tab oder CR beginnen, werden mit `'`
  entschärft (Formel-Injektion in Tabellenkalkulationen).
- Beträge exakt als Dezimaltext, `currency` = `billing.currency` (nur Beschriftung).

### 14.5 Geltungsbereich und Tests

- Wie Analytics (§13.2, F146/F147): eingeschränkte Rollen sehen nur ihre Teams und – mit an die
  Organisation gebundener Rolle – teamlose Keys ihrer Organisation; ausdrücklich gewählte fremde
  Teams/Keys → `403`. Der Export zeigt auch Label-/Metadaten-Spalten nur sichtbarer Objekte.
- `crates/aigw-admin/tests/costs_api.rs` (SQLite, Postgres): Kennzahlen, Aufschlüsselung,
  Ersparnisse, Plugin-Kosten, Kostentreiber mit Vorperiode, Export CSV/JSON (Abschnitte,
  Kostenstelle mit Vererbung, Labels, Formel-Schutz), Budgets mit Prognose und Burn-down,
  Rollen (Team-Betrachter, Org-Admin), Fehlerfälle. Einheiten in `costs.rs` (Prognose,
  Schätzung, Abschnitte, CSV) sowie `aigw-billing` (Aufschlüsselung), `aigw-observe`
  (Rollup-Felder) und `aigw-proxy/tests/limits.rs`. UI: `ui/e2e/tests/aigw117.spec.js`.

## 15. Hinweise an die Anwendung (AIGW-177, E56)

**Anlass:** Entfernte das Gateway ein Tool (Tool-Richtlinie `block-strip` bzw. nicht freigegeben), stand das weder
im Body noch in einem Header – wer sich über ein fehlendes Tool wunderte, musste in der Admin-UI nachsehen. Dasselbe
galt für verworfene Parameter, maskierte Inhalte und andere Eingriffe. Hinweise machen sie für die Anwendung sichtbar.

### 15.1 Codes

| Code | Auslöser | `source` | `items` (nur `detail: full`) |
|---|---|---|---|
| `tools-removed` | Tool-Richtlinie `block-strip` bzw. nicht freigegeben (Anfrage) | `tool-policy` | Tool-Namen |
| `tool-choice-changed` | erzwungenes Tool entfernt → `auto`, keine Tools mehr → entfällt | `tool-policy` | alt, neu (`tool:<name>`, `auto`, `-` …) |
| `tool-call-blocked` | Tool-Aufruf des Modells unterbunden (zusätzlich `x-aigw-guardrail: tool-policy`) | `tool-policy` | Tool-Namen |
| `tools-hidden` | gesperrte Tools aus `/mcp tools/list` ausgeblendet | `tool-policy` | volle Namen `<server>__<tool>` |
| `params-dropped` | Parameter bei der Übersetzung für den Anbieter verworfen/angepasst (Übersetzungsverluste) | Anbieterart (`anthropic`, `bedrock` …) | Verlusttexte |
| `fields-dropped` | unbekannte Felder verworfen (Anfrage an den Anbieter oder Antwort an den Client) | Anbieterart bzw. `response` | Verlusttexte |
| `betas-dropped` | `anthropic-beta` des Clients verworfen (`settings.clientBetas`) | `client-betas` | Beta-Kennungen |
| `content-masked` | Guardrail `mask`/`redact`/`pseudonymize` (PII, auch MCP-Argumente/-Ergebnisse) | Plugin | Kategorien |
| `content-modified` | Guardrail `strip`/`defang` (unsichtbare Zeichen, Links) | Plugin | Kategorien |
| `output-retried` | Schema-Prüfung fordert die Antwort neu an (`retry`) | Plugin | Kategorien |
| `params-changed` | `request-transform` setzt, überschreibt oder deckelt Parameter | `request-transform` | Parameternamen |
| `reasoning-hidden` | Reasoning nicht an den Client (`exposeReasoning: false`) | `expose-reasoning` | – |

Nicht als Hinweis, weil es eigene Header gibt: Cache-Treffer (`x-aigw-cache`), Fallback (`x-aigw-fallback`,
`x-aigw-fallback-skipped`), Puffern für Ausgabe-Plugins (`x-aigw-buffered`), Ablehnungen (Fehlerantwort,
`x-aigw-guardrail`). Reine Signale (`flag`, `log-only`, `skip`) verändern nichts und sind keine Hinweise.

### 15.2 Ausgabe

- **Header `x-aigw-notice`**, je Hinweis ein Wert: `tools-removed; count=1; source="tool-policy"; items="search,exec"`.
  Werte sind sichtbares ASCII; Nicht-ASCII, `"`, `%`, `\` und `,` in Namen sind prozentkodiert (UTF-8). Höchstens
  16 Hinweise je Anfrage (weitere: `aigw_notices_dropped_total`), höchstens 20 Namen je Hinweis, Wert ≤ 512 Bytes
  (gekürzt mit `%E2%80%A6`). Gleiche Hinweise (Code + Quelle) werden zusammengefasst (Retries/Fallbacks einmal).
- **Streams:** Header gehen vor dem ersten Byte – Hinweise aus der Anfrage-Phase (Tools, Parameter, Maskierung der
  Eingabe) sind dabei; spätere (Maskierung im Stream, unterbundener Tool-Aufruf im Stream) nur im Request-Log.
- **MCP:** `tools/list` und `tools/call` tragen `_meta.aigw.notices` (JSON wie im Request-Log; vorhandenes `_meta`
  bleibt), bei JSON-Antworten zusätzlich den Header. Bei SSE-Antworten von `tools/call` nur `_meta`.
- **Body (optional):** `observe.notices.body: true` fügt `aigw_notices` in JSON-Antworten im OpenAI-Format ein
  (Chat, Responses, Embeddings, Bilder; nicht Anthropic, nicht im Stream). Standard aus, weil strikte Clients
  unbekannte Felder ablehnen können.
- **CORS:** Die Datenebene setzt keine CORS-Header; wer sie per Reverse Proxy ergänzt, gibt `x-aigw-notice` mit
  `Access-Control-Expose-Headers` frei.

### 15.3 Erfassen

- Sammelstelle je Anfrage `aigw_core::notice::Notices` (geteilt mit dem Recorder). Die Pipeline führt jeden
  Endpunkt in `aigw_core::notice::scope` aus; tiefe Stellen melden mit `notice::emit` – die Anbieter-Adapter
  unverändert über ihre Übersetzungsverluste (`Upstream::build_with` → `emit_losses`). Außerhalb eines Bereichs
  ist `emit` wirkungslos. Modellaufrufe von Plugins (Prüfmodell, Embedding des semantischen Caches) laufen im
  Bereich der Anfrage – ihre Übersetzungsverluste erscheinen ebenfalls.
- Guardrail-Treffer mit verändernden Aktionen werden beim Abschluss abgeleitet (`from_guardrails`).
- Die Tool-Richtlinie hält einen Klon der Sammelstelle für Streams, die nach dem Bereich weiterlaufen.

### 15.4 Nachvollziehbarkeit

- **Request-Log:** `notices` in `request_log.metadata` (`{"notices": […]}`, bisher immer `{}`) – keine Migration;
  Admin-API `notices` an Logeinträgen, Log-Explorer „Hinweise an die Anwendung“.
- **Metrik:** `aigw_notices_total{code}`, `aigw_notices_dropped_total` (prozessweit; `/mcp tools/list` ohne
  Request-Log-Eintrag zählt direkt).
- **Tracing:** Span-Attribut `aigw.notices` (Codes, kommagetrennt) am Wurzel-Span der Anfrage bzw. des Tool-Aufrufs.

### 15.5 Konfiguration (`observe.notices`, YAML/Umgebung/Startwerte-UI)

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `headers` | `true` | Header `x-aigw-notice` und MCP `_meta.aigw.notices` |
| `detail` | `full` | `full`: mit Namen; `codes`: Code, Anzahl, Quelle |
| `body` | `false` | `aigw_notices` in OpenAI-JSON-Antworten |

Eine Abschaltung je Key/Team gibt es nicht: Hinweise enthalten nur Namen, die der Client selbst geschickt hat
(Tools, Parameter), bzw. Plugin-/Richtliniennamen und Kategorien – nie Inhalte.
