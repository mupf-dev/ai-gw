# SymphonAI – OpenTelemetry: GenAI-/MCP-Konventionen, Metriken, Kontext, Inhalte (AIGW-149)

Stand: 2026-12-10 · Status: umgesetzt (Entwurf zur Durchsicht)
Grundlage: [07-beobachtung.md](07-beobachtung.md) §12 (Traces und Logs, AIGW-45),
[15-mcp-gateway.md](15-mcp-gateway.md), [19-lauf-kontrolle.md](19-lauf-kontrolle.md) §14 (Trace je Lauf),
Entscheidung E50 in [00-entscheidungen.md](00-entscheidungen.md).

Dieses Kapitel ergänzt §12 aus Kapitel 07. Dort stehen Wire-Format, Export, Wiederholung und
Sampling. Hier steht, was AIGW-149 an Semantik, Metriken, Kontextweitergabe und
Inhaltsaufzeichnung hinzufügt.

## 1. Bestand vorher → nachher

| Bereich | Vorher (0.10.0) | Nachher (AIGW-149) |
|---|---|---|
| Semconv-Stand | GenAI-Attribute aus semantic-conventions v1.37 | GenAI-Semconv **v0.1.0** (eigenes Repository `semantic-conventions-genai`, abhängig von semantic-conventions v1.45.0); Anbieterwerte nachgezogen (`mistral`) |
| Wurzel-Span (Chat) | Operation, Anbieter, Modelle, `max_tokens`, Usage | zusätzlich `gen_ai.request.{stream,temperature,top_p,top_k,frequency_penalty,presence_penalty,seed,choice.count,stop_sequences}`, `gen_ai.response.{id,finish_reasons}`, `gen_ai.usage.{cache_read.input_tokens,cache_write.input_tokens,reasoning.output_tokens}` |
| MCP-Spans | Wurzel `mcp tools/call <server>__<tool>` mit `gen_ai.operation.name = chat` (falsch), kein Client-Span | Server-Span `tools/call <server>__<tool>` nach MCP-Semconv (`mcp.*`, `jsonrpc.request.id`, `gen_ai.operation.name = execute_tool`, `gen_ai.tool.name`, `rpc.status_code`); Client-Span je Upstream-Aufruf (`{methode} {tool}`) |
| Kontext | `traceparent` an Anbieter (F98) und MCP-Upstreams (HTTP-Header) | zusätzlich `tracestate`; MCP: Kontext in `params._meta` (SEP-414), eingehend aus `params._meta` übernommen |
| Metriken | nur Prometheus (`aigw_*`) | optional **OTLP-Metriken** nach Semconv (§5), Prometheus unverändert |
| Logs | OTLP-Logs, `gen_ai.operation.name` immer `chat` | MCP-Einträge mit `execute_tool`, Embeddings `embeddings`; Body über die gemeinsame Inhaltsstufe (§7) |
| Inhalte | keine in Spans; Logs-Body mit `logs.include_payload` | Opt-in `observe.otlp.content: off\|masked\|full` für Spans und Logs, begrenzt durch den Payload-Modus (E50) |
| Sampling | Kopf-Sampling, parent-based, Ratio, Trace je Lauf | geprüft, unverändert (§6) |
| Admin-UI | Startwerte `observe.otlp.*` (ohne Metriken/Inhalte) | zusätzlich `observe.otlp.metrics.*` und `observe.otlp.content` (Auswahl mit PII-Hinweis) |

## 2. Stand der Semantic Conventions

Die GenAI-Konventionen liegen seit 2026 in einem eigenen Repository
(`open-telemetry/semantic-conventions-genai`, Release v0.1.0); die Seiten unter
opentelemetry.io/docs/specs/semconv/gen-ai/ verweisen nur noch dorthin. Alle Attribute und
Metriken sind im Status **Development**. Umgesetzt wurde nur, was dort definiert ist. Wichtige
Abweichungen vom Auftragstext, die sich aus dem aktuellen Stand ergeben:

- `gen_ai.client.token.usage` (Histogramm mit `gen_ai.token.type`) gibt es nicht mehr. Ersetzt
  durch die Histogramme `gen_ai.client.inference.operation.{input,output}_tokens` und die Zähler
  `gen_ai.client.inference.usage.*`.
- `gen_ai.client.operation.duration` gilt nicht mehr für Inferenz und Embeddings. Ersetzt durch
  `gen_ai.client.inference.duration` bzw. `gen_ai.client.embeddings.duration`.
- `gen_ai.system` ist veraltet, `gen_ai.provider.name` Pflicht. SymphonAI setzt beide weiter
  (F101), `gen_ai.system` mit den alten Werten (`az.ai.openai`, `mistral_ai`) für bestehende
  Dashboards. `gen_ai.provider.name` folgt v0.1.0 (`azure.ai.openai`, `mistral`, `ollama`;
  vLLM, OpenAI-kompatibel und Mock ohne festgelegten Wert behalten ihren Bezeichner).
- Strukturierte Attribute (`gen_ai.input.messages` …, `gen_ai.response.finish_reasons`) sind
  **strukturierte Werte** (`AnyValue` als `array`/`kvlist`), keine JSON-Zeichenketten.

## 3. Spans

```
chat {model}                server   Anfrage (Proxy) – GenAI-Attribute, Inhalte (Opt-in)
├── auth / route / plugins  internal
└── chat {provider_model}   client   je Upstream-Versuch (Retries/Fallbacks)

tools/call {server}__{tool} server   MCP-Tool-Aufruf am Gateway (/mcp)
├── …                                Auflösung, Lauf-Kontrolle, Guardrails
└── tools/call {tool}       client   Aufruf beim Upstream-MCP-Server (auch initialize,
                                     tools/list, resources/read, prompts/get …)
```

**Wurzel-Span (`chat {model}`, SERVER).** Zusätzlich zu §12.2 aus Kapitel 07, jeweils nur wenn
gesetzt:

| Attribut | Quelle |
|---|---|
| `gen_ai.request.stream` | Anfrage |
| `gen_ai.request.temperature`, `top_p`, `top_k`, `frequency_penalty`, `presence_penalty`, `seed` | IR `sampling` |
| `gen_ai.request.choice.count` | `n`, nur wenn ≠ 1 |
| `gen_ai.request.stop_sequences` | Liste |
| `gen_ai.response.id` | Antwort bzw. erstes Stream-Ereignis |
| `gen_ai.response.finish_reasons` | Liste je Wahl: `stop`, `length`, `tool_call`, `content_filter`, sonst der Grund des Anbieters (`refusal`, `pause_turn` …); fehlt er, `interrupted` (Abbruch durch den Client) bzw. `error` |
| `gen_ai.usage.cache_read.input_tokens`, `cache_write.input_tokens`, `reasoning.output_tokens` | Usage (in `input_tokens`/`output_tokens` enthalten) |

**Versuchs-Span (`chat {provider_model}`, CLIENT).** Wie bisher plus `gen_ai.request.stream`.
Abweichung: Die Semconv sieht einen CLIENT-Span für die logische Operation *inklusive*
Wiederholungen vor. SymphonAI behält je Versuch einen Span (wichtiger für Fallback-Analysen);
die logische Operation bildet der Wurzel-Span ab.

**MCP-Server-Span (`tools/call {server}__{tool}`, SERVER)** nach MCP-Semconv:
`mcp.method.name = tools/call`, `gen_ai.operation.name = execute_tool`, `gen_ai.tool.name`
(Name im Namensraum), `jsonrpc.request.id`, `mcp.session.id`, `mcp.protocol.version`,
`network.transport = tcp`, `network.protocol.name = http`, `http.response.status_code`
(Statusäquivalent), bei JSON-RPC-Fehlern `rpc.status_code` und `error.type` = Code mit Status
ERROR, bei `isError` des Tools `error.type = _OTHER`. Dazu `aigw.mcp.server`, `aigw.mcp.outcome`,
`aigw.mcp.auth.*` (Konzept 20) und Lauf-Attribute. Keine `gen_ai.request.model`/Usage mehr.

**MCP-Client-Span (CLIENT)** im MCP-Client (`aigw-mcp`) für jede Anfrage an einen Upstream:
`mcp.method.name`, `gen_ai.tool.name` bzw. `gen_ai.prompt.name`, `gen_ai.operation.name =
execute_tool` bei `tools/call`, `jsonrpc.request.id`, `mcp.protocol.version`, `mcp.session.id`
(Session beim Upstream), `server.address`/`server.port`, `network.transport`,
`network.protocol.name` (HTTP-Transporte), `aigw.mcp.server`; Fehler wie oben bzw. `timeout`.

## 4. Kontextweitergabe

- **Eingehend:** `traceparent` wie bisher. Neu: ein gültiger `tracestate` (≤ 512 Zeichen,
  druckbares ASCII) gehört zum übernommenen Kontext. Am MCP-Endpunkt hat ein Kontext in
  `params._meta.traceparent`/`tracestate` Vorrang vor den HTTP-Headern (MCP-Semconv: ein
  HTTP-Request kann mehrere MCP-Nachrichten tragen).
- **Ausgehend an Anbieter:** `traceparent` (Span-ID des Versuchs) wie bisher nach F98 – nur an
  selbst betriebene Ziele bzw. mit `settings.propagateTraceContext: true` – und jetzt auch der
  eingehende `tracestate` unverändert.
- **Ausgehend an MCP-Upstreams:** HTTP-Header `traceparent`/`tracestate` (wie bisher) und neu in
  `params._meta` jeder Anfrage mit Objekt-Parametern (Schlüssel ohne Präfix, SEP-414); Kontext
  ist der Client-Span. Standard **an** wie bisher beim HTTP-Header (MCP-Server sind Werkzeuge
  des Betreibers, die Semconv empfiehlt die Weitergabe).
- **Abschalten:** `observe.otlp.traces.propagate: false` schaltet alle Weitergaben ab
  (Anbieter, MCP-Header, `_meta`).
- **Ein Trace je Lauf** (AIGW-139): unverändert; ein eingehender `tracestate` wird dann nicht
  übernommen (der Lauf-Trace ersetzt den Client-Kontext).

## 5. Metriken (OTLP)

`observe.otlp.metrics.enabled: true` (Standard aus) exportiert alle `interval_ms` (Standard 60 s)
kumulativ an `{endpoint}/v1/metrics`. Quelle ist das Request-Log-Ereignis (`RequestRecord`),
erfasst vom `GenAiMetricsObserver` vor Prometheus und Request-Log – kein zusätzlicher Aufwand im
Proxy. Das Gateway ist GenAI-**Server** für seine Clients und GenAI-**Client** der Anbieter:

| Metrik | Art, Einheit | Wann | Attribute |
|---|---|---|---|
| `gen_ai.server.request.duration` | Histogramm, s | Chat/Embeddings mit Anbieter | Operation, Anbieter, `gen_ai.request.model` (Alias), `error.type` |
| `gen_ai.server.time_to_first_token` | Histogramm, s | erfolgreiche Streams | dito ohne Fehler |
| `gen_ai.server.time_per_output_token` | Histogramm, s | erfolgreiche Streams, > 1 Ausgabe-Token | dito |
| `gen_ai.client.inference.duration` | Histogramm, s | Chat mit Upstream-Aufruf, inkl. Retries | Anbietermodell als `gen_ai.request.model` |
| `gen_ai.client.inference.time_to_first_chunk` | Histogramm, s | erfolgreiche Streams | |
| `gen_ai.client.inference.operation.input_tokens`, `.output_tokens` | Histogramm, {token} | jede Chat-Operation; `0` ohne gemeldete Usage | `error.type` bei Fehlern |
| `gen_ai.client.inference.usage.input_tokens`, `.output_tokens`, `.cache_read.input_tokens`, `.cache_write.input_tokens` | Zähler, {token} | nur vom Anbieter gemeldete Werte > 0 | `gen_ai.token.modality = unknown` |
| `gen_ai.client.inference.usage.reasoning.output_tokens` | Zähler, {token} | dito | ohne Modalität |
| `gen_ai.client.embeddings.duration`, `.operation.input_tokens` | Histogramm | Embeddings mit Upstream-Aufruf | |
| `mcp.server.operation.duration` | Histogramm, s | `tools/call` am MCP-Endpunkt | `mcp.method.name`, `gen_ai.tool.name`, `gen_ai.operation.name`, `network.*`, `error.type` |

- Bucket-Grenzen nach Semconv (Dauer 0,01–60 s, TTFT 1 ms–10 s, TPOT 1 ms–1 s, Tokens 1–4^13,
  MCP 0,01–300 s).
- Ohne Anbieter (Fehler vor dem Routing) und für Bilder/Audio keine GenAI-Metrik – dafür gibt
  es die `aigw_*`-Metriken.
- Antworten aus dem Cache zählen nur serverseitig.
- **Kardinalität:** höchstens `observe.otlp.metrics.max_series` (2000) Attributkombinationen je
  Metrik, darüber eine Sammelreihe mit `otel.metric.overflow = true` (wie das OTel-SDK). Keine
  Key-, Team- oder Nutzer-IDs in Metrik-Attributen.
- Prometheus (`/metrics`) bleibt unverändert und unabhängig; neu dort nur
  `aigw_otlp_metric_exports_total` und `signal="metrics"` in den Export-Fehler-/Wiederholungszählern.
- Nicht umgesetzt: `mcp.client.operation.duration` und die Session-Dauern (der MCP-Client kennt
  die Metrik-Aggregation nicht; Dauer steht im Client-Span).

## 6. Sampling (geprüft)

Kopf-Sampling am Wurzel-Span (parent-based mit übernommenem Flag, sonst `TraceIdRatioBased`
über `sampling_ratio`) und deterministisches Sampling je Lauf reichen für das Gateway. Die
Semconv nennen `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`,
`server.address` als sampling-relevant: Sie stehen bis auf den Anbieter (erst nach dem Routing
bekannt) beim Anlegen des Spans fest. Fehler- oder latenzabhängiges Sampling gehört in den
Collector (`tail_sampling`-Prozessor), Beispiel im Betriebshandbuch. Keine Änderung.

## 7. Inhaltsaufzeichnung (E50)

`observe.otlp.content`: `off` (Standard) | `masked` | `full`.

- **Spans:** `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.definitions` am
  Wurzel-Span (aus der IR, unabhängig vom Eingangsformat, Schema der Semconv: Rollen
  `system`/`user`/`assistant`/`tool`, Teile `text`, `reasoning`, `tool_call`,
  `tool_call_response`, `uri`, `blob`, `file`); MCP: `gen_ai.tool.call.arguments` und
  `gen_ai.tool.call.result`. Systemanweisungen stehen im Verlauf (Rolle `system`), weil die IR
  sie nicht getrennt führt; `gen_ai.system_instructions` wird nicht gesetzt.
- **Logs:** Body = Payload als JSON-Text.
- **Grenze je Anfrage:** wirksam ist das Strengere aus `content` und dem Payload-Modus der
  Anfrage (`observe.payload` bzw. `payloadMode` an Organisation/Team/Key mit `payloadModeMax`
  und Sperre, S-09): `off`/`metadata` → nichts, `masked` → maskiert, `full` → wie `content`.
  Damit gilt eine Richtlinie für Request-Log und Telemetrie; ein Team kann über die
  Payload-Richtlinie der Organisation keine Inhalte in den Collector bringen.
- **Redaktion:** `masked` maskiert alle Zeichenketten mit der PII-Engine (`PiiMasker`, dieselbe
  wie beim Payload-Logging) – für Spans im Export-Task, nicht im Hot Path. Binärdaten (Bilder,
  Audio, Dateien als Base64, `data:`-URLs) werden nie übernommen, nur Art und MIME-Typ; Texte
  werden je Teil auf 16 KiB gekürzt (`…`). Header aus `SENSITIVE_HEADERS` erscheinen nie.
- **Veraltet:** `observe.otlp.logs.include_payload: true` wirkt wie `content: full`, nur für
  Logs (bisheriges Verhalten). Neue Konfigurationen nutzen `content`.
- **PII-Hinweis:** Prompts und Antworten enthalten regelmäßig personenbezogene Daten und
  Geheimnisse. Vor dem Einschalten Rechtsgrundlage, Aufbewahrung und Zugriff im Tracing-Backend
  klären; `masked` ist keine Anonymisierung (Freitext-PII wie Namen wird nicht erkannt).

## 8. Konfiguration

```yaml
observe:
  otlp:
    endpoint: http://otel-collector:4318
    content: "off"             # off | masked | full – Inhalte in Spans/Logs (E50), PII!
    traces:
      enabled: true
      propagate: true          # traceparent/tracestate an Anbieter (F98) und MCP (Header + _meta)
    metrics:
      enabled: false           # GenAI-/MCP-Metriken als OTLP (/v1/metrics)
      interval_ms: 60000       # 1000–3600000
      max_series: 2000         # Attributkombinationen je Metrik (1–100000)
    logs: {enabled: false, include_payload: false}   # include_payload veraltet → content
```

ENV: `AIGW_OBSERVE__OTLP__CONTENT=masked`, `AIGW_OBSERVE__OTLP__METRICS__ENABLED=true`,
`AIGW_OBSERVE__OTLP__METRICS__INTERVAL_MS=15000`. **Admin-UI** (Einstellungen →
Startkonfiguration): `observe.otlp.metrics.{enabled,interval_ms,max_series}` und
`observe.otlp.content` als Startup-Overrides (Auswahl mit PII-Hinweis); YAML/Umgebung haben
Vorrang, Prüfung wie beim Start.

## 9. Umsetzung

| Baustein | Ort |
|---|---|
| Inhaltsstufe global, `tracestate`-Quelle, Endgründe | `aigw_core::observe::{set_trace_content, trace_content, current_tracestate, gen_ai_finish_reason}` |
| Konfiguration | `aigw_core::config::{OtlpContent, OtlpMetricsConfig}` |
| Strukturierte Attribute, Maskierung im Export | `aigw_observe::otel::content` |
| Metriken, Exporter, Beobachter | `aigw_observe::otel::{GenAiMetrics, GenAiMetricsObserver, MetricsExporter}` |
| Protobuf `ExportMetricsServiceRequest`, `array`/`kvlist` | `aigw_observe::otel::proto` |
| IR → Semconv-Nachrichten | `aigw_proxy::semconv` |
| MCP-Server-Span | `aigw_proxy::trace::mcp_span` |
| MCP-Client-Span, `_meta`-Weitergabe | `aigw_mcp::client` (`Upstream::request`) |

## 10. Tests

- `crates/aigw-observe/tests/otel_genai.rs` (Fake-Collector, unabhängiger Decoder): Chat durch
  den Proxy mit Parametern, Antwort-ID, strukturierten Endgründen, Cache-Tokens und Inhalten
  (`full`), Weitergabe von `traceparent` + `tracestate` an den Fake-Anbieter, OTLP-Metriken
  (`/v1/metrics`); Inhalte maskiert bei Payload-Modus `masked`, keine bei `metadata`; MCP:
  Server-Span mit Kontext aus `params._meta`, Client-Span, `_meta.traceparent` beim
  Fake-MCP-Server, Tool-Argumente/-Ergebnis.
- Einheiten: Metrik-Aggregation (Semconv-Attribute, Buckets, TPOT, Overflow, MCP),
  Protobuf-Kodierung, Maskierung strukturierter Inhalte, IR → Nachrichten ohne Binärdaten,
  `tracestate`-Prüfung.
- `crates/aigw-observe/tests/otlp.rs` (bestehend) unverändert grün.
- UI: Unit-Test `ui/tests/unit/startupHints.test.ts`, E2E `ui/e2e/tests/aigw149.spec.js`
  (Mock: Auswahl mit PII-Hinweis, Override setzen/zurücksetzen; echt: Werte unredigiert,
  ungültige Werte → 422).

## 11. Offene Punkte

- Logischer CLIENT-Span je Inferenz zusätzlich zu den Versuchs-Spans (Semconv-konform), falls
  Backends ihn für GenAI-Ansichten verlangen.
- `mcp.client.operation.duration` und Session-Dauer-Metriken.
- `gen_ai.conversation.id` (z. B. aus `previous_response_id` der Responses-API) und
  `gen_ai.request.previous_response.id`.
- `gen_ai.system` entfernen, sobald Dashboards umgestellt sind (Breaking Change, eigener Eintrag).
