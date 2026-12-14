# Monitoring

Details zu Metriken, Spans und Request-Log: [07-beobachtung.md](../konzept/07-beobachtung.md).

## 1. Health-Endpunkte

| Endpunkt | Ebene | Bedeutung | Verwendung |
|---|---|---|---|
| `GET /healthz` | Daten + Steuerung | Prozess lebt, Listener nimmt an | Liveness |
| `GET /readyz` | Daten + Steuerung | `{"status":"ready"}` bzw. `"degraded"` (HTTP 200) mit Snapshot-Version, Alter, Quelle und Rollen (`roles`, AIGW-135) | Readiness, Load Balancer |
| `GET /admin/api/v1/version` | Steuerung | Version und Snapshot-Zustand | Diagnose |
| `aigw healthcheck` | – | fragt `/readyz` der Steuerebene ab, Exit 0/1 | Docker-`HEALTHCHECK` (ohne Shell/curl) |

`degraded` heißt: Der Konfigurations-Snapshot stammt aus dem Platten-Cache (Kaltstart ohne
Datenbank) oder konnte länger als `snapshot.stale_after_secs` nicht abgeglichen werden. Die
Instanz bedient weiter Anfragen; deshalb bewusst HTTP 200. Alarmieren über die Metrik
`aigw_snapshot_stale_seconds` bzw. das Feld `status`.

## 2. Prometheus

`GET /metrics` auf der **Steuerebene** (`:4001`, Text-Format 0.0.4). Abschaltbar mit
`observe.metrics.enabled: false`; die Kardinalität ist begrenzt (`observe.metrics.max_model_groups`,
`max_deployments` – darüber hinaus Sammel-Label).

```yaml
scrape_configs:
  - job_name: aigw
    metrics_path: /metrics
    static_configs:
      - targets: ["aigw-1:4001", "aigw-2:4001"]
```

Wichtige Metriken:

| Metrik | Inhalt |
|---|---|
| `aigw_requests_total`, `aigw_request_duration_seconds`, `aigw_ttft_seconds` | Anfragen, Dauer, Zeit bis zum ersten Token (je Modellgruppe, Status) |
| `aigw_tokens_total`, `aigw_cost_total` | Tokens und Kosten |
| `aigw_inflight_requests`, `aigw_deployment_inflight_requests` | laufende Anfragen |
| `aigw_deployment_budget_used`, `aigw_deployment_budget_amount`, `aigw_deployment_budget_used_ratio` | Budget je Deployment (AIGW-126; nur Deployments mit Budget, Abrechnungswährung) |
| `aigw_upstream_attempts_total`, `aigw_upstream_errors_total`, `aigw_upstream_retries_total`, `aigw_fallbacks_total` | Upstream-Versuche, Fehlerklassen, Retries, Fallbacks |
| `aigw_deployment_breaker_state` | Circuit Breaker je Deployment (0 geschlossen, 1 offen, 2 halb offen) |
| `aigw_stream_client_aborts_total` | vom Client abgebrochene Streams |
| `aigw_guardrail_hits_total` | Treffer der Guardrail-Plugins |
| `aigw_notices_total{code}`, `aigw_notices_dropped_total` | Hinweise an die Anwendung (`x-aigw-notice`, AIGW-177): Eingriffe ohne Ablehnung je Code |
| `aigw_snapshot_version`, `aigw_snapshot_reload_total`, `aigw_snapshot_build_seconds`, `aigw_snapshot_stale_seconds` | Konfigurations-Snapshot |
| `aigw_counter_backend_degraded`, `aigw_counter_replay_*` | Zähler-Backend (Redis-Ausfall, Nachtragen) |
| `aigw_log_written_total`, `aigw_log_dropped_total`, `aigw_log_write_failed_total`, `aigw_log_export_errors_total` | Request-Log und Export |
| `aigw_mcp_calls_total`, `aigw_mcp_call_duration_seconds` | MCP-Gateway |
| `aigw_egress_requests_total`, `aigw_egress_tunnel_end_total`, `aigw_egress_bytes_total`, `aigw_egress_active`, `aigw_egress_duration_seconds` | Egress-Proxy (AIGW-138, nur mit `egress.enabled`): Verbindungen je Art (`connect`/`http`) und Ergebnis (`allow`, `auth_missing`, `not_allowed`, `excluded`, `port`, `ssrf`, `limit`, `sni_mismatch` …), Tunnel-Ende (`closed`, `idle`, `max_duration`, `shutdown`, `error`), Bytes hin/zurück, offene Verbindungen, Dauer |
| `aigw_server_connections_active`, `aigw_server_connections_rejected_total`, `aigw_server_timeouts_total` | Client-Verbindungen je Listener, wegen `max_connections` abgewiesene (`503`), Timeouts (`kind`: header, body, idle, keepalive) |
| `aigw_tls_handshakes_total{direction,group}`, `aigw_tls_handshake_failures_total{direction}` | TLS-Handshakes je Richtung (`inbound`: TLS-Listener, `outbound`: neue Verbindungen des Outbound-Clients) und ausgehandelter Gruppe (`X25519MLKEM768` = hybrid post-quanten-sicher, `X25519`, `secp256r1` …); gescheiterte eingehende Handshakes (AIGW-148) |
| `aigw_server_role{role}` | Rollen der Instanz (`server.roles`, `llm`/`mcp`/`egress`): 1 = aktiv (AIGW-135) |

Vorschläge für Alarme:

- `aigw_snapshot_stale_seconds > 300` – Datenbank nicht erreichbar bzw. Reload hängt.
- `aigw_counter_backend_degraded == 1` – Redis/Postgres-Sync ausgefallen (Limits nur lokal).
- `rate(aigw_log_dropped_total[5m]) > 0` – Request-Log-Puffer läuft über (DB zu langsam).
- `aigw_deployment_breaker_state == 1` länger als einige Minuten – Anbieter gestört.
- Anteil `aigw_upstream_errors_total` an `aigw_upstream_attempts_total` je Anbieter.
- `rate(aigw_server_connections_rejected_total[5m]) > 0` – Verbindungsgrenze erreicht (Last oder Angriff; `server.*.max_connections`).

## 3. OpenTelemetry

Eigener OTLP/HTTP-Exporter (Protobuf), kein Collector-SDK nötig:

```yaml
observe:
  otlp:
    endpoint: http://otel-collector:4318     # /v1/traces und /v1/logs werden angehängt
    headers: {}                              # z. B. authorization für SaaS-Backends (per ENV setzen)
    service_name: ai-gw
    traces:
      enabled: true
      sampling_ratio: 1.0
      parent_based: true
      accept_traceparent: true               # eingehenden traceparent übernehmen
      propagate: true                        # traceparent an Anbieter weitergeben
    logs:
      enabled: false                         # Request-Log zusätzlich als OTLP-Logs
    metrics:
      enabled: false                         # GenAI-/MCP-Metriken als OTLP (/v1/metrics)
      interval_ms: 60000
    content: "off"                           # off | masked | full – Prompts/Antworten (PII!)
```

- Spans je Anfrage mit GenAI-Semantic-Conventions (Wurzel, Auth, Plugins, Routing, je
  Upstream-Versuch; MCP: `tools/call <server>__<tool>` und Client-Span je Upstream-Aufruf);
  Export gebündelt und mit Wiederholung (`observe.otlp.retry`). Details:
  [Konzept 22](../konzept/22-opentelemetry.md).
- **Metriken** (`observe.otlp.metrics.enabled`): `gen_ai.server.request.duration`,
  `gen_ai.server.time_to_first_token`, `gen_ai.server.time_per_output_token`,
  `gen_ai.client.inference.*` (Dauer, TTFT, Token je Operation, Token-Zähler),
  `gen_ai.client.embeddings.*`, `mcp.server.operation.duration` – kumulativ, Prometheus bleibt
  unabhängig davon.
- **Kontext:** eingehender `traceparent`/`tracestate` wird übernommen und an Anbieter (nur
  freigegebene, F98) sowie MCP-Upstreams (Header und `params._meta`) weitergegeben;
  `traces.propagate: false` schaltet das ab.
- **Inhalte** (`observe.otlp.content`): nur mit Rechtsgrundlage einschalten. Wirksam höchstens
  im Rahmen des Payload-Modus der Anfrage (`observe.payload`, `payloadMode`/`payloadModeMax`);
  `masked` maskiert mit der PII-Engine, erkennt aber keine Namen o. Ä. in Freitext.
  `logs.include_payload` ist veraltet (= `full` nur für Logs).
- Ein nicht erreichbarer Collector beeinträchtigt den Hot Path nicht (Puffer, verworfene
  Batches zählen in den Export-Fehlermetriken).
- Docker Compose: Profil `otel` in [deploy/compose/](../../deploy/compose/docker-compose.yaml).
- Link vom Log-Explorer der Admin-UI ins Tracing-System: `admin.ui.trace_url`
  (`{traceId}` wird ersetzt).

### 3.1 Beispiel: Collector mit Jaeger bzw. Grafana (Tempo, Prometheus)

SymphonAI sendet OTLP/HTTP an den Collector; der verteilt Traces, Metriken und Logs. Fehler und
langsame Anfragen bleiben vollständig erhalten, der Rest wird im Collector heruntergesampelt
(Tail-Sampling – das Gateway selbst sampelt nur am Kopf, `sampling_ratio`):

```yaml
# otel-collector.yaml
receivers:
  otlp:
    protocols:
      http: {endpoint: 0.0.0.0:4318}
processors:
  batch: {}
  tail_sampling:
    decision_wait: 10s
    policies:
      - {name: fehler, type: status_code, status_code: {status_codes: [ERROR]}}
      - {name: langsam, type: latency, latency: {threshold_ms: 5000}}
      - {name: rest, type: probabilistic, probabilistic: {sampling_percentage: 10}}
  # Inhalte nur im Collector entfernen, falls SymphonAI mit content: full läuft, ein Backend
  # sie aber nicht sehen soll:
  attributes/no-content:
    actions:
      - {key: gen_ai.input.messages, action: delete}
      - {key: gen_ai.output.messages, action: delete}
      - {key: gen_ai.tool.call.arguments, action: delete}
      - {key: gen_ai.tool.call.result, action: delete}
exporters:
  otlp/jaeger:   {endpoint: jaeger:4317, tls: {insecure: true}}         # Jaeger ≥ 1.35 nimmt OTLP an
  otlphttp/tempo: {endpoint: http://tempo:4318}                          # Grafana Tempo
  prometheusremotewrite: {endpoint: http://prometheus:9090/api/v1/write} # Prometheus/Mimir
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [tail_sampling, batch]
      exporters: [otlp/jaeger, otlphttp/tempo]
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [prometheusremotewrite]
```

```yaml
# aigw.yaml
observe:
  otlp:
    endpoint: http://otel-collector:4318
    traces: {enabled: true, sampling_ratio: 1.0}
    metrics: {enabled: true, interval_ms: 15000}
```

- **Jaeger:** Suche nach Service `aigw`, Operation `chat <modell>` bzw. `tools/call <server>__<tool>`;
  Tags `gen_ai.request.model`, `gen_ai.provider.name`, `aigw.run_id`, `error.type`.
- **Grafana:** Tempo als Datenquelle (TraceQL z. B.
  `{span.gen_ai.operation.name="chat" && span.gen_ai.provider.name="openai" && duration > 5s}`),
  Metriken aus Prometheus, z. B. P95 der Anfragedauer je Modell:
  `histogram_quantile(0.95, sum by (le, gen_ai_request_model) (rate(gen_ai_server_request_duration_seconds_bucket[5m])))`
  (Namen nach der Umsetzung im `prometheusremotewrite`-Exporter: Punkte → Unterstriche, Einheit
  als Suffix) und Tokens je Anbieter:
  `sum by (gen_ai_provider_name) (rate(gen_ai_client_inference_usage_input_tokens_total[5m]))`.
- Der Link aus dem Log-Explorer (`admin.ui.trace_url`) zeigt auf Jaeger
  (`http://jaeger:16686/trace/{traceId}`) bzw. Grafana Explore.

## 4. Logs

- Betriebslog auf stderr: `--log-format json` bzw. `AIGW_LOG_FORMAT=json` für
  Log-Aggregation; Filter `AIGW_LOG` (z. B. `info,aigw_proxy=debug`).
- Request-Log je Anfrage in der Datenbank (`observe.request_log`, Aufbewahrung
  `observe.retention.*`), auswertbar in der Admin-UI (Log-Explorer, Analytics).
- Optional als JSON-Lines-Datei (`observe.jsonl`, Rotation täglich/nach Größe, `SIGHUP` öffnet
  neu für externes logrotate).
- Payload-Logging (`observe.payload: off|metadata|masked|full`) nur bewusst einschalten;
  Organisation/Team können es begrenzen (`payloadModeMax`).
