// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! GenAI- und MCP-Metriken als OTLP-Metriken (AIGW-149), nach den OpenTelemetry
//! GenAI-Semantic-Conventions (Repository `semantic-conventions-genai`, Stand v0.1.0).
//!
//! Quelle ist dasselbe Ereignis wie für Request-Log und Prometheus ([`RequestRecord`]); der
//! [`GenAiMetricsObserver`] hängt sich vor den nächsten Beobachter. Das Gateway ist dabei
//! zugleich **GenAI-Server** (für seine Clients: `gen_ai.server.*`) und **GenAI-Client** (für den
//! Anbieter: `gen_ai.client.inference.*`, `gen_ai.client.embeddings.*`) sowie **MCP-Server**
//! (`mcp.server.operation.duration`).
//!
//! | Metrik | Art | Einheit | Wann |
//! |---|---|---|---|
//! | `gen_ai.server.request.duration` | Histogramm | s | jede Chat-/Embeddings-Anfrage mit Anbieter |
//! | `gen_ai.server.time_to_first_token` | Histogramm | s | erfolgreiche Streams |
//! | `gen_ai.server.time_per_output_token` | Histogramm | s | erfolgreiche Streams mit > 1 Ausgabe-Token |
//! | `gen_ai.client.inference.duration` | Histogramm | s | Chat mit Upstream-Aufruf (inkl. Retries) |
//! | `gen_ai.client.inference.time_to_first_chunk` | Histogramm | s | erfolgreiche Streams |
//! | `gen_ai.client.inference.operation.input_tokens` / `.output_tokens` | Histogramm | {token} | jede Chat-Operation, 0 ohne gemeldete Usage |
//! | `gen_ai.client.inference.usage.input_tokens` / `.output_tokens` / `.cache_read.input_tokens` / `.cache_write.input_tokens` / `.reasoning.output_tokens` | Zähler | {token} | nur vom Anbieter gemeldete, positive Werte |
//! | `gen_ai.client.embeddings.duration` | Histogramm | s | Embeddings mit Upstream-Aufruf |
//! | `gen_ai.client.embeddings.operation.input_tokens` | Histogramm | {token} | dito |
//! | `mcp.server.operation.duration` | Histogramm | s | `tools/call` am MCP-Endpunkt |
//!
//! Kumulative Temporalität, Start = Prozessstart. Kardinalität je Metrik begrenzt
//! (`observe.otlp.metrics.max_series`); darüber zählt eine Sammelreihe mit
//! `otel.metric.overflow = true` (wie das OpenTelemetry-SDK).

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::config::OtlpConfig;
use aigw_core::observe::{
    McpOutcome, PayloadMode, RequestObserver, RequestRecord, error_type, gen_ai_provider_name,
};
use aigw_core::snapshot::KeyCtx;
use aigw_core::wire::WireFormat;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::http::{OtlpClient, OtlpConfigError, Signal};
use super::proto::{
    AnyValue, HistogramPoint, KeyValue, MetricData, MetricPoints, Origin, SumPoint, encode_metrics,
};
use super::trace::now_unix_nano;
use super::{OtlpMetrics, origin};

/// Grenzen für Dauern von GenAI-Operationen (s).
const DURATION: &[f64] = &[
    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
/// Grenzen für `gen_ai.server.time_to_first_token` (s).
const TTFT: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Grenzen für `gen_ai.server.time_per_output_token` (s).
const TPOT: &[f64] = &[0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];
/// Grenzen für Token-Histogramme.
const TOKENS: &[f64] = &[
    1.0,
    4.0,
    16.0,
    64.0,
    256.0,
    1024.0,
    4096.0,
    16384.0,
    65536.0,
    262_144.0,
    1_048_576.0,
    4_194_304.0,
    16_777_216.0,
    67_108_864.0,
];
/// Grenzen für MCP-Dauern (s).
const MCP_DURATION: &[f64] = &[
    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

#[derive(Debug, Clone, Copy)]
enum Kind {
    Histogram(&'static [f64]),
    Counter,
}

#[derive(Debug)]
struct Def {
    name: &'static str,
    description: &'static str,
    unit: &'static str,
    kind: Kind,
}

const fn hist(
    name: &'static str,
    description: &'static str,
    unit: &'static str,
    bounds: &'static [f64],
) -> Def {
    Def {
        name,
        description,
        unit,
        kind: Kind::Histogram(bounds),
    }
}

const fn counter(name: &'static str, description: &'static str) -> Def {
    Def {
        name,
        description,
        unit: "{token}",
        kind: Kind::Counter,
    }
}

const SERVER_DURATION: usize = 0;
const SERVER_TTFT: usize = 1;
const SERVER_TPOT: usize = 2;
const CLIENT_DURATION: usize = 3;
const CLIENT_TTFC: usize = 4;
const CLIENT_OP_INPUT: usize = 5;
const CLIENT_OP_OUTPUT: usize = 6;
const USAGE_INPUT: usize = 7;
const USAGE_OUTPUT: usize = 8;
const USAGE_CACHE_READ: usize = 9;
const USAGE_CACHE_WRITE: usize = 10;
const USAGE_REASONING: usize = 11;
const EMB_DURATION: usize = 12;
const EMB_INPUT: usize = 13;
const MCP_SERVER_DURATION: usize = 14;

const DEFS: [Def; 15] = [
    hist(
        "gen_ai.server.request.duration",
        "Generative AI server request duration such as time-to-last byte or last output token.",
        "s",
        DURATION,
    ),
    hist(
        "gen_ai.server.time_to_first_token",
        "Time to generate first token for successful responses.",
        "s",
        TTFT,
    ),
    hist(
        "gen_ai.server.time_per_output_token",
        "Time per output token generated after the first token for successful responses.",
        "s",
        TPOT,
    ),
    hist(
        "gen_ai.client.inference.duration",
        "GenAI client inference operation duration.",
        "s",
        DURATION,
    ),
    hist(
        "gen_ai.client.inference.time_to_first_chunk",
        "Time to receive the first chunk of a streamed inference response.",
        "s",
        DURATION,
    ),
    hist(
        "gen_ai.client.inference.operation.input_tokens",
        "The number of input (prompt) tokens used per inference operation.",
        "{token}",
        TOKENS,
    ),
    hist(
        "gen_ai.client.inference.operation.output_tokens",
        "The number of output (completion) tokens used per inference operation.",
        "{token}",
        TOKENS,
    ),
    counter(
        "gen_ai.client.inference.usage.input_tokens",
        "The number of input (prompt) tokens used, including cached tokens.",
    ),
    counter(
        "gen_ai.client.inference.usage.output_tokens",
        "The number of output (completion) tokens used, including reasoning tokens.",
    ),
    counter(
        "gen_ai.client.inference.usage.cache_read.input_tokens",
        "The number of input tokens read from the provider cache.",
    ),
    counter(
        "gen_ai.client.inference.usage.cache_write.input_tokens",
        "The number of input tokens written to the provider cache.",
    ),
    counter(
        "gen_ai.client.inference.usage.reasoning.output_tokens",
        "The number of reasoning output tokens.",
    ),
    hist(
        "gen_ai.client.embeddings.duration",
        "GenAI client embeddings operation duration.",
        "s",
        DURATION,
    ),
    hist(
        "gen_ai.client.embeddings.operation.input_tokens",
        "The number of input tokens used per embeddings operation.",
        "{token}",
        TOKENS,
    ),
    hist(
        "mcp.server.operation.duration",
        "MCP request or notification duration as observed on the receiver from the time it was received until the result or ack is sent.",
        "s",
        MCP_DURATION,
    ),
];

/// Attribute einer Reihe (nur Zeichenketten; die Sammelreihe trägt einen Wahrheitswert).
type Attrs = Vec<(&'static str, String)>;

#[derive(Debug, Clone)]
struct Hist {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    buckets: Vec<u64>,
}

impl Hist {
    fn new(bounds: &[f64]) -> Self {
        Self {
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            buckets: vec![0; bounds.len() + 1],
        }
    }

    fn observe(&mut self, bounds: &[f64], v: f64) {
        // Bucket i zählt (bounds[i-1], bounds[i]], der letzte alles darüber.
        let i = bounds.iter().position(|b| v <= *b).unwrap_or(bounds.len());
        if let Some(c) = self.buckets.get_mut(i) {
            *c += 1;
        }
        self.count += 1;
        self.sum += v;
        self.min = self.min.min(v);
        self.max = self.max.max(v);
    }
}

#[derive(Debug, Default)]
struct Series {
    hist: HashMap<Attrs, Hist>,
    sum: HashMap<Attrs, i64>,
    overflow_hist: Option<Hist>,
    overflow_sum: i64,
}

/// Aggregierte GenAI-/MCP-Metriken (kumulativ seit dem Start).
pub struct GenAiMetrics {
    start: u64,
    max_series: usize,
    series: Mutex<Vec<Series>>,
}

impl fmt::Debug for GenAiMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenAiMetrics")
            .field("max_series", &self.max_series)
            .finish_non_exhaustive()
    }
}

impl GenAiMetrics {
    /// Leere Aggregation; `max_series` begrenzt die Attributkombinationen je Metrik.
    pub fn new(max_series: usize) -> Self {
        Self {
            start: now_unix_nano(),
            max_series: max_series.max(1),
            series: Mutex::new((0..DEFS.len()).map(|_| Series::default()).collect()),
        }
    }

    fn observe(&self, s: &mut [Series], id: usize, attrs: Attrs, v: f64) {
        let Kind::Histogram(bounds) = DEFS[id].kind else {
            return;
        };
        let Some(series) = s.get_mut(id) else {
            return;
        };
        if let Some(h) = series.hist.get_mut(&attrs) {
            h.observe(bounds, v);
        } else if series.hist.len() < self.max_series {
            let mut h = Hist::new(bounds);
            h.observe(bounds, v);
            series.hist.insert(attrs, h);
        } else {
            series
                .overflow_hist
                .get_or_insert_with(|| Hist::new(bounds))
                .observe(bounds, v);
        }
    }

    fn add(&self, s: &mut [Series], id: usize, attrs: Attrs, v: u64) {
        let Some(series) = s.get_mut(id) else {
            return;
        };
        let v = i64::try_from(v).unwrap_or(i64::MAX);
        if let Some(c) = series.sum.get_mut(&attrs) {
            *c = c.saturating_add(v);
        } else if series.sum.len() < self.max_series {
            series.sum.insert(attrs, v);
        } else {
            series.overflow_sum = series.overflow_sum.saturating_add(v);
        }
    }

    /// Übernimmt die Kennzahlen einer abgeschlossenen Anfrage.
    pub fn record(&self, r: &RequestRecord) {
        let Ok(mut s) = self.series.lock() else {
            return;
        };
        let secs = r.duration.as_secs_f64();
        let error = r.is_error().then(|| {
            r.error_kind
                .map_or_else(|| "_OTHER".to_owned(), |k| error_type(k).to_owned())
        });
        if let Some(m) = &r.mcp {
            let mut a: Attrs = vec![
                ("mcp.method.name", "tools/call".to_owned()),
                ("gen_ai.operation.name", "execute_tool".to_owned()),
                (
                    "gen_ai.tool.name",
                    format!("{}{}{}", m.server, aigw_core::mcp::NAMESPACE_SEP, m.tool),
                ),
                ("network.transport", "tcp".to_owned()),
                ("network.protocol.name", "http".to_owned()),
            ];
            match (&error, m.outcome) {
                (Some(e), _) => a.push(("error.type", e.clone())),
                (None, McpOutcome::ToolError) => a.push(("error.type", "_OTHER".to_owned())),
                _ => {}
            }
            self.observe(&mut s, MCP_SERVER_DURATION, a, secs);
            return;
        }
        let op = match r.ingress {
            WireFormat::OpenAiEmbeddings => "embeddings",
            WireFormat::OpenAiChat
            | WireFormat::AnthropicMessages
            | WireFormat::BedrockConverse
            | WireFormat::Gemini
            | WireFormat::OpenAiResponses => "chat",
            // Bilder, Audio: keine festgelegten GenAI-Operationen bzw. Metriken.
            _ => return,
        };
        // `gen_ai.provider.name` ist Pflicht: ohne Anbieter (Fehler vor dem Routing) keine
        // GenAI-Metrik – die Gateway-Metriken (Prometheus) zählen solche Anfragen.
        let Some(provider) = r.provider else {
            return;
        };
        let provider = gen_ai_provider_name(provider).to_owned();
        let base = |model: Option<&String>| -> Attrs {
            let mut a: Attrs = vec![
                ("gen_ai.operation.name", op.to_owned()),
                ("gen_ai.provider.name", provider.clone()),
            ];
            if let Some(m) = model {
                a.push(("gen_ai.request.model", m.clone()));
            }
            a
        };
        let with_error = |mut a: Attrs| -> Attrs {
            if let Some(e) = &error {
                a.push(("error.type", e.clone()));
            }
            a
        };

        // --- Gateway als GenAI-Server.
        let alias = r.model_alias.as_ref();
        self.observe(&mut s, SERVER_DURATION, with_error(base(alias)), secs);
        let ttft = r.ttft.filter(|_| r.stream && error.is_none());
        if let Some(t) = ttft {
            self.observe(&mut s, SERVER_TTFT, base(alias), t.as_secs_f64());
            if r.usage.output_tokens > 1 {
                let rest = r.duration.saturating_sub(t).as_secs_f64();
                #[allow(clippy::cast_precision_loss)]
                let per = rest / (r.usage.output_tokens - 1) as f64;
                self.observe(&mut s, SERVER_TPOT, base(alias), per);
            }
        }

        // --- Gateway als GenAI-Client des Anbieters (nur mit Upstream-Aufruf).
        let cache_hit = r.cache.is_some_and(|c| c.is_hit());
        if r.attempts.is_empty() || cache_hit {
            return;
        }
        let pm = r.provider_model.as_ref();
        let reported = !r.usage_estimated;
        #[allow(clippy::cast_precision_loss)]
        let tokens = |v: u64| if reported { v as f64 } else { 0.0 };
        if op == "embeddings" {
            self.observe(&mut s, EMB_DURATION, with_error(base(pm)), secs);
            self.observe(
                &mut s,
                EMB_INPUT,
                with_error(base(pm)),
                tokens(r.usage.input_tokens),
            );
            return;
        }
        self.observe(&mut s, CLIENT_DURATION, with_error(base(pm)), secs);
        if let Some(t) = ttft {
            self.observe(&mut s, CLIENT_TTFC, base(pm), t.as_secs_f64());
        }
        self.observe(
            &mut s,
            CLIENT_OP_INPUT,
            with_error(base(pm)),
            tokens(r.usage.input_tokens),
        );
        self.observe(
            &mut s,
            CLIENT_OP_OUTPUT,
            with_error(base(pm)),
            tokens(r.usage.output_tokens),
        );
        if reported {
            let modality = |mut a: Attrs| -> Attrs {
                // Die Modalität ist aus der Usage nicht verlässlich ablesbar.
                a.push(("gen_ai.token.modality", "unknown".to_owned()));
                a
            };
            let u = &r.usage;
            for (id, v, with_modality) in [
                (USAGE_INPUT, Some(u.input_tokens), true),
                (USAGE_OUTPUT, Some(u.output_tokens), true),
                (USAGE_CACHE_READ, u.cache_read_tokens, true),
                (USAGE_CACHE_WRITE, u.cache_write_tokens, true),
                (USAGE_REASONING, u.reasoning_tokens, false),
            ] {
                if let Some(v) = v.filter(|v| *v > 0) {
                    let a = with_error(base(pm));
                    let a = if with_modality { modality(a) } else { a };
                    self.add(&mut s, id, a, v);
                }
            }
        }
    }

    /// Momentaufnahme aller Metriken mit Datenpunkten.
    pub(crate) fn snapshot(&self) -> Vec<MetricData> {
        let Ok(s) = self.series.lock() else {
            return Vec::new();
        };
        let kv = |a: &Attrs| -> Vec<KeyValue> {
            a.iter()
                .map(|(k, v)| KeyValue::new(*k, AnyValue::Str(v.clone())))
                .collect()
        };
        let overflow = || vec![KeyValue::bool("otel.metric.overflow", true)];
        let mut out = Vec::new();
        for (def, series) in DEFS.iter().zip(s.iter()) {
            let points = match def.kind {
                Kind::Histogram(bounds) => {
                    let hp = |attributes, h: &Hist| HistogramPoint {
                        attributes,
                        count: h.count,
                        sum: h.sum,
                        min: h.min,
                        max: h.max,
                        bucket_counts: h.buckets.clone(),
                    };
                    let mut points: Vec<HistogramPoint> =
                        series.hist.iter().map(|(a, h)| hp(kv(a), h)).collect();
                    if let Some(h) = &series.overflow_hist {
                        points.push(hp(overflow(), h));
                    }
                    if points.is_empty() {
                        continue;
                    }
                    MetricPoints::Histogram { bounds, points }
                }
                Kind::Counter => {
                    let mut points: Vec<SumPoint> = series
                        .sum
                        .iter()
                        .map(|(a, v)| SumPoint {
                            attributes: kv(a),
                            value: *v,
                        })
                        .collect();
                    if series.overflow_sum > 0 {
                        points.push(SumPoint {
                            attributes: overflow(),
                            value: series.overflow_sum,
                        });
                    }
                    if points.is_empty() {
                        continue;
                    }
                    MetricPoints::Sum(points)
                }
            };
            out.push(MetricData {
                name: def.name,
                description: def.description,
                unit: def.unit,
                points,
            });
        }
        out
    }

    /// Kodierte `ExportMetricsServiceRequest` (für Tests und den Export); `None` ohne Daten.
    pub(crate) fn encode(&self, origin: &Origin) -> Option<Vec<u8>> {
        let data = self.snapshot();
        (!data.is_empty()).then(|| encode_metrics(origin, &data, self.start, now_unix_nano()))
    }
}

/// Beobachter: zählt in [`GenAiMetrics`], dann `next`.
#[derive(Debug)]
pub struct GenAiMetricsObserver {
    metrics: Arc<GenAiMetrics>,
    next: Arc<dyn RequestObserver>,
}

impl GenAiMetricsObserver {
    /// Zählt in `metrics`, dann `next`.
    pub fn new(metrics: Arc<GenAiMetrics>, next: Arc<dyn RequestObserver>) -> Self {
        Self { metrics, next }
    }
}

impl RequestObserver for GenAiMetricsObserver {
    #[inline]
    fn request_started(&self) {
        self.next.request_started();
    }

    fn record(&self, record: RequestRecord) {
        self.metrics.record(&record);
        self.next.record(record);
    }

    fn payload_mode(&self, key: Option<&KeyCtx>) -> PayloadMode {
        self.next.payload_mode(key)
    }
}

/// Laufender Export der OTLP-Metriken.
#[derive(Debug)]
pub struct MetricsExporter {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MetricsExporter {
    /// Startet den periodischen Export nach `cfg` (`observe.otlp`, Abschnitt `metrics`).
    /// Benötigt eine laufende Tokio-Runtime.
    pub fn start(
        cfg: &OtlpConfig,
        metrics: Arc<GenAiMetrics>,
        counters: Arc<OtlpMetrics>,
    ) -> Result<Self, OtlpConfigError> {
        let client = OtlpClient::new(cfg, Arc::clone(&counters))?;
        let origin = origin(cfg);
        let interval = Duration::from_millis(cfg.metrics.interval_ms.max(100));
        let (shutdown, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => break,
                    _ = tick.tick() => export(&client, &origin, &metrics, &counters).await,
                }
            }
            export(&client, &origin, &metrics, &counters).await;
        });
        Ok(Self { shutdown, task })
    }

    /// Exportiert ein letztes Mal und beendet den Task (höchstens `timeout`).
    pub async fn shutdown(self, timeout: Duration) -> bool {
        let _ = self.shutdown.send(true);
        let mut task = self.task;
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(_) => true,
            Err(_) => {
                task.abort();
                false
            }
        }
    }
}

async fn export(client: &OtlpClient, origin: &Origin, m: &GenAiMetrics, c: &OtlpMetrics) {
    let Some(body) = m.encode(origin) else {
        return;
    };
    match client.post(Signal::Metrics, body).await {
        Ok(()) => {
            c.metric_exports.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => {
            c.metric_export_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, "OTLP-Export der Metriken fehlgeschlagen");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aigw_core::ir::Usage;
    use aigw_core::observe::{Attempt, McpCall};
    use aigw_core::types::ProviderKind;

    fn chat(status: u16) -> RequestRecord {
        let mut r = RequestRecord::new("r", WireFormat::OpenAiChat, status);
        r.provider = Some(ProviderKind::Mistral);
        r.model_alias = Some("alias".into());
        r.provider_model = Some("mistral-large".into());
        r.duration = Duration::from_millis(1500);
        r.ttft = Some(Duration::from_millis(500));
        r.stream = true;
        r.usage = Usage {
            input_tokens: 10,
            output_tokens: 11,
            cache_read_tokens: Some(4),
            reasoning_tokens: Some(0),
            ..Usage::default()
        };
        r.attempts = vec![Attempt {
            model_group: None,
            deployment: "d".into(),
            deployment_id: None,
            error: None,
            upstream_status: Some(status),
            duration: Duration::from_millis(1400),
        }];
        r
    }

    fn find<'a>(data: &'a [MetricData], name: &str) -> &'a MetricData {
        data.iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("{name} fehlt"))
    }

    fn attr<'a>(a: &'a [KeyValue], k: &str) -> Option<&'a AnyValue> {
        a.iter().find(|kv| kv.key == k).map(|kv| &kv.value)
    }

    #[test]
    fn chat_metrics_follow_semconv() {
        let m = GenAiMetrics::new(100);
        m.record(&chat(200));
        let mut err = chat(502);
        err.error_kind = Some(aigw_core::ir::ErrorKind::BadGateway);
        err.usage_estimated = true;
        m.record(&err);
        let d = m.snapshot();
        let MetricPoints::Histogram { points, bounds } =
            &find(&d, "gen_ai.server.request.duration").points
        else {
            panic!()
        };
        assert_eq!(*bounds, DURATION);
        assert_eq!(points.len(), 2);
        let ok = points
            .iter()
            .find(|p| attr(&p.attributes, "error.type").is_none())
            .unwrap();
        assert_eq!(
            attr(&ok.attributes, "gen_ai.provider.name"),
            Some(&AnyValue::Str("mistral".into()))
        );
        assert_eq!(
            attr(&ok.attributes, "gen_ai.request.model"),
            Some(&AnyValue::Str("alias".into()))
        );
        assert_eq!(ok.count, 1);
        assert!((ok.sum - 1.5).abs() < 1e-9);
        // 1.5 s liegt in (1, 2.5] → Bucket 7.
        assert_eq!(ok.bucket_counts[7], 1);
        // TPOT: (1.5 - 0.5) / 10 = 0.1 s.
        let MetricPoints::Histogram { points, .. } =
            &find(&d, "gen_ai.server.time_per_output_token").points
        else {
            panic!()
        };
        assert!((points[0].sum - 0.1).abs() < 1e-9);
        // Client-Seite mit Anbietermodell; geschätzte Usage zählt 0 im Histogramm und nicht
        // im Zähler.
        let MetricPoints::Histogram { points, .. } =
            &find(&d, "gen_ai.client.inference.operation.input_tokens").points
        else {
            panic!()
        };
        let failed = points
            .iter()
            .find(|p| attr(&p.attributes, "error.type").is_some())
            .unwrap();
        assert_eq!(failed.sum, 0.0);
        assert_eq!(
            attr(&failed.attributes, "gen_ai.request.model"),
            Some(&AnyValue::Str("mistral-large".into()))
        );
        let MetricPoints::Sum(sums) =
            &find(&d, "gen_ai.client.inference.usage.input_tokens").points
        else {
            panic!()
        };
        assert_eq!(sums.len(), 1);
        assert_eq!(sums[0].value, 10);
        assert_eq!(
            attr(&sums[0].attributes, "gen_ai.token.modality"),
            Some(&AnyValue::Str("unknown".into()))
        );
        let MetricPoints::Sum(cache) =
            &find(&d, "gen_ai.client.inference.usage.cache_read.input_tokens").points
        else {
            panic!()
        };
        assert_eq!(cache[0].value, 4);
        // Reasoning 0 → kein Datenpunkt.
        assert!(
            !d.iter()
                .any(|m| m.name == "gen_ai.client.inference.usage.reasoning.output_tokens")
        );
        // Kodieren klappt.
        let origin = Origin {
            resource: vec![],
            scope_name: "aigw".into(),
            scope_version: "0".into(),
        };
        assert!(m.encode(&origin).is_some_and(|b| b.len() > 100));
    }

    #[test]
    fn mcp_and_overflow() {
        let m = GenAiMetrics::new(1);
        for tool in ["a", "b", "c"] {
            let mut r = RequestRecord::new("r", WireFormat::Mcp, 200);
            r.mcp = Some(Box::new(McpCall {
                server: "srv".into(),
                tool: tool.into(),
                outcome: McpOutcome::ToolError,
                auth: None,
            }));
            r.duration = Duration::from_millis(20);
            m.record(&r);
        }
        let d = m.snapshot();
        let MetricPoints::Histogram { points, .. } =
            &find(&d, "mcp.server.operation.duration").points
        else {
            panic!()
        };
        assert_eq!(points.len(), 2);
        let first = points
            .iter()
            .find(|p| attr(&p.attributes, "otel.metric.overflow").is_none())
            .unwrap();
        assert_eq!(
            attr(&first.attributes, "mcp.method.name"),
            Some(&AnyValue::Str("tools/call".into()))
        );
        assert_eq!(
            attr(&first.attributes, "error.type"),
            Some(&AnyValue::Str("_OTHER".into()))
        );
        let over = points
            .iter()
            .find(|p| attr(&p.attributes, "otel.metric.overflow").is_some())
            .unwrap();
        assert_eq!(over.count, 2);
        // Ohne Anbieter keine GenAI-Metrik.
        let none = GenAiMetrics::new(10);
        none.record(&RequestRecord::new("r", WireFormat::OpenAiChat, 401));
        assert!(none.snapshot().is_empty());
    }
}
