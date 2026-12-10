// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Minimaler Protobuf-Encoder für die OTLP-Nachrichten, die SymphonAI sendet
//! (`ExportTraceServiceRequest`, `ExportLogsServiceRequest`, `ExportMetricsServiceRequest`).
//!
//! Feldnummern nach `opentelemetry-proto` v1 (`common`, `resource`, `trace`, `logs`,
//! `metrics`). Es wird
//! nur geschrieben, nie gelesen; leere/Standardwerte werden weggelassen (proto3).

/// Attributwert (`AnyValue`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AnyValue {
    /// `string_value` (1).
    Str(String),
    /// `bool_value` (2).
    Bool(bool),
    /// `int_value` (3).
    Int(i64),
    /// `double_value` (4).
    Double(f64),
    /// `array_value` (5) – z. B. `gen_ai.response.finish_reasons` (AIGW-149).
    Array(Vec<AnyValue>),
    /// `kvlist_value` (6) – strukturierte Inhalte wie `gen_ai.input.messages` (AIGW-149).
    KvList(Vec<KeyValue>),
}

impl AnyValue {
    /// Strukturierter Wert aus JSON (Objekte → `kvlist`, Felder → `array`, Zahlen → int bzw.
    /// double, `null` → leere Zeichenkette).
    pub(crate) fn from_json(v: &serde_json::Value) -> Self {
        use serde_json::Value;
        match v {
            Value::Null => Self::Str(String::new()),
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => n
                .as_i64()
                .map_or_else(|| Self::Double(n.as_f64().unwrap_or(0.0)), Self::Int),
            Value::String(s) => Self::Str(s.clone()),
            Value::Array(a) => Self::Array(a.iter().map(Self::from_json).collect()),
            Value::Object(o) => Self::KvList(
                o.iter()
                    .map(|(k, v)| KeyValue::new(k.clone(), Self::from_json(v)))
                    .collect(),
            ),
        }
    }
}

/// Attribut (`KeyValue`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct KeyValue {
    pub(crate) key: String,
    pub(crate) value: AnyValue,
}

impl KeyValue {
    pub(crate) fn new(key: impl Into<String>, value: AnyValue) -> Self {
        Self {
            key: key.into(),
            value,
        }
    }

    pub(crate) fn str(key: impl Into<String>, v: impl Into<String>) -> Self {
        Self::new(key, AnyValue::Str(v.into()))
    }

    pub(crate) fn int(key: impl Into<String>, v: i64) -> Self {
        Self::new(key, AnyValue::Int(v))
    }

    pub(crate) fn bool(key: impl Into<String>, v: bool) -> Self {
        Self::new(key, AnyValue::Bool(v))
    }
}

/// `Span.SpanKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SpanKind {
    #[default]
    Internal = 1,
    Server = 2,
    Client = 3,
}

impl SpanKind {
    pub(crate) fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("server") {
            Self::Server
        } else if s.eq_ignore_ascii_case("client") {
            Self::Client
        } else {
            Self::Internal
        }
    }
}

/// `Status.StatusCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum StatusCode {
    #[default]
    Unset = 0,
    Ok = 1,
    Error = 2,
}

/// Ereignis eines Spans (`Span.Event`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EventData {
    pub(crate) time_unix_nano: u64,
    pub(crate) name: String,
    pub(crate) attributes: Vec<KeyValue>,
}

/// Abgeschlossener Span.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SpanData {
    pub(crate) trace_id: [u8; 16],
    pub(crate) span_id: [u8; 8],
    pub(crate) parent_span_id: Option<[u8; 8]>,
    pub(crate) name: String,
    pub(crate) kind: SpanKind,
    pub(crate) start_unix_nano: u64,
    pub(crate) end_unix_nano: u64,
    pub(crate) attributes: Vec<KeyValue>,
    pub(crate) events: Vec<EventData>,
    pub(crate) status: StatusCode,
    pub(crate) status_message: String,
    /// Inhalts-Attribute als JSON-Text (AIGW-149; vor dem Kodieren umgewandelt).
    pub(crate) content: Vec<(String, String)>,
    /// Inhalte unmaskiert (`observe.otlp.content: full` und Payload-Modus `full`).
    pub(crate) content_full: bool,
}

/// Log-Eintrag (`LogRecord`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LogData {
    pub(crate) time_unix_nano: u64,
    pub(crate) observed_unix_nano: u64,
    pub(crate) severity_number: i32,
    pub(crate) severity_text: &'static str,
    pub(crate) body: Option<AnyValue>,
    pub(crate) attributes: Vec<KeyValue>,
    pub(crate) event_name: &'static str,
    /// Trace-ID der Anfrage (F100, Feld 9 `trace_id`).
    pub(crate) trace_id: Option<[u8; 16]>,
}

/// Instrumentierungs-Bereich und Ressource (je Export gleich).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Origin {
    pub(crate) resource: Vec<KeyValue>,
    pub(crate) scope_name: String,
    pub(crate) scope_version: String,
}

// Wire-Typen.
const VARINT: u32 = 0;
const I64: u32 = 1;
const LEN: u32 = 2;

fn varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn tag(buf: &mut Vec<u8>, field: u32, wire: u32) {
    varint(buf, u64::from((field << 3) | wire));
}

fn bytes_field(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    tag(buf, field, LEN);
    varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn uint_field(buf: &mut Vec<u8>, field: u32, v: u64) {
    if v != 0 {
        tag(buf, field, VARINT);
        varint(buf, v);
    }
}

fn fixed64_field(buf: &mut Vec<u8>, field: u32, v: u64) {
    if v != 0 {
        tag(buf, field, I64);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// Eingebettete Nachricht (auch leer, damit z. B. ein leerer `AnyValue` erhalten bleibt).
fn message(buf: &mut Vec<u8>, field: u32, body: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    body(&mut inner);
    tag(buf, field, LEN);
    varint(buf, inner.len() as u64);
    buf.extend_from_slice(&inner);
}

fn any_value(buf: &mut Vec<u8>, v: &AnyValue) {
    match v {
        AnyValue::Str(s) => {
            // Leere Zeichenkette ausdrücklich schreiben (sonst wäre der Wert „leer“).
            tag(buf, 1, LEN);
            varint(buf, s.len() as u64);
            buf.extend_from_slice(s.as_bytes());
        }
        AnyValue::Bool(b) => {
            tag(buf, 2, VARINT);
            varint(buf, u64::from(*b));
        }
        AnyValue::Int(i) => {
            tag(buf, 3, VARINT);
            varint(buf, *i as u64);
        }
        AnyValue::Double(d) => {
            tag(buf, 4, I64);
            buf.extend_from_slice(&d.to_bits().to_le_bytes());
        }
        AnyValue::Array(items) => message(buf, 5, |a| {
            for item in items {
                message(a, 1, |v| any_value(v, item));
            }
        }),
        AnyValue::KvList(kvs) => message(buf, 6, |l| key_values(l, 1, kvs)),
    }
}

fn key_values(buf: &mut Vec<u8>, field: u32, attrs: &[KeyValue]) {
    for kv in attrs {
        message(buf, field, |m| {
            bytes_field(m, 1, kv.key.as_bytes());
            message(m, 2, |v| any_value(v, &kv.value));
        });
    }
}

fn resource_and_scope(origin: &Origin) -> (Vec<u8>, Vec<u8>) {
    let mut resource = Vec::new();
    key_values(&mut resource, 1, &origin.resource);
    let mut scope = Vec::new();
    bytes_field(&mut scope, 1, origin.scope_name.as_bytes());
    bytes_field(&mut scope, 2, origin.scope_version.as_bytes());
    (resource, scope)
}

/// `ExportTraceServiceRequest` mit einer `ResourceSpans` und einer `ScopeSpans`.
pub(crate) fn encode_traces(origin: &Origin, spans: &[SpanData]) -> Vec<u8> {
    let (resource, scope) = resource_and_scope(origin);
    let mut out = Vec::with_capacity(spans.len() * 512 + 128);
    message(&mut out, 1, |rs| {
        message(rs, 1, |r| r.extend_from_slice(&resource));
        message(rs, 2, |ss| {
            message(ss, 1, |s| s.extend_from_slice(&scope));
            for span in spans {
                message(ss, 2, |s| encode_span(s, span));
            }
        });
    });
    out
}

fn encode_span(s: &mut Vec<u8>, span: &SpanData) {
    bytes_field(s, 1, &span.trace_id);
    bytes_field(s, 2, &span.span_id);
    if let Some(p) = &span.parent_span_id {
        bytes_field(s, 4, p);
    }
    bytes_field(s, 5, span.name.as_bytes());
    uint_field(s, 6, span.kind as u64);
    fixed64_field(s, 7, span.start_unix_nano);
    fixed64_field(s, 8, span.end_unix_nano);
    key_values(s, 9, &span.attributes);
    for ev in &span.events {
        message(s, 11, |e| {
            fixed64_field(e, 1, ev.time_unix_nano);
            bytes_field(e, 2, ev.name.as_bytes());
            key_values(e, 3, &ev.attributes);
        });
    }
    if span.status != StatusCode::Unset || !span.status_message.is_empty() {
        message(s, 15, |st| {
            bytes_field(st, 2, span.status_message.as_bytes());
            uint_field(st, 3, span.status as u64);
        });
    }
}

/// `ExportLogsServiceRequest` mit einer `ResourceLogs` und einer `ScopeLogs`.
pub(crate) fn encode_logs(origin: &Origin, logs: &[LogData]) -> Vec<u8> {
    let (resource, scope) = resource_and_scope(origin);
    let mut out = Vec::with_capacity(logs.len() * 512 + 128);
    message(&mut out, 1, |rl| {
        message(rl, 1, |r| r.extend_from_slice(&resource));
        message(rl, 2, |sl| {
            message(sl, 1, |s| s.extend_from_slice(&scope));
            for log in logs {
                message(sl, 2, |l| {
                    fixed64_field(l, 1, log.time_unix_nano);
                    uint_field(l, 2, u64::try_from(log.severity_number).unwrap_or(0));
                    bytes_field(l, 3, log.severity_text.as_bytes());
                    if let Some(body) = &log.body {
                        message(l, 5, |b| any_value(b, body));
                    }
                    key_values(l, 6, &log.attributes);
                    if let Some(t) = &log.trace_id {
                        bytes_field(l, 9, t);
                    }
                    fixed64_field(l, 11, log.observed_unix_nano);
                    bytes_field(l, 12, log.event_name.as_bytes());
                });
            }
        });
    });
    out
}

/// Datenpunkt eines Zählers (`Sum`, monoton, kumulativ).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SumPoint {
    pub(crate) attributes: Vec<KeyValue>,
    pub(crate) value: i64,
}

/// Datenpunkt eines Histogramms (kumulativ, feste Grenzen).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct HistogramPoint {
    pub(crate) attributes: Vec<KeyValue>,
    pub(crate) count: u64,
    pub(crate) sum: f64,
    pub(crate) min: f64,
    pub(crate) max: f64,
    /// `bounds.len() + 1` Zähler.
    pub(crate) bucket_counts: Vec<u64>,
}

/// Messwerte einer Metrik.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum MetricPoints {
    /// Monotoner Zähler (`Sum`).
    Sum(Vec<SumPoint>),
    /// Histogramm mit expliziten Grenzen.
    Histogram {
        bounds: &'static [f64],
        points: Vec<HistogramPoint>,
    },
}

/// Eine Metrik mit ihren Datenpunkten.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MetricData {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) unit: &'static str,
    pub(crate) points: MetricPoints,
}

/// `AggregationTemporality.AGGREGATION_TEMPORALITY_CUMULATIVE`.
const CUMULATIVE: u64 = 2;

fn double_field(buf: &mut Vec<u8>, field: u32, v: f64) {
    tag(buf, field, I64);
    buf.extend_from_slice(&v.to_bits().to_le_bytes());
}

/// `ExportMetricsServiceRequest` mit einer `ResourceMetrics` und einer `ScopeMetrics`
/// (kumulativ; `start` = Beginn der Aggregation, `now` = Zeitpunkt der Messung).
pub(crate) fn encode_metrics(
    origin: &Origin,
    metrics: &[MetricData],
    start: u64,
    now: u64,
) -> Vec<u8> {
    let (resource, scope) = resource_and_scope(origin);
    let mut out = Vec::with_capacity(metrics.len() * 512 + 128);
    message(&mut out, 1, |rm| {
        message(rm, 1, |r| r.extend_from_slice(&resource));
        message(rm, 2, |sm| {
            message(sm, 1, |s| s.extend_from_slice(&scope));
            for m in metrics {
                message(sm, 2, |mm| {
                    bytes_field(mm, 1, m.name.as_bytes());
                    bytes_field(mm, 2, m.description.as_bytes());
                    bytes_field(mm, 3, m.unit.as_bytes());
                    match &m.points {
                        MetricPoints::Sum(points) => message(mm, 7, |sum| {
                            for p in points {
                                message(sum, 1, |dp| {
                                    fixed64_field(dp, 2, start);
                                    fixed64_field(dp, 3, now);
                                    // as_int (sfixed64), auch 0 ausdrücklich.
                                    tag(dp, 6, I64);
                                    dp.extend_from_slice(&p.value.to_le_bytes());
                                    key_values(dp, 7, &p.attributes);
                                });
                            }
                            uint_field(sum, 2, CUMULATIVE);
                            uint_field(sum, 3, 1);
                        }),
                        MetricPoints::Histogram { bounds, points } => message(mm, 9, |h| {
                            for p in points {
                                message(h, 1, |dp| {
                                    fixed64_field(dp, 2, start);
                                    fixed64_field(dp, 3, now);
                                    tag(dp, 4, I64);
                                    dp.extend_from_slice(&p.count.to_le_bytes());
                                    double_field(dp, 5, p.sum);
                                    // packed repeated fixed64 / double
                                    tag(dp, 6, LEN);
                                    varint(dp, (p.bucket_counts.len() * 8) as u64);
                                    for c in &p.bucket_counts {
                                        dp.extend_from_slice(&c.to_le_bytes());
                                    }
                                    tag(dp, 7, LEN);
                                    varint(dp, (bounds.len() * 8) as u64);
                                    for b in *bounds {
                                        dp.extend_from_slice(&b.to_bits().to_le_bytes());
                                    }
                                    key_values(dp, 9, &p.attributes);
                                    if p.count > 0 {
                                        double_field(dp, 11, p.min);
                                        double_field(dp, 12, p.max);
                                    }
                                });
                            }
                            uint_field(h, 2, CUMULATIVE);
                        }),
                    }
                });
            }
        });
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_values_from_json() {
        let v = AnyValue::from_json(&serde_json::json!([{"role": "user", "n": 2, "x": 1.5}]));
        let mut b = Vec::new();
        any_value(&mut b, &v);
        // array_value (5) → values (1) → kvlist_value (6)
        assert_eq!(b[0], 0x2A);
        assert!(
            matches!(&v, AnyValue::Array(a) if matches!(&a[0], AnyValue::KvList(kv) if kv.len() == 3))
        );
    }

    #[test]
    fn varint_encoding() {
        let mut b = Vec::new();
        varint(&mut b, 1);
        varint(&mut b, 300);
        varint(&mut b, u64::MAX);
        assert_eq!(&b[..3], &[0x01, 0xAC, 0x02]);
        assert_eq!(b.len(), 3 + 10);
    }

    #[test]
    fn key_value_layout() {
        let mut b = Vec::new();
        key_values(&mut b, 9, &[KeyValue::int("a", 5)]);
        // 9<<3|2 = 0x4A, len 7: [0x0A 0x01 'a'] [0x12 0x02 [0x18 0x05]]
        assert_eq!(b, vec![0x4A, 7, 0x0A, 1, b'a', 0x12, 2, 0x18, 5]);
    }
}
