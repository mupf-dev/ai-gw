// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-149: OpenTelemetry nach den GenAI-Semantic-Conventions Ende-zu-Ende gegen einen
//! Fake-Collector (axum, unabhängiger Protobuf-Decoder wie in `otlp.rs`).
//!
//! - Chat durch den echten Proxy: Parameter, `gen_ai.response.id`, strukturierte
//!   `gen_ai.response.finish_reasons`, Cache-Tokens, Inhalte (`gen_ai.input.messages`,
//!   `gen_ai.output.messages`, `gen_ai.tool.definitions`) als `array`/`kvlist` – vollständig
//!   bzw. maskiert je Payload-Modus; Weitergabe von `traceparent` + `tracestate` an den
//!   Fake-Anbieter.
//! - OTLP-Metriken (`/v1/metrics`): `gen_ai.server.request.duration`,
//!   `gen_ai.client.inference.operation.input_tokens`, `gen_ai.client.inference.usage.*`.
//! - MCP: Server-Span `tools/call crm__echo` (Kontext aus `params._meta`), Client-Span zum
//!   Upstream, `traceparent` in `params._meta` beim Fake-MCP-Server, Tool-Argumente/-Ergebnis.
//!
//! Eigenes Test-Binary: Die Inhaltsaufzeichnung ist prozessweit (alle Tests hier: `full`, die
//! wirksame Stufe bestimmt der Payload-Modus des Beobachters).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    missing_docs
)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::config::{
    AdminConfig, McpConfig, OtlpConfig, OtlpContent, OtlpMetricsConfig, OtlpTracesConfig,
};
use aigw_core::observe::{PayloadMode, RequestObserver, RequestRecord};
use aigw_core::resource::{
    ApiKey, ApiKeySpec, ApiKeyState, ApiKeyStatus, CredentialData, Deployment, DeploymentSpec,
    JsonObject, McpGrantSpec, McpServerSpec, McpTransport, Object, ObjectMeta, Scope, ScopeLevel,
    SecretString, new_id,
};
use aigw_core::snapshot::{DeploymentCtx, KeyCtx, McpServerCtx, Snapshot, SnapshotHandle};
use aigw_core::types::ProviderKind;
use aigw_core::upstream::UpstreamPolicy;
use aigw_observe::otel::{
    GenAiMetrics, GenAiMetricsObserver, MetricsExporter, OtlpMetrics, test_subscriber,
};
use aigw_providers::{Registry, Upstream, UpstreamClient};
use aigw_proxy::{McpGateway, ProxyState, SnapshotAuthenticator, StaticRoutes};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Protobuf-Wire-Format (unabhängig vom Encoder)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum W {
    V(u64),
    F64(u64),
    F32(u32),
    B(Vec<u8>),
}

fn varint(b: &mut &[u8]) -> u64 {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let byte = b[0];
        *b = &b[1..];
        v |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

fn parse(mut b: &[u8]) -> Vec<(u32, W)> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let key = varint(&mut b);
        let field = u32::try_from(key >> 3).unwrap();
        let w = match key & 7 {
            0 => W::V(varint(&mut b)),
            1 => {
                let v = u64::from_le_bytes(b[..8].try_into().unwrap());
                b = &b[8..];
                W::F64(v)
            }
            2 => {
                let len = usize::try_from(varint(&mut b)).unwrap();
                let v = b[..len].to_vec();
                b = &b[len..];
                W::B(v)
            }
            5 => {
                let v = u32::from_le_bytes(b[..4].try_into().unwrap());
                b = &b[4..];
                W::F32(v)
            }
            t => panic!("unerwarteter Wire-Typ {t}"),
        };
        out.push((field, w));
    }
    out
}

fn bytes_of(m: &[(u32, W)], f: u32) -> Vec<Vec<u8>> {
    m.iter()
        .filter(|(n, _)| *n == f)
        .filter_map(|(_, w)| match w {
            W::B(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

fn one(m: &[(u32, W)], f: u32) -> Option<Vec<u8>> {
    bytes_of(m, f).into_iter().next()
}

fn string(m: &[(u32, W)], f: u32) -> String {
    one(m, f)
        .map(|b| String::from_utf8(b).unwrap())
        .unwrap_or_default()
}

fn fixed(m: &[(u32, W)], f: u32) -> u64 {
    m.iter()
        .find_map(|(n, w)| match w {
            W::F64(v) | W::V(v) if *n == f => Some(*v),
            W::F32(v) if *n == f => Some(u64::from(*v)),
            _ => None,
        })
        .unwrap_or(0)
}

/// `AnyValue` als JSON (kvlist → Objekt, array → Feld).
fn any(b: &[u8]) -> Value {
    let v = parse(b);
    match v.first().cloned() {
        Some((1, W::B(s))) => Value::String(String::from_utf8(s).unwrap()),
        Some((2, W::V(x))) => Value::Bool(x != 0),
        Some((3, W::V(i))) => json!(i as i64),
        Some((4, W::F64(d))) => json!(f64::from_bits(d)),
        Some((5, W::B(a))) => {
            Value::Array(bytes_of(&parse(&a), 1).iter().map(|x| any(x)).collect())
        }
        Some((6, W::B(l))) => Value::Object(attrs_of(&parse(&l), 1).into_iter().collect()),
        other => panic!("AnyValue {other:?}"),
    }
}

fn attrs_of(m: &[(u32, W)], f: u32) -> HashMap<String, Value> {
    bytes_of(m, f)
        .into_iter()
        .map(|kv| {
            let kv = parse(&kv);
            (string(&kv, 1), any(&one(&kv, 2).unwrap()))
        })
        .collect()
}

#[derive(Debug, Clone)]
struct Span {
    trace_id: String,
    span_id: String,
    parent: Option<String>,
    name: String,
    kind: u64,
    attrs: HashMap<String, Value>,
    status: u64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn decode_spans(body: &[u8]) -> Vec<Span> {
    let req = parse(body);
    let rs = parse(&one(&req, 1).unwrap());
    let ss = parse(&one(&rs, 2).unwrap());
    bytes_of(&ss, 2)
        .into_iter()
        .map(|s| {
            let s = parse(&s);
            Span {
                trace_id: hex(&one(&s, 1).unwrap()),
                span_id: hex(&one(&s, 2).unwrap()),
                parent: one(&s, 4).map(|b| hex(&b)),
                name: string(&s, 5),
                kind: fixed(&s, 6),
                attrs: attrs_of(&s, 9),
                status: one(&s, 15).map_or(0, |b| fixed(&parse(&b), 3)),
            }
        })
        .collect()
}

/// Metrik → Datenpunkte (Attribute, Zahl: `count` bzw. `as_int`, Summe).
type Points = Vec<(HashMap<String, Value>, u64, f64)>;

fn decode_metrics(body: &[u8]) -> HashMap<String, Points> {
    let req = parse(body);
    let rm = parse(&one(&req, 1).unwrap());
    let sm = parse(&one(&rm, 2).unwrap());
    let mut out = HashMap::new();
    for m in bytes_of(&sm, 2) {
        let m = parse(&m);
        let name = string(&m, 1);
        let points: Points = if let Some(h) = one(&m, 9) {
            bytes_of(&parse(&h), 1)
                .iter()
                .map(|dp| {
                    let dp = parse(dp);
                    (
                        attrs_of(&dp, 9),
                        fixed(&dp, 4),
                        f64::from_bits(fixed(&dp, 5)),
                    )
                })
                .collect()
        } else {
            let s = one(&m, 7).expect("Sum");
            bytes_of(&parse(&s), 1)
                .iter()
                .map(|dp| {
                    let dp = parse(dp);
                    (attrs_of(&dp, 7), fixed(&dp, 6), 0.0)
                })
                .collect()
        };
        out.insert(name, points);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Fake-Collector, Fake-Anbieter, Beobachter
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Collector {
    posts: Mutex<Vec<(String, Bytes)>>,
}

impl Collector {
    fn spans(&self) -> Vec<Span> {
        self.posts
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/traces")
            .flat_map(|(_, b)| decode_spans(b))
            .collect()
    }

    fn metrics(&self) -> HashMap<String, Points> {
        // Kumulativ: der letzte Export enthält alles.
        self.posts
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(p, _)| p == "/v1/metrics")
            .map(|(_, b)| decode_metrics(b))
            .unwrap_or_default()
    }
}

async fn collect(State(c): State<Arc<Collector>>, uri: Uri, body: Bytes) -> Response {
    c.posts.lock().unwrap().push((uri.path().to_owned(), body));
    ([("content-type", "application/x-protobuf")], Bytes::new()).into_response()
}

async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn start_collector() -> (SocketAddr, Arc<Collector>) {
    let c = Arc::new(Collector::default());
    let app = Router::new()
        .route("/v1/traces", post(collect))
        .route("/v1/metrics", post(collect))
        .route("/v1/logs", post(collect))
        .with_state(Arc::clone(&c));
    (serve(app).await, c)
}

#[derive(Default)]
struct Provider {
    seen: Mutex<Vec<HeaderMap>>,
}

async fn provider(State(u): State<Arc<Provider>>, headers: HeaderMap) -> Response {
    u.seen.lock().unwrap().push(headers);
    (
        [("content-type", "application/json")],
        json!({"id": "chatcmpl-149", "object": "chat.completion", "created": 1, "model": "up-model",
               "choices": [{"index": 0, "message": {"role": "assistant", "content": "Antwort an max@example.org"},
                            "finish_reason": "stop"}],
               "usage": {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14,
                         "prompt_tokens_details": {"cached_tokens": 4}}})
        .to_string(),
    )
        .into_response()
}

fn deployment(endpoint: &str) -> DeploymentCtx {
    DeploymentCtx {
        deployment: Deployment {
            id: new_id(),
            metadata: ObjectMeta::named("dep-ok"),
            spec: DeploymentSpec {
                model_group: "gruppe".into(),
                provider: ProviderKind::OpenAi,
                endpoint: Some(endpoint.into()),
                provider_model: "gpt-up".into(),
                credential: Some("c".into()),
                weight: 1,
                priority: 0,
                capacity: Default::default(),
                enabled: true,
                settings: JsonObject::from_iter([(
                    "propagateTraceContext".to_owned(),
                    Value::Bool(true),
                )]),
                budget: None,
            },
        },
        credential: Some(Arc::new(CredentialData(BTreeMap::from([(
            "apiKey".to_owned(),
            SecretString::new("sk-upstream"),
        )])))),
    }
}

/// Beobachter mit festem Payload-Modus (bestimmt die wirksame Inhaltsstufe, E50).
#[derive(Debug)]
struct Payload(PayloadMode);

impl RequestObserver for Payload {
    fn record(&self, _record: RequestRecord) {}

    fn payload_mode(&self, _key: Option<&KeyCtx>) -> PayloadMode {
        self.0
    }
}

fn otlp_cfg(collector: SocketAddr) -> OtlpConfig {
    OtlpConfig {
        endpoint: format!("http://{collector}"),
        traces: OtlpTracesConfig {
            enabled: true,
            flush_interval_ms: 50,
            ..OtlpTracesConfig::default()
        },
        metrics: OtlpMetricsConfig {
            enabled: true,
            interval_ms: 100,
            ..OtlpMetricsConfig::default()
        },
        content: OtlpContent::Full,
        ..OtlpConfig::default()
    }
}

async fn start_gateway(observer: Arc<dyn RequestObserver>) -> (SocketAddr, Arc<Provider>) {
    let up = Arc::new(Provider::default());
    let up_addr = serve(
        Router::new()
            .route("/v1/chat/completions", post(provider))
            .with_state(Arc::clone(&up)),
    )
    .await;
    let d = deployment(&format!("http://{up_addr}/v1"));
    let upstream = Upstream::from_deployment(
        &d,
        &Registry::with_builtin(),
        &UpstreamClient::unguarded().unwrap(),
    )
    .unwrap();
    let mut routes = StaticRoutes::new();
    routes.insert("ok", Arc::new(upstream));
    let mut state = ProxyState::with_routes(Arc::new(routes));
    state.observer = observer;
    (serve(aigw_proxy::router(state)).await, up)
}

async fn post_json(
    addr: SocketAddr,
    path: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = hyper::Request::post(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .header("accept", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = client
        .request(req.body(Full::new(Bytes::from(body.to_string()))).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let h = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        h,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_ID: &str = "00f067aa0ba902b7";
const TRACESTATE: &str = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE";

fn chat_body() -> Value {
    json!({
        "model": "ok", "temperature": 0.2, "top_p": 0.9, "max_tokens": 64, "seed": 7,
        "stop": ["ENDE"],
        "messages": [
            {"role": "system", "content": "Sei knapp."},
            {"role": "user", "content": "Schreib max@example.org"}
        ],
        "tools": [{"type": "function", "function": {"name": "wetter", "description": "Wetter",
                   "parameters": {"type": "object"}}}]
    })
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn genai_spans_content_tracestate_and_metrics() {
    let (subscriber, activator) = test_subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (collector_addr, collector) = start_collector().await;
    let cfg = otlp_cfg(collector_addr);
    let counters = Arc::new(OtlpMetrics::default());
    let exporter = activator.activate(&cfg, Arc::clone(&counters)).unwrap();
    let genai = Arc::new(GenAiMetrics::new(100));
    let metrics = MetricsExporter::start(&cfg, Arc::clone(&genai), Arc::clone(&counters)).unwrap();
    let observer = Arc::new(GenAiMetricsObserver::new(
        Arc::clone(&genai),
        Arc::new(Payload(PayloadMode::Full)),
    ));
    let (gw, up) = start_gateway(observer).await;

    let tp = format!("00-{TRACE_ID}-{PARENT_ID}-01");
    let (status, _, _) = post_json(
        gw,
        "/v1/chat/completions",
        chat_body(),
        &[("traceparent", &tp), ("tracestate", TRACESTATE)],
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(exporter.shutdown(Duration::from_secs(5)).await);
    assert!(metrics.shutdown(Duration::from_secs(5)).await);

    // Weitergabe: traceparent des Versuchs-Spans + unveränderter tracestate.
    let seen = up.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0]["traceparent"]
            .to_str()
            .unwrap()
            .starts_with(&format!("00-{TRACE_ID}-"))
    );
    assert_eq!(seen[0]["tracestate"], TRACESTATE);

    let spans = collector.spans();
    let root = spans
        .iter()
        .find(|s| s.name == "chat ok")
        .expect("Wurzel-Span");
    assert_eq!(root.trace_id, TRACE_ID);
    assert_eq!(root.parent.as_deref(), Some(PARENT_ID));
    let a = &root.attrs;
    assert_eq!(a["gen_ai.provider.name"], "openai");
    assert_eq!(a["gen_ai.response.id"], "chatcmpl-149");
    assert_eq!(a["gen_ai.response.finish_reasons"], json!(["stop"]));
    assert_eq!(a["gen_ai.request.temperature"], json!(0.2));
    assert_eq!(a["gen_ai.request.top_p"], json!(0.9));
    assert_eq!(a["gen_ai.request.seed"], json!(7));
    assert_eq!(a["gen_ai.request.stop_sequences"], json!(["ENDE"]));
    assert_eq!(a["gen_ai.request.stream"], json!(false));
    assert_eq!(a["gen_ai.usage.cache_read.input_tokens"], json!(4));
    assert!(!a.contains_key("otel.content"));
    // Inhalte (full): strukturiert, unmaskiert.
    let input = &a["gen_ai.input.messages"];
    assert_eq!(input[0]["role"], "system");
    assert_eq!(
        input[1]["parts"][0],
        json!({"type": "text", "content": "Schreib max@example.org"})
    );
    assert_eq!(
        a["gen_ai.output.messages"][0]["parts"][0]["content"],
        "Antwort an max@example.org"
    );
    assert_eq!(a["gen_ai.tool.definitions"][0]["name"], "wetter");
    // Versuchs-Span (CLIENT) unter der Wurzel.
    let attempt = spans
        .iter()
        .find(|s| s.name == "chat gpt-up")
        .expect("Versuchs-Span");
    assert_eq!(attempt.kind, 3);
    assert_eq!(attempt.parent.as_deref(), Some(root.span_id.as_str()));
    assert_eq!(attempt.attrs["gen_ai.request.stream"], json!(false));

    // Metriken nach Semconv.
    let m = collector.metrics();
    let server = &m["gen_ai.server.request.duration"];
    assert_eq!(server.len(), 1);
    assert_eq!(server[0].0["gen_ai.operation.name"], "chat");
    assert_eq!(server[0].0["gen_ai.request.model"], "ok");
    assert_eq!(server[0].1, 1);
    let input = &m["gen_ai.client.inference.operation.input_tokens"];
    assert_eq!(input[0].0["gen_ai.request.model"], "gpt-up");
    assert!((input[0].2 - 11.0).abs() < f64::EPSILON);
    let usage = &m["gen_ai.client.inference.usage.cache_read.input_tokens"];
    assert_eq!(usage[0].1, 4);
    assert_eq!(usage[0].0["gen_ai.token.modality"], "unknown");
    assert!(m.contains_key("gen_ai.client.inference.duration"));
}

#[tokio::test]
async fn content_is_masked_when_payload_mode_is_masked_and_absent_when_off() {
    let (subscriber, activator) = test_subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (collector_addr, collector) = start_collector().await;
    let exporter = activator
        .activate(&otlp_cfg(collector_addr), Arc::new(OtlpMetrics::default()))
        .unwrap();
    let (masked, _) = start_gateway(Arc::new(Payload(PayloadMode::Masked))).await;
    let (off, _) = start_gateway(Arc::new(Payload(PayloadMode::Metadata))).await;
    let (status, _, _) = post_json(masked, "/v1/chat/completions", chat_body(), &[]).await;
    assert_eq!(status, 200);
    let (status, _, _) = post_json(off, "/v1/chat/completions", chat_body(), &[]).await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(exporter.shutdown(Duration::from_secs(5)).await);

    let roots: Vec<Span> = collector
        .spans()
        .into_iter()
        .filter(|s| s.name == "chat ok")
        .collect();
    assert_eq!(roots.len(), 2);
    let with: Vec<&Span> = roots
        .iter()
        .filter(|s| s.attrs.contains_key("gen_ai.input.messages"))
        .collect();
    assert_eq!(with.len(), 1, "nur die Anfrage mit Payload-Modus masked");
    let text = serde_json::to_string(&with[0].attrs["gen_ai.input.messages"]).unwrap();
    assert!(text.contains("[EMAIL]"), "{text}");
    assert!(!text.contains("max@example.org"));
    let out = serde_json::to_string(&with[0].attrs["gen_ai.output.messages"]).unwrap();
    assert!(!out.contains("max@example.org"), "{out}");
}

// ---------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------

const KEY: &str = "sk-aigw-otel-key";

#[derive(Default)]
struct FakeMcp {
    calls: Mutex<Vec<Value>>,
}

async fn fake_mcp(State(fake): State<Arc<FakeMcp>>, body: Bytes) -> Response {
    let msg: Value = serde_json::from_slice(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let params = msg.get("params").cloned().unwrap_or(json!({}));
    let result = match msg["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake", "version": "1"},
        }),
        "tools/list" => json!({"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}),
        "tools/call" => {
            fake.calls.lock().unwrap().push(params.clone());
            json!({"content": [{"type": "text", "text": params["arguments"]["text"].clone()}]})
        }
        _ => json!({}),
    };
    let mut res = axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    res.headers_mut()
        .insert("mcp-session-id", HeaderValue::from_static("up-1"));
    res
}

fn obj<S>(name: &str, spec: S) -> Object<S> {
    Object {
        id: new_id(),
        metadata: ObjectMeta::named(name),
        spec,
    }
}

fn mcp_snapshot(fake: SocketAddr) -> Snapshot {
    let mut snap = Snapshot {
        version: 1,
        ..Snapshot::default()
    };
    let key = KeyCtx {
        key: ApiKey {
            id: new_id(),
            metadata: ObjectMeta::named("key-o"),
            spec: ApiKeySpec::default(),
            status: ApiKeyStatus {
                prefix: "sk-aigw-o".into(),
                state: ApiKeyState::Active,
                last_used_at: None,
            },
        },
        team: None,
        organization: None,
        user: None,
        expires_at: None,
    };
    snap.keys
        .insert(aigw_proxy::auth::hash_key(KEY), Arc::new(key));
    snap.mcp_servers.insert(
        "crm".into(),
        Arc::new(McpServerCtx {
            server: obj(
                "crm",
                McpServerSpec {
                    secret: None,
                    url: format!("http://{fake}/mcp"),
                    transport: McpTransport::StreamableHttp,
                    credential: None,
                    enabled: true,
                    settings: Default::default(),
                    classification: None,
                    auth: None,
                    auth_profiles: Default::default(),
                },
            ),
            credential: None,
        }),
    );
    snap.mcp_grants = vec![Arc::new(obj(
        "crm-grant",
        McpGrantSpec {
            mode: Default::default(),
            server: "crm".into(),
            subject: Scope {
                level: ScopeLevel::ApiKey,
                target: Some("key-o".into()),
            },
            tools: Vec::new(),
            require_run: false,
        },
    ))];
    snap
}

#[tokio::test]
async fn mcp_tool_call_spans_and_meta_propagation() {
    let (subscriber, activator) = test_subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (collector_addr, collector) = start_collector().await;
    let exporter = activator
        .activate(&otlp_cfg(collector_addr), Arc::new(OtlpMetrics::default()))
        .unwrap();

    let fake = Arc::new(FakeMcp::default());
    let fake_addr = serve(
        Router::new()
            .route("/mcp", post(fake_mcp).delete(|| async { StatusCode::OK }))
            .with_state(Arc::clone(&fake)),
    )
    .await;
    let snapshot = SnapshotHandle::new(mcp_snapshot(fake_addr));
    let mut state = ProxyState {
        auth: Arc::new(SnapshotAuthenticator::new(snapshot.clone())),
        ..ProxyState::mock()
    };
    state.observer = Arc::new(Payload(PayloadMode::Full));
    let policy = UpstreamPolicy::from_config(&AdminConfig {
        allow_insecure_upstreams: vec!["127.0.0.1".into()],
        allow_private_upstreams: vec!["127.0.0.1".into()],
        ..AdminConfig::default()
    })
    .unwrap();
    let gateway = Arc::new(McpGateway::new(&McpConfig::default(), policy).unwrap());
    let _task = gateway.spawn(snapshot.clone());
    let gw = serve(aigw_proxy::mcp::router(state, gateway)).await;
    let auth = format!("Bearer {KEY}");
    let base = [
        ("authorization", auth.as_str()),
        ("mcp-protocol-version", "2025-06-18"),
    ];
    let (status, h, v) = post_json(
        gw,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
        &base,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let sid = h["mcp-session-id"].to_str().unwrap().to_owned();
    let mut with_sid = base.to_vec();
    with_sid.push(("mcp-session-id", sid.as_str()));
    let tp = format!("00-{TRACE_ID}-{PARENT_ID}-01");
    let (status, _, v) = post_json(
        gw,
        "/mcp",
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "crm__echo", "arguments": {"text": "hallo"}, "_meta": {"traceparent": tp}}}),
        &with_sid,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(v["result"]["content"][0]["text"], "hallo", "{v}");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(exporter.shutdown(Duration::from_secs(5)).await);

    let spans = collector.spans();
    let server = spans
        .iter()
        .find(|s| s.name == "tools/call crm__echo")
        .unwrap_or_else(|| {
            panic!(
                "MCP-Server-Span fehlt: {:?}",
                spans.iter().map(|s| &s.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(server.kind, 2, "SERVER");
    assert_eq!(server.trace_id, TRACE_ID, "Kontext aus params._meta");
    assert_eq!(server.parent.as_deref(), Some(PARENT_ID));
    assert_eq!(server.status, 0);
    let a = &server.attrs;
    assert_eq!(a["mcp.method.name"], "tools/call");
    assert_eq!(a["gen_ai.operation.name"], "execute_tool");
    assert_eq!(a["gen_ai.tool.name"], "crm__echo");
    assert_eq!(a["jsonrpc.request.id"], "5");
    assert_eq!(a["mcp.session.id"], sid.as_str());
    assert_eq!(a["mcp.protocol.version"], "2025-06-18");
    assert_eq!(a["network.transport"], "tcp");
    assert_eq!(a["gen_ai.tool.call.arguments"], json!({"text": "hallo"}));
    assert_eq!(a["gen_ai.tool.call.result"]["content"][0]["text"], "hallo");
    assert!(!a.contains_key("gen_ai.request.model"));

    let client = spans
        .iter()
        .find(|s| s.name == "tools/call echo" && s.kind == 3)
        .expect("MCP-Client-Span");
    assert_eq!(client.trace_id, TRACE_ID);
    assert_eq!(client.parent.as_deref(), Some(server.span_id.as_str()));
    assert_eq!(client.attrs["mcp.method.name"], "tools/call");
    assert_eq!(client.attrs["gen_ai.tool.name"], "echo");
    assert_eq!(client.attrs["server.address"], "127.0.0.1");
    assert_eq!(client.attrs["mcp.session.id"], "up-1");
    assert_eq!(client.attrs["aigw.mcp.server"], "crm");

    // Upstream bekam den Kontext des Client-Spans in params._meta.
    let calls = fake.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0]["_meta"]["traceparent"],
        format!("00-{TRACE_ID}-{}-01", client.span_id)
    );
}
