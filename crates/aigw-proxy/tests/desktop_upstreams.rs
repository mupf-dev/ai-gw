// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! E61: Die Wege eines KI-Desktops (Rezept `docs/betrieb/rezept-maid.md`) gegen jeden
//! direkt angebundenen Anbieter – Anthropic, Gemini API (AI Studio), Vertex AI (Gemini und
//! Claude), Bedrock (Claude über Converse) und zum Vergleich Azure OpenAI. Alle Upstreams
//! sind lokale Ersatz-Server im Format des jeweiligen Anbieters; keine externen Aufrufe,
//! keine echten Schlüssel.
//!
//! Geprüft je Anbieter: Modellkatalog (`/model_group/info`, `/v1/models`), Chat
//! (`/v1/chat/completions`: Bilder, JSON-Schema, Streaming, Tools, Reasoning), Coding-Teil
//! (`/v1/messages`: Streaming, `tool_use`, `cache_control`, Thinking), Kosten-Header (auch
//! LiteLLM-Format), Tags, `x-aigw-session`, `x-aigw-notice`, Fehlerformate und Budgets je
//! Nutzer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_billing::{Budgets, Calendar};
use aigw_core::config::LimitsConfig;
use aigw_core::observe::{RequestObserver, RequestRecord};
use aigw_core::resource::{
    self as r, Amount, ApiKeySpec, ApiKeyStatus, Budget, BudgetPeriod, CredentialData, Deployment,
    DeploymentSpec, JsonObject, ModelGroup, ModelGroupSpec, Object, ObjectMeta, OrganizationSpec,
    Price, PriceSpec, SecretString, TeamSpec, new_id,
};
use aigw_core::snapshot::{DeploymentCtx, KeyCtx, ModelGroupCtx, Snapshot, SnapshotHandle};
use aigw_core::types::ProviderKind;
use aigw_core::wire::sse::SseParser;
use aigw_counters::LocalCounters;
use aigw_providers::bedrock::eventstream::{HeaderValue as EsValue, Message as EsMessage};
use aigw_providers::{Registry, UpstreamClient};
use aigw_proxy::auth::hash_key;
use aigw_proxy::{Limiter, ProxyState, SnapshotAuthenticator, SnapshotRoutes};
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

const SECRET: &str = "sk-desktop-test";
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

// ---------------------------------------------------------------------------------------------
// Anbieter
// ---------------------------------------------------------------------------------------------

/// Wire-Format des Ersatz-Servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Anthropic,
    VertexClaude,
    Gemini,
    Bedrock,
    OpenAi,
}

/// Ein Anbieter: Modellgruppe `group` (und `group-fehler`, deren Upstream mit 429 antwortet).
#[derive(Debug, Clone, Copy)]
struct Case {
    group: &'static str,
    provider: ProviderKind,
    model: &'static str,
    error_model: &'static str,
    proto: Proto,
}

const CASES: [Case; 6] = [
    Case {
        group: "claude-direkt",
        provider: ProviderKind::Anthropic,
        model: "claude-opus-4-6",
        error_model: "claude-opus-4-6-fehler",
        proto: Proto::Anthropic,
    },
    Case {
        group: "gemini-studio",
        provider: ProviderKind::Vertex,
        model: "gemini-3.6-flash",
        error_model: "gemini-3.6-flash-fehler",
        proto: Proto::Gemini,
    },
    Case {
        group: "vertex-gemini",
        provider: ProviderKind::Vertex,
        model: "gemini-3.6-pro",
        error_model: "gemini-3.6-pro-fehler",
        proto: Proto::Gemini,
    },
    Case {
        group: "vertex-claude",
        provider: ProviderKind::Vertex,
        model: "claude-opus-4-6@20260101",
        error_model: "claude-opus-4-6-fehler",
        proto: Proto::VertexClaude,
    },
    Case {
        group: "bedrock-claude",
        provider: ProviderKind::Bedrock,
        model: "eu.anthropic.claude-opus-4-6-v1:0",
        error_model: "eu.anthropic.claude-opus-4-6-fehler-v1:0",
        proto: Proto::Bedrock,
    },
    Case {
        group: "azure",
        provider: ProviderKind::AzureOpenAi,
        model: "gpt-5-prod",
        error_model: "gpt-5-fehler",
        proto: Proto::OpenAi,
    },
];

impl Case {
    fn deployment(&self, base: &str, model: &str, group: &str) -> DeploymentCtx {
        let (endpoint, settings, creds): (String, Value, &[(&str, &str)]) = match self.group {
            "claude-direkt" => (base.to_owned(), json!({}), &[("apiKey", "sk-ant-up")]),
            "gemini-studio" => (
                format!("{base}/v1beta"),
                json!({}),
                &[("apiKey", "AIza-test")],
            ),
            "vertex-gemini" | "vertex-claude" => (
                format!("{base}/v1"),
                json!({"api": "vertex", "project": "p", "location": "global"}),
                &[("accessToken", "tok-vertex")],
            ),
            "bedrock-claude" => (
                base.to_owned(),
                json!({"region": "eu-central-1"}),
                &[("apiKey", "bedrock-key")],
            ),
            "azure" => (base.to_owned(), json!({}), &[("apiKey", "azure-key")]),
            other => panic!("{other}"),
        };
        let mut settings = settings;
        settings["timeouts"] = json!({"firstByteMs": 3000, "idleMs": 3000, "totalMs": 10000});
        let Value::Object(settings) = settings else {
            panic!()
        };
        DeploymentCtx {
            deployment: Deployment {
                id: new_id(),
                metadata: ObjectMeta::named(format!("dep-{group}")),
                spec: DeploymentSpec {
                    model_group: group.into(),
                    provider: self.provider,
                    endpoint: Some(endpoint),
                    provider_model: model.into(),
                    credential: Some("c".into()),
                    weight: 1,
                    priority: 0,
                    capacity: Default::default(),
                    enabled: true,
                    settings,
                    budget: None,
                },
            },
            credential: Some(Arc::new(CredentialData(
                creds
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), SecretString::new(*v)))
                    .collect::<BTreeMap<_, _>>(),
            ))),
        }
    }

    fn is_claude(&self) -> bool {
        matches!(
            self.proto,
            Proto::Anthropic | Proto::VertexClaude | Proto::Bedrock
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Ersatz-Server
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HeaderMap,
    body: Value,
}

#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<Seen>>,
}

impl Fake {
    fn record(&self, uri: &Uri, headers: &HeaderMap, body: &Bytes) -> Value {
        let body: Value = serde_json::from_slice(body).unwrap();
        self.seen.lock().unwrap().push(Seen {
            path: uri.path_and_query().unwrap().to_string(),
            headers: headers.clone(),
            body: body.clone(),
        });
        body
    }
}

fn sse(frames: Vec<String>) -> Response {
    let s = futures_util::stream::iter(
        frames
            .into_iter()
            .map(|f| Ok::<_, std::io::Error>(Bytes::from(f))),
    );
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(s),
    )
        .into_response()
}

fn json_reply(v: Value) -> Response {
    ([("content-type", "application/json")], v.to_string()).into_response()
}

fn status_reply(status: u16, headers: &[(&'static str, &'static str)], body: Value) -> Response {
    let mut res = (StatusCode::from_u16(status).unwrap(), body.to_string()).into_response();
    res.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    for (k, v) in headers {
        res.headers_mut().insert(*k, v.parse().unwrap());
    }
    res
}

fn ev(name: &str, data: Value) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

fn google_429() -> Response {
    status_reply(
        429,
        &[],
        json!({"error": {"code": 429, "message": "Resource has been exhausted (e.g. check quota).",
               "status": "RESOURCE_EXHAUSTED",
               "details": [{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "1s"}]}}),
    )
}

/// Anthropic Messages API (direkt und Vertex `rawPredict`).
fn anthropic_reply(body: &Value, stream: bool) -> Response {
    let tools = body.get("tools").is_some();
    let thinking = body.get("thinking").is_some();
    let usage = json!({"input_tokens": 10, "output_tokens": 5,
                       "cache_creation_input_tokens": 20, "cache_read_input_tokens": 30});
    if !stream {
        let mut content = Vec::new();
        if thinking {
            content
                .push(json!({"type": "thinking", "thinking": "Überlege.", "signature": "sig-1"}));
        }
        content.push(if tools {
            json!({"type": "tool_use", "id": "toolu_1", "name": "wetter", "input": {"ort": "Berlin"}})
        } else {
            json!({"type": "text", "text": "{\"antwort\":\"Hallo\"}"})
        });
        return json_reply(json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-4-6",
            "content": content, "stop_reason": if tools { "tool_use" } else { "end_turn" },
            "stop_sequence": null, "usage": usage
        }));
    }
    let mut f = vec![ev(
        "message_start",
        json!({"type": "message_start", "message": {"id": "msg_1", "type": "message",
               "role": "assistant", "model": "claude-opus-4-6", "content": [], "stop_reason": null,
               "usage": {"input_tokens": 10, "output_tokens": 0,
                         "cache_creation_input_tokens": 20, "cache_read_input_tokens": 30}}}),
    )];
    let mut i = 0;
    if thinking {
        f.push(ev(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "thinking", "thinking": "", "signature": ""}}),
        ));
        f.push(ev(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "Überlege."}}),
        ));
        f.push(ev(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "signature_delta", "signature": "sig-1"}}),
        ));
        f.push(ev(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ));
        i = 1;
    }
    if tools {
        f.push(ev(
            "content_block_start",
            json!({"type": "content_block_start", "index": i,
            "content_block": {"type": "tool_use", "id": "toolu_1", "name": "wetter", "input": {}}}),
        ));
        f.push(ev(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": i,
            "delta": {"type": "input_json_delta", "partial_json": "{\"ort\":\"Berlin\"}"}}),
        ));
    } else {
        f.push(ev(
            "content_block_start",
            json!({"type": "content_block_start", "index": i,
            "content_block": {"type": "text", "text": ""}}),
        ));
        f.push(ev(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": i,
            "delta": {"type": "text_delta", "text": "Hallo"}}),
        ));
    }
    f.push(ev("ping", json!({"type": "ping"})));
    f.push(ev(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": i}),
    ));
    f.push(ev("message_delta", json!({"type": "message_delta",
        "delta": {"stop_reason": if tools { "tool_use" } else { "end_turn" }, "stop_sequence": null},
        "usage": {"output_tokens": 5}})));
    f.push(ev("message_stop", json!({"type": "message_stop"})));
    sse(f)
}

async fn anthropic_handler(
    State(fake): State<Arc<Fake>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = fake.record(&uri, &headers, &body);
    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) != Some("sk-ant-up") {
        return status_reply(
            401,
            &[],
            json!({"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}),
        );
    }
    if body["model"]
        .as_str()
        .unwrap_or_default()
        .contains("fehler")
    {
        return status_reply(
            429,
            &[("retry-after", "1")],
            json!({"type": "error", "error": {"type": "rate_limit_error", "message": "Number of request tokens has exceeded your per-minute rate limit"}}),
        );
    }
    anthropic_reply(&body, body["stream"] == true)
}

/// Gemini API und Vertex AI (Publisher `google`) bzw. Claude auf Vertex (`anthropic`).
async fn google_handler(
    State(fake): State<Arc<Fake>>,
    publisher: Option<Path<(String, String)>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = fake.record(&uri, &headers, &body);
    let (publisher, model_action) = match publisher {
        Some(Path((p, ma))) => (p, ma),
        None => (
            "google".to_owned(),
            uri.path().rsplit('/').next().unwrap().to_owned(),
        ),
    };
    let auth = headers
        .get("authorization")
        .or_else(|| headers.get("x-goog-api-key"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if auth != "Bearer tok-vertex" && auth != "AIza-test" {
        return status_reply(
            401,
            &[],
            json!({"error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"}}),
        );
    }
    let (model, action) = model_action.split_once(':').unwrap();
    if model.contains("fehler") {
        return google_429();
    }
    if publisher == "anthropic" {
        assert!(
            body.get("model").is_none(),
            "Vertex: Modell steht in der URL"
        );
        return anthropic_reply(&body, action == "streamRawPredict");
    }
    let tools = body.get("tools").is_some();
    let part = if tools {
        json!({"functionCall": {"name": "wetter", "args": {"ort": "Berlin"}}, "thoughtSignature": "c2ln"})
    } else {
        json!({"text": "{\"antwort\":\"Hallo\"}"})
    };
    let usage = json!({"promptTokenCount": 60, "candidatesTokenCount": 3, "thoughtsTokenCount": 2,
                       "cachedContentTokenCount": 30, "totalTokenCount": 65});
    if action == "streamGenerateContent" {
        let chunks = [
            json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Überlege.", "thought": true}]}}]}),
            json!({"candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP"}],
                   "usageMetadata": usage}),
        ];
        return sse(chunks
            .iter()
            .map(|c| format!("data: {c}\r\n\r\n"))
            .collect());
    }
    json_reply(json!({
        "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP"}],
        "usageMetadata": usage, "responseId": "resp-1", "modelVersion": model
    }))
}

fn es(ty: &str, payload: Value) -> Vec<u8> {
    EsMessage {
        headers: vec![
            (":event-type".into(), EsValue::String(ty.into())),
            (
                ":content-type".into(),
                EsValue::String("application/json".into()),
            ),
            (":message-type".into(), EsValue::String("event".into())),
        ],
        payload: payload.to_string().into_bytes(),
    }
    .encode()
}

/// Bedrock Converse/ConverseStream.
async fn bedrock_handler(
    State(fake): State<Arc<Fake>>,
    Path((model, action)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = fake.record(&uri, &headers, &body);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer bedrock-key") {
        return status_reply(
            403,
            &[("x-amzn-errortype", "UnrecognizedClientException")],
            json!({"message": "The security token included in the request is invalid."}),
        );
    }
    if model.contains("fehler") {
        return status_reply(
            429,
            &[(
                "x-amzn-errortype",
                "ThrottlingException:http://internal.amazon.com/coral/com.amazon.bedrock/",
            )],
            json!({"message": "Too many requests, please wait before trying again."}),
        );
    }
    let tools = body.get("toolConfig").is_some();
    let thinking = body["additionalModelRequestFields"]
        .get("thinking")
        .is_some();
    let usage = json!({"inputTokens": 10, "outputTokens": 5, "totalTokens": 65,
                       "cacheReadInputTokens": 30, "cacheWriteInputTokens": 20});
    if action == "converse-stream" {
        let mut b = es("messageStart", json!({"role": "assistant"}));
        let mut i = 0;
        if thinking {
            b.extend(es(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"text": "Überlege."}}}),
            ));
            b.extend(es(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"signature": "sig-1"}}}),
            ));
            b.extend(es("contentBlockStop", json!({"contentBlockIndex": 0})));
            i = 1;
        }
        if tools {
            b.extend(es(
                "contentBlockStart",
                json!({"contentBlockIndex": i,
                "start": {"toolUse": {"toolUseId": "tooluse_1", "name": "wetter"}}}),
            ));
            b.extend(es(
                "contentBlockDelta",
                json!({"contentBlockIndex": i,
                "delta": {"toolUse": {"input": "{\"ort\":\"Berlin\"}"}}}),
            ));
        } else {
            b.extend(es(
                "contentBlockDelta",
                json!({"contentBlockIndex": i,
                "delta": {"text": "Hallo"}}),
            ));
        }
        b.extend(es("contentBlockStop", json!({"contentBlockIndex": i})));
        b.extend(es(
            "messageStop",
            json!({"stopReason": if tools { "tool_use" } else { "end_turn" }}),
        ));
        b.extend(es(
            "metadata",
            json!({"usage": usage, "metrics": {"latencyMs": 5}}),
        ));
        return ([("content-type", "application/vnd.amazon.eventstream")], b).into_response();
    }
    let mut content = Vec::new();
    if thinking {
        content.push(json!({"reasoningContent": {"reasoningText": {"text": "Überlege.", "signature": "sig-1"}}}));
    }
    content.push(if tools {
        json!({"toolUse": {"toolUseId": "tooluse_1", "name": "wetter", "input": {"ort": "Berlin"}}})
    } else {
        json!({"text": "{\"antwort\":\"Hallo\"}"})
    });
    json_reply(json!({
        "output": {"message": {"role": "assistant", "content": content}},
        "stopReason": if tools { "tool_use" } else { "end_turn" },
        "usage": usage, "metrics": {"latencyMs": 5}
    }))
}

/// Azure OpenAI Chat Completions.
async fn azure_handler(
    State(fake): State<Arc<Fake>>,
    Path(dep): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = fake.record(&uri, &headers, &body);
    if headers.get("api-key").and_then(|v| v.to_str().ok()) != Some("azure-key") {
        return status_reply(
            401,
            &[],
            json!({"error": {"code": "401", "message": "Access denied due to invalid subscription key."}}),
        );
    }
    if dep.contains("fehler") {
        return status_reply(
            429,
            &[("retry-after", "1")],
            json!({"error": {"code": "429", "message": "Requests to the ChatCompletions_Create Operation have exceeded call rate limit."}}),
        );
    }
    let tools = body.get("tools").is_some();
    let usage = json!({"prompt_tokens": 60, "completion_tokens": 5, "total_tokens": 65,
                       "prompt_tokens_details": {"cached_tokens": 30}});
    let call = json!({"index": 0, "id": "call_1", "type": "function",
                      "function": {"name": "wetter", "arguments": "{\"ort\":\"Berlin\"}"}});
    let chunk = |delta: Value, finish: Option<&str>| {
        json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5",
               "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    };
    if body["stream"] == true {
        let mut f = vec![chunk(json!({"role": "assistant", "content": ""}), None)];
        if tools {
            f.push(chunk(json!({"tool_calls": [call]}), None));
            f.push(chunk(json!({}), Some("tool_calls")));
        } else {
            f.push(chunk(json!({"content": "Hallo"}), None));
            f.push(chunk(json!({}), Some("stop")));
        }
        f.push(
            json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5",
                      "choices": [], "usage": usage}),
        );
        let mut frames: Vec<String> = f.iter().map(|c| format!("data: {c}\n\n")).collect();
        frames.push("data: [DONE]\n\n".into());
        return sse(frames);
    }
    let message = if tools {
        json!({"role": "assistant", "content": null, "tool_calls": [call]})
    } else {
        json!({"role": "assistant", "content": "{\"antwort\":\"Hallo\"}"})
    };
    json_reply(json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "gpt-5",
        "choices": [{"index": 0, "message": message,
                     "finish_reason": if tools { "tool_calls" } else { "stop" }}],
        "usage": usage
    }))
}

async fn start_fake() -> (String, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    let app = Router::new()
        .route("/v1/messages", post(anthropic_handler))
        .route(
            "/v1beta/models/{model_action}",
            post(
                |st: State<Arc<Fake>>, uri: Uri, h: HeaderMap, b: Bytes| async move {
                    google_handler(st, None, uri, h, b).await
                },
            ),
        )
        .route(
            "/v1/projects/p/locations/global/publishers/{publisher}/models/{model_action}",
            post(
                |st: State<Arc<Fake>>,
                 p: Path<(String, String)>,
                 uri: Uri,
                 h: HeaderMap,
                 b: Bytes| async move { google_handler(st, Some(p), uri, h, b).await },
            ),
        )
        .route("/model/{model}/{action}", post(bedrock_handler))
        .route(
            "/openai/deployments/{dep}/chat/completions",
            post(azure_handler),
        )
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), fake)
}

// ---------------------------------------------------------------------------------------------
// Gateway: Snapshot mit Organisation, Team, Nutzer, Key, je Anbieter zwei Modellgruppen, Preise
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Capture(Mutex<Vec<RequestRecord>>);

impl RequestObserver for Capture {
    fn record(&self, record: RequestRecord) {
        self.0.lock().unwrap().push(record);
    }
}

impl Capture {
    /// Datensatz zur Request-ID (wartet, bis er da ist – bei Streams nach dem Ende).
    async fn by_id(&self, id: &str) -> RequestRecord {
        for _ in 0..500 {
            if let Some(r) = self.0.lock().unwrap().iter().find(|r| r.request_id == id) {
                return r.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("kein Datensatz zu {id}");
    }
}

fn obj<S>(name: &str, spec: S) -> Object<S> {
    Object {
        id: new_id(),
        metadata: ObjectMeta::named(name),
        spec,
    }
}

struct Env {
    gw: SocketAddr,
    fake: Arc<Fake>,
    capture: Arc<Capture>,
}

async fn env(user_budget: Option<Budget>) -> Env {
    let (base, fake) = start_fake().await;
    let mut snap = Snapshot {
        version: 1,
        ..Snapshot::default()
    };
    let group_settings: JsonObject =
        serde_json::from_value(json!({"retry": {"maxAttempts": 1}})).unwrap();
    for c in &CASES {
        for (group, model) in [
            (c.group.to_owned(), c.model),
            (format!("{}-fehler", c.group), c.error_model),
        ] {
            let g = Arc::new(ModelGroupCtx {
                group: ModelGroup {
                    id: new_id(),
                    metadata: ObjectMeta::named(&group),
                    spec: ModelGroupSpec {
                        settings: group_settings.clone(),
                        ..ModelGroupSpec::default()
                    },
                },
                deployments: vec![c.deployment(&base, model, &group)],
            });
            snap.model_groups.insert(group.clone(), g);
            let spec: PriceSpec = serde_json::from_value(json!({
                "provider": c.provider, "model": model, "validFrom": "2026-01-01T00:00:00Z",
                "perMillionTokens": {"input": "1000", "output": "2000"}
            }))
            .unwrap();
            snap.prices
                .entry((Some(c.provider), model.to_owned()))
                .or_default()
                .push(Arc::new(Price {
                    id: new_id(),
                    metadata: ObjectMeta::named(format!("price-{group}")),
                    spec,
                }));
        }
    }
    let org = Arc::new(obj("o", OrganizationSpec::default()));
    let team = Arc::new(obj(
        "t",
        TeamSpec {
            organization: "o".into(),
            ..TeamSpec::default()
        },
    ));
    let user = Arc::new(obj(
        "u",
        r::UserSpec {
            budget: user_budget,
            ..r::UserSpec::default()
        },
    ));
    let key = r::ApiKey {
        id: new_id(),
        metadata: ObjectMeta::named("k"),
        spec: ApiKeySpec {
            organization: "o".into(),
            team: Some("t".into()),
            user: Some("u".into()),
            ..ApiKeySpec::default()
        },
        status: ApiKeyStatus {
            prefix: "sk".into(),
            state: r::ApiKeyState::Active,
            last_used_at: None,
        },
    };
    snap.keys.insert(
        hash_key(SECRET),
        Arc::new(KeyCtx {
            key,
            team: Some(team),
            organization: Some(org),
            user: Some(user),
            expires_at: None,
        }),
    );

    let routes = Arc::new(SnapshotRoutes::new(
        Registry::with_builtin(),
        UpstreamClient::unguarded().unwrap(),
    ));
    routes.rebuild(&snap);
    let handle = SnapshotHandle::new(snap);

    let store = aigw_store::Store::connect("sqlite::memory:").await.unwrap();
    store.migrate().await.unwrap();
    let runs = Arc::new(aigw_proxy::runs::RunService::new(
        aigw_proxy::runs::RunSettings::from(&aigw_core::config::RunsConfig::default()),
        aigw_core::runs::RunSigner::new([("k".to_owned(), [3u8; 32])]),
        Arc::new(store),
    ));
    let capture = Arc::new(Capture::default());
    let state = ProxyState {
        auth: Arc::new(SnapshotAuthenticator::new(handle)),
        observer: capture.clone(),
        limits: Arc::new(Limiter::new(
            Arc::new(LocalCounters::new()),
            Some(Arc::new(Budgets::new(Calendar::utc(), None))),
            &LimitsConfig::default(),
        )),
        runs: Some(runs),
        ..ProxyState::with_routes(routes)
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, aigw_proxy::router(state))
            .await
            .unwrap();
    });
    Env { gw, fake, capture }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("kein JSON: {}", String::from_utf8_lossy(&self.body)))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }

    fn notices(&self) -> Vec<String> {
        self.headers
            .get_all("x-aigw-notice")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    fn request_id(&self) -> String {
        self.header("x-aigw-request-id").unwrap().to_owned()
    }

    /// SSE-Ereignisse (`event`, Daten als JSON bzw. `[DONE]` als Zeichenkette).
    fn events(&self) -> Vec<(Option<String>, Value)> {
        SseParser::new()
            .push(&self.body)
            .into_iter()
            .map(|e| {
                let data = serde_json::from_str(&e.data).unwrap_or(Value::String(e.data.clone()));
                (e.event, data)
            })
            .collect()
    }
}

impl Env {
    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> Resp {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.gw))
            .header("content-type", "application/json");
        req = if path == "/v1/messages" {
            req.header("x-api-key", SECRET)
                .header("anthropic-version", "2023-06-01")
        } else {
            req.header("authorization", format!("Bearer {SECRET}"))
        };
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let res = client
            .request(req.body(Full::new(Bytes::from(body))).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        Resp {
            status,
            headers,
            body,
        }
    }

    async fn post(&self, path: &str, headers: &[(&str, &str)], body: Value) -> Resp {
        self.send(Method::POST, path, headers, Some(body)).await
    }

    /// Letzte Anfrage an den Ersatz-Server, deren Pfad oder Body das Modell nennt.
    fn upstream(&self, c: &Case) -> Seen {
        let marker = c.model.split('@').next().unwrap();
        let encoded = marker.replace(':', "%3A");
        self.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| {
                s.path.contains(marker)
                    || s.path.contains(&encoded)
                    || s.body["model"].as_str() == Some(marker)
            })
            .cloned()
            .unwrap_or_else(|| panic!("{}: keine Anfrage beim Upstream", c.group))
    }
}

fn tool_openai() -> Value {
    json!({"type": "function", "function": {"name": "wetter", "description": "Wetter an einem Ort",
           "parameters": {"type": "object", "properties": {"ort": {"type": "string"}}, "required": ["ort"]}}})
}

fn tool_anthropic() -> Value {
    json!({"name": "wetter", "description": "Wetter an einem Ort",
           "input_schema": {"type": "object", "properties": {"ort": {"type": "string"}}, "required": ["ort"]},
           "cache_control": {"type": "ephemeral"}})
}

fn amount(s: &str) -> Amount {
    s.parse().unwrap()
}

// ---------------------------------------------------------------------------------------------
// Modellkatalog
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn catalog_reports_capabilities_per_provider() {
    let env = env(None).await;
    let r = env.send(Method::GET, "/model_group/info", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let data = r.json()["data"].as_array().unwrap().clone();
    let entry = |g: &str| {
        data.iter()
            .find(|m| m["model_group"] == g)
            .unwrap_or_else(|| panic!("{g} fehlt"))
            .clone()
    };
    for c in &CASES {
        let m = entry(c.group);
        assert_eq!(m["mode"], "chat", "{}", c.group);
        assert_eq!(
            m["providers"],
            json!([serde_json::to_value(c.provider).unwrap()]),
            "{}",
            c.group
        );
        if c.proto == Proto::OpenAi {
            // Deployment-Name ohne bekanntes Modell: nichts raten.
            for f in [
                "supports_vision",
                "supports_function_calling",
                "supports_reasoning",
            ] {
                assert!(m.get(f).is_none(), "{}: {f}", c.group);
            }
            continue;
        }
        for f in [
            "supports_vision",
            "supports_function_calling",
            "supports_reasoning",
            "supports_prompt_caching",
        ] {
            assert_eq!(m[f], true, "{}: {f}", c.group);
        }
        // JSON-Schema: Claude auf Vertex AI wird nicht abgeleitet.
        if c.proto == Proto::VertexClaude {
            assert!(m.get("supports_response_schema").is_none(), "{}", c.group);
        } else {
            assert_eq!(m["supports_response_schema"], true, "{}", c.group);
        }
    }
    // Dasselbe Vokabular in /v1/models.
    let r = env.send(Method::GET, "/v1/models", &[], None).await;
    let models = r.json()["data"].as_array().unwrap().clone();
    let g = models.iter().find(|m| m["id"] == "gemini-studio").unwrap();
    assert_eq!(g["supports_reasoning"], true);
    assert_eq!(g["mode"], "chat");
}

// ---------------------------------------------------------------------------------------------
// Chat: Bilder, JSON-Schema, Tags, Sitzung, Kosten-Header
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn chat_with_image_schema_tags_session_and_cost_headers() {
    let env = env(None).await;
    for c in &CASES {
        let r = env
            .post(
                "/v1/chat/completions",
                &[("x-aigw-session", "unterhaltung-1"), ("x-aigw-client", "desktop/1.0")],
                json!({
                    "model": c.group, "max_tokens": 500,
                    "messages": [
                        {"role": "system", "content": "Antworte als JSON."},
                        {"role": "user", "content": [
                            {"type": "text", "text": "Was zeigt das Bild?"},
                            {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{PNG}")}}
                        ]}
                    ],
                    "response_format": {"type": "json_schema", "json_schema": {"name": "antwort", "strict": true,
                        "schema": {"type": "object", "properties": {"antwort": {"type": "string"}},
                                   "required": ["antwort"], "additionalProperties": false}}},
                    "metadata": {"tags": ["projekt-a"]}
                }),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}: {}",
            c.group,
            String::from_utf8_lossy(&r.body)
        );
        let v = r.json();
        assert_eq!(
            v["choices"][0]["message"]["content"], "{\"antwort\":\"Hallo\"}",
            "{}",
            c.group
        );
        assert!(
            v["usage"]["prompt_tokens"].as_u64().unwrap() > 0,
            "{}",
            c.group
        );

        // Upstream: Bild und Schema im Format des Anbieters angekommen.
        let up = env.upstream(c);
        let raw = up.body.to_string();
        assert!(raw.contains(PNG), "{}: Bild fehlt: {raw}", c.group);
        assert!(raw.contains("antwort"), "{}: Schema fehlt: {raw}", c.group);
        match c.proto {
            Proto::Gemini => {
                assert_eq!(
                    up.body["generationConfig"]["responseMimeType"], "application/json",
                    "{}",
                    c.group
                );
            }
            Proto::Bedrock => {
                assert_eq!(
                    up.body["outputConfig"]["textFormat"]["type"], "json_schema",
                    "{raw}"
                );
            }
            Proto::Anthropic | Proto::VertexClaude => {
                assert_eq!(
                    up.body["output_config"]["format"]["type"], "json_schema",
                    "{raw}"
                );
            }
            Proto::OpenAi => {
                assert_eq!(up.body["response_format"]["type"], "json_schema", "{raw}");
            }
        }

        // Kosten: x-aigw-cost und LiteLLM-Format, gleich dem Request-Log.
        let rec = env.capture.by_id(&r.request_id()).await;
        let cost = rec
            .cost
            .unwrap_or_else(|| panic!("{}: keine Kosten", c.group));
        assert!(cost > Amount::ZERO, "{}", c.group);
        assert_eq!(
            r.header("x-aigw-cost"),
            Some(cost.to_string().as_str()),
            "{}",
            c.group
        );
        assert_eq!(
            r.header("x-litellm-response-cost"),
            Some(cost.to_string().as_str()),
            "{}",
            c.group
        );
        assert_eq!(rec.provider, Some(c.provider), "{}", c.group);
        assert_eq!(rec.tags, vec!["projekt-a".to_owned()], "{}", c.group);
        assert!(
            rec.run_id.is_some(),
            "{}: x-aigw-session ohne Lauf",
            c.group
        );
        // Cache-Lesen kommt beim Anbieter mit an (Kosten nach Token-Art).
        assert_eq!(rec.usage.cache_read_tokens, Some(30), "{}", c.group);
    }
}

// ---------------------------------------------------------------------------------------------
// Chat gestreamt mit Tools und Reasoning
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn chat_stream_with_tools_and_reasoning() {
    let env = env(None).await;
    for c in &CASES {
        let r = env
            .post(
                "/v1/chat/completions",
                &[("x-aigw-session", "unterhaltung-2")],
                json!({
                    "model": c.group, "stream": true, "stream_options": {"include_usage": true},
                    "max_tokens": 2000, "reasoning_effort": "high",
                    "messages": [{"role": "user", "content": "Wetter in Berlin?"}],
                    "tools": [tool_openai()], "tool_choice": "auto",
                    "metadata": {"tags": ["projekt-b"]}
                }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", c.group);
        let events = r.events();
        let mut name = None;
        let mut args = String::new();
        let mut usage = None;
        for (_, d) in &events {
            if let Some(tc) = d["choices"][0]["delta"]["tool_calls"][0].as_object() {
                if let Some(n) = tc["function"]["name"].as_str() {
                    name = Some(n.to_owned());
                }
                args.push_str(tc["function"]["arguments"].as_str().unwrap_or_default());
            }
            if d.get("usage").is_some_and(|u| !u.is_null()) {
                usage = Some(d["usage"].clone());
            }
        }
        assert_eq!(name.as_deref(), Some("wetter"), "{}: {events:?}", c.group);
        assert!(args.contains("Berlin"), "{}: {args}", c.group);
        assert!(
            usage.unwrap()["prompt_tokens"].as_u64().unwrap() > 0,
            "{}",
            c.group
        );
        assert_eq!(events.last().unwrap().1, "[DONE]", "{}", c.group);

        // Reasoning beim Anbieter.
        let up = env.upstream(c);
        let raw = up.body.to_string();
        match c.proto {
            Proto::Anthropic | Proto::VertexClaude => {
                assert_eq!(up.body["thinking"]["type"], "adaptive", "{raw}");
                assert_eq!(up.body["output_config"]["effort"], "high", "{raw}");
            }
            Proto::Bedrock => {
                let add = &up.body["additionalModelRequestFields"];
                assert_eq!(add["thinking"]["type"], "adaptive", "{raw}");
                assert_eq!(add["output_config"]["effort"], "high", "{raw}");
                assert!(up.path.ends_with("/converse-stream"), "{}", up.path);
            }
            Proto::Gemini => {
                assert_eq!(
                    up.body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "high",
                    "{raw}"
                );
            }
            Proto::OpenAi => assert_eq!(up.body["reasoning_effort"], "high", "{raw}"),
        }

        // Kosten auch bei Streams im Request-Log.
        let rec = env.capture.by_id(&r.request_id()).await;
        assert!(rec.stream);
        assert!(rec.cost.is_some_and(|c| c > Amount::ZERO), "{}", c.group);
        assert_eq!(rec.tags, vec!["projekt-b".to_owned()]);
        assert!(rec.run_id.is_some());
    }
}

// ---------------------------------------------------------------------------------------------
// Coding-Teil: /v1/messages mit Streaming, tool_use, cache_control und Thinking
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn messages_stream_with_tool_use_cache_control_and_thinking() {
    let env = env(None).await;
    for c in &CASES {
        let r = env
            .post(
                "/v1/messages",
                &[
                    ("anthropic-beta", "context-management-2025-06-27"),
                    ("x-aigw-session", "agent-1"),
                ],
                json!({
                    "model": c.group, "max_tokens": 4000, "stream": true,
                    "system": [{"type": "text", "text": "Du bist ein Coding-Agent.",
                                "cache_control": {"type": "ephemeral"}}],
                    "thinking": {"type": "adaptive"},
                    "output_config": {"effort": "high"},
                    "tools": [tool_anthropic()],
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "Wetter in Berlin?", "cache_control": {"type": "ephemeral"}}
                    ]}],
                    "metadata": {"user_id": "nutzer-1", "tags": ["projekt-c"]}
                }),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}: {}",
            c.group,
            String::from_utf8_lossy(&r.body)
        );
        let events = r.events();
        let names: Vec<_> = events.iter().filter_map(|(e, _)| e.clone()).collect();
        assert_eq!(
            names.first().map(String::as_str),
            Some("message_start"),
            "{}",
            c.group
        );
        assert_eq!(
            names.last().map(String::as_str),
            Some("message_stop"),
            "{}",
            c.group
        );
        let tool = events
            .iter()
            .find(|(_, d)| d["content_block"]["type"] == "tool_use")
            .unwrap_or_else(|| panic!("{}: kein tool_use: {names:?}", c.group));
        assert_eq!(tool.1["content_block"]["name"], "wetter");
        let input: String = events
            .iter()
            .filter_map(|(_, d)| d["delta"]["partial_json"].as_str())
            .collect();
        assert!(input.contains("Berlin"), "{}: {input}", c.group);
        let stop = events
            .iter()
            .find(|(_, d)| d["type"] == "message_delta")
            .unwrap();
        assert_eq!(stop.1["delta"]["stop_reason"], "tool_use", "{}", c.group);
        if c.is_claude() {
            assert!(
                events
                    .iter()
                    .any(|(_, d)| d["content_block"]["type"] == "thinking"),
                "{}: Thinking fehlt",
                c.group
            );
        }

        let up = env.upstream(c);
        let raw = up.body.to_string();
        match c.proto {
            Proto::Anthropic | Proto::VertexClaude => {
                assert_eq!(up.body["thinking"]["type"], "adaptive", "{raw}");
                assert_eq!(up.body["output_config"]["effort"], "high", "{raw}");
                assert_eq!(
                    up.body["system"][0]["cache_control"]["type"], "ephemeral",
                    "{raw}"
                );
                assert_eq!(up.body["tools"][0]["cache_control"]["type"], "ephemeral");
                assert_eq!(
                    up.headers.get("anthropic-beta").unwrap(),
                    "context-management-2025-06-27"
                );
            }
            _ => {}
        }
        match c.proto {
            Proto::VertexClaude => {
                assert!(up.path.ends_with(":streamRawPredict"), "{}", up.path);
                assert!(
                    up.path
                        .contains("/publishers/anthropic/models/claude-opus-4-6@20260101")
                );
                assert_eq!(up.body["anthropic_version"], "vertex-2023-10-16");
                assert!(up.body.get("model").is_none());
                assert!(up.headers.get("anthropic-version").is_none());
                assert_eq!(
                    up.headers.get("authorization").unwrap(),
                    "Bearer tok-vertex"
                );
            }
            Proto::Anthropic => {
                assert_eq!(up.body["model"], "claude-opus-4-6");
                assert_eq!(up.headers.get("anthropic-version").unwrap(), "2023-06-01");
            }
            Proto::Bedrock => {
                // cache_control → Cache-Punkte, Thinking und Effort in additionalModelRequestFields.
                assert!(raw.contains("cachePoint"), "{raw}");
                let add = &up.body["additionalModelRequestFields"];
                assert_eq!(add["thinking"]["type"], "adaptive", "{raw}");
                assert_eq!(add["output_config"]["effort"], "high", "{raw}");
            }
            Proto::Gemini => {
                // Gemini kennt kein cache_control (implizites Caching): Hinweis an den Client.
                assert!(raw.find("cache_control").is_none(), "{raw}");
                assert!(
                    r.notices().iter().any(|n| n.starts_with("params-dropped")),
                    "{}: {:?}",
                    c.group,
                    r.notices()
                );
                assert_eq!(
                    up.body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "high",
                    "{raw}"
                );
            }
            Proto::OpenAi => {
                assert_eq!(up.body["tools"][0]["function"]["name"], "wetter");
            }
        }

        let rec = env.capture.by_id(&r.request_id()).await;
        assert!(rec.cost.is_some_and(|c| c > Amount::ZERO), "{}", c.group);
        assert_eq!(rec.tags, vec!["projekt-c".to_owned()], "{}", c.group);
        assert!(rec.run_id.is_some(), "{}", c.group);
    }
}

/// `/v1/messages` nicht gestreamt: Kosten-Header auch im Anthropic-Format.
#[tokio::test]
async fn messages_non_stream_cost_headers() {
    let env = env(None).await;
    for c in &CASES {
        let r = env
            .post(
                "/v1/messages",
                &[],
                json!({"model": c.group, "max_tokens": 1000,
                       "messages": [{"role": "user", "content": "Hallo"}]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", c.group);
        let v = r.json();
        assert_eq!(v["type"], "message", "{}", c.group);
        assert_eq!(v["content"][0]["type"], "text", "{}", c.group);
        assert!(v["usage"]["input_tokens"].as_u64().is_some());
        let rec = env.capture.by_id(&r.request_id()).await;
        let cost = rec.cost.unwrap();
        assert_eq!(
            r.header("x-litellm-response-cost"),
            Some(cost.to_string().as_str()),
            "{}",
            c.group
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Prefill
// ---------------------------------------------------------------------------------------------

/// Gemini ab 3.6 nimmt keinen Prefill an: das Gateway verwirft ihn mit Hinweis. Claude ab 4.6
/// lehnt mit eigenem 400 ab (E53).
#[tokio::test]
async fn prefill_is_dropped_for_gemini_and_rejected_for_claude() {
    let env = env(None).await;
    for c in &CASES {
        if c.proto == Proto::OpenAi {
            continue;
        }
        let r = env
            .post(
                "/v1/messages",
                &[],
                json!({"model": c.group, "max_tokens": 1000, "messages": [
                    {"role": "user", "content": "Gib JSON aus."},
                    {"role": "assistant", "content": "{"}
                ]}),
            )
            .await;
        if c.is_claude() {
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", c.group);
            assert_eq!(r.json()["error"]["type"], "invalid_request_error");
            assert!(
                r.json()["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("Prefill"),
                "{}",
                c.group
            );
            continue;
        }
        assert_eq!(r.status, StatusCode::OK, "{}", c.group);
        let up = env.upstream(c);
        let contents = up.body["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 1, "{}: {contents:?}", c.group);
        assert_eq!(contents[0]["role"], "user");
        let notices = r.notices();
        assert!(
            notices
                .iter()
                .any(|n| n.starts_with("params-dropped") && n.contains("Prefill")),
            "{}: {notices:?}",
            c.group
        );
        let rec = env.capture.by_id(&r.request_id()).await;
        assert!(!rec.notices.is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Fehlerformate
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn upstream_rate_limits_in_ingress_format() {
    let env = env(None).await;
    for c in &CASES {
        let group = format!("{}-fehler", c.group);
        let r = env
            .post(
                "/v1/chat/completions",
                &[],
                json!({"model": group, "messages": [{"role": "user", "content": "Hallo"}]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{group}");
        let v = r.json();
        assert!(
            v["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{group}: {v}"
        );
        // Wartezeit aus `retry-after` bzw. Googles `RetryInfo`; Bedrock nennt keine.
        assert_eq!(
            r.header("retry-after").is_some(),
            c.proto != Proto::Bedrock,
            "{group}: Retry-After"
        );

        let r = env
            .post(
                "/v1/messages",
                &[],
                json!({"model": group, "max_tokens": 100, "stream": true,
                       "messages": [{"role": "user", "content": "Hallo"}]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{group}");
        let v = r.json();
        assert_eq!(v["type"], "error", "{group}: {v}");
        assert_eq!(v["error"]["type"], "rate_limit_error", "{group}: {v}");
        let rec = env.capture.by_id(&r.request_id()).await;
        assert_eq!(rec.status, 429);
        assert_eq!(rec.cost, None);
    }
}

// ---------------------------------------------------------------------------------------------
// Budget je Nutzer (LiteLLM-kompatible Admin-API legt es an, AIGW-183)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn user_budget_is_enforced_for_every_provider() {
    for c in &CASES {
        let env = env(Some(Budget {
            amount: amount("0.0000001"),
            period: BudgetPeriod::Month,
            warn_at_percent: vec![],
            hard_limit: true,
            enforcement: aigw_core::resource::BudgetEnforcement::Soft,
        }))
        .await;
        let ask = |stream: bool| {
            json!({"model": c.group, "max_tokens": 100, "stream": stream,
                   "messages": [{"role": "user", "content": "Hallo"}]})
        };
        let r = env.post("/v1/chat/completions", &[], ask(true)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", c.group);
        let rec = env.capture.by_id(&r.request_id()).await;
        assert!(rec.cost.is_some_and(|x| x > Amount::ZERO), "{}", c.group);
        let r = env.post("/v1/chat/completions", &[], ask(false)).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", c.group);
        assert_eq!(r.json()["error"]["code"], "budget_exceeded", "{}", c.group);
        let r = env.post("/v1/messages", &[], ask(false)).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", c.group);
        assert_eq!(r.json()["type"], "error", "{}", c.group);
    }
}
