// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Spans für OpenTelemetry-Traces (AIGW-45), nur über `tracing` mit
//! `target: "aigw::otel"` ([`TRACE_TARGET`]).
//!
//! Wurzel-Span `chat {model}` (Art `server`) je Anfrage mit Kind-Spans `auth`, `plugins`
//! (Platzhalter bis zur Plugin-Kette), `route` und – im Adapter – je Upstream-Versuch;
//! Ereignis `first_token` bei Streams. Attribute nach den GenAI-Semantic-Conventions. Ob
//! aufgezeichnet wird, entscheidet `aigw-observe`; ist Tracing aus, sind alle Spans
//! `Span::none()` und kosten praktisch nichts.

use aigw_core::observe::TRACE_TARGET;
use aigw_core::wire::WireFormat;
use axum::http::HeaderMap;
use tracing::Span;
use tracing::field::Empty;

/// Eingehende W3C-Header.
const TRACEPARENT: &str = "traceparent";
const TRACESTATE: &str = "tracestate";

/// Eingehender `traceparent` bzw. `tracestate` (höchstens 128 bzw. 512 Zeichen).
fn trace_headers(headers: &HeaderMap) -> (Option<&str>, Option<&str>) {
    let get = |name: &str, max: usize| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() <= max)
    };
    (get(TRACEPARENT, 128), get(TRACESTATE, 512))
}

fn ingress_name(f: WireFormat) -> &'static str {
    match f {
        WireFormat::OpenAiChat => "openai-chat",
        WireFormat::AnthropicMessages => "anthropic-messages",
        WireFormat::BedrockConverse => "bedrock-converse",
        WireFormat::Gemini => "gemini",
        WireFormat::OpenAiResponses => "openai-responses",
        WireFormat::OpenAiEmbeddings => "openai-embeddings",
        WireFormat::OpenAiImages => "openai-images",
        WireFormat::OpenAiAudio => "openai-audio",
        WireFormat::Mcp => "mcp",
    }
}

/// Wurzel-Span einer Anfrage mit GenAI-Operation `operation` (`chat`, `embeddings`,
/// `image_generation`, `audio_transcription`, `audio_speech`; AIGW-21). `run`: Lauf mit gültig
/// signierter Laufkennung – die Anfrage gehört dann zum Trace des Laufs (AIGW-139,
/// `observe.otlp.traces.per_run`).
pub(crate) fn request_span_op(
    request_id: &str,
    ingress: WireFormat,
    headers: &HeaderMap,
    operation: &'static str,
    run: Option<aigw_core::resource::Id>,
) -> Span {
    let run = run.map(|r| r.simple().to_string());
    let (traceparent, tracestate) = trace_headers(headers);
    tracing::info_span!(
        target: TRACE_TARGET,
        "request",
        otel.name = operation,
        otel.kind = "server",
        otel.traceparent = traceparent,
        otel.tracestate = tracestate,
        otel.run_id = run.as_deref(),
        otel.status_code = Empty,
        otel.content = Empty,
        gen_ai.operation.name = operation,
        gen_ai.system = Empty,
        gen_ai.provider.name = Empty,
        gen_ai.request.model = Empty,
        gen_ai.request.max_tokens = Empty,
        gen_ai.response.model = Empty,
        gen_ai.usage.input_tokens = Empty,
        gen_ai.usage.output_tokens = Empty,
        http.response.status_code = Empty,
        error.type = Empty,
        aigw.request_id = request_id,
        aigw.ingress = ingress_name(ingress),
        aigw.model_group = Empty,
        aigw.deployment = Empty,
        aigw.stream = Empty,
        aigw.usage_estimated = Empty,
        aigw.client_aborted = Empty,
        aigw.ttft_ms = Empty,
        aigw.attempts = Empty,
        aigw.fallback = Empty,
        aigw.fallback_skipped = Empty,
        aigw.client_request_id = Empty,
        aigw.cache = Empty,
        aigw.guardrail_hits = Empty,
        aigw.notices = Empty,
        aigw.run_id = Empty,
        aigw.mcp.auth.method = Empty,
        aigw.mcp.auth.identity = Empty,
        aigw.mcp.auth.agent = Empty,
        // AIGW-149: weitere GenAI-Attribute (Semconv v0.1.0) und Inhalte (Opt-in, E50).
        gen_ai.request.stream = Empty,
        gen_ai.request.temperature = Empty,
        gen_ai.request.top_p = Empty,
        gen_ai.request.top_k = Empty,
        gen_ai.request.frequency_penalty = Empty,
        gen_ai.request.presence_penalty = Empty,
        gen_ai.request.seed = Empty,
        gen_ai.request.choice.count = Empty,
        gen_ai.request.stop_sequences = Empty,
        gen_ai.response.id = Empty,
        gen_ai.response.finish_reasons = Empty,
        gen_ai.usage.cache_read.input_tokens = Empty,
        gen_ai.usage.cache_write.input_tokens = Empty,
        gen_ai.usage.reasoning.output_tokens = Empty,
        gen_ai.input.messages = Empty,
        gen_ai.output.messages = Empty,
        gen_ai.tool.definitions = Empty,
    )
}

/// Wurzel-Span eines MCP-Tool-Aufrufs am MCP-Endpunkt (AIGW-149, MCP-Semconv): Art `server`,
/// Name `tools/call {gen_ai.tool.name}`, Kontext aus `traceparent`/`tracestate` (HTTP-Header
/// bzw. – Vorrang – `params._meta`, SEP-414).
pub(crate) fn mcp_span(
    request_id: &str,
    headers: &HeaderMap,
    meta: Option<&serde_json::Value>,
    run: Option<aigw_core::resource::Id>,
) -> Span {
    let run = run.map(|r| r.simple().to_string());
    let (mut traceparent, mut tracestate) = trace_headers(headers);
    let from_meta = |k: &str, max: usize| {
        meta.and_then(|m| m.get(k))
            .and_then(serde_json::Value::as_str)
            .filter(|v| v.len() <= max)
    };
    if let Some(tp) = from_meta(TRACEPARENT, 128) {
        traceparent = Some(tp);
        tracestate = from_meta(TRACESTATE, 512);
    }
    let session = headers
        .get(aigw_mcp::protocol::SESSION_HEADER)
        .and_then(|v| v.to_str().ok());
    let version = headers
        .get(aigw_mcp::protocol::PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok());
    tracing::info_span!(
        target: TRACE_TARGET,
        "mcp",
        otel.name = "tools/call",
        otel.kind = "server",
        otel.traceparent = traceparent,
        otel.tracestate = tracestate,
        otel.run_id = run.as_deref(),
        otel.status_code = Empty,
        otel.status_message = Empty,
        otel.content = Empty,
        mcp.method.name = "tools/call",
        mcp.session.id = session,
        mcp.protocol.version = version,
        jsonrpc.request.id = Empty,
        gen_ai.operation.name = "execute_tool",
        gen_ai.tool.name = Empty,
        gen_ai.tool.call.arguments = Empty,
        gen_ai.tool.call.result = Empty,
        network.transport = "tcp",
        network.protocol.name = "http",
        rpc.status_code = Empty,
        http.response.status_code = Empty,
        error.type = Empty,
        aigw.request_id = request_id,
        aigw.ingress = "mcp",
        aigw.mcp.server = Empty,
        aigw.mcp.outcome = Empty,
        aigw.client_request_id = Empty,
        aigw.run_id = Empty,
        aigw.client_aborted = Empty,
        aigw.guardrail_hits = Empty,
        aigw.notices = Empty,
        aigw.mcp.auth.method = Empty,
        aigw.mcp.auth.identity = Empty,
        aigw.mcp.auth.agent = Empty,
    )
}

/// Lauf-Span (AIGW-139): Wurzel des Traces eines Laufs, bei der Ausstellung der Laufkennung
/// erzeugt (Trace-ID = `run_id`, Span-ID = [`aigw_core::runs::run_span_id`]). Alle LLM- und
/// MCP-Anfragen mit dieser Laufkennung hängen als Kinder daran.
pub(crate) fn run_span(claims: &aigw_core::runs::RunClaims) -> Span {
    let run = claims.run_id.simple().to_string();
    let team = claims.team_id.map(|t| t.to_string());
    tracing::info_span!(
        target: TRACE_TARGET,
        "run",
        otel.name = "run",
        otel.kind = "internal",
        otel.run_id = run.as_str(),
        otel.run_root = true,
        aigw.run_id = %claims.run_id,
        aigw.api_key_id = %claims.api_key_id,
        aigw.team_id = team.as_deref(),
        aigw.run.agent = claims.agent.as_deref(),
        aigw.run.subject = claims.subject.as_deref(),
        aigw.run.trigger.kind = claims.trigger_kind.as_str(),
        aigw.run.trigger.ref = claims.trigger_ref.as_deref(),
        aigw.run.trigger.trusted = claims.trusted,
        aigw.run.expires_at = claims.expires_at,
    )
}

/// Schlüsselprüfung.
pub(crate) fn auth_span() -> Span {
    tracing::info_span!(
        target: TRACE_TARGET,
        "auth",
        otel.status_code = Empty,
        error.type = Empty,
        aigw.team_id = Empty,
        aigw.workload.issuer = Empty,
        aigw.workload.subject = Empty,
        aigw.workload.kind = Empty,
        aigw.workload.agent = Empty,
    )
}

/// Ergebnis der Schlüsselprüfung am Auth-Span: Team und – bei Anmeldung mit Access-Token –
/// die Workload-/Agent-Identität (AIGW-115; nie Token oder Nutzerkennung).
pub(crate) fn record_auth(span: &Span, auth: &crate::auth::AuthContext) {
    if let Some(t) = auth.team_id() {
        span.record("aigw.team_id", t.to_string());
    }
    if let Some(w) = &auth.workload {
        span.record("aigw.workload.issuer", w.issuer.as_str());
        span.record("aigw.workload.subject", w.subject.as_str());
        span.record("aigw.workload.kind", w.kind.as_str());
        span.record("aigw.workload.agent", w.agent);
    }
}

/// Plugin-Kette (AIGW-36): eine Phase (`request` bzw. `response`) mit der Zahl der
/// teilnehmenden Plugins. Stream-Haken laufen synchron je Ereignis und bekommen keinen Span.
pub(crate) fn plugins_span(phase: &'static str, count: usize) -> Span {
    tracing::info_span!(
        target: TRACE_TARGET,
        "plugins",
        aigw.plugins.phase = phase,
        aigw.plugins.count = u64::try_from(count).unwrap_or(u64::MAX),
        otel.status_code = Empty,
        error.type = Empty,
    )
}

/// Routing-Auswahl.
pub(crate) fn route_span(model: &str) -> Span {
    tracing::info_span!(
        target: TRACE_TARGET,
        "route",
        gen_ai.request.model = model,
        aigw.model_group = Empty,
        otel.status_code = Empty,
    )
}

/// Markiert einen Span als fehlgeschlagen.
pub(crate) fn fail(span: &Span, error_type: &str) {
    span.record("otel.status_code", "error");
    span.record("error.type", error_type);
}
