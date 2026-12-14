// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Weitere OpenAI-Endpunkte (AIGW-21): Embeddings, Bilder, Audio und die Responses API.
//!
//! Alle laufen über die gemeinsame [`Pipeline`](crate::pipeline::Pipeline) und dasselbe
//! Routing wie Chat (Auswahl, Retries, Fallbacks, Circuit Breaker); die Modellgruppe muss die
//! jeweilige Fähigkeit in `settings.capabilities` freigeben (sonst `400`).

use std::sync::Arc;

use aigw_core::ir::audio::{AudioTask, SpeechRequest, TranscriptionRequest, TranscriptionResponse};
use aigw_core::ir::embeddings::{EmbeddingInput, EmbeddingsRequest, EmbeddingsResponse};
use aigw_core::ir::images::{ImageRequest, ImageResponse};
use aigw_core::ir::{ApiError, ErrorKind, UpstreamError, Usage};
use aigw_core::wire::openai::responses::{
    ResponsesEcho, ResponsesStreamEncoder, decode_responses_request, encode_responses_response,
};
use aigw_core::wire::openai::{audio, embeddings, images};
use aigw_core::wire::{Losses, WireFormat};
use axum::body::Body;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;
use bytes::Bytes;
use tracing::Instrument as _;

use crate::ProxyState;
use crate::limits::TokenEstimate;
use crate::observe::{ObservedBytes, ObservedStream, estimate_tokens};
use crate::pipeline::{Pipeline, content_type, ok_with};
use crate::plugins::{PluginPhase, PluginRun, Pre, response_stream};
use crate::provider::{BoxFuture, Capability, ChatProvider, EventStream, SpeechStream};
use crate::request_id::{RequestId, RequestStart};
use crate::routing::exec::{ChatOp, Operation, Outcome};
use crate::stream::responses_sse_response;
use aigw_core::observe::error_type;
use aigw_plugins::ChunkMode;

type St = State<Arc<ProxyState>>;

/// Höchstens so viele Bilder je Anfrage.
const MAX_IMAGES: u32 = 10;

fn losses_log(losses: &Losses) {
    if !losses.is_empty() {
        tracing::debug!(losses = ?losses.items(), "Antwort mit Übersetzungsverlusten");
        // Hinweis an die Anwendung (AIGW-177).
        aigw_core::notice::emit_losses(losses, "response");
    }
}

fn unexpected_stream() -> UpstreamError {
    UpstreamError::from(ApiError::new(
        ErrorKind::Internal,
        "unerwartete Stream-Antwort",
    ))
}

// ---------------------------------------------------------------------------------------------
// Operationen für das Routing
// ---------------------------------------------------------------------------------------------

pub(crate) struct EmbeddingsOp;

impl Operation for EmbeddingsOp {
    type Req = EmbeddingsRequest;
    type Out = EmbeddingsResponse;
    const CAPABILITY: Capability = Capability::Embeddings;

    fn call(
        &self,
        provider: Arc<dyn ChatProvider>,
        req: EmbeddingsRequest,
    ) -> BoxFuture<Result<Outcome<EmbeddingsResponse>, UpstreamError>> {
        let fut = provider.embeddings(req);
        Box::pin(async move { fut.await.map(Outcome::Json) })
    }

    fn tokens(out: &EmbeddingsResponse) -> u64 {
        out.usage.input_tokens
    }
}

struct ImagesOp;

impl Operation for ImagesOp {
    type Req = ImageRequest;
    type Out = ImageResponse;
    const CAPABILITY: Capability = Capability::Images;

    fn call(
        &self,
        provider: Arc<dyn ChatProvider>,
        req: ImageRequest,
    ) -> BoxFuture<Result<Outcome<ImageResponse>, UpstreamError>> {
        let fut = provider.images(req);
        Box::pin(async move { fut.await.map(Outcome::Json) })
    }

    fn tokens(out: &ImageResponse) -> u64 {
        out.usage.total_tokens()
    }
}

struct TranscriptionOp;

impl Operation for TranscriptionOp {
    type Req = TranscriptionRequest;
    type Out = TranscriptionResponse;
    const CAPABILITY: Capability = Capability::AudioTranscription;

    fn call(
        &self,
        provider: Arc<dyn ChatProvider>,
        req: TranscriptionRequest,
    ) -> BoxFuture<Result<Outcome<TranscriptionResponse>, UpstreamError>> {
        let fut = provider.transcription(req);
        Box::pin(async move { fut.await.map(Outcome::Json) })
    }

    fn tokens(out: &TranscriptionResponse) -> u64 {
        out.usage.total_tokens()
    }
}

struct SpeechOp;

impl Operation for SpeechOp {
    type Req = SpeechRequest;
    type Out = SpeechStream;
    const CAPABILITY: Capability = Capability::AudioSpeech;

    fn call(
        &self,
        provider: Arc<dyn ChatProvider>,
        req: SpeechRequest,
    ) -> BoxFuture<Result<Outcome<SpeechStream>, UpstreamError>> {
        let fut = provider.speech(req);
        Box::pin(async move { fut.await.map(Outcome::Json) })
    }

    fn tokens(_out: &SpeechStream) -> u64 {
        0
    }
}

// ---------------------------------------------------------------------------------------------
// POST /v1/embeddings
// ---------------------------------------------------------------------------------------------

/// `POST /v1/embeddings`.
pub(crate) async fn embeddings(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut p = Pipeline::new(
        &st,
        &rid,
        started,
        WireFormat::OpenAiEmbeddings,
        &headers,
        "embeddings",
    );
    let span = p.span.clone();
    match aigw_core::notice::scope(p.notices(), embeddings_inner(&mut p, &headers, body))
        .instrument(span)
        .await
    {
        Ok(out) => p.reply("application/json", out),
        Err(e) => p.fail(e),
    }
}

async fn embeddings_inner(
    p: &mut Pipeline<'_>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Vec<u8>, UpstreamError> {
    let auth = p.authenticate(headers)?;
    p.observe_run(headers, None);
    let limit = p.state().config.max_body_bytes;
    let body = p.body(headers, body, limit)?;
    let req = embeddings::decode_embeddings_request(&body)?;
    drop(body);
    p.rec.set_target(&req.model, false, req.input.byte_len());
    let format = req.encoding_format.unwrap_or_default();
    let est = TokenEstimate {
        input: estimate_tokens(req.input.byte_len()),
        output: 0,
    };
    let route = p
        .route(&auth, &req.model, Capability::Embeddings, est)
        .await?;
    // Anfrage-Haken der Plugin-Kette auf den Texten (Guardrails, Webhooks; AIGW-78).
    let mut req = req;
    if let EmbeddingInput::Text(texts) = &mut req.input {
        let input = std::mem::take(texts);
        *texts = p
            .input_plugins(&auth, &route, &req.model, input, headers)
            .await?;
    }
    // Antwort-Cache, exakt (F174): nach den Plugins, vor dem Routing.
    let step = crate::cache::EmbeddingsStep::begin(
        p.state().cache.as_ref(),
        p.cache_policy(&auth, &route),
        &auth,
        route.name(),
        &req,
        headers,
    )
    .await;
    let (step, hit) = match step {
        Some((s, hit)) => {
            p.info_mut().cache = Some(s.outcome());
            p.rec.set_cache(s.outcome());
            (Some(s), hit)
        }
        None => (None, None),
    };
    let resp = if let Some(hit) = hit {
        p.rec.set_cache_hit_group(route.name());
        hit
    } else {
        let Outcome::Json(resp) = p.execute(Arc::clone(&route), &EmbeddingsOp, req).await? else {
            return Err(unexpected_stream());
        };
        p.rec.set_usage(resp.usage.clone(), resp.usage_estimated);
        if let Some(s) = &step {
            s.store(&resp);
        }
        resp
    };
    let mut losses = Losses::new();
    let out = embeddings::encode_embeddings_response(resp, format, &mut losses)?;
    losses_log(&losses);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// POST /v1/images/generations
// ---------------------------------------------------------------------------------------------

/// `POST /v1/images/generations`.
pub(crate) async fn images_generations(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut p = Pipeline::new(
        &st,
        &rid,
        started,
        WireFormat::OpenAiImages,
        &headers,
        "image_generation",
    );
    let span = p.span.clone();
    match aigw_core::notice::scope(p.notices(), images_inner(&mut p, &headers, body))
        .instrument(span)
        .await
    {
        Ok(out) => p.reply("application/json", out),
        Err(e) => p.fail(e),
    }
}

async fn images_inner(
    p: &mut Pipeline<'_>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Vec<u8>, UpstreamError> {
    let auth = p.authenticate(headers)?;
    p.observe_run(headers, None);
    let limit = p.state().config.max_body_bytes;
    let body = p.body(headers, body, limit)?;
    let req = images::decode_image_request(&body)?;
    drop(body);
    if req.prompt.trim().is_empty() {
        return Err(ApiError::invalid_request("prompt darf nicht leer sein")
            .with_param("prompt")
            .into());
    }
    if !(1..=MAX_IMAGES).contains(&req.count()) {
        return Err(ApiError::invalid_request(format!(
            "n muss zwischen 1 und {MAX_IMAGES} liegen"
        ))
        .with_param("n")
        .into());
    }
    p.rec.set_target(&req.model, false, req.prompt.len());
    let requested = req.response_format;
    let est = TokenEstimate {
        input: estimate_tokens(req.prompt.len()),
        output: 0,
    };
    let route = p.route(&auth, &req.model, Capability::Images, est).await?;
    let mut req = req;
    let prompt = std::mem::take(&mut req.prompt);
    req.prompt = p
        .input_plugins(&auth, &route, &req.model, vec![prompt], headers)
        .await?
        .into_iter()
        .next()
        .unwrap_or_default();
    let Outcome::Json(resp) = p.execute(route, &ImagesOp, req).await? else {
        return Err(unexpected_stream());
    };
    p.rec.set_usage(resp.usage.clone(), false);
    let mut losses = Losses::new();
    let out = images::encode_image_response(resp, requested, &mut losses)?;
    losses_log(&losses);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// POST /v1/audio/transcriptions, /v1/audio/translations
// ---------------------------------------------------------------------------------------------

/// `POST /v1/audio/transcriptions`.
pub(crate) async fn audio_transcriptions(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    audio_text(&st, &rid, started, &headers, body, AudioTask::Transcribe).await
}

/// `POST /v1/audio/translations`.
pub(crate) async fn audio_translations(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    audio_text(&st, &rid, started, &headers, body, AudioTask::Translate).await
}

async fn audio_text(
    st: &ProxyState,
    rid: &RequestId,
    started: RequestStart,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
    task: AudioTask,
) -> Response {
    let mut p = Pipeline::new(
        st,
        rid,
        started,
        WireFormat::OpenAiAudio,
        headers,
        "audio_transcription",
    );
    let span = p.span.clone();
    match aigw_core::notice::scope(p.notices(), audio_text_inner(&mut p, headers, body, task))
        .instrument(span)
        .await
    {
        Ok((ct, out)) => p.reply(ct, out),
        Err(e) => p.fail(e),
    }
}

async fn audio_text_inner(
    p: &mut Pipeline<'_>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
    task: AudioTask,
) -> Result<(&'static str, Vec<u8>), UpstreamError> {
    let auth = p.authenticate(headers)?;
    p.observe_run(headers, None);
    let limit = p.state().config.max_audio_bytes;
    let body = p.body(headers, body, limit)?;
    let req = audio::decode_transcription_request(content_type(headers), &body, task)?;
    p.rec.set_target(&req.model, false, 0);
    if task == AudioTask::Translate {
        // Bei OpenAI abgekündigt (Abschaltung 2027-02-26, AIGW-168).
        p.info_mut().upstream_endpoint = Some("/v1/audio/translations");
    }
    // Audio hat keinen Token-Bedarf vor der Antwort; Anfrage-Limits greifen trotzdem.
    let route = p
        .route(
            &auth,
            &req.model,
            Capability::AudioTranscription,
            TokenEstimate::default(),
        )
        .await?;
    let Outcome::Json(resp) = p.execute(route, &TranscriptionOp, req).await? else {
        return Err(unexpected_stream());
    };
    p.rec.set_usage(resp.usage.clone(), false);
    Ok(audio::encode_transcription_response(resp, task)?)
}

// ---------------------------------------------------------------------------------------------
// POST /v1/audio/speech
// ---------------------------------------------------------------------------------------------

/// `POST /v1/audio/speech` – die Audio-Bytes werden ungepuffert durchgereicht.
pub(crate) async fn audio_speech(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut p = Pipeline::new(
        &st,
        &rid,
        started,
        WireFormat::OpenAiAudio,
        &headers,
        "audio_speech",
    );
    let span = p.span.clone();
    match aigw_core::notice::scope(p.notices(), speech_inner(&mut p, &headers, body))
        .instrument(span)
        .await
    {
        Ok(speech) => p.stream(|rec| {
            let SpeechStream { content_type, body } = speech;
            ok_with(
                speech_content_type(&content_type),
                Body::from_stream(ObservedBytes::new(body, rec)),
            )
        }),
        Err(e) => p.fail(e),
    }
}

/// AIGW-58: Content-Type des Anbieters nur übernehmen, wenn es Audio ist – sonst könnte ein
/// Upstream z. B. `text/html` auf den (ggf. mit der Admin-UI geteilten) Ursprung bringen.
fn speech_content_type(upstream: &str) -> &str {
    let essence = upstream
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if essence.starts_with("audio/") || essence == "application/octet-stream" {
        upstream
    } else {
        "application/octet-stream"
    }
}

async fn speech_inner(
    p: &mut Pipeline<'_>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<SpeechStream, UpstreamError> {
    let auth = p.authenticate(headers)?;
    p.observe_run(headers, None);
    let limit = p.state().config.max_body_bytes;
    let body = p.body(headers, body, limit)?;
    let req = audio::decode_speech_request(&body)?;
    drop(body);
    if req.input.trim().is_empty() {
        return Err(ApiError::invalid_request("input darf nicht leer sein")
            .with_param("input")
            .into());
    }
    let characters = u64::try_from(req.input.chars().count()).unwrap_or(u64::MAX);
    p.rec.set_target(&req.model, true, 0);
    let est = TokenEstimate {
        input: estimate_tokens(req.input.len()),
        output: 0,
    };
    let route = p
        .route(&auth, &req.model, Capability::AudioSpeech, est)
        .await?;
    let mut req = req;
    let input = std::mem::take(&mut req.input);
    req.input = p
        .input_plugins(&auth, &route, &req.model, vec![input], headers)
        .await?
        .into_iter()
        .next()
        .unwrap_or_default();
    let Outcome::Json(speech) = p.execute(route, &SpeechOp, req).await? else {
        return Err(unexpected_stream());
    };
    p.rec.set_usage(
        Usage {
            characters: Some(characters),
            ..Usage::default()
        },
        false,
    );
    Ok(speech)
}

// ---------------------------------------------------------------------------------------------
// POST /v1/responses
// ---------------------------------------------------------------------------------------------

enum ResponsesReply {
    Json(Vec<u8>),
    Stream(EventStream, Box<ResponsesEcho>),
}

/// `POST /v1/responses` (OpenAI Responses API, abgebildet auf die Chat-IR).
pub(crate) async fn responses(
    State(st): St,
    Extension(rid): Extension<RequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut p = Pipeline::new(
        &st,
        &rid,
        started,
        WireFormat::OpenAiResponses,
        &headers,
        "chat",
    );
    let span = p.span.clone();
    match aigw_core::notice::scope(p.notices(), responses_inner(&mut p, &headers, body))
        .instrument(span)
        .await
    {
        Ok(ResponsesReply::Json(out)) => p.reply("application/json", out),
        Ok(ResponsesReply::Stream(events, echo)) => p.stream(|rec| {
            let events: EventStream = Box::pin(ObservedStream::new(events, rec));
            responses_sse_response(events, ResponsesStreamEncoder::new(*echo))
        }),
        Err(e) => p.fail(e),
    }
}

async fn responses_inner(
    p: &mut Pipeline<'_>,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<ResponsesReply, UpstreamError> {
    let auth = p.authenticate(headers)?;
    let limit = p.state().config.max_body_bytes;
    let body = p.body(headers, body, limit)?;
    let (req, echo) = decode_responses_request(&body)?;
    drop(body);
    if req.messages.is_empty() {
        return Err(ApiError::invalid_request("input darf nicht leer sein")
            .with_param("input")
            .into());
    }
    crate::handlers::validate_choices(&req)?;
    p.rec.set_request(&req);
    p.observe_run(headers, Some(&req));
    // Prompt-Tokens mit dem Tokenizer der Modellgruppe (F46); die Freigabe prüft `route`.
    let group = auth.authorize_model(&req.model).ok().flatten();
    // Tool-Richtlinien und Tool-Inventar (AIGW-87) wie im Chat-Pfad.
    let mut req = req;
    let tool_group = group
        .as_ref()
        .map_or(req.model.as_str(), |g| g.group.metadata.name.as_str())
        .to_owned();
    let tool_guard = crate::tools::begin(
        &p.state().tools,
        &auth,
        &tool_group,
        headers,
        &mut req,
        p.rec.payload_mode(),
        p.request_id(),
    )?;
    let est = p.state().limits.estimate(&req, group.as_ref());
    let route = p.route(&auth, &req.model, Capability::Chat, est).await?;
    let response_model = route.policy().response_model;
    let requested = req.model.clone();

    // Plugin-Kette (AIGW-36) wie im Chat-Pfad: nach der Admission, vor dem Routing.
    let req_stream = req.is_stream();
    let mut plugins = PluginRun::new(
        p.state(),
        &auth,
        Some(route.name()),
        p.request_id(),
        WireFormat::OpenAiResponses,
        req_stream,
    );
    if let Some(sinks) = plugins.plugin_sinks() {
        p.rec.set_plugin_sinks(sinks);
    }
    let span = crate::trace::plugins_span("request", plugins.hooks(PluginPhase::Request));
    let pre = plugins
        .run_pre_plugins(req, headers, &mut p.info_mut().plugin_headers)
        .instrument(span.clone())
        .await
        .inspect_err(|e| crate::trace::fail(&span, error_type(e.kind)))?;
    let mut req = match pre {
        Pre::Continue(req) => {
            // S-38: von Plugins vergrößerte Eingabe nachreservieren.
            if plugins.hooks(PluginPhase::Request) > 0 {
                p.grow_input(&req, group.as_ref()).await?;
            }
            req
        }
        Pre::Respond(resp) => {
            p.rec.set_plugin_response(&resp);
            if req_stream {
                return Ok(ResponsesReply::Stream(
                    response_stream(&resp),
                    Box::new(echo),
                ));
            }
            return encode(resp, &echo).map(ResponsesReply::Json);
        }
    };
    let buffered = plugins.buffers(&req);
    if buffered {
        req.stream = Some(false);
        req.stream_options = None;
        p.info_mut().buffered = true;
    }

    let op = ChatOp {
        stream: req.is_stream(),
    };
    let choices = req.choices();
    let outcome = p.execute(route, &op, req).await?;
    // Modellname (F49): Header x-aigw-model, ggf. angefragter Name im Body.
    let outcome =
        crate::handlers::apply_response_model(outcome, &requested, response_model, p.info_mut())
            .await;
    let resp = match outcome {
        Outcome::Stream(mut events) => {
            // Die Responses-Ausgabe braucht die Varianten nacheinander (F12).
            if choices > 1 {
                events = crate::choices::sequential(events);
            }
            if let Some(g) = tool_guard {
                events = g.wrap_stream(events);
            }
            return Ok(ResponsesReply::Stream(
                plugins.wrap_stream(events, ChunkMode::Live),
                Box::new(echo),
            ));
        }
        Outcome::Json(resp) => resp,
    };
    let mut resp = resp;
    if let Some(g) = &tool_guard
        && g.check_response(&mut resp)
    {
        crate::tools::guardrail_header(&mut p.info_mut().plugin_headers);
    }
    let resp = if plugins.hooks(PluginPhase::Response) > 0 {
        let span = crate::trace::plugins_span("response", plugins.hooks(PluginPhase::Response));
        plugins
            .run_post_plugins(resp, &mut p.info_mut().plugin_headers)
            .instrument(span.clone())
            .await
            .inspect_err(|e| crate::trace::fail(&span, error_type(e.kind)))?
    } else {
        resp
    };
    if buffered {
        let events = plugins.wrap_stream(response_stream(&resp), ChunkMode::Buffered);
        return Ok(ResponsesReply::Stream(events, Box::new(echo)));
    }
    p.rec.set_response(&resp);
    encode(resp, &echo).map(ResponsesReply::Json)
}

fn encode(
    resp: aigw_core::ir::ChatResponse,
    echo: &ResponsesEcho,
) -> Result<Vec<u8>, UpstreamError> {
    let mut losses = Losses::new();
    let out = encode_responses_response(resp, echo, &mut losses)?;
    losses_log(&losses);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::speech_content_type;

    #[test]
    fn speech_content_type_is_audio_only() {
        assert_eq!(speech_content_type("audio/mpeg"), "audio/mpeg");
        assert_eq!(speech_content_type("Audio/Wav; x=1"), "Audio/Wav; x=1");
        assert_eq!(speech_content_type("text/html"), "application/octet-stream");
        assert_eq!(speech_content_type(""), "application/octet-stream");
    }
}
