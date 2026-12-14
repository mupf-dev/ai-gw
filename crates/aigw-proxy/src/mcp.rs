// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! MCP-Endpunkte der Datenebene (AIGW-41): SymphonAI als MCP-Server über Streamable HTTP.
//!
//! - `/mcp` – alle für den API-Key freigegebenen Upstream-Server, Tools und Prompts im
//!   Namensraum `<server>__<name>`.
//! - `/mcp/{server}` – ein Server, Namen wie beim Upstream.
//!
//! Je Endpunkt: `POST` (eine JSON-RPC-Nachricht; Antwort JSON bzw. SSE bei `tools/call`),
//! `GET` (SSE-Strom für Benachrichtigungen der Session, z. B. `…/list_changed`), `DELETE`
//! (Session beenden). Anmeldung wie auf `/v1/*` (API-Key über [`Authenticator`]); Sessions
//! sind an Key, wirksamen Nutzer und Workload-/Agent-Identität gebunden (AIGW-156, K13). Jeder `tools/call` durchläuft die Limits des Keys (eine Anfrage)
//! und erzeugt einen Eintrag im Request-Log ([`WireFormat::Mcp`], `aigw_mcp_calls_total`).
//! Auch `initialize`, Listen, Ressourcen und Prompts durchlaufen die Limits (S-28: Anfragen,
//! `concurrency`), Sessions sind je Key/Team begrenzt, Benachrichtigungskanäle sind begrenzt.
//!
//! [`Authenticator`]: crate::Authenticator

// Ablehnungen sind fertige HTTP-Antworten; nur auf Fehlerpfaden, Boxen brächte nichts.
#![allow(clippy::result_large_err)]

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aigw_core::config::ClaimsChallengeMode;
use aigw_core::ir::ErrorKind;
use aigw_core::observe::McpOutcome;
use aigw_core::snapshot::Snapshot;
use aigw_core::wire::WireFormat;
use aigw_core::wire::sse::write_event;
use aigw_mcp::jsonrpc::{INVALID_REQUEST, RATE_LIMITED, UPSTREAM_TIMEOUT};
use aigw_mcp::protocol::{self, PROTOCOL_HEADER, SESSION_HEADER, method};
use aigw_mcp::{
    Access, ClientError, McpGateway, Message, RequestId, RpcError, Scope, Session, View,
};
use axum::Router;
use axum::body::Body;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use futures_util::{FutureExt as _, Stream};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tracing::Instrument as _;

use crate::ProxyState;
use crate::auth::{AuthContext, extract_api_key};
use crate::limits::{Admission, TokenEstimate, retry_after_secs};
use crate::observe::Recorder;
use crate::request_id::{RequestId as HttpRequestId, RequestStart};
use crate::runs::{
    ApprovalError, ApprovalOutcome, ApprovalRequest, RunCtx, RunDenial, RunService, ToolCallInput,
    ToolDecision,
};

mod approval_status;
mod guard;
pub use guard::{
    INJECTION_EVENT, InjectionHook, InjectionReport, McpGuard, McpGuardMetrics,
    SENSITIVE_PII_BINDING,
};

/// `-32001`: nicht angemeldet.
const UNAUTHORIZED: i64 = aigw_mcp::jsonrpc::UNAUTHORIZED;
/// Abstand der Keep-Alive-Kommentare in SSE-Strömen.
const KEEPALIVE: Duration = Duration::from_secs(15);

/// Zustand der MCP-Routen.
#[derive(Clone)]
struct McpState {
    proxy: ProxyState,
    gateway: Arc<McpGateway>,
    /// Prüfung von Tool-Argumenten und -Ergebnissen (AIGW-134).
    guard: Arc<McpGuard>,
    /// Wartende von `approval_status` (AIGW-140).
    waiters: Arc<approval_status::Waiters>,
}

type St = State<Arc<McpState>>;

/// Router für `/mcp` und `/mcp/{server}` (Anmeldung, Limits und Beobachtung aus `state`).
pub fn router(state: ProxyState, gateway: Arc<McpGateway>) -> Router {
    router_with(state, gateway, Arc::new(McpGuard::default()))
}

/// Wie [`router`] mit eigener Prüfung der Tool-Argumente/-Ergebnisse (`mcp.guard`, AIGW-134).
pub fn router_with(state: ProxyState, gateway: Arc<McpGateway>, guard: Arc<McpGuard>) -> Router {
    let max_body = state.config.max_body_bytes;
    let auth = Arc::clone(&state.auth);
    let waiters = Arc::new(approval_status::Waiters::new(
        gateway
            .builtins()
            .approval_status()
            .cloned()
            .unwrap_or_default(),
    ));
    let st = Arc::new(McpState {
        proxy: state,
        gateway,
        guard,
        waiters,
    });
    Router::new()
        .route(
            "/mcp",
            axum::routing::post(post_all)
                .get(get_all)
                .delete(delete_all),
        )
        .route(
            "/mcp/{server}",
            axum::routing::post(post_one)
                .get(get_one)
                .delete(delete_one),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(auth, crate::auth_gate))
        .layer(axum::middleware::from_fn(crate::request_id::middleware))
        .with_state(st)
}

// ---------------------------------------------------------------------------------------------
// Antworten
// ---------------------------------------------------------------------------------------------

fn json_body(status: StatusCode, msg: &Message) -> Response {
    let mut res = Response::new(Body::from(msg.to_bytes()));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res
}

/// Fehler auf HTTP-Ebene (vor bzw. außerhalb einer JSON-RPC-Anfrage).
fn http_error(status: StatusCode, id: Option<RequestId>, err: RpcError) -> Response {
    let mut res = json_body(status, &Message::error(id, err));
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    res
}

fn status_of(err: &RpcError) -> StatusCode {
    err.status()
        .and_then(|s| StatusCode::from_u16(s).ok())
        .unwrap_or(StatusCode::BAD_REQUEST)
}

fn accepted() -> Response {
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::ACCEPTED;
    res
}

fn sse_frame(msg: &Value) -> Bytes {
    let mut out = Vec::new();
    write_event(
        &mut out,
        "message",
        &serde_json::to_vec(msg).unwrap_or_default(),
    );
    Bytes::from(out)
}

fn sse_response(body: Body) -> Response {
    let mut res = Response::new(body);
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

fn accepts_sse(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.contains("text/event-stream"))
}

// ---------------------------------------------------------------------------------------------
// Anmeldung, Geltungsbereich, Session
// ---------------------------------------------------------------------------------------------

struct Caller {
    auth: AuthContext,
    view: View,
    /// Geprüfte Laufkennung (`x-aigw-run`, AIGW-129).
    run: Option<Arc<RunCtx>>,
    /// Lauf für Ereignisse und Request-Log: der ausgestellte Lauf bzw. – ohne Laufkennung –
    /// der automatische Lauf der MCP-Session (AIGW-163, erst bei `tools/call` ermittelt).
    observed: Option<aigw_core::resource::Id>,
}

fn authenticate(
    st: &McpState,
    headers: &HeaderMap,
    server: Option<&str>,
) -> Result<Caller, Response> {
    let presented = extract_api_key(headers);
    let auth = st
        .proxy
        .auth
        .authenticate(presented.as_ref())
        .map_err(|e| {
            // AIGW-115: gültiges Access-Token ohne zugeordneten Key → 403.
            if e.kind == ErrorKind::PermissionDenied {
                http_error(
                    StatusCode::FORBIDDEN,
                    None,
                    RpcError::gateway(
                        aigw_mcp::jsonrpc::FORBIDDEN,
                        403,
                        "identity_not_allowed",
                        e.message,
                    ),
                )
            } else {
                http_error(
                    StatusCode::UNAUTHORIZED,
                    None,
                    RpcError::gateway(UNAUTHORIZED, 401, "unauthorized", e.message),
                )
            }
        })?;
    // AIGW-156: Das geprüfte Access-Token des Nutzers bleibt nur in dieser Anfrage (Assertion
    // für `entra-obo`); es wird nie an einen Upstream gereicht, geloggt oder gespeichert.
    let assertion = match (&auth.workload, presented) {
        (Some(_), Some(k)) if k.source == crate::auth::KeySource::Bearer => {
            Some(aigw_core::resource::SecretString::new(k.secret))
        }
        _ => None,
    };
    // AIGW-129: Laufkennung (gesperrt, abgelaufen, fremd → 403 für alle Methoden).
    let run = match &st.proxy.runs {
        Some(runs) => runs.verify(headers, &auth).map_err(|r| {
            http_error(
                StatusCode::FORBIDDEN,
                None,
                RpcError::gateway(aigw_mcp::jsonrpc::FORBIDDEN, 403, r.code(), r.message()),
            )
        })?,
        None => None,
    };
    let snap = auth
        .snapshot
        .clone()
        .unwrap_or_else(|| Arc::new(Snapshot::default()));
    // AIGW-157: Freigaben der Ebene `agent` für die anmeldende Workload-/Agent-Identität.
    let agent = auth.workload.as_deref().map(|w| w.key().target());
    let access = match &auth.key {
        Some(k) => Access::for_key_agent(&snap, k, agent.as_deref()),
        // Ohne Schlüsselprüfung (AllowAll, Tests): alle Server des Snapshots.
        None => Access::all(&snap),
    };
    // AIGW-154/156: Aufrufer für die Auflösung der Upstream-Anmeldung (Bindungen) mit
    // wirksamem Nutzer (§6.1) und Eingangstoken.
    let mcp_caller = auth.key.as_deref().map(|k| {
        aigw_mcp::AuthCaller::with_identity(&snap, k, auth.workload.as_deref(), assertion.as_ref())
    });
    let scope = match server {
        Some(s) => {
            View::check_scope(&snap, &access, s).map_err(|e| http_error(status_of(&e), None, e))?;
            Scope::Server(s.to_owned())
        }
        None => Scope::Aggregate,
    };
    Ok(Caller {
        auth,
        view: View {
            caller: mcp_caller,
            snap,
            access,
            scope,
        },
        observed: run.as_ref().map(|r| r.id()),
        run,
    })
}

/// Session aus dem Header: fehlt → `400`, unbekannt/abgelaufen/fremd → `404` (Client muss
/// neu initialisieren).
fn session_of(
    st: &McpState,
    headers: &HeaderMap,
    caller: &Caller,
) -> Result<Arc<Session>, Response> {
    let Some(id) = headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok()) else {
        return Err(http_error(
            StatusCode::BAD_REQUEST,
            None,
            RpcError::new(
                INVALID_REQUEST,
                "Header Mcp-Session-Id fehlt (zuerst initialize)",
            ),
        ));
    };
    let user = caller.view.caller.as_ref().and_then(|c| c.session_user());
    let agent = caller.view.caller.as_ref().and_then(|c| c.agent.clone());
    match st.gateway.sessions().get(id) {
        // K13: Key, wirksamer Nutzer und Agent müssen passen, sonst 404 (neu initialisieren).
        Some(s)
            if s.owned_by(caller.auth.api_key_id(), user.as_deref(), agent.as_deref())
                && s.scope == caller.view.scope =>
        {
            Ok(s)
        }
        _ => Err(http_error(
            StatusCode::NOT_FOUND,
            None,
            RpcError::gateway(
                INVALID_REQUEST,
                404,
                "session_not_found",
                "Session unbekannt oder abgelaufen – bitte neu initialisieren",
            ),
        )),
    }
}

fn check_version_header(headers: &HeaderMap) -> Result<(), Response> {
    match headers.get(PROTOCOL_HEADER).map(|v| v.to_str()) {
        None => Ok(()),
        Some(Ok(v)) if protocol::is_supported(v) => Ok(()),
        _ => Err(http_error(
            StatusCode::BAD_REQUEST,
            None,
            RpcError::new(
                INVALID_REQUEST,
                format!(
                    "Nicht unterstützte MCP-Protokollversion (unterstützt: {})",
                    protocol::SUPPORTED_VERSIONS.join(", ")
                ),
            ),
        )),
    }
}

/// Ablehnung durch Limits: JSON-RPC-Fehler und `Retry-After` (Sekunden).
struct Limited {
    error: RpcError,
    retry_after: Option<u64>,
}

impl Limited {
    /// `status`: HTTP-Status (`initialize`: `429`, da keine Session entsteht; sonst `200` mit
    /// JSON-RPC-Fehler).
    fn response(self, status: StatusCode, id: RequestId) -> Response {
        let mut res = json_body(status, &Message::error(Some(id), self.error));
        if let Some(v) = self
            .retry_after
            .and_then(|s| HeaderValue::from_str(&s.to_string()).ok())
        {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        res
    }
}

/// Limits des Keys (eine Anfrage, keine Tokens; `concurrency` bis zum Fallenlassen der
/// [`Admission`]).
async fn admit(st: &McpState, caller: &Caller) -> Result<Admission, Limited> {
    st.proxy
        .limits
        .admit(
            &caller.auth,
            None,
            TokenEstimate::default(),
            std::time::SystemTime::now(),
        )
        .await
        .map_err(|denied| {
            let secs = denied.error.retry_after.map(retry_after_secs);
            let code = denied
                .error
                .error
                .code
                .clone()
                .unwrap_or_else(|| "rate_limited".to_owned());
            Limited {
                error: RpcError {
                    code: RATE_LIMITED,
                    message: denied.error.error.message.clone(),
                    data: Some(json!({
                        "status": 429, "code": "rate_limited", "reason": code, "retryAfter": secs
                    })),
                },
                retry_after: secs,
            }
        })
}

// ---------------------------------------------------------------------------------------------
// POST
// ---------------------------------------------------------------------------------------------

async fn post_all(
    State(st): St,
    Extension(rid): Extension<HttpRequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    post(&st, None, rid, started, headers, body).await
}

async fn post_one(
    State(st): St,
    Path(server): Path<String>,
    Extension(rid): Extension<HttpRequestId>,
    Extension(started): Extension<RequestStart>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    post(&st, Some(&server), rid, started, headers, body).await
}

async fn post(
    st: &Arc<McpState>,
    server: Option<&str>,
    rid: HttpRequestId,
    started: RequestStart,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = match authenticate(st, &headers, server) {
        Ok(c) => c,
        Err(res) => return res,
    };
    let body = match body {
        Ok(b) => b,
        Err(r) => {
            let status = r.status();
            return http_error(
                status,
                None,
                RpcError::new(
                    INVALID_REQUEST,
                    format!("Body nicht lesbar: {}", r.body_text()),
                ),
            );
        }
    };
    if let Err(res) = check_version_header(&headers) {
        return res;
    }
    let msg = match Message::parse(&body) {
        Ok(m) => m,
        Err(e) => return http_error(StatusCode::BAD_REQUEST, None, e),
    };
    let (id, method, params) = match msg {
        Message::Request { id, method, params } => (id, method, params),
        Message::Notification { method, params } => {
            return match session_of(st, &headers, &caller) {
                Ok(s) => {
                    if method == method::CANCELLED
                        && let Some(id) = params
                            .as_ref()
                            .and_then(|p| p.get("requestId"))
                            .and_then(RequestId::from_value)
                    {
                        let hit = s.cancel(&id);
                        tracing::debug!(request = %id, hit, "MCP: Abbruch durch Client");
                    }
                    accepted()
                }
                Err(res) => res,
            };
        }
        // Antworten auf Server-Anfragen: das Gateway stellt keine.
        Message::Response { .. } => {
            return match session_of(st, &headers, &caller) {
                Ok(_) => accepted(),
                Err(res) => res,
            };
        }
    };

    if method == method::INITIALIZE {
        // S-28: auch `initialize` zählt gegen die Limits des Keys.
        let _admission = match admit(st, &caller).await {
            Ok(a) => a,
            Err(l) => return l.response(StatusCode::TOO_MANY_REQUESTS, id),
        };
        return initialize(st, &caller, id, params.as_ref());
    }
    let session = match session_of(st, &headers, &caller) {
        Ok(s) => s,
        Err(res) => return res,
    };
    let params = params.unwrap_or_else(|| json!({}));
    // S-28: Listen, Ressourcen und Prompts durchlaufen die Limits (ping nicht; `tools/call`
    // mit eigenem Request-Log-Eintrag unten). Die Admission lebt bis zur Antwort.
    let _admission = if method == method::PING || method == method::TOOLS_CALL {
        None
    } else {
        match admit(st, &caller).await {
            Ok(a) => Some(a),
            Err(l) => return l.response(StatusCode::OK, id),
        }
    };
    let gw = &st.gateway;
    let view = &caller.view;
    let result = match method.as_str() {
        method::PING => Ok(json!({})),
        method::TOOLS_CALL => {
            return tool_call(
                st, rid, started, &headers, body, caller, session, id, params,
            )
            .await;
        }
        method::TOOLS_LIST => gw.list_tools(view).await.map(|mut r| {
            let notices = tools_list_policy(st, &caller, &headers, &mut r);
            // Hinweis an die Anwendung (AIGW-177): ausgeblendete Tools.
            aigw_core::notice::metrics().count(&notices);
            crate::notices::insert_mcp_meta(&st.proxy.config.notices, &notices, &mut r);
            r
        }),
        method::RESOURCES_LIST => gw.list_resources(view, &session, false).await,
        method::RESOURCE_TEMPLATES_LIST => gw.list_resources(view, &session, true).await,
        method::RESOURCES_READ => gw.read_resource(view, &session, params).await,
        method::PROMPTS_LIST => gw.list_prompts(view).await,
        method::PROMPTS_GET => gw.get_prompt(view, params).await,
        other => Err(RpcError::method_not_found(other)),
    };
    let mut notices = Vec::new();
    let msg = match result {
        Ok(r) => {
            notices = crate::notices::from_mcp_result(&r);
            Message::result(id, r)
        }
        // §11: Claims-Challenge → HTTP 401 mit WWW-Authenticate (alle Methoden).
        Err(e) if e.kind() == Some(CLAIMS_CHALLENGE) => return claims_response(Some(id), e),
        Err(e) => Message::error(Some(id), e),
    };
    let mut res = json_body(StatusCode::OK, &msg);
    crate::notices::apply_headers(&st.proxy.config.notices, &notices, res.headers_mut());
    res
}

/// AIGW-162: Tool-Richtlinien und Tool-Inventar auf `tools/list`. Jedes gelistete Tool landet
/// im Inventar (`<server>__<tool>`, Herkunft = Server); gesperrte Tools (`block-*` aus
/// Richtlinien, die auf `/mcp` wirken – auch Freigaben/Sperren aus dem Inventar) fehlen in der
/// Liste. Tools, die nur eine Freigabe brauchen (`require-approval`), bleiben sichtbar: der
/// Aufruf stellt dann einen Freigabeantrag (AIGW-132).
///
/// Rückgabe: Hinweis `tools-hidden` (AIGW-177), falls Tools ausgeblendet wurden.
fn tools_list_policy(
    st: &McpState,
    caller: &Caller,
    headers: &HeaderMap,
    result: &mut Value,
) -> Vec<aigw_core::notice::Notice> {
    let Some(list) = result.get_mut("tools").and_then(Value::as_array_mut) else {
        return Vec::new();
    };
    let snap = &caller.view.snap;
    let strict = st.proxy.runs.as_ref().is_some_and(|r| r.settings().strict);
    let index = &snap.tool_index;
    let check = index.has_mcp(strict);
    let ctx = crate::runs::tool_ctx(&caller.auth);
    let single = match &caller.view.scope {
        Scope::Server(s) => Some(s.as_str()),
        Scope::Aggregate => None,
    };
    // (Server, Name beim Upstream, gesperrt) je Eintrag der Liste.
    let mut meta: Vec<Option<(String, String, bool)>> = Vec::with_capacity(list.len());
    for t in list.iter() {
        let Some(name) = t.get("name").and_then(Value::as_str) else {
            meta.push(None);
            continue;
        };
        let target = match single {
            Some(s) => Some((s, name)),
            None => name
                .match_indices(aigw_core::mcp::NAMESPACE_SEP)
                .find_map(|(i, _)| {
                    let (server, rest) = (&name[..i], &name[i + 2..]);
                    (snap.mcp_servers.contains_key(server) && !rest.is_empty())
                        .then_some((server, rest))
                }),
        };
        meta.push(target.map(|(server, tool)| {
            let blocked = check && {
                let v = index.decide_mcp_list(&ctx, server, tool, strict);
                v.effect != aigw_core::tools::Effect::Allow
                    && v.reason != aigw_core::tools::Reason::Unapproved
            };
            (server.to_owned(), tool.to_owned(), blocked)
        }));
    }
    let inventory = &st.proxy.tools;
    if inventory.enabled() {
        let mode = st.proxy.observer.payload_mode(caller.auth.key.as_deref());
        inventory.observe_mcp(
            &caller.auth,
            headers,
            list.iter()
                .zip(&meta)
                .filter_map(|(t, m)| m.as_ref().map(|(s, n, b)| (s.as_str(), n.as_str(), t, *b))),
            mode,
        );
    }
    let hidden = meta.iter().flatten().filter(|m| m.2).count();
    if hidden > 0 {
        inventory
            .metrics()
            .stripped
            .fetch_add(hidden as u64, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            hidden,
            "Tool-Richtlinie: gesperrte Tools aus /mcp tools/list entfernt"
        );
        let names: Vec<String> = list
            .iter()
            .zip(&meta)
            .filter(|(_, m)| m.as_ref().is_some_and(|m| m.2))
            .filter_map(|(t, _)| t.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let mut it = meta.iter();
        list.retain(|_| !it.next().and_then(Option::as_ref).is_some_and(|m| m.2));
        return vec![
            aigw_core::notice::Notice::new(aigw_core::notice::NoticeCode::ToolsHidden)
                .with_count(hidden)
                .with_source("tool-policy")
                .with_items(names),
        ];
    }
    Vec::new()
}

/// AIGW-162: Ohne Lauf-Kontrolle (`runs.enabled: false`) wirken Sperren auf `/mcp tools/call`
/// trotzdem (ohne Laufzustand, ohne Freigabeanträge).
fn tool_call_blocked(caller: &Caller, server: &str, tool: &str) -> Option<RpcError> {
    let index = &caller.view.snap.tool_index;
    if !index.has_mcp(false) {
        return None;
    }
    let v = index.decide_mcp_list(&crate::runs::tool_ctx(&caller.auth), server, tool, false);
    if v.effect == aigw_core::tools::Effect::Allow
        || v.reason == aigw_core::tools::Reason::Unapproved
    {
        return None;
    }
    let policy = v.policy.as_deref().unwrap_or("").to_owned();
    Some(RpcError {
        code: aigw_mcp::jsonrpc::FORBIDDEN,
        message: format!("Tool durch Richtlinie {policy:?} gesperrt"),
        data: Some(json!({"status": 403, "code": "tool_blocked", "rule": policy})),
    })
}

// ---------------------------------------------------------------------------------------------
// Nutzergebundene Anmeldung (AIGW-156, Konzept 20 §11)
// ---------------------------------------------------------------------------------------------

/// Kennung der Claims-Challenge in `data.code`.
const CLAIMS_CHALLENGE: &str = "claims_challenge";

/// Codes nutzergebundener Anmeldefehler, die `tools/call` als Tool-Ergebnis meldet.
const USER_AUTH_CODES: [&str; 10] = [
    "agent_token_required",
    "agent_not_allowed",
    "agent_app_token_required",
    "obo_token_required",
    "obo_audience_mismatch",
    "user_required",
    "consent_required",
    "obo_invalid_grant",
    "authorization_required",
    "connection_expired",
];

/// HTTP 401 mit `WWW-Authenticate: Bearer realm="", authorization_uri="…",
/// error="insufficient_claims", claims="<base64>"` (Microsoft „claims challenge“) und dem
/// JSON-RPC-Fehler `-32001` mit `data.claims`. Die Session bleibt bestehen.
fn claims_response(id: Option<RequestId>, err: RpcError) -> Response {
    let field = |k: &str| {
        err.data
            .as_ref()
            .and_then(|d| d.get(k))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    // Base64 und eine https-URL enthalten weder Anführungszeichen noch Steuerzeichen.
    let claims = field("claims");
    let uri = field("authorizationUri");
    let challenge = format!(
        "Bearer realm=\"\", authorization_uri=\"{uri}\", error=\"insufficient_claims\", \
         claims=\"{claims}\""
    );
    let mut res = json_body(StatusCode::UNAUTHORIZED, &Message::error(id, err));
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    res
}

/// Nutzergebundener Anmeldefehler eines `tools/call` als Tool-Ergebnis `isError` mit
/// `_meta.aigw = {code, server}` (§11, Muster aus E23); Claims-Challenge nur mit
/// `mcp.auth.claims_challenge: tool-error` (dann mit `claims`). `None` = anderer Fehler.
fn user_auth_result(err: &RpcError, server: &str, claims_as_tool_error: bool) -> Option<Value> {
    let code = err.kind()?;
    let mut meta = json!({"code": code, "server": server});
    if code == CLAIMS_CHALLENGE {
        if !claims_as_tool_error {
            return None;
        }
        if let Some(d) = &err.data {
            meta["claims"] = d.get("claims").cloned().unwrap_or(Value::Null);
            meta["authorizationUri"] = d.get("authorizationUri").cloned().unwrap_or(Value::Null);
        }
    } else if !USER_AUTH_CODES.contains(&code) {
        return None;
    }
    // AIGW-155 (§11, E46): Verbinden-Link für oauth2-user/user-token.
    let connect = err
        .data
        .as_ref()
        .and_then(|d| d.get("connectUrl"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let text = match &connect {
        Some(u) => {
            meta["connectUrl"] = Value::String(u.clone());
            format!("Für den MCP-Server {server:?} ist eine Anmeldung nötig: {u}")
        }
        None => format!(
            "Anmeldung beim MCP-Server {server:?} nicht möglich: {}",
            err.message
        ),
    };
    Some(json!({
        "content": [{"type": "text", "text": text}],
        "isError": true,
        "_meta": {"aigw": meta},
    }))
}

/// Lauf-Ereignis `mcp.authorization_required` (Konzept 20 §15, AIGW-157): Code, Verfahren,
/// Profil und Agent-Identität – nie Tokens, Claims oder Links mit Nutzerbezug. Nur mit
/// Laufkennung.
fn note_auth_required(
    st: &McpState,
    caller: &Caller,
    server: &str,
    tool: &str,
    err: &RpcError,
    auth: Option<&aigw_mcp::AuthChoice>,
    request_id: &str,
) {
    let (Some(runs), Some(run)) = (&st.proxy.runs, caller.observed) else {
        return;
    };
    let mut data = json!({"code": err.kind().unwrap_or("auth_required")});
    if let Some(a) = caller.view.caller.as_ref().and_then(|c| c.agent.clone()) {
        data["agent"] = Value::String(a);
    }
    if let Some(a) = auth {
        data["method"] = Value::String(a.method.to_owned());
        if let Some(p) = &a.profile {
            data["profile"] = Value::String(p.clone());
        }
        if let Some(x) = &a.acting_agent {
            data["actingAgent"] = Value::String(x.clone());
        }
    }
    runs.note_authorization_required(run, server, tool, request_id, data);
}

/// Antwort auf einen nutzergebundenen Anmeldefehler im `tools/call` (vor der Ausführung):
/// Claims-Challenge → HTTP 401, sonst Tool-Ergebnis; `None` = anderer Fehler.
fn user_auth_reply(
    st: &McpState,
    rec: &mut Recorder,
    id: &RequestId,
    err: &RpcError,
    server: &str,
) -> Option<Response> {
    let tool_error = st.gateway.claims_challenge_mode() == ClaimsChallengeMode::ToolError;
    if err.kind() == Some(CLAIMS_CHALLENGE) && !tool_error {
        rec.set_mcp_outcome(
            McpOutcome::AuthRequired,
            401,
            Some(ErrorKind::Authentication),
        );
        rec.finish(false);
        return Some(claims_response(Some(id.clone()), err.clone()));
    }
    let result = user_auth_result(err, server, tool_error)?;
    rec.set_mcp_outcome(
        McpOutcome::AuthRequired,
        401,
        Some(ErrorKind::Authentication),
    );
    rec.finish(false);
    Some(json_body(
        StatusCode::OK,
        &Message::result(id.clone(), result),
    ))
}

fn initialize(st: &McpState, caller: &Caller, id: RequestId, params: Option<&Value>) -> Response {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .unwrap_or(protocol::LATEST_VERSION);
    let version = protocol::negotiate(requested);
    let owner = aigw_mcp::SessionOwner {
        key: caller.auth.api_key_id(),
        team: caller.auth.team_id(),
        user: caller.view.caller.as_ref().and_then(|c| c.session_user()),
        agent: caller.view.caller.as_ref().and_then(|c| c.agent.clone()),
    };
    let session = match st
        .gateway
        .sessions()
        .create_for(owner, caller.view.scope.clone(), version)
    {
        Ok(s) => s,
        Err(e) => return http_error(status_of(&e), Some(id), e),
    };
    let instructions = match &caller.view.scope {
        Scope::Aggregate => "SymphonAI MCP-Gateway: Tools und Prompts aller freigegebenen Server, \
                             benannt als <server>__<name>."
            .to_owned(),
        Scope::Server(s) => format!("SymphonAI MCP-Gateway für den Server {s:?}."),
    };
    let result = json!({
        "protocolVersion": version,
        "capabilities": McpGateway::capabilities(),
        "serverInfo": {"name": aigw_core::NAME, "version": aigw_core::VERSION},
        "instructions": instructions,
    });
    let mut res = json_body(StatusCode::OK, &Message::result(id, result));
    if let Ok(v) = HeaderValue::from_str(&session.id) {
        res.headers_mut().insert(SESSION_HEADER, v);
    }
    res
}

// ---------------------------------------------------------------------------------------------
// tools/call
// ---------------------------------------------------------------------------------------------

fn outcome_of(err: &RpcError) -> (McpOutcome, u16, ErrorKind) {
    let status = err.status().unwrap_or(502);
    match (err.code, status) {
        (_, 404) => (McpOutcome::NotFound, 404, ErrorKind::NotFound),
        (_, 403) => (McpOutcome::Denied, 403, ErrorKind::PermissionDenied),
        (RATE_LIMITED, _) => (McpOutcome::RateLimited, 429, ErrorKind::RateLimit),
        (UPSTREAM_TIMEOUT, _) => (McpOutcome::Timeout, 504, ErrorKind::Timeout),
        _ => (McpOutcome::UpstreamError, 502, ErrorKind::BadGateway),
    }
}

#[allow(clippy::too_many_arguments)]
async fn tool_call(
    st: &Arc<McpState>,
    rid: HttpRequestId,
    started: RequestStart,
    headers: &HeaderMap,
    body: Bytes,
    caller: Caller,
    session: Arc<Session>,
    id: RequestId,
    params: Value,
) -> Response {
    // AIGW-163: ohne Laufkennung → automatischer Lauf der MCP-Session (nur Beobachtung).
    let mut caller = caller;
    if caller.run.is_none()
        && let Some(runs) = &st.proxy.runs
    {
        let client = st.proxy.tools.client(headers);
        let (kind, value) = crate::runs::mcp_session(headers, SESSION_HEADER, client.as_deref());
        caller.observed = runs.auto_run(
            crate::runs::AutoCaller {
                auth: &caller.auth,
                client: client.as_deref(),
            },
            kind,
            &value,
        );
    }
    let mut rec = Recorder::new(
        Arc::clone(&st.proxy.observer),
        rid.0.clone(),
        started,
        WireFormat::Mcp,
    );
    let span = crate::trace::mcp_span(
        &rid.0,
        headers,
        params.get("_meta"),
        caller.run.as_ref().map(|r| r.id()),
    );
    rec.set_span(span.clone());
    rec.set_key(&caller.auth);
    rec.set_rpc_id(&id);
    if let Some(r) = caller.observed {
        rec.set_run(r);
    }
    rec.set_request_payload(headers, &body);
    drop(body);
    // AIGW-149: Tool-Argumente nur mit Inhaltsaufzeichnung (E50).
    if let Some(args) = params.get("arguments") {
        rec.record_content("gen_ai.tool.call.arguments", || args.to_string());
    }

    let Some(name) = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        let e = RpcError::invalid_params("name fehlt");
        rec.set_mcp("", "", McpOutcome::NotFound);
        rec.set_mcp_outcome(McpOutcome::NotFound, 400, Some(ErrorKind::InvalidRequest));
        rec.finish(false);
        return json_body(StatusCode::OK, &Message::error(Some(id), e));
    };
    // Auflösung und Rechte: unbekannt 404, nicht freigegeben 403.
    let target = match st
        .gateway
        .resolve_tool(&caller.view, &name)
        .instrument(span.clone())
        .await
    {
        Ok(t) => t,
        Err(e) => {
            // AIGW-156 (§11): nutzergebundene Anmeldung fehlt bzw. Claims-Challenge.
            if let Some(server) = e.server.as_deref() {
                rec.set_mcp(server, &e.tool, McpOutcome::AuthRequired);
                if let Some(res) = user_auth_reply(st, &mut rec, &id, &e.error, server) {
                    note_auth_required(st, &caller, server, &e.tool, &e.error, None, &rid.0);
                    return res;
                }
            }
            let (outcome, status, kind) = outcome_of(&e.error);
            rec.set_mcp(e.server.as_deref().unwrap_or(""), &e.tool, outcome);
            rec.set_mcp_outcome(outcome, status, Some(kind));
            rec.set_rpc_error(e.error.code, &e.error.message);
            rec.finish(false);
            return json_body(StatusCode::OK, &Message::error(Some(id), e.error));
        }
    };
    rec.set_mcp(&target.server, &target.tool, McpOutcome::Cancelled);
    rec.set_mcp_auth(target.auth.record());
    // AIGW-140: Status-Werkzeug des eingebauten Servers (liest nur, löst nie eine Freigabe aus).
    let status_tool =
        target.is_builtin() && target.tool == aigw_mcp::builtin::approval_status::TOOL;

    // Limits des Keys (eine Anfrage, keine Tokens).
    match admit(st, &caller).await {
        Ok(a) => rec.set_admission(a),
        Err(l) => {
            rec.set_mcp_outcome(McpOutcome::RateLimited, 429, Some(ErrorKind::RateLimit));
            rec.finish(false);
            return l.response(StatusCode::OK, id);
        }
    }

    // AIGW-131: Lauf-Kontrolle (Einstufung, Laufzustand, Regeln) vor der Ausführung.
    let gate = match &st.proxy.runs {
        Some(runs) => match run_gate(
            runs,
            &caller,
            &GateCall {
                server: &target.server,
                tool: &target.tool,
                arguments: params.get("arguments"),
                request_id: &rid.0,
                status_tool,
                status_ref: status_tool_ref(st, &caller),
            },
        )
        .await
        {
            Ok(g) => Some(g),
            Err(reply) => {
                st.proxy
                    .tools
                    .note_mcp_call(&caller.auth, &target.server, &target.tool, true);
                rec.set_mcp_outcome(McpOutcome::Denied, 403, Some(ErrorKind::PermissionDenied));
                rec.finish(false);
                return json_body(StatusCode::OK, &reply.into_message(id));
            }
        },
        None => {
            if let Some(err) = tool_call_blocked(&caller, &target.server, &target.tool) {
                st.proxy
                    .tools
                    .note_mcp_call(&caller.auth, &target.server, &target.tool, true);
                rec.set_mcp_outcome(McpOutcome::Denied, 403, Some(ErrorKind::PermissionDenied));
                rec.finish(false);
                return json_body(StatusCode::OK, &Message::error(Some(id), err));
            }
            None
        }
    };
    st.proxy
        .tools
        .note_mcp_call(&caller.auth, &target.server, &target.tool, false);

    // AIGW-132: freigegebener Aufruf – genau die gespeicherten (vom Menschen gesehenen)
    // Argumente ausführen; sie sind kanonisch gleich den gesendeten.
    let mut params = params;
    if let Some((_, args)) = gate.as_ref().and_then(|g| g.approved.as_ref())
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert("arguments".into(), args.clone());
    }

    // AIGW-134: Guardrails auf die Argumente (Anfrage-Haken der Bindungen mit `spec.mcp`) –
    // nach der Lauf-Kontrolle, auf den Argumenten, die tatsächlich ausgeführt werden.
    let mut tool_guard = guard::begin(
        st,
        &caller,
        &target.server,
        &target.tool,
        &rid.0,
        gate.as_ref(),
    );
    if let Some(g) = &mut tool_guard {
        rec.set_plugin_sinks(g.sinks());
        if let Err(reply) = g.check_arguments(&mut params).await {
            rec.set_mcp_outcome(McpOutcome::Denied, 400, Some(ErrorKind::InvalidRequest));
            rec.finish(false);
            return json_body(StatusCode::OK, &reply.into_message(id));
        }
    }

    // AIGW-156: Bei nutzergebundener Anmeldung das Upstream-Token vor dem Antwortstrom holen –
    // eine Claims-Challenge muss als HTTP 401 an den Client gehen können (§11).
    if target.auth.user_bound
        && let Err(e) = st
            .gateway
            .prepare_call(&target)
            .instrument(span.clone())
            .await
    {
        let err = e.to_rpc(&target.server);
        if let Some(res) = user_auth_reply(st, &mut rec, &id, &err, &target.server) {
            note_auth_required(
                st,
                &caller,
                &target.server,
                &target.tool,
                &err,
                Some(&target.auth),
                &rid.0,
            );
            return res;
        }
        let (o, status, kind) = match &e {
            ClientError::Timeout => (McpOutcome::Timeout, 504, ErrorKind::Timeout),
            ClientError::Auth { .. } => (McpOutcome::AuthFailed, 502, ErrorKind::BadGateway),
            _ => (McpOutcome::UpstreamError, 502, ErrorKind::BadGateway),
        };
        rec.set_mcp_outcome(o, status, Some(kind));
        rec.finish(false);
        return json_body(StatusCode::OK, &Message::error(Some(id), err));
    }

    // Bis zum Ergebnis gilt der Aufruf als abgebrochen (Verbindungsabbruch verwirft ihn).
    rec.set_mcp_outcome(McpOutcome::Cancelled, 499, None);
    let want_sse = accepts_sse(headers);
    // Begrenzt (S-28): voll → weitere Meldungen verwerfen (NoteSink loggt).
    let (notes_tx, notes_rx) = mpsc::channel(st.gateway.notification_buffer());
    let inflight = session.begin(id.clone());
    let gw = Arc::clone(&st.gateway);
    let request_id = rid.0.clone();
    let notice_cfg = st.proxy.config.notices.clone();
    // AIGW-140: `approval_status` liest und wartet im Proxy (Bindung, Datenbank).
    let status_call = match (&gate, status_tool) {
        // AIGW-144: eingeschaltet und `maxWaitSecs` laut aktuellem Stand (`GatewaySettings`).
        (Some(g), true) => {
            st.gateway
                .builtins()
                .approval_status()
                .map(|c| approval_status::StatusCall {
                    runs: Arc::clone(&g.runs),
                    waiters: Arc::clone(&st.waiters),
                    run_id: caller.run.as_ref().map(|r| r.id()),
                    api_key_id: caller.auth.api_key_id(),
                    max_wait_secs: c.max_wait_secs,
                })
        }
        _ => None,
    };
    let call = async move {
        let mut inflight = inflight;
        let mut rec = rec;
        // AIGW-131: Laufzustand `sensitive` an eingebaute Werkzeuge (web_fetch: nur
        // `mcp.builtin.web_fetch.allow_when_sensitive`).
        let call_ctx = aigw_mcp::CallCtx {
            sensitive: gate.as_ref().is_some_and(|g| g.sensitive),
        };
        let exec = async {
            match status_call {
                Some(c) => {
                    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                    c.call(&args).await
                }
                None => {
                    gw.call_tool_with(&target, params, want_sse.then_some(notes_tx), &call_ctx)
                        .await
                }
            }
        };
        let outcome = tokio::select! {
            r = exec => Some(r),
            _ = &mut inflight.cancelled => None,
        };
        let label = match &outcome {
            None => "cancelled",
            Some(Ok(r)) if r.get("isError").and_then(Value::as_bool) == Some(true) => "tool_error",
            Some(Ok(_)) => "ok",
            Some(Err(_)) => "upstream_error",
        };
        if let Some(g) = &gate {
            g.after(&target.server, &target.tool, &request_id, label);
        }
        // Ergebnis eines `sensitive`-Tools setzt den Lauf auf `sensitive`, bevor der Client
        // es sieht; schlägt das fehl, wird das Ergebnis zurückgehalten (fail closed).
        if let (Some(g), Some(Ok(_))) = (&gate, &outcome)
            && let Err(e) = g.mark_sensitive(&target.server, &target.tool, &request_id).await
        {
            tracing::error!(error = %e, "Laufzustand sensitive nicht speicherbar – Ergebnis zurückgehalten");
            rec.set_mcp_outcome(McpOutcome::UpstreamError, 500, Some(ErrorKind::Internal));
            rec.finish(false);
            return Some(Message::error(
                Some(id),
                RpcError::gateway(
                    aigw_mcp::jsonrpc::INTERNAL_ERROR,
                    500,
                    "run_state_unavailable",
                    "Laufzustand nicht speicherbar – Ergebnis zurückgehalten",
                ),
            ));
        }
        match outcome {
            None => {
                rec.set_mcp_outcome(McpOutcome::Cancelled, 499, None);
                rec.finish(true);
                None
            }
            Some(Ok(result)) => {
                // AIGW-134: Injection-Signal, Guardrails und PII-Maskierung auf dem Ergebnis.
                let mut result = match tool_guard.as_mut() {
                    Some(g) => {
                        let (runs, run) = gate
                            .as_ref()
                            .map_or((None, None), |g| (Some(&g.runs), g.run.as_deref()));
                        match g.check_result(result, runs, run).await {
                            Ok(r) => r,
                            Err(reply) => {
                                let (o, status, kind) = reply.outcome();
                                rec.set_mcp_outcome(o, status, kind);
                                rec.finish(false);
                                return Some(reply.into_message(id));
                            }
                        }
                    }
                    None => result,
                };
                // Hinweise an die Anwendung (AIGW-177): maskierte/veränderte Argumente oder
                // Ergebnisse – `_meta.aigw.notices` (bei JSON zusätzlich als Header).
                let notices = rec.current_notices();
                crate::notices::insert_mcp_meta(&notice_cfg, &notices, &mut result);
                let is_error = result.get("isError").and_then(Value::as_bool) == Some(true);
                let o = if is_error {
                    McpOutcome::ToolError
                } else {
                    McpOutcome::Ok
                };
                rec.set_mcp_outcome(o, 200, None);
                rec.record_content("gen_ai.tool.call.result", || result.to_string());
                if rec.captures() {
                    rec.set_response_payload(Bytes::from(
                        serde_json::to_vec(&result).unwrap_or_default(),
                    ));
                }
                rec.finish(false);
                Some(Message::result(id, result))
            }
            Some(Err(e)) => {
                let err = e.to_rpc(&target.server);
                // AIGW-156: nutzergebundener Fehler während des Aufrufs → Tool-Ergebnis (eine
                // Claims-Challenge hier nur noch als JSON-RPC-Fehler -32001, der Antwortstrom
                // kann bereits laufen).
                if let Some(result) = user_auth_result(&err, &target.server, true)
                    && !matches!(e, ClientError::ClaimsChallenge { .. })
                {
                    rec.set_mcp_outcome(McpOutcome::AuthRequired, 401, Some(ErrorKind::Authentication));
                    rec.finish(false);
                    return Some(Message::result(id, result));
                }
                let (o, status, kind) = match &e {
                    ClientError::Timeout => (McpOutcome::Timeout, 504, ErrorKind::Timeout),
                    ClientError::Auth { .. } => {
                        (McpOutcome::AuthFailed, 502, ErrorKind::BadGateway)
                    }
                    ClientError::UserAuth { .. } | ClientError::ClaimsChallenge { .. } => {
                        (McpOutcome::AuthRequired, 401, ErrorKind::Authentication)
                    }
                    _ => (McpOutcome::UpstreamError, 502, ErrorKind::BadGateway),
                };
                rec.set_mcp_outcome(o, status, Some(kind));
                rec.set_rpc_error(err.code, &err.message);
                rec.finish(false);
                Some(Message::error(Some(id), err))
            }
        }
    }
    .instrument(span);

    if want_sse {
        let stream = CallStream {
            call: Some(Box::pin(call)),
            notes: notes_rx,
            keepalive: tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE),
        };
        sse_response(Body::from_stream(stream))
    } else {
        match call.await {
            Some(msg) => {
                let mut res = json_body(StatusCode::OK, &msg);
                if let Message::Response { result: Ok(r), .. } = &msg {
                    let notices = crate::notices::from_mcp_result(r);
                    crate::notices::apply_headers(
                        &st.proxy.config.notices,
                        &notices,
                        res.headers_mut(),
                    );
                }
                res
            }
            // Abgebrochen: keine Antwort (Spezifikation).
            None => accepted(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lauf-Kontrolle je tools/call (AIGW-131)
// ---------------------------------------------------------------------------------------------

/// Ablehnung eines Tool-Aufrufs durch die Lauf-Kontrolle.
enum GateReply {
    /// JSON-RPC-Fehler (gesperrt, ohne Laufkennung, Lauf ungültig).
    Error(RpcError),
    /// Tool-Ergebnis mit `isError` (Freigabe erforderlich – für das Modell lesbar).
    ToolError(Value),
}

impl GateReply {
    fn into_message(self, id: RequestId) -> Message {
        match self {
            Self::Error(e) => Message::error(Some(id), e),
            Self::ToolError(v) => Message::result(id, v),
        }
    }
}

/// Zugelassener Aufruf mit Lauf-Bezug (für Ereignisse und `sensitive` nach dem Ergebnis).
struct Gate {
    runs: Arc<RunService>,
    run: Option<Arc<RunCtx>>,
    /// Lauf für Ereignisse (ausgestellt oder automatisch, AIGW-163).
    observed: Option<aigw_core::resource::Id>,
    class: aigw_core::runs::ToolClass,
    /// Lauf ist `sensitive` (für eingebaute Werkzeuge, `CallCtx`).
    sensitive: bool,
    /// Freigegebener Antrag (AIGW-132), soeben verbraucht: (Antrag, Argumente).
    approved: Option<(aigw_core::resource::Id, Value)>,
}

impl Gate {
    fn after(&self, server: &str, tool: &str, request_id: &str, outcome: &str) {
        if let Some(run) = self.observed {
            self.runs
                .note_tool_call(run, server, tool, self.class, request_id, outcome);
        }
    }

    async fn mark_sensitive(
        &self,
        server: &str,
        tool: &str,
        request_id: &str,
    ) -> Result<(), String> {
        match &self.run {
            Some(run) if self.class.source == aigw_core::runs::ToolSource::Sensitive => {
                self.runs
                    .set_flag(
                        run,
                        aigw_core::runs::RunFlag::Sensitive,
                        server,
                        tool,
                        request_id,
                    )
                    .await
            }
            _ => Ok(()),
        }
    }
}

/// Ein `tools/call` für die Lauf-Kontrolle.
struct GateCall<'a> {
    server: &'a str,
    tool: &'a str,
    arguments: Option<&'a Value>,
    request_id: &'a str,
    /// Eingebautes `approval_status` (AIGW-140): löst nie eine Freigabe aus.
    status_tool: bool,
    /// So erreicht der Agent `approval_status` (für den Hinweis in `approval_required`).
    status_ref: Option<StatusToolRef>,
}

/// Name und Endpunkt des Status-Werkzeugs aus Sicht des Aufrufers.
#[derive(Debug, Clone)]
struct StatusToolRef {
    name: String,
    endpoint: String,
}

/// Ist `approval_status` für den Aufrufer sichtbar (eingeschaltet, Server `aigw` vorhanden
/// und freigegeben)? Dann sein Name am aktuellen Endpunkt bzw. an `/mcp/aigw`.
fn status_tool_ref(st: &McpState, caller: &Caller) -> Option<StatusToolRef> {
    use aigw_core::mcp::BUILTIN_SERVER;
    use aigw_mcp::builtin::approval_status::TOOL;
    st.gateway.builtins().approval_status()?;
    let ctx = caller.view.snap.mcp_servers.get(BUILTIN_SERVER)?;
    if ctx.server.spec.transport != aigw_core::resource::McpTransport::Builtin
        || !caller.view.access.server_allowed(BUILTIN_SERVER)
        || !caller.view.access.tool_allowed(BUILTIN_SERVER, TOOL)
    {
        return None;
    }
    Some(match &caller.view.scope {
        Scope::Aggregate => StatusToolRef {
            name: format!("{BUILTIN_SERVER}__{TOOL}"),
            endpoint: "/mcp".into(),
        },
        Scope::Server(_) => StatusToolRef {
            name: TOOL.into(),
            endpoint: format!("/mcp/{BUILTIN_SERVER}"),
        },
    })
}

/// Einstufung, Laufzustand, Entscheidung; `untrusted` setzt `tainted` **vor** der Ausführung.
async fn run_gate(
    runs: &Arc<RunService>,
    caller: &Caller,
    call: &GateCall<'_>,
) -> Result<Gate, GateReply> {
    let GateCall {
        server,
        tool,
        arguments,
        request_id,
        ..
    } = *call;
    let snap = &caller.view.snap;
    let ctx = snap.mcp_servers.get(server);
    let builtin =
        ctx.is_some_and(|c| c.server.spec.transport == aigw_core::resource::McpTransport::Builtin);
    let class = if builtin {
        builtin_class(tool)
    } else {
        aigw_core::runs::classify(
            ctx.and_then(|c| c.server.spec.classification.as_ref()),
            tool,
        )
    };
    let run = caller.run.clone();
    let facts = match &run {
        Some(r) => runs.facts(r).await.map_err(|e| {
            GateReply::Error(RpcError::gateway(
                aigw_mcp::jsonrpc::FORBIDDEN,
                403,
                e.code(),
                e.message(),
            ))
        })?,
        None => aigw_core::runs::RunFacts::NONE,
    };
    let input = ToolCallInput {
        ctx: crate::runs::tool_ctx(&caller.auth),
        server,
        tool,
        class,
        facts,
        grant_requires_run: caller.view.access.requires_run(server),
        egress_target_checked: builtin,
    };
    let decision = match runs.decide_tool_call(&snap.tool_index, &input) {
        // AIGW-140: Das Status-Werkzeug liest nur und darf nie selbst eine Freigabe auslösen
        // (auch nicht im Profil strict); Sperren gelten weiter.
        ToolDecision::Approval { .. } if call.status_tool => ToolDecision::Allow,
        d => d,
    };
    let mut approved = None;
    let reply = match &decision {
        ToolDecision::Allow => None,
        ToolDecision::Deny {
            code,
            rule,
            message,
        } => Some(GateReply::Error(RpcError {
            code: aigw_mcp::jsonrpc::FORBIDDEN,
            message: message.clone(),
            data: Some(json!({"status": 403, "code": code, "rule": rule})),
        })),
        // AIGW-132: Freigabeantrag, gebunden an den Hash der kanonischen Argumente.
        ToolDecision::Approval { rule, message } => {
            let req = ApprovalRequest {
                auth: &caller.auth,
                run: run.as_deref(),
                server,
                tool,
                class,
                rule,
                reason: message,
                arguments,
                request_id,
            };
            match runs.request_approval(&req).await {
                Ok(Some(ApprovalOutcome::Execute { id, arguments })) => {
                    approved = Some((id, arguments));
                    None
                }
                Ok(Some(o)) => Some(approval_reply(rule, message, &o, call.status_ref.as_ref())),
                // Ohne API-Key keine Bindung: nur der Hinweis.
                Ok(None) => Some(GateReply::ToolError(json!({
                    "content": [{"type": "text", "text": message}],
                    "isError": true,
                    "_meta": {"aigw": {"code": "approval_required", "rule": rule, "approvalId": null}},
                }))),
                Err(ApprovalError::TooLarge) => Some(GateReply::Error(RpcError::gateway(
                    aigw_mcp::jsonrpc::FORBIDDEN,
                    403,
                    "approval_args_too_large",
                    "Argumente zu groß für einen Freigabeantrag",
                ))),
                Err(ApprovalError::Store(e)) => {
                    tracing::error!(error = %e, "Freigabeantrag nicht speicherbar – Aufruf abgelehnt");
                    Some(GateReply::Error(RpcError::gateway(
                        aigw_mcp::jsonrpc::INTERNAL_ERROR,
                        500,
                        "approval_unavailable",
                        "Freigabeantrag nicht speicherbar",
                    )))
                }
            }
        }
    };
    if let Some(reply) = reply {
        let (code, rule) = match &decision {
            ToolDecision::Deny { code, rule, .. } => (*code, rule.clone()),
            ToolDecision::Approval { rule, .. } => ("approval_required", rule.clone()),
            ToolDecision::Allow => ("", String::new()),
        };
        runs.note_denial(
            caller.observed,
            &RunDenial {
                run_id: run.as_ref().map(|r| r.id()),
                api_key_id: caller.auth.api_key_id(),
                team_id: caller.auth.team_id(),
                organization_id: caller.auth.organization_id(),
                server: server.to_owned(),
                tool: tool.to_owned(),
                decision: decision.label(),
                code,
                rule,
                source: class.source.as_str(),
                effect: class.effect.as_str(),
                tainted: facts.tainted,
                sensitive: facts.sensitive,
                request_id: request_id.to_owned(),
            },
        );
        return Err(reply);
    }
    if let Some(r) = &run
        && class.source == aigw_core::runs::ToolSource::Untrusted
    {
        runs.set_flag(
            r,
            aigw_core::runs::RunFlag::Tainted,
            server,
            tool,
            request_id,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Laufzustand tainted nicht speicherbar – Aufruf abgelehnt");
            GateReply::Error(RpcError::gateway(
                aigw_mcp::jsonrpc::INTERNAL_ERROR,
                500,
                "run_state_unavailable",
                "Laufzustand nicht speicherbar",
            ))
        })?;
    }
    Ok(Gate {
        runs: Arc::clone(runs),
        observed: caller.observed,
        run,
        class,
        sensitive: facts.sensitive,
        approved,
    })
}

/// Antwort für einen offenen bzw. abgelehnten Freigabeantrag (Tool-Ergebnis mit `isError`,
/// für das Modell lesbar; `_meta.aigw` für Clients).
fn approval_reply(
    rule: &str,
    message: &str,
    o: &ApprovalOutcome,
    status: Option<&StatusToolRef>,
) -> GateReply {
    let (mut text, mut meta) = match o {
        ApprovalOutcome::Pending {
            id, expires_at_ms, ..
        } => {
            let until = rfc3339_ms(*expires_at_ms);
            (
                format!(
                    "Freigabe ausstehend – {message}. Antrag {id} wartet auf die Entscheidung \
                     eines Menschen (gültig bis {until}). Nach der Freigabe denselben Aufruf mit \
                     identischen Argumenten wiederholen; geänderte Argumente brauchen einen \
                     neuen Antrag."
                ),
                json!({"code": "approval_required", "status": "pending", "rule": rule,
                       "approvalId": id, "expiresAt": until}),
            )
        }
        ApprovalOutcome::Rejected { id, by, comment } => (
            format!(
                "Freigabe abgelehnt – Antrag {id}{}{}. Diesen Aufruf nicht wiederholen.",
                by.as_deref()
                    .map(|b| format!(" von {b}"))
                    .unwrap_or_default(),
                comment
                    .as_deref()
                    .map(|c| format!(": {c}"))
                    .unwrap_or_default(),
            ),
            json!({"code": "approval_rejected", "status": "rejected", "rule": rule,
                   "approvalId": id, "comment": comment}),
        ),
        ApprovalOutcome::Execute { .. } => (String::new(), Value::Null),
    };
    // AIGW-140: Status-Werkzeug nennen, falls der Key es sehen darf.
    if let (Some(s), ApprovalOutcome::Pending { id, .. }) = (status, o) {
        text.push_str(&format!(
            " Status abfragen bzw. auf die Entscheidung warten: Werkzeug {} (Endpunkt {}) \
             mit {{\"approvalId\": \"{id}\", \"waitSecs\": 60}}.",
            s.name, s.endpoint
        ));
        meta["statusTool"] = json!({"name": s.name, "endpoint": s.endpoint});
    }
    GateReply::ToolError(json!({
        "content": [{"type": "text", "text": text}],
        "isError": true,
        "_meta": {"aigw": meta},
    }))
}

fn rfc3339_ms(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Einstufung eines Tools ohne Lauf-Kontrolle (wie in [`run_gate`]).
fn tool_class(snap: &Snapshot, server: &str, tool: &str) -> aigw_core::runs::ToolClass {
    let ctx = snap.mcp_servers.get(server);
    if ctx.is_some_and(|c| c.server.spec.transport == aigw_core::resource::McpTransport::Builtin) {
        builtin_class(tool)
    } else {
        aigw_core::runs::classify(
            ctx.and_then(|c| c.server.spec.classification.as_ref()),
            tool,
        )
    }
}

/// Feste Einstufung der eingebauten Werkzeuge (Server `aigw`, AIGW-133: `web_fetch` =
/// `untrusted`/`egress`; AIGW-140: `approval_status` = `internal`/`read`); unlesbare
/// Konstanten fallen auf den konservativen Standard zurück.
fn builtin_class(tool: &str) -> aigw_core::runs::ToolClass {
    let (source, effect) = aigw_mcp::builtin::classification(tool);
    let source = Value::String(source.to_owned());
    let effect = Value::String(effect.to_owned());
    aigw_core::runs::ToolClass {
        source: serde_json::from_value(source).unwrap_or_default(),
        effect: serde_json::from_value(effect).unwrap_or_default(),
    }
}

type CallFuture = Pin<Box<dyn Future<Output = Option<Message>> + Send>>;

/// SSE-Antwort eines `tools/call`: Fortschritt/Log-Meldungen des Upstreams, dann das Ergebnis.
/// Bricht der Client die Verbindung ab, wird der Aufruf verworfen (Upstream erhält
/// `notifications/cancelled`, Request-Log: `client_aborted`).
struct CallStream {
    call: Option<CallFuture>,
    notes: mpsc::Receiver<Value>,
    keepalive: tokio::time::Interval,
}

impl Stream for CallStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(call) = this.call.as_mut() else {
            return Poll::Ready(None);
        };
        if let Poll::Ready(Some(n)) = this.notes.poll_recv(cx) {
            return Poll::Ready(Some(Ok(sse_frame(&n))));
        }
        if let Poll::Ready(out) = call.poll_unpin(cx) {
            this.call = None;
            return Poll::Ready(out.map(|m| Ok(sse_frame(&m.to_value()))));
        }
        if this.keepalive.poll_tick(cx).is_ready() {
            return Poll::Ready(Some(Ok(Bytes::from_static(b": keep-alive\n\n"))));
        }
        Poll::Pending
    }
}

// ---------------------------------------------------------------------------------------------
// GET (Benachrichtigungen) und DELETE
// ---------------------------------------------------------------------------------------------

async fn get_all(State(st): St, headers: HeaderMap) -> Response {
    get(&st, None, &headers)
}

async fn get_one(State(st): St, Path(server): Path<String>, headers: HeaderMap) -> Response {
    get(&st, Some(&server), &headers)
}

fn get(st: &Arc<McpState>, server: Option<&str>, headers: &HeaderMap) -> Response {
    let caller = match authenticate(st, headers, server) {
        Ok(c) => c,
        Err(res) => return res,
    };
    if !accepts_sse(headers) {
        return http_error(
            StatusCode::NOT_ACCEPTABLE,
            None,
            RpcError::new(INVALID_REQUEST, "GET braucht Accept: text/event-stream"),
        );
    }
    let session = match session_of(st, headers, &caller) {
        Ok(s) => s,
        Err(res) => return res,
    };
    let servers = McpGateway::granted_servers(&caller.view);
    // AIGW-155 (§10): `list_changed` einer nutzergebundenen Verbindung nur an Sessions dieser
    // Identität – Upstream-Identität je freigegebenem Server für diesen Aufrufer.
    let identities: std::collections::HashMap<String, String> = servers
        .iter()
        .filter_map(|s| {
            let ctx = caller.view.snap.mcp_servers.get(s)?;
            Some((s.clone(), caller.view.auth_for(ctx).identity))
        })
        .collect();
    let mut session_rx = session.subscribe();
    let mut upstream_rx = st.gateway.subscribe();
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    // Der Task endet, sobald der Client trennt (Senden schlägt fehl) oder die Session endet.
    let sessions = Arc::clone(&st.gateway);
    let sid = session.id.clone();
    drop(session);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE);
        loop {
            let frame = tokio::select! {
                m = session_rx.recv() => match m {
                    Ok(v) => sse_frame(&v),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        // S-28: begrenzter Kanal – ein langsamer Client verliert Meldungen.
                        tracing::warn!(
                            dropped = n,
                            "MCP: Benachrichtigungen der Session verworfen – Client liest zu \
                             langsam (mcp.notification_buffer)"
                        );
                        continue;
                    }
                    Err(_) => break,
                },
                e = upstream_rx.recv() => match e {
                    Ok(ev) if servers.contains(&ev.server)
                        && ev.identity.as_ref().is_none_or(|i| identities.get(&ev.server) == Some(i)) => {
                        sse_frame(&Message::notification(ev.kind.changed_method(), None).to_value())
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(dropped = n, "MCP: Server-Ereignisse für GET-Strom verworfen");
                        continue;
                    }
                    Err(_) => break,
                },
                _ = tick.tick() => {
                    if sessions.sessions().get(&sid).is_none() {
                        break;
                    }
                    Bytes::from_static(b": keep-alive\n\n")
                }
            };
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<_, Infallible>(b), rx))
    });
    sse_response(Body::from_stream(stream))
}

async fn delete_all(State(st): St, headers: HeaderMap) -> Response {
    delete(&st, None, &headers)
}

async fn delete_one(State(st): St, Path(server): Path<String>, headers: HeaderMap) -> Response {
    delete(&st, Some(&server), &headers)
}

fn delete(st: &Arc<McpState>, server: Option<&str>, headers: &HeaderMap) -> Response {
    let caller = match authenticate(st, headers, server) {
        Ok(c) => c,
        Err(res) => return res,
    };
    match session_of(st, headers, &caller) {
        Ok(s) => {
            st.gateway.sessions().remove(&s.id);
            let mut res = Response::new(Body::empty());
            *res.status_mut() = StatusCode::NO_CONTENT;
            res
        }
        Err(res) => res,
    }
}
