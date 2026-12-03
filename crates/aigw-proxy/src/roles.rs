// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Rollen einer Instanz (AIGW-135, `server.roles`): LLM-Gateway (`llm`, `/v1/*`) und/oder
//! Tool-Gateway (`mcp`, `/mcp`).
//!
//! Standard sind beide Rollen (bisheriges Verhalten). Eine Instanz nur mit `mcp` beantwortet
//! `/v1/*` mit `404` und dem Code `role_disabled` (im Fehlerformat des Endpunkts), eine Instanz
//! nur mit `llm` beantwortet `/mcp` mit `404` (JSON-RPC-Fehler). Empfohlener Betrieb: das
//! Tool-Gateway als eigene Instanz mit eigener Datenbank und eigenen Keys – siehe
//! `docs/betrieb/installation.md` (Abschnitt „Getrennter Betrieb“).

use std::sync::Arc;

use aigw_core::config::ServerRoles;
use aigw_core::ir::{ApiError, ErrorKind};
use aigw_mcp::{McpGateway, Message, RpcError};
use axum::Router;
use axum::body::Body;
use axum::extract::Extension;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::Response;
use axum::routing::{any, get};

use crate::ProxyState;
use crate::error::ErrorFormat;
use crate::request_id::RequestId;

/// Code der Fehlerantworten für abgeschaltete Rollen.
pub const ROLE_DISABLED: &str = "role_disabled";

/// Router der Datenebene gemäß `roles`: `/v1/*` nur mit Rolle `llm` (außer `POST /v1/runs`,
/// das jede Instanz anbietet), `/mcp` nur mit Rolle `mcp` und vorhandenem Gateway
/// (`mcp.enabled`). `/healthz` immer.
pub fn data_router(
    state: ProxyState,
    gateway: Option<Arc<McpGateway>>,
    roles: &ServerRoles,
) -> Router {
    data_router_with(state, gateway, roles, Arc::default())
}

/// Wie [`data_router`] mit eigener Prüfung der Tool-Argumente/-Ergebnisse auf `/mcp`
/// (`mcp.guard`, AIGW-134).
pub fn data_router_with(
    state: ProxyState,
    gateway: Option<Arc<McpGateway>>,
    roles: &ServerRoles,
    guard: Arc<crate::mcp::McpGuard>,
) -> Router {
    let mut r = if roles.llm() {
        crate::router(state.clone())
    } else {
        // `/v1/runs` bleibt: Ein reines Tool-Gateway stellt Laufkennungen für `/mcp` aus.
        llm_disabled_router().merge(crate::runs_router(state.clone()))
    };
    if roles.mcp() {
        if let Some(gw) = gateway {
            r = r.merge(crate::mcp::router_with(state, gw, guard));
        }
    } else {
        r = r.merge(mcp_disabled_router());
    }
    r
}

/// `/v1/*` ohne Rolle `llm`: `404` mit `role_disabled`; dazu `/healthz`.
pub fn llm_disabled_router() -> Router {
    Router::new()
        .route("/v1", any(llm_disabled))
        .route("/v1/{*rest}", any(llm_disabled))
        .route("/healthz", get(crate::healthz))
        .layer(axum::middleware::from_fn(crate::request_id::middleware))
}

async fn llm_disabled(
    Extension(rid): Extension<RequestId>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let format = ErrorFormat::detect(uri.path(), &headers);
    let err = ApiError::new(
        ErrorKind::NotFound,
        "Diese Instanz betreibt nur das Tool-Gateway (server.roles ohne llm) – \
         LLM-Endpunkte sind abgeschaltet (role_disabled)",
    )
    .with_code(ROLE_DISABLED);
    format.response(&err, Some(&rid.0))
}

/// `/mcp` ohne Rolle `mcp`: `404` mit JSON-RPC-Fehler `role_disabled`.
pub fn mcp_disabled_router() -> Router {
    Router::new()
        .route("/mcp", any(mcp_disabled))
        .route("/mcp/{*rest}", any(mcp_disabled))
}

async fn mcp_disabled() -> Response {
    let err = RpcError::gateway(
        aigw_mcp::jsonrpc::INVALID_REQUEST,
        404,
        ROLE_DISABLED,
        "Diese Instanz betreibt nur das LLM-Gateway (server.roles ohne mcp) – \
         MCP-Endpunkte sind abgeschaltet",
    );
    let mut res = Response::new(Body::from(Message::error(None, err).to_bytes()));
    *res.status_mut() = StatusCode::NOT_FOUND;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res
}
