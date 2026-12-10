// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! TLS-Status dieser Instanz (AIGW-148, `docs/konzept/21-post-quanten.md`).
//!
//! `GET /admin/api/v1/tls` – wirksamer Schlüsselaustausch (`tls.key_exchange`) mit Herkunft,
//! angebotene Gruppen, TLS an den Listenern (ohne Dateipfade) und Handshake-Zähler je Richtung
//! und ausgehandelter Gruppe seit dem Start. Lesbar für globale Leserechte (wie die
//! Laufzeit-Einstellungen); Werte gelten je Instanz.

use aigw_core::startup::Origin;
use aigw_core::tls::{Direction, HandshakeCounts, KeyExchange, handshake_counts};
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;

use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{ApiResult, St, json_with};

/// Pfad des TLS-Status.
pub const TLS_STATUS_PATH: &str = "/admin/api/v1/tls";

/// TLS an einem Listener.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListenerTlsStatus {
    /// `data`, `control` oder `combined` (gemeinsame Adresse).
    pub listener: String,
    /// TLS direkt am Listener (`server.*.tls`); sonst Klartext hinter einem Reverse Proxy.
    pub tls: bool,
    /// Schlüsselaustausch dieses Listeners (Steuerebene: nur YAML/Umgebung, E34).
    pub key_exchange: KeyExchange,
}

/// TLS-Status dieser Instanz.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TlsStatus {
    /// Wirksamer Schlüsselaustausch (Outbound-Client und Datenebene).
    pub key_exchange: KeyExchange,
    /// Herkunft von `tls.key_exchange`.
    pub origin: Origin,
    /// Angebotene Gruppen in Reihenfolge der Präferenz (IANA-Namen).
    pub groups: Vec<String>,
    /// Listener.
    pub listeners: Vec<ListenerTlsStatus>,
    /// Eingehende Handshakes (nur mit TLS am Listener).
    pub inbound: HandshakeCounts,
    /// Neue ausgehende TLS-Verbindungen (Anbieter, MCP, Webhooks, OIDC/JWKS, OTLP).
    pub outbound: HandshakeCounts,
}

/// TLS-Status: Schlüsselaustausch, Listener, ausgehandelte Gruppen seit dem Start.
#[utoipa::path(
    get, path = "/admin/api/v1/tls", tag = "tls",
    responses(
        (status = 200, description = "TLS-Status", body = TlsStatus),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine globalen Leserechte", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn tls_status(State(st): St, Extension(p): Extension<Principal>) -> ApiResult {
    p.require_on(Permission::Read, &Target::Global)?;
    let s = &st.startup;
    let running = &s.running;
    let kx = running.tls.key_exchange;
    let origin = if s.report.applied.contains_key("tls.key_exchange") {
        Origin::Override
    } else {
        s.sources.origin("tls.key_exchange")
    };
    let control_kx = s.base.tls.key_exchange;
    let server = &running.server;
    let listeners = if server.is_combined() {
        vec![ListenerTlsStatus {
            listener: "combined".into(),
            tls: server.data.tls.enabled(),
            key_exchange: control_kx,
        }]
    } else {
        vec![
            ListenerTlsStatus {
                listener: "data".into(),
                tls: server.data.tls.enabled(),
                key_exchange: kx,
            },
            ListenerTlsStatus {
                listener: "control".into(),
                tls: server.control.tls.enabled(),
                key_exchange: control_kx,
            },
        ]
    };
    let body = TlsStatus {
        key_exchange: kx,
        origin,
        groups: kx.groups().iter().map(|g| (*g).to_owned()).collect(),
        listeners,
        inbound: handshake_counts(Direction::Inbound),
        outbound: handshake_counts(Direction::Outbound),
    };
    Ok(json_with(StatusCode::OK, None, &body))
}

pub(crate) fn router() -> axum::Router<crate::AdminState> {
    use axum::routing::get;
    axum::Router::new().route(TLS_STATUS_PATH, get(tls_status))
}
