// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Hot Path (Datenebene) von ai-gw.
//!
//! Routen:
//! - `POST /v1/chat/completions` – OpenAI Chat Completions (JSON oder SSE)
//! - `POST /v1/messages` – Anthropic Messages (JSON oder SSE)
//! - `GET /v1/models` – Modellliste (Anthropic-Format, wenn `anthropic-version` gesetzt ist)
//! - `POST /v1/responses` – OpenAI Responses API (zustandslos, über die Chat-IR; AIGW-21)
//! - `POST /v1/messages/count_tokens` (Anthropic-Format, Schätzung mit dem Tokenizer, AIGW-172)
//! - `POST /v1/embeddings`, `POST /v1/images/generations`, `POST /v1/audio/transcriptions`,
//!   `POST /v1/audio/translations`, `POST /v1/audio/speech` (AIGW-21)
//! - `GET /healthz` – Liveness
//! - mit `server.data.litellm_compat` (Standard): `GET /model_group/info` (Fähigkeiten der
//!   Modellgruppen im LiteLLM-Format, AIGW-179), `GET /health/liveliness` und
//!   `GET /health/readiness` (Aliasse von `/healthz`, AIGW-181)
//!
//! Jede Anfrage wird in die IR übersetzt ([`aigw_core::ir`]), über [`ModelRoutes`] einem
//! Deployment ([`ChatProvider`], in der Regel ein [`aigw_providers::Upstream`]) zugeordnet
//! und im Format des Eingangs beantwortet – auch Fehler. Streams laufen Upstream-Bytes →
//! Decoder → IR-Ereignisse → Encoder des Eingangsformats, ohne Puffern und mit Backpressure.
//! Jede Antwort trägt den Header `x-aigw-request-id` (UUIDv7); am Ende jeder Anfrage geht ein
//! [`RequestRecord`](aigw_core::observe::RequestRecord) an den
//! [`RequestObserver`](aigw_core::observe::RequestObserver).
//!
//! Die Schlüsselprüfung übernimmt [`SnapshotAuthenticator`] (Keys, Ablauf, Modellfreigaben
//! aus dem Snapshot); [`auth::AllowAll`] lässt alles zu (Tests, Entwicklung). Das Routing
//! ([`routing`]: Strategien, Prioritätsgruppen, Retries, Fallbacks, Circuit Breaker) kommt im
//! Betrieb aus dem Snapshot ([`SnapshotRoutes`]); [`StaticRoutes`] und
//! [`mock::MockProvider`] dienen Tests und Benchmarks. Limits, Budgets und Kosten je Anfrage
//! übernimmt [`Limiter`] ([`limits`]) an einer Stelle zwischen Modellfreigabe und Routing.
//!
//! Die Plugin-Kette ([`PluginChains`], AIGW-36) hängt nach Auth/Modellfreigabe (und den
//! Limits) vor dem Routing (Pre-Plugins), vor dem Encoder (Post-Plugins) und im Stream-Pfad
//! (Stream-Haken je IR-Ereignis); siehe `docs/konzept/12-plugins.md`.
//!
//! Tool-Richtlinien und Tool-Inventar ([`tools`], AIGW-87) laufen nach der Modellfreigabe vor
//! Limits und Plugin-Kette; siehe `docs/konzept/16-tools.md`.
//!
//! Das MCP-Gateway (AIGW-41) hängt mit eigenem Router ([`mcp::router`]) an `/mcp` und
//! `/mcp/{server}`; siehe `docs/konzept/15-mcp-gateway.md`.

pub mod auth;
pub mod cache;
mod choices;
mod deprecation;
mod endpoints;
mod error;
mod guard_host;
mod handlers;
pub mod limits;
pub mod mcp;
pub mod mock;
mod model_caps;
mod notices;
mod observe;
mod pipeline;
pub mod playground;
mod plugins;
pub mod provider;
mod request_id;
pub mod roles;
pub mod routes;
pub mod routing;
pub mod runs;
mod semconv;
mod stream;
pub mod tools;
mod trace;

use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{any, get, post};

pub use aigw_core::observe::{NoopObserver, PayloadMode, RequestObserver, RequestRecord};
pub use auth::{
    AllowAll, ApiKey, AuthContext, Authenticator, KeySource, PrepareFuture, SnapshotAuthenticator,
    extract_api_key,
};
pub use deprecation::UPSTREAM_DEPRECATED_HEADER;
pub use error::ErrorFormat;
pub use limits::{Limiter, RedisBudgets, TokenEstimate};
pub use provider::{BoxFuture, ChatProvider, Describe, EventStream};
pub use request_id::{REQUEST_ID_HEADER, RequestId, RequestStart};
pub use routes::{ModelRoutes, StaticRoutes};
pub use routing::{GroupRoute, RoutesTask, SnapshotRoutes};

pub use aigw_cache::ResponseCache;
pub use aigw_core::config::{DEFAULT_MAX_AUDIO_BYTES, DEFAULT_MAX_BODY_BYTES};
pub use aigw_jwt::WorkloadVerifier;
pub use aigw_mcp::McpGateway;
pub use aigw_plugins::{IndexOptions, PluginChains, Registry as PluginRegistry};
/// Freigabe für Entra Workload/Managed Identity (`upstream.entra.ambient_identity`, AIGW-90).
pub use aigw_providers::entra::{
    AMBIENT_IDENTITY_KEY as ENTRA_AMBIENT_IDENTITY_KEY,
    set_ambient_identity as set_entra_ambient_identity,
};
pub use cache::{CACHE_HEADER, CACHE_REASON_HEADER, CACHE_TTL_HEADER};
pub use guard_host::GatewayHost;

/// Antwort-Header: gewähltes Deployment (Name).
pub const DEPLOYMENT_HEADER: &str = "x-aigw-deployment";
/// Antwort-Header: Anzahl der Versuche (inkl. Retries und Fallbacks).
pub const ATTEMPTS_HEADER: &str = "x-aigw-attempts";
/// Antwort-Header: Modellgruppe, falls die Antwort über eine Fallback-Kette kam.
pub const FALLBACK_HEADER: &str = "x-aigw-fallback";
/// Antwort-Header: Fallback-Gruppen, die übersprungen wurden, weil sie für Key/Team nicht
/// freigegeben sind (kommagetrennt, F80).
pub const FALLBACK_SKIPPED_HEADER: &str = "x-aigw-fallback-skipped";
/// Antwort-Header: Modell, das die Antwort erzeugt hat (wie vom Anbieter gemeldet, F49) –
/// auch wenn der Body mit `settings.responseModel: requested` den angefragten Namen trägt.
pub const MODEL_HEADER: &str = "x-aigw-model";
/// Antwort-Header: Kosten der Anfrage in der Abrechnungswährung (AIGW-180).
pub const COST_HEADER: &str = "x-aigw-cost";
/// Antwort-Header: Abrechnungswährung zu [`COST_HEADER`] (ISO 4217).
pub const COST_CURRENCY_HEADER: &str = "x-aigw-cost-currency";
/// Antwort-Header von LiteLLM mit den Kosten in USD (`server.data.litellm_compat`).
pub const LITELLM_COST_HEADER: &str = "x-litellm-response-cost";

/// Einstellungen der Datenebene.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Maximale Größe eines Request-Bodys in Bytes (`server.data.max_body_bytes`).
    pub max_body_bytes: usize,
    /// Antwort-Header `x-aigw-deployment`, `x-aigw-attempts`, `x-aigw-fallback`,
    /// `x-aigw-fallback-skipped`, `x-aigw-model` (`server.data.routing_headers`).
    pub routing_headers: bool,
    /// Maximale Größe eines Audio-Uploads (`/v1/audio/transcriptions|translations`) in Bytes
    /// (`server.data.max_audio_bytes`, Standard 25 MiB; höchstens `max_body_bytes`).
    pub max_audio_bytes: usize,
    /// Abkündigungs-Header (`server.data.deprecation_headers`, AIGW-168).
    pub deprecation_headers: bool,
    /// Hinweise an die Anwendung (`observe.notices`, AIGW-177): Header `x-aigw-notice`, MCP
    /// `_meta.aigw.notices`, optional `aigw_notices` im JSON-Body.
    pub notices: aigw_core::config::NoticesConfig,
    /// Kosten-Header `x-aigw-cost`/`x-aigw-cost-currency` (`server.data.cost_headers`,
    /// AIGW-180).
    pub cost_headers: bool,
    /// LiteLLM-Kompatibilität (`server.data.litellm_compat`, AIGW-179/180/181).
    pub litellm_compat: bool,
    /// Abrechnungswährung (`billing.currency`) für `x-aigw-cost-currency`.
    pub currency: String,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            routing_headers: true,
            max_audio_bytes: DEFAULT_MAX_AUDIO_BYTES,
            deprecation_headers: true,
            notices: aigw_core::config::NoticesConfig::default(),
            cost_headers: true,
            litellm_compat: true,
            currency: "USD".to_owned(),
        }
    }
}

impl From<&aigw_core::config::DataListenerConfig> for ProxyConfig {
    fn from(c: &aigw_core::config::DataListenerConfig) -> Self {
        Self {
            max_body_bytes: c.max_body_bytes,
            routing_headers: c.routing_headers,
            max_audio_bytes: c.max_audio_bytes,
            deprecation_headers: c.deprecation_headers,
            notices: aigw_core::config::NoticesConfig::default(),
            cost_headers: c.cost_headers,
            litellm_compat: c.litellm_compat,
            currency: "USD".to_owned(),
        }
    }
}

/// Gemeinsamer Zustand der Datenebene.
#[derive(Clone)]
pub struct ProxyState {
    /// Modellname → Route der Modellgruppe.
    pub routes: Arc<dyn ModelRoutes>,
    /// Schlüsselprüfung.
    pub auth: Arc<dyn Authenticator>,
    /// Empfänger der Kennzahlen je Anfrage (Request-Log, Abrechnung).
    pub observer: Arc<dyn RequestObserver>,
    /// Limits, Budgets und Zähler-Backend (auch für die Deployment-Kapazität).
    pub limits: Arc<Limiter>,
    /// Plugin-Ketten je (Org, Team, Key, Modellgruppe) (AIGW-36).
    pub plugins: Arc<PluginChains>,
    /// Antwort-Cache (AIGW-39/40); wirksam nur, wo eine `cache`-Bindung gilt.
    pub cache: Option<Arc<ResponseCache>>,
    /// Tool-Inventar (AIGW-87); die Tool-Richtlinien kommen aus dem Snapshot und wirken auch
    /// ohne Inventar.
    pub tools: Arc<tools::ToolInventory>,
    /// Lauf-Kontrolle (AIGW-129/131): Laufkennung, Laufzustand, Regeln auf `/mcp`. `None` =
    /// aus (`runs.enabled: false` bzw. Tests ohne Datenbank).
    pub runs: Option<Arc<runs::RunService>>,
    /// Einstellungen.
    pub config: ProxyConfig,
}

impl fmt::Debug for ProxyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyState")
            .field("config", &self.config)
            .field("observer", &self.observer)
            .finish_non_exhaustive()
    }
}

impl ProxyState {
    /// Zustand mit eingebautem Mock-Anbieter und ohne Schlüsselprüfung ([`AllowAll`]).
    pub fn mock() -> Self {
        Self::with_routes(Arc::new(mock::mock_routes()))
    }

    /// Zustand mit den angegebenen Routen, ohne Schlüsselprüfung, ohne Beobachter, mit
    /// lokalen Zählern ohne Budgets.
    pub fn with_routes(routes: Arc<dyn ModelRoutes>) -> Self {
        Self {
            routes,
            auth: Arc::new(AllowAll),
            observer: Arc::new(NoopObserver),
            limits: Arc::new(Limiter::local()),
            plugins: Arc::new(PluginChains::default()),
            cache: None,
            tools: Arc::default(),
            runs: None,
            config: ProxyConfig::default(),
        }
    }
}

/// Router der Datenebene (`/v1/*`, `/healthz`).
pub fn router(state: ProxyState) -> Router {
    let max_body = state.config.max_body_bytes;
    let auth = Arc::clone(&state.auth);
    let litellm = state.config.litellm_compat;
    let state = Arc::new(state);
    let mut r = Router::new();
    if litellm {
        // AIGW-179/181: Kompatibilität zu LiteLLM-Clients (`server.data.litellm_compat`).
        r = r
            .route(
                "/model_group/info",
                get(handlers::model_group_info).fallback(handlers::method_not_allowed),
            )
            .route("/health/liveliness", get(healthz))
            .route("/health/readiness", get(healthz));
    }
    r.route(
        "/v1/chat/completions",
        post(handlers::chat_completions).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/messages",
        post(handlers::messages).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/messages/count_tokens",
        post(handlers::messages_count_tokens).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/models",
        get(handlers::models).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/responses",
        post(endpoints::responses).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/embeddings",
        post(endpoints::embeddings).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/images/generations",
        post(endpoints::images_generations).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/audio/transcriptions",
        post(endpoints::audio_transcriptions).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/audio/translations",
        post(endpoints::audio_translations).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/audio/speech",
        post(endpoints::audio_speech).fallback(handlers::method_not_allowed),
    )
    .route(
        "/v1/runs",
        post(runs::issue_run).fallback(handlers::method_not_allowed),
    )
    .route("/v1/{*rest}", any(handlers::not_found))
    .route("/healthz", get(healthz))
    .layer(DefaultBodyLimit::max(max_body))
    .layer(axum::middleware::from_fn_with_state(
        Arc::clone(&auth),
        auth_gate,
    ))
    .layer(axum::middleware::from_fn(request_id::middleware))
    .with_state(state)
}

/// Nur `POST /v1/runs` (Laufkennung ausstellen) – für Instanzen ohne Rolle `llm`: Ein reines
/// Tool-Gateway (`server.roles: [mcp]`) stellt die Laufkennungen für `/mcp` selbst aus (AIGW-137,
/// `aigw run-token` als `headersHelper`). Gleiche Schichten wie [`router`].
pub fn runs_router(state: ProxyState) -> Router {
    let max_body = state.config.max_body_bytes;
    let auth = Arc::clone(&state.auth);
    Router::new()
        .route(
            "/v1/runs",
            post(runs::issue_run).fallback(handlers::method_not_allowed),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&auth),
            auth_gate,
        ))
        .layer(axum::middleware::from_fn(request_id::middleware))
        .with_state(Arc::new(state))
}

/// AIGW-58: Schlüsselprüfung **vor** dem Einlesen des Bodys. Ohne gültigen Schlüssel wird der
/// Body verworfen (nicht gelesen) – der Handler meldet dann wie gewohnt `401` im
/// Eingangsformat. So können Anfragen ohne Schlüssel keinen Speicher bis `max_body_bytes`
/// belegen. Der Handler prüft den Schlüssel erneut (eine Hash-Abfrage im Snapshot; bei
/// Access-Tokens ein Treffer im Token-Cache).
pub(crate) async fn auth_gate(
    axum::extract::State(auth): axum::extract::State<Arc<dyn Authenticator>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let key = extract_api_key(req.headers());
    // AIGW-115: ggf. JWKS des Token-Ausstellers nachladen (asynchron, gedrosselt); die
    // eigentliche Prüfung bleibt synchron und landet im Token-Cache.
    auth.prepare(key.as_ref()).await;
    if auth.authenticate(key.as_ref()).is_ok() {
        return next.run(req).await;
    }
    let (parts, _body) = req.into_parts();
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::empty(),
    ))
    .await
}

/// Liveness: antwortet ohne Abhängigkeiten mit `200 ok`.
pub async fn healthz() -> &'static str {
    "ok"
}
