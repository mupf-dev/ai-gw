// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Admin-API und Auslieferung der Admin-UI.
//!
//! - `GET /admin/api/v1/version` – Version des Gateways (ohne Anmeldung)
//! - `GET /admin/api/openapi.json` – OpenAPI-Spezifikation (Quelle der TS-Typen der UI, E3)
//! - `/admin/api/v1/{organizations,teams,users,api-keys,model-groups}` – Ressourcen
//!   (siehe [`resources`]), nur mit Anmeldung ([`auth`])
//! - `/admin/api/v1/config:{export,apply}` – GitOps (siehe [`gitops`]), Modus „nur YAML“
//!   siehe [`read_only`]
//! - `/admin/api/v1/{deployments,provider-credentials,prices}` – Routing-Ressourcen
//!   (siehe [`deployments`], [`credentials`], [`prices`]; Endpunktprüfung in [`upstream`])
//! - `/admin/api/v1/{mcp-servers,mcp-grants}` – MCP-Gateway ([`mcp`], AIGW-41)
//! - `/admin/api/v1/plugin-bindings` – Plugin-Kette, geprüft mit der Plugin-Registry
//!   ([`plugin_bindings`], AIGW-69); `/admin/api/v1/plugins` und
//!   `/admin/api/v1/plugin-bindings:test` – Katalog und Testlauf für die Editoren ([`plugins`], AIGW-52)
//! - `/admin/api/v1/guardrail-profiles` – Standard-Guardrail-Profile anwenden
//!   ([`guardrail_profiles`], AIGW-86)
//! - `/admin/api/v1/wasm-modules` – WASM-Module für Plugins der Art `wasm`
//!   ([`wasm_modules`], AIGW-63)
//! - `/admin/api/v1/admin-api-keys` – Admin-API-Keys ([`admin_keys`]),
//!   `/admin/api/v1/session` – angemeldeter Principal
//! - `/admin/api/v1/audit-log` – Audit-Log lesen und exportieren ([`audit`])
//! - `/admin/auth/{login,callback,logout}` – OIDC-Login und Abmeldung ([`session`], [`oidc`])
//! - `GET /admin/api/v1/usage/budgets` – Budgetstände (siehe [`usage`])
//! - `/admin/api/v1/analytics/{timeseries,summary,top}`, `/admin/api/v1/request-logs` –
//!   Dashboards und Log-Explorer (siehe [`analytics`])
//! - `GET /admin/…` – eingebettete Svelte-SPA (siehe [`ui`])
//! - LiteLLM-kompatible Admin-API `/key/*`, `/user/*`, `/team/*` an der Wurzel der
//!   Datenebene (`admin.litellm_api`, siehe [`litellm`], AIGW-183)
//!
//! Fehler kommen einheitlich als Problem Details (RFC 9457, [`problem::Problem`]).

pub mod admin_keys;
pub mod analytics;
pub mod api;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod bounds;
pub mod costs;
pub mod credentials;
pub mod deployments;
pub mod gitops;
pub mod guardrail_profiles;
pub mod litellm;
pub mod mcp;
pub mod mcp_auth_policy;
pub mod mcp_connections;
pub mod mcp_status;
pub mod oidc;
pub mod playground;
pub mod plugin_bindings;
pub mod plugins;
pub mod price_suggestions;
pub mod prices;
pub mod problem;
pub mod providers;
pub mod rbac;
pub mod read_only;
pub mod resources;
pub mod runs;
pub mod runtime_settings;
pub mod secrets;
pub mod session;
pub mod startup_config;
pub mod tls_status;
pub mod tools;
pub mod ui;
pub mod usage;
pub mod wasm_modules;
pub use aigw_core::upstream;

use std::fmt;
use std::sync::Arc;

use aigw_store::{Keyring, Store};
use axum::Router;
use tokio::sync::Mutex;

use aigw_core::config::AdminAuthConfig;
pub use api::ApiDoc;
pub use auth::{
    AdminAuthenticator, AuthChain, BootstrapGate, BootstrapToken, Permission, Principal,
    reconcile_bootstrap,
};
pub use problem::Problem;
pub use rbac::Target;
pub use upstream::UpstreamPolicy;

/// Zustand der Admin-API.
#[derive(Clone)]
pub struct AdminState {
    /// Datenbank (jede Änderung erhöht `config_version`, der Reloader baut den Snapshot neu).
    pub store: Store,
    /// Anmeldung (austauschbar: Session, Admin-API-Key, Bootstrap-Token; siehe [`AuthChain`]).
    pub auth: Arc<dyn AdminAuthenticator>,
    /// OIDC-Login (falls konfiguriert).
    pub(crate) login: Option<session::SharedLogin>,
    /// Erlaubter `Origin` schreibender Session-Anfragen (aus `redirect_url`); sonst `Host`.
    pub(crate) allowed_origin: Option<String>,
    /// Serialisiert Lesen-Prüfen-Schreiben bei `If-Match` innerhalb dieser Instanz.
    pub(crate) write_lock: Arc<Mutex<()>>,
    /// Master-Keys zum Verschlüsseln von Anbieter-Zugangsdaten (ohne: Zugangsdaten nur lesbar).
    pub(crate) keyring: Option<Arc<Keyring>>,
    /// Regeln für Upstream-Endpunkte (SSRF-Schutz).
    pub(crate) upstreams: Arc<UpstreamPolicy>,
    /// Einstellungen der Anmeldung, die die Routen brauchen (F87, F90, F113).
    pub(crate) auth_opts: AuthOptions,
    /// Modus „nur YAML“ (`gitops.read_only_admin`, für `GET /auth/info`, F56).
    pub(crate) read_only: bool,
    /// Bootstrap-Token (für `GET /auth/info`: aktiv?, F56).
    pub(crate) bootstrap: Option<Arc<BootstrapGate>>,
    /// Mock-Modus der UI anbieten (`admin.ui.mock`, für `GET /auth/info`, F135).
    pub(crate) ui_mock: bool,
    /// Link-Vorlage zum Tracing-System (`admin.ui.trace_url`, für `GET /auth/info`).
    pub(crate) trace_url: Option<String>,
    /// Abrechnungswährung (`billing.currency`, für `GET /auth/info`, AIGW-117).
    pub(crate) currency: Arc<str>,
    /// Preisvorschläge (AIGW-85; ohne: `404` auf `/price-suggestions`).
    pub(crate) price_suggester: Option<Arc<aigw_billing::suggest::Suggester>>,
    /// Höchstgröße hochgeladener WASM-Module (`wasm.max_module_bytes`, AIGW-63).
    pub(crate) wasm_max_bytes: u64,
    /// Signatur-Richtlinie der WASM-Module (`wasm.trusted_keys`, AIGW-101).
    pub(crate) wasm_trust: Arc<aigw_core::wasm::TrustPolicy>,
    /// Vier-Augen-Freigabe neuer WASM-Module (`wasm.four_eyes`, AIGW-106).
    pub(crate) wasm_four_eyes: bool,
    /// Namen der JWT-Aussteller der Datenebene (`auth.jwt.issuers`, AIGW-115; nur Anzeige).
    pub(crate) workload_issuers: Arc<[String]>,
    /// Freigabeanträge (AIGW-132): Metriken und Webhook `approval.decided`.
    pub(crate) approvals: ApprovalHooks,
    /// Lauf-Kontrolle der Datenebene (AIGW-143: Laufkennung durch Admins ausstellen;
    /// ohne: `404` auf `POST /runs`).
    pub(crate) runs: Option<Arc<aigw_proxy::runs::RunService>>,
    /// Startwerte der Laufzeit-Einstellungen (AIGW-144, `GatewaySettings`).
    pub(crate) runtime_base: Arc<aigw_core::runtime_settings::RuntimeBase>,
    /// Ereignis-Webhooks aus `events.webhooks` (nur Anzeige, AIGW-144).
    pub(crate) config_webhooks: Arc<[runtime_settings::ConfigWebhook]>,
    /// Testversand von Webhooks (AIGW-144).
    pub(crate) webhook_tester: Option<Arc<dyn runtime_settings::WebhookTester>>,
    /// Startkonfiguration dieser Instanz und Startup-Overrides (AIGW-145).
    pub(crate) startup: Arc<startup_config::StartupAdmin>,
    /// Erlaubte Token-Ziele der Gateway-Identität (`mcp.auth.token_targets`, AIGW-154/E47).
    pub(crate) mcp_token_targets: Arc<[aigw_core::config::McpTokenTarget]>,
    /// `mcp.auth.allow_dynamic_registration` (AIGW-155): `client.registration: dcr` erlaubt.
    pub(crate) mcp_allow_dcr: bool,
    /// `mcp.auth.agent_blueprints` (AIGW-157): YAML-Freigabe für `entra-agent-id`.
    pub(crate) mcp_agent_blueprints: Arc<[aigw_core::config::McpAgentBlueprint]>,
    /// Verbindungen je Nutzer (AIGW-155; ohne: `404` auf die Verbindungs-Routen).
    pub(crate) mcp_connections: Option<Arc<mcp_connections::McpConnections>>,
}

/// Empfänger von Ereignissen (Webhook): Ereignisname, Daten.
pub type EventEmitter = Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

/// Anbindung der Freigabeanträge an Metriken und Webhooks (AIGW-132).
#[derive(Clone, Default)]
pub struct ApprovalHooks {
    /// Zähler der Lauf-Kontrolle (`aigw_run_approvals_total`).
    pub metrics: Option<Arc<aigw_proxy::runs::RunMetrics>>,
    /// Webhook `approval.decided`.
    pub emit: Option<EventEmitter>,
}

impl fmt::Debug for ApprovalHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalHooks")
            .field("metrics", &self.metrics.is_some())
            .field("emit", &self.emit.is_some())
            .finish()
    }
}

/// Einstellungen der Anmeldung (aus `admin.auth`).
#[derive(Debug, Clone)]
pub(crate) struct AuthOptions {
    /// Login/Logout nur mit Audit-Eintrag in derselben Transaktion (F113).
    pub(crate) audit_required: bool,
    /// Höchstlaufzeit von Admin-API-Keys in Sekunden (F87).
    pub(crate) max_admin_key_lifetime: Option<u64>,
    /// Gültigkeit von Einladungslinks in Sekunden (F90).
    pub(crate) invite_ttl_secs: u64,
}

impl Default for AuthOptions {
    fn default() -> Self {
        let d = AdminAuthConfig::default();
        Self {
            audit_required: d.audit_required,
            max_admin_key_lifetime: None,
            invite_ttl_secs: d.oidc.invite_ttl_secs,
        }
    }
}

impl AdminState {
    /// Neuer Zustand mit genau diesem Anmeldeverfahren (ohne OIDC-Login).
    pub fn new(store: Store, auth: Arc<dyn AdminAuthenticator>) -> Self {
        Self {
            store,
            auth,
            login: None,
            allowed_origin: None,
            write_lock: Arc::new(Mutex::new(())),
            keyring: None,
            upstreams: Arc::new(UpstreamPolicy::strict()),
            auth_opts: AuthOptions::default(),
            read_only: false,
            bootstrap: None,
            ui_mock: true,
            trace_url: None,
            currency: Arc::from("USD"),
            price_suggester: None,
            wasm_max_bytes: aigw_core::config::WasmConfig::default().max_module_bytes,
            wasm_trust: Arc::default(),
            wasm_four_eyes: false,
            workload_issuers: Arc::from(Vec::new()),
            approvals: ApprovalHooks::default(),
            runs: None,
            runtime_base: Arc::default(),
            config_webhooks: Arc::from(Vec::new()),
            webhook_tester: None,
            startup: Arc::default(),
            mcp_token_targets: Arc::from(Vec::new()),
            mcp_allow_dcr: false,
            mcp_agent_blueprints: Arc::from(Vec::new()),
            mcp_connections: None,
        }
    }

    /// Erlaubte Token-Ziele für MCP-Profile mit der Identität des Gateways
    /// (`mcp.auth.token_targets`, AIGW-154): Profile außerhalb der Liste → `422`.
    #[must_use]
    pub fn with_mcp_token_targets(
        mut self,
        targets: Vec<aigw_core::config::McpTokenTarget>,
    ) -> Self {
        self.mcp_token_targets = Arc::from(targets);
        self
    }

    /// `mcp.auth.allow_dynamic_registration` (AIGW-155): Profile mit `client.registration: dcr`
    /// sonst `422`.
    #[must_use]
    pub fn with_mcp_dynamic_registration(mut self, allow: bool) -> Self {
        self.mcp_allow_dcr = allow;
        self
    }

    /// `mcp.auth.agent_blueprints` (AIGW-157): Profile `entra-agent-id` mit einem nicht
    /// freigegebenen Blueprint sonst `422`.
    #[must_use]
    pub fn with_mcp_agent_blueprints(
        mut self,
        blueprints: Vec<aigw_core::config::McpAgentBlueprint>,
    ) -> Self {
        self.mcp_agent_blueprints = Arc::from(blueprints);
        self
    }

    /// Verbindungen je Nutzer (`oauth2-user`, `user-token`; AIGW-155): Verbinden-Flow,
    /// Self-Service und Admin-Sicht. Derselbe Dienst ist der Token-Speicher der Datenebene.
    #[must_use]
    pub fn with_mcp_connections(mut self, svc: Arc<mcp_connections::McpConnections>) -> Self {
        self.mcp_connections = Some(svc);
        self
    }

    /// Namen der JWT-Aussteller der Datenebene (`auth.jwt.issuers`, AIGW-115) – für
    /// `GET /admin/api/v1/auth/info` (Auswahl in der UI).
    #[must_use]
    pub fn with_workload_issuers(mut self, names: Vec<String>) -> Self {
        self.workload_issuers = Arc::from(names);
        self
    }

    /// Modus „nur YAML“ (`gitops.read_only_admin`) – nur für die Anzeige in
    /// `GET /admin/api/v1/auth/info` (die Sperre selbst setzt [`read_only::apply`]).
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Mock-Modus der Admin-UI anbieten (`admin.ui.mock`, F135) – nur für die Anzeige in
    /// `GET /admin/api/v1/auth/info`.
    #[must_use]
    pub fn with_ui_mock(mut self, ui_mock: bool) -> Self {
        self.ui_mock = ui_mock;
        self
    }

    /// Link-Vorlage zum Tracing-System für den Log-Explorer (`admin.ui.trace_url`, `{traceId}`).
    #[must_use]
    pub fn with_trace_url(mut self, trace_url: Option<String>) -> Self {
        self.trace_url = trace_url.filter(|u| !u.trim().is_empty());
        self
    }

    /// Abrechnungswährung für die UI (`billing.currency`, AIGW-117).
    #[must_use]
    pub fn with_currency(mut self, currency: &str) -> Self {
        self.currency = Arc::from(currency);
        self
    }

    /// Preisvorschläge (`billing.price_suggestions`, AIGW-85).
    #[must_use]
    pub fn with_price_suggester(
        mut self,
        suggester: Option<Arc<aigw_billing::suggest::Suggester>>,
    ) -> Self {
        self.price_suggester = suggester;
        self
    }

    /// Höchstgröße hochgeladener WASM-Module (`wasm.max_module_bytes`, AIGW-63).
    #[must_use]
    pub fn with_wasm_max_module_bytes(mut self, bytes: u64) -> Self {
        self.wasm_max_bytes = bytes;
        self
    }

    /// Signatur-Richtlinie der WASM-Module (`wasm.trusted_keys`/`require_signature`,
    /// AIGW-101): Prüfung beim Hochladen und Anzeige in der Liste.
    #[must_use]
    pub fn with_wasm_trust(mut self, trust: Arc<aigw_core::wasm::TrustPolicy>) -> Self {
        self.wasm_trust = trust;
        self
    }

    /// Vier-Augen-Freigabe neuer WASM-Module bzw. Versionen (`wasm.four_eyes`, AIGW-106):
    /// Uploads warten auf die Freigabe durch einen anderen globalen `admin`.
    pub fn with_wasm_four_eyes(mut self, on: bool) -> Self {
        self.wasm_four_eyes = on;
        self
    }

    /// Freigabeanträge (AIGW-132): Metriken der Lauf-Kontrolle und Webhook `approval.decided`.
    #[must_use]
    pub fn with_approval_hooks(mut self, hooks: ApprovalHooks) -> Self {
        self.approvals = hooks;
        self
    }

    /// Lauf-Kontrolle (AIGW-143): dieselbe Instanz wie die Datenebene, damit ausgestellte
    /// Läufe sofort im Speicher der Instanz bekannt sind (`tainted` bei fremdem Auslöser).
    #[must_use]
    pub fn with_run_service(mut self, runs: Option<Arc<aigw_proxy::runs::RunService>>) -> Self {
        self.runs = runs;
        self
    }

    /// Laufzeit-Einstellungen (AIGW-144): Startwerte, Webhooks aus der Startkonfiguration,
    /// Testversand.
    #[must_use]
    pub fn with_runtime(mut self, rt: runtime_settings::RuntimeAdmin) -> Self {
        self.runtime_base = Arc::new(rt.base);
        self.config_webhooks = Arc::from(rt.config_webhooks);
        self.webhook_tester = rt.tester;
        self
    }

    /// Startkonfiguration (YAML, Umgebung, Overrides) dieser Instanz (AIGW-145).
    #[must_use]
    pub fn with_startup(mut self, startup: startup_config::StartupAdmin) -> Self {
        self.startup = Arc::new(startup);
        self
    }

    /// Master-Keys zum Verschlüsseln von Anbieter-Zugangsdaten.
    #[must_use]
    pub fn with_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Regeln für Upstream-Endpunkte (Standard: [`UpstreamPolicy::strict`]).
    #[must_use]
    pub fn with_upstream_policy(mut self, policy: UpstreamPolicy) -> Self {
        self.upstreams = Arc::new(policy);
        self
    }

    /// Zustand laut Konfiguration `admin.auth`: Admin-API-Keys, Bootstrap-Token (falls
    /// übergeben und nicht `off`), OIDC-Login mit Sessions (falls `oidc.issuer` gesetzt).
    ///
    /// `client_secret`: Client-Secret des IdP (aus [`session::client_secret`]).
    pub fn from_config(
        store: Store,
        cfg: &AdminAuthConfig,
        bootstrap: Option<BootstrapToken>,
        client_secret: Option<String>,
    ) -> Result<Self, String> {
        let mut chain = AuthChain::new().bearer(Arc::new(admin_keys::AdminKeyAuthenticator::new(
            store.clone(),
        )));
        let auth_opts = AuthOptions {
            audit_required: cfg.audit_required,
            max_admin_key_lifetime: cfg.max_admin_key_lifetime_secs()?,
            invite_ttl_secs: cfg.oidc.invite_ttl_secs.max(60),
        };
        let mut gate = None;
        if let Some(token) = bootstrap
            && cfg.bootstrap != aigw_core::config::BootstrapMode::Off
        {
            let g = Arc::new(BootstrapGate::new(token, cfg.bootstrap, store.clone()));
            chain = chain.bearer(Arc::clone(&g) as Arc<dyn AdminAuthenticator>);
            gate = Some(g);
        }
        let mut login = None;
        let mut allowed_origin = None;
        if cfg.oidc.enabled() {
            let svc = session::LoginService::new(&cfg.oidc, &cfg.session, client_secret)?;
            allowed_origin = session::origin_of(svc.oidc.redirect_url());
            chain = chain.session(Arc::new(session::SessionAuthenticator::new(
                store.clone(),
                cfg.session.clone(),
                cfg.oidc.group_roles.clone(),
            )));
            login = Some(Arc::new(svc));
        }
        let chain = chain.allowed_origin(allowed_origin.clone());
        Ok(Self {
            store,
            auth: Arc::new(chain),
            login,
            allowed_origin,
            write_lock: Arc::new(Mutex::new(())),
            keyring: None,
            upstreams: Arc::new(UpstreamPolicy::strict()),
            auth_opts,
            read_only: false,
            bootstrap: gate,
            ui_mock: true,
            trace_url: None,
            currency: Arc::from("USD"),
            price_suggester: None,
            wasm_max_bytes: aigw_core::config::WasmConfig::default().max_module_bytes,
            wasm_trust: Arc::default(),
            wasm_four_eyes: false,
            workload_issuers: Arc::from(Vec::new()),
            approvals: ApprovalHooks::default(),
            runs: None,
            runtime_base: Arc::default(),
            config_webhooks: Arc::from(Vec::new()),
            webhook_tester: None,
            startup: Arc::default(),
            mcp_token_targets: Arc::from(Vec::new()),
            mcp_allow_dcr: false,
            mcp_agent_blueprints: Arc::from(Vec::new()),
            mcp_connections: None,
        })
    }

    /// `true`, wenn OIDC-Login konfiguriert ist.
    pub fn oidc_enabled(&self) -> bool {
        self.login.is_some()
    }
}

impl fmt::Debug for AdminState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminState")
            .field("store", &self.store)
            .field("keyring", &self.keyring.is_some())
            .field("upstreams", &self.upstreams)
            .finish_non_exhaustive()
    }
}

/// Router für alles unter `/admin` ohne Ressourcen-API (nur Version, OpenAPI, UI).
pub fn router() -> Router {
    Router::new()
        .merge(api::router())
        .merge(ui::router())
        .layer(axum::middleware::map_response(security_headers))
}

/// AIGW-58: Sicherheits-Header für alle Antworten unter `/admin` (die UI setzt eigene CSP
/// und Cache-Regeln; hier nur, was fehlt): kein Einbetten in Frames, kein MIME-Sniffing,
/// kein Referrer, API-Antworten (JSON/Problem) nicht cachen und ohne aktive Inhalte.
async fn security_headers(mut res: axum::response::Response) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let h = res.headers_mut();
    let defaults = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ];
    for (name, value) in defaults {
        if !h.contains_key(&name) {
            h.insert(name, HeaderValue::from_static(value));
        }
    }
    res
}

/// Router für alles unter `/admin` einschließlich der Ressourcen-API.
pub fn router_with(state: AdminState) -> Router {
    let protected = resources::router()
        .merge(deployments::router())
        .merge(credentials::router())
        .merge(secrets::router())
        .merge(prices::router())
        .merge(price_suggestions::router())
        .merge(mcp::router())
        .merge(mcp_auth_policy::router())
        .merge(mcp_connections::router())
        .merge(plugin_bindings::router())
        .merge(tools::router())
        .merge(runtime_settings::router())
        .merge(startup_config::router())
        .merge(tls_status::router())
        .merge(runs::router())
        .merge(approvals::router())
        .merge(plugins::router())
        .merge(guardrail_profiles::router())
        .merge(wasm_modules::router(state.wasm_max_bytes))
        .merge(admin_keys::router())
        .merge(audit::router())
        .merge(session::protected_router())
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.auth),
            auth::require_principal,
        ));
    let api = protected
        .merge(session::public_router())
        .merge(mcp_connections::public_router())
        .with_state(state)
        .layer(axum::middleware::map_response(security_headers));
    router().merge(api)
}

/// OpenAPI-Spezifikation der Admin-API als formatiertes JSON.
pub fn openapi_json() -> Result<String, serde_json::Error> {
    use utoipa::OpenApi as _;
    serde_json::to_string_pretty(&ApiDoc::openapi())
}

#[cfg(test)]
mod security_header_tests {
    #![allow(clippy::unwrap_used)]

    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt as _;

    /// AIGW-58: Sicherheits-Header auf API-Antworten; die UI behält ihre eigene CSP.
    #[tokio::test]
    async fn admin_responses_carry_security_headers() {
        let get = |uri: &'static str| async move {
            super::router()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        };
        let api = get("/admin/api/v1/version").await;
        let h = api.headers();
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(
            h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        let ui = get("/admin/").await;
        let csp = ui.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert_eq!(ui.headers()[header::X_FRAME_OPTIONS], "DENY");
    }
}
