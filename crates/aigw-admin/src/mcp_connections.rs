// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Verbindungen je Nutzer der MCP-Upstream-Anmeldung (AIGW-155, Konzept 20 Stufe 4):
//! Verfahren `oauth2-user` (Authorization Code + PKCE) und `user-token` (eigenes Token).
//!
//! **Token-Speicher der Datenebene** ([`McpConnections`] implementiert
//! [`aigw_mcp::UserTokenProvider`]): Tokens aus `mcp_user_token` (verschlüsselt mit dem
//! Master-Key), RAM-Cache bis `Ablauf − mcp.auth.refresh_skew_secs`, Refresh genau einmal über
//! alle Instanzen (DB-Lease), Backoff je Verbindung (1 s … 5 min) und Grenze
//! `mcp.auth.max_refresh_per_minute`; `invalid_grant` ⇒ `expired`. Änderungen (Trennen,
//! Widerruf, Refresh anderer Instanzen) invalidieren den Cache über Weckrufe bzw. Postgres
//! `NOTIFY aigw_mcp_token`.
//!
//! **Verbinden (Browser, §7.1):** `GET /admin/connect/{server}?profile=` verlangt eine
//! Browser-Session (OIDC) – der Link selbst trägt weder Geheimnis noch Nutzerkennung (E42).
//! `state` (256 Bit, einmalig, `mcp.auth.state_ttl_secs`) liegt gehasht in `mcp_oauth_state`
//! und zusätzlich im Cookie `__Host-aigw-mcp-connect`; der Callback
//! `GET /admin/auth/mcp/callback` prüft Cookie, Sessionnutzer = Nutzer des Vorgangs (gegen
//! Phishing/Account-Mix-up), `iss` (RFC 9207) und tauscht den Code mit PKCE-Verifier und
//! `resource` (RFC 8707).
//!
//! **Self-Service** (`/admin/api/v1/me/mcp-connections…`): nur der angemeldete Nutzer selbst;
//! `user-token` hinterlegen (nur schreibbar), trennen (RFC 7009-Widerruf, dann löschen).
//! **Admins** (`/admin/api/v1/mcp-connections`): Metadaten lesen (`admin`, `auditor`),
//! widerrufen (nur globaler `admin`), nie anlegen oder Tokens setzen.
//!
//! Audit (`mcp-connection`): `connect`, `token-set`, `disconnect`, `admin-revoke`, `expired`,
//! `needs-consent` – ohne Tokenwerte. Refreshes nur als Metrik.

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aigw_core::config::McpAuthConfig;
use aigw_core::resource::{
    DEFAULT_PROFILE, Id, McpAuth, McpClientAuthMethod, McpClientRegistration, McpDiscovery,
    McpOAuthUserAuth, McpServerSpec, SecretString,
};
use aigw_core::snapshot::{McpServerCtx, Snapshot, SnapshotHandle};
use aigw_core::upstream::UpstreamPolicy;
use aigw_mcp::{UserAccess, UserTokenError, UserTokenProvider, UserTokenRequest};
use aigw_oauth::authorization_code::{self as ac, CodeClient};
use aigw_oauth::client_credentials::ClientAuth;
use aigw_oauth::discovery::AsMetadata;
use aigw_oauth::{RefreshLimiter, TokenOutcome};
use aigw_outbound::OutboundClient;
use aigw_store::mcp_tokens::{
    McpConnectionStatus, McpOAuthClientRow, McpOAuthState, McpTokenSecret, McpUserTokenQuery,
    McpUserTokenRow, NewMcpUserToken,
};
use aigw_store::{AuditEvent, Keyring, Store};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::AdminState;
use crate::auth::{AuthMethod, Permission, Principal, Target};
use crate::problem::Problem;

/// Art im Audit-Log.
pub const CONNECTION_KIND: &str = "mcp-connection";
/// Cookie des Verbinden-Vorgangs (= `state`).
pub const CONNECT_COOKIE: &str = "__Host-aigw-mcp-connect";
/// Pfad des OAuth-Callbacks unter der Steuerebene.
pub const CALLBACK_PATH: &str = "/admin/auth/mcp/callback";
/// Pfad des Client-ID-Metadatendokuments (CIMD).
pub const CIMD_PATH: &str = "/.well-known/aigw/mcp-client.json";
/// Höchstlänge eines hinterlegten Tokens (`user-token`).
const MAX_USER_TOKEN: usize = 16 * 1024;
/// Dauer der Refresh-Lease.
const LEASE_MS: i64 = 30_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn rfc3339(ms: Option<i64>) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms?) * 1_000_000).ok()?;
    t.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn sha256_hex(s: &str) -> String {
    aigw_oauth::codec::hex(&crate::auth::sha256(s))
}

// ---------------------------------------------------------------------------------------------
// Dienst
// ---------------------------------------------------------------------------------------------

/// Einstellungen aus `mcp.auth`.
#[derive(Debug, Clone)]
struct Settings {
    skew: Duration,
    discovery_ttl: Duration,
    state_ttl: Duration,
    allow_dcr: bool,
    cache_cap: usize,
    public_base_url: Option<String>,
}

#[derive(Clone)]
struct CacheEntry {
    row_id: Id,
    token: SecretString,
    /// Gültig bis (Unix-ms; `i64::MAX` ohne Ablauf).
    valid_until: i64,
    generation: u64,
    touched: Instant,
}

/// Verbindungen je Nutzer: Token-Speicher der Datenebene und Logik des Verbinden-Flows.
pub struct McpConnections {
    store: Store,
    keyring: Option<Arc<Keyring>>,
    snapshot: SnapshotHandle,
    http: OutboundClient,
    policy: Arc<UpstreamPolicy>,
    settings: Settings,
    limiter: RefreshLimiter,
    owner: String,
    generation: AtomicU64,
    cache: Mutex<HashMap<(String, String, String), CacheEntry>>,
    /// Erzwungener Refresh nach `401` (Zeilen-ID).
    forced: Mutex<std::collections::HashSet<Id>>,
    /// Backoff je Verbindung: (bis, letzte Dauer).
    backoff: Mutex<HashMap<Id, (Instant, Duration)>>,
    discovery: Mutex<HashMap<String, (Instant, Arc<AsMetadata>)>>,
    /// Gauge `aigw_mcp_user_connections{server,status}` (aus der Datenbank, alle 60 s;
    /// AIGW-157). `None` bis zur ersten Zählung.
    gauge: Mutex<Option<Vec<(String, String, i64)>>>,
}

impl fmt::Debug for McpConnections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConnections")
            .field("keyring", &self.keyring.is_some())
            .field("public_base_url", &self.settings.public_base_url)
            .finish_non_exhaustive()
    }
}

/// Endpunkte und Fähigkeiten des Authorization Servers eines Profils.
#[derive(Debug, Clone, Default)]
struct Endpoints {
    issuer: String,
    authorize: Option<String>,
    token: String,
    revocation: Option<String>,
    registration: Option<String>,
    post_only: bool,
    iss_supported: bool,
    cimd_supported: bool,
    as_scopes: Vec<String>,
    prm_scopes: Vec<String>,
    challenge_scope: Option<String>,
}

/// Fehler des Verbinden-Flows (Code für die UI, Meldung für Log bzw. API).
#[derive(Debug)]
struct FlowError {
    code: &'static str,
    message: String,
}

fn flow(code: &'static str, message: impl Into<String>) -> FlowError {
    FlowError {
        code,
        message: message.into(),
    }
}

impl McpConnections {
    /// Neuer Dienst. `public_base_url`: wirksame Basis-URL der Steuerebene (siehe
    /// [`McpAuthConfig::effective_public_base_url`]).
    pub fn new(
        store: Store,
        keyring: Option<Arc<Keyring>>,
        snapshot: SnapshotHandle,
        policy: Arc<UpstreamPolicy>,
        cfg: &McpAuthConfig,
        public_base_url: Option<String>,
    ) -> Result<Self, String> {
        let http = aigw_mcp::HttpClient::new(Arc::clone(&policy), Duration::from_secs(10))?
            .outbound()
            .clone();
        Ok(Self {
            store,
            keyring,
            snapshot,
            http,
            policy,
            settings: Settings {
                skew: Duration::from_secs(cfg.refresh_skew_secs),
                discovery_ttl: Duration::from_secs(cfg.discovery_cache_secs),
                state_ttl: Duration::from_secs(cfg.state_ttl_secs),
                allow_dcr: cfg.allow_dynamic_registration,
                cache_cap: cfg.token_cache_entries.max(1),
                public_base_url: public_base_url.map(|u| u.trim_end_matches('/').to_owned()),
            },
            limiter: RefreshLimiter::new(cfg.max_refresh_per_minute),
            owner: aigw_oauth::codec::random_id("inst-"),
            generation: AtomicU64::new(1),
            cache: Mutex::new(HashMap::new()),
            forced: Mutex::new(std::collections::HashSet::new()),
            backoff: Mutex::new(HashMap::new()),
            discovery: Mutex::new(HashMap::new()),
            gauge: Mutex::new(None),
        })
    }

    /// Zählt die Verbindungen je (Server, Zustand) neu (Gauge `aigw_mcp_user_connections`).
    pub async fn refresh_gauge(&self) {
        match self.store.count_mcp_user_tokens().await {
            Ok(rows) => {
                *self.gauge.lock().unwrap_or_else(PoisonError::into_inner) = Some(rows);
            }
            Err(e) => tracing::warn!(error = %e, "MCP-Verbindungen: Zählung fehlgeschlagen"),
        }
    }

    /// `aigw_mcp_user_connections{server,status}` (Konzept 20 §15; keine Nutzer-Labels).
    pub fn render_prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        let Some(rows) = self
            .gauge
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        };
        out.push_str(
            "# HELP aigw_mcp_user_connections Gespeicherte MCP-Verbindungen je Nutzer \
             (oauth2-user, user-token) nach Server und Zustand.\n\
             # TYPE aigw_mcp_user_connections gauge\n",
        );
        for (server, status, n) in rows {
            let _ = writeln!(
                out,
                "aigw_mcp_user_connections{{server=\"{}\",status=\"{}\"}} {n}",
                esc(&server),
                esc(&status)
            );
        }
    }

    /// Hintergrund-Task: Weckrufe über geänderte Verbindungen (eigener Prozess und – bei
    /// Postgres – andere Instanzen) leeren den RAM-Cache.
    pub fn spawn(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let mut out = Vec::new();
        if let Some(h) = self.store.spawn_mcp_token_listener() {
            out.push(h);
        }
        // AIGW-157: Gauge `aigw_mcp_user_connections` alle 60 s aus der Datenbank.
        let me = Arc::clone(self);
        out.push(tokio::spawn(async move {
            loop {
                me.refresh_gauge().await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }));
        let me = Arc::clone(self);
        let mut rx = self.store.subscribe_mcp_token_signals();
        out.push(tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(id) => me.forget(id),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => me.clear_cache(),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        }));
        out
    }

    fn forget(&self, row: Id) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, e| e.row_id != row);
    }

    fn clear_cache(&self) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn keyring(&self) -> Result<&Keyring, UserTokenError> {
        self.keyring.as_deref().ok_or_else(|| {
            UserTokenError::Misconfigured(
                "Token-Speicher: kein Master-Key (secrets.master_key_*)".into(),
            )
        })
    }

    /// Öffentliche Basis-URL der Steuerebene.
    pub fn public_base_url(&self) -> Option<&str> {
        self.settings.public_base_url.as_deref()
    }

    /// Rücksprung-URL des OAuth-Callbacks.
    fn redirect_uri(&self) -> Option<String> {
        Some(format!("{}{CALLBACK_PATH}", self.public_base_url()?))
    }

    /// Client-ID bei `registration: cimd`.
    fn cimd_url(&self) -> Option<String> {
        Some(format!("{}{CIMD_PATH}", self.public_base_url()?))
    }

    /// Verbinden-Link (§11).
    pub fn connect_url(&self, server: &str, profile: &str) -> String {
        format!(
            "{}/admin/connect/{}?profile={}",
            self.public_base_url().unwrap_or_default(),
            aigw_oauth::codec::uri_encode(server, false),
            aigw_oauth::codec::uri_encode(profile, false)
        )
    }

    fn put_cache(&self, key: (String, String, String), e: CacheEntry) {
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if c.len() >= self.settings.cache_cap && !c.contains_key(&key) {
            // Begrenzt (LRU-Näherung): ältestes Element verwerfen.
            if let Some(old) = c
                .iter()
                .min_by_key(|(_, v)| v.touched)
                .map(|(k, _)| k.clone())
            {
                c.remove(&old);
            }
        }
        c.insert(key, e);
    }

    async fn audit(
        &self,
        actor: &str,
        action: &str,
        row: &McpUserTokenRow,
        extra: serde_json::Value,
    ) {
        let mut details = serde_json::json!({
            "user": row.user,
            "server": row.server,
            "profile": row.profile,
            "method": row.method,
        });
        if let (Some(d), Some(x)) = (details.as_object_mut(), extra.as_object()) {
            for (k, v) in x {
                d.insert(k.clone(), v.clone());
            }
        }
        let ev = AuditEvent {
            actor: actor.to_owned(),
            action: action.to_owned(),
            kind: CONNECTION_KIND.to_owned(),
            object_id: Some(row.id),
            object_name: Some(format!("{}/{}/{}", row.user, row.server, row.profile)),
            details: Some(details),
        };
        if let Err(e) = self.store.record_audit_event(&ev).await {
            tracing::warn!(error = %e, action, "Audit-Ereignis der MCP-Verbindung nicht gespeichert");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Authorization Server
    // -----------------------------------------------------------------------------------------

    fn check(&self, what: &str, url: &str) -> Result<(), FlowError> {
        self.policy
            .check_endpoint(url)
            .map_err(|m| flow("as_blocked", format!("{what}: {m}")))
    }

    async fn as_metadata(&self, issuer: &str) -> Result<Arc<AsMetadata>, FlowError> {
        if let Some((at, m)) = self
            .discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(issuer)
            .cloned()
            && at.elapsed() < self.settings.discovery_ttl
        {
            return Ok(m);
        }
        self.check("issuer", issuer)?;
        let m = Arc::new(
            aigw_oauth::discovery::authorization_server(&self.http, issuer)
                .await
                .map_err(|e| flow("discovery_failed", e.message().to_owned()))?,
        );
        self.discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(issuer.to_owned(), (Instant::now(), Arc::clone(&m)));
        Ok(m)
    }

    /// Unauthentifizierte Anfrage an den MCP-Server: `WWW-Authenticate` der `401` (RFC 9728
    /// §5.1; `resource_metadata`, `scope`). Fehler zählen nicht (Rückfall auf well-known).
    async fn probe(&self, server_url: &str) -> Option<aigw_oauth::discovery::BearerChallenge> {
        self.policy.check_endpoint(server_url).ok()?;
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": aigw_core::NAME, "version": aigw_core::VERSION}}});
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(server_url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(bytes::Bytes::from(body.to_string()))
            .ok()?;
        let limits = aigw_outbound::FetchLimits::new(Duration::from_secs(10), 64 * 1024);
        let reply = self.http.fetch(req, &limits).await.ok()?;
        if reply.status != StatusCode::UNAUTHORIZED {
            return None;
        }
        let h = reply.headers.get(header::WWW_AUTHENTICATE)?.to_str().ok()?;
        aigw_oauth::discovery::parse_bearer_challenge(h)
    }

    /// Endpunkte eines `oauth2-user`-Profils: Konfiguration (`discovery: none`), RFC 8414/OIDC
    /// am `issuer` bzw. RFC 9728 am Server. `issuer_hint`: beim Refresh der Issuer der
    /// Verbindung (keine neue Discovery am Server).
    async fn endpoints(
        &self,
        a: &McpOAuthUserAuth,
        server_url: &str,
        issuer_hint: Option<&str>,
        probe: bool,
    ) -> Result<Endpoints, FlowError> {
        let asv = &a.authorization_server;
        if asv.discovery == McpDiscovery::None {
            let token = asv
                .token_endpoint
                .clone()
                .ok_or_else(|| flow("auth_misconfigured", "tokenEndpoint fehlt"))?;
            self.check("tokenEndpoint", &token)?;
            if let Some(x) = &asv.authorization_endpoint {
                self.check("authorizationEndpoint", x)?;
            }
            return Ok(Endpoints {
                issuer: asv.issuer.clone().unwrap_or_default(),
                authorize: asv.authorization_endpoint.clone(),
                token,
                revocation: asv.revocation_endpoint.clone(),
                ..Endpoints::default()
            });
        }
        let mut ep = Endpoints::default();
        let issuer = match (asv.discovery, issuer_hint) {
            (_, Some(i)) if !i.is_empty() => i.to_owned(),
            (McpDiscovery::Issuer, _) => asv
                .issuer
                .clone()
                .ok_or_else(|| flow("auth_misconfigured", "issuer fehlt"))?,
            _ => {
                let challenge = if probe {
                    self.probe(server_url).await
                } else {
                    None
                };
                let meta_url = challenge.as_ref().and_then(|c| c.resource_metadata.clone());
                if let Some(u) = &meta_url {
                    self.check("resource_metadata", u)?;
                }
                ep.challenge_scope = challenge.and_then(|c| c.scope);
                let prm = aigw_oauth::discovery::resource_metadata(
                    &self.http,
                    server_url,
                    meta_url.as_deref(),
                    asv.issuer.as_deref(),
                )
                .await
                .map_err(|e| flow("discovery_failed", e.message().to_owned()))?;
                ep.prm_scopes = prm.scopes_supported;
                prm.authorization_server
            }
        };
        let m = self.as_metadata(&issuer).await?;
        // MCP: ohne `code_challenge_methods_supported` mit S256 kein Flow (PKCE Pflicht).
        if !m.supports_s256() {
            return Err(flow(
                "pkce_unsupported",
                format!("Authorization Server {issuer:?} bietet kein PKCE S256 an"),
            ));
        }
        self.check("token_endpoint", &m.token_endpoint)?;
        if let Some(x) = &m.authorization_endpoint {
            self.check("authorization_endpoint", x)?;
        }
        ep.issuer = issuer;
        ep.authorize = m.authorization_endpoint.clone();
        ep.token = m.token_endpoint.clone();
        ep.revocation = asv
            .revocation_endpoint
            .clone()
            .or_else(|| m.revocation_endpoint.clone());
        ep.registration = m.registration_endpoint.clone();
        ep.post_only = m.post_only();
        ep.iss_supported = m.iss_parameter_supported;
        ep.cimd_supported = m.cimd_supported;
        ep.as_scopes = m.scopes_supported.clone();
        Ok(ep)
    }

    /// OAuth-Client eines Profils: vorab registriert, CIMD oder dynamisch registriert (RFC 7591).
    async fn client(
        &self,
        a: &McpOAuthUserAuth,
        server_id: Id,
        ep: &Endpoints,
        secret: &(dyn Fn(&aigw_core::resource::McpSecretRef) -> Option<SecretString> + Sync),
        register: bool,
    ) -> Result<CodeClient, FlowError> {
        let c = &a.client;
        match c.registration {
            McpClientRegistration::Static => {
                let auth = match c.auth {
                    McpClientAuthMethod::None => ClientAuth::None,
                    McpClientAuthMethod::ClientSecret => ClientAuth::Secret(
                        c.secret
                            .as_ref()
                            .and_then(secret)
                            .ok_or_else(|| flow("auth_misconfigured", "client.secret fehlt"))?,
                    ),
                    McpClientAuthMethod::PrivateKeyJwt => {
                        let pem = c
                            .key
                            .as_ref()
                            .and_then(secret)
                            .ok_or_else(|| flow("auth_misconfigured", "client.key fehlt"))?;
                        ClientAuth::PrivateKeyJwt(
                            aigw_oauth::jwt::JwtSigner::from_pem(pem.expose(), c.kid.clone())
                                .map_err(|e| flow("auth_misconfigured", e))?,
                        )
                    }
                    McpClientAuthMethod::EntraFederated => {
                        return Err(flow("auth_misconfigured", "client.auth entra-federated"));
                    }
                };
                Ok(CodeClient {
                    client_id: c.client_id.clone(),
                    auth,
                    post_only: ep.post_only,
                })
            }
            McpClientRegistration::Cimd => {
                if a.authorization_server.discovery != McpDiscovery::None && !ep.cimd_supported {
                    return Err(flow(
                        "cimd_unsupported",
                        "Authorization Server unterstützt kein Client ID Metadata Document",
                    ));
                }
                Ok(CodeClient {
                    client_id: self.cimd_url().ok_or_else(|| {
                        flow(
                            "auth_misconfigured",
                            "mcp.auth.public_base_url fehlt (CIMD)",
                        )
                    })?,
                    auth: ClientAuth::None,
                    post_only: false,
                })
            }
            McpClientRegistration::Dcr => {
                if !self.settings.allow_dcr {
                    return Err(flow(
                        "auth_misconfigured",
                        "Dynamische Registrierung nicht freigegeben (mcp.auth.allow_dynamic_registration)",
                    ));
                }
                let keyring = self
                    .keyring
                    .as_deref()
                    .ok_or_else(|| flow("auth_misconfigured", "kein Master-Key"))?;
                let redirect = self
                    .redirect_uri()
                    .ok_or_else(|| flow("auth_misconfigured", "mcp.auth.public_base_url fehlt"))?;
                let stored = self
                    .store
                    .mcp_oauth_client(keyring, server_id, &ep.issuer, &redirect)
                    .await
                    .map_err(|e| flow("internal", e.to_string()))?;
                let now = now_ms();
                let usable = stored.filter(|s| {
                    s.secret_expires_at
                        .is_none_or(|t| t == 0 || t > now + 60_000)
                });
                let row = match usable {
                    Some(r) => r,
                    None if register => {
                        let endpoint = ep.registration.clone().ok_or_else(|| {
                            flow(
                                "dcr_unsupported",
                                "Authorization Server ohne registration_endpoint",
                            )
                        })?;
                        self.check("registration_endpoint", &endpoint)?;
                        let uri = endpoint
                            .parse()
                            .map_err(|_| flow("dcr_failed", "registration_endpoint ungültig"))?;
                        let r = ac::register(
                            &self.http,
                            &uri,
                            &ac::RegistrationRequest {
                                redirect_uri: redirect.clone(),
                                client_name: format!("{} (MCP-Gateway)", aigw_core::NAME),
                                scope: (!a.scopes.is_empty()).then(|| a.scopes.join(" ")),
                                confidential: c.auth == McpClientAuthMethod::ClientSecret,
                            },
                        )
                        .await
                        .map_err(|e| flow("dcr_failed", e.message().to_owned()))?;
                        let row = McpOAuthClientRow {
                            client_id: r.client_id,
                            auth_method: r.token_endpoint_auth_method,
                            client_secret: r.client_secret,
                            secret_expires_at: r
                                .client_secret_expires_at
                                .filter(|t| *t > 0)
                                .map(|t| i64::try_from(t).unwrap_or(i64::MAX).saturating_mul(1000)),
                        };
                        self.store
                            .put_mcp_oauth_client(
                                keyring, server_id, &ep.issuer, &redirect, &row, now,
                            )
                            .await
                            .map_err(|e| flow("internal", e.to_string()))?;
                        row
                    }
                    None => {
                        return Err(flow("dcr_missing", "Client nicht (mehr) registriert"));
                    }
                };
                let auth = match row.client_secret.clone() {
                    Some(s) if row.auth_method != "none" => ClientAuth::Secret(s),
                    _ => ClientAuth::None,
                };
                Ok(CodeClient {
                    client_id: row.client_id,
                    auth,
                    post_only: row.auth_method == "client_secret_post",
                })
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Datenebene
    // -----------------------------------------------------------------------------------------

    fn in_backoff(&self, id: Id) -> bool {
        self.backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .is_some_and(|(until, _)| Instant::now() < *until)
    }

    fn fail_backoff(&self, id: Id) {
        let mut b = self.backoff.lock().unwrap_or_else(PoisonError::into_inner);
        let next = b.get(&id).map_or(Duration::from_secs(1), |(_, d)| {
            (*d * 2).min(Duration::from_secs(300))
        });
        b.insert(id, (Instant::now() + next, next));
    }

    fn clear_backoff(&self, id: Id) {
        self.backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    fn status_error(status: McpConnectionStatus) -> Option<UserTokenError> {
        match status {
            McpConnectionStatus::Connected => None,
            McpConnectionStatus::Expired => Some(UserTokenError::Expired),
            McpConnectionStatus::Revoked => Some(UserTokenError::Revoked),
            McpConnectionStatus::NeedsConsent => Some(UserTokenError::NeedsConsent),
        }
    }

    async fn mark(&self, row: &McpUserTokenRow, status: McpConnectionStatus, code: &str) {
        let action = match status {
            McpConnectionStatus::Expired => "expired",
            McpConnectionStatus::NeedsConsent => "needs-consent",
            McpConnectionStatus::Revoked => "admin-revoke",
            McpConnectionStatus::Connected => "connect",
        };
        match self
            .store
            .set_mcp_user_token_status(row.id, status, Some(code), now_ms())
            .await
        {
            Ok(true) => {
                self.audit("system", action, row, serde_json::json!({"reason": code}))
                    .await;
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "MCP-Verbindung: Zustand nicht gespeichert"),
        }
        self.forget(row.id);
    }

    async fn access(&self, req: &UserTokenRequest) -> Result<UserAccess, UserTokenError> {
        let key = (req.user.clone(), req.server.clone(), req.profile.clone());
        let now = now_ms();
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(e) = cached
            && e.valid_until > now
            && !self
                .forced
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&e.row_id)
        {
            if e.touched.elapsed() > Duration::from_secs(60) {
                let _ = self.store.touch_mcp_user_token(e.row_id, now).await;
                if let Some(x) = self
                    .cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_mut(&key)
                {
                    x.touched = Instant::now();
                }
            }
            return Ok(UserAccess {
                token: e.token,
                generation: e.generation,
                cached: true,
            });
        }
        let keyring = self.keyring()?;
        let (row, secret) = self
            .store
            .load_mcp_user_token(keyring, &req.user, &req.server, &req.profile)
            .await
            .map_err(|e| UserTokenError::Misconfigured(format!("Token-Speicher: {e}")))?
            .ok_or(UserTokenError::NotConnected)?;
        if let Some(e) = Self::status_error(row.status) {
            return Err(e);
        }
        // Profil geändert (Issuer, Client, Scopes): neue Zustimmung nötig (§8.3).
        if row.config_hash != aigw_core::mcp_auth::connection_fingerprint(&req.auth)
            || row.method != req.auth.method()
        {
            self.mark(&row, McpConnectionStatus::NeedsConsent, "profile_changed")
                .await;
            return Err(UserTokenError::NeedsConsent);
        }
        let skew = i64::try_from(self.settings.skew.as_millis()).unwrap_or(0);
        let forced = self
            .forced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&row.id);
        let (token, valid_until) = match (&*req.auth, row.access_expires_at) {
            (McpAuth::UserToken(_), Some(exp)) if exp <= now => {
                self.mark(&row, McpConnectionStatus::Expired, "token_expired")
                    .await;
                return Err(UserTokenError::Expired);
            }
            (McpAuth::UserToken(_), exp) => (secret.access(), exp.unwrap_or(i64::MAX)),
            (McpAuth::OAuth2User(_), exp) if !forced && exp.is_none_or(|e| e - skew > now) => {
                (secret.access(), exp.map_or(i64::MAX, |e| e - skew))
            }
            (McpAuth::OAuth2User(a), _) => self.refresh(req, a, &row, &secret).await?,
            _ => {
                return Err(UserTokenError::Misconfigured(
                    "Verfahren ohne gespeicherte Verbindung".into(),
                ));
            }
        };
        let _ = self.store.touch_mcp_user_token(row.id, now).await;
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        self.put_cache(
            key,
            CacheEntry {
                row_id: row.id,
                token: token.clone(),
                valid_until,
                generation,
                touched: Instant::now(),
            },
        );
        Ok(UserAccess {
            token,
            generation,
            cached: false,
        })
    }

    /// Refresh mit DB-Lease (genau einmal über alle Instanzen, §8.3).
    async fn refresh(
        &self,
        req: &UserTokenRequest,
        a: &McpOAuthUserAuth,
        row: &McpUserTokenRow,
        secret: &McpTokenSecret,
    ) -> Result<(SecretString, i64), UserTokenError> {
        let skew = i64::try_from(self.settings.skew.as_millis()).unwrap_or(0);
        let Some(refresh_token) = secret.refresh_token.clone() else {
            self.mark(row, McpConnectionStatus::Expired, "no_refresh_token")
                .await;
            return Err(UserTokenError::Expired);
        };
        if self.in_backoff(row.id) {
            return Err(UserTokenError::Unavailable(
                "Erneuerung pausiert (vorheriger Fehlschlag)".into(),
            ));
        }
        let keyring = self.keyring()?;
        let now = now_ms();
        if !self
            .store
            .try_lease_mcp_user_token(row.id, row.version, &self.owner, now, now + LEASE_MS)
            .await
            .map_err(|e| UserTokenError::Misconfigured(e.to_string()))?
        {
            // Eine andere Instanz (bzw. Anfrage) erneuert gerade: auf den neuen Stand warten.
            let started = Instant::now();
            while started.elapsed()
                < Duration::from_millis(u64::try_from(LEASE_MS).unwrap_or(30_000))
            {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let Some((r, s)) = self
                    .store
                    .load_mcp_user_token_by_id(keyring, row.id)
                    .await
                    .map_err(|e| UserTokenError::Misconfigured(e.to_string()))?
                else {
                    return Err(UserTokenError::NotConnected);
                };
                if r.version != row.version {
                    if let Some(e) = Self::status_error(r.status) {
                        return Err(e);
                    }
                    let exp = r.access_expires_at.map_or(i64::MAX, |e| e - skew);
                    return Ok((s.access(), exp));
                }
            }
            return Err(UserTokenError::Unavailable(
                "Erneuerung durch eine andere Instanz dauert zu lange".into(),
            ));
        }
        if !self.limiter.try_acquire() {
            let _ = self
                .store
                .record_mcp_user_token_failure(row.id, &self.owner, "token_rate_limited", now)
                .await;
            return Err(UserTokenError::Unavailable(
                "mcp.auth.max_refresh_per_minute erreicht".into(),
            ));
        }
        let result = async {
            let ep = self
                .endpoints(a, &req.server_url, row.issuer.as_deref(), false)
                .await?;
            let client = self
                .client(a, row.server_id, &ep, &|r| req.secret(r), false)
                .await?;
            let uri = ep
                .token
                .parse()
                .map_err(|_| flow("auth_misconfigured", "token_endpoint ungültig"))?;
            let resource = a.resource.clone().unwrap_or_else(|| req.server_url.clone());
            ac::refresh(&self.http, &uri, &client, &refresh_token, Some(&resource))
                .await
                .map_err(|e| {
                    if e.outcome == TokenOutcome::InvalidGrant {
                        flow("invalid_grant", "Refresh-Token abgelehnt")
                    } else {
                        flow(
                            if e.outcome == TokenOutcome::Timeout {
                                "token_endpoint_timeout"
                            } else {
                                "token_endpoint_unavailable"
                            },
                            e.message().to_owned(),
                        )
                    }
                })
        }
        .await;
        match result {
            Ok(set) => {
                self.clear_backoff(row.id);
                let exp = set
                    .expires_in
                    .map(|d| now + i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2));
                let new = McpTokenSecret {
                    access_token: set.access_token.expose().to_owned(),
                    // Rotierende Refresh-Tokens: neues übernehmen, sonst das alte behalten.
                    refresh_token: set
                        .refresh_token
                        .as_ref()
                        .map(|t| t.expose().to_owned())
                        .or(Some(refresh_token)),
                    token_type: set.token_type.clone(),
                };
                let saved = self
                    .store
                    .save_refreshed_mcp_user_token(
                        keyring,
                        row,
                        &self.owner,
                        &new,
                        exp,
                        set.scope.as_deref(),
                        now_ms(),
                    )
                    .await
                    .map_err(|e| UserTokenError::Misconfigured(e.to_string()))?;
                if !saved {
                    tracing::warn!(server = %req.server, "MCP-Verbindung: Lease verloren, Ergebnis verworfen");
                }
                Ok((set.access_token, exp.map_or(i64::MAX, |e| e - skew)))
            }
            Err(f) if f.code == "invalid_grant" => {
                self.mark(row, McpConnectionStatus::Expired, "invalid_grant")
                    .await;
                Err(UserTokenError::Expired)
            }
            Err(f) => {
                tracing::warn!(server = %req.server, code = f.code, error = %f.message, "MCP-Verbindung: Refresh fehlgeschlagen");
                self.fail_backoff(row.id);
                let _ = self
                    .store
                    .record_mcp_user_token_failure(row.id, &self.owner, f.code, now_ms())
                    .await;
                Err(UserTokenError::Unavailable(format!(
                    "Erneuerung fehlgeschlagen ({})",
                    f.code
                )))
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Verbinden, Trennen
    // -----------------------------------------------------------------------------------------

    fn server(&self, snap: &Snapshot, name: &str) -> Option<Arc<McpServerCtx>> {
        snap.mcp_servers.get(name).cloned()
    }

    fn user_id(snap: &Snapshot, user: &str) -> Option<Id> {
        snap.users
            .iter()
            .find(|u| u.metadata.name == user)
            .map(|u| u.id)
    }

    fn secret_of(snap: &Snapshot, r: &aigw_core::resource::McpSecretRef) -> Option<SecretString> {
        snap.secret_data
            .get(&r.name)
            .and_then(|d| d.get(r.field()))
            .cloned()
    }

    /// Startet den Verbinden-Flow: liefert die Authorize-URL und den `state` (für das Cookie).
    async fn start(
        &self,
        user: &str,
        server: &str,
        profile: &str,
    ) -> Result<(String, String), FlowError> {
        let keyring = self
            .keyring
            .as_deref()
            .ok_or_else(|| flow("auth_misconfigured", "kein Master-Key"))?;
        let redirect = self
            .redirect_uri()
            .ok_or_else(|| flow("auth_misconfigured", "mcp.auth.public_base_url fehlt"))?;
        let snap = self.snapshot.load();
        let ctx = self
            .server(&snap, server)
            .ok_or_else(|| flow("unknown_server", format!("MCP-Server {server:?} unbekannt")))?;
        let Some(McpAuth::OAuth2User(a)) = ctx.server.spec.profile(profile) else {
            return Err(flow(
                "unknown_profile",
                format!("Server {server:?} hat kein oauth2-user-Profil {profile:?}"),
            ));
        };
        let user_id = Self::user_id(&snap, user)
            .ok_or_else(|| flow("unknown_user", format!("Nutzer {user:?} unbekannt")))?;
        let ep = self.endpoints(a, &ctx.server.spec.url, None, true).await?;
        let authorize = ep
            .authorize
            .clone()
            .ok_or_else(|| flow("discovery_failed", "authorization_endpoint fehlt"))?;
        let client = self
            .client(a, ctx.server.id, &ep, &|r| Self::secret_of(&snap, r), true)
            .await?;
        let mut scopes: Vec<String> = if !a.scopes.is_empty() {
            a.scopes.clone()
        } else if let Some(s) = &ep.challenge_scope {
            s.split_whitespace().map(str::to_owned).collect()
        } else {
            ep.prm_scopes.clone()
        };
        if a.uses_refresh()
            && ep.as_scopes.iter().any(|s| s == "offline_access")
            && !scopes.iter().any(|s| s == "offline_access")
        {
            scopes.push("offline_access".into());
        }
        let pkce = ac::Pkce::generate().map_err(|e| flow("internal", e.message().to_owned()))?;
        let state = ac::random_token().map_err(|e| flow("internal", e.message().to_owned()))?;
        let resource = a
            .resource
            .clone()
            .unwrap_or_else(|| ctx.server.spec.url.clone());
        let url = ac::authorize_url(&ac::AuthorizeRequest {
            endpoint: &authorize,
            client_id: &client.client_id,
            redirect_uri: &redirect,
            scopes: &scopes,
            state: &state,
            code_challenge: &pkce.challenge,
            resource: Some(&resource),
        })
        .map_err(|e| flow("discovery_failed", e.message().to_owned()))?;
        let now = now_ms();
        self.store
            .put_mcp_oauth_state(
                keyring,
                &sha256_hex(&state),
                &McpOAuthState {
                    user_id,
                    server_id: ctx.server.id,
                    profile: profile.to_owned(),
                    issuer: ep.issuer.clone(),
                    client_id: client.client_id.clone(),
                    config_hash: aigw_core::mcp_auth::connection_fingerprint(&McpAuth::OAuth2User(
                        a.clone(),
                    )),
                    verifier: pkce.verifier,
                    scopes: Some(scopes.join(" ")),
                    return_to: None,
                    created_at: now,
                    expires_at: now
                        + i64::try_from(self.settings.state_ttl.as_millis()).unwrap_or(600_000),
                },
            )
            .await
            .map_err(|e| flow("internal", e.to_string()))?;
        Ok((url, state))
    }

    /// Schließt den Verbinden-Flow ab (Callback): prüft Vorgang, Nutzer und `iss`, tauscht den
    /// Code und speichert die Tokens.
    async fn finish(
        &self,
        session_user: &str,
        state: &str,
        code: &str,
        iss: Option<&str>,
    ) -> Result<McpUserTokenRow, FlowError> {
        let keyring = self
            .keyring
            .as_deref()
            .ok_or_else(|| flow("auth_misconfigured", "kein Master-Key"))?;
        let st = self
            .store
            .take_mcp_oauth_state(keyring, &sha256_hex(state), now_ms())
            .await
            .map_err(|e| flow("internal", e.to_string()))?
            .ok_or_else(|| flow("state", "unbekannter, abgelaufener oder verbrauchter state"))?;
        let snap = self.snapshot.load();
        // Gegen Phishing/Account-Mix-up: Der Browser muss als derselbe Nutzer angemeldet sein,
        // der den Vorgang gestartet hat.
        if Self::user_id(&snap, session_user) != Some(st.user_id) {
            return Err(flow(
                "user_mismatch",
                "Der Vorgang gehört zu einem anderen Nutzer",
            ));
        }
        let ctx = snap
            .mcp_servers
            .values()
            .find(|c| c.server.id == st.server_id)
            .cloned()
            .ok_or_else(|| flow("unknown_server", "Server nicht mehr vorhanden"))?;
        let Some(auth @ McpAuth::OAuth2User(a)) = ctx.server.spec.profile(&st.profile) else {
            return Err(flow("unknown_profile", "Profil nicht mehr vorhanden"));
        };
        if aigw_core::mcp_auth::connection_fingerprint(auth) != st.config_hash {
            return Err(flow(
                "profile_changed",
                "Profil wurde während des Verbindens geändert",
            ));
        }
        let ep = self
            .endpoints(a, &ctx.server.spec.url, Some(&st.issuer), false)
            .await?;
        // RFC 9207: `iss` muss zum Issuer des Vorgangs passen; Pflicht, wenn der Server ihn
        // ankündigt.
        match iss {
            Some(i) if i != st.issuer => {
                return Err(flow(
                    "iss_mismatch",
                    "iss passt nicht zum Authorization Server",
                ));
            }
            None if ep.iss_supported => {
                return Err(flow("iss_missing", "iss fehlt in der Antwort (RFC 9207)"));
            }
            _ => {}
        }
        let client = self
            .client(a, ctx.server.id, &ep, &|r| Self::secret_of(&snap, r), false)
            .await?;
        if client.client_id != st.client_id {
            return Err(flow(
                "profile_changed",
                "Client wurde während des Verbindens geändert",
            ));
        }
        let redirect = self
            .redirect_uri()
            .ok_or_else(|| flow("auth_misconfigured", "mcp.auth.public_base_url fehlt"))?;
        let uri = ep
            .token
            .parse()
            .map_err(|_| flow("auth_misconfigured", "token_endpoint ungültig"))?;
        let resource = a
            .resource
            .clone()
            .unwrap_or_else(|| ctx.server.spec.url.clone());
        let set = ac::exchange_code(
            &self.http,
            &uri,
            &client,
            code,
            st.verifier.expose(),
            &redirect,
            Some(&resource),
        )
        .await
        .map_err(|e| {
            flow(
                "token",
                format!("Code-Tausch abgelehnt ({})", e.outcome.as_str()),
            )
        })?;
        let now = now_ms();
        let row = self
            .store
            .put_mcp_user_token(
                keyring,
                &NewMcpUserToken {
                    user_id: st.user_id,
                    server_id: ctx.server.id,
                    profile: st.profile.clone(),
                    method: "oauth2-user".into(),
                    issuer: (!st.issuer.is_empty()).then(|| st.issuer.clone()),
                    client_id: Some(client.client_id.clone()),
                    scopes: set.scope.clone().or_else(|| st.scopes.clone()),
                    config_hash: st.config_hash.clone(),
                    access_expires_at: set
                        .expires_in
                        .map(|d| now + i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2)),
                    secret: McpTokenSecret {
                        access_token: set.access_token.expose().to_owned(),
                        refresh_token: set.refresh_token.as_ref().map(|t| t.expose().to_owned()),
                        token_type: set.token_type.clone(),
                    },
                },
                now,
            )
            .await
            .map_err(|e| flow("internal", e.to_string()))?;
        self.clear_backoff(row.id);
        self.audit(
            &format!("user:{session_user}"),
            "connect",
            &row,
            serde_json::json!({"issuer": row.issuer, "scopes": row.scopes}),
        )
        .await;
        Ok(row)
    }

    /// Widerruf beim Authorization Server (RFC 7009, best effort): Refresh-Token, sonst
    /// Access-Token.
    async fn revoke_remote(&self, row: &McpUserTokenRow, secret: &McpTokenSecret) {
        if row.method != "oauth2-user" {
            return;
        }
        let snap = self.snapshot.load();
        let Some(ctx) = self.server(&snap, &row.server) else {
            return;
        };
        let Some(McpAuth::OAuth2User(a)) = ctx.server.spec.profile(&row.profile) else {
            return;
        };
        let res = async {
            let ep = self
                .endpoints(a, &ctx.server.spec.url, row.issuer.as_deref(), false)
                .await?;
            let Some(rev) = ep.revocation.clone() else {
                return Ok(());
            };
            self.check("revocation_endpoint", &rev)?;
            let client = self
                .client(a, ctx.server.id, &ep, &|r| Self::secret_of(&snap, r), false)
                .await?;
            let uri = rev
                .parse()
                .map_err(|_| flow("auth_misconfigured", "revocation_endpoint ungültig"))?;
            let (token, hint) = match &secret.refresh_token {
                Some(r) => (r.as_str(), "refresh_token"),
                None => (secret.access_token.as_str(), "access_token"),
            };
            ac::revoke(&self.http, &uri, &client, token, hint)
                .await
                .map_err(|e| flow("revoke_failed", e.message().to_owned()))
        }
        .await;
        if let Err(e) = res {
            // Nur protokolliert (§8.3) – das Trennen gilt trotzdem.
            tracing::warn!(server = %row.server, code = e.code, "MCP-Verbindung: Widerruf beim Authorization Server fehlgeschlagen");
        }
    }
}

impl UserTokenProvider for McpConnections {
    fn access_token<'a>(
        &'a self,
        req: &'a UserTokenRequest,
    ) -> aigw_mcp::user_tokens::BoxFuture<'a, Result<UserAccess, UserTokenError>> {
        Box::pin(self.access(req))
    }

    fn invalidate<'a>(
        &'a self,
        req: &'a UserTokenRequest,
        generation: u64,
    ) -> aigw_mcp::user_tokens::BoxFuture<'a, bool> {
        Box::pin(async move {
            let key = (req.user.clone(), req.server.clone(), req.profile.clone());
            let entry = {
                let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                match c.get(&key) {
                    Some(e) if e.generation == generation => c.remove(&key),
                    _ => None,
                }
            };
            if !matches!(&*req.auth, McpAuth::OAuth2User(_)) {
                return false;
            }
            if let Some(e) = entry {
                self.forced
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(e.row_id);
            }
            true
        })
    }

    fn reject<'a>(
        &'a self,
        req: &'a UserTokenRequest,
        reason: &'a str,
    ) -> aigw_mcp::user_tokens::BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(keyring) = self.keyring.as_deref() else {
                return;
            };
            if let Ok(Some((row, _))) = self
                .store
                .load_mcp_user_token(keyring, &req.user, &req.server, &req.profile)
                .await
            {
                self.mark(&row, McpConnectionStatus::NeedsConsent, reason)
                    .await;
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// API-Typen
// ---------------------------------------------------------------------------------------------

/// Zustand einer Verbindung aus Sicht des Nutzers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpUserConnectionState {
    /// Verbunden.
    Connected,
    /// Abgelaufen (neu verbinden).
    Expired,
    /// Von einem Admin widerrufen.
    Revoked,
    /// Neue Zustimmung nötig.
    NeedsConsent,
    /// Noch nicht verbunden.
    NotConnected,
}

impl From<McpConnectionStatus> for McpUserConnectionState {
    fn from(s: McpConnectionStatus) -> Self {
        match s {
            McpConnectionStatus::Connected => Self::Connected,
            McpConnectionStatus::Expired => Self::Expired,
            McpConnectionStatus::Revoked => Self::Revoked,
            McpConnectionStatus::NeedsConsent => Self::NeedsConsent,
        }
    }
}

/// Eigene Verbindung (bzw. möglicher Server) – ohne Tokens.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyMcpConnection {
    /// MCP-Server.
    pub server: String,
    /// Profil (`default` = `spec.auth`).
    pub profile: String,
    /// Verfahren (`oauth2-user`, `user-token`).
    pub method: String,
    /// Zustand.
    pub status: McpUserConnectionState,
    /// Verbinden-Link (Browser).
    pub connect_url: String,
    /// Hinweis des Profils (`user-token`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// Issuer des Authorization Servers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Erteilte Scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
    /// Ablauf des Access-Tokens (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<String>,
    /// Verbunden seit (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<String>,
    /// Zuletzt genutzt (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

/// Liste der eigenen Verbindungen.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyMcpConnectionList {
    /// Angemeldeter Nutzer.
    pub user: String,
    /// Verbindungen und verbindbare Server.
    pub items: Vec<MyMcpConnection>,
}

/// Verbindung aus Sicht eines Admins (Metadaten, nie Tokens).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpUserConnection {
    /// ID.
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Nutzer.
    pub user: String,
    /// MCP-Server.
    pub server: String,
    /// Profil.
    pub profile: String,
    /// Verfahren.
    pub method: String,
    /// Zustand.
    pub status: McpUserConnectionState,
    /// Issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
    /// Refresh-Token vorhanden.
    pub refreshable: bool,
    /// Aufeinanderfolgende Fehlschläge der Erneuerung.
    pub failures: i64,
    /// Letzter Fehler (Code).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Ablauf des Access-Tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<String>,
    /// Angelegt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Zuletzt geändert (z. B. Refresh).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Zuletzt genutzt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

impl From<McpUserTokenRow> for McpUserConnection {
    fn from(r: McpUserTokenRow) -> Self {
        Self {
            id: r.id,
            user: r.user,
            server: r.server,
            profile: r.profile,
            method: r.method,
            status: r.status.into(),
            issuer: r.issuer,
            scopes: r.scopes,
            refreshable: r.has_refresh,
            failures: r.failures,
            last_error: r.last_error,
            access_expires_at: rfc3339(r.access_expires_at),
            created_at: rfc3339(Some(r.created_at)),
            updated_at: rfc3339(Some(r.updated_at)),
            last_used_at: rfc3339(r.last_used_at),
        }
    }
}

/// Liste der Verbindungen (Admin).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpUserConnectionList {
    /// Verbindungen.
    pub items: Vec<McpUserConnection>,
}

/// Eigenes Token hinterlegen (`user-token`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserTokenInput {
    /// Token (nur schreibbar).
    #[schema(value_type = String, format = Password)]
    pub token: String,
}

/// Profil-Parameter.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ProfileQuery {
    /// Profil (Standard `default`).
    profile: Option<String>,
}

/// Filter der Admin-Liste.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ConnectionsQuery {
    /// Server.
    server: Option<String>,
    /// Nutzer.
    user: Option<String>,
    /// Zustand (`connected`, `expired`, `revoked`, `needs-consent`).
    status: Option<String>,
}

/// Parameter des OAuth-Callbacks.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct CallbackQuery {
    /// Autorisierungscode.
    code: Option<String>,
    /// `state`.
    state: Option<String>,
    /// Issuer (RFC 9207).
    iss: Option<String>,
    /// Fehlercode des Authorization Servers.
    error: Option<String>,
}

/// Ergebnis der Discovery-Vorschau.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpDiscoveryPreview {
    /// Issuer des Authorization Servers.
    pub issuer: String,
    /// Authorization-Endpunkt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// Token-Endpunkt.
    pub token_endpoint: String,
    /// Revocation-Endpunkt (RFC 7009).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// Registrierungs-Endpunkt (RFC 7591).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// PKCE S256 angeboten.
    pub pkce_s256: bool,
    /// Client ID Metadata Documents unterstützt.
    pub cimd_supported: bool,
    /// `iss` in der Antwort (RFC 9207).
    pub iss_parameter_supported: bool,
    /// Scopes aus der Challenge des Servers bzw. `scopes_supported` (RFC 9728).
    pub scopes: Vec<String>,
    /// Vorschlag für `authorizationServer` (Configuration as Code: Ergebnis festschreiben).
    pub suggested_authorization_server: serde_json::Value,
}

/// Parameter der Discovery-Vorschau.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpDiscoverInput {
    /// Issuer (optional, muss in `authorization_servers` stehen).
    #[serde(default)]
    pub issuer: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------------------------

type St = State<AdminState>;

fn service(st: &AdminState) -> Result<&Arc<McpConnections>, Problem> {
    st.mcp_connections
        .as_ref()
        .ok_or_else(|| Problem::not_found("Verbindungen je Nutzer sind nicht verfügbar"))
}

/// Nutzer des Principals (nur Browser-Session eines Nutzers; Admin-Keys und Bootstrap-Token
/// verwalten keine eigenen Verbindungen).
fn session_user(p: &Principal) -> Result<String, Problem> {
    match (p.method, p.subject.strip_prefix("user:")) {
        (AuthMethod::Session, Some(u)) => Ok(u.to_owned()),
        _ => Err(Problem::forbidden(
            "Eigene Verbindungen gibt es nur für angemeldete Nutzer (Browser-Session)",
        )),
    }
}

fn redirect(location: &str) -> Response {
    let mut res = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

fn ui_result(key: &str, value: &str, server: &str) -> Response {
    redirect(&format!(
        "/admin/connections?{key}={}&server={}",
        aigw_oauth::codec::uri_encode(value, false),
        aigw_oauth::codec::uri_encode(server, false)
    ))
}

fn stored_profiles(spec: &McpServerSpec) -> Vec<(String, &McpAuth)> {
    spec.profile_names()
        .filter_map(|n| {
            let a = spec.profile(n)?;
            a.is_stored_connection().then(|| (n.to_owned(), a))
        })
        .collect()
}

/// Browser-Einstieg „Verbinden“ (§7.1): Session nötig (sonst Login und zurück), dann
/// Weiterleitung zum Authorization Server (`oauth2-user`) bzw. zur Eingabeseite (`user-token`).
#[utoipa::path(
    get, path = "/admin/connect/{server}", tag = "mcp-connections",
    params(("server" = String, Path, description = "MCP-Server"), ProfileQuery),
    responses(
        (status = 303, description = "Weiter zum Login, zum Authorization Server (setzt das Cookie `__Host-aigw-mcp-connect`) bzw. zur Seite „Meine Verbindungen“"),
        (status = 403, description = "Keine Browser-Session eines Nutzers", body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub(crate) async fn connect(
    State(st): St,
    Path(server): Path<String>,
    headers: HeaderMap,
    q: Result<Query<ProfileQuery>, QueryRejection>,
) -> Result<Response, Problem> {
    let Query(q) = q?;
    let profile = q.profile.unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let svc = service(&st)?;
    let Some(p) = st.auth.authenticate(&headers).await else {
        if st.login.is_some() {
            let back = format!(
                "/admin/connect/{}?profile={}",
                aigw_oauth::codec::uri_encode(&server, false),
                aigw_oauth::codec::uri_encode(&profile, false)
            );
            return Ok(redirect(&format!(
                "/admin/auth/login?returnTo={}",
                aigw_oauth::codec::uri_encode(&back, false)
            )));
        }
        return Err(Problem::unauthorized());
    };
    let user = session_user(&p)?;
    let snap = svc.snapshot.load();
    let method = snap
        .mcp_servers
        .get(&server)
        .and_then(|c| c.server.spec.profile(&profile).map(McpAuth::method));
    match method {
        Some("user-token") => Ok(ui_result("token", &profile, &server)),
        Some("oauth2-user") => match svc.start(&user, &server, &profile).await {
            Ok((url, state)) => {
                let mut res = redirect(&url);
                let cookie = format!(
                    "{CONNECT_COOKIE}={state}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
                    svc.settings.state_ttl.as_secs()
                );
                if let Ok(v) = HeaderValue::from_str(&cookie) {
                    res.headers_mut().insert(header::SET_COOKIE, v);
                }
                Ok(res)
            }
            Err(e) => {
                tracing::warn!(server = %server, code = e.code, error = %e.message, "MCP-Verbinden: Start fehlgeschlagen");
                Ok(ui_result("connect_error", e.code, &server))
            }
        },
        _ => Ok(ui_result("connect_error", "unknown_profile", &server)),
    }
}

/// OAuth-Callback des Verbinden-Flows (§7.1).
#[utoipa::path(
    get, path = "/admin/auth/mcp/callback", tag = "mcp-connections", params(CallbackQuery),
    responses(
        (status = 303, description = "Verbunden (weiter zu `/admin/connections?connected=<server>`) bzw. Fehler (`?connect_error=<code>`)"),
    ),
)]
pub(crate) async fn callback(
    State(st): St,
    headers: HeaderMap,
    q: Result<Query<CallbackQuery>, QueryRejection>,
) -> Result<Response, Problem> {
    let Query(q) = q?;
    let svc = service(&st)?;
    let clear = format!("{CONNECT_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
    let finish = |mut res: Response| {
        if let Ok(v) = HeaderValue::from_str(&clear) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
        res
    };
    let fail = |code: &str| finish(ui_result("connect_error", code, ""));
    let Some(state) = q.state.filter(|s| !s.is_empty() && s.len() <= 128) else {
        return Ok(fail("state"));
    };
    // Login-CSRF: state muss zum Cookie dieses Browsers passen.
    match crate::session::cookie(&headers, CONNECT_COOKIE) {
        Some(c) if crate::auth::secure_eq(c, &state) => {}
        _ => return Ok(fail("state")),
    }
    let Some(p) = st.auth.authenticate(&headers).await else {
        return Ok(fail("session"));
    };
    let Ok(user) = session_user(&p) else {
        return Ok(fail("session"));
    };
    if let Some(e) = q.error {
        // Fehler des Authorization Servers (z. B. access_denied): Vorgang verwerfen.
        if let Some(k) = svc.keyring.as_deref() {
            let _ = svc
                .store
                .take_mcp_oauth_state(k, &sha256_hex(&state), now_ms())
                .await;
        }
        let code: String = e
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == '_')
            .take(64)
            .collect();
        tracing::info!(user = %user, code = %code, "MCP-Verbinden: vom Authorization Server abgelehnt");
        return Ok(fail(if code == "access_denied" {
            "access_denied"
        } else {
            "as_error"
        }));
    }
    let Some(code) = q.code.filter(|c| !c.is_empty() && c.len() <= 4096) else {
        return Ok(fail("state"));
    };
    match svc.finish(&user, &state, &code, q.iss.as_deref()).await {
        Ok(row) => Ok(finish(ui_result("connected", &row.profile, &row.server))),
        Err(e) => {
            tracing::warn!(user = %user, code = e.code, error = %e.message, "MCP-Verbinden: Abschluss fehlgeschlagen");
            Ok(fail(e.code))
        }
    }
}

/// Eigene Verbindungen und verbindbare Server (Recht `self`).
#[utoipa::path(
    get, path = "/admin/api/v1/me/mcp-connections", tag = "mcp-connections",
    responses(
        (status = 200, description = "Eigene Verbindungen (ohne Tokens)", body = MyMcpConnectionList),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Browser-Session eines Nutzers", body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub(crate) async fn my_connections(
    State(st): St,
    Extension(p): Extension<Principal>,
) -> Result<Response, Problem> {
    let svc = service(&st)?;
    let user = session_user(&p)?;
    let rows = st
        .store
        .list_mcp_user_tokens(&McpUserTokenQuery {
            user: Some(user.clone()),
            ..McpUserTokenQuery::default()
        })
        .await?;
    let snap = svc.snapshot.load();
    // Freigaben der eigenen Keys (§13: Server, die für mindestens einen eigenen Key freigegeben
    // sind).
    let accesses: Vec<aigw_mcp::Access> = snap
        .keys
        .values()
        .filter(|k| k.key.spec.user.as_deref() == Some(user.as_str()))
        .map(|k| {
            aigw_mcp::Access::evaluate(
                snap.mcp_grants.iter().map(AsRef::as_ref),
                &aigw_mcp::Caller::of(k),
            )
        })
        .collect();
    let mut items = Vec::new();
    let mut servers: Vec<&Arc<McpServerCtx>> = snap.mcp_servers.values().collect();
    servers.sort_by(|a, b| a.server.metadata.name.cmp(&b.server.metadata.name));
    for ctx in servers {
        let name = &ctx.server.metadata.name;
        let granted = accesses.iter().any(|a| a.server_allowed(name));
        for (profile, auth) in stored_profiles(&ctx.server.spec) {
            let row = rows
                .iter()
                .find(|r| r.server == *name && r.profile == profile);
            if row.is_none() && !granted {
                continue;
            }
            let help = match auth {
                McpAuth::UserToken(u) => u.help.clone(),
                _ => None,
            };
            items.push(MyMcpConnection {
                server: name.clone(),
                method: auth.method().to_owned(),
                status: row.map_or(McpUserConnectionState::NotConnected, |r| r.status.into()),
                connect_url: svc.connect_url(name, &profile),
                help,
                issuer: row.and_then(|r| r.issuer.clone()),
                scopes: row.and_then(|r| r.scopes.clone()),
                access_expires_at: row.and_then(|r| rfc3339(r.access_expires_at)),
                connected_at: row.and_then(|r| rfc3339(Some(r.created_at))),
                last_used_at: row.and_then(|r| rfc3339(r.last_used_at)),
                profile,
            });
        }
    }
    // Verbindungen zu Profilen, die es nicht mehr gibt, bleiben sichtbar (trennbar).
    for r in &rows {
        if !items
            .iter()
            .any(|i| i.server == r.server && i.profile == r.profile)
        {
            items.push(MyMcpConnection {
                server: r.server.clone(),
                profile: r.profile.clone(),
                method: r.method.clone(),
                status: McpUserConnectionState::NeedsConsent,
                connect_url: svc.connect_url(&r.server, &r.profile),
                help: None,
                issuer: r.issuer.clone(),
                scopes: r.scopes.clone(),
                access_expires_at: rfc3339(r.access_expires_at),
                connected_at: rfc3339(Some(r.created_at)),
                last_used_at: rfc3339(r.last_used_at),
            });
        }
    }
    let mut res = Json(MyMcpConnectionList { user, items }).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Eigenes Token hinterlegen (`user-token`; nur schreibbar, Admins können es nicht setzen).
#[utoipa::path(
    put, path = "/admin/api/v1/me/mcp-connections/{server}/token", tag = "mcp-connections",
    params(("server" = String, Path, description = "MCP-Server"), ProfileQuery),
    request_body = UserTokenInput,
    responses(
        (status = 204, description = "Gespeichert"),
        (status = 403, description = "Keine Browser-Session eines Nutzers", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Server oder user-token-Profil unbekannt", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Token leer oder zu lang", body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub(crate) async fn put_my_token(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(server): Path<String>,
    q: Result<Query<ProfileQuery>, QueryRejection>,
    Json(body): Json<UserTokenInput>,
) -> Result<Response, Problem> {
    let Query(q) = q?;
    let profile = q.profile.unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let svc = service(&st)?;
    let user = session_user(&p)?;
    let keyring = svc.keyring.as_deref().ok_or_else(|| {
        Problem::conflict("Kein Master-Key – Tokens können nicht gespeichert werden")
    })?;
    let token = body.token.trim();
    if token.is_empty() || token.len() > MAX_USER_TOKEN || token.chars().any(char::is_control) {
        return Err(Problem::invalid(format!(
            "token: 1–{MAX_USER_TOKEN} Zeichen ohne Steuerzeichen"
        )));
    }
    let snap = svc.snapshot.load();
    let ctx = snap
        .mcp_servers
        .get(&server)
        .ok_or_else(|| Problem::not_found(format!("MCP-Server {server:?} nicht gefunden")))?;
    let Some(auth @ McpAuth::UserToken(u)) = ctx.server.spec.profile(&profile) else {
        return Err(Problem::not_found(format!(
            "Server {server:?} hat kein user-token-Profil {profile:?}"
        )));
    };
    let user_id = McpConnections::user_id(&snap, &user)
        .ok_or_else(|| Problem::forbidden("Nutzer unbekannt"))?;
    let now = now_ms();
    let row = st
        .store
        .put_mcp_user_token(
            keyring,
            &NewMcpUserToken {
                user_id,
                server_id: ctx.server.id,
                profile: profile.clone(),
                method: "user-token".into(),
                issuer: None,
                client_id: None,
                scopes: None,
                config_hash: aigw_core::mcp_auth::connection_fingerprint(auth),
                access_expires_at: u.expires_days.map(|d| now + i64::from(d) * 86_400_000),
                secret: McpTokenSecret {
                    access_token: token.to_owned(),
                    refresh_token: None,
                    token_type: None,
                },
            },
            now,
        )
        .await?;
    svc.audit(&p.subject, "token-set", &row, serde_json::json!({}))
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Eigene Verbindung trennen (Widerruf beim Authorization Server nach RFC 7009, dann löschen).
#[utoipa::path(
    delete, path = "/admin/api/v1/me/mcp-connections/{server}", tag = "mcp-connections",
    params(("server" = String, Path, description = "MCP-Server"), ProfileQuery),
    responses(
        (status = 204, description = "Getrennt"),
        (status = 403, description = "Keine Browser-Session eines Nutzers", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Keine Verbindung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub(crate) async fn delete_my_connection(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(server): Path<String>,
    q: Result<Query<ProfileQuery>, QueryRejection>,
) -> Result<Response, Problem> {
    let Query(q) = q?;
    let profile = q.profile.unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let svc = service(&st)?;
    let user = session_user(&p)?;
    let keyring = svc
        .keyring
        .as_deref()
        .ok_or_else(|| Problem::conflict("Kein Master-Key"))?;
    let (row, secret) = st
        .store
        .load_mcp_user_token(keyring, &user, &server, &profile)
        .await?
        .ok_or_else(|| Problem::not_found("Keine Verbindung zu diesem Server/Profil"))?;
    svc.revoke_remote(&row, &secret).await;
    st.store.delete_mcp_user_token(row.id).await?;
    svc.forget(row.id);
    svc.audit(&p.subject, "disconnect", &row, serde_json::json!({}))
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Alle Verbindungen (Metadaten; globaler `admin`, `auditor`).
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-connections", tag = "mcp-connections", params(ConnectionsQuery),
    responses(
        (status = 200, description = "Verbindungen (ohne Tokens)", body = McpUserConnectionList),
        (status = 400, description = "Ungültiger Filter", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Nur globaler admin bzw. auditor", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn list_connections(
    State(st): St,
    Extension(p): Extension<Principal>,
    q: Result<Query<ConnectionsQuery>, QueryRejection>,
) -> Result<Response, Problem> {
    let Query(q) = q?;
    p.require_on(Permission::ReadPayload, &Target::Global)?;
    let status = match q.status.as_deref() {
        None => None,
        Some(s) => Some(McpConnectionStatus::parse(s).ok_or_else(|| {
            Problem::bad_request("status: connected, expired, revoked, needs-consent")
        })?),
    };
    let rows = st
        .store
        .list_mcp_user_tokens(&McpUserTokenQuery {
            user: q.user,
            server: q.server,
            status,
        })
        .await?;
    let mut res = Json(McpUserConnectionList {
        items: rows.into_iter().map(Into::into).collect(),
    })
    .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Verbindung eines Nutzers widerrufen (globaler `admin`; Zustand `revoked`, Widerruf beim
/// Authorization Server). Admins können Verbindungen nie anlegen oder Tokens setzen.
#[utoipa::path(
    delete, path = "/admin/api/v1/mcp-connections/{id}", tag = "mcp-connections",
    params(("id" = String, Path, description = "ID der Verbindung")),
    responses(
        (status = 204, description = "Widerrufen"),
        (status = 403, description = "Nur globaler admin", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unbekannt", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn revoke_connection(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Response, Problem> {
    p.require(Permission::Write)?;
    let svc = service(&st)?;
    let id: Id = id
        .parse()
        .map_err(|_| Problem::not_found("Verbindung nicht gefunden"))?;
    let keyring = svc
        .keyring
        .as_deref()
        .ok_or_else(|| Problem::conflict("Kein Master-Key"))?;
    let (row, secret) = st
        .store
        .load_mcp_user_token_by_id(keyring, id)
        .await?
        .ok_or_else(|| Problem::not_found("Verbindung nicht gefunden"))?;
    svc.revoke_remote(&row, &secret).await;
    st.store
        .set_mcp_user_token_status(
            row.id,
            McpConnectionStatus::Revoked,
            Some("admin_revoke"),
            now_ms(),
        )
        .await?;
    svc.forget(row.id);
    svc.audit(&p.subject, "admin-revoke", &row, serde_json::json!({}))
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Discovery-Vorschau (§5.4, §13): RFC 9728 am Server (Challenge, dann well-known), RFC 8414
/// bzw. OIDC am Authorization Server – ohne Speichern (globaler `admin`).
#[utoipa::path(
    post, path = "/admin/api/v1/mcp-servers/{name}/auth:discover", tag = "mcp-servers",
    params(("name" = String, Path, description = "Server")),
    request_body(content = McpDiscoverInput, description = "Optional: Issuer"),
    responses(
        (status = 200, description = "Ergebnis der Discovery", body = McpDiscoveryPreview),
        (status = 403, description = "Nur globaler admin", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Server unbekannt", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Discovery fehlgeschlagen (Code in detail)", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn discover(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    body: Option<Json<McpDiscoverInput>>,
) -> Result<Response, Problem> {
    p.require_on(Permission::Write, &Target::Catalog)?;
    let svc = service(&st)?;
    let input = body.map(|Json(b)| b).unwrap_or_default();
    let server = st.store.get::<McpServerSpec>(&name).await?;
    let probe = McpOAuthUserAuth {
        authorization_server: aigw_core::resource::McpAuthorizationServer {
            discovery: McpDiscovery::Mcp,
            issuer: input.issuer.clone(),
            ..Default::default()
        },
        ..McpOAuthUserAuth::default()
    };
    let ep = svc
        .endpoints(&probe, &server.spec.url, None, true)
        .await
        .map_err(|e| Problem::invalid(format!("{}: {}", e.code, e.message)))?;
    let meta = svc
        .as_metadata(&ep.issuer)
        .await
        .map_err(|e| Problem::invalid(format!("{}: {}", e.code, e.message)))?;
    let scopes = match &ep.challenge_scope {
        Some(s) => s.split_whitespace().map(str::to_owned).collect(),
        None => ep.prm_scopes.clone(),
    };
    let mut suggested = serde_json::json!({
        "discovery": "none",
        "issuer": ep.issuer,
        "tokenEndpoint": ep.token,
    });
    if let Some(a) = &ep.authorize {
        suggested["authorizationEndpoint"] = serde_json::Value::String(a.clone());
    }
    if let Some(r) = &ep.revocation {
        suggested["revocationEndpoint"] = serde_json::Value::String(r.clone());
    }
    Ok(Json(McpDiscoveryPreview {
        issuer: ep.issuer.clone(),
        authorization_endpoint: ep.authorize.clone(),
        token_endpoint: ep.token.clone(),
        revocation_endpoint: ep.revocation.clone(),
        registration_endpoint: ep.registration.clone(),
        pkce_s256: meta.supports_s256(),
        cimd_supported: meta.cimd_supported,
        iss_parameter_supported: meta.iss_parameter_supported,
        scopes,
        suggested_authorization_server: suggested,
    })
    .into_response())
}

/// Client-ID-Metadatendokument (CIMD) des Gateways – nur, wenn ein Profil
/// `registration: cimd` nutzt.
pub(crate) async fn cimd(State(st): St) -> Result<Response, Problem> {
    let svc = service(&st)?;
    let snap = svc.snapshot.load();
    let used = snap.mcp_servers.values().any(|c| {
        c.server.spec.profile_names().any(|n| {
            matches!(c.server.spec.profile(n), Some(McpAuth::OAuth2User(a))
                if a.client.registration == McpClientRegistration::Cimd)
        })
    });
    let (Some(id), Some(redirect)) = (svc.cimd_url(), svc.redirect_uri()) else {
        return Err(Problem::not_found("Kein Client-ID-Metadatendokument"));
    };
    if !used {
        return Err(Problem::not_found("Kein Client-ID-Metadatendokument"));
    }
    let mut res = Json(serde_json::json!({
        "client_id": id,
        "client_name": format!("{} (MCP-Gateway)", aigw_core::NAME),
        "client_uri": svc.public_base_url(),
        "redirect_uris": [redirect],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }))
    .into_response();
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(res)
}

/// Öffentliche Routen (Browser-Einstieg, Callback, CIMD).
pub(crate) fn public_router() -> Router<AdminState> {
    use axum::routing::get;
    Router::new()
        .route("/admin/connect/{server}", get(connect))
        .route(CALLBACK_PATH, get(callback))
        .route(CIMD_PATH, get(cimd))
}

/// Routen mit Anmeldung.
pub(crate) fn router() -> Router<AdminState> {
    use axum::routing::{delete, get, post, put};
    Router::new()
        .route("/admin/api/v1/me/mcp-connections", get(my_connections))
        .route(
            "/admin/api/v1/me/mcp-connections/{server}",
            delete(delete_my_connection),
        )
        .route(
            "/admin/api/v1/me/mcp-connections/{server}/token",
            put(put_my_token),
        )
        .route("/admin/api/v1/mcp-connections", get(list_connections))
        .route(
            "/admin/api/v1/mcp-connections/{id}",
            delete(revoke_connection),
        )
        .route(
            "/admin/api/v1/mcp-servers/{name}/auth:discover",
            post(discover),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_and_times() {
        assert_eq!(
            serde_json::to_value(McpUserConnectionState::NeedsConsent).unwrap(),
            "needs-consent"
        );
        assert_eq!(
            rfc3339(Some(1_767_225_600_000)).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(rfc3339(None), None);
        assert_eq!(sha256_hex("abc").len(), 64);
    }
}
