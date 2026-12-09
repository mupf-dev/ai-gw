// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Upstream-Anmeldung der MCP-Server (AIGW-154, `docs/konzept/20-mcp-upstream-anmeldung.md`
//! §5, §6, §10, Stufe 2).
//!
//! **Auflösung ([`resolve`], §6.2):** Bindungen des Servers in der Reihenfolge
//! `api-key:K > team:T > organization:O` – die erste gewinnt. Ohne Bindung gilt `spec.auth`
//! (Profil `default`), ersatzweise der Altweg `credential`/`secret` (= `static`), sonst ohne
//! Anmeldung. Zeigt eine Bindung auf ein fehlendes Profil oder fehlt ein Secret, wird der Aufruf
//! abgelehnt – **nie** still mit einer anderen Identität ausgeführt.
//!
//! **Laufzeit ([`UpstreamAuth`], K14):** Der Header wird **je Anfrage** berechnet. Tokens
//! (`oauth2-client-credentials`, `entra-managed-identity`) liegen in einer
//! [`aigw_oauth::TokenCell`] je Profil (geteilt von allen Verbindungen dieses Profils, begrenzt
//! durch `mcp.auth.token_cache_entries`) und werden vor Ablauf erneuert. Antwortet der Upstream
//! mit `401`, wird das Token genau einmal verworfen, neu geholt und die Anfrage wiederholt.
//!
//! **Sicherheit:** Eingehende Tokens erreichen nie einen Upstream – die Header kommen nur aus
//! dem Profil. Tokens der Gateway-Identität (Managed/Workload Identity) nur mit
//! `upstream.entra.ambient_identity` und nur für Scopes aus `mcp.auth.token_targets` (E47).
//! Token- und Discovery-Endpunkte laufen über denselben SSRF-geschützten Client wie die
//! Upstreams (`admin.allow_*_upstreams`, DNS-Filter, keine Weiterleitungen).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aigw_core::config::{McpAuthConfig, McpTokenTarget};
use aigw_core::mcp_auth::{ambient_scope, scope_allowed};
use aigw_core::resource::{
    DEFAULT_PROFILE, McpAuth, McpAuthScheme, McpClientAuthMethod, McpDiscovery, McpEntraCredential,
    McpIdentityKind, Scope, ScopeLevel, SecretString,
};
use aigw_core::snapshot::{KeyCtx, McpServerCtx, Snapshot};
use aigw_core::upstream::UpstreamPolicy;
use aigw_oauth::client_credentials::{ClientAuth, ClientCredentials};
use aigw_oauth::entra::{
    ClientCertificate, DEFAULT_AUTHORITY, EntraEnv, EntraFetcher, MiEndpoint, ambient_identity,
};
use aigw_oauth::jwt::JwtSigner;
use aigw_oauth::{RefreshLimiter, TokenCell, TokenError, TokenFetch, TokenOutcome, TokenRegistry};
use aigw_outbound::OutboundClient;
use http::{HeaderName, HeaderValue, Uri};

use crate::client::ClientError;
use crate::grants::Caller;

// ---------------------------------------------------------------------------------------------
// Auflösung
// ---------------------------------------------------------------------------------------------

/// Aufrufer für die Auflösung der Bindungen (Kopie aus dem Key-Kontext).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthCaller {
    /// API-Key (Name).
    pub api_key: String,
    /// Team des Keys.
    pub team: Option<String>,
    /// Organisation des Keys (mit Team die des Teams).
    pub organization: Option<String>,
}

impl AuthCaller {
    /// Aufrufer aus dem Key-Kontext des Snapshots.
    pub fn of(key: &KeyCtx) -> Self {
        let c = Caller::of(key);
        Self {
            api_key: c.api_key.to_owned(),
            team: c.team.map(str::to_owned),
            organization: c.organization.map(str::to_owned),
        }
    }

    /// Ziele in der Reihenfolge der Auflösung: `api-key`, `team`, `organization`.
    fn subjects(&self) -> Vec<Scope> {
        let mut out = vec![Scope {
            level: ScopeLevel::ApiKey,
            target: Some(self.api_key.clone()),
        }];
        if let Some(t) = &self.team {
            out.push(Scope {
                level: ScopeLevel::Team,
                target: Some(t.clone()),
            });
        }
        if let Some(o) = &self.organization {
            out.push(Scope {
                level: ScopeLevel::Organization,
                target: Some(o.clone()),
            });
        }
        out
    }
}

/// Herkunft der gewählten Anmeldung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOrigin {
    /// Bindung (Name, Ebene/Ziel).
    Binding {
        /// Name der Bindung.
        name: String,
        /// Ebene und Ziel.
        subject: Scope,
    },
    /// Standardprofil des Servers (`spec.auth`).
    ServerDefault,
    /// Altweg `spec.credential`/`spec.secret` (gelesen als `static`).
    Legacy,
    /// Ohne Anmeldung.
    None,
}

/// Ergebnis der Auflösung für (Server, Aufrufer).
#[derive(Clone)]
pub struct AuthChoice {
    /// Herkunft.
    pub origin: AuthOrigin,
    /// Profilname (`default`, benanntes Profil; `None` bei eigener Anmeldung einer Bindung,
    /// Altweg oder ohne Anmeldung).
    pub profile: Option<String>,
    /// Verfahren (`static`, `oauth2-client-credentials`, `entra-managed-identity`; Altweg
    /// `static`; ohne Anmeldung `none`).
    pub method: &'static str,
    /// Upstream-Identität (§10) innerhalb des Servers: Profilname, `@<bindung>` für eine
    /// eigene Anmeldung, `legacy` bzw. `none`.
    pub identity: String,
    /// Profil bzw. eigene Anmeldung.
    pub auth: Option<Arc<McpAuth>>,
    /// Werte der Secret-Verweise (Name, Feld) – nur im RAM.
    secrets: Arc<BTreeMap<(String, String), SecretString>>,
    /// Konfigurationsfehler (Profil fehlt): Aufruf wird abgelehnt.
    pub error: Option<String>,
}

impl fmt::Debug for AuthChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthChoice")
            .field("origin", &self.origin)
            .field("profile", &self.profile)
            .field("method", &self.method)
            .field("identity", &self.identity)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl AuthChoice {
    fn plain(origin: AuthOrigin, method: &'static str, identity: &str) -> Self {
        Self {
            origin,
            profile: None,
            method,
            identity: identity.to_owned(),
            auth: None,
            secrets: Arc::default(),
            error: None,
        }
    }

    /// Ohne Anmeldung (bzw. Altweg) – für Aufrufer ohne Key.
    fn for_server(ctx: &McpServerCtx, snap: &Snapshot) -> Self {
        let spec = &ctx.server.spec;
        if let Some(a) = &spec.auth {
            return Self::with_auth(
                snap,
                AuthOrigin::ServerDefault,
                Some(DEFAULT_PROFILE.to_owned()),
                DEFAULT_PROFILE.to_owned(),
                a.clone(),
            );
        }
        if spec.credential.is_some() || spec.secret.is_some() {
            return Self::plain(AuthOrigin::Legacy, "static", "legacy");
        }
        Self::plain(AuthOrigin::None, "none", "none")
    }

    fn with_auth(
        snap: &Snapshot,
        origin: AuthOrigin,
        profile: Option<String>,
        identity: String,
        auth: McpAuth,
    ) -> Self {
        let mut secrets = BTreeMap::new();
        for (_, r) in auth.secret_refs() {
            if let Some(v) = snap.secret_data.get(&r.name).and_then(|d| d.get(r.field())) {
                secrets.insert((r.name.clone(), r.field().to_owned()), v.clone());
            }
        }
        Self {
            origin,
            profile,
            method: auth.method(),
            identity,
            auth: Some(Arc::new(auth)),
            secrets: Arc::new(secrets),
            error: None,
        }
    }

    /// Name der Bindung (falls über eine Bindung gewählt).
    pub fn binding(&self) -> Option<&str> {
        match &self.origin {
            AuthOrigin::Binding { name, .. } => Some(name),
            _ => None,
        }
    }

    fn secret(&self, r: &aigw_core::resource::McpSecretRef) -> Result<SecretString, ClientError> {
        self.secrets
            .get(&(r.name.clone(), r.field().to_owned()))
            .cloned()
            .ok_or_else(|| ClientError::Auth {
                reason: "auth_misconfigured",
                message: format!(
                    "Anmeldung: Secret {:?} (Feld {:?}) fehlt",
                    r.name,
                    r.field()
                ),
            })
    }

    /// Fingerabdruck (Pool, Token-Cache): Profil, Verfahren und Geheimnisse (gehasht).
    fn fingerprint(&self) -> [u8; 32] {
        let auth = self
            .auth
            .as_ref()
            .and_then(|a| serde_json::to_string(a.as_ref()).ok())
            .unwrap_or_default();
        let mut parts: Vec<Vec<u8>> = vec![self.identity.as_bytes().to_vec(), auth.into_bytes()];
        for ((n, f), v) in self.secrets.iter() {
            parts.push(n.as_bytes().to_vec());
            parts.push(f.as_bytes().to_vec());
            parts.push(v.expose().as_bytes().to_vec());
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        aigw_oauth::entra::fingerprint(&refs)
    }
}

/// Wählt die Anmeldung für `ctx` und `caller` (§6.2, Stufe 2: ohne Ebene `agent`).
pub fn resolve(snap: &Snapshot, ctx: &McpServerCtx, caller: Option<&AuthCaller>) -> AuthChoice {
    let server = &ctx.server.metadata.name;
    if let Some(caller) = caller {
        for subject in caller.subjects() {
            let Some(b) = snap
                .mcp_credential_bindings
                .iter()
                .find(|b| b.spec.server == *server && b.spec.subject == subject)
            else {
                continue;
            };
            let origin = AuthOrigin::Binding {
                name: b.metadata.name.clone(),
                subject: subject.clone(),
            };
            if let Some(a) = &b.spec.auth {
                return AuthChoice::with_auth(
                    snap,
                    origin,
                    None,
                    format!("@{}", b.metadata.name),
                    a.clone(),
                );
            }
            let profile = b.spec.profile.clone().unwrap_or_default();
            return match ctx.server.spec.profile(&profile) {
                Some(a) => {
                    AuthChoice::with_auth(snap, origin, Some(profile.clone()), profile, a.clone())
                }
                None => {
                    let mut c = AuthChoice::plain(origin, "none", "invalid");
                    c.error = Some(format!(
                        "Bindung {:?}: Server {server:?} hat kein Profil {profile:?}",
                        b.metadata.name
                    ));
                    c
                }
            };
        }
    }
    AuthChoice::for_server(ctx, snap)
}

// ---------------------------------------------------------------------------------------------
// Laufzeit
// ---------------------------------------------------------------------------------------------

/// Metriken der Upstream-Anmeldung (§15; keine Nutzer- oder Agent-Labels).
#[derive(Debug, Default)]
pub struct AuthMetrics {
    requests: Mutex<HashMap<(String, &'static str, &'static str), u64>>,
    durations: Mutex<HashMap<&'static str, (f64, u64)>>,
    refreshes: Mutex<HashMap<(String, &'static str), u64>>,
}

impl AuthMetrics {
    fn request(&self, server: &str, method: &'static str, outcome: &'static str) {
        *self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((server.to_owned(), method, outcome))
            .or_default() += 1;
    }

    fn duration(&self, method: &'static str, d: Duration) {
        let mut m = self
            .durations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let e = m.entry(method).or_default();
        e.0 += d.as_secs_f64();
        e.1 += 1;
    }

    fn refresh(&self, server: &str, outcome: &'static str) {
        *self
            .refreshes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((server.to_owned(), outcome))
            .or_default() += 1;
    }

    /// Zählerstand `aigw_mcp_auth_token_requests_total` (Tests, Diagnose).
    pub fn token_requests(&self, server: &str, outcome: &str) -> u64 {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((s, _, o), _)| s == server && *o == outcome)
            .map(|(_, n)| *n)
            .sum()
    }

    /// Prometheus-Textformat.
    pub fn render_prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut req: Vec<_> = self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        req.sort();
        out.push_str(
            "# HELP aigw_mcp_auth_token_requests_total Token-Anforderungen der MCP-Upstream-Anmeldung.\n\
             # TYPE aigw_mcp_auth_token_requests_total counter\n",
        );
        for ((s, m, o), n) in req {
            let _ = writeln!(
                out,
                "aigw_mcp_auth_token_requests_total{{server=\"{}\",method=\"{m}\",outcome=\"{o}\"}} {n}",
                esc(&s)
            );
        }
        let mut dur: Vec<_> = self
            .durations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        dur.sort_by(|a, b| a.0.cmp(b.0));
        out.push_str(
            "# HELP aigw_mcp_auth_token_duration_seconds Dauer der Token-Abrufe.\n\
             # TYPE aigw_mcp_auth_token_duration_seconds summary\n",
        );
        for (m, (sum, n)) in dur {
            let _ = writeln!(
                out,
                "aigw_mcp_auth_token_duration_seconds_sum{{method=\"{m}\"}} {sum}\n\
                 aigw_mcp_auth_token_duration_seconds_count{{method=\"{m}\"}} {n}"
            );
        }
        let mut rf: Vec<_> = self
            .refreshes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        rf.sort();
        out.push_str(
            "# HELP aigw_mcp_auth_refresh_total Erneuerungen nach 401 des Upstreams.\n\
             # TYPE aigw_mcp_auth_refresh_total counter\n",
        );
        for ((s, o), n) in rf {
            let _ = writeln!(
                out,
                "aigw_mcp_auth_refresh_total{{server=\"{}\",outcome=\"{o}\"}} {n}",
                esc(&s)
            );
        }
    }
}

/// Laufzeit der Anmeldung eines Gateways: Konfiguration, Token-Cache, Abrufgrenze.
pub(crate) struct AuthRuntime {
    skew: Duration,
    discovery_ttl: Duration,
    targets: Arc<[McpTokenTarget]>,
    registry: TokenRegistry<[u8; 32]>,
    limiter: Arc<RefreshLimiter>,
    entra_env: Mutex<Option<EntraEnv>>,
    pub(crate) metrics: Arc<AuthMetrics>,
}

impl fmt::Debug for AuthRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRuntime")
            .field("skew", &self.skew)
            .field("tokens", &self.registry.len())
            .finish_non_exhaustive()
    }
}

/// Wert des Token-Headers.
enum Source {
    Static(SecretString),
    Token(Arc<TokenCell>),
}

/// Anmeldung einer Upstream-Verbindung: liefert den Header je Anfrage.
pub(crate) struct UpstreamAuth {
    server: String,
    method: &'static str,
    header: HeaderName,
    bearer: bool,
    source: Source,
    metrics: Arc<AuthMetrics>,
}

impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamAuth")
            .field("server", &self.server)
            .field("method", &self.method)
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

/// Header mit Generation des Tokens (für die Invalidierung nach `401`).
pub(crate) struct AuthHeader {
    pub(crate) name: HeaderName,
    pub(crate) value: HeaderValue,
    pub(crate) generation: Option<u64>,
}

fn token_client_error(e: &TokenError) -> ClientError {
    use aigw_core::ir::ErrorClass;
    let reason = match (e.outcome, e.error.class) {
        (TokenOutcome::Blocked, _) => "token_endpoint_blocked",
        (TokenOutcome::Timeout, _)
        | (_, ErrorClass::Connect | ErrorClass::ServerError | ErrorClass::Timeout) => {
            "token_endpoint_unavailable"
        }
        (_, ErrorClass::RateLimit) => "token_rate_limited",
        _ => "upstream_auth_failed",
    };
    ClientError::Auth {
        reason,
        message: format!("Upstream-Anmeldung fehlgeschlagen: {}", e.message()),
    }
}

impl UpstreamAuth {
    /// Header für die nächste Anfrage (Token aus dem Cache bzw. neu geholt).
    pub(crate) async fn header(&self) -> Result<AuthHeader, ClientError> {
        let (token, generation) = match &self.source {
            Source::Static(s) => (s.clone(), None),
            Source::Token(cell) => {
                let started = Instant::now();
                match cell.get().await {
                    Ok(lease) => {
                        if lease.cached {
                            self.metrics.request(&self.server, self.method, "cache_hit");
                        } else {
                            self.metrics.request(&self.server, self.method, "ok");
                            self.metrics.duration(self.method, started.elapsed());
                        }
                        (lease.token, Some(lease.generation))
                    }
                    Err(e) => {
                        self.metrics
                            .request(&self.server, self.method, e.outcome.as_str());
                        tracing::warn!(server = %self.server, method = self.method, outcome = e.outcome.as_str(), error = %e, "MCP-Upstream: Token-Abruf fehlgeschlagen");
                        return Err(token_client_error(&e));
                    }
                }
            }
        };
        let raw = if self.bearer {
            format!("Bearer {}", token.expose())
        } else {
            token.expose().to_owned()
        };
        let mut value = HeaderValue::from_str(&raw).map_err(|_| ClientError::Auth {
            reason: "auth_misconfigured",
            message: "Token enthält ungültige Zeichen".into(),
        })?;
        value.set_sensitive(true);
        Ok(AuthHeader {
            name: self.header.clone(),
            value,
            generation,
        })
    }

    /// Nach `401`: Token der Generation verwerfen; `true`, wenn ein neuer Versuch sinnvoll ist
    /// (nur bei abrufbaren Tokens).
    pub(crate) fn on_unauthorized(&self, generation: Option<u64>) -> bool {
        match (&self.source, generation) {
            (Source::Token(cell), Some(g)) => {
                cell.invalidate(g);
                self.metrics.refresh(&self.server, "retry");
                true
            }
            _ => false,
        }
    }
}

fn misconfigured(message: impl Into<String>) -> ClientError {
    ClientError::Auth {
        reason: "auth_misconfigured",
        message: message.into(),
    }
}

/// Token-Quelle: generischer Client-Credentials-Grant mit (gecachtem) Token-Endpunkt.
struct CcFetch {
    http: OutboundClient,
    policy: Arc<UpstreamPolicy>,
    cc: ClientCredentials,
    endpoint: Endpoint,
    ttl: Duration,
    discovered: Mutex<Option<(Instant, Uri, bool)>>,
}

#[derive(Debug, Clone)]
enum Endpoint {
    Fixed(String),
    Issuer(String),
    Mcp {
        resource: String,
        preferred: Option<String>,
    },
}

impl fmt::Debug for CcFetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CcFetch")
            .field("endpoint", &self.endpoint)
            .field("client", &self.cc)
            .finish_non_exhaustive()
    }
}

impl CcFetch {
    fn check(&self, url: &str) -> Result<Uri, TokenError> {
        self.policy.check_endpoint(url).map_err(|m| {
            TokenError::new(
                TokenOutcome::Blocked,
                aigw_core::ir::ErrorClass::Auth,
                format!("Token-Endpunkt gesperrt: {m}"),
                None,
            )
        })?;
        url.parse()
            .map_err(|_| TokenError::auth(format!("Token-Endpunkt {url:?} ungültig")))
    }

    async fn token_endpoint(&self) -> Result<(Uri, bool), TokenError> {
        if let Endpoint::Fixed(u) = &self.endpoint {
            return Ok((self.check(u)?, false));
        }
        if let Some((at, u, post)) = self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            && at.elapsed() < self.ttl
        {
            return Ok((u, post));
        }
        let issuer = match &self.endpoint {
            Endpoint::Issuer(i) => i.clone(),
            Endpoint::Mcp {
                resource,
                preferred,
            } => {
                aigw_oauth::discovery::protected_resource(
                    &self.http,
                    resource,
                    preferred.as_deref(),
                )
                .await?
            }
            Endpoint::Fixed(_) => String::new(),
        };
        self.check(&issuer)?;
        let meta = aigw_oauth::discovery::authorization_server(&self.http, &issuer).await?;
        let uri = self.check(&meta.token_endpoint)?;
        let post = meta.post_only();
        *self
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), uri.clone(), post));
        Ok((uri, post))
    }
}

impl TokenFetch for CcFetch {
    fn fetch(&self) -> aigw_oauth::cache::FetchFuture<'_> {
        Box::pin(async move {
            let (uri, post_only) = self.token_endpoint().await?;
            self.cc.fetch(&self.http, &uri, post_only).await
        })
    }
}

/// Token-Quelle: Entra ID (gemeinsame Implementierung mit den Anbietern).
#[derive(Debug)]
struct EntraFetch {
    http: OutboundClient,
    fetcher: EntraFetcher,
}

impl TokenFetch for EntraFetch {
    fn fetch(&self) -> aigw_oauth::cache::FetchFuture<'_> {
        Box::pin(async move {
            let client = self.fetcher.client_for(&self.http)?;
            self.fetcher.fetch(&client).await
        })
    }
}

impl AuthRuntime {
    pub(crate) fn new(cfg: &McpAuthConfig) -> Self {
        Self {
            skew: Duration::from_secs(cfg.refresh_skew_secs),
            discovery_ttl: Duration::from_secs(cfg.discovery_cache_secs),
            targets: Arc::from(cfg.token_targets.clone()),
            registry: TokenRegistry::new(cfg.token_cache_entries),
            limiter: Arc::new(RefreshLimiter::new(cfg.max_refresh_per_minute)),
            entra_env: Mutex::new(None),
            metrics: Arc::new(AuthMetrics::default()),
        }
    }

    /// Prozessumgebung für Entra (Tests setzen sie direkt).
    pub(crate) fn set_entra_env(&self, env: EntraEnv) {
        *self
            .entra_env
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(env);
    }

    fn entra_env(&self) -> EntraEnv {
        static ENV: std::sync::LazyLock<EntraEnv> =
            std::sync::LazyLock::new(EntraEnv::from_process);
        self.entra_env
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| EntraEnv {
                ambient_identity: ambient_identity(),
                ..ENV.clone()
            })
    }

    /// Fingerabdruck einer Wahl (für den Pool): `None` ohne Profil.
    pub(crate) fn fingerprint(choice: &AuthChoice) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        choice.fingerprint().hash(&mut h);
        h.finish()
    }

    /// Baut die Anmeldung für eine Verbindung (`None` bei Altweg/ohne Anmeldung).
    pub(crate) fn build(
        &self,
        http: &OutboundClient,
        policy: &Arc<UpstreamPolicy>,
        ctx: &McpServerCtx,
        choice: &AuthChoice,
    ) -> Result<Option<Arc<UpstreamAuth>>, ClientError> {
        if let Some(e) = &choice.error {
            return Err(misconfigured(e.clone()));
        }
        let Some(auth) = choice.auth.as_deref() else {
            return Ok(None);
        };
        let server = ctx.server.metadata.name.clone();
        let header = HeaderName::from_bytes(auth.header_name().as_bytes())
            .map_err(|_| misconfigured("ungültiger Header-Name"))?;
        let bearer = auth.effective_scheme() == McpAuthScheme::Bearer;
        // E47: Tokens der Gateway-Identität nur für freigegebene Ziele.
        if let Some(scope) = ambient_scope(auth) {
            let host = ctx
                .server
                .spec
                .url
                .parse::<Uri>()
                .ok()
                .and_then(|u| u.host().map(str::to_owned))
                .unwrap_or_default();
            if !scope_allowed(&self.targets, scope, &host) {
                self.metrics.request(&server, auth.method(), "blocked");
                return Err(ClientError::Auth {
                    reason: "token_target_not_allowed",
                    message: format!(
                        "Scope {scope:?} ist für {host:?} nicht in mcp.auth.token_targets freigegeben"
                    ),
                });
            }
        }
        let source = match auth {
            McpAuth::Static(a) => Source::Static(choice.secret(&a.secret)?),
            _ => {
                let key = choice.fingerprint();
                let cell = self.registry.get_or_insert(&key, || {
                    let fetch = self.fetcher(http, policy, ctx, choice, auth)?;
                    Ok::<_, ClientError>(TokenCell::new(
                        fetch,
                        self.skew,
                        Some(Arc::clone(&self.limiter)),
                    ))
                })?;
                Source::Token(cell)
            }
        };
        Ok(Some(Arc::new(UpstreamAuth {
            server,
            method: auth.method(),
            header,
            bearer,
            source,
            metrics: Arc::clone(&self.metrics),
        })))
    }

    fn fetcher(
        &self,
        http: &OutboundClient,
        policy: &Arc<UpstreamPolicy>,
        ctx: &McpServerCtx,
        choice: &AuthChoice,
        auth: &McpAuth,
    ) -> Result<Box<dyn TokenFetch>, ClientError> {
        let env = self.entra_env();
        let need_ambient = |what: &str| {
            if env.ambient_identity {
                Ok(())
            } else {
                Err(ClientError::Auth {
                    reason: "ambient_identity_disabled",
                    message: format!(
                        "{what} nutzt die Identität des Gateway-Prozesses und ist nicht \
                         freigegeben (upstream.entra.ambient_identity: true)"
                    ),
                })
            }
        };
        let entra = |fetcher: EntraFetcher| -> Box<dyn TokenFetch> {
            Box::new(EntraFetch {
                http: http.clone(),
                fetcher,
            })
        };
        let token_url = |authority: &str, tenant: &str| -> Result<Uri, ClientError> {
            let url = format!(
                "{}/{tenant}/oauth2/v2.0/token",
                authority.trim_end_matches('/')
            );
            policy
                .check_endpoint(&url)
                .map_err(|m| misconfigured(format!("Entra-Authority: {m}")))?;
            url.parse()
                .map_err(|_| misconfigured("Entra-Authority ungültig"))
        };
        match auth {
            McpAuth::Static(_) => Err(misconfigured("static hat kein Token")),
            McpAuth::EntraManagedIdentity(a) => {
                need_ambient("entra-managed-identity")?;
                match a.kind {
                    McpIdentityKind::Managed => {
                        let (endpoint, _) = MiEndpoint::from_env(&env, a.client_id.is_some())
                            .map_err(misconfigured)?;
                        Ok(entra(EntraFetcher::managed_identity(
                            endpoint,
                            a.client_id.clone(),
                            a.scope.clone(),
                        )))
                    }
                    McpIdentityKind::Workload => {
                        let file = env.federated_token_file.clone().ok_or_else(|| {
                            misconfigured("Workload Identity: AZURE_FEDERATED_TOKEN_FILE fehlt")
                        })?;
                        let tenant = env.tenant_id.clone().ok_or_else(|| {
                            misconfigured("Workload Identity: AZURE_TENANT_ID fehlt")
                        })?;
                        let client = a
                            .client_id
                            .clone()
                            .or_else(|| env.client_id.clone())
                            .ok_or_else(|| {
                                misconfigured("Workload Identity: AZURE_CLIENT_ID fehlt")
                            })?;
                        let authority = env.authority_host.as_deref().unwrap_or(DEFAULT_AUTHORITY);
                        Ok(entra(EntraFetcher::workload_identity(
                            token_url(authority, &tenant)?,
                            client,
                            a.scope.clone(),
                            file,
                        )))
                    }
                }
            }
            McpAuth::OAuth2ClientCredentials(a) => {
                if let Some(e) = &a.entra {
                    let scope = a.scopes.first().cloned().unwrap_or_default();
                    let tenant = e.tenant_id.clone().or_else(|| {
                        (e.credential == McpEntraCredential::WorkloadIdentity)
                            .then(|| env.tenant_id.clone())
                            .flatten()
                    });
                    let client_id = e.client_id.clone().or_else(|| {
                        (e.credential == McpEntraCredential::WorkloadIdentity)
                            .then(|| env.client_id.clone())
                            .flatten()
                    });
                    let tenant = tenant.ok_or_else(|| misconfigured("entra.tenantId fehlt"))?;
                    let client_id =
                        client_id.ok_or_else(|| misconfigured("entra.clientId fehlt"))?;
                    let authority = if e.credential.is_ambient() {
                        env.authority_host
                            .clone()
                            .unwrap_or_else(|| DEFAULT_AUTHORITY.to_owned())
                    } else {
                        e.authority
                            .clone()
                            .unwrap_or_else(|| DEFAULT_AUTHORITY.to_owned())
                    };
                    let url = token_url(&authority, &tenant)?;
                    let f = match e.credential {
                        McpEntraCredential::ClientSecret => {
                            let s = e
                                .secret
                                .as_ref()
                                .ok_or_else(|| misconfigured("entra.secret fehlt"))?;
                            EntraFetcher::client_secret(url, client_id, scope, choice.secret(s)?)
                        }
                        McpEntraCredential::ClientCertificate => {
                            let s = e
                                .secret
                                .as_ref()
                                .ok_or_else(|| misconfigured("entra.secret fehlt"))?;
                            let pem = choice.secret(s)?;
                            let password = match &e.password {
                                Some(p) => Some(choice.secret(p)?),
                                None => None,
                            };
                            let cert = ClientCertificate::from_pem(
                                pem.expose(),
                                password.as_ref().map(SecretString::expose),
                                e.send_x5c.unwrap_or(false),
                            )
                            .map_err(misconfigured)?;
                            EntraFetcher::client_certificate(url, client_id, scope, cert)
                        }
                        McpEntraCredential::WorkloadIdentity => {
                            need_ambient("workloadIdentity")?;
                            let file = env.federated_token_file.clone().ok_or_else(|| {
                                misconfigured("Workload Identity: AZURE_FEDERATED_TOKEN_FILE fehlt")
                            })?;
                            EntraFetcher::workload_identity(url, client_id, scope, file)
                        }
                        McpEntraCredential::FederatedManagedIdentity => {
                            need_ambient("federatedManagedIdentity")?;
                            let mi = e.managed_identity_client_id.clone().ok_or_else(|| {
                                misconfigured("entra.managedIdentityClientId fehlt")
                            })?;
                            let (endpoint, _) =
                                MiEndpoint::from_env(&env, true).map_err(misconfigured)?;
                            EntraFetcher::federated_managed_identity(
                                url, client_id, scope, endpoint, mi,
                            )
                        }
                    };
                    return Ok(entra(f));
                }
                let (Some(asv), Some(client)) = (&a.authorization_server, &a.client) else {
                    return Err(misconfigured(
                        "authorizationServer und client (oder entra) fehlen",
                    ));
                };
                let endpoint = match asv.discovery {
                    McpDiscovery::None => Endpoint::Fixed(
                        asv.token_endpoint
                            .clone()
                            .ok_or_else(|| misconfigured("tokenEndpoint fehlt"))?,
                    ),
                    McpDiscovery::Issuer => Endpoint::Issuer(
                        asv.issuer
                            .clone()
                            .ok_or_else(|| misconfigured("issuer fehlt"))?,
                    ),
                    McpDiscovery::Mcp => Endpoint::Mcp {
                        resource: ctx.server.spec.url.clone(),
                        preferred: asv.issuer.clone(),
                    },
                };
                let client_auth = match client.auth {
                    McpClientAuthMethod::None => ClientAuth::None,
                    McpClientAuthMethod::ClientSecret => ClientAuth::Secret(
                        choice.secret(
                            client
                                .secret
                                .as_ref()
                                .ok_or_else(|| misconfigured("client.secret fehlt"))?,
                        )?,
                    ),
                    McpClientAuthMethod::PrivateKeyJwt => {
                        let pem = choice.secret(
                            client
                                .key
                                .as_ref()
                                .ok_or_else(|| misconfigured("client.key fehlt"))?,
                        )?;
                        ClientAuth::PrivateKeyJwt(
                            JwtSigner::from_pem(pem.expose(), client.kid.clone())
                                .map_err(misconfigured)?,
                        )
                    }
                    McpClientAuthMethod::EntraFederated => {
                        return Err(misconfigured(
                            "client.auth entra-federated: entra.credential: \
                             federatedManagedIdentity verwenden",
                        ));
                    }
                };
                Ok(Box::new(CcFetch {
                    http: http.clone(),
                    policy: Arc::clone(policy),
                    cc: ClientCredentials {
                        client_id: client.client_id.clone(),
                        auth: client_auth,
                        scopes: a.scopes.clone(),
                        // RFC 8707: Standard ist die URL des Servers.
                        resource: Some(
                            a.resource
                                .clone()
                                .unwrap_or_else(|| ctx.server.spec.url.clone()),
                        ),
                    },
                    endpoint,
                    ttl: self.discovery_ttl,
                    discovered: Mutex::new(None),
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use aigw_core::resource::{
        CredentialData, McpCredentialBindingSpec, McpServerSpec, Object, ObjectMeta, new_id,
    };
    use serde_json::json;

    use super::*;

    fn obj<S>(name: &str, spec: S) -> Object<S> {
        Object {
            id: new_id(),
            metadata: ObjectMeta::named(name),
            spec,
        }
    }

    fn binding(
        name: &str,
        server: &str,
        level: ScopeLevel,
        target: &str,
        profile: &str,
    ) -> Arc<aigw_core::resource::McpCredentialBinding> {
        Arc::new(obj(
            name,
            McpCredentialBindingSpec {
                server: server.into(),
                subject: Scope {
                    level,
                    target: Some(target.into()),
                },
                profile: Some(profile.into()),
                auth: None,
            },
        ))
    }

    fn caller(key: &str, team: Option<&str>, org: &str) -> AuthCaller {
        AuthCaller {
            api_key: key.into(),
            team: team.map(str::to_owned),
            organization: Some(org.into()),
        }
    }

    /// Konzept 20 §6.3 (Zeilen 4 und 5; die nutzergebundenen Zeilen folgen mit Stufe 3/4) und
    /// die Reihenfolge api-key > team > organization > Server-Standard > Altweg.
    #[test]
    fn resolution_order_and_example_table() {
        let spec: McpServerSpec = serde_json::from_value(json!({
            "url": "https://m365.example.org/mcp",
            "auth": {"method": "static", "secret": {"name": "default-pat"}},
            "authProfiles": {
                "svc": {"method": "oauth2-client-credentials",
                    "entra": {"credential": "clientSecret", "tenantId": "t", "clientId": "c",
                        "secret": {"name": "svc-secret"}},
                    "scopes": ["api://m365/.default"]},
                "org": {"method": "static", "secret": {"name": "org-pat"}}
            }
        }))
        .unwrap();
        let ctx = McpServerCtx {
            server: obj("m365", spec),
            credential: None,
        };
        let mut snap = Snapshot::default();
        snap.secret_data.insert(
            "svc-secret".into(),
            Arc::new(CredentialData(
                [("value".to_owned(), SecretString::new("s3cr3t"))].into(),
            )),
        );
        snap.mcp_credential_bindings = vec![
            binding("ops", "m365", ScopeLevel::Team, "ops", "svc"),
            binding("ci-bot", "m365", ScopeLevel::ApiKey, "ci-bot", "svc"),
            binding("acme", "m365", ScopeLevel::Organization, "acme", "org"),
            binding("other", "other-server", ScopeLevel::Team, "support", "svc"),
        ];
        // Zeile 4: Key ci-bot (Team ops) → Bindung api-key:ci-bot → svc.
        let c = resolve(&snap, &ctx, Some(&caller("ci-bot", Some("ops"), "acme")));
        assert_eq!(c.binding(), Some("ci-bot"));
        assert_eq!(c.profile.as_deref(), Some("svc"));
        assert_eq!(c.method, "oauth2-client-credentials");
        assert_eq!(c.identity, "svc");
        // Zeile 5: Key k7 im Team ops → Team-Bindung.
        let c = resolve(&snap, &ctx, Some(&caller("k7", Some("ops"), "acme")));
        assert_eq!(c.binding(), Some("ops"));
        assert_eq!(c.identity, "svc");
        // Organisation, wenn weder Key- noch Team-Bindung.
        let c = resolve(&snap, &ctx, Some(&caller("k8", Some("support"), "acme")));
        assert_eq!(c.binding(), Some("acme"));
        assert_eq!(c.profile.as_deref(), Some("org"));
        // Server-Standard.
        let c = resolve(&snap, &ctx, Some(&caller("k9", None, "beta")));
        assert_eq!(c.origin, AuthOrigin::ServerDefault);
        assert_eq!(c.profile.as_deref(), Some("default"));
        assert_eq!(c.method, "static");
        // Fehlendes Profil: Fehler statt stillem Rückfall.
        snap.mcp_credential_bindings.push(binding(
            "bad",
            "m365",
            ScopeLevel::ApiKey,
            "k10",
            "nope",
        ));
        let c = resolve(&snap, &ctx, Some(&caller("k10", None, "beta")));
        assert!(c.error.is_some());
        // Altweg und ohne Anmeldung.
        let legacy = McpServerCtx {
            server: obj(
                "gh",
                serde_json::from_value(
                    json!({"url": "https://gh.example.org/mcp", "secret": "pat"}),
                )
                .unwrap(),
            ),
            credential: None,
        };
        let c = resolve(&snap, &legacy, Some(&caller("k9", None, "beta")));
        assert_eq!(c.origin, AuthOrigin::Legacy);
        assert_eq!(c.method, "static");
        let none = McpServerCtx {
            server: obj(
                "plain",
                serde_json::from_value(json!({"url": "https://p.example.org/mcp"})).unwrap(),
            ),
            credential: None,
        };
        assert_eq!(resolve(&snap, &none, None).origin, AuthOrigin::None);
        // Geheimnisse fließen in den Fingerabdruck (Rotation = neuer Cache).
        let a = resolve(&snap, &ctx, Some(&caller("ci-bot", None, "acme")));
        let fp1 = a.fingerprint();
        snap.secret_data.insert(
            "svc-secret".into(),
            Arc::new(CredentialData(
                [("value".to_owned(), SecretString::new("neu"))].into(),
            )),
        );
        let b = resolve(&snap, &ctx, Some(&caller("ci-bot", None, "acme")));
        assert_ne!(fp1, b.fingerprint());
    }
}
