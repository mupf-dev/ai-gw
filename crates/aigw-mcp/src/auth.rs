// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Upstream-Anmeldung der MCP-Server (AIGW-154, `docs/konzept/20-mcp-upstream-anmeldung.md`
//! §5, §6, §10, Stufe 2; AIGW-156 Stufe 3: `entra-obo`).
//!
//! **Wirksamer Nutzer (§6.1, AIGW-156):** delegiertes JWT (`idtyp=user`) → `User` mit
//! `oidcIssuer` = `user_issuer` des Ausstellers und `oidcSubject` = `oid`; sonst
//! `ApiKey.spec.user`. Kein Auto-Provisioning. `entra-obo` braucht das eingehende Entra-Token
//! ([`DelegatedToken`], nur im RAM) als Assertion, tauscht es gegen ein Token für die Scopes des
//! Profils (Cache je Assertion-Hash, Nutzer und Profil im RAM) und hält eine Upstream-Verbindung
//! je (Server, Profil, `tid`, `oid`).
//!
//! **Entra Agent ID (AIGW-157, §7.4, E44):** `entra-agent-id` – das Gateway ist Agent-Host und
//! hält das Credential des Agent Identity Blueprints (nur per YAML `mcp.auth.agent_blueprints`).
//! Für die anmeldende Agent-Identität A (aus der Positivliste des Profils) holt es T1
//! (`fmi_path` = A) und damit ein Token **als** A: `mode: app` mit dem App-Token des Agenten,
//! `mode: obo` mit dem delegierten Token des Nutzers als Assertion. Upstream-Identität je
//! (Server, Profil, Agent[, `tid`/`oid`]).
//!
//! **Auflösung ([`resolve`], §6.2):** Bindungen des Servers in der Reihenfolge
//! `agent:A > api-key:K > team:T > organization:O` – die erste gewinnt. Ohne Bindung gilt `spec.auth`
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

use aigw_core::config::{McpAgentBlueprint, McpAuthConfig, McpTokenTarget};
use aigw_core::mcp_auth::{scope_allowed, target_scopes};
use aigw_core::resource::{
    DEFAULT_PROFILE, McpAgentIdAuth, McpAgentMode, McpAuth, McpAuthScheme, McpClientAuthMethod,
    McpDiscovery, McpEntraClient, McpEntraCredential, McpIdentityKind, McpOboAuth, Scope,
    ScopeLevel, SecretString,
};

use crate::user_tokens::{UserTokenError, UserTokenProvider, UserTokenRequest};
use aigw_core::snapshot::{KeyCtx, McpServerCtx, Snapshot};
use aigw_core::upstream::UpstreamPolicy;
use aigw_core::workload::{WorkloadPrincipal, WorkloadTokenKind};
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

/// Eingehendes Access-Token eines Nutzers (AIGW-156): nur im RAM, nie in Logs, Sessions oder
/// Fehlertexten; dient ausschließlich als Assertion für `entra-obo` (§6.1).
#[derive(Clone)]
pub struct DelegatedToken {
    /// Aussteller-Name aus `auth.jwt.issuers`.
    pub issuer: String,
    /// Art des Tokens (`delegated`, `agent-user`, `app` …).
    pub kind: WorkloadTokenKind,
    /// Tenant (`tid`).
    pub tenant: Option<String>,
    /// Nutzer (`oid`).
    pub user: Option<String>,
    /// Passende Zielgruppen (`aud`).
    pub audiences: Vec<String>,
    /// Ablauf (Unix-Sekunden).
    pub expires_at: i64,
    /// Das Token selbst.
    pub token: SecretString,
}

impl fmt::Debug for DelegatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegatedToken")
            .field("issuer", &self.issuer)
            .field("kind", &self.kind)
            .field("tenant", &self.tenant)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl PartialEq for DelegatedToken {
    fn eq(&self, other: &Self) -> bool {
        self.issuer == other.issuer
            && self.kind == other.kind
            && self.tenant == other.tenant
            && self.user == other.user
            && self.audiences == other.audiences
            && self.expires_at == other.expires_at
            && self.token.expose() == other.token.expose()
    }
}

impl Eq for DelegatedToken {}

impl DelegatedToken {
    /// Aus einer geprüften Identität und dem Token der Anfrage.
    pub fn of(principal: &WorkloadPrincipal, token: SecretString) -> Self {
        Self {
            issuer: principal.issuer.clone(),
            kind: principal.kind,
            tenant: principal.tenant.clone(),
            user: principal.user.clone(),
            audiences: principal.audiences.clone(),
            expires_at: principal.expires_at,
            token,
        }
    }
}

/// Aufrufer für die Auflösung der Bindungen (Kopie aus dem Key-Kontext) samt wirksamem Nutzer
/// und eingehendem Token (AIGW-156).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthCaller {
    /// API-Key (Name).
    pub api_key: String,
    /// Team des Keys.
    pub team: Option<String>,
    /// Organisation des Keys (mit Team die des Teams).
    pub organization: Option<String>,
    /// Wirksamer Nutzer (Name eines `User`, §6.1).
    pub user: Option<String>,
    /// Nutzer-Kennung eines delegierten Tokens (`<aussteller>/<tid>/<oid>`), auch wenn kein
    /// `User` verknüpft ist – Grundlage der Session-Bindung (K13).
    pub subject: Option<String>,
    /// Workload-/Agent-Identität (`<aussteller>/<kennung>`, normalisiert wie
    /// [`aigw_core::workload::WorkloadKey::target`]) bei Anmeldung per Access-Token.
    pub agent: Option<String>,
    /// Art des Tokens der Workload-/Agent-Identität (`app`, `delegated` …; AIGW-157).
    pub agent_kind: Option<WorkloadTokenKind>,
    /// Eingehendes Token (nur bei Anmeldung per Access-Token).
    pub delegated: Option<Arc<DelegatedToken>>,
}

impl AuthCaller {
    /// Aufrufer aus dem Key-Kontext des Snapshots.
    pub fn of(key: &KeyCtx) -> Self {
        let c = Caller::of(key);
        Self {
            api_key: c.api_key.to_owned(),
            team: c.team.map(str::to_owned),
            organization: c.organization.map(str::to_owned),
            user: key.key.spec.user.clone(),
            ..Self::default()
        }
    }

    /// Aufrufer mit wirksamem Nutzer (§6.1): Ein delegiertes Token (`idtyp=user`) **gewinnt**
    /// gegen den Besitzer des Keys – der Nutzer ist der `User` mit `oidcIssuer` = `user_issuer`
    /// des Ausstellers und `oidcSubject` = Nutzer-Claim (Entra `oid`); ohne Treffer ist er
    /// unbekannt (kein Auto-Provisioning). Ohne delegiertes Token gilt `ApiKey.spec.user`.
    pub fn with_identity(
        snap: &Snapshot,
        key: &KeyCtx,
        principal: Option<&WorkloadPrincipal>,
        token: Option<&SecretString>,
    ) -> Self {
        let mut c = Self::of(key);
        let Some(p) = principal else {
            return c;
        };
        c.agent = Some(p.key().target());
        c.agent_kind = Some(p.kind);
        if matches!(
            p.kind,
            WorkloadTokenKind::Delegated | WorkloadTokenKind::AgentUser
        ) && let Some(oid) = &p.user
        {
            c.user = p
                .user_issuer
                .as_deref()
                .and_then(|iss| snap.user_by_oidc(iss, oid))
                .map(str::to_owned);
            c.subject = Some(format!(
                "{}/{}/{oid}",
                p.issuer,
                p.tenant.as_deref().unwrap_or("-")
            ));
        }
        if let Some(t) = token {
            c.delegated = Some(Arc::new(DelegatedToken::of(p, t.clone())));
        }
        c
    }

    /// Schlüssel der Session-Bindung an den Nutzer (K13): Kennung des delegierten Tokens bzw.
    /// `user:<name>` (Besitzer des Keys).
    pub fn session_user(&self) -> Option<String> {
        self.subject
            .clone()
            .or_else(|| self.user.as_ref().map(|u| format!("user:{u}")))
    }

    /// Agent-Identität ohne Aussteller (Kennung, z. B. die App-ID).
    pub fn agent_id(&self) -> Option<&str> {
        self.agent
            .as_deref()
            .and_then(|a| a.split_once('/'))
            .map(|(_, id)| id)
    }

    /// Ziele in der Reihenfolge der Auflösung: `agent` (AIGW-157), `api-key`, `team`,
    /// `organization`.
    fn subjects(&self) -> Vec<Scope> {
        let mut out = Vec::with_capacity(4);
        if let Some(a) = &self.agent {
            out.push(Scope {
                level: ScopeLevel::Agent,
                target: Some(a.clone()),
            });
        }
        out.push(Scope {
            level: ScopeLevel::ApiKey,
            target: Some(self.api_key.clone()),
        });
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
    /// Konfigurationsfehler (Profil fehlt) bzw. nutzergebundener Fehler: Aufruf wird abgelehnt.
    pub error: Option<String>,
    /// Code des Fehlers (`None` = `auth_misconfigured`; nutzergebunden z. B.
    /// `obo_token_required`, AIGW-156).
    pub reason: Option<&'static str>,
    /// Nutzergebundenes Verfahren (Upstream-Identität je Nutzer, §10).
    pub user_bound: bool,
    /// Wirksamer Nutzer (Name, falls bekannt).
    pub user: Option<String>,
    /// Eingehendes Token für `entra-obo` (nur im RAM).
    pub delegated: Option<Arc<DelegatedToken>>,
    /// Profil des `entra-obo`, von dem auf dieses `oauth2-user`-Profil zurückgefallen wurde
    /// (AIGW-155).
    pub fallback_from: Option<String>,
    /// Agent-Identität des Aufrufers (`<aussteller>/<kennung>`, Attribution; AIGW-157).
    pub agent: Option<String>,
    /// Agent-Identität, als die das Gateway beim Upstream handelt (`entra-agent-id`: App-ID).
    pub acting_agent: Option<String>,
}

impl fmt::Debug for AuthChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthChoice")
            .field("origin", &self.origin)
            .field("profile", &self.profile)
            .field("method", &self.method)
            .field("identity", &self.identity)
            .field("error", &self.error)
            .field("reason", &self.reason)
            .field("user_bound", &self.user_bound)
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
            reason: None,
            user_bound: false,
            user: None,
            delegated: None,
            fallback_from: None,
            agent: None,
            acting_agent: None,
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
            reason: None,
            user_bound: false,
            user: None,
            delegated: None,
            fallback_from: None,
            agent: None,
            acting_agent: None,
        }
    }

    /// Fehler der Auflösung als Client-Fehler (`None` = kein Fehler).
    pub fn client_error(&self) -> Option<ClientError> {
        let message = self.error.clone()?;
        Some(match self.reason {
            Some(code) => ClientError::UserAuth {
                code,
                message,
                connect_url: None,
            },
            None => misconfigured(message),
        })
    }

    /// Art der Upstream-Identität für Request-Log und Metriken (`shared`, `obo`, `user`,
    /// `agent`).
    pub fn identity_kind(&self) -> &'static str {
        match (self.user_bound, self.method) {
            (false, _) => "shared",
            (true, "entra-obo") => "obo",
            (true, "entra-agent-id") => "agent",
            (true, _) => "user",
        }
    }

    /// `oauth2-user`/`user-token` (§6.2 Schritt 3): Der wirksame Nutzer ist nötig (sonst
    /// `user_required`); die Upstream-Identität ist je (Profil, Nutzer). Ob eine Verbindung
    /// besteht, prüft erst der Token-Speicher beim Aufruf (`authorization_required` mit Link).
    fn apply_stored(&mut self, caller: Option<&AuthCaller>) {
        self.user_bound = true;
        self.user = caller.and_then(|c| c.user.clone());
        let Some(u) = self.user.clone() else {
            self.fail_user(
                "user_required",
                "Anmeldung je Nutzer: Der Aufruf ist keinem Nutzer zugeordnet (API-Key ohne \
                 spec.user bzw. Token ohne bekannten Nutzer)",
            );
            return;
        };
        self.identity = format!("{}#user:{u}", self.identity);
    }

    /// Eintrag für das Request-Log (§15) – ohne Tokens.
    pub fn record(&self) -> aigw_core::observe::McpCallAuth {
        aigw_core::observe::McpCallAuth {
            method: self.method.to_owned(),
            profile: self.profile.clone(),
            binding: self.binding().map(str::to_owned),
            identity: self.identity_kind(),
            user: self.user.clone(),
            agent: self.agent.clone(),
            acting_agent: self.acting_agent.clone(),
        }
    }

    fn fail_user(&mut self, code: &'static str, message: impl Into<String>) {
        self.error = Some(message.into());
        self.reason = Some(code);
    }

    /// `entra-obo` (§6.2 Schritt 3): eingehendes Entra-Token des konfigurierten Ausstellers mit
    /// `idtyp=user` und `aud` = Gateway-App nötig; Upstream-Identität je (Profil, `tid`, `oid`).
    /// Ohne Token greift `fallback` (Stufe 3: nur `none` → `obo_token_required`). Kein stiller
    /// Rückfall.
    fn apply_obo(&mut self, a: &McpOboAuth, caller: Option<&AuthCaller>) {
        self.user_bound = true;
        self.user = caller.and_then(|c| c.user.clone());
        let Some(d) = caller.and_then(|c| c.delegated.clone()) else {
            self.fail_user(
                "obo_token_required",
                "Anmeldung je Nutzer per Entra On-Behalf-Of: Die Anfrage braucht ein Entra-Token \
                 des Nutzers (Anmeldung per API-Key reicht nicht)",
            );
            return;
        };
        if d.issuer != a.issuer {
            self.fail_user(
                "obo_token_required",
                format!(
                    "Entra On-Behalf-Of: Token des Ausstellers {:?} erwartet",
                    a.issuer
                ),
            );
            return;
        }
        if !matches!(
            d.kind,
            WorkloadTokenKind::Delegated | WorkloadTokenKind::AgentUser
        ) {
            self.fail_user(
                "obo_token_required",
                "Entra On-Behalf-Of: App-Tokens (idtyp=app) lassen sich nicht im Auftrag eines \
                 Nutzers tauschen",
            );
            return;
        }
        let (Some(tid), Some(oid)) = (d.tenant.as_deref(), d.user.as_deref()) else {
            self.fail_user(
                "obo_token_required",
                "Entra On-Behalf-Of: Token ohne tid/oid",
            );
            return;
        };
        let accepted = a.accepted_audiences();
        if !d.audiences.iter().any(|x| accepted.contains(x)) {
            self.fail_user(
                "obo_audience_mismatch",
                "Entra On-Behalf-Of: Das Token ist nicht für die App-Registrierung des Gateways \
                 ausgestellt (aud)",
            );
            return;
        }
        self.identity = format!("{}#obo:{tid}/{oid}", self.identity);
        self.delegated = Some(d);
    }

    /// `entra-agent-id` (AIGW-157, §6.2 Schritt 3, §7.4): Die anmeldende Agent-Identität muss vom
    /// konfigurierten Aussteller stammen und in `agents` stehen (`agent_not_allowed`). `app`
    /// verlangt das App-Token des Agenten (`idtyp=app`), `obo` ein delegiertes Token mit `aud` =
    /// Blueprint. Upstream-Identität `<profil>#agent:<id>` bzw. `…/<tid>/<oid>`. Kein Rückfall.
    fn apply_agent(&mut self, a: &McpAgentIdAuth, caller: Option<&AuthCaller>) {
        self.user_bound = true;
        self.user = caller.and_then(|c| c.user.clone());
        let Some(c) = caller else {
            self.fail_user(
                "agent_token_required",
                "Entra Agent ID: Die Anfrage braucht das Token einer Agent-Identität",
            );
            return;
        };
        let (Some(target), Some(id)) = (c.agent.as_deref(), c.agent_id()) else {
            self.fail_user(
                "agent_token_required",
                "Entra Agent ID: Die Anfrage braucht das Token einer Agent-Identität (Anmeldung \
                 per API-Key reicht nicht)",
            );
            return;
        };
        if target.split_once('/').map(|(iss, _)| iss) != Some(a.issuer.as_str()) {
            self.fail_user(
                "agent_token_required",
                format!(
                    "Entra Agent ID: Token des Ausstellers {:?} erwartet",
                    a.issuer
                ),
            );
            return;
        }
        if !a.allows_agent(id) {
            self.fail_user(
                "agent_not_allowed",
                "Entra Agent ID: Die Agent-Identität steht nicht in der Positivliste des Profils",
            );
            return;
        }
        self.identity = format!("{}#agent:{}", self.identity, id.to_ascii_lowercase());
        self.acting_agent = Some(id.to_ascii_lowercase());
        match a.mode {
            McpAgentMode::App => {
                if c.agent_kind != Some(WorkloadTokenKind::App) {
                    self.fail_user(
                        "agent_app_token_required",
                        "Entra Agent ID (mode: app): App-Token des Agenten (idtyp=app) erwartet – \
                         im Auftrag eines Nutzers gilt mode: obo",
                    );
                }
            }
            McpAgentMode::Obo => {
                let Some(d) = c.delegated.clone().filter(|d| {
                    d.issuer == a.issuer
                        && matches!(
                            d.kind,
                            WorkloadTokenKind::Delegated | WorkloadTokenKind::AgentUser
                        )
                }) else {
                    self.fail_user(
                        "obo_token_required",
                        "Entra Agent ID (mode: obo): delegiertes Token des Nutzers (idtyp=user) \
                         erwartet",
                    );
                    return;
                };
                let (Some(tid), Some(oid)) = (d.tenant.as_deref(), d.user.as_deref()) else {
                    self.fail_user(
                        "obo_token_required",
                        "Entra Agent ID (mode: obo): Token ohne tid/oid",
                    );
                    return;
                };
                let accepted = a.accepted_audiences();
                if !d.audiences.iter().any(|x| accepted.contains(x)) {
                    self.fail_user(
                        "obo_audience_mismatch",
                        "Entra Agent ID (mode: obo): Das Token ist nicht für den Blueprint \
                         ausgestellt (aud)",
                    );
                    return;
                }
                self.identity = format!("{}/{tid}/{oid}", self.identity);
                self.delegated = Some(d);
            }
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

/// Wählt die Anmeldung für `ctx` und `caller` (§6.2, mit Ebene `agent` seit AIGW-157). Bei
/// `entra-obo` kommt die Upstream-Identität je Nutzer hinzu (AIGW-156), bei `entra-agent-id` je
/// Agent-Identität (AIGW-157).
pub fn resolve(snap: &Snapshot, ctx: &McpServerCtx, caller: Option<&AuthCaller>) -> AuthChoice {
    let mut choice = select(snap, ctx, caller);
    choice.agent = caller.and_then(|c| c.agent.clone());
    if choice.error.is_some() {
        return choice;
    }
    let Some(auth) = choice.auth.clone() else {
        return choice;
    };
    match auth.as_ref() {
        McpAuth::EntraObo(a) => {
            // §6.2/§6.3 (AIGW-155): Ohne Entra-Token (Anmeldung per API-Key) greift ein
            // konfigurierter Rückfall `oauth2-user:<profil>`. Ein vorhandenes, aber nicht
            // tauschbares Token (App-Token, anderer Aussteller) bleibt beim OBO-Fehler (§6.3 Z. 6).
            let no_token = caller.is_none_or(|c| c.delegated.is_none());
            match (a.fallback_profile(), no_token) {
                (Some(p), true) => match ctx.server.spec.profile(p) {
                    Some(fb @ McpAuth::OAuth2User(_)) => {
                        let mut c = AuthChoice::with_auth(
                            snap,
                            choice.origin.clone(),
                            Some(p.to_owned()),
                            p.to_owned(),
                            fb.clone(),
                        );
                        c.fallback_from = choice.profile.clone();
                        c.agent = choice.agent.clone();
                        c.apply_stored(caller);
                        c
                    }
                    _ => {
                        let mut c = choice;
                        c.error = Some(format!(
                            "entra-obo: Rückfallprofil {p:?} fehlt bzw. ist nicht oauth2-user"
                        ));
                        c
                    }
                },
                _ => {
                    choice.apply_obo(a, caller);
                    choice
                }
            }
        }
        McpAuth::OAuth2User(_) | McpAuth::UserToken(_) => {
            choice.apply_stored(caller);
            choice
        }
        McpAuth::EntraAgentId(a) => {
            choice.apply_agent(a, caller);
            choice
        }
        _ => choice,
    }
}

fn select(snap: &Snapshot, ctx: &McpServerCtx, caller: Option<&AuthCaller>) -> AuthChoice {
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
    /// YAML-Freigabe der Agent Identity Blueprints (`entra-agent-id`, E44, AIGW-157).
    blueprints: Arc<[McpAgentBlueprint]>,
    registry: TokenRegistry<[u8; 32]>,
    /// OBO-Tokens je (Profil, Nutzer, Assertion-Hash) – nur im RAM, LRU (AIGW-156, §8.3).
    obo_registry: Arc<TokenRegistry<[u8; 32]>>,
    limiter: Arc<RefreshLimiter>,
    entra_env: Mutex<Option<EntraEnv>>,
    pub(crate) metrics: Arc<AuthMetrics>,
    /// Token-Speicher je Nutzer (`oauth2-user`, `user-token`; AIGW-155).
    user_tokens: std::sync::RwLock<Option<Arc<dyn UserTokenProvider>>>,
    /// Öffentliche Basis-URL der Steuerebene (Verbinden-Links, AIGW-155).
    public_base_url: std::sync::RwLock<Option<String>>,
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
    Obo(Arc<OboSource>),
    /// Token-Speicher je Nutzer (`oauth2-user`, `user-token`; AIGW-155).
    User(Arc<UserSource>),
}

/// Token-Quelle der Verfahren `oauth2-user`/`user-token` für **eine** Upstream-Identität
/// (Server, Profil, Nutzer).
struct UserSource {
    provider: Arc<dyn UserTokenProvider>,
    req: UserTokenRequest,
    connect_url: String,
}

impl UserSource {
    fn error(&self, e: UserTokenError) -> ClientError {
        let link = |code: &'static str, message: &str| ClientError::UserAuth {
            code,
            message: format!("{message}: {}", self.connect_url),
            connect_url: Some(self.connect_url.clone()),
        };
        match e {
            UserTokenError::NotConnected => link(
                "authorization_required",
                "Für diesen MCP-Server ist eine Anmeldung nötig",
            ),
            UserTokenError::Revoked => link(
                "authorization_required",
                "Die Verbindung wurde widerrufen – bitte neu verbinden",
            ),
            UserTokenError::Expired => link(
                "connection_expired",
                "Die Verbindung ist abgelaufen – bitte neu verbinden",
            ),
            UserTokenError::NeedsConsent => link(
                "consent_required",
                "Die Verbindung braucht eine neue Zustimmung – bitte neu verbinden",
            ),
            UserTokenError::Unavailable(m) => ClientError::Auth {
                reason: "token_endpoint_unavailable",
                message: format!("Upstream-Anmeldung je Nutzer: {m}"),
            },
            UserTokenError::Misconfigured(m) => misconfigured(m),
        }
    }
}

/// Token-Quelle von `entra-obo` für **eine** Upstream-Identität (Server, Profil, Nutzer): tauscht
/// das jeweils aktuelle Eingangstoken des Nutzers (AIGW-156, §7.2). Tokens liegen in der
/// gemeinsamen LRU je (Profil, Nutzer, Assertion-Hash), nie in der Datenbank, ohne
/// Refresh-Token.
struct OboSource {
    http: OutboundClient,
    fetcher: Arc<EntraFetcher>,
    /// Fingerabdruck des Profils (Client, Scopes, Geheimnisse gehasht) und der Identität.
    profile: [u8; 32],
    registry: Arc<TokenRegistry<[u8; 32]>>,
    skew: Duration,
    limiter: Arc<RefreshLimiter>,
    /// Zuletzt gesehenes Eingangstoken dieses Nutzers (jede Anfrage setzt es neu).
    current: Mutex<Option<Arc<DelegatedToken>>>,
    /// `authorization_uri` für Claims-Challenges.
    authorize_uri: String,
}

/// Token-Abruf per OBO mit einer festen Assertion.
struct OboFetch {
    http: OutboundClient,
    fetcher: Arc<EntraFetcher>,
    assertion: SecretString,
}

impl fmt::Debug for OboFetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OboFetch")
            .field("fetcher", &self.fetcher)
            .finish_non_exhaustive()
    }
}

impl TokenFetch for OboFetch {
    fn fetch(&self) -> aigw_oauth::cache::FetchFuture<'_> {
        Box::pin(async move {
            let client = self.fetcher.client_for(&self.http)?;
            self.fetcher.on_behalf_of(&client, &self.assertion).await
        })
    }
}

impl OboSource {
    fn current(&self) -> Result<Arc<DelegatedToken>, ClientError> {
        let d = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| ClientError::UserAuth {
                code: "obo_token_required",
                message: "Entra On-Behalf-Of: kein Token des Nutzers".into(),
                connect_url: None,
            })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        if d.expires_at <= now {
            return Err(ClientError::UserAuth {
                code: "obo_token_required",
                message: "Entra On-Behalf-Of: Das Token des Nutzers ist abgelaufen".into(),
                connect_url: None,
            });
        }
        Ok(d)
    }

    /// Zelle für das aktuelle Eingangstoken (Schlüssel: Profil + SHA-256 der Assertion).
    fn cell(&self) -> Result<Arc<TokenCell>, ClientError> {
        let d = self.current()?;
        let key = aigw_oauth::entra::fingerprint(&[&self.profile, d.token.expose().as_bytes()]);
        self.registry.get_or_insert(&key, || {
            Ok::<_, ClientError>(TokenCell::new(
                Box::new(OboFetch {
                    http: self.http.clone(),
                    fetcher: Arc::clone(&self.fetcher),
                    assertion: d.token.clone(),
                }),
                self.skew,
                Some(Arc::clone(&self.limiter)),
            ))
        })
    }
}

/// OBO-Fehler nach §11: Claims-Challenge an den Client, fehlende Zustimmung bzw. abgelehnte
/// Zusicherung als nutzergebundener Fehler, sonst wie andere Token-Fehler.
fn obo_client_error(e: &TokenError, authorize_uri: &str) -> ClientError {
    match e.outcome {
        TokenOutcome::InteractionRequired => match e.claims() {
            Some(claims) => ClientError::ClaimsChallenge {
                claims: claims.to_owned(),
                authorization_uri: authorize_uri.to_owned(),
            },
            None => ClientError::UserAuth {
                code: "consent_required",
                message: "Entra On-Behalf-Of: Interaktion des Nutzers nötig (z. B. Zustimmung)"
                    .into(),
                connect_url: None,
            },
        },
        TokenOutcome::ConsentRequired => ClientError::UserAuth {
            code: "consent_required",
            message: "Entra On-Behalf-Of: Zustimmung (Admin-Consent) für die Gateway-App fehlt"
                .into(),
            connect_url: None,
        },
        TokenOutcome::InvalidGrant if e.suberror() == Some("consent_required") => {
            ClientError::UserAuth {
                code: "consent_required",
                message: "Entra On-Behalf-Of: Zustimmung für die Gateway-App fehlt".into(),
                connect_url: None,
            }
        }
        TokenOutcome::InvalidGrant => ClientError::UserAuth {
            code: "obo_invalid_grant",
            message: "Entra On-Behalf-Of: Token des Nutzers wurde nicht angenommen (invalid_grant)"
                .into(),
            connect_url: None,
        },
        _ => token_client_error(e),
    }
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
            Source::Obo(obo) => {
                let cell = obo.cell()?;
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
                        // Kein Token, keine claims, keine Antworttexte im Log (§9).
                        tracing::warn!(server = %self.server, method = self.method, outcome = e.outcome.as_str(), claims = e.claims().is_some(), "MCP-Upstream: OBO-Tausch fehlgeschlagen");
                        return Err(obo_client_error(&e, &obo.authorize_uri));
                    }
                }
            }
            Source::User(u) => match u.provider.access_token(&u.req).await {
                Ok(a) => {
                    self.metrics.request(
                        &self.server,
                        self.method,
                        if a.cached { "cache_hit" } else { "ok" },
                    );
                    (a.token, Some(a.generation))
                }
                Err(e) => {
                    let outcome = match &e {
                        UserTokenError::Unavailable(_) => "error",
                        UserTokenError::Misconfigured(_) => "error",
                        _ => "auth_required",
                    };
                    self.metrics.request(&self.server, self.method, outcome);
                    return Err(u.error(e));
                }
            },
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
    pub(crate) async fn on_unauthorized(&self, generation: Option<u64>) -> bool {
        match (&self.source, generation) {
            (Source::User(u), Some(g)) => {
                let retry = u.provider.invalidate(&u.req, g).await;
                if retry {
                    self.metrics.refresh(&self.server, "retry");
                }
                retry
            }
            (Source::Token(cell), Some(g)) => {
                cell.invalidate(g);
                self.metrics.refresh(&self.server, "retry");
                true
            }
            (Source::Obo(obo), Some(g)) => match obo.cell() {
                Ok(cell) => {
                    cell.invalidate(g);
                    self.metrics.refresh(&self.server, "retry");
                    true
                }
                Err(_) => false,
            },
            _ => false,
        }
    }

    /// Antwort `401` (nach dem erneuten Versuch) bzw. `403` des Upstreams (AIGW-155): Bei
    /// nutzergebundenen gespeicherten Verbindungen wird sie `needs-consent` und der Aufruf endet
    /// mit `consent_required` und Verbinden-Link (`403` nur bei `insufficient_scope`). Sonst
    /// `None` (bisheriges Verhalten).
    pub(crate) async fn on_rejected(
        &self,
        status: u16,
        www_authenticate: Option<&str>,
    ) -> Option<ClientError> {
        let Source::User(u) = &self.source else {
            return None;
        };
        let challenge = www_authenticate.and_then(aigw_oauth::discovery::parse_bearer_challenge);
        let reason = match status {
            401 => "upstream_unauthorized",
            403 if challenge.as_ref().and_then(|c| c.error.as_deref())
                == Some("insufficient_scope") =>
            {
                "insufficient_scope"
            }
            _ => return None,
        };
        tracing::info!(server = %self.server, profile = %u.req.profile, reason, "MCP-Upstream: Token des Nutzers abgelehnt, Verbindung braucht neue Zustimmung");
        u.provider.reject(&u.req, reason).await;
        Some(u.error(UserTokenError::NeedsConsent))
    }

    /// Setzt das aktuelle Eingangstoken des Nutzers (`entra-obo`; sonst ohne Wirkung). Die
    /// Upstream-Identität ist je (Server, Profil, `tid`, `oid`) – jedes gültige Token dieses
    /// Nutzers taugt als Assertion.
    pub(crate) fn set_delegated(&self, token: Option<&Arc<DelegatedToken>>) {
        if let (Source::Obo(obo), Some(t)) = (&self.source, token) {
            *obo.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(t));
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
            blueprints: Arc::from(cfg.agent_blueprints.clone()),
            registry: TokenRegistry::new(cfg.token_cache_entries),
            obo_registry: Arc::new(TokenRegistry::new(cfg.token_cache_entries)),
            limiter: Arc::new(RefreshLimiter::new(cfg.max_refresh_per_minute)),
            entra_env: Mutex::new(None),
            metrics: Arc::new(AuthMetrics::default()),
            user_tokens: std::sync::RwLock::new(None),
            public_base_url: std::sync::RwLock::new(
                cfg.public_base_url
                    .as_deref()
                    .map(|u| u.trim_end_matches('/').to_owned()),
            ),
        }
    }

    /// Token-Speicher je Nutzer setzen (AIGW-155).
    pub(crate) fn set_user_tokens(&self, p: Arc<dyn UserTokenProvider>) {
        *self
            .user_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(p);
    }

    /// Öffentliche Basis-URL der Steuerebene setzen (AIGW-155; Standard aus
    /// `mcp.auth.public_base_url`).
    pub(crate) fn set_public_base_url(&self, url: Option<String>) {
        *self
            .public_base_url
            .write()
            .unwrap_or_else(PoisonError::into_inner) =
            url.map(|u| u.trim_end_matches('/').to_owned());
    }

    /// Verbinden-Link (§11): `<public_base_url>/admin/connect/<server>?profile=<p>` – ohne
    /// Nutzerkennung und ohne Token; ohne Basis-URL relativ.
    pub(crate) fn connect_url(&self, server: &str, profile: &str) -> String {
        let base = self
            .public_base_url
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default();
        format!(
            "{base}/admin/connect/{}?profile={}",
            aigw_oauth::codec::uri_encode(server, false),
            aigw_oauth::codec::uri_encode(profile, false)
        )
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
        if let Some(e) = choice.client_error() {
            return Err(e);
        }
        let Some(auth) = choice.auth.as_deref() else {
            return Ok(None);
        };
        let server = ctx.server.metadata.name.clone();
        let header = HeaderName::from_bytes(auth.header_name().as_bytes())
            .map_err(|_| misconfigured("ungültiger Header-Name"))?;
        let bearer = auth.effective_scheme() == McpAuthScheme::Bearer;
        // E47: Tokens der Gateway-Identität bzw. OBO-Tokens des Nutzers nur für freigegebene
        // Ziele.
        let host = ctx
            .server
            .spec
            .url
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.host().map(str::to_owned))
            .unwrap_or_default();
        for scope in target_scopes(auth) {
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
        // E44 (AIGW-157): Blueprint-Credential nur mit YAML-Freigabe – auch wenn die Ressource
        // vor einer Änderung der Startkonfiguration geschrieben wurde.
        if let Err(m) = aigw_core::mcp_auth::check_agent_blueprint(&self.blueprints, "auth", auth) {
            self.metrics.request(&server, auth.method(), "blocked");
            return Err(ClientError::Auth {
                reason: "agent_blueprint_not_allowed",
                message: m,
            });
        }
        let source = match auth {
            McpAuth::Static(a) => Source::Static(choice.secret(&a.secret)?),
            McpAuth::EntraAgentId(a) => {
                let agent = choice
                    .acting_agent
                    .clone()
                    .ok_or_else(|| misconfigured("Entra Agent ID: keine Agent-Identität"))?;
                let env = self.entra_env();
                let (fetcher, authority, tenant) =
                    self.agent_fetcher(&env, policy, choice, a, agent)?;
                match a.mode {
                    McpAgentMode::App => {
                        let key = choice.fingerprint();
                        let cell = self.registry.get_or_insert(&key, || {
                            Ok::<_, ClientError>(TokenCell::new(
                                Box::new(EntraFetch {
                                    http: http.clone(),
                                    fetcher,
                                }),
                                self.skew,
                                Some(Arc::clone(&self.limiter)),
                            ))
                        })?;
                        Source::Token(cell)
                    }
                    McpAgentMode::Obo => Source::Obo(Arc::new(OboSource {
                        http: http.clone(),
                        fetcher: Arc::new(fetcher),
                        profile: aigw_oauth::entra::fingerprint(&[
                            ctx.server.metadata.name.as_bytes(),
                            &choice.fingerprint(),
                        ]),
                        registry: Arc::clone(&self.obo_registry),
                        skew: self.skew,
                        limiter: Arc::clone(&self.limiter),
                        current: Mutex::new(choice.delegated.clone()),
                        authorize_uri: format!(
                            "{}/{tenant}/oauth2/v2.0/authorize",
                            authority.trim_end_matches('/')
                        ),
                    })),
                }
            }
            McpAuth::OAuth2User(_) | McpAuth::UserToken(_) => {
                let provider = self
                    .user_tokens
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
                    .ok_or_else(|| {
                        misconfigured(
                            "Anmeldung je Nutzer: kein Token-Speicher (Datenbank mit Master-Key)",
                        )
                    })?;
                let user = choice
                    .user
                    .clone()
                    .ok_or_else(|| ClientError::user("user_required", "Kein Nutzer zugeordnet"))?;
                let profile = choice
                    .profile
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
                Source::User(Arc::new(UserSource {
                    provider,
                    connect_url: self.connect_url(&ctx.server.metadata.name, &profile),
                    req: UserTokenRequest {
                        server: ctx.server.metadata.name.clone(),
                        server_url: ctx.server.spec.url.clone(),
                        profile,
                        user,
                        auth: Arc::new(auth.clone()),
                        secrets: Arc::clone(&choice.secrets),
                    },
                }))
            }
            McpAuth::EntraObo(a) => {
                let env = self.entra_env();
                let (fetcher, authority, tenant) = self.entra_fetcher(
                    &env,
                    policy,
                    choice,
                    &a.entra,
                    a.scopes.join(" "),
                    "entra-obo",
                )?;
                Source::Obo(Arc::new(OboSource {
                    http: http.clone(),
                    fetcher: Arc::new(fetcher),
                    profile: aigw_oauth::entra::fingerprint(&[
                        ctx.server.metadata.name.as_bytes(),
                        &choice.fingerprint(),
                    ]),
                    registry: Arc::clone(&self.obo_registry),
                    skew: self.skew,
                    limiter: Arc::clone(&self.limiter),
                    current: Mutex::new(choice.delegated.clone()),
                    authorize_uri: format!(
                        "{}/{tenant}/oauth2/v2.0/authorize",
                        authority.trim_end_matches('/')
                    ),
                }))
            }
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

    /// Token-Quelle **als** Agent-Identität `agent` (AIGW-157, §7.4): Der Blueprint holt T1
    /// (`fmi_path` = `agent`, Scope `api://AzureADTokenExchange/.default`) mit seinem
    /// Nachweis; damit holt das Gateway das Token der Agent-Identität für die Scopes des Profils
    /// (`app`: Client Credentials, `obo`: On-Behalf-Of).
    fn agent_fetcher(
        &self,
        env: &EntraEnv,
        policy: &Arc<UpstreamPolicy>,
        choice: &AuthChoice,
        a: &McpAgentIdAuth,
        agent: String,
    ) -> Result<(EntraFetcher, String, String), ClientError> {
        if !aigw_oauth::entra::valid_id(&agent) {
            return Err(misconfigured("Entra Agent ID: ungültige Agent-Identität"));
        }
        let (blueprint, authority, tenant) = self.entra_fetcher(
            env,
            policy,
            choice,
            &a.blueprint,
            aigw_oauth::entra::TOKEN_EXCHANGE_SCOPE.to_owned(),
            "entra-agent-id",
        )?;
        let url = blueprint.token_url().clone();
        Ok((
            EntraFetcher::agent_identity(url, agent, a.scopes.join(" "), blueprint),
            authority,
            tenant,
        ))
    }

    /// Entra-Token-Quelle der App-Registrierung des Gateways (Client Credentials bzw. OBO):
    /// Token-URL `{authority}/{tenant}/oauth2/v2.0/token`, Nachweis aus Secret, Zertifikat,
    /// Workload Identity oder Managed Identity als Federated Credential. Liefert zusätzlich
    /// Authority und Tenant (für `authorization_uri` der Claims-Challenge).
    fn entra_fetcher(
        &self,
        env: &EntraEnv,
        policy: &Arc<UpstreamPolicy>,
        choice: &AuthChoice,
        e: &McpEntraClient,
        scope: String,
        what: &str,
    ) -> Result<(EntraFetcher, String, String), ClientError> {
        let need_ambient = |cred: &str| {
            if env.ambient_identity {
                Ok(())
            } else {
                Err(ClientError::Auth {
                    reason: "ambient_identity_disabled",
                    message: format!(
                        "{what} ({cred}) nutzt die Identität des Gateway-Prozesses und ist nicht \
                         freigegeben (upstream.entra.ambient_identity: true)"
                    ),
                })
            }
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
        let client_id = client_id.ok_or_else(|| misconfigured("entra.clientId fehlt"))?;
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
                let mi = e
                    .managed_identity_client_id
                    .clone()
                    .ok_or_else(|| misconfigured("entra.managedIdentityClientId fehlt"))?;
                let (endpoint, _) = MiEndpoint::from_env(env, true).map_err(misconfigured)?;
                EntraFetcher::federated_managed_identity(url, client_id, scope, endpoint, mi)
            }
        };
        Ok((f, authority, tenant))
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
            McpAuth::EntraObo(_) => Err(misconfigured("entra-obo hat eine eigene Token-Quelle")),
            McpAuth::EntraAgentId(_) => {
                Err(misconfigured("entra-agent-id hat eine eigene Token-Quelle"))
            }
            McpAuth::OAuth2User(_) | McpAuth::UserToken(_) => Err(misconfigured(
                "Anmeldung je Nutzer hat eine eigene Token-Quelle",
            )),
            McpAuth::OAuth2ClientCredentials(a) => {
                if let Some(e) = &a.entra {
                    let scope = a.scopes.first().cloned().unwrap_or_default();
                    let (f, _, _) = self.entra_fetcher(
                        &env,
                        policy,
                        choice,
                        e,
                        scope,
                        "oauth2-client-credentials",
                    )?;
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
            ..AuthCaller::default()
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
    /// Konzept 20 §6.3 mit Rückfall (AIGW-155): Zeilen 1–3, 6 und 8 – `entra-obo` mit
    /// `fallback: oauth2-user:graph-user`.
    #[test]
    fn obo_fallback_example_table() {
        let spec: McpServerSpec = serde_json::from_value(json!({
            "url": "https://m365.example.org/mcp",
            "auth": {"method": "entra-obo", "issuer": "entra-prod",
                "entra": {"credential": "clientSecret", "tenantId": "t", "clientId": "gw",
                    "secret": {"name": "gw"}},
                "scopes": ["api://m365/.default"], "fallback": "oauth2-user:graph-user"},
            "authProfiles": {
                "graph-user": {"method": "oauth2-user", "client": {"clientId": "c", "auth": "none"}},
                "pat": {"method": "user-token"}
            }
        }))
        .unwrap();
        let ctx = McpServerCtx {
            server: obj("m365", spec),
            credential: None,
        };
        let snap = Snapshot::default();
        let token = |kind: WorkloadTokenKind| {
            Some(Arc::new(DelegatedToken {
                issuer: "entra-prod".into(),
                kind,
                tenant: Some("t".into()),
                user: Some("oid-anna".into()),
                audiences: vec!["gw".into()],
                expires_at: i64::MAX,
                token: SecretString::new("tc"),
            }))
        };
        // Zeile 1: Entra-Token des Nutzers → OBO.
        let c = resolve(
            &snap,
            &ctx,
            Some(&AuthCaller {
                delegated: token(WorkloadTokenKind::Delegated),
                ..caller("copilot", Some("support"), "acme")
            }),
        );
        assert_eq!(c.method, "entra-obo");
        assert_eq!(c.identity, "default#obo:t/oid-anna");
        // Zeilen 2/3: persönlicher Key (spec.user) ohne Token → oauth2-user je Nutzer (ob eine
        // Verbindung besteht, prüft der Token-Speicher: authorization_required).
        let c = resolve(
            &snap,
            &ctx,
            Some(&AuthCaller {
                user: Some("anna".into()),
                ..caller("k-anna", Some("support"), "acme")
            }),
        );
        assert!(c.error.is_none(), "{c:?}");
        assert_eq!(c.method, "oauth2-user");
        assert_eq!(c.profile.as_deref(), Some("graph-user"));
        assert_eq!(c.identity, "graph-user#user:anna");
        assert_eq!(c.fallback_from.as_deref(), Some("default"));
        assert_eq!(c.identity_kind(), "user");
        // Zeile 6: App-Token (nicht tauschbar) → obo_token_required, kein Rückfall.
        let c = resolve(
            &snap,
            &ctx,
            Some(&AuthCaller {
                delegated: token(WorkloadTokenKind::App),
                user: Some("anna".into()),
                ..caller("agents", Some("support"), "acme")
            }),
        );
        assert_eq!(c.reason, Some("obo_token_required"));
        // Zeile 8: Key ohne spec.user, kein JWT → user_required.
        let c = resolve(&snap, &ctx, Some(&caller("k8", None, "acme")));
        assert_eq!(c.reason, Some("user_required"));
        assert_eq!(c.method, "oauth2-user");
        // user-token über eine Bindung: Identität je Nutzer.
        let snap = Snapshot {
            mcp_credential_bindings: vec![binding("p", "m365", ScopeLevel::ApiKey, "k9", "pat")],
            ..Snapshot::default()
        };
        let c = resolve(
            &snap,
            &ctx,
            Some(&AuthCaller {
                user: Some("bob".into()),
                ..caller("k9", None, "acme")
            }),
        );
        assert_eq!(c.method, "user-token");
        assert_eq!(c.identity, "pat#user:bob");
        assert!(c.user_bound);
    }

    /// AIGW-157: Reihenfolge agent > api-key > team > organization und `entra-agent-id` (beide
    /// Modi, Positivliste, Aussteller, Token-Art, Zielgruppe).
    #[test]
    fn agent_level_and_agent_id_resolution() {
        const AGENT: &str = "aaaa1111-0000-0000-0000-000000000001";
        let spec: McpServerSpec = serde_json::from_value(json!({
            "url": "https://graph-mcp.example.org/mcp",
            "auth": {"method": "static", "secret": {"name": "default-pat"}},
            "authProfiles": {
                "agent-app": {"method": "entra-agent-id", "mode": "app", "issuer": "entra",
                    "blueprint": {"credential": "clientSecret", "tenantId": "t",
                        "clientId": "bp", "secret": {"name": "bp-secret"}},
                    "agents": [AGENT.to_ascii_uppercase()],
                    "scopes": ["api://graph-mcp/.default"]},
                "agent-obo": {"method": "entra-agent-id", "mode": "obo", "issuer": "entra",
                    "blueprint": {"credential": "clientSecret", "tenantId": "t",
                        "clientId": "bp", "secret": {"name": "bp-secret"}},
                    "agents": [AGENT],
                    "scopes": ["api://graph-mcp/Mail.Read"]},
                "team": {"method": "static", "secret": {"name": "team-pat"}}
            }
        }))
        .unwrap();
        let ctx = McpServerCtx {
            server: obj("graph", spec),
            credential: None,
        };
        let target = format!("entra/{AGENT}");
        let mut snap = Snapshot {
            mcp_credential_bindings: vec![
                binding("t", "graph", ScopeLevel::Team, "ops", "team"),
                binding("k", "graph", ScopeLevel::ApiKey, "agents", "team"),
                binding("a", "graph", ScopeLevel::Agent, &target, "agent-app"),
            ],
            ..Snapshot::default()
        };
        let agent_caller = |kind: WorkloadTokenKind, delegated: Option<DelegatedToken>| {
            let mut c = caller("agents", Some("ops"), "acme");
            c.agent = Some(target.clone());
            c.agent_kind = Some(kind);
            c.delegated = delegated.map(Arc::new);
            c
        };
        // Ohne Agent: Key-Bindung (api-key > team).
        let c = resolve(&snap, &ctx, Some(&caller("agents", Some("ops"), "acme")));
        assert_eq!(c.binding(), Some("k"));
        // Mit Agent (App-Token): Agent-Bindung gewinnt, Identität je Agent.
        let c = resolve(
            &snap,
            &ctx,
            Some(&agent_caller(WorkloadTokenKind::App, None)),
        );
        assert_eq!(c.binding(), Some("a"));
        assert_eq!(c.method, "entra-agent-id");
        assert!(c.error.is_none(), "{:?}", c.error);
        assert_eq!(c.identity, format!("agent-app#agent:{AGENT}"));
        assert_eq!(c.acting_agent.as_deref(), Some(AGENT));
        assert_eq!(c.agent.as_deref(), Some(target.as_str()));
        assert_eq!(c.identity_kind(), "agent");
        let rec = c.record();
        assert_eq!(rec.identity, "agent");
        assert_eq!(rec.acting_agent.as_deref(), Some(AGENT));
        // mode: app mit delegiertem Token → kein stiller Wechsel auf App-Rechte.
        let c = resolve(
            &snap,
            &ctx,
            Some(&agent_caller(WorkloadTokenKind::Delegated, None)),
        );
        assert_eq!(c.reason, Some("agent_app_token_required"));
        // Anderer Aussteller bzw. nicht gelisteter Agent.
        let mut other = agent_caller(WorkloadTokenKind::App, None);
        other.agent = Some(format!("andere/{AGENT}"));
        snap.mcp_credential_bindings[2] = binding(
            "a",
            "graph",
            ScopeLevel::Agent,
            &format!("andere/{AGENT}"),
            "agent-app",
        );
        assert_eq!(
            resolve(&snap, &ctx, Some(&other)).reason,
            Some("agent_token_required")
        );
        let mut stranger = agent_caller(WorkloadTokenKind::App, None);
        stranger.agent = Some("entra/bbbb2222-0000-0000-0000-000000000002".into());
        snap.mcp_credential_bindings[2] = binding(
            "a",
            "graph",
            ScopeLevel::Agent,
            "entra/bbbb2222-0000-0000-0000-000000000002",
            "agent-app",
        );
        assert_eq!(
            resolve(&snap, &ctx, Some(&stranger)).reason,
            Some("agent_not_allowed")
        );
        // Anmeldung per API-Key bei einem Agent-Profil (Bindung am Key).
        snap.mcp_credential_bindings[1] =
            binding("k", "graph", ScopeLevel::ApiKey, "agents", "agent-app");
        assert_eq!(
            resolve(&snap, &ctx, Some(&caller("agents", Some("ops"), "acme"))).reason,
            Some("agent_token_required")
        );
        // mode: obo – delegiertes Token mit aud = Blueprint.
        snap.mcp_credential_bindings[2] =
            binding("a", "graph", ScopeLevel::Agent, &target, "agent-obo");
        let token = |aud: &str| DelegatedToken {
            issuer: "entra".into(),
            kind: WorkloadTokenKind::Delegated,
            tenant: Some("tid".into()),
            user: Some("oid-anna".into()),
            audiences: vec![aud.into()],
            expires_at: i64::MAX,
            token: SecretString::new("eyJ.user.token"),
        };
        let c = resolve(
            &snap,
            &ctx,
            Some(&agent_caller(
                WorkloadTokenKind::Delegated,
                Some(token("bp")),
            )),
        );
        assert!(c.error.is_none(), "{:?}", c.error);
        assert_eq!(c.identity, format!("agent-obo#agent:{AGENT}/tid/oid-anna"));
        assert!(c.delegated.is_some());
        let c = resolve(
            &snap,
            &ctx,
            Some(&agent_caller(
                WorkloadTokenKind::Delegated,
                Some(token("api://ai-gw")),
            )),
        );
        assert_eq!(c.reason, Some("obo_audience_mismatch"));
        let c = resolve(
            &snap,
            &ctx,
            Some(&agent_caller(WorkloadTokenKind::App, None)),
        );
        assert_eq!(c.reason, Some("obo_token_required"));
    }
}
