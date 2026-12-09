// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Upstream-Anmeldung von MCP-Servern (AIGW-154, `docs/konzept/20-mcp-upstream-anmeldung.md`
//! §5, Stufe 2): `McpServer.spec.auth` (Profil `default`), `spec.authProfiles` und die
//! Ressource `McpCredentialBinding`.
//!
//! Verfahren der Stufe 2 (geteilt, alle Aufrufer eines Profils handeln mit derselben
//! Upstream-Identität): `static`, `oauth2-client-credentials` (generisch oder Entra) und
//! `entra-managed-identity`. Stufe 3 (AIGW-156): `entra-obo` (nutzergebunden, Entra
//! On-Behalf-Of mit dem eingehenden Entra-Token des Nutzers als Assertion). Stufe 4 (AIGW-155):
//! `oauth2-user` (Authorization Code + PKCE je Nutzer) und `user-token` (eigenes Token des
//! Nutzers, im Self-Service hinterlegt); die Tokens liegen verschlüsselt im Token-Speicher
//! (`mcp_user_token`), nie in der Ressource. Stufe 5 (AIGW-157): `entra-agent-id` (Gateway als
//! Agent-Host mit dem Credential des Agent Identity Blueprints, `mode: app | obo`). Geheimnisse sind immer Verweise auf ein `Secret`
//! mit Feld ([`McpSecretRef`]) – nie Werte. Die Prüfung steht in [`crate::mcp_auth`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Scope;

/// Name des Standardprofils (`spec.auth`).
pub const DEFAULT_PROFILE: &str = "default";

/// Verweis auf ein Feld eines `Secret`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpSecretRef {
    /// Name des `Secret`.
    pub name: String,
    /// Feld (Standard `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl McpSecretRef {
    /// Wirksames Feld (Standard `value`, Standardfeld eines `Secret`).
    pub fn field(&self) -> &str {
        self.field
            .as_deref()
            .unwrap_or(super::SecretSpec::DEFAULT_FIELD)
    }
}

/// Schema des Header-Werts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub enum McpAuthScheme {
    /// `Bearer <token>`.
    #[serde(rename = "Bearer", alias = "bearer")]
    Bearer,
    /// Token unverändert.
    #[serde(rename = "none")]
    None,
}

/// Gemeinsame Felder aller Verfahren: Header, Schema und Zuordenbarkeit.
pub trait McpAuthCommon {
    /// Header (Standard `authorization`).
    fn header(&self) -> Option<&str>;
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    fn scheme(&self) -> Option<McpAuthScheme>;
    /// Ziele, denen eingeschränkte Rollen das Profil zuordnen dürfen (leer = jedem Ziel im
    /// eigenen Bereich).
    fn assignable_to(&self) -> &[Scope];
}

/// `static`: geteiltes Geheimnis aus einem `Secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpStaticAuth {
    /// Geheimnis (Feld Standard `value`).
    pub secret: McpSecretRef,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

/// Discovery des Authorization Servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpDiscovery {
    /// RFC 9728 am MCP-Server, dann RFC 8414 / OpenID Connect Discovery (Standard).
    #[default]
    Mcp,
    /// RFC 8414 / OpenID Connect Discovery am konfigurierten `issuer`.
    Issuer,
    /// Keine Discovery: Endpunkte stehen in der Konfiguration.
    None,
}

/// Generischer OAuth-Authorization-Server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpAuthorizationServer {
    /// Art der Discovery.
    #[serde(default)]
    pub discovery: McpDiscovery,
    /// Issuer (Pflicht bei `discovery: issuer`; bei `mcp` optional zur Auswahl aus
    /// `authorization_servers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Authorization-Endpunkt (nur nutzergebundene Verfahren, ab Stufe 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// Token-Endpunkt (Pflicht bei `discovery: none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// Revocation-Endpunkt (RFC 7009, optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
}

/// Registrierung des OAuth-Clients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpClientRegistration {
    /// Vorab registriert (Standard).
    #[default]
    Static,
    /// Client ID Metadata Document (nur `oauth2-user`, AIGW-155): Client-ID ist die URL
    /// `<public_base_url>/.well-known/aigw/mcp-client.json`.
    Cimd,
    /// Dynamic Client Registration, RFC 7591 (nur `oauth2-user` und nur mit
    /// `mcp.auth.allow_dynamic_registration`).
    Dcr,
}

/// Client-Authentifizierung am Token-Endpunkt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpClientAuthMethod {
    /// Öffentlicher Client (nur `client_id`).
    None,
    /// `client_secret_basic` bzw. `client_secret_post` (Standard).
    #[default]
    ClientSecret,
    /// `private_key_jwt` (RFC 7523; RS256 oder ES256).
    PrivateKeyJwt,
    /// Entra-Föderation mit benutzerzugewiesener Managed Identity – für MCP nur über
    /// `entra.credential: federatedManagedIdentity`.
    EntraFederated,
}

/// OAuth-Client des Gateways.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpOAuthClient {
    /// Client-ID.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    /// Registrierung (Stufe 2: nur `static`).
    #[serde(default, skip_serializing_if = "is_static_registration")]
    pub registration: McpClientRegistration,
    /// Client-Authentifizierung (Standard `client-secret`).
    #[serde(default)]
    pub auth: McpClientAuthMethod,
    /// Client-Secret (bei `client-secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<McpSecretRef>,
    /// Privater Schlüssel als PEM (PKCS#8 RSA oder EC P-256; bei `private-key-jwt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<McpSecretRef>,
    /// Schlüssel-ID für den JWT-Header (`kid`, optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Client-ID der benutzerzugewiesenen Managed Identity (nur `entra-federated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_identity_client_id: Option<String>,
}

fn is_static_registration(r: &McpClientRegistration) -> bool {
    *r == McpClientRegistration::Static
}

/// Anmeldung des Gateways bei Entra ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum McpEntraCredential {
    /// Client-Secret aus `secret`.
    ClientSecret,
    /// Zertifikat (PEM mit privatem Schlüssel) aus `secret`, optional Passwort aus `password`.
    ClientCertificate,
    /// Workload Identity (AKS, `AZURE_FEDERATED_TOKEN_FILE`; nur mit
    /// `upstream.entra.ambient_identity`).
    WorkloadIdentity,
    /// Benutzerzugewiesene Managed Identity als Federated Identity Credential der
    /// App-Registrierung (nur mit `upstream.entra.ambient_identity`).
    FederatedManagedIdentity,
}

impl McpEntraCredential {
    /// Bezeichner wie in YAML.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecret => "clientSecret",
            Self::ClientCertificate => "clientCertificate",
            Self::WorkloadIdentity => "workloadIdentity",
            Self::FederatedManagedIdentity => "federatedManagedIdentity",
        }
    }

    /// Nutzt die Identität des Gateway-Prozesses (Workload/Managed Identity)?
    pub fn is_ambient(self) -> bool {
        matches!(
            self,
            Self::WorkloadIdentity | Self::FederatedManagedIdentity
        )
    }
}

/// Entra-Einstellungen (Felder wie `ProviderCredential.spec.entra`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpEntraClient {
    /// Art der Anmeldung.
    pub credential: McpEntraCredential,
    /// Tenant-ID (bei `workloadIdentity` Standard `AZURE_TENANT_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Client-ID der App-Registrierung (bei `workloadIdentity` Standard `AZURE_CLIENT_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Authority (nur `https://host`, Sovereign Clouds; Standard
    /// `https://login.microsoftonline.com`; nicht bei den Verfahren mit Prozessidentität).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// Client-Secret bzw. Zertifikat (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<McpSecretRef>,
    /// Passwort eines verschlüsselten Zertifikatsschlüssels (nur `clientCertificate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<McpSecretRef>,
    /// Zertifikatskette als `x5c` mitsenden (nur `clientCertificate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_x5c: Option<bool>,
    /// Client-ID der benutzerzugewiesenen Managed Identity (nur `federatedManagedIdentity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_identity_client_id: Option<String>,
}

/// `oauth2-client-credentials`: Dienstidentität des Gateways (generisch oder Entra).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpClientCredentialsAuth {
    /// Generischer Authorization Server (mit `client`; nicht zusammen mit `entra`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_server: Option<McpAuthorizationServer>,
    /// Generischer OAuth-Client (mit `authorizationServer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<McpOAuthClient>,
    /// Entra ID statt `authorizationServer`/`client`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entra: Option<McpEntraClient>,
    /// Scopes (bei Entra genau einer, z. B. `api://…/.default`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Resource Indicator (RFC 8707; nur generisch, Standard: URL des Servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

/// Art der Prozessidentität bei `entra-managed-identity`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpIdentityKind {
    /// Managed Identity (IMDS, `IDENTITY_ENDPOINT` von App Service/Container Apps, Azure Arc).
    #[default]
    Managed,
    /// Workload Identity (AKS, `AZURE_FEDERATED_TOKEN_FILE`).
    Workload,
}

/// `entra-managed-identity`: Managed bzw. Workload Identity des Gateway-Prozesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpManagedIdentityAuth {
    /// Scope (muss in `mcp.auth.token_targets` für den Host des Servers stehen, E47).
    pub scope: String,
    /// Client-ID (benutzerzugewiesene Identität; bei `workload` Standard `AZURE_CLIENT_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `managed` (Standard) oder `workload`.
    #[serde(default, skip_serializing_if = "is_managed")]
    pub kind: McpIdentityKind,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

fn is_managed(k: &McpIdentityKind) -> bool {
    *k == McpIdentityKind::Managed
}

/// Rückfall von `entra-obo`, wenn kein Entra-Token des Nutzers vorliegt (Konzept 20 §6.2).
pub const OBO_FALLBACK_NONE: &str = "none";

/// `entra-obo` (AIGW-156, Konzept 20 §5.3, §7.2): Das Gateway tauscht das **eingehende**
/// Entra-Token des Nutzers (Aussteller `issuer` aus `auth.jwt.issuers`, `idtyp=user`,
/// `aud` = Gateway-App) per On-Behalf-Of gegen ein Token für `scopes`. Das Eingangstoken wird
/// nie weitergereicht; `scopes` müssen in `mcp.auth.token_targets` für den Host des Servers
/// stehen (E47).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpOboAuth {
    /// App-Registrierung des Gateways (Middle-Tier) und ihre Anmeldung bei Entra.
    pub entra: McpEntraClient,
    /// Delegierte Scopes beim Upstream (z. B. `https://graph.microsoft.com/Mail.Read` oder
    /// `api://<app>/.default`), alle aus `mcp.auth.token_targets`.
    pub scopes: Vec<String>,
    /// Name des Ausstellers aus `auth.jwt.issuers` (Profil `entra`), dessen Tokens getauscht
    /// werden.
    pub issuer: String,
    /// Erlaubte `aud`-Werte des Eingangstokens (Standard: `entra.clientId` und
    /// `api://<entra.clientId>`). Entra tauscht nur Tokens mit `aud` = Gateway-App.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Rückfall ohne Entra-Token: `none` (Standard, Fehler `obo_token_required`) oder
    /// `oauth2-user:<profil>` (gespeicherte Verbindung des wirksamen Nutzers, AIGW-155).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

impl McpOboAuth {
    /// Wirksame erlaubte Zielgruppen des Eingangstokens.
    pub fn accepted_audiences(&self) -> Vec<String> {
        if !self.audiences.is_empty() {
            return self.audiences.clone();
        }
        match &self.entra.client_id {
            Some(c) => vec![c.clone(), format!("api://{c}")],
            None => Vec::new(),
        }
    }
}

/// Präfix des Rückfalls von `entra-obo` auf ein `oauth2-user`-Profil (Konzept 20 §6.2).
pub const OBO_FALLBACK_OAUTH2_USER: &str = "oauth2-user:";

impl McpOboAuth {
    /// Profil des Rückfalls `oauth2-user:<profil>` (sonst `None`).
    pub fn fallback_profile(&self) -> Option<&str> {
        self.fallback
            .as_deref()
            .and_then(|f| f.strip_prefix(OBO_FALLBACK_OAUTH2_USER))
    }
}

/// `oauth2-user` (AIGW-155, Konzept 20 §5.3, §7.1): Der Nutzer verbindet sich im Browser
/// (Authorization Code + PKCE S256, `state`, RFC 9207 `iss`); das Gateway hält Access- und
/// Refresh-Token je (Nutzer, Server, Profil) verschlüsselt und erneuert sie automatisch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpOAuthUserAuth {
    /// Authorization Server (Standard: Discovery `mcp`, RFC 9728 am Server).
    #[serde(default)]
    pub authorization_server: McpAuthorizationServer,
    /// OAuth-Client des Gateways (`registration`: `static`, `cimd` oder `dcr`).
    #[serde(default)]
    pub client: McpOAuthClient,
    /// Scopes (leer: `scope` aus der Challenge bzw. `scopes_supported` des Servers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Resource Indicator (RFC 8707; Standard: URL des Servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Refresh-Token nutzen (Standard `true`; ergänzt `offline_access`, falls angeboten).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<bool>,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

impl McpOAuthUserAuth {
    /// Refresh-Token nutzen?
    pub fn uses_refresh(&self) -> bool {
        self.refresh.unwrap_or(true)
    }
}

/// `user-token` (AIGW-155, Konzept 20 K4): Der Nutzer hinterlegt im Self-Service sein eigenes
/// Token (z. B. einen persönlichen Zugangsschlüssel); Admins können es nicht setzen. Gespeichert
/// wie `oauth2-user`, ohne Refresh.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpUserTokenAuth {
    /// Hinweis für den Nutzer (Text, optional mit Link), z. B. wo das Token angelegt wird.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// Gültigkeit eines hinterlegten Tokens in Tagen (danach `expired`; Standard: unbegrenzt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_days: Option<u32>,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

/// Modus von `entra-agent-id` (AIGW-157, Konzept 20 §7.4).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum McpAgentMode {
    /// Autonom: Token **als** Agent-Identität mit deren App-Rechten (Eingangstoken `idtyp=app`).
    App,
    /// Im Auftrag des Nutzers, für den der Agent handelt (Agent-OBO; Eingangstoken
    /// `idtyp=user` mit `aud` = Blueprint).
    Obo,
}

impl McpAgentMode {
    /// Bezeichner wie in YAML.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Obo => "obo",
        }
    }
}

/// `entra-agent-id` (AIGW-157, Konzept 20 §5.3, §7.4, E44): Das Gateway ist **Agent-Host** und
/// hält das Credential des Agent Identity Blueprints. Für eine anmeldende Agent-Identität aus
/// `agents` holt es erst das Blueprint-Token T1 (`fmi_path` = Agent-Identität) und damit das
/// Token **als** Agent-Identität – autonom (`mode: app`) oder im Auftrag des Nutzers
/// (`mode: obo`). Nur, wenn der Blueprint in `mcp.auth.agent_blueprints` (YAML) freigegeben ist;
/// das Eingangstoken wird nie weitergereicht.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpAgentIdAuth {
    /// `app` (eigenes Token des Agenten) oder `obo` (im Auftrag des Nutzers).
    pub mode: McpAgentMode,
    /// Agent Identity Blueprint: `clientId` (App-ID des Blueprints), `tenantId` und Nachweis
    /// (`credential` wie bei `entra`; empfohlen `federatedManagedIdentity` bzw.
    /// `clientCertificate`).
    pub blueprint: McpEntraClient,
    /// Positivliste der Agent-Identitäten (App-ID, Claim `azp`/`appid`) dieses Blueprints, für
    /// die das Gateway Tokens holt.
    pub agents: Vec<String>,
    /// Scopes beim Upstream: `app` genau einer (`…/.default`), `obo` 1–32 delegierte Scopes;
    /// alle aus `mcp.auth.token_targets` (E47).
    pub scopes: Vec<String>,
    /// Name des Ausstellers aus `auth.jwt.issuers` (Profil `entra`), dessen Agent-Tokens gelten.
    pub issuer: String,
    /// Nur `obo`: erlaubte `aud` des Eingangstokens (Standard: `blueprint.clientId` und
    /// `api://<blueprint.clientId>`; Entra tauscht nur Tokens mit `aud` = Blueprint).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Header (Standard `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Schema (Standard `Bearer` beim Header `authorization`, sonst `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<McpAuthScheme>,
    /// Zuordenbar an (für Bindungen eingeschränkter Rollen).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable_to: Vec<Scope>,
}

impl McpAgentIdAuth {
    /// Wirksame erlaubte Zielgruppen des Eingangstokens (`mode: obo`).
    pub fn accepted_audiences(&self) -> Vec<String> {
        if !self.audiences.is_empty() {
            return self.audiences.clone();
        }
        match &self.blueprint.client_id {
            Some(c) => vec![c.clone(), format!("api://{c}")],
            None => Vec::new(),
        }
    }

    /// Steht die Agent-Identität `agent` (App-ID) in der Positivliste? GUIDs ohne Rücksicht auf
    /// Groß-/Kleinschreibung.
    pub fn allows_agent(&self, agent: &str) -> bool {
        self.agents.iter().any(|a| a.eq_ignore_ascii_case(agent))
    }
}

/// Anmeldeprofil: Verfahren (`method`) und seine Felder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "method")]
pub enum McpAuth {
    /// Geteiltes Geheimnis.
    #[serde(rename = "static")]
    Static(McpStaticAuth),
    /// OAuth 2.0 Client Credentials (generisch oder Entra).
    #[serde(rename = "oauth2-client-credentials")]
    OAuth2ClientCredentials(Box<McpClientCredentialsAuth>),
    /// Managed bzw. Workload Identity des Gateways.
    #[serde(rename = "entra-managed-identity")]
    EntraManagedIdentity(McpManagedIdentityAuth),
    /// Entra On-Behalf-Of mit dem Token des Nutzers (nutzergebunden, AIGW-156).
    #[serde(rename = "entra-obo")]
    EntraObo(Box<McpOboAuth>),
    /// OAuth je Nutzer (Authorization Code + PKCE, AIGW-155).
    #[serde(rename = "oauth2-user")]
    OAuth2User(Box<McpOAuthUserAuth>),
    /// Eigenes Token des Nutzers (Self-Service, AIGW-155).
    #[serde(rename = "user-token")]
    UserToken(McpUserTokenAuth),
    /// Microsoft Entra Agent ID, Gateway als Agent-Host (AIGW-157).
    #[serde(rename = "entra-agent-id")]
    EntraAgentId(Box<McpAgentIdAuth>),
}

impl McpAuth {
    /// Bezeichner des Verfahrens (`method`).
    pub fn method(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::OAuth2ClientCredentials(_) => "oauth2-client-credentials",
            Self::EntraManagedIdentity(_) => "entra-managed-identity",
            Self::EntraObo(_) => "entra-obo",
            Self::OAuth2User(_) => "oauth2-user",
            Self::UserToken(_) => "user-token",
            Self::EntraAgentId(_) => "entra-agent-id",
        }
    }

    /// Identitätsgebundenes Verfahren (Upstream-Identität je wirksamem Nutzer bzw. je
    /// Agent-Identität, §10)?
    pub fn is_user_bound(&self) -> bool {
        matches!(
            self,
            Self::EntraObo(_) | Self::OAuth2User(_) | Self::UserToken(_) | Self::EntraAgentId(_)
        )
    }

    /// Verfahren mit gespeicherter Verbindung je (Nutzer, Server, Profil) (`oauth2-user`,
    /// `user-token`; Token-Speicher `mcp_user_token`, AIGW-155)?
    pub fn is_stored_connection(&self) -> bool {
        matches!(self, Self::OAuth2User(_) | Self::UserToken(_))
    }

    fn common(&self) -> &dyn McpAuthCommon {
        match self {
            Self::Static(a) => a,
            Self::OAuth2ClientCredentials(a) => a.as_ref(),
            Self::EntraManagedIdentity(a) => a,
            Self::EntraObo(a) => a.as_ref(),
            Self::OAuth2User(a) => a.as_ref(),
            Self::UserToken(a) => a,
            Self::EntraAgentId(a) => a.as_ref(),
        }
    }

    /// Header des Tokens (kleingeschrieben, Standard `authorization`).
    pub fn header_name(&self) -> String {
        self.common()
            .header()
            .unwrap_or("authorization")
            .to_ascii_lowercase()
    }

    /// Wirksames Schema: ausdrücklich gesetzt, sonst `Bearer` bei `authorization`.
    pub fn effective_scheme(&self) -> McpAuthScheme {
        self.common().scheme().unwrap_or_else(|| {
            if self.header_name() == "authorization" {
                McpAuthScheme::Bearer
            } else {
                McpAuthScheme::None
            }
        })
    }

    /// `assignableTo` des Profils.
    pub fn assignable_to(&self) -> &[Scope] {
        self.common().assignable_to()
    }

    /// Alle Secret-Verweise (für Existenzprüfung und Snapshot-Auflösung).
    pub fn secret_refs(&self) -> Vec<(&'static str, &McpSecretRef)> {
        let mut out = Vec::new();
        match self {
            Self::Static(a) => out.push(("secret", &a.secret)),
            Self::OAuth2ClientCredentials(a) => {
                if let Some(c) = &a.client {
                    out.extend(c.secret.as_ref().map(|s| ("client.secret", s)));
                    out.extend(c.key.as_ref().map(|s| ("client.key", s)));
                }
                if let Some(e) = &a.entra {
                    out.extend(e.secret.as_ref().map(|s| ("entra.secret", s)));
                    out.extend(e.password.as_ref().map(|s| ("entra.password", s)));
                }
            }
            Self::EntraManagedIdentity(_) => {}
            Self::EntraObo(a) => {
                out.extend(a.entra.secret.as_ref().map(|s| ("entra.secret", s)));
                out.extend(a.entra.password.as_ref().map(|s| ("entra.password", s)));
            }
            Self::OAuth2User(a) => {
                out.extend(a.client.secret.as_ref().map(|s| ("client.secret", s)));
                out.extend(a.client.key.as_ref().map(|s| ("client.key", s)));
            }
            Self::UserToken(_) => {}
            Self::EntraAgentId(a) => {
                out.extend(a.blueprint.secret.as_ref().map(|s| ("blueprint.secret", s)));
                out.extend(
                    a.blueprint
                        .password
                        .as_ref()
                        .map(|s| ("blueprint.password", s)),
                );
            }
        }
        out
    }

    /// Nutzt das Verfahren die Identität des Gateway-Prozesses (Managed/Workload Identity)?
    pub fn uses_ambient_identity(&self) -> bool {
        match self {
            Self::Static(_) => false,
            Self::OAuth2ClientCredentials(a) => {
                a.entra.as_ref().is_some_and(|e| e.credential.is_ambient())
            }
            Self::EntraManagedIdentity(_) => true,
            Self::EntraObo(a) => a.entra.credential.is_ambient(),
            Self::OAuth2User(_) | Self::UserToken(_) => false,
            Self::EntraAgentId(a) => a.blueprint.credential.is_ambient(),
        }
    }
}

macro_rules! common_impl {
    ($t:ty) => {
        impl McpAuthCommon for $t {
            fn header(&self) -> Option<&str> {
                self.header.as_deref()
            }
            fn scheme(&self) -> Option<McpAuthScheme> {
                self.scheme
            }
            fn assignable_to(&self) -> &[Scope] {
                &self.assignable_to
            }
        }
    };
}
common_impl!(McpStaticAuth);
common_impl!(McpClientCredentialsAuth);
common_impl!(McpManagedIdentityAuth);
common_impl!(McpOboAuth);
common_impl!(McpOAuthUserAuth);
common_impl!(McpUserTokenAuth);
common_impl!(McpAgentIdAuth);

/// Benannte Anmeldeprofile eines Servers (`spec.authProfiles`).
pub type McpAuthProfiles = BTreeMap<String, McpAuth>;

/// Zuordnung eines Anmeldeprofils zu einer Ebene (Konzept 20 §8.1): `organization`, `team`,
/// `api-key` oder `agent` (AIGW-157). Je (Server, Ebene, Ziel) höchstens eine Bindung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCredentialBindingSpec {
    /// MCP-Server (Name).
    pub server: String,
    /// Ebene und Ziel (`organization`, `team`, `api-key`, `agent` mit `<aussteller>/<kennung>`).
    pub subject: Scope,
    /// Profil des Servers (`default` = `spec.auth`); genau eines von `profile`/`auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Eigene Anmeldung (schreibt nur der globale `admin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<McpAuth>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tagged_round_trip_and_unknown_fields() {
        let v = json!({"method": "static", "secret": {"name": "pat"}, "header": "x-api-key"});
        let a: McpAuth = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(a.method(), "static");
        assert_eq!(a.header_name(), "x-api-key");
        assert_eq!(a.effective_scheme(), McpAuthScheme::None);
        assert_eq!(serde_json::to_value(&a).unwrap(), v);
        let bad = json!({"method": "static", "secret": {"name": "pat"}, "bogus": 1});
        assert!(serde_json::from_value::<McpAuth>(bad).is_err());
        let obo: McpAuth = serde_json::from_value(json!({
            "method": "entra-obo", "issuer": "entra-prod",
            "entra": {"credential": "clientSecret", "tenantId": "t", "clientId": "gw",
                "secret": {"name": "gw-secret"}},
            "scopes": ["https://graph.microsoft.com/Mail.Read"]
        }))
        .unwrap();
        assert!(obo.is_user_bound());
        assert!(!obo.uses_ambient_identity());
        assert_eq!(obo.secret_refs().len(), 1);
        let McpAuth::EntraObo(o) = &obo else {
            unreachable!()
        };
        assert_eq!(o.accepted_audiences(), ["gw", "api://gw"]);
        let unknown = json!({"method": "oauth2-magic"});
        assert!(serde_json::from_value::<McpAuth>(unknown).is_err());
        let user: McpAuth = serde_json::from_value(json!({
            "method": "oauth2-user",
            "client": {"clientId": "Iv1.abc", "secret": {"name": "gh-app", "field": "clientSecret"}},
            "scopes": ["repo"]
        }))
        .unwrap();
        assert!(user.is_user_bound() && user.is_stored_connection());
        assert_eq!(user.secret_refs().len(), 1);
        let McpAuth::OAuth2User(u) = &user else {
            unreachable!()
        };
        assert_eq!(u.authorization_server.discovery, McpDiscovery::Mcp);
        assert!(u.uses_refresh());
        let pat: McpAuth = serde_json::from_value(json!({
            "method": "user-token", "header": "x-api-key", "help": "PAT anlegen", "expiresDays": 90
        }))
        .unwrap();
        assert!(pat.is_stored_connection());
        assert_eq!(pat.effective_scheme(), McpAuthScheme::None);
        assert!(pat.secret_refs().is_empty());
        let mi: McpAuth = serde_json::from_value(json!({
            "method": "entra-managed-identity", "scope": "api://x/.default"
        }))
        .unwrap();
        assert!(mi.uses_ambient_identity());
        assert_eq!(mi.effective_scheme(), McpAuthScheme::Bearer);
        let cc: McpAuth = serde_json::from_value(json!({
            "method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "none", "tokenEndpoint": "https://as/token"},
            "client": {"clientId": "c", "secret": {"name": "s", "field": "clientSecret"}},
            "scopes": ["read"]
        }))
        .unwrap();
        assert_eq!(cc.secret_refs().len(), 1);
        assert_eq!(cc.secret_refs()[0].1.field(), "clientSecret");
        let agent: McpAuth = serde_json::from_value(json!({
            "method": "entra-agent-id", "mode": "obo", "issuer": "entra-prod",
            "blueprint": {"credential": "clientCertificate", "tenantId": "t", "clientId": "bp",
                "secret": {"name": "bp-cert"}},
            "agents": ["AAAA-1"], "scopes": ["https://graph.microsoft.com/Mail.Read"]
        }))
        .unwrap();
        assert_eq!(agent.method(), "entra-agent-id");
        assert!(agent.is_user_bound() && !agent.is_stored_connection());
        assert_eq!(agent.secret_refs()[0].0, "blueprint.secret");
        let McpAuth::EntraAgentId(a) = &agent else {
            unreachable!()
        };
        assert_eq!(a.accepted_audiences(), ["bp", "api://bp"]);
        assert!(a.allows_agent("aaaa-1") && !a.allows_agent("bbbb"));
        assert!(
            serde_json::from_value::<McpAuth>(json!({"method": "entra-agent-id", "mode": "x"}))
                .is_err()
        );
    }
}
