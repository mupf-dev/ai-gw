// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Microsoft Entra ID als [`TokenSource`](crate::auth::TokenSource) für Azure OpenAI und Claude in
//! Azure AI Foundry (`provider: anthropic`)
//! (`settings.auth: entraId`, AIGW-82).
//!
//! | `settings.entraCredential` | Ablauf | Herkunft |
//! |---|---|---|
//! | `clientSecret` | OAuth 2.0 Client Credentials mit `client_secret` | Zugangsdaten `tenantId`, `clientId`, `clientSecret` |
//! | `clientCertificate` | Client Credentials mit signierter JWT-Assertion (RS256, `x5t`, optional `x5c`) | Zugangsdaten `tenantId`, `clientId`, `clientCertificate` (PEM: Zertifikat(e) + privater RSA-Schlüssel, auch verschlüsselt mit `clientCertificatePassword`) |
//! | `workloadIdentity` | Client Credentials mit föderiertem Token (`client_assertion` aus `AZURE_FEDERATED_TOKEN_FILE`) | Prozessumgebung (AKS), `tenantId`/`clientId` auch aus Zugangsdaten/Einstellungen |
//! | `managedIdentity` | Azure-Metadatendienst (IMDS `169.254.169.254`), App Service (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`) bzw. Azure Arc (`IDENTITY_ENDPOINT` + `IMDS_ENDPOINT`, Challenge mit Schlüsseldatei) | optional `clientId` (benutzerzugewiesen; nicht bei Azure Arc) |
//!
//! **Client-Zertifikat (AIGW-94):** Verschlüsselte PKCS#8-Schlüssel (`ENCRYPTED PRIVATE KEY`,
//! PBES2/PBKDF2/AES-CBC, siehe [`crate::entra_key`]) mit dem Passwort aus dem Zugangsdaten-Feld
//! `clientCertificatePassword` (als Wert oder per `valueFrom` aus Datei/Umgebung).
//! `settings.entraSendX5c: true` (bzw. `spec.entra.sendX5c`) schickt die Zertifikatskette als
//! `x5c` im Header der Assertion mit – nötig für die Anmeldung über Subject Name + Issuer
//! („SNI“, automatische Zertifikatsrotation ohne neuen Fingerabdruck in Entra).
//!
//! **Azure Arc (AIGW-94):** Der lokale Agent beantwortet die erste Anfrage mit `401` und
//! `WWW-Authenticate: Basic realm=<Datei>`; die Datei muss im Arc-Verzeichnis
//! ([`ARC_TOKEN_DIR`]) liegen, auf `.key` enden und höchstens 4 KiB groß sein (Pfad nach
//! Auflösen symbolischer Links geprüft). Ihr Inhalt geht als `Authorization: Basic …` in die
//! zweite Anfrage. Wie jede Managed Identity nur mit `upstream.entra.ambient_identity`.
//!
//! Ohne `entraCredential` gilt `clientSecret` bzw. `clientCertificate`, je nachdem, welches Feld
//! die Zugangsdaten enthalten.
//!
//! - **Scope:** `settings.entraScope`, Standard [`COGNITIVE_SERVICES_SCOPE`]. Bei
//!   Workload/Managed Identity (Identität des Gateways selbst) nur die Cognitive-Services-Scopes
//!   der Azure-Clouds ([`AMBIENT_SCOPES`]).
//! - **Authority:** `settings.entraAuthority` (Sovereign Clouds, z. B.
//!   `https://login.microsoftonline.us`), Standard [`DEFAULT_AUTHORITY`]. Bei Workload Identity
//!   ausschließlich aus `AZURE_AUTHORITY_HOST` (das föderierte Token des Pods geht an keinen per
//!   Admin-API gewählten Host).
//! - **Cache je Credential:** Deployments mit denselben Zugangsdaten (und gleichem Scope,
//!   gleicher Authority) teilen sich eine Token-Quelle – auch über Konfigurationswechsel hinweg,
//!   solange ein Deployment sie nutzt. Der Schlüssel ist ein SHA-256 über alle Merkmale
//!   einschließlich des Geheimnisses (Rotation = neue Quelle); Geheimnisse selbst liegen nur in
//!   der Quelle.
//! - **HTTP:** Alle Abrufe laufen über aigw-outbound mit dem Client des Deployments
//!   (`upstream.roots`, SSRF-Regeln). Managed Identity schaltet über
//!   [`aigw_outbound::OutboundClient::with_exempt_host`] gezielt nur den Metadaten-Endpunkt frei.

//!
//! **Gemeinsamer Baustein (AIGW-154):** Der Token-Abruf selbst (Verfahren, Zertifikat,
//! Managed-Identity-Endpunkte) liegt in `aigw_oauth::entra` und wird mit der
//! MCP-Upstream-Anmeldung geteilt; hier stehen nur das Lesen der Deployment-Einstellungen und
//! der Cache je Credential.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use aigw_core::ir::UpstreamError;
use aigw_core::resource::SecretString;
use aigw_core::snapshot::DeploymentCtx;
pub use aigw_oauth::entra::{
    AMBIENT_IDENTITY_KEY, AMBIENT_SCOPES, ARC_TOKEN_DIR, COGNITIVE_SERVICES_SCOPE,
    ClientCertificate, DEFAULT_AUTHORITY, EntraEnv, EntraFetcher, IMDS_ENDPOINT, MiEndpoint,
    ambient_identity, set_ambient_identity,
};
use aigw_oauth::entra::{fingerprint, valid_id};
use aws_lc_rs::digest;
use http::{HeaderValue, Uri};

use crate::auth::{FetchFuture, RefreshingToken, TokenFetcher};
use crate::client::UpstreamClient;
use crate::settings::Settings;
use crate::{ConfigError, codec};

/// Token-Quelle für Entra ID mit Cache und Hintergrund-Erneuerung.
pub type EntraTokenSource = RefreshingToken<EntraFetcher>;

impl TokenFetcher for EntraFetcher {
    fn label(&self) -> &'static str {
        EntraFetcher::label(self)
    }

    fn client_for(&self, deployment: &UpstreamClient) -> Result<UpstreamClient, UpstreamError> {
        EntraFetcher::client_for(self, deployment.outbound())
            .map(UpstreamClient::from_outbound)
            .map_err(UpstreamError::from)
    }

    fn fetch<'a>(&'a self, client: &'a UpstreamClient) -> FetchFuture<'a> {
        Box::pin(async move {
            EntraFetcher::fetch(self, client.outbound())
                .await
                .map_err(UpstreamError::from)
        })
    }
}

static SOURCES: LazyLock<Mutex<HashMap<[u8; 32], Weak<EntraTokenSource>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Gemeinsame Token-Quelle für `key` (eine je Credential), sonst `make()`.
fn shared(key: [u8; 32], make: impl FnOnce() -> EntraTokenSource) -> Arc<EntraTokenSource> {
    let mut map = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(src) = map.get(&key).and_then(Weak::upgrade) {
        return src;
    }
    map.retain(|_, w| w.strong_count() > 0);
    let src = Arc::new(make());
    map.insert(key, Arc::downgrade(&src));
    src
}

/// Baut (bzw. teilt) die Entra-ID-Token-Quelle eines Azure-Deployments mit
/// `settings.auth: entraId` und den Werten der Prozessumgebung; Workload/Managed Identity nur
/// mit [`set_ambient_identity`]`(true)`.
pub fn token_source(dep: &DeploymentCtx) -> Result<Arc<EntraTokenSource>, ConfigError> {
    static ENV: LazyLock<EntraEnv> = LazyLock::new(EntraEnv::from_process);
    if ambient_identity() {
        let env = EntraEnv {
            ambient_identity: true,
            ..ENV.clone()
        };
        token_source_with_env(dep, &env)
    } else {
        token_source_with_env(dep, &ENV)
    }
}

/// Wie [`token_source`], mit vorgegebener Umgebung (Tests).
pub fn token_source_with_env(
    dep: &DeploymentCtx,
    env: &EntraEnv,
) -> Result<Arc<EntraTokenSource>, ConfigError> {
    let s = Settings::of(dep);
    let cred = |name: &str| dep.credential.as_ref().and_then(|c| c.get(name));
    let secret = cred("clientSecret");
    let certificate = cred("clientCertificate");
    let method = match s.str("entraCredential")? {
        Some(m) => m,
        None if secret.is_some() => "clientSecret",
        None if certificate.is_some() => "clientCertificate",
        None => {
            return Err(s.missing(
                "settings.entraCredential (clientSecret, clientCertificate, workloadIdentity, \
                 managedIdentity) bzw. Zugangsdaten clientSecret/clientCertificate",
            ));
        }
    };
    let ambient = matches!(method, "workloadIdentity" | "managedIdentity");
    let scope = s.str("entraScope")?.unwrap_or(COGNITIVE_SERVICES_SCOPE);
    if scope.is_empty() || scope.len() > 512 || scope.chars().any(|c| c.is_control()) {
        return Err(s.invalid("settings.entraScope ungültig"));
    }
    if ambient && !AMBIENT_SCOPES.contains(&scope) {
        return Err(s.invalid(format!(
            "settings.entraScope: bei {method} nur {}",
            AMBIENT_SCOPES.join(", ")
        )));
    }
    // AIGW-90: die Identität des Gateway-Prozesses nur mit ausdrücklicher Freigabe.
    if ambient && !env.ambient_identity {
        return Err(s.invalid(format!(
            "{method} nutzt die Identität des Gateway-Prozesses und ist nicht freigegeben – \
             in der Startkonfiguration {AMBIENT_IDENTITY_KEY}: true setzen \
             (ENV AIGW_UPSTREAM__ENTRA__AMBIENT_IDENTITY=true)"
        )));
    }
    // IDs: Zugangsdaten vor Einstellungen vor Prozessumgebung (letztere nur für Workload
    // Identity, deren Webhook sie setzt).
    let id = |cred_field: &str, setting: &str, from_env: Option<&String>| {
        let v = cred(cred_field)
            .map(|v| v.expose().trim().to_owned())
            .or(s.str(setting)?.map(str::to_owned))
            .or_else(|| {
                (method == "workloadIdentity")
                    .then(|| from_env.cloned())
                    .flatten()
            });
        match v {
            Some(v) if !valid_id(&v) => Err(s.invalid(format!(
                "{cred_field} ungültig (GUID oder Domänenname erwartet)"
            ))),
            v => Ok(v),
        }
    };
    let tenant = id("tenantId", "entraTenantId", env.tenant_id.as_ref())?;
    let client_id = id("clientId", "entraClientId", env.client_id.as_ref())?;

    let authority = if method == "workloadIdentity" {
        if s.str("entraAuthority")?.is_some() {
            return Err(s.invalid(
                "settings.entraAuthority: bei workloadIdentity nicht erlaubt \
                 (Authority kommt aus AZURE_AUTHORITY_HOST)",
            ));
        }
        env.authority_host.as_deref().unwrap_or(DEFAULT_AUTHORITY)
    } else {
        s.str("entraAuthority")?.unwrap_or(DEFAULT_AUTHORITY)
    };
    let token_url = |tenant: &str| -> Result<Uri, ConfigError> {
        let url = format!(
            "{}/{tenant}/oauth2/v2.0/token",
            authority.trim_end_matches('/')
        );
        let uri = crate::openai::parse_uri(&s, &url)?;
        if uri.query().is_some() || uri.path() != format!("/{tenant}/oauth2/v2.0/token") {
            return Err(s.invalid(
                "settings.entraAuthority: nur Schema und Host (z. B. https://login.microsoftonline.us)",
            ));
        }
        Ok(uri)
    };
    let need = |v: Option<String>, what: &'static str| v.ok_or_else(|| s.missing(what));

    if method != "clientCertificate" {
        if s.bool("entraSendX5c")?.is_some() {
            return Err(s.invalid(format!(
                "settings.entraSendX5c: nur bei clientCertificate (nicht {method})"
            )));
        }
        if cred("clientCertificatePassword").is_some() {
            return Err(s.invalid(format!(
                "Zugangsdaten clientCertificatePassword: nur bei clientCertificate (nicht {method})"
            )));
        }
    }
    let (fetcher, key) = match method {
        "clientSecret" => {
            let secret = secret.ok_or_else(|| s.missing("Zugangsdaten (clientSecret)"))?;
            let tenant = need(tenant, "Zugangsdaten (tenantId)")?;
            let client_id = need(client_id, "Zugangsdaten (clientId)")?;
            let url = token_url(&tenant)?;
            let key = fingerprint(&[
                b"secret",
                url.to_string().as_bytes(),
                client_id.as_bytes(),
                scope.as_bytes(),
                secret.expose().as_bytes(),
            ]);
            (
                EntraFetcher::client_secret(url, client_id, scope.to_owned(), secret.clone()),
                key,
            )
        }
        "clientCertificate" => {
            let pem = certificate.ok_or_else(|| s.missing("Zugangsdaten (clientCertificate)"))?;
            let password = cred("clientCertificatePassword");
            let send_x5c = s.bool("entraSendX5c")?.unwrap_or(false);
            let cert = ClientCertificate::from_pem(
                pem.expose(),
                password.map(SecretString::expose),
                send_x5c,
            )
            .map_err(|e| s.invalid(e))?;
            let tenant = need(tenant, "Zugangsdaten (tenantId)")?;
            let client_id = need(client_id, "Zugangsdaten (clientId)")?;
            let url = token_url(&tenant)?;
            let key = fingerprint(&[
                b"certificate",
                url.to_string().as_bytes(),
                client_id.as_bytes(),
                scope.as_bytes(),
                pem.expose().as_bytes(),
                password
                    .map(SecretString::expose)
                    .unwrap_or_default()
                    .as_bytes(),
                &[u8::from(send_x5c)],
            ]);
            (
                EntraFetcher::client_certificate(url, client_id, scope.to_owned(), cert),
                key,
            )
        }
        "workloadIdentity" => {
            let file = env
                .federated_token_file
                .clone()
                .ok_or_else(|| s.missing("AZURE_FEDERATED_TOKEN_FILE (Workload Identity)"))?;
            let tenant = need(
                tenant,
                "tenantId (Zugangsdaten, settings.entraTenantId oder AZURE_TENANT_ID)",
            )?;
            let client_id = need(
                client_id,
                "clientId (Zugangsdaten, settings.entraClientId oder AZURE_CLIENT_ID)",
            )?;
            let url = token_url(&tenant)?;
            let key = fingerprint(&[
                b"workload",
                url.to_string().as_bytes(),
                client_id.as_bytes(),
                scope.as_bytes(),
                file.to_string_lossy().as_bytes(),
            ]);
            (
                EntraFetcher::workload_identity(url, client_id, scope.to_owned(), file),
                key,
            )
        }
        "managedIdentity" => {
            let (endpoint, header_digest) = match (&env.identity_endpoint, &env.identity_header) {
                (Some(ep), None) if env.arc_imds_endpoint.is_some() => {
                    // Azure Arc: nur systemzugewiesene Identität.
                    if client_id.is_some() {
                        return Err(s.invalid(
                            "Managed Identity über Azure Arc: benutzerzugewiesene Identität \
                             (clientId) wird nicht unterstützt",
                        ));
                    }
                    let dir = env
                        .arc_token_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(ARC_TOKEN_DIR));
                    (
                        MiEndpoint::Arc(crate::openai::parse_uri(&s, ep)?, dir),
                        "arc".to_owned(),
                    )
                }
                (Some(ep), Some(h)) => {
                    let uri = crate::openai::parse_uri(&s, ep)?;
                    let mut hv = HeaderValue::from_str(h.expose())
                        .map_err(|_| s.invalid("IDENTITY_HEADER enthält unzulässige Zeichen"))?;
                    hv.set_sensitive(true);
                    (
                        MiEndpoint::AppService(uri, hv),
                        codec::hex(digest::digest(&digest::SHA256, h.expose().as_bytes()).as_ref()),
                    )
                }
                _ => {
                    let ep = env.imds_endpoint.as_deref().unwrap_or(IMDS_ENDPOINT);
                    (
                        MiEndpoint::Imds(crate::openai::parse_uri(&s, ep)?),
                        String::new(),
                    )
                }
            };
            let url = endpoint.url().clone();
            if url.query().is_some() {
                return Err(s.invalid("Managed-Identity-Endpunkt darf keine Abfrage enthalten"));
            }
            let key = fingerprint(&[
                b"managed",
                url.to_string().as_bytes(),
                client_id.as_deref().unwrap_or_default().as_bytes(),
                scope.as_bytes(),
                header_digest.as_bytes(),
            ]);
            (
                EntraFetcher::managed_identity(endpoint, client_id, scope.to_owned()),
                key,
            )
        }
        other => {
            return Err(s.invalid(format!(
                "settings.entraCredential = {other:?} unbekannt (clientSecret, \
                 clientCertificate, workloadIdentity, managedIdentity)"
            )));
        }
    };
    Ok(shared(key, || RefreshingToken::with_fetcher(fetcher)))
}
