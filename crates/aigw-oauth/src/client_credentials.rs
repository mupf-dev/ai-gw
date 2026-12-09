// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Generischer OAuth 2.0 Client-Credentials-Grant (RFC 6749 §4.4) mit Resource Indicator
//! (RFC 8707) und Client-Authentifizierung `none`, `client_secret_basic`/`client_secret_post`
//! oder `private_key_jwt` (RFC 7523).

use std::fmt;

use aigw_core::resource::SecretString;
use aigw_outbound::OutboundClient;
use http::{HeaderName, HeaderValue, Uri};

use crate::codec::{base64, unix_now, uri_encode};
use crate::jwt::JwtSigner;
use crate::token::{FetchedToken, TokenError, post_token_form_with};

const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Client-Authentifizierung am Token-Endpunkt.
pub enum ClientAuth {
    /// Öffentlicher Client (nur `client_id`).
    None,
    /// Client-Secret (`client_secret_basic`, falls der Server es anbietet, sonst `_post`).
    Secret(SecretString),
    /// Signierte Assertion (`private_key_jwt`).
    PrivateKeyJwt(JwtSigner),
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Secret(_) => "client_secret",
            Self::PrivateKeyJwt(_) => "private_key_jwt",
        })
    }
}

/// Parameter eines Client-Credentials-Abrufs.
#[derive(Debug)]
pub struct ClientCredentials {
    /// Client-ID.
    pub client_id: String,
    /// Client-Authentifizierung.
    pub auth: ClientAuth,
    /// Scopes (leer = keiner angefragt).
    pub scopes: Vec<String>,
    /// Resource Indicator (RFC 8707).
    pub resource: Option<String>,
}

impl ClientCredentials {
    /// Holt ein Token vom `token_endpoint`. `post_only`: der Server bietet nur
    /// `client_secret_post` an (aus den Metadaten), sonst `client_secret_basic` (RFC 6749 §2.3.1).
    pub async fn fetch(
        &self,
        client: &OutboundClient,
        token_endpoint: &Uri,
        post_only: bool,
    ) -> Result<FetchedToken, TokenError> {
        let mut body = String::from("grant_type=client_credentials");
        if !self.scopes.is_empty() {
            body.push_str("&scope=");
            body.push_str(&uri_encode(&self.scopes.join(" "), false));
        }
        if let Some(r) = &self.resource {
            body.push_str("&resource=");
            body.push_str(&uri_encode(r, false));
        }
        let mut header = None;
        let with_id = |body: &mut String| {
            body.push_str("&client_id=");
            body.push_str(&uri_encode(&self.client_id, false));
        };
        match &self.auth {
            ClientAuth::None => with_id(&mut body),
            ClientAuth::Secret(secret) if post_only => {
                with_id(&mut body);
                body.push_str("&client_secret=");
                body.push_str(&uri_encode(secret.expose(), false));
            }
            ClientAuth::Secret(secret) => {
                // RFC 6749 §2.3.1: Werte vor Base64 form-kodieren.
                let raw = format!(
                    "{}:{}",
                    uri_encode(&self.client_id, false),
                    uri_encode(secret.expose(), false)
                );
                let mut v = HeaderValue::from_str(&format!("Basic {}", base64(raw.as_bytes())))
                    .map_err(|_| TokenError::internal("Client-Secret enthält ungültige Zeichen"))?;
                v.set_sensitive(true);
                header = Some((HeaderName::from_static("authorization"), v));
            }
            ClientAuth::PrivateKeyJwt(signer) => {
                with_id(&mut body);
                let assertion = signer
                    .assertion(&self.client_id, &token_endpoint.to_string(), unix_now())
                    .map_err(TokenError::internal)?;
                body.push_str("&client_assertion_type=");
                body.push_str(&uri_encode(CLIENT_ASSERTION_TYPE, false));
                body.push_str("&client_assertion=");
                body.push_str(&uri_encode(&assertion, false));
            }
        }
        post_token_form_with(client, token_endpoint, body, header).await
    }
}
