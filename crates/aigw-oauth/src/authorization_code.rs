// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Authorization-Code-Flow des Gateways als OAuth-Client je Nutzer (AIGW-155, Konzept 20 §5,
//! §7.1): PKCE `S256` (RFC 7636), `state`, Authorize-URL mit Resource Indicator (RFC 8707),
//! Code-Tausch, Refresh (RFC 6749 §6), Widerruf (RFC 7009) und Dynamic Client Registration
//! (RFC 7591).
//!
//! Alle Abrufe laufen über [`OutboundClient`] (SSRF-Schutz, keine Weiterleitungen, Größen- und
//! Zeitlimits). Tokens, Codes und Verifier erscheinen nie in Logs oder `Debug`.

use std::fmt;
use std::time::Duration;

use aigw_core::ir::ErrorClass;
use aigw_core::resource::SecretString;
use aigw_outbound::OutboundClient;
use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderValue, Method, Uri};
use serde_json::Value;

use crate::client_credentials::{ClientAuth, apply_client_auth};
use crate::codec::{base64url, uri_encode};
use crate::token::{TokenError, TokenOutcome, parse_token_reply, send_token_request};

/// Zufallswert mit 256 Bit (Base64url, 43 Zeichen) für `state` und PKCE-Verifier.
pub fn random_token() -> Result<String, TokenError> {
    let mut buf = [0u8; 32];
    aws_lc_rs::rand::fill(&mut buf)
        .map_err(|_| TokenError::internal("Zufallsquelle nicht verfügbar"))?;
    Ok(base64url(&buf))
}

/// PKCE-Paar (RFC 7636, Methode `S256`).
pub struct Pkce {
    /// Verifier (geheim, bleibt beim Gateway).
    pub verifier: SecretString,
    /// `code_challenge` = BASE64URL(SHA-256(verifier)).
    pub challenge: String,
}

impl fmt::Debug for Pkce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkce")
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

impl Pkce {
    /// Neues Paar mit 256 Bit Zufall.
    pub fn generate() -> Result<Self, TokenError> {
        let verifier = random_token()?;
        let challenge = Self::challenge_of(&verifier);
        Ok(Self {
            verifier: SecretString::new(verifier),
            challenge,
        })
    }

    /// `code_challenge` zu einem Verifier.
    pub fn challenge_of(verifier: &str) -> String {
        base64url(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref(),
        )
    }
}

/// Parameter der Authorize-URL.
#[derive(Debug, Clone)]
pub struct AuthorizeRequest<'a> {
    /// Authorization-Endpunkt.
    pub endpoint: &'a str,
    /// Client-ID.
    pub client_id: &'a str,
    /// Rücksprung (fest, beim Authorization Server registriert).
    pub redirect_uri: &'a str,
    /// Scopes (leer = kein `scope`).
    pub scopes: &'a [String],
    /// `state`.
    pub state: &'a str,
    /// PKCE-Challenge (`S256`).
    pub code_challenge: &'a str,
    /// Resource Indicator (RFC 8707).
    pub resource: Option<&'a str>,
}

/// Authorize-URL (`response_type=code`, `code_challenge_method=S256`). Nur `https` bzw. bei
/// lokalen Tests `http` – die Prüfung gegen die SSRF-Regeln macht der Aufrufer.
pub fn authorize_url(r: &AuthorizeRequest<'_>) -> Result<String, TokenError> {
    let u: Uri = r
        .endpoint
        .parse()
        .map_err(|_| TokenError::auth("Authorization-Endpunkt ungültig"))?;
    if u.scheme().is_none() || u.host().is_none() || r.endpoint.contains('#') {
        return Err(TokenError::auth(
            "Authorization-Endpunkt: absolute URL erwartet",
        ));
    }
    let mut url = r.endpoint.to_owned();
    url.push(if u.query().is_some() { '&' } else { '?' });
    url.push_str("response_type=code&client_id=");
    url.push_str(&uri_encode(r.client_id, false));
    url.push_str("&redirect_uri=");
    url.push_str(&uri_encode(r.redirect_uri, false));
    if !r.scopes.is_empty() {
        url.push_str("&scope=");
        url.push_str(&uri_encode(&r.scopes.join(" "), false));
    }
    url.push_str("&state=");
    url.push_str(&uri_encode(r.state, false));
    url.push_str("&code_challenge=");
    url.push_str(&uri_encode(r.code_challenge, false));
    url.push_str("&code_challenge_method=S256");
    if let Some(res) = r.resource {
        url.push_str("&resource=");
        url.push_str(&uri_encode(res, false));
    }
    Ok(url)
}

/// Ergebnis eines Code-Tauschs bzw. Refreshs.
pub struct TokenSet {
    /// Access-Token.
    pub access_token: SecretString,
    /// Refresh-Token (falls ausgestellt; beim Refresh ohne neues Token bleibt das alte gültig).
    pub refresh_token: Option<SecretString>,
    /// Laufzeit (falls angegeben).
    pub expires_in: Option<Duration>,
    /// Erteilte Scopes (falls angegeben).
    pub scope: Option<String>,
    /// `token_type` (z. B. `Bearer`).
    pub token_type: Option<String>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("refresh_token", &self.refresh_token.is_some())
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Wertet eine Token-Antwort aus (Fehler wie [`parse_token_reply`], d. h. mit Ergebnisklasse).
pub fn parse_token_set(status: http::StatusCode, body: &[u8]) -> Result<TokenSet, TokenError> {
    // Fehler und Pflichtfeld `access_token` wie bei den anderen Grants.
    let base = parse_token_reply(status, body, None)?;
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let text = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    };
    let expires = v.get("expires_in").and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
    });
    Ok(TokenSet {
        access_token: base.token,
        refresh_token: text("refresh_token").map(SecretString::new),
        expires_in: expires.map(Duration::from_secs),
        scope: text("scope"),
        token_type: text("token_type"),
    })
}

/// OAuth-Client für Code-Tausch, Refresh und Widerruf.
#[derive(Debug)]
pub struct CodeClient {
    /// Client-ID.
    pub client_id: String,
    /// Client-Authentifizierung.
    pub auth: ClientAuth,
    /// Server bietet nur `client_secret_post` an.
    pub post_only: bool,
}

async fn post_form(
    http: &OutboundClient,
    endpoint: &Uri,
    client: &CodeClient,
    mut body: String,
) -> Result<aigw_outbound::Reply, TokenError> {
    let header = apply_client_auth(
        &mut body,
        &client.client_id,
        &client.auth,
        endpoint,
        client.post_only,
    )?;
    let mut b = http::Request::builder()
        .method(Method::POST)
        .uri(endpoint.clone())
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some((k, v)) = header {
        b = b.header(k, v);
    }
    let req = b
        .body(Bytes::from(body))
        .map_err(|e| TokenError::internal(e.to_string()))?;
    send_token_request(http, req).await
}

/// Tauscht einen Autorisierungscode (RFC 6749 §4.1.3, RFC 7636 §4.5, RFC 8707).
pub async fn exchange_code(
    http: &OutboundClient,
    token_endpoint: &Uri,
    client: &CodeClient,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    resource: Option<&str>,
) -> Result<TokenSet, TokenError> {
    let mut body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        uri_encode(code, false),
        uri_encode(redirect_uri, false),
        uri_encode(verifier, false)
    );
    if let Some(r) = resource {
        body.push_str("&resource=");
        body.push_str(&uri_encode(r, false));
    }
    let reply = post_form(http, token_endpoint, client, body).await?;
    parse_token_set(reply.status, &reply.body)
}

/// Erneuert ein Access-Token (RFC 6749 §6; `resource` nach RFC 8707).
pub async fn refresh(
    http: &OutboundClient,
    token_endpoint: &Uri,
    client: &CodeClient,
    refresh_token: &str,
    resource: Option<&str>,
) -> Result<TokenSet, TokenError> {
    let mut body = format!(
        "grant_type=refresh_token&refresh_token={}",
        uri_encode(refresh_token, false)
    );
    if let Some(r) = resource {
        body.push_str("&resource=");
        body.push_str(&uri_encode(r, false));
    }
    let reply = post_form(http, token_endpoint, client, body).await?;
    parse_token_set(reply.status, &reply.body)
}

/// Widerruft ein Token (RFC 7009 §2.1). `200` = widerrufen (auch für unbekannte Tokens).
pub async fn revoke(
    http: &OutboundClient,
    revocation_endpoint: &Uri,
    client: &CodeClient,
    token: &str,
    hint: &str,
) -> Result<(), TokenError> {
    let body = format!(
        "token={}&token_type_hint={}",
        uri_encode(token, false),
        uri_encode(hint, false)
    );
    let reply = post_form(http, revocation_endpoint, client, body).await?;
    if reply.status.is_success() {
        Ok(())
    } else {
        Err(TokenError::new(
            TokenOutcome::Error,
            ErrorClass::Auth,
            format!("Widerruf abgelehnt (HTTP {})", reply.status.as_u16()),
            Some(reply.status.as_u16()),
        ))
    }
}

/// Antrag einer dynamischen Registrierung (RFC 7591 §2).
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    /// Rücksprung-URL.
    pub redirect_uri: String,
    /// Anzeigename.
    pub client_name: String,
    /// Scopes (optional).
    pub scope: Option<String>,
    /// Vertraulicher Client (`client_secret_basic`) statt öffentlich (`none`).
    pub confidential: bool,
}

/// Ergebnis einer dynamischen Registrierung.
pub struct RegisteredClient {
    /// Client-ID.
    pub client_id: String,
    /// Client-Secret (vertraulicher Client).
    pub client_secret: Option<SecretString>,
    /// Ablauf des Secrets (Unix-Sekunden, `0` = unbegrenzt).
    pub client_secret_expires_at: Option<u64>,
    /// Vereinbarte Client-Authentifizierung.
    pub token_endpoint_auth_method: String,
}

impl fmt::Debug for RegisteredClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredClient")
            .field("client_id", &self.client_id)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .finish_non_exhaustive()
    }
}

/// Registriert das Gateway dynamisch (RFC 7591 §3).
pub async fn register(
    http: &OutboundClient,
    registration_endpoint: &Uri,
    req: &RegistrationRequest,
) -> Result<RegisteredClient, TokenError> {
    let method = if req.confidential {
        "client_secret_basic"
    } else {
        "none"
    };
    let mut doc = serde_json::json!({
        "redirect_uris": [req.redirect_uri],
        "client_name": req.client_name,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
    });
    if let Some(s) = &req.scope {
        doc["scope"] = Value::String(s.clone());
    }
    let http_req = http::Request::builder()
        .method(Method::POST)
        .uri(registration_endpoint.clone())
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Bytes::from(doc.to_string()))
        .map_err(|e| TokenError::internal(e.to_string()))?;
    let reply = send_token_request(http, http_req).await?;
    if !reply.status.is_success() {
        let code = serde_json::from_slice::<Value>(&reply.body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        tracing::warn!(status = reply.status.as_u16(), code = %code.chars().take(64).collect::<String>(), "Dynamische Client-Registrierung abgelehnt");
        return Err(TokenError::new(
            TokenOutcome::InvalidClient,
            ErrorClass::Auth,
            format!(
                "Dynamische Client-Registrierung abgelehnt (HTTP {})",
                reply.status.as_u16()
            ),
            Some(reply.status.as_u16()),
        ));
    }
    let v: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| TokenError::auth("Registrierung: Antwort nicht lesbar"))?;
    let client_id = v
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && c.len() <= 512)
        .ok_or_else(|| TokenError::auth("Registrierung: client_id fehlt"))?
        .to_owned();
    Ok(RegisteredClient {
        client_id,
        client_secret: v
            .get("client_secret")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(SecretString::new),
        client_secret_expires_at: v.get("client_secret_expires_at").and_then(Value::as_u64),
        token_endpoint_auth_method: v
            .get("token_endpoint_auth_method")
            .and_then(Value::as_str)
            .unwrap_or(method)
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn pkce_rfc7636_example_and_authorize_url() {
        // RFC 7636 Anhang B.
        assert_eq!(
            Pkce::challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = Pkce::generate().unwrap();
        assert_eq!(p.verifier.expose().len(), 43);
        assert!(!format!("{p:?}").contains(p.verifier.expose()));
        let scopes = vec!["repo".to_owned(), "read:org".to_owned()];
        let url = authorize_url(&AuthorizeRequest {
            endpoint: "https://as.example.org/authorize?tenant=a",
            client_id: "Iv1.abc",
            redirect_uri: "https://gw.example.org/admin/auth/mcp/callback",
            scopes: &scopes,
            state: "st",
            code_challenge: "ch",
            resource: Some("https://mcp.example.org/mcp"),
        })
        .unwrap();
        assert_eq!(
            url,
            "https://as.example.org/authorize?tenant=a&response_type=code&client_id=Iv1.abc\
             &redirect_uri=https%3A%2F%2Fgw.example.org%2Fadmin%2Fauth%2Fmcp%2Fcallback\
             &scope=repo%20read%3Aorg&state=st&code_challenge=ch&code_challenge_method=S256\
             &resource=https%3A%2F%2Fmcp.example.org%2Fmcp"
        );
    }

    #[test]
    fn token_set_parsing() {
        let t = parse_token_set(
            http::StatusCode::OK,
            br#"{"access_token":"a","refresh_token":"r","expires_in":60,"scope":"repo","token_type":"bearer"}"#,
        )
        .unwrap();
        assert_eq!(t.access_token.expose(), "a");
        assert_eq!(t.refresh_token.as_ref().unwrap().expose(), "r");
        assert_eq!(t.expires_in, Some(Duration::from_secs(60)));
        assert_eq!(t.scope.as_deref(), Some("repo"));
        assert!(!format!("{t:?}").contains("\"r\""));
        let e = parse_token_set(
            http::StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_grant"}"#,
        )
        .unwrap_err();
        assert_eq!(e.outcome, TokenOutcome::InvalidGrant);
    }
}
