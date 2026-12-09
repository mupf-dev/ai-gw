// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Token-Abruf über HTTP: Formular an den Token-Endpunkt senden (über
//! [`aigw_outbound::OutboundClient`] mit SSRF-Schutz, ohne Weiterleitungen, mit Zeit- und
//! Größenlimit) und die Antwort auswerten.
//!
//! Fehler tragen neben dem [`UpstreamError`] (für die Anbieter-Adapter) ein
//! [`TokenOutcome`] (Metriken, Fehlerbild der MCP-Anmeldung). Antworten des Authorization
//! Servers erscheinen nur als Code (`invalid_grant` …) und gekürzt im Log, nie Tokens.

use std::fmt;
use std::time::Duration;

use aigw_core::ir::{ApiError, ErrorClass, ErrorKind, UpstreamError};
use aigw_core::resource::SecretString;
use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderValue, Method, Uri};
use serde_json::Value;

/// Zeitlimit für einen Token-Abruf.
pub const TOKEN_TIMEOUT: Duration = Duration::from_secs(30);
/// Höchstgröße einer Token-Antwort.
pub const MAX_TOKEN_RESPONSE: usize = 64 * 1024;

/// Abgerufenes Token samt Laufzeit.
pub struct FetchedToken {
    /// Zugriffstoken.
    pub token: SecretString,
    /// Laufzeit ab Abruf.
    pub expires_in: Duration,
}

impl fmt::Debug for FetchedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedToken")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Ergebnisklasse eines Token-Abrufs (Label `outcome` der Metriken, Konzept 20 §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenOutcome {
    /// `invalid_grant` (abgelaufene/ungültige Assertion bzw. Zuteilung).
    InvalidGrant,
    /// `invalid_client`/`unauthorized_client` (Client-Anmeldung abgelehnt).
    InvalidClient,
    /// `interaction_required` (Entra: Conditional Access, MFA).
    InteractionRequired,
    /// `consent_required` bzw. `invalid_scope` (Zustimmung oder Berechtigung fehlt).
    ConsentRequired,
    /// Zeitlimit.
    Timeout,
    /// Durch SSRF- oder Zielregeln gesperrt.
    Blocked,
    /// Andere Fehler (Netz, 5xx, Format).
    Error,
}

impl TokenOutcome {
    /// Bezeichner für Metriken.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidClient => "invalid_client",
            Self::InteractionRequired => "interaction_required",
            Self::ConsentRequired => "consent_required",
            Self::Timeout => "timeout",
            Self::Blocked => "blocked",
            Self::Error => "error",
        }
    }

    fn from_code(code: &str) -> Self {
        match code {
            "invalid_grant" => Self::InvalidGrant,
            "invalid_client" | "unauthorized_client" => Self::InvalidClient,
            "interaction_required" | "login_required" => Self::InteractionRequired,
            "consent_required" | "invalid_scope" | "insufficient_scope" => Self::ConsentRequired,
            _ => Self::Error,
        }
    }
}

/// Höchstgröße einer Claims-Challenge (JSON, Konzept 20 §9: ≤ 4 KiB).
pub const MAX_CLAIMS: usize = 4096;

/// Fehler eines Token-Abrufs.
#[derive(Debug, Clone)]
pub struct TokenError {
    /// Ergebnisklasse.
    pub outcome: TokenOutcome,
    /// Fehler im Format der Anbieter-Adapter.
    pub error: UpstreamError,
    /// Zusatzangaben der Fehlerantwort (AIGW-156; geboxt, der Fehler bleibt klein).
    pub detail: Option<Box<TokenErrorDetail>>,
}

/// Zusatzangaben einer OAuth-Fehlerantwort (AIGW-156).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenErrorDetail {
    /// Claims-Challenge des Authorization Servers (Entra `claims`, JSON-Text, höchstens
    /// [`MAX_CLAIMS`]). Wird unverändert an den Client weitergegeben, nie geloggt.
    pub claims: Option<String>,
    /// Feinerer Grund (Entra/MSAL `suberror`, z. B. `consent_required`; nur `[a-z_]`).
    pub suberror: Option<String>,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.error.error.message)
    }
}

impl std::error::Error for TokenError {}

impl From<TokenError> for UpstreamError {
    fn from(e: TokenError) -> Self {
        e.error
    }
}

impl TokenError {
    /// Fehler mit Klasse, Meldung und optionalem Status.
    pub fn new(
        outcome: TokenOutcome,
        class: ErrorClass,
        message: impl Into<String>,
        status: Option<u16>,
    ) -> Self {
        Self {
            outcome,
            error: token_error(class, message, status),
            detail: None,
        }
    }

    /// Interner Fehler (Programm-/Konfigurationsfehler, Status 500).
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            TokenOutcome::Error,
            ErrorClass::Internal,
            message,
            Some(500),
        )
    }

    /// Anmeldefehler ohne Status (Konfiguration, Prozessumgebung).
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(TokenOutcome::Error, ErrorClass::Auth, message, None)
    }

    /// Meldung.
    pub fn message(&self) -> &str {
        &self.error.error.message
    }

    /// Claims-Challenge (JSON-Text), falls die Antwort eine enthielt.
    pub fn claims(&self) -> Option<&str> {
        self.detail.as_ref()?.claims.as_deref()
    }

    /// `suberror` der Antwort.
    pub fn suberror(&self) -> Option<&str> {
        self.detail.as_ref()?.suberror.as_deref()
    }
}

/// Fehler beim Token-Abruf (`502`, Code `upstream_authentication_error`).
pub fn token_error(
    class: ErrorClass,
    message: impl Into<String>,
    status: Option<u16>,
) -> UpstreamError {
    let err = UpstreamError::new(
        class,
        ApiError::new(ErrorKind::BadGateway, message).with_code("upstream_authentication_error"),
    );
    match status {
        Some(s) => err.with_status(s),
        None => err,
    }
}

/// Klasse eines abgelehnten Token-Abrufs: 429 → Rate-Limit, 5xx → Serverfehler, sonst Auth.
pub fn token_status_class(status: u16) -> ErrorClass {
    match status {
        429 => ErrorClass::RateLimit,
        s if s >= 500 => ErrorClass::ServerError,
        _ => ErrorClass::Auth,
    }
}

/// Fehler des HTTP-Bausteins beim Token-Abruf.
pub fn token_outbound_error(e: &aigw_outbound::OutboundError) -> TokenError {
    use aigw_outbound::OutboundError as E;
    match e {
        E::Timeout(_) => TokenError::new(
            TokenOutcome::Timeout,
            ErrorClass::Timeout,
            "Zeitlimit beim Token-Abruf",
            None,
        ),
        E::TooLarge(_) => TokenError::new(
            TokenOutcome::Error,
            ErrorClass::Protocol,
            "Token-Antwort zu groß",
            Some(502),
        ),
        E::Redirect { .. } => TokenError::new(
            TokenOutcome::Blocked,
            ErrorClass::Auth,
            "Token-Endpunkt leitet weiter (nicht erlaubt)",
            Some(502),
        ),
        E::Blocked(_) => TokenError::new(
            TokenOutcome::Blocked,
            ErrorClass::Auth,
            "Token-Endpunkt durch SSRF-Regeln gesperrt",
            None,
        ),
        _ => TokenError::new(
            TokenOutcome::Error,
            ErrorClass::Connect,
            "Token-Endpunkt nicht erreichbar",
            None,
        ),
    }
}

/// Sendet eine Anfrage an einen Token- bzw. Metadaten-Endpunkt (Zeit- und Größenlimit).
pub async fn send_token_request(
    client: &aigw_outbound::OutboundClient,
    req: http::Request<Bytes>,
) -> Result<aigw_outbound::Reply, TokenError> {
    let uri = req.uri().clone();
    let limits = aigw_outbound::FetchLimits::new(TOKEN_TIMEOUT, MAX_TOKEN_RESPONSE);
    client.fetch(req, &limits).await.map_err(|e| {
        tracing::warn!(
            error = %e,
            host = uri.host().unwrap_or_default(),
            path = uri.path(),
            "Token-Endpunkt: Aufruf fehlgeschlagen"
        );
        token_outbound_error(&e)
    })
}

/// Formular (`application/x-www-form-urlencoded`) an den Token-Endpunkt; `extra` sind
/// zusätzliche Header (z. B. `Authorization: Basic …`, als sensibel markiert).
pub async fn post_token_form_with(
    client: &aigw_outbound::OutboundClient,
    token_url: &Uri,
    body: String,
    extra: Option<(http::HeaderName, HeaderValue)>,
) -> Result<FetchedToken, TokenError> {
    let mut b = http::Request::builder()
        .method(Method::POST)
        .uri(token_url.clone())
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some((k, v)) = extra {
        b = b.header(k, v);
    }
    let req = b
        .body(Bytes::from(body))
        .map_err(|e| TokenError::internal(e.to_string()))?;
    let reply = send_token_request(client, req).await?;
    parse_token_reply(reply.status, &reply.body, None)
}

/// Formular an den Token-Endpunkt (ohne zusätzliche Header).
pub async fn post_token_form(
    client: &aigw_outbound::OutboundClient,
    token_url: &Uri,
    body: String,
) -> Result<FetchedToken, TokenError> {
    post_token_form_with(client, token_url, body, None).await
}

/// OAuth-Fehlercode aus einer Antwort (nur `[a-z_]`, höchstens 64 Zeichen).
fn error_code(v: &Value) -> Option<String> {
    code_field(v, "error")
}

fn code_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .map(str::to_owned)
}

/// Claims-Challenge einer Fehlerantwort (`claims`, JSON-Text): nur gültiges JSON-Objekt bis
/// [`MAX_CLAIMS`] Byte, sonst verworfen.
fn claims_field(v: &Value) -> Option<String> {
    let c = v.get("claims").and_then(Value::as_str)?;
    (c.len() <= MAX_CLAIMS && serde_json::from_str::<Value>(c).is_ok_and(|j| j.is_object()))
        .then(|| c.to_owned())
}

/// Wertet eine Token-Antwort aus (`access_token`, `expires_in` bzw. `expires_on`).
pub fn parse_token_reply(
    status: http::StatusCode,
    body: &[u8],
    now_unix: Option<u64>,
) -> Result<FetchedToken, TokenError> {
    if !status.is_success() {
        // Die Antwort (`error`, `error_description`) nennt nur den Grund, keine Geheimnisse.
        let parsed = serde_json::from_slice::<Value>(body).ok();
        let code = parsed.as_ref().and_then(error_code);
        let reason = parsed
            .as_ref()
            .and_then(|v| {
                let pick = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
                pick("error_description")
                    .or_else(|| pick("error"))
                    .or_else(|| pick("message"))
            })
            .unwrap_or_default();
        let reason: String = reason.chars().take(500).collect();
        tracing::warn!(status = status.as_u16(), code = code.as_deref().unwrap_or_default(), reason = %reason, "Token-Abruf abgelehnt");
        let outcome = code
            .as_deref()
            .map_or(TokenOutcome::Error, TokenOutcome::from_code);
        return Err(TokenError {
            outcome,
            error: token_error(
                token_status_class(status.as_u16()),
                format!("Token-Austausch beim Anbieter fehlgeschlagen (HTTP {status})"),
                Some(status.as_u16()),
            ),
            detail: parsed.as_ref().and_then(|v| {
                let d = TokenErrorDetail {
                    claims: claims_field(v),
                    suberror: code_field(v, "suberror"),
                };
                (d != TokenErrorDetail::default()).then(|| Box::new(d))
            }),
        });
    }
    let protocol =
        |m: &str| TokenError::new(TokenOutcome::Error, ErrorClass::Protocol, m, Some(502));
    let v: Value =
        serde_json::from_slice(body).map_err(|_| protocol("Token-Antwort nicht lesbar"))?;
    let token = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| protocol("Token-Antwort ohne access_token"))?;
    let num = |k: &str| {
        v.get(k).and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
        })
    };
    let secs = num("expires_in")
        .or_else(|| {
            let now = now_unix?;
            num("expires_on").map(|on| on.saturating_sub(now))
        })
        .unwrap_or(3600);
    Ok(FetchedToken {
        token: SecretString::new(token),
        expires_in: Duration::from_secs(secs),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn reply_parsing_and_outcomes() {
        let ok = parse_token_reply(
            http::StatusCode::OK,
            br#"{"access_token":"t","expires_in":"60"}"#,
            None,
        )
        .unwrap();
        assert_eq!(ok.token.expose(), "t");
        assert_eq!(ok.expires_in, Duration::from_secs(60));
        let on = parse_token_reply(
            http::StatusCode::OK,
            br#"{"access_token":"t","expires_on":1100}"#,
            Some(1000),
        )
        .unwrap();
        assert_eq!(on.expires_in, Duration::from_secs(100));
        let e = parse_token_reply(
            http::StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_client","error_description":"bad secret"}"#,
            None,
        )
        .unwrap_err();
        assert_eq!(e.outcome, TokenOutcome::InvalidClient);
        assert_eq!(e.error.upstream_status, Some(400));
        assert!(!e.message().contains("bad secret"));
        assert!(e.claims().is_none());
        // OBO mit Conditional Access (Microsoft-Beispiel): `claims` als JSON-Text.
        let e = parse_token_reply(
            http::StatusCode::BAD_REQUEST,
            br#"{"error":"interaction_required","error_description":"AADSTS50079: x","claims":"{\"access_token\":{\"polids\":{\"essential\":true,\"values\":[\"p1\"]}}}"}"#,
            None,
        )
        .unwrap_err();
        assert_eq!(e.outcome, TokenOutcome::InteractionRequired);
        assert_eq!(
            e.claims(),
            Some(r#"{"access_token":{"polids":{"essential":true,"values":["p1"]}}}"#)
        );
        let e = parse_token_reply(
            http::StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_grant","suberror":"consent_required","claims":"kein json"}"#,
            None,
        )
        .unwrap_err();
        assert_eq!(e.suberror(), Some("consent_required"));
        assert!(e.claims().is_none(), "ungültige claims werden verworfen");
        let e = parse_token_reply(http::StatusCode::BAD_GATEWAY, b"<html>", None).unwrap_err();
        assert_eq!(e.outcome, TokenOutcome::Error);
        assert_eq!(e.error.class, ErrorClass::ServerError);
        let e =
            parse_token_reply(http::StatusCode::OK, br#"{"token_type":"x"}"#, None).unwrap_err();
        assert_eq!(e.error.class, ErrorClass::Protocol);
    }
}
