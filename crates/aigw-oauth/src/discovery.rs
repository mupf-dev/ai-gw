// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Discovery nach MCP-Spezifikation: Protected Resource Metadata (RFC 9728) am MCP-Server,
//! danach Authorization Server Metadata (RFC 8414) bzw. OpenID Connect Discovery.
//!
//! Alle Abrufe laufen über [`OutboundClient`] (SSRF nach DNS-Auflösung, keine Weiterleitungen,
//! höchstens 64 KiB, Zeitlimit). Der `issuer` im Dokument muss exakt dem angefragten
//! entsprechen.

use aigw_outbound::OutboundClient;
use bytes::Bytes;
use http::header::ACCEPT;
use http::{HeaderValue, Method, Uri};
use serde_json::Value;

use crate::token::{TokenError, send_token_request};

/// Metadaten eines Authorization Servers (Auszug).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsMetadata {
    /// Issuer.
    pub issuer: String,
    /// Token-Endpunkt.
    pub token_endpoint: String,
    /// `token_endpoint_auth_methods_supported` (leer = nicht angegeben).
    pub token_endpoint_auth_methods: Vec<String>,
}

impl AsMetadata {
    /// Bietet der Server nur `client_secret_post` (nicht `client_secret_basic`) an?
    pub fn post_only(&self) -> bool {
        let m = &self.token_endpoint_auth_methods;
        !m.is_empty()
            && m.iter().any(|x| x == "client_secret_post")
            && !m.iter().any(|x| x == "client_secret_basic")
    }
}

/// `https://host[/pfad]` → (Herkunft, Pfad ohne abschließenden `/`).
fn split(url: &str) -> Result<(String, String), TokenError> {
    let u: Uri = url
        .parse()
        .map_err(|_| TokenError::auth(format!("Discovery: ungültige URL {url:?}")))?;
    let (Some(scheme), Some(auth)) = (u.scheme_str(), u.authority()) else {
        return Err(TokenError::auth(format!(
            "Discovery: absolute URL erwartet ({url:?})"
        )));
    };
    Ok((
        format!("{scheme}://{auth}"),
        u.path().trim_end_matches('/').to_owned(),
    ))
}

async fn get_json(client: &OutboundClient, url: &str) -> Result<Option<Value>, TokenError> {
    let req = http::Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Bytes::new())
        .map_err(|e| TokenError::auth(format!("Discovery: {e}")))?;
    let reply = send_token_request(client, req).await?;
    if !reply.status.is_success() {
        tracing::debug!(
            url,
            status = reply.status.as_u16(),
            "Discovery: Dokument nicht vorhanden"
        );
        return Ok(None);
    }
    Ok(serde_json::from_slice(&reply.body).ok())
}

/// Kandidaten für die Metadaten eines Issuers in der Reihenfolge der MCP-Spezifikation.
pub fn as_metadata_urls(issuer: &str) -> Result<Vec<String>, TokenError> {
    let (origin, path) = split(issuer)?;
    Ok(if path.is_empty() {
        vec![
            format!("{origin}/.well-known/oauth-authorization-server"),
            format!("{origin}/.well-known/openid-configuration"),
        ]
    } else {
        vec![
            format!("{origin}/.well-known/oauth-authorization-server{path}"),
            format!("{origin}/.well-known/openid-configuration{path}"),
            format!("{origin}{path}/.well-known/openid-configuration"),
        ]
    })
}

/// Kandidaten für das Protected-Resource-Dokument (RFC 9728): pfadbezogen, dann Wurzel.
pub fn resource_metadata_urls(resource: &str) -> Result<Vec<String>, TokenError> {
    let (origin, path) = split(resource)?;
    let mut out = Vec::new();
    if !path.is_empty() {
        out.push(format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ));
    }
    out.push(format!("{origin}/.well-known/oauth-protected-resource"));
    Ok(out)
}

/// Liest die Metadaten des Authorization Servers `issuer` (RFC 8414, OIDC Discovery).
pub async fn authorization_server(
    client: &OutboundClient,
    issuer: &str,
) -> Result<AsMetadata, TokenError> {
    for url in as_metadata_urls(issuer)? {
        let Some(doc) = get_json(client, &url).await? else {
            continue;
        };
        let got = doc
            .get("issuer")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if got != issuer {
            return Err(TokenError::auth(format!(
                "Discovery: issuer {got:?} passt nicht zu {issuer:?}"
            )));
        }
        let token_endpoint = doc
            .get("token_endpoint")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| TokenError::auth("Discovery: token_endpoint fehlt"))?
            .to_owned();
        let token_endpoint_auth_methods = doc
            .get("token_endpoint_auth_methods_supported")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(AsMetadata {
            issuer: issuer.to_owned(),
            token_endpoint,
            token_endpoint_auth_methods,
        });
    }
    Err(TokenError::auth(format!(
        "Discovery: keine Metadaten für den Authorization Server {issuer:?}"
    )))
}

/// Authorization Server eines MCP-Servers (RFC 9728): `preferred`, falls gesetzt und gelistet,
/// sonst der erste Eintrag aus `authorization_servers`.
pub async fn protected_resource(
    client: &OutboundClient,
    resource: &str,
    preferred: Option<&str>,
) -> Result<String, TokenError> {
    for url in resource_metadata_urls(resource)? {
        let Some(doc) = get_json(client, &url).await? else {
            continue;
        };
        let servers: Vec<&str> = doc
            .get("authorization_servers")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let chosen = match preferred {
            Some(p) if servers.contains(&p) => Some(p),
            Some(p) => {
                return Err(TokenError::auth(format!(
                    "Discovery: konfigurierter issuer {p:?} steht nicht in authorization_servers"
                )));
            }
            None => servers.first().copied(),
        };
        return chosen.map(str::to_owned).ok_or_else(|| {
            TokenError::auth(
                "Discovery: authorization_servers fehlt im Protected-Resource-Dokument",
            )
        });
    }
    Err(TokenError::auth(format!(
        "Discovery: kein Protected-Resource-Dokument (RFC 9728) für {resource:?}"
    )))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn well_known_urls() {
        assert_eq!(
            as_metadata_urls("https://as.example.org").unwrap(),
            [
                "https://as.example.org/.well-known/oauth-authorization-server",
                "https://as.example.org/.well-known/openid-configuration"
            ]
        );
        assert_eq!(
            as_metadata_urls("https://as.example.org/tenant1/").unwrap(),
            [
                "https://as.example.org/.well-known/oauth-authorization-server/tenant1",
                "https://as.example.org/.well-known/openid-configuration/tenant1",
                "https://as.example.org/tenant1/.well-known/openid-configuration"
            ]
        );
        assert_eq!(
            resource_metadata_urls("https://mcp.example.org/mcp").unwrap(),
            [
                "https://mcp.example.org/.well-known/oauth-protected-resource/mcp",
                "https://mcp.example.org/.well-known/oauth-protected-resource"
            ]
        );
        let m = AsMetadata {
            issuer: "i".into(),
            token_endpoint: "t".into(),
            token_endpoint_auth_methods: vec!["client_secret_post".into()],
        };
        assert!(m.post_only());
    }
}
