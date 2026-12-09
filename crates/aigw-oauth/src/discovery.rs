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
    /// Authorization-Endpunkt (Authorization-Code-Flow, AIGW-155).
    pub authorization_endpoint: Option<String>,
    /// Revocation-Endpunkt (RFC 7009).
    pub revocation_endpoint: Option<String>,
    /// Registrierungs-Endpunkt (RFC 7591).
    pub registration_endpoint: Option<String>,
    /// `code_challenge_methods_supported` (leer = nicht angegeben → kein PKCE, MCP: abbrechen).
    pub code_challenge_methods: Vec<String>,
    /// `scopes_supported`.
    pub scopes_supported: Vec<String>,
    /// `authorization_response_iss_parameter_supported` (RFC 9207).
    pub iss_parameter_supported: bool,
    /// `client_id_metadata_document_supported` (Client ID Metadata Document).
    pub cimd_supported: bool,
}

impl AsMetadata {
    /// Bietet der Server nur `client_secret_post` (nicht `client_secret_basic`) an?
    /// PKCE mit `S256` angeboten (MCP: Pflicht, sonst abbrechen)?
    pub fn supports_s256(&self) -> bool {
        self.code_challenge_methods.iter().any(|m| m == "S256")
    }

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
        let list = |k: &str| -> Vec<String> {
            doc.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let text = |k: &str| {
            doc.get(k)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
        };
        let flag = |k: &str| doc.get(k).and_then(Value::as_bool).unwrap_or(false);
        return Ok(AsMetadata {
            issuer: issuer.to_owned(),
            token_endpoint,
            token_endpoint_auth_methods: list("token_endpoint_auth_methods_supported"),
            authorization_endpoint: text("authorization_endpoint"),
            revocation_endpoint: text("revocation_endpoint"),
            registration_endpoint: text("registration_endpoint"),
            code_challenge_methods: list("code_challenge_methods_supported"),
            scopes_supported: list("scopes_supported"),
            iss_parameter_supported: flag("authorization_response_iss_parameter_supported"),
            cimd_supported: flag("client_id_metadata_document_supported"),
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

/// Protected Resource Metadata (RFC 9728, Auszug).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceMetadata {
    /// Gewählter Authorization Server (Issuer).
    pub authorization_server: String,
    /// `scopes_supported`.
    pub scopes_supported: Vec<String>,
    /// URL, unter der das Dokument gelesen wurde.
    pub url: String,
}

/// Parameter einer `WWW-Authenticate: Bearer …`-Challenge (RFC 6750, RFC 9728 §5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerChallenge {
    /// `resource_metadata`.
    pub resource_metadata: Option<String>,
    /// `scope` (durch Leerzeichen getrennt).
    pub scope: Option<String>,
    /// `error` (z. B. `insufficient_scope`).
    pub error: Option<String>,
}

/// Liest eine `Bearer`-Challenge (Parameter `name="wert"` bzw. `name=wert`). Andere Schemata
/// werden ignoriert.
pub fn parse_bearer_challenge(header: &str) -> Option<BearerChallenge> {
    let rest = header.trim();
    let (scheme, params) = rest.split_once(' ').unwrap_or((rest, ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut out = BearerChallenge::default();
    let mut s = params.trim();
    while !s.is_empty() {
        let Some((name, after)) = s.split_once('=') else {
            break;
        };
        let name = name
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        let after = after.trim_start();
        let (value, tail) = if let Some(q) = after.strip_prefix('"') {
            let mut v = String::new();
            let mut esc = false;
            let mut end = q.len();
            for (i, c) in q.char_indices() {
                if esc {
                    v.push(c);
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    end = i + 1;
                    break;
                } else {
                    v.push(c);
                }
            }
            (v, &q[end.min(q.len())..])
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_owned(), &after[end..])
        };
        match name.as_str() {
            "resource_metadata" => out.resource_metadata = Some(value),
            "scope" => out.scope = Some(value),
            "error" => out.error = Some(value),
            _ => {}
        }
        s = tail.trim_start().trim_start_matches(',').trim_start();
    }
    Some(out)
}

/// Vergleich zweier Ressourcen-URLs (Schema/Host ohne Groß-/Kleinschreibung, ohne `/` am Ende).
pub fn same_resource(a: &str, b: &str) -> bool {
    let norm = |u: &str| -> Option<(String, String)> {
        let (origin, path) = split(u).ok()?;
        Some((origin.to_ascii_lowercase(), path))
    };
    match (norm(a), norm(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Protected Resource Metadata des MCP-Servers `resource` (RFC 9728) für den
/// Authorization-Code-Flow (AIGW-155): zuerst `metadata_url` aus der Challenge des Servers, sonst
/// die well-known-URLs (pfadbezogen, dann Wurzel). Das Feld `resource` des Dokuments muss zur
/// Server-URL passen (RFC 9728 §3.3); der Issuer `preferred` muss gelistet sein.
pub async fn resource_metadata(
    client: &OutboundClient,
    resource: &str,
    metadata_url: Option<&str>,
    preferred: Option<&str>,
) -> Result<ResourceMetadata, TokenError> {
    let mut urls = Vec::new();
    if let Some(u) = metadata_url {
        urls.push(u.to_owned());
    }
    urls.extend(resource_metadata_urls(resource)?);
    for url in urls {
        let Some(doc) = get_json(client, &url).await? else {
            continue;
        };
        if let Some(r) = doc.get("resource").and_then(Value::as_str)
            && !same_resource(r, resource)
        {
            return Err(TokenError::auth(format!(
                "Discovery: resource {r:?} im Protected-Resource-Dokument passt nicht zu {resource:?}"
            )));
        }
        let servers: Vec<&str> = doc
            .get("authorization_servers")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let chosen = match preferred {
            Some(p) if servers.contains(&p) => p,
            Some(p) => {
                return Err(TokenError::auth(format!(
                    "Discovery: konfigurierter issuer {p:?} steht nicht in authorization_servers"
                )));
            }
            None => servers.first().copied().ok_or_else(|| {
                TokenError::auth(
                    "Discovery: authorization_servers fehlt im Protected-Resource-Dokument",
                )
            })?,
        };
        let scopes_supported = doc
            .get("scopes_supported")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(ResourceMetadata {
            authorization_server: chosen.to_owned(),
            scopes_supported,
            url,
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
            authorization_endpoint: None,
            revocation_endpoint: None,
            registration_endpoint: None,
            code_challenge_methods: vec!["S256".into()],
            scopes_supported: Vec::new(),
            iss_parameter_supported: false,
            cimd_supported: false,
        };
        assert!(m.post_only());
        assert!(m.supports_s256());
        let c = parse_bearer_challenge(
            r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read files:write", error=insufficient_scope"#,
        )
        .unwrap();
        assert_eq!(
            c.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(c.scope.as_deref(), Some("files:read files:write"));
        assert_eq!(c.error.as_deref(), Some("insufficient_scope"));
        assert!(parse_bearer_challenge("Basic realm=x").is_none());
        assert!(same_resource(
            "HTTPS://MCP.example.com/mcp/",
            "https://mcp.example.com/mcp"
        ));
        assert!(!same_resource(
            "https://mcp.example.com/a",
            "https://mcp.example.com/b"
        ));
    }
}
