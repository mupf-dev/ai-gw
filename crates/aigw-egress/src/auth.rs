// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Anmeldung am Proxy: `Proxy-Authorization: Basic …` (Passwort = API-Key oder Run-Token;
//! ohne Passwort gilt der Benutzername als Schlüssel) bzw. `Bearer …`.
//!
//! Clients setzen typischerweise `HTTPS_PROXY=http://<name>:<key>@host:port`; curl, npm,
//! pip, git und Node (Claude Code) schicken daraus `Proxy-Authorization: Basic`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use base64::Engine as _;
use http::HeaderValue;

/// Zukunft der Schnittstellen dieses Crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Anmeldedaten aus `Proxy-Authorization`. `Debug` zeigt das Geheimnis nicht.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    /// Benutzername (Basic) bzw. leer (Bearer).
    pub user: String,
    /// API-Key bzw. Run-Token (nie loggen).
    pub secret: String,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("user", &self.user)
            .field("secret", &"***")
            .finish()
    }
}

/// Liest `Proxy-Authorization` (`None` = fehlt oder unlesbar).
pub fn parse_proxy_authorization(v: &HeaderValue) -> Option<ProxyCredentials> {
    let v = v.to_str().ok()?.trim();
    let (scheme, rest) = v.split_once(' ')?;
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return (!rest.is_empty()).then(|| ProxyCredentials {
            user: String::new(),
            secret: rest.to_owned(),
        });
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, pass) = text.split_once(':').unwrap_or((text.as_str(), ""));
    let (user, secret) = if pass.is_empty() {
        (String::new(), user.to_owned())
    } else {
        (user.to_owned(), pass.to_owned())
    };
    (!secret.is_empty()).then_some(ProxyCredentials { user, secret })
}

/// Angemeldeter Aufrufer (Grundlage für Regeln, Limits und Log; nie der Schlüssel selbst).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// ID des API-Keys.
    pub key_id: String,
    /// Name des API-Keys (Regeln `egress.keys`).
    pub key_name: String,
    /// Name des Teams (Regeln `egress.teams`).
    pub team: Option<String>,
    /// Name der Organisation (nur Log).
    pub organization: Option<String>,
}

/// Prüft API-Keys (im Binary: Snapshot-Authentifizierung der Datenebene, inkl. Ablauf und
/// gesperrter Keys).
pub trait EgressAuth: Send + Sync + fmt::Debug + 'static {
    /// `None` = unbekannt, gesperrt oder abgelaufen (→ `407`).
    fn authenticate<'a>(&'a self, creds: &'a ProxyCredentials) -> BoxFuture<'a, Option<Principal>>;
}

/// Feste Zuordnung Schlüssel → Aufrufer (Tests, einfache Installationen ohne Datenbank).
#[derive(Debug, Clone, Default)]
pub struct StaticAuth {
    entries: Vec<(String, Principal)>,
}

impl StaticAuth {
    /// Leer (lehnt alles ab).
    pub fn new() -> Self {
        Self::default()
    }

    /// Fügt einen Schlüssel hinzu.
    #[must_use]
    pub fn with(mut self, secret: &str, who: Principal) -> Self {
        self.entries.push((secret.to_owned(), who));
        self
    }
}

impl EgressAuth for StaticAuth {
    fn authenticate<'a>(&'a self, creds: &'a ProxyCredentials) -> BoxFuture<'a, Option<Principal>> {
        let found = self
            .entries
            .iter()
            .find(|(s, _)| constant_time_eq(s.as_bytes(), creds.secret.as_bytes()))
            .map(|(_, p)| p.clone());
        Box::pin(std::future::ready(found))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(s: &str) -> HeaderValue {
        HeaderValue::from_str(&format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(s)
        ))
        .unwrap()
    }

    #[test]
    fn parses() {
        let c = parse_proxy_authorization(&basic("agent:sk-1")).unwrap();
        assert_eq!((c.user.as_str(), c.secret.as_str()), ("agent", "sk-1"));
        let c = parse_proxy_authorization(&basic("sk-2:")).unwrap();
        assert_eq!((c.user.as_str(), c.secret.as_str()), ("", "sk-2"));
        let c = parse_proxy_authorization(&basic("sk-3")).unwrap();
        assert_eq!(c.secret, "sk-3");
        let c = parse_proxy_authorization(&HeaderValue::from_static("bearer tok")).unwrap();
        assert_eq!(c.secret, "tok");
        assert!(parse_proxy_authorization(&basic(":")).is_none());
        assert!(parse_proxy_authorization(&HeaderValue::from_static("Digest x")).is_none());
        assert!(parse_proxy_authorization(&HeaderValue::from_static("Basic !!")).is_none());
        assert!(!format!("{c:?}").contains("tok"));
    }
}
