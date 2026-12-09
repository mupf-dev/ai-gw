// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Schnittstelle der Datenebene zum Token-Speicher je Nutzer (AIGW-155, Konzept 20 §8.3):
//! Verfahren `oauth2-user` und `user-token`.
//!
//! Die Implementierung (Laden, Entschlüsseln, Refresh mit DB-Lease, RAM-Cache, Invalidierung
//! über `NOTIFY`) liegt in `aigw-admin` (`McpUserTokenService`), weil sie Store, Keyring und den
//! OAuth-Client braucht; das Gateway kennt nur diesen Trait. Ohne Anbieter lehnt das Gateway
//! nutzergebundene Profile mit `auth_misconfigured` ab.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use aigw_core::resource::{McpAuth, SecretString};

/// Geboxte Future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Anfrage nach dem Token eines Nutzers für (Server, Profil).
#[derive(Clone)]
pub struct UserTokenRequest {
    /// Server (Name).
    pub server: String,
    /// URL des Servers (Standard-`resource`, RFC 8707).
    pub server_url: String,
    /// Profil.
    pub profile: String,
    /// Wirksamer Nutzer (Name eines `User`).
    pub user: String,
    /// Profil (Verfahren und Felder).
    pub auth: Arc<McpAuth>,
    /// Werte der Secret-Verweise des Profils (Client-Secret bzw. -Schlüssel für den Refresh).
    pub secrets: Arc<BTreeMap<(String, String), SecretString>>,
}

impl fmt::Debug for UserTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserTokenRequest")
            .field("server", &self.server)
            .field("profile", &self.profile)
            .field("user", &self.user)
            .field("method", &self.auth.method())
            .finish_non_exhaustive()
    }
}

impl UserTokenRequest {
    /// Wert eines Secret-Verweises.
    pub fn secret(&self, r: &aigw_core::resource::McpSecretRef) -> Option<SecretString> {
        self.secrets
            .get(&(r.name.clone(), r.field().to_owned()))
            .cloned()
    }
}

/// Gültiges Token für die nächste Anfrage.
pub struct UserAccess {
    /// Token.
    pub token: SecretString,
    /// Generation (für die Invalidierung nach `401`).
    pub generation: u64,
    /// Aus dem RAM-Cache.
    pub cached: bool,
}

impl fmt::Debug for UserAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserAccess")
            .field("generation", &self.generation)
            .field("cached", &self.cached)
            .finish_non_exhaustive()
    }
}

/// Warum kein Token vorliegt (Konzept 20 §11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserTokenError {
    /// Keine Verbindung (`authorization_required`).
    NotConnected,
    /// Abgelaufen bzw. Refresh endgültig fehlgeschlagen (`connection_expired`).
    Expired,
    /// Von einem Admin widerrufen (`authorization_required`).
    Revoked,
    /// Zustimmung/Scope fehlt bzw. Profil geändert (`consent_required`).
    NeedsConsent,
    /// Authorization Server nicht erreichbar bzw. Refresh vorübergehend gescheitert.
    Unavailable(String),
    /// Konfiguration bzw. Speicher (z. B. Master-Key fehlt).
    Misconfigured(String),
}

/// Token-Speicher je Nutzer für die Datenebene.
pub trait UserTokenProvider: Send + Sync + fmt::Debug + 'static {
    /// Gültiges Token (Cache, sonst Datenbank, ggf. Refresh mit Lease).
    fn access_token<'a>(
        &'a self,
        req: &'a UserTokenRequest,
    ) -> BoxFuture<'a, Result<UserAccess, UserTokenError>>;

    /// Nach `401` des Upstreams: Token der `generation` verwerfen und einen Refresh erzwingen.
    /// `true`, wenn ein neuer Versuch sinnvoll ist.
    fn invalidate<'a>(&'a self, req: &'a UserTokenRequest, generation: u64) -> BoxFuture<'a, bool>;

    /// Der Upstream lehnt das Token trotz Erneuerung ab (`401`) bzw. verlangt mehr Scopes
    /// (`403 insufficient_scope`): Verbindung `needs-consent`.
    fn reject<'a>(&'a self, req: &'a UserTokenRequest, reason: &'a str) -> BoxFuture<'a, ()>;
}
