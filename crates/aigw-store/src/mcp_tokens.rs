// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Token-Speicher der MCP-Upstream-Anmeldung je Nutzer (AIGW-155, Konzept 20 §8.3, Migration
//! 0024): Verbindungen der Verfahren `oauth2-user` und `user-token` (`mcp_user_token`),
//! laufende Verbinden-Vorgänge (`mcp_oauth_state`) und dynamisch registrierte OAuth-Clients
//! (`mcp_oauth_client`).
//!
//! - Tokens sind AES-256-GCM-verschlüsselt mit dem Master-Key ([`Keyring`]); die AAD bindet das
//!   Chiffrat an Zeile, Nutzer, Server und Profil (vertauschte Zeilen entschlüsseln nicht).
//! - Refresh genau einmal über alle Instanzen: [`Store::try_lease_mcp_user_token`] (bedingtes
//!   `UPDATE` auf `version` und abgelaufene Lease), danach
//!   [`Store::save_refreshed_mcp_user_token`] (`version + 1`).
//! - Jede Änderung sendet einen Weckruf mit der Zeilen-ID ([`Store::subscribe_mcp_token_signals`];
//!   Postgres zusätzlich `NOTIFY aigw_mcp_token` an andere Instanzen), damit RAM-Caches der
//!   Datenebene die Verbindung neu lesen.
//! - Nicht im Snapshot, nie exportiert, nie im Audit (nur Metadaten).

use std::fmt;

use aigw_core::resource::{Id, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{Keyring, Sealed};
use crate::db::{DbRow, Q, Tx, Val};
use crate::{Backend, Store, StoreError};

/// Postgres-Kanal der Weckrufe (Nutzlast: ID der Verbindung).
pub const TOKEN_CHANNEL: &str = "aigw_mcp_token";

/// Zustand einer Verbindung (Konzept 20 §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpConnectionStatus {
    /// Verbunden (Token nutzbar bzw. erneuerbar).
    Connected,
    /// Refresh endgültig fehlgeschlagen bzw. Token abgelaufen ohne Refresh.
    Expired,
    /// Von einem Admin widerrufen.
    Revoked,
    /// Zustimmung bzw. Scope fehlt, Profil geändert (neu verbinden).
    NeedsConsent,
}

impl McpConnectionStatus {
    /// Bezeichner (Datenbank, API).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::NeedsConsent => "needs-consent",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "connected" => Self::Connected,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            "needs-consent" => Self::NeedsConsent,
            _ => return None,
        })
    }
}

/// Klartext einer Verbindung (verschlüsselt gespeichert).
#[derive(Clone, Serialize, Deserialize)]
pub struct McpTokenSecret {
    /// Access-Token bzw. hinterlegtes Token (`user-token`).
    pub access_token: String,
    /// Refresh-Token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// `token_type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
}

impl fmt::Debug for McpTokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpTokenSecret")
            .field("refresh_token", &self.refresh_token.is_some())
            .finish_non_exhaustive()
    }
}

impl McpTokenSecret {
    /// Access-Token als [`SecretString`].
    pub fn access(&self) -> SecretString {
        SecretString::new(self.access_token.clone())
    }
}

/// Metadaten einer Verbindung (ohne Tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUserTokenRow {
    /// ID.
    pub id: Id,
    /// Nutzer (ID).
    pub user_id: Id,
    /// Nutzer (Name).
    pub user: String,
    /// Server (ID).
    pub server_id: Id,
    /// Server (Name).
    pub server: String,
    /// Profil.
    pub profile: String,
    /// Verfahren (`oauth2-user`, `user-token`).
    pub method: String,
    /// Zustand.
    pub status: McpConnectionStatus,
    /// Issuer des Authorization Servers beim Verbinden.
    pub issuer: Option<String>,
    /// Client-ID beim Verbinden.
    pub client_id: Option<String>,
    /// Erteilte Scopes (durch Leerzeichen getrennt).
    pub scopes: Option<String>,
    /// Fingerabdruck des Profils beim Verbinden (Profiländerung ⇒ `needs-consent`).
    pub config_hash: String,
    /// Ablauf des Access-Tokens (Unix-ms).
    pub access_expires_at: Option<i64>,
    /// Ablauf des Refresh-Tokens (Unix-ms).
    pub refresh_expires_at: Option<i64>,
    /// Refresh-Token vorhanden.
    pub has_refresh: bool,
    /// Zähler der optimistischen Sperre.
    pub version: i64,
    /// Lease des Refreshs (Unix-ms).
    pub refresh_lease_until: Option<i64>,
    /// Aufeinanderfolgende Fehlschläge.
    pub failures: i64,
    /// Letzter Fehler (Code).
    pub last_error: Option<String>,
    /// Angelegt (Unix-ms).
    pub created_at: i64,
    /// Geändert (Unix-ms).
    pub updated_at: i64,
    /// Zuletzt genutzt (Unix-ms).
    pub last_used_at: Option<i64>,
}

/// Neue bzw. ersetzte Verbindung.
#[derive(Debug, Clone)]
pub struct NewMcpUserToken {
    /// Nutzer.
    pub user_id: Id,
    /// Server.
    pub server_id: Id,
    /// Profil.
    pub profile: String,
    /// Verfahren.
    pub method: String,
    /// Issuer.
    pub issuer: Option<String>,
    /// Client-ID.
    pub client_id: Option<String>,
    /// Scopes.
    pub scopes: Option<String>,
    /// Fingerabdruck des Profils.
    pub config_hash: String,
    /// Ablauf des Access-Tokens (Unix-ms).
    pub access_expires_at: Option<i64>,
    /// Tokens.
    pub secret: McpTokenSecret,
}

/// Laufender Verbinden-Vorgang (`mcp_oauth_state`).
#[derive(Clone)]
pub struct McpOAuthState {
    /// Nutzer.
    pub user_id: Id,
    /// Server.
    pub server_id: Id,
    /// Profil.
    pub profile: String,
    /// Issuer des Authorization Servers (RFC 9207: `iss` der Antwort muss passen).
    pub issuer: String,
    /// Client-ID.
    pub client_id: String,
    /// Fingerabdruck des Profils beim Start.
    pub config_hash: String,
    /// PKCE-Verifier.
    pub verifier: SecretString,
    /// Angefragte Scopes.
    pub scopes: Option<String>,
    /// Rücksprung in die UI.
    pub return_to: Option<String>,
    /// Angelegt (Unix-ms).
    pub created_at: i64,
    /// Ablauf (Unix-ms).
    pub expires_at: i64,
}

impl fmt::Debug for McpOAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOAuthState")
            .field("user_id", &self.user_id)
            .field("server_id", &self.server_id)
            .field("profile", &self.profile)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// Dynamisch registrierter Client (RFC 7591).
#[derive(Clone)]
pub struct McpOAuthClientRow {
    /// Client-ID.
    pub client_id: String,
    /// Client-Authentifizierung (`none`, `client_secret_basic`, `client_secret_post`).
    pub auth_method: String,
    /// Client-Secret.
    pub client_secret: Option<SecretString>,
    /// Ablauf des Secrets (Unix-ms).
    pub secret_expires_at: Option<i64>,
}

impl fmt::Debug for McpOAuthClientRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOAuthClientRow")
            .field("client_id", &self.client_id)
            .field("auth_method", &self.auth_method)
            .finish_non_exhaustive()
    }
}

/// Filter der Verbindungsliste.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpUserTokenQuery {
    /// Nutzer (Name).
    pub user: Option<String>,
    /// Server (Name).
    pub server: Option<String>,
    /// Zustand.
    pub status: Option<McpConnectionStatus>,
}

fn aad(id: Id, user: Id, server: Id, profile: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(80 + profile.len());
    v.extend_from_slice(b"mcp_user_token\0");
    v.extend_from_slice(id.as_bytes());
    v.push(0);
    v.extend_from_slice(user.as_bytes());
    v.push(0);
    v.extend_from_slice(server.as_bytes());
    v.push(0);
    v.extend_from_slice(profile.as_bytes());
    v
}

fn state_aad(hash: &str) -> Vec<u8> {
    let mut v = b"mcp_oauth_state\0".to_vec();
    v.extend_from_slice(hash.as_bytes());
    v
}

fn client_aad(id: Id) -> Vec<u8> {
    let mut v = b"mcp_oauth_client\0".to_vec();
    v.extend_from_slice(id.as_bytes());
    v
}

const COLS: &str = "t.id, t.user_id, u.name AS user_name, t.mcp_server_id, s.name AS server_name, \
    t.profile, t.method, t.status, t.issuer, t.client_id, t.scopes, t.config_hash, \
    t.access_expires_at, t.refresh_expires_at, t.has_refresh, t.version, t.refresh_lease_until, \
    t.failures, t.last_error, t.created_at, t.updated_at, t.last_used_at";

const FROM: &str = "FROM mcp_user_token t JOIN app_user u ON u.id = t.user_id \
    JOIN mcp_server s ON s.id = t.mcp_server_id";

fn row(r: &DbRow) -> Result<McpUserTokenRow, StoreError> {
    let status = r.text("status")?;
    Ok(McpUserTokenRow {
        id: r.uuid("id")?,
        user_id: r.uuid("user_id")?,
        user: r.text("user_name")?,
        server_id: r.uuid("mcp_server_id")?,
        server: r.text("server_name")?,
        profile: r.text("profile")?,
        method: r.text("method")?,
        status: McpConnectionStatus::parse(&status)
            .ok_or_else(|| StoreError::Corrupt(format!("mcp_user_token.status: {status:?}")))?,
        issuer: r.opt_text("issuer")?,
        client_id: r.opt_text("client_id")?,
        scopes: r.opt_text("scopes")?,
        config_hash: r.text("config_hash")?,
        access_expires_at: r.opt_ms("access_expires_at")?,
        refresh_expires_at: r.opt_ms("refresh_expires_at")?,
        has_refresh: r.bool("has_refresh")?,
        version: r.i64("version")?,
        refresh_lease_until: r.opt_ms("refresh_lease_until")?,
        failures: r.i64("failures")?,
        last_error: r.opt_text("last_error")?,
        created_at: r.ms("created_at")?,
        updated_at: r.ms("updated_at")?,
        last_used_at: r.opt_ms("last_used_at")?,
    })
}

fn open_secret(
    keyring: &Keyring,
    row: &McpUserTokenRow,
    r: &DbRow,
) -> Result<McpTokenSecret, StoreError> {
    let sealed = Sealed::from_bytes(
        r.text("key_id")?,
        &r.bytes("nonce")?,
        &r.bytes("ciphertext")?,
    );
    let plain = keyring.open(
        &aad(row.id, row.user_id, row.server_id, &row.profile),
        &sealed,
    )?;
    serde_json::from_slice(&plain)
        .map_err(|_| StoreError::Corrupt("mcp_user_token: Klartext unlesbar".into()))
}

impl Store {
    /// Abonnement auf geänderte Verbindungen (ID der Zeile). Andere Instanzen kommen über
    /// [`Store::spawn_mcp_token_listener`] dazu.
    pub fn subscribe_mcp_token_signals(&self) -> tokio::sync::broadcast::Receiver<Id> {
        self.mcp_token_signals.subscribe()
    }

    /// Lauscht (nur Postgres) auf `NOTIFY aigw_mcp_token` anderer Instanzen.
    pub fn spawn_mcp_token_listener(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.spawn_signal_listener(
            TOKEN_CHANNEL,
            std::sync::Arc::clone(&self.mcp_token_signals),
        )
    }

    async fn notify_token(&self, tx: &mut Tx, id: Id) -> Result<(), StoreError> {
        if self.backend() == Backend::Postgres {
            Q::new("SELECT pg_notify($1, $2)")
                .bind(Val::text(TOKEN_CHANNEL))
                .bind(Val::text(id.to_string()))
                .execute(tx)
                .await?;
        }
        Ok(())
    }

    fn signal_token(&self, id: Id) {
        let _ = self.mcp_token_signals.send(id);
    }

    /// Legt eine Verbindung an bzw. ersetzt die bestehende je (Nutzer, Server, Profil) – mit
    /// neuer ID (neue AAD, alte Caches greifen nicht mehr).
    pub async fn put_mcp_user_token(
        &self,
        keyring: &Keyring,
        t: &NewMcpUserToken,
        now_ms: i64,
    ) -> Result<McpUserTokenRow, StoreError> {
        let id = Uuid::now_v7();
        let plain = serde_json::to_vec(&t.secret)?;
        let sealed = keyring.seal(&aad(id, t.user_id, t.server_id, &t.profile), &plain)?;
        let (nonce, ct) = sealed.to_bytes()?;
        let mut tx = self.pool.begin().await?;
        let old = Q::new(
            "SELECT id FROM mcp_user_token WHERE user_id = $1 AND mcp_server_id = $2 AND profile = $3",
        )
        .bind(Val::uuid(t.user_id))
        .bind(Val::uuid(t.server_id))
        .bind(Val::text(t.profile.clone()))
        .fetch_optional(&mut tx)
        .await?
        .map(|r| r.uuid("id"))
        .transpose()?;
        if let Some(old) = old {
            Q::new("DELETE FROM mcp_user_token WHERE id = $1")
                .bind(Val::uuid(old))
                .execute(&mut tx)
                .await?;
            self.notify_token(&mut tx, old).await?;
        }
        Q::new(
            "INSERT INTO mcp_user_token (id, user_id, mcp_server_id, profile, method, status, \
             issuer, client_id, scopes, config_hash, access_expires_at, has_refresh, key_id, \
             nonce, ciphertext, version, failures, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, 'connected', $6, $7, $8, $9, $10, $11, $12, $13, $14, \
             1, 0, $15, $15)",
        )
        .bind(Val::uuid(id))
        .bind(Val::uuid(t.user_id))
        .bind(Val::uuid(t.server_id))
        .bind(Val::text(t.profile.clone()))
        .bind(Val::text(t.method.clone()))
        .bind(Val::Text(t.issuer.clone()))
        .bind(Val::Text(t.client_id.clone()))
        .bind(Val::Text(t.scopes.clone()))
        .bind(Val::text(t.config_hash.clone()))
        .bind(Val::Ms(t.access_expires_at))
        .bind(Val::bool(t.secret.refresh_token.is_some()))
        .bind(Val::text(sealed.key_id.clone()))
        .bind(Val::Bytes(Some(nonce)))
        .bind(Val::Bytes(Some(ct)))
        .bind(Val::ms(now_ms))
        .execute(&mut tx)
        .await?;
        tx.commit().await?;
        if let Some(old) = old {
            self.signal_token(old);
        }
        self.get_mcp_user_token(id)
            .await?
            .ok_or_else(|| StoreError::Corrupt("mcp_user_token: angelegte Zeile fehlt".into()))
    }

    /// Verbindung (Metadaten) nach ID.
    pub async fn get_mcp_user_token(&self, id: Id) -> Result<Option<McpUserTokenRow>, StoreError> {
        Q::new(format!("SELECT {COLS} {FROM} WHERE t.id = $1"))
            .bind(Val::uuid(id))
            .fetch_optional(&self.pool)
            .await?
            .map(|r| row(&r))
            .transpose()
    }

    /// Verbindung samt entschlüsselter Tokens je (Nutzer, Server, Profil) – Namen.
    pub async fn load_mcp_user_token(
        &self,
        keyring: &Keyring,
        user: &str,
        server: &str,
        profile: &str,
    ) -> Result<Option<(McpUserTokenRow, McpTokenSecret)>, StoreError> {
        let r = Q::new(format!(
            "SELECT {COLS}, t.key_id, t.nonce, t.ciphertext {FROM} \
             WHERE u.name = $1 AND s.name = $2 AND t.profile = $3"
        ))
        .bind(Val::text(user))
        .bind(Val::text(server))
        .bind(Val::text(profile))
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = r else {
            return Ok(None);
        };
        let meta = row(&r)?;
        let secret = open_secret(keyring, &meta, &r)?;
        Ok(Some((meta, secret)))
    }

    /// Verbindung samt Tokens nach ID.
    pub async fn load_mcp_user_token_by_id(
        &self,
        keyring: &Keyring,
        id: Id,
    ) -> Result<Option<(McpUserTokenRow, McpTokenSecret)>, StoreError> {
        let r = Q::new(format!(
            "SELECT {COLS}, t.key_id, t.nonce, t.ciphertext {FROM} WHERE t.id = $1"
        ))
        .bind(Val::uuid(id))
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = r else {
            return Ok(None);
        };
        let meta = row(&r)?;
        let secret = open_secret(keyring, &meta, &r)?;
        Ok(Some((meta, secret)))
    }

    /// Verbindungen (Metadaten), sortiert nach Nutzer, Server, Profil.
    pub async fn list_mcp_user_tokens(
        &self,
        q: &McpUserTokenQuery,
    ) -> Result<Vec<McpUserTokenRow>, StoreError> {
        let mut query = Q::new("");
        let mut sql = format!("SELECT {COLS} {FROM} WHERE 1 = 1");
        if let Some(u) = &q.user {
            sql.push_str(&format!(
                " AND u.name = {}",
                query.arg(Val::text(u.clone()))
            ));
        }
        if let Some(s) = &q.server {
            sql.push_str(&format!(
                " AND s.name = {}",
                query.arg(Val::text(s.clone()))
            ));
        }
        if let Some(st) = q.status {
            sql.push_str(&format!(
                " AND t.status = {}",
                query.arg(Val::text(st.as_str()))
            ));
        }
        sql.push_str(" ORDER BY u.name, s.name, t.profile LIMIT 10000");
        query.sql = sql;
        query.fetch_all(&self.pool).await?.iter().map(row).collect()
    }

    /// Lease für einen Refresh (genau einmal über alle Instanzen): gelingt nur, wenn `version`
    /// noch aktuell ist und keine andere Lease läuft.
    pub async fn try_lease_mcp_user_token(
        &self,
        id: Id,
        version: i64,
        owner: &str,
        now_ms: i64,
        until_ms: i64,
    ) -> Result<bool, StoreError> {
        let n = Q::new(
            "UPDATE mcp_user_token SET refresh_lease_until = $1, refresh_lease_owner = $2 \
             WHERE id = $3 AND version = $4 \
             AND (refresh_lease_until IS NULL OR refresh_lease_until < $5)",
        )
        .bind(Val::ms(until_ms))
        .bind(Val::text(owner))
        .bind(Val::uuid(id))
        .bind(Val::int(version))
        .bind(Val::ms(now_ms))
        .execute(&self.pool)
        .await?;
        Ok(n == 1)
    }

    /// Schreibt das Ergebnis eines Refreshs (nur mit eigener Lease): neue Tokens, `version + 1`,
    /// Zustand `connected`, Fehlerzähler zurück. `false`, wenn die Lease nicht mehr gilt.
    #[allow(clippy::too_many_arguments)]
    pub async fn save_refreshed_mcp_user_token(
        &self,
        keyring: &Keyring,
        row: &McpUserTokenRow,
        owner: &str,
        secret: &McpTokenSecret,
        access_expires_at: Option<i64>,
        scopes: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let plain = serde_json::to_vec(secret)?;
        let sealed = keyring.seal(
            &aad(row.id, row.user_id, row.server_id, &row.profile),
            &plain,
        )?;
        let (nonce, ct) = sealed.to_bytes()?;
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "UPDATE mcp_user_token SET key_id = $1, nonce = $2, ciphertext = $3, \
             access_expires_at = $4, has_refresh = $5, scopes = COALESCE($6, scopes), \
             status = 'connected', version = version + 1, refresh_lease_until = NULL, \
             refresh_lease_owner = NULL, failures = 0, last_error = NULL, updated_at = $7 \
             WHERE id = $8 AND version = $9 AND refresh_lease_owner = $10",
        )
        .bind(Val::text(sealed.key_id.clone()))
        .bind(Val::Bytes(Some(nonce)))
        .bind(Val::Bytes(Some(ct)))
        .bind(Val::Ms(access_expires_at))
        .bind(Val::bool(secret.refresh_token.is_some()))
        .bind(Val::Text(scopes.map(str::to_owned)))
        .bind(Val::ms(now_ms))
        .bind(Val::uuid(row.id))
        .bind(Val::int(row.version))
        .bind(Val::text(owner))
        .execute(&mut tx)
        .await?;
        if n == 1 {
            self.notify_token(&mut tx, row.id).await?;
        }
        tx.commit().await?;
        if n == 1 {
            self.signal_token(row.id);
        }
        Ok(n == 1)
    }

    /// Setzt den Zustand (z. B. `expired` nach `invalid_grant`, `revoked`, `needs-consent`),
    /// gibt eine Lease frei und erhöht `version`. `error`: Code (nie Text des Servers).
    pub async fn set_mcp_user_token_status(
        &self,
        id: Id,
        status: McpConnectionStatus,
        error: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "UPDATE mcp_user_token SET status = $1, last_error = COALESCE($2, last_error), \
             version = version + 1, refresh_lease_until = NULL, refresh_lease_owner = NULL, \
             updated_at = $3 WHERE id = $4",
        )
        .bind(Val::text(status.as_str()))
        .bind(Val::Text(error.map(str::to_owned)))
        .bind(Val::ms(now_ms))
        .bind(Val::uuid(id))
        .execute(&mut tx)
        .await?;
        if n == 1 {
            self.notify_token(&mut tx, id).await?;
        }
        tx.commit().await?;
        if n == 1 {
            self.signal_token(id);
        }
        Ok(n == 1)
    }

    /// Vorübergehender Fehler eines Refreshs: Zähler erhöhen, Lease freigeben (Backoff macht der
    /// Aufrufer).
    pub async fn record_mcp_user_token_failure(
        &self,
        id: Id,
        owner: &str,
        error: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        Q::new(
            "UPDATE mcp_user_token SET failures = failures + 1, last_error = $1, \
             refresh_lease_until = NULL, refresh_lease_owner = NULL, updated_at = $2 \
             WHERE id = $3 AND refresh_lease_owner = $4",
        )
        .bind(Val::text(error))
        .bind(Val::ms(now_ms))
        .bind(Val::uuid(id))
        .bind(Val::text(owner))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Letzte Nutzung (höchstens einmal je Minute geschrieben).
    pub async fn touch_mcp_user_token(&self, id: Id, now_ms: i64) -> Result<(), StoreError> {
        Q::new(
            "UPDATE mcp_user_token SET last_used_at = $1 WHERE id = $2 \
             AND (last_used_at IS NULL OR last_used_at < $3)",
        )
        .bind(Val::ms(now_ms))
        .bind(Val::uuid(id))
        .bind(Val::ms(now_ms - 60_000))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Löscht eine Verbindung (Trennen). `true`, wenn sie existierte.
    pub async fn delete_mcp_user_token(&self, id: Id) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let n = Q::new("DELETE FROM mcp_user_token WHERE id = $1")
            .bind(Val::uuid(id))
            .execute(&mut tx)
            .await?;
        if n == 1 {
            self.notify_token(&mut tx, id).await?;
        }
        tx.commit().await?;
        if n == 1 {
            self.signal_token(id);
        }
        Ok(n == 1)
    }

    /// Profil eines Servers geändert (Issuer, Client, Scopes …): Verbindungen mit anderem
    /// Fingerabdruck werden `needs-consent` (Konzept 20 §8.3). Liefert die betroffenen IDs.
    pub async fn mark_mcp_user_tokens_changed(
        &self,
        server: &str,
        profile: &str,
        config_hash: &str,
        now_ms: i64,
    ) -> Result<Vec<Id>, StoreError> {
        let ids: Vec<Id> = Q::new(
            "SELECT t.id FROM mcp_user_token t JOIN mcp_server s ON s.id = t.mcp_server_id \
             WHERE s.name = $1 AND t.profile = $2 AND t.config_hash <> $3 \
             AND t.status = 'connected'",
        )
        .bind(Val::text(server))
        .bind(Val::text(profile))
        .bind(Val::text(config_hash))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| r.uuid("id"))
        .collect::<Result<_, _>>()?;
        for id in &ids {
            self.set_mcp_user_token_status(
                *id,
                McpConnectionStatus::NeedsConsent,
                Some("profile_changed"),
                now_ms,
            )
            .await?;
        }
        Ok(ids)
    }

    /// Zählt Verbindungen je (Server, Zustand) – Metrik `aigw_mcp_user_connections`.
    pub async fn count_mcp_user_tokens(&self) -> Result<Vec<(String, String, i64)>, StoreError> {
        Q::new(
            "SELECT s.name AS server_name, t.status, COUNT(*) AS n FROM mcp_user_token t \
             JOIN mcp_server s ON s.id = t.mcp_server_id GROUP BY s.name, t.status \
             ORDER BY s.name, t.status",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| Ok((r.text("server_name")?, r.text("status")?, r.i64("n")?)))
        .collect()
    }

    // -----------------------------------------------------------------------------------------
    // Verbinden-Vorgänge
    // -----------------------------------------------------------------------------------------

    /// Speichert einen Verbinden-Vorgang (`state_hash` = SHA-256 des `state`); räumt
    /// abgelaufene Vorgänge auf.
    pub async fn put_mcp_oauth_state(
        &self,
        keyring: &Keyring,
        state_hash: &str,
        s: &McpOAuthState,
    ) -> Result<(), StoreError> {
        Q::new("DELETE FROM mcp_oauth_state WHERE expires_at < $1")
            .bind(Val::ms(s.created_at))
            .execute(&self.pool)
            .await?;
        let sealed = keyring.seal(&state_aad(state_hash), s.verifier.expose().as_bytes())?;
        let (nonce, ct) = sealed.to_bytes()?;
        Q::new(
            "INSERT INTO mcp_oauth_state (state_hash, user_id, mcp_server_id, profile, issuer, \
             client_id, config_hash, key_id, nonce, ciphertext, scopes, return_to, created_at, \
             expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(Val::text(state_hash))
        .bind(Val::uuid(s.user_id))
        .bind(Val::uuid(s.server_id))
        .bind(Val::text(s.profile.clone()))
        .bind(Val::text(s.issuer.clone()))
        .bind(Val::text(s.client_id.clone()))
        .bind(Val::text(s.config_hash.clone()))
        .bind(Val::text(sealed.key_id.clone()))
        .bind(Val::Bytes(Some(nonce)))
        .bind(Val::Bytes(Some(ct)))
        .bind(Val::Text(s.scopes.clone()))
        .bind(Val::Text(s.return_to.clone()))
        .bind(Val::ms(s.created_at))
        .bind(Val::ms(s.expires_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Nimmt einen Verbinden-Vorgang **einmalig** (löschen und lesen in einer Transaktion);
    /// abgelaufene liefern `None`.
    pub async fn take_mcp_oauth_state(
        &self,
        keyring: &Keyring,
        state_hash: &str,
        now_ms: i64,
    ) -> Result<Option<McpOAuthState>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let r = Q::new(
            "SELECT user_id, mcp_server_id, profile, issuer, client_id, config_hash, key_id, \
             nonce, ciphertext, scopes, return_to, created_at, expires_at FROM mcp_oauth_state \
             WHERE state_hash = $1",
        )
        .bind(Val::text(state_hash))
        .fetch_optional(&mut tx)
        .await?;
        let Some(r) = r else {
            tx.commit().await?;
            return Ok(None);
        };
        let n = Q::new("DELETE FROM mcp_oauth_state WHERE state_hash = $1")
            .bind(Val::text(state_hash))
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        if n != 1 {
            // Gleichzeitig von einer anderen Anfrage verbraucht.
            return Ok(None);
        }
        let expires_at = r.ms("expires_at")?;
        if expires_at <= now_ms {
            return Ok(None);
        }
        let sealed = Sealed::from_bytes(
            r.text("key_id")?,
            &r.bytes("nonce")?,
            &r.bytes("ciphertext")?,
        );
        let verifier = String::from_utf8(keyring.open(&state_aad(state_hash), &sealed)?)
            .map_err(|_| StoreError::Corrupt("mcp_oauth_state: Verifier unlesbar".into()))?;
        Ok(Some(McpOAuthState {
            user_id: r.uuid("user_id")?,
            server_id: r.uuid("mcp_server_id")?,
            profile: r.text("profile")?,
            issuer: r.text("issuer")?,
            client_id: r.text("client_id")?,
            config_hash: r.text("config_hash")?,
            verifier: SecretString::new(verifier),
            scopes: r.opt_text("scopes")?,
            return_to: r.opt_text("return_to")?,
            created_at: r.ms("created_at")?,
            expires_at,
        }))
    }

    // -----------------------------------------------------------------------------------------
    // Dynamisch registrierte Clients (RFC 7591)
    // -----------------------------------------------------------------------------------------

    /// Registrierter Client je (Server, Issuer, Rücksprung-URL).
    pub async fn mcp_oauth_client(
        &self,
        keyring: &Keyring,
        server_id: Id,
        issuer: &str,
        redirect_uri: &str,
    ) -> Result<Option<McpOAuthClientRow>, StoreError> {
        let r = Q::new(
            "SELECT id, client_id, auth_method, key_id, nonce, ciphertext, secret_expires_at \
             FROM mcp_oauth_client WHERE mcp_server_id = $1 AND issuer = $2 AND redirect_uri = $3",
        )
        .bind(Val::uuid(server_id))
        .bind(Val::text(issuer))
        .bind(Val::text(redirect_uri))
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = r else {
            return Ok(None);
        };
        let id = r.uuid("id")?;
        let client_secret = match r.opt_text("key_id")? {
            Some(k) => {
                let sealed = Sealed::from_bytes(k, &r.bytes("nonce")?, &r.bytes("ciphertext")?);
                Some(SecretString::new(
                    String::from_utf8(keyring.open(&client_aad(id), &sealed)?).map_err(|_| {
                        StoreError::Corrupt("mcp_oauth_client: Secret unlesbar".into())
                    })?,
                ))
            }
            None => None,
        };
        Ok(Some(McpOAuthClientRow {
            client_id: r.text("client_id")?,
            auth_method: r.text("auth_method")?,
            client_secret,
            secret_expires_at: r.opt_ms("secret_expires_at")?,
        }))
    }

    /// Speichert (bzw. ersetzt) einen registrierten Client.
    pub async fn put_mcp_oauth_client(
        &self,
        keyring: &Keyring,
        server_id: Id,
        issuer: &str,
        redirect_uri: &str,
        c: &McpOAuthClientRow,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let id = Uuid::now_v7();
        let (key_id, nonce, ct) = match &c.client_secret {
            Some(s) => {
                let sealed = keyring.seal(&client_aad(id), s.expose().as_bytes())?;
                let (n, ct) = sealed.to_bytes()?;
                (Some(sealed.key_id), Some(n), Some(ct))
            }
            None => (None, None, None),
        };
        let mut tx = self.pool.begin().await?;
        Q::new(
            "DELETE FROM mcp_oauth_client WHERE mcp_server_id = $1 AND issuer = $2 \
             AND redirect_uri = $3",
        )
        .bind(Val::uuid(server_id))
        .bind(Val::text(issuer))
        .bind(Val::text(redirect_uri))
        .execute(&mut tx)
        .await?;
        Q::new(
            "INSERT INTO mcp_oauth_client (id, mcp_server_id, issuer, redirect_uri, client_id, \
             auth_method, key_id, nonce, ciphertext, secret_expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(Val::uuid(id))
        .bind(Val::uuid(server_id))
        .bind(Val::text(issuer))
        .bind(Val::text(redirect_uri))
        .bind(Val::text(c.client_id.clone()))
        .bind(Val::text(c.auth_method.clone()))
        .bind(Val::Text(key_id))
        .bind(Val::Bytes(nonce))
        .bind(Val::Bytes(ct))
        .bind(Val::Ms(c.secret_expires_at))
        .bind(Val::ms(now_ms))
        .execute(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Verschlüsselt alle Tokens, Verifier und Client-Secrets mit dem aktuellen Master-Key neu
    /// (Rotation, wie bei Secrets). Liefert die Anzahl neu verschlüsselter Zeilen.
    pub async fn rotate_mcp_tokens(&self, keyring: &Keyring) -> Result<u64, StoreError> {
        let mut n = 0;
        let primary = keyring.primary_id().to_owned();
        let rows = Q::new(
            "SELECT id, user_id, mcp_server_id, profile, key_id, nonce, ciphertext FROM mcp_user_token \
             WHERE key_id <> $1",
        )
        .bind(Val::text(primary.clone()))
        .fetch_all(&self.pool)
        .await?;
        for r in rows {
            let id = r.uuid("id")?;
            let a = aad(
                id,
                r.uuid("user_id")?,
                r.uuid("mcp_server_id")?,
                &r.text("profile")?,
            );
            let sealed = Sealed::from_bytes(
                r.text("key_id")?,
                &r.bytes("nonce")?,
                &r.bytes("ciphertext")?,
            );
            let plain = keyring.open(&a, &sealed)?;
            let new = keyring.seal(&a, &plain)?;
            let (nonce, ct) = new.to_bytes()?;
            n += Q::new(
                "UPDATE mcp_user_token SET key_id = $1, nonce = $2, ciphertext = $3 WHERE id = $4",
            )
            .bind(Val::text(new.key_id.clone()))
            .bind(Val::Bytes(Some(nonce)))
            .bind(Val::Bytes(Some(ct)))
            .bind(Val::uuid(id))
            .execute(&self.pool)
            .await?;
        }
        let rows = Q::new(
            "SELECT id, key_id, nonce, ciphertext FROM mcp_oauth_client \
             WHERE key_id IS NOT NULL AND key_id <> $1",
        )
        .bind(Val::text(primary))
        .fetch_all(&self.pool)
        .await?;
        for r in rows {
            let id = r.uuid("id")?;
            let sealed = Sealed::from_bytes(
                r.text("key_id")?,
                &r.bytes("nonce")?,
                &r.bytes("ciphertext")?,
            );
            let plain = keyring.open(&client_aad(id), &sealed)?;
            let new = keyring.seal(&client_aad(id), &plain)?;
            let (nonce, ct) = new.to_bytes()?;
            n += Q::new(
                "UPDATE mcp_oauth_client SET key_id = $1, nonce = $2, ciphertext = $3 WHERE id = $4",
            )
            .bind(Val::text(new.key_id.clone()))
            .bind(Val::Bytes(Some(nonce)))
            .bind(Val::Bytes(Some(ct)))
            .bind(Val::uuid(id))
            .execute(&self.pool)
            .await?;
        }
        // Verbinden-Vorgänge leben höchstens Minuten: alte verwerfen statt umschlüsseln.
        Q::new("DELETE FROM mcp_oauth_state WHERE key_id <> $1")
            .bind(Val::text(keyring.primary_id()))
            .execute(&self.pool)
            .await?;
        Ok(n)
    }
}
