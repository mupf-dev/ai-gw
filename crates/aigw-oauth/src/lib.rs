// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Gemeinsamer OAuth-Baustein von SymphonAI (AIGW-154, Konzept 20 §5.6): Token-Quellen für die
//! Anbieter-Adapter und die Upstream-Anmeldung der MCP-Server.
//!
//! - [`entra`]: Microsoft Entra ID (Client-Secret, Zertifikat, Workload/Managed Identity,
//!   Managed Identity als Federated Identity Credential) – umgezogen aus
//!   `aigw-providers::entra`, ohne Verhaltensänderung für die Anbieter.
//! - [`client_credentials`]: generischer Client-Credentials-Grant mit Resource Indicator
//!   (RFC 8707) und `client_secret_basic`/`_post` bzw. `private_key_jwt` ([`jwt`]).
//! - [`discovery`]: RFC 9728 (Protected Resource) und RFC 8414/OpenID Connect Discovery.
//! - [`cache`]: Token-Cache je Profil mit gemeinsamem Abruf, Invalidierung nach `401`,
//!   begrenzter Registry und Abrufgrenze je Instanz.
//! - [`authorization_code`]: Authorization Code + PKCE je Nutzer, Refresh, Widerruf (RFC 7009)
//!   und Dynamic Client Registration (RFC 7591) für `oauth2-user` (AIGW-155).
//! - [`token`]: Token-Endpunkt aufrufen und Antworten auswerten (Fehler mit Ergebnisklasse).
//!
//! Alle Abrufe laufen über [`aigw_outbound::OutboundClient`] (SSRF-Schutz, keine
//! Weiterleitungen, Größen- und Zeitlimits). Tokens erscheinen nie in Logs oder `Debug`.

pub mod authorization_code;
pub mod cache;
pub mod client_credentials;
pub mod codec;
pub mod discovery;
pub mod entra;
mod entra_key;
pub mod jwt;
pub mod token;

pub use cache::{RefreshLimiter, TokenCell, TokenFetch, TokenLease, TokenRegistry};
pub use token::{FetchedToken, TokenError, TokenErrorDetail, TokenOutcome};
