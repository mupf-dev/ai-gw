// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! MCP-Gateway von SymphonAI (AIGW-41): Eigenentwicklung des Model Context Protocol
//! (JSON-RPC 2.0) für Server- und Client-Seite.
//!
//! - [`jsonrpc`]: Nachrichten, IDs, Fehlercodes.
//! - [`protocol`]: Versionen (Aushandlung), Header, Methoden.
//! - [`client`]: Client zu Upstream-MCP-Servern über Streamable HTTP, das ältere HTTP+SSE
//!   und – nur nach Freischaltung – stdio; Verbindungs-Pool mit Neuaufbau und Backoff,
//!   Zeitlimits, Abbruch (`notifications/cancelled`), Listen-Cache mit `list_changed`.
//! - [`grants`]: Auswertung der `McpGrant`-Freigaben eines API-Keys (bis auf Tool-Ebene).
//! - [`auth`]: Upstream-Anmeldung (AIGW-154): Auflösung der Bindungen und Profile, Header je
//!   Anfrage, Token-Cache, Erneuerung nach `401`; AIGW-156: `entra-obo` mit wirksamem Nutzer
//!   und Verbindungen je Nutzer.
//! - [`session`]: Client-Sessions (`Mcp-Session-Id`).
//! - [`gateway`]: Aggregation (`<server>__<tool>`), Rechteprüfung, Weiterleitung.
//! - [`builtin`]: eingebauter Server `aigw` (AIGW-133, Werkzeug `web_fetch`).
//!
//! Den HTTP-Endpunkt (`/mcp`, `/mcp/{server}`) stellt `aigw-proxy` bereit (Auth, Limits,
//! Request-Log). Konzept: `docs/konzept/15-mcp-gateway.md`.

pub mod auth;
pub mod builtin;
pub mod client;
pub mod gateway;
pub mod grants;
mod httpc;
pub mod jsonrpc;
pub mod protocol;
pub mod session;
pub mod user_tokens;

pub use auth::{AuthCaller, AuthChoice, AuthMetrics, AuthOrigin, DelegatedToken};
pub use builtin::{Builtins, CallCtx};
pub use client::{ClientError, ServerEvent, ServerStatus};
pub use gateway::{GatewayTask, McpGateway, ResolveError, ToolTarget, View};
pub use grants::{Access, Caller, GrantRole, ToolExplanation, role_of};
pub use httpc::HttpClient;
pub use jsonrpc::{Message, RequestId, RpcError};
pub use session::{Scope, Session, SessionLimits, SessionOwner, Sessions};
pub use user_tokens::{UserAccess, UserTokenError, UserTokenProvider, UserTokenRequest};
