// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Eingebauter MCP-Server `aigw` (AIGW-133): Werkzeuge, die das Gateway selbst ausführt.
//!
//! Der Server erscheint wie ein Upstream: Er ist eine Ressource `McpServer` mit
//! `transport: builtin` (Name `aigw`, URL `builtin:aigw`), wird über `McpGrant` freigegeben,
//! liegt im Namensraum (`aigw__web_fetch` am aggregierten Endpunkt, in Claude Code
//! `mcp__aigw__web_fetch`) und durchläuft Limits, Request-Log und Metriken wie jeder Server.
//! Welche Werkzeuge er anbietet, steht in der Startkonfiguration (`mcp.builtin.*`, `web_fetch`
//! standardmäßig aus); seit AIGW-144 (E31) kann ein globaler `admin` das über die Ressource
//! `GatewaySettings` zur Laufzeit ändern – private Ziele (`allow_private_targets`) bleiben der
//! Startkonfiguration vorbehalten.
//!
//! Werkzeuge: [`web_fetch`], [`approval_status`] (AIGW-140).

pub mod approval_status;
pub mod html;
pub mod web_fetch;

use aigw_core::config::{ApprovalStatusConfig, McpBuiltinConfig};
use serde_json::{Value, json};

use crate::client::{ClientError, ServerStatus};
use crate::jsonrpc::{INVALID_PARAMS, RpcError};
use crate::protocol::ListKind;

pub use web_fetch::WebFetch;

// ---------------------------------------------------------------------------------------------
// Einstufung (AIGW-130) – ANDOCKSTELLE
// ---------------------------------------------------------------------------------------------

/// **Andockstelle AIGW-130 (Einstufung):** Herkunft der Ergebnisse eingebauter Werkzeuge.
/// `web_fetch` liefert Inhalte aus fremden Quellen → `untrusted`. Beim Zusammenführen mit der
/// Einstufung am `McpServer` (Branch aigw-16a) diese Werte als feste Einstufung des Servers
/// `aigw` übernehmen (nicht per Admin-API überschreibbar).
pub const WEB_FETCH_SOURCE: &str = "untrusted";

/// **Andockstelle AIGW-130 (Einstufung):** Wirkung von `web_fetch` – Daten verlassen das Netz
/// (URL, Pfad und Query gehen an fremde Server) → `egress`.
pub const WEB_FETCH_EFFECT: &str = "egress";

/// Einstufung als `_meta` am Werkzeug bzw. Ergebnis (`aigw/source`, `aigw/effect`).
pub fn classification_meta() -> Value {
    json!({ "aigw/source": WEB_FETCH_SOURCE, "aigw/effect": WEB_FETCH_EFFECT })
}

/// Feste Einstufung eines eingebauten Werkzeugs (Quelle, Wirkung): `web_fetch` =
/// `untrusted`/`egress`, `approval_status` = `internal`/`read` (AIGW-140). Unbekannte Namen
/// erhalten die Einstufung von `web_fetch` (konservativ).
pub fn classification(tool: &str) -> (&'static str, &'static str) {
    match tool {
        approval_status::TOOL => (approval_status::SOURCE, approval_status::EFFECT),
        _ => (WEB_FETCH_SOURCE, WEB_FETCH_EFFECT),
    }
}

/// Kontext eines Aufrufs – **Andockstelle AIGW-131 (Laufzustand):** Der Proxy setzt hier den
/// Zustand des Laufs (Run-Token), sobald es ihn gibt. Bis dahin immer
/// `CallCtx::default()` (nicht `sensitive`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallCtx {
    /// Lauf ist als `sensitive` markiert: `web_fetch` erreicht nur Domains aus
    /// `mcp.builtin.web_fetch.allow_when_sensitive`.
    pub sensitive: bool,
}

/// Die eingebauten Werkzeuge gemäß Startkonfiguration.
#[derive(Debug, Clone, Default)]
pub struct Builtins {
    web_fetch: Option<WebFetch>,
    /// `approval_status` (AIGW-140), falls eingeschaltet.
    approval_status: Option<ApprovalStatusConfig>,
}

impl Builtins {
    /// Aus `mcp.builtin` (innerhalb einer Tokio-Laufzeit; Fehler → Startabbruch).
    pub fn new(cfg: &McpBuiltinConfig) -> Result<Self, String> {
        let web_fetch = if cfg.web_fetch.enabled {
            tracing::info!(
                allow = ?cfg.web_fetch.allow_domains,
                deny = ?cfg.web_fetch.deny_domains,
                "MCP: eingebautes Werkzeug aigw/web_fetch aktiv"
            );
            Some(WebFetch::new(&cfg.web_fetch)?)
        } else {
            None
        };
        let approval_status = cfg
            .approval_status
            .enabled
            .then(|| cfg.approval_status.clone());
        Ok(Self {
            web_fetch,
            approval_status,
        })
    }

    /// Einstellungen von `approval_status`, falls eingeschaltet (AIGW-140).
    pub fn approval_status(&self) -> Option<&ApprovalStatusConfig> {
        self.approval_status.as_ref()
    }

    /// `web_fetch`, falls eingeschaltet.
    pub fn web_fetch(&self) -> Option<&WebFetch> {
        self.web_fetch.as_ref()
    }

    /// Ist überhaupt ein Werkzeug eingeschaltet?
    pub fn any_enabled(&self) -> bool {
        self.web_fetch.is_some() || self.approval_status.is_some()
    }

    /// Liste für `tools/list` (andere Listen sind leer).
    pub fn list(&self, kind: ListKind) -> Vec<Value> {
        match kind {
            ListKind::Tools => self
                .web_fetch
                .iter()
                .map(WebFetch::descriptor)
                .chain(
                    self.approval_status
                        .iter()
                        .map(|c| approval_status::descriptor(c.max_wait_secs)),
                )
                .collect(),
            _ => Vec::new(),
        }
    }

    /// `tools/call` (Name beim Server, `params` mit `arguments`).
    pub async fn call(
        &self,
        tool: &str,
        params: &Value,
        ctx: &CallCtx,
    ) -> Result<Value, ClientError> {
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match (tool, &self.web_fetch) {
            (web_fetch::TOOL, Some(w)) => Ok(w.call(&args, ctx).await),
            // Lesen und Warten übernimmt der Proxy (Bindung, Datenbank); ohne Lauf-Kontrolle
            // (`runs.enabled: false`) gibt es keine Anträge.
            (approval_status::TOOL, _) if self.approval_status.is_some() => {
                Ok(approval_status::tool_error(
                    "approval_unavailable",
                    "Freigaben sind auf diesem Gateway nicht aktiv (runs.enabled).",
                ))
            }
            _ => Err(ClientError::Rpc(RpcError::gateway(
                INVALID_PARAMS,
                404,
                "tool_not_found",
                format!("Unbekanntes Tool {tool:?} des eingebauten Servers"),
            ))),
        }
    }

    /// Zustand für `/mcp-servers:status`.
    pub fn status(&self) -> ServerStatus {
        ServerStatus {
            server: aigw_core::mcp::BUILTIN_SERVER.to_owned(),
            up: self.any_enabled(),
            error: (!self.any_enabled())
                .then(|| "keine eingebauten Werkzeuge eingeschaltet (mcp.builtin.*)".to_owned()),
            failures: 0,
        }
    }
}
