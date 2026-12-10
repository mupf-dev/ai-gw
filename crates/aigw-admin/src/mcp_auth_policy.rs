// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Vertrauensanker der MCP-Upstream-Anmeldung, nur lesend (AIGW-160, Konzept 20 K8/E44):
//! `GET /admin/api/v1/mcp/auth-policy`.
//!
//! Liefert `mcp.auth.token_targets` (Scope-Präfix → Hosts), `mcp.auth.agent_blueprints` und
//! `mcp.auth.allow_dynamic_registration` dieser Instanz, damit das Profilformular die
//! tatsächlich erlaubten Werte zeigen und Scopes zur Auswahl anbieten kann. Geändert werden die
//! Werte nur per YAML/Umgebung – nie per Admin-API oder UI.
//!
//! Lesen darf, wer MCP-Server lesen darf (Leserecht auf den Katalog). Hostnamen, Scope-Präfixe
//! und App-IDs sind keine Geheimnisse.

use aigw_core::config::{McpAgentBlueprint, McpTokenTarget};
use aigw_core::resource::McpAgentMode;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;

use crate::AdminState;
use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{ApiResult, St, json_with};

/// Pfad des Endpunkts.
pub const AUTH_POLICY_PATH: &str = "/admin/api/v1/mcp/auth-policy";

/// Erlaubtes Token-Ziel (`mcp.auth.token_targets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpTokenTargetView {
    /// Präfix des Scopes, z. B. `https://graph.microsoft.com/`.
    pub scope_prefix: String,
    /// Erlaubte Hosts der MCP-Server-URL (`*.domain` = jede Subdomain).
    pub hosts: Vec<String>,
}

/// Freigegebener Agent Identity Blueprint (`mcp.auth.agent_blueprints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpAgentBlueprintView {
    /// App-ID des Blueprints.
    pub client_id: String,
    /// Erlaubte Modi; leer = beide.
    pub modes: Vec<McpAgentMode>,
    /// Obergrenze der Agent-Identitäten; leer = jede Agent-Identität des Blueprints.
    pub agents: Vec<String>,
}

/// Vertrauensanker der MCP-Upstream-Anmeldung (nur YAML/Umgebung).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpAuthPolicy {
    /// Erlaubte Token-Ziele der Gateway-Identität (`entra-obo`, `entra-managed-identity`,
    /// `oauth2-client-credentials` mit Entra, `entra-agent-id`).
    pub token_targets: Vec<McpTokenTargetView>,
    /// Freigegebene Agent Identity Blueprints (`entra-agent-id`; leer = Verfahren aus).
    pub agent_blueprints: Vec<McpAgentBlueprintView>,
    /// Dynamic Client Registration (`oauth2-user`, `client.registration: dcr`) erlaubt.
    pub allow_dynamic_registration: bool,
}

impl McpAuthPolicy {
    /// Ansicht der Werte aus `mcp.auth`.
    #[must_use]
    pub fn new(
        token_targets: &[McpTokenTarget],
        agent_blueprints: &[McpAgentBlueprint],
        allow_dynamic_registration: bool,
    ) -> Self {
        Self {
            token_targets: token_targets
                .iter()
                .map(|t| McpTokenTargetView {
                    scope_prefix: t.scope_prefix.clone(),
                    hosts: t.hosts.clone(),
                })
                .collect(),
            agent_blueprints: agent_blueprints
                .iter()
                .map(|b| McpAgentBlueprintView {
                    client_id: b.client_id.clone(),
                    modes: b.modes.clone(),
                    agents: b.agents.clone(),
                })
                .collect(),
            allow_dynamic_registration,
        }
    }
}

/// Vertrauensanker der MCP-Upstream-Anmeldung (Token-Ziele, Blueprints, DCR), nur lesend.
#[utoipa::path(
    get, path = "/admin/api/v1/mcp/auth-policy", tag = "mcp-servers",
    responses(
        (status = 200, description = "Werte aus YAML/Umgebung dieser Instanz", body = McpAuthPolicy),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Kein Leserecht auf MCP-Server", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn auth_policy(State(st): St, Extension(p): Extension<Principal>) -> ApiResult {
    p.require_on(Permission::Read, &Target::Catalog)?;
    let body = McpAuthPolicy::new(
        &st.mcp_token_targets,
        &st.mcp_agent_blueprints,
        st.mcp_allow_dcr,
    );
    Ok(json_with(StatusCode::OK, None, &body))
}

pub(crate) fn router() -> axum::Router<AdminState> {
    axum::Router::new().route(AUTH_POLICY_PATH, axum::routing::get(auth_policy))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    #[test]
    fn policy_from_state() {
        let p = McpAuthPolicy::new(
            &[McpTokenTarget {
                scope_prefix: "https://graph.microsoft.com/".into(),
                hosts: vec!["mcp.example.org".into()],
            }],
            &[McpAgentBlueprint {
                client_id: "bp".into(),
                modes: vec![McpAgentMode::Obo],
                agents: Vec::new(),
            }],
            true,
        );
        let v = serde_json::to_value(p).unwrap();
        assert_eq!(
            v,
            json!({
                "tokenTargets": [{"scopePrefix": "https://graph.microsoft.com/", "hosts": ["mcp.example.org"]}],
                "agentBlueprints": [{"clientId": "bp", "modes": ["obo"], "agents": []}],
                "allowDynamicRegistration": true,
            })
        );
    }
}
