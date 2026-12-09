// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! MCP-Gateway (AIGW-41): Upstream-MCP-Server und Freigaben.
//!
//! - `/admin/api/v1/mcp-servers` – Katalog (lesen: jede wirksame Rolle, schreiben: globaler
//!   `admin`). Prüfung wie in GitOps über [`aigw_core::mcp::validate_server`]: URL gegen die
//!   SSRF-Regeln ([`aigw_core::upstream`]), Name ohne `__`, Einstellungen; Zugangsdaten bzw.
//!   Secret müssen existieren und das Token-Feld enthalten (`422` mit `issues`, AIGW-90).
//! - `/admin/api/v1/mcp-grants` – Freigaben auf allen Ebenen (E37, Rechte nach
//!   `docs/konzept/20-mcp-upstream-anmeldung.md` §4): `global` (lesen jede wirksame Rolle,
//!   schreiben globaler `admin`), `organization` (`allow`: `admin` der Organisation und
//!   `org-admin`; `limit`: nur globaler `admin`), `team` (`org-admin`, `admin` der
//!   Organisation; `team-admin` nicht) und `api-key` (wie der Key: im Team auch `team-admin`,
//!   Keys ohne Team in ihrer Organisation). Freigaben, die vollständig außerhalb einer
//!   Obergrenze liegen, werden gespeichert und in `warnings` gemeldet.
//! - `/admin/api/v1/mcp-servers/{name}/effective?apiKey=` – „Wirksam für …“: anwendbare
//!   Freigaben mit ihrer Rolle (erteilt/begrenzt/schränkt ein), die Entscheidung je Tool und
//!   die gewählte Upstream-Anmeldung (Bindung → Profil → Verfahren, AIGW-154).
//! - `/admin/api/v1/mcp-credential-bindings` – Anmelde-Bindungen (AIGW-154, Konzept 20 §4/§8):
//!   Ebene `organization` (`admin` der Organisation, `org-admin`), `team` (auch `team-admin`)
//!   bzw. `api-key` (wie der Key); nur Profile, deren `assignableTo` das Ziel umfasst. Eine
//!   eigene Anmeldung (`auth`) schreibt nur der globale `admin`. Je (Server, Ebene, Ziel) eine
//!   Bindung (`409`).
//! - Anmeldeprofile am Server (`spec.auth`, `spec.authProfiles`): Secret und Feld müssen
//!   existieren, Verfahren mit der Gateway-Identität brauchen `mcp.auth.token_targets` (`422`);
//!   ein Profil, auf das Bindungen zeigen, lässt sich nicht entfernen (`409`).

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use std::collections::HashMap;

use aigw_core::mcp::ToolPattern;
use aigw_core::resource::{
    Id, McpCredentialBindingSpec, McpGrantMode, McpGrantSpec, McpServerSpec, McpTransport, Object,
    ObjectMeta, OrganizationSpec, ResourceKind, Scope, ScopeLevel, TeamSpec, UserSpec,
};
use aigw_store::{ListFilter, StoreError};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::AdminState;
use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{
    AdminResource, ApiResult, BASE, ListArgs, St, check_if_match, create_impl, created_at,
    delete_impl, etag_of, get_impl, json_with, list_impl, list_query, page_parts, plain_resource,
    put_impl, read_scope, same_name,
};

// ---------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------

/// Filter für MCP-Server.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpServerQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Teilstring im Namen oder in der URL.
    pub q: Option<String>,
    /// Label-Selektor `k=v,k2`.
    pub label: Option<String>,
    /// Nur dieser Transport.
    pub transport: Option<McpTransport>,
    /// Nur Server mit diesen Zugangsdaten (Name).
    pub credential: Option<String>,
    /// Nur aktive (`true`) bzw. deaktivierte (`false`).
    pub enabled: Option<bool>,
}

plain_resource!(
    spec = McpServerSpec,
    res = McpServer,
    input = McpServerInput,
    list = McpServerList,
    query = McpServerQuery,
    tag = "mcp-servers",
    path = "/admin/api/v1/mcp-servers",
    item_path = "/admin/api/v1/mcp-servers/{name}",
    what = "MCP-Server",
    handlers = [
        list_mcp_servers,
        create_mcp_server,
        get_mcp_server,
        put_mcp_server,
        delete_mcp_server
    ]
);

impl AdminResource for McpServerSpec {
    type Res = McpServer;
    type Query = McpServerQuery;
    const COLLECTION: &'static str = "mcp-servers";

    fn target(_name: &str, _spec: &Self) -> Target {
        Target::Catalog
    }

    fn list_args(q: &Self::Query) -> ListArgs<'_> {
        ListArgs {
            limit: q.limit,
            cursor: q.cursor.as_deref(),
            q: q.q.as_deref(), // auch die URL (Suchspalte im Store)
            label: q.label.as_deref(),
        }
    }

    fn list_filters(q: &Self::Query) -> Result<Vec<ListFilter>, Problem> {
        let mut f = Vec::new();
        if let Some(t) = q.transport {
            match serde_json::to_value(t) {
                Ok(serde_json::Value::String(s)) => f.push(ListFilter::Transport(s)),
                _ => return Err(Problem::bad_request("transport: unbekannter Wert")),
            }
        }
        f.extend(
            q.credential
                .iter()
                .map(|c| ListFilter::Credential(c.clone())),
        );
        f.extend(q.enabled.map(ListFilter::Enabled));
        Ok(f)
    }

    async fn check(
        st: &AdminState,
        name: &str,
        spec: &Self,
        current: Option<&Object<Self>>,
    ) -> Result<(), Problem> {
        aigw_core::mcp::validate_server(&st.upstreams, name, spec).map_err(Problem::invalid)?;
        check_server_auth(st, name, spec, current).await?;
        // AIGW-90: Verweis muss existieren und das Token-Feld liefern → sonst 422 mit `issues`.
        let invalid = |message: String| {
            Problem::invalid(message.clone()).with_issues(vec![aigw_store::gitops::Issue {
                document: None,
                kind: Some(ResourceKind::McpServer),
                name: Some(name.to_owned()),
                message,
                line: None,
                column: None,
            }])
        };
        let missing = |e: StoreError, what: String| match e {
            StoreError::NotFound { .. } => invalid(format!("{what} existiert nicht")),
            other => other.into(),
        };
        let fields = if let Some(cred) = &spec.credential {
            st.store
                .get_credential(cred)
                .await
                .map_err(|e| missing(e, format!("spec.credential: Zugangsdaten {cred:?}")))?
                .spec
                .fields
        } else if let Some(secret) = &spec.secret {
            st.store
                .get_secret(secret)
                .await
                .map_err(|e| missing(e, format!("spec.secret: Secret {secret:?}")))?
                .spec
                .fields
        } else {
            return Ok(());
        };
        aigw_core::mcp::check_reference_fields(spec, fields.iter().map(String::as_str))
            .map_err(invalid)
    }
}

/// Anmeldeprofile eines Servers (AIGW-154): Secret-Felder, Token-Ziele, entfernte Profile.
async fn check_server_auth(
    st: &AdminState,
    name: &str,
    spec: &McpServerSpec,
    current: Option<&Object<McpServerSpec>>,
) -> Result<(), Problem> {
    let invalid = |message: String| {
        Problem::invalid(message.clone()).with_issues(vec![aigw_store::gitops::Issue {
            document: None,
            kind: Some(ResourceKind::McpServer),
            name: Some(name.to_owned()),
            message,
            line: None,
            column: None,
        }])
    };
    aigw_core::mcp_auth::check_server_token_targets(&st.mcp_token_targets, spec)
        .map_err(invalid)?;
    aigw_core::mcp_auth::check_server_registration(st.mcp_allow_dcr, spec).map_err(invalid)?;
    // AIGW-157 (E44): Blueprint-Credential nur per YAML-Opt-in.
    aigw_core::mcp_auth::check_server_agent_blueprints(&st.mcp_agent_blueprints, spec)
        .map_err(invalid)?;
    if spec.auth.is_some() || !spec.auth_profiles.is_empty() {
        let secrets: HashMap<String, Vec<String>> = st
            .store
            .list_secrets()
            .await?
            .into_iter()
            .map(|s| (s.metadata.name, s.spec.fields))
            .collect();
        let fields = |n: &str| secrets.get(n).cloned();
        aigw_core::mcp_auth::check_server_secret_fields(spec, &fields).map_err(invalid)?;
    }
    // Entfernte Profile, auf die Bindungen zeigen → 409 mit Liste (§8.1).
    if current.is_some() {
        let in_use: Vec<String> = st
            .store
            .list::<McpCredentialBindingSpec>()
            .await?
            .into_iter()
            .filter(|b| b.spec.server == name)
            .filter_map(|b| {
                let p = b.spec.profile.as_deref()?;
                spec.profile(p)
                    .is_none()
                    .then(|| format!("{} (Profil {p:?})", b.metadata.name))
            })
            .collect();
        if !in_use.is_empty() {
            return Err(Problem::conflict(format!(
                "Profile werden noch von Bindungen verwendet: {}",
                in_use.join(", ")
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Freigaben
// ---------------------------------------------------------------------------------------------

/// MCP-Freigabe (gelesen).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpGrant {
    /// ID (UUIDv7).
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Metadaten.
    pub metadata: ObjectMeta,
    /// Spezifikation.
    pub spec: McpGrantSpec,
    /// Hinweise beim Schreiben (z. B. Freigabe liegt vollständig außerhalb einer Obergrenze,
    /// E37); nur in der Antwort auf `POST`/`PUT`, nicht Teil des ETags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl From<Object<McpGrantSpec>> for McpGrant {
    fn from(o: Object<McpGrantSpec>) -> Self {
        Self {
            id: o.id,
            metadata: o.metadata,
            spec: o.spec,
            warnings: Vec::new(),
        }
    }
}

/// MCP-Freigabe (Eingabe für Anlegen und Ersetzen).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpGrantInput {
    /// Metadaten (`name`, `labels`; vom Server gepflegte Felder werden ignoriert).
    pub metadata: ObjectMeta,
    /// Spezifikation.
    pub spec: McpGrantSpec,
}

/// Seite einer Liste: MCP-Freigaben.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpGrantList {
    /// Einträge (nach Name sortiert).
    pub items: Vec<McpGrant>,
    /// Cursor der nächsten Seite (`?cursor=`), fehlt auf der letzten Seite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Filter für MCP-Freigaben.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpGrantQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Teilstring im Namen.
    pub q: Option<String>,
    /// Label-Selektor `k=v,k2`.
    pub label: Option<String>,
    /// Nur Freigaben für diesen Server.
    pub server: Option<String>,
    /// Nur Freigaben dieser Ebene (`global`, `organization`, `team`, `api-key`).
    pub level: Option<String>,
    /// Nur Freigaben für diese Organisation (Ebene `organization`).
    pub organization: Option<String>,
    /// Nur Freigaben für dieses Team.
    pub team: Option<String>,
    /// Nur Freigaben für diesen API-Key.
    pub api_key: Option<String>,
    /// Nur Freigaben für diese Agent-Identität (`<aussteller>/<kennung>`, AIGW-157).
    pub agent: Option<String>,
    /// Nur Freigaben mit diesem Modus (`allow`, `limit`).
    pub mode: Option<McpGrantMode>,
}

/// Organisationen, Team → Organisation und API-Key → Team (für die Rollenprüfung).
struct Scopes {
    organizations: std::collections::HashSet<String>,
    team_orgs: HashMap<String, String>,
    /// API-Key → (Team, Organisation).
    key_teams: HashMap<String, (Option<String>, String)>,
    /// Workload-/Agent-Identität (`<aussteller>/<kennung>`) → API-Key (AIGW-157).
    agent_keys: HashMap<String, String>,
}

impl Scopes {
    async fn load(st: &AdminState) -> Result<Self, Problem> {
        let organizations = st
            .store
            .list::<OrganizationSpec>()
            .await?
            .into_iter()
            .map(|o| o.metadata.name)
            .collect();
        let team_orgs = st
            .store
            .list::<TeamSpec>()
            .await?
            .into_iter()
            .map(|t| (t.metadata.name, t.spec.organization))
            .collect();
        let keys = st.store.list_api_keys().await?;
        let agent_keys = keys
            .iter()
            .flat_map(|k| {
                k.spec
                    .workload_identities
                    .iter()
                    .map(|w| (w.key().target(), k.metadata.name.clone()))
            })
            .collect();
        let key_teams = keys
            .into_iter()
            .map(|k| (k.metadata.name, (k.spec.team, k.spec.organization)))
            .collect();
        Ok(Self {
            organizations,
            team_orgs,
            key_teams,
            agent_keys,
        })
    }

    /// Ebene `agent` (AIGW-157, §4): Rechte wie der Key, an dem die Identität hängt; nicht
    /// zugeordnet → `422`.
    fn agent_target(&self, target: &str) -> Result<Target, Problem> {
        aigw_core::workload::WorkloadKey::parse_target(target)
            .map_err(|m| Problem::invalid(format!("subject.target: {m}")))?;
        match self.agent_keys.get(target) {
            Some(k) => self.key_target(k),
            None => Err(Problem::invalid(format!(
                "subject.target: Agent-Identität {target:?} ist keinem API-Key zugeordnet \
                 (ApiKey.spec.workloadIdentities)"
            ))),
        }
    }

    /// Geltungsbereich eines API-Keys; unbekannter Key → `422`.
    fn key_target(&self, name: &str) -> Result<Target, Problem> {
        match self.key_teams.get(name) {
            Some((Some(team), _)) => Ok(Target::in_team(
                self.team_orgs.get(team).cloned().unwrap_or_default(),
                team.clone(),
            )),
            // F193: Keys ohne Team liegen direkt in ihrer Organisation.
            Some((None, org)) => Ok(Target::InOrganization(org.clone())),
            None => Err(Problem::invalid(format!(
                "subject.target: unbekannter API-Key {name:?}"
            ))),
        }
    }

    /// Bereich zum **Lesen** einer Freigabe; unbekanntes Ziel → `422`.
    fn read_target(&self, spec: &McpGrantSpec) -> Result<Target, Problem> {
        self.target(spec, Permission::Read)
    }

    /// Bereich zum **Schreiben** einer Freigabe (§4); unbekanntes Ziel → `422`.
    fn write_target(&self, spec: &McpGrantSpec) -> Result<Target, Problem> {
        self.target(spec, Permission::Write)
    }

    fn target(&self, spec: &McpGrantSpec, perm: Permission) -> Result<Target, Problem> {
        let name = spec.subject.target.clone().unwrap_or_default();
        match spec.subject.level {
            // Lesen: jede wirksame Rolle; schreiben: globaler `admin` (Katalog-Regel).
            ScopeLevel::Global => Ok(Target::Catalog),
            ScopeLevel::Organization => {
                if !self.organizations.contains(&name) {
                    return Err(Problem::invalid(format!(
                        "subject.target: unbekannte Organisation {name:?}"
                    )));
                }
                Ok(match (perm, spec.mode) {
                    (Permission::Write, McpGrantMode::Allow) => Target::InOrganization(name),
                    // Org-Grenzen setzt nur der globale `admin` (E37).
                    (Permission::Write, McpGrantMode::Limit) => Target::Global,
                    _ => Target::Organization(name),
                })
            }
            ScopeLevel::Team => match self.team_orgs.get(&name) {
                Some(org) => Ok(Target::team(org.clone(), name)),
                None => Err(Problem::invalid(format!(
                    "subject.target: unbekanntes Team {name:?}"
                ))),
            },
            ScopeLevel::ApiKey => self.key_target(&name),
            ScopeLevel::Agent => self.agent_target(&name),
            ScopeLevel::ModelGroup => Err(Problem::invalid(
                "subject.level: nur `global`, `organization`, `team`, `api-key` oder `agent` \
                 erlaubt",
            )),
        }
    }

    /// Obergrenzen-Ebenen oberhalb der Freigabe (eigene Ebene eingeschlossen):
    /// `(Ebene, Ziel)`.
    fn ceilings(&self, spec: &McpGrantSpec) -> Vec<(ScopeLevel, Option<String>)> {
        let target = spec.subject.target.clone();
        let mut out = vec![(ScopeLevel::Global, None)];
        let (org, team) = match spec.subject.level {
            ScopeLevel::Global | ScopeLevel::ModelGroup => (None, None),
            ScopeLevel::Organization => (target, None),
            ScopeLevel::Team => (
                target.as_ref().and_then(|t| self.team_orgs.get(t)).cloned(),
                target,
            ),
            ScopeLevel::ApiKey => match target.as_ref().and_then(|k| self.key_teams.get(k)) {
                Some((team, org)) => (Some(org.clone()), team.clone()),
                None => (None, None),
            },
            ScopeLevel::Agent => match target
                .as_ref()
                .and_then(|a| self.agent_keys.get(a))
                .and_then(|k| self.key_teams.get(k))
            {
                Some((team, org)) => (Some(org.clone()), team.clone()),
                None => (None, None),
            },
        };
        if let Some(o) = org {
            out.push((ScopeLevel::Organization, Some(o)));
        }
        if let Some(t) = team {
            out.push((ScopeLevel::Team, Some(t)));
        }
        out
    }
}

/// Grob-Prüfung auf Überschneidung zweier Muster: Ein Muster passt auf den Text des anderen.
/// Liefert im Zweifel `true` (Warnungen sollen nicht fälschlich erscheinen).
fn overlaps(a: &str, b: &str) -> bool {
    match (ToolPattern::parse(a), ToolPattern::parse(b)) {
        (Ok(pa), Ok(pb)) => pa.matches(b) || pb.matches(a),
        _ => true,
    }
}

/// Positive Muster einer Werkzeugliste (`None` = alle).
fn positive(tools: &[String]) -> Option<Vec<&str>> {
    let p: Vec<&str> = tools
        .iter()
        .map(String::as_str)
        .filter(|t| !t.starts_with('!'))
        .collect();
    (!p.is_empty()).then_some(p)
}

/// Warnungen: Die Freigabe liegt vollständig außerhalb einer Obergrenze (E37/§4). Gespeichert
/// wird trotzdem – ein Senken der Grenze soll keine Kaskade erzwingen.
async fn ceiling_warnings(
    st: &AdminState,
    scopes: &Scopes,
    name: &str,
    spec: &McpGrantSpec,
) -> Result<Vec<String>, Problem> {
    if spec.mode == McpGrantMode::Limit {
        return Ok(Vec::new());
    }
    let grants: Vec<_> = st
        .store
        .list::<McpGrantSpec>()
        .await?
        .into_iter()
        .filter(|g| g.spec.server == spec.server && g.spec.mode == McpGrantMode::Limit)
        .collect();
    let mut out = Vec::new();
    for (level, target) in scopes.ceilings(spec) {
        let limits: Vec<_> = grants
            .iter()
            .filter(|g| {
                g.metadata.name != name
                    && g.spec.subject.level == level
                    && g.spec.subject.target == target
            })
            .collect();
        if limits.is_empty() {
            continue;
        }
        let label = match &target {
            Some(t) => format!("{}:{t}", level.as_str()),
            None => level.as_str().to_owned(),
        };
        let names: Vec<&str> = limits.iter().map(|g| g.metadata.name.as_str()).collect();
        let blocked = limits.iter().any(|g| {
            g.spec.tools.iter().any(|t| {
                t.strip_prefix('!')
                    .is_some_and(|b| b.chars().all(|c| c == '*'))
            })
        });
        let inside = !blocked
            && limits
                .iter()
                .any(|g| match (positive(&g.spec.tools), positive(&spec.tools)) {
                    (None, _) | (_, None) => true,
                    (Some(l), Some(mine)) => mine.iter().any(|m| l.iter().any(|x| overlaps(m, x))),
                });
        if !inside {
            out.push(format!(
                "Freigabe liegt vollständig außerhalb der Obergrenze {label} ({}) und wirkt dort nicht",
                names.join(", ")
            ));
        }
    }
    Ok(out)
}

fn grant_etag(g: &McpGrant) -> String {
    etag_of(g)
}

async fn check_grant(st: &AdminState, spec: &McpGrantSpec) -> Result<(), Problem> {
    aigw_core::mcp::validate_grant(spec).map_err(Problem::invalid)?;
    // Unbekannter Server → 422.
    st.store
        .get::<McpServerSpec>(&spec.server)
        .await
        .map_err(|e| match e {
            StoreError::NotFound { kind, name } => StoreError::InvalidReference { kind, name },
            other => other,
        })?;
    Ok(())
}

/// Listet MCP-Freigaben (nur im lesbaren Geltungsbereich).
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-grants", tag = "mcp-grants", params(McpGrantQuery),
    responses(
        (status = 200, description = "Seite", body = McpGrantList),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn list_mcp_grants(
    State(st): St,
    Extension(p): Extension<Principal>,
    q: Result<Query<McpGrantQuery>, QueryRejection>,
) -> ApiResult {
    let Query(q) = q?;
    // Filter und Geltungsbereich (Team bzw. Team des Keys) laufen in SQL (F42).
    let mut filters = Vec::new();
    filters.extend(q.server.iter().map(|s| ListFilter::Server(s.clone())));
    if let Some(l) = &q.level {
        if !matches!(
            ScopeLevel::parse(l),
            Some(
                ScopeLevel::Global
                    | ScopeLevel::Organization
                    | ScopeLevel::Team
                    | ScopeLevel::ApiKey
                    | ScopeLevel::Agent
            )
        ) {
            return Err(Problem::bad_request(
                "level: `global`, `organization`, `team`, `api-key` oder `agent`",
            ));
        }
        filters.push(ListFilter::Level(l.clone()));
    }
    filters.extend(
        q.organization
            .iter()
            .map(|o| ListFilter::Subject(ScopeLevel::Organization, o.clone())),
    );
    filters.extend(q.mode.map(|m| ListFilter::Mode(m.as_str().to_owned())));
    filters.extend(
        q.team
            .iter()
            .map(|t| ListFilter::Subject(ScopeLevel::Team, t.clone())),
    );
    filters.extend(
        q.api_key
            .iter()
            .map(|k| ListFilter::Subject(ScopeLevel::ApiKey, k.clone())),
    );
    filters.extend(
        q.agent
            .iter()
            .map(|a| ListFilter::Subject(ScopeLevel::Agent, a.clone())),
    );
    let args = ListArgs {
        limit: q.limit,
        cursor: q.cursor.as_deref(),
        q: q.q.as_deref(),
        label: q.label.as_deref(),
    };
    let lq = list_query(&args, filters, read_scope(&p))?;
    let (items, next_cursor) =
        page_parts::<_, McpGrant>(st.store.list_page::<McpGrantSpec>(&lq).await?);
    Ok(json_with(
        StatusCode::OK,
        None,
        &McpGrantList { items, next_cursor },
    ))
}

/// Legt eine MCP-Freigabe an.
#[utoipa::path(
    post, path = "/admin/api/v1/mcp-grants", tag = "mcp-grants", request_body = McpGrantInput,
    responses(
        (status = 201, description = "Angelegt", body = McpGrant,
            headers(("ETag" = String, description = "Version"), ("Location" = String, description = "Pfad"))),
        (status = 400, description = "Ungültige Anfrage", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name bereits vergeben", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Ungültige Eingabe oder Verweis", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn create_mcp_grant(
    State(st): St,
    Extension(p): Extension<Principal>,
    body: Result<Json<McpGrantInput>, JsonRejection>,
) -> ApiResult {
    let Json(input) = body?;
    aigw_core::mcp::validate_grant(&input.spec).map_err(Problem::invalid)?;
    let scopes = Scopes::load(&st).await?;
    p.require_on(Permission::Write, &scopes.write_target(&input.spec)?)?;
    let _guard = st.write_lock.lock().await;
    check_grant(&st, &input.spec).await?;
    let warnings = ceiling_warnings(&st, &scopes, &input.metadata.name, &input.spec).await?;
    let obj = st
        .store
        .create(p.actor(), input.metadata, input.spec)
        .await?;
    let mut g = McpGrant::from(obj);
    let tag = grant_etag(&g);
    g.warnings = warnings;
    let location = format!("{BASE}/mcp-grants/{}", g.metadata.name);
    Ok(created_at(
        json_with(StatusCode::CREATED, Some(tag), &g),
        &location,
    ))
}

/// Liest eine MCP-Freigabe.
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-grants/{name}", tag = "mcp-grants",
    params(("name" = String, Path, description = "Name")),
    responses(
        (status = 200, description = "Gefunden", body = McpGrant,
            headers(("ETag" = String, description = "Version für If-Match"))),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn get_mcp_grant(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> ApiResult {
    let g = McpGrant::from(st.store.get::<McpGrantSpec>(&name).await?);
    let target = Scopes::load(&st).await?.read_target(&g.spec)?;
    p.require_on(Permission::Read, &target)?;
    Ok(json_with(StatusCode::OK, Some(grant_etag(&g)), &g))
}

/// Ersetzt Labels und Spezifikation einer MCP-Freigabe.
#[utoipa::path(
    put, path = "/admin/api/v1/mcp-grants/{name}", tag = "mcp-grants", request_body = McpGrantInput,
    params(
        ("name" = String, Path, description = "Name"),
        ("If-Match" = String, Header, description = "ETag aus dem letzten Lesen oder `*` (Pflicht, F38; fehlt er: 428)"),
    ),
    responses(
        (status = 200, description = "Geändert", body = McpGrant,
            headers(("ETag" = String, description = "Neue Version"))),
        (status = 400, description = "Ungültige Anfrage", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "ETag passt nicht", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "If-Match fehlt (F38)", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Ungültige Eingabe oder Verweis", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn put_mcp_grant(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Result<Json<McpGrantInput>, JsonRejection>,
) -> ApiResult {
    let Json(input) = body?;
    let meta = same_name(&name, input.metadata)?;
    aigw_core::mcp::validate_grant(&input.spec).map_err(Problem::invalid)?;
    let scopes = Scopes::load(&st).await?;
    // Neuer und bisheriger Geltungsbereich (Freigabe nicht in fremde Teams verschieben, eine
    // Grenze nicht durch Umstellen auf `allow` entfernen).
    p.require_on(Permission::Write, &scopes.write_target(&input.spec)?)?;
    let _guard = st.write_lock.lock().await;
    let current = McpGrant::from(st.store.get::<McpGrantSpec>(&name).await?);
    p.require_on(
        Permission::Write,
        &scopes.write_target(&current.spec).unwrap_or(Target::Global),
    )?;
    let expect = check_if_match(&headers, &grant_etag(&current), current.metadata.updated_at)?;
    check_grant(&st, &input.spec).await?;
    let warnings = ceiling_warnings(&st, &scopes, &name, &input.spec).await?;
    let mut g = McpGrant::from(
        st.store
            .update_with(
                p.actor(),
                meta,
                input.spec,
                &aigw_store::WriteExtras::default().expecting(expect),
            )
            .await?,
    );
    let tag = grant_etag(&g);
    g.warnings = warnings;
    Ok(json_with(StatusCode::OK, Some(tag), &g))
}

/// Löscht eine MCP-Freigabe.
#[utoipa::path(
    delete, path = "/admin/api/v1/mcp-grants/{name}", tag = "mcp-grants",
    params(
        ("name" = String, Path, description = "Name"),
        ("If-Match" = String, Header, description = "ETag aus dem letzten Lesen oder `*` (Pflicht, F38; fehlt er: 428)"),
    ),
    responses(
        (status = 204, description = "Gelöscht"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "ETag passt nicht", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "If-Match fehlt (F38)", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn delete_mcp_grant(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let _guard = st.write_lock.lock().await;
    let current = McpGrant::from(st.store.get::<McpGrantSpec>(&name).await?);
    // Verwaiste Freigaben (Team/Key gelöscht) darf ein globaler Admin entfernen.
    let target = Scopes::load(&st)
        .await?
        .write_target(&current.spec)
        .unwrap_or(Target::Global);
    p.require_on(Permission::Write, &target)?;
    let expect = check_if_match(&headers, &grant_etag(&current), current.metadata.updated_at)?;
    st.store
        .delete_expect(
            p.actor(),
            aigw_core::resource::ResourceKind::McpGrant,
            &name,
            expect,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------------
// „Wirksam für …“ (Konzept 20 §13, Stufe 1: nur Tools)
// ---------------------------------------------------------------------------------------------

/// Höchstzahl der in einer Anfrage geprüften Tools.
const MAX_EFFECTIVE_TOOLS: usize = 100;

/// Parameter für „Wirksam für …“.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpEffectiveQuery {
    /// API-Key, für den ausgewertet wird.
    pub api_key: String,
    /// Zu prüfende Tool-Namen (beim Upstream), kommagetrennt (höchstens 100).
    pub tools: Option<String>,
    /// Wirksamer Nutzer (AIGW-156): Aufruf im Auftrag dieses Nutzers mit delegiertem
    /// Entra-Token (nutzergebundene Verfahren wie `entra-obo`).
    pub user: Option<String>,
    /// Agent-Identität (`<aussteller>/<kennung>` aus `workloadIdentities` des Keys, AIGW-157):
    /// Aufruf mit dem Token dieses Agenten (Freigaben und Bindungen der Ebene `agent`,
    /// `entra-agent-id`).
    pub agent: Option<String>,
}

/// Rolle einer anwendbaren Freigabe in der Auswertung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpGrantRole {
    /// Erteilt (`allow` auf `global`/`organization`/`team`, bei Keys ohne Team auch `api-key`).
    Grant,
    /// Begrenzt (`limit`).
    Limit,
    /// Schränkt ein (Key-Freigabe bei Keys mit Team).
    Restrict,
}

impl From<aigw_mcp::GrantRole> for McpGrantRole {
    fn from(r: aigw_mcp::GrantRole) -> Self {
        match r {
            aigw_mcp::GrantRole::Grant => Self::Grant,
            aigw_mcp::GrantRole::Limit => Self::Limit,
            aigw_mcp::GrantRole::Restrict => Self::Restrict,
        }
    }
}

/// Eine anwendbare Freigabe mit ihrer Herkunft.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpEffectiveGrant {
    /// Name der Freigabe.
    pub name: String,
    /// Ebene und Ziel.
    pub subject: aigw_core::resource::Scope,
    /// Modus.
    pub mode: McpGrantMode,
    /// Rolle in der Auswertung.
    pub role: McpGrantRole,
    /// Tool-Muster der Freigabe (leer = alle).
    pub tools: Vec<String>,
    /// Verlangt eine Laufkennung.
    pub require_run: bool,
}

/// Entscheidung für ein Tool mit Begründung (Namen der Freigaben).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpEffectiveTool {
    /// Tool-Name beim Upstream.
    pub name: String,
    /// Erlaubt?
    pub allowed: bool,
    /// Erteilende Freigaben, die das Tool umfassen.
    pub granted_by: Vec<String>,
    /// Obergrenzen, die das Tool umfassen.
    pub limited_by: Vec<String>,
    /// Key-Freigaben (Einschränkung), die das Tool umfassen.
    pub restricted_by: Vec<String>,
    /// Freigaben, deren Ausschluss (`!muster`) das Tool trifft.
    pub excluded_by: Vec<String>,
    /// Ebenen mit Grenze bzw. Einschränkung, die das Tool nicht umfassen
    /// (`limit:organization`, `restrict:api-key`).
    pub outside: Vec<String>,
}

/// „Wirksam für …“: Freigaben eines Servers für einen API-Key.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpEffective {
    /// Server.
    pub server: String,
    /// API-Key.
    pub api_key: String,
    /// Organisation des Keys.
    pub organization: String,
    /// Team des Keys (falls vorhanden).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    /// Ausgewertete Agent-Identität (`?agent=`, AIGW-157).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Server für den Key freigegeben (Erteilung vorhanden, keine Grenze sperrt ihn).
    pub server_allowed: bool,
    /// Tool-Aufrufe nur mit Laufkennung.
    pub require_run: bool,
    /// Anwendbare Freigaben, geordnet global → Organisation → Team → Key → Agent, je Ebene nach
    /// Name.
    pub grants: Vec<McpEffectiveGrant>,
    /// Entscheidung je angefragtem Tool (`?tools=`).
    pub tools: Vec<McpEffectiveTool>,
    /// Upstream-Anmeldung für diesen Key (AIGW-154).
    pub auth: McpEffectiveAuth,
}

/// Herkunft der gewählten Anmeldung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpAuthOrigin {
    /// Bindung (Key, Team oder Organisation).
    Binding,
    /// Standardprofil des Servers (`spec.auth`).
    ServerDefault,
    /// Altweg `spec.credential`/`spec.secret` (als `static`).
    Legacy,
    /// Ohne Anmeldung.
    None,
}

/// Anwendbare Bindung in der Reihenfolge der Auflösung (agent > api-key > team > organization).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpEffectiveBinding {
    /// Name der Bindung.
    pub name: String,
    /// Ebene und Ziel.
    pub subject: Scope,
    /// Profil (fehlt bei eigener Anmeldung).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Verfahren (`static`, `oauth2-client-credentials`, `entra-managed-identity`).
    pub method: String,
    /// Gewählt (die erste anwendbare Bindung gewinnt).
    pub chosen: bool,
}

/// „Wirksam für …“: Anmeldung beim Upstream.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpEffectiveAuth {
    /// Herkunft.
    pub origin: McpAuthOrigin,
    /// Gewählte Bindung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    /// Profil (`default` = `spec.auth`; fehlt bei eigener Anmeldung, Altweg, ohne Anmeldung).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Verfahren (`none` ohne Anmeldung).
    pub method: String,
    /// Upstream-Identität (Verbindung je Server und Profil).
    pub identity: String,
    /// Konfigurationsfehler (z. B. Profil fehlt) bzw. nutzergebundener Fehler – Aufrufe werden
    /// abgelehnt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Code des Fehlers (`auth_misconfigured`, `obo_token_required` …; AIGW-156).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Nutzergebundenes Verfahren: Upstream-Identität je Nutzer (AIGW-156, §10).
    pub user_bound: bool,
    /// Ausgewerteter Nutzer (`?user=`, nur bei nutzergebundenen Verfahren).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Zustand der Verbindung des Nutzers (`oauth2-user`/`user-token`, AIGW-155):
    /// `connected`, `expired`, `revoked`, `needs-consent` bzw. `not-connected` – ohne Token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<crate::mcp_connections::McpUserConnectionState>,
    /// Profil des `entra-obo`, von dem auf `oauth2-user` zurückgefallen wird (AIGW-155).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_from: Option<String>,
    /// Anwendbare Bindungen (agent > api-key > team > organization).
    pub bindings: Vec<McpEffectiveBinding>,
    /// Agent-Identität, als die das Gateway beim Upstream handelt (`entra-agent-id`, App-ID;
    /// AIGW-157).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acting_agent: Option<String>,
}

/// Anmeldung für einen Aufrufer erklären (gleiche Auflösung wie die Datenebene).
fn effective_auth(
    server: Object<McpServerSpec>,
    bindings: Vec<Object<McpCredentialBindingSpec>>,
    caller: &aigw_mcp::AuthCaller,
) -> McpEffectiveAuth {
    use std::sync::Arc;
    let ctx = aigw_core::snapshot::McpServerCtx {
        server,
        credential: None,
    };
    let order = |s: &Scope| -> Option<u8> {
        let t = s.target.as_deref();
        match s.level {
            ScopeLevel::Agent if t.is_some() && t == caller.agent.as_deref() => Some(0),
            ScopeLevel::ApiKey if t == Some(caller.api_key.as_str()) => Some(1),
            ScopeLevel::Team if t.is_some() && t == caller.team.as_deref() => Some(2),
            ScopeLevel::Organization if t.is_some() && t == caller.organization.as_deref() => {
                Some(3)
            }
            _ => None,
        }
    };
    let snap = aigw_core::snapshot::Snapshot {
        mcp_credential_bindings: bindings
            .into_iter()
            .filter(|b| b.spec.server == ctx.server.metadata.name)
            .map(Arc::new)
            .collect(),
        ..Default::default()
    };
    let choice = aigw_mcp::auth::resolve(&snap, &ctx, Some(caller));
    let mut applicable: Vec<(u8, McpEffectiveBinding)> = snap
        .mcp_credential_bindings
        .iter()
        .filter_map(|b| {
            let rank = order(&b.spec.subject)?;
            let method = match (&b.spec.auth, &b.spec.profile) {
                (Some(a), _) => a.method().to_owned(),
                (None, Some(p)) => ctx
                    .server
                    .spec
                    .profile(p)
                    .map_or("?", |a| a.method())
                    .to_owned(),
                (None, None) => "?".to_owned(),
            };
            Some((
                rank,
                McpEffectiveBinding {
                    chosen: choice.binding() == Some(b.metadata.name.as_str()),
                    name: b.metadata.name.clone(),
                    subject: b.spec.subject.clone(),
                    profile: b.spec.profile.clone(),
                    method,
                },
            ))
        })
        .collect();
    applicable.sort_by_key(|(r, _)| *r);
    McpEffectiveAuth {
        origin: match &choice.origin {
            aigw_mcp::AuthOrigin::Binding { .. } => McpAuthOrigin::Binding,
            aigw_mcp::AuthOrigin::ServerDefault => McpAuthOrigin::ServerDefault,
            aigw_mcp::AuthOrigin::Legacy => McpAuthOrigin::Legacy,
            aigw_mcp::AuthOrigin::None => McpAuthOrigin::None,
        },
        binding: choice.binding().map(str::to_owned),
        profile: choice.profile.clone(),
        method: choice.method.to_owned(),
        identity: choice.identity.clone(),
        error_code: choice
            .error
            .as_ref()
            .map(|_| choice.reason.unwrap_or("auth_misconfigured").to_owned()),
        error: choice.error.clone(),
        user_bound: choice.user_bound,
        user: None,
        connection: None,
        fallback_from: choice.fallback_from.clone(),
        bindings: applicable.into_iter().map(|(_, b)| b).collect(),
        acting_agent: choice.acting_agent.clone(),
    }
}

/// „Wirksam für …“ mit Agent (AIGW-157): Bei `entra-agent-id` gilt die Annahme, dass der Agent
/// mit dem passenden Token aufruft (`app`: App-Token; `obo`: delegiertes Token des Nutzers
/// `?user=` mit `aud` = Blueprint). Fehler der Positivliste bzw. des Ausstellers bleiben
/// sichtbar.
fn with_agent(mut auth: McpEffectiveAuth, user: Option<&str>) -> McpEffectiveAuth {
    if auth.method != "entra-agent-id" {
        return auth;
    }
    match auth.error_code.as_deref() {
        Some("agent_app_token_required") => {
            auth.error = None;
            auth.error_code = None;
        }
        Some("obo_token_required") if user.is_some() => {
            auth.error = None;
            auth.error_code = None;
            if let Some(u) = user {
                auth.identity = format!("{}/{u}", auth.identity);
            }
        }
        _ => {}
    }
    auth
}

/// „Wirksam für …“ mit Nutzer (AIGW-156): Bei nutzergebundenen Verfahren gilt die Annahme,
/// dass der Nutzer mit einem passenden delegierten Entra-Token aufruft – die Upstream-Identität
/// ist dann je Nutzer. Ohne `?user=` bleibt der Fehler der Anmeldung per API-Key sichtbar
/// (`obo_token_required`).
fn with_user(mut auth: McpEffectiveAuth, user: Option<&str>) -> McpEffectiveAuth {
    if let (true, Some(u)) = (auth.user_bound, user) {
        if auth.method == "entra-obo" {
            if auth.error_code.as_deref() == Some("obo_token_required") {
                auth.error = None;
                auth.error_code = None;
            }
            if auth.error.is_none() {
                auth.identity = format!("{}#obo:{u}", auth.identity);
            }
        }
        auth.user = Some(u.to_owned());
    }
    auth
}

fn level_rank(l: ScopeLevel) -> u8 {
    match l {
        ScopeLevel::Global => 0,
        ScopeLevel::Organization => 1,
        ScopeLevel::Team => 2,
        ScopeLevel::ApiKey => 3,
        ScopeLevel::Agent => 4,
        ScopeLevel::ModelGroup => 5,
    }
}

/// „Wirksam für …“: welche Freigaben für einen API-Key gelten und welche Tools erlaubt sind.
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-servers/{name}/effective", tag = "mcp-servers",
    params(("name" = String, Path, description = "Server"), McpEffectiveQuery),
    responses(
        (status = 200, description = "Auswertung", body = McpEffective),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Kein Leserecht auf den Key", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Server nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unbekannter API-Key", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn effective_mcp_server(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    q: Result<Query<McpEffectiveQuery>, QueryRejection>,
) -> ApiResult {
    let Query(q) = q?;
    let tools: Vec<String> = q
        .tools
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    if tools.len() > MAX_EFFECTIVE_TOOLS {
        return Err(Problem::bad_request(format!(
            "tools: höchstens {MAX_EFFECTIVE_TOOLS} Einträge"
        )));
    }
    // Server muss existieren (404).
    let server_obj = st.store.get::<McpServerSpec>(&name).await?;
    let scopes = Scopes::load(&st).await?;
    p.require_on(Permission::Read, &scopes.key_target(&q.api_key)?)?;
    let (team, organization) = scopes
        .key_teams
        .get(&q.api_key)
        .cloned()
        .unwrap_or_default();
    let organization = team
        .as_ref()
        .and_then(|t| scopes.team_orgs.get(t).cloned())
        .unwrap_or(organization);
    // AIGW-157: Die Agent-Identität muss am ausgewerteten Key hängen (422).
    if let Some(a) = &q.agent
        && scopes.agent_keys.get(a) != Some(&q.api_key)
    {
        return Err(Problem::invalid(format!(
            "agent: Agent-Identität {a:?} ist nicht dem API-Key {:?} zugeordnet \
             (workloadIdentities, Form <aussteller>/<kennung>)",
            q.api_key
        )));
    }
    let caller = aigw_mcp::Caller {
        api_key: &q.api_key,
        team: team.as_deref(),
        organization: Some(organization.as_str()),
        agent: q.agent.as_deref(),
    };
    let grants: Vec<_> = st
        .store
        .list::<McpGrantSpec>()
        .await?
        .into_iter()
        .filter(|g| g.spec.server == name)
        .collect();
    let access = aigw_mcp::Access::evaluate(grants.iter(), &caller);
    let mut applied: Vec<McpEffectiveGrant> = grants
        .iter()
        .filter_map(|g| {
            aigw_mcp::role_of(&g.spec, &caller).map(|role| McpEffectiveGrant {
                name: g.metadata.name.clone(),
                subject: g.spec.subject.clone(),
                mode: g.spec.mode,
                role: role.into(),
                tools: g.spec.tools.clone(),
                require_run: g.spec.require_run,
            })
        })
        .collect();
    applied.sort_by(|a, b| {
        (level_rank(a.subject.level), &a.name).cmp(&(level_rank(b.subject.level), &b.name))
    });
    let tools = tools
        .into_iter()
        .map(|t| {
            let e = access.explain_tool(&name, &t);
            McpEffectiveTool {
                name: t,
                allowed: e.allowed,
                granted_by: e.granted_by,
                limited_by: e.limited_by,
                restricted_by: e.restricted_by,
                excluded_by: e.excluded_by,
                outside: e.outside,
            }
        })
        .collect();
    if let Some(u) = &q.user {
        // Der Nutzer muss existieren (422); er ist nur Annahme der Auswertung.
        if st.store.get::<UserSpec>(u).await.is_err() {
            return Err(Problem::invalid(format!(
                "user: Nutzer {u:?} existiert nicht"
            )));
        }
    }
    let auth = with_agent(
        with_user(
            effective_auth(
                server_obj,
                st.store.list::<McpCredentialBindingSpec>().await?,
                &aigw_mcp::AuthCaller {
                    api_key: q.api_key.clone(),
                    team: team.clone(),
                    organization: Some(organization.clone()),
                    user: q.user.clone(),
                    agent: q.agent.clone(),
                    ..aigw_mcp::AuthCaller::default()
                },
            ),
            q.user.as_deref(),
        ),
        q.user.as_deref(),
    );
    let mut auth = auth;
    // AIGW-155: Zustand der gespeicherten Verbindung des Nutzers (nur Metadaten).
    if let (Some(u), Some(profile), "oauth2-user" | "user-token") = (
        q.user.as_deref(),
        auth.profile.clone(),
        auth.method.as_str(),
    ) {
        let rows = st
            .store
            .list_mcp_user_tokens(&aigw_store::mcp_tokens::McpUserTokenQuery {
                user: Some(u.to_owned()),
                server: Some(name.clone()),
                status: None,
            })
            .await?;
        auth.connection = Some(rows.iter().find(|r| r.profile == profile).map_or(
            crate::mcp_connections::McpUserConnectionState::NotConnected,
            |r| r.status.into(),
        ));
    }
    let body = McpEffective {
        server_allowed: access.server_allowed(&name),
        require_run: access.requires_run(&name),
        server: name,
        api_key: q.api_key,
        organization,
        team,
        agent: q.agent,
        grants: applied,
        tools,
        auth,
    };
    Ok(json_with(StatusCode::OK, None, &body))
}

// ---------------------------------------------------------------------------------------------
// Anmelde-Bindungen (AIGW-154)
// ---------------------------------------------------------------------------------------------

/// Anmelde-Bindung (gelesen).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpCredentialBinding {
    /// ID (UUIDv7).
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Metadaten.
    pub metadata: ObjectMeta,
    /// Spezifikation.
    pub spec: McpCredentialBindingSpec,
}

impl From<Object<McpCredentialBindingSpec>> for McpCredentialBinding {
    fn from(o: Object<McpCredentialBindingSpec>) -> Self {
        Self {
            id: o.id,
            metadata: o.metadata,
            spec: o.spec,
        }
    }
}

/// Anmelde-Bindung (Eingabe für Anlegen und Ersetzen).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCredentialBindingInput {
    /// Metadaten (`name`, `labels`).
    pub metadata: ObjectMeta,
    /// Spezifikation.
    pub spec: McpCredentialBindingSpec,
}

/// Seite einer Liste: Anmelde-Bindungen.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpCredentialBindingList {
    /// Einträge (nach Name sortiert).
    pub items: Vec<McpCredentialBinding>,
    /// Cursor der nächsten Seite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Filter für Anmelde-Bindungen.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpCredentialBindingQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Teilstring im Namen.
    pub q: Option<String>,
    /// Label-Selektor `k=v,k2`.
    pub label: Option<String>,
    /// Nur Bindungen dieses Servers.
    pub server: Option<String>,
    /// Nur diese Ebene (`organization`, `team`, `api-key`).
    pub level: Option<String>,
    /// Nur Bindungen für dieses Ziel (Name auf jeder Ebene).
    pub target: Option<String>,
    /// Nur Bindungen auf dieses Profil.
    pub profile: Option<String>,
}

fn binding_etag(b: &McpCredentialBinding) -> String {
    etag_of(b)
}

impl Scopes {
    /// Bereich einer Bindung (§4): `organization` → `InOrganization` (Schreiben) bzw.
    /// `Organization` (Lesen), `team` → `InTeam` bzw. `Team`, `api-key` und `agent` wie der Key.
    fn binding_target(&self, subject: &Scope, perm: Permission) -> Result<Target, Problem> {
        let name = subject.target.clone().unwrap_or_default();
        match subject.level {
            ScopeLevel::Organization => {
                if !self.organizations.contains(&name) {
                    return Err(Problem::invalid(format!(
                        "subject.target: unbekannte Organisation {name:?}"
                    )));
                }
                Ok(match perm {
                    Permission::Write => Target::InOrganization(name),
                    _ => Target::Organization(name),
                })
            }
            ScopeLevel::Team => match self.team_orgs.get(&name) {
                Some(org) => Ok(match perm {
                    Permission::Write => Target::in_team(org.clone(), name),
                    _ => Target::team(org.clone(), name),
                }),
                None => Err(Problem::invalid(format!(
                    "subject.target: unbekanntes Team {name:?}"
                ))),
            },
            ScopeLevel::ApiKey => self.key_target(&name),
            ScopeLevel::Agent => self.agent_target(&name),
            _ => Err(Problem::invalid(
                "subject.level: nur `organization`, `team`, `api-key` oder `agent`",
            )),
        }
    }
}

/// Rechte (§4) und Inhalt einer Bindung prüfen: Ebene, Server, Profil (`assignableTo`) bzw.
/// eigene Anmeldung (nur globaler `admin`), Secrets, Token-Ziele, Eindeutigkeit.
async fn check_binding(
    st: &AdminState,
    p: &Principal,
    scopes: &Scopes,
    name: &str,
    spec: &McpCredentialBindingSpec,
) -> Result<(), Problem> {
    aigw_core::mcp_auth::validate_binding(spec).map_err(Problem::invalid)?;
    p.require_on(
        Permission::Write,
        &scopes.binding_target(&spec.subject, Permission::Write)?,
    )?;
    let global = p.can(Permission::Write, &Target::Global);
    if spec.auth.is_some() && !global {
        return Err(Problem::forbidden(
            "eigene Anmeldung (auth) in einer Bindung schreibt nur der globale admin – \
             ein Profil des Servers wählen",
        ));
    }
    let server = st
        .store
        .get::<McpServerSpec>(&spec.server)
        .await
        .map_err(|e| match e {
            StoreError::NotFound { kind, name } => StoreError::InvalidReference { kind, name },
            other => other,
        })?;
    aigw_core::mcp_auth::validate_binding_for_server(&st.upstreams, spec, &server.spec)
        .map_err(Problem::invalid)?;
    if let Some(profile) = &spec.profile
        && !global
        && let Some(a) = server.spec.profile(profile)
        && !aigw_core::mcp_auth::assignable(a, &spec.subject)
    {
        return Err(Problem::forbidden(format!(
            "Profil {profile:?} ist diesem Ziel nicht zuordenbar (assignableTo)"
        )));
    }
    if let Some(a) = &spec.auth {
        let secrets: HashMap<String, Vec<String>> = st
            .store
            .list_secrets()
            .await?
            .into_iter()
            .map(|s| (s.metadata.name, s.spec.fields))
            .collect();
        let fields = |n: &str| secrets.get(n).cloned();
        aigw_core::mcp_auth::check_secret_fields("auth", a, &fields).map_err(Problem::invalid)?;
        aigw_core::mcp_auth::check_token_target(&st.mcp_token_targets, "auth", &server.spec.url, a)
            .map_err(Problem::invalid)?;
        aigw_core::mcp_auth::check_registration(st.mcp_allow_dcr, "auth", a)
            .map_err(Problem::invalid)?;
        aigw_core::mcp_auth::check_agent_blueprint(&st.mcp_agent_blueprints, "auth", a)
            .map_err(Problem::invalid)?;
    }
    // Je (Server, Ebene, Ziel) höchstens eine Bindung (§6.2).
    if let Some(other) = st
        .store
        .list::<McpCredentialBindingSpec>()
        .await?
        .into_iter()
        .find(|b| {
            b.metadata.name != name
                && b.spec.server == spec.server
                && b.spec.subject == spec.subject
        })
    {
        return Err(Problem::conflict(format!(
            "für Server {:?} gibt es auf dieser Ebene schon die Bindung {:?}",
            spec.server, other.metadata.name
        )));
    }
    Ok(())
}

/// Listet Anmelde-Bindungen (nur im lesbaren Geltungsbereich).
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-credential-bindings", tag = "mcp-credential-bindings",
    params(McpCredentialBindingQuery),
    responses(
        (status = 200, description = "Seite", body = McpCredentialBindingList),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn list_mcp_credential_bindings(
    State(st): St,
    Extension(p): Extension<Principal>,
    q: Result<Query<McpCredentialBindingQuery>, QueryRejection>,
) -> ApiResult {
    let Query(q) = q?;
    let mut filters = Vec::new();
    filters.extend(q.server.iter().map(|s| ListFilter::Server(s.clone())));
    if let Some(l) = &q.level {
        if !matches!(
            ScopeLevel::parse(l),
            Some(
                ScopeLevel::Organization
                    | ScopeLevel::Team
                    | ScopeLevel::ApiKey
                    | ScopeLevel::Agent
            )
        ) {
            return Err(Problem::bad_request(
                "level: `organization`, `team`, `api-key` oder `agent`",
            ));
        }
        filters.push(ListFilter::Level(l.clone()));
    }
    filters.extend(q.target.iter().map(|t| ListFilter::Target(t.clone())));
    filters.extend(q.profile.iter().map(|t| ListFilter::Profile(t.clone())));
    let args = ListArgs {
        limit: q.limit,
        cursor: q.cursor.as_deref(),
        q: q.q.as_deref(),
        label: q.label.as_deref(),
    };
    let lq = list_query(&args, filters, read_scope(&p))?;
    let (items, next_cursor) = page_parts::<_, McpCredentialBinding>(
        st.store.list_page::<McpCredentialBindingSpec>(&lq).await?,
    );
    Ok(json_with(
        StatusCode::OK,
        None,
        &McpCredentialBindingList { items, next_cursor },
    ))
}

/// Legt eine Anmelde-Bindung an.
#[utoipa::path(
    post, path = "/admin/api/v1/mcp-credential-bindings", tag = "mcp-credential-bindings",
    request_body = McpCredentialBindingInput,
    responses(
        (status = 201, description = "Angelegt", body = McpCredentialBinding,
            headers(("ETag" = String, description = "Version"), ("Location" = String, description = "Pfad"))),
        (status = 400, description = "Ungültige Anfrage", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung (Ebene, assignableTo, eigene Anmeldung)", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name vergeben oder Ebene schon gebunden", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Ungültige Eingabe oder Verweis", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn create_mcp_credential_binding(
    State(st): St,
    Extension(p): Extension<Principal>,
    body: Result<Json<McpCredentialBindingInput>, JsonRejection>,
) -> ApiResult {
    let Json(input) = body?;
    let scopes = Scopes::load(&st).await?;
    let _guard = st.write_lock.lock().await;
    check_binding(&st, &p, &scopes, &input.metadata.name, &input.spec).await?;
    let obj = st
        .store
        .create(p.actor(), input.metadata, input.spec)
        .await?;
    let b = McpCredentialBinding::from(obj);
    let location = format!("{BASE}/mcp-credential-bindings/{}", b.metadata.name);
    Ok(created_at(
        json_with(StatusCode::CREATED, Some(binding_etag(&b)), &b),
        &location,
    ))
}

/// Liest eine Anmelde-Bindung.
#[utoipa::path(
    get, path = "/admin/api/v1/mcp-credential-bindings/{name}", tag = "mcp-credential-bindings",
    params(("name" = String, Path, description = "Name")),
    responses(
        (status = 200, description = "Gefunden", body = McpCredentialBinding,
            headers(("ETag" = String, description = "Version für If-Match"))),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn get_mcp_credential_binding(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> ApiResult {
    let b = McpCredentialBinding::from(st.store.get::<McpCredentialBindingSpec>(&name).await?);
    let target = Scopes::load(&st)
        .await?
        .binding_target(&b.spec.subject, Permission::Read)?;
    p.require_on(Permission::Read, &target)?;
    Ok(json_with(StatusCode::OK, Some(binding_etag(&b)), &b))
}

/// Ersetzt Labels und Spezifikation einer Anmelde-Bindung.
#[utoipa::path(
    put, path = "/admin/api/v1/mcp-credential-bindings/{name}", tag = "mcp-credential-bindings",
    request_body = McpCredentialBindingInput,
    params(
        ("name" = String, Path, description = "Name"),
        ("If-Match" = String, Header, description = "ETag aus dem letzten Lesen oder `*` (Pflicht, F38; fehlt er: 428)"),
    ),
    responses(
        (status = 200, description = "Geändert", body = McpCredentialBinding,
            headers(("ETag" = String, description = "Neue Version"))),
        (status = 400, description = "Ungültige Anfrage", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Ebene schon gebunden", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "ETag passt nicht", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "If-Match fehlt (F38)", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Ungültige Eingabe oder Verweis", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn put_mcp_credential_binding(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Result<Json<McpCredentialBindingInput>, JsonRejection>,
) -> ApiResult {
    let Json(input) = body?;
    let meta = same_name(&name, input.metadata)?;
    let scopes = Scopes::load(&st).await?;
    let _guard = st.write_lock.lock().await;
    let current =
        McpCredentialBinding::from(st.store.get::<McpCredentialBindingSpec>(&name).await?);
    // Bisheriger und neuer Stand (eine fremde Bindung nicht übernehmen, eine eigene
    // Anmeldung des globalen admin nicht durch ein Profil ersetzen).
    p.require_on(
        Permission::Write,
        &scopes
            .binding_target(&current.spec.subject, Permission::Write)
            .unwrap_or(Target::Global),
    )?;
    if current.spec.auth.is_some() {
        p.require_on(Permission::Write, &Target::Global)?;
    }
    let expect = check_if_match(
        &headers,
        &binding_etag(&current),
        current.metadata.updated_at,
    )?;
    check_binding(&st, &p, &scopes, &name, &input.spec).await?;
    let b = McpCredentialBinding::from(
        st.store
            .update_with(
                p.actor(),
                meta,
                input.spec,
                &aigw_store::WriteExtras::default().expecting(expect),
            )
            .await?,
    );
    Ok(json_with(StatusCode::OK, Some(binding_etag(&b)), &b))
}

/// Löscht eine Anmelde-Bindung.
#[utoipa::path(
    delete, path = "/admin/api/v1/mcp-credential-bindings/{name}", tag = "mcp-credential-bindings",
    params(
        ("name" = String, Path, description = "Name"),
        ("If-Match" = String, Header, description = "ETag aus dem letzten Lesen oder `*` (Pflicht, F38; fehlt er: 428)"),
    ),
    responses(
        (status = 204, description = "Gelöscht"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "ETag passt nicht", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "If-Match fehlt (F38)", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn delete_mcp_credential_binding(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let _guard = st.write_lock.lock().await;
    let current =
        McpCredentialBinding::from(st.store.get::<McpCredentialBindingSpec>(&name).await?);
    let target = Scopes::load(&st)
        .await?
        .binding_target(&current.spec.subject, Permission::Write)
        .unwrap_or(Target::Global);
    p.require_on(Permission::Write, &target)?;
    if current.spec.auth.is_some() {
        p.require_on(Permission::Write, &Target::Global)?;
    }
    let expect = check_if_match(
        &headers,
        &binding_etag(&current),
        current.metadata.updated_at,
    )?;
    st.store
        .delete_expect(p.actor(), ResourceKind::McpCredentialBinding, &name, expect)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Routen der MCP-Ressourcen (ohne Authentifizierungsschicht).
pub(crate) fn router() -> axum::Router<AdminState> {
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/admin/api/v1/mcp-servers",
            get(list_mcp_servers).post(create_mcp_server),
        )
        .route(
            "/admin/api/v1/mcp-servers/{name}",
            get(get_mcp_server)
                .put(put_mcp_server)
                .delete(delete_mcp_server),
        )
        .route(
            "/admin/api/v1/mcp-servers/{name}/effective",
            get(effective_mcp_server),
        )
        .route(
            "/admin/api/v1/mcp-grants",
            get(list_mcp_grants).post(create_mcp_grant),
        )
        .route(
            "/admin/api/v1/mcp-grants/{name}",
            get(get_mcp_grant)
                .put(put_mcp_grant)
                .delete(delete_mcp_grant),
        )
        .route(
            "/admin/api/v1/mcp-credential-bindings",
            get(list_mcp_credential_bindings).post(create_mcp_credential_binding),
        )
        .route(
            "/admin/api/v1/mcp-credential-bindings/{name}",
            get(get_mcp_credential_binding)
                .put(put_mcp_credential_binding)
                .delete(delete_mcp_credential_binding),
        )
}
