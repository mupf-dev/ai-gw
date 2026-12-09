// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! GitOps über die Admin-API (AIGW-33, `docs/konzept/09-gitops.md`).
//!
//! - `GET /admin/api/v1/config:export` – alle Ressourcen als YAML (`application/yaml`),
//!   Berechtigung `Read`; Teil-Export über `kinds`, `name`, `organization`, `team` (AIGW-55).
//! - `POST /admin/api/v1/config:apply?dryRun=&prune=&apiKeys=` – Körper: YAML-Manifeste;
//!   Antwort: Plan bzw. Ergebnis (`ApplyReport`), Berechtigung `Write` (auch für den
//!   Trockenlauf, weil er Geheimnisse des Servers auflöst und vergleicht). Ungültige
//!   Manifeste: `422` mit `issues` (Dokument, Art, Name, Zeile, Meldung).
//!
//! Über die API dürfen Manifeste nur Umgebungsvariablen mit Präfix `AIGW_SECRET_` verwenden
//! und Dateien nur innerhalb von `gitops.secret_dir` (F52; [`SecretPolicy::restricted`],
//! [`SecretPolicy::with_file_dir`]) – sonst könnte ein Admin-Token beliebige Variablen oder
//! Dateien des Servers in Zugangsdaten kopieren. Die CLI hat diese Einschränkung nicht.
//!
//! Berechtigung (F55): Ziel [`Target::GitOps`] – `config:export` lesen globale
//! Leserollen und `gitops`, `config:apply` (auch Trockenlauf) globaler `admin` und `gitops`.
//! `User` mit Rollen oder OIDC-Verknüpfung anlegen/ändern/löschen darf über `config:apply` nur
//! ein globaler `admin`; die Rolle `gitops` nur mit `gitops.manage_users: true` (S-05) –
//! sonst `422` mit je einem Eintrag in `issues` (auch im Trockenlauf).

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use std::fmt;
use std::sync::Arc;

use aigw_core::resource::ResourceKind;
use aigw_store::gitops::{
    self, ApiKeyMode, ApplyOptions, ApplyReport, ExportFilter, GitopsError, ProcessSecrets,
    SECRET_ENV_PREFIX, SecretPolicy,
};
use aigw_store::{Keyring, Store};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::{AdminAuthenticator, Permission, Principal, Target, require_principal};
use crate::problem::Problem;
use crate::upstream::UpstreamPolicy;

/// Pfad des Exports.
pub const EXPORT_PATH: &str = "/admin/api/v1/config:export";
/// Pfad von Apply/Trockenlauf.
pub const APPLY_PATH: &str = "/admin/api/v1/config:apply";
/// Medientyp der Manifeste.
pub const YAML: &str = "application/yaml";

/// Zustand der GitOps-Routen.
#[derive(Clone)]
pub struct GitopsState {
    /// Datenbank.
    pub store: Store,
    /// Master-Keys (Zugangsdaten verschlüsseln und vergleichen).
    pub keyring: Arc<Keyring>,
    /// Anmeldung (dieselbe wie für die übrige Admin-API).
    pub auth: Arc<dyn AdminAuthenticator>,
    /// Regeln für Endpunkte von Deployments (wie bei den Ressourcen-Routen).
    pub upstreams: UpstreamPolicy,
    /// `gitops.secret_dir` (F52): `valueFrom.file` nur innerhalb dieses Verzeichnisses;
    /// ohne sind Dateien über die Admin-API verboten.
    pub secret_dir: Option<std::path::PathBuf>,
    /// `gitops.manage_users` (S-05): Rolle `gitops` darf `User` mit Rollen bzw.
    /// OIDC-Verknüpfung schreiben. Ein globaler `admin` darf es immer.
    pub manage_users: bool,
    /// `mcp.auth.token_targets` (AIGW-154/E47): erlaubte Token-Ziele der Gateway-Identität.
    pub mcp_token_targets: Vec<aigw_core::config::McpTokenTarget>,
    /// `mcp.auth.allow_dynamic_registration` (AIGW-155).
    pub mcp_allow_dynamic_registration: bool,
    /// `mcp.auth.agent_blueprints` (AIGW-157): YAML-Freigabe für `entra-agent-id`.
    pub mcp_agent_blueprints: Vec<aigw_core::config::McpAgentBlueprint>,
}

impl fmt::Debug for GitopsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitopsState")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

/// Parameter des Exports.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ExportQuery {
    /// `ignore` (Standard, F4): API-Keys weglassen; `include`: ohne Klartext exportieren.
    #[serde(default)]
    api_keys: ApiKeyMode,
    /// Teil-Export (AIGW-55): nur diese Arten, kommagetrennt (`ModelGroup,Deployment` bzw.
    /// `model-group,deployment`); leer = alle.
    #[serde(default)]
    kinds: Option<String>,
    /// Teil-Export: nur Ressourcen mit genau diesem Namen.
    #[serde(default)]
    name: Option<String>,
    /// Teil-Export: Organisation samt Teams, API-Keys, Plugin-Bindungen und MCP-Freigaben
    /// (ohne Katalog-Ressourcen).
    #[serde(default)]
    organization: Option<String>,
    /// Teil-Export: Team samt API-Keys, Plugin-Bindungen und MCP-Freigaben.
    #[serde(default)]
    team: Option<String>,
}

impl ExportQuery {
    fn filter(&self) -> Result<ExportFilter, Problem> {
        let nonempty = |v: &Option<String>| {
            v.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let mut kinds = Vec::new();
        for k in self
            .kinds
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            let kind = ResourceKind::parse_any(k)
                .ok_or_else(|| Problem::bad_request(format!("kinds: unbekannte Art {k:?}")))?;
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        Ok(ExportFilter {
            kinds,
            name: nonempty(&self.name),
            organization: nonempty(&self.organization),
            team: nonempty(&self.team),
        })
    }
}

/// Parameter von Apply.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ApplyQuery {
    /// Nur planen, nichts schreiben.
    #[serde(default)]
    dry_run: bool,
    /// Ressourcen löschen, die nicht im Manifest stehen.
    #[serde(default)]
    prune: bool,
    /// Umgang mit API-Keys (`ignore` = Standard, F4 | `include`).
    #[serde(default)]
    api_keys: ApiKeyMode,
}

fn problem(e: GitopsError) -> Problem {
    problem_in(e, None)
}

/// Wie [`problem`]; mit dem Manifest-Text erhalten Meldungen ihre Zeile (AIGW-55).
fn problem_in(e: GitopsError, text: Option<&str>) -> Problem {
    match e {
        GitopsError::Invalid(mut issues) => {
            if let Some(t) = text {
                gitops::locate(t, &mut issues);
            }
            Problem::invalid(
                issues
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .with_issues(issues)
        }
        e @ GitopsError::Concurrent { .. } => Problem::conflict(e.to_string()),
        GitopsError::Store(s) => s.into(),
        other => {
            tracing::error!(error = %other, "GitOps: unerwarteter Fehler");
            Problem::internal()
        }
    }
}

/// Exportiert alle Ressourcen als YAML-Mehrfachdokument (ohne Geheimnisse und Server-Felder).
#[utoipa::path(
    get, path = "/admin/api/v1/config:export", tag = "gitops", params(ExportQuery),
    responses(
        (status = 200, description = "Manifeste (aigw/v1alpha1)", body = String, content_type = "application/yaml"),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn export_config(
    State(st): State<GitopsState>,
    Extension(p): Extension<Principal>,
    q: Result<Query<ExportQuery>, QueryRejection>,
) -> Result<Response, Problem> {
    p.require_on(Permission::Read, &Target::GitOps)?;
    let Query(q) = q?;
    let filter = q.filter()?;
    let yaml = gitops::export_yaml_filtered(&st.store, q.api_keys, &filter)
        .await
        .map_err(problem)?;
    let mut res = yaml.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(YAML));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Wendet Manifeste an (oder plant nur, `dryRun=true`): vollständige Validierung vorab, dann
/// **eine** Transaktion mit genau einer neuen `config_version`; alles oder nichts.
#[utoipa::path(
    post, path = "/admin/api/v1/config:apply", tag = "gitops", params(ApplyQuery),
    request_body(content = String, content_type = "application/yaml", description = "Manifeste (aigw/v1alpha1, Mehrfachdokument)"),
    responses(
        (status = 200, description = "Plan bzw. Ergebnis", body = ApplyReport),
        (status = 400, description = "Ungültige Anfrage", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Konfiguration zwischenzeitlich geändert oder DB-Konflikt", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Manifest ungültig (alle Fehler, nichts angewendet)", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn apply_config(
    State(st): State<GitopsState>,
    Extension(p): Extension<Principal>,
    q: Result<Query<ApplyQuery>, QueryRejection>,
    body: Bytes,
) -> Result<Response, Problem> {
    p.require_on(Permission::Write, &Target::GitOps)?;
    let Query(q) = q?;
    let text =
        std::str::from_utf8(&body).map_err(|_| Problem::bad_request("Körper ist kein UTF-8"))?;
    let docs = gitops::parse_documents(text).map_err(|e| problem_in(e, Some(text)))?;
    let opts = ApplyOptions {
        dry_run: q.dry_run,
        prune: q.prune,
        api_keys: q.api_keys,
        actor: format!("{}:{}", gitops::GITOPS_ACTOR, p.actor()),
        secrets: SecretPolicy::restricted(SECRET_ENV_PREFIX).with_file_dir(st.secret_dir.clone()),
        upstreams: st.upstreams.clone(),
        group_settings: Some(crate::resources::group_settings),
        plugin_bindings: Some(crate::plugin_bindings::check),
        // S-05: Nutzer mit Rollen/OIDC nur als globaler admin oder mit gitops.manage_users.
        manage_users: st.manage_users || p.can(Permission::Write, &Target::Global),
        mcp_token_targets: st.mcp_token_targets.clone(),
        mcp_allow_dynamic_registration: st.mcp_allow_dynamic_registration,
        mcp_agent_blueprints: st.mcp_agent_blueprints.clone(),
    };
    let report = gitops::apply(&st.store, &st.keyring, &docs, &opts, &ProcessSecrets)
        .await
        .map_err(|e| problem_in(e, Some(text)))?;
    Ok(Json(report).into_response())
}

/// Router der GitOps-Routen (mit Anmeldung).
pub fn router(state: GitopsState) -> Router {
    Router::new()
        .route(EXPORT_PATH, get(export_config))
        .route(APPLY_PATH, post(apply_config))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.auth),
            require_principal,
        ))
        .with_state(state)
}
