// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startkonfiguration in der Admin-API (AIGW-145, `aigw_core::startup`).
//!
//! - `GET /admin/api/v1/config/effective` – wirksame Startkonfiguration dieser Instanz je Feld:
//!   Wert (Positivliste, sonst `<redacted>`; URLs ohne Zugangsdaten), Herkunft (Standard, YAML,
//!   Umgebung, Override, Ressource), neustartpflichtig, änderbar, durch Deployment festgelegt.
//! - `GET /admin/api/v1/config/startup-overrides` – änderbare Startwerte: aktuell ↔ beim
//!   nächsten Start, gespeicherte Overrides, Ergebnis der Übernahme beim Start, YAML-Schnipsel.
//! - `PUT /admin/api/v1/config/startup-overrides` – ersetzt alle Overrides (`If-Match`). Geprüft
//!   mit den Start-Validatoren; durch YAML/Umgebung festgelegte Werte → `409`;
//!   `admin.ui_startup_overrides: false` → `403`.
//!
//! Nur globale Admins (auch Lesen: die Startkonfiguration verrät Infrastruktur).

use std::collections::BTreeMap;
use std::sync::Arc;

use aigw_core::Config;
use aigw_core::runtime_settings::{GATEWAY_SETTINGS_NAME, GatewaySettingsSpec, SettingSource};
use aigw_core::startup::{
    ConfigSources, EffectiveField, LiveValue, OverrideField, StartupReport, apply_overrides,
    candidates, effective_fields, is_overridable, override_fields, yaml_snippet,
};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::AdminState;
use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{ApiResult, St, check_if_match, json_with};

/// Pfad der Startup-Overrides.
pub const OVERRIDES_PATH: &str = "/admin/api/v1/config/startup-overrides";
/// Pfad der wirksamen Startkonfiguration.
pub const EFFECTIVE_PATH: &str = "/admin/api/v1/config/effective";

/// Startkonfiguration dieser Instanz (beim Start ermittelt).
#[derive(Debug, Clone, Default)]
pub struct StartupAdmin {
    /// YAML + Umgebung (ohne Overrides).
    pub base: Config,
    /// Wirksam seit dem Start (mit angewandten Overrides).
    pub running: Config,
    /// Herkunft (YAML-Pfade, Umgebungsvariablen).
    pub sources: ConfigSources,
    /// Ergebnis der Übernahme beim Start.
    pub report: StartupReport,
}

/// Wirksame Startkonfiguration.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveConfig {
    /// Felder (Blätter der Konfiguration).
    pub fields: Vec<EffectiveField>,
    /// Übernahme der Startup-Overrides beim Start dieser Instanz.
    pub startup: StartupReport,
}

/// Änderbare Startwerte.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartupOverridesView {
    /// Overrides erlaubt (`admin.ui_startup_overrides`).
    pub enabled: bool,
    /// Revision der gespeicherten Overrides (`0` = nie gespeichert).
    pub revision: i64,
    /// Letzte Änderung.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub updated_at: Option<OffsetDateTime>,
    /// Akteur der letzten Änderung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Felder: aktuell ↔ beim nächsten Start.
    pub fields: Vec<OverrideField>,
    /// Ein Neustart ändert mindestens einen Wert.
    pub pending_restart: bool,
    /// Die gespeicherten Overrides wären beim nächsten Start ungültig (Start mit YAML-Werten).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_start_error: Option<String>,
    /// Übernahme beim Start dieser Instanz (angewandt, ignoriert, Fehler).
    pub startup: StartupReport,
    /// Wirksame Overrides als YAML-Schnipsel zum Übernehmen in die Deployment-Konfiguration
    /// (E34: Overrides sind Betriebszustand und nicht Teil des GitOps-Exports).
    pub yaml: String,
}

/// Neue Overrides (ersetzen alle bisherigen; leeres Objekt = alle zurücksetzen).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartupOverridesInput {
    /// YAML-Pfad → Wert (z. B. `{"runs.sync_interval_ms": 500, "egress.ports": [443]}`).
    #[schema(value_type = Object)]
    pub values: BTreeMap<String, Value>,
}

fn etag(revision: i64) -> String {
    format!("\"startup-{revision}\"")
}

async fn live_values(st: &AdminState) -> Result<BTreeMap<String, LiveValue>, Problem> {
    let current = match st
        .store
        .get::<GatewaySettingsSpec>(GATEWAY_SETTINGS_NAME)
        .await
    {
        Ok(o) => Some(o),
        Err(aigw_store::StoreError::NotFound { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    Ok(
        GatewaySettingsSpec::fields(current.as_ref().map(|o| &o.spec), &st.runtime_base)
            .into_iter()
            .map(|f| {
                (
                    f.yaml_key,
                    LiveValue {
                        value: f.effective,
                        from_resource: f.source == SettingSource::Resource,
                    },
                )
            })
            .collect(),
    )
}

/// Wirksame Startkonfiguration dieser Instanz (Werte nach Positivliste, Herkunft je Feld).
#[utoipa::path(
    get, path = "/admin/api/v1/config/effective", tag = "startup-config",
    responses(
        (status = 200, description = "Felder", body = EffectiveConfig),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Nur globale Admins", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn effective_config(
    State(st): St,
    Extension(p): Extension<Principal>,
) -> ApiResult {
    p.require_on(Permission::Write, &Target::Global)?;
    let s = &st.startup;
    let live = live_values(&st).await?;
    let body = EffectiveConfig {
        fields: effective_fields(&s.running, &s.sources, &s.report, &live),
        startup: s.report.clone(),
    };
    Ok(json_with(StatusCode::OK, None, &body))
}

async fn view(st: &AdminState) -> Result<(StartupOverridesView, i64), Problem> {
    let s = &st.startup;
    let stored = st.store.startup_overrides().await?;
    let (fields, next_start_error) =
        override_fields(&s.base, &s.running, &s.sources, &stored.values);
    let (use_, _) = candidates(&s.base, &s.sources, &stored.values);
    let revision = stored.revision;
    Ok((
        StartupOverridesView {
            enabled: s.base.admin.ui_startup_overrides,
            revision,
            updated_at: stored.updated_at,
            updated_by: stored.updated_by,
            pending_restart: fields.iter().any(|f| f.pending_restart),
            fields,
            next_start_error,
            startup: s.report.clone(),
            yaml: yaml_snippet(&use_),
        },
        revision,
    ))
}

/// Änderbare Startwerte: aktuell ↔ beim nächsten Start.
#[utoipa::path(
    get, path = "/admin/api/v1/config/startup-overrides", tag = "startup-config",
    responses(
        (status = 200, description = "Startwerte", body = StartupOverridesView),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Nur globale Admins", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn get_overrides(State(st): St, Extension(p): Extension<Principal>) -> ApiResult {
    p.require_on(Permission::Write, &Target::Global)?;
    let (body, revision) = view(&st).await?;
    Ok(json_with(StatusCode::OK, Some(etag(revision)), &body))
}

/// Ersetzt die Startup-Overrides (wirksam beim nächsten Start).
#[utoipa::path(
    put, path = "/admin/api/v1/config/startup-overrides", tag = "startup-config",
    request_body = StartupOverridesInput,
    params(("If-Match" = String, Header, description = "ETag aus GET oder `*`")),
    responses(
        (status = 200, description = "Gespeichert", body = StartupOverridesView),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Nur globale Admins bzw. admin.ui_startup_overrides: false", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Wert durch Deployment (YAML/Umgebung) festgelegt", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Zwischenzeitlich geändert", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Ungültig (Pfad, Typ, Grenzen)", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "If-Match fehlt", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn put_overrides(
    State(st): St,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    body: Result<Json<StartupOverridesInput>, JsonRejection>,
) -> ApiResult {
    p.require_on(Permission::Write, &Target::Global)?;
    let s = Arc::clone(&st.startup);
    if !s.base.admin.ui_startup_overrides {
        return Err(Problem::forbidden(
            "admin.ui_startup_overrides: false – Startwerte nur über YAML/Umgebung",
        ));
    }
    let Json(input) = body?;
    let current = st.store.startup_overrides().await?;
    let expected = match check_if_match(
        &headers,
        &etag(current.revision),
        Some(OffsetDateTime::UNIX_EPOCH),
    )? {
        aigw_store::Expect::Any => None,
        _ => Some(current.revision),
    };
    for path in input.values.keys() {
        if !is_overridable(path) {
            return Err(Problem::invalid(format!(
                "{path}: nicht per Admin-UI änderbar (nur YAML/Umgebung)"
            )));
        }
        if s.sources.locked(path) {
            let by = s.sources.env_var(path).map_or_else(
                || "YAML-Datei".to_owned(),
                |v| format!("Umgebungsvariable {v}"),
            );
            return Err(Problem::conflict(format!(
                "{path}: durch Deployment festgelegt ({by}) – Configuration as Code hat Vorrang"
            )));
        }
    }
    apply_overrides(&s.base, &input.values).map_err(Problem::invalid)?;
    st.store
        .put_startup_overrides(p.actor(), &input.values, expected)
        .await?;
    tracing::info!(
        actor = p.actor(),
        paths = ?input.values.keys().collect::<Vec<_>>(),
        "Startup-Overrides gespeichert (wirksam beim nächsten Start)"
    );
    let (body, revision) = view(&st).await?;
    Ok(json_with(StatusCode::OK, Some(etag(revision)), &body))
}

pub(crate) fn router() -> axum::Router<AdminState> {
    use axum::routing::get;
    axum::Router::new()
        .route(EFFECTIVE_PATH, get(effective_config))
        .route(OVERRIDES_PATH, get(get_overrides).put(put_overrides))
}
