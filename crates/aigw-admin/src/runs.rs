// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Läufe der Lauf-Kontrolle (AIGW-129/131): Liste, Detail mit Ereignissen (Zeitleiste:
//! Ausstellung, Zustandswechsel mit Quelle, Ablehnungen, Tool-Aufrufe, Sperre), Sperren
//! einzeln und als Not-Aus je Key bzw. Team.
//!
//! Rechte: lesen jede Rolle im Bereich des Laufs (Team bzw. Organisation des Keys), sperren
//! wer den Key ändern darf (`admin`, `org-admin`, `team-admin` im Team). Sperren wirken über
//! alle Instanzen innerhalb von `runs.sync_interval_ms` (LLM-Pfad) bzw. sofort (`/mcp`, liest
//! den Zustand je Aufruf) und sind auch im Modus „nur YAML“ erlaubt (Betrieb, keine
//! Konfiguration). Jede Sperre steht im Audit-Log (`kind: run`).

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use aigw_core::resource::{Id, TeamSpec};
use aigw_core::runs::{RunEvent, RunEventKind, TriggerKind};
use aigw_store::AuditEvent;
use aigw_store::runs::{RunListQuery, RunRevokeTarget, RunRow, RunScope, RunStatusFilter};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};

use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{ApiResult, St, json_with};

/// Pfadpräfix der Läufe.
pub const RUNS_PATH: &str = "/admin/api/v1/runs";
/// Höchstzahl Ereignisse im Detail.
const MAX_EVENTS: u32 = 1000;

fn now_ms() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn rfc3339(ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Zustand eines Laufs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunStatus {
    /// Gültig.
    Active,
    /// Gesperrt.
    Revoked,
    /// Abgelaufen.
    Expired,
}

/// Auslöser eines Laufs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunTriggerInfo {
    /// Art.
    pub kind: TriggerKind,
    /// Bezug (z. B. Ticket-Schlüssel).
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Vertrauenswürdig.
    pub trusted: bool,
}

/// Ein Lauf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    /// Lauf-ID (`run_id`).
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Zustand.
    pub status: RunStatus,
    /// API-Key (Name bei der Ausstellung).
    pub api_key: String,
    /// API-Key (ID).
    #[schema(value_type = String, format = Uuid)]
    pub api_key_id: Id,
    /// Team.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    /// Organisation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Mensch, in dessen Auftrag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Auslöser.
    pub trigger: RunTriggerInfo,
    /// Workload-Identität (falls mit Access-Token ausgestellt).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub workload: Option<serde_json::Value>,
    /// Ausgestellt.
    pub created_at: String,
    /// Ablauf.
    pub expires_at: String,
    /// Gesperrt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// Gesperrt von.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    /// Grund der Sperre.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    /// Lauf hat nicht vertrauenswürdige Inhalte gesehen.
    pub tainted: bool,
    /// Seit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tainted_at: Option<String>,
    /// Lauf hat vertrauliche Daten gesehen.
    pub sensitive: bool,
    /// Seit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive_at: Option<String>,
    /// Tool-Aufrufe über `/mcp`.
    pub tool_calls: i64,
    /// LLM-Anfragen.
    pub llm_calls: i64,
    /// Ablehnungen.
    pub denied: i64,
    /// Letzter Aufruf.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_call_at: Option<String>,
}

impl Run {
    fn from_row(r: RunRow, now: i64) -> Self {
        let status = if r.revoked_at.is_some() {
            RunStatus::Revoked
        } else if r.expires_at <= now {
            RunStatus::Expired
        } else {
            RunStatus::Active
        };
        Self {
            id: r.id,
            status,
            api_key: r.api_key_name,
            api_key_id: r.api_key_id,
            team: r.team_name,
            organization: r.organization_name,
            subject: r.subject,
            agent: r.agent,
            trigger: RunTriggerInfo {
                kind: r.trigger_kind,
                reference: r.trigger_ref,
                trusted: r.trigger_trusted,
            },
            workload: r.workload,
            created_at: rfc3339(r.created_at),
            expires_at: rfc3339(r.expires_at),
            revoked_at: r.revoked_at.map(rfc3339),
            revoked_by: r.revoked_by,
            revoke_reason: r.revoke_reason,
            tainted: r.tainted,
            tainted_at: r.tainted_at.map(rfc3339),
            sensitive: r.sensitive,
            sensitive_at: r.sensitive_at.map(rfc3339),
            tool_calls: r.tool_calls,
            llm_calls: r.llm_calls,
            denied: r.denied,
            last_call_at: r.last_call_at.map(rfc3339),
        }
    }
}

/// Ereignis eines Laufs (nur Metadaten).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunEventInfo {
    /// Ereignis-ID.
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Zeitpunkt.
    pub at: String,
    /// Art.
    pub kind: RunEventKind,
    /// MCP-Server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Tool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Request-ID (Log-Explorer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Akteur.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Metadaten (Einstufung, Entscheidung, Regel, Quelle …).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub data: Option<serde_json::Value>,
}

impl From<RunEvent> for RunEventInfo {
    fn from(e: RunEvent) -> Self {
        Self {
            id: e.id,
            at: rfc3339(e.at_ms),
            kind: e.kind,
            server: e.server,
            tool: e.tool,
            request_id: e.request_id,
            actor: e.actor,
            data: e.data,
        }
    }
}

/// Quelle eines Flags (Taint-Quelle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunFlagSource {
    /// Flag (`tainted` | `sensitive`).
    pub flag: RunEventKind,
    /// Zeitpunkt.
    pub at: String,
    /// Server (fehlt bei Auslöser).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Tool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// `tool` oder `trigger`.
    pub source: String,
}

/// Detail eines Laufs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunDetail {
    /// Lauf.
    #[serde(flatten)]
    pub run: Run,
    /// Quellen der Flags `tainted`/`sensitive`.
    pub flag_sources: Vec<RunFlagSource>,
    /// Ereignisse (älteste zuerst, höchstens 1000).
    pub events: Vec<RunEventInfo>,
}

/// Seite der Läufe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunList {
    /// Läufe (neueste zuerst).
    pub items: Vec<Run>,
    /// Fortsetzung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Filter der Liste.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RunQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// API-Key (Name).
    pub api_key: Option<String>,
    /// Team (Name).
    pub team: Option<String>,
    /// Zustand.
    pub status: Option<RunStatus>,
    /// Nur `tainted` bzw. nicht.
    pub tainted: Option<bool>,
    /// Nur `sensitive` bzw. nicht.
    pub sensitive: Option<bool>,
    /// Bezug des Auslösers (genau; `*` am Ende = Präfix, z. B. `OPS-*`).
    pub trigger_ref: Option<String>,
    /// Agent.
    pub agent: Option<String>,
    /// Subjekt.
    pub subject: Option<String>,
}

/// Sperre eines Laufs.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevokeRun {
    /// Grund (Audit, Zeitleiste).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Not-Aus: alle aktiven Läufe eines Keys oder Teams sperren (genau eines angeben).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevokeAllRuns {
    /// API-Key (Name).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Team (Name).
    #[serde(default)]
    pub team: Option<String>,
    /// Grund.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Ergebnis des Not-Aus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevokeAllResult {
    /// Anzahl gesperrter Läufe.
    pub revoked: usize,
    /// Gesperrte Läufe.
    #[schema(value_type = Vec<String>)]
    pub run_ids: Vec<Id>,
}

fn run_target(r: &RunRow) -> Target {
    match (&r.organization_name, &r.team_name) {
        (Some(o), Some(t)) => Target::in_team(o.clone(), t.clone()),
        (Some(o), None) => Target::InOrganization(o.clone()),
        _ => Target::Global,
    }
}

fn check_reason(r: Option<&str>) -> Result<(), Problem> {
    if r.is_some_and(|r| r.len() > 1024 || r.chars().any(char::is_control)) {
        return Err(Problem::bad_request(
            "reason: höchstens 1024 Zeichen ohne Steuerzeichen",
        ));
    }
    Ok(())
}

fn encode_cursor(at: i64, id: Id) -> String {
    URL_SAFE_NO_PAD.encode(format!("{at}|{id}"))
}

fn decode_cursor(c: &str) -> Result<(i64, Id), Problem> {
    let bad = || Problem::bad_request("cursor: ungültig");
    let raw = URL_SAFE_NO_PAD.decode(c).map_err(|_| bad())?;
    let s = String::from_utf8(raw).map_err(|_| bad())?;
    let (at, id) = s.split_once('|').ok_or_else(bad)?;
    Ok((
        at.parse().map_err(|_| bad())?,
        id.parse().map_err(|_| bad())?,
    ))
}

fn parse_id(id: &str) -> Result<Id, Problem> {
    id.parse()
        .map_err(|_| Problem::not_found(format!("Lauf {id:?} nicht gefunden")))
}

/// Geltungsbereiche einer eingeschränkten Rolle (`None`: alles lesbar).
fn scopes(p: &Principal) -> Option<Vec<RunScope>> {
    if p.can(Permission::Read, &Target::Global) {
        return None;
    }
    Some(
        p.roles
            .iter()
            .filter(|b| b.organization.is_some() || b.team.is_some())
            .map(|b| RunScope {
                organization: b.organization.clone(),
                team: b.team.clone(),
            })
            .collect(),
    )
}

/// Listet Läufe (neueste zuerst).
#[utoipa::path(
    get, path = "/admin/api/v1/runs", tag = "runs", params(RunQuery),
    responses(
        (status = 200, description = "Seite", body = RunList),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unbekannter Key oder unbekanntes Team", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn list_runs(
    State(st): St,
    Extension(p): Extension<Principal>,
    q: Result<Query<RunQuery>, QueryRejection>,
) -> ApiResult {
    let Query(q) = q?;
    let limit = q.limit.unwrap_or(crate::resources::DEFAULT_LIMIT);
    if limit == 0 || limit > crate::resources::MAX_LIMIT {
        return Err(Problem::bad_request(format!(
            "limit: 1–{}",
            crate::resources::MAX_LIMIT
        )));
    }
    let api_key_id = match &q.api_key {
        Some(k) => Some(match st.store.get_api_key(k).await {
            Ok(key) => key.id,
            Err(aigw_store::StoreError::NotFound { .. }) => {
                return Err(Problem::invalid(format!("apiKey: unbekannter Key {k:?}")));
            }
            Err(e) => return Err(e.into()),
        }),
        None => None,
    };
    let team_id = match &q.team {
        Some(t) => Some(match st.store.get::<TeamSpec>(t).await {
            Ok(team) => team.id,
            Err(aigw_store::StoreError::NotFound { .. }) => {
                return Err(Problem::invalid(format!("team: unbekanntes Team {t:?}")));
            }
            Err(e) => return Err(e.into()),
        }),
        None => None,
    };
    let now = now_ms();
    let rows = st
        .store
        .list_runs(&RunListQuery {
            api_key_id,
            team_id,
            status: q.status.map(|s| match s {
                RunStatus::Active => RunStatusFilter::Active,
                RunStatus::Revoked => RunStatusFilter::Revoked,
                RunStatus::Expired => RunStatusFilter::Expired,
            }),
            tainted: q.tainted,
            sensitive: q.sensitive,
            trigger_ref: q.trigger_ref.clone(),
            agent: q.agent.clone(),
            subject: q.subject.clone(),
            scopes: scopes(&p),
            before: q.cursor.as_deref().map(decode_cursor).transpose()?,
            limit: limit + 1,
            now_ms: now,
        })
        .await?;
    let more = rows.len() > limit as usize;
    let mut items: Vec<RunRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = more
        .then(|| items.last().map(|r| encode_cursor(r.created_at, r.id)))
        .flatten();
    // Doppelte Absicherung: nur Läufe, die die Rolle lesen darf.
    items.retain(|r| p.can(Permission::Read, &run_target(r)));
    Ok(json_with(
        StatusCode::OK,
        None,
        &RunList {
            items: items.into_iter().map(|r| Run::from_row(r, now)).collect(),
            next_cursor,
        },
    ))
}

async fn load(
    st: &crate::AdminState,
    p: &Principal,
    id: &str,
    perm: Permission,
) -> Result<RunRow, Problem> {
    let id = parse_id(id)?;
    let row = st
        .store
        .get_run(id)
        .await?
        .ok_or_else(|| Problem::not_found(format!("Lauf {id} nicht gefunden")))?;
    if !p.can(Permission::Read, &run_target(&row)) {
        // Fremde Läufe sind nicht sichtbar.
        return Err(Problem::not_found(format!("Lauf {id} nicht gefunden")));
    }
    p.require_on(perm, &run_target(&row))?;
    Ok(row)
}

/// Detail eines Laufs mit Flags, Taint-Quellen, Zählern und Ereignissen.
#[utoipa::path(
    get, path = "/admin/api/v1/runs/{id}", tag = "runs",
    params(("id" = String, Path, description = "Lauf-ID")),
    responses(
        (status = 200, description = "Lauf", body = RunDetail),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn get_run(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult {
    let row = load(&st, &p, &id, Permission::Read).await?;
    let events = st.store.run_events(row.id, MAX_EVENTS).await?;
    let flag_sources = events
        .iter()
        .filter(|e| matches!(e.kind, RunEventKind::Tainted | RunEventKind::Sensitive))
        .map(|e| RunFlagSource {
            flag: e.kind,
            at: rfc3339(e.at_ms),
            server: e.server.clone(),
            tool: e.tool.clone(),
            source: e
                .data
                .as_ref()
                .and_then(|d| d.get("source"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("tool")
                .to_owned(),
        })
        .collect();
    Ok(json_with(
        StatusCode::OK,
        None,
        &RunDetail {
            run: Run::from_row(row, now_ms()),
            flag_sources,
            events: events.into_iter().map(RunEventInfo::from).collect(),
        },
    ))
}

/// Sperrt einen Lauf: weder Tools noch Modelle (alle Instanzen innerhalb von
/// `runs.sync_interval_ms`).
#[utoipa::path(
    post, path = "/admin/api/v1/runs/{id}/revoke", tag = "runs",
    params(("id" = String, Path, description = "Lauf-ID")),
    request_body(content = RevokeRun, description = "Grund (optional)"),
    responses(
        (status = 200, description = "Gesperrt (auch wenn schon gesperrt)", body = Run),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn revoke_run(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<RevokeRun>>,
) -> ApiResult {
    let row = load(&st, &p, &id, Permission::Write).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    check_reason(req.reason.as_deref())?;
    let now = now_ms();
    let changed = st
        .store
        .revoke_run(row.id, p.actor(), req.reason.as_deref(), now)
        .await?
        .unwrap_or(false);
    if changed {
        st.store
            .record_audit_event_scoped(
                &AuditEvent {
                    actor: p.actor().to_owned(),
                    action: "revoke".into(),
                    kind: "run".into(),
                    object_id: Some(row.id),
                    object_name: Some(row.api_key_name.clone()),
                    details: Some(serde_json::json!({
                        "runId": row.id, "apiKey": row.api_key_name, "reason": req.reason,
                    })),
                },
                row.organization_name.as_deref(),
                row.team_name.as_deref(),
            )
            .await?;
        tracing::warn!(run_id = %row.id, actor = p.actor(), "Lauf gesperrt");
    }
    let row = st.store.get_run(row.id).await?.unwrap_or(row);
    Ok(json_with(StatusCode::OK, None, &Run::from_row(row, now)))
}

/// Not-Aus: sperrt alle aktiven Läufe eines API-Keys oder Teams.
#[utoipa::path(
    post, path = "/admin/api/v1/runs:revoke-all", tag = "runs",
    request_body(content = RevokeAllRuns, description = "apiKey oder team"),
    responses(
        (status = 200, description = "Gesperrt", body = RevokeAllResult),
        (status = 400, description = "Weder bzw. beide Ziele angegeben", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unbekannter Key oder unbekanntes Team", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn revoke_all_runs(
    State(st): St,
    Extension(p): Extension<Principal>,
    body: Result<Json<RevokeAllRuns>, JsonRejection>,
) -> ApiResult {
    let Json(req) = body?;
    check_reason(req.reason.as_deref())?;
    let (target, rbac, name, org, team) = match (&req.api_key, &req.team) {
        (Some(k), None) => {
            let key = match st.store.get_api_key(k).await {
                Ok(key) => key,
                Err(aigw_store::StoreError::NotFound { .. }) => {
                    return Err(Problem::invalid(format!("apiKey: unbekannter Key {k:?}")));
                }
                Err(e) => return Err(e.into()),
            };
            let t = crate::resources::key_target(&st.store, &key.spec).await?;
            (
                RunRevokeTarget::ApiKey(key.id),
                t,
                format!("api-key/{k}"),
                Some(key.spec.organization.clone()),
                key.spec.team.clone(),
            )
        }
        (None, Some(t)) => {
            let team = match st.store.get::<TeamSpec>(t).await {
                Ok(team) => team,
                Err(aigw_store::StoreError::NotFound { .. }) => {
                    return Err(Problem::invalid(format!("team: unbekanntes Team {t:?}")));
                }
                Err(e) => return Err(e.into()),
            };
            (
                RunRevokeTarget::Team(team.id),
                Target::in_team(team.spec.organization.clone(), t.clone()),
                format!("team/{t}"),
                Some(team.spec.organization.clone()),
                Some(t.clone()),
            )
        }
        _ => {
            return Err(Problem::bad_request(
                "genau eines von apiKey oder team angeben",
            ));
        }
    };
    p.require_on(Permission::Write, &rbac)?;
    let ids = st
        .store
        .revoke_runs(target, p.actor(), req.reason.as_deref(), now_ms())
        .await?;
    st.store
        .record_audit_event_scoped(
            &AuditEvent {
                actor: p.actor().to_owned(),
                action: "revoke-all".into(),
                kind: "run".into(),
                object_id: None,
                object_name: Some(name.clone()),
                details: Some(serde_json::json!({
                    "target": name, "revoked": ids.len(), "reason": req.reason,
                })),
            },
            org.as_deref(),
            team.as_deref(),
        )
        .await?;
    tracing::warn!(target = %name, revoked = ids.len(), actor = p.actor(), "Not-Aus: Läufe gesperrt");
    Ok(json_with(
        StatusCode::OK,
        None,
        &RevokeAllResult {
            revoked: ids.len(),
            run_ids: ids,
        },
    ))
}

/// Routen.
pub(crate) fn router() -> axum::Router<crate::AdminState> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(RUNS_PATH, get(list_runs))
        .route("/admin/api/v1/runs:revoke-all", post(revoke_all_runs))
        .route("/admin/api/v1/runs/{id}", get(get_run))
        .route("/admin/api/v1/runs/{id}/revoke", post(revoke_run))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip() {
        let id = aigw_core::resource::new_id();
        assert_eq!(decode_cursor(&encode_cursor(42, id)).unwrap(), (42, id));
        assert!(decode_cursor("x").is_err());
    }
}
