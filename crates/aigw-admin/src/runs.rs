// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Läufe der Lauf-Kontrolle (AIGW-129/131): Liste, Detail mit Ereignissen (Zeitleiste:
//! Ausstellung, Zustandswechsel mit Quelle, Ablehnungen, Tool-Aufrufe, Sperre), Sperren
//! einzeln und als Not-Aus je Key bzw. Team.
//!
//! Traceability (AIGW-139): `GET /runs/{id}/trace` führt `run_event` (auch Arten neuerer
//! Versionen, generisch) und das Request-Log des Laufs (LLM- und MCP-Aufrufe mit Modell, Tokens,
//! Kosten, Guardrail-Treffern, Status, Dauer) zu einer Zeitleiste zusammen – aufsteigend,
//! paginiert, Filter nach Art; `GET /runs/{id}/trace/export` liefert sie als JSON bzw. NDJSON
//! (auditiert, `action: export`).
//!
//! Rechte: lesen jede Rolle im Bereich des Laufs (Team bzw. Organisation des Keys), sperren
//! wer den Key ändern darf (`admin`, `org-admin`, `team-admin` im Team). Sperren wirken über
//! alle Instanzen innerhalb von `runs.sync_interval_ms` (LLM-Pfad) bzw. sofort (`/mcp`, liest
//! den Zustand je Aufruf) und sind auch im Modus „nur YAML“ erlaubt (Betrieb, keine
//! Konfiguration). Jede Sperre steht im Audit-Log (`kind: run`).

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use aigw_core::resource::{Id, TeamSpec};
use aigw_core::runs::{AutoSessionKind, RunEvent, RunEventKind, RunOrigin, TriggerKind};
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

use crate::analytics::{Directory, RequestLogItem};
use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{ApiResult, St, json_with};

/// Pfadpräfix der Läufe.
pub const RUNS_PATH: &str = "/admin/api/v1/runs";
/// Höchstzahl Ereignisse im Detail.
const MAX_EVENTS: u32 = 1000;
/// Seitengröße der Zeitleiste: Standard und Höchstwert.
const TRACE_DEFAULT_LIMIT: u32 = 200;
const TRACE_MAX_LIMIT: u32 = 1000;
/// Höchstzahl Einträge eines Exports.
const TRACE_MAX_EXPORT: usize = 100_000;
/// Arten der Zeitleiste aus dem Request-Log.
const KIND_LLM: &str = "llm";
const KIND_MCP: &str = "mcp";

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
    /// OpenTelemetry-Trace des Laufs (32 Hex-Zeichen = `run_id` ohne Bindestriche, AIGW-139).
    pub trace_id: String,
    /// Herkunft (AIGW-163): `token` = ausgestellte Laufkennung, `auto` = automatischer,
    /// beobachteter Lauf ohne Laufkennung (nicht sperrbar, ohne Einfluss auf Entscheidungen).
    pub origin: RunOrigin,
    /// Zuordnung eines automatischen Laufs (`mcp-session`, `conversation`, `client`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_kind: Option<AutoSessionKind>,
    /// Gekürzter Hash der Session-/Gesprächskennung (nie die Kennung selbst).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ref: Option<String>,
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
            trace_id: aigw_core::runs::run_trace_id_hex(r.id),
            origin: r.origin,
            session_kind: r.session_kind,
            session_ref: r.session_ref,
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
    /// Ausgestellt ab (RFC 3339, einschließlich).
    pub from: Option<String>,
    /// Ausgestellt vor (RFC 3339, ausschließlich).
    pub to: Option<String>,
    /// Nur Läufe mit (`true`) bzw. ohne (`false`) Ablehnungen.
    pub denied: Option<bool>,
    /// Herkunft: `token` (ausgestellt) bzw. `auto` (automatisch, AIGW-163).
    pub origin: Option<RunOrigin>,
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

/// Laufkennung durch einen Admin ausstellen (AIGW-143) – wie `POST /v1/runs`, aber für einen
/// gewählten API-Key statt mit dem Key selbst.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IssueRunInput {
    /// API-Key (Name), für den die Kennung gilt (Pflicht; der Agent sendet sie zusammen mit
    /// diesem Key).
    pub api_key: String,
    /// Name des Agenten (≤ 128 Zeichen).
    #[serde(default)]
    pub agent: Option<String>,
    /// Mensch, in dessen Auftrag der Lauf läuft (≤ 256; Zuordnung, keine Anmeldung).
    #[serde(default)]
    pub subject: Option<String>,
    /// Auslöser (Standard `manual`, vertrauenswürdig; sonst startet der Lauf `tainted`).
    #[serde(default)]
    pub trigger: aigw_core::runs::RunTrigger,
    /// Gültigkeit in Sekunden (Standard `runs.default_ttl_secs`, höchstens `runs.max_ttl_secs`,
    /// nie länger als der Key).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Ausgestellte Laufkennung. `token` wird **nur hier** herausgegeben und nicht gespeichert.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuedRunInfo {
    /// Lauf.
    #[schema(value_type = String, format = Uuid)]
    pub run_id: Id,
    /// Laufkennung (Wert für den Header).
    pub token: String,
    /// Header-Name (`x-aigw-run`).
    pub header: String,
    /// Ablauf (RFC 3339).
    pub expires_at: String,
    /// Lauf startet als `tainted` (Auslöser nicht vertrauenswürdig).
    pub tainted: bool,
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
pub(crate) fn scopes(p: &Principal) -> Option<Vec<RunScope>> {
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
            from_ms: q
                .from
                .as_deref()
                .map(|v| crate::analytics::parse_time("from", v))
                .transpose()?,
            to_ms: q
                .to
                .as_deref()
                .map(|v| crate::analytics::parse_time("to", v))
                .transpose()?,
            denied: q.denied,
            origin: q.origin,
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
    // AIGW-163: Automatische Läufe tragen keine Laufkennung – eine Sperre hätte keine Wirkung.
    if row.origin == RunOrigin::Auto {
        return Err(Problem::conflict(
            "Automatische Läufe sind nicht sperrbar (keine Laufkennung); Key sperren oder \
             Tool-Richtlinie setzen",
        ));
    }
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
        trace_revoke(row.id, p.actor(), "run");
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
    for id in &ids {
        trace_revoke(*id, p.actor(), &name);
    }
    Ok(json_with(
        StatusCode::OK,
        None,
        &RevokeAllResult {
            revoked: ids.len(),
            run_ids: ids,
        },
    ))
}

/// Stellt eine Laufkennung für einen API-Key aus (AIGW-143). Rechte wie beim Sperren (wer den
/// Key ändern darf); der Key muss aktiv und gültig sein. Auditiert (`kind: run`,
/// `action: issue`, ohne Kennung). Auch im Modus „nur YAML“ erlaubt (Betrieb).
#[utoipa::path(
    post, path = "/admin/api/v1/runs", tag = "runs",
    request_body(content = IssueRunInput, description = "Key, Agent, Subjekt, Auslöser, Gültigkeit"),
    responses(
        (status = 201, description = "Ausgestellt (Kennung nur in dieser Antwort)", body = IssuedRunInfo),
        (status = 400, description = "Ungültiger Body", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Lauf-Kontrolle ausgeschaltet (`runs.enabled`)", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unbekannter, gesperrter oder abgelaufener Key; ungültige Angaben", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn issue_run(
    State(st): St,
    Extension(p): Extension<Principal>,
    body: Result<Json<IssueRunInput>, JsonRejection>,
) -> ApiResult {
    use aigw_core::resource::{ApiKeyState, OrganizationSpec};
    use std::sync::Arc;
    let Json(req) = body?;
    let Some(runs) = st.runs.clone() else {
        return Err(Problem::not_found(
            "Lauf-Kontrolle ist ausgeschaltet (runs.enabled)",
        ));
    };
    let key = match st.store.get_api_key(&req.api_key).await {
        Ok(key) => key,
        Err(aigw_store::StoreError::NotFound { .. }) => {
            return Err(Problem::invalid(format!(
                "apiKey: unbekannter Key {:?}",
                req.api_key
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let rbac = crate::resources::key_target(&st.store, &key.spec).await?;
    p.require_on(Permission::Write, &rbac)?;
    if key.status.state != ApiKeyState::Active {
        return Err(Problem::invalid(format!(
            "apiKey: Key {:?} ist nicht aktiv",
            req.api_key
        )));
    }
    if key
        .spec
        .expires_at
        .is_some_and(|e| e <= OffsetDateTime::now_utc())
    {
        return Err(Problem::invalid(format!(
            "apiKey: Key {:?} ist abgelaufen",
            req.api_key
        )));
    }
    let team = match &key.spec.team {
        Some(t) => Some(Arc::new(st.store.get::<TeamSpec>(t).await?)),
        None => None,
    };
    let organization = Some(Arc::new(
        st.store
            .get::<OrganizationSpec>(&key.spec.organization)
            .await?,
    ));
    let user = match &key.spec.user {
        Some(u) => Some(Arc::new(
            st.store.get::<aigw_core::resource::UserSpec>(u).await?,
        )),
        None => None,
    };
    let (org_name, team_name) = (key.spec.organization.clone(), key.spec.team.clone());
    let key_name = key.metadata.name.clone();
    let expires_at = key.spec.expires_at;
    let auth = aigw_proxy::auth::AuthContext {
        key: Some(Arc::new(aigw_core::snapshot::KeyCtx {
            key,
            team,
            organization,
            user,
            expires_at,
        })),
        ..aigw_proxy::auth::AuthContext::default()
    };
    let trigger = req.trigger.clone();
    let issued = runs
        .issue(
            &auth,
            aigw_proxy::runs::IssueRequest {
                agent: req.agent.clone(),
                subject: req.subject.clone(),
                trigger: req.trigger,
                ttl_secs: req.ttl_secs,
            },
        )
        .await
        .map_err(|e| match e.kind {
            aigw_core::ir::ErrorKind::InvalidRequest => Problem::invalid(e.message),
            _ => {
                tracing::error!(error = %e.message, "Laufkennung (Admin) fehlgeschlagen");
                Problem::internal()
            }
        })?;
    st.store
        .record_audit_event_scoped(
            &AuditEvent {
                actor: p.actor().to_owned(),
                action: "issue".into(),
                kind: "run".into(),
                object_id: Some(issued.run_id),
                object_name: Some(key_name.clone()),
                details: Some(serde_json::json!({
                    "runId": issued.run_id, "apiKey": key_name, "agent": req.agent,
                    "subject": req.subject, "trigger": trigger, "expiresAt": issued.expires_at,
                    "tainted": issued.tainted,
                })),
            },
            Some(org_name.as_str()),
            team_name.as_deref(),
        )
        .await?;
    tracing::info!(run_id = %issued.run_id, actor = p.actor(), "Laufkennung durch Admin ausgestellt");
    let mut res = json_with(
        StatusCode::CREATED,
        None,
        &IssuedRunInfo {
            run_id: issued.run_id,
            token: issued.token,
            header: issued.header.to_owned(),
            expires_at: issued.expires_at,
            tainted: issued.tainted,
        },
    );
    res.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(res)
}

/// Span „run.revoke“ im Trace des Laufs (AIGW-139): Sperren erscheinen im SIEM neben den
/// Aufrufen des Laufs.
fn trace_revoke(run: Id, actor: &str, scope: &str) {
    let r = run.simple().to_string();
    drop(tracing::info_span!(
        target: aigw_core::observe::TRACE_TARGET,
        "run.revoke",
        otel.name = "run.revoke",
        otel.kind = "internal",
        otel.run_id = r.as_str(),
        aigw.run_id = %run,
        aigw.actor = actor,
        aigw.revoke.scope = scope,
    ));
}

/// Herkunft eines Zeitleisten-Eintrags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunTraceSource {
    /// Lauf-Ereignis (`run_event`, append-only).
    Event,
    /// Anfrage aus dem Request-Log (`request_log.run_id`) ohne eigenes Ereignis.
    RequestLog,
    /// Kopfzeile des Exports (der Lauf selbst, nur NDJSON).
    Run,
}

/// Eintrag der Zeitleiste eines Laufs.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunTraceEntry {
    /// Ereignis- bzw. Request-ID (UUIDv7, zeitlich sortierbar).
    pub id: String,
    /// Lauf.
    pub run_id: String,
    /// Zeitpunkt.
    pub at: String,
    /// Art: Ereignisart (`issued`, `revoked`, `tainted`, `sensitive`, `denied`, `tool-call`,
    /// `egress`, Arten neuerer Versionen z. B. Freigaben) bzw. `llm`/`mcp` (Request-Log).
    /// Unbekannte Arten sind generisch darzustellen.
    pub kind: String,
    /// Herkunft.
    pub source: RunTraceSource,
    /// MCP-Server (bei `egress`: `egress`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Tool (bei `egress`: Ziel `host:port`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Request-ID (Sprung in den Log-Explorer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Akteur (Sperren).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Metadaten des Ereignisses (Einstufung, Entscheidung, Regel, Quelle, Bytes …; nie Inhalte).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub data: Option<serde_json::Value>,
    /// Zugehörige Anfrage (Modell, Tokens, Kosten, Guardrail-Treffer, Status, Dauer) – bei
    /// `llm`/`mcp` und bei Ereignissen mit `requestId`, sofern noch im Request-Log und lesbar.
    /// `hasPayload` wird hier nicht ermittelt (immer `false`; Detail im Log-Explorer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<Box<RequestLogItem>>,
}

/// Seite der Zeitleiste.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunTrace {
    /// Lauf.
    pub run: Run,
    /// Einträge (älteste zuerst).
    pub items: Vec<RunTraceEntry>,
    /// Fortsetzung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Abfrage der Zeitleiste.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RunTraceQuery {
    /// Seitengröße (1–1000, Standard 200).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Arten, Komma-getrennt (z. B. `llm,tool-call,denied`); ohne Angabe alle.
    pub kind: Option<String>,
}

/// Format des Exports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TraceExportFormat {
    /// Ein JSON-Dokument `{run, items}`.
    Json,
    /// JSON Lines: erste Zeile der Lauf (`kind: run`, Lauf in `data`), dann je Zeile ein
    /// Eintrag (Standard; für SIEM).
    #[default]
    Ndjson,
}

/// Abfrage des Exports.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RunTraceExportQuery {
    /// `json` oder `ndjson` (Standard).
    #[param(inline)]
    pub format: Option<TraceExportFormat>,
    /// Arten, Komma-getrennt; ohne Angabe alle.
    pub kind: Option<String>,
}

/// Arten aus `kind=` → (Ereignisarten, LLM, MCP).
fn parse_kinds(k: Option<&str>) -> Result<(Option<Vec<String>>, bool, bool), Problem> {
    let Some(k) = k.map(str::trim).filter(|k| !k.is_empty()) else {
        return Ok((None, true, true));
    };
    let mut events = Vec::new();
    let (mut llm, mut mcp) = (false, false);
    for part in k.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let ok = part.len() <= 64
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
        if !ok {
            return Err(Problem::bad_request(format!(
                "kind: ungültige Art {part:?} (Kleinbuchstaben, Ziffern, -, _, .)"
            )));
        }
        match part {
            KIND_LLM => llm = true,
            KIND_MCP => mcp = true,
            _ => events.push(part.to_owned()),
        }
        if events.len() > 64 {
            return Err(Problem::bad_request("kind: höchstens 64 Arten"));
        }
    }
    Ok((Some(events), llm, mcp))
}

fn decode_trace_cursor(c: &str) -> Result<(i64, Id), Problem> {
    decode_cursor(c)
}

/// Eine Seite der Zeitleiste lesen und in API-Einträge umwandeln.
async fn trace_page(
    st: &crate::AdminState,
    p: &Principal,
    dir: &Directory,
    row: &RunRow,
    kinds: &(Option<Vec<String>>, bool, bool),
    after: Option<(i64, Id)>,
    limit: u32,
) -> Result<(Vec<RunTraceEntry>, Option<(i64, Id)>, bool), Problem> {
    use aigw_store::runs::{TraceItem, TraceQuery};
    let page = st
        .store
        .run_trace(&TraceQuery {
            run_id: row.id,
            event_kinds: kinds.0.clone(),
            llm: kinds.1,
            mcp: kinds.2,
            after,
            limit: limit + 1,
        })
        .await?;
    let more = page.items.len() > limit as usize;
    let requests = page.requests;
    let run_id = row.id.to_string();
    let mut last = None;
    let mut out = Vec::with_capacity(page.items.len().min(limit as usize));
    // Anfrage nur zeigen, wenn die Rolle sie lesen darf (wie im Log-Explorer).
    let readable = |r: &aigw_store::observe::RequestLogRow| {
        p.can(
            Permission::Read,
            &dir.target_of(r.team_id.as_deref(), r.organization_id.as_deref()),
        )
    };
    let to_item = |r: aigw_store::observe::RequestLogRow| {
        let ip = crate::analytics::may_see_ip(p, &r, dir);
        Box::new(crate::analytics::item(r, false, dir, ip))
    };
    for it in page.items.into_iter().take(limit as usize) {
        last = Some(it.key());
        match it {
            TraceItem::Event(e) => {
                let request = e
                    .request_id
                    .as_ref()
                    .and_then(|id| requests.get(id).cloned())
                    .filter(|r| readable(r))
                    .map(to_item);
                out.push(RunTraceEntry {
                    id: e.id.to_string(),
                    run_id: run_id.clone(),
                    at: rfc3339(e.at_ms),
                    kind: e.kind,
                    source: RunTraceSource::Event,
                    server: e.server,
                    tool: e.tool,
                    request_id: e.request_id,
                    actor: e.actor,
                    data: e.data,
                    request,
                });
            }
            TraceItem::Request(r) => {
                let r = *r;
                if !readable(&r) {
                    continue;
                }
                let kind = if r.endpoint == "mcp" {
                    KIND_MCP
                } else {
                    KIND_LLM
                };
                let id = r.id.clone();
                let at = rfc3339(r.at);
                let item = to_item(r);
                out.push(RunTraceEntry {
                    id: id.clone(),
                    run_id: run_id.clone(),
                    at,
                    kind: kind.to_owned(),
                    source: RunTraceSource::RequestLog,
                    server: None,
                    tool: None,
                    request_id: Some(id),
                    actor: None,
                    data: None,
                    request: Some(item),
                });
            }
        }
    }
    Ok((out, last, more))
}

/// Zeitleiste eines Laufs: Lauf-Ereignisse und Request-Log (LLM- und MCP-Aufrufe) gemeinsam,
/// älteste zuerst, paginiert.
#[utoipa::path(
    get, path = "/admin/api/v1/runs/{id}/trace", tag = "runs",
    params(("id" = String, Path, description = "Lauf-ID"), RunTraceQuery),
    responses(
        (status = 200, description = "Seite der Zeitleiste", body = RunTrace),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn get_run_trace(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    q: Result<Query<RunTraceQuery>, QueryRejection>,
) -> ApiResult {
    let Query(q) = q?;
    let limit = q.limit.unwrap_or(TRACE_DEFAULT_LIMIT);
    if limit == 0 || limit > TRACE_MAX_LIMIT {
        return Err(Problem::bad_request(format!("limit: 1–{TRACE_MAX_LIMIT}")));
    }
    let kinds = parse_kinds(q.kind.as_deref())?;
    let after = q.cursor.as_deref().map(decode_trace_cursor).transpose()?;
    let row = load(&st, &p, &id, Permission::Read).await?;
    let dir = Directory::load(&st.store).await?;
    let (items, last, more) = trace_page(&st, &p, &dir, &row, &kinds, after, limit).await?;
    let next_cursor = more
        .then(|| last.map(|(at, id)| encode_cursor(at, id)))
        .flatten();
    Ok(json_with(
        StatusCode::OK,
        None,
        &RunTrace {
            run: Run::from_row(row, now_ms()),
            items,
            next_cursor,
        },
    ))
}

/// Export der Zeitleiste (JSON oder NDJSON, höchstens 100 000 Einträge) – auditiert.
#[utoipa::path(
    get, path = "/admin/api/v1/runs/{id}/trace/export", tag = "runs",
    params(("id" = String, Path, description = "Lauf-ID"), RunTraceExportQuery),
    responses(
        (status = 200, description = "Zeitleiste als Datei (`format=json`: `{run, items}`; \
            `format=ndjson`: je Zeile ein RunTraceEntry, erste Zeile `kind: run`)",
            content(
                (RunTrace = "application/json"),
                (RunTraceEntry = "application/x-ndjson"),
            )),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn export_run_trace(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    q: Result<Query<RunTraceExportQuery>, QueryRejection>,
) -> Result<axum::response::Response, Problem> {
    use axum::response::IntoResponse as _;
    let Query(q) = q?;
    let format = q.format.unwrap_or_default();
    let kinds = parse_kinds(q.kind.as_deref())?;
    let row = load(&st, &p, &id, Permission::Read).await?;
    let dir = Directory::load(&st.store).await?;
    let mut items = Vec::new();
    let mut after = None;
    let mut truncated = false;
    loop {
        let (page, last, more) =
            trace_page(&st, &p, &dir, &row, &kinds, after, TRACE_MAX_LIMIT).await?;
        items.extend(page);
        if items.len() >= TRACE_MAX_EXPORT {
            truncated = more || items.len() > TRACE_MAX_EXPORT;
            items.truncate(TRACE_MAX_EXPORT);
            break;
        }
        if !more {
            break;
        }
        after = last;
    }
    st.store
        .record_audit_event_scoped(
            &AuditEvent {
                actor: p.actor().to_owned(),
                action: "export".into(),
                kind: "run".into(),
                object_id: Some(row.id),
                object_name: Some(row.api_key_name.clone()),
                details: Some(serde_json::json!({
                    "runId": row.id,
                    "format": match format { TraceExportFormat::Json => "json", TraceExportFormat::Ndjson => "ndjson" },
                    "kind": q.kind,
                    "entries": items.len(),
                    "truncated": truncated,
                })),
            },
            row.organization_name.as_deref(),
            row.team_name.as_deref(),
        )
        .await?;
    let run = Run::from_row(row, now_ms());
    let file = format!("run-{}", run.id);
    let (body, ctype, ext) = match format {
        TraceExportFormat::Json => (
            serde_json::to_vec(&serde_json::json!({
                "run": run, "items": items, "truncated": truncated,
            }))
            .map_err(|_| Problem::internal())?,
            "application/json",
            "json",
        ),
        TraceExportFormat::Ndjson => {
            let mut out = Vec::new();
            let head = RunTraceEntry {
                id: run.id.to_string(),
                run_id: run.id.to_string(),
                at: run.created_at.clone(),
                kind: "run".into(),
                source: RunTraceSource::Run,
                server: None,
                tool: None,
                request_id: None,
                actor: None,
                data: Some(serde_json::json!({"run": run, "truncated": truncated})),
                request: None,
            };
            for e in std::iter::once(&head).chain(items.iter()) {
                serde_json::to_writer(&mut out, e).map_err(|_| Problem::internal())?;
                out.push(b'\n');
            }
            (out, crate::audit::NDJSON, "ndjson")
        }
    };
    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, ctype.to_owned()),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}.{ext}\""),
            ),
            (axum::http::header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    )
        .into_response())
}

/// Routen.
pub(crate) fn router() -> axum::Router<crate::AdminState> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(RUNS_PATH, get(list_runs).post(issue_run))
        .route("/admin/api/v1/runs:revoke-all", post(revoke_all_runs))
        .route("/admin/api/v1/runs/{id}", get(get_run))
        .route("/admin/api/v1/runs/{id}/trace", get(get_run_trace))
        .route(
            "/admin/api/v1/runs/{id}/trace/export",
            get(export_run_trace),
        )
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
