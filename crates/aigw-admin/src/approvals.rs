// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Freigabeanträge für schreibende Tool-Aufrufe (AIGW-132): Liste mit Filtern, Detail mit den
//! kanonischen Argumenten und ihrem SHA-256, Freigeben/Ablehnen mit Kommentar.
//!
//! **Vier-Augen-Prinzip:** entscheiden darf, wer Keys im Bereich des Antrags ändern darf
//! (`admin`, `org-admin`, `team-admin` im Team) – aber **nicht** das Subjekt des Laufs und nicht
//! der Inhaber des Keys (`ApiKeySpec.user`). Admin-API-Keys zählen als die Person, die sie
//! angelegt hat (wie AIGW-106). Entscheidungen sind auditiert (`kind: approval`), lösen den
//! Webhook `approval.decided` aus und sind auch im Modus „nur YAML“ erlaubt (Betrieb).
//!
//! Gesperrte oder abgelaufene Läufe: keine Freigabe (`409`); die Datenebene führt ohnehin
//! nichts aus (Laufzustand je Aufruf aus der Datenbank).

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use aigw_core::approvals::{ApprovalStatus, MAX_COMMENT_LEN};
use aigw_core::resource::{Id, TeamSpec};
use aigw_store::AuditEvent;
use aigw_store::approvals::{ApprovalListQuery, ApprovalRow, DecideOutcome};
use axum::Json;
use axum::extract::rejection::QueryRejection;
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

/// Pfadpräfix der Freigabeanträge.
pub const APPROVALS_PATH: &str = "/admin/api/v1/approvals";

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

/// Ein Freigabeantrag.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    /// Antrag.
    #[schema(value_type = String, format = Uuid)]
    pub id: Id,
    /// Wirksamer Zustand.
    pub status: ApprovalStatus,
    /// Lauf (fehlt: Aufruf ohne Laufkennung, an den Key gebunden).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Uuid)]
    pub run_id: Option<Id>,
    /// API-Key (Name beim Antrag).
    pub api_key: String,
    /// Inhaber des Keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_user: Option<String>,
    /// Team.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    /// Organisation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Mensch, in dessen Auftrag der Lauf läuft.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Auslöser (z. B. Ticket).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_ref: Option<String>,
    /// MCP-Server.
    pub server: String,
    /// Tool (Name beim Upstream).
    pub tool: String,
    /// Argumente (kanonisch nach RFC 8785, als JSON).
    #[schema(value_type = Object)]
    pub arguments: serde_json::Value,
    /// SHA-256 der kanonischen Argumente (hex).
    pub args_hash: String,
    /// Einstufung: Quelle.
    pub source: String,
    /// Einstufung: Wirkung.
    pub effect: String,
    /// Regel, die die Freigabe verlangt.
    pub rule: String,
    /// Begründung.
    pub reason: String,
    /// Request-ID des auslösenden Aufrufs (Log-Explorer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Angelegt.
    pub created_at: String,
    /// Ablauf.
    pub expires_at: String,
    /// Entschieden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    /// Entschieden von.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Kommentar zur Entscheidung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Ausgeführt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<String>,
    /// Request-ID der Ausführung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_request_id: Option<String>,
    /// Darf die anfragende Person entscheiden? (offen, Recht im Bereich, Vier-Augen-Prinzip)
    pub can_decide: bool,
    /// Warum nicht (Hinweis für die UI).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decide_hint: Option<String>,
}

/// Seite der Anträge.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalList {
    /// Anträge (neueste zuerst).
    pub items: Vec<Approval>,
    /// Fortsetzung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Filter der Liste.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query, rename_all = "camelCase")]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Wirksamer Zustand.
    pub status: Option<ApprovalStatus>,
    /// `true`: nur offene (wartend, nicht abgelaufen); `false`: nur erledigte.
    pub open: Option<bool>,
    /// Lauf.
    pub run_id: Option<String>,
    /// API-Key (Name).
    pub api_key: Option<String>,
    /// Team (Name).
    pub team: Option<String>,
    /// MCP-Server.
    pub server: Option<String>,
    /// Tool.
    pub tool: Option<String>,
}

/// Entscheidung (Freigeben oder Ablehnen).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalDecision {
    /// Kommentar (Audit, Webhook; bei Ablehnung sieht ihn der Agent).
    #[serde(default)]
    pub comment: Option<String>,
}

fn target(r: &ApprovalRow) -> Target {
    match (&r.organization_name, &r.team_name) {
        (Some(o), Some(t)) => Target::in_team(o.clone(), t.clone()),
        (Some(o), None) => Target::InOrganization(o.clone()),
        _ => Target::Global,
    }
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

/// Kennungen der anfragenden Person für den Vergleich mit Subjekt und Key-Inhaber
/// (`user:<name>` → `name`, dazu E-Mail der Session), klein geschrieben.
fn identities(person: &str, p: &Principal) -> Vec<String> {
    let mut out = vec![person.to_lowercase()];
    if let Some(n) = person.strip_prefix("user:") {
        out.push(n.to_lowercase());
    }
    if let Some(e) = &p.email {
        out.push(e.to_lowercase());
    }
    out
}

/// Darf `p` (Person `person`) den Antrag entscheiden? `Err` mit Begründung (`403`).
fn may_decide(p: &Principal, person: &str, r: &ApprovalRow) -> Result<(), Problem> {
    let t = target(r);
    if !p.can(Permission::Write, &t) {
        return Err(Problem::forbidden(
            "Entscheiden darf nur, wer Keys im Bereich des Antrags ändern darf",
        ));
    }
    let ids = identities(person, p);
    let hit = |v: &Option<String>| {
        v.as_deref()
            .is_some_and(|v| ids.iter().any(|i| *i == v.to_lowercase()))
    };
    if hit(&r.subject) {
        return Err(Problem::forbidden(
            "Vier-Augen-Prinzip: das Subjekt des Laufs kann den eigenen Aufruf nicht freigeben",
        ));
    }
    if hit(&r.api_key_user) {
        return Err(Problem::forbidden(
            "Vier-Augen-Prinzip: der Inhaber des Keys kann den eigenen Aufruf nicht freigeben",
        ));
    }
    Ok(())
}

fn view(r: ApprovalRow, now: i64, decide: Result<(), String>) -> Approval {
    let status = r.status.effective(r.expires_at, now);
    let (can_decide, decide_hint) = if status != ApprovalStatus::Pending {
        (false, None)
    } else {
        match decide {
            Ok(()) => (true, None),
            Err(h) => (false, Some(h)),
        }
    };
    Approval {
        id: r.id,
        status,
        run_id: r.run_id,
        api_key: r.api_key_name,
        api_key_user: r.api_key_user,
        team: r.team_name,
        organization: r.organization_name,
        subject: r.subject,
        agent: r.agent,
        trigger_ref: r.trigger_ref,
        server: r.server,
        tool: r.tool,
        arguments: serde_json::from_str(&r.arguments)
            .unwrap_or(serde_json::Value::String(r.arguments)),
        args_hash: r.args_hash,
        source: r.source,
        effect: r.effect,
        rule: r.rule,
        reason: r.reason,
        request_id: r.request_id,
        created_at: rfc3339(r.created_at),
        expires_at: rfc3339(r.expires_at),
        decided_at: r.decided_at.map(rfc3339),
        decided_by: r.decided_by,
        comment: r.decision_comment,
        executed_at: r.executed_at.map(rfc3339),
        executed_request_id: r.executed_request_id,
        can_decide,
        decide_hint,
    }
}

fn decide_check(p: &Principal, person: &str, r: &ApprovalRow) -> Result<(), String> {
    may_decide(p, person, r).map_err(|e| e.detail.unwrap_or_default())
}

/// Listet Freigabeanträge (neueste zuerst).
#[utoipa::path(
    get, path = "/admin/api/v1/approvals", tag = "approvals", params(ApprovalQuery),
    responses(
        (status = 200, description = "Seite", body = ApprovalList),
        (status = 400, description = "Ungültige Parameter", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unbekannter Key oder unbekanntes Team", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn list_approvals(
    State(st): St,
    Extension(p): Extension<Principal>,
    q: Result<Query<ApprovalQuery>, QueryRejection>,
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
    let run_id = q
        .run_id
        .as_deref()
        .map(|r| {
            r.parse::<Id>()
                .map_err(|_| Problem::bad_request("runId: keine UUID"))
        })
        .transpose()?;
    let now = now_ms();
    let rows = st
        .store
        .list_approvals(&ApprovalListQuery {
            status: q.status,
            open: q.open,
            run_id,
            api_key_id,
            team_id,
            server: q.server.clone(),
            tool: q.tool.clone(),
            scopes: crate::runs::scopes(&p),
            before: q.cursor.as_deref().map(decode_cursor).transpose()?,
            limit: limit + 1,
            now_ms: now,
        })
        .await?;
    let more = rows.len() > limit as usize;
    let mut items: Vec<ApprovalRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = more
        .then(|| items.last().map(|r| encode_cursor(r.created_at, r.id)))
        .flatten();
    items.retain(|r| p.can(Permission::Read, &target(r)));
    let person = crate::wasm_modules::person_of(&st, &p).await?;
    Ok(json_with(
        StatusCode::OK,
        None,
        &ApprovalList {
            items: items
                .into_iter()
                .map(|r| {
                    let d = decide_check(&p, &person, &r);
                    view(r, now, d)
                })
                .collect(),
            next_cursor,
        },
    ))
}

async fn load(st: &crate::AdminState, p: &Principal, id: &str) -> Result<ApprovalRow, Problem> {
    let nf = || Problem::not_found(format!("Freigabeantrag {id} nicht gefunden"));
    let id: Id = id.parse().map_err(|_| nf())?;
    let row = st.store.get_approval(id).await?.ok_or_else(nf)?;
    if !p.can(Permission::Read, &target(&row)) {
        // Fremde Anträge sind nicht sichtbar.
        return Err(nf());
    }
    Ok(row)
}

/// Detail eines Antrags mit Argumenten und Hash.
#[utoipa::path(
    get, path = "/admin/api/v1/approvals/{id}", tag = "approvals",
    params(("id" = String, Path, description = "Antrag")),
    responses(
        (status = 200, description = "Antrag", body = Approval),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn get_approval(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult {
    let row = load(&st, &p, &id).await?;
    let person = crate::wasm_modules::person_of(&st, &p).await?;
    let d = decide_check(&p, &person, &row);
    Ok(json_with(StatusCode::OK, None, &view(row, now_ms(), d)))
}

async fn decide(
    st: crate::AdminState,
    p: Principal,
    id: String,
    body: Option<Json<ApprovalDecision>>,
    approve: bool,
) -> ApiResult {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let comment = req
        .comment
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if comment.is_some_and(|c| {
        c.chars().count() > MAX_COMMENT_LEN
            || c.chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
    }) {
        return Err(Problem::bad_request(format!(
            "comment: höchstens {MAX_COMMENT_LEN} Zeichen ohne Steuerzeichen"
        )));
    }
    let row = load(&st, &p, &id).await?;
    let person = crate::wasm_modules::person_of(&st, &p).await?;
    may_decide(&p, &person, &row)?;
    let now = now_ms();
    // Gesperrter oder abgelaufener Lauf: nichts mehr freigeben.
    if approve && let Some(run) = row.run_id {
        match st.store.get_run(run).await? {
            Some(r) if r.revoked_at.is_some() => {
                return Err(Problem::conflict("Lauf gesperrt – keine Freigabe möglich"));
            }
            Some(r) if r.expires_at <= now => {
                return Err(Problem::conflict(
                    "Lauf abgelaufen – keine Freigabe möglich",
                ));
            }
            None => {
                return Err(Problem::conflict("Lauf unbekannt – keine Freigabe möglich"));
            }
            Some(_) => {}
        }
    }
    let decided = match st
        .store
        .decide_approval(row.id, approve, p.actor(), comment, now)
        .await?
    {
        DecideOutcome::Decided(r) => r,
        DecideOutcome::NotPending(r) => {
            let s = r.status.effective(r.expires_at, now);
            return Err(Problem::conflict(format!(
                "Antrag ist nicht mehr offen (Zustand {})",
                s.as_str()
            )));
        }
        DecideOutcome::NotFound => {
            return Err(Problem::not_found(format!(
                "Freigabeantrag {id} nicht gefunden"
            )));
        }
    };
    let action = if approve { "approve" } else { "reject" };
    st.store
        .record_audit_event_scoped(
            &AuditEvent {
                actor: p.actor().to_owned(),
                action: action.into(),
                kind: "approval".into(),
                object_id: Some(decided.id),
                object_name: Some(format!("{}__{}", decided.server, decided.tool)),
                details: Some(serde_json::json!({
                    "approvalId": decided.id,
                    "runId": decided.run_id,
                    "apiKey": decided.api_key_name,
                    "server": decided.server,
                    "tool": decided.tool,
                    "argsHash": decided.args_hash,
                    "comment": comment,
                })),
            },
            decided.organization_name.as_deref(),
            decided.team_name.as_deref(),
        )
        .await?;
    if let Some(m) = &st.approvals.metrics {
        m.note_approval_decision(approve);
    }
    if let Some(emit) = &st.approvals.emit {
        emit(
            "approval.decided",
            serde_json::json!({
                "approvalId": decided.id,
                "status": decided.status.as_str(),
                "decision": action,
                "decidedBy": p.actor(),
                "comment": comment,
                "runId": decided.run_id,
                "apiKey": decided.api_key_name,
                "team": decided.team_name,
                "organization": decided.organization_name,
                "subject": decided.subject,
                "agent": decided.agent,
                "triggerRef": decided.trigger_ref,
                "server": decided.server,
                "tool": decided.tool,
                "argsHash": decided.args_hash,
                "expiresAtMs": decided.expires_at,
            }),
        );
    }
    tracing::warn!(
        approval_id = %decided.id, run_id = ?decided.run_id, actor = p.actor(), decision = action,
        server = %decided.server, tool = %decided.tool, "Freigabeantrag entschieden"
    );
    let d = decide_check(&p, &person, &decided);
    Ok(json_with(StatusCode::OK, None, &view(decided, now, d)))
}

/// Gibt einen offenen Antrag frei: der Agent kann den Aufruf mit identischen Argumenten
/// danach genau einmal ausführen (bis zum Ablauf).
#[utoipa::path(
    post, path = "/admin/api/v1/approvals/{id}/approve", tag = "approvals",
    params(("id" = String, Path, description = "Antrag")),
    request_body(content = ApprovalDecision, description = "Kommentar (optional)"),
    responses(
        (status = 200, description = "Freigegeben", body = Approval),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung oder Vier-Augen-Prinzip", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Nicht mehr offen, Lauf gesperrt oder abgelaufen", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn approve(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<ApprovalDecision>>,
) -> ApiResult {
    decide(st, p, id, body, true).await
}

/// Lehnt einen offenen Antrag ab (der Agent sieht Ablehnung und Kommentar).
#[utoipa::path(
    post, path = "/admin/api/v1/approvals/{id}/reject", tag = "approvals",
    params(("id" = String, Path, description = "Antrag")),
    request_body(content = ApprovalDecision, description = "Kommentar (optional)"),
    responses(
        (status = 200, description = "Abgelehnt", body = Approval),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung oder Vier-Augen-Prinzip", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Nicht mehr offen", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("session" = []))
)]
pub(crate) async fn reject(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<ApprovalDecision>>,
) -> ApiResult {
    decide(st, p, id, body, false).await
}

/// Routen.
pub(crate) fn router() -> axum::Router<crate::AdminState> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(APPROVALS_PATH, get(list_approvals))
        .route("/admin/api/v1/approvals/{id}", get(get_approval))
        .route("/admin/api/v1/approvals/{id}/approve", post(approve))
        .route("/admin/api/v1/approvals/{id}/reject", post(reject))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip() {
        let id = aigw_core::resource::new_id();
        assert_eq!(decode_cursor(&encode_cursor(7, id)).unwrap(), (7, id));
    }
}
