// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Läufe der Lauf-Kontrolle (AIGW-129/131, Migration 0016): Tabelle `run` (Laufkennung,
//! Auslöser, Zustand, Sperre, Zähler) und append-only `run_event` (Zeitleiste, nur Metadaten).
//!
//! - [`RunStore`] für die Datenebene (Anlegen, Zustand, Flags, gepufferte Zähler/Ereignisse,
//!   Abgleich der Sperren, Aufräumen).
//! - Abfragen und Sperren für die Admin-API ([`Store::list_runs`], [`Store::get_run`],
//!   [`Store::run_events`], [`Store::revoke_run`], [`Store::revoke_runs`]).
//!
//! Flags sind nur setzbar (`UPDATE … SET tainted = TRUE`), nie rücksetzbar.

use std::fmt::Write as _;

use aigw_core::approvals::{ApprovalMatch, NewApproval};
use aigw_core::resource::Id;
use aigw_core::runs::{
    AutoSessionKind, BoxFuture, NewAutoRun, NewRun, RunCounts, RunEvent, RunEventKind, RunFlag,
    RunOrigin, RunStateRow, RunStore, TriggerKind,
};
use uuid::Uuid;

use crate::db::{DbRow, Q, Val};
use crate::{Store, StoreError};

/// Ein Lauf (Admin-API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    /// Lauf.
    pub id: Id,
    /// API-Key (ID).
    pub api_key_id: Id,
    /// API-Key (Name bei der Ausstellung).
    pub api_key_name: String,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// Team (Name).
    pub team_name: Option<String>,
    /// Organisation (ID).
    pub organization_id: Option<Id>,
    /// Organisation (Name).
    pub organization_name: Option<String>,
    /// Mensch, in dessen Auftrag.
    pub subject: Option<String>,
    /// Agent.
    pub agent: Option<String>,
    /// Art des Auslösers.
    pub trigger_kind: TriggerKind,
    /// Bezug des Auslösers.
    pub trigger_ref: Option<String>,
    /// Auslöser vertrauenswürdig.
    pub trigger_trusted: bool,
    /// Workload-Identität (falls mit Access-Token ausgestellt).
    pub workload: Option<serde_json::Value>,
    /// Ausgestellt (Unix-ms).
    pub created_at: i64,
    /// Ablauf (Unix-ms).
    pub expires_at: i64,
    /// Gesperrt (Unix-ms).
    pub revoked_at: Option<i64>,
    /// Gesperrt von.
    pub revoked_by: Option<String>,
    /// Grund der Sperre.
    pub revoke_reason: Option<String>,
    /// `tainted`.
    pub tainted: bool,
    /// Zeitpunkt `tainted`.
    pub tainted_at: Option<i64>,
    /// `sensitive`.
    pub sensitive: bool,
    /// Zeitpunkt `sensitive`.
    pub sensitive_at: Option<i64>,
    /// Tool-Aufrufe.
    pub tool_calls: i64,
    /// LLM-Anfragen.
    pub llm_calls: i64,
    /// Ablehnungen.
    pub denied: i64,
    /// Letzter Aufruf (Unix-ms).
    pub last_call_at: Option<i64>,
    /// Herkunft (`token` | `auto`, AIGW-163).
    pub origin: RunOrigin,
    /// Zuordnung eines automatischen Laufs.
    pub session_kind: Option<AutoSessionKind>,
    /// Gekürzter Hash der Session-/Gesprächskennung (automatischer Lauf).
    pub session_ref: Option<String>,
}

/// Zustandsfilter der Liste.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatusFilter {
    /// Nicht gesperrt und nicht abgelaufen.
    Active,
    /// Gesperrt.
    Revoked,
    /// Abgelaufen (nicht gesperrt).
    Expired,
}

/// Geltungsbereich einer eingeschränkten Rolle: Organisation, optional Team (Namen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunScope {
    /// Organisation (fehlt: nur nach Team).
    pub organization: Option<String>,
    /// Team (fehlt: die ganze Organisation).
    pub team: Option<String>,
}

/// Abfrage der Läufe (neueste zuerst, Keyset-Cursor).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunListQuery {
    /// API-Key (ID).
    pub api_key_id: Option<Id>,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// Zustand.
    pub status: Option<RunStatusFilter>,
    /// Nur `tainted` (`true`) bzw. nicht.
    pub tainted: Option<bool>,
    /// Nur `sensitive` (`true`) bzw. nicht.
    pub sensitive: Option<bool>,
    /// Bezug des Auslösers (genau; mit `*` am Ende: Präfix).
    pub trigger_ref: Option<String>,
    /// Agent (genau).
    pub agent: Option<String>,
    /// Subjekt (genau).
    pub subject: Option<String>,
    /// Ausgestellt ab (Unix-ms, einschließlich).
    pub from_ms: Option<i64>,
    /// Ausgestellt vor (Unix-ms, ausschließlich).
    pub to_ms: Option<i64>,
    /// Nur Läufe mit (`true`) bzw. ohne (`false`) Ablehnungen.
    pub denied: Option<bool>,
    /// Herkunft (`token` | `auto`, AIGW-163).
    pub origin: Option<RunOrigin>,
    /// Eingeschränkte Rolle: nur diese Bereiche (`None` = alle).
    pub scopes: Option<Vec<RunScope>>,
    /// Cursor: (created_at, id) des letzten Eintrags der vorigen Seite.
    pub before: Option<(i64, Id)>,
    /// Seitengröße.
    pub limit: u32,
    /// Bezugszeitpunkt für aktiv/abgelaufen (Unix-ms).
    pub now_ms: i64,
}

/// Filter für den Not-Aus (`revoke_runs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunRevokeTarget {
    /// Alle aktiven Läufe eines API-Keys.
    ApiKey(Id),
    /// Alle aktiven Läufe eines Teams.
    Team(Id),
}

const RUN_COLUMNS: &str = "id, api_key_id, api_key_name, team_id, team_name, organization_id, \
    organization_name, subject, agent, trigger_kind, trigger_ref, trigger_trusted, workload, \
    created_at, expires_at, revoked_at, revoked_by, revoke_reason, tainted, tainted_at, \
    sensitive, sensitive_at, tool_calls, llm_calls, denied, last_call_at, origin, session_kind, \
    session_ref";

fn run_from_row(r: &DbRow) -> Result<RunRow, StoreError> {
    let kind = r.text("trigger_kind")?;
    Ok(RunRow {
        id: r.uuid("id")?,
        api_key_id: r.uuid("api_key_id")?,
        api_key_name: r.text("api_key_name")?,
        team_id: r.opt_uuid("team_id")?,
        team_name: r.opt_text("team_name")?,
        organization_id: r.opt_uuid("organization_id")?,
        organization_name: r.opt_text("organization_name")?,
        subject: r.opt_text("subject")?,
        agent: r.opt_text("agent")?,
        trigger_kind: TriggerKind::parse(&kind)
            .ok_or_else(|| StoreError::Corrupt(format!("run.trigger_kind: {kind:?}")))?,
        trigger_ref: r.opt_text("trigger_ref")?,
        trigger_trusted: r.bool("trigger_trusted")?,
        workload: r.opt_json_value("workload")?.filter(|v| !v.is_null()),
        created_at: r.ms("created_at")?,
        expires_at: r.ms("expires_at")?,
        revoked_at: r.opt_ms("revoked_at")?,
        revoked_by: r.opt_text("revoked_by")?,
        revoke_reason: r.opt_text("revoke_reason")?,
        tainted: r.bool("tainted")?,
        tainted_at: r.opt_ms("tainted_at")?,
        sensitive: r.bool("sensitive")?,
        sensitive_at: r.opt_ms("sensitive_at")?,
        tool_calls: r.i64("tool_calls")?,
        llm_calls: r.i64("llm_calls")?,
        denied: r.i64("denied")?,
        last_call_at: r.opt_ms("last_call_at")?,
        origin: {
            let o = r.text("origin")?;
            RunOrigin::parse(&o).ok_or_else(|| StoreError::Corrupt(format!("run.origin: {o:?}")))?
        },
        session_kind: r
            .opt_text("session_kind")?
            .map(|k| {
                AutoSessionKind::parse(&k)
                    .ok_or_else(|| StoreError::Corrupt(format!("run.session_kind: {k:?}")))
            })
            .transpose()?,
        session_ref: r.opt_text("session_ref")?,
    })
}

fn event_from_row(r: &DbRow) -> Result<RunEvent, StoreError> {
    let kind = r.text("kind")?;
    Ok(RunEvent {
        id: r.uuid("id")?,
        run_id: r.uuid("run_id")?,
        at_ms: r.ms("at")?,
        kind: RunEventKind::parse(&kind)
            .ok_or_else(|| StoreError::Corrupt(format!("run_event.kind: {kind:?}")))?,
        server: r.opt_text("server")?,
        tool: r.opt_text("tool")?,
        request_id: r.opt_uuid_text("request_id")?,
        actor: r.opt_text("actor")?,
        data: r.opt_json_value("data")?.filter(|v| !v.is_null()),
    })
}

pub(crate) fn event_query(ev: &RunEvent) -> Result<Q, StoreError> {
    Ok(Q::new(
        "INSERT INTO run_event (id, run_id, at, kind, server, tool, request_id, actor, data) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(Val::uuid(ev.id))
    .bind(Val::uuid(ev.run_id))
    .bind(Val::ms(ev.at_ms))
    .bind(Val::text(ev.kind.as_str()))
    .bind(Val::Text(ev.server.clone()))
    .bind(Val::Text(ev.tool.clone()))
    // Request-IDs sind UUIDv7; Fremdformate werden nicht gespeichert.
    .bind(Val::Uuid(
        ev.request_id.as_deref().and_then(|s| Uuid::parse_str(s).ok()),
    ))
    .bind(Val::Text(ev.actor.clone()))
    .bind(Val::Json(ev.data.clone())))
}

impl Store {
    /// Legt einen Lauf an (siehe [`RunStore::create_run`]).
    pub async fn create_run(&self, run: &NewRun) -> Result<(), StoreError> {
        let c = &run.claims;
        // Ausstellung auf die Millisekunde (Zeitleiste); die Kennung selbst trägt Sekunden.
        let now = i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .unwrap_or(i64::MAX);
        let created = c.issued_at.saturating_mul(1000).max(now);
        let mut tx = self.pool.begin().await?;
        Q::new(
            "INSERT INTO run (id, api_key_id, api_key_name, team_id, team_name, \
             organization_id, organization_name, subject, agent, trigger_kind, trigger_ref, \
             trigger_trusted, workload, created_at, expires_at, tainted, tainted_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(Val::uuid(c.run_id))
        .bind(Val::uuid(c.api_key_id))
        .bind(Val::text(run.api_key_name.clone()))
        .bind(Val::Uuid(c.team_id))
        .bind(Val::Text(run.team_name.clone()))
        .bind(Val::Uuid(run.organization_id))
        .bind(Val::Text(run.organization_name.clone()))
        .bind(Val::Text(c.subject.clone()))
        .bind(Val::Text(c.agent.clone()))
        .bind(Val::text(c.trigger_kind.as_str()))
        .bind(Val::Text(c.trigger_ref.clone()))
        .bind(Val::bool(c.trusted))
        .bind(Val::Json(
            run.workload
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?,
        ))
        .bind(Val::ms(created))
        .bind(Val::ms(c.expires_at.saturating_mul(1000)))
        .bind(Val::bool(!c.trusted))
        .bind(Val::Ms((!c.trusted).then_some(created)))
        .execute(&mut tx)
        .await?;
        let mut issued = RunEvent::new(c.run_id, RunEventKind::Issued, created);
        issued.data = Some(serde_json::json!({
            "trigger": {"kind": c.trigger_kind.as_str(), "ref": c.trigger_ref, "trusted": c.trusted},
            "expiresAt": c.expires_at.saturating_mul(1000),
        }));
        event_query(&issued)?.execute(&mut tx).await?;
        if !c.trusted {
            let mut t = RunEvent::new(c.run_id, RunEventKind::Tainted, created);
            t.data = Some(serde_json::json!({"source": "trigger"}));
            event_query(&t)?.execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Legt automatische Läufe an bzw. verlängert sie (siehe [`RunStore::upsert_auto_runs`]).
    pub async fn upsert_auto_runs(&self, runs: &[NewAutoRun]) -> Result<(), StoreError> {
        if runs.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for r in runs {
            Q::new(
                "INSERT INTO run (id, api_key_id, api_key_name, team_id, team_name, \
                 organization_id, organization_name, agent, trigger_kind, trigger_trusted, \
                 workload, created_at, expires_at, origin, session_kind, session_ref) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
                 ON CONFLICT (id) DO UPDATE SET expires_at = CASE \
                 WHEN run.expires_at < excluded.expires_at THEN excluded.expires_at \
                 ELSE run.expires_at END",
            )
            .bind(Val::uuid(r.id))
            .bind(Val::uuid(r.api_key_id))
            .bind(Val::text(r.api_key_name.clone()))
            .bind(Val::Uuid(r.team_id))
            .bind(Val::Text(r.team_name.clone()))
            .bind(Val::Uuid(r.organization_id))
            .bind(Val::Text(r.organization_name.clone()))
            .bind(Val::Text(r.client.clone()))
            .bind(Val::text(TriggerKind::Manual.as_str()))
            .bind(Val::bool(true))
            .bind(Val::Json(
                r.workload
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()?,
            ))
            .bind(Val::ms(r.started_ms))
            .bind(Val::ms(r.expires_ms))
            .bind(Val::text(RunOrigin::Auto.as_str()))
            .bind(Val::text(r.session_kind.as_str()))
            .bind(Val::text(r.session_ref.clone()))
            .execute(&mut tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Zustand eines Laufs.
    pub async fn run_state(&self, id: Id) -> Result<Option<RunStateRow>, StoreError> {
        let row = Q::new("SELECT tainted, sensitive, revoked_at FROM run WHERE id = $1")
            .bind(Val::uuid(id))
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| {
            Ok(RunStateRow {
                tainted: r.bool("tainted")?,
                sensitive: r.bool("sensitive")?,
                revoked: r.opt_ms("revoked_at")?.is_some(),
            })
        })
        .transpose()
    }

    /// Setzt ein Flag (idempotent) und schreibt `event`, falls es neu gesetzt wurde.
    pub async fn set_run_flag(
        &self,
        id: Id,
        flag: RunFlag,
        event: &RunEvent,
    ) -> Result<bool, StoreError> {
        let (col, at) = match flag {
            RunFlag::Tainted => ("tainted", "tainted_at"),
            RunFlag::Sensitive => ("sensitive", "sensitive_at"),
        };
        let mut tx = self.pool.begin().await?;
        let n = Q::new(format!(
            "UPDATE run SET {col} = $1, {at} = $2 WHERE id = $3 AND {col} = $4"
        ))
        .bind(Val::bool(true))
        .bind(Val::ms(event.at_ms))
        .bind(Val::uuid(id))
        .bind(Val::bool(false))
        .execute(&mut tx)
        .await?;
        if n == 1 {
            event_query(event)?.execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(n == 1)
    }

    /// Schreibt Zähler und Ereignisse in einer Transaktion. Ereignisse zu unbekannten Läufen
    /// (z. B. bereits aufgeräumt) werden übersprungen.
    pub async fn record_run_batch(
        &self,
        counts: &[(Id, RunCounts)],
        events: &[RunEvent],
    ) -> Result<(), StoreError> {
        if counts.is_empty() && events.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for (id, c) in counts {
            Q::new(
                "UPDATE run SET tool_calls = tool_calls + $1, llm_calls = llm_calls + $2, \
                 denied = denied + $3, \
                 last_call_at = CASE WHEN last_call_at IS NULL OR last_call_at < $4 \
                 THEN $4 ELSE last_call_at END WHERE id = $5",
            )
            .bind(Val::int(i64::try_from(c.tool_calls).unwrap_or(i64::MAX)))
            .bind(Val::int(i64::try_from(c.llm_calls).unwrap_or(i64::MAX)))
            .bind(Val::int(i64::try_from(c.denied).unwrap_or(i64::MAX)))
            .bind(Val::ms(c.last_call_ms))
            .bind(Val::uuid(*id))
            .execute(&mut tx)
            .await?;
        }
        for ev in events {
            // Nur für existierende Läufe (Fremdschlüssel): INSERT … SELECT statt Fehler.
            let mut q = event_query(ev)?;
            q.sql = q.sql.replace(
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                "SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 \
                 WHERE EXISTS (SELECT 1 FROM run WHERE id = $10)",
            );
            q.bind(Val::uuid(ev.run_id)).execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Seit `since_ms` gesperrte Läufe: (ID, Ablauf in Unix-ms).
    pub async fn runs_revoked_since(&self, since_ms: i64) -> Result<Vec<(Id, i64)>, StoreError> {
        Q::new("SELECT id, expires_at FROM run WHERE revoked_at >= $1")
            .bind(Val::ms(since_ms))
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| Ok((r.uuid("id")?, r.ms("expires_at")?)))
            .collect()
    }

    /// Löscht Läufe, die vor `before_ms` abgelaufen sind (Ereignisse per Fremdschlüssel).
    pub async fn purge_runs(&self, before_ms: i64) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await?;
        // SQLite ohne `PRAGMA foreign_keys` löscht nicht kaskadierend – ausdrücklich.
        Q::new("DELETE FROM run_event WHERE run_id IN (SELECT id FROM run WHERE expires_at < $1)")
            .bind(Val::ms(before_ms))
            .execute(&mut tx)
            .await?;
        // Freigabeanträge laufen spätestens mit ihrem Lauf ab (AIGW-132).
        Q::new("DELETE FROM tool_approval WHERE expires_at < $1")
            .bind(Val::ms(before_ms))
            .execute(&mut tx)
            .await?;
        let n = Q::new("DELETE FROM run WHERE expires_at < $1")
            .bind(Val::ms(before_ms))
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(n)
    }

    /// Läufe (neueste zuerst).
    pub async fn list_runs(&self, q: &RunListQuery) -> Result<Vec<RunRow>, StoreError> {
        let mut query = Q::new(String::new());
        let mut sql = format!("SELECT {RUN_COLUMNS} FROM run WHERE 1 = 1");
        if let Some(id) = q.api_key_id {
            let _ = write!(sql, " AND api_key_id = {}", query.arg(Val::uuid(id)));
        }
        if let Some(id) = q.team_id {
            let _ = write!(sql, " AND team_id = {}", query.arg(Val::uuid(id)));
        }
        match q.status {
            Some(RunStatusFilter::Active) => {
                let _ = write!(
                    sql,
                    " AND revoked_at IS NULL AND expires_at > {}",
                    query.arg(Val::ms(q.now_ms))
                );
            }
            Some(RunStatusFilter::Revoked) => sql.push_str(" AND revoked_at IS NOT NULL"),
            Some(RunStatusFilter::Expired) => {
                let _ = write!(
                    sql,
                    " AND revoked_at IS NULL AND expires_at <= {}",
                    query.arg(Val::ms(q.now_ms))
                );
            }
            None => {}
        }
        if let Some(t) = q.tainted {
            let _ = write!(sql, " AND tainted = {}", query.arg(Val::bool(t)));
        }
        if let Some(s) = q.sensitive {
            let _ = write!(sql, " AND sensitive = {}", query.arg(Val::bool(s)));
        }
        if let Some(r) = &q.trigger_ref {
            match r.strip_suffix('*') {
                Some(prefix) => {
                    // Präfix ohne LIKE-Sonderzeichen und unabhängig von der Sortierfolge.
                    // Länge als Literal (Zahl aus dem Code; Postgres kennt kein
                    // substr(text, int, bigint)).
                    let n = prefix.chars().count();
                    let _ = write!(
                        sql,
                        " AND substr(trigger_ref, 1, {n}) = {}",
                        query.arg(Val::text(prefix))
                    );
                }
                None => {
                    let _ = write!(
                        sql,
                        " AND trigger_ref = {}",
                        query.arg(Val::text(r.clone()))
                    );
                }
            }
        }
        if let Some(a) = &q.agent {
            let _ = write!(sql, " AND agent = {}", query.arg(Val::text(a.clone())));
        }
        if let Some(s) = &q.subject {
            let _ = write!(sql, " AND subject = {}", query.arg(Val::text(s.clone())));
        }
        if let Some(f) = q.from_ms {
            let _ = write!(sql, " AND created_at >= {}", query.arg(Val::ms(f)));
        }
        if let Some(t) = q.to_ms {
            let _ = write!(sql, " AND created_at < {}", query.arg(Val::ms(t)));
        }
        match q.denied {
            Some(true) => sql.push_str(" AND denied > 0"),
            Some(false) => sql.push_str(" AND denied = 0"),
            None => {}
        }
        if let Some(o) = q.origin {
            let _ = write!(sql, " AND origin = {}", query.arg(Val::text(o.as_str())));
        }
        if let Some(scopes) = &q.scopes {
            if scopes.is_empty() {
                return Ok(Vec::new());
            }
            let mut parts = Vec::new();
            for s in scopes {
                let mut p = String::from("(1 = 1");
                if let Some(o) = &s.organization {
                    let _ = write!(
                        p,
                        " AND organization_name = {}",
                        query.arg(Val::text(o.clone()))
                    );
                }
                if let Some(t) = &s.team {
                    let _ = write!(p, " AND team_name = {}", query.arg(Val::text(t.clone())));
                }
                p.push(')');
                parts.push(p);
            }
            let _ = write!(sql, " AND ({})", parts.join(" OR "));
        }
        if let Some((at, id)) = q.before {
            let a = query.arg(Val::ms(at));
            let b = query.arg(Val::ms(at));
            let i = query.arg(Val::uuid(id));
            let _ = write!(
                sql,
                " AND (created_at < {a} OR (created_at = {b} AND id < {i}))"
            );
        }
        let _ = write!(
            sql,
            " ORDER BY created_at DESC, id DESC LIMIT {}",
            query.arg(Val::int(i64::from(q.limit.clamp(1, 1000))))
        );
        query.sql = sql;
        query
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(run_from_row)
            .collect()
    }

    /// Ein Lauf.
    pub async fn get_run(&self, id: Id) -> Result<Option<RunRow>, StoreError> {
        Q::new(format!("SELECT {RUN_COLUMNS} FROM run WHERE id = $1"))
            .bind(Val::uuid(id))
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(run_from_row)
            .transpose()
    }

    /// Ereignisse eines Laufs (älteste zuerst, höchstens `limit`).
    pub async fn run_events(&self, id: Id, limit: u32) -> Result<Vec<RunEvent>, StoreError> {
        Q::new(
            "SELECT id, run_id, at, kind, server, tool, request_id, actor, data FROM run_event \
             WHERE run_id = $1 ORDER BY at, id LIMIT $2",
        )
        .bind(Val::uuid(id))
        .bind(Val::int(i64::from(limit.clamp(1, 10_000))))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .filter_map(|r| match event_from_row(r) {
            // Arten neuerer Versionen (z. B. Freigaben) zeigt nur die Zeitleiste
            // ([`Store::run_trace`]) – hier überspringen statt den Lauf unlesbar zu machen.
            Err(StoreError::Corrupt(m)) if m.starts_with("run_event.kind") => None,
            other => Some(other),
        })
        .collect()
    }

    /// Sperrt einen Lauf. `None`: unbekannt; `Some(false)`: war schon gesperrt.
    pub async fn revoke_run(
        &self,
        id: Id,
        actor: &str,
        reason: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<bool>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "UPDATE run SET revoked_at = $1, revoked_by = $2, revoke_reason = $3 \
             WHERE id = $4 AND revoked_at IS NULL",
        )
        .bind(Val::ms(now_ms))
        .bind(Val::text(actor))
        .bind(Val::Text(reason.map(str::to_owned)))
        .bind(Val::uuid(id))
        .execute(&mut tx)
        .await?;
        if n == 0 {
            let exists = Q::new("SELECT 1 AS one FROM run WHERE id = $1")
                .bind(Val::uuid(id))
                .fetch_optional(&mut tx)
                .await?
                .is_some();
            tx.commit().await?;
            return Ok(exists.then_some(false));
        }
        let mut ev = RunEvent::new(id, RunEventKind::Revoked, now_ms);
        ev.actor = Some(actor.to_owned());
        ev.data = Some(serde_json::json!({"reason": reason, "scope": "run"}));
        event_query(&ev)?.execute(&mut tx).await?;
        // AIGW-140: Wartende des Laufs wecken (Warten endet).
        self.notify_signal(&mut tx, id).await?;
        tx.commit().await?;
        self.signal_local(id);
        Ok(Some(true))
    }

    /// Not-Aus: sperrt alle aktiven Läufe eines Keys bzw. Teams (nur ausgestellte – automatische
    /// Läufe tragen keine Laufkennung, AIGW-163). Liefert die IDs.
    pub async fn revoke_runs(
        &self,
        target: RunRevokeTarget,
        actor: &str,
        reason: Option<&str>,
        now_ms: i64,
    ) -> Result<Vec<Id>, StoreError> {
        let (col, id, scope) = match target {
            RunRevokeTarget::ApiKey(id) => ("api_key_id", id, "api-key"),
            RunRevokeTarget::Team(id) => ("team_id", id, "team"),
        };
        let mut tx = self.pool.begin().await?;
        let ids: Vec<Id> = Q::new(format!(
            "SELECT id FROM run WHERE {col} = $1 AND revoked_at IS NULL AND expires_at > $2 \
             AND origin = 'token'"
        ))
        .bind(Val::uuid(id))
        .bind(Val::ms(now_ms))
        .fetch_all(&mut tx)
        .await?
        .iter()
        .map(|r| r.uuid("id"))
        .collect::<Result<_, _>>()?;
        for run in &ids {
            Q::new(
                "UPDATE run SET revoked_at = $1, revoked_by = $2, revoke_reason = $3 \
                 WHERE id = $4 AND revoked_at IS NULL",
            )
            .bind(Val::ms(now_ms))
            .bind(Val::text(actor))
            .bind(Val::Text(reason.map(str::to_owned)))
            .bind(Val::uuid(*run))
            .execute(&mut tx)
            .await?;
            let mut ev = RunEvent::new(*run, RunEventKind::Revoked, now_ms);
            ev.actor = Some(actor.to_owned());
            ev.data = Some(serde_json::json!({"reason": reason, "scope": scope}));
            event_query(&ev)?.execute(&mut tx).await?;
            self.notify_signal(&mut tx, *run).await?;
        }
        tx.commit().await?;
        for run in &ids {
            self.signal_local(*run);
        }
        Ok(ids)
    }
}

/// Ereignis der Zeitleiste (AIGW-139) mit der Art als Text – auch Arten, die diese Version
/// nicht kennt (z. B. Freigaben einer neueren Version), bleiben lesbar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEventRow {
    /// Ereignis-ID (UUIDv7).
    pub id: Id,
    /// Zeitpunkt (Unix-ms).
    pub at_ms: i64,
    /// Art (`issued`, `tool-call`, … oder unbekannt).
    pub kind: String,
    /// MCP-Server bzw. `egress`.
    pub server: Option<String>,
    /// Tool bzw. Ziel.
    pub tool: Option<String>,
    /// Request-ID (Verweis aufs Request-Log).
    pub request_id: Option<String>,
    /// Akteur.
    pub actor: Option<String>,
    /// Metadaten.
    pub data: Option<serde_json::Value>,
}

/// Abfrage der Zeitleiste eines Laufs: `run_event` und Request-Log (`request_log.run_id`),
/// gemeinsam nach (Zeit, ID) aufsteigend sortiert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceQuery {
    /// Lauf.
    pub run_id: Id,
    /// Ereignisarten aus `run_event` (`None` = alle, leer = keine).
    pub event_kinds: Option<Vec<String>>,
    /// LLM-Aufrufe (Request-Log, Eingang nicht `mcp`).
    pub llm: bool,
    /// MCP-Aufrufe aus dem Request-Log, auf die kein Ereignis verweist (z. B. unbekanntes Tool,
    /// Limit); Aufrufe mit Ereignis hängen an diesem.
    pub mcp: bool,
    /// Fortsetzung: (Zeit, ID) des letzten Eintrags der vorigen Seite.
    pub after: Option<(i64, Id)>,
    /// Höchstzahl Einträge.
    pub limit: u32,
}

/// Eintrag der Zeitleiste.
#[derive(Debug, Clone, PartialEq)]
pub enum TraceItem {
    /// Lauf-Ereignis.
    Event(TraceEventRow),
    /// Anfrage aus dem Request-Log ohne zugehöriges Ereignis.
    Request(Box<crate::observe::RequestLogRow>),
}

impl TraceItem {
    /// Sortierschlüssel (Zeit, ID).
    pub fn key(&self) -> (i64, Id) {
        match self {
            Self::Event(e) => (e.at_ms, e.id),
            Self::Request(r) => (r.at, Uuid::parse_str(&r.id).unwrap_or_default()),
        }
    }
}

/// Seite der Zeitleiste.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TracePage {
    /// Einträge (aufsteigend nach Zeit, ID).
    pub items: Vec<TraceItem>,
    /// Anfragen, auf die Ereignisse dieser Seite verweisen (Request-ID → Anfrage).
    pub requests: std::collections::HashMap<String, crate::observe::RequestLogRow>,
}

fn trace_event_from_row(r: &DbRow) -> Result<TraceEventRow, StoreError> {
    Ok(TraceEventRow {
        id: r.uuid("id")?,
        at_ms: r.ms("at")?,
        kind: r.text("kind")?,
        server: r.opt_text("server")?,
        tool: r.opt_text("tool")?,
        request_id: r.opt_uuid_text("request_id")?,
        actor: r.opt_text("actor")?,
        data: r.opt_json_value("data")?.filter(|v| !v.is_null()),
    })
}

fn after_sql(q: &mut Q, sql: &mut String, after: Option<(i64, Id)>) {
    if let Some((at, id)) = after {
        let a = q.arg(Val::ms(at));
        let b = q.arg(Val::ms(at));
        let i = q.arg(Val::uuid(id));
        let _ = write!(sql, " AND (at > {a} OR (at = {b} AND id > {i}))");
    }
}

impl Store {
    /// Zeitleiste eines Laufs (AIGW-139): Ereignisse und Anfragen des Request-Logs gemeinsam
    /// sortiert, Keyset-Pagination über (Zeit, ID). Anfragen, auf die ein Ereignis verweist
    /// (`tool-call`, `denied`, Zustandswechsel), erscheinen nicht einzeln, sondern in
    /// [`TracePage::requests`].
    pub async fn run_trace(&self, q: &TraceQuery) -> Result<TracePage, StoreError> {
        let limit = q.limit.clamp(1, 10_000);
        let mut items: Vec<TraceItem> = Vec::new();
        if q.event_kinds.as_ref().is_none_or(|k| !k.is_empty()) {
            let mut query = Q::default();
            let mut sql = format!(
                "SELECT id, run_id, at, kind, server, tool, request_id, actor, data FROM run_event \
                 WHERE run_id = {}",
                query.arg(Val::uuid(q.run_id))
            );
            if let Some(kinds) = &q.event_kinds {
                let l = query.list(kinds.iter().map(|k| Val::text(k.clone())));
                let _ = write!(sql, " AND kind IN ({l})");
            }
            after_sql(&mut query, &mut sql, q.after);
            let _ = write!(sql, " ORDER BY at, id LIMIT {limit}");
            query.sql = sql;
            for r in query.fetch_all(&self.pool).await? {
                items.push(TraceItem::Event(trace_event_from_row(&r)?));
            }
        }
        if q.llm || q.mcp {
            let mut query = Q::default();
            let run = query.arg(Val::uuid(q.run_id));
            let run2 = query.arg(Val::uuid(q.run_id));
            let mut sql = format!(
                "SELECT {} FROM request_log WHERE run_id = {run} AND NOT EXISTS (SELECT 1 FROM \
                 run_event e WHERE e.run_id = {run2} AND e.request_id = request_log.id)",
                crate::observe::REQUEST_LOG_COLUMNS.join(", ")
            );
            if !q.llm {
                sql.push_str(" AND endpoint = 'mcp'");
            } else if !q.mcp {
                sql.push_str(" AND endpoint <> 'mcp'");
            }
            after_sql(&mut query, &mut sql, q.after);
            let _ = write!(sql, " ORDER BY at, id LIMIT {limit}");
            query.sql = sql;
            for r in query.fetch_all(&self.pool).await? {
                items.push(TraceItem::Request(Box::new(
                    crate::observe::request_log_from_row(&r)?,
                )));
            }
        }
        items.sort_by_key(TraceItem::key);
        items.truncate(limit as usize);
        let ids: Vec<Uuid> = {
            let mut v: Vec<Uuid> = items
                .iter()
                .filter_map(|i| match i {
                    TraceItem::Event(e) => e.request_id.as_deref(),
                    TraceItem::Request(_) => None,
                })
                .filter_map(|s| Uuid::parse_str(s).ok())
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let mut requests = std::collections::HashMap::new();
        for chunk in ids.chunks(500) {
            let mut query = Q::default();
            let l = query.list(chunk.iter().map(|u| Val::uuid(*u)));
            query.sql = format!(
                "SELECT {} FROM request_log WHERE id IN ({l})",
                crate::observe::REQUEST_LOG_COLUMNS.join(", ")
            );
            for r in query.fetch_all(&self.pool).await? {
                let row = crate::observe::request_log_from_row(&r)?;
                requests.insert(row.id.clone(), row);
            }
        }
        Ok(TracePage { items, requests })
    }
}

fn err(e: StoreError) -> String {
    e.to_string()
}

impl RunStore for Store {
    fn create_run<'a>(&'a self, run: &'a NewRun) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { Store::create_run(self, run).await.map_err(err) })
    }

    fn run_state(&self, id: Id) -> BoxFuture<'_, Result<Option<RunStateRow>, String>> {
        Box::pin(async move { Store::run_state(self, id).await.map_err(err) })
    }

    fn set_flag(
        &self,
        id: Id,
        flag: RunFlag,
        event: RunEvent,
    ) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move { self.set_run_flag(id, flag, &event).await.map_err(err) })
    }

    fn record_batch(
        &self,
        counts: Vec<(Id, RunCounts)>,
        events: Vec<RunEvent>,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.record_run_batch(&counts, &events).await.map_err(err) })
    }

    fn upsert_auto_runs<'a>(&'a self, runs: &'a [NewAutoRun]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { Store::upsert_auto_runs(self, runs).await.map_err(err) })
    }

    fn revoked_since(&self, since_ms: i64) -> BoxFuture<'_, Result<Vec<(Id, i64)>, String>> {
        Box::pin(async move { self.runs_revoked_since(since_ms).await.map_err(err) })
    }

    fn purge_runs(&self, before_ms: i64) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move { Store::purge_runs(self, before_ms).await.map_err(err) })
    }

    fn open_approval<'a>(
        &'a self,
        approval: &'a NewApproval,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<ApprovalMatch, String>> {
        Box::pin(async move {
            Store::open_approval(self, approval, now_ms)
                .await
                .map_err(err)
        })
    }

    fn consume_approval<'a>(
        &'a self,
        id: Id,
        request_id: &'a str,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            Store::consume_approval(self, id, request_id, now_ms)
                .await
                .map_err(err)
        })
    }

    fn approval_state<'a>(
        &'a self,
        id: Id,
        binding: &'a str,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<Option<aigw_core::approvals::ApprovalState>, String>> {
        Box::pin(async move {
            Store::approval_state(self, id, binding, now_ms)
                .await
                .map_err(err)
        })
    }

    fn approval_signals(&self) -> Option<tokio::sync::broadcast::Receiver<Id>> {
        Some(self.subscribe_approval_signals())
    }

    fn spawn_signal_listener(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.spawn_approval_listener()
    }
}
