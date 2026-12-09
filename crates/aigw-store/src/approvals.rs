// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Freigabeanträge für schreibende Tool-Aufrufe (AIGW-132, Migration 0018, Tabelle
//! `tool_approval`).
//!
//! - Datenebene ([`aigw_core::runs::RunStore`]): [`Store::open_approval`] (wiedererkennen
//!   oder anlegen, atomar über den eindeutigen Teilindex auf offene Anträge),
//!   [`Store::consume_approval`] (`approved` → `executed` genau einmal, auch über mehrere
//!   Instanzen: bedingtes `UPDATE`).
//! - Admin-API: [`Store::list_approvals`], [`Store::get_approval`], [`Store::decide_approval`].
//!
//! Jeder Zustandswechsel eines Antrags mit Lauf schreibt ein Lauf-Ereignis
//! (`approval-requested`, `approval-decided`, `approval-executed`) in derselben Transaktion.
//!
//! Warten auf eine Entscheidung (AIGW-140, Werkzeug `approval_status`): [`Store::approval_state`]
//! liest einen Antrag nur innerhalb seiner Bindung; Entscheidung, Verbrauch und Sperren eines
//! Laufs senden einen Weckruf ([`Store::subscribe_approval_signals`]) – im eigenen Prozess
//! direkt, bei Postgres zusätzlich `NOTIFY aigw_approval` in derselben Transaktion (andere
//! Instanzen: [`Store::spawn_approval_listener`]).

use std::fmt::Write as _;

use aigw_core::approvals::{ApprovalMatch, ApprovalState, ApprovalStatus, NewApproval};
use aigw_core::resource::Id;
use aigw_core::runs::{RunEvent, RunEventKind};
use uuid::Uuid;

use crate::db::{DbRow, Q, Tx, Val};
use crate::runs::{RunScope, event_query};
use crate::{Backend, Store, StoreError};

/// Postgres-Kanal der Weckrufe für Wartende (Nutzlast: ID des Antrags bzw. Laufs).
pub const SIGNAL_CHANNEL: &str = "aigw_approval";
/// Puffer der Weckrufe im Prozess (Überlauf: Wartende lesen neu, nichts geht verloren).
pub const SIGNAL_BUFFER: usize = 1024;

/// Ein Freigabeantrag (Admin-API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRow {
    /// Antrag.
    pub id: Id,
    /// Lauf.
    pub run_id: Option<Id>,
    /// API-Key (ID).
    pub api_key_id: Id,
    /// API-Key (Name beim Antrag).
    pub api_key_name: String,
    /// Inhaber des Keys.
    pub api_key_user: Option<String>,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// Team (Name).
    pub team_name: Option<String>,
    /// Organisation (ID).
    pub organization_id: Option<Id>,
    /// Organisation (Name).
    pub organization_name: Option<String>,
    /// Subjekt des Laufs.
    pub subject: Option<String>,
    /// Agent.
    pub agent: Option<String>,
    /// Bezug des Auslösers.
    pub trigger_ref: Option<String>,
    /// MCP-Server.
    pub server: String,
    /// Tool.
    pub tool: String,
    /// Kanonische Argumente (RFC 8785).
    pub arguments: String,
    /// SHA-256 der Argumente.
    pub args_hash: String,
    /// Einstufung: Quelle.
    pub source: String,
    /// Einstufung: Wirkung.
    pub effect: String,
    /// Regel.
    pub rule: String,
    /// Begründung.
    pub reason: String,
    /// Request-ID des auslösenden Aufrufs.
    pub request_id: Option<String>,
    /// Gespeicherter Zustand (wirksam: [`ApprovalStatus::effective`]).
    pub status: ApprovalStatus,
    /// Angelegt (Unix-ms).
    pub created_at: i64,
    /// Ablauf (Unix-ms).
    pub expires_at: i64,
    /// Entschieden (Unix-ms).
    pub decided_at: Option<i64>,
    /// Entschieden von.
    pub decided_by: Option<String>,
    /// Kommentar zur Entscheidung.
    pub decision_comment: Option<String>,
    /// Ausgeführt (Unix-ms).
    pub executed_at: Option<i64>,
    /// Request-ID der Ausführung.
    pub executed_request_id: Option<String>,
}

/// Abfrage der Anträge (neueste zuerst, Keyset-Cursor).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalListQuery {
    /// Wirksamer Zustand.
    pub status: Option<ApprovalStatus>,
    /// Nur offene (`true`: wartend, nicht abgelaufen) bzw. erledigte (`false`).
    pub open: Option<bool>,
    /// Lauf.
    pub run_id: Option<Id>,
    /// API-Key (ID).
    pub api_key_id: Option<Id>,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// MCP-Server.
    pub server: Option<String>,
    /// Tool.
    pub tool: Option<String>,
    /// Eingeschränkte Rolle: nur diese Bereiche (`None` = alle).
    pub scopes: Option<Vec<RunScope>>,
    /// Cursor: (created_at, id) des letzten Eintrags der vorigen Seite.
    pub before: Option<(i64, Id)>,
    /// Seitengröße.
    pub limit: u32,
    /// Bezugszeitpunkt (Unix-ms).
    pub now_ms: i64,
}

/// Ergebnis einer Entscheidung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideOutcome {
    /// Entschieden.
    Decided(ApprovalRow),
    /// Nicht (mehr) offen (entschieden, ausgeführt oder abgelaufen).
    NotPending(ApprovalRow),
    /// Unbekannt.
    NotFound,
}

const COLUMNS: &str = "id, run_id, api_key_id, api_key_name, api_key_user, team_id, team_name, \
    organization_id, organization_name, subject, agent, trigger_ref, server, tool, arguments, \
    args_hash, source, effect, rule, reason, request_id, status, created_at, expires_at, \
    decided_at, decided_by, decision_comment, executed_at, executed_request_id";

fn status_of(r: &DbRow) -> Result<ApprovalStatus, StoreError> {
    let s = r.text("status")?;
    ApprovalStatus::parse(&s)
        .ok_or_else(|| StoreError::Corrupt(format!("tool_approval.status: {s:?}")))
}

fn row(r: &DbRow) -> Result<ApprovalRow, StoreError> {
    Ok(ApprovalRow {
        id: r.uuid("id")?,
        run_id: r.opt_uuid("run_id")?,
        api_key_id: r.uuid("api_key_id")?,
        api_key_name: r.text("api_key_name")?,
        api_key_user: r.opt_text("api_key_user")?,
        team_id: r.opt_uuid("team_id")?,
        team_name: r.opt_text("team_name")?,
        organization_id: r.opt_uuid("organization_id")?,
        organization_name: r.opt_text("organization_name")?,
        subject: r.opt_text("subject")?,
        agent: r.opt_text("agent")?,
        trigger_ref: r.opt_text("trigger_ref")?,
        server: r.text("server")?,
        tool: r.text("tool")?,
        arguments: r.text("arguments")?,
        args_hash: r.text("args_hash")?,
        source: r.text("source")?,
        effect: r.text("effect")?,
        rule: r.text("rule")?,
        reason: r.text("reason")?,
        request_id: r.opt_uuid_text("request_id")?,
        status: status_of(r)?,
        created_at: r.ms("created_at")?,
        expires_at: r.ms("expires_at")?,
        decided_at: r.opt_ms("decided_at")?,
        decided_by: r.opt_text("decided_by")?,
        decision_comment: r.opt_text("decision_comment")?,
        executed_at: r.opt_ms("executed_at")?,
        executed_request_id: r.opt_uuid_text("executed_request_id")?,
    })
}

fn opt_uuid_val(s: Option<&str>) -> Val {
    // Request-IDs sind UUIDv7; Fremdformate werden nicht gespeichert.
    Val::Uuid(s.and_then(|s| Uuid::parse_str(s).ok()))
}

/// Lauf-Ereignis nur schreiben, wenn der Lauf existiert (Fremdschlüssel).
fn event_if_run(ev: &RunEvent) -> Result<Q, StoreError> {
    let mut q = event_query(ev)?;
    q.sql = q.sql.replace(
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        "SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 \
         WHERE EXISTS (SELECT 1 FROM run WHERE id = $10)",
    );
    Ok(q.bind(Val::uuid(ev.run_id)))
}

impl Store {
    async fn find_open_approval(
        &self,
        binding: &str,
        a: &NewApproval,
        now_ms: i64,
    ) -> Result<Option<ApprovalMatch>, StoreError> {
        let r = Q::new(
            "SELECT id, status, expires_at, decided_by, decision_comment FROM tool_approval \
             WHERE binding = $1 AND server = $2 AND tool = $3 AND args_hash = $4 \
             AND status IN ('pending', 'approved', 'rejected') AND expires_at > $5 \
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(Val::text(binding))
        .bind(Val::text(a.server.clone()))
        .bind(Val::text(a.tool.clone()))
        .bind(Val::text(a.args_hash.clone()))
        .bind(Val::ms(now_ms))
        .fetch_optional(&self.pool)
        .await?;
        r.map(|r| {
            Ok(ApprovalMatch {
                id: r.uuid("id")?,
                status: status_of(&r)?,
                expires_at_ms: r.ms("expires_at")?,
                decided_by: r.opt_text("decided_by")?,
                comment: r.opt_text("decision_comment")?,
                created: false,
            })
        })
        .transpose()
    }

    /// Wiedererkennen oder anlegen (siehe [`aigw_core::runs::RunStore::open_approval`]).
    pub async fn open_approval(
        &self,
        a: &NewApproval,
        now_ms: i64,
    ) -> Result<ApprovalMatch, StoreError> {
        let binding = a.binding();
        // Abgelaufene offene Anträge dieser Bindung schließen (gibt den Teilindex frei).
        Q::new(
            "UPDATE tool_approval SET status = 'expired' \
             WHERE binding = $1 AND status = 'pending' AND expires_at <= $2",
        )
        .bind(Val::text(binding.clone()))
        .bind(Val::ms(now_ms))
        .execute(&self.pool)
        .await?;
        if let Some(m) = self.find_open_approval(&binding, a, now_ms).await? {
            return Ok(m);
        }
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "INSERT INTO tool_approval (id, binding, run_id, api_key_id, api_key_name, \
             api_key_user, team_id, team_name, organization_id, organization_name, subject, \
             agent, trigger_ref, server, tool, arguments, args_hash, source, effect, rule, \
             reason, request_id, status, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
             $17, $18, $19, $20, $21, $22, 'pending', $23, $24) ON CONFLICT DO NOTHING",
        )
        .bind(Val::uuid(a.id))
        .bind(Val::text(binding.clone()))
        .bind(Val::Uuid(a.run_id))
        .bind(Val::uuid(a.api_key_id))
        .bind(Val::text(a.api_key_name.clone()))
        .bind(Val::Text(a.api_key_user.clone()))
        .bind(Val::Uuid(a.team_id))
        .bind(Val::Text(a.team_name.clone()))
        .bind(Val::Uuid(a.organization_id))
        .bind(Val::Text(a.organization_name.clone()))
        .bind(Val::Text(a.subject.clone()))
        .bind(Val::Text(a.agent.clone()))
        .bind(Val::Text(a.trigger_ref.clone()))
        .bind(Val::text(a.server.clone()))
        .bind(Val::text(a.tool.clone()))
        .bind(Val::text(a.arguments.clone()))
        .bind(Val::text(a.args_hash.clone()))
        .bind(Val::text(a.source.clone()))
        .bind(Val::text(a.effect.clone()))
        .bind(Val::text(a.rule.clone()))
        .bind(Val::text(a.reason.clone()))
        .bind(opt_uuid_val(a.request_id.as_deref()))
        .bind(Val::ms(a.created_at_ms))
        .bind(Val::ms(a.expires_at_ms))
        .execute(&mut tx)
        .await?;
        if n == 1 {
            if let Some(run) = a.run_id {
                let mut ev = RunEvent::new(run, RunEventKind::ApprovalRequested, a.created_at_ms);
                ev.server = Some(a.server.clone());
                ev.tool = Some(a.tool.clone());
                ev.request_id = a.request_id.clone();
                ev.data = Some(serde_json::json!({
                    "approvalId": a.id,
                    "argsHash": a.args_hash,
                    "rule": a.rule,
                    "source": a.source,
                    "effect": a.effect,
                    "expiresAt": a.expires_at_ms,
                }));
                event_if_run(&ev)?.execute(&mut tx).await?;
            }
            tx.commit().await?;
            return Ok(ApprovalMatch {
                id: a.id,
                status: ApprovalStatus::Pending,
                expires_at_ms: a.expires_at_ms,
                decided_by: None,
                comment: None,
                created: true,
            });
        }
        tx.commit().await?;
        // Gleichzeitig von einer anderen Instanz angelegt.
        self.find_open_approval(&binding, a, now_ms)
            .await?
            .ok_or_else(|| {
                StoreError::Conflict("Freigabeantrag konnte nicht angelegt werden".into())
            })
    }

    /// Verbraucht einen freigegebenen Antrag genau einmal (siehe
    /// [`aigw_core::runs::RunStore::consume_approval`]).
    pub async fn consume_approval(
        &self,
        id: Id,
        request_id: &str,
        now_ms: i64,
    ) -> Result<Option<String>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "UPDATE tool_approval SET status = 'executed', executed_at = $1, \
             executed_request_id = $2 WHERE id = $3 AND status = 'approved' AND expires_at > $4",
        )
        .bind(Val::ms(now_ms))
        .bind(opt_uuid_val(Some(request_id)))
        .bind(Val::uuid(id))
        .bind(Val::ms(now_ms))
        .execute(&mut tx)
        .await?;
        if n != 1 {
            tx.commit().await?;
            return Ok(None);
        }
        let r = Q::new(
            "SELECT run_id, server, tool, arguments, args_hash FROM tool_approval WHERE id = $1",
        )
        .bind(Val::uuid(id))
        .fetch_one(&mut tx)
        .await?;
        let args = r.text("arguments")?;
        self.notify_signal(&mut tx, id).await?;
        if let Some(run) = r.opt_uuid("run_id")? {
            let mut ev = RunEvent::new(run, RunEventKind::ApprovalExecuted, now_ms);
            ev.server = Some(r.text("server")?);
            ev.tool = Some(r.text("tool")?);
            ev.request_id = Some(request_id.to_owned());
            ev.data = Some(serde_json::json!({
                "approvalId": id,
                "argsHash": r.text("args_hash")?,
            }));
            event_if_run(&ev)?.execute(&mut tx).await?;
        }
        tx.commit().await?;
        self.signal_local(id);
        Ok(Some(args))
    }

    /// Anträge (neueste zuerst).
    pub async fn list_approvals(
        &self,
        q: &ApprovalListQuery,
    ) -> Result<Vec<ApprovalRow>, StoreError> {
        let mut query = Q::new(String::new());
        let mut sql = format!("SELECT {COLUMNS} FROM tool_approval WHERE 1 = 1");
        let now = q.now_ms;
        match q.status {
            Some(s @ (ApprovalStatus::Pending | ApprovalStatus::Approved)) => {
                let _ = write!(
                    sql,
                    " AND status = {} AND expires_at > {}",
                    query.arg(Val::text(s.as_str())),
                    query.arg(Val::ms(now))
                );
            }
            Some(ApprovalStatus::Expired) => {
                let _ = write!(
                    sql,
                    " AND (status = 'expired' OR (status IN ('pending', 'approved') \
                     AND expires_at <= {}))",
                    query.arg(Val::ms(now))
                );
            }
            Some(s) => {
                let _ = write!(sql, " AND status = {}", query.arg(Val::text(s.as_str())));
            }
            None => {}
        }
        match q.open {
            Some(true) => {
                let _ = write!(
                    sql,
                    " AND status = 'pending' AND expires_at > {}",
                    query.arg(Val::ms(now))
                );
            }
            Some(false) => {
                let _ = write!(
                    sql,
                    " AND NOT (status = 'pending' AND expires_at > {})",
                    query.arg(Val::ms(now))
                );
            }
            None => {}
        }
        if let Some(id) = q.run_id {
            let _ = write!(sql, " AND run_id = {}", query.arg(Val::uuid(id)));
        }
        if let Some(id) = q.api_key_id {
            let _ = write!(sql, " AND api_key_id = {}", query.arg(Val::uuid(id)));
        }
        if let Some(id) = q.team_id {
            let _ = write!(sql, " AND team_id = {}", query.arg(Val::uuid(id)));
        }
        if let Some(s) = &q.server {
            let _ = write!(sql, " AND server = {}", query.arg(Val::text(s.clone())));
        }
        if let Some(t) = &q.tool {
            let _ = write!(sql, " AND tool = {}", query.arg(Val::text(t.clone())));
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
        query.fetch_all(&self.pool).await?.iter().map(row).collect()
    }

    /// Ein Antrag.
    pub async fn get_approval(&self, id: Id) -> Result<Option<ApprovalRow>, StoreError> {
        Q::new(format!("SELECT {COLUMNS} FROM tool_approval WHERE id = $1"))
            .bind(Val::uuid(id))
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(row)
            .transpose()
    }

    /// Entscheidet einen offenen Antrag (nur `pending` und vor Ablauf) und schreibt das
    /// Lauf-Ereignis `approval-decided`.
    pub async fn decide_approval(
        &self,
        id: Id,
        approve: bool,
        actor: &str,
        comment: Option<&str>,
        now_ms: i64,
    ) -> Result<DecideOutcome, StoreError> {
        let status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Rejected
        };
        let mut tx = self.pool.begin().await?;
        let n = Q::new(
            "UPDATE tool_approval SET status = $1, decided_at = $2, decided_by = $3, \
             decision_comment = $4 WHERE id = $5 AND status = 'pending' AND expires_at > $6",
        )
        .bind(Val::text(status.as_str()))
        .bind(Val::ms(now_ms))
        .bind(Val::text(actor))
        .bind(Val::Text(comment.map(str::to_owned)))
        .bind(Val::uuid(id))
        .bind(Val::ms(now_ms))
        .execute(&mut tx)
        .await?;
        let current = Q::new(format!("SELECT {COLUMNS} FROM tool_approval WHERE id = $1"))
            .bind(Val::uuid(id))
            .fetch_optional(&mut tx)
            .await?
            .as_ref()
            .map(row)
            .transpose()?;
        let Some(current) = current else {
            tx.commit().await?;
            return Ok(DecideOutcome::NotFound);
        };
        if n != 1 {
            tx.commit().await?;
            return Ok(DecideOutcome::NotPending(current));
        }
        self.notify_signal(&mut tx, id).await?;
        if let Some(run) = current.run_id {
            let mut ev = RunEvent::new(run, RunEventKind::ApprovalDecided, now_ms);
            ev.server = Some(current.server.clone());
            ev.tool = Some(current.tool.clone());
            ev.actor = Some(actor.to_owned());
            ev.data = Some(serde_json::json!({
                "approvalId": id,
                "decision": status.as_str(),
                "argsHash": current.args_hash,
            }));
            event_if_run(&ev)?.execute(&mut tx).await?;
        }
        tx.commit().await?;
        self.signal_local(id);
        Ok(DecideOutcome::Decided(current))
    }
}

// ---------------------------------------------------------------------------------------------
// Status und Weckrufe für Wartende (AIGW-140)
// ---------------------------------------------------------------------------------------------

impl Store {
    /// Zustand eines Antrags **derselben Bindung** (`run:<id>` bzw. `key:<id>`); fremde oder
    /// unbekannte IDs → `None`. Ohne Argumente und Personenangaben; mit dem Sperrzustand des
    /// gebundenen Laufs.
    pub async fn approval_state(
        &self,
        id: Id,
        binding: &str,
        now_ms: i64,
    ) -> Result<Option<ApprovalState>, StoreError> {
        let r = Q::new(
            "SELECT a.id, a.status, a.server, a.tool, a.args_hash, a.expires_at, a.decided_at, \
             a.decision_comment, a.executed_at, r.revoked_at \
             FROM tool_approval a LEFT JOIN run r ON r.id = a.run_id \
             WHERE a.id = $1 AND a.binding = $2",
        )
        .bind(Val::uuid(id))
        .bind(Val::text(binding))
        .fetch_optional(&self.pool)
        .await?;
        r.map(|r| {
            let expires_at_ms = r.ms("expires_at")?;
            Ok(ApprovalState {
                id: r.uuid("id")?,
                status: status_of(&r)?.effective(expires_at_ms, now_ms),
                server: r.text("server")?,
                tool: r.text("tool")?,
                args_hash: r.text("args_hash")?,
                expires_at_ms,
                decided_at_ms: r.opt_ms("decided_at")?,
                comment: r.opt_text("decision_comment")?,
                executed_at_ms: r.opt_ms("executed_at")?,
                run_revoked: r.opt_ms("revoked_at")?.is_some(),
            })
        })
        .transpose()
    }

    /// Abonnement auf Weckrufe (ID eines geänderten Antrags bzw. gesperrten Laufs). Alle Klone
    /// eines `Store` teilen den Kanal; andere Instanzen kommen über
    /// [`Store::spawn_approval_listener`] dazu.
    pub fn subscribe_approval_signals(&self) -> tokio::sync::broadcast::Receiver<Id> {
        self.approval_signals.subscribe()
    }

    /// Weckruf im eigenen Prozess (nach dem Commit).
    pub(crate) fn signal_local(&self, id: Id) {
        // Ohne Abonnenten schlägt das Senden fehl – dann wartet niemand.
        let _ = self.approval_signals.send(id);
    }

    /// Postgres: `NOTIFY aigw_approval, '<id>'` in der Transaktion (zugestellt erst nach dem
    /// Commit und nur bei Erfolg).
    pub(crate) async fn notify_signal(&self, tx: &mut Tx, id: Id) -> Result<(), StoreError> {
        if self.backend() == Backend::Postgres {
            Q::new("SELECT pg_notify($1, $2)")
                .bind(Val::text(SIGNAL_CHANNEL))
                .bind(Val::text(id.to_string()))
                .execute(tx)
                .await?;
        }
        Ok(())
    }

    /// Lauscht (nur Postgres) auf `NOTIFY aigw_approval` anderer Instanzen und gibt die Rufe an
    /// [`Store::subscribe_approval_signals`] weiter. Eigene Verbindung, Neuaufbau mit Backoff;
    /// während eines Ausfalls wecken die Fallback-Abfragen der Wartenden. `None` bei SQLite.
    pub fn spawn_approval_listener(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.spawn_signal_listener(
            SIGNAL_CHANNEL,
            std::sync::Arc::clone(&self.approval_signals),
        )
    }

    /// Lauscht (nur Postgres) auf `NOTIFY <channel>` (Nutzlast: UUID) und gibt die IDs an
    /// `signals` weiter. Eigene Verbindung, Neuaufbau mit Backoff. `None` bei SQLite.
    pub(crate) fn spawn_signal_listener(
        &self,
        channel: &'static str,
        signals: std::sync::Arc<tokio::sync::broadcast::Sender<Id>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let crate::db::Pool::Postgres(pool) = &self.pool else {
            return None;
        };
        let listen_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with(pool.connect_options().as_ref().clone());
        Some(tokio::spawn(async move {
            let mut backoff = std::time::Duration::from_millis(250);
            loop {
                match sqlx::postgres::PgListener::connect_with(&listen_pool).await {
                    Ok(mut l) => match l.listen(channel).await {
                        Ok(()) => {
                            backoff = std::time::Duration::from_millis(250);
                            loop {
                                match l.try_recv().await {
                                    Ok(Some(n)) => {
                                        if let Ok(id) = Uuid::parse_str(n.payload()) {
                                            let _ = signals.send(id);
                                        }
                                    }
                                    Ok(None) => {
                                        tracing::warn!(
                                            channel,
                                            "LISTEN: Verbindung verloren, verbinde neu"
                                        );
                                    }
                                    Err(e) => {
                                        tracing::warn!(channel, error = %e, "LISTEN fehlgeschlagen");
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(channel, error = %e, "LISTEN fehlgeschlagen");
                        }
                    },
                    Err(e) => {
                        tracing::warn!(channel, error = %e, "Listener-Verbindung fehlgeschlagen");
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
            }
        }))
    }
}
