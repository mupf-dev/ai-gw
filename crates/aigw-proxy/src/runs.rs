// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Lauf-Kontrolle der Datenebene (AIGW-129/131, `docs/konzept/19-lauf-kontrolle.md`).
//!
//! - `POST /v1/runs` ([`issue_run`]) stellt eine Laufkennung aus (Anmeldung wie `/v1/*`:
//!   API-Key oder Workload-JWT).
//! - [`RunService::verify`] prüft den Header `x-aigw-run` auf `/mcp` und den LLM-Endpunkten:
//!   Signatur, Ablauf, Sperre (Speicher der Instanz, abgeglichen alle
//!   `runs.sync_interval_ms`) und Zugehörigkeit zum aufrufenden Key.
//! - [`RunService::decide_tool_call`] entscheidet je `/mcp tools/call` deterministisch nach
//!   Metadaten: Pflicht zur Laufkennung, Tool-Richtlinien mit Bedingungen auf den Laufzustand,
//!   eingebaute Regeln (Profil `strict`). Ablehnungen sind Sicherheitsereignisse (Log, Metrik,
//!   Webhook `run.policy_denied`, Lauf-Ereignis `denied`).
//! - Laufzustand: [`RunService::facts`] (Datenbank, Flags im Speicher – nur setzbar, daher
//!   ist ein gesetztes Flag im Speicher nie veraltet), [`RunService::set_flag`].
//! - Zähler und Ereignisse (Tool-Aufrufe, LLM-Anfragen, Ablehnungen) werden gepuffert und mit
//!   dem Abgleich geschrieben ([`RunService::sync`]).
//! - Automatische Läufe (AIGW-163, `runs.auto: session`): Aufrufe ohne `x-aigw-run` ordnet
//!   [`RunService::auto_run`] im Speicher einem beobachteten Lauf je MCP-Session,
//!   Gesprächskennung bzw. Key + Client zu (Leerlauf `runs.auto_idle_secs`). Die ID ist
//!   deterministisch (Key, Art, Kennung, Beginn-Zeitfenster), angelegt wird gepuffert per
//!   Upsert. Auto-Läufe sind reine Beobachtung: keine Flags, keine Sperre, kein `require_run`.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::config::RunsConfig;
use aigw_core::ir::{ApiError, ErrorKind};
use aigw_core::resource::Id;
use aigw_core::runs::{
    AutoSessionKind, MAX_AGENT_LEN, MAX_REF_LEN, MAX_SUBJECT_LEN, NewAutoRun, NewRun, RUN_HEADER,
    RunClaims, RunCounts, RunEvent, RunEventKind, RunFacts, RunFlag, RunSigner, RunStore,
    RunTokenError, RunTrigger, ToolClass, ToolEffect,
};
use aigw_core::tools::{Effect, Reason, ToolCtx, ToolPolicyIndex};
use axum::extract::rejection::BytesRejection;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ProxyState;
use crate::auth::{AuthContext, extract_api_key};
use crate::error::ErrorFormat;
use crate::request_id::RequestId;

/// Zweck der aus dem Master-Key abgeleiteten Signaturschlüssel.
pub const SIGNING_LABEL: &str = "run-token/v1";
/// Überlappung beim Abgleich der Sperren (Commit-Verzug, Uhrenabweichung).
const SYNC_OVERLAP_MS: i64 = 10_000;
/// Höchstzahl gepufferter Ereignisse (darüber verworfen und gezählt).
const MAX_PENDING_EVENTS: usize = 100_000;
/// Aufräumen abgelaufener Läufe höchstens so oft.
const PURGE_EVERY_MS: i64 = 3_600_000;
/// Höchstzahl aktiver automatischer Läufe im Speicher einer Instanz (darüber: nicht zugeordnet,
/// gezählt).
const MAX_AUTO_RUNS: usize = 100_000;
/// Höchstlänge einer Kennung, aus der ein automatischer Lauf abgeleitet wird.
const MAX_AUTO_VALUE: usize = 512;

fn now_ms() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------------------------------------
// Einstellungen und geprüfter Lauf
// ---------------------------------------------------------------------------------------------

/// Wirksame Einstellungen (aus `runs:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSettings {
    /// Gültigkeit ohne Angabe (Sekunden).
    pub default_ttl_secs: u64,
    /// Höchste Gültigkeit (Sekunden).
    pub max_ttl_secs: u64,
    /// Abgleich (Millisekunden).
    pub sync_interval_ms: u64,
    /// Aufbewahrung abgelaufener Läufe (Tage).
    pub retention_days: u32,
    /// Profil `strict`.
    pub strict: bool,
    /// `/mcp tools/call` nur mit Laufkennung.
    pub require_run: bool,
    /// Regel tainted + write → Freigabe erforderlich.
    pub tainted_write: bool,
    /// Regel sensitive + egress → gesperrt.
    pub sensitive_egress: bool,
    /// Gültigkeit eines Freigabeantrags (Sekunden, AIGW-132).
    pub approval_ttl_secs: u64,
    /// Automatische Läufe (`runs.auto: session`, AIGW-163).
    pub auto: bool,
    /// Leerlauf eines automatischen Laufs (Sekunden).
    pub auto_idle_secs: u64,
}

impl From<&RunsConfig> for RunSettings {
    fn from(c: &RunsConfig) -> Self {
        Self {
            default_ttl_secs: c.default_ttl_secs,
            max_ttl_secs: c.max_ttl_secs,
            sync_interval_ms: c.sync_interval_ms,
            retention_days: c.retention_days,
            strict: c.strict(),
            require_run: c.require_run(),
            tainted_write: c.tainted_write(),
            sensitive_egress: c.sensitive_egress(),
            approval_ttl_secs: c.approval_ttl_secs,
            auto: c.auto == aigw_core::config::RunAutoMode::Session,
            auto_idle_secs: c.auto_idle_secs,
        }
    }
}

impl Default for RunSettings {
    fn default() -> Self {
        Self::from(&RunsConfig::default())
    }
}

/// Geprüfte Laufkennung einer Anfrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCtx {
    /// Inhalt der Kennung.
    pub claims: RunClaims,
}

impl RunCtx {
    /// Lauf.
    pub fn id(&self) -> Id {
        self.claims.run_id
    }
}

/// Warum eine Laufkennung abgewiesen wurde.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunReject {
    /// Format/Signatur ungültig.
    Invalid,
    /// Abgelaufen.
    Expired,
    /// Gesperrt.
    Revoked,
    /// Gehört zu einem anderen Key.
    KeyMismatch,
    /// Lauf unbekannt (z. B. bereits aufgeräumt) oder Zustand nicht lesbar.
    Unknown,
}

impl RunReject {
    /// Fehlercode für Clients.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "run_invalid",
            Self::Expired => "run_expired",
            Self::Revoked => "run_revoked",
            Self::KeyMismatch => "run_key_mismatch",
            Self::Unknown => "run_unknown",
        }
    }

    /// Meldung für Clients.
    pub fn message(self) -> &'static str {
        match self {
            Self::Invalid => "Laufkennung (x-aigw-run) ungültig",
            Self::Expired => "Laufkennung (x-aigw-run) abgelaufen",
            Self::Revoked => "Lauf gesperrt – weder Tools noch Modelle sind erlaubt",
            Self::KeyMismatch => "Laufkennung gehört zu einem anderen API-Key",
            Self::Unknown => "Lauf unbekannt",
        }
    }

    /// Als API-Fehler (`403`).
    pub fn api_error(self) -> ApiError {
        ApiError::new(ErrorKind::PermissionDenied, self.message()).with_code(self.code())
    }
}

impl From<RunTokenError> for RunReject {
    fn from(e: RunTokenError) -> Self {
        match e {
            RunTokenError::Invalid => Self::Invalid,
            RunTokenError::Expired => Self::Expired,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Entscheidung je Tool-Aufruf
// ---------------------------------------------------------------------------------------------

/// Ergebnis der Prüfung eines `/mcp tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolDecision {
    /// Erlaubt.
    Allow,
    /// Abgelehnt (`code`: `run_required`, `tool_blocked`, `egress_blocked`).
    Deny {
        /// Fehlercode.
        code: &'static str,
        /// Entscheidende Regel (Richtlinie oder `builtin:…`, `requireRun`).
        rule: String,
        /// Meldung.
        message: String,
    },
    /// Freigabe erforderlich (`require-approval`). Andockstelle für AIGW-132: hier entsteht
    /// künftig eine Freigabe-Anfrage, gebunden an den Hash der Parameter.
    Approval {
        /// Entscheidende Regel.
        rule: String,
        /// Meldung.
        message: String,
    },
}

impl ToolDecision {
    /// Bezeichner für Metrik, Log und Webhook.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny { code, .. } if *code == "run_required" => "run_required",
            Self::Deny { .. } => "blocked",
            Self::Approval { .. } => "approval_required",
        }
    }
}

/// Eingaben der Entscheidung (alles Metadaten, nie Inhalte).
#[derive(Debug, Clone, Copy)]
pub struct ToolCallInput<'a> {
    /// Kontext (Organisation, Team, Key – Namen).
    pub ctx: ToolCtx<'a>,
    /// Server.
    pub server: &'a str,
    /// Tool (Name beim Upstream).
    pub tool: &'a str,
    /// Einstufung.
    pub class: ToolClass,
    /// Laufzustand.
    pub facts: RunFacts,
    /// Eine Freigabe verlangt eine Laufkennung.
    pub grant_requires_run: bool,
    /// Das Werkzeug prüft seine Ziele selbst gegen den Laufzustand (eingebautes `web_fetch`:
    /// `allow_when_sensitive`) – die Regel sensitive + egress greift dann nicht pauschal.
    pub egress_target_checked: bool,
}

/// Entscheidet einen Tool-Aufruf (rein, deterministisch). Reihenfolge: Pflicht zur
/// Laufkennung → Sperren (Richtlinie, eingebaut sensitive + egress) → Freigabe
/// (`require-approval`, eingebaut tainted + write) → erlaubt.
pub fn decide_tool_call(
    settings: &RunSettings,
    index: &ToolPolicyIndex,
    input: &ToolCallInput<'_>,
) -> ToolDecision {
    let f = input.facts;
    if (settings.require_run || input.grant_requires_run) && !f.has_run {
        return ToolDecision::Deny {
            code: "run_required",
            rule: if input.grant_requires_run {
                "McpGrant.requireRun".into()
            } else {
                "runs.require_run".into()
            },
            message: "Dieses Tool ist nur innerhalb eines Laufs erlaubt (Header x-aigw-run, \
                      Laufkennung über POST /v1/runs)"
                .into(),
        };
    }
    let v = index.decide_mcp(
        &input.ctx,
        input.server,
        input.tool,
        &f,
        input.class,
        settings.strict,
    );
    if let Some(o) = &v.observed {
        tracing::warn!(server = input.server, tool = input.tool, policy = %o, "Tool-Richtlinie (observe) auf /mcp");
    }
    let policy = v.policy.as_deref().unwrap_or("").to_owned();
    if v.effect != Effect::Allow && v.reason != Reason::Unapproved {
        return ToolDecision::Deny {
            code: "tool_blocked",
            message: format!("Tool durch Richtlinie {policy:?} gesperrt"),
            rule: policy,
        };
    }
    if settings.sensitive_egress
        && f.sensitive
        && input.class.effect == ToolEffect::Egress
        && !input.egress_target_checked
    {
        return ToolDecision::Deny {
            code: "egress_blocked",
            rule: "builtin:sensitive-egress".into(),
            message: "Lauf hat vertrauliche Daten gesehen – Tools mit Außenwirkung (egress) \
                      sind gesperrt"
                .into(),
        };
    }
    if v.effect != Effect::Allow {
        return ToolDecision::Approval {
            message: format!("Freigabe erforderlich (Richtlinie {policy:?})"),
            rule: policy,
        };
    }
    if settings.tainted_write && f.tainted && input.class.effect == ToolEffect::Write {
        return ToolDecision::Approval {
            rule: "builtin:tainted-write".into(),
            message: "Freigabe erforderlich: Lauf hat nicht vertrauenswürdige Inhalte gesehen \
                      (tainted), schreibende Tools brauchen eine Freigabe"
                .into(),
        };
    }
    ToolDecision::Allow
}

// ---------------------------------------------------------------------------------------------
// Ablehnungen (Sicherheitsereignis)
// ---------------------------------------------------------------------------------------------

/// Eine Ablehnung (Webhook `run.policy_denied`, Log, Metrik).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDenial {
    /// Lauf (fehlt bei `run_required`).
    pub run_id: Option<Id>,
    /// API-Key.
    pub api_key_id: Option<Id>,
    /// Team.
    pub team_id: Option<Id>,
    /// Organisation.
    pub organization_id: Option<Id>,
    /// Server.
    pub server: String,
    /// Tool.
    pub tool: String,
    /// Entscheidung (`blocked`, `approval_required`, `run_required`).
    pub decision: &'static str,
    /// Fehlercode.
    pub code: &'static str,
    /// Regel.
    pub rule: String,
    /// Einstufung.
    pub source: &'static str,
    /// Wirkung.
    pub effect: &'static str,
    /// Laufzustand.
    pub tainted: bool,
    /// Laufzustand.
    pub sensitive: bool,
    /// Request-ID.
    pub request_id: String,
}

/// Empfänger von Ablehnungen (Webhook).
pub type DenialHook = Arc<dyn Fn(&RunDenial) + Send + Sync>;

// ---------------------------------------------------------------------------------------------
// Metriken
// ---------------------------------------------------------------------------------------------

/// Zähler der Lauf-Kontrolle.
#[derive(Debug, Default)]
pub struct RunMetrics {
    /// Ausgestellte Kennungen.
    pub issued: AtomicU64,
    /// Abgewiesene Kennungen je Grund.
    pub rejected_invalid: AtomicU64,
    /// Abgelaufen.
    pub rejected_expired: AtomicU64,
    /// Gesperrt.
    pub rejected_revoked: AtomicU64,
    /// Fremder Key.
    pub rejected_key_mismatch: AtomicU64,
    /// Unbekannt.
    pub rejected_unknown: AtomicU64,
    /// Ablehnungen: gesperrt.
    pub denied_blocked: AtomicU64,
    /// Ablehnungen: Freigabe erforderlich.
    pub denied_approval: AtomicU64,
    /// Ablehnungen: ohne Laufkennung.
    pub denied_run_required: AtomicU64,
    /// Flags gesetzt.
    pub tainted: AtomicU64,
    /// Flags gesetzt.
    pub sensitive: AtomicU64,
    /// Fehler beim Abgleich/Schreiben.
    pub sync_errors: AtomicU64,
    /// Verworfene Ereignisse (Puffer voll).
    pub events_dropped: AtomicU64,
    /// Gesperrte Läufe im Speicher.
    pub revoked_cached: AtomicU64,
    /// Freigabeanträge angelegt (AIGW-132).
    pub approvals_requested: AtomicU64,
    /// Erneute Aufrufe zu einem offenen Antrag (kein Duplikat).
    pub approvals_deduplicated: AtomicU64,
    /// Anträge freigegeben (Admin-API).
    pub approvals_approved: AtomicU64,
    /// Anträge abgelehnt (Admin-API).
    pub approvals_rejected: AtomicU64,
    /// Freigegebene Aufrufe ausgeführt (genau einmal je Antrag).
    pub approvals_executed: AtomicU64,
    /// Automatische Läufe begonnen (AIGW-163; je Instanz).
    pub auto_started: AtomicU64,
    /// Aufrufe ohne Zuordnung, weil der Speicher voll war.
    pub auto_dropped: AtomicU64,
    /// Aktive automatische Läufe im Speicher.
    pub auto_active: AtomicU64,
}

impl RunMetrics {
    /// Zählt eine Entscheidung der Admin-API (`approved` bzw. `rejected`).
    pub fn note_approval_decision(&self, approved: bool) {
        Self::inc(if approved {
            &self.approvals_approved
        } else {
            &self.approvals_rejected
        });
    }

    fn inc(a: &AtomicU64) {
        a.fetch_add(1, Ordering::Relaxed);
    }

    /// Prometheus-Textformat.
    pub fn render_prometheus(&self, out: &mut String) {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# HELP aigw_run_tokens_issued_total Ausgestellte Laufkennungen (AIGW-129).\n\
             # TYPE aigw_run_tokens_issued_total counter\n\
             aigw_run_tokens_issued_total {}\n\
             # HELP aigw_run_tokens_rejected_total Abgewiesene Laufkennungen je Grund.\n\
             # TYPE aigw_run_tokens_rejected_total counter\n\
             aigw_run_tokens_rejected_total{{reason=\"invalid\"}} {}\n\
             aigw_run_tokens_rejected_total{{reason=\"expired\"}} {}\n\
             aigw_run_tokens_rejected_total{{reason=\"revoked\"}} {}\n\
             aigw_run_tokens_rejected_total{{reason=\"key_mismatch\"}} {}\n\
             aigw_run_tokens_rejected_total{{reason=\"unknown\"}} {}\n\
             # HELP aigw_run_policy_denials_total Abgelehnte Tool-Aufrufe auf /mcp (AIGW-131).\n\
             # TYPE aigw_run_policy_denials_total counter\n\
             aigw_run_policy_denials_total{{decision=\"blocked\"}} {}\n\
             aigw_run_policy_denials_total{{decision=\"approval_required\"}} {}\n\
             aigw_run_policy_denials_total{{decision=\"run_required\"}} {}\n\
             # HELP aigw_run_flags_total Gesetzte Flags des Laufzustands.\n\
             # TYPE aigw_run_flags_total counter\n\
             aigw_run_flags_total{{flag=\"tainted\"}} {}\n\
             aigw_run_flags_total{{flag=\"sensitive\"}} {}\n\
             # HELP aigw_run_sync_errors_total Fehler beim Abgleich der Läufe mit der Datenbank.\n\
             # TYPE aigw_run_sync_errors_total counter\n\
             aigw_run_sync_errors_total {}\n\
             # HELP aigw_run_events_dropped_total Verworfene Lauf-Ereignisse (Puffer voll).\n\
             # TYPE aigw_run_events_dropped_total counter\n\
             aigw_run_events_dropped_total {}\n\
             # HELP aigw_runs_revoked_cached Gesperrte, noch gültige Läufe im Speicher.\n\
             # TYPE aigw_runs_revoked_cached gauge\n\
             aigw_runs_revoked_cached {}\n\
             # HELP aigw_run_approvals_total Freigabeanträge für Tool-Aufrufe (AIGW-132) je Ereignis.\n\
             # TYPE aigw_run_approvals_total counter\n\
             aigw_run_approvals_total{{event=\"requested\"}} {}\n\
             aigw_run_approvals_total{{event=\"approved\"}} {}\n\
             aigw_run_approvals_total{{event=\"rejected\"}} {}\n\
             aigw_run_approvals_total{{event=\"executed\"}} {}\n\
             # HELP aigw_run_approvals_deduplicated_total Erneute Aufrufe zu einem offenen Freigabeantrag.\n\
             # TYPE aigw_run_approvals_deduplicated_total counter\n\
             aigw_run_approvals_deduplicated_total {}\n\
             # HELP aigw_runs_auto_started_total Begonnene automatische Läufe (AIGW-163).\n\
             # TYPE aigw_runs_auto_started_total counter\n\
             aigw_runs_auto_started_total {}\n\
             # HELP aigw_runs_auto_dropped_total Aufrufe ohne automatischen Lauf (Speicher voll).\n\
             # TYPE aigw_runs_auto_dropped_total counter\n\
             aigw_runs_auto_dropped_total {}\n\
             # HELP aigw_runs_auto_active Aktive automatische Läufe im Speicher.\n\
             # TYPE aigw_runs_auto_active gauge\n\
             aigw_runs_auto_active {}",
            g(&self.issued),
            g(&self.rejected_invalid),
            g(&self.rejected_expired),
            g(&self.rejected_revoked),
            g(&self.rejected_key_mismatch),
            g(&self.rejected_unknown),
            g(&self.denied_blocked),
            g(&self.denied_approval),
            g(&self.denied_run_required),
            g(&self.tainted),
            g(&self.sensitive),
            g(&self.sync_errors),
            g(&self.events_dropped),
            g(&self.revoked_cached),
            g(&self.approvals_requested),
            g(&self.approvals_approved),
            g(&self.approvals_rejected),
            g(&self.approvals_executed),
            g(&self.approvals_deduplicated),
            g(&self.auto_started),
            g(&self.auto_dropped),
            g(&self.auto_active),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Dienst
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Pending {
    counts: HashMap<Id, RunCounts>,
    events: Vec<RunEvent>,
    /// Automatische Läufe, die seit dem letzten Schreiben begonnen bzw. fortgesetzt wurden.
    auto: HashMap<Id, NewAutoRun>,
}

/// Aktiver automatischer Lauf im Speicher (AIGW-163).
#[derive(Debug, Clone, Copy)]
struct AutoEntry {
    id: Id,
    last_ms: i64,
}

/// Aufrufer eines automatischen Laufs (aus der Anmeldung; Namen zur Anzeige).
#[derive(Debug, Clone, Copy)]
pub struct AutoCaller<'a> {
    /// Anmeldung.
    pub auth: &'a AuthContext,
    /// Client (`x-aigw-client`/`user-agent`, gekürzt).
    pub client: Option<&'a str>,
}

/// Hash der Zuordnung: Key, Art, Kennung (die Kennung selbst wird nie gespeichert).
fn auto_hash(key: Id, kind: AutoSessionKind, value: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("aigw auto-run v1");
    h.update(key.as_bytes());
    h.update(kind.as_str().as_bytes());
    h.update(&[0]);
    h.update(value.as_bytes());
    *h.finalize().as_bytes()
}

/// Deterministische Lauf-ID (UUIDv7-Form): Zeitstempel = Beginn des Zeitfensters, Rest aus dem
/// Hash – Instanzen, die dieselbe Session im selben Fenster zuerst sehen, kommen auf dieselbe
/// ID (Upsert).
fn auto_id(hash: &[u8; 32], window_start_ms: i64) -> Id {
    let mut h = blake3::Hasher::new_derive_key("aigw auto-run id v1");
    h.update(hash);
    h.update(&window_start_ms.to_le_bytes());
    let r = h.finalize();
    let mut bytes = [0u8; 10];
    bytes.copy_from_slice(&r.as_bytes()[..10]);
    uuid::Builder::from_unix_timestamp_millis(u64::try_from(window_start_ms).unwrap_or(0), &bytes)
        .into_uuid()
}

fn hex8(b: &[u8]) -> String {
    let mut s = String::with_capacity(16);
    for x in b.iter().take(8) {
        let _ = write!(s, "{x:02x}");
    }
    s
}

const FLAG_TAINTED: u8 = 1;
const FLAG_SENSITIVE: u8 = 2;

fn bit(flag: RunFlag) -> u8 {
    match flag {
        RunFlag::Tainted => FLAG_TAINTED,
        RunFlag::Sensitive => FLAG_SENSITIVE,
    }
}

/// Header mit einer Gesprächskennung (Vorrang vor Feldern im Body, AIGW-163).
pub const SESSION_HEADERS: [&str; 2] = ["x-aigw-session", "x-session-id"];
/// Schlüssel in `metadata` einer LLM-Anfrage, die ein Gespräch kennzeichnen.
const SESSION_METADATA: [&str; 3] = ["session_id", "conversation_id", "thread_id"];

fn header_value<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Zuordnung einer LLM-Anfrage ohne Laufkennung (AIGW-163): Header `x-aigw-session` bzw.
/// `x-session-id`, sonst `metadata.session_id|conversation_id|thread_id`, sonst OpenAI `user`
/// bzw. Anthropic `metadata.user_id` → `conversation`; ohne Kennung Key + Client → `client`.
pub fn llm_session(
    headers: &HeaderMap,
    req: Option<&aigw_core::ir::ChatRequest>,
    client: Option<&str>,
) -> (AutoSessionKind, String) {
    if let Some(v) = SESSION_HEADERS
        .iter()
        .find_map(|h| header_value(headers, h))
    {
        return (AutoSessionKind::Conversation, v.to_owned());
    }
    if let Some(req) = req {
        let meta = req.metadata.as_ref().and_then(|m| {
            SESSION_METADATA.iter().find_map(|k| {
                m.get(*k)
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(|v| format!("{k}={v}"))
            })
        });
        if let Some(v) = meta {
            return (AutoSessionKind::Conversation, v);
        }
        if let Some(u) = req.user.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            return (AutoSessionKind::Conversation, format!("user={u}"));
        }
    }
    (AutoSessionKind::Client, client.unwrap_or("-").to_owned())
}

/// Zuordnung eines MCP-Aufrufs ohne Laufkennung (AIGW-163): MCP-Session (`Mcp-Session-Id`),
/// sonst Key + Client.
pub fn mcp_session(
    headers: &HeaderMap,
    session_header: &str,
    client: Option<&str>,
) -> (AutoSessionKind, String) {
    match header_value(headers, session_header) {
        Some(v) => (AutoSessionKind::McpSession, v.to_owned()),
        None => (AutoSessionKind::Client, client.unwrap_or("-").to_owned()),
    }
}

/// Lauf-Kontrolle einer Instanz.
pub struct RunService {
    /// Wirksame Einstellungen (AIGW-144: zur Laufzeit über `GatewaySettings` austauschbar).
    settings: arc_swap::ArcSwap<RunSettings>,
    signer: RunSigner,
    store: Arc<dyn RunStore>,
    /// Gesperrte Läufe → Ablauf (Unix-ms).
    revoked: DashMap<Id, i64>,
    /// Gesetzte Flags (nur setzbar, daher nie veraltet).
    flags: DashMap<Id, u8>,
    pending: Mutex<Pending>,
    hook: Option<DenialHook>,
    approval_hook: Option<ApprovalHook>,
    metrics: Arc<RunMetrics>,
    last_sync_ms: AtomicI64,
    last_purge_ms: AtomicI64,
    /// Aktive automatische Läufe: Hash der Zuordnung → Lauf (AIGW-163).
    auto: DashMap<[u8; 32], AutoEntry>,
}

impl fmt::Debug for RunService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunService")
            .field("settings", &*self.settings.load())
            .field("signer", &self.signer)
            .field("revoked", &self.revoked.len())
            .finish_non_exhaustive()
    }
}

/// Anfrage an `POST /v1/runs`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssueRequest {
    /// Name des Agenten (z. B. `claude-code`).
    #[serde(default)]
    pub agent: Option<String>,
    /// Mensch, in dessen Auftrag der Lauf läuft (Zuordnung, keine Anmeldung).
    #[serde(default)]
    pub subject: Option<String>,
    /// Auslöser.
    #[serde(default)]
    pub trigger: RunTrigger,
    /// Gültigkeit in Sekunden (Standard `runs.default_ttl_secs`, höchstens
    /// `runs.max_ttl_secs`).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Antwort von `POST /v1/runs`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedRun {
    /// Lauf.
    pub run_id: Id,
    /// Laufkennung (Wert für den Header).
    pub token: String,
    /// Header-Name (`x-aigw-run`).
    pub header: &'static str,
    /// Ablauf (RFC 3339).
    pub expires_at: String,
    /// Lauf startet als `tainted` (Auslöser nicht vertrauenswürdig).
    pub tainted: bool,
}

fn check_text(field: &str, v: Option<&str>, max: usize) -> Result<(), ApiError> {
    if let Some(v) = v
        && (v.is_empty() || v.len() > max || v.chars().any(char::is_control))
    {
        return Err(ApiError::invalid_request(format!(
            "{field}: 1–{max} Zeichen ohne Steuerzeichen"
        ))
        .with_param(field));
    }
    Ok(())
}

impl RunService {
    /// Neuer Dienst. `signer`: Schlüssel aus dem Master-Key ([`SIGNING_LABEL`]).
    pub fn new(settings: RunSettings, signer: RunSigner, store: Arc<dyn RunStore>) -> Self {
        Self {
            settings: arc_swap::ArcSwap::from_pointee(settings),
            signer,
            store,
            revoked: DashMap::new(),
            flags: DashMap::new(),
            pending: Mutex::new(Pending::default()),
            hook: None,
            approval_hook: None,
            metrics: Arc::default(),
            last_sync_ms: AtomicI64::new(i64::MIN),
            last_purge_ms: AtomicI64::new(0),
            auto: DashMap::new(),
        }
    }

    /// Automatischer Lauf für einen Aufruf ohne Laufkennung (AIGW-163). `None`, wenn
    /// `runs.auto: off`, ohne API-Key, bei leerer Kennung oder wenn der Speicher voll ist.
    /// Nur im Speicher; angelegt bzw. verlängert wird gepuffert mit dem nächsten Abgleich.
    pub fn auto_run(
        &self,
        caller: AutoCaller<'_>,
        kind: AutoSessionKind,
        value: &str,
    ) -> Option<Id> {
        let settings = self.settings.load();
        if !settings.auto {
            return None;
        }
        let key = caller.auth.key.as_ref()?;
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let mut cut = value.len().min(MAX_AUTO_VALUE);
        while !value.is_char_boundary(cut) {
            cut -= 1;
        }
        let hash = auto_hash(key.key.id, kind, &value[..cut]);
        let now = now_ms();
        let idle = i64::try_from(settings.auto_idle_secs.max(1))
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000);
        let (id, started) = match self.auto.get_mut(&hash) {
            Some(mut e) if now.saturating_sub(e.last_ms) <= idle => {
                e.last_ms = now;
                (e.id, false)
            }
            existing => {
                let previous = existing.as_ref().map(|e| e.id);
                drop(existing);
                if previous.is_none() && self.auto.len() >= MAX_AUTO_RUNS {
                    RunMetrics::inc(&self.metrics.auto_dropped);
                    return None;
                }
                let window = now - now.rem_euclid(idle);
                let mut id = auto_id(&hash, window);
                // Nach Leerlauf nie dieselbe ID wie der beendete Lauf (Uhrensprung, Grenzfall).
                if previous == Some(id) {
                    id = auto_id(&hash, window.saturating_add(idle));
                }
                self.auto.insert(hash, AutoEntry { id, last_ms: now });
                RunMetrics::inc(&self.metrics.auto_started);
                (id, true)
            }
        };
        let expires = now.saturating_add(idle);
        if let Ok(mut p) = self.pending.lock() {
            match p.auto.get_mut(&id) {
                Some(r) => r.expires_ms = r.expires_ms.max(expires),
                None => {
                    p.auto.insert(
                        id,
                        NewAutoRun {
                            id,
                            api_key_id: key.key.id,
                            api_key_name: key.key.metadata.name.clone(),
                            team_id: key.team.as_ref().map(|t| t.id),
                            team_name: key.team.as_ref().map(|t| t.metadata.name.clone()),
                            organization_id: key.organization.as_ref().map(|o| o.id),
                            organization_name: key
                                .organization
                                .as_ref()
                                .map(|o| o.metadata.name.clone()),
                            client: caller.client.map(str::to_owned),
                            session_kind: kind,
                            session_ref: hex8(&hash),
                            started_ms: now,
                            expires_ms: expires,
                            workload: caller.auth.workload.as_deref().cloned(),
                        },
                    );
                }
            }
        }
        if started {
            tracing::debug!(run_id = %id, kind = kind.as_str(), "Automatischer Lauf begonnen");
        }
        Some(id)
    }

    /// Meldet Ablehnungen zusätzlich an `hook` (Webhook `run.policy_denied`).
    #[must_use]
    pub fn with_denial_hook(mut self, hook: DenialHook) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Einstellungen (aktueller Stand).
    pub fn settings(&self) -> Arc<RunSettings> {
        self.settings.load_full()
    }

    /// Ersetzt die Einstellungen (AIGW-144, Hot Reload über `GatewaySettings`). Der
    /// Abgleichtakt (`sync_interval_ms`) bleibt der beim Start gewählte.
    pub fn set_settings(&self, settings: RunSettings) {
        if *self.settings.load_full() != settings {
            tracing::info!(settings = ?settings, "Lauf-Kontrolle: Einstellungen geändert");
            self.settings.store(Arc::new(settings));
        }
    }

    /// Zähler.
    pub fn metrics(&self) -> Arc<RunMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Stellt eine Laufkennung für den angemeldeten Key aus.
    pub async fn issue(
        &self,
        auth: &AuthContext,
        req: IssueRequest,
    ) -> Result<IssuedRun, ApiError> {
        let Some(key) = &auth.key else {
            return Err(ApiError::new(
                ErrorKind::Authentication,
                "Laufkennungen nur für angemeldete API-Keys",
            )
            .with_code("invalid_api_key"));
        };
        check_text("agent", req.agent.as_deref(), MAX_AGENT_LEN)?;
        check_text("subject", req.subject.as_deref(), MAX_SUBJECT_LEN)?;
        check_text("trigger.ref", req.trigger.reference.as_deref(), MAX_REF_LEN)?;
        let ttl = req
            .ttl_secs
            .unwrap_or(self.settings.load().default_ttl_secs);
        if ttl == 0 || ttl > self.settings.load().max_ttl_secs {
            return Err(ApiError::invalid_request(format!(
                "ttlSecs: 1–{} Sekunden",
                self.settings.load().max_ttl_secs
            ))
            .with_param("ttlSecs"));
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut exp = now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
        // Nie länger als der Key selbst gilt.
        if let Some(k) = key.expires_at {
            exp = exp.min(k.unix_timestamp());
        }
        let trusted = req.trigger.is_trusted();
        let claims = RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: key.key.id,
            team_id: key.team.as_ref().map(|t| t.id),
            subject: req.subject,
            agent: req.agent,
            trigger_kind: req.trigger.kind,
            trigger_ref: req.trigger.reference,
            trusted,
            issued_at: now,
            expires_at: exp,
        };
        let token = self
            .signer
            .sign(&claims)
            .map_err(|e| ApiError::new(ErrorKind::Internal, format!("Laufkennung: {e}")))?;
        let run = NewRun {
            api_key_name: key.key.metadata.name.clone(),
            team_name: key.team.as_ref().map(|t| t.metadata.name.clone()),
            organization_id: key.organization.as_ref().map(|o| o.id),
            organization_name: key.organization.as_ref().map(|o| o.metadata.name.clone()),
            workload: auth.workload.as_deref().cloned(),
            claims: claims.clone(),
        };
        self.store.create_run(&run).await.map_err(|e| {
            tracing::error!(error = %e, "Lauf konnte nicht gespeichert werden");
            ApiError::new(ErrorKind::Internal, "Lauf konnte nicht gespeichert werden")
        })?;
        if !trusted {
            self.flags.insert(claims.run_id, FLAG_TAINTED);
        }
        RunMetrics::inc(&self.metrics.issued);
        // Wurzel des Lauf-Traces (AIGW-139); sofort geschlossen.
        drop(crate::trace::run_span(&claims));
        tracing::info!(
            run_id = %claims.run_id,
            api_key = %key.key.metadata.name,
            agent = claims.agent.as_deref().unwrap_or(""),
            trigger = claims.trigger_kind.as_str(),
            trusted,
            "Laufkennung ausgestellt"
        );
        let expires_at = OffsetDateTime::from_unix_timestamp(exp)
            .ok()
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_default();
        Ok(IssuedRun {
            run_id: claims.run_id,
            token,
            header: RUN_HEADER,
            expires_at,
            tainted: !trusted,
        })
    }

    /// Prüft den Header `x-aigw-run` (fehlt er: `Ok(None)`). Mit Key (`auth.key`) muss die
    /// Kennung zu diesem Key gehören.
    pub fn verify(
        &self,
        headers: &HeaderMap,
        auth: &AuthContext,
    ) -> Result<Option<Arc<RunCtx>>, RunReject> {
        let Some(raw) = headers.get(RUN_HEADER) else {
            return Ok(None);
        };
        let r = self.verify_token(raw.to_str().unwrap_or(""), auth);
        if let Err(e) = r {
            let m = &self.metrics;
            RunMetrics::inc(match e {
                RunReject::Invalid => &m.rejected_invalid,
                RunReject::Expired => &m.rejected_expired,
                RunReject::Revoked => &m.rejected_revoked,
                RunReject::KeyMismatch => &m.rejected_key_mismatch,
                RunReject::Unknown => &m.rejected_unknown,
            });
            tracing::info!(reason = e.code(), "Laufkennung abgewiesen");
        }
        r.map(Some)
    }

    fn verify_token(&self, token: &str, auth: &AuthContext) -> Result<Arc<RunCtx>, RunReject> {
        let claims = self
            .signer
            .verify(token.trim(), OffsetDateTime::now_utc().unix_timestamp())?;
        if self.revoked.contains_key(&claims.run_id) {
            return Err(RunReject::Revoked);
        }
        if let Some(k) = auth.api_key_id()
            && k != claims.api_key_id
        {
            return Err(RunReject::KeyMismatch);
        }
        Ok(Arc::new(RunCtx { claims }))
    }

    /// Lauf für den Trace (AIGW-139): `run_id` einer Kennung mit gültiger Signatur, die nicht
    /// abgelaufen ist – noch vor der Schlüsselprüfung, damit schon der Wurzel-Span zum Trace des
    /// Laufs gehört. Die eigentliche Prüfung (Sperre, Key) folgt in [`Self::verify`]; eine dort
    /// abgewiesene Anfrage erscheint mit Fehlerstatus im Lauf-Trace (Nachweis des Versuchs).
    pub fn trace_hint(&self, headers: &HeaderMap) -> Option<Id> {
        let raw = headers.get(RUN_HEADER)?.to_str().ok()?;
        self.signer
            .verify(raw.trim(), OffsetDateTime::now_utc().unix_timestamp())
            .ok()
            .map(|c| c.run_id)
    }

    /// Prüft eine Laufkennung ohne Bezug auf einen angemeldeten Key (Signatur, Ablauf,
    /// Sperre) – z. B. für den Egress-Proxy, der sich mit der Kennung anmeldet.
    pub fn verify_standalone(&self, token: &str) -> Result<RunClaims, RunReject> {
        self.verify_token(token, &AuthContext::default())
            .map(|r| r.claims.clone())
    }

    /// Gespeicherter Zustand eines Laufs (Flags im Speicher ergänzt).
    pub async fn state_of(&self, id: Id) -> Result<Option<aigw_core::runs::RunStateRow>, String> {
        let row = self.store.run_state(id).await?;
        let cached = self.flags.get(&id).map_or(0, |v| *v);
        Ok(row.map(|mut r| {
            r.tainted |= cached & FLAG_TAINTED != 0;
            r.sensitive |= cached & FLAG_SENSITIVE != 0;
            r.revoked |= self.revoked.contains_key(&id);
            r
        }))
    }

    /// Ereignis eines Laufs puffern (z. B. Egress-Verbindungen); zählt als Aufruf.
    pub fn note_event(&self, ev: RunEvent) {
        self.push(Some(ev.run_id), |_| {}, Some(ev));
    }

    /// Ist der Lauf (laut Speicher der Instanz) gesperrt?
    pub fn is_revoked(&self, run: Id) -> bool {
        self.revoked.contains_key(&run)
    }

    /// Laufzustand aus der Datenbank (Flags im Speicher ergänzen; gesperrt → Fehler).
    pub async fn facts(&self, run: &RunCtx) -> Result<RunFacts, RunReject> {
        let id = run.id();
        let row = self.store.run_state(id).await.map_err(|e| {
            tracing::error!(run_id = %id, error = %e, "Laufzustand nicht lesbar");
            RunMetrics::inc(&self.metrics.sync_errors);
            RunReject::Unknown
        })?;
        let Some(row) = row else {
            return Err(RunReject::Unknown);
        };
        if row.revoked {
            self.revoked
                .insert(id, run.claims.expires_at.saturating_mul(1000));
            RunMetrics::inc(&self.metrics.rejected_revoked);
            return Err(RunReject::Revoked);
        }
        let cached = self.flags.get(&id).map_or(0, |v| *v);
        Ok(RunFacts {
            has_run: true,
            tainted: row.tainted || cached & FLAG_TAINTED != 0,
            sensitive: row.sensitive || cached & FLAG_SENSITIVE != 0,
        })
    }

    /// Setzt ein Flag (Datenbank, dann Speicher). Ereignis mit Quelle (Server, Tool, Request).
    pub async fn set_flag(
        &self,
        run: &RunCtx,
        flag: RunFlag,
        server: &str,
        tool: &str,
        request_id: &str,
    ) -> Result<(), String> {
        self.set_flag_id(run.id(), flag, server, tool, Some(request_id), "tool")
            .await
    }

    /// Wie [`Self::set_flag`] für einen Lauf nach ID; `source` steht im Ereignis (`tool`,
    /// `egress`).
    pub async fn set_flag_id(
        &self,
        id: Id,
        flag: RunFlag,
        server: &str,
        tool: &str,
        request_id: Option<&str>,
        source: &str,
    ) -> Result<(), String> {
        if self.flags.get(&id).is_some_and(|v| *v & bit(flag) != 0) {
            return Ok(());
        }
        let kind = match flag {
            RunFlag::Tainted => RunEventKind::Tainted,
            RunFlag::Sensitive => RunEventKind::Sensitive,
        };
        let mut ev = RunEvent::new(id, kind, now_ms());
        ev.server = Some(server.to_owned());
        ev.tool = Some(tool.to_owned());
        ev.request_id = request_id.map(str::to_owned);
        ev.data = Some(serde_json::json!({"source": source}));
        let new = self.store.set_flag(id, flag, ev).await?;
        *self.flags.entry(id).or_insert(0) |= bit(flag);
        if new {
            RunMetrics::inc(match flag {
                RunFlag::Tainted => &self.metrics.tainted,
                RunFlag::Sensitive => &self.metrics.sensitive,
            });
            tracing::info!(run_id = %id, flag = flag.as_str(), server, tool, "Laufzustand gesetzt");
        }
        Ok(())
    }

    fn push(&self, run: Option<Id>, f: impl FnOnce(&mut RunCounts), event: Option<RunEvent>) {
        let Ok(mut p) = self.pending.lock() else {
            return;
        };
        if let Some(id) = run {
            let c = p.counts.entry(id).or_default();
            f(c);
            c.last_call_ms = c.last_call_ms.max(now_ms());
        }
        if let Some(ev) = event {
            if p.events.len() >= MAX_PENDING_EVENTS {
                RunMetrics::inc(&self.metrics.events_dropped);
            } else {
                p.events.push(ev);
            }
        }
    }

    /// LLM-Anfrage im Lauf (Zähler; die Anfrage selbst steht im Request-Log mit `run_id`).
    /// Auch für automatische Läufe (AIGW-163).
    pub fn note_llm_call(&self, run: Id) {
        self.push(Some(run), |c| c.llm_calls += 1, None);
    }

    /// Tool-Aufruf im Lauf: Zähler und Ereignis `tool-call` (Verweis aufs Request-Log).
    pub fn note_tool_call(
        &self,
        run: Id,
        server: &str,
        tool: &str,
        class: ToolClass,
        request_id: &str,
        outcome: &str,
    ) {
        let mut ev = RunEvent::new(run, RunEventKind::ToolCall, now_ms());
        ev.server = Some(server.to_owned());
        ev.tool = Some(tool.to_owned());
        ev.request_id = Some(request_id.to_owned());
        ev.data = Some(serde_json::json!({
            "source": class.source.as_str(),
            "effect": class.effect.as_str(),
            "outcome": outcome,
        }));
        self.push(Some(run), |c| c.tool_calls += 1, Some(ev));
    }

    /// Tool-Aufruf ohne Upstream-Anmeldung (Konzept 20 §15, AIGW-157): Lauf-Ereignis
    /// `mcp.authorization_required` mit Code, Verfahren, Profil und Agent (nie Tokens), damit
    /// die Zeitleiste zeigt, warum ein Tool nicht lief.
    pub fn note_authorization_required(
        &self,
        run: Id,
        server: &str,
        tool: &str,
        request_id: &str,
        data: serde_json::Value,
    ) {
        let mut ev = RunEvent::new(run, RunEventKind::AuthorizationRequired, now_ms());
        ev.server = Some(server.to_owned());
        ev.tool = Some(tool.to_owned());
        ev.request_id = Some(request_id.to_owned());
        ev.data = Some(data);
        self.push(Some(run), |_| {}, Some(ev));
    }

    /// Ablehnung: Log, Metrik, Webhook, Lauf-Ereignis `denied` (im ausgestellten bzw.
    /// automatischen Lauf `run`).
    pub fn note_denial(&self, run: Option<Id>, denial: &RunDenial) {
        let m = &self.metrics;
        RunMetrics::inc(match denial.decision {
            "run_required" => &m.denied_run_required,
            "approval_required" => &m.denied_approval,
            _ => &m.denied_blocked,
        });
        tracing::warn!(
            run_id = ?denial.run_id,
            server = %denial.server,
            tool = %denial.tool,
            decision = denial.decision,
            rule = %denial.rule,
            source = denial.source,
            effect = denial.effect,
            tainted = denial.tainted,
            sensitive = denial.sensitive,
            "Lauf-Kontrolle: Tool-Aufruf abgelehnt"
        );
        if let Some(h) = &self.hook {
            h(denial);
        }
        let event = run.map(|r| {
            let mut ev = RunEvent::new(r, RunEventKind::Denied, now_ms());
            ev.server = Some(denial.server.clone());
            ev.tool = Some(denial.tool.clone());
            ev.request_id = Some(denial.request_id.clone());
            ev.data = Some(serde_json::json!({
                "decision": denial.decision,
                "code": denial.code,
                "rule": denial.rule,
                "source": denial.source,
                "effect": denial.effect,
                "tainted": denial.tainted,
                "sensitive": denial.sensitive,
            }));
            ev
        });
        if let Some(r) = run {
            self.push(Some(r), |c| c.denied += 1, event);
        }
    }

    /// Entscheidung für einen Tool-Aufruf mit den Einstellungen dieses Dienstes.
    pub fn decide_tool_call(
        &self,
        index: &ToolPolicyIndex,
        input: &ToolCallInput<'_>,
    ) -> ToolDecision {
        decide_tool_call(&self.settings.load(), index, input)
    }

    /// Abgleich: neue Sperren lesen, abgelaufene vergessen, Zähler/Ereignisse schreiben,
    /// abgelaufene Läufe gelegentlich aufräumen.
    pub async fn sync(&self) {
        let now = now_ms();
        let last = self.last_sync_ms.load(Ordering::Relaxed);
        let since = if last == i64::MIN {
            now.saturating_sub(i64::try_from(self.settings.load().max_ttl_secs).unwrap_or(0) * 1000)
                .saturating_sub(SYNC_OVERLAP_MS)
        } else {
            last.saturating_sub(SYNC_OVERLAP_MS)
        };
        match self.store.revoked_since(since).await {
            Ok(list) => {
                for (id, exp) in list {
                    if exp > now {
                        self.revoked.insert(id, exp);
                    }
                }
                self.last_sync_ms.store(now, Ordering::Relaxed);
            }
            Err(e) => {
                RunMetrics::inc(&self.metrics.sync_errors);
                tracing::warn!(error = %e, "Läufe: Abgleich der Sperren fehlgeschlagen");
            }
        }
        self.revoked.retain(|_, exp| *exp > now);
        let idle = i64::try_from(self.settings.load().auto_idle_secs)
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000);
        self.auto
            .retain(|_, e| now.saturating_sub(e.last_ms) <= idle);
        self.metrics
            .auto_active
            .store(self.auto.len() as u64, Ordering::Relaxed);
        self.metrics
            .revoked_cached
            .store(self.revoked.len() as u64, Ordering::Relaxed);
        self.flush().await;
        if now.saturating_sub(self.last_purge_ms.load(Ordering::Relaxed)) >= PURGE_EVERY_MS {
            self.last_purge_ms.store(now, Ordering::Relaxed);
            // `runs.retention_days: 0` = unbegrenzt aufbewahren (AIGW-139).
            if self.settings.load().retention_days > 0 {
                let keep = i64::from(self.settings.load().retention_days) * 86_400_000;
                match self.store.purge_runs(now.saturating_sub(keep)).await {
                    Ok(n) if n > 0 => tracing::info!(runs = n, "Abgelaufene Läufe aufgeräumt"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "Läufe: Aufräumen fehlgeschlagen"),
                }
            }
            // Flags abgelaufener Läufe vergessen (Speicher begrenzen).
            self.flags.retain(|id, _| {
                id.get_timestamp().is_none_or(|t| {
                    let (s, _) = t.to_unix();
                    i64::try_from(s).unwrap_or(0).saturating_mul(1000)
                        + i64::try_from(self.settings.load().max_ttl_secs).unwrap_or(0) * 1000
                        > now
                })
            });
        }
    }

    /// Schreibt gepufferte Zähler und Ereignisse.
    pub async fn flush(&self) {
        let batch = match self.pending.lock() {
            Ok(mut p) => std::mem::take(&mut *p),
            Err(_) => return,
        };
        if batch.counts.is_empty() && batch.events.is_empty() && batch.auto.is_empty() {
            return;
        }
        // AIGW-163: automatische Läufe zuerst (Fremdschlüssel der Ereignisse).
        if !batch.auto.is_empty() {
            let auto: Vec<NewAutoRun> = batch.auto.into_values().collect();
            if let Err(e) = self.store.upsert_auto_runs(&auto).await {
                RunMetrics::inc(&self.metrics.sync_errors);
                tracing::warn!(error = %e, "Läufe: automatische Läufe nicht geschrieben");
            }
        }
        if batch.counts.is_empty() && batch.events.is_empty() {
            return;
        }
        let counts: Vec<(Id, RunCounts)> = batch.counts.into_iter().collect();
        if let Err(e) = self.store.record_batch(counts, batch.events).await {
            RunMetrics::inc(&self.metrics.sync_errors);
            tracing::warn!(error = %e, "Läufe: Zähler/Ereignisse nicht geschrieben");
        }
    }

    /// Startet den Abgleich im Hintergrund (sofort, dann alle `sync_interval_ms`).
    pub fn spawn(self: &Arc<Self>) -> RunTask {
        let me = Arc::clone(self);
        let every = Duration::from_millis(self.settings.load().sync_interval_ms.max(100));
        let mut tasks = vec![tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                me.sync().await;
            }
        })];
        // AIGW-140: Weckrufe anderer Instanzen für Wartende (Postgres `LISTEN`).
        tasks.extend(self.store.spawn_signal_listener());
        RunTask(tasks)
    }

    /// Zustand eines Antrags derselben Bindung (AIGW-140, `approval_status`); `None` bei
    /// unbekannter oder fremder ID.
    pub async fn approval_state(
        &self,
        id: Id,
        binding: &str,
    ) -> Result<Option<aigw_core::approvals::ApprovalState>, String> {
        self.store.approval_state(id, binding, now_ms()).await
    }

    /// Weckrufe für Wartende (Antrag geändert, Lauf gesperrt), falls der Speicher sie liefert.
    pub fn approval_signals(&self) -> Option<tokio::sync::broadcast::Receiver<Id>> {
        self.store.approval_signals()
    }
}

// ---------------------------------------------------------------------------------------------
// Freigabeanträge (AIGW-132)
// ---------------------------------------------------------------------------------------------

/// Empfänger von Freigabe-Ereignissen (Webhook `approval.requested`): Ereignisname, Daten.
pub type ApprovalHook = Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

/// Ein Tool-Aufruf, für den eine Regel eine Freigabe verlangt.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalRequest<'a> {
    /// Anmeldung (Key, Team, Organisation).
    pub auth: &'a AuthContext,
    /// Lauf (fehlt: an den Key gebunden).
    pub run: Option<&'a RunCtx>,
    /// Server.
    pub server: &'a str,
    /// Tool (Name beim Upstream).
    pub tool: &'a str,
    /// Einstufung.
    pub class: ToolClass,
    /// Entscheidende Regel.
    pub rule: &'a str,
    /// Begründung der Regel.
    pub reason: &'a str,
    /// Argumente des Aufrufs (`params.arguments`; fehlt: `{}`).
    pub arguments: Option<&'a serde_json::Value>,
    /// Request-ID.
    pub request_id: &'a str,
}

/// Ergebnis für einen Aufruf, der eine Freigabe braucht.
#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalOutcome {
    /// Freigegeben und soeben verbraucht: genau einmal mit diesen (gespeicherten, vom Menschen
    /// gesehenen) Argumenten ausführen.
    Execute {
        /// Antrag.
        id: Id,
        /// Argumente.
        arguments: serde_json::Value,
    },
    /// Wartet auf Entscheidung.
    Pending {
        /// Antrag.
        id: Id,
        /// Ablauf (Unix-ms).
        expires_at_ms: i64,
        /// Neu angelegt (sonst: bestehender Antrag, kein Duplikat).
        created: bool,
    },
    /// Abgelehnt.
    Rejected {
        /// Antrag.
        id: Id,
        /// Entschieden von.
        by: Option<String>,
        /// Kommentar.
        comment: Option<String>,
    },
}

/// Warum kein Antrag entstehen konnte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    /// Argumente zu groß für einen Antrag.
    TooLarge,
    /// Datenbank (fail closed: keine Ausführung).
    Store(String),
}

impl RunService {
    /// Meldet Freigabe-Ereignisse zusätzlich an `hook` (Webhook `approval.requested`).
    #[must_use]
    pub fn with_approval_hook(mut self, hook: ApprovalHook) -> Self {
        self.approval_hook = Some(hook);
        self
    }

    /// Freigabeantrag zu einem Aufruf: verbraucht eine passende Freigabe (gleiche Bindung,
    /// Server, Tool, Argument-Hash) genau einmal, meldet einen offenen bzw. abgelehnten Antrag
    /// oder legt einen neuen an. `Ok(None)`: ohne API-Key gibt es keine Bindung (kein Antrag).
    pub async fn request_approval(
        &self,
        req: &ApprovalRequest<'_>,
    ) -> Result<Option<ApprovalOutcome>, ApprovalError> {
        let Some(key) = req.auth.key.as_deref() else {
            return Ok(None);
        };
        let empty = serde_json::Value::Object(serde_json::Map::new());
        let canonical = aigw_core::approvals::canonical_json(req.arguments.unwrap_or(&empty));
        if canonical.len() > aigw_core::approvals::MAX_APPROVAL_ARGS_BYTES {
            return Err(ApprovalError::TooLarge);
        }
        let now = now_ms();
        let ttl = i64::try_from(self.settings.load().approval_ttl_secs).unwrap_or(i64::MAX);
        let mut expires = now.saturating_add(ttl.saturating_mul(1000));
        if let Some(r) = req.run {
            expires = expires.min(r.claims.expires_at.saturating_mul(1000));
        }
        let claims = req.run.map(|r| &r.claims);
        let new = aigw_core::approvals::NewApproval {
            id: uuid::Uuid::now_v7(),
            run_id: req.run.map(RunCtx::id),
            api_key_id: key.key.id,
            api_key_name: key.key.metadata.name.clone(),
            api_key_user: key.key.spec.user.clone(),
            team_id: key.team.as_ref().map(|t| t.id),
            team_name: key.team.as_ref().map(|t| t.metadata.name.clone()),
            organization_id: key.organization.as_ref().map(|o| o.id),
            organization_name: key.organization.as_ref().map(|o| o.metadata.name.clone()),
            subject: claims.and_then(|c| c.subject.clone()),
            agent: claims.and_then(|c| c.agent.clone()),
            trigger_ref: claims.and_then(|c| c.trigger_ref.clone()),
            server: req.server.to_owned(),
            tool: req.tool.to_owned(),
            args_hash: aigw_core::approvals::args_hash(&canonical),
            arguments: canonical,
            source: req.class.source.as_str().to_owned(),
            effect: req.class.effect.as_str().to_owned(),
            rule: req.rule.to_owned(),
            reason: req.reason.to_owned(),
            request_id: Some(req.request_id.to_owned()),
            created_at_ms: now,
            expires_at_ms: expires,
        };
        // Zweiter Durchgang nur, wenn eine Freigabe gleichzeitig verbraucht wurde.
        for _ in 0..2 {
            let m = self
                .store
                .open_approval(&new, now_ms())
                .await
                .map_err(ApprovalError::Store)?;
            match m.status {
                aigw_core::approvals::ApprovalStatus::Approved => {
                    let args = self
                        .store
                        .consume_approval(m.id, req.request_id, now_ms())
                        .await
                        .map_err(ApprovalError::Store)?;
                    let Some(args) = args else {
                        continue;
                    };
                    let arguments = serde_json::from_str(&args).map_err(|e| {
                        ApprovalError::Store(format!("gespeicherte Argumente unlesbar: {e}"))
                    })?;
                    RunMetrics::inc(&self.metrics.approvals_executed);
                    tracing::info!(
                        approval_id = %m.id, run_id = ?new.run_id, server = req.server,
                        tool = req.tool, "Freigegebener Tool-Aufruf wird ausgeführt"
                    );
                    return Ok(Some(ApprovalOutcome::Execute {
                        id: m.id,
                        arguments,
                    }));
                }
                aigw_core::approvals::ApprovalStatus::Rejected => {
                    return Ok(Some(ApprovalOutcome::Rejected {
                        id: m.id,
                        by: m.decided_by,
                        comment: m.comment,
                    }));
                }
                _ => {
                    if m.created {
                        RunMetrics::inc(&self.metrics.approvals_requested);
                        tracing::info!(
                            approval_id = %m.id, run_id = ?new.run_id, server = req.server,
                            tool = req.tool, rule = req.rule, "Freigabeantrag angelegt"
                        );
                        if let Some(h) = &self.approval_hook {
                            h("approval.requested", approval_payload(&new));
                        }
                    } else {
                        RunMetrics::inc(&self.metrics.approvals_deduplicated);
                    }
                    return Ok(Some(ApprovalOutcome::Pending {
                        id: m.id,
                        expires_at_ms: m.expires_at_ms,
                        created: m.created,
                    }));
                }
            }
        }
        Err(ApprovalError::Store(
            "Freigabe gleichzeitig verbraucht – erneut aufrufen".into(),
        ))
    }
}

/// Daten des Webhooks `approval.requested` (nur Metadaten, keine Argumente – die stehen nach
/// Anmeldung in der Admin-API/UI).
fn approval_payload(a: &aigw_core::approvals::NewApproval) -> serde_json::Value {
    serde_json::json!({
        "approvalId": a.id,
        "status": "pending",
        "runId": a.run_id,
        "apiKeyId": a.api_key_id,
        "apiKey": a.api_key_name,
        "team": a.team_name,
        "organization": a.organization_name,
        "subject": a.subject,
        "agent": a.agent,
        "triggerRef": a.trigger_ref,
        "server": a.server,
        "tool": a.tool,
        "argsHash": a.args_hash,
        "source": a.source,
        "effect": a.effect,
        "rule": a.rule,
        "reason": a.reason,
        "requestId": a.request_id,
        "createdAtMs": a.created_at_ms,
        "expiresAtMs": a.expires_at_ms,
        "adminPath": format!("/admin/approvals?id={}", a.id),
    })
}

/// Hintergrund-Abgleich; endet beim Fallenlassen.
#[derive(Debug)]
pub struct RunTask(Vec<tokio::task::JoinHandle<()>>);

impl Drop for RunTask {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            h.abort();
        }
    }
}

/// Kontext für Tool-Richtlinien aus der Anmeldung (Namen).
pub(crate) fn tool_ctx(auth: &AuthContext) -> ToolCtx<'_> {
    let key = auth.key.as_deref();
    ToolCtx {
        organization: key
            .and_then(|k| k.organization.as_ref())
            .map(|o| o.metadata.name.as_str()),
        team: key
            .and_then(|k| k.team.as_ref())
            .map(|t| t.metadata.name.as_str()),
        api_key: key.map(|k| k.key.metadata.name.as_str()),
        model_group: None,
    }
}

// ---------------------------------------------------------------------------------------------
// POST /v1/runs
// ---------------------------------------------------------------------------------------------

/// `POST /v1/runs`: stellt eine Laufkennung aus.
pub(crate) async fn issue_run(
    State(st): State<Arc<ProxyState>>,
    Extension(rid): Extension<RequestId>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let format = ErrorFormat::OpenAi;
    let fail = |e: ApiError| format.response(&e, Some(&rid.0));
    let Some(runs) = &st.runs else {
        return fail(
            ApiError::new(
                ErrorKind::NotFound,
                "Lauf-Kontrolle ist ausgeschaltet (runs.enabled)",
            )
            .with_code("runs_disabled"),
        );
    };
    let auth = match st.auth.authenticate(extract_api_key(&headers).as_ref()) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let body = match body {
        Ok(b) => b,
        Err(r) => return fail(crate::handlers::body_error(&r, st.config.max_body_bytes)),
    };
    let req: IssueRequest = if body.iter().all(u8::is_ascii_whitespace) {
        IssueRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return fail(ApiError::invalid_request(format!("Body: {e}"))),
        }
    };
    match runs.issue(&auth, req).await {
        Ok(issued) => {
            let mut res = Response::new(axum::body::Body::from(
                serde_json::to_vec(&issued).unwrap_or_default(),
            ));
            *res.status_mut() = StatusCode::CREATED;
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aigw_core::resource::{Object, ObjectMeta, Scope, ScopeLevel, new_id};
    use aigw_core::runs::{ToolEffect as E, ToolSource};
    use aigw_core::tools::{PolicyTarget, ToolAction, ToolPolicySpec, ToolPolicyWhen};

    fn input<'a>(class: ToolClass, facts: RunFacts) -> ToolCallInput<'a> {
        ToolCallInput {
            ctx: ToolCtx::default(),
            server: "gh",
            tool: "create_issue",
            class,
            facts,
            grant_requires_run: false,
            egress_target_checked: false,
        }
    }

    fn cls(source: ToolSource, effect: E) -> ToolClass {
        ToolClass { source, effect }
    }

    const RUN: RunFacts = RunFacts {
        has_run: true,
        tainted: false,
        sensitive: false,
    };

    fn strict() -> RunSettings {
        RunSettings::from(&RunsConfig {
            profile: aigw_core::config::RunProfile::Strict,
            ..RunsConfig::default()
        })
    }

    // ---------------------------------------------------------------- AIGW-163

    fn auth_with_key() -> AuthContext {
        use aigw_core::resource::{ApiKey, ApiKeySpec, ApiKeyState, ApiKeyStatus};
        AuthContext {
            key: Some(Arc::new(aigw_core::snapshot::KeyCtx {
                key: ApiKey {
                    id: new_id(),
                    metadata: ObjectMeta::named("k1"),
                    spec: ApiKeySpec::default(),
                    status: ApiKeyStatus {
                        prefix: "x".into(),
                        state: ApiKeyState::Active,
                        last_used_at: None,
                    },
                },
                team: None,
                organization: None,
                user: None,
                expires_at: None,
            })),
            ..AuthContext::default()
        }
    }

    async fn service(settings: RunSettings) -> (Arc<RunService>, aigw_store::Store) {
        let store = aigw_store::Store::connect("sqlite::memory:").await.unwrap();
        store.migrate().await.unwrap();
        let signer = RunSigner::new([("k1".to_owned(), [7u8; 32])]);
        let svc = Arc::new(RunService::new(settings, signer, Arc::new(store.clone())));
        (svc, store)
    }

    #[test]
    fn llm_session_prefers_header_then_metadata_then_user() {
        let mut h = HeaderMap::new();
        let mut req = aigw_core::ir::ChatRequest::default();
        assert_eq!(
            llm_session(&h, Some(&req), Some("curl/8")),
            (AutoSessionKind::Client, "curl/8".to_owned())
        );
        assert_eq!(
            llm_session(&h, None, None),
            (AutoSessionKind::Client, "-".to_owned())
        );
        req.user = Some("user_abc_account__session_1".into());
        assert_eq!(
            llm_session(&h, Some(&req), None),
            (
                AutoSessionKind::Conversation,
                "user=user_abc_account__session_1".to_owned()
            )
        );
        let mut meta = serde_json::Map::new();
        meta.insert("conversation_id".into(), serde_json::json!("c-42"));
        req.metadata = Some(meta);
        assert_eq!(llm_session(&h, Some(&req), None).1, "conversation_id=c-42");
        h.insert("x-session-id", HeaderValue::from_static("s-1"));
        assert_eq!(llm_session(&h, Some(&req), None).1, "s-1");
        h.insert("x-aigw-session", HeaderValue::from_static("s-2"));
        assert_eq!(llm_session(&h, Some(&req), None).1, "s-2");
        let mut m = HeaderMap::new();
        assert_eq!(
            mcp_session(&m, "mcp-session-id", Some("cursor")),
            (AutoSessionKind::Client, "cursor".to_owned())
        );
        m.insert("mcp-session-id", HeaderValue::from_static("abc"));
        assert_eq!(
            mcp_session(&m, "mcp-session-id", Some("cursor")),
            (AutoSessionKind::McpSession, "abc".to_owned())
        );
    }

    #[test]
    fn auto_id_is_deterministic_per_window() {
        let k = new_id();
        let h = auto_hash(k, AutoSessionKind::McpSession, "abc");
        assert_eq!(auto_id(&h, 1_800_000), auto_id(&h, 1_800_000));
        assert_ne!(auto_id(&h, 1_800_000), auto_id(&h, 3_600_000));
        assert_ne!(
            h,
            auto_hash(k, AutoSessionKind::Conversation, "abc"),
            "Art gehört zum Hash"
        );
        assert_ne!(h, auto_hash(new_id(), AutoSessionKind::McpSession, "abc"));
        let id = auto_id(&h, 1_800_000);
        assert_eq!(id.get_version_num(), 7);
        let (s, _) = id.get_timestamp().unwrap().to_unix();
        assert_eq!(s, 1_800);
    }

    #[tokio::test]
    async fn auto_runs_are_observed_and_written_buffered() {
        let (svc, store) = service(RunSettings::default()).await;
        let auth = auth_with_key();
        let caller = AutoCaller {
            auth: &auth,
            client: Some("cursor/1.7"),
        };
        // Ohne Key bzw. ohne Kennung: kein Lauf.
        let anon = AuthContext::default();
        assert!(
            svc.auto_run(
                AutoCaller {
                    auth: &anon,
                    client: None
                },
                AutoSessionKind::Client,
                "-"
            )
            .is_none()
        );
        assert!(
            svc.auto_run(caller, AutoSessionKind::McpSession, "  ")
                .is_none()
        );

        let a = svc
            .auto_run(caller, AutoSessionKind::McpSession, "sess-1")
            .unwrap();
        assert_eq!(
            svc.auto_run(caller, AutoSessionKind::McpSession, "sess-1"),
            Some(a),
            "gleiche Session → gleicher Lauf"
        );
        let b = svc
            .auto_run(caller, AutoSessionKind::McpSession, "sess-2")
            .unwrap();
        assert_ne!(a, b);
        // Noch nichts geschrieben (kein synchroner DB-Zugriff im Hot Path).
        assert!(store.get_run(a).await.unwrap().is_none());

        svc.note_tool_call(
            a,
            "jira",
            "get_issue",
            ToolClass::default(),
            "0190c0de-2222-7000-8000-000000000001",
            "ok",
        );
        svc.note_llm_call(a);
        svc.note_denial(
            Some(a),
            &RunDenial {
                run_id: None,
                api_key_id: auth.api_key_id(),
                team_id: None,
                organization_id: None,
                server: "jira".into(),
                tool: "delete_issue".into(),
                decision: "blocked",
                code: "tool_blocked",
                rule: "tool-policy:x".into(),
                source: "untrusted",
                effect: "write",
                tainted: false,
                sensitive: false,
                request_id: "0190c0de-2222-7000-8000-000000000002".into(),
            },
        );
        svc.flush().await;
        let row = store.get_run(a).await.unwrap().unwrap();
        assert_eq!(row.origin, aigw_core::runs::RunOrigin::Auto);
        assert_eq!(row.session_kind, Some(AutoSessionKind::McpSession));
        assert_eq!(row.agent.as_deref(), Some("cursor/1.7"));
        assert_eq!((row.tool_calls, row.llm_calls, row.denied), (1, 1, 1));
        let kinds: Vec<_> = store
            .run_events(a, 10)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, vec![RunEventKind::ToolCall, RunEventKind::Denied]);
        // Die Session-Kennung selbst steht nicht in der Datenbank.
        assert_ne!(row.session_ref.as_deref(), Some("sess-1"));
        assert_eq!(row.session_ref.as_deref().map(str::len), Some(16));
        let m = svc.metrics();
        assert_eq!(m.auto_started.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn auto_runs_off_and_idle_window() {
        let (svc, _store) = service(RunSettings {
            auto: false,
            ..RunSettings::default()
        })
        .await;
        let auth = auth_with_key();
        let caller = AutoCaller {
            auth: &auth,
            client: None,
        };
        assert!(
            svc.auto_run(caller, AutoSessionKind::McpSession, "s")
                .is_none()
        );
        svc.set_settings(RunSettings {
            auto: true,
            auto_idle_secs: 60,
            ..RunSettings::default()
        });
        let a = svc
            .auto_run(caller, AutoSessionKind::McpSession, "s")
            .unwrap();
        // Leerlauf überschritten → neuer Lauf.
        let h = auto_hash(auth.api_key_id().unwrap(), AutoSessionKind::McpSession, "s");
        svc.auto.get_mut(&h).unwrap().last_ms -= 61_000;
        let b = svc
            .auto_run(caller, AutoSessionKind::McpSession, "s")
            .unwrap();
        assert_ne!(a, b);
        // Abgleich räumt Leerläufer aus dem Speicher.
        svc.auto.get_mut(&h).unwrap().last_ms -= 61_000;
        svc.sync().await;
        assert!(svc.auto.is_empty());
    }

    #[test]
    fn compat_profile_changes_nothing() {
        let s = RunSettings::default();
        let idx = ToolPolicyIndex::default();
        let tainted = RunFacts {
            tainted: true,
            sensitive: true,
            ..RUN
        };
        for f in [RunFacts::NONE, RUN, tainted] {
            for e in [E::Read, E::Write, E::Egress] {
                assert_eq!(
                    decide_tool_call(&s, &idx, &input(cls(ToolSource::Untrusted, e), f)),
                    ToolDecision::Allow
                );
            }
        }
    }

    #[test]
    fn strict_builtin_rules() {
        let s = strict();
        let idx = ToolPolicyIndex::default();
        // Ohne Lauf: Pflicht.
        let d = decide_tool_call(&s, &idx, &input(ToolClass::default(), RunFacts::NONE));
        assert_eq!(d.label(), "run_required");
        // Sauberer Lauf: erlaubt.
        let d = decide_tool_call(&s, &idx, &input(cls(ToolSource::Internal, E::Write), RUN));
        assert_eq!(d, ToolDecision::Allow);
        // tainted + write → Freigabe; tainted + read → erlaubt.
        let t = RunFacts {
            tainted: true,
            ..RUN
        };
        let d = decide_tool_call(&s, &idx, &input(cls(ToolSource::Internal, E::Write), t));
        assert!(
            matches!(d, ToolDecision::Approval { ref rule, .. } if rule == "builtin:tainted-write")
        );
        let d = decide_tool_call(&s, &idx, &input(cls(ToolSource::Internal, E::Read), t));
        assert_eq!(d, ToolDecision::Allow);
        // sensitive + egress → gesperrt (vor Freigabe).
        let se = RunFacts {
            tainted: true,
            sensitive: true,
            ..RUN
        };
        let d = decide_tool_call(&s, &idx, &input(cls(ToolSource::Internal, E::Egress), se));
        assert!(matches!(
            d,
            ToolDecision::Deny {
                code: "egress_blocked",
                ..
            }
        ));
        // Eingebautes Egress-Werkzeug mit eigener Zielprüfung (web_fetch): nicht pauschal.
        let mut i = input(cls(ToolSource::Untrusted, E::Egress), se);
        i.egress_target_checked = true;
        assert_eq!(decide_tool_call(&s, &idx, &i), ToolDecision::Allow);
        // Grant verlangt Lauf auch im Profil compat.
        let mut i = input(ToolClass::default(), RunFacts::NONE);
        i.grant_requires_run = true;
        let d = decide_tool_call(&RunSettings::default(), &idx, &i);
        assert!(
            matches!(d, ToolDecision::Deny { code: "run_required", ref rule, .. } if rule == "McpGrant.requireRun")
        );
    }

    fn policy(name: &str, spec: ToolPolicySpec) -> aigw_core::tools::ToolPolicy {
        Object {
            id: new_id(),
            metadata: ObjectMeta::named(name),
            spec,
        }
    }

    fn spec(action: ToolAction) -> ToolPolicySpec {
        ToolPolicySpec {
            scope: Scope {
                level: ScopeLevel::Global,
                target: None,
            },
            tools: Vec::new(),
            servers: Vec::new(),
            action,
            unapproved: None,
            locked: false,
            enabled: true,
            description: None,
            when: None,
            applies_to: Vec::new(),
        }
    }

    #[test]
    fn policies_with_conditions_on_mcp() {
        let s = RunSettings::default();
        // Richtlinie ohne when/appliesTo: wirkt nur auf LLM (compat), im Profil strict auch MCP.
        let legacy = policy(
            "legacy",
            ToolPolicySpec {
                tools: vec!["create_*".into()],
                ..spec(ToolAction::BlockReject)
            },
        );
        // when: tainted + write → Freigabe.
        let cond = policy(
            "tainted-write",
            ToolPolicySpec {
                when: Some(ToolPolicyWhen {
                    run_tainted: Some(true),
                    effect: vec![E::Write],
                    ..ToolPolicyWhen::default()
                }),
                ..spec(ToolAction::RequireApproval)
            },
        );
        // Nur innerhalb eines Laufs.
        let need_run = policy(
            "need-run",
            ToolPolicySpec {
                servers: vec!["gh".into()],
                when: Some(ToolPolicyWhen {
                    require_run: Some(true),
                    ..ToolPolicyWhen::default()
                }),
                ..spec(ToolAction::BlockReject)
            },
        );
        let idx = ToolPolicyIndex::new([&legacy, &cond, &need_run]);
        let w = cls(ToolSource::Internal, E::Write);
        assert_eq!(
            decide_tool_call(&s, &idx, &input(w, RUN)),
            ToolDecision::Allow
        );
        assert!(matches!(
            decide_tool_call(&strict(), &idx, &input(w, RUN)),
            ToolDecision::Deny { code: "tool_blocked", ref rule, .. } if rule == "legacy"
        ));
        let t = RunFacts {
            tainted: true,
            ..RUN
        };
        assert!(matches!(
            decide_tool_call(&s, &idx, &input(w, t)),
            ToolDecision::Approval { ref rule, .. } if rule == "tainted-write"
        ));
        assert!(matches!(
            decide_tool_call(&s, &idx, &input(w, RunFacts::NONE)),
            ToolDecision::Deny { ref rule, .. } if rule == "need-run"
        ));
        // LLM-Pfad sieht die when-Richtlinien nicht.
        let v = idx.decide(&ToolCtx::default(), "gh__create_issue");
        assert_eq!(v.policy.as_deref(), Some("legacy"));
        let v = idx.decide(&ToolCtx::default(), "gh__delete");
        assert_eq!(v.effect, Effect::Allow);
        // appliesTo: [mcp] ohne when wirkt auch im Profil compat.
        let explicit = policy(
            "explicit",
            ToolPolicySpec {
                applies_to: vec![PolicyTarget::Mcp],
                ..spec(ToolAction::BlockStrip)
            },
        );
        let idx = ToolPolicyIndex::new([&explicit]);
        assert!(matches!(
            decide_tool_call(&s, &idx, &input(w, RUN)),
            ToolDecision::Deny {
                code: "tool_blocked",
                ..
            }
        ));
        assert_eq!(idx.decide(&ToolCtx::default(), "x").effect, Effect::Allow);
    }
}
