// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Lauf-Kontrolle (Phase 16, AIGW-129/130/131; `docs/konzept/19-lauf-kontrolle.md`).
//!
//! - **Laufkennung:** [`RunClaims`] und [`RunSigner`] – kurzlebiges, mit einem aus dem
//!   Master-Key abgeleiteten Schlüssel (HMAC-SHA-256) signiertes Token im Header
//!   [`RUN_HEADER`]. Die Prüfung ist zustandslos (Signatur, Ablauf, Key); Sperren kommen aus
//!   dem Speicher der Instanz (abgeglichen mit der Datenbank).
//! - **Einstufung der Tools:** [`ToolClassification`] am `McpServer` – je Tool-Muster
//!   [`ToolSource`] (`untrusted|internal|sensitive`) und [`ToolEffect`] (`read|write|egress`);
//!   ohne Angabe konservativ `untrusted` + `write`.
//! - **Laufzustand:** [`RunFacts`] (Flags `tainted`/`sensitive`, nur setzbar) und die
//!   Persistenz-Schnittstelle [`RunStore`] (Tabelle `run`, append-only `run_event`).
//!
//! Grundsatz: Entscheidungen fallen deterministisch nach Metadaten (Tool, Einstufung,
//! Laufzustand), nie nach Inhalten.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use aws_lc_rs::{constant_time, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::mcp::ToolPattern;
use crate::resource::Id;

/// Header mit der Laufkennung (Datenebene: `/mcp` und LLM-Endpunkte).
pub const RUN_HEADER: &str = "x-aigw-run";

/// OpenTelemetry: Trace-ID eines Laufs (AIGW-139) – die 16 Byte der `run_id`. So ergibt sich
/// der Trace eines Laufs auf jeder Instanz ohne Abstimmung, und SIEM/Zielsysteme können die
/// `run_id` direkt als Trace-ID suchen (32 Hex-Zeichen ohne Bindestriche).
pub fn run_trace_id(run: Id) -> [u8; 16] {
    *run.as_bytes()
}

/// OpenTelemetry: Span-ID des Lauf-Spans (Wurzel des Lauf-Traces) – die unteren 8 Byte der
/// `run_id` (bei UUIDv7 wegen der Varianten-Bits nie 0).
pub fn run_span_id(run: Id) -> [u8; 8] {
    let mut s = [0u8; 8];
    s.copy_from_slice(&run.as_bytes()[8..]);
    if s == [0; 8] {
        s[7] = 1;
    }
    s
}

/// Trace-ID eines Laufs als Hex-Text (W3C-Schreibweise).
pub fn run_trace_id_hex(run: Id) -> String {
    run.simple().to_string()
}
/// Präfix des Tokens (Format `aigwr1.<schlüssel-id>.<nutzdaten>.<signatur>`).
pub const TOKEN_PREFIX: &str = "aigwr1";
/// Höchstlänge eines Tokens (Header).
pub const MAX_TOKEN_LEN: usize = 4096;
/// Höchstlänge von `subject`.
pub const MAX_SUBJECT_LEN: usize = 256;
/// Höchstlänge von `agent`.
pub const MAX_AGENT_LEN: usize = 128;
/// Höchstlänge von `trigger.ref`.
pub const MAX_REF_LEN: usize = 512;
/// Höchstzahl Regeln einer Einstufung.
const MAX_CLASS_RULES: usize = 128;
/// Höchstzahl Muster je Regel.
const MAX_CLASS_PATTERNS: usize = 256;

// ---------------------------------------------------------------------------------------------
// Einstufung (AIGW-130)
// ---------------------------------------------------------------------------------------------

/// Herkunft der Daten, die ein Tool liefert.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ToolSource {
    /// Fremde, nicht vertrauenswürdige Inhalte (Web, Mail, Tickets von außen …). Ein Aufruf
    /// setzt den Lauf auf `tainted` – **vor** der Ausführung. Standard.
    #[default]
    Untrusted,
    /// Interne, vertrauenswürdige Daten.
    Internal,
    /// Vertrauliche Daten: das Ergebnis setzt den Lauf auf `sensitive`.
    Sensitive,
}

impl ToolSource {
    /// Bezeichner wie in YAML.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Internal => "internal",
            Self::Sensitive => "sensitive",
        }
    }
}

/// Wirkung eines Tools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ToolEffect {
    /// Nur lesen.
    Read,
    /// Schreibt in Zielsysteme. Standard.
    #[default]
    Write,
    /// Sendet Daten nach außen (Mail, Web, fremde APIs).
    Egress,
}

impl ToolEffect {
    /// Bezeichner wie in YAML.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Egress => "egress",
        }
    }
}

/// Wirksame Einstufung eines Tools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ToolClass {
    /// Herkunft der Daten.
    pub source: ToolSource,
    /// Wirkung.
    pub effect: ToolEffect,
}

/// Regel einer Einstufung: Tool-Muster → Herkunft/Wirkung (fehlende Felder: Server-Standard).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolClassRule {
    /// Glob-Muster (`*`, `?`) auf den Tool-Namen beim Upstream; `!muster` schließt aus.
    pub tools: Vec<String>,
    /// Herkunft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ToolSource>,
    /// Wirkung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<ToolEffect>,
}

/// `McpServer.spec.classification` (AIGW-130): Server-Standard und Regeln je Tool-Muster. Die
/// **erste** passende Regel gilt; ohne passende Regel der Server-Standard; ohne Angabe
/// `untrusted` + `write` (konservativ).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolClassification {
    /// Standard-Herkunft aller Tools des Servers (fehlend: `untrusted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ToolSource>,
    /// Standard-Wirkung aller Tools des Servers (fehlend: `write`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<ToolEffect>,
    /// Regeln je Tool-Muster (Reihenfolge zählt).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ToolClassRule>,
}

impl ToolClassification {
    /// Prüft Regeln und Muster (Admin-API, GitOps).
    pub fn check(&self) -> Result<(), String> {
        if self.rules.len() > MAX_CLASS_RULES {
            return Err(format!(
                "classification.rules: höchstens {MAX_CLASS_RULES} Regeln"
            ));
        }
        for (i, r) in self.rules.iter().enumerate() {
            if r.tools.is_empty() || r.tools.len() > MAX_CLASS_PATTERNS {
                return Err(format!(
                    "classification.rules[{i}].tools: 1–{MAX_CLASS_PATTERNS} Muster angeben"
                ));
            }
            for t in &r.tools {
                ToolPattern::parse(t)
                    .map_err(|m| format!("classification.rules[{i}].tools: {m}"))?;
            }
            if r.source.is_none() && r.effect.is_none() {
                return Err(format!(
                    "classification.rules[{i}]: source und/oder effect angeben"
                ));
            }
        }
        Ok(())
    }

    /// Server-Standard.
    pub fn default_class(&self) -> ToolClass {
        ToolClass {
            source: self.source.unwrap_or_default(),
            effect: self.effect.unwrap_or_default(),
        }
    }

    /// Einstufung des Tools `tool` (Name beim Upstream).
    pub fn classify(&self, tool: &str) -> ToolClass {
        let base = self.default_class();
        for r in &self.rules {
            if rule_matches(&r.tools, tool) {
                return ToolClass {
                    source: r.source.unwrap_or(base.source),
                    effect: r.effect.unwrap_or(base.effect),
                };
            }
        }
        base
    }
}

/// Einstufung eines Tools mit optionaler Konfiguration (ohne: konservativer Standard).
pub fn classify(classification: Option<&ToolClassification>, tool: &str) -> ToolClass {
    classification.map_or_else(ToolClass::default, |c| c.classify(tool))
}

/// Mindestens ein Einschluss passt (ohne Einschlüsse: alles) und kein Ausschluss.
/// Ungültige Muster (nur bei Altdaten) passen nie.
fn rule_matches(patterns: &[String], tool: &str) -> bool {
    let mut any_include = false;
    let mut included = false;
    for raw in patterns {
        let Ok(p) = ToolPattern::parse(raw) else {
            continue;
        };
        let hit = p.matches(tool);
        if p.deny {
            if hit {
                return false;
            }
        } else {
            any_include = true;
            included |= hit;
        }
    }
    included || !any_include
}

// ---------------------------------------------------------------------------------------------
// Auslöser und Laufkennung (AIGW-129)
// ---------------------------------------------------------------------------------------------

/// Art des Auslösers eines Laufs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TriggerKind {
    /// Ticket (z. B. Issue-Tracker).
    Ticket,
    /// E-Mail.
    Mail,
    /// Webhook eines anderen Systems.
    Webhook,
    /// Von einem Menschen gestartet (Standard).
    #[default]
    Manual,
}

impl TriggerKind {
    /// Bezeichner.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ticket => "ticket",
            Self::Mail => "mail",
            Self::Webhook => "webhook",
            Self::Manual => "manual",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ticket" => Self::Ticket,
            "mail" => Self::Mail,
            "webhook" => Self::Webhook,
            "manual" => Self::Manual,
            _ => return None,
        })
    }
}

/// Auslöser eines Laufs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunTrigger {
    /// Art (`ticket`, `mail`, `webhook`, `manual`; Standard `manual`).
    #[serde(default)]
    pub kind: TriggerKind,
    /// Bezug, z. B. Ticket-Schlüssel oder Message-ID (durchsuchbar, keine Inhalte).
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Stammt der Auslöser aus vertrauenswürdiger Quelle? `false` → der Lauf startet als
    /// `tainted`. Standard: `true` nur bei `manual`, sonst `false` (konservativ).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted: Option<bool>,
}

impl RunTrigger {
    /// Wirksames `trusted`.
    pub fn is_trusted(&self) -> bool {
        self.trusted.unwrap_or(self.kind == TriggerKind::Manual)
    }
}

/// Inhalt einer Laufkennung (signiert, nicht verschlüsselt – keine Geheimnisse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunClaims {
    /// Lauf.
    #[serde(rename = "rid")]
    pub run_id: Id,
    /// API-Key, für den der Lauf ausgestellt wurde.
    #[serde(rename = "kid")]
    pub api_key_id: Id,
    /// Team des Keys.
    #[serde(rename = "tid", default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<Id>,
    /// Mensch, in dessen Auftrag der Lauf läuft (Zuordnung, keine Anmeldung).
    #[serde(rename = "sub", default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Name des Agenten.
    #[serde(rename = "agt", default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Art des Auslösers.
    #[serde(rename = "trk")]
    pub trigger_kind: TriggerKind,
    /// Bezug des Auslösers.
    #[serde(rename = "trr", default, skip_serializing_if = "Option::is_none")]
    pub trigger_ref: Option<String>,
    /// Auslöser vertrauenswürdig.
    #[serde(rename = "trt")]
    pub trusted: bool,
    /// Ausgestellt (Unix-Sekunden).
    #[serde(rename = "iat")]
    pub issued_at: i64,
    /// Ablauf (Unix-Sekunden).
    #[serde(rename = "exp")]
    pub expires_at: i64,
}

/// Warum eine Laufkennung nicht gilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunTokenError {
    /// Format oder Signatur ungültig (auch: unbekannter Schlüssel).
    Invalid,
    /// Abgelaufen.
    Expired,
}

impl RunTokenError {
    /// Fehlercode für Clients.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "run_invalid",
            Self::Expired => "run_expired",
        }
    }
}

/// Signiert und prüft Laufkennungen (HMAC-SHA-256). Schlüssel werden aus dem Master-Key
/// abgeleitet (`Keyring::derive`); der erste ist der aktuelle, weitere (frühere Master-Keys)
/// gelten nur zum Prüfen. Die Schlüssel-ID im Token wählt den Schlüssel.
pub struct RunSigner {
    keys: Vec<(String, hmac::Key)>,
}

impl fmt::Debug for RunSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunSigner")
            .field(
                "keys",
                &self.keys.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl RunSigner {
    /// `keys`: (Schlüssel-ID, 32 Byte Schlüssel), aktueller zuerst.
    ///
    /// # Panics
    /// Nie; eine leere Liste ergibt einen Signierer, der nichts prüfen kann.
    pub fn new(keys: impl IntoIterator<Item = (String, [u8; 32])>) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|(id, k)| (id, hmac::Key::new(hmac::HMAC_SHA256, &k)))
                .collect(),
        }
    }

    /// Signiert die Laufkennung.
    pub fn sign(&self, claims: &RunClaims) -> Result<String, String> {
        let (kid, key) = self
            .keys
            .first()
            .ok_or_else(|| "kein Signaturschlüssel".to_owned())?;
        let payload = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
        let head = format!("{TOKEN_PREFIX}.{kid}.{}", URL_SAFE_NO_PAD.encode(payload));
        let tag = hmac::sign(key, head.as_bytes());
        Ok(format!("{head}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())))
    }

    /// Prüft Format, Signatur und Ablauf (`now`: Unix-Sekunden).
    pub fn verify(&self, token: &str, now: i64) -> Result<RunClaims, RunTokenError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(RunTokenError::Invalid);
        }
        let (head, sig) = token.rsplit_once('.').ok_or(RunTokenError::Invalid)?;
        let mut parts = head.splitn(3, '.');
        let (Some(prefix), Some(kid), Some(payload)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(RunTokenError::Invalid);
        };
        if prefix != TOKEN_PREFIX {
            return Err(RunTokenError::Invalid);
        }
        let key = self
            .keys
            .iter()
            .find(|(id, _)| id == kid)
            .map(|(_, k)| k)
            .ok_or(RunTokenError::Invalid)?;
        let sig = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| RunTokenError::Invalid)?;
        let want = hmac::sign(key, head.as_bytes());
        constant_time::verify_slices_are_equal(want.as_ref(), &sig)
            .map_err(|_| RunTokenError::Invalid)?;
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| RunTokenError::Invalid)?;
        let claims: RunClaims = serde_json::from_slice(&raw).map_err(|_| RunTokenError::Invalid)?;
        if claims.expires_at <= now {
            return Err(RunTokenError::Expired);
        }
        Ok(claims)
    }
}

// ---------------------------------------------------------------------------------------------
// Laufzustand (AIGW-131)
// ---------------------------------------------------------------------------------------------

/// Zustand eines Laufs für Entscheidungen. Ohne Laufkennung: [`RunFacts::NONE`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunFacts {
    /// Aufruf trägt eine gültige Laufkennung.
    pub has_run: bool,
    /// Lauf hat nicht vertrauenswürdige Inhalte gesehen.
    pub tainted: bool,
    /// Lauf hat vertrauliche Daten gesehen.
    pub sensitive: bool,
}

impl RunFacts {
    /// Kein Lauf.
    pub const NONE: Self = Self {
        has_run: false,
        tainted: false,
        sensitive: false,
    };
}

/// Ein Flag des Laufzustands (nur setzbar, nie rücksetzbar).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunFlag {
    /// `tainted`.
    Tainted,
    /// `sensitive`.
    Sensitive,
}

impl RunFlag {
    /// Bezeichner (auch Ereignisart).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tainted => "tainted",
            Self::Sensitive => "sensitive",
        }
    }
}

/// Gespeicherter Zustand eines Laufs (Datenebene).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunStateRow {
    /// `tainted`.
    pub tainted: bool,
    /// `sensitive`.
    pub sensitive: bool,
    /// Gesperrt?
    pub revoked: bool,
}

/// Neuer Lauf (bei der Ausstellung).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRun {
    /// Signierter Inhalt.
    pub claims: RunClaims,
    /// Name des Keys (Anzeige, RBAC der Admin-API).
    pub api_key_name: String,
    /// Name des Teams.
    pub team_name: Option<String>,
    /// Organisation (ID).
    pub organization_id: Option<Id>,
    /// Organisation (Name).
    pub organization_name: Option<String>,
    /// Workload-Identität bei Anmeldung mit Access-Token.
    pub workload: Option<crate::workload::WorkloadPrincipal>,
}

/// Herkunft eines Laufs (AIGW-163).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunOrigin {
    /// Ausdrücklich ausgestellte Laufkennung (`POST /v1/runs`, `x-aigw-run`).
    #[default]
    Token,
    /// Automatischer, beobachteter Lauf (`runs.auto: session`): ohne Laufkennung, ohne
    /// Einfluss auf Entscheidungen.
    Auto,
}

impl RunOrigin {
    /// Bezeichner.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Auto => "auto",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "token" => Some(Self::Token),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// Woran ein automatischer Lauf hängt (AIGW-163).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AutoSessionKind {
    /// MCP-Session (`Mcp-Session-Id`).
    McpSession,
    /// Gesprächskennung einer LLM-Anfrage (Header `x-aigw-session`/`x-session-id`,
    /// `metadata.session_id|conversation_id|thread_id`, OpenAI `user` bzw. Anthropic
    /// `metadata.user_id`).
    Conversation,
    /// Key + Client (`x-aigw-client`/`user-agent`) im Leerlauf-Zeitfenster.
    Client,
}

impl AutoSessionKind {
    /// Bezeichner.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::McpSession => "mcp-session",
            Self::Conversation => "conversation",
            Self::Client => "client",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "mcp-session" => Self::McpSession,
            "conversation" => Self::Conversation,
            "client" => Self::Client,
            _ => return None,
        })
    }
}

/// Neuer bzw. fortgesetzter automatischer Lauf (gepuffert geschrieben, Upsert über die ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAutoRun {
    /// Lauf (deterministisch aus Key, Art, Kennung und Beginn-Zeitfenster).
    pub id: Id,
    /// API-Key.
    pub api_key_id: Id,
    /// Name des Keys.
    pub api_key_name: String,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// Team (Name).
    pub team_name: Option<String>,
    /// Organisation (ID).
    pub organization_id: Option<Id>,
    /// Organisation (Name).
    pub organization_name: Option<String>,
    /// Client (`x-aigw-client`/`user-agent`, gekürzt) – steht in `agent`.
    pub client: Option<String>,
    /// Art der Zuordnung.
    pub session_kind: AutoSessionKind,
    /// Gekürzter Hash der Kennung (nie die Kennung selbst: Session-IDs und Nutzerkennungen
    /// bleiben außerhalb der Datenbank).
    pub session_ref: String,
    /// Beginn (Unix-ms).
    pub started_ms: i64,
    /// Ende, falls kein weiterer Aufruf kommt (letzter Aufruf + Leerlauf, Unix-ms).
    pub expires_ms: i64,
    /// Workload-Identität bei Anmeldung mit Access-Token.
    pub workload: Option<crate::workload::WorkloadPrincipal>,
}

/// Art eines Lauf-Ereignisses (append-only Zeitleiste).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunEventKind {
    /// Laufkennung ausgestellt.
    Issued,
    /// Lauf gesperrt (einzeln oder Not-Aus).
    Revoked,
    /// Zustand `tainted` gesetzt (Quelle: Server/Tool bzw. Auslöser).
    Tainted,
    /// Zustand `sensitive` gesetzt.
    Sensitive,
    /// Aufruf abgelehnt (Regel, Grund).
    Denied,
    /// Tool-Aufruf (Verweis auf das Request-Log, Einstufung, Ergebnisklasse).
    ToolCall,
    /// Verbindung über den Egress-Proxy (Ziel, Entscheidung, Bytes – AIGW-138).
    Egress,
    /// Freigabeantrag angelegt (AIGW-132: Antrag, Server, Tool, Hash, Regel).
    ApprovalRequested,
    /// Freigabeantrag entschieden (freigegeben/abgelehnt, von wem).
    ApprovalDecided,
    /// Freigegebener Aufruf ausgeführt (genau einmal, Verweis aufs Request-Log).
    ApprovalExecuted,
    /// Mögliche Prompt-Injection in einem Tool-Ergebnis erkannt (AIGW-134; nur Signal:
    /// Signale, Wirkung, Einstufung – nie Inhalte).
    InjectionSignal,
    /// Tool-Aufruf ohne Upstream-Anmeldung (Konzept 20 §15, AIGW-157): Code
    /// (`authorization_required`, `obo_token_required`, `agent_not_allowed` …), Verfahren,
    /// Profil, Agent – nie Tokens. Bezeichner `mcp.authorization_required`.
    AuthorizationRequired,
}

impl RunEventKind {
    /// Bezeichner.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Revoked => "revoked",
            Self::Tainted => "tainted",
            Self::Sensitive => "sensitive",
            Self::Denied => "denied",
            Self::ToolCall => "tool-call",
            Self::Egress => "egress",
            Self::ApprovalRequested => "approval-requested",
            Self::ApprovalDecided => "approval-decided",
            Self::ApprovalExecuted => "approval-executed",
            Self::InjectionSignal => "injection-signal",
            Self::AuthorizationRequired => "mcp.authorization_required",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "issued" => Self::Issued,
            "revoked" => Self::Revoked,
            "tainted" => Self::Tainted,
            "sensitive" => Self::Sensitive,
            "denied" => Self::Denied,
            "tool-call" => Self::ToolCall,
            "egress" => Self::Egress,
            "approval-requested" => Self::ApprovalRequested,
            "approval-decided" => Self::ApprovalDecided,
            "approval-executed" => Self::ApprovalExecuted,
            "injection-signal" => Self::InjectionSignal,
            "mcp.authorization_required" => Self::AuthorizationRequired,
            _ => return None,
        })
    }
}

/// Ein Ereignis eines Laufs (nur Metadaten, nie Inhalte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEvent {
    /// Ereignis-ID (UUIDv7).
    pub id: Id,
    /// Lauf.
    pub run_id: Id,
    /// Zeitpunkt (Unix-ms).
    pub at_ms: i64,
    /// Art.
    pub kind: RunEventKind,
    /// MCP-Server.
    pub server: Option<String>,
    /// Tool.
    pub tool: Option<String>,
    /// Request-ID (`x-aigw-request-id`) des Aufrufs.
    pub request_id: Option<String>,
    /// Akteur (Admin-API bei Sperren).
    pub actor: Option<String>,
    /// Kleine Metadaten (Einstufung, Entscheidung, Regel …).
    pub data: Option<serde_json::Value>,
}

impl RunEvent {
    /// Neues Ereignis „jetzt“.
    pub fn new(run_id: Id, kind: RunEventKind, at_ms: i64) -> Self {
        Self {
            id: uuid::Uuid::now_v7(),
            run_id,
            at_ms,
            kind,
            server: None,
            tool: None,
            request_id: None,
            actor: None,
            data: None,
        }
    }
}

/// Zähler eines Laufs seit dem letzten Schreiben.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunCounts {
    /// Tool-Aufrufe über `/mcp`.
    pub tool_calls: u64,
    /// LLM-Anfragen.
    pub llm_calls: u64,
    /// Ablehnungen.
    pub denied: u64,
    /// Letzter Aufruf (Unix-ms).
    pub last_call_ms: i64,
}

/// Geboxte Future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Persistenz der Läufe (Implementierung: `aigw-store`).
pub trait RunStore: Send + Sync + fmt::Debug + 'static {
    /// Legt einen Lauf an (mit `tainted`, falls der Auslöser nicht vertrauenswürdig ist) und
    /// schreibt die Ereignisse `issued` (und ggf. `tainted`).
    fn create_run<'a>(&'a self, run: &'a NewRun) -> BoxFuture<'a, Result<(), String>>;

    /// Zustand eines Laufs (`None`: unbekannt).
    fn run_state(&self, id: Id) -> BoxFuture<'_, Result<Option<RunStateRow>, String>>;

    /// Setzt ein Flag (idempotent) und schreibt das Ereignis `event` (Quelle). `true`, wenn
    /// das Flag neu gesetzt wurde.
    fn set_flag(
        &self,
        id: Id,
        flag: RunFlag,
        event: RunEvent,
    ) -> BoxFuture<'_, Result<bool, String>>;

    /// Schreibt gepufferte Zähler und Ereignisse.
    fn record_batch(
        &self,
        counts: Vec<(Id, RunCounts)>,
        events: Vec<RunEvent>,
    ) -> BoxFuture<'_, Result<(), String>>;

    /// Läufe, die seit `since_ms` gesperrt wurden: (ID, Ablauf in Unix-ms).
    fn revoked_since(&self, since_ms: i64) -> BoxFuture<'_, Result<Vec<(Id, i64)>, String>>;

    /// Löscht Läufe (samt Ereignissen), die vor `before_ms` abgelaufen sind.
    fn purge_runs(&self, before_ms: i64) -> BoxFuture<'_, Result<u64, String>>;

    /// Freigabeantrag zu einem Aufruf (AIGW-132): liefert einen gültigen Antrag mit gleicher
    /// Bindung, Server, Tool und Hash (`pending`, `approved` oder `rejected`), sonst legt er
    /// `approval` an (`created: true`, Ereignis `approval-requested`). Atomar über Instanzen
    /// (eindeutiger Index auf offene Anträge).
    fn open_approval<'a>(
        &'a self,
        approval: &'a crate::approvals::NewApproval,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<crate::approvals::ApprovalMatch, String>>;

    /// Verbraucht einen freigegebenen Antrag atomar (`approved` → `executed`, nur vor Ablauf)
    /// und schreibt das Ereignis `approval-executed`. Liefert die gespeicherten kanonischen
    /// Argumente bzw. `None`, wenn er nicht (mehr) verbrauchbar ist.
    fn consume_approval<'a>(
        &'a self,
        id: Id,
        request_id: &'a str,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<Option<String>, String>>;

    /// Zustand eines Antrags **derselben Bindung** (AIGW-140, Werkzeug `approval_status`):
    /// `None`, wenn er nicht existiert oder zu einer anderen Bindung gehört (kein
    /// Existenz-Leak).
    fn approval_state<'a>(
        &'a self,
        id: Id,
        binding: &'a str,
        now_ms: i64,
    ) -> BoxFuture<'a, Result<Option<crate::approvals::ApprovalState>, String>>;

    /// Legt automatische Läufe an bzw. verlängert sie (AIGW-163): Upsert über die ID,
    /// `expires_at` wird nur verlängert. Läuft vor [`Self::record_batch`] desselben Abgleichs.
    fn upsert_auto_runs<'a>(&'a self, runs: &'a [NewAutoRun]) -> BoxFuture<'a, Result<(), String>> {
        let _ = runs;
        Box::pin(async { Ok(()) })
    }

    /// Weckrufe für Wartende (AIGW-140): ID eines Antrags, dessen Zustand sich geändert hat,
    /// bzw. eines gesperrten Laufs. Kommen aus diesem Prozess und – bei Postgres – über
    /// `LISTEN` von anderen Instanzen; verpasste Rufe holt die Fallback-Abfrage nach.
    fn approval_signals(&self) -> Option<tokio::sync::broadcast::Receiver<Id>> {
        None
    }

    /// Startet den Empfang der Weckrufe anderer Instanzen (Postgres `LISTEN`); `None`, wenn
    /// das Backend keinen hat.
    fn spawn_signal_listener(&self) -> Option<tokio::task::JoinHandle<()>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp: i64) -> RunClaims {
        RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: uuid::Uuid::now_v7(),
            team_id: None,
            subject: Some("alice".into()),
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some("OPS-1".into()),
            trusted: false,
            issued_at: 100,
            expires_at: exp,
        }
    }

    #[test]
    fn token_roundtrip_and_tamper() {
        let s = RunSigner::new([("k1".to_owned(), [7u8; 32])]);
        let c = claims(1000);
        let t = s.sign(&c).unwrap();
        assert!(t.starts_with("aigwr1.k1."));
        assert_eq!(s.verify(&t, 999).unwrap(), c);
        assert_eq!(s.verify(&t, 1000), Err(RunTokenError::Expired));
        // Nutzdaten verändert → Signatur passt nicht.
        let mut parts: Vec<&str> = t.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(br#"{"rid":"x"}"#);
        parts[2] = &forged;
        assert_eq!(s.verify(&parts.join("."), 0), Err(RunTokenError::Invalid));
        // Anderer Schlüssel bzw. unbekannte ID.
        let other = RunSigner::new([("k1".to_owned(), [8u8; 32])]);
        assert_eq!(other.verify(&t, 0), Err(RunTokenError::Invalid));
        let rotated = RunSigner::new([("k2".to_owned(), [9u8; 32]), ("k1".to_owned(), [7u8; 32])]);
        assert!(
            rotated.verify(&t, 0).is_ok(),
            "früherer Schlüssel prüft noch"
        );
        assert_eq!(s.verify("Bearer x", 0), Err(RunTokenError::Invalid));
        assert_eq!(s.verify("", 0), Err(RunTokenError::Invalid));
    }

    #[test]
    fn classification_rules_and_defaults() {
        assert_eq!(
            classify(None, "x"),
            ToolClass {
                source: ToolSource::Untrusted,
                effect: ToolEffect::Write
            }
        );
        let c: ToolClassification = serde_json::from_value(serde_json::json!({
            "source": "internal",
            "rules": [
                {"tools": ["get_*", "search_*", "!get_secret*"], "effect": "read"},
                {"tools": ["get_secret*"], "source": "sensitive", "effect": "read"},
                {"tools": ["send_mail"], "effect": "egress"},
                {"tools": ["fetch_url"], "source": "untrusted", "effect": "read"}
            ]
        }))
        .unwrap();
        c.check().unwrap();
        let k = |t| c.classify(t);
        assert_eq!(k("get_issue").effect, ToolEffect::Read);
        assert_eq!(k("get_issue").source, ToolSource::Internal);
        assert_eq!(k("get_secret_x").source, ToolSource::Sensitive);
        assert_eq!(k("send_mail").effect, ToolEffect::Egress);
        assert_eq!(k("fetch_url").source, ToolSource::Untrusted);
        assert_eq!(
            k("delete_repo"),
            ToolClass {
                source: ToolSource::Internal,
                effect: ToolEffect::Write
            }
        );
        let bad: ToolClassification =
            serde_json::from_value(serde_json::json!({"rules": [{"tools": ["a"]}]})).unwrap();
        assert!(bad.check().is_err());
        let bad: ToolClassification = serde_json::from_value(
            serde_json::json!({"rules": [{"tools": ["a b"], "effect": "read"}]}),
        )
        .unwrap();
        assert!(bad.check().is_err());
        assert!(
            serde_json::from_value::<ToolClassification>(serde_json::json!({"source": "public"}))
                .is_err()
        );
    }

    #[test]
    fn trigger_trust_default_is_conservative() {
        let t = RunTrigger::default();
        assert!(t.is_trusted(), "manual ist vertrauenswürdig");
        let t = RunTrigger {
            kind: TriggerKind::Mail,
            ..RunTrigger::default()
        };
        assert!(!t.is_trusted());
        let t = RunTrigger {
            kind: TriggerKind::Mail,
            trusted: Some(true),
            ..RunTrigger::default()
        };
        assert!(t.is_trusted());
    }
}
