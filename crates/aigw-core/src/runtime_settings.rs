// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Laufzeit-Einstellungen als Ressourcen (AIGW-144, `docs/konzept/19-lauf-kontrolle.md` §15).
//!
//! - [`GatewaySettingsSpec`] (`GatewaySettings`, genau ein Objekt `default`): überschreibt
//!   ausgewählte Startwerte aus der YAML-Konfiguration zur Laufzeit. Vorrang:
//!   Startwert (Standard) < YAML-Datei < Umgebungsvariable `AIGW_…` < gesetztes Feld der
//!   Ressource. Ein leeres Feld (`null`/fehlend) bedeutet „YAML-Wert“. Geprüft wird mit
//!   denselben Grenzen wie beim Start ([`GatewaySettingsSpec::check`]).
//! - [`EgressPolicySpec`] (`EgressPolicy`): zusätzliche Allow-/Denylisten des Egress-Proxys
//!   je Ebene (global, Organisation, Team, API-Key). Sie wirken **zusätzlich** zu
//!   `egress.allow/deny/teams/keys`; `deny` aus irgendeiner Quelle gewinnt immer.
//! - [`WebhookSpec`] (`Webhook`): Ereignis-Empfänger zusätzlich zu `events.webhooks`; das
//!   Signatur-Geheimnis ist nur ein Verweis auf ein `Secret` (nie Klartext).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::config::{
    ApprovalStatusConfig, InjectionAction, McpBuiltinConfig, McpGuardConfig, RunProfile,
    RunsConfig, WebFetchConfig,
};
use crate::egress::EgressRuleList;
use crate::resource::{Scope, ScopeLevel};
use crate::runs::ToolSource;

/// Einziger erlaubter Name einer `GatewaySettings`-Ressource.
pub const GATEWAY_SETTINGS_NAME: &str = "default";

/// Bekannte Ereignistypen der Ereignis-Webhooks (Auswahl in der UI; Muster `präfix.*` und `*`
/// sind ebenfalls erlaubt).
pub const KNOWN_EVENTS: &[&str] = &[
    "budget.warning",
    "budget.exhausted",
    "tool.changed",
    "tool.suspicious",
    "run.policy_denied",
    "run.injection_signal",
    "approval.requested",
    "approval.decided",
    "webhook.test",
];

// ---------------------------------------------------------------------------------------------
// GatewaySettings
// ---------------------------------------------------------------------------------------------

/// Überschreibungen von `runs.*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RunsOverrides {
    /// `runs.profile` (`compat` | `strict`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub profile: Option<RunProfile>,
    /// `runs.approval_ttl_secs` (60 s bis 7 Tage).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_ttl_secs: Option<u64>,
    /// `runs.retention_days` (`0` = unbegrenzt).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    /// `runs.rules.tainted_write`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tainted_write: Option<bool>,
}

/// Überschreibungen von `mcp.guard.sensitive_pii`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SensitivePiiOverrides {
    /// An/aus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Konfiguration des Plugins `pii` (ersetzt die YAML-Konfiguration vollständig).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub config: Option<serde_json::Map<String, Value>>,
}

/// Überschreibungen von `mcp.guard.injection`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct InjectionOverrides {
    /// An/aus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `signal` | `block`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub action: Option<InjectionAction>,
    /// Nur Werkzeuge dieser Herkunft prüfen (leer = alle).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<ToolSource>>,
}

/// Überschreibungen von `mcp.guard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct McpGuardOverrides {
    /// `mcp.guard.sensitive_pii`.
    pub sensitive_pii: SensitivePiiOverrides,
    /// `mcp.guard.injection`.
    pub injection: InjectionOverrides,
}

/// Überschreibungen von `mcp.builtin.web_fetch` (ohne `allow_private_targets`: private Ziele
/// bleiben bewusst der Startkonfiguration vorbehalten).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct WebFetchOverrides {
    /// Werkzeug anbieten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Erlaubte Domains (Glob).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_domains: Option<Vec<String>>,
    /// Gesperrte Domains (Glob).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_domains: Option<Vec<String>>,
    /// Domains, die auch im Zustand `sensitive` erreichbar bleiben.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_when_sensitive: Option<Vec<String>>,
    /// `http://` erlauben.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_http: Option<bool>,
    /// Erlaubte Ports (leer = alle).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    /// Gesamtzeit eines Abrufs (1–600 s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Größte Antwort (Bytes, > 0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    /// Größte Ausgabe (Zeichen, > 0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_chars: Option<usize>,
    /// Höchstzahl Weiterleitungen (0–20).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_redirects: Option<u32>,
    /// Erlaubte Content-Types.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_types: Option<Vec<String>>,
    /// `User-Agent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Überschreibungen von `mcp.builtin.approval_status` (Warteplätze und Abfragetakt bleiben
/// Startwerte, siehe AIGW-145).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ApprovalStatusOverrides {
    /// Werkzeug anbieten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Obergrenze für `waitSecs` (0–300).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_wait_secs: Option<u64>,
}

/// Überschreibungen von `observe.otlp.traces`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TracesOverrides {
    /// `observe.otlp.traces.per_run`: ein Trace je Lauf.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_run: Option<bool>,
}

/// Laufzeit-Einstellungen des Gateways (Ressource `GatewaySettings`, Name `default`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GatewaySettingsSpec {
    /// `runs.*`.
    pub runs: RunsOverrides,
    /// `mcp.guard.*`.
    pub mcp_guard: McpGuardOverrides,
    /// `mcp.builtin.web_fetch.*`.
    pub web_fetch: WebFetchOverrides,
    /// `mcp.builtin.approval_status.*`.
    pub approval_status: ApprovalStatusOverrides,
    /// `observe.otlp.traces.*`.
    pub traces: TracesOverrides,
}

/// Der zur Laufzeit änderbare Ausschnitt der Startkonfiguration (Basis der Überschreibungen).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeBase {
    /// `runs`.
    pub runs: RunsConfig,
    /// `mcp.guard`.
    pub guard: McpGuardConfig,
    /// `mcp.builtin`.
    pub builtin: McpBuiltinConfig,
    /// `observe.otlp.traces.per_run`.
    pub traces_per_run: bool,
}

impl RuntimeBase {
    /// Aus der Startkonfiguration (YAML + Umgebungsvariablen).
    pub fn from_config(c: &crate::Config) -> Self {
        Self {
            runs: c.runs.clone(),
            guard: c.mcp.guard.clone(),
            builtin: c.mcp.builtin.clone(),
            traces_per_run: c.observe.otlp.traces.per_run,
        }
    }

    /// Prüft mit den Regeln des Starts.
    pub fn validate(&self) -> Result<(), String> {
        self.runs.validate()?;
        self.builtin.validate()
    }
}

fn set<T: Clone>(dst: &mut T, v: Option<&T>) {
    if let Some(v) = v {
        *dst = v.clone();
    }
}

impl GatewaySettingsSpec {
    /// Wirksame Werte: `base` mit allen gesetzten Feldern überschrieben.
    pub fn apply(&self, base: &RuntimeBase) -> RuntimeBase {
        let mut out = base.clone();
        let r = &self.runs;
        set(&mut out.runs.profile, r.profile.as_ref());
        set(
            &mut out.runs.approval_ttl_secs,
            r.approval_ttl_secs.as_ref(),
        );
        set(&mut out.runs.retention_days, r.retention_days.as_ref());
        if r.tainted_write.is_some() {
            out.runs.rules.tainted_write = r.tainted_write;
        }
        let g = &self.mcp_guard;
        if g.sensitive_pii.enabled.is_some() {
            out.guard.sensitive_pii.enabled = g.sensitive_pii.enabled;
        }
        set(
            &mut out.guard.sensitive_pii.config,
            g.sensitive_pii.config.as_ref(),
        );
        set(
            &mut out.guard.injection.enabled,
            g.injection.enabled.as_ref(),
        );
        set(&mut out.guard.injection.action, g.injection.action.as_ref());
        set(
            &mut out.guard.injection.sources,
            g.injection.sources.as_ref(),
        );
        let w = &self.web_fetch;
        let o: &mut WebFetchConfig = &mut out.builtin.web_fetch;
        set(&mut o.enabled, w.enabled.as_ref());
        set(&mut o.allow_domains, w.allow_domains.as_ref());
        set(&mut o.deny_domains, w.deny_domains.as_ref());
        set(&mut o.allow_when_sensitive, w.allow_when_sensitive.as_ref());
        set(&mut o.allow_http, w.allow_http.as_ref());
        set(&mut o.ports, w.ports.as_ref());
        set(&mut o.timeout_secs, w.timeout_secs.as_ref());
        set(&mut o.max_response_bytes, w.max_response_bytes.as_ref());
        set(&mut o.max_output_chars, w.max_output_chars.as_ref());
        set(&mut o.max_redirects, w.max_redirects.as_ref());
        set(&mut o.content_types, w.content_types.as_ref());
        set(&mut o.user_agent, w.user_agent.as_ref());
        let a = &self.approval_status;
        let o: &mut ApprovalStatusConfig = &mut out.builtin.approval_status;
        set(&mut o.enabled, a.enabled.as_ref());
        set(&mut o.max_wait_secs, a.max_wait_secs.as_ref());
        set(&mut out.traces_per_run, self.traces.per_run.as_ref());
        out
    }

    /// Prüft die gesetzten Felder mit denselben Grenzen wie die Startkonfiguration (gegen die
    /// Standardwerte; die Felder sind voneinander unabhängig).
    pub fn check(&self) -> Result<(), String> {
        self.check_against(&RuntimeBase::default())
    }

    /// Prüft das Ergebnis gegen eine konkrete Basis (Admin-API: tatsächliche Startwerte).
    pub fn check_against(&self, base: &RuntimeBase) -> Result<(), String> {
        if let Some(ports) = &self.web_fetch.ports
            && ports.contains(&0)
        {
            return Err("webFetch.ports: 1–65535".into());
        }
        self.apply(base).validate()
    }

    /// Alle Felder gesetzt mit den Werten von `base` (wirksame Werte, z. B. `taintedWrite`
    /// laut Profil) – Grundlage der Feldansicht.
    pub fn from_base(base: &RuntimeBase) -> Self {
        let w = &base.builtin.web_fetch;
        let a = &base.builtin.approval_status;
        let strict = base.runs.strict();
        Self {
            runs: RunsOverrides {
                profile: Some(base.runs.profile),
                approval_ttl_secs: Some(base.runs.approval_ttl_secs),
                retention_days: Some(base.runs.retention_days),
                tainted_write: Some(base.runs.tainted_write()),
            },
            mcp_guard: McpGuardOverrides {
                sensitive_pii: SensitivePiiOverrides {
                    enabled: Some(base.guard.sensitive_pii.enabled(strict)),
                    config: Some(base.guard.sensitive_pii.config.clone()),
                },
                injection: InjectionOverrides {
                    enabled: Some(base.guard.injection.enabled),
                    action: Some(base.guard.injection.action),
                    sources: Some(base.guard.injection.sources.clone()),
                },
            },
            web_fetch: WebFetchOverrides {
                enabled: Some(w.enabled),
                allow_domains: Some(w.allow_domains.clone()),
                deny_domains: Some(w.deny_domains.clone()),
                allow_when_sensitive: Some(w.allow_when_sensitive.clone()),
                allow_http: Some(w.allow_http),
                ports: Some(w.ports.clone()),
                timeout_secs: Some(w.timeout_secs),
                max_response_bytes: Some(w.max_response_bytes),
                max_output_chars: Some(w.max_output_chars),
                max_redirects: Some(w.max_redirects),
                content_types: Some(w.content_types.clone()),
                user_agent: Some(w.user_agent.clone()),
            },
            approval_status: ApprovalStatusOverrides {
                enabled: Some(a.enabled),
                max_wait_secs: Some(a.max_wait_secs),
            },
            traces: TracesOverrides {
                per_run: Some(base.traces_per_run),
            },
        }
    }

    /// Feldansicht: je Feld YAML-Wert, gesetzter Wert, wirksamer Wert, Herkunft.
    pub fn fields(spec: Option<&Self>, base: &RuntimeBase) -> Vec<SettingField> {
        let empty = Self::default();
        let spec = spec.unwrap_or(&empty);
        let yaml = flatten(&serde_json::to_value(Self::from_base(base)).unwrap_or_default());
        let effective =
            flatten(&serde_json::to_value(Self::from_base(&spec.apply(base))).unwrap_or_default());
        let set = flatten(&serde_json::to_value(spec).unwrap_or_default());
        yaml.into_iter()
            .map(|(path, yaml)| {
                let value = set.get(&path).cloned();
                SettingField {
                    effective: effective.get(&path).cloned().unwrap_or(Value::Null),
                    source: if value.is_some() {
                        SettingSource::Resource
                    } else {
                        SettingSource::Yaml
                    },
                    yaml_key: yaml_key(&path),
                    path,
                    yaml,
                    value,
                }
            })
            .collect()
    }
}

/// Objekte in Punkt-Pfade auflösen; die Plugin-Konfiguration (`config`) bleibt ein Blatt.
fn flatten(v: &Value) -> BTreeMap<String, Value> {
    fn walk(prefix: &str, v: &Value, out: &mut BTreeMap<String, Value>) {
        match v {
            Value::Object(m) if !prefix.ends_with(".config") => {
                for (k, v) in m {
                    let p = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(&p, v, out);
                }
            }
            Value::Null => {}
            other => {
                out.insert(prefix.to_owned(), other.clone());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk("", v, &mut out);
    out
}

/// Schlüssel der Startkonfiguration zu einem Feldpfad (`runs.approvalTtlSecs` →
/// `runs.approval_ttl_secs`).
fn yaml_key(path: &str) -> String {
    let snake = |s: &str| {
        let mut o = String::new();
        for c in s.chars() {
            if c.is_ascii_uppercase() {
                o.push('_');
                o.push(c.to_ascii_lowercase());
            } else {
                o.push(c);
            }
        }
        o
    };
    let parts: Vec<String> = path.split('.').map(snake).collect();
    match parts.first().map(String::as_str) {
        Some("runs") if parts.get(1).is_some_and(|p| p == "tainted_write") => {
            "runs.rules.tainted_write".into()
        }
        Some("mcp_guard") => format!("mcp.guard.{}", parts[1..].join(".")),
        Some("web_fetch") => format!("mcp.builtin.web_fetch.{}", parts[1..].join(".")),
        Some("approval_status") => format!("mcp.builtin.approval_status.{}", parts[1..].join(".")),
        Some("traces") => format!("observe.otlp.traces.{}", parts[1..].join(".")),
        _ => parts.join("."),
    }
}

/// Herkunft eines wirksamen Werts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SettingSource {
    /// Startkonfiguration (YAML-Datei bzw. `AIGW_…`-Umgebungsvariable, sonst Standard).
    Yaml,
    /// Ressource `GatewaySettings` (UI, Admin-API, GitOps).
    Resource,
}

/// Ein Feld der Laufzeit-Einstellungen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingField {
    /// Pfad in der Ressource (`runs.approvalTtlSecs`).
    pub path: String,
    /// Schlüssel der Startkonfiguration (`runs.approval_ttl_secs`).
    pub yaml_key: String,
    /// Wert aus der Startkonfiguration (wirksam, z. B. laut Profil).
    #[schema(value_type = Object)]
    pub yaml: Value,
    /// In der Ressource gesetzter Wert (fehlt = YAML-Wert gilt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub value: Option<Value>,
    /// Wirksamer Wert.
    #[schema(value_type = Object)]
    pub effective: Value,
    /// Herkunft.
    pub source: SettingSource,
}

// ---------------------------------------------------------------------------------------------
// EgressPolicy
// ---------------------------------------------------------------------------------------------

/// Höchstzahl Muster je Liste.
pub const MAX_EGRESS_PATTERNS: usize = 1000;

fn yes() -> bool {
    true
}

/// Zusätzliche Allow-/Denylisten für den Egress-Proxy (Ressource `EgressPolicy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EgressPolicySpec {
    /// Ebene: `global`, `organization`, `team` oder `api-key`.
    pub scope: Scope,
    /// Erlaubte Ziele (Glob wie `egress.allow`).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Verbotene Ziele (Glob; gewinnen immer).
    #[serde(default)]
    pub deny: Vec<String>,
    /// Aktiv.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Beschreibung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl EgressPolicySpec {
    /// Prüft Ebene und Muster.
    pub fn check(&self) -> Result<(), String> {
        if matches!(self.scope.level, ScopeLevel::ModelGroup | ScopeLevel::Agent) {
            return Err(
                "scope.level: `global`, `organization`, `team` oder `api-key` (nicht `model-group`/`agent`)"
                    .into(),
            );
        }
        for (field, list) in [("allow", &self.allow), ("deny", &self.deny)] {
            if list.len() > MAX_EGRESS_PATTERNS {
                return Err(format!("{field}: höchstens {MAX_EGRESS_PATTERNS} Muster"));
            }
            for p in list {
                crate::egress::validate_pattern(p).map_err(|e| format!("{field}: {e}"))?;
            }
        }
        if self.description.as_ref().is_some_and(|d| d.len() > 1024) {
            return Err("description: höchstens 1024 Zeichen".into());
        }
        Ok(())
    }
}

/// Muster vergleichbar machen (klein, ohne abschließenden Punkt) – wie der Egress-Proxy.
fn norm(p: &str) -> String {
    let p = p.trim();
    p.strip_suffix('.').unwrap_or(p).to_ascii_lowercase()
}

/// Vorberechnete Listen aller aktiven `EgressPolicy`s je Ebene (im Snapshot).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicyIndex {
    /// Global.
    pub global: EgressRuleList,
    /// Je Organisation (Name).
    pub organizations: HashMap<String, EgressRuleList>,
    /// Je Team (Name).
    pub teams: HashMap<String, EgressRuleList>,
    /// Je API-Key (Name).
    pub keys: HashMap<String, EgressRuleList>,
}

impl EgressPolicyIndex {
    /// Aus Ressourcen (deaktivierte werden übergangen).
    pub fn new<'a>(policies: impl IntoIterator<Item = &'a EgressPolicySpec>) -> Self {
        let mut idx = Self::default();
        for p in policies.into_iter().filter(|p| p.enabled) {
            let target = p.scope.target.clone().unwrap_or_default();
            let list = match p.scope.level {
                ScopeLevel::Global => &mut idx.global,
                ScopeLevel::Organization => idx.organizations.entry(target).or_default(),
                ScopeLevel::Team => idx.teams.entry(target).or_default(),
                ScopeLevel::ApiKey => idx.keys.entry(target).or_default(),
                ScopeLevel::ModelGroup | ScopeLevel::Agent => continue,
            };
            list.allow.extend(p.allow.iter().map(|s| norm(s)));
            list.deny.extend(p.deny.iter().map(|s| norm(s)));
        }
        idx
    }

    /// Leer?
    pub fn is_empty(&self) -> bool {
        self.global.allow.is_empty()
            && self.global.deny.is_empty()
            && self.organizations.is_empty()
            && self.teams.is_empty()
            && self.keys.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------------------------------------

/// Verweis auf das Signatur-Geheimnis: Feld eines `Secret` (F149). Der Wert selbst steht nie in
/// der Ressource; ein `Secret` kann per GitOps aus Umgebungsvariable oder Datei kommen
/// (`valueFrom`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhookSecretRef {
    /// Name des `Secret`.
    pub secret: String,
    /// Feld (Standard `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl WebhookSecretRef {
    /// Wirksames Feld.
    pub fn field(&self) -> &str {
        self.field
            .as_deref()
            .unwrap_or(crate::resource::SecretSpec::DEFAULT_FIELD)
    }
}

/// Standard-Zeitlimit je Versuch (ms).
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: u64 = 5000;
/// Standard-Versuche.
pub const DEFAULT_WEBHOOK_ATTEMPTS: u32 = 6;

/// Ereignis-Empfänger (Ressource `Webhook`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhookSpec {
    /// Ziel-URL (SSRF-Regeln wie Deployments, `admin.allow_*_upstreams`).
    pub url: String,
    /// Ereignistypen (`budget.warning`, Präfix `budget.*`, `*`); leer = alle.
    #[serde(default)]
    pub events: Vec<String>,
    /// Signatur-Geheimnis (HMAC, `x-aigw-signature`); ohne = unsigniert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<WebhookSecretRef>,
    /// Aktiv.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Zeitlimit je Versuch (ms, 100–60000; Standard 5000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Versuche insgesamt (1–20; Standard 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// Beschreibung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl WebhookSpec {
    /// Zeitlimit je Versuch (ms).
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms.unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_MS)
    }

    /// Versuche insgesamt.
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts.unwrap_or(DEFAULT_WEBHOOK_ATTEMPTS)
    }

    /// Prüft Felder (ohne SSRF; die prüft [`WebhookSpec::check_url`]).
    pub fn check(&self) -> Result<(), String> {
        if self.url.is_empty() || self.url.len() > 2048 {
            return Err("url: 1–2048 Zeichen".into());
        }
        if self.events.len() > 64 {
            return Err("events: höchstens 64 Einträge".into());
        }
        for e in &self.events {
            let ok = !e.is_empty()
                && e.len() <= 128
                && e.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-*".contains(&b))
                && (!e.contains('*')
                    || e == "*"
                    || e.strip_suffix(".*").is_some_and(|p| !p.contains('*')));
            if !ok {
                return Err(format!(
                    "events: ungültiger Eintrag {e:?} (Typ, `präfix.*` oder `*`)"
                ));
            }
        }
        if let Some(s) = &self.secret {
            crate::resource::validate_name(&s.secret).map_err(|e| format!("secret.secret: {e}"))?;
            if s.field
                .as_ref()
                .is_some_and(|f| f.is_empty() || f.len() > 128)
            {
                return Err("secret.field: 1–128 Zeichen".into());
            }
        }
        if !(100..=60_000).contains(&self.timeout_ms()) {
            return Err("timeoutMs: 100–60000".into());
        }
        if !(1..=20).contains(&self.max_attempts()) {
            return Err("maxAttempts: 1–20".into());
        }
        if self.description.as_ref().is_some_and(|d| d.len() > 1024) {
            return Err("description: höchstens 1024 Zeichen".into());
        }
        Ok(())
    }

    /// SSRF-Prüfung der URL wie bei `events.webhooks`.
    pub fn check_url(&self, policy: &crate::upstream::UpstreamPolicy) -> Result<(), String> {
        policy
            .check_endpoint(&self.url)
            .map_err(|e| format!("url: {e}"))
    }
}

/// Laufzeit-Ressourcen im Snapshot (AIGW-144).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuntimeResources {
    /// `GatewaySettings` (höchstens eines, `default`).
    pub gateway_settings: Vec<crate::resource::Object<GatewaySettingsSpec>>,
    /// `EgressPolicy`.
    pub egress_policies: Vec<crate::resource::Object<EgressPolicySpec>>,
    /// `Webhook`.
    pub webhooks: Vec<crate::resource::Object<WebhookSpec>>,
}

impl RuntimeResources {
    /// Gesetzte Laufzeit-Einstellungen (`default`).
    pub fn settings(&self) -> Option<&GatewaySettingsSpec> {
        self.gateway_settings
            .iter()
            .find(|o| o.metadata.name == GATEWAY_SETTINGS_NAME)
            .map(|o| &o.spec)
    }

    /// Nach ID sortiert (vergleichbar).
    pub fn sorted(mut self) -> Self {
        self.gateway_settings.sort_by_key(|o| o.id);
        self.egress_policies.sort_by_key(|o| o.id);
        self.webhooks.sort_by_key(|o| o.id);
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn apply_and_fields() {
        let base = RuntimeBase::default();
        let spec: GatewaySettingsSpec = serde_json::from_value(serde_json::json!({
            "runs": {"profile": "strict", "approvalTtlSecs": 600},
            "webFetch": {"enabled": true, "denyDomains": ["evil.example"]},
            "traces": {"perRun": false}
        }))
        .unwrap();
        spec.check().unwrap();
        let eff = spec.apply(&base);
        assert!(eff.runs.strict());
        // tainted_write folgt dem (überschriebenen) Profil.
        assert!(eff.runs.tainted_write());
        assert_eq!(eff.runs.approval_ttl_secs, 600);
        assert_eq!(eff.runs.retention_days, base.runs.retention_days);
        assert!(eff.builtin.web_fetch.enabled);
        assert!(!eff.traces_per_run);
        let fields = GatewaySettingsSpec::fields(Some(&spec), &base);
        let f = fields
            .iter()
            .find(|f| f.path == "runs.approvalTtlSecs")
            .unwrap();
        assert_eq!(f.source, SettingSource::Resource);
        assert_eq!(f.yaml_key, "runs.approval_ttl_secs");
        assert_eq!(f.effective, serde_json::json!(600));
        let f = fields
            .iter()
            .find(|f| f.path == "runs.retentionDays")
            .unwrap();
        assert_eq!(f.source, SettingSource::Yaml);
        let f = fields
            .iter()
            .find(|f| f.path == "runs.taintedWrite")
            .unwrap();
        assert_eq!(f.yaml_key, "runs.rules.tainted_write");
        assert_eq!(f.effective, serde_json::json!(true));
        assert!(
            fields
                .iter()
                .any(|f| f.path == "mcpGuard.sensitivePii.config")
        );
        assert!(
            fields
                .iter()
                .any(|f| f.yaml_key == "mcp.builtin.web_fetch.allow_domains")
        );
    }

    #[test]
    fn check_uses_yaml_limits() {
        let bad = |v: Value| {
            serde_json::from_value::<GatewaySettingsSpec>(v)
                .unwrap()
                .check()
                .is_err()
        };
        assert!(bad(serde_json::json!({"runs": {"approvalTtlSecs": 10}})));
        assert!(bad(serde_json::json!({"webFetch": {"timeoutSecs": 0}})));
        assert!(bad(serde_json::json!({"webFetch": {"maxRedirects": 21}})));
        assert!(bad(
            serde_json::json!({"webFetch": {"allowDomains": ["a b"]}})
        ));
        assert!(bad(
            serde_json::json!({"approvalStatus": {"maxWaitSecs": 301}})
        ));
        assert!(bad(serde_json::json!({"webFetch": {"ports": [0]}})));
        assert!(
            serde_json::from_value::<GatewaySettingsSpec>(serde_json::json!({"x": 1})).is_err()
        );
    }

    #[test]
    fn egress_index() {
        let p = |level, target: Option<&str>, allow: &[&str], deny: &[&str]| EgressPolicySpec {
            scope: Scope {
                level,
                target: target.map(Into::into),
            },
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
            enabled: true,
            description: None,
        };
        let a = p(ScopeLevel::Global, None, &["PyPI.org."], &[]);
        let b = p(ScopeLevel::Team, Some("dev"), &[], &["x.org"]);
        let mut c = p(ScopeLevel::Team, Some("dev"), &["y.org"], &[]);
        c.enabled = false;
        a.check().unwrap();
        assert!(
            p(ScopeLevel::ModelGroup, Some("g"), &[], &[])
                .check()
                .is_err()
        );
        assert!(p(ScopeLevel::Global, None, &["a b"], &[]).check().is_err());
        let idx = EgressPolicyIndex::new([&a, &b, &c]);
        assert_eq!(idx.global.allow, vec!["pypi.org".to_owned()]);
        assert_eq!(idx.teams["dev"].deny, vec!["x.org".to_owned()]);
        assert!(idx.teams["dev"].allow.is_empty());
    }

    #[test]
    fn webhook_check() {
        let mut w = WebhookSpec {
            url: "https://hooks.example.org/x".into(),
            events: vec!["budget.*".into(), "approval.requested".into()],
            secret: Some(WebhookSecretRef {
                secret: "hook".into(),
                field: None,
            }),
            enabled: true,
            timeout_ms: None,
            max_attempts: None,
            description: None,
        };
        w.check().unwrap();
        assert_eq!(w.secret.as_ref().unwrap().field(), "value");
        w.events = vec!["bud*get".into()];
        assert!(w.check().is_err());
        w.events.clear();
        w.max_attempts = Some(0);
        assert!(w.check().is_err());
        w.max_attempts = None;
        let strict = crate::upstream::UpstreamPolicy::strict();
        assert!(w.check_url(&strict).is_ok());
        w.url = "http://127.0.0.1/x".into();
        assert!(w.check_url(&strict).is_err());
    }
}
