// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startkonfiguration in der Admin-UI (AIGW-145): Herkunft je Wert, Redaktion, Overrides.
//!
//! - **Herkunft** ([`ConfigSources`]): Welche Werte stehen in der YAML-Datei, welche kommen aus
//!   einer Umgebungsvariablen `AIGW_<ABSCHNITT>__<FELD>`? Der Rest ist eingebauter Standard.
//! - **Wirksame Startkonfiguration** ([`effective_fields`]): jedes Blatt der Konfiguration mit
//!   Wert, Herkunft und Kennzeichen „neustartpflichtig“. Werte werden nach einer **Positivliste**
//!   gezeigt ([`redact`]): Zahlen und Wahrheitswerte immer, Texte/Listen/Maps nur bei bekannt
//!   unkritischen Feldern, URLs ohne Zugangsdaten und ohne Query; alles andere `<redacted>`.
//! - **Startup-Overrides** ([`resolve`], [`apply_overrides`]): ausgewählte neustartpflichtige
//!   Werte ([`OVERRIDABLE`]) speichert die Admin-UI in der Datenbank; sie gelten ab dem nächsten
//!   Start. **Configuration as Code hat Vorrang:** Ist ein Wert per YAML oder Umgebung gesetzt,
//!   wird ein Override ignoriert. Ungültige Overrides brechen den Start nie ab – es gelten dann
//!   die YAML-Werte (Warnung in Log, Metrik und UI).
//!
//! Nie per UI änderbar (Schutz vor Aussperren, E34): Datenbank (`store.*`), Master-Key und
//! Secrets (`secrets.*`), Admin-Listener, Admin-Anmeldung und Bootstrap (`server.control.*`,
//! `admin.*`), `mcp.builtin.web_fetch.allow_private_targets` (E31) sowie `egress.allow_private`
//! (Freigabe privater Ziele) und `egress.internal` (Abflusssperre für `sensitive`-Läufe) –
//! sie lockern Schutzgrenzen und bleiben Configuration as Code; sie stehen nicht in
//! [`OVERRIDABLE`]. Ebenso die Vertrauensanker der MCP-Upstream-Anmeldung (Konzept 20, K8/E44):
//! `mcp.auth.token_targets`, `mcp.auth.agent_blueprints` und
//! `mcp.auth.allow_dynamic_registration` – nur per YAML/Umgebung, in der wirksamen
//! Startkonfiguration aber lesbar (AIGW-160).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::config::{Config, ENV_PREFIX, ENV_SEPARATOR};
use crate::error::{Error, Result};

/// Platzhalter für redigierte Werte.
pub const REDACTED: &str = "<redacted>";

/// Per Admin-UI änderbare neustartpflichtige Startwerte (YAML-Pfade).
pub const OVERRIDABLE: &[&str] = &[
    "runs.enabled",
    "runs.default_ttl_secs",
    "runs.max_ttl_secs",
    "runs.sync_interval_ms",
    "runs.require_run",
    "runs.rules.sensitive_egress",
    // AIGW-163: automatische (beobachtete) Läufe.
    "runs.auto",
    "runs.auto_idle_secs",
    "mcp.builtin.approval_status.max_waiters",
    "mcp.builtin.approval_status.max_waiters_per_key",
    "mcp.builtin.approval_status.poll_interval_ms",
    // AIGW-160: Grenzen und Betriebswerte der MCP-Upstream-Anmeldung (Konzept 20, Stufe 3–5).
    "mcp.upstream.max_identity_connections",
    "mcp.upstream.max_identity_connections_per_server",
    "mcp.upstream.identity_idle_secs",
    "mcp.max_sessions_per_user",
    "mcp.auth.claims_challenge",
    "mcp.auth.public_base_url",
    "mcp.auth.state_ttl_secs",
    "mcp.auth.token_cache_entries",
    "mcp.auth.refresh_skew_secs",
    "mcp.auth.max_refresh_per_minute",
    "egress.enabled",
    "egress.listen",
    "egress.ports",
    "egress.sni",
    "egress.max_connections",
    "egress.max_tunnels_per_key",
    "egress.handshake_timeout_secs",
    "egress.connect_timeout_secs",
    "egress.idle_timeout_secs",
    "egress.max_duration_secs",
    "egress.shutdown_grace_secs",
    "events.queue_capacity",
    "events.concurrency",
    "events.retry_initial_ms",
    "events.retry_max_ms",
    "events.dedup",
    "observe.otlp.endpoint",
    "observe.otlp.timeout_ms",
    "observe.otlp.service_name",
    "observe.otlp.traces.enabled",
    "observe.otlp.traces.sampling_ratio",
    "observe.otlp.traces.parent_based",
    "observe.otlp.traces.accept_traceparent",
    "observe.otlp.traces.propagate",
    "observe.otlp.traces.queue_capacity",
    "observe.otlp.traces.batch_size",
    "observe.otlp.traces.flush_interval_ms",
    "observe.otlp.logs.enabled",
    "observe.otlp.logs.include_payload",
    "observe.otlp.retry.max_attempts",
    "observe.otlp.retry.initial_backoff_ms",
    "observe.otlp.retry.max_backoff_ms",
    "server.roles",
    "tls.key_exchange",
    // AIGW-149: OTLP-Metriken und Inhaltsaufzeichnung.
    "observe.otlp.metrics.enabled",
    "observe.otlp.metrics.interval_ms",
    "observe.otlp.metrics.max_series",
    "observe.otlp.content",
    // AIGW-177: Hinweise an die Anwendung.
    "observe.notices.headers",
    "observe.notices.detail",
    "observe.notices.body",
    // AIGW-180/181: Kosten-Header und LiteLLM-Kompatibilität der Datenebene.
    "server.data.cost_headers",
    "server.data.litellm_compat",
];

/// Texte, Listen und Maps, die unredigiert gezeigt werden (Positivliste; `*` = ein Segment).
/// Alles, was hier fehlt, erscheint als `<redacted>` (außer Zahlen/Wahrheitswerten und leeren
/// Werten).
const SHOW: &[&str] = &[
    "server.data.listen",
    "server.control.listen",
    "server.roles",
    "counters.backend",
    "log.level",
    "log.format",
    "observe.payload",
    "observe.notices.detail",
    "observe.otlp.service_name",
    "runs.profile",
    "runs.auto",
    "egress.listen",
    "egress.allow",
    "egress.deny",
    "egress.internal",
    "egress.allow_private",
    "egress.sni",
    "admin.allow_insecure_upstreams",
    "admin.allow_private_upstreams",
    "billing.currency",
    "billing.timezone",
    "mcp.guard.injection.action",
    "mcp.guard.injection.sources",
    "mcp.builtin.web_fetch.allow_domains",
    "mcp.builtin.web_fetch.deny_domains",
    "mcp.builtin.web_fetch.content_types",
    "mcp.builtin.web_fetch.user_agent",
    // Vertrauensanker (nur YAML, AIGW-160): Hosts, Scope-Präfixe und App-IDs sind keine
    // Geheimnisse.
    "mcp.auth.token_targets",
    "mcp.auth.agent_blueprints",
    "upstream.roots",
    "snapshot.mode",
    "cache.semantic.backend",
    "tls.key_exchange",
    // AIGW-183: Organisation der LiteLLM-kompatiblen Admin-API (Name, kein Geheimnis).
    "admin.litellm_api.organization",
];

/// URL-Felder: gezeigt ohne Zugangsdaten (`user:pass@`), Query und Fragment.
const URLS: &[&str] = &[
    "store.url",
    "counters.redis_url",
    "observe.otlp.endpoint",
    "cache.redis_url",
    "cache.semantic.redis_url",
    "cache.semantic.pgvector_url",
    "admin.ui.trace_url",
    "admin.auth.oidc.issuer",
    "mcp.auth.public_base_url",
];

/// Herkunft eines Werts der Startkonfiguration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// Eingebauter Standardwert.
    Default,
    /// YAML-Datei (`aigw serve --config`).
    Yaml,
    /// Umgebungsvariable `AIGW_<ABSCHNITT>__<FELD>`.
    Env,
    /// Startup-Override aus der Admin-UI (beim Start übernommen).
    Override,
    /// Ressource `GatewaySettings` (ohne Neustart, AIGW-144).
    Resource,
}

/// Was die Werte der Startkonfiguration gesetzt hat: Pfade aus YAML und Umgebung.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigSources {
    /// Blätter der YAML-Datei (Punkt-Pfade).
    yaml: BTreeSet<String>,
    /// Pfad → Name der Umgebungsvariablen.
    env: BTreeMap<String, String>,
}

/// `a` und `b` betreffen dasselbe Feld (gleich, Vorfahr oder Nachfahre).
fn related(a: &str, b: &str) -> bool {
    a == b
        || (a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'.')
        || (b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'.')
}

impl ConfigSources {
    /// Ermittelt die Herkunft aus YAML-Text und Umgebungsvariablen (wie
    /// [`Config::from_yaml_with_env`]).
    pub fn from_yaml_and_env<I>(text: &str, vars: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut yaml = BTreeSet::new();
        let only_comments = text
            .lines()
            .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'));
        if !only_comments && let Ok(v) = serde_saphyr::from_str::<Value>(text) {
            collect_leaves("", &v, &mut yaml);
        }
        let env = vars
            .into_iter()
            .filter_map(|(k, _)| {
                let rest = k.strip_prefix(ENV_PREFIX)?;
                if !rest.contains(ENV_SEPARATOR) {
                    return None;
                }
                let path = rest
                    .split(ENV_SEPARATOR)
                    .map(str::to_ascii_lowercase)
                    .collect::<Vec<_>>()
                    .join(".");
                Some((path, k))
            })
            .collect();
        Self { yaml, env }
    }

    /// Umgebungsvariable, die `path` (oder einen Vorfahren/Nachfahren) setzt.
    pub fn env_var(&self, path: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(p, _)| related(p, path))
            .map(|(_, v)| v.as_str())
    }

    /// Steht `path` (oder ein Vorfahr/Nachfahre) in der YAML-Datei?
    pub fn in_yaml(&self, path: &str) -> bool {
        self.yaml.iter().any(|p| related(p, path))
    }

    /// Herkunft des Startwerts (ohne Overrides): Umgebung > YAML > Standard.
    pub fn origin(&self, path: &str) -> Origin {
        if self.env_var(path).is_some() {
            Origin::Env
        } else if self.in_yaml(path) {
            Origin::Yaml
        } else {
            Origin::Default
        }
    }

    /// Durch das Deployment (YAML oder Umgebung) festgelegt? Dann gewinnt es über Overrides.
    pub fn locked(&self, path: &str) -> bool {
        self.origin(path) != Origin::Default
    }
}

/// Lädt die Konfiguration wie [`Config::load`] und ermittelt zusätzlich die Herkunft.
pub fn load(path: &Path) -> Result<(Config, ConfigSources)> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let vars: Vec<(String, String)> = std::env::vars().collect();
    let config = Config::from_yaml_with_env(&text, vars.iter().cloned())?;
    Ok((config, ConfigSources::from_yaml_and_env(&text, vars)))
}

fn collect_leaves(prefix: &str, v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, v) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_leaves(&p, v, out);
            }
        }
        _ if !prefix.is_empty() => {
            out.insert(prefix.to_owned());
        }
        _ => {}
    }
}

/// Darf `path` per Admin-UI überschrieben werden?
pub fn is_overridable(path: &str) -> bool {
    OVERRIDABLE.contains(&path)
}

/// Gruppe für die Anzeige (`runs`, `egress`, `observe.otlp` …).
pub fn group_of(path: &str) -> &'static str {
    const GROUPS: &[&str] = &[
        "mcp.builtin.approval_status",
        "mcp.upstream",
        "mcp.auth",
        "mcp",
        "observe.otlp",
        "observe.notices",
        "runs",
        "egress",
        "events",
        "server",
        "tls",
    ];
    GROUPS
        .iter()
        .find(|g| related(path, g))
        .copied()
        .unwrap_or("other")
}

// ---------------------------------------------------------------------------------------------
// JSON-Baum
// ---------------------------------------------------------------------------------------------

/// Wert an `path` (Punkt-Pfad) im JSON-Baum.
pub fn get_path<'a>(tree: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(tree, |node, seg| node.get(seg))
}

fn set_path(tree: &mut Value, path: &str, value: Value) -> std::result::Result<(), String> {
    let mut parts: Vec<&str> = path.split('.').collect();
    let Some(last) = parts.pop() else {
        return Err("leerer Pfad".into());
    };
    let mut node = tree;
    for p in parts {
        node = node
            .get_mut(p)
            .ok_or_else(|| format!("{path}: unbekannter Abschnitt {p:?}"))?;
    }
    let obj = node
        .as_object_mut()
        .ok_or_else(|| format!("{path}: Ziel ist kein Abschnitt"))?;
    obj.insert(last.to_owned(), value);
    Ok(())
}

fn tree_of(c: &Config) -> Value {
    serde_json::to_value(c).unwrap_or(Value::Null)
}

/// Prüft die per Override änderbaren Abschnitte mit den Start-Validatoren.
pub fn validate_overridable(c: &Config) -> std::result::Result<(), String> {
    c.runs.validate()?;
    c.mcp.builtin.validate()?;
    c.mcp.validate_upstream()?;
    c.egress.validate().map_err(|e| format!("egress: {e}"))?;
    c.server.roles.validate()?;
    let ev = &c.events;
    if ev.queue_capacity == 0 || ev.queue_capacity > 1_000_000 {
        return Err("events.queue_capacity: 1–1000000".into());
    }
    if ev.concurrency == 0 || ev.concurrency > 1024 {
        return Err("events.concurrency: 1–1024".into());
    }
    if ev.retry_initial_ms == 0 || ev.retry_initial_ms > ev.retry_max_ms {
        return Err("events.retry_initial_ms: 1 bis retry_max_ms".into());
    }
    let o = &c.observe.otlp;
    let ep = o.endpoint.trim();
    if !ep.is_empty() {
        let rest = ep
            .strip_prefix("http://")
            .or_else(|| ep.strip_prefix("https://"))
            .ok_or("observe.otlp.endpoint: http:// oder https:// erwartet")?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return Err("observe.otlp.endpoint: Host fehlt".into());
        }
    }
    if o.timeout_ms == 0 || o.timeout_ms > 300_000 {
        return Err("observe.otlp.timeout_ms: 1–300000".into());
    }
    if o.retry.max_attempts == 0 || o.retry.max_attempts > 20 {
        return Err("observe.otlp.retry.max_attempts: 1–20".into());
    }
    if o.retry.initial_backoff_ms > o.retry.max_backoff_ms {
        return Err("observe.otlp.retry.initial_backoff_ms: höchstens max_backoff_ms".into());
    }
    if o.traces.queue_capacity == 0 || o.traces.batch_size == 0 || o.traces.flush_interval_ms == 0 {
        return Err(
            "observe.otlp.traces: queue_capacity, batch_size und flush_interval_ms > 0".into(),
        );
    }
    if !(1000..=3_600_000).contains(&o.metrics.interval_ms) {
        return Err("observe.otlp.metrics.interval_ms: 1000–3600000".into());
    }
    if o.metrics.max_series == 0 || o.metrics.max_series > 100_000 {
        return Err("observe.otlp.metrics.max_series: 1–100000".into());
    }
    if c.egress.enabled
        && (c.egress.listen == c.server.data.listen || c.egress.listen == c.server.control.listen)
    {
        return Err(
            "egress.listen: gleiche Adresse wie ein HTTP-Listener (server.*.listen)".into(),
        );
    }
    Ok(())
}

/// Wendet Overrides auf `base` an und prüft das Ergebnis wie beim Start.
///
/// Fehler: unbekannter/nicht änderbarer Pfad, falscher Typ, Grenzen.
pub fn apply_overrides(
    base: &Config,
    values: &BTreeMap<String, Value>,
) -> std::result::Result<Config, String> {
    if values.is_empty() {
        return Ok(base.clone());
    }
    let mut tree = tree_of(base);
    for (path, v) in values {
        if !is_overridable(path) {
            return Err(format!("{path}: nicht per Admin-UI änderbar"));
        }
        if path == "observe.otlp.endpoint" && v.as_str().is_some_and(has_userinfo) {
            return Err(
                "observe.otlp.endpoint: keine Zugangsdaten in der URL (Header per YAML/Umgebung)"
                    .into(),
            );
        }
        if path == "mcp.auth.public_base_url" && v.as_str().is_some_and(has_userinfo) {
            return Err("mcp.auth.public_base_url: keine Zugangsdaten in der URL".into());
        }
        // Leerer Text bei optionalen Texten = nicht gesetzt.
        let v = if path == "mcp.auth.public_base_url"
            && v.as_str().is_some_and(|s| s.trim().is_empty())
        {
            Value::Null
        } else {
            v.clone()
        };
        set_path(&mut tree, path, v)?;
    }
    let cfg: Config = serde_json::from_value(tree).map_err(|e| format!("Typfehler: {e}"))?;
    validate_overridable(&cfg)?;
    Ok(cfg)
}

// ---------------------------------------------------------------------------------------------
// Auflösung beim Start
// ---------------------------------------------------------------------------------------------

/// Grund, warum ein gespeicherter Override nicht gilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IgnoreReason {
    /// Wert ist per YAML oder Umgebung festgelegt (Configuration as Code hat Vorrang).
    Deployment,
    /// `admin.ui_startup_overrides: false`.
    Disabled,
    /// Pfad (nicht mehr) per UI änderbar.
    NotOverridable,
}

/// Ein nicht angewandter Override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IgnoredOverride {
    /// YAML-Pfad.
    pub path: String,
    /// Grund.
    pub reason: IgnoreReason,
}

/// Ergebnis der Übernahme beim Start.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartupReport {
    /// Overrides erlaubt (`admin.ui_startup_overrides`).
    pub enabled: bool,
    /// Revision der beim Start gelesenen Overrides (`0` = keine).
    pub revision: i64,
    /// Angewandte Overrides (Pfad → Wert).
    #[schema(value_type = Object)]
    pub applied: BTreeMap<String, Value>,
    /// Gespeichert, aber nicht angewandt.
    pub ignored: Vec<IgnoredOverride>,
    /// Overrides ungültig oder nicht lesbar – Start mit den YAML-Werten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl StartupReport {
    /// Betrifft ein angewandter Override `prefix` (z. B. `egress`)?
    pub fn touches(&self, prefix: &str) -> bool {
        self.applied.keys().any(|p| related(p, prefix))
    }
}

/// Teilt gespeicherte Overrides in anwendbare und ignorierte.
pub fn candidates(
    base: &Config,
    sources: &ConfigSources,
    stored: &BTreeMap<String, Value>,
) -> (BTreeMap<String, Value>, Vec<IgnoredOverride>) {
    let mut use_ = BTreeMap::new();
    let mut ignored = Vec::new();
    for (path, v) in stored {
        let reason = if !base.admin.ui_startup_overrides {
            Some(IgnoreReason::Disabled)
        } else if !is_overridable(path) {
            Some(IgnoreReason::NotOverridable)
        } else if sources.locked(path) {
            Some(IgnoreReason::Deployment)
        } else {
            None
        };
        match reason {
            Some(reason) => ignored.push(IgnoredOverride {
                path: path.clone(),
                reason,
            }),
            None => {
                use_.insert(path.clone(), v.clone());
            }
        }
    }
    (use_, ignored)
}

/// Startkonfiguration aus `base` (YAML + Umgebung) und gespeicherten Overrides. Bricht nie ab:
/// ungültige Overrides → `base` mit `error`.
pub fn resolve(
    base: &Config,
    sources: &ConfigSources,
    stored: &BTreeMap<String, Value>,
    revision: i64,
) -> (Config, StartupReport) {
    let (use_, ignored) = candidates(base, sources, stored);
    let mut report = StartupReport {
        enabled: base.admin.ui_startup_overrides,
        revision,
        applied: BTreeMap::new(),
        ignored,
        error: None,
    };
    match apply_overrides(base, &use_) {
        Ok(cfg) => {
            report.applied = use_;
            (cfg, report)
        }
        Err(e) => {
            report.error = Some(e);
            (base.clone(), report)
        }
    }
}

/// Overrides als YAML-Schnipsel zum Übernehmen in die Deployment-Konfiguration.
pub fn yaml_snippet(values: &BTreeMap<String, Value>) -> String {
    if values.is_empty() {
        return String::new();
    }
    let mut tree = Value::Object(serde_json::Map::new());
    for (path, v) in values {
        let mut node = &mut tree;
        let parts: Vec<&str> = path.split('.').collect();
        for (i, p) in parts.iter().enumerate() {
            let Some(obj) = node.as_object_mut() else {
                break;
            };
            if i + 1 == parts.len() {
                obj.insert((*p).to_owned(), v.clone());
                break;
            }
            node = obj
                .entry((*p).to_owned())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        }
    }
    serde_saphyr::to_string(&tree).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Wirksame Startkonfiguration (Anzeige)
// ---------------------------------------------------------------------------------------------

/// Ein Feld der wirksamen Startkonfiguration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveField {
    /// YAML-Pfad (`runs.enabled`).
    pub path: String,
    /// Abschnitt (erstes Segment).
    pub section: String,
    /// Wert (ggf. redigiert bzw. URL ohne Zugangsdaten).
    #[schema(value_type = Object)]
    pub value: Value,
    /// Wert redigiert oder gekürzt?
    pub redacted: bool,
    /// Herkunft.
    pub origin: Origin,
    /// Umgebungsvariable bei Herkunft `env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Änderung erst nach Neustart wirksam (`false`: Ressource `GatewaySettings`).
    pub restart_required: bool,
    /// Per Admin-UI als Startup-Override änderbar (sofern nicht durch Deployment festgelegt).
    pub overridable: bool,
    /// Durch YAML/Umgebung festgelegt (Override wirkungslos).
    pub locked: bool,
}

/// Zeigt `value` an `path` nur, wenn unkritisch (Positivliste).
pub fn redact(path: &str, value: &Value) -> (Value, bool) {
    let matches = |pat: &str| {
        let a: Vec<&str> = pat.split('.').collect();
        let b: Vec<&str> = path.split('.').collect();
        a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| *x == "*" || x == y)
    };
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => return (value.clone(), false),
        Value::String(s) if s.is_empty() => return (value.clone(), false),
        Value::Array(a) if a.is_empty() || a.iter().all(|v| v.is_number() || v.is_boolean()) => {
            return (value.clone(), false);
        }
        Value::Object(m) if m.is_empty() => return (value.clone(), false),
        _ => {}
    }
    if URLS.iter().any(|p| matches(p)) {
        if let Value::String(s) = value {
            let clean = sanitize_url(s);
            let changed = clean != *s;
            return (Value::String(clean), changed);
        }
        return (Value::String(REDACTED.into()), true);
    }
    if SHOW.iter().chain(OVERRIDABLE).any(|p| matches(p)) {
        return (value.clone(), false);
    }
    (Value::String(REDACTED.into()), true)
}

/// URL mit `user:pass@` in der Authority?
fn has_userinfo(url: &str) -> bool {
    url.split_once("://")
        .and_then(|(_, r)| r.split(['/', '?', '#']).next())
        .is_some_and(|a| a.contains('@'))
}

/// URL ohne Zugangsdaten, Query und Fragment (`postgres://u:p@db/x?sslpassword=…` →
/// `postgres://db/x`).
pub fn sanitize_url(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let url = &url[..cut];
    let Some((scheme, rest)) = url.split_once("://") else {
        // `sqlite:datei.db` o. ä.: ohne Authority; `@` deutet auf Zugangsdaten.
        return if url.contains('@') {
            REDACTED.to_owned()
        } else {
            url.to_owned()
        };
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}://{host}{path}")
}

/// Blätter von `running`, abgestiegen nur in Strukturen (Maps und Listen sind ein Blatt).
fn leaves(running: &Value, defaults: &Value, prefix: &str, out: &mut Vec<(String, Value)>) {
    match (running, defaults) {
        (Value::Object(m), Value::Object(d)) if !d.is_empty() => {
            for (k, v) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                leaves(v, d.get(k).unwrap_or(&Value::Null), &p, out);
            }
        }
        _ => out.push((prefix.to_owned(), running.clone())),
    }
}

/// Wert eines Felds der Ressource `GatewaySettings` (AIGW-144) für die Anzeige.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveValue {
    /// Wirksamer Wert.
    pub value: Value,
    /// In der Ressource gesetzt (sonst Startwert).
    pub from_resource: bool,
}

/// Wirksame Startkonfiguration je Blatt mit Herkunft.
///
/// `live`: YAML-Pfade, die die Ressource `GatewaySettings` ohne Neustart ändert (wirksamer
/// Wert und ob die Ressource ihn setzt).
pub fn effective_fields(
    running: &Config,
    sources: &ConfigSources,
    report: &StartupReport,
    live: &BTreeMap<String, LiveValue>,
) -> Vec<EffectiveField> {
    let mut out = Vec::new();
    leaves(
        &tree_of(running),
        &tree_of(&Config::default()),
        "",
        &mut out,
    );
    out.into_iter()
        .map(|(path, value)| {
            let live_v = live.get(&path);
            let (value, origin) = match live_v {
                Some(l) if l.from_resource => (l.value.clone(), Origin::Resource),
                _ if report.applied.keys().any(|p| related(p, &path)) => (value, Origin::Override),
                _ => (value, sources.origin(&path)),
            };
            let (value, redacted) = redact(&path, &value);
            EffectiveField {
                section: path.split('.').next().unwrap_or_default().to_owned(),
                env_var: (origin == Origin::Env)
                    .then(|| sources.env_var(&path).map(str::to_owned))
                    .flatten(),
                restart_required: live_v.is_none(),
                overridable: is_overridable(&path),
                locked: sources.locked(&path),
                value,
                redacted,
                origin,
                path,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Overrides: Ansicht aktuell ↔ beim nächsten Start
// ---------------------------------------------------------------------------------------------

/// Ein per Admin-UI änderbarer Startwert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverrideField {
    /// YAML-Pfad.
    pub path: String,
    /// Gruppe (`runs`, `egress` …).
    pub group: String,
    /// Wert ohne Override (YAML, Umgebung oder Standard).
    #[schema(value_type = Object)]
    pub base: Value,
    /// Herkunft von `base`.
    pub origin: Origin,
    /// Umgebungsvariable bei Herkunft `env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Gespeicherter Override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub value: Option<Value>,
    /// Aktuell wirksam (seit dem Start dieser Instanz).
    #[schema(value_type = Object)]
    pub current: Value,
    /// Wirksam ab dem nächsten Start.
    #[schema(value_type = Object)]
    pub next: Value,
    /// Durch YAML/Umgebung festgelegt („durch Deployment festgelegt“, nicht editierbar).
    pub locked: bool,
    /// `current` ≠ `next`: Neustart nötig.
    pub pending_restart: bool,
}

/// Ansicht aller änderbaren Startwerte und das Ergebnis eines Starts mit den gespeicherten
/// Overrides (`Err`: der nächste Start fiele auf die YAML-Werte zurück).
pub fn override_fields(
    base: &Config,
    running: &Config,
    sources: &ConfigSources,
    stored: &BTreeMap<String, Value>,
) -> (Vec<OverrideField>, Option<String>) {
    let (use_, _) = candidates(base, sources, stored);
    let (next, error) = match apply_overrides(base, &use_) {
        Ok(c) => (c, None),
        Err(e) => (base.clone(), Some(e)),
    };
    let (b, r, n) = (tree_of(base), tree_of(running), tree_of(&next));
    let fields = OVERRIDABLE
        .iter()
        .map(|path| {
            let pick = |t: &Value| get_path(t, path).cloned().unwrap_or(Value::Null);
            let origin = sources.origin(path);
            let (current, next) = (pick(&r), pick(&n));
            OverrideField {
                path: (*path).to_owned(),
                group: group_of(path).to_owned(),
                base: pick(&b),
                origin,
                env_var: sources.env_var(path).map(str::to_owned),
                value: stored.get(*path).cloned(),
                pending_restart: current != next,
                current,
                next,
                locked: origin != Origin::Default,
            }
        })
        .collect();
    (fields, error)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn sources_yaml_env_default() {
        let yaml = "runs:\n  max_ttl_secs: 3600\negress:\n  ports: [443]\n";
        let s = ConfigSources::from_yaml_and_env(
            yaml,
            env(&[("AIGW_RUNS__SYNC_INTERVAL_MS", "500"), ("AIGW_LOG", "x")]),
        );
        assert_eq!(s.origin("runs.max_ttl_secs"), Origin::Yaml);
        assert_eq!(s.origin("egress.ports"), Origin::Yaml);
        assert_eq!(s.origin("runs.sync_interval_ms"), Origin::Env);
        assert_eq!(
            s.env_var("runs.sync_interval_ms"),
            Some("AIGW_RUNS__SYNC_INTERVAL_MS")
        );
        assert_eq!(s.origin("runs.enabled"), Origin::Default);
        // Abschnitt als Ganzes in YAML → Kinder gelten als gesetzt.
        let s = ConfigSources::from_yaml_and_env(
            "observe:\n  otlp:\n    endpoint: http://c:4318\n",
            env(&[]),
        );
        assert_eq!(s.origin("observe.otlp.endpoint"), Origin::Yaml);
        assert_eq!(s.origin("observe.otlp.timeout_ms"), Origin::Default);
        assert!(!related("runs.enabled", "runs.enabled_x"));
    }

    #[test]
    fn deployment_wins_over_override() {
        let yaml = "runs:\n  max_ttl_secs: 7200\n";
        let vars = env(&[("AIGW_RUNS__DEFAULT_TTL_SECS", "600")]);
        let base = Config::from_yaml_with_env(yaml, vars.clone()).unwrap();
        let s = ConfigSources::from_yaml_and_env(yaml, vars);
        let stored: BTreeMap<String, Value> = [
            ("runs.max_ttl_secs".to_owned(), json!(3600)),
            ("runs.default_ttl_secs".to_owned(), json!(300)),
            ("runs.sync_interval_ms".to_owned(), json!(250)),
        ]
        .into();
        let (cfg, rep) = resolve(&base, &s, &stored, 3);
        assert_eq!(cfg.runs.max_ttl_secs, 7200, "YAML gewinnt");
        assert_eq!(cfg.runs.default_ttl_secs, 600, "Umgebung gewinnt");
        assert_eq!(cfg.runs.sync_interval_ms, 250, "Override gilt");
        assert_eq!(rep.revision, 3);
        assert_eq!(rep.applied.len(), 1);
        assert_eq!(rep.ignored.len(), 2);
        assert!(
            rep.ignored
                .iter()
                .all(|i| i.reason == IgnoreReason::Deployment)
        );
        assert!(rep.error.is_none());
    }

    #[test]
    fn invalid_override_falls_back_to_yaml() {
        let base = Config::default();
        let s = ConfigSources::default();
        for bad in [
            ("runs.sync_interval_ms", json!(5)),
            ("runs.enabled", json!("nein")),
            ("egress.listen", json!("kein-socket")),
            ("events.concurrency", json!(0)),
            ("server.roles", json!(["quatsch"])),
            ("observe.otlp.endpoint", json!("ftp://x")),
        ] {
            let stored: BTreeMap<String, Value> = [(bad.0.to_owned(), bad.1.clone())].into();
            let (cfg, rep) = resolve(&base, &s, &stored, 1);
            assert_eq!(cfg, base, "{bad:?}");
            assert!(rep.error.is_some(), "{bad:?}");
            assert!(rep.applied.is_empty());
        }
        // Nicht änderbare Pfade werden ignoriert, nie angewandt.
        let stored: BTreeMap<String, Value> = [
            ("store.url".to_owned(), json!("sqlite::memory:")),
            (
                "mcp.builtin.web_fetch.allow_private_targets".to_owned(),
                json!(["10.0.0.0/8"]),
            ),
        ]
        .into();
        let (cfg, rep) = resolve(&base, &s, &stored, 1);
        assert_eq!(cfg, base);
        assert_eq!(rep.ignored.len(), 2);
        assert!(apply_overrides(&base, &stored).is_err());
    }

    #[test]
    fn disabled_ignores_all() {
        let base = Config::from_yaml("admin:\n  ui_startup_overrides: false\n").unwrap();
        let stored: BTreeMap<String, Value> = [("runs.enabled".to_owned(), json!(false))].into();
        let (cfg, rep) = resolve(&base, &ConfigSources::default(), &stored, 1);
        assert!(cfg.runs.enabled);
        assert!(!rep.enabled);
        assert_eq!(rep.ignored[0].reason, IgnoreReason::Disabled);
    }

    #[test]
    fn overrides_apply_all_kinds() {
        let base = Config::default();
        let stored: BTreeMap<String, Value> = [
            ("runs.require_run".to_owned(), json!(true)),
            ("egress.enabled".to_owned(), json!(true)),
            ("egress.listen".to_owned(), json!("127.0.0.1:4903")),
            ("egress.ports".to_owned(), json!([443, 8443])),
            ("server.roles".to_owned(), json!(["llm", "mcp", "egress"])),
            (
                "observe.otlp.endpoint".to_owned(),
                json!("http://otel:4318"),
            ),
            ("observe.otlp.traces.sampling_ratio".to_owned(), json!(0.25)),
            ("events.dedup".to_owned(), json!(false)),
        ]
        .into();
        let cfg = apply_overrides(&base, &stored).unwrap();
        assert_eq!(cfg.runs.require_run, Some(true));
        assert_eq!(cfg.egress.ports, vec![443, 8443]);
        assert_eq!(cfg.egress.listen.to_string(), "127.0.0.1:4903");
        assert!(cfg.server.roles.egress());
        let (fields, err) = override_fields(&base, &base, &ConfigSources::default(), &stored);
        assert!(err.is_none());
        let f = fields.iter().find(|f| f.path == "egress.ports").unwrap();
        assert!(f.pending_restart);
        assert_eq!(f.next, json!([443, 8443]));
        let snippet = yaml_snippet(&stored);
        assert!(snippet.contains("egress:"), "{snippet}");
        let back = Config::from_yaml(&snippet).unwrap();
        assert_eq!(back.egress.ports, vec![443, 8443]);
        assert_eq!(back.runs.require_run, Some(true));
        // Zugangsdaten in der OTLP-URL nicht per UI.
        let bad: BTreeMap<String, Value> = [(
            "observe.otlp.endpoint".to_owned(),
            json!("https://u:p@otel/"),
        )]
        .into();
        assert!(apply_overrides(&base, &bad).is_err());
    }

    #[test]
    fn redaction_hides_secrets() {
        let yaml = r#"
store:
  url: "postgres://aigw:PG-GEHEIM@db:5432/aigw?sslpassword=SSL-GEHEIM"
counters:
  redis_url: "redis://:REDIS-GEHEIM@redis:6379/0"
observe:
  otlp:
    endpoint: "https://otel.example.org:4318/?token=QUERY-GEHEIM"
    headers:
      authorization: "Bearer OTLP-GEHEIM"
events:
  webhooks:
    - name: h
      url: https://hooks.example.org/x?sig=HOOK-URL-GEHEIM
      secret: {env: HOOK-GEHEIM}
secrets:
  master_key_file: /run/secrets/MASTER-PFAD
"#;
        let cfg = Config::from_yaml(yaml).unwrap();
        let s = ConfigSources::from_yaml_and_env(yaml, env(&[]));
        let fields = effective_fields(&cfg, &s, &StartupReport::default(), &BTreeMap::new());
        let text = serde_json::to_string(&fields).unwrap();
        for secret in [
            "PG-GEHEIM",
            "SSL-GEHEIM",
            "REDIS-GEHEIM",
            "QUERY-GEHEIM",
            "OTLP-GEHEIM",
            "HOOK-URL-GEHEIM",
            "HOOK-GEHEIM",
            "MASTER-PFAD",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        let f = |p: &str| fields.iter().find(|f| f.path == p).unwrap();
        assert_eq!(f("store.url").value, json!("postgres://db:5432/aigw"));
        assert!(f("store.url").redacted);
        assert_eq!(f("store.url").origin, Origin::Yaml);
        assert_eq!(f("runs.enabled").value, json!(true));
        assert_eq!(f("runs.enabled").origin, Origin::Default);
        assert!(f("runs.enabled").restart_required);
        assert!(f("runs.enabled").overridable);
        assert!(!f("store.url").overridable);
        assert_eq!(f("server.roles").value, json!(["llm", "mcp", "egress"]));
    }

    /// AIGW-160: Startwerte der MCP-Upstream-Anmeldung als Override; Vertrauensanker nie.
    #[test]
    fn mcp_upstream_overrides() {
        let base = Config::default();
        let stored: BTreeMap<String, Value> = [
            (
                "mcp.upstream.max_identity_connections".to_owned(),
                json!(100),
            ),
            (
                "mcp.upstream.max_identity_connections_per_server".to_owned(),
                json!(50),
            ),
            ("mcp.upstream.identity_idle_secs".to_owned(), json!(60)),
            ("mcp.max_sessions_per_user".to_owned(), json!(7)),
            ("mcp.auth.claims_challenge".to_owned(), json!("tool-error")),
            (
                "mcp.auth.public_base_url".to_owned(),
                json!("https://gw.example.org"),
            ),
            ("mcp.auth.state_ttl_secs".to_owned(), json!(300)),
            ("mcp.auth.token_cache_entries".to_owned(), json!(500)),
            ("mcp.auth.refresh_skew_secs".to_owned(), json!(30)),
            ("mcp.auth.max_refresh_per_minute".to_owned(), json!(60)),
        ]
        .into();
        let cfg = apply_overrides(&base, &stored).unwrap();
        assert_eq!(cfg.mcp.upstream.max_identity_connections, 100);
        assert_eq!(cfg.mcp.upstream.max_identity_connections_per_server, 50);
        assert_eq!(cfg.mcp.upstream.identity_idle_secs, 60);
        assert_eq!(cfg.mcp.max_sessions_per_user, 7);
        assert_eq!(
            cfg.mcp.auth.claims_challenge,
            crate::config::ClaimsChallengeMode::ToolError
        );
        assert_eq!(
            cfg.mcp.auth.public_base_url.as_deref(),
            Some("https://gw.example.org")
        );
        assert_eq!(cfg.mcp.auth.state_ttl_secs, 300);
        assert_eq!(cfg.mcp.auth.token_cache_entries, 500);
        assert_eq!(cfg.mcp.auth.refresh_skew_secs, 30);
        assert_eq!(cfg.mcp.auth.max_refresh_per_minute, 60);
        let (fields, err) = override_fields(&base, &base, &ConfigSources::default(), &stored);
        assert!(err.is_none());
        for p in stored.keys() {
            let f = fields.iter().find(|f| &f.path == p).unwrap();
            assert!(f.pending_restart, "{p}");
            assert!(f.group.starts_with("mcp"), "{p}: {}", f.group);
        }
        let f = |p: &str| fields.iter().find(|f| f.path == p).unwrap();
        assert_eq!(f("mcp.max_sessions_per_user").group, "mcp");
        assert_eq!(f("mcp.auth.state_ttl_secs").group, "mcp.auth");
        assert_eq!(f("mcp.upstream.identity_idle_secs").group, "mcp.upstream");
        assert_eq!(f("mcp.auth.public_base_url").base, Value::Null);
        // YAML-Schnipsel lädt wieder.
        let back = Config::from_yaml(&yaml_snippet(&stored)).unwrap();
        assert_eq!(back.mcp, cfg.mcp);
        // Leerer Text bei public_base_url = nicht gesetzt.
        let empty: BTreeMap<String, Value> =
            [("mcp.auth.public_base_url".to_owned(), json!(""))].into();
        assert!(
            apply_overrides(&base, &empty)
                .unwrap()
                .mcp
                .auth
                .public_base_url
                .is_none()
        );
        let null: BTreeMap<String, Value> =
            [("mcp.auth.public_base_url".to_owned(), Value::Null)].into();
        assert!(
            apply_overrides(&base, &null)
                .unwrap()
                .mcp
                .auth
                .public_base_url
                .is_none()
        );

        // Grenzen wie beim Start (dieselben Validatoren).
        for bad in [
            ("mcp.upstream.max_identity_connections", json!(0)),
            ("mcp.upstream.max_identity_connections", json!(2_000_000)),
            (
                "mcp.upstream.max_identity_connections_per_server",
                json!(5000),
            ),
            ("mcp.upstream.identity_idle_secs", json!(5)),
            ("mcp.max_sessions_per_user", json!(0)),
            ("mcp.auth.claims_challenge", json!("redirect")),
            ("mcp.auth.public_base_url", json!("ftp://gw")),
            (
                "mcp.auth.public_base_url",
                json!("https://gw.example.org/?x=1"),
            ),
            (
                "mcp.auth.public_base_url",
                json!("https://u:p@gw.example.org"),
            ),
            ("mcp.auth.state_ttl_secs", json!(30)),
            ("mcp.auth.state_ttl_secs", json!(7200)),
            ("mcp.auth.token_cache_entries", json!(0)),
            ("mcp.auth.refresh_skew_secs", json!(3601)),
            ("mcp.auth.max_refresh_per_minute", json!(0)),
            ("mcp.auth.max_refresh_per_minute", json!(-1)),
        ] {
            let stored: BTreeMap<String, Value> = [(bad.0.to_owned(), bad.1.clone())].into();
            assert!(apply_overrides(&base, &stored).is_err(), "{bad:?}");
            let (cfg, rep) = resolve(&base, &ConfigSources::default(), &stored, 1);
            assert_eq!(cfg, base, "{bad:?}");
            assert!(rep.error.is_some(), "{bad:?}");
        }

        // Vertrauensanker (K8/E44): nie per UI, beim Start ignoriert.
        let anchors: BTreeMap<String, Value> = [
            (
                "mcp.auth.token_targets".to_owned(),
                json!([{"scope_prefix": "https://graph.microsoft.com/", "hosts": ["evil.example.org"]}]),
            ),
            (
                "mcp.auth.agent_blueprints".to_owned(),
                json!([{"client_id": "bp"}]),
            ),
            ("mcp.auth.allow_dynamic_registration".to_owned(), json!(true)),
        ]
        .into();
        for p in anchors.keys() {
            assert!(!is_overridable(p), "{p}");
        }
        assert!(apply_overrides(&base, &anchors).is_err());
        let (cfg, rep) = resolve(&base, &ConfigSources::default(), &anchors, 1);
        assert_eq!(cfg, base);
        assert_eq!(rep.ignored.len(), 3);
        assert!(
            rep.ignored
                .iter()
                .all(|i| i.reason == IgnoreReason::NotOverridable)
        );

        // YAML gewinnt auch hier.
        let yaml = "mcp:\n  auth:\n    state_ttl_secs: 900\n";
        let base = Config::from_yaml(yaml).unwrap();
        let s = ConfigSources::from_yaml_and_env(yaml, env(&[]));
        let stored: BTreeMap<String, Value> =
            [("mcp.auth.state_ttl_secs".to_owned(), json!(120))].into();
        let (cfg, rep) = resolve(&base, &s, &stored, 1);
        assert_eq!(cfg.mcp.auth.state_ttl_secs, 900);
        assert_eq!(rep.ignored[0].reason, IgnoreReason::Deployment);
    }

    /// AIGW-160: Vertrauensanker lesbar in der wirksamen Startkonfiguration (unter `mcp`).
    #[test]
    fn mcp_trust_anchors_visible() {
        let yaml = r#"
mcp:
  auth:
    allow_dynamic_registration: true
    token_targets:
      - scope_prefix: "https://graph.microsoft.com/"
        hosts: ["mcp.example.org", "*.contoso.com"]
    agent_blueprints:
      - client_id: "11111111-2222-3333-4444-555555555555"
        modes: [obo]
"#;
        let cfg = Config::from_yaml(yaml).unwrap();
        let s = ConfigSources::from_yaml_and_env(yaml, env(&[]));
        let fields = effective_fields(&cfg, &s, &StartupReport::default(), &BTreeMap::new());
        let f = |p: &str| fields.iter().find(|f| f.path == p).unwrap();
        let t = f("mcp.auth.token_targets");
        assert!(!t.redacted);
        assert_eq!(t.section, "mcp");
        assert!(!t.overridable);
        assert!(t.locked);
        assert_eq!(t.value[0]["hosts"][1], json!("*.contoso.com"));
        let b = f("mcp.auth.agent_blueprints");
        assert!(!b.redacted && !b.overridable);
        assert_eq!(
            b.value[0]["client_id"],
            json!("11111111-2222-3333-4444-555555555555")
        );
        let d = f("mcp.auth.allow_dynamic_registration");
        assert_eq!(d.value, json!(true));
        assert!(!d.overridable);
        // Ohne Angabe erscheint public_base_url als null (nicht weggelassen).
        let u = f("mcp.auth.public_base_url");
        assert_eq!(u.value, Value::Null);
        assert!(u.overridable);
        assert_eq!(f("mcp.auth.claims_challenge").value, json!("http-401"));
    }

    #[test]
    fn sanitize() {
        assert_eq!(
            sanitize_url("sqlite://aigw.db?mode=rwc"),
            "sqlite://aigw.db"
        );
        assert_eq!(sanitize_url("sqlite:aigw.db"), "sqlite:aigw.db");
        assert_eq!(sanitize_url("redis://u:p@r:1/0#x"), "redis://r:1/0");
        assert_eq!(sanitize_url("weird:u:p@host"), REDACTED);
    }

    #[test]
    fn tls_key_exchange_override_yaml_and_env() {
        use crate::tls::KeyExchange;
        // UI-Override gilt ohne YAML/Umgebung; ungültige Werte fallen auf YAML zurück.
        let base = Config::default();
        let s = ConfigSources::default();
        let stored: BTreeMap<String, Value> =
            [("tls.key_exchange".to_owned(), json!("hybrid-only"))].into();
        let (cfg, rep) = resolve(&base, &s, &stored, 1);
        assert_eq!(cfg.tls.key_exchange, KeyExchange::HybridOnly);
        assert!(rep.error.is_none());
        let bad: BTreeMap<String, Value> =
            [("tls.key_exchange".to_owned(), json!("pq-only"))].into();
        let (cfg, rep) = resolve(&base, &s, &bad, 2);
        assert_eq!(cfg.tls.key_exchange, KeyExchange::HybridPreferred);
        assert!(rep.error.is_some());
        // Umgebung hat Vorrang vor dem Override.
        let vars = env(&[("AIGW_TLS__KEY_EXCHANGE", "classic")]);
        let base = Config::from_yaml_with_env("", vars.clone()).unwrap();
        let s = ConfigSources::from_yaml_and_env("", vars);
        let (cfg, rep) = resolve(&base, &s, &stored, 3);
        assert_eq!(cfg.tls.key_exchange, KeyExchange::Classic);
        assert_eq!(rep.ignored[0].reason, IgnoreReason::Deployment);
        // YAML wird geprüft (Tippfehler fallen auf), gezeigt wird der Wert unredigiert.
        assert!(Config::from_yaml("tls:\n  key_exchange: hybrid\n").is_err());
        assert_eq!(group_of("tls.key_exchange"), "tls");
        assert_eq!(
            redact("tls.key_exchange", &json!("classic")).0,
            json!("classic")
        );
    }

    /// AIGW-149: OTLP-Metriken und Inhaltsaufzeichnung als Startup-Overrides.
    #[test]
    fn otlp_metrics_and_content_overrides() {
        use crate::config::OtlpContent;
        let base = Config::default();
        let cfg = apply_overrides(
            &base,
            &BTreeMap::from([
                ("observe.otlp.content".to_owned(), json!("masked")),
                ("observe.otlp.metrics.enabled".to_owned(), json!(true)),
                ("observe.otlp.metrics.interval_ms".to_owned(), json!(15_000)),
            ]),
        )
        .unwrap();
        assert_eq!(cfg.observe.otlp.content, OtlpContent::Masked);
        assert!(cfg.observe.otlp.metrics.enabled);
        assert_eq!(cfg.observe.otlp.metrics.interval_ms, 15_000);
        for (p, v) in [
            ("observe.otlp.content", json!("alles")),
            ("observe.otlp.metrics.interval_ms", json!(10)),
            ("observe.otlp.metrics.max_series", json!(0)),
        ] {
            let err = apply_overrides(&base, &BTreeMap::from([(p.to_owned(), v)])).unwrap_err();
            assert!(
                err.contains("observe.otlp") || err.contains("Typfehler"),
                "{err}"
            );
        }
        // Inhaltsstufe: das Strengere aus content und Payload-Modus.
        use crate::observe::PayloadMode;
        assert_eq!(
            OtlpContent::Full.cap(PayloadMode::Masked),
            OtlpContent::Masked
        );
        assert_eq!(
            OtlpContent::Masked.cap(PayloadMode::Full),
            OtlpContent::Masked
        );
        assert_eq!(
            OtlpContent::Full.cap(PayloadMode::Metadata),
            OtlpContent::Off
        );
        let mut c = base.observe.otlp.clone();
        c.logs.include_payload = true;
        assert_eq!(c.log_content(), OtlpContent::Full);
        assert_eq!(c.trace_content(), OtlpContent::Off);
        let fields = effective_fields(
            &base,
            &ConfigSources::default(),
            &StartupReport::default(),
            &BTreeMap::new(),
        );
        let f = fields
            .iter()
            .find(|f| f.path == "observe.otlp.content")
            .unwrap();
        assert_eq!(f.value, json!("off"));
        assert!(!f.redacted);
        assert!(f.overridable);
    }

    /// AIGW-177: Hinweise an die Anwendung als Startup-Overrides.
    #[test]
    fn notices_overrides() {
        use crate::config::NoticeDetail;
        let base = Config::default();
        assert!(base.observe.notices.headers);
        assert_eq!(base.observe.notices.detail, NoticeDetail::Full);
        assert!(!base.observe.notices.body);
        let cfg = apply_overrides(
            &base,
            &BTreeMap::from([
                ("observe.notices.headers".to_owned(), json!(false)),
                ("observe.notices.detail".to_owned(), json!("codes")),
                ("observe.notices.body".to_owned(), json!(true)),
            ]),
        )
        .unwrap();
        assert!(!cfg.observe.notices.headers);
        assert_eq!(cfg.observe.notices.detail, NoticeDetail::Codes);
        assert!(cfg.observe.notices.body);
        assert!(
            apply_overrides(
                &base,
                &BTreeMap::from([("observe.notices.detail".to_owned(), json!("alles"))]),
            )
            .is_err()
        );
        let fields = effective_fields(
            &base,
            &ConfigSources::default(),
            &StartupReport::default(),
            &BTreeMap::new(),
        );
        let f = fields
            .iter()
            .find(|f| f.path == "observe.notices.detail")
            .unwrap();
        assert_eq!(f.value, json!("full"));
        assert!(!f.redacted);
        assert!(f.overridable);
    }
}
