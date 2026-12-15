// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! LiteLLM-kompatible Admin-API (AIGW-183, E58).
//!
//! Clients, die bisher ein LiteLLM verwalten (z. B. ein KI-Desktop-Hub), laufen ohne Änderung
//! gegen das Gateway. Die Routen liegen wie bei LiteLLM an der Wurzel der **Datenebene**
//! (neben `/v1`) und sind nur mit `admin.litellm_api.enabled` vorhanden:
//!
//! | Route | Abbildung |
//! |---|---|
//! | `POST /key/generate`, `/key/update`, `/key/delete` | `ApiKey` anlegen, ändern, widerrufen |
//! | `POST /key/block`, `/key/unblock` | Zustand `suspended` bzw. `active` |
//! | `POST /key/regenerate`, `/key/{key}/regenerate` | neues Geheimnis in derselben Zeile (Budget und Auswertung bleiben) |
//! | `GET /key/info` | Key mit Verbrauch |
//! | `POST /user/new`, `/user/update`, `GET /user/info` | `User` mit Budget, Limits, Modellen (AIGW-183) |
//! | `POST /team/new`, `/team/update`, `/team/member_add`, `GET /team/info` | `Team` in der Organisation `admin.litellm_api.organization`, Mitgliedschaft in `User.teams` |
//! | `GET /user/daily/activity` | Tagesauswertung aus den Rollups (UTC-Tage), je Modellgruppe und Key-Hash |
//!
//! **Anmeldung** wie die Admin-API: `Authorization: Bearer <Admin-API-Key>` (bzw.
//! Bootstrap-Token). Schreiben verlangt die globale Rolle `admin` (LiteLLM `proxy_admin`),
//! Lesen eine globale Leserolle (`viewer`/`auditor`, LiteLLM `proxy_admin_viewer`). Im Modus
//! „nur YAML“ (`gitops.read_only_admin`) sind die schreibenden Routen gesperrt (`403`).
//!
//! **Abbildung der Felder:** `max_budget` + `budget_duration` (`1d`, `7d`, `1mo`; `24h`,
//! `1w`, `30d` als Näherung) → `budget` mit harter Grenze (Kalenderzeiträume in
//! `billing.timezone`, nicht ab Anlage rollierend); `soft_budget` → Warnschwelle;
//! `tpm_limit`/`rpm_limit` → Limits je Minute, `max_parallel_requests` → `concurrency`;
//! `models` → `allowedModels`; `metadata` → Metadaten (Nicht-Text-Werte als JSON-Text).
//! LiteLLM-IDs, die keine gültigen Ressourcennamen sind, werden zu einem Namen mit Hash-Suffix;
//! die Original-ID steht in den Metadaten (`litellm.id`), der Alias eines Keys in
//! `litellm.key_alias`.
//!
//! **Abweichungen** meldet der Header `x-aigw-notice` (Quelle `litellm-admin`): nicht
//! unterstützte und daher ignorierte Felder (`fields-dropped`), angenäherte Werte
//! (`params-changed`, z. B. `budget_duration=30d` → Kalendermonat, Beträge in einer anderen
//! Abrechnungswährung als USD). Nicht abbildbares lehnt die API mit einer klaren Meldung ab
//! (z. B. eigener Schlüsselwert in `/key/generate`). Fehler kommen im LiteLLM-Format
//! `{"error": {"message", "type", "param", "code"}}`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use aigw_billing::{BudgetKey, BudgetLevel, Calendar};
use aigw_core::notice::{NOTICE_HEADER, Notice, NoticeCode, header_values};
use aigw_core::resource::{
    Amount, ApiKey, ApiKeySpec, ApiKeyState, Budget, BudgetEnforcement, BudgetPeriod, Id,
    LimitMetric, LimitSpec, LimitWindow, Metadata, ObjectMeta, OrganizationSpec, Role, RoleBinding,
    Team, TeamSpec, User, UserSpec, new_id, validate_name,
};
use aigw_core::snapshot::KeyHash;
use aigw_store::analytics::{Grouping, KeyFilter, RollupDim, RollupQuery};
use aigw_store::{Expect, Store, StoreError, hash_api_key};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::auth::{AdminAuthenticator, Permission, Principal};

/// Quelle der Hinweise (`x-aigw-notice: …; source="litellm-admin"`).
pub const NOTICE_SOURCE: &str = "litellm-admin";
/// Metadaten-Schlüssel mit der LiteLLM-ID eines Nutzers bzw. Teams (falls sie kein gültiger
/// Ressourcenname ist).
pub const META_ID: &str = "litellm.id";
/// Metadaten-Schlüssel mit dem LiteLLM-Alias eines Keys.
pub const META_KEY_ALIAS: &str = "litellm.key_alias";
/// Präfix reservierter Metadaten-Schlüssel (werden nicht ausgegeben und nicht überschrieben).
const META_RESERVED: &str = "litellm.";

const DAY_MS: i64 = 86_400_000;
/// Höchstens so viele Tage je Abfrage der Tagesauswertung.
const MAX_ACTIVITY_DAYS: i64 = 3660;

/// Zustand der LiteLLM-kompatiblen Admin-API.
#[derive(Clone)]
pub struct LiteLlmState {
    /// Datenbank.
    pub store: Store,
    /// Anmeldung (dieselbe wie für die Admin-API).
    pub auth: Arc<dyn AdminAuthenticator>,
    /// Kalender der Budget-Zeiträume (`billing.timezone`).
    pub calendar: Arc<Calendar>,
    /// Organisation für neue Keys und Teams (`admin.litellm_api.organization`).
    pub organization: String,
    /// Abrechnungswährung (`billing.currency`); LiteLLM rechnet in USD.
    pub currency: String,
    /// Modus „nur YAML“ (`gitops.read_only_admin`): schreibende Routen gesperrt.
    pub read_only: bool,
}

impl fmt::Debug for LiteLlmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiteLlmState")
            .field("organization", &self.organization)
            .field("currency", &self.currency)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// Router mit allen Routen (an der Wurzel, für die Datenebene).
pub fn router(state: LiteLlmState) -> Router {
    Router::new()
        .route("/key/generate", post(key_generate))
        .route("/key/update", post(key_update))
        .route("/key/delete", post(key_delete))
        .route("/key/block", post(key_block))
        .route("/key/unblock", post(key_unblock))
        .route("/key/regenerate", post(key_regenerate_body))
        .route("/key/{key}/regenerate", post(key_regenerate_path))
        .route("/key/info", get(key_info))
        .route("/user/new", post(user_new))
        .route("/user/update", post(user_update))
        .route("/user/info", get(user_info))
        .route("/user/daily/activity", get(daily_activity))
        .route("/team/new", post(team_new))
        .route("/team/update", post(team_update))
        .route("/team/info", get(team_info))
        .route("/team/member_add", post(team_member_add))
        .with_state(state)
}

// ---------------------------------------------------------------------------------------------
// Antworten, Fehler, Hinweise
// ---------------------------------------------------------------------------------------------

/// Fehler im LiteLLM-Format.
#[derive(Debug)]
pub struct LlmError {
    status: StatusCode,
    message: String,
}

impl LlmError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
}

impl From<StoreError> for LlmError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound { kind, name } => {
                Self::not_found(format!("{kind} {name:?} not found (nicht gefunden)"))
            }
            StoreError::InvalidReference { kind, name } => {
                Self::bad(format!("{kind} {name:?} not found (unbekannter Verweis)"))
            }
            StoreError::Invalid(m) => Self::bad(m),
            StoreError::Conflict(m) => Self::new(StatusCode::CONFLICT, m),
            StoreError::PreconditionFailed { kind, name } => Self::new(
                StatusCode::CONFLICT,
                format!("{kind} {name:?} wurde zwischenzeitlich geändert"),
            ),
            other => {
                tracing::error!(error = %other, "LiteLLM-Admin-API: Fehler der Persistenzschicht");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "Interner Fehler")
            }
        }
    }
}

impl IntoResponse for LlmError {
    fn into_response(self) -> Response {
        let typ = match self.status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => "auth_error",
            StatusCode::NOT_FOUND => "not_found_error",
            s if s.is_server_error() => "internal_server_error",
            _ => "bad_request_error",
        };
        let body = json!({
            "error": {
                "message": self.message,
                "type": typ,
                "param": Value::Null,
                "code": self.status.as_u16().to_string(),
            }
        });
        (self.status, axum::Json(body)).into_response()
    }
}

type Res<T> = Result<T, LlmError>;

/// Gesammelte Abweichungen einer Anfrage.
#[derive(Debug, Default)]
struct Notes {
    dropped: BTreeSet<String>,
    changed: BTreeSet<String>,
}

impl Notes {
    fn dropped(&mut self, field: impl Into<String>) {
        self.dropped.insert(field.into());
    }

    fn changed(&mut self, what: impl Into<String>) {
        self.changed.insert(what.into());
    }

    /// Felder außerhalb von `known` als ignoriert vermerken (`null`/`false`/leer zählt nicht).
    fn unknown_fields(&mut self, body: &Map<String, Value>, known: &[&str]) {
        for (k, v) in body {
            let empty = match v {
                Value::Null | Value::Bool(false) => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.is_empty(),
                _ => false,
            };
            if !known.contains(&k.as_str()) && !empty {
                self.dropped(k.clone());
            }
        }
    }
}

/// Erfolgreiche Antwort (JSON) mit Hinweisen im Header `x-aigw-notice`.
struct Reply {
    body: Value,
    notes: Notes,
    currency: Option<String>,
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let mut notices = Vec::new();
        if !self.notes.dropped.is_empty() {
            notices.push(
                Notice::new(NoticeCode::FieldsDropped)
                    .with_source(NOTICE_SOURCE)
                    .with_count(self.notes.dropped.len())
                    .with_items(self.notes.dropped),
            );
        }
        let mut changed = self.notes.changed;
        if let Some(c) = self.currency {
            changed.insert(format!("currency={c}"));
        }
        if !changed.is_empty() {
            notices.push(
                Notice::new(NoticeCode::ParamsChanged)
                    .with_source(NOTICE_SOURCE)
                    .with_count(changed.len())
                    .with_items(changed),
            );
        }
        let mut res = (StatusCode::OK, axum::Json(self.body)).into_response();
        for v in header_values(&notices, true) {
            if let Ok(v) = HeaderValue::from_str(&v) {
                res.headers_mut().append(NOTICE_HEADER, v);
            }
        }
        res
    }
}

impl LiteLlmState {
    fn reply(&self, body: Value, notes: Notes) -> Reply {
        Reply {
            body,
            notes,
            currency: (!self.currency.eq_ignore_ascii_case("USD")).then(|| self.currency.clone()),
        }
    }

    /// Anmeldung und Rolle: schreiben = globaler `admin`, lesen = globale Leserolle.
    async fn principal(&self, headers: &HeaderMap, write: bool) -> Res<Principal> {
        let Some(p) = self.auth.authenticate(headers).await else {
            return Err(LlmError::new(
                StatusCode::UNAUTHORIZED,
                "Authentication Error: Admin-API-Key fehlt oder ist ungültig \
                 (Authorization: Bearer <Admin-API-Key>)",
            ));
        };
        let perm = if write {
            Permission::Write
        } else {
            Permission::Read
        };
        if p.require(perm).is_err() {
            return Err(LlmError::new(
                StatusCode::FORBIDDEN,
                if write {
                    "user not allowed to access this route: schreiben verlangt die globale \
                     Rolle admin"
                } else {
                    "user not allowed to access this route: lesen verlangt eine globale \
                     Leserolle (admin, viewer, auditor)"
                },
            ));
        }
        if write && self.read_only {
            return Err(LlmError::new(
                StatusCode::FORBIDDEN,
                "Modus „nur YAML“ (gitops.read_only_admin): Änderungen nur über GitOps",
            ));
        }
        Ok(p)
    }

    /// Organisation für neue Keys und Teams; wird bei Bedarf angelegt.
    async fn ensure_org(&self, actor: &str) -> Res<String> {
        match self.store.get::<OrganizationSpec>(&self.organization).await {
            Ok(o) => return Ok(o.metadata.name),
            Err(StoreError::NotFound { .. }) => {}
            Err(e) => return Err(e.into()),
        }
        let spec = OrganizationSpec {
            display_name: Some("LiteLLM-kompatible Admin-API".into()),
            ..OrganizationSpec::default()
        };
        match self
            .store
            .create(actor, ObjectMeta::named(self.organization.clone()), spec)
            .await
        {
            Ok(o) => Ok(o.metadata.name),
            // Gleichzeitig angelegt.
            Err(StoreError::Conflict(_)) => Ok(self.organization.clone()),
            Err(e) => Err(e.into()),
        }
    }

    async fn find_user(&self, id: &str) -> Res<Option<User>> {
        match self.store.get::<UserSpec>(&resource_name(id)).await {
            Ok(u) => Ok(Some(u)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn find_team(&self, id: &str) -> Res<Option<Team>> {
        match self.store.get::<TeamSpec>(&resource_name(id)).await {
            Ok(t) => Ok(Some(t)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Nutzer zur LiteLLM-ID; fehlt er, wird er ohne Budget angelegt (wie LiteLLM).
    async fn ensure_user(&self, actor: &str, id: &str) -> Res<User> {
        if let Some(u) = self.find_user(id).await? {
            return Ok(u);
        }
        let name = resource_name(id);
        let mut spec = UserSpec::default();
        if name != id {
            spec.metadata.insert(META_ID.into(), id.to_owned());
        }
        match self
            .store
            .create(actor, ObjectMeta::named(name), spec)
            .await
        {
            Ok(u) => Ok(u),
            Err(StoreError::Conflict(_)) => self
                .find_user(id)
                .await?
                .ok_or_else(|| LlmError::bad(format!("user {id:?} konnte nicht angelegt werden"))),
            Err(e) => Err(e.into()),
        }
    }

    /// E-Mail-Adresse gehört schon einem anderen Nutzer (LiteLLM: `409`).
    async fn check_email(&self, email: &str, own_name: &str) -> Res<()> {
        let users = self.store.list::<UserSpec>().await?;
        if users.iter().any(|u| {
            u.metadata.name != own_name
                && u.spec
                    .email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(email))
        }) {
            return Err(LlmError::new(
                StatusCode::CONFLICT,
                format!("User with email {email} already exists"),
            ));
        }
        Ok(())
    }

    fn now_ms() -> i64 {
        i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .unwrap_or(i64::MAX)
    }

    /// Verbrauch: mit Budget der Stand im laufenden Zeitraum (wie LiteLLM, dessen `spend` mit
    /// `budget_duration` zurückgesetzt wird), sonst die Summe aller Kosten aus den Rollups.
    async fn spend(
        &self,
        level: BudgetLevel,
        id: Id,
        budget: Option<&Budget>,
        lifetime: KeyFilter,
    ) -> Res<(Amount, Option<i64>)> {
        let now = Self::now_ms();
        if let Some(b) = budget {
            let r = self.calendar.period(b.period, now);
            let used = self
                .store
                .budget_usage(&[BudgetKey {
                    level,
                    target: id,
                    period: b.period,
                    period_start_ms: r.start_ms,
                }])
                .await?;
            return Ok((
                Amount::from_nanos(used.first().copied().unwrap_or(0)),
                r.end_ms,
            ));
        }
        if lifetime.is_empty_set() {
            return Ok((Amount::ZERO, None));
        }
        let q = RollupQuery {
            from_ms: 0,
            to_ms: (now / 60_000 + 1) * 60_000,
            step_ms: None,
            grouping: Grouping::None,
            filter: lifetime,
            columns: vec!["cost"],
        };
        let total: i64 = self
            .store
            .query_rollups(&q)
            .await?
            .iter()
            .map(|b| b.counts.cost)
            .sum();
        Ok((Amount::from_nanos(total), None))
    }

    /// Startwert des Verbrauchs eines neuen Keys (`spend` in `/key/generate`): Budgetstand im
    /// laufenden Zeitraum vorbelegen.
    async fn seed_spend(&self, key: Id, budget: &Budget, spend: Amount) -> Res<()> {
        let now = Self::now_ms();
        let r = self.calendar.period(budget.period, now);
        self.store
            .sync_budget_usage(
                &[(
                    BudgetKey {
                        level: BudgetLevel::ApiKey,
                        target: key,
                        period: budget.period,
                        period_start_ms: r.start_ms,
                    },
                    spend.nanos(),
                )],
                &[],
                now,
            )
            .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Abbildung der Felder
// ---------------------------------------------------------------------------------------------

/// Ressourcenname zu einer LiteLLM-ID: unverändert, wenn gültig; sonst bereinigt mit
/// Hash-Suffix (eindeutig, stabil).
pub fn resource_name(id: &str) -> String {
    if validate_name(id).is_ok() {
        return id.to_owned();
    }
    let mut s: String = id
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    s = trimmed.chars().take(100).collect();
    if s.is_empty() {
        s.push('x');
    }
    let h = hash_api_key(id).to_hex();
    format!("{s}-{}", &h[..12])
}

/// LiteLLM-ID eines Nutzers bzw. Teams (Metadaten `litellm.id`, sonst der Name).
fn ext_id(name: &str, meta: &Metadata) -> String {
    meta.get(META_ID)
        .cloned()
        .unwrap_or_else(|| name.to_owned())
}

fn usd(a: Amount) -> f64 {
    a.nanos() as f64 / 1e9
}

fn opt_str<'a>(body: &'a Map<String, Value>, field: &str) -> Res<Option<&'a str>> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(LlmError::bad(format!("{field}: Text erwartet"))),
    }
}

fn opt_amount(body: &Map<String, Value>, field: &str) -> Res<Option<Amount>> {
    let v = match body.get(field) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(_) => None,
    };
    match v {
        Some(v) if v.is_finite() && (0.0..9.0e9).contains(&v) => {
            Ok(Some(Amount::from_nanos((v * 1e9).round() as i64)))
        }
        _ => Err(LlmError::bad(format!(
            "{field}: Betrag ≥ 0 erwartet (Zahl in der Abrechnungswährung)"
        ))),
    }
}

fn opt_u64(body: &Map<String, Value>, field: &str) -> Res<Option<u64>> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0)
                    .map(|f| f as u64)
            })
            .map(Some)
            .ok_or_else(|| LlmError::bad(format!("{field}: ganze Zahl ≥ 0 erwartet"))),
        Some(_) => Err(LlmError::bad(format!("{field}: ganze Zahl ≥ 0 erwartet"))),
    }
}

/// `budget_duration` → Budgetzeitraum (Kalenderzeiträume in `billing.timezone`).
fn budget_period(s: &str, notes: &mut Notes) -> Res<BudgetPeriod> {
    Ok(match s.trim() {
        "1d" => BudgetPeriod::Day,
        "24h" => {
            notes.changed("budget_duration=24h→Kalendertag");
            BudgetPeriod::Day
        }
        "7d" => BudgetPeriod::Week,
        "1w" => {
            notes.changed("budget_duration=1w→Kalenderwoche");
            BudgetPeriod::Week
        }
        "1mo" => BudgetPeriod::Month,
        "30d" => {
            notes.changed("budget_duration=30d→Kalendermonat");
            BudgetPeriod::Month
        }
        other => {
            return Err(LlmError::bad(format!(
                "budget_duration {other:?} wird nicht unterstützt: erlaubt sind 1d, 7d und 1mo \
                 (Kalendertag, -woche, -monat in billing.timezone; 24h, 1w, 30d als Näherung) \
                 oder null (ohne Zurücksetzen)"
            )));
        }
    })
}

fn duration_of(p: BudgetPeriod) -> Option<&'static str> {
    match p {
        BudgetPeriod::Day => Some("1d"),
        BudgetPeriod::Week => Some("7d"),
        BudgetPeriod::Month => Some("1mo"),
        BudgetPeriod::Total => None,
    }
}

/// Dauer wie `30s`, `15m`, `12h`, `30d`, `2w`, `1mo`, `1y` in Sekunden.
fn parse_duration_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (n, unit) = s.split_at(split);
    let n: i64 = n.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        "mo" => 30 * 86_400,
        "y" => 365 * 86_400,
        _ => return None,
    };
    n.checked_mul(mult).filter(|v| *v > 0)
}

/// Budget nach LiteLLM-Feldern ändern; fehlende Felder lassen den Stand unverändert.
fn merge_budget(
    cur: Option<&Budget>,
    body: &Map<String, Value>,
    notes: &mut Notes,
) -> Res<Option<Budget>> {
    let has = |k: &str| body.contains_key(k);
    if !has("max_budget") && !has("budget_duration") && !has("soft_budget") {
        return Ok(cur.cloned());
    }
    let period = if has("budget_duration") {
        match opt_str(body, "budget_duration")? {
            Some(s) => budget_period(s, notes)?,
            None => BudgetPeriod::Total,
        }
    } else {
        cur.map_or(BudgetPeriod::Total, |b| b.period)
    };
    let hard = cur.filter(|b| b.hard_limit);
    let max = if has("max_budget") {
        opt_amount(body, "max_budget")?
    } else {
        hard.map(|b| b.amount)
    };
    let soft = if has("soft_budget") {
        Some(opt_amount(body, "soft_budget")?)
    } else {
        None
    };
    Ok(match max {
        Some(m) => {
            let amount = if m.nanos() <= 0 {
                // LiteLLM: max_budget 0 sperrt; hier kleinster Betrag mit harter Grenze.
                notes.changed("max_budget=0→gesperrt");
                Amount::from_nanos(1)
            } else {
                m
            };
            let warn_at_percent = match soft {
                Some(Some(s)) => vec![percent_of(s, amount)],
                Some(None) => Vec::new(),
                None => hard.map(|b| b.warn_at_percent.clone()).unwrap_or_default(),
            };
            Some(Budget {
                amount,
                period,
                warn_at_percent,
                hard_limit: true,
                enforcement: hard.map_or(BudgetEnforcement::default(), |b| b.enforcement),
            })
        }
        None => {
            let soft_amount = match soft {
                Some(s) => s,
                None => cur.filter(|b| !b.hard_limit).map(|b| b.amount),
            };
            soft_amount.filter(|a| a.nanos() > 0).map(|amount| Budget {
                amount,
                period,
                warn_at_percent: vec![100],
                hard_limit: false,
                enforcement: BudgetEnforcement::default(),
            })
        }
    })
}

fn percent_of(part: Amount, whole: Amount) -> u8 {
    if whole.nanos() <= 0 {
        return 100;
    }
    let p = (i128::from(part.nanos()) * 100 + i128::from(whole.nanos()) / 2)
        / i128::from(whole.nanos());
    u8::try_from(p.clamp(1, 100)).unwrap_or(100)
}

/// `max_budget`, `soft_budget`, `budget_duration` für die Ausgabe.
fn budget_fields(b: Option<&Budget>) -> (Value, Value, Value) {
    let Some(b) = b else {
        return (Value::Null, Value::Null, Value::Null);
    };
    let duration = duration_of(b.period).map_or(Value::Null, |d| json!(d));
    if b.hard_limit {
        let max = if b.amount.nanos() <= 1 {
            0.0
        } else {
            usd(b.amount)
        };
        let soft = b.warn_at_percent.first().map_or(Value::Null, |p| {
            let nanos = i128::from(b.amount.nanos()) * i128::from(*p) / 100;
            json!(usd(Amount::from_nanos(
                i64::try_from(nanos).unwrap_or(i64::MAX)
            )))
        });
        (json!(max), soft, duration)
    } else {
        (Value::Null, json!(usd(b.amount)), duration)
    }
}

/// LiteLLM-Limits auf Limits je Minute bzw. Gleichzeitigkeit abbilden; nur gesendete Felder
/// ändern etwas, übrige Limits (z. B. aus der Admin-UI) bleiben.
fn merge_limits(cur: &[LimitSpec], body: &Map<String, Value>) -> Res<Vec<LimitSpec>> {
    let mut out = cur.to_vec();
    for (field, metric) in [
        ("tpm_limit", LimitMetric::Tokens),
        ("rpm_limit", LimitMetric::Requests),
        ("max_parallel_requests", LimitMetric::Concurrency),
    ] {
        if !body.contains_key(field) {
            continue;
        }
        let value = opt_u64(body, field)?;
        out.retain(|l| !is_litellm_limit(l, metric));
        if let Some(limit) = value {
            out.push(LimitSpec {
                metric,
                limit,
                window: LimitWindow::Minute,
                model_group: None,
            });
        }
    }
    Ok(out)
}

fn is_litellm_limit(l: &LimitSpec, metric: LimitMetric) -> bool {
    l.metric == metric
        && l.model_group.is_none()
        && (metric == LimitMetric::Concurrency || l.window == LimitWindow::Minute)
}

fn limit_value(limits: &[LimitSpec], metric: LimitMetric) -> Value {
    limits
        .iter()
        .find(|l| is_litellm_limit(l, metric))
        .map_or(Value::Null, |l| json!(l.limit))
}

/// `models` → `allowedModels` (leer bzw. `all-proxy-models`/`all-team-models` = alle).
fn models_from(body: &Map<String, Value>, cur: &[String]) -> Res<Vec<String>> {
    match body.get("models") {
        None => Ok(cur.to_vec()),
        Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for v in a {
                let Some(s) = v.as_str() else {
                    return Err(LlmError::bad("models: Liste von Modellnamen erwartet"));
                };
                if matches!(s, "all-proxy-models" | "all-team-models" | "*") {
                    return Ok(Vec::new());
                }
                if !out.iter().any(|m| m == s) {
                    out.push(s.to_owned());
                }
            }
            Ok(out)
        }
        Some(_) => Err(LlmError::bad("models: Liste von Modellnamen erwartet")),
    }
}

/// `metadata` ersetzt die freien Metadaten; reservierte Schlüssel (`litellm.*`) bleiben.
fn metadata_from(body: &Map<String, Value>, cur: &Metadata, notes: &mut Notes) -> Res<Metadata> {
    let reserved: Metadata = cur
        .iter()
        .filter(|(k, _)| k.starts_with(META_RESERVED))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut out = match body.get("metadata") {
        None => return Ok(cur.clone()),
        Some(Value::Null) => Metadata::new(),
        Some(Value::Object(o)) => {
            let mut m = Metadata::new();
            for (k, v) in o {
                if k.starts_with(META_RESERVED) {
                    continue;
                }
                let s = match v {
                    Value::String(s) => s.clone(),
                    other => {
                        notes.changed(format!("metadata.{k}→Text"));
                        other.to_string()
                    }
                };
                m.insert(k.clone(), s);
            }
            m
        }
        Some(_) => return Err(LlmError::bad("metadata: Objekt erwartet")),
    };
    out.extend(reserved);
    Ok(out)
}

fn public_metadata(m: &Metadata) -> Value {
    Value::Object(
        m.iter()
            .filter(|(k, _)| !k.starts_with(META_RESERVED))
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    )
}

fn rfc3339(t: OffsetDateTime) -> Value {
    t.format(&Rfc3339).map_or(Value::Null, Value::String)
}

fn rfc3339_ms(ms: i64) -> Value {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_or(Value::Null, rfc3339)
}

fn opt_time(t: Option<OffsetDateTime>) -> Value {
    t.map_or(Value::Null, rfc3339)
}

/// Anfragekörper als JSON-Objekt (leer = `{}`).
fn parse_body(bytes: &Bytes) -> Res<Map<String, Value>> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(o)) => Ok(o),
        Ok(_) => Err(LlmError::bad("JSON-Objekt erwartet")),
        Err(e) => Err(LlmError::bad(format!("ungültiges JSON: {e}"))),
    }
}

/// Rolle laut LiteLLM aus den Rollenzuweisungen.
fn user_role(roles: &[RoleBinding]) -> &'static str {
    let global = |r: Role| {
        roles
            .iter()
            .any(|b| b.role == r && b.organization.is_none() && b.team.is_none())
    };
    if global(Role::Admin) {
        "proxy_admin"
    } else if global(Role::Viewer) || global(Role::Auditor) {
        "proxy_admin_viewer"
    } else {
        "internal_user"
    }
}

/// `user_role` → globale Rollenzuweisungen (andere Zuweisungen bleiben).
fn apply_role(roles: &mut Vec<RoleBinding>, role: &str, notes: &mut Notes) -> Res<()> {
    let global = |r: Role| RoleBinding {
        role: r,
        organization: None,
        team: None,
    };
    let target = match role {
        "proxy_admin" => Some(Role::Admin),
        "proxy_admin_viewer" => Some(Role::Viewer),
        "internal_user" | "internal_user_viewer" => None,
        "team" | "customer" => {
            notes.changed(format!("user_role={role}→internal_user"));
            None
        }
        other => {
            return Err(LlmError::bad(format!(
                "user_role {other:?} unbekannt: proxy_admin, proxy_admin_viewer, internal_user, \
                 internal_user_viewer"
            )));
        }
    };
    roles.retain(|b| {
        !(matches!(b.role, Role::Admin | Role::Viewer)
            && b.organization.is_none()
            && b.team.is_none())
    });
    if let Some(r) = target {
        roles.push(global(r));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

const KEY_FIELDS: &[&str] = &[
    "key",
    "key_alias",
    "user_id",
    "team_id",
    "duration",
    "models",
    "spend",
    "max_budget",
    "budget_duration",
    "soft_budget",
    "tpm_limit",
    "rpm_limit",
    "max_parallel_requests",
    "metadata",
    "blocked",
    "send_invite_email",
];

/// Ein Key aus `key`: Klartext (`sk-…`), SHA-256 (hex) oder Ressourcenname. Widerrufene
/// Keys gelten als nicht vorhanden.
async fn find_key(st: &LiteLlmState, key: &str) -> Res<Option<(ApiKey, KeyHash)>> {
    let key = key.trim();
    let hash = if key.starts_with("sk-") {
        Some(hash_api_key(key))
    } else if key.len() == 64 {
        KeyHash::from_hex(&key.to_ascii_lowercase())
    } else {
        None
    };
    let found = match hash {
        Some(h) => st.store.find_api_key_by_hash(&h).await?.map(|k| (k, h)),
        None if validate_name(key).is_ok() => st
            .store
            .list_api_keys_with_hash()
            .await?
            .into_iter()
            .find(|(k, _)| k.metadata.name == key),
        None => None,
    };
    Ok(found.filter(|(k, _)| k.status.state != ApiKeyState::Revoked))
}

async fn require_key(st: &LiteLlmState, body: &Map<String, Value>) -> Res<(ApiKey, KeyHash)> {
    let Some(key) = opt_str(body, "key")? else {
        return Err(LlmError::bad("key: Pflichtfeld"));
    };
    find_key(st, key)
        .await?
        .ok_or_else(|| LlmError::not_found("Key not found (Schlüssel unbekannt oder gelöscht)"))
}

/// Ressourcenname eines neuen Keys (Alias als lesbarer Teil, eindeutiges Suffix).
fn new_key_name(alias: Option<&str>) -> String {
    let suffix: String = new_id()
        .simple()
        .to_string()
        .chars()
        .rev()
        .take(10)
        .collect();
    match alias {
        Some(a) if !a.trim().is_empty() => {
            let base = resource_name(a);
            let base: String = base.chars().take(100).collect();
            format!("{}-{suffix}", base.trim_end_matches(['-', '.', '_']))
        }
        _ => format!("litellm-key-{suffix}"),
    }
}

async fn alias_taken(st: &LiteLlmState, alias: &str, except: Option<Id>) -> Res<bool> {
    Ok(st.store.list_api_keys().await?.iter().any(|k| {
        k.status.state != ApiKeyState::Revoked
            && Some(k.id) != except
            && k.spec.metadata.get(META_KEY_ALIAS).map(String::as_str) == Some(alias)
    }))
}

/// Team zur LiteLLM-ID (`null`/fehlend = ohne Team).
async fn team_for(st: &LiteLlmState, id: Option<&str>) -> Res<Option<Team>> {
    let Some(id) = id else {
        return Ok(None);
    };
    st.find_team(id)
        .await?
        .map(Some)
        .ok_or_else(|| LlmError::bad(format!("team_id {id:?}: Team not found")))
}

async fn team_ext(st: &LiteLlmState, name: Option<&str>) -> Res<Value> {
    let Some(name) = name else {
        return Ok(Value::Null);
    };
    Ok(match st.store.get::<TeamSpec>(name).await {
        Ok(t) => json!(ext_id(&t.metadata.name, &t.spec.metadata)),
        Err(StoreError::NotFound { .. }) => json!(name),
        Err(e) => return Err(e.into()),
    })
}

async fn user_ext(st: &LiteLlmState, name: Option<&str>) -> Res<Value> {
    let Some(name) = name else {
        return Ok(Value::Null);
    };
    Ok(match st.store.get::<UserSpec>(name).await {
        Ok(u) => json!(ext_id(&u.metadata.name, &u.spec.metadata)),
        Err(StoreError::NotFound { .. }) => json!(name),
        Err(e) => return Err(e.into()),
    })
}

fn key_display(k: &ApiKey) -> String {
    format!("sk-aigw-{}-…", k.status.prefix)
}

/// Key im LiteLLM-Format (ohne Klartext).
async fn key_object(st: &LiteLlmState, k: &ApiKey, hash: &KeyHash) -> Res<Map<String, Value>> {
    let (max, soft, duration) = budget_fields(k.spec.budget.as_ref());
    let (spend, reset) = st
        .spend(
            BudgetLevel::ApiKey,
            k.id,
            k.spec.budget.as_ref(),
            KeyFilter {
                api_keys: Some(vec![k.id.to_string()]),
                ..KeyFilter::default()
            },
        )
        .await?;
    let mut o = Map::new();
    o.insert("token".into(), json!(hash.to_hex()));
    o.insert("key_name".into(), json!(key_display(k)));
    o.insert(
        "key_alias".into(),
        k.spec
            .metadata
            .get(META_KEY_ALIAS)
            .map_or(Value::Null, |a| json!(a)),
    );
    o.insert("spend".into(), json!(usd(spend)));
    o.insert("max_budget".into(), max);
    o.insert("soft_budget".into(), soft);
    o.insert("budget_duration".into(), duration);
    o.insert(
        "budget_reset_at".into(),
        reset.map_or(Value::Null, rfc3339_ms),
    );
    o.insert(
        "blocked".into(),
        json!(k.status.state == ApiKeyState::Suspended),
    );
    o.insert("expires".into(), opt_time(k.spec.expires_at));
    o.insert(
        "user_id".into(),
        user_ext(st, k.spec.user.as_deref()).await?,
    );
    o.insert(
        "team_id".into(),
        team_ext(st, k.spec.team.as_deref()).await?,
    );
    o.insert("organization_id".into(), json!(k.spec.organization));
    o.insert("models".into(), json!(k.spec.allowed_models));
    o.insert(
        "tpm_limit".into(),
        limit_value(&k.spec.limits, LimitMetric::Tokens),
    );
    o.insert(
        "rpm_limit".into(),
        limit_value(&k.spec.limits, LimitMetric::Requests),
    );
    o.insert(
        "max_parallel_requests".into(),
        limit_value(&k.spec.limits, LimitMetric::Concurrency),
    );
    o.insert("metadata".into(), public_metadata(&k.spec.metadata));
    o.insert("created_at".into(), opt_time(k.metadata.created_at));
    o.insert("updated_at".into(), opt_time(k.metadata.updated_at));
    Ok(o)
}

async fn key_generate(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    if opt_str(&body, "key")?.is_some() {
        return Err(LlmError::bad(
            "key: eigene Schlüsselwerte werden nicht unterstützt – das Gateway erzeugt den \
             Schlüssel (Feld weglassen)",
        ));
    }
    notes.unknown_fields(&body, KEY_FIELDS);
    if body.get("send_invite_email") == Some(&Value::Bool(true)) {
        notes.dropped("send_invite_email");
    }
    let org = st.ensure_org(p.actor()).await?;
    let alias = opt_str(&body, "key_alias")?.map(str::to_owned);
    if let Some(a) = &alias
        && alias_taken(&st, a, None).await?
    {
        return Err(LlmError::bad(format!(
            "Key with alias {a:?} already exists (Alias bereits vergeben)"
        )));
    }
    let user = match opt_str(&body, "user_id")? {
        Some(id) => Some(st.ensure_user(p.actor(), id).await?),
        None => None,
    };
    let team = team_for(&st, opt_str(&body, "team_id")?).await?;
    let expires_at = match opt_str(&body, "duration")? {
        Some(d) => Some(expiry(d)?),
        None => None,
    };
    let mut metadata = metadata_from(&body, &Metadata::new(), &mut notes)?;
    if let Some(a) = &alias {
        metadata.insert(META_KEY_ALIAS.into(), a.clone());
    }
    let budget = merge_budget(None, &body, &mut notes)?;
    let spec = ApiKeySpec {
        organization: team.as_ref().map_or(org, |t| t.spec.organization.clone()),
        team: team.as_ref().map(|t| t.metadata.name.clone()),
        user: user.as_ref().map(|u| u.metadata.name.clone()),
        expires_at,
        allowed_models: models_from(&body, &[])?,
        limits: merge_limits(&[], &body)?,
        budget,
        metadata,
        ..ApiKeySpec::default()
    };
    let created = st
        .store
        .create_api_key(
            p.actor(),
            ObjectMeta::named(new_key_name(alias.as_deref())),
            spec,
        )
        .await?;
    let mut key = created.key;
    if let Some(spend) = opt_amount(&body, "spend")?
        && spend.nanos() > 0
    {
        match &key.spec.budget {
            Some(b) => st.seed_spend(key.id, b, spend).await?,
            None => notes.dropped("spend"),
        }
    }
    if body.get("blocked") == Some(&Value::Bool(true)) {
        key = st
            .store
            .set_api_key_state(
                p.actor(),
                &key.metadata.name,
                ApiKeyState::Suspended,
                Expect::Any,
            )
            .await?;
    }
    let hash = hash_api_key(&created.secret);
    let mut o = key_object(&st, &key, &hash).await?;
    o.insert("key".into(), json!(created.secret));
    o.insert("token_id".into(), json!(hash.to_hex()));
    Ok(st.reply(Value::Object(o), notes))
}

fn expiry(d: &str) -> Res<OffsetDateTime> {
    let secs = parse_duration_secs(d).ok_or_else(|| {
        LlmError::bad(format!(
            "duration {d:?}: erwartet z. B. 30s, 30m, 30h, 30d, 1mo (oder null)"
        ))
    })?;
    OffsetDateTime::now_utc()
        .checked_add(time::Duration::seconds(secs))
        .ok_or_else(|| LlmError::bad(format!("duration {d:?}: zu groß")))
}

async fn key_update(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, KEY_FIELDS);
    let (key, hash) = require_key(&st, &body).await?;
    let mut spec = key.spec.clone();
    if let Some(v) = body.get("key_alias") {
        let alias = v.as_str().map(str::to_owned);
        match alias {
            Some(a) => {
                if alias_taken(&st, &a, Some(key.id)).await? {
                    return Err(LlmError::bad(format!(
                        "Key with alias {a:?} already exists (Alias bereits vergeben)"
                    )));
                }
                spec.metadata.insert(META_KEY_ALIAS.into(), a);
            }
            None => {
                spec.metadata.remove(META_KEY_ALIAS);
            }
        }
    }
    spec.metadata = metadata_from(&body, &spec.metadata, &mut notes)?;
    if body.contains_key("user_id") {
        spec.user = match opt_str(&body, "user_id")? {
            Some(id) => Some(st.ensure_user(p.actor(), id).await?.metadata.name),
            None => None,
        };
    }
    if body.contains_key("team_id") {
        let team = team_for(&st, opt_str(&body, "team_id")?).await?;
        match team {
            Some(t) => {
                spec.organization = t.spec.organization.clone();
                spec.team = Some(t.metadata.name);
            }
            None => {
                spec.team = None;
                if key.spec.team.is_some() {
                    spec.organization = st.ensure_org(p.actor()).await?;
                }
            }
        }
    }
    if body.contains_key("duration") {
        spec.expires_at = match opt_str(&body, "duration")? {
            Some(d) => Some(expiry(d)?),
            None => None,
        };
    }
    spec.allowed_models = models_from(&body, &spec.allowed_models)?;
    spec.limits = merge_limits(&spec.limits, &body)?;
    spec.budget = merge_budget(spec.budget.as_ref(), &body, &mut notes)?;
    let mut updated = if spec == key.spec {
        key.clone()
    } else {
        st.store
            .update_api_key(p.actor(), key.metadata.clone(), spec)
            .await?
    };
    if let Some(Value::Bool(b)) = body.get("blocked") {
        let want = if *b {
            ApiKeyState::Suspended
        } else {
            ApiKeyState::Active
        };
        updated = st
            .store
            .set_api_key_state(p.actor(), &updated.metadata.name, want, Expect::Any)
            .await?;
    }
    if opt_amount(&body, "spend")?.is_some() {
        notes.dropped("spend");
    }
    let mut o = key_object(&st, &updated, &hash).await?;
    o.insert("key".into(), json!(hash.to_hex()));
    Ok(st.reply(Value::Object(o), notes))
}

async fn key_delete(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, &["keys", "key_aliases"]);
    let mut wanted: Vec<String> = Vec::new();
    for field in ["keys", "key_aliases"] {
        match body.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::Array(a)) => {
                for v in a {
                    let Some(s) = v.as_str() else {
                        return Err(LlmError::bad(format!("{field}: Liste von Texten erwartet")));
                    };
                    wanted.push(s.to_owned());
                }
            }
            Some(_) => return Err(LlmError::bad(format!("{field}: Liste erwartet"))),
        }
    }
    let aliases: Vec<String> = match body.get("key_aliases") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    let all = st.store.list_api_keys().await?;
    let mut deleted = Vec::new();
    let mut unknown = 0usize;
    for w in &wanted {
        let key = if aliases.contains(w) {
            all.iter()
                .find(|k| {
                    k.status.state != ApiKeyState::Revoked
                        && k.spec.metadata.get(META_KEY_ALIAS) == Some(w)
                })
                .cloned()
        } else {
            find_key(&st, w).await?.map(|(k, _)| k)
        };
        match key {
            Some(k) => {
                // Widerrufen statt löschen: Auswertung und Hash bleiben zuordenbar.
                st.store.revoke_api_key(p.actor(), &k.metadata.name).await?;
                deleted.push(w.clone());
            }
            None => unknown += 1,
        }
    }
    if unknown > 0 {
        notes.changed(format!("keys: {unknown} unbekannt (übersprungen)"));
    }
    Ok(st.reply(json!({ "deleted_keys": deleted }), notes))
}

async fn set_blocked(
    st: &LiteLlmState,
    headers: &HeaderMap,
    bytes: &Bytes,
    block: bool,
) -> Res<Reply> {
    let p = st.principal(headers, true).await?;
    let body = parse_body(bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, &["key"]);
    let (key, hash) = require_key(st, &body).await?;
    let state = if block {
        ApiKeyState::Suspended
    } else {
        ApiKeyState::Active
    };
    let k = st
        .store
        .set_api_key_state(p.actor(), &key.metadata.name, state, Expect::Any)
        .await?;
    let o = key_object(st, &k, &hash).await?;
    Ok(st.reply(Value::Object(o), notes))
}

async fn key_block(State(st): State<LiteLlmState>, headers: HeaderMap, bytes: Bytes) -> Res<Reply> {
    set_blocked(&st, &headers, &bytes, true).await
}

async fn key_unblock(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    set_blocked(&st, &headers, &bytes, false).await
}

async fn regenerate(
    st: &LiteLlmState,
    headers: &HeaderMap,
    key: &str,
    body: &Map<String, Value>,
) -> Res<Reply> {
    let p = st.principal(headers, true).await?;
    let mut notes = Notes::default();
    notes.unknown_fields(body, &["key"]);
    let (k, _) = find_key(st, key)
        .await?
        .ok_or_else(|| LlmError::not_found("Key not found (Schlüssel unbekannt oder gelöscht)"))?;
    let created = st
        .store
        .regenerate_api_key(p.actor(), &k.metadata.name)
        .await?;
    let hash = hash_api_key(&created.secret);
    let mut o = key_object(st, &created.key, &hash).await?;
    o.insert("key".into(), json!(created.secret));
    o.insert("token_id".into(), json!(hash.to_hex()));
    Ok(st.reply(Value::Object(o), notes))
}

async fn key_regenerate_body(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let body = parse_body(&bytes)?;
    let Some(key) = opt_str(&body, "key")?.map(str::to_owned) else {
        return Err(LlmError::bad("key: Pflichtfeld"));
    };
    regenerate(&st, &headers, &key, &body).await
}

async fn key_regenerate_path(
    State(st): State<LiteLlmState>,
    Path(key): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let mut body = parse_body(&bytes)?;
    body.remove("key");
    regenerate(&st, &headers, &key, &body).await
}

async fn key_info(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Reply> {
    st.principal(&headers, false).await?;
    let Some(key) = q.get("key").filter(|k| !k.trim().is_empty()) else {
        // Eigener Schlüssel: Admin-API-Keys sind keine virtuellen Keys (wie der Master-Key
        // von LiteLLM).
        return Err(LlmError::not_found(
            "Key not found: der Admin-API-Key ist kein virtueller Key (key angeben)",
        ));
    };
    let (k, hash) = find_key(&st, key)
        .await?
        .ok_or_else(|| LlmError::not_found("Key not found (Schlüssel unbekannt oder gelöscht)"))?;
    let o = key_object(&st, &k, &hash).await?;
    Ok(st.reply(json!({ "key": key, "info": o }), Notes::default()))
}

// ---------------------------------------------------------------------------------------------
// Nutzer
// ---------------------------------------------------------------------------------------------

const USER_FIELDS: &[&str] = &[
    "user_id",
    "user_email",
    "user_alias",
    "user_role",
    "teams",
    "models",
    "max_budget",
    "budget_duration",
    "soft_budget",
    "tpm_limit",
    "rpm_limit",
    "max_parallel_requests",
    "metadata",
    "auto_create_key",
    "send_invite_email",
    "key_alias",
    "duration",
];

/// Änderungen an einem Nutzer nach LiteLLM-Feldern (ohne `user_id`).
async fn apply_user_fields(
    st: &LiteLlmState,
    name: &str,
    spec: &mut UserSpec,
    body: &Map<String, Value>,
    notes: &mut Notes,
) -> Res<()> {
    if body.contains_key("user_email") {
        spec.email = opt_str(body, "user_email")?.map(str::to_owned);
        if let Some(e) = &spec.email {
            st.check_email(e, name).await?;
        }
    }
    if body.contains_key("user_alias") {
        spec.display_name = opt_str(body, "user_alias")?.map(str::to_owned);
    }
    if let Some(role) = opt_str(body, "user_role")? {
        apply_role(&mut spec.roles, role, notes)?;
    }
    if let Some(v) = body.get("teams") {
        let ids = match v {
            Value::Null => Vec::new(),
            Value::Array(a) => a
                .iter()
                .map(|t| {
                    t.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| LlmError::bad("teams: Liste von Team-IDs erwartet"))
                })
                .collect::<Res<Vec<_>>>()?,
            _ => return Err(LlmError::bad("teams: Liste von Team-IDs erwartet")),
        };
        let mut names = Vec::new();
        for id in ids {
            let t = team_for(st, Some(&id)).await?;
            if let Some(t) = t
                && !names.contains(&t.metadata.name)
            {
                names.push(t.metadata.name);
            }
        }
        spec.teams = names;
    }
    spec.allowed_models = models_from(body, &spec.allowed_models)?;
    spec.limits = merge_limits(&spec.limits, body)?;
    spec.budget = merge_budget(spec.budget.as_ref(), body, notes)?;
    spec.metadata = metadata_from(body, &spec.metadata, notes)?;
    Ok(())
}

async fn user_object(st: &LiteLlmState, u: &User) -> Res<Map<String, Value>> {
    let keys: Vec<ApiKey> = st
        .store
        .list_api_keys()
        .await?
        .into_iter()
        .filter(|k| k.spec.user.as_deref() == Some(u.metadata.name.as_str()))
        .collect();
    let (spend, reset) = st
        .spend(
            BudgetLevel::User,
            u.id,
            u.spec.budget.as_ref(),
            KeyFilter {
                api_keys: Some(keys.iter().map(|k| k.id.to_string()).collect()),
                ..KeyFilter::default()
            },
        )
        .await?;
    let (max, soft, duration) = budget_fields(u.spec.budget.as_ref());
    let mut teams = Vec::new();
    for t in &u.spec.teams {
        teams.push(team_ext(st, Some(t)).await?);
    }
    let mut o = Map::new();
    o.insert(
        "user_id".into(),
        json!(ext_id(&u.metadata.name, &u.spec.metadata)),
    );
    o.insert("user_email".into(), json!(u.spec.email));
    o.insert("user_alias".into(), json!(u.spec.display_name));
    o.insert("user_role".into(), json!(user_role(&u.spec.roles)));
    o.insert("spend".into(), json!(usd(spend)));
    o.insert("max_budget".into(), max);
    o.insert("soft_budget".into(), soft);
    o.insert("budget_duration".into(), duration);
    o.insert(
        "budget_reset_at".into(),
        reset.map_or(Value::Null, rfc3339_ms),
    );
    o.insert("models".into(), json!(u.spec.allowed_models));
    o.insert("teams".into(), Value::Array(teams));
    o.insert(
        "tpm_limit".into(),
        limit_value(&u.spec.limits, LimitMetric::Tokens),
    );
    o.insert(
        "rpm_limit".into(),
        limit_value(&u.spec.limits, LimitMetric::Requests),
    );
    o.insert(
        "max_parallel_requests".into(),
        limit_value(&u.spec.limits, LimitMetric::Concurrency),
    );
    o.insert("metadata".into(), public_metadata(&u.spec.metadata));
    o.insert("created_at".into(), opt_time(u.metadata.created_at));
    o.insert("updated_at".into(), opt_time(u.metadata.updated_at));
    Ok(o)
}

async fn user_new(State(st): State<LiteLlmState>, headers: HeaderMap, bytes: Bytes) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, USER_FIELDS);
    if body.get("send_invite_email") == Some(&Value::Bool(true)) {
        notes.dropped("send_invite_email");
    }
    let id = match opt_str(&body, "user_id")? {
        Some(id) if !id.trim().is_empty() => id.to_owned(),
        _ => new_id().to_string(),
    };
    if st.find_user(&id).await?.is_some() {
        return Err(LlmError::new(
            StatusCode::CONFLICT,
            format!("User with id {id:?} already exists (Nutzer vorhanden, /user/update nutzen)"),
        ));
    }
    let name = resource_name(&id);
    let mut spec = UserSpec::default();
    if name != id {
        spec.metadata.insert(META_ID.into(), id.clone());
    }
    apply_user_fields(&st, &name, &mut spec, &body, &mut notes).await?;
    let user = st
        .store
        .create(p.actor(), ObjectMeta::named(name.clone()), spec)
        .await?;
    let mut o = user_object(&st, &user).await?;
    // LiteLLM legt standardmäßig gleich einen Key an (`auto_create_key`, Standard true).
    if body.get("auto_create_key") != Some(&Value::Bool(false)) {
        let org = st.ensure_org(p.actor()).await?;
        let alias = opt_str(&body, "key_alias")?.map(str::to_owned);
        let mut metadata = Metadata::new();
        if let Some(a) = &alias {
            metadata.insert(META_KEY_ALIAS.into(), a.clone());
        }
        let expires_at = match opt_str(&body, "duration")? {
            Some(d) => Some(expiry(d)?),
            None => None,
        };
        let created = st
            .store
            .create_api_key(
                p.actor(),
                ObjectMeta::named(new_key_name(alias.as_deref().or(Some(name.as_str())))),
                ApiKeySpec {
                    organization: org,
                    user: Some(name),
                    expires_at,
                    allowed_models: user.spec.allowed_models.clone(),
                    metadata,
                    ..ApiKeySpec::default()
                },
            )
            .await?;
        o.insert("key".into(), json!(created.secret));
        o.insert(
            "token".into(),
            json!(hash_api_key(&created.secret).to_hex()),
        );
        o.insert("expires".into(), opt_time(created.key.spec.expires_at));
    }
    Ok(st.reply(Value::Object(o), notes))
}

async fn user_update(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, USER_FIELDS);
    for f in [
        "auto_create_key",
        "send_invite_email",
        "key_alias",
        "duration",
    ] {
        if body.get(f).is_some_and(|v| !v.is_null()) {
            notes.dropped(f);
        }
    }
    let user = match opt_str(&body, "user_id")? {
        Some(id) => st.find_user(id).await?,
        None => match opt_str(&body, "user_email")? {
            Some(email) => st.store.list::<UserSpec>().await?.into_iter().find(|u| {
                u.spec
                    .email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(email))
            }),
            None => return Err(LlmError::bad("user_id oder user_email: Pflichtfeld")),
        },
    }
    .ok_or_else(|| LlmError::not_found("User not found (Nutzer unbekannt)"))?;
    let mut spec = user.spec.clone();
    let mut fields = body.clone();
    if !body.contains_key("user_id") {
        // Über die E-Mail gefunden: sie ändert sich nicht.
        fields.remove("user_email");
    }
    apply_user_fields(&st, &user.metadata.name, &mut spec, &fields, &mut notes).await?;
    let updated = if spec == user.spec {
        user
    } else {
        st.store
            .update(p.actor(), user.metadata.clone(), spec)
            .await?
    };
    let o = user_object(&st, &updated).await?;
    Ok(st.reply(Value::Object(o), notes))
}

async fn user_info(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Reply> {
    st.principal(&headers, false).await?;
    let Some(id) = q.get("user_id").filter(|s| !s.trim().is_empty()) else {
        return Err(LlmError::bad(
            "user_id: Pflichtfeld (der Admin-API-Key gehört zu keinem Nutzer)",
        ));
    };
    let user = st
        .find_user(id)
        .await?
        .ok_or_else(|| LlmError::not_found("User not found (Nutzer unbekannt)"))?;
    let info = user_object(&st, &user).await?;
    let mut keys = Vec::new();
    for (k, hash) in st.store.list_api_keys_with_hash().await? {
        if k.spec.user.as_deref() == Some(user.metadata.name.as_str())
            && k.status.state != ApiKeyState::Revoked
        {
            keys.push(json!({
                "token": hash.to_hex(),
                "key_name": key_display(&k),
                "key_alias": k.spec.metadata.get(META_KEY_ALIAS),
                "team_id": team_ext(&st, k.spec.team.as_deref()).await?,
                "blocked": k.status.state == ApiKeyState::Suspended,
                "expires": opt_time(k.spec.expires_at),
            }));
        }
    }
    let mut teams = Vec::new();
    for t in &user.spec.teams {
        if let Ok(team) = st.store.get::<TeamSpec>(t).await {
            teams.push(json!({
                "team_id": ext_id(&team.metadata.name, &team.spec.metadata),
                "team_alias": team.spec.display_name,
            }));
        }
    }
    Ok(st.reply(
        json!({ "user_id": id, "user_info": info, "keys": keys, "teams": teams }),
        Notes::default(),
    ))
}

// ---------------------------------------------------------------------------------------------
// Teams
// ---------------------------------------------------------------------------------------------

const TEAM_FIELDS: &[&str] = &[
    "team_id",
    "team_alias",
    "models",
    "max_budget",
    "budget_duration",
    "soft_budget",
    "tpm_limit",
    "rpm_limit",
    "max_parallel_requests",
    "metadata",
    "members_with_roles",
];

fn apply_team_fields(spec: &mut TeamSpec, body: &Map<String, Value>, notes: &mut Notes) -> Res<()> {
    if body.contains_key("team_alias") {
        spec.display_name = opt_str(body, "team_alias")?.map(str::to_owned);
    }
    spec.allowed_models = models_from(body, &spec.allowed_models)?;
    spec.limits = merge_limits(&spec.limits, body)?;
    spec.budget = merge_budget(spec.budget.as_ref(), body, notes)?;
    spec.metadata = metadata_from(body, &spec.metadata, notes)?;
    Ok(())
}

/// Mitglied aufnehmen: Team in `User.teams`, Rolle `admin` zusätzlich als `team-admin`.
/// `Ok(false)`, wenn der Nutzer schon Mitglied ist.
async fn add_member(st: &LiteLlmState, actor: &str, team: &Team, member: &Value) -> Res<bool> {
    let Some(m) = member.as_object() else {
        return Err(LlmError::bad("member: Objekt {user_id, role} erwartet"));
    };
    let user = match opt_str(m, "user_id")? {
        Some(id) => st.ensure_user(actor, id).await?,
        None => match opt_str(m, "user_email")? {
            Some(email) => st
                .store
                .list::<UserSpec>()
                .await?
                .into_iter()
                .find(|u| {
                    u.spec
                        .email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(email))
                })
                .ok_or_else(|| {
                    LlmError::bad(format!("member: Nutzer mit E-Mail {email} unbekannt"))
                })?,
            None => return Err(LlmError::bad("member.user_id: Pflichtfeld")),
        },
    };
    let role = opt_str(m, "role")?.unwrap_or("user");
    if !matches!(role, "user" | "admin") {
        return Err(LlmError::bad(format!(
            "member.role {role:?}: erwartet user oder admin"
        )));
    }
    let team_name = team.metadata.name.clone();
    if user.spec.teams.contains(&team_name) {
        return Ok(false);
    }
    let mut spec = user.spec.clone();
    spec.teams.push(team_name.clone());
    if role == "admin" {
        spec.roles.push(RoleBinding {
            role: Role::TeamAdmin,
            organization: Some(team.spec.organization.clone()),
            team: Some(team_name),
        });
    }
    st.store.update(actor, user.metadata.clone(), spec).await?;
    Ok(true)
}

async fn team_object(st: &LiteLlmState, t: &Team) -> Res<Map<String, Value>> {
    let (spend, reset) = st
        .spend(
            BudgetLevel::Team,
            t.id,
            t.spec.budget.as_ref(),
            KeyFilter {
                teams: Some(vec![t.id.to_string()]),
                ..KeyFilter::default()
            },
        )
        .await?;
    let (max, soft, duration) = budget_fields(t.spec.budget.as_ref());
    let mut members = Vec::new();
    for u in st.store.list::<UserSpec>().await? {
        if u.spec.teams.contains(&t.metadata.name) {
            let admin = u.spec.roles.iter().any(|b| {
                b.role == Role::TeamAdmin && b.team.as_deref() == Some(t.metadata.name.as_str())
            });
            let role = if admin { "admin" } else { "user" };
            members.push(json!({
                "user_id": ext_id(&u.metadata.name, &u.spec.metadata),
                "user_email": u.spec.email,
                "role": role,
            }));
        }
    }
    let mut o = Map::new();
    o.insert(
        "team_id".into(),
        json!(ext_id(&t.metadata.name, &t.spec.metadata)),
    );
    o.insert("team_alias".into(), json!(t.spec.display_name));
    o.insert("organization_id".into(), json!(t.spec.organization));
    o.insert("spend".into(), json!(usd(spend)));
    o.insert("max_budget".into(), max);
    o.insert("soft_budget".into(), soft);
    o.insert("budget_duration".into(), duration);
    o.insert(
        "budget_reset_at".into(),
        reset.map_or(Value::Null, rfc3339_ms),
    );
    o.insert("models".into(), json!(t.spec.allowed_models));
    o.insert(
        "tpm_limit".into(),
        limit_value(&t.spec.limits, LimitMetric::Tokens),
    );
    o.insert(
        "rpm_limit".into(),
        limit_value(&t.spec.limits, LimitMetric::Requests),
    );
    o.insert(
        "max_parallel_requests".into(),
        limit_value(&t.spec.limits, LimitMetric::Concurrency),
    );
    o.insert("metadata".into(), public_metadata(&t.spec.metadata));
    o.insert("members_with_roles".into(), Value::Array(members));
    o.insert("blocked".into(), json!(false));
    o.insert("created_at".into(), opt_time(t.metadata.created_at));
    o.insert("updated_at".into(), opt_time(t.metadata.updated_at));
    Ok(o)
}

async fn team_new(State(st): State<LiteLlmState>, headers: HeaderMap, bytes: Bytes) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, TEAM_FIELDS);
    let id = match opt_str(&body, "team_id")? {
        Some(id) if !id.trim().is_empty() => id.to_owned(),
        _ => new_id().to_string(),
    };
    if st.find_team(&id).await?.is_some() {
        return Err(LlmError::bad(format!(
            "Team id = {id} already exists. Please use a different team id (/team/update)"
        )));
    }
    let org = st.ensure_org(p.actor()).await?;
    let name = resource_name(&id);
    let mut spec = TeamSpec {
        organization: org,
        ..TeamSpec::default()
    };
    if name != id {
        spec.metadata.insert(META_ID.into(), id.clone());
    }
    apply_team_fields(&mut spec, &body, &mut notes)?;
    let team = st
        .store
        .create(p.actor(), ObjectMeta::named(name), spec)
        .await?;
    if let Some(Value::Array(members)) = body.get("members_with_roles") {
        for m in members {
            add_member(&st, p.actor(), &team, m).await?;
        }
    }
    let o = team_object(&st, &team).await?;
    Ok(st.reply(Value::Object(o), notes))
}

async fn team_update(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, TEAM_FIELDS);
    let Some(id) = opt_str(&body, "team_id")? else {
        return Err(LlmError::bad("team_id: Pflichtfeld"));
    };
    let team = st
        .find_team(id)
        .await?
        .ok_or_else(|| LlmError::not_found(format!("Team not found, passed team_id={id}")))?;
    let mut spec = team.spec.clone();
    apply_team_fields(&mut spec, &body, &mut notes)?;
    let updated = if spec == team.spec {
        team
    } else {
        st.store
            .update(p.actor(), team.metadata.clone(), spec)
            .await?
    };
    if let Some(Value::Array(members)) = body.get("members_with_roles") {
        for m in members {
            add_member(&st, p.actor(), &updated, m).await?;
        }
    }
    let o = team_object(&st, &updated).await?;
    Ok(st.reply(Value::Object(o), notes))
}

async fn team_info(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Reply> {
    st.principal(&headers, false).await?;
    let Some(id) = q.get("team_id").filter(|s| !s.trim().is_empty()) else {
        return Err(LlmError::bad("team_id: Pflichtfeld"));
    };
    let team = st
        .find_team(id)
        .await?
        .ok_or_else(|| LlmError::not_found(format!("Team not found, passed team_id={id}")))?;
    let info = team_object(&st, &team).await?;
    let mut keys = Vec::new();
    for (k, hash) in st.store.list_api_keys_with_hash().await? {
        if k.spec.team.as_deref() == Some(team.metadata.name.as_str())
            && k.status.state != ApiKeyState::Revoked
        {
            keys.push(json!({
                "token": hash.to_hex(),
                "key_name": key_display(&k),
                "key_alias": k.spec.metadata.get(META_KEY_ALIAS),
                "user_id": user_ext(&st, k.spec.user.as_deref()).await?,
                "blocked": k.status.state == ApiKeyState::Suspended,
            }));
        }
    }
    Ok(st.reply(
        json!({ "team_id": id, "team_info": info, "keys": keys }),
        Notes::default(),
    ))
}

async fn team_member_add(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Res<Reply> {
    let p = st.principal(&headers, true).await?;
    let body = parse_body(&bytes)?;
    let mut notes = Notes::default();
    notes.unknown_fields(&body, &["team_id", "member"]);
    let Some(id) = opt_str(&body, "team_id")? else {
        return Err(LlmError::bad("team_id: Pflichtfeld"));
    };
    let team = st
        .find_team(id)
        .await?
        .ok_or_else(|| LlmError::not_found(format!("Team not found, passed team_id={id}")))?;
    let members: Vec<Value> = match body.get("member") {
        Some(Value::Array(a)) => a.clone(),
        Some(v @ Value::Object(_)) => vec![v.clone()],
        _ => {
            return Err(LlmError::bad(
                "member: Pflichtfeld ({user_id, role} oder Liste)",
            ));
        }
    };
    let mut added = Vec::new();
    for m in &members {
        if add_member(&st, p.actor(), &team, m).await? {
            added.push(m.clone());
        } else {
            let who = m.get("user_id").and_then(Value::as_str).unwrap_or("?");
            return Err(LlmError::bad(format!(
                "User {who} already in team (bereits Mitglied)"
            )));
        }
    }
    let mut o = team_object(&st, &team).await?;
    o.insert("updated_users".into(), Value::Array(added));
    Ok(st.reply(Value::Object(o), notes))
}

// ---------------------------------------------------------------------------------------------
// Tagesauswertung
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
struct Metrics {
    cost: i64,
    prompt: i64,
    completion: i64,
    requests: i64,
    errors: i64,
    cache_read: i64,
    cache_write: i64,
}

impl Metrics {
    fn from_counts(c: &aigw_store::observe::RollupCounts) -> Self {
        Self {
            cost: c.cost,
            prompt: c.input_tokens,
            completion: c.output_tokens,
            requests: c.requests,
            errors: c.errors,
            cache_read: c.cached_tokens,
            cache_write: c.cache_write_tokens,
        }
    }

    fn add(&mut self, o: &Self) {
        self.cost += o.cost;
        self.prompt += o.prompt;
        self.completion += o.completion;
        self.requests += o.requests;
        self.errors += o.errors;
        self.cache_read += o.cache_read;
        self.cache_write += o.cache_write;
    }

    fn json(&self) -> Value {
        json!({
            "spend": usd(Amount::from_nanos(self.cost)),
            "prompt_tokens": self.prompt,
            "completion_tokens": self.completion,
            "total_tokens": self.prompt + self.completion,
            "api_requests": self.requests,
            "successful_requests": (self.requests - self.errors).max(0),
            "failed_requests": self.errors,
            "cache_read_input_tokens": self.cache_read,
            "cache_creation_input_tokens": self.cache_write,
        })
    }
}

#[derive(Debug, Default)]
struct Day {
    total: Metrics,
    models: BTreeMap<String, (Metrics, BTreeMap<String, Metrics>)>,
    keys: BTreeMap<String, Metrics>,
}

fn parse_date(field: &str, s: Option<&String>) -> Res<time::Date> {
    let s = s
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LlmError::bad(format!("{field}: Pflichtfeld (YYYY-MM-DD)")))?;
    let mut it = s.splitn(3, '-');
    let parts = (it.next(), it.next(), it.next());
    let bad = || LlmError::bad(format!("{field} {s:?}: Datum YYYY-MM-DD erwartet"));
    let (Some(y), Some(m), Some(d)) = parts else {
        return Err(bad());
    };
    let y: i32 = y.parse().map_err(|_| bad())?;
    let m: u8 = m.parse().map_err(|_| bad())?;
    let d: u8 = d.parse().map_err(|_| bad())?;
    let month = time::Month::try_from(m).map_err(|_| bad())?;
    time::Date::from_calendar_date(y, month, d).map_err(|_| bad())
}

fn date_ms(d: time::Date) -> i64 {
    d.midnight().assume_utc().unix_timestamp() * 1000
}

fn day_label(ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ms / 1000).map_or_else(
        |_| String::new(),
        |t| {
            let d = t.date();
            format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
        },
    )
}

const ACTIVITY_COLUMNS: &[&str] = &[
    "requests",
    "errors",
    "input_tokens",
    "output_tokens",
    "cached_tokens",
    "cache_write_tokens",
    "cost",
];

async fn daily_activity(
    State(st): State<LiteLlmState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Reply> {
    st.principal(&headers, false).await?;
    let mut notes = Notes::default();
    for k in q.keys() {
        if !matches!(
            k.as_str(),
            "start_date" | "end_date" | "user_id" | "model" | "api_key" | "page" | "page_size"
        ) {
            notes.dropped(k.clone());
        }
    }
    let start = parse_date("start_date", q.get("start_date"))?;
    let end = parse_date("end_date", q.get("end_date"))?;
    if end < start {
        return Err(LlmError::bad("end_date liegt vor start_date"));
    }
    if (end - start).whole_days() + 1 > MAX_ACTIVITY_DAYS {
        return Err(LlmError::bad(format!(
            "Zeitraum zu lang: höchstens {MAX_ACTIVITY_DAYS} Tage"
        )));
    }
    let page: usize = q
        .get("page")
        .map_or(Ok(1), |p| p.parse())
        .map_err(|_| LlmError::bad("page: Zahl ≥ 1 erwartet"))?;
    let page_size: usize = q
        .get("page_size")
        .map_or(Ok(50), |p| p.parse())
        .map_err(|_| LlmError::bad("page_size: Zahl 1–1000 erwartet"))?;
    if page == 0 || !(1..=1000).contains(&page_size) {
        return Err(LlmError::bad("page ≥ 1, page_size 1–1000"));
    }

    // Keys samt Hash, Alias und Team (für die Aufschlüsselung).
    let keys = st.store.list_api_keys_with_hash().await?;
    let teams: HashMap<String, String> = st
        .store
        .list::<TeamSpec>()
        .await?
        .into_iter()
        .map(|t| {
            let ext = ext_id(&t.metadata.name, &t.spec.metadata);
            (t.metadata.name, ext)
        })
        .collect();
    let by_id: HashMap<String, (&ApiKey, String)> = keys
        .iter()
        .map(|(k, h)| (k.id.to_string(), (k, h.to_hex())))
        .collect();

    let mut filter = KeyFilter::default();
    if let Some(uid) = q.get("user_id").filter(|s| !s.trim().is_empty()) {
        let name = resource_name(uid);
        filter.api_keys = Some(
            keys.iter()
                .filter(|(k, _)| k.spec.user.as_deref() == Some(name.as_str()))
                .map(|(k, _)| k.id.to_string())
                .collect(),
        );
    }
    if let Some(ak) = q.get("api_key").filter(|s| !s.trim().is_empty()) {
        let hash = if ak.starts_with("sk-") {
            Some(hash_api_key(ak))
        } else {
            KeyHash::from_hex(&ak.to_ascii_lowercase())
        };
        let ids: Vec<String> = keys
            .iter()
            .filter(|(_, h)| Some(*h) == hash)
            .map(|(k, _)| k.id.to_string())
            .collect();
        filter.api_keys = Some(match filter.api_keys.take() {
            Some(prev) => prev.into_iter().filter(|i| ids.contains(i)).collect(),
            None => ids,
        });
    }
    if let Some(m) = q.get("model").filter(|s| !s.trim().is_empty()) {
        filter.model_groups = Some(vec![m.clone()]);
    }

    let from_ms = date_ms(start);
    let to_ms = date_ms(end) + DAY_MS;
    let base = RollupQuery {
        from_ms,
        to_ms,
        step_ms: Some(DAY_MS),
        grouping: Grouping::Raw(RollupDim::ModelGroup),
        filter: filter.clone(),
        columns: ACTIVITY_COLUMNS.to_vec(),
    };
    let mut days: BTreeMap<i64, Day> = BTreeMap::new();
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for b in st.store.query_rollups(&base).await? {
        let m = Metrics::from_counts(&b.counts);
        if m.requests == 0 && m.cost == 0 {
            continue;
        }
        let day = days.entry(b.bucket_ms).or_default();
        day.total.add(&m);
        let label = if b.group.is_empty() {
            "unknown".to_owned()
        } else {
            b.group.clone()
        };
        day.models.entry(label).or_default().0.add(&m);
        groups.insert(b.group);
    }
    for g in groups {
        let mut fq = base.clone();
        fq.grouping = Grouping::Raw(RollupDim::ApiKey);
        fq.filter.model_groups = Some(vec![g.clone()]);
        let label = if g.is_empty() {
            "unknown".to_owned()
        } else {
            g
        };
        for b in st.store.query_rollups(&fq).await? {
            let Some((_, hash)) = by_id.get(&b.group) else {
                continue;
            };
            let m = Metrics::from_counts(&b.counts);
            let day = days.entry(b.bucket_ms).or_default();
            day.keys.entry(hash.clone()).or_default().add(&m);
            day.models
                .entry(label.clone())
                .or_default()
                .1
                .entry(hash.clone())
                .or_default()
                .add(&m);
        }
    }

    let key_meta = |hash: &str| -> Value {
        keys.iter()
            .find(|(_, h)| h.to_hex() == hash)
            .map_or(Value::Null, |(k, _)| {
                json!({
                    "key_alias": k.spec.metadata.get(META_KEY_ALIAS),
                    "team_id": k.spec.team.as_ref().map(|t| teams.get(t).cloned().unwrap_or_else(|| t.clone())),
                })
            })
    };
    let mut totals = Metrics::default();
    for d in days.values() {
        totals.add(&d.total);
    }
    let total_days = days.len();
    let total_pages = total_days.div_ceil(page_size).max(1);
    let results: Vec<Value> = days
        .iter()
        .skip((page - 1).saturating_mul(page_size))
        .take(page_size)
        .map(|(ms, d)| {
            let models: Map<String, Value> = d
                .models
                .iter()
                .map(|(name, (m, keys))| {
                    let breakdown: Map<String, Value> = keys
                        .iter()
                        .map(|(h, km)| {
                            (
                                h.clone(),
                                json!({ "metrics": km.json(), "metadata": key_meta(h) }),
                            )
                        })
                        .collect();
                    (
                        name.clone(),
                        json!({ "metrics": m.json(), "metadata": {}, "api_key_breakdown": breakdown }),
                    )
                })
                .collect();
            let api_keys: Map<String, Value> = d
                .keys
                .iter()
                .map(|(h, m)| {
                    (
                        h.clone(),
                        json!({ "metrics": m.json(), "metadata": key_meta(h) }),
                    )
                })
                .collect();
            json!({
                "date": day_label(*ms),
                "metrics": d.total.json(),
                "breakdown": {
                    "models": models.clone(),
                    "model_groups": models,
                    "api_keys": api_keys,
                    "providers": {},
                    "mcp_servers": {},
                },
            })
        })
        .collect();
    let body = json!({
        "results": results,
        "metadata": {
            "total_spend": usd(Amount::from_nanos(totals.cost)),
            "total_prompt_tokens": totals.prompt,
            "total_completion_tokens": totals.completion,
            "total_tokens": totals.prompt + totals.completion,
            "total_api_requests": totals.requests,
            "total_successful_requests": (totals.requests - totals.errors).max(0),
            "total_failed_requests": totals.errors,
            "page": page,
            "total_pages": total_pages,
            "has_more": page < total_pages,
        },
    });
    Ok(st.reply(body, notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_valid_and_stable() {
        assert_eq!(resource_name("alice"), "alice");
        let n = resource_name("Hub:User-1");
        assert!(validate_name(&n).is_ok(), "{n}");
        assert_eq!(n, resource_name("Hub:User-1"));
        assert_ne!(n, resource_name("hub-user-1"));
        assert!(validate_name(&resource_name("::")).is_ok());
        assert!(validate_name(&resource_name(&"Ä".repeat(300))).is_ok());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("30s"), Some(30));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("1mo"), Some(30 * 86_400));
        assert_eq!(parse_duration_secs("x"), None);
        assert_eq!(parse_duration_secs("10q"), None);
        let mut n = Notes::default();
        assert_eq!(budget_period("1mo", &mut n).unwrap(), BudgetPeriod::Month);
        assert!(n.changed.is_empty());
        assert_eq!(budget_period("30d", &mut n).unwrap(), BudgetPeriod::Month);
        assert_eq!(n.changed.len(), 1);
        assert!(budget_period("3h", &mut n).is_err());
    }

    #[test]
    fn budgets_map_both_ways() {
        let mut n = Notes::default();
        let body = |v: Value| v.as_object().cloned().unwrap();
        let b = merge_budget(
            None,
            &body(json!({"max_budget": 10.5, "budget_duration": "1d", "soft_budget": 8.4})),
            &mut n,
        )
        .unwrap()
        .unwrap();
        assert_eq!(b.amount, Amount::from_nanos(10_500_000_000));
        assert_eq!(b.period, BudgetPeriod::Day);
        assert!(b.hard_limit);
        assert_eq!(b.warn_at_percent, vec![80]);
        let (max, soft, dur) = budget_fields(Some(&b));
        assert_eq!(max, json!(10.5));
        assert_eq!(soft, json!(8.4));
        assert_eq!(dur, json!("1d"));
        // Nur die Dauer ändern: Betrag und Warnschwelle bleiben.
        let b2 = merge_budget(Some(&b), &body(json!({"budget_duration": "7d"})), &mut n)
            .unwrap()
            .unwrap();
        assert_eq!(b2.amount, b.amount);
        assert_eq!(b2.period, BudgetPeriod::Week);
        assert_eq!(b2.warn_at_percent, vec![80]);
        // null entfernt das Budget.
        assert!(
            merge_budget(
                Some(&b),
                &body(json!({"max_budget": null, "budget_duration": null})),
                &mut n
            )
            .unwrap()
            .is_none()
        );
        // 0 sperrt.
        let z = merge_budget(None, &body(json!({"max_budget": 0})), &mut n)
            .unwrap()
            .unwrap();
        assert_eq!(z.amount, Amount::from_nanos(1));
        assert_eq!(budget_fields(Some(&z)).0, json!(0.0));
    }

    #[test]
    fn limits_replace_only_litellm_entries() {
        let other = LimitSpec {
            metric: LimitMetric::Tokens,
            limit: 5,
            window: LimitWindow::Day,
            model_group: None,
        };
        let body = json!({"tpm_limit": 1000, "rpm_limit": null, "max_parallel_requests": 2});
        let out = merge_limits(std::slice::from_ref(&other), body.as_object().unwrap()).unwrap();
        assert!(out.contains(&other));
        assert_eq!(limit_value(&out, LimitMetric::Tokens), json!(1000));
        assert_eq!(limit_value(&out, LimitMetric::Requests), Value::Null);
        assert_eq!(limit_value(&out, LimitMetric::Concurrency), json!(2));
    }

    #[test]
    fn roles_map() {
        let mut roles = Vec::new();
        let mut n = Notes::default();
        apply_role(&mut roles, "proxy_admin", &mut n).unwrap();
        assert_eq!(user_role(&roles), "proxy_admin");
        apply_role(&mut roles, "internal_user", &mut n).unwrap();
        assert_eq!(user_role(&roles), "internal_user");
        assert!(roles.is_empty());
        assert!(apply_role(&mut roles, "god", &mut n).is_err());
    }
}
