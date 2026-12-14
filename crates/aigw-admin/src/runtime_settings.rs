// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Laufzeit-Einstellungen als Ressourcen (AIGW-144, `docs/konzept/19-lauf-kontrolle.md` §15).
//!
//! - `/admin/api/v1/gateway-settings` – `GatewaySettings` (genau ein Objekt `default`; nur
//!   globaler `admin` schreibt). `GET …/gateway-settings:effective` zeigt je Feld YAML-Wert,
//!   gesetzten Wert, wirksamen Wert und Herkunft.
//! - `/admin/api/v1/egress-policies` – `EgressPolicy` je Ebene; Rechte wie Tool-Richtlinien
//!   (`global` nur globaler `admin`, `organization` auch `org-admin`, `team` auch `team-admin`).
//! - `/admin/api/v1/webhooks` – `Webhook` (nur globaler `admin`); `GET …/webhooks:config`
//!   listet die Empfänger aus `events.webhooks` (nur lesbar, ohne Geheimnisse),
//!   `POST …/webhooks/{name}/test` sendet ein Ereignis `webhook.test`.
//!
//! Audit, ETag/If-Match, GitOps und Modus „nur YAML“ laufen über die generischen Abläufe.

// `#[utoipa::path(params(…))]` erzeugt für IntoParams-Typen qualifizierte Pfade.
#![allow(unused_qualifications)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use aigw_core::resource::{Id, Object, ObjectMeta, ScopeLevel};
use aigw_core::runtime_settings::{
    EgressPolicySpec, GATEWAY_SETTINGS_NAME, GatewaySettingsSpec, KNOWN_EVENTS, RuntimeBase,
    SettingField, WebhookSpec,
};
use aigw_store::ListFilter;
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::AdminState;
use crate::auth::{Permission, Principal, Target};
use crate::problem::Problem;
use crate::resources::{
    AdminResource, ApiResult, ListArgs, St, create_impl, delete_impl, get_impl, json_with,
    list_impl, plain_resource, put_impl,
};

/// Pfad der Webhook-Ressourcen (Modus „nur YAML“: `…/{name}/test` bleibt erlaubt).
pub const WEBHOOKS_PATH: &str = "/admin/api/v1/webhooks/";

/// Einfache Listenparameter.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct SimpleQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Teilstring im Namen.
    pub q: Option<String>,
    /// Label-Selektor `k=v,k2`.
    pub label: Option<String>,
}

/// Filter für Egress-Regeln.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicyQuery {
    /// Seitengröße (1–500, Standard 50).
    pub limit: Option<u32>,
    /// Fortsetzung (`nextCursor` der vorigen Seite).
    pub cursor: Option<String>,
    /// Teilstring im Namen.
    pub q: Option<String>,
    /// Label-Selektor `k=v,k2`.
    pub label: Option<String>,
    /// Nur diese Ebene (`global`, `organization`, `team`, `api-key`).
    pub level: Option<String>,
    /// Nur dieses Ziel der Ebene (Name).
    pub target: Option<String>,
}

fn simple_args(q: &SimpleQuery) -> ListArgs<'_> {
    ListArgs {
        limit: q.limit,
        cursor: q.cursor.as_deref(),
        q: q.q.as_deref(),
        label: q.label.as_deref(),
    }
}

// ---------------------------------------------------------------------------------------------
// GatewaySettings
// ---------------------------------------------------------------------------------------------

plain_resource!(
    spec = GatewaySettingsSpec,
    res = GatewaySettings,
    input = GatewaySettingsInput,
    list = GatewaySettingsList,
    query = SimpleQuery,
    tag = "gateway-settings",
    path = "/admin/api/v1/gateway-settings",
    item_path = "/admin/api/v1/gateway-settings/{name}",
    what = "Laufzeit-Einstellungen",
    handlers = [
        list_gateway_settings,
        create_gateway_settings,
        get_gateway_settings,
        put_gateway_settings,
        delete_gateway_settings
    ]
);

impl AdminResource for GatewaySettingsSpec {
    type Res = GatewaySettings;
    type Query = SimpleQuery;
    const COLLECTION: &'static str = "gateway-settings";

    fn list_args(q: &Self::Query) -> ListArgs<'_> {
        simple_args(q)
    }

    fn default_name(_spec: &Self) -> Option<String> {
        Some(GATEWAY_SETTINGS_NAME.to_owned())
    }

    async fn check(
        st: &AdminState,
        name: &str,
        spec: &Self,
        _current: Option<&Object<Self>>,
    ) -> Result<(), Problem> {
        check_settings(&st.runtime_base, name, spec).map_err(Problem::invalid)
    }
}

/// Prüft `GatewaySettings` wie die Startkonfiguration: Grenzen, Muster, `pii`-Konfiguration.
pub(crate) fn check_settings(
    base: &RuntimeBase,
    name: &str,
    spec: &GatewaySettingsSpec,
) -> Result<(), String> {
    if name != GATEWAY_SETTINGS_NAME {
        return Err(format!(
            "metadata.name: GatewaySettings heißt immer {GATEWAY_SETTINGS_NAME:?}"
        ));
    }
    spec.check()?;
    spec.check_against(base)?;
    let eff = spec.apply(base);
    aigw_proxy::mcp::McpGuard::new(&eff.guard, eff.runs.strict()).map(drop)
}

/// Wirksame Laufzeit-Einstellungen je Feld.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveSettings {
    /// Gibt es die Ressource `default`?
    pub exists: bool,
    /// ETag der Ressource (für `If-Match`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Felder (Pfad, YAML-Schlüssel, Werte, Herkunft).
    pub fields: Vec<SettingField>,
    /// Startwerte, die nur mit Neustart änderbar sind (Hinweis für die UI, AIGW-145).
    pub restart_only: Vec<String>,
}

/// Startwerte ohne Hot Reload (Anzeige in der UI).
const RESTART_ONLY: &[&str] = &[
    "runs.enabled",
    "runs.default_ttl_secs",
    "runs.max_ttl_secs",
    "runs.sync_interval_ms",
    "runs.require_run",
    "runs.rules.sensitive_egress",
    "runs.auto",
    "runs.auto_idle_secs",
    "mcp.builtin.web_fetch.allow_private_targets",
    "mcp.builtin.approval_status.max_waiters",
    "mcp.builtin.approval_status.max_waiters_per_key",
    "mcp.builtin.approval_status.poll_interval_ms",
    "egress.enabled",
    "egress.listen",
    "egress.ports",
    "egress.internal",
    "egress.allow_private",
    "events.queue_capacity",
    "events.concurrency",
    "observe.otlp.*",
];

/// Wirksame Laufzeit-Einstellungen mit Herkunft je Feld (YAML bzw. Ressource).
#[utoipa::path(
    get, path = "/admin/api/v1/gateway-settings:effective", tag = "gateway-settings",
    responses(
        (status = 200, description = "Felder", body = EffectiveSettings),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn effective_settings(
    State(st): St,
    Extension(p): Extension<Principal>,
) -> ApiResult {
    p.require_on(Permission::Read, &Target::Global)?;
    let current = match st
        .store
        .get::<GatewaySettingsSpec>(GATEWAY_SETTINGS_NAME)
        .await
    {
        Ok(o) => Some(o),
        Err(aigw_store::StoreError::NotFound { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    let body = EffectiveSettings {
        exists: current.is_some(),
        etag: current.as_ref().map(crate::resources::etag_of),
        fields: GatewaySettingsSpec::fields(current.as_ref().map(|o| &o.spec), &st.runtime_base),
        restart_only: RESTART_ONLY.iter().map(|s| (*s).to_owned()).collect(),
    };
    Ok(json_with(StatusCode::OK, None, &body))
}

// ---------------------------------------------------------------------------------------------
// EgressPolicy
// ---------------------------------------------------------------------------------------------

plain_resource!(
    spec = EgressPolicySpec,
    res = EgressPolicy,
    input = EgressPolicyInput,
    list = EgressPolicyList,
    query = EgressPolicyQuery,
    tag = "egress-policies",
    path = "/admin/api/v1/egress-policies",
    item_path = "/admin/api/v1/egress-policies/{name}",
    what = "Egress-Regel",
    handlers = [
        list_egress_policies,
        create_egress_policy,
        get_egress_policy,
        put_egress_policy,
        delete_egress_policy
    ]
);

impl AdminResource for EgressPolicySpec {
    type Res = EgressPolicy;
    type Query = EgressPolicyQuery;
    const COLLECTION: &'static str = "egress-policies";

    fn target(_name: &str, _spec: &Self) -> Target {
        Target::Global
    }

    async fn target_for(st: &AdminState, _name: &str, spec: &Self) -> Result<Target, Problem> {
        // Global wirkt auf alle Keys: nur ein globaler `admin` (nicht der Katalog).
        if spec.scope.level == ScopeLevel::Global {
            return Ok(Target::Global);
        }
        crate::tools::scope_target(st, &spec.scope).await
    }

    fn list_args(q: &Self::Query) -> ListArgs<'_> {
        ListArgs {
            limit: q.limit,
            cursor: q.cursor.as_deref(),
            q: q.q.as_deref(),
            label: q.label.as_deref(),
        }
    }

    fn list_filters(q: &Self::Query) -> Result<Vec<ListFilter>, Problem> {
        let mut f = Vec::new();
        f.extend(q.level.iter().map(|l| ListFilter::Level(l.clone())));
        f.extend(q.target.iter().map(|t| ListFilter::Target(t.clone())));
        Ok(f)
    }

    async fn check(
        _st: &AdminState,
        _name: &str,
        spec: &Self,
        _current: Option<&Object<Self>>,
    ) -> Result<(), Problem> {
        spec.check().map_err(Problem::invalid)
    }
}

// ---------------------------------------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------------------------------------

plain_resource!(
    spec = WebhookSpec,
    res = Webhook,
    input = WebhookInput,
    list = WebhookList,
    query = SimpleQuery,
    tag = "webhooks",
    path = "/admin/api/v1/webhooks",
    item_path = "/admin/api/v1/webhooks/{name}",
    what = "Ereignis-Webhook",
    handlers = [
        list_webhooks,
        create_webhook,
        get_webhook,
        put_webhook,
        delete_webhook
    ]
);

impl AdminResource for WebhookSpec {
    type Res = Webhook;
    type Query = SimpleQuery;
    const COLLECTION: &'static str = "webhooks";

    fn list_args(q: &Self::Query) -> ListArgs<'_> {
        simple_args(q)
    }

    async fn check(
        st: &AdminState,
        _name: &str,
        spec: &Self,
        _current: Option<&Object<Self>>,
    ) -> Result<(), Problem> {
        spec.check().map_err(Problem::invalid)?;
        spec.check_url(&st.upstreams).map_err(Problem::invalid)?;
        if let Some(r) = &spec.secret {
            match st.store.get_secret(&r.secret).await {
                Ok(s) if s.spec.fields.iter().any(|f| f == r.field()) => {}
                Ok(_) => {
                    return Err(Problem::invalid(format!(
                        "secret.field: Secret {:?} hat kein Feld {:?}",
                        r.secret,
                        r.field()
                    )));
                }
                Err(aigw_store::StoreError::NotFound { .. }) => {
                    return Err(Problem::invalid(format!(
                        "secret.secret: unbekanntes Secret {:?}",
                        r.secret
                    )));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// Empfänger aus der Startkonfiguration (`events.webhooks`, nur lesbar, ohne Geheimnisse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigWebhook {
    /// Name.
    pub name: String,
    /// Ziel-URL.
    pub url: String,
    /// Ereignistypen (leer = alle).
    pub events: Vec<String>,
    /// Herkunft des Geheimnisses (`secret`, `credential`, `env`, `file`; fehlt = unsigniert).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_source: Option<String>,
}

impl ConfigWebhook {
    /// Aus `events.webhooks` (nur Name, URL, Ereignisse und Art der Geheimnisquelle).
    pub fn from_config(c: &aigw_core::config::EventWebhookConfig) -> Self {
        let source = c.secret.as_ref().map(|s| {
            if s.secret.is_some() {
                "secret"
            } else if s.credential.is_some() {
                "credential"
            } else if s.env.is_some() {
                "env"
            } else {
                "file"
            }
            .to_owned()
        });
        Self {
            name: c.name.clone(),
            url: c.url.clone(),
            events: c.events.clone(),
            secret_source: source,
        }
    }
}

/// Webhooks der Startkonfiguration und bekannte Ereignistypen.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigWebhooks {
    /// Empfänger aus `events.webhooks` (nur lesbar).
    pub webhooks: Vec<ConfigWebhook>,
    /// Bekannte Ereignistypen (Auswahl; `präfix.*` und `*` sind ebenfalls erlaubt).
    pub known_events: Vec<String>,
    /// Kann diese Instanz Testereignisse senden?
    pub test_available: bool,
}

/// Empfänger aus der Startkonfiguration und bekannte Ereignistypen.
#[utoipa::path(
    get, path = "/admin/api/v1/webhooks:config", tag = "webhooks",
    responses(
        (status = 200, description = "Liste", body = ConfigWebhooks),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn config_webhooks(
    State(st): St,
    Extension(p): Extension<Principal>,
) -> ApiResult {
    p.require_on(Permission::Read, &Target::Global)?;
    Ok(json_with(
        StatusCode::OK,
        None,
        &ConfigWebhooks {
            webhooks: st.config_webhooks.to_vec(),
            known_events: KNOWN_EVENTS.iter().map(|s| (*s).to_owned()).collect(),
            test_available: st.webhook_tester.is_some(),
        },
    ))
}

/// Ergebnis eines Testversands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhookTestResult {
    /// Empfänger hat mit 2xx geantwortet.
    pub ok: bool,
    /// HTTP-Status der Antwort.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Fehler (ohne Geheimnisse).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Signiert gesendet (`x-aigw-signature`).
    pub signed: bool,
    /// Dauer in Millisekunden.
    pub duration_ms: u64,
}

/// Versand eines Testereignisses (Betrieb: Webhook-Client des Binaries mit SSRF-Schutz und
/// Geheimnissen aus dem Snapshot).
pub trait WebhookTester: Send + Sync {
    /// Sendet ein Ereignis `webhook.test` an den Empfänger `spec` (ein Versuch).
    fn test<'a>(
        &'a self,
        name: &'a str,
        spec: &'a WebhookSpec,
    ) -> Pin<Box<dyn Future<Output = WebhookTestResult> + Send + 'a>>;
}

/// Sendet ein Testereignis `webhook.test` an einen gespeicherten Webhook (auch deaktiviert).
#[utoipa::path(
    post, path = "/admin/api/v1/webhooks/{name}/test", tag = "webhooks",
    params(("name" = String, Path, description = "Name")),
    responses(
        (status = 200, description = "Ergebnis des Versuchs", body = WebhookTestResult),
        (status = 401, description = "Nicht angemeldet", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Keine Berechtigung", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Nicht gefunden", body = Problem, content_type = "application/problem+json"),
        (status = 501, description = "Testversand auf dieser Instanz nicht verfügbar", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
pub(crate) async fn test_webhook(
    State(st): St,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> ApiResult {
    p.require_on(Permission::Write, &Target::Global)?;
    let obj: Object<WebhookSpec> = st.store.get(&name).await?;
    let Some(tester) = st.webhook_tester.clone() else {
        return Err(Problem::new(
            StatusCode::NOT_IMPLEMENTED,
            "not-implemented",
            "Testversand nicht verfügbar",
            "Diese Instanz hat keinen Webhook-Client",
        ));
    };
    obj.spec
        .check_url(&st.upstreams)
        .map_err(Problem::invalid)?;
    let res = tester.test(&name, &obj.spec).await;
    tracing::info!(webhook = %name, ok = res.ok, status = ?res.status, actor = %p.actor(), "Webhook-Testversand");
    Ok(Json(res).into_response())
}

/// Admin-Zustand für AIGW-144 (Startwerte, YAML-Webhooks, Testversand).
#[derive(Clone, Default)]
pub struct RuntimeAdmin {
    /// Startwerte der Laufzeit-Einstellungen.
    pub base: RuntimeBase,
    /// Empfänger aus `events.webhooks`.
    pub config_webhooks: Vec<ConfigWebhook>,
    /// Testversand.
    pub tester: Option<Arc<dyn WebhookTester>>,
}

impl std::fmt::Debug for RuntimeAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeAdmin")
            .field("base", &self.base)
            .field("config_webhooks", &self.config_webhooks)
            .field("tester", &self.tester.is_some())
            .finish()
    }
}

pub(crate) fn router() -> axum::Router<AdminState> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/admin/api/v1/gateway-settings",
            get(list_gateway_settings).post(create_gateway_settings),
        )
        .route(
            "/admin/api/v1/gateway-settings:effective",
            get(effective_settings),
        )
        .route(
            "/admin/api/v1/gateway-settings/{name}",
            get(get_gateway_settings)
                .put(put_gateway_settings)
                .delete(delete_gateway_settings),
        )
        .route(
            "/admin/api/v1/egress-policies",
            get(list_egress_policies).post(create_egress_policy),
        )
        .route(
            "/admin/api/v1/egress-policies/{name}",
            get(get_egress_policy)
                .put(put_egress_policy)
                .delete(delete_egress_policy),
        )
        .route(
            "/admin/api/v1/webhooks",
            get(list_webhooks).post(create_webhook),
        )
        .route("/admin/api/v1/webhooks:config", get(config_webhooks))
        .route(
            "/admin/api/v1/webhooks/{name}",
            get(get_webhook).put(put_webhook).delete(delete_webhook),
        )
        .route("/admin/api/v1/webhooks/{name}/test", post(test_webhook))
}
