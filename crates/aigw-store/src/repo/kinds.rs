// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Abbildung der Spezifikationen auf Tabellenspalten.

use aigw_core::observe::PayloadMode;
use aigw_core::resource::{
    Amount, ApiKeySpec, Capacity, DeploymentSpec, McpGrantSpec, McpServerSpec, ModelGroupSpec,
    OrganizationSpec, PluginBindingSpec, PriceSpec, ResourceKind, RoutingStrategy, Scope,
    ScopeLevel, TeamSpec, UserSpec,
};
use aigw_core::types::ProviderKind;
use serde::de::DeserializeOwned;

use super::{Col, PlainResource, RefCol, Resource, Row, level_kind, trunc_millis};
use crate::StoreError;

fn provider(row: &Row<'_>, col: &str) -> Result<ProviderKind, StoreError> {
    let s = row.text(col)?;
    ProviderKind::parse(&s)
        .ok_or_else(|| StoreError::Corrupt(format!("unbekannter Anbieter {s:?}")))
}

/// Liest ein serde-Enum aus seiner Textdarstellung.
fn enum_text<T: DeserializeOwned>(row: &Row<'_>, col: &str) -> Result<T, StoreError> {
    Ok(serde_json::from_value(serde_json::Value::String(
        row.text(col)?,
    ))?)
}

/// Textdarstellung eines serde-Enums.
fn enum_col<T: serde::Serialize>(v: &T) -> Result<Col, StoreError> {
    match serde_json::to_value(v)? {
        serde_json::Value::String(s) => Ok(Col::text(s)),
        other => Err(StoreError::Invalid(format!(
            "kein einfacher Enum-Wert: {other}"
        ))),
    }
}

fn u64_col(v: Option<u64>) -> Result<Col, StoreError> {
    v.map(|v| i64::try_from(v).map_err(|_| StoreError::Invalid(format!("Wert {v} zu groß"))))
        .transpose()
        .map(Col::opt_int)
}

/// Verweis über eine Ebene (Plugin-Bindung, MCP-Freigabe).
fn scope_ref(scope: &Scope) -> Result<Col, StoreError> {
    if scope.level == ScopeLevel::Agent {
        return Err(StoreError::Invalid(
            "Ebene `agent` gibt es nur bei MCP-Freigaben und -Bindungen".into(),
        ));
    }
    match (level_kind(scope.level), &scope.target) {
        (None, None) => Ok(Col::Ref(None)),
        (None, Some(_)) => Err(StoreError::Invalid(
            "Ebene `global` hat kein Ziel (`target` weglassen)".into(),
        )),
        (Some(k), Some(t)) => Ok(Col::reference(k, Some(t))),
        (Some(_), None) => Err(StoreError::Invalid(format!(
            "Ebene `{}` braucht ein Ziel (`target`)",
            scope.level.as_str()
        ))),
    }
}

/// Ziel einer MCP-Freigabe bzw. -Bindung (AIGW-157): Verweis (`subject_id`) bzw. bei der Ebene
/// `agent` Text (`subject_text`, `<aussteller>/<kennung>`).
fn mcp_subject_cols(scope: &Scope) -> Result<[(&'static str, Col); 2], StoreError> {
    if scope.level == ScopeLevel::Agent {
        let t = scope.target.clone().unwrap_or_default();
        aigw_core::workload::WorkloadKey::parse_target(&t).map_err(StoreError::Invalid)?;
        return Ok([
            ("subject_id", Col::Ref(None)),
            ("subject_text", Col::text(t)),
        ]);
    }
    Ok([
        ("subject_id", scope_ref(scope)?),
        ("subject_text", Col::opt_text(None::<String>)),
    ])
}

fn mcp_subject_from_row(row: &Row<'_>) -> Result<Scope, StoreError> {
    let level = row.text("subject_level")?;
    if level == ScopeLevel::Agent.as_str() {
        return Ok(Scope {
            level: ScopeLevel::Agent,
            target: row.opt_text("subject_text")?,
        });
    }
    scope_from_row(row, "subject_level", "subject_id")
}

fn scope_from_row(row: &Row<'_>, level_col: &str, target_col: &str) -> Result<Scope, StoreError> {
    let level = row.text(level_col)?;
    let level = ScopeLevel::parse(&level)
        .ok_or_else(|| StoreError::Corrupt(format!("unbekannte Ebene {level:?}")))?;
    Ok(Scope {
        level,
        target: row.ref_name(target_col)?,
    })
}

impl Resource for OrganizationSpec {
    const KIND: ResourceKind = ResourceKind::Organization;

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("display_name", Col::opt_text(self.display_name.clone())),
            ("limits", Col::json(&self.limits)?),
            ("budget", Col::opt_json(self.budget.as_ref())?),
            ("metadata", Col::json(&self.metadata)?),
            (
                "payload_mode",
                Col::opt_text(self.payload_mode.map(PayloadMode::as_str)),
            ),
            ("expose_reasoning", Col::opt_bool(self.expose_reasoning)),
            (
                "payload_mode_max",
                Col::opt_text(self.payload_mode_max.map(PayloadMode::as_str)),
            ),
            ("payload_mode_locked", Col::bool(self.payload_mode_locked)),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            display_name: row.opt_text("display_name")?,
            limits: row.json("limits")?,
            budget: row.opt_json("budget")?,
            metadata: row.json("metadata")?,
            payload_mode: payload_mode(row, "payload_mode")?,
            expose_reasoning: row.opt_bool("expose_reasoning")?,
            payload_mode_max: payload_mode(row, "payload_mode_max")?,
            payload_mode_locked: row.bool("payload_mode_locked")?,
        })
    }
}
impl PlainResource for OrganizationSpec {}

/// Spalte `payload_mode` bzw. `payload_mode_max` (F30, S-09); unbekannte Werte gelten als
/// beschädigt.
fn payload_mode(row: &Row<'_>, col: &str) -> Result<Option<PayloadMode>, StoreError> {
    row.opt_text(col)?
        .map(|s| {
            serde_json::from_value(serde_json::Value::String(s.clone()))
                .map_err(|_| StoreError::Corrupt(format!("{col} {s:?} unbekannt")))
        })
        .transpose()
}

impl Resource for TeamSpec {
    const KIND: ResourceKind = ResourceKind::Team;
    const REFS: &'static [RefCol] = &[RefCol::Fixed("organization_id", ResourceKind::Organization)];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            (
                "organization_id",
                Col::reference(ResourceKind::Organization, Some(&self.organization)),
            ),
            ("display_name", Col::opt_text(self.display_name.clone())),
            ("allowed_models", Col::json(&self.allowed_models)?),
            ("limits", Col::json(&self.limits)?),
            ("budget", Col::opt_json(self.budget.as_ref())?),
            ("metadata", Col::json(&self.metadata)?),
            (
                "payload_mode",
                Col::opt_text(self.payload_mode.map(PayloadMode::as_str)),
            ),
            ("expose_reasoning", Col::opt_bool(self.expose_reasoning)),
            (
                "payload_mode_max",
                Col::opt_text(self.payload_mode_max.map(PayloadMode::as_str)),
            ),
            ("payload_mode_locked", Col::bool(self.payload_mode_locked)),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            organization: row.ref_name("organization_id")?.unwrap_or_default(),
            display_name: row.opt_text("display_name")?,
            allowed_models: row.json("allowed_models")?,
            limits: row.json("limits")?,
            budget: row.opt_json("budget")?,
            metadata: row.json("metadata")?,
            payload_mode: payload_mode(row, "payload_mode")?,
            expose_reasoning: row.opt_bool("expose_reasoning")?,
            payload_mode_max: payload_mode(row, "payload_mode_max")?,
            payload_mode_locked: row.bool("payload_mode_locked")?,
        })
    }
}
impl PlainResource for TeamSpec {}

impl Resource for UserSpec {
    const KIND: ResourceKind = ResourceKind::User;

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("oidc_issuer", Col::opt_text(self.oidc_issuer.clone())),
            ("oidc_subject", Col::opt_text(self.oidc_subject.clone())),
            ("email", Col::opt_text(self.email.clone())),
            ("display_name", Col::opt_text(self.display_name.clone())),
            ("roles", Col::json(&self.roles)?),
            // AIGW-183 (Migration 0028): Teams, Modelle, Limits, Budget, Metadaten.
            ("teams", Col::json(&self.teams)?),
            ("allowed_models", Col::json(&self.allowed_models)?),
            ("limits", Col::json(&self.limits)?),
            ("budget", Col::opt_json(self.budget.as_ref())?),
            ("metadata", Col::json(&self.metadata)?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            oidc_issuer: row.opt_text("oidc_issuer")?,
            oidc_subject: row.opt_text("oidc_subject")?,
            email: row.opt_text("email")?,
            display_name: row.opt_text("display_name")?,
            roles: row.json("roles")?,
            teams: row.json("teams")?,
            allowed_models: row.json("allowed_models")?,
            limits: row.json("limits")?,
            budget: row.opt_json("budget")?,
            metadata: row.json("metadata")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        if self.oidc_issuer.is_some() != self.oidc_subject.is_some() {
            return Err(StoreError::Invalid(
                "oidcIssuer und oidcSubject nur gemeinsam angeben".into(),
            ));
        }
        // AIGW-183: Teams und Budget.
        if let Some(t) = self
            .teams
            .iter()
            .find(|t| aigw_core::resource::validate_name(t).is_err())
        {
            return Err(StoreError::Invalid(format!(
                "teams: ungültiger Teamname {t:?}"
            )));
        }
        if let Some(b) = &self.budget {
            aigw_core::validate::budget(b).map_err(StoreError::Invalid)?;
        }
        Ok(())
    }
}
impl PlainResource for UserSpec {}

/// API-Keys: nur die Spezifikationsspalten; Präfix/Hash/Zustand pflegt `api_key.rs`.
impl Resource for ApiKeySpec {
    const KIND: ResourceKind = ResourceKind::ApiKey;
    const REFS: &'static [RefCol] = &[
        RefCol::Fixed("organization_id", ResourceKind::Organization),
        RefCol::Fixed("team_id", ResourceKind::Team),
        RefCol::Fixed("user_id", ResourceKind::User),
    ];
    const SEARCH: &'static [&'static str] = &["prefix"];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            (
                "organization_id",
                Col::reference(ResourceKind::Organization, Some(&self.organization)),
            ),
            (
                "team_id",
                Col::reference(ResourceKind::Team, self.team.as_deref()),
            ),
            (
                "user_id",
                Col::reference(ResourceKind::User, self.user.as_deref()),
            ),
            ("expires_at", Col::opt_time(self.expires_at)),
            ("allowed_models", Col::json(&self.allowed_models)?),
            ("limits", Col::json(&self.limits)?),
            ("budget", Col::opt_json(self.budget.as_ref())?),
            ("metadata", Col::json(&self.metadata)?),
            (
                "payload_mode",
                Col::opt_text(self.payload_mode.map(PayloadMode::as_str)),
            ),
            ("expose_reasoning", Col::opt_bool(self.expose_reasoning)),
            ("workload_identities", Col::json(&self.workload_identities)?),
        ])
    }

    fn validate(&self) -> Result<(), StoreError> {
        aigw_core::workload::validate_identities(&self.workload_identities)
            .map_err(StoreError::Invalid)
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            organization: row.ref_name("organization_id")?.unwrap_or_default(),
            team: row.ref_name("team_id")?,
            user: row.ref_name("user_id")?,
            expires_at: row.opt_time("expires_at")?,
            allowed_models: row.json("allowed_models")?,
            limits: row.json("limits")?,
            budget: row.opt_json("budget")?,
            metadata: row.json("metadata")?,
            payload_mode: payload_mode(row, "payload_mode")?,
            expose_reasoning: row.opt_bool("expose_reasoning")?,
            workload_identities: row.json("workload_identities")?,
        })
    }
}

impl Resource for ModelGroupSpec {
    const KIND: ResourceKind = ResourceKind::ModelGroup;

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("aliases", Col::json(&self.aliases)?),
            ("capabilities", Col::json(&self.capabilities)?),
            ("routing", Col::text(self.routing.as_str())),
            ("fallbacks", Col::json(&self.fallbacks)?),
            ("limits", Col::json(&self.limits)?),
            ("settings", Col::json(&self.settings)?),
            ("model_info", Col::opt_json(self.model_info.as_ref())?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        let mut spec = Self {
            aliases: row.json("aliases")?,
            capabilities: row.json("capabilities")?,
            routing: enum_text::<RoutingStrategy>(row, "routing")?,
            fallbacks: row.json("fallbacks")?,
            limits: row.json("limits")?,
            settings: row.json("settings")?,
            model_info: row.opt_json("model_info")?,
        };
        // Vor F123 gespeicherte Gruppen (falls die Migration den Wert nicht übernehmen
        // konnte): ungültige Werte bleiben in `settings` und werden vom Routing gemeldet.
        if let Err(e) = spec.lift_legacy_capabilities() {
            tracing::warn!(error = %e, "Modellgruppe: settings.capabilities nicht übernommen");
        }
        Ok(spec)
    }

    fn validate(&self) -> Result<(), StoreError> {
        for a in &self.aliases {
            if a.is_empty() || a.len() > 256 {
                return Err(StoreError::Invalid(format!("ungültiger Alias {a:?}")));
            }
        }
        Ok(())
    }

    fn aliases(&self) -> Option<&[String]> {
        Some(&self.aliases)
    }
}
impl PlainResource for ModelGroupSpec {}

impl Resource for DeploymentSpec {
    const KIND: ResourceKind = ResourceKind::Deployment;
    const REFS: &'static [RefCol] = &[
        RefCol::Fixed("model_group_id", ResourceKind::ModelGroup),
        RefCol::Fixed("credential_id", ResourceKind::ProviderCredential),
    ];
    const SEARCH: &'static [&'static str] = &["provider_model"];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            (
                "model_group_id",
                Col::reference(ResourceKind::ModelGroup, Some(&self.model_group)),
            ),
            ("provider", Col::text(self.provider.as_str())),
            ("endpoint", Col::opt_text(self.endpoint.clone())),
            ("provider_model", Col::text(self.provider_model.clone())),
            (
                "credential_id",
                Col::reference(ResourceKind::ProviderCredential, self.credential.as_deref()),
            ),
            ("weight", Col::int(i64::from(self.weight))),
            ("priority", Col::int(i64::from(self.priority))),
            ("rpm", u64_col(self.capacity.rpm)?),
            ("tpm", u64_col(self.capacity.tpm)?),
            ("enabled", Col::bool(self.enabled)),
            ("settings", Col::json(&self.settings)?),
            ("budget", Col::opt_json(self.budget.as_ref())?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            model_group: row.ref_name("model_group_id")?.unwrap_or_default(),
            provider: provider(row, "provider")?,
            endpoint: row.opt_text("endpoint")?,
            provider_model: row.text("provider_model")?,
            credential: row.ref_name("credential_id")?,
            weight: row.u32("weight")?,
            priority: row.u32("priority")?,
            capacity: Capacity {
                rpm: row.opt_u64("rpm")?,
                tpm: row.opt_u64("tpm")?,
            },
            enabled: row.bool("enabled")?,
            settings: row.json("settings")?,
            budget: row.opt_json("budget")?,
        })
    }
}
impl PlainResource for DeploymentSpec {}

impl Resource for PriceSpec {
    const KIND: ResourceKind = ResourceKind::Price;
    const SEARCH: &'static [&'static str] = &["model"];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            (
                "provider",
                Col::text(self.provider.map(ProviderKind::as_str).unwrap_or_default()),
            ),
            ("model", Col::text(self.model.clone())),
            ("valid_from", Col::time(self.valid_from)),
            ("token_prices", Col::json(&self.per_million_tokens)?),
            (
                "per_request",
                Col::opt_int(self.per_request.map(Amount::nanos)),
            ),
            ("per_image", Col::opt_int(self.per_image.map(Amount::nanos))),
            (
                "per_audio_minute",
                Col::opt_int(self.per_audio_minute.map(Amount::nanos)),
            ),
            (
                "per_million_characters",
                Col::opt_int(self.per_million_characters.map(Amount::nanos)),
            ),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        let p = row.text("provider")?;
        Ok(Self {
            provider: if p.is_empty() {
                None
            } else {
                Some(provider(row, "provider")?)
            },
            model: row.text("model")?,
            valid_from: row.time("valid_from")?,
            per_million_tokens: row.json("token_prices")?,
            per_request: row.opt_int("per_request")?.map(Amount::from_nanos),
            per_image: row.opt_int("per_image")?.map(Amount::from_nanos),
            per_audio_minute: row.opt_int("per_audio_minute")?.map(Amount::from_nanos),
            per_million_characters: row
                .opt_int("per_million_characters")?
                .map(Amount::from_nanos),
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        if trunc_millis(self.valid_from) != self.valid_from {
            return Err(StoreError::Invalid(
                "validFrom: höchstens Millisekunden-Genauigkeit".into(),
            ));
        }
        Ok(())
    }
}
impl PlainResource for PriceSpec {}

impl Resource for PluginBindingSpec {
    const KIND: ResourceKind = ResourceKind::PluginBinding;
    const REFS: &'static [RefCol] = &[RefCol::ByLevel("target_id", "level")];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("level", Col::text(self.scope.level.as_str())),
            ("target_id", scope_ref(&self.scope)?),
            ("plugin", Col::text(self.plugin.clone())),
            ("position", Col::int(i64::from(self.order))),
            ("enabled", Col::bool(self.enabled)),
            // Kettensteuerung als eigene Spalten (F117, Migration 0005).
            ("inherit", Col::opt_text(self.inherit.map(|i| i.as_str()))),
            ("locked", Col::bool(self.locked)),
            (
                "fail_mode",
                Col::opt_text(self.fail_mode.map(|f| f.as_str())),
            ),
            ("timeout_ms", u64_col(self.timeout_ms)?),
            (
                "output_reject_mode",
                Col::opt_text(self.output_reject_mode.map(|o| o.as_str())),
            ),
            ("config", Col::json(&self.config)?),
            // AIGW-134 (Migration 0019): Bindung an `/mcp tools/call`.
            ("mcp", Col::opt_json(self.mcp.as_ref())?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        fn opt_enum<T: DeserializeOwned>(
            row: &Row<'_>,
            col: &str,
        ) -> Result<Option<T>, StoreError> {
            row.opt_text(col)?
                .map(|s| serde_json::from_value(serde_json::Value::String(s)))
                .transpose()
                .map_err(StoreError::from)
        }
        let mut spec = Self {
            scope: scope_from_row(row, "level", "target_id")?,
            plugin: row.text("plugin")?,
            order: i32::try_from(row.int("position")?)
                .map_err(|_| StoreError::Corrupt("position außerhalb i32".into()))?,
            enabled: row.bool("enabled")?,
            inherit: opt_enum(row, "inherit")?,
            locked: row.bool("locked")?,
            fail_mode: opt_enum(row, "fail_mode")?,
            timeout_ms: row.opt_u64("timeout_ms")?,
            output_reject_mode: opt_enum(row, "output_reject_mode")?,
            config: row.json("config")?,
            mcp: row.opt_json("mcp")?,
        };
        // Bindungen vor F117: Steuerschlüssel aus `config` übernehmen. Nicht übernehmbare
        // Werte bleiben in `config` – die Plugin-Kette behandelt die Bindung dann als ungültig
        // (mit ihrem failMode), statt den ganzen Snapshot scheitern zu lassen.
        if let Err(e) = spec.lift_legacy_control() {
            tracing::warn!(plugin = %spec.plugin, error = %e, "Plugin-Bindung: alte Steuerschlüssel in config ungültig");
        }
        Ok(spec)
    }

    fn validate(&self) -> Result<(), StoreError> {
        self.check_mcp().map_err(StoreError::Invalid)?;
        scope_ref(&self.scope).map(drop)
    }
}
impl PlainResource for PluginBindingSpec {}

impl Resource for McpServerSpec {
    const KIND: ResourceKind = ResourceKind::McpServer;
    const REFS: &'static [RefCol] = &[
        RefCol::Fixed("credential_id", ResourceKind::ProviderCredential),
        RefCol::Fixed("secret_id", ResourceKind::Secret),
    ];
    const SEARCH: &'static [&'static str] = &["url"];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("url", Col::text(self.url.clone())),
            ("transport", enum_col(&self.transport)?),
            (
                "credential_id",
                Col::reference(ResourceKind::ProviderCredential, self.credential.as_deref()),
            ),
            (
                "secret_id",
                Col::reference(ResourceKind::Secret, self.secret.as_deref()),
            ),
            ("enabled", Col::bool(self.enabled)),
            ("settings", Col::json(&self.settings)?),
            (
                "classification",
                Col::opt_json(self.classification.as_ref())?,
            ),
            ("auth", Col::opt_json(self.auth.as_ref())?),
            ("auth_profiles", Col::json(&self.auth_profiles)?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            url: row.text("url")?,
            transport: enum_text(row, "transport")?,
            credential: row.ref_name("credential_id")?,
            secret: row.ref_name("secret_id")?,
            enabled: row.bool("enabled")?,
            settings: row.json("settings")?,
            classification: row.opt_json("classification")?,
            auth: row.opt_json("auth")?,
            auth_profiles: row.json("auth_profiles")?,
        })
    }
}
impl PlainResource for McpServerSpec {}

impl Resource for aigw_core::resource::McpCredentialBindingSpec {
    const KIND: ResourceKind = ResourceKind::McpCredentialBinding;
    const REFS: &'static [RefCol] = &[
        RefCol::Fixed("mcp_server_id", ResourceKind::McpServer),
        RefCol::ByLevel("subject_id", "subject_level"),
    ];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        let [sid, stext] = mcp_subject_cols(&self.subject)?;
        Ok(vec![
            (
                "mcp_server_id",
                Col::reference(ResourceKind::McpServer, Some(&self.server)),
            ),
            ("subject_level", Col::text(self.subject.level.as_str())),
            sid,
            stext,
            ("profile", Col::opt_text(self.profile.clone())),
            ("auth", Col::opt_json(self.auth.as_ref())?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            server: row.ref_name("mcp_server_id")?.unwrap_or_default(),
            subject: mcp_subject_from_row(row)?,
            profile: row.opt_text("profile")?,
            auth: row.opt_json("auth")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        // Ebenen organization/team/api-key/agent (AIGW-157), genau eines von profile/auth;
        // Profil und Anmeldung gegen den Server prüfen Admin-API und GitOps.
        aigw_core::mcp_auth::validate_binding(self).map_err(StoreError::Invalid)?;
        mcp_subject_cols(&self.subject).map(drop)
    }
}
impl PlainResource for aigw_core::resource::McpCredentialBindingSpec {}

impl Resource for McpGrantSpec {
    const KIND: ResourceKind = ResourceKind::McpGrant;
    const REFS: &'static [RefCol] = &[
        RefCol::Fixed("mcp_server_id", ResourceKind::McpServer),
        RefCol::ByLevel("subject_id", "subject_level"),
    ];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        let [sid, stext] = mcp_subject_cols(&self.subject)?;
        Ok(vec![
            (
                "mcp_server_id",
                Col::reference(ResourceKind::McpServer, Some(&self.server)),
            ),
            ("subject_level", Col::text(self.subject.level.as_str())),
            sid,
            stext,
            ("mode", Col::text(self.mode.as_str())),
            ("tools", Col::json(&self.tools)?),
            ("require_run", Col::bool(self.require_run)),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            server: row.ref_name("mcp_server_id")?.unwrap_or_default(),
            subject: mcp_subject_from_row(row)?,
            mode: {
                let m = row.text("mode")?;
                aigw_core::resource::McpGrantMode::parse(&m)
                    .ok_or_else(|| StoreError::Corrupt(format!("unbekannter Modus {m:?}")))?
            },
            tools: row.json("tools")?,
            require_run: row.bool("require_run")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        // E37: global/organization/team/api-key; `limit` nicht auf `api-key`. Die Tool-Muster
        // prüfen Admin-API und GitOps (`aigw_core::mcp::validate_grant`).
        if self.subject.level == ScopeLevel::ModelGroup {
            return Err(StoreError::Invalid(
                "MCP-Freigaben gelten nur für `global`, `organization`, `team`, `api-key` oder \
                 `agent`"
                    .into(),
            ));
        }
        if self.mode == aigw_core::resource::McpGrantMode::Limit
            && matches!(self.subject.level, ScopeLevel::ApiKey | ScopeLevel::Agent)
        {
            return Err(StoreError::Invalid(
                "mode: `limit` ist nur auf `global`, `organization` und `team` erlaubt".into(),
            ));
        }
        mcp_subject_cols(&self.subject).map(drop)
    }
}
impl PlainResource for McpGrantSpec {}

impl Resource for aigw_core::tools::ToolPolicySpec {
    const KIND: ResourceKind = ResourceKind::ToolPolicy;
    const REFS: &'static [RefCol] = &[RefCol::ByLevel("target_id", "level")];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("level", Col::text(self.scope.level.as_str())),
            ("target_id", scope_ref(&self.scope)?),
            ("action", Col::text(self.action.as_str())),
            ("tools", Col::json(&self.tools)?),
            ("servers", Col::json(&self.servers)?),
            (
                "unapproved",
                Col::opt_text(self.unapproved.map(|u| match u {
                    aigw_core::tools::UnapprovedAction::Strip => "strip",
                    aigw_core::tools::UnapprovedAction::Reject => "reject",
                })),
            ),
            ("locked", Col::bool(self.locked)),
            ("enabled", Col::bool(self.enabled)),
            ("description", Col::opt_text(self.description.as_deref())),
            ("when_cond", Col::opt_json(self.when.as_ref())?),
            ("applies_to", Col::json(&self.applies_to)?),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        let action = row.text("action")?;
        let unapproved = row
            .opt_text("unapproved")?
            .map(|s| serde_json::from_value(serde_json::Value::String(s)))
            .transpose()?;
        Ok(Self {
            scope: scope_from_row(row, "level", "target_id")?,
            tools: row.json("tools")?,
            servers: row.json("servers")?,
            action: serde_json::from_value(serde_json::Value::String(action))?,
            unapproved,
            locked: row.bool("locked")?,
            enabled: row.bool("enabled")?,
            description: row.opt_text("description")?,
            when: row.opt_json("when_cond")?,
            applies_to: row.json("applies_to")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        self.check().map_err(StoreError::Invalid)?;
        scope_ref(&self.scope).map(drop)
    }
}
impl PlainResource for aigw_core::tools::ToolPolicySpec {}

// ---------------------------------------------------------------------------------------------
// Laufzeit-Ressourcen (AIGW-144, Migration 0020)
// ---------------------------------------------------------------------------------------------

impl Resource for aigw_core::runtime_settings::GatewaySettingsSpec {
    const KIND: ResourceKind = ResourceKind::GatewaySettings;

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![("settings", Col::json(self)?)])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        row.json("settings")
    }

    fn validate(&self) -> Result<(), StoreError> {
        self.check().map_err(StoreError::Invalid)
    }
}
impl PlainResource for aigw_core::runtime_settings::GatewaySettingsSpec {}

impl Resource for aigw_core::runtime_settings::EgressPolicySpec {
    const KIND: ResourceKind = ResourceKind::EgressPolicy;
    const REFS: &'static [RefCol] = &[RefCol::ByLevel("target_id", "level")];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("level", Col::text(self.scope.level.as_str())),
            ("target_id", scope_ref(&self.scope)?),
            ("allow_list", Col::json(&self.allow)?),
            ("deny_list", Col::json(&self.deny)?),
            ("enabled", Col::bool(self.enabled)),
            ("description", Col::opt_text(self.description.as_deref())),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            scope: scope_from_row(row, "level", "target_id")?,
            allow: row.json("allow_list")?,
            deny: row.json("deny_list")?,
            enabled: row.bool("enabled")?,
            description: row.opt_text("description")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        self.check().map_err(StoreError::Invalid)?;
        scope_ref(&self.scope).map(drop)
    }
}
impl PlainResource for aigw_core::runtime_settings::EgressPolicySpec {}

impl Resource for aigw_core::runtime_settings::WebhookSpec {
    const KIND: ResourceKind = ResourceKind::Webhook;
    const REFS: &'static [RefCol] = &[RefCol::Fixed("secret_id", ResourceKind::Secret)];
    const SEARCH: &'static [&'static str] = &["url"];

    fn to_columns(&self) -> Result<Vec<(&'static str, Col)>, StoreError> {
        Ok(vec![
            ("url", Col::text(self.url.clone())),
            ("events", Col::json(&self.events)?),
            (
                "secret_id",
                Col::reference(
                    ResourceKind::Secret,
                    self.secret.as_ref().map(|s| s.secret.as_str()),
                ),
            ),
            (
                "secret_field",
                Col::opt_text(self.secret.as_ref().and_then(|s| s.field.clone())),
            ),
            ("enabled", Col::bool(self.enabled)),
            ("timeout_ms", u64_col(self.timeout_ms)?),
            ("max_attempts", u64_col(self.max_attempts.map(u64::from))?),
            ("description", Col::opt_text(self.description.as_deref())),
        ])
    }

    fn from_row(row: &Row<'_>) -> Result<Self, StoreError> {
        let secret = row.ref_name("secret_id")?.map(|secret| {
            aigw_core::runtime_settings::WebhookSecretRef {
                secret,
                field: None,
            }
        });
        let field = row.opt_text("secret_field")?;
        Ok(Self {
            url: row.text("url")?,
            events: row.json("events")?,
            secret: secret.map(|mut s| {
                s.field = field;
                s
            }),
            enabled: row.bool("enabled")?,
            timeout_ms: row.opt_u64("timeout_ms")?,
            max_attempts: row
                .opt_u64("max_attempts")?
                .map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
            description: row.opt_text("description")?,
        })
    }

    fn validate(&self) -> Result<(), StoreError> {
        self.check().map_err(StoreError::Invalid)
    }
}
impl PlainResource for aigw_core::runtime_settings::WebhookSpec {}
