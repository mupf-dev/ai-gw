// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Fähigkeiten der Modellgruppen für Clients (AIGW-179, `docs/konzept/10-routing.md` §11).
//!
//! Quelle je Feld, in dieser Reihenfolge:
//!
//! 1. `spec.modelInfo` der Modellgruppe (YAML/GitOps, Admin-UI),
//! 2. abgeleitet aus den aktiven Deployments – je Feld nur, wo es sicher ist und **alle**
//!    Deployments übereinstimmen (Modellname bzw. `settings.modelRulesModel` für
//!    Foundry-Deployment-Namen und Bedrock-ARNs):
//!    - Claude ab Generation 4 (Anthropic, Bedrock, Vertex AI;
//!      [`aigw_providers::claude::is_current_generation`]): Bilder, Tools, Reasoning,
//!      Prompt-Caching; JSON-Schema ab 4.5 (nicht auf Vertex AI),
//!    - Gemini ab 2.0 (Gemini API, Vertex AI; [`aigw_providers::vertex::gemini_model_caps`],
//!      E61): Bilder, Tools, JSON-Schema; Reasoning und (implizites) Caching ab 2.5,
//! 3. sonst fehlt das Feld (kein Raten).
//!
//! `mode` folgt aus `spec.capabilities` (Chat vor allem anderen).

use aigw_core::ir::ModelCaps;
use aigw_core::resource::ModelCapability;
use aigw_core::snapshot::ModelGroupCtx;
use aigw_core::types::ProviderKind;
use serde_json::Value;

/// Wert von `mode` (Vokabular von LiteLLMs `/model_group/info`) zu einer Fähigkeit.
fn mode_of(c: ModelCapability) -> &'static str {
    match c {
        ModelCapability::Chat => "chat",
        ModelCapability::Embeddings => "embedding",
        ModelCapability::Images => "image_generation",
        ModelCapability::AudioTranscription => "audio_transcription",
        ModelCapability::AudioSpeech => "audio_speech",
    }
}

/// Anbieter, über die Claude-Modelle laufen können.
fn may_serve_claude(p: ProviderKind) -> bool {
    matches!(
        p,
        ProviderKind::Anthropic | ProviderKind::Bedrock | ProviderKind::Vertex
    )
}

/// Abgeleitete Fähigkeiten eines Deployments (`None` = unbekannt).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Derived {
    tools: Option<bool>,
    vision: Option<bool>,
    reasoning: Option<bool>,
    caching: Option<bool>,
    schema: Option<bool>,
}

impl Derived {
    /// Feldweise: ein Wert nur, wenn beide übereinstimmen.
    fn agree(self, o: Self) -> Self {
        let f = |a: Option<bool>, b: Option<bool>| if a == b { a } else { None };
        Self {
            tools: f(self.tools, o.tools),
            vision: f(self.vision, o.vision),
            reasoning: f(self.reasoning, o.reasoning),
            caching: f(self.caching, o.caching),
            schema: f(self.schema, o.schema),
        }
    }
}

/// Ableitung aus Anbieter und Modellname eines Deployments.
fn derive(d: &aigw_core::resource::DeploymentSpec) -> Derived {
    let model = match d.settings.get("modelRulesModel") {
        Some(Value::String(m)) => m.as_str(),
        _ => d.provider_model.as_str(),
    };
    if may_serve_claude(d.provider) && aigw_providers::claude::is_current_generation(model) {
        return Derived {
            tools: Some(true),
            vision: Some(true),
            reasoning: Some(true),
            caching: Some(true),
            schema: (d.provider != ProviderKind::Vertex
                && aigw_providers::claude::supports_structured_output(model))
            .then_some(true),
        };
    }
    if d.provider == ProviderKind::Vertex
        && let Some(g) = aigw_providers::vertex::gemini_model_caps(model)
    {
        return Derived {
            tools: Some(g.tools),
            vision: Some(g.vision),
            reasoning: Some(g.reasoning),
            caching: g.prompt_caching.then_some(true),
            schema: Some(g.response_schema),
        };
    }
    Derived::default()
}

/// Fähigkeiten der Gruppe (siehe Moduldoku).
pub(crate) fn caps_for(g: &ModelGroupCtx) -> ModelCaps {
    let spec = &g.group.spec;
    let caps = &spec.capabilities;
    let mode = if caps.is_empty() || caps.contains(&ModelCapability::Chat) {
        ModelCapability::Chat
    } else {
        caps[0]
    };
    let mut out = ModelCaps {
        mode: Some(mode_of(mode).to_owned()),
        ..ModelCaps::default()
    };
    // Ableitung: nur Chat-Gruppen, je Feld nur, wenn alle aktiven Deployments übereinstimmen.
    let derived = if mode == ModelCapability::Chat {
        g.deployments
            .iter()
            .map(|d| &d.deployment.spec)
            .filter(|d| d.enabled)
            .map(derive)
            .reduce(Derived::agree)
            .unwrap_or_default()
    } else {
        Derived::default()
    };
    out.supports_function_calling = derived.tools;
    out.supports_vision = derived.vision;
    out.supports_reasoning = derived.reasoning;
    out.supports_prompt_caching = derived.caching;
    out.supports_response_schema = derived.schema;
    if let Some(i) = &spec.model_info {
        if i.tools.is_some() {
            out.supports_function_calling = i.tools;
        }
        if i.vision.is_some() {
            out.supports_vision = i.vision;
        }
        if i.reasoning.is_some() {
            out.supports_reasoning = i.reasoning;
        }
        if i.prompt_caching.is_some() {
            out.supports_prompt_caching = i.prompt_caching;
        }
        if i.response_schema.is_some() {
            out.supports_response_schema = i.response_schema;
        }
        if !i.reasoning_efforts.is_empty() {
            out.supported_reasoning_efforts = i
                .reasoning_efforts
                .iter()
                .map(|e| e.as_str().to_owned())
                .collect();
        }
        if i.max_input_tokens.is_some() {
            out.max_input_tokens = i.max_input_tokens;
        }
        if i.max_output_tokens.is_some() {
            out.max_output_tokens = i.max_output_tokens;
        }
    }
    if out.supports_reasoning == Some(false) {
        out.supported_reasoning_efforts.clear();
    }
    out
}

/// Anzeigename aus `spec.modelInfo.displayName`.
pub(crate) fn display_name(g: &ModelGroupCtx) -> Option<String> {
    g.group
        .spec
        .model_info
        .as_ref()
        .and_then(|i| i.display_name.clone())
}

/// Anbieter der aktiven Deployments (sortiert, ohne Doppelungen) – `providers` in
/// `GET /model_group/info`.
pub(crate) fn providers(g: &ModelGroupCtx) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = g
        .deployments
        .iter()
        .filter(|d| d.deployment.spec.enabled)
        .map(|d| d.deployment.spec.provider.as_str())
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use aigw_core::resource::{
        Deployment, DeploymentSpec, ModelGroup, ModelGroupInfo, ModelGroupSpec, ObjectMeta,
        ReasoningEffortLevel,
    };
    use aigw_core::snapshot::DeploymentCtx;

    use super::*;

    fn group(caps: Vec<ModelCapability>, models: &[(ProviderKind, &str)]) -> ModelGroupCtx {
        ModelGroupCtx {
            group: ModelGroup {
                id: aigw_core::resource::new_id(),
                metadata: ObjectMeta::named("g"),
                spec: ModelGroupSpec {
                    capabilities: caps,
                    ..ModelGroupSpec::default()
                },
            },
            deployments: models
                .iter()
                .map(|(p, m)| DeploymentCtx {
                    deployment: Deployment {
                        id: aigw_core::resource::new_id(),
                        metadata: ObjectMeta::named(*m),
                        spec: DeploymentSpec {
                            model_group: "g".into(),
                            provider: *p,
                            endpoint: None,
                            provider_model: (*m).to_owned(),
                            credential: None,
                            weight: 1,
                            priority: 0,
                            capacity: Default::default(),
                            enabled: true,
                            settings: aigw_core::resource::JsonObject::new(),
                            budget: None,
                        },
                    },
                    credential: None,
                })
                .collect(),
        }
    }

    #[test]
    fn mode_from_capabilities() {
        let g = group(vec![ModelCapability::Embeddings], &[]);
        assert_eq!(caps_for(&g).mode.as_deref(), Some("embedding"));
        let g = group(
            vec![ModelCapability::AudioSpeech, ModelCapability::Chat],
            &[],
        );
        assert_eq!(caps_for(&g).mode.as_deref(), Some("chat"));
        let g = group(vec![], &[]);
        let c = caps_for(&g);
        assert_eq!(c.mode.as_deref(), Some("chat"));
        assert_eq!(
            c.supports_reasoning, None,
            "ohne Deployments nichts ableiten"
        );
    }

    #[test]
    fn claude_is_derived_only_when_all_agree() {
        let g = group(
            vec![],
            &[
                (ProviderKind::Anthropic, "claude-sonnet-4-5"),
                (ProviderKind::Bedrock, "us.anthropic.claude-sonnet-4-5-v1:0"),
            ],
        );
        let c = caps_for(&g);
        assert_eq!(c.supports_reasoning, Some(true));
        assert_eq!(c.supports_vision, Some(true));
        assert_eq!(c.supports_function_calling, Some(true));
        assert!(c.supported_reasoning_efforts.is_empty(), "Stufen nie raten");
        let g = group(
            vec![],
            &[
                (ProviderKind::Anthropic, "claude-sonnet-4-5"),
                (ProviderKind::OpenAi, "gpt-6"),
            ],
        );
        assert_eq!(caps_for(&g).supports_reasoning, None);
        let g = group(vec![], &[(ProviderKind::OpenAi, "claude-sonnet-4-5")]);
        assert_eq!(caps_for(&g).supports_vision, None, "Anbieter passt nicht");
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::Bedrock, "us.anthropic.claude-opus-5-5-v1:0")],
        ));
        assert_eq!(c.supports_prompt_caching, Some(true));
        assert_eq!(c.supports_response_schema, Some(true));
        // Vertex AI: Claude ohne JSON-Schema-Ableitung.
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::Vertex, "claude-sonnet-4-5@20250929")],
        ));
        assert_eq!(c.supports_reasoning, Some(true));
        assert_eq!(c.supports_response_schema, None);
    }

    #[test]
    fn gemini_is_derived() {
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::Vertex, "gemini-3.6-flash")],
        ));
        assert_eq!(c.supports_function_calling, Some(true));
        assert_eq!(c.supports_vision, Some(true));
        assert_eq!(c.supports_reasoning, Some(true));
        assert_eq!(c.supports_response_schema, Some(true));
        assert_eq!(c.supports_prompt_caching, Some(true));
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::Vertex, "gemini-2.0-flash")],
        ));
        assert_eq!(c.supports_reasoning, Some(false));
        assert_eq!(c.supports_prompt_caching, None);
        // Gemischte Gruppe Claude + Gemini: nur Gemeinsames.
        let c = caps_for(&group(
            vec![],
            &[
                (ProviderKind::Anthropic, "claude-sonnet-4-5"),
                (ProviderKind::Vertex, "gemini-3-pro-preview"),
            ],
        ));
        assert_eq!(c.supports_vision, Some(true));
        assert_eq!(c.supports_reasoning, Some(true));
        assert_eq!(c.supports_response_schema, Some(true));
        assert_eq!(c.supports_prompt_caching, Some(true));
        // Embedding-Modell bzw. anderer Anbieter: nichts.
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::Vertex, "gemini-embedding-001")],
        ));
        assert_eq!(c.supports_vision, None);
        let c = caps_for(&group(
            vec![],
            &[(ProviderKind::OpenAi, "gemini-3.6-flash")],
        ));
        assert_eq!(c.supports_vision, None);
    }

    #[test]
    fn model_info_wins() {
        let mut g = group(vec![], &[(ProviderKind::Anthropic, "claude-opus-5-5")]);
        g.group.spec.model_info = Some(ModelGroupInfo {
            display_name: Some("Opus".into()),
            reasoning_efforts: vec![ReasoningEffortLevel::Low, ReasoningEffortLevel::High],
            vision: Some(false),
            max_input_tokens: Some(200_000),
            ..ModelGroupInfo::default()
        });
        let c = caps_for(&g);
        assert_eq!(c.supports_vision, Some(false));
        assert_eq!(c.supports_reasoning, Some(true));
        assert_eq!(c.supported_reasoning_efforts, vec!["low", "high"]);
        assert_eq!(c.max_input_tokens, Some(200_000));
        assert_eq!(display_name(&g).as_deref(), Some("Opus"));
        g.group.spec.model_info.as_mut().unwrap().reasoning = Some(false);
        assert!(caps_for(&g).supported_reasoning_efforts.is_empty());
    }

    #[test]
    fn providers_sorted_unique() {
        let g = group(
            vec![],
            &[
                (ProviderKind::OpenAi, "a"),
                (ProviderKind::Anthropic, "b"),
                (ProviderKind::OpenAi, "c"),
            ],
        );
        assert_eq!(providers(&g), vec!["anthropic", "openai"]);
    }
}
