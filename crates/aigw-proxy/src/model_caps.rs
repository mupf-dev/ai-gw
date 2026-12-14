// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Fähigkeiten der Modellgruppen für Clients (AIGW-179, `docs/konzept/10-routing.md` §11).
//!
//! Quelle je Feld, in dieser Reihenfolge:
//!
//! 1. `spec.modelInfo` der Modellgruppe (YAML/GitOps, Admin-UI),
//! 2. abgeleitet aus den aktiven Deployments – nur, wo es sicher ist und **alle** Deployments
//!    übereinstimmen: Claude-Modelle ab Generation 4 können Bilder lesen, Tools aufrufen und
//!    denken ([`aigw_providers::claude::is_current_generation`], mit
//!    `settings.modelRulesModel` für Foundry-Deployment-Namen bzw. Bedrock-ARNs),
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
    // Ableitung: nur Chat-Gruppen, nur wenn alle aktiven Deployments Claude ≥ 4 sind.
    let active: Vec<_> = g
        .deployments
        .iter()
        .map(|d| &d.deployment.spec)
        .filter(|d| d.enabled)
        .collect();
    let claude = mode == ModelCapability::Chat
        && !active.is_empty()
        && active.iter().all(|d| {
            let model = match d.settings.get("modelRulesModel") {
                Some(Value::String(m)) => m.as_str(),
                _ => d.provider_model.as_str(),
            };
            may_serve_claude(d.provider) && aigw_providers::claude::is_current_generation(model)
        });
    if claude {
        out.supports_function_calling = Some(true);
        out.supports_vision = Some(true);
        out.supports_reasoning = Some(true);
    }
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
