// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Parameterregeln je Claude-Modell (AIGW-167) – unabhängig von `anthropic-version`.
//!
//! Neuere Claude-Modelle lehnen einzelne Parameter mit `400` ab, egal welche API-Version der
//! Client sendet (Quelle: <https://platform.claude.com/docs/en/build-with-claude/thinking>,
//! Abschnitte „Sampling parameters“, „Response prefill and forced tool use“ und die Tabelle
//! der `thinking`-Typen; Stand 2026-12-14):
//!
//! | Regel | Modelle |
//! |---|---|
//! | `temperature`/`top_p`/`top_k` → 400 | Fable/Mythos 5+, Mythos Preview, Opus ≥ 4.7, Sonnet ≥ 5, Haiku ≥ 5.5 |
//! | `thinking: enabled` + `budget_tokens` → 400 | Fable/Mythos 5+, Opus ≥ 4.7, Sonnet ≥ 5, Haiku ≥ 5.5 |
//! | `thinking: disabled` → 400 | Fable/Mythos (alle), Opus ≥ 5.5; Sonnet ≥ 5.5 nur `between_tools` |
//! | `disabled`/`between_tools` nur bis Effort `high` | Opus 5, Haiku ≥ 5.5, Sonnet ≥ 5.5 |
//! | `tool_choice` `any`/`tool` → 400 | Opus ≥ 5.5, Sonnet ≥ 5.5, Fable/Mythos ≥ 5.1 |
//! | Prefill (letzter Turn `assistant`) → 400 | alle ab 4.6, Mythos Preview |
//!
//! Neuere, noch unbekannte Versionen einer Familie erben die Regeln der neuesten bekannten.
//! Das Gateway passt die Anfrage an, statt den Upstream-Fehler durchzureichen: Sampling wird
//! verworfen, ein Thinking-Budget wird zu `adaptive` mit passendem `effort`, erzwungene
//! Tool-Wahl wird zu `auto` (alles mit Hinweis in `x-aigw-dropped-params`/Log). Nur ein
//! Prefill lässt sich nicht sinnvoll umbauen: Er wird mit `400 prefill_not_supported`
//! abgelehnt, bevor die Anfrage den Anbieter erreicht.
//!
//! Einstellungen (`spec.settings`): `modelRules` (`auto` – Standard – oder `off`),
//! `modelRulesModel` (Modellname für die Regeln, wenn `providerModel` keiner ist, z. B. ein
//! Deployment-Name in Azure AI Foundry oder eine Bedrock-ARN).

use aigw_core::ir::{ApiError, ChatRequest, Role, Sampling, ToolChoice};
use aigw_core::wire::Losses;

use crate::ConfigError;
use crate::settings::Settings;

/// Fehlercode, wenn ein Modell keinen Prefill annimmt.
pub const PREFILL_NOT_SUPPORTED: &str = "prefill_not_supported";

/// Modellfamilie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Opus,
    Sonnet,
    Haiku,
    Fable,
    Mythos,
    MythosPreview,
}

/// Umgang mit `thinking: {type: disabled}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisabledThinking {
    /// Unverändert.
    Allowed,
    /// Nur bis Effort `high`; bei `xhigh`/`max` wird `thinking` entfernt.
    UpToHigh,
    /// Statt `disabled` `between_tools` senden (nur bis Effort `high`).
    BetweenTools,
    /// Nicht möglich: `thinking` wird entfernt (Modell denkt adaptiv).
    Rejected,
}

/// Regeln für ein Claude-Modell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaudeRules {
    /// Sampling-Parameter werden abgelehnt.
    pub no_sampling: bool,
    /// `thinking: enabled` mit `budget_tokens` wird abgelehnt.
    pub no_budget_thinking: bool,
    /// `thinking: disabled`.
    pub disabled_thinking: DisabledThinking,
    /// `tool_choice` `any`/`tool` wird abgelehnt.
    pub no_forced_tool: bool,
    /// Prefill (letzter Turn `assistant`) wird abgelehnt.
    pub no_prefill: bool,
}

/// Version als `major * 10 + minor` (z. B. 4.7 → 47, 5 → 50).
fn parse(model: &str) -> Option<(Family, u32)> {
    let lower = model.to_ascii_lowercase();
    let start = lower.find("claude-")? + "claude-".len();
    let mut tokens = lower[start..]
        .split(['-', '.', '@', ':', '_', '/'])
        .filter(|t| !t.is_empty());
    let family = match tokens.next()? {
        "opus" => Family::Opus,
        "sonnet" => Family::Sonnet,
        "haiku" => Family::Haiku,
        "fable" => Family::Fable,
        "mythos" => Family::Mythos,
        // Altes Schema `claude-3-5-sonnet-…`: keine Regeln.
        _ => return None,
    };
    let major_tok = tokens.next()?;
    if family == Family::Mythos && major_tok == "preview" {
        return Some((Family::MythosPreview, 50));
    }
    let major: u32 = small_number(major_tok)?;
    let minor = tokens.next().and_then(small_number).unwrap_or(0);
    Some((family, major * 10 + minor.min(9)))
}

/// Ein- oder zweistellige Zahl (ein Datum wie `20250929` ist keine Unterversion).
fn small_number(t: &str) -> Option<u32> {
    (t.len() <= 2 && t.bytes().all(|b| b.is_ascii_digit()))
        .then(|| t.parse().ok())
        .flatten()
}

/// Ist `model` ein Claude-Modell der Generation ≥ 4 (Schema `claude-<familie>-<version>`,
/// z. B. `claude-sonnet-4-5`, `claude-opus-5-5`, Fable/Mythos)? Diese Modelle können alle
/// Bilder lesen, Tools aufrufen und denken (Extended/Adaptive Thinking) – Grundlage der
/// Fähigkeiten in der Modellliste (AIGW-179). Ältere Namen (`claude-3-5-sonnet-…`) → `false`.
pub fn is_current_generation(model: &str) -> bool {
    parse(model).is_some_and(|(_, v)| v >= 40)
}

/// Strukturierte Ausgabe nach JSON-Schema (`output_config.format`): Claude ab 4.5 sowie
/// Fable/Mythos.
pub fn supports_structured_output(model: &str) -> bool {
    parse(model).is_some_and(|(_, v)| v >= 45)
}

/// Denkt das Modell adaptiv (`thinking: {type: adaptive}` mit `output_config.effort`)? Claude
/// ab 4.6 sowie Fable/Mythos. Ältere Modelle (z. B. Sonnet 4.5) nur mit Thinking-Budget.
pub fn supports_adaptive(model: &str) -> bool {
    parse(model).is_some_and(|(f, v)| {
        matches!(f, Family::Fable | Family::Mythos | Family::MythosPreview) || v >= 46
    })
}

/// Regeln für ein Modell; `None` für unbekannte bzw. ältere Modelle ohne Einschränkungen.
pub fn rules_for(model: &str) -> Option<ClaudeRules> {
    let (family, v) = parse(model)?;
    let rules = match family {
        Family::Fable | Family::Mythos => ClaudeRules {
            no_sampling: v >= 50,
            no_budget_thinking: v >= 50,
            disabled_thinking: DisabledThinking::Rejected,
            no_forced_tool: v >= 51,
            no_prefill: true,
        },
        Family::MythosPreview => ClaudeRules {
            no_sampling: true,
            no_budget_thinking: false,
            disabled_thinking: DisabledThinking::Rejected,
            no_forced_tool: false,
            no_prefill: true,
        },
        Family::Opus => ClaudeRules {
            no_sampling: v >= 47,
            no_budget_thinking: v >= 47,
            disabled_thinking: if v >= 55 {
                DisabledThinking::Rejected
            } else if v >= 50 {
                DisabledThinking::UpToHigh
            } else {
                DisabledThinking::Allowed
            },
            no_forced_tool: v >= 55,
            no_prefill: v >= 46,
        },
        Family::Sonnet => ClaudeRules {
            no_sampling: v >= 50,
            no_budget_thinking: v >= 50,
            disabled_thinking: if v >= 55 {
                DisabledThinking::BetweenTools
            } else {
                DisabledThinking::Allowed
            },
            no_forced_tool: v >= 55,
            no_prefill: v >= 46,
        },
        Family::Haiku => ClaudeRules {
            no_sampling: v >= 55,
            no_budget_thinking: v >= 55,
            disabled_thinking: if v >= 55 {
                DisabledThinking::UpToHigh
            } else {
                DisabledThinking::Allowed
            },
            no_forced_tool: false,
            no_prefill: v >= 46,
        },
    };
    (rules != ClaudeRules::NONE).then_some(rules)
}

impl ClaudeRules {
    /// Keine Einschränkung.
    pub const NONE: Self = Self {
        no_sampling: false,
        no_budget_thinking: false,
        disabled_thinking: DisabledThinking::Allowed,
        no_forced_tool: false,
        no_prefill: false,
    };

    /// Regeln aus `settings.modelRules`/`settings.modelRulesModel` und dem Anbietermodell.
    pub(crate) fn from_settings(
        s: &Settings<'_>,
        provider_model: &str,
    ) -> Result<Option<Self>, ConfigError> {
        match s.str("modelRules")?.unwrap_or("auto") {
            "auto" => {}
            "off" => return Ok(None),
            other => {
                return Err(s.invalid(format!(
                    "settings.modelRules = {other:?} unbekannt (auto, off)"
                )));
            }
        }
        let model = s.str("modelRulesModel")?.unwrap_or(provider_model);
        Ok(rules_for(model))
    }

    /// Passt eine IR-Anfrage an (vor der Übersetzung ins Wire-Format).
    ///
    /// # Errors
    /// `400 prefill_not_supported`, wenn die letzte Nachricht vom Assistenten stammt und das
    /// Modell keinen Prefill annimmt.
    pub fn apply(&self, req: &mut ChatRequest, losses: &mut Losses) -> Result<(), ApiError> {
        if self.no_prefill
            && req
                .messages
                .iter()
                .rev()
                .find(|m| !matches!(m.role, Role::System | Role::Developer))
                .is_some_and(|m| m.role == Role::Assistant)
        {
            return Err(ApiError::invalid_request(format!(
                "Das Modell {} nimmt keinen Prefill an: Die letzte Nachricht darf nicht vom \
                 Assistenten stammen. Strukturierte Ausgabe (response_format) oder eine \
                 Anweisung im System-Prompt verwenden.",
                req.model
            ))
            .with_param("messages")
            .with_code(PREFILL_NOT_SUPPORTED));
        }
        if self.no_sampling && clear_sampling(&mut req.sampling) {
            losses.note("temperature/top_p/top_k verworfen (vom Modell nicht unterstützt)");
        }
        if self.no_forced_tool
            && matches!(
                req.tool_choice,
                Some(ToolChoice::Required | ToolChoice::Tool { .. })
            )
        {
            req.tool_choice = Some(ToolChoice::Auto);
            losses.note("tool_choice any/tool auf auto abgebildet (vom Modell nicht unterstützt)");
        }
        self.apply_thinking(req, losses);
        Ok(())
    }

    fn apply_thinking(&self, req: &mut ChatRequest, losses: &mut Losses) {
        let Some(r) = req.reasoning.as_mut() else {
            return;
        };
        let high_effort = matches!(r.effort.as_deref(), Some("xhigh" | "max"));
        let Some(t) = r.thinking.as_mut() else {
            return;
        };
        match t.mode.as_str() {
            "enabled" if self.no_budget_thinking => {
                let budget = t.budget_tokens.take();
                t.mode = "adaptive".into();
                if r.effort.is_none()
                    && let Some(b) = budget
                {
                    r.effort = Some(effort_for_budget(b).to_owned());
                }
                losses.note(format!(
                    "thinking enabled/budget_tokens auf adaptive{} abgebildet (vom Modell nicht \
                     unterstützt)",
                    r.effort
                        .as_deref()
                        .map(|e| format!(" mit effort {e}"))
                        .unwrap_or_default()
                ));
            }
            "disabled" => match self.disabled_thinking {
                DisabledThinking::Allowed => {}
                DisabledThinking::UpToHigh if !high_effort => {}
                DisabledThinking::BetweenTools if !high_effort => {
                    t.mode = "between_tools".into();
                    losses.note("thinking disabled auf between_tools abgebildet");
                }
                DisabledThinking::UpToHigh
                | DisabledThinking::BetweenTools
                | DisabledThinking::Rejected => {
                    r.thinking = None;
                    losses.note(
                        "thinking disabled verworfen (vom Modell bzw. bei diesem Effort nicht \
                         unterstützt; das Modell denkt adaptiv)",
                    );
                }
            },
            "between_tools"
                if high_effort && self.disabled_thinking == DisabledThinking::BetweenTools =>
            {
                r.thinking = None;
                losses.note("thinking between_tools bei effort xhigh/max verworfen");
            }
            _ => {}
        }
    }
}

/// Effort zu einem Thinking-Budget (Umkehrung von [`crate::anthropic::budget_for_effort`]).
pub fn effort_for_budget(budget: u64) -> &'static str {
    match budget {
        0..=2048 => "low",
        2049..=8192 => "medium",
        8193..=16_384 => "high",
        16_385..=24_576 => "xhigh",
        _ => "max",
    }
}

/// Entfernt `temperature`/`top_p`/`top_k`; `true`, wenn etwas gesetzt war.
pub(crate) fn clear_sampling(s: &mut Sampling) -> bool {
    let removed = [
        s.temperature.take().is_some(),
        s.top_p.take().is_some(),
        s.top_k.take().is_some(),
    ];
    removed.contains(&true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_model_ids() {
        for (m, fam, v) in [
            ("claude-opus-4-7", Family::Opus, 47),
            ("claude-opus-5-5", Family::Opus, 55),
            ("claude-sonnet-4-5-20250929", Family::Sonnet, 45),
            ("claude-sonnet-5", Family::Sonnet, 50),
            ("us.anthropic.claude-haiku-5-5-v1:0", Family::Haiku, 55),
            ("anthropic.claude-fable-5-2-v1:0", Family::Fable, 52),
            ("claude-opus-4-6@20260205", Family::Opus, 46),
            ("claude-mythos-preview", Family::MythosPreview, 50),
            ("Claude-Opus-5.5", Family::Opus, 55),
        ] {
            assert_eq!(parse(m), Some((fam, v)), "{m}");
        }
        assert_eq!(parse("claude-3-5-sonnet-20241022"), None);
        assert_eq!(parse("gpt-5"), None);
        assert_eq!(rules_for("claude-sonnet-4-5"), None);
        assert_eq!(rules_for("claude-haiku-4-5"), None);
    }

    #[test]
    fn current_generation() {
        for m in [
            "claude-sonnet-4-5",
            "claude-haiku-4-5-20251001",
            "claude-opus-5-5",
            "anthropic.claude-fable-5-2-v1:0",
            "claude-mythos-preview",
        ] {
            assert!(is_current_generation(m), "{m}");
        }
        for m in [
            "claude-3-5-sonnet-20241022",
            "claude-3-haiku",
            "gpt-5",
            "claude-sonnet-3",
        ] {
            assert!(!is_current_generation(m), "{m}");
        }
    }

    #[test]
    fn rules_match_documentation() {
        let r = rules_for("claude-opus-5-5").unwrap();
        assert!(r.no_sampling && r.no_budget_thinking && r.no_forced_tool && r.no_prefill);
        assert_eq!(r.disabled_thinking, DisabledThinking::Rejected);
        let r = rules_for("claude-opus-5").unwrap();
        assert!(!r.no_forced_tool);
        assert_eq!(r.disabled_thinking, DisabledThinking::UpToHigh);
        let r = rules_for("claude-sonnet-5-5").unwrap();
        assert_eq!(r.disabled_thinking, DisabledThinking::BetweenTools);
        assert!(r.no_forced_tool);
        let r = rules_for("claude-haiku-5-5").unwrap();
        assert!(r.no_sampling && r.no_prefill && !r.no_forced_tool);
        assert!(!rules_for("claude-fable-5").unwrap().no_forced_tool);
        assert!(rules_for("claude-fable-5-1").unwrap().no_forced_tool);
        // Unbekannte neuere Version erbt die Regeln.
        assert!(rules_for("claude-opus-6").unwrap().no_forced_tool);
        let r = rules_for("claude-opus-4-6").unwrap();
        assert!(r.no_prefill && !r.no_sampling && !r.no_budget_thinking);
    }

    #[test]
    fn effort_from_budget() {
        assert_eq!(effort_for_budget(1024), "low");
        assert_eq!(effort_for_budget(8192), "medium");
        assert_eq!(effort_for_budget(16_384), "high");
        assert_eq!(effort_for_budget(20_000), "xhigh");
        assert_eq!(effort_for_budget(64_000), "max");
    }
}
