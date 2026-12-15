// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Modellabhängiges Verhalten für Gemini (AIGW-166, AIGW-173).
//!
//! Quellen (Stand 2026-12-14):
//! - <https://ai.google.dev/gemini-api/docs/changelog> (01.12.2026): Anfragen an
//!   `gemini-2.5-pro` laufen automatisch auf `gemini-3.8-flash`, an `gemini-2.5-flash` auf
//!   `gemini-3.5-flash-lite` – mit den Änderungen der neuen Modelle (`thinking_level` statt
//!   `thinking_budget`, keine Sampling-Parameter, kein Prefill).
//! - <https://ai.google.dev/gemini-api/docs/whats-new-gemini-3.6>: ab Gemini 3.6 Flash und
//!   3.5 Flash-Lite (und allen späteren Modellen) sind `temperature`/`top_p`/`top_k`
//!   abgekündigt, werden ignoriert und künftig mit `400` abgelehnt.
//! - <https://ai.google.dev/gemini-api/docs/thinking> (Tabelle der Stufen je Modell): `minimal`
//!   nur auf Flash-Modellen vor 3.8; `xhigh` nur auf Gemini 4 Neon/Hydrogen; auch
//!   `gemini-2.5-flash-lite` nimmt Stufen an.
//! - <https://ai.google.dev/gemini-api/docs/logs-datasets>: seit 26.10.2026 speichern neue
//!   Projekte im Paid-Tier Anfragen der Generate Content API standardmäßig (`store=true`);
//!   `store` je Anfrage hat Vorrang. Im Body steht es auf oberster Ebene (Abbildung im
//!   offiziellen SDK `google-genai`, `models.py`); Vertex AI kennt das Feld nicht.
//!
//! - Prefill (letzte Nachricht vom Modell) nehmen dieselben Modelle nicht mehr an (E61): Das
//!   Gateway verwirft eine solche Text-Nachricht und meldet das als Hinweis
//!   (`x-aigw-notice: params-dropped`), statt den Upstream-Fehler durchzureichen.
//!
//! Einstellungen (`spec.settings`): `thinkingStyle` (`auto` – Standard –, `level`, `budget`),
//! `dropSampling` und `dropPrefill` (true/false; Standard nach Modell), `store` (true/false, nur `api: gemini`;
//! Standard `false`).

use super::GeminiApi;
use crate::ConfigError;
use crate::settings::Settings;

/// Verhalten für ein Gemini-Modell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GeminiRules {
    /// `thinkingConfig.thinkingLevel` statt `thinkingBudget`.
    pub(crate) level: bool,
    /// `temperature`/`topP`/`topK` verwerfen.
    pub(crate) drop_sampling: bool,
    /// Stufe `minimal` wird angenommen.
    pub(crate) minimal: bool,
    /// Stufe `xhigh` wird angenommen.
    pub(crate) xhigh: bool,
    /// Prefill (letzte Nachricht vom Modell) wird abgelehnt.
    pub(crate) no_prefill: bool,
}

/// Modellname ohne `models/`-Präfix und Versionssuffix (`@…`).
fn base_name(model: &str) -> &str {
    let m = model.rsplit('/').next().unwrap_or(model);
    m.split('@').next().unwrap_or(m)
}

/// Version als `major * 10 + minor` (`gemini-3.6-flash` → 36, `gemini-4-neon` → 40).
fn version(base: &str) -> Option<u32> {
    let rest = base.strip_prefix("gemini-")?;
    let tok = rest.split('-').next()?;
    let mut parts = tok.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = match parts.next() {
        Some(m) => m.parse().ok()?,
        None => 0,
    };
    Some(major * 10 + minor.min(9))
}

/// Läuft seit dem 01.12.2026 auf einem Gemini-3.x-Modell (nur Gemini API).
fn redirected(api: GeminiApi, base: &str) -> bool {
    api == GeminiApi::Gemini && matches!(base, "gemini-2.5-pro" | "gemini-2.5-flash")
}

impl GeminiRules {
    /// Regeln nach Modellname und API (ohne Einstellungen).
    pub(crate) fn for_model(api: GeminiApi, model: &str) -> Self {
        let base = base_name(model);
        let v = version(base);
        let redirected = redirected(api, base);
        let new_generation =
            redirected || v.is_some_and(|v| v >= 36) || base.starts_with("gemini-3.5-flash-lite");
        Self {
            // Gemini API: alle aktuellen Modelle nehmen Stufen an (auch 2.5 Flash-Lite);
            // Vertex AI: 2.x weiter mit Budget.
            level: api == GeminiApi::Gemini || v.is_none_or(|v| v >= 30),
            drop_sampling: new_generation,
            no_prefill: new_generation,
            minimal: (base == "gemini-2.5-flash" && redirected)
                || (v.is_some_and(|v| (30..38).contains(&v)) && base.contains("flash")),
            xhigh: v.is_some_and(|v| v >= 40)
                && !base.contains("carbon")
                && !base.contains("argon"),
        }
    }

    /// Regeln mit `settings.thinkingStyle`/`settings.dropSampling`.
    pub(crate) fn from_settings(
        s: &Settings<'_>,
        api: GeminiApi,
        model: &str,
    ) -> Result<Self, ConfigError> {
        let mut r = Self::for_model(api, model);
        match s.str("thinkingStyle")?.unwrap_or("auto") {
            "auto" => {}
            "level" => r.level = true,
            "budget" => r.level = false,
            other => {
                return Err(s.invalid(format!(
                    "settings.thinkingStyle = {other:?} unbekannt (auto, level, budget)"
                )));
            }
        }
        if let Some(b) = s.bool("dropSampling")? {
            r.drop_sampling = b;
        }
        if let Some(b) = s.bool("dropPrefill")? {
            r.no_prefill = b;
        }
        Ok(r)
    }

    /// Stufe für einen Aufwand; Abweichungen landen als Hinweis in `losses`.
    pub(crate) fn level_for(
        &self,
        effort: &str,
        losses: &mut aigw_core::wire::Losses,
    ) -> &'static str {
        let mut map = |to: &'static str| {
            losses.note(format!("Gemini: reasoning effort {effort} → {to}"));
            to
        };
        match effort {
            "none" | "minimal" if self.minimal => "minimal",
            "none" | "minimal" => map("low"),
            "low" => "low",
            "medium" => "medium",
            "high" => "high",
            "xhigh" if self.xhigh => "xhigh",
            "max" if self.xhigh => map("xhigh"),
            _ => map("high"),
        }
    }
}

/// `settings.store` (nur Gemini API; Standard `false`).
pub(crate) fn store_setting(s: &Settings<'_>, api: GeminiApi) -> Result<Option<bool>, ConfigError> {
    let v = s.bool("store")?;
    match api {
        GeminiApi::Gemini => Ok(Some(v.unwrap_or(false))),
        GeminiApi::Vertex if v.is_some() => Err(
            s.invalid("settings.store gibt es nur für api gemini (Vertex AI kennt das Feld nicht)")
        ),
        GeminiApi::Vertex => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_rules() {
        assert_eq!(version("gemini-3.6-flash"), Some(36));
        assert_eq!(version("gemini-4-neon"), Some(40));
        assert_eq!(version("gemini-3-pro-preview"), Some(30));
        assert_eq!(version("gemini-2.5-flash-lite"), Some(25));
        assert_eq!(version("learnlm-2.0"), None);
        assert_eq!(base_name("models/gemini-2.5-pro"), "gemini-2.5-pro");
        assert_eq!(base_name("gemini-2.5-pro@001"), "gemini-2.5-pro");

        let g = GeminiApi::Gemini;
        let r = GeminiRules::for_model(g, "gemini-2.5-pro");
        assert!(r.level && r.drop_sampling && !r.minimal && !r.xhigh);
        let r = GeminiRules::for_model(g, "gemini-2.5-flash");
        assert!(r.level && r.drop_sampling && r.minimal);
        let r = GeminiRules::for_model(g, "gemini-2.5-flash-lite");
        assert!(r.level && !r.drop_sampling && !r.minimal);
        let r = GeminiRules::for_model(g, "gemini-3-pro-preview");
        assert!(r.level && !r.drop_sampling && !r.minimal);
        let r = GeminiRules::for_model(g, "gemini-3.6-flash");
        assert!(r.drop_sampling && r.minimal && !r.xhigh);
        let r = GeminiRules::for_model(g, "gemini-3.8-flash");
        assert!(r.drop_sampling && !r.minimal && r.no_prefill);
        assert!(GeminiRules::for_model(g, "gemini-3.5-flash-lite").drop_sampling);
        assert!(!GeminiRules::for_model(g, "gemini-3-pro-preview").no_prefill);
        assert!(GeminiRules::for_model(g, "gemini-4-neon").xhigh);
        assert!(!GeminiRules::for_model(g, "gemini-4-carbon").xhigh);

        // Vertex AI: 2.5 wird nicht umgeleitet.
        let r = GeminiRules::for_model(GeminiApi::Vertex, "gemini-2.5-pro");
        assert!(!r.level && !r.drop_sampling);
        assert!(GeminiRules::for_model(GeminiApi::Vertex, "gemini-3.6-flash").level);
    }

    #[test]
    fn levels() {
        let mut l = aigw_core::wire::Losses::new();
        let neon = GeminiRules::for_model(GeminiApi::Gemini, "gemini-4-neon");
        assert_eq!(neon.level_for("xhigh", &mut l), "xhigh");
        assert_eq!(neon.level_for("max", &mut l), "xhigh");
        assert_eq!(neon.level_for("minimal", &mut l), "low");
        let flash = GeminiRules::for_model(GeminiApi::Gemini, "gemini-3.6-flash");
        assert_eq!(flash.level_for("none", &mut l), "minimal");
        assert_eq!(flash.level_for("xhigh", &mut l), "high");
        assert_eq!(flash.level_for("medium", &mut l), "medium");
    }
}
