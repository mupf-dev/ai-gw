// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Strukturierte Span-Attribute (AIGW-149): `tracing` kennt nur einfache Feldwerte, daher
//! zeichnen Proxy und MCP-Gateway strukturierte GenAI-Attribute als JSON-Text auf; der Layer
//! wandelt sie in `AnyValue` (`array`/`kvlist`) um, wie es die GenAI-Semantic-Conventions
//! verlangen (keine JSON-Zeichenketten in Spans).
//!
//! - [`STRUCTURED_KEYS`] (z. B. `gen_ai.response.finish_reasons`) werden sofort umgewandelt.
//! - [`CONTENT_KEYS`] (Prompts, Antworten, Tool-Argumente/-Ergebnisse) gibt es nur mit
//!   `observe.otlp.content` (Opt-in, E50). Sie werden erst im Export-Task umgewandelt und – im
//!   Modus `masked` – vorher mit der PII-Engine maskiert, damit der Hot Path frei bleibt.

use serde_json::Value;

use super::proto::{AnyValue, KeyValue};
use crate::mask::PayloadMasker;

/// Inhalts-Attribute (Opt-in, nur mit `observe.otlp.content`).
pub(crate) const CONTENT_KEYS: [&str; 6] = [
    "gen_ai.input.messages",
    "gen_ai.output.messages",
    "gen_ai.system_instructions",
    "gen_ai.tool.definitions",
    "gen_ai.tool.call.arguments",
    "gen_ai.tool.call.result",
];

/// Strukturierte Attribute ohne Inhalte (Listen von Zeichenketten).
pub(crate) const STRUCTURED_KEYS: [&str; 2] = [
    "gen_ai.response.finish_reasons",
    "gen_ai.request.stop_sequences",
];

/// JSON-Text eines strukturierten Attributs als `AnyValue` (ungültiges JSON bleibt Text).
pub(crate) fn structured(json: &str) -> AnyValue {
    serde_json::from_str::<Value>(json).map_or_else(
        |_| AnyValue::Str(json.to_owned()),
        |v| AnyValue::from_json(&v),
    )
}

/// Maskiert alle Zeichenketten in `v` (Werte, nicht Schlüssel).
pub(crate) fn mask_json(v: &mut Value, masker: &dyn PayloadMasker) {
    match v {
        Value::String(s) => {
            if let std::borrow::Cow::Owned(m) = masker.mask(s) {
                *s = m;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| mask_json(x, masker)),
        Value::Object(o) => o.values_mut().for_each(|x| mask_json(x, masker)),
        _ => {}
    }
}

/// Inhalts-Attribut aus JSON-Text; `masker` = Modus `masked`. Ungültiges JSON wird als
/// (ggf. maskierter) Text übernommen.
pub(crate) fn content_attr(key: &str, json: &str, masker: Option<&dyn PayloadMasker>) -> KeyValue {
    let value = match serde_json::from_str::<Value>(json) {
        Ok(mut v) => {
            if let Some(m) = masker {
                mask_json(&mut v, m);
            }
            AnyValue::from_json(&v)
        }
        Err(_) => AnyValue::Str(match masker {
            Some(m) => m.mask(json).into_owned(),
            None => json.to_owned(),
        }),
    };
    KeyValue::new(key, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mask::PiiMasker;

    #[test]
    fn content_is_masked_and_structured() {
        let m = PiiMasker::new();
        let kv = content_attr(
            "gen_ai.input.messages",
            r#"[{"role":"user","parts":[{"type":"text","content":"Mail an max@example.org"}]}]"#,
            Some(&m),
        );
        let AnyValue::Array(msgs) = &kv.value else {
            panic!("{kv:?}")
        };
        let AnyValue::KvList(msg) = &msgs[0] else {
            panic!()
        };
        let parts = msg.iter().find(|k| k.key == "parts").unwrap();
        let text = format!("{parts:?}");
        assert!(text.contains("[EMAIL]"), "{text}");
        assert!(!text.contains("max@example.org"));
        let full = content_attr(
            "gen_ai.tool.call.arguments",
            r#"{"q":"max@example.org"}"#,
            None,
        );
        assert!(format!("{full:?}").contains("max@example.org"));
        assert_eq!(
            structured(r#"["stop","length"]"#),
            AnyValue::Array(vec![
                AnyValue::Str("stop".into()),
                AnyValue::Str("length".into())
            ])
        );
    }
}
