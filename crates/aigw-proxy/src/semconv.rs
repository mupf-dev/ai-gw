// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Inhalte nach den GenAI-Semantic-Conventions (AIGW-149, E50): `gen_ai.input.messages`,
//! `gen_ai.output.messages` und `gen_ai.tool.definitions` aus der IR – unabhängig vom
//! Eingangsformat. Nur mit `observe.otlp.content` (Opt-in) und höchstens im Rahmen des
//! Payload-Modus der Anfrage; die Maskierung (Modus `masked`) übernimmt der Export-Task in
//! `aigw-observe`.
//!
//! Schema: Repository `semantic-conventions-genai` (`gen-ai-input-messages.json`,
//! `gen-ai-output-messages.json`, `gen-ai-tool-definitions.json`). Binärdaten (Bilder, Audio,
//! Dateien als Base64) werden nie übernommen – nur Art, MIME-Typ bzw. URL. Texte werden auf
//! [`TEXT_MAX`] Bytes gekürzt.

use aigw_core::ir::{
    ChatRequest, ChatResponse, Content, MediaSource, Message, PartKind, Role, ToolKind,
};
use serde_json::{Map, Value, json};

/// Höchstlänge eines Textteils in Bytes (an einer Zeichengrenze gekürzt, mit `…`).
pub(crate) const TEXT_MAX: usize = 16 * 1024;

fn clip(s: &str) -> String {
    if s.len() <= TEXT_MAX {
        return s.to_owned();
    }
    let mut end = TEXT_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", s.get(..end).unwrap_or_default())
}

fn role(r: Role) -> &'static str {
    match r {
        Role::System | Role::Developer => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    }
}

/// Tool-Argumente als JSON (sonst als Text).
fn arguments(a: &str) -> Value {
    serde_json::from_str(a).unwrap_or_else(|_| Value::String(clip(a)))
}

fn media(source: &MediaSource, modality: &str, mime: Option<&str>) -> Value {
    let mut o = Map::new();
    match source {
        MediaSource::Url { url } if !url.starts_with("data:") => {
            o.insert("type".into(), "uri".into());
            o.insert("modality".into(), modality.into());
            o.insert("uri".into(), clip(url).into());
        }
        MediaSource::Url { url } => {
            // data:-URL: nur der MIME-Typ, nie der Inhalt.
            let mt = url
                .strip_prefix("data:")
                .and_then(|r| r.split([';', ',']).next())
                .filter(|m| !m.is_empty());
            o.insert("type".into(), "blob".into());
            o.insert("modality".into(), modality.into());
            if let Some(m) = mt.or(mime) {
                o.insert("mime_type".into(), m.into());
            }
        }
        MediaSource::Base64 { media_type, .. } => {
            o.insert("type".into(), "blob".into());
            o.insert("modality".into(), modality.into());
            if let Some(m) = media_type.as_deref().or(mime) {
                o.insert("mime_type".into(), m.into());
            }
        }
        MediaSource::Text { media_type, data } => {
            o.insert("type".into(), "text".into());
            o.insert("content".into(), clip(data).into());
            let _ = media_type;
        }
        MediaSource::FileId { file_id } => {
            o.insert("type".into(), "file".into());
            o.insert("modality".into(), modality.into());
            o.insert("file_id".into(), file_id.clone().into());
        }
        MediaSource::Other { .. } => {
            o.insert("type".into(), "_OTHER".into());
            o.insert("type_original".into(), "media".into());
        }
    }
    Value::Object(o)
}

fn parts(c: &Content) -> Vec<Value> {
    match c {
        Content::Text(t) => vec![json!({"type": "text", "content": clip(t)})],
        Content::Parts(ps) => ps
            .iter()
            .filter_map(|p| match &p.kind {
                PartKind::Text { text } | PartKind::Refusal { text } => {
                    Some(json!({"type": "text", "content": clip(text)}))
                }
                PartKind::Reasoning { text, .. } => {
                    Some(json!({"type": "reasoning", "content": clip(text)}))
                }
                PartKind::RedactedReasoning { .. } => None,
                PartKind::Image { source, .. } => Some(media(source, "image", None)),
                PartKind::Audio { format, .. } => Some(json!({
                    "type": "blob", "modality": "audio", "mime_type": format!("audio/{format}")
                })),
                PartKind::File { source, .. } => Some(media(source, "document", None)),
                PartKind::ToolCall {
                    id,
                    name,
                    arguments: a,
                } => Some(json!({
                    "type": "tool_call", "id": id, "name": name, "arguments": arguments(a)
                })),
                PartKind::ToolResult {
                    tool_call_id,
                    content,
                    ..
                } => Some(json!({
                    "type": "tool_call_response",
                    "id": tool_call_id,
                    "response": clip(&content.text()),
                })),
                PartKind::Opaque { .. } => {
                    Some(json!({"type": "_OTHER", "type_original": "opaque"}))
                }
            })
            .collect(),
    }
}

fn message(m: &Message) -> Value {
    let mut o = Map::new();
    o.insert("role".into(), role(m.role).into());
    o.insert("parts".into(), parts(&m.content).into());
    if let Some(n) = &m.name {
        o.insert("name".into(), n.clone().into());
    }
    Value::Object(o)
}

/// `gen_ai.input.messages` (JSON-Text). Systemanweisungen gehören zum Verlauf (Rolle
/// `system`), weil die IR sie nicht getrennt führt.
pub(crate) fn input_messages(req: &ChatRequest) -> String {
    Value::Array(req.messages.iter().map(message).collect()).to_string()
}

/// `gen_ai.tool.definitions` (JSON-Text) oder `None` ohne Tools.
pub(crate) fn tool_definitions(req: &ChatRequest) -> Option<String> {
    if req.tools.is_empty() {
        return None;
    }
    let defs: Vec<Value> = req
        .tools
        .iter()
        .map(|t| match &t.kind {
            ToolKind::Function(f) => {
                let mut o = Map::new();
                o.insert("type".into(), "function".into());
                o.insert("name".into(), f.name.clone().into());
                if let Some(d) = &f.description {
                    o.insert("description".into(), clip(d).into());
                }
                if let Some(p) = &f.parameters {
                    o.insert("parameters".into(), p.clone());
                }
                Value::Object(o)
            }
            ToolKind::Opaque { .. } => json!({"type": "_OTHER", "type_original": "opaque"}),
        })
        .collect();
    Some(Value::Array(defs).to_string())
}

/// `gen_ai.output.messages` (JSON-Text) einer vollständigen Antwort.
pub(crate) fn output_messages(resp: &ChatResponse) -> String {
    Value::Array(resp.choices.iter().map(|c| message(&c.message)).collect()).to_string()
}

/// Gesammelte Ausgabe eines Streams (nur mit Inhaltsaufzeichnung).
#[derive(Debug, Default)]
pub(crate) struct StreamOutput {
    text: String,
    reasoning: String,
    /// (id, name, arguments)
    tools: Vec<(String, String, String)>,
}

impl StreamOutput {
    fn push(buf: &mut String, s: &str) {
        if buf.len() < TEXT_MAX {
            buf.push_str(s);
        }
    }

    pub(crate) fn text(&mut self, s: &str) {
        Self::push(&mut self.text, s);
    }

    pub(crate) fn reasoning(&mut self, s: &str) {
        Self::push(&mut self.reasoning, s);
    }

    pub(crate) fn tool_start(&mut self, id: &str, name: &str) {
        self.tools
            .push((id.to_owned(), name.to_owned(), String::new()));
    }

    pub(crate) fn tool_args(&mut self, s: &str) {
        if let Some(t) = self.tools.last_mut() {
            Self::push(&mut t.2, s);
        }
    }

    /// `gen_ai.output.messages` (JSON-Text) – eine Assistenten-Nachricht.
    pub(crate) fn to_json(&self) -> String {
        let mut ps = Vec::new();
        if !self.reasoning.is_empty() {
            ps.push(json!({"type": "reasoning", "content": clip(&self.reasoning)}));
        }
        if !self.text.is_empty() {
            ps.push(json!({"type": "text", "content": clip(&self.text)}));
        }
        for (id, name, a) in &self.tools {
            ps.push(
                json!({"type": "tool_call", "id": id, "name": name, "arguments": arguments(a)}),
            );
        }
        json!([{"role": "assistant", "parts": ps}]).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aigw_core::ir::Part;

    #[test]
    fn messages_follow_schema_without_binary_data() {
        let mut req = ChatRequest {
            model: "m".into(),
            ..ChatRequest::default()
        };
        req.messages = vec![
            Message::text(Role::System, "Sei knapp."),
            Message {
                role: Role::User,
                content: Content::Parts(vec![
                    Part::text("Was ist das?"),
                    Part::new(PartKind::Image {
                        source: MediaSource::Url {
                            url: "data:image/png;base64,AAAA".into(),
                        },
                        detail: None,
                    }),
                ]),
                name: None,
                extra: Default::default(),
            },
            Message {
                role: Role::Assistant,
                content: Content::Parts(vec![Part::new(PartKind::ToolCall {
                    id: "c1".into(),
                    name: "wetter".into(),
                    arguments: r#"{"ort":"Berlin"}"#.into(),
                })]),
                name: None,
                extra: Default::default(),
            },
        ];
        let v: Value = serde_json::from_str(&input_messages(&req)).unwrap();
        assert_eq!(v[0]["role"], "system");
        assert_eq!(
            v[0]["parts"][0],
            json!({"type": "text", "content": "Sei knapp."})
        );
        assert_eq!(
            v[1]["parts"][1],
            json!({"type": "blob", "modality": "image", "mime_type": "image/png"})
        );
        assert!(!v.to_string().contains("AAAA"));
        assert_eq!(v[2]["parts"][0]["arguments"], json!({"ort": "Berlin"}));
        assert_eq!(tool_definitions(&req), None);

        let mut s = StreamOutput::default();
        s.text("Hal");
        s.text("lo");
        s.tool_start("t1", "suche");
        s.tool_args("{\"q\":");
        s.tool_args("1}");
        let out: Value = serde_json::from_str(&s.to_json()).unwrap();
        assert_eq!(out[0]["parts"][0]["content"], "Hallo");
        assert_eq!(out[0]["parts"][1]["arguments"], json!({"q": 1}));
        assert!(clip(&"x".repeat(TEXT_MAX + 10)).ends_with('…'));
    }
}
