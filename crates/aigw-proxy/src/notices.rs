// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Ausgabe der Hinweise an die Anwendung (AIGW-177, E56; Kern in [`aigw_core::notice`]).
//!
//! - Header `x-aigw-notice` (je Hinweis ein Wert) – Datenebene und `/mcp`.
//! - MCP: `_meta.aigw.notices` im Ergebnis von `tools/list` und `tools/call`.
//! - Optional (`observe.notices.body`) Feld `aigw_notices` in JSON-Antworten im OpenAI-Format.
//!
//! `observe.notices.headers: false` schaltet Header und `_meta` ab; Request-Log, Metrik und
//! Tracing erfassen Hinweise trotzdem.

use aigw_core::config::{NoticeDetail, NoticesConfig};
use aigw_core::notice::{MCP_META_KEY, NOTICE_HEADER, Notice};
use aigw_core::wire::WireFormat;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

fn full(cfg: &NoticesConfig) -> bool {
    cfg.detail == NoticeDetail::Full
}

/// Setzt `x-aigw-notice` (je Hinweis ein Wert; ersetzt vorhandene Werte).
pub(crate) fn apply_headers(cfg: &NoticesConfig, notices: &[Notice], headers: &mut HeaderMap) {
    if !cfg.headers || notices.is_empty() {
        return;
    }
    let name = HeaderName::from_static(NOTICE_HEADER);
    headers.remove(&name);
    for v in aigw_core::notice::header_values(notices, full(cfg)) {
        if let Ok(v) = HeaderValue::from_str(&v) {
            headers.append(name.clone(), v);
        }
    }
}

/// Fügt `aigw_notices` in eine JSON-Antwort im OpenAI-Format ein (`observe.notices.body`).
/// Andere Formate (Anthropic, Audio-Rohdaten) und Nicht-Objekte bleiben unverändert.
pub(crate) fn insert_body(
    cfg: &NoticesConfig,
    ingress: WireFormat,
    notices: &[Notice],
    body: Vec<u8>,
) -> Vec<u8> {
    let openai = matches!(
        ingress,
        WireFormat::OpenAiChat
            | WireFormat::OpenAiResponses
            | WireFormat::OpenAiEmbeddings
            | WireFormat::OpenAiImages
    );
    if !cfg.body || !openai || notices.is_empty() {
        return body;
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(mut m)) => {
            m.insert(
                "aigw_notices".into(),
                aigw_core::notice::to_json(notices, full(cfg)),
            );
            serde_json::to_vec(&Value::Object(m)).unwrap_or(body)
        }
        _ => body,
    }
}

/// Hängt die Hinweise an `_meta.aigw.notices` eines MCP-Ergebnisses (vorhandenes `_meta`
/// bleibt erhalten).
pub(crate) fn insert_mcp_meta(cfg: &NoticesConfig, notices: &[Notice], result: &mut Value) {
    if !cfg.headers || notices.is_empty() {
        return;
    }
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    let meta = obj
        .entry("_meta")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let Some(meta) = meta.as_object_mut() else {
        return;
    };
    let aigw = meta
        .entry("aigw")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(aigw) = aigw.as_object_mut() {
        aigw.insert(
            MCP_META_KEY.into(),
            aigw_core::notice::to_json(notices, full(cfg)),
        );
    }
}

/// Hinweise aus `_meta.aigw.notices` eines MCP-Ergebnisses (für den Header der
/// JSON-Antwort).
pub(crate) fn from_mcp_result(result: &Value) -> Vec<Notice> {
    result
        .get("_meta")
        .and_then(|m| m.get("aigw"))
        .and_then(|a| a.get(MCP_META_KEY))
        .and_then(|n| serde_json::from_value(n.clone()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aigw_core::notice::NoticeCode;
    use serde_json::json;

    fn n() -> Vec<Notice> {
        vec![
            Notice::new(NoticeCode::ToolsRemoved)
                .with_count(1)
                .with_items(["exec"]),
        ]
    }

    #[test]
    fn headers_on_off_and_detail() {
        let mut h = HeaderMap::new();
        apply_headers(&NoticesConfig::default(), &n(), &mut h);
        assert_eq!(
            h.get(NOTICE_HEADER).unwrap(),
            "tools-removed; count=1; items=\"exec\""
        );
        let codes = NoticesConfig {
            detail: NoticeDetail::Codes,
            ..NoticesConfig::default()
        };
        let mut h = HeaderMap::new();
        apply_headers(&codes, &n(), &mut h);
        assert_eq!(h.get(NOTICE_HEADER).unwrap(), "tools-removed; count=1");
        let off = NoticesConfig {
            headers: false,
            ..NoticesConfig::default()
        };
        let mut h = HeaderMap::new();
        apply_headers(&off, &n(), &mut h);
        assert!(h.is_empty());
    }

    #[test]
    fn body_only_when_enabled_and_openai() {
        let body = br#"{"id":"x"}"#.to_vec();
        let on = NoticesConfig {
            body: true,
            ..NoticesConfig::default()
        };
        assert_eq!(
            insert_body(
                &NoticesConfig::default(),
                WireFormat::OpenAiChat,
                &n(),
                body.clone()
            ),
            body
        );
        assert_eq!(
            insert_body(&on, WireFormat::AnthropicMessages, &n(), body.clone()),
            body
        );
        let out: Value =
            serde_json::from_slice(&insert_body(&on, WireFormat::OpenAiChat, &n(), body)).unwrap();
        assert_eq!(out["aigw_notices"][0]["code"], "tools-removed");
        assert_eq!(out["aigw_notices"][0]["items"][0], "exec");
    }

    #[test]
    fn mcp_meta_roundtrip() {
        let mut r = json!({"tools": [], "_meta": {"other": 1}});
        insert_mcp_meta(&NoticesConfig::default(), &n(), &mut r);
        assert_eq!(r["_meta"]["other"], 1);
        assert_eq!(r["_meta"]["aigw"]["notices"][0]["code"], "tools-removed");
        assert_eq!(from_mcp_result(&r), n());
        let mut r = json!({"tools": []});
        insert_mcp_meta(
            &NoticesConfig {
                headers: false,
                ..NoticesConfig::default()
            },
            &n(),
            &mut r,
        );
        assert!(r.get("_meta").is_none());
    }
}
