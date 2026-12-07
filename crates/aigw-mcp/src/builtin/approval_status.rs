// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Werkzeug `approval_status` des eingebauten Servers `aigw` (AIGW-140).
//!
//! Ein Agent, dessen Aufruf eine Freigabe braucht, fragt hier den Zustand **seines** Antrags ab
//! bzw. wartet darauf (Long-Poll bis zur Entscheidung oder `waitSecs`), statt den Aufruf blind
//! zu wiederholen. Ausgeführt wird weiterhin **nur** durch die Wiederholung des identischen
//! Aufrufs (genau einmal) – dieses Werkzeug liest nur.
//!
//! Dieses Modul enthält das Werkzeug-Schema, die Eingabeprüfung und die Darstellung des
//! Ergebnisses. Lesen, Warten und Zugriffsprüfung (gleiche Bindung) erledigt `aigw-proxy`
//! (`mcp/approval_status.rs`), denn nur dort sind Lauf, Key und Datenbank bekannt.

pub use aigw_core::approvals::rfc3339_ms;
use aigw_core::approvals::{ApprovalState, ApprovalStatus};
use aigw_core::resource::Id;
use serde_json::{Value, json};

/// Name des Werkzeugs.
pub const TOOL: &str = "approval_status";

/// Einstufung (AIGW-130): liest nur Metadaten des Gateways → `internal`.
pub const SOURCE: &str = "internal";
/// Einstufung (AIGW-130): nur lesen → `read`.
pub const EFFECT: &str = "read";

/// Geprüfte Eingabe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input {
    /// Antrag.
    pub approval_id: Id,
    /// Wartezeit in Sekunden (auf die Obergrenze gekürzt).
    pub wait_secs: u64,
}

/// Prüft `{approvalId, waitSecs?}`; `waitSecs` über `max_wait_secs` wird gekürzt.
pub fn parse_input(args: &Value, max_wait_secs: u64) -> Result<Input, String> {
    let Some(obj) = args.as_object() else {
        return Err("Argumente müssen ein Objekt sein".into());
    };
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "approvalId" | "waitSecs"))
    {
        return Err(format!("unbekanntes Feld {k:?}"));
    }
    let id = obj
        .get("approvalId")
        .and_then(Value::as_str)
        .ok_or("approvalId fehlt (Text)")?;
    let approval_id = Id::parse_str(id).map_err(|_| "approvalId ist keine UUID")?;
    let wait_secs = match obj.get("waitSecs") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .or_else(|| {
                v.as_f64()
                    .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= 1e9)
                    .map(|f| f as u64)
            })
            .ok_or("waitSecs: ganze Zahl ≥ 0")?,
    };
    Ok(Input {
        approval_id,
        wait_secs: wait_secs.min(max_wait_secs),
    })
}

/// Werkzeug-Beschreibung für `tools/list`.
pub fn descriptor(max_wait_secs: u64) -> Value {
    json!({
        "name": TOOL,
        "title": "Status einer Freigabe",
        "description": format!(
            "Liefert den Status eines eigenen Freigabeantrags (approvalId aus einer Antwort \
             mit code approval_required) und wartet auf Wunsch bis zu waitSecs Sekunden \
             (höchstens {max_wait_secs}) auf die Entscheidung. Führt nichts aus: Nach \
             status approved den ursprünglichen Aufruf mit identischen Argumenten genau einmal \
             wiederholen. Bei rejected nicht wiederholen."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "approvalId": {"type": "string", "format": "uuid",
                               "description": "ID des Freigabeantrags"},
                "waitSecs": {
                    "type": "integer", "minimum": 0, "maximum": max_wait_secs,
                    "description": "Höchstens so lange auf eine Entscheidung warten (0 = sofort antworten)"
                }
            },
            "required": ["approvalId"],
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "_meta": { "aigw/source": SOURCE, "aigw/effect": EFFECT },
    })
}

/// Werkzeugfehler (`isError`, für das Modell lesbar).
pub fn tool_error(code: &str, text: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": true,
        "_meta": {"aigw": {"code": code}},
    })
}

/// Antrag unbekannt oder aus einer anderen Bindung (gleiche Antwort – kein Existenz-Leak).
pub fn not_found(id: Id) -> Value {
    tool_error(
        "approval_not_found",
        &format!("Freigabeantrag {id} nicht gefunden (nur eigene Anträge dieses Laufs bzw. Keys)."),
    )
}

/// Hinweis für das Modell je Zustand.
pub fn hint(s: &ApprovalState) -> String {
    match s.status {
        ApprovalStatus::Pending => format!(
            "Wartet auf die Entscheidung eines Menschen (gültig bis {}). Erneut mit waitSecs \
             abfragen; den ursprünglichen Aufruf erst nach status approved wiederholen.",
            rfc3339_ms(s.expires_at_ms)
        ),
        ApprovalStatus::Approved => format!(
            "Freigegeben – identischen Aufruf jetzt wiederholen: Tool {} des Servers {} mit \
             genau denselben Argumenten. Er wird genau einmal ausgeführt.",
            s.tool, s.server
        ),
        ApprovalStatus::Rejected => format!(
            "Abgelehnt{}. Diesen Aufruf nicht wiederholen.",
            s.comment
                .as_deref()
                .map(|c| format!(": {c}"))
                .unwrap_or_default()
        ),
        ApprovalStatus::Executed => "Bereits ausgeführt. Ein weiterer identischer Aufruf \
                                     braucht einen neuen Antrag."
            .into(),
        ApprovalStatus::Expired => "Abgelaufen ohne Ausführung. Ein erneuter Aufruf erzeugt \
                                    einen neuen Antrag."
            .into(),
    }
}

/// Ergebnis für einen gefundenen Antrag (ohne Argumente und Personenangaben).
/// `waited_ms`: tatsächlich gewartet; `note`: Zusatzhinweis (z. B. Warteplätze belegt).
pub fn render(s: &ApprovalState, waited_ms: u64, note: Option<&str>) -> Value {
    let mut text = format!(
        "Freigabeantrag {}: {} – {}",
        s.id,
        s.status.as_str(),
        hint(s)
    );
    if let Some(n) = note {
        text.push(' ');
        text.push_str(n);
    }
    let data = json!({
        "approvalId": s.id,
        "status": s.status.as_str(),
        "comment": s.comment,
        "decidedAt": s.decided_at_ms.map(rfc3339_ms),
        "expiresAt": rfc3339_ms(s.expires_at_ms),
        "executedAt": s.executed_at_ms.map(rfc3339_ms),
        "server": s.server,
        "tool": s.tool,
        "argsHash": s.args_hash,
        "hint": hint(s),
        "waitedMs": waited_ms,
    });
    let mut meta = data.clone();
    meta["code"] = json!("approval_status");
    if let Some(n) = note {
        meta["note"] = json!(n);
    }
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": data,
        "isError": false,
        "_meta": {"aigw": meta, "aigw/source": SOURCE, "aigw/effect": EFFECT},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(status: ApprovalStatus) -> ApprovalState {
        ApprovalState {
            id: Id::nil(),
            status,
            server: "gh".into(),
            tool: "create_issue".into(),
            args_hash: "ab".into(),
            expires_at_ms: 1_700_000_000_000,
            decided_at_ms: Some(1_699_999_999_000),
            comment: Some("zu riskant".into()),
            executed_at_ms: None,
            run_revoked: false,
        }
    }

    #[test]
    fn input_parsing() {
        let id = Id::now_v7();
        let i = parse_input(&json!({"approvalId": id.to_string()}), 60).unwrap();
        assert_eq!(i.wait_secs, 0);
        assert_eq!(i.approval_id, id);
        let i = parse_input(&json!({"approvalId": id.to_string(), "waitSecs": 600}), 60).unwrap();
        assert_eq!(i.wait_secs, 60, "auf die Obergrenze gekürzt");
        let i = parse_input(&json!({"approvalId": id.to_string(), "waitSecs": 5.0}), 60).unwrap();
        assert_eq!(i.wait_secs, 5);
        for bad in [
            json!({}),
            json!({"approvalId": "x"}),
            json!({"approvalId": id.to_string(), "waitSecs": -1}),
            json!({"approvalId": id.to_string(), "waitSecs": 1.5}),
            json!({"approvalId": id.to_string(), "waitSecs": "5"}),
            json!({"approvalId": id.to_string(), "arguments": {}}),
            json!([]),
        ] {
            assert!(parse_input(&bad, 60).is_err(), "{bad}");
        }
    }

    #[test]
    fn render_has_no_arguments_and_hints() {
        let r = render(&state(ApprovalStatus::Approved), 1200, None);
        assert_eq!(r["isError"], false);
        assert_eq!(r["structuredContent"]["status"], "approved");
        assert_eq!(r["_meta"]["aigw"]["code"], "approval_status");
        assert!(r.get("arguments").is_none());
        assert!(r["structuredContent"].get("arguments").is_none());
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("identischen Aufruf jetzt wiederholen")
        );
        let r = render(&state(ApprovalStatus::Rejected), 0, Some("x"));
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("zu riskant")
        );
        assert_eq!(r["_meta"]["aigw"]["note"], "x");
        let d = descriptor(60);
        assert_eq!(d["_meta"]["aigw/source"], "internal");
        assert_eq!(d["_meta"]["aigw/effect"], "read");
        assert_eq!(d["inputSchema"]["properties"]["waitSecs"]["maximum"], 60);
    }
}
