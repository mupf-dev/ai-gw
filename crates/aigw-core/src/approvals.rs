// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Freigabe schreibender Tool-Aufrufe (AIGW-132, `docs/konzept/19-lauf-kontrolle.md` §7).
//!
//! Verlangt eine Regel auf `/mcp tools/call` eine Freigabe, entsteht ein **Freigabeantrag**,
//! gebunden an Lauf (bzw. Key), Server, Tool und den **SHA-256 der kanonischen Argumente**
//! (JSON Canonicalization Scheme, RFC 8785). Ein Mensch gibt frei oder lehnt ab; ruft der
//! Agent danach mit identischen Argumenten erneut auf, wird der Aufruf **genau einmal**
//! ausgeführt (atomarer Verbrauch in der Datenbank).
//!
//! Dieses Modul enthält die reinen Bausteine: Kanonisierung ([`canonical_json`]), Hash
//! ([`args_hash`]), Zustände ([`ApprovalStatus`]) und die Datensätze für die Persistenz
//! ([`NewApproval`], [`ApprovalMatch`]); die Schnittstelle zur Datenbank steht in
//! [`crate::runs::RunStore`].

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::resource::Id;

/// Höchstgröße der kanonischen Argumente eines Antrags (Byte).
pub const MAX_APPROVAL_ARGS_BYTES: usize = 256 * 1024;
/// Höchstlänge eines Kommentars zur Entscheidung.
pub const MAX_COMMENT_LEN: usize = 2048;

/// Zustand eines Freigabeantrags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalStatus {
    /// Wartet auf Entscheidung.
    Pending,
    /// Freigegeben, noch nicht ausgeführt.
    Approved,
    /// Abgelehnt.
    Rejected,
    /// Freigegeben und (einmal) ausgeführt.
    Executed,
    /// Abgelaufen (ohne Entscheidung bzw. ohne Ausführung).
    Expired,
}

impl ApprovalStatus {
    /// Bezeichner (Datenbank, API).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Executed => "executed",
            Self::Expired => "expired",
        }
    }

    /// Gegenstück zu [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            "executed" => Self::Executed,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// Wirksamer Zustand zum Zeitpunkt `now_ms` (offene bzw. freigegebene Anträge laufen ab).
    pub fn effective(self, expires_at_ms: i64, now_ms: i64) -> Self {
        match self {
            Self::Pending | Self::Approved if expires_at_ms <= now_ms => Self::Expired,
            s => s,
        }
    }
}

/// Neuer Freigabeantrag (Datenebene).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApproval {
    /// Antrag (UUIDv7).
    pub id: Id,
    /// Lauf (fehlt: Aufruf ohne Laufkennung, dann an den Key gebunden).
    pub run_id: Option<Id>,
    /// API-Key.
    pub api_key_id: Id,
    /// Name des Keys.
    pub api_key_name: String,
    /// Inhaber des Keys (`ApiKeySpec.user`) – darf nicht selbst freigeben.
    pub api_key_user: Option<String>,
    /// Team (ID).
    pub team_id: Option<Id>,
    /// Team (Name).
    pub team_name: Option<String>,
    /// Organisation (ID).
    pub organization_id: Option<Id>,
    /// Organisation (Name).
    pub organization_name: Option<String>,
    /// Subjekt des Laufs (Mensch, in dessen Auftrag) – darf nicht selbst freigeben.
    pub subject: Option<String>,
    /// Agent.
    pub agent: Option<String>,
    /// Bezug des Auslösers (z. B. Ticket).
    pub trigger_ref: Option<String>,
    /// MCP-Server.
    pub server: String,
    /// Tool (Name beim Upstream).
    pub tool: String,
    /// Kanonische Argumente (RFC 8785).
    pub arguments: String,
    /// SHA-256 der kanonischen Argumente (hex).
    pub args_hash: String,
    /// Einstufung: Quelle.
    pub source: String,
    /// Einstufung: Wirkung.
    pub effect: String,
    /// Entscheidende Regel.
    pub rule: String,
    /// Begründung (Meldung der Regel).
    pub reason: String,
    /// Request-ID des auslösenden Aufrufs.
    pub request_id: Option<String>,
    /// Angelegt (Unix-ms).
    pub created_at_ms: i64,
    /// Ablauf (Unix-ms).
    pub expires_at_ms: i64,
}

impl NewApproval {
    /// Bindung für die Wiedererkennung: Lauf bzw. (ohne Lauf) Key.
    pub fn binding(&self) -> String {
        binding(self.run_id, self.api_key_id)
    }
}

/// Bindung eines Antrags (Lauf bzw. Key).
pub fn binding(run_id: Option<Id>, api_key_id: Id) -> String {
    match run_id {
        Some(r) => format!("run:{r}"),
        None => format!("key:{api_key_id}"),
    }
}

/// Zustand eines Antrags für den Agenten (Werkzeug `approval_status`, AIGW-140) – **ohne**
/// Argumente und ohne Angaben zu Personen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalState {
    /// Antrag.
    pub id: Id,
    /// Wirksamer Zustand (abgelaufene offene/freigegebene Anträge: `expired`).
    pub status: ApprovalStatus,
    /// Server.
    pub server: String,
    /// Tool (Name beim Upstream).
    pub tool: String,
    /// SHA-256 der kanonischen Argumente.
    pub args_hash: String,
    /// Ablauf (Unix-ms).
    pub expires_at_ms: i64,
    /// Entschieden (Unix-ms).
    pub decided_at_ms: Option<i64>,
    /// Kommentar zur Entscheidung.
    pub comment: Option<String>,
    /// Ausgeführt (Unix-ms).
    pub executed_at_ms: Option<i64>,
    /// Der gebundene Lauf ist gesperrt (Not-Aus, Sperre).
    pub run_revoked: bool,
}

/// Zeitpunkt (Unix-ms) als RFC 3339 (leer, falls nicht darstellbar).
pub fn rfc3339_ms(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Bestehender Antrag zu einem Aufruf (gleiche Bindung, Server, Tool, Hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalMatch {
    /// Antrag.
    pub id: Id,
    /// Gespeicherter Zustand (`pending`, `approved`, `rejected`).
    pub status: ApprovalStatus,
    /// Ablauf (Unix-ms).
    pub expires_at_ms: i64,
    /// Entschieden von.
    pub decided_by: Option<String>,
    /// Kommentar zur Entscheidung.
    pub comment: Option<String>,
    /// Neu angelegt (sonst: bestehender Antrag wiederverwendet).
    pub created: bool,
}

// ---------------------------------------------------------------------------------------------
// RFC 8785 (JSON Canonicalization Scheme)
// ---------------------------------------------------------------------------------------------

/// Kanonische Form eines JSON-Werts nach RFC 8785: Objekt-Schlüssel nach UTF-16-Codeeinheiten
/// sortiert, keine Leerzeichen, Zeichenketten minimal maskiert, Zahlen wie ECMAScript
/// `Number.prototype.toString`.
///
/// Abweichung: Ganzzahlen außerhalb von ±2^53 bleiben exakt (JCS würde sie auf `double`
/// runden) – sonst ergäben verschiedene große Zahlen denselben Hash.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v);
    out
}

/// SHA-256 (hex, Kleinbuchstaben) der kanonischen Form.
pub fn args_hash(canonical: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes());
    let mut s = String::with_capacity(64);
    for b in d.as_ref() {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_number(out, n),
        Value::String(s) => write_string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, x);
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, &o[k.as_str()]);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(out: &mut String, n: &serde_json::Number) {
    if let Some(i) = n.as_i64() {
        let _ = write!(out, "{i}");
    } else if let Some(u) = n.as_u64() {
        let _ = write!(out, "{u}");
    } else if let Some(f) = n.as_f64() {
        out.push_str(&es_number(f));
    } else {
        // Ohne `arbitrary_precision` nicht erreichbar.
        out.push_str(&n.to_string());
    }
}

/// ECMAScript `Number.prototype.toString` (ECMA-262 §6.1.6.1.20) für endliche Werte.
fn es_number(f: f64) -> String {
    if f == 0.0 || !f.is_finite() {
        // -0 → "0"; NaN/∞ gibt es in JSON nicht.
        return "0".into();
    }
    let neg = f < 0.0;
    // Kürzeste rundreisefähige Darstellung, z. B. "1.2345e-7".
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    // Wert = 0.d1d2…dk × 10^n
    let n = exp + 1;
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if k <= n && n <= 21 {
        s.push_str(digits);
        for _ in 0..(n - k) {
            s.push('0');
        }
    } else if 0 < n && n <= 21 {
        let (a, b) = digits.split_at(usize::try_from(n).unwrap_or(0));
        s.push_str(a);
        s.push('.');
        s.push_str(b);
    } else if -6 < n && n <= 0 {
        s.push_str("0.");
        for _ in 0..(-n) {
            s.push('0');
        }
        s.push_str(digits);
    } else {
        let e = n - 1;
        let (a, b) = digits.split_at(1);
        s.push_str(a);
        if !b.is_empty() {
            s.push('.');
            s.push_str(b);
        }
        s.push('e');
        s.push(if e < 0 { '-' } else { '+' });
        let _ = write!(s, "{}", e.abs());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn es_numbers() {
        let cases: &[(f64, &str)] = &[
            (1.0, "1"),
            (-1.5, "-1.5"),
            (0.002, "0.002"),
            (0.000001, "0.000001"),
            (1e-7, "1e-7"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (123456789012345680000.0, "123456789012345680000"),
            (1.5e300, "1.5e+300"),
            (4.5, "4.5"),
            (-0.0, "0"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (333_333_333.333_333_3, "333333333.3333333"),
            (0.1 + 0.2, "0.30000000000000004"),
        ];
        for (f, want) in cases {
            assert_eq!(es_number(*f), *want, "{f:e}");
        }
    }

    #[test]
    fn canonical_rfc8785_example() {
        // Beispiel aus RFC 8785 §3.2.2 (Zahlen, Zeichenketten, Sortierung).
        let v: Value = serde_json::from_str(
            r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],
               "string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
               "literals":[null,true,false]}"#,
        )
        .unwrap();
        assert_eq!(
            canonical_json(&v),
            r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#
        );
    }

    #[test]
    fn utf16_key_order_and_hash() {
        // RFC 8785 §3.2.3: Sortierung nach UTF-16-Codeeinheiten.
        let v: Value = serde_json::from_str(
            r#"{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}"#,
        )
        .unwrap();
        let c = canonical_json(&v);
        let keys: Vec<String> = serde_json::from_str::<serde_json::Map<String, Value>>(&c)
            .unwrap()
            .into_iter()
            .map(|(_, v)| v.as_str().unwrap().to_owned())
            .collect();
        // serde_json::Map sortiert selbst – Reihenfolge daher direkt im Text prüfen.
        let pos = |s: &str| c.find(s).unwrap();
        assert!(pos("Carriage") < pos("One"));
        assert!(pos("One") < pos("Control"));
        assert!(pos("Control") < pos("Latin"));
        assert!(pos("Latin") < pos("Euro"));
        assert!(pos("Euro") < pos("Emoji"));
        assert!(pos("Emoji") < pos("Hebrew"));
        assert_eq!(keys.len(), 7);
        // Gleiche Bedeutung → gleicher Hash, andere Werte → anderer Hash.
        let a = canonical_json(&json!({"b": 1, "a": [1.0, "x"]}));
        let b = canonical_json(&serde_json::from_str(r#"{ "a" : [1, "x"], "b" : 1.0 }"#).unwrap());
        assert_eq!(a, b);
        assert_eq!(args_hash(&a), args_hash(&b));
        assert_ne!(
            args_hash(&a),
            args_hash(&canonical_json(&json!({"b": 2, "a": [1, "x"]})))
        );
        assert_eq!(args_hash("").len(), 64);
        assert_eq!(
            args_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Große Ganzzahlen bleiben exakt.
        assert_ne!(
            canonical_json(&json!(9_007_199_254_740_993_u64)),
            canonical_json(&json!(9_007_199_254_740_992_u64))
        );
    }

    #[test]
    fn status_effective() {
        assert_eq!(
            ApprovalStatus::Pending.effective(10, 10),
            ApprovalStatus::Expired
        );
        assert_eq!(
            ApprovalStatus::Approved.effective(11, 10),
            ApprovalStatus::Approved
        );
        assert_eq!(
            ApprovalStatus::Executed.effective(1, 10),
            ApprovalStatus::Executed
        );
        for s in ["pending", "approved", "rejected", "executed", "expired"] {
            assert_eq!(ApprovalStatus::parse(s).unwrap().as_str(), s);
        }
        assert_eq!(binding(None, uuid::Uuid::nil()).len(), 40);
    }
}
