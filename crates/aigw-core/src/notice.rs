// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Hinweise an die Anwendung (AIGW-177, E56): Eingriffe des Gateways, die eine Anfrage oder
//! Antwort **verändern, ohne sie abzulehnen** – entfernte Tools, verworfene Parameter,
//! maskierte Inhalte usw.
//!
//! - **Sammelstelle je Anfrage** ([`Notices`]): geteilt (`Arc`), wie
//!   [`crate::observe::GuardrailHits`]. Gleiche Hinweise (Code + Quelle) werden zusammengefasst.
//! - **Erfassen ohne Durchreichen** ([`scope`], [`emit`]): Die Pipeline führt jede Anfrage in
//!   einem Task-Local-Bereich aus; Stellen tief im Aufrufpfad (Anbieter-Adapter über
//!   [`emit_losses`], Tool-Richtlinien) melden dort, ohne dass Signaturen sich ändern. Außerhalb
//!   eines Bereichs ist [`emit`] wirkungslos.
//! - **Ausgabe** ([`header_values`]): je Hinweis ein Wert des Headers `x-aigw-notice`
//!   (`<code>[; count=<n>][; source="…"][; items="a,b"]`); dazu Request-Log, Metrik
//!   `aigw_notices_total{code}` ([`metrics`]) und Span-Ereignis. Nie Inhalte: nur Namen von
//!   Tools/Parametern, Plugins, Kategorien und Zähler.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::wire::Losses;

/// Name des Antwort-Headers (je Hinweis ein Wert).
pub const NOTICE_HEADER: &str = "x-aigw-notice";
/// Schlüssel im `_meta`-Objekt von MCP-Ergebnissen (`_meta.aigw.notices`, Muster aus E23).
pub const MCP_META_KEY: &str = "notices";
/// Höchstzahl Hinweise je Anfrage (weitere werden verworfen und gezählt).
pub const MAX_NOTICES: usize = 16;
/// Höchstzahl Einträge in `items` je Hinweis.
pub const MAX_ITEMS: usize = 20;
/// Höchstlänge eines Header-Werts (Bytes); längere `items` werden gekürzt (`…`).
pub const MAX_HEADER_VALUE: usize = 512;

/// Art eines Hinweises (feste Codes, kebab-case).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum NoticeCode {
    /// Tools der Anfrage durch Tool-Richtlinie entfernt (`block-strip` bzw. nicht freigegeben).
    ToolsRemoved,
    /// `tool_choice` angepasst (erzwungenes Tool entfernt → `auto`; keine Tools mehr → entfällt).
    ToolChoiceChanged,
    /// Tool-Aufruf des Modells unterbunden (zusätzlich `x-aigw-guardrail: tool-policy`).
    ToolCallBlocked,
    /// Gesperrte Tools aus `/mcp tools/list` ausgeblendet.
    ToolsHidden,
    /// Parameter bei der Übersetzung für den Anbieter verworfen oder angepasst.
    ParamsDropped,
    /// Unbekannte Felder bei der Übersetzung verworfen (Anfrage oder Antwort).
    FieldsDropped,
    /// `anthropic-beta`-Kennungen des Clients verworfen (`settings.clientBetas`).
    BetasDropped,
    /// Inhalte maskiert, geschwärzt oder pseudonymisiert (PII-Guardrail).
    ContentMasked,
    /// Inhalte verändert (z. B. unsichtbare Zeichen entfernt, Links entschärft).
    ContentModified,
    /// Antwort wegen Schema-Prüfung neu angefordert.
    OutputRetried,
    /// Parameter durch Plugin gesetzt, überschrieben oder gedeckelt (`request-transform`).
    ParamsChanged,
    /// Reasoning des Modells nicht ausgegeben (`exposeReasoning: false`).
    ReasoningHidden,
}

impl NoticeCode {
    /// Alle Codes (Reihenfolge der Metrik).
    pub const ALL: [Self; 12] = [
        Self::ToolsRemoved,
        Self::ToolChoiceChanged,
        Self::ToolCallBlocked,
        Self::ToolsHidden,
        Self::ParamsDropped,
        Self::FieldsDropped,
        Self::BetasDropped,
        Self::ContentMasked,
        Self::ContentModified,
        Self::OutputRetried,
        Self::ParamsChanged,
        Self::ReasoningHidden,
    ];

    /// Bezeichner (kebab-case).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolsRemoved => "tools-removed",
            Self::ToolChoiceChanged => "tool-choice-changed",
            Self::ToolCallBlocked => "tool-call-blocked",
            Self::ToolsHidden => "tools-hidden",
            Self::ParamsDropped => "params-dropped",
            Self::FieldsDropped => "fields-dropped",
            Self::BetasDropped => "betas-dropped",
            Self::ContentMasked => "content-masked",
            Self::ContentModified => "content-modified",
            Self::OutputRetried => "output-retried",
            Self::ParamsChanged => "params-changed",
            Self::ReasoningHidden => "reasoning-hidden",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Ein Hinweis (ohne Inhalte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    /// Art.
    pub code: NoticeCode,
    /// Anzahl (z. B. entfernte Tools, maskierte Fundstellen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// Auslöser: Plugin, Anbieterart oder Richtlinie (z. B. `pii`, `anthropic`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Namen (Tools, Parameter, Kategorien) – nie Inhalte; nur bei `detail: full` an den Client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
}

impl Notice {
    /// Hinweis ohne Details.
    pub fn new(code: NoticeCode) -> Self {
        Self {
            code,
            count: None,
            source: None,
            items: Vec::new(),
        }
    }

    /// Mit Anzahl.
    #[must_use]
    pub fn with_count(mut self, n: usize) -> Self {
        self.count = Some(u32::try_from(n).unwrap_or(u32::MAX));
        self
    }

    /// Mit Quelle.
    #[must_use]
    pub fn with_source(mut self, s: impl Into<String>) -> Self {
        self.source = Some(s.into());
        self
    }

    /// Mit Namen.
    #[must_use]
    pub fn with_items<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.items = items.into_iter().map(Into::into).collect();
        self
    }

    /// Fasst `other` (gleicher Code und Quelle) hinein: Anzahlen addieren, Namen vereinigen.
    fn merge(&mut self, other: Notice) {
        self.count = match (self.count, other.count) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (a, b) => a.or(b),
        };
        for i in other.items {
            if self.items.len() >= MAX_ITEMS {
                break;
            }
            if !self.items.contains(&i) {
                self.items.push(i);
            }
        }
    }

    /// Wert für den Header `x-aigw-notice` (sichtbares ASCII; Nicht-ASCII, `"`, `%`, `\`
    /// und Steuerzeichen prozentkodiert). `items` nur bei `full`, gekürzt auf
    /// [`MAX_HEADER_VALUE`].
    pub fn header_value(&self, full: bool) -> String {
        let mut s = self.code.as_str().to_owned();
        if let Some(n) = self.count {
            let _ = write!(s, "; count={n}");
        }
        if let Some(src) = &self.source {
            s.push_str("; source=\"");
            push_escaped(&mut s, src);
            s.push('"');
        }
        if full && !self.items.is_empty() {
            s.push_str("; items=\"");
            // Platz für `%E2%80%A6` (…) und das schließende `"`.
            let budget = MAX_HEADER_VALUE.saturating_sub(s.len() + 10);
            let mut items = String::new();
            for (i, it) in self.items.iter().enumerate() {
                let mut one = String::new();
                if i > 0 {
                    one.push(',');
                }
                push_escaped(&mut one, it);
                if items.len() + one.len() > budget {
                    items.push_str("%E2%80%A6");
                    break;
                }
                items.push_str(&one);
            }
            s.push_str(&items);
            s.push('"');
        }
        s
    }
}

/// Prozentkodiert alles außer sichtbarem ASCII (ohne `"`, `%`, `\`, `,`).
fn push_escaped(out: &mut String, s: &str) {
    for b in s.bytes() {
        if (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b'%' | b'\\' | b',') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Sammelstelle je Anfrage (geteilt; Klone schreiben in dieselbe Liste).
#[derive(Debug, Clone, Default)]
pub struct Notices(Arc<Mutex<Vec<Notice>>>);

impl Notices {
    /// Neue, leere Sammelstelle.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Notice>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Fügt einen Hinweis hinzu (gleicher Code und Quelle → zusammengefasst).
    pub fn push(&self, n: Notice) {
        let mut v = self.lock();
        if let Some(e) = v
            .iter_mut()
            .find(|e| e.code == n.code && e.source == n.source)
        {
            e.merge(n);
        } else if v.len() < MAX_NOTICES {
            v.push(n);
        } else {
            metrics().dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Übersetzungsverluste ([`Losses`]) als `params-dropped` bzw. `fields-dropped`.
    pub fn push_losses(&self, losses: &Losses, source: &str) {
        for (code, items) in classify_losses(losses) {
            let n = items.len();
            self.push(
                Notice::new(code)
                    .with_count(n)
                    .with_source(source)
                    .with_items(items),
            );
        }
    }

    /// Bisherige Hinweise (Kopie).
    pub fn snapshot(&self) -> Vec<Notice> {
        self.lock().clone()
    }

    /// Keine Hinweise?
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Entnimmt alle Hinweise.
    pub fn take(&self) -> Vec<Notice> {
        std::mem::take(&mut *self.lock())
    }
}

/// Ordnet Verluste zu: „unbekannte Felder verworfen“ → `fields-dropped`, sonst
/// `params-dropped`. Doppelte Texte (Retries, Fallbacks) einmal.
fn classify_losses(losses: &Losses) -> Vec<(NoticeCode, Vec<String>)> {
    let mut params = BTreeSet::new();
    let mut fields = BTreeSet::new();
    for l in losses.items() {
        if l.contains("unbekannte Felder") {
            fields.insert(l.clone());
        } else {
            params.insert(l.clone());
        }
    }
    let mut out = Vec::new();
    if !params.is_empty() {
        out.push((NoticeCode::ParamsDropped, params.into_iter().collect()));
    }
    if !fields.is_empty() {
        out.push((NoticeCode::FieldsDropped, fields.into_iter().collect()));
    }
    out
}

tokio::task_local! {
    static CURRENT: Notices;
}

/// Führt `fut` mit `notices` als aktueller Sammelstelle aus ([`emit`]).
pub async fn scope<F: Future>(notices: Notices, fut: F) -> F::Output {
    CURRENT.scope(notices, fut).await
}

/// Aktuelle Sammelstelle (Klon), z. B. für Streams, die nach dem Bereich weiterlaufen.
pub fn current() -> Option<Notices> {
    CURRENT.try_with(Clone::clone).ok()
}

/// Meldet einen Hinweis an die aktuelle Sammelstelle (außerhalb von [`scope`] wirkungslos).
pub fn emit(n: Notice) {
    let _ = CURRENT.try_with(|c| c.push(n));
}

/// Meldet Übersetzungsverluste an die aktuelle Sammelstelle (außerhalb wirkungslos).
pub fn emit_losses(losses: &Losses, source: &str) {
    if losses.is_empty() {
        return;
    }
    let _ = CURRENT.try_with(|c| c.push_losses(losses, source));
}

/// Guardrail-Aktionen, die Inhalte **verändern** (ohne abzulehnen), als Hinweise:
/// `mask`/`redact`/`pseudonymize` → `content-masked`, `strip`/`defang` → `content-modified`,
/// `retry` → `output-retried`. Ablehnungen (`reject`/`block`) und reine Signale
/// (`flag`, `log-only`, `skip`) sind keine Hinweise.
pub fn from_guardrails(hits: &[crate::observe::GuardrailHit]) -> Vec<Notice> {
    let mut out: Vec<Notice> = Vec::new();
    for h in hits {
        let code = match h.action {
            "mask" | "redact" | "pseudonymize" => NoticeCode::ContentMasked,
            "strip" | "defang" => NoticeCode::ContentModified,
            "retry" => NoticeCode::OutputRetried,
            _ => continue,
        };
        let n = Notice {
            code,
            count: Some(h.count),
            source: Some(h.plugin.to_owned()),
            items: vec![h.category.clone()],
        };
        match out
            .iter_mut()
            .find(|e| e.code == n.code && e.source == n.source)
        {
            Some(e) => e.merge(n),
            None => out.push(n),
        }
    }
    out
}

/// Header-Werte für `notices` (leer bei `enabled == false`).
pub fn header_values(notices: &[Notice], full: bool) -> Vec<String> {
    notices.iter().map(|n| n.header_value(full)).collect()
}

/// Notices für JSON (`_meta.aigw.notices` bzw. `aigw_notices`): bei `full == false` ohne
/// `items`.
pub fn to_json(notices: &[Notice], full: bool) -> serde_json::Value {
    let v: Vec<Notice> = notices
        .iter()
        .map(|n| {
            let mut n = n.clone();
            if !full {
                n.items.clear();
            }
            n
        })
        .collect();
    serde_json::to_value(v).unwrap_or_default()
}

/// Zähler `aigw_notices_total{code}` (prozessweit; gezählt bei der Ausgabe an den Client
/// bzw. beim Abschluss der Anfrage, je Hinweis einmal).
#[derive(Debug, Default)]
pub struct NoticeMetrics {
    by_code: [AtomicU64; NoticeCode::ALL.len()],
    /// Wegen [`MAX_NOTICES`] verworfene Hinweise.
    pub dropped: AtomicU64,
}

impl NoticeMetrics {
    /// Zählt `notices`.
    pub fn count(&self, notices: &[Notice]) {
        for n in notices {
            self.by_code[n.code.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Stand je Code.
    pub fn get(&self, code: NoticeCode) -> u64 {
        self.by_code[code.index()].load(Ordering::Relaxed)
    }

    /// Prometheus-Text (`aigw_notices_total`, `aigw_notices_dropped_total`).
    pub fn render_prometheus(&self, out: &mut String) {
        out.push_str(
            "# HELP aigw_notices_total Hinweise an Clients (Eingriffe ohne Ablehnung, x-aigw-notice).\n\
             # TYPE aigw_notices_total counter\n",
        );
        for c in NoticeCode::ALL {
            let n = self.get(c);
            if n > 0 {
                let _ = writeln!(out, "aigw_notices_total{{code=\"{}\"}} {n}", c.as_str());
            }
        }
        let _ = write!(
            out,
            "# HELP aigw_notices_dropped_total Verworfene Hinweise (mehr als {MAX_NOTICES} je Anfrage).\n\
             # TYPE aigw_notices_dropped_total counter\n\
             aigw_notices_dropped_total {}\n",
            self.dropped.load(Ordering::Relaxed)
        );
    }
}

/// Prozessweite Zähler.
pub fn metrics() -> &'static NoticeMetrics {
    static M: OnceLock<NoticeMetrics> = OnceLock::new();
    M.get_or_init(NoticeMetrics::default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::GuardrailHit;

    #[test]
    fn header_value_full_and_codes() {
        let n = Notice::new(NoticeCode::ToolsRemoved)
            .with_count(2)
            .with_source("policy")
            .with_items(["search", "exec"]);
        assert_eq!(
            n.header_value(true),
            "tools-removed; count=2; source=\"policy\"; items=\"search,exec\""
        );
        assert_eq!(
            n.header_value(false),
            "tools-removed; count=2; source=\"policy\""
        );
    }

    #[test]
    fn header_value_escapes_and_truncates() {
        let n = Notice::new(NoticeCode::ParamsDropped).with_items(["temperature ≥ 1 \"x\""]);
        let v = n.header_value(true);
        assert!(v.is_ascii(), "{v}");
        assert!(v.contains("%E2%89%A5") && v.contains("%22x%22"), "{v}");
        assert!(http::HeaderValue::from_str(&v).is_ok());
        let many = Notice::new(NoticeCode::ToolsRemoved)
            .with_items((0..20).map(|i| format!("tool_with_a_rather_long_name_{i}")));
        let v = many.header_value(true);
        assert!(v.len() <= MAX_HEADER_VALUE + 16, "{}", v.len());
        assert!(v.ends_with("%E2%80%A6\""), "{v}");
        assert!(http::HeaderValue::from_str(&v).is_ok());
    }

    #[test]
    fn push_merges_same_code_and_source() {
        let n = Notices::new();
        n.push(
            Notice::new(NoticeCode::ToolsRemoved)
                .with_count(1)
                .with_items(["a"]),
        );
        n.push(
            Notice::new(NoticeCode::ToolsRemoved)
                .with_count(1)
                .with_items(["a", "b"]),
        );
        n.push(Notice::new(NoticeCode::ToolsRemoved).with_source("x"));
        let v = n.snapshot();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].count, Some(2));
        assert_eq!(v[0].items, ["a", "b"]);
    }

    #[test]
    fn limit_counts_dropped() {
        let n = Notices::new();
        let before = metrics().dropped.load(Ordering::Relaxed);
        for i in 0..(MAX_NOTICES + 3) {
            n.push(Notice::new(NoticeCode::ParamsDropped).with_source(format!("s{i}")));
        }
        assert_eq!(n.snapshot().len(), MAX_NOTICES);
        assert!(metrics().dropped.load(Ordering::Relaxed) >= before + 3);
    }

    #[test]
    fn losses_classified() {
        let mut l = Losses::new();
        l.note("temperature/top_p/top_k verworfen");
        l.extra("message", &serde_json::from_str(r#"{"foo":1}"#).unwrap());
        l.note("temperature/top_p/top_k verworfen");
        let n = Notices::new();
        n.push_losses(&l, "anthropic");
        let v = n.snapshot();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].code, NoticeCode::ParamsDropped);
        assert_eq!(v[0].count, Some(1));
        assert_eq!(v[1].code, NoticeCode::FieldsDropped);
        assert_eq!(v[1].source.as_deref(), Some("anthropic"));
    }

    #[test]
    fn guardrail_actions_mapped() {
        let hit = |plugin, category: &str, action, count| GuardrailHit {
            plugin,
            category: category.to_owned(),
            action,
            count,
        };
        let v = from_guardrails(&[
            hit("pii", "email", "mask", 2),
            hit("pii", "iban", "redact", 1),
            hit("prompt-filter", "invisible", "strip", 1),
            hit("prompt-filter", "injection", "flag", 1),
            hit("content-safety", "hate", "reject", 1),
            hit("schema-guard", "schema", "retry", 1),
        ]);
        let codes: Vec<_> = v.iter().map(|n| n.code).collect();
        assert_eq!(
            codes,
            [
                NoticeCode::ContentMasked,
                NoticeCode::ContentModified,
                NoticeCode::OutputRetried
            ]
        );
        assert_eq!(v[0].count, Some(3));
        assert_eq!(v[0].items, ["email", "iban"]);
    }

    #[tokio::test]
    async fn emit_only_inside_scope() {
        emit(Notice::new(NoticeCode::BetasDropped));
        let n = Notices::new();
        scope(n.clone(), async {
            emit(Notice::new(NoticeCode::BetasDropped).with_items(["x"]));
        })
        .await;
        assert_eq!(n.snapshot().len(), 1);
    }

    #[test]
    fn codes_roundtrip_and_index() {
        for (i, c) in NoticeCode::ALL.iter().enumerate() {
            assert_eq!(c.index(), i);
            let v = serde_json::to_value(c).unwrap();
            assert_eq!(v, c.as_str());
            assert_eq!(serde_json::from_value::<NoticeCode>(v).unwrap(), *c);
        }
        let n: Notice = serde_json::from_str(r#"{"code":"tools-removed","count":1}"#).unwrap();
        assert_eq!(n.code, NoticeCode::ToolsRemoved);
        assert!(serde_json::from_str::<Notice>(r#"{"code":"future-thing"}"#).is_err());
    }

    #[test]
    fn metrics_render() {
        let m = NoticeMetrics::default();
        m.count(&[Notice::new(NoticeCode::ToolsHidden)]);
        let mut s = String::new();
        m.render_prometheus(&mut s);
        assert!(s.contains("aigw_notices_total{code=\"tools-hidden\"} 1"));
    }
}
