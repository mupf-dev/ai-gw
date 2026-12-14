// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Abkündigungen der Anbieter (AIGW-168): Modelle und Endpunkte, die ein Anbieter abgekündigt
//! hat. Trifft eine Anfrage ein solches Ziel, setzt die Datenebene die Antwort-Header
//! `Deprecation` (RFC 9745), `Sunset` (RFC 8594), `Link; rel="deprecation"` und
//! `x-aigw-upstream-deprecated` und warnt einmal je Ziel im Log
//! (`server.data.deprecation_headers`).
//!
//! Die Tabelle ist gepflegt und mit Quelle belegt; aufgenommen wird nur, was auf der offiziellen
//! Abkündigungsseite des Anbieters steht.

use time::{Date, Month, Weekday};

use crate::types::ProviderKind;

/// Abgekündigtes Ziel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// Modell beim Anbieter (exakter Name, ohne Groß-/Kleinschreibung).
    Model(&'static [&'static str]),
    /// Endpunkt des Anbieters (Pfad wie `/v1/audio/translations`).
    Endpoint(&'static str),
}

/// Eine Abkündigung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deprecation {
    /// Anbieter.
    pub provider: ProviderKind,
    /// Betroffenes Modell bzw. betroffener Endpunkt.
    pub subject: Subject,
    /// Bekanntgabe (`Deprecation`).
    pub announced: Date,
    /// Abschaltung (`Sunset`).
    pub sunset: Date,
    /// Empfohlener Ersatz (Text).
    pub replacement: &'static str,
    /// Quelle.
    pub link: &'static str,
}

// Nur zur Übersetzungszeit ausgewertet: ein ungültiges Datum bricht den Build ab.
#[allow(clippy::panic)]
const fn d(y: i32, m: Month, day: u8) -> Date {
    match Date::from_calendar_date(y, m, day) {
        Ok(v) => v,
        Err(_) => panic!("ungültiges Datum"),
    }
}

const OPENAI: &str = "https://developers.openai.com/docs/deprecations";
const ANTHROPIC: &str = "https://platform.claude.com/docs/en/about-claude/model-deprecations";

/// Gepflegte Tabelle (Stand 2026-12-14).
pub const BUILTIN: &[Deprecation] = &[
    // OpenAI Audio (AIGW-168).
    Deprecation {
        provider: ProviderKind::OpenAi,
        subject: Subject::Endpoint("/v1/audio/translations"),
        announced: d(2026, Month::August, 26),
        sunset: d(2027, Month::February, 26),
        replacement: "/v1/realtime/translations (gpt-realtime-translate)",
        link: OPENAI,
    },
    Deprecation {
        provider: ProviderKind::OpenAi,
        subject: Subject::Model(&[
            "whisper-1",
            "gpt-4o-transcribe",
            "gpt-4o-mini-transcribe",
            "gpt-4o-mini-transcribe-2025-12-15",
            "gpt-4o-transcribe-diarize",
        ]),
        announced: d(2026, Month::August, 26),
        sunset: d(2027, Month::February, 26),
        replacement: "gpt-transcribe or gpt-live-transcribe",
        link: OPENAI,
    },
    Deprecation {
        provider: ProviderKind::OpenAi,
        subject: Subject::Model(&["gpt-4o-mini-transcribe-2025-03-20"]),
        announced: d(2026, Month::July, 20),
        sunset: d(2027, Month::January, 20),
        replacement: "gpt-4o-mini-transcribe-2025-12-15",
        link: OPENAI,
    },
    Deprecation {
        provider: ProviderKind::OpenAi,
        subject: Subject::Model(&[
            "tts-1",
            "tts-1-hd",
            "gpt-4o-mini-tts",
            "gpt-4o-mini-tts-2025-03-20",
            "gpt-4o-mini-tts-2025-12-15",
        ]),
        announced: d(2026, Month::October, 1),
        sunset: d(2027, Month::January, 6),
        replacement: "gpt-realtime-2.1-mini (Realtime API; not available on /v1/audio/speech)",
        link: OPENAI,
    },
    // Anthropic.
    Deprecation {
        provider: ProviderKind::Anthropic,
        subject: Subject::Model(&["claude-opus-4-5-20251101"]),
        announced: d(2026, Month::November, 23),
        sunset: d(2027, Month::January, 22),
        replacement: "claude-opus-5-5",
        link: ANTHROPIC,
    },
];

/// Abkündigung für das Modell `model` bzw. den Endpunkt `endpoint` beim Anbieter `provider`.
pub fn lookup(
    provider: ProviderKind,
    model: &str,
    endpoint: Option<&str>,
) -> Option<&'static Deprecation> {
    let model = model.trim();
    BUILTIN.iter().find(|e| {
        e.provider == provider
            && match e.subject {
                Subject::Model(names) => names.iter().any(|n| n.eq_ignore_ascii_case(model)),
                Subject::Endpoint(p) => endpoint == Some(p),
            }
    })
}

impl Deprecation {
    /// Name des Ziels für Log und Header.
    pub fn subject_name(&self, model: &str) -> String {
        match self.subject {
            Subject::Model(_) => format!("model {model}"),
            Subject::Endpoint(p) => format!("endpoint {p}"),
        }
    }

    /// Wert für `Deprecation` (RFC 9745: `@` + Unix-Sekunden).
    pub fn deprecation_header(&self) -> String {
        format!(
            "@{}",
            self.announced.midnight().assume_utc().unix_timestamp()
        )
    }

    /// Wert für `Sunset` (RFC 8594: HTTP-Datum).
    pub fn sunset_header(&self) -> String {
        http_date(self.sunset)
    }

    /// Wert für `Link` (`rel="deprecation"`, RFC 9745).
    pub fn link_header(&self) -> String {
        format!("<{}>; rel=\"deprecation\"; type=\"text/html\"", self.link)
    }

    /// Wert für `x-aigw-upstream-deprecated`.
    pub fn info_header(&self, model: &str) -> String {
        format!(
            "{}; sunset={}; replacement={}",
            self.subject_name(model),
            self.sunset,
            self.replacement
        )
    }
}

/// HTTP-Datum (IMF-fixdate) um Mitternacht UTC.
fn http_date(d: Date) -> String {
    let wd = match d.weekday() {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    };
    let mon = match d.month() {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!("{wd}, {:02} {mon} {} 00:00:00 GMT", d.day(), d.year())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn finds_models_and_endpoints() {
        let e = lookup(ProviderKind::OpenAi, "Whisper-1", None).unwrap();
        assert_eq!(e.sunset, d(2027, Month::February, 26));
        assert_eq!(e.sunset_header(), "Fri, 26 Feb 2027 00:00:00 GMT");
        assert_eq!(e.deprecation_header(), "@1787702400");
        let e = lookup(ProviderKind::OpenAi, "tts-1", None).unwrap();
        assert_eq!(e.sunset_header(), "Wed, 06 Jan 2027 00:00:00 GMT");
        assert!(
            lookup(
                ProviderKind::OpenAi,
                "gpt-transcribe",
                Some("/v1/audio/translations")
            )
            .is_some_and(|e| e.subject == Subject::Endpoint("/v1/audio/translations"))
        );
        // Anderer Anbieter, Nachfolger und unbekannte Modelle: nichts.
        assert!(lookup(ProviderKind::AzureOpenAi, "whisper-1", None).is_none());
        assert!(lookup(ProviderKind::OpenAi, "gpt-transcribe", None).is_none());
        assert!(lookup(ProviderKind::Anthropic, "claude-opus-4-5", None).is_none());
        assert!(lookup(ProviderKind::Anthropic, "claude-opus-4-5-20251101", None).is_some());
    }

    #[test]
    fn table_is_consistent() {
        for e in BUILTIN {
            assert!(e.announced < e.sunset, "{e:?}");
            assert!(e.link.starts_with("https://"));
            assert!(!e.replacement.is_empty());
        }
    }
}
