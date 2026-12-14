// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Abkündigungs-Header der Datenebene (AIGW-168, [`aigw_core::deprecations`]):
//! `Deprecation`, `Sunset`, `Link; rel="deprecation"`, `x-aigw-upstream-deprecated` und eine
//! Warnung im Log – einmal je Ziel und Prozess.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use aigw_core::deprecations::Deprecation;
use axum::http::{HeaderMap, HeaderName, HeaderValue};

/// Antwort-Header mit Ziel, Abschaltdatum und Ersatz.
pub const UPSTREAM_DEPRECATED_HEADER: &str = "x-aigw-upstream-deprecated";

fn warned() -> &'static Mutex<HashSet<String>> {
    static W: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    W.get_or_init(Mutex::default)
}

/// Setzt die Header und warnt beim ersten Treffer des Ziels.
pub(crate) fn apply(d: &Deprecation, model: &str, h: &mut HeaderMap) {
    let subject = d.subject_name(model);
    let first = warned()
        .lock()
        .map(|mut w| w.insert(format!("{}:{subject}", d.provider.as_str())))
        .unwrap_or(false);
    if first {
        tracing::warn!(
            provider = d.provider.as_str(),
            subject = %subject,
            sunset = %d.sunset,
            replacement = d.replacement,
            "Abgekündigt beim Anbieter – vor der Abschaltung umstellen"
        );
    }
    let mut set = |name: &'static str, v: String| {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(HeaderName::from_static(name), v);
        }
    };
    set("deprecation", d.deprecation_header());
    set("sunset", d.sunset_header());
    set(UPSTREAM_DEPRECATED_HEADER, d.info_header(model));
    if let Ok(v) = HeaderValue::from_str(&d.link_header()) {
        h.append(axum::http::header::LINK, v);
    }
}
