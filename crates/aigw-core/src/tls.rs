// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! TLS-Schlüsselaustausch und TLS-Listener (AIGW-148, `docs/konzept/21-post-quanten.md`).
//!
//! - `tls.key_exchange` ([`KeyExchange`]): welche Gruppen SymphonAI im TLS-Handshake anbietet
//!   bzw. annimmt – hybrid post-quanten-sicher `X25519MLKEM768` (RFC 10024, ML-KEM nach
//!   FIPS 203) bevorzugt, ausschließlich oder gar nicht. Die Krypto selbst kommt aus rustls mit
//!   aws-lc-rs; hier steht nur die Auswahl.
//! - `server.data.tls` / `server.control.tls` ([`ListenerTls`]): optional TLS direkt am
//!   Listener (Zertifikat und Schlüssel als PEM-Dateien) statt nur hinter einem Reverse Proxy.
//! - Handshake-Zähler je Richtung und ausgehandelter Gruppe ([`record_handshake`]) für
//!   `/metrics` (`aigw_tls_handshakes_total`) und die Admin-UI. Diese Datei kennt rustls nicht
//!   (`aigw-core` bleibt frei von TLS-Crates); die Gruppen kommen als Namen.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Schlüsselaustausch im TLS-Handshake (`tls.key_exchange`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchange {
    /// `X25519MLKEM768` zuerst, klassische Gruppen (`X25519`, `secp256r1`, `secp384r1`) als
    /// Rückfall für Gegenstellen ohne ML-KEM (Standard).
    #[default]
    HybridPreferred,
    /// Nur `X25519MLKEM768` und nur TLS 1.3: Gegenstellen ohne ML-KEM scheitern im Handshake.
    HybridOnly,
    /// Nur klassische Gruppen (`X25519`, `secp256r1`, `secp384r1`), z. B. für Middleboxes, die
    /// große ClientHellos nicht vertragen.
    Classic,
}

impl KeyExchange {
    /// Name wie in der Konfiguration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HybridPreferred => "hybrid-preferred",
            Self::HybridOnly => "hybrid-only",
            Self::Classic => "classic",
        }
    }

    /// Angebotene Gruppen in Reihenfolge der Präferenz (IANA-Namen).
    pub fn groups(self) -> &'static [&'static str] {
        match self {
            Self::HybridPreferred => &[X25519MLKEM768, "X25519", "secp256r1", "secp384r1"],
            Self::HybridOnly => &[X25519MLKEM768],
            Self::Classic => &["X25519", "secp256r1", "secp384r1"],
        }
    }

    /// TLS 1.2 erlaubt? (`hybrid-only`: nein – ML-KEM gibt es nur in TLS 1.3.)
    pub fn allows_tls12(self) -> bool {
        self != Self::HybridOnly
    }
}

/// Name der hybriden Gruppe (IANA, Codepoint `0x11EC`).
pub const X25519MLKEM768: &str = "X25519MLKEM768";

/// Abschnitt `tls:` der Startkonfiguration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Schlüsselaustausch für TLS-Listener und alle ausgehenden Verbindungen über den
    /// gemeinsamen Outbound-Client (Anbieter, MCP-Upstreams, Webhooks, OIDC/JWKS, OTLP).
    /// Redis folgt dem Wert aus YAML/Umgebung, Postgres (sqlx) immer `hybrid-preferred`.
    pub key_exchange: KeyExchange,
}

/// TLS am Listener (`server.data.tls`, `server.control.tls`): beide Dateien oder keine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenerTls {
    /// Zertifikatskette (PEM, Blatt zuerst).
    pub cert_file: Option<PathBuf>,
    /// Privater Schlüssel (PEM: PKCS#8, PKCS#1 oder SEC1).
    pub key_file: Option<PathBuf>,
}

impl ListenerTls {
    /// TLS an diesem Listener?
    pub fn enabled(&self) -> bool {
        self.cert_file.is_some()
    }

    /// Beide Dateien oder keine; `name` ist der YAML-Pfad (für die Meldung).
    pub fn validate(&self, name: &str) -> Result<(), String> {
        match (&self.cert_file, &self.key_file) {
            (Some(_), Some(_)) | (None, None) => Ok(()),
            _ => Err(format!(
                "{name}: cert_file und key_file nur zusammen angeben"
            )),
        }
    }
}

/// Richtung eines TLS-Handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client → SymphonAI (TLS-Listener).
    Inbound,
    /// SymphonAI → Upstream (Outbound-Client).
    Outbound,
}

impl Direction {
    /// Wert des Labels `direction`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

/// Gruppen mit eigenem Zähler; alles andere zählt als `other`. `none`: Handshake ohne
/// Schlüsselaustausch (TLS-1.2-Wiederaufnahme).
pub const COUNTED_GROUPS: &[&str] = &[
    X25519MLKEM768,
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "X25519",
    "secp256r1",
    "secp384r1",
    "other",
    "none",
];

const N: usize = COUNTED_GROUPS.len();

static HANDSHAKES: [[AtomicU64; N]; 2] = [const { [const { AtomicU64::new(0) }; N] }; 2];
static FAILURES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn dir_index(d: Direction) -> usize {
    match d {
        Direction::Inbound => 0,
        Direction::Outbound => 1,
    }
}

/// Ist `group` hybrid bzw. post-quanten-sicher (enthält ML-KEM)?
pub fn is_post_quantum(group: &str) -> bool {
    group.contains("MLKEM")
}

/// Zählt einen erfolgreichen Handshake mit der ausgehandelten Gruppe (`None`: keine, etwa bei
/// TLS-1.2-Wiederaufnahme).
pub fn record_handshake(dir: Direction, group: Option<&str>) {
    let name = group.unwrap_or("none");
    let idx = COUNTED_GROUPS
        .iter()
        .position(|g| *g == name)
        .unwrap_or(N - 2);
    HANDSHAKES[dir_index(dir)][idx].fetch_add(1, Relaxed);
}

/// Zählt einen gescheiterten Handshake (eingehend: z. B. Client ohne ML-KEM bei
/// `hybrid-only`).
pub fn record_failure(dir: Direction) {
    FAILURES[dir_index(dir)].fetch_add(1, Relaxed);
}

/// Zählerstand einer Richtung.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeCounts {
    /// Gruppe → erfolgreiche Handshakes seit dem Start (nur Gruppen mit Zählerstand > 0).
    pub groups: BTreeMap<String, u64>,
    /// Davon mit hybrider (post-quanten-sicherer) Gruppe.
    pub post_quantum: u64,
    /// Alle erfolgreichen Handshakes.
    pub total: u64,
    /// Gescheiterte Handshakes (nur eingehend gezählt).
    pub failed: u64,
}

/// Zählerstand einer Richtung seit dem Start.
pub fn handshake_counts(dir: Direction) -> HandshakeCounts {
    let d = dir_index(dir);
    let mut out = HandshakeCounts {
        failed: FAILURES[d].load(Relaxed),
        ..HandshakeCounts::default()
    };
    for (i, g) in COUNTED_GROUPS.iter().enumerate() {
        let n = HANDSHAKES[d][i].load(Relaxed);
        if n == 0 {
            continue;
        }
        out.total += n;
        if is_post_quantum(g) {
            out.post_quantum += n;
        }
        out.groups.insert((*g).to_owned(), n);
    }
    out
}

/// Prometheus-Textformat: `aigw_tls_handshakes_total{direction,group}` und
/// `aigw_tls_handshake_failures_total{direction}`.
pub fn render_prometheus(out: &mut String) {
    let name = "aigw_tls_handshakes_total";
    let _ = writeln!(
        out,
        "# HELP {name} Erfolgreiche TLS-Handshakes je Richtung und ausgehandelter \
         Schlüsselaustausch-Gruppe (X25519MLKEM768 = hybrid post-quanten-sicher)\n\
         # TYPE {name} counter"
    );
    for dir in [Direction::Inbound, Direction::Outbound] {
        for (i, g) in COUNTED_GROUPS.iter().enumerate() {
            let _ = writeln!(
                out,
                "{name}{{direction=\"{}\",group=\"{g}\"}} {}",
                dir.as_str(),
                HANDSHAKES[dir_index(dir)][i].load(Relaxed)
            );
        }
    }
    let name = "aigw_tls_handshake_failures_total";
    let _ = writeln!(
        out,
        "# HELP {name} Gescheiterte TLS-Handshakes an den Listenern (z. B. Client ohne \
         X25519MLKEM768 bei tls.key_exchange: hybrid-only)\n# TYPE {name} counter"
    );
    let _ = writeln!(
        out,
        "{name}{{direction=\"inbound\"}} {}",
        FAILURES[0].load(Relaxed)
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn key_exchange_names_and_groups() {
        for (k, s) in [
            (KeyExchange::HybridPreferred, "\"hybrid-preferred\""),
            (KeyExchange::HybridOnly, "\"hybrid-only\""),
            (KeyExchange::Classic, "\"classic\""),
        ] {
            assert_eq!(serde_json::to_string(&k).unwrap(), s);
            assert_eq!(format!("\"{}\"", k.as_str()), s);
        }
        assert_eq!(KeyExchange::default(), KeyExchange::HybridPreferred);
        assert_eq!(KeyExchange::HybridPreferred.groups()[0], X25519MLKEM768);
        assert_eq!(KeyExchange::HybridOnly.groups(), &[X25519MLKEM768]);
        assert!(
            !KeyExchange::Classic
                .groups()
                .iter()
                .any(|g| is_post_quantum(g))
        );
        assert!(!KeyExchange::HybridOnly.allows_tls12());
        assert!(serde_json::from_str::<KeyExchange>("\"pq\"").is_err());
    }

    #[test]
    fn listener_tls_needs_both_files() {
        assert!(ListenerTls::default().validate("x").is_ok());
        let half = ListenerTls {
            cert_file: Some("c.pem".into()),
            key_file: None,
        };
        assert!(
            half.validate("server.data.tls")
                .unwrap_err()
                .contains("server.data.tls")
        );
        let both = ListenerTls {
            key_file: Some("k.pem".into()),
            ..half
        };
        assert!(both.validate("x").is_ok() && both.enabled());
    }

    #[test]
    fn counts_and_prometheus() {
        let before = handshake_counts(Direction::Outbound);
        record_handshake(Direction::Outbound, Some(X25519MLKEM768));
        record_handshake(Direction::Outbound, Some("X25519"));
        record_handshake(Direction::Outbound, Some("brainpoolP256r1"));
        record_handshake(Direction::Outbound, None);
        let after = handshake_counts(Direction::Outbound);
        assert_eq!(after.total - before.total, 4);
        assert_eq!(after.post_quantum - before.post_quantum, 1);
        assert!(after.groups["other"] >= 1 && after.groups["none"] >= 1);
        record_failure(Direction::Inbound);
        let mut out = String::new();
        render_prometheus(&mut out);
        assert!(out.contains(
            "aigw_tls_handshakes_total{direction=\"outbound\",group=\"X25519MLKEM768\"}"
        ));
        assert!(out.contains("# TYPE aigw_tls_handshake_failures_total counter"));
    }
}
