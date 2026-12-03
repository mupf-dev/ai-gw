// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Prometheus-Metriken des Egress-Proxys (`aigw_egress_*`). Feste Label-Mengen (Art,
//! Entscheidung, Ende), keine Hosts/Keys als Label.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// Art der Verbindung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `CONNECT`-Tunnel.
    Connect,
    /// HTTP-Forwarding.
    Http,
}

/// Ergebnis einer Verbindung (Label `outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Erlaubt und aufgebaut.
    Allowed,
    /// Ohne Anmeldung (`407`).
    AuthMissing,
    /// Anmeldung ungültig (`407`).
    AuthFailed,
    /// Ungültige Proxy-Anfrage (`400`).
    BadRequest,
    /// Port nicht erlaubt (`403`).
    Port,
    /// Kein `allow`-Muster (`403`).
    NotAllowed,
    /// `deny`-Muster (`403`).
    Excluded,
    /// Lauf `sensitive` (`403`).
    RunSensitive,
    /// SSRF-Schutz (`403`).
    Ssrf,
    /// Limit gleichzeitiger Tunnel je Key (`429`).
    Limit,
    /// Ziel nicht erreichbar (`502`).
    UpstreamError,
    /// Zeitlimit beim Verbindungsaufbau (`504`).
    UpstreamTimeout,
    /// SNI passt nicht zum `CONNECT`-Ziel (Tunnel geschlossen).
    SniMismatch,
}

impl Outcome {
    const ALL: [Self; 13] = [
        Self::Allowed,
        Self::AuthMissing,
        Self::AuthFailed,
        Self::BadRequest,
        Self::Port,
        Self::NotAllowed,
        Self::Excluded,
        Self::RunSensitive,
        Self::Ssrf,
        Self::Limit,
        Self::UpstreamError,
        Self::UpstreamTimeout,
        Self::SniMismatch,
    ];

    /// Kurzname (Log und Label).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allow",
            Self::AuthMissing => "auth_missing",
            Self::AuthFailed => "auth_failed",
            Self::BadRequest => "bad_request",
            Self::Port => "port",
            Self::NotAllowed => "not_allowed",
            Self::Excluded => "excluded",
            Self::RunSensitive => "run_sensitive",
            Self::Ssrf => "ssrf",
            Self::Limit => "limit",
            Self::UpstreamError => "upstream_error",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::SniMismatch => "sni_mismatch",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|o| *o == self).unwrap_or(0)
    }
}

/// Wie ein Tunnel endete (Label `cause`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Eine Seite hat geschlossen.
    Closed,
    /// Leerlauf-Zeitlimit.
    Idle,
    /// Höchstdauer erreicht.
    MaxDuration,
    /// Herunterfahren.
    Shutdown,
    /// Lese-/Schreibfehler.
    Error,
}

impl End {
    const ALL: [Self; 5] = [
        Self::Closed,
        Self::Idle,
        Self::MaxDuration,
        Self::Shutdown,
        Self::Error,
    ];

    /// Kurzname.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Idle => "idle",
            Self::MaxDuration => "max_duration",
            Self::Shutdown => "shutdown",
            Self::Error => "error",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|o| *o == self).unwrap_or(0)
    }
}

/// Bucket-Grenzen der Verbindungsdauer (Sekunden).
const DURATION_BOUNDS: [f64; 9] = [0.1, 0.5, 1.0, 5.0, 30.0, 60.0, 300.0, 900.0, 3600.0];

/// Zähler des Egress-Proxys.
#[derive(Debug, Default)]
pub struct EgressMetrics {
    requests: [[AtomicU64; 13]; 2],
    ends: [AtomicU64; 5],
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    active: AtomicI64,
    duration_buckets: [AtomicU64; 9],
    duration_count: AtomicU64,
    duration_sum_us: AtomicU64,
}

impl EgressMetrics {
    /// Verbindung abgeschlossen bzw. abgelehnt.
    pub fn record(&self, kind: Kind, outcome: Outcome, up: u64, down: u64, dur: Duration) {
        let k = usize::from(kind == Kind::Http);
        self.requests[k][outcome.index()].fetch_add(1, Relaxed);
        self.bytes_up.fetch_add(up, Relaxed);
        self.bytes_down.fetch_add(down, Relaxed);
        if outcome == Outcome::Allowed || outcome == Outcome::SniMismatch {
            let s = dur.as_secs_f64();
            for (i, b) in DURATION_BOUNDS.iter().enumerate() {
                if s <= *b {
                    self.duration_buckets[i].fetch_add(1, Relaxed);
                }
            }
            self.duration_count.fetch_add(1, Relaxed);
            self.duration_sum_us
                .fetch_add(u64::try_from(dur.as_micros()).unwrap_or(u64::MAX), Relaxed);
        }
    }

    /// Tunnel beendet.
    pub fn tunnel_end(&self, end: End) {
        self.ends[end.index()].fetch_add(1, Relaxed);
    }

    /// Offene Verbindungen ±1.
    pub(crate) fn active_add(&self, d: i64) {
        self.active.fetch_add(d, Relaxed);
    }

    /// Offene Tunnel/Weiterleitungen.
    pub fn active(&self) -> i64 {
        self.active.load(Relaxed)
    }

    /// Anzahl Verbindungen mit `outcome`.
    pub fn count(&self, kind: Kind, outcome: Outcome) -> u64 {
        self.requests[usize::from(kind == Kind::Http)][outcome.index()].load(Relaxed)
    }

    /// Prometheus-Textformat 0.0.4.
    pub fn render_prometheus(&self, out: &mut String) {
        out.push_str("# HELP aigw_egress_requests_total Verbindungen des Egress-Proxys nach Art und Ergebnis.\n# TYPE aigw_egress_requests_total counter\n");
        for (k, kind) in ["connect", "http"].iter().enumerate() {
            for o in Outcome::ALL {
                let _ = writeln!(
                    out,
                    "aigw_egress_requests_total{{kind=\"{kind}\",outcome=\"{}\"}} {}",
                    o.as_str(),
                    self.requests[k][o.index()].load(Relaxed)
                );
            }
        }
        out.push_str("# HELP aigw_egress_tunnel_end_total Beendete Tunnel nach Ursache.\n# TYPE aigw_egress_tunnel_end_total counter\n");
        for e in End::ALL {
            let _ = writeln!(
                out,
                "aigw_egress_tunnel_end_total{{cause=\"{}\"}} {}",
                e.as_str(),
                self.ends[e.index()].load(Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "# HELP aigw_egress_bytes_total Übertragene Bytes (up = Client→Ziel, down = Ziel→Client).\n# TYPE aigw_egress_bytes_total counter\naigw_egress_bytes_total{{direction=\"up\"}} {}\naigw_egress_bytes_total{{direction=\"down\"}} {}",
            self.bytes_up.load(Relaxed),
            self.bytes_down.load(Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP aigw_egress_active Offene Tunnel und Weiterleitungen.\n# TYPE aigw_egress_active gauge\naigw_egress_active {}",
            self.active.load(Relaxed)
        );
        out.push_str("# HELP aigw_egress_duration_seconds Dauer erlaubter Verbindungen.\n# TYPE aigw_egress_duration_seconds histogram\n");
        for (i, b) in DURATION_BOUNDS.iter().enumerate() {
            let _ = writeln!(
                out,
                "aigw_egress_duration_seconds_bucket{{le=\"{b}\"}} {}",
                self.duration_buckets[i].load(Relaxed)
            );
        }
        let count = self.duration_count.load(Relaxed);
        #[allow(clippy::cast_precision_loss)]
        let sum = self.duration_sum_us.load(Relaxed) as f64 / 1e6;
        let _ = writeln!(
            out,
            "aigw_egress_duration_seconds_bucket{{le=\"+Inf\"}} {count}\naigw_egress_duration_seconds_sum {sum}\naigw_egress_duration_seconds_count {count}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders() {
        let m = EgressMetrics::default();
        m.record(
            Kind::Connect,
            Outcome::Allowed,
            10,
            20,
            Duration::from_millis(200),
        );
        m.record(Kind::Http, Outcome::NotAllowed, 0, 0, Duration::ZERO);
        m.tunnel_end(End::Idle);
        let mut s = String::new();
        m.render_prometheus(&mut s);
        assert!(s.contains("aigw_egress_requests_total{kind=\"connect\",outcome=\"allow\"} 1"));
        assert!(s.contains("aigw_egress_requests_total{kind=\"http\",outcome=\"not_allowed\"} 1"));
        assert!(s.contains("aigw_egress_bytes_total{direction=\"down\"} 20"));
        assert!(s.contains("aigw_egress_tunnel_end_total{cause=\"idle\"} 1"));
        assert!(s.contains("aigw_egress_duration_seconds_bucket{le=\"0.5\"} 1"));
        assert!(s.contains("aigw_egress_duration_seconds_count 1"));
    }
}
