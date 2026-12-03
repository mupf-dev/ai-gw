// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Konfiguration des Egress-Proxys (AIGW-138, `docs/konzept/19-lauf-kontrolle.md`).
//!
//! Der Egress-Proxy ist ein eigener Listener (Forward-Proxy für HTTP `CONNECT` und einfaches
//! HTTP-Forwarding) für den übrigen ausgehenden Verkehr von Agenten und Sandboxes. Standard:
//! aus; ist er an, gilt „alles verboten“, bis Regeln Ziele freigeben.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Abschnitt `egress:` der Startkonfiguration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressConfig {
    /// Listener starten (Standard `false`). Andockstelle Rolle `egress` in `server.roles`
    /// (AIGW-135): bis dahin entscheidet allein dieses Feld.
    pub enabled: bool,
    /// Adresse des Listeners (Standard `0.0.0.0:4003`).
    pub listen: SocketAddr,
    /// Erlaubte Zielports (Standard `443`, `80`).
    pub ports: Vec<u16>,
    /// Global erlaubte Ziele (Glob, gelten für alle Keys).
    pub allow: Vec<String>,
    /// Global verbotene Ziele (Glob; Ausschluss gewinnt immer).
    pub deny: Vec<String>,
    /// Zusätzliche Regeln je Team (Name des Teams).
    pub teams: BTreeMap<String, EgressRuleList>,
    /// Zusätzliche Regeln je API-Key (Name des Keys).
    pub keys: BTreeMap<String, EgressRuleList>,
    /// „Interne“ Ziele (Glob): Aufrufe anderer Ziele markieren einen Lauf als `tainted`; ist
    /// ein Lauf `sensitive`, sind nur diese Ziele erreichbar (Abflusssperre). Wirkt erst mit
    /// der Laufzuordnung (AIGW-129/131).
    pub internal: Vec<String>,
    /// Private Ziele (Hostname, `*.endung`, IP oder CIDR), die trotz SSRF-Schutz erreichbar
    /// sind – wie `admin.allow_private_upstreams`, aber nur für den Egress-Proxy.
    pub allow_private: Vec<String>,
    /// Abgleich der SNI aus dem TLS-ClientHello mit dem `CONNECT`-Ziel.
    pub sni: SniMode,
    /// Höchstzahl gleichzeitiger Verbindungen am Listener.
    pub max_connections: usize,
    /// Höchstzahl gleichzeitiger Tunnel/Weiterleitungen je API-Key (`0` = unbegrenzt).
    pub max_tunnels_per_key: usize,
    /// Zeitlimit für Proxy-Anfrage (Header) und ClientHello (Sekunden).
    pub handshake_timeout_secs: u64,
    /// Zeitlimit für Namensauflösung und Verbindungsaufbau zum Ziel (Sekunden).
    pub connect_timeout_secs: u64,
    /// Tunnel ohne Datenverkehr in beide Richtungen werden nach so vielen Sekunden geschlossen.
    pub idle_timeout_secs: u64,
    /// Höchstdauer eines Tunnels bzw. einer Weiterleitung (Sekunden).
    pub max_duration_secs: u64,
    /// Beim Herunterfahren so lange auf offene Tunnel warten, dann schließen (Sekunden).
    pub shutdown_grace_secs: u64,
    /// TLS-Inspektion (reserviert, noch nicht umgesetzt; `enabled: true` wird abgelehnt).
    pub inspect: EgressInspectConfig,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([0, 0, 0, 0], 4003)),
            ports: vec![443, 80],
            allow: Vec::new(),
            deny: Vec::new(),
            teams: BTreeMap::new(),
            keys: BTreeMap::new(),
            internal: Vec::new(),
            allow_private: Vec::new(),
            sni: SniMode::Require,
            max_connections: 4096,
            max_tunnels_per_key: 64,
            handshake_timeout_secs: 10,
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            max_duration_secs: 3600,
            shutdown_grace_secs: 10,
            inspect: EgressInspectConfig::default(),
        }
    }
}

/// Allow-/Denylist (Glob, `*` = beliebige Zeichen, ohne Groß-/Kleinschreibung).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressRuleList {
    /// Erlaubte Ziele.
    pub allow: Vec<String>,
    /// Verbotene Ziele (gewinnen immer).
    pub deny: Vec<String>,
}

/// Umgang mit der SNI im TLS-ClientHello eines `CONNECT`-Tunnels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SniMode {
    /// Erste Daten müssen ein TLS-ClientHello sein; eine SNI muss dem Ziel entsprechen, ohne
    /// SNI nur bei IP-Zielen (Standard).
    #[default]
    Require,
    /// Ist eine SNI vorhanden, muss sie passen; andere Protokolle sind erlaubt.
    Match,
    /// Kein Abgleich.
    Off,
}

/// TLS-Inspektion (reserviert für einen Folgeschritt, siehe Konzept 19).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressInspectConfig {
    /// Muss `false` bleiben (noch nicht umgesetzt).
    pub enabled: bool,
    /// Zertifikat der eigenen CA (PEM).
    pub ca_cert_file: Option<String>,
    /// Schlüssel der eigenen CA (PEM).
    pub ca_key_file: Option<String>,
    /// Ziele (Glob), die aufgebrochen würden; LLM- und Tool-Gateway nie.
    pub hosts: Vec<String>,
}

/// Höchstlänge eines Musters.
const MAX_PATTERN_LEN: usize = 253;

/// Prüft ein Glob-Muster für Hostnamen.
pub fn validate_pattern(p: &str) -> Result<(), String> {
    let ok = !p.is_empty()
        && p.len() <= MAX_PATTERN_LEN
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*' | b':'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "ungültiges Muster {p:?} (erlaubt: Buchstaben, Ziffern, . - _ : *)"
        ))
    }
}

impl EgressConfig {
    /// Globale Regeln als Liste.
    pub fn global_rules(&self) -> EgressRuleList {
        EgressRuleList {
            allow: self.allow.clone(),
            deny: self.deny.clone(),
        }
    }

    /// Prüft die Werte (Startabbruch bei Fehlern).
    pub fn validate(&self) -> Result<(), String> {
        if self.inspect.enabled {
            return Err("egress.inspect.enabled: TLS-Inspektion ist noch nicht umgesetzt".into());
        }
        if self.ports.is_empty() || self.ports.contains(&0) {
            return Err("egress.ports: mindestens ein Port 1–65535".into());
        }
        if self.max_connections == 0 {
            return Err("egress.max_connections: mindestens 1".into());
        }
        for (name, v) in [
            ("handshake_timeout_secs", self.handshake_timeout_secs),
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("idle_timeout_secs", self.idle_timeout_secs),
            ("max_duration_secs", self.max_duration_secs),
        ] {
            if v == 0 {
                return Err(format!("egress.{name}: mindestens 1"));
            }
        }
        let global = self.global_rules();
        let lists = std::iter::once(("global", &global))
            .chain(self.teams.iter().map(|(n, r)| (n.as_str(), r)))
            .chain(self.keys.iter().map(|(n, r)| (n.as_str(), r)));
        for (scope, r) in lists {
            for p in r.allow.iter().chain(&r.deny) {
                validate_pattern(p).map_err(|e| format!("egress ({scope}): {e}"))?;
            }
        }
        for p in self.internal.iter().chain(&self.inspect.hosts) {
            validate_pattern(p).map_err(|e| format!("egress.internal/inspect: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_yaml() {
        let c = EgressConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.ports, vec![443, 80]);
        assert!(c.validate().is_ok());
        let c: EgressConfig = serde_saphyr::from_str(
            "enabled: true\nallow: ['*.github.com']\ndeny: [gist.github.com]\nteams:\n  dev: {allow: [pypi.org]}\nsni: match\n",
        )
        .unwrap();
        assert_eq!(c.allow, vec!["*.github.com"]);
        assert_eq!(c.teams["dev"].allow, vec!["pypi.org"]);
        assert_eq!(c.sni, SniMode::Match);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rejects_bad_values() {
        let c = EgressConfig {
            inspect: EgressInspectConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(c.validate().is_err());
        let mut c = EgressConfig::default();
        c.allow.push("bad host/".into());
        assert!(c.validate().is_err());
    }
}
