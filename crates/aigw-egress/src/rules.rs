// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Domain-Regeln: Allow-/Denylist (Glob) global, je Team und je Key.
//!
//! Entscheidung (deterministisch, nur nach Metadaten): Port in `egress.ports`, kein
//! `deny`-Muster aus global/Team/Key passt (Ausschluss gewinnt), mindestens ein
//! `allow`-Muster aus global/Team/Key passt (Standard: alles verboten). Ist der Lauf
//! `sensitive`, zusätzlich nur Ziele aus `egress.internal` (Abflusssperre).
//!
//! AIGW-144: Ressourcen `EgressPolicy` ([`EgressPolicyIndex`], Hot Reload über den Snapshot)
//! ergänzen die Listen der Startkonfiguration auf den Ebenen global, Organisation, Team und
//! Key. Alle Quellen werden vereinigt: ein `deny` irgendeiner Quelle gewinnt immer, sonst
//! genügt ein `allow` irgendeiner Quelle.

use std::collections::HashMap;

use aigw_core::egress::{EgressConfig, EgressRuleList};
use aigw_core::runtime_settings::EgressPolicyIndex;

use crate::auth::Principal;

/// Glob-Muster (`*` = beliebig viele Zeichen, auch Punkte), ohne Groß-/Kleinschreibung.
///
/// `*.example.com` passt auf `a.example.com` und `a.b.example.com`, nicht auf `example.com`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob(Box<str>);

impl Glob {
    /// Muster (wird klein geschrieben, ein abschließender Punkt entfällt).
    pub fn new(pattern: &str) -> Self {
        Self(normalize_host(pattern).into())
    }

    /// Passt das Muster auf `host` (bereits mit [`normalize_host`] normalisiert)?
    pub fn matches(&self, host: &str) -> bool {
        glob_match(self.0.as_bytes(), host.as_bytes())
    }
}

/// Hostname vergleichbar machen: klein, ohne abschließenden Punkt, ohne IPv6-Klammern.
pub fn normalize_host(h: &str) -> String {
    let h = h.trim().trim_start_matches('[').trim_end_matches(']');
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

/// Iterativer Glob-Vergleich (linear mit Rücksprung auf den letzten `*`).
fn glob_match(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Allow-/Denylist einer Ebene.
#[derive(Debug, Clone, Default)]
struct Lists {
    allow: Vec<Glob>,
    deny: Vec<Glob>,
}

impl Lists {
    fn from(r: &EgressRuleList) -> Self {
        Self {
            allow: r.allow.iter().map(|p| Glob::new(p)).collect(),
            deny: r.deny.iter().map(|p| Glob::new(p)).collect(),
        }
    }
}

/// Grund einer Ablehnung (auch Label in `/metrics`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Deny {
    /// Zielport nicht in `egress.ports`.
    Port,
    /// Kein `allow`-Muster passt (Standard: alles verboten).
    NotAllowed,
    /// Ein `deny`-Muster passt.
    Excluded,
    /// Lauf ist `sensitive`, Ziel nicht in `egress.internal`.
    RunSensitive,
}

impl Deny {
    /// Kurzname.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Port => "port",
            Self::NotAllowed => "not_allowed",
            Self::Excluded => "excluded",
            Self::RunSensitive => "run_sensitive",
        }
    }
}

/// Vorberechnete Regeln aus `egress:`.
#[derive(Debug, Clone, Default)]
pub struct EgressRules {
    ports: Vec<u16>,
    global: Lists,
    teams: HashMap<String, Lists>,
    keys: HashMap<String, Lists>,
    internal: Vec<Glob>,
}

impl EgressRules {
    /// Regeln aus der Konfiguration.
    pub fn from_config(cfg: &EgressConfig) -> Self {
        Self {
            ports: cfg.ports.clone(),
            global: Lists::from(&cfg.global_rules()),
            teams: cfg
                .teams
                .iter()
                .map(|(k, v)| (k.clone(), Lists::from(v)))
                .collect(),
            keys: cfg
                .keys
                .iter()
                .map(|(k, v)| (k.clone(), Lists::from(v)))
                .collect(),
            internal: cfg.internal.iter().map(|p| Glob::new(p)).collect(),
        }
    }

    /// Ist `host` ein internes Ziel (`egress.internal`)?
    pub fn is_internal(&self, host: &str) -> bool {
        let h = normalize_host(host);
        self.internal.iter().any(|g| g.matches(&h))
    }

    /// Entscheidung für `host:port` im Namen von `who`; `sensitive` = Lauf ist als sensibel
    /// markiert.
    pub fn decide(
        &self,
        host: &str,
        port: u16,
        who: &Principal,
        sensitive: bool,
    ) -> Result<(), Deny> {
        self.decide_with(host, port, who, sensitive, None)
    }

    /// Wie [`EgressRules::decide`], zusätzlich mit den Listen der `EgressPolicy`-Ressourcen
    /// (AIGW-144). Muster dort sind bereits normalisiert.
    pub fn decide_with(
        &self,
        host: &str,
        port: u16,
        who: &Principal,
        sensitive: bool,
        extra: Option<&EgressPolicyIndex>,
    ) -> Result<(), Deny> {
        if !self.ports.contains(&port) {
            return Err(Deny::Port);
        }
        let h = normalize_host(host);
        let levels = [
            Some(&self.global),
            who.team.as_deref().and_then(|t| self.teams.get(t)),
            self.keys.get(&who.key_name),
        ];
        let levels = levels.iter().flatten();
        let extra_levels: Vec<&EgressRuleList> = match extra {
            Some(x) => [
                Some(&x.global),
                who.organization
                    .as_deref()
                    .and_then(|o| x.organizations.get(o)),
                who.team.as_deref().and_then(|t| x.teams.get(t)),
                x.keys.get(&who.key_name),
            ]
            .into_iter()
            .flatten()
            .collect(),
            None => Vec::new(),
        };
        let hit = |list: &[String]| list.iter().any(|p| glob_match(p.as_bytes(), h.as_bytes()));
        if levels.clone().any(|l| l.deny.iter().any(|g| g.matches(&h)))
            || extra_levels.iter().any(|l| hit(&l.deny))
        {
            return Err(Deny::Excluded);
        }
        if !levels
            .clone()
            .any(|l| l.allow.iter().any(|g| g.matches(&h)))
            && !extra_levels.iter().any(|l| hit(&l.allow))
        {
            return Err(Deny::NotAllowed);
        }
        if sensitive && !self.internal.iter().any(|g| g.matches(&h)) {
            return Err(Deny::RunSensitive);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(team: Option<&str>, key: &str) -> Principal {
        Principal {
            key_id: "id".into(),
            key_name: key.into(),
            team: team.map(Into::into),
            organization: None,
        }
    }

    #[test]
    fn glob() {
        let g = Glob::new("*.Example.com.");
        assert!(g.matches("a.example.com"));
        assert!(g.matches("a.b.example.com"));
        assert!(!g.matches("example.com"));
        assert!(!g.matches("badexample.com"));
        assert!(Glob::new("*").matches("x"));
        assert!(Glob::new("registry.*.org").matches("registry.npmjs.org"));
        assert!(!Glob::new("pypi.org").matches("pypi.org.evil.com"));
        assert!(Glob::new("a*b*c").matches("axxbyyc"));
        assert!(!Glob::new("a*b*c").matches("axxbyy"));
    }

    #[test]
    fn decide() {
        let cfg: EgressConfig = serde_saphyr::from_str(
            "allow: ['*.github.com', github.com]\ndeny: [gist.github.com]\nteams:\n  dev: {allow: [pypi.org], deny: [api.github.com]}\nkeys:\n  k1: {allow: [files.pythonhosted.org]}\ninternal: ['*.corp.example']\n",
        )
        .unwrap();
        let r = EgressRules::from_config(&cfg);
        let anon = who(None, "x");
        let dev = who(Some("dev"), "k1");
        assert_eq!(r.decide("github.com", 443, &anon, false), Ok(()));
        assert_eq!(r.decide("github.com", 22, &anon, false), Err(Deny::Port));
        assert_eq!(
            r.decide("gist.github.com", 443, &anon, false),
            Err(Deny::Excluded)
        );
        assert_eq!(
            r.decide("pypi.org", 443, &anon, false),
            Err(Deny::NotAllowed)
        );
        assert_eq!(r.decide("pypi.org", 443, &dev, false), Ok(()));
        assert_eq!(r.decide("files.pythonhosted.org", 443, &dev, false), Ok(()));
        assert_eq!(
            r.decide("api.github.com", 443, &dev, false),
            Err(Deny::Excluded)
        );
        assert_eq!(r.decide("API.GitHub.com.", 443, &anon, false), Ok(()));
        assert_eq!(
            r.decide("github.com", 443, &anon, true),
            Err(Deny::RunSensitive)
        );
        assert!(r.is_internal("git.corp.example"));
        assert!(!r.is_internal("github.com"));
        assert_eq!(
            EgressRules::from_config(&EgressConfig::default()).decide("x.org", 443, &anon, false),
            Err(Deny::NotAllowed)
        );
    }

    /// AIGW-144: Ressourcen `EgressPolicy` ergänzen YAML; `deny` gewinnt aus jeder Quelle.
    #[test]
    fn decide_with_policies() {
        use aigw_core::resource::{Scope, ScopeLevel};
        use aigw_core::runtime_settings::EgressPolicySpec;
        let cfg: EgressConfig =
            serde_saphyr::from_str("allow: ['*.github.com', github.com]\n").unwrap();
        let r = EgressRules::from_config(&cfg);
        let p = |level, target: Option<&str>, allow: &[&str], deny: &[&str]| EgressPolicySpec {
            scope: Scope {
                level,
                target: target.map(Into::into),
            },
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
            enabled: true,
            description: None,
        };
        let idx = EgressPolicyIndex::new([
            &p(
                ScopeLevel::Global,
                None,
                &["PyPI.org"],
                &["gist.github.com"],
            ),
            &p(
                ScopeLevel::Organization,
                Some("acme"),
                &["*.acme.example"],
                &[],
            ),
            &p(ScopeLevel::Team, Some("dev"), &[], &["pypi.org"]),
            &p(ScopeLevel::ApiKey, Some("k1"), &["crates.io"], &[]),
        ]);
        let mut anon = who(None, "x");
        let dev = who(Some("dev"), "k1");
        let ok = |h: &str, w: &Principal| r.decide_with(h, 443, w, false, Some(&idx));
        // Zusätzliches allow (global) wirkt, YAML-allow bleibt.
        assert_eq!(ok("pypi.org", &anon), Ok(()));
        assert_eq!(ok("github.com", &anon), Ok(()));
        // deny der Ressource gewinnt gegen allow aus YAML …
        assert_eq!(ok("gist.github.com", &anon), Err(Deny::Excluded));
        // … und gegen allow einer anderen Ebene (Team-deny vs. globales allow).
        assert_eq!(ok("pypi.org", &dev), Err(Deny::Excluded));
        assert_eq!(ok("crates.io", &dev), Ok(()));
        assert_eq!(ok("crates.io", &anon), Err(Deny::NotAllowed));
        assert_eq!(ok("git.acme.example", &anon), Err(Deny::NotAllowed));
        anon.organization = Some("acme".into());
        assert_eq!(ok("git.acme.example", &anon), Ok(()));
        // Ohne Ressourcen wie bisher.
        assert_eq!(
            r.decide("pypi.org", 443, &anon, false),
            Err(Deny::NotAllowed)
        );
    }
}
