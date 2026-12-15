// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Freigaben (`McpGrant`) eines API-Keys auswerten.
//!
//! Regeln (E37, `docs/konzept/20-mcp-upstream-anmeldung.md` §3.2, deterministisch):
//! - **Standard: nichts.** Ohne erteilende Freigabe sieht ein Key keinen MCP-Server.
//! - **Erteilung E:** Vereinigung aller `allow`-Freigaben auf `global`, `organization:O` und
//!   `team:T`. Bei Keys **ohne Team** erteilen zusätzlich die Freigaben auf `api-key:K`
//!   (bisheriges Verhalten). Ist E leer, ist der Server nicht freigegeben.
//! - **Obergrenzen L:** Je Ebene mit `limit`-Freigaben deren Vereinigung; alle diese Ebenen
//!   werden geschnitten.
//! - **Innere Einschränkung I:** Für Keys **mit Team** schneidet die Vereinigung der Freigaben
//!   auf `api-key:K` (die Team-Freigabe bleibt damit Obergrenze wie bisher). Freigaben auf
//!   `agent:A` (AIGW-157) schränken **immer** ein – auch bei Keys ohne Team –, je Ebene
//!   vereinigt und mit der Key-Ebene geschnitten.
//! - **Ausschlüsse X:** `!muster` aus **allen** anwendbaren Freigaben (Ausschluss gewinnt).
//! - Tool t erlaubt ⇔ t ∈ E ∩ L ∩ I und t ∉ X; leere `tools` bzw. nur Ausschlüsse heißt je
//!   Freigabe „alle“. Eine `limit`-Freigabe mit `!*` sperrt den Server ganz.
//!
//! Ohne `global`-/`organization`-/`limit`-Freigaben ist das Ergebnis identisch mit der
//! bisherigen Regel (Team-Freigabe Obergrenze, Key schränkt ein, Keys ohne Team brauchen eine
//! Key-Freigabe).

use std::collections::{BTreeMap, BTreeSet};

use aigw_core::mcp::ToolPattern;
use aigw_core::resource::{McpGrant, McpGrantMode, McpGrantSpec, ScopeLevel};
use aigw_core::snapshot::{KeyCtx, Snapshot};

/// Rolle einer anwendbaren Freigabe in der Auswertung (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantRole {
    /// Erteilt (Teil von E).
    Grant,
    /// Begrenzt (Teil von L, je Ebene vereinigt, Ebenen geschnitten).
    Limit,
    /// Schränkt ein (Teil von I: Key-Freigaben bei Keys mit Team).
    Restrict,
}

impl GrantRole {
    /// Bezeichner für API und Anzeige.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Limit => "limit",
            Self::Restrict => "restrict",
        }
    }
}

/// Aufrufer, für den Freigaben ausgewertet werden.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    /// Name des API-Keys.
    pub api_key: &'a str,
    /// Team des Keys (falls vorhanden).
    pub team: Option<&'a str>,
    /// Organisation des Keys (mit Team die des Teams).
    pub organization: Option<&'a str>,
    /// Workload-/Agent-Identität `<aussteller>/<kennung>` bei Anmeldung per Access-Token
    /// (AIGW-157, Ebene `agent`).
    pub agent: Option<&'a str>,
}

impl<'a> Caller<'a> {
    /// Aufrufer aus dem Key-Kontext des Snapshots.
    pub fn of(key: &'a KeyCtx) -> Self {
        let organization = key
            .organization
            .as_ref()
            .map(|o| o.metadata.name.as_str())
            .or_else(|| key.team.as_ref().map(|t| t.spec.organization.as_str()))
            .or(Some(key.key.spec.organization.as_str()).filter(|o| !o.is_empty()));
        Self {
            api_key: key.key.metadata.name.as_str(),
            team: key.team.as_ref().map(|t| t.metadata.name.as_str()),
            organization,
            agent: None,
        }
    }

    /// Mit Agent-Identität (`<aussteller>/<kennung>`, AIGW-157).
    #[must_use]
    pub fn with_agent(mut self, agent: Option<&'a str>) -> Self {
        self.agent = agent;
        self
    }
}

/// Rolle der Freigabe `spec` für `caller` (`None` = nicht anwendbar).
pub fn role_of(spec: &McpGrantSpec, caller: &Caller<'_>) -> Option<GrantRole> {
    let target = spec.subject.target.as_deref();
    let outer = |applies: bool| {
        applies.then_some(match spec.mode {
            McpGrantMode::Allow => GrantRole::Grant,
            McpGrantMode::Limit => GrantRole::Limit,
        })
    };
    match spec.subject.level {
        ScopeLevel::Global => outer(true),
        ScopeLevel::Organization => {
            outer(caller.organization.is_some() && target == caller.organization)
        }
        ScopeLevel::Team => outer(caller.team.is_some() && target == caller.team),
        ScopeLevel::ApiKey if target == Some(caller.api_key) => Some(if caller.team.is_some() {
            GrantRole::Restrict
        } else {
            // Keys ohne Team: die Key-Freigabe erteilt (bisheriges Verhalten). `limit` ist hier
            // unzulässig (Prüfung beim Schreiben) und würde wie eine Einschränkung wirken.
            match spec.mode {
                McpGrantMode::Allow => GrantRole::Grant,
                McpGrantMode::Limit => GrantRole::Restrict,
            }
        }),
        // AIGW-157: Agent-Freigaben schränken immer ein (K1/K3: innere Ebene).
        ScopeLevel::Agent if caller.agent.is_some() && target == caller.agent => {
            Some(GrantRole::Restrict)
        }
        ScopeLevel::ApiKey | ScopeLevel::ModelGroup | ScopeLevel::Agent => None,
    }
}

/// Eine anwendbare Freigabe mit vorbereiteten Mustern.
#[derive(Debug, Clone)]
struct GrantRule {
    name: String,
    level: ScopeLevel,
    role: GrantRole,
    /// Keine positiven Muster: alle Tools.
    all: bool,
    allow: Vec<ToolPattern>,
    deny: Vec<ToolPattern>,
}

impl GrantRule {
    fn new(g: &McpGrant, role: GrantRole) -> Self {
        let mut allow = Vec::new();
        let mut deny = Vec::new();
        for t in &g.spec.tools {
            // Ungültige Muster wurden beim Schreiben abgelehnt; sicherheitshalber werden sie
            // als Ausschluss von allem behandelt, statt sie zu ignorieren.
            let p = ToolPattern::parse(t).unwrap_or_else(|_| {
                tracing::warn!(grant = %g.metadata.name, pattern = %t, "ungültiges Tool-Muster");
                ToolPattern::deny_all()
            });
            if p.deny {
                deny.push(p);
            } else {
                allow.push(p);
            }
        }
        Self {
            name: g.metadata.name.clone(),
            level: g.spec.subject.level,
            role,
            all: allow.is_empty(),
            allow,
            deny,
        }
    }

    fn admits(&self, tool: &str) -> bool {
        self.all || self.allow.iter().any(|p| p.matches(tool))
    }

    fn excludes(&self, tool: &str) -> bool {
        self.deny.iter().any(|p| p.matches(tool))
    }

    /// `limit` mit `!*`: sperrt den Server für den Bereich vollständig.
    fn blocks_server(&self) -> bool {
        self.role == GrantRole::Limit && self.deny.iter().any(ToolPattern::matches_everything)
    }
}

/// Anwendbare Freigaben eines Servers.
#[derive(Debug, Clone, Default)]
struct ServerRules {
    rules: Vec<GrantRule>,
    /// Eine anwendbare Freigabe verlangt eine Laufkennung (AIGW-129).
    require_run: bool,
}

impl ServerRules {
    fn allowed(&self) -> bool {
        self.rules.iter().any(|r| r.role == GrantRole::Grant)
            && !self.rules.iter().any(GrantRule::blocks_server)
    }

    /// Ebenen einer Rolle (für L und I: je Ebene vereinigt, Ebenen geschnitten).
    fn levels(&self, role: GrantRole) -> BTreeSet<&'static str> {
        self.rules
            .iter()
            .filter(|r| r.role == role)
            .map(|r| r.level.as_str())
            .collect()
    }

    fn tool_allowed(&self, tool: &str) -> bool {
        if !self.allowed() || self.rules.iter().any(|r| r.excludes(tool)) {
            return false;
        }
        let granted = self
            .rules
            .iter()
            .any(|r| r.role == GrantRole::Grant && r.admits(tool));
        granted
            && [GrantRole::Limit, GrantRole::Restrict]
                .into_iter()
                .all(|role| {
                    self.levels(role).into_iter().all(|level| {
                        self.rules
                            .iter()
                            .any(|r| r.role == role && r.level.as_str() == level && r.admits(tool))
                    })
                })
    }
}

/// Freigaben eines Keys, je Server ausgewertet.
#[derive(Debug, Clone, Default)]
pub struct Access {
    servers: BTreeMap<String, ServerRules>,
}

impl Access {
    /// Wertet die Freigaben des Snapshots für `key` aus (nur aktive Server).
    pub fn for_key(snap: &Snapshot, key: &KeyCtx) -> Self {
        Self::for_key_agent(snap, key, None)
    }

    /// Wie [`Access::for_key`], zusätzlich mit den Freigaben der Agent-Identität `agent`
    /// (`<aussteller>/<kennung>`, AIGW-157).
    pub fn for_key_agent(snap: &Snapshot, key: &KeyCtx, agent: Option<&str>) -> Self {
        let caller = Caller::of(key).with_agent(agent);
        Self::evaluate(
            snap.mcp_grants
                .iter()
                .map(|g| &**g)
                .filter(|g| snap.mcp_servers.contains_key(&g.spec.server)),
            &caller,
        )
    }

    /// Wertet beliebige Freigaben für `caller` aus (auch für die Erklärung in der Admin-API).
    pub fn evaluate<'g>(
        grants: impl IntoIterator<Item = &'g McpGrant>,
        caller: &Caller<'_>,
    ) -> Self {
        let mut servers: BTreeMap<String, ServerRules> = BTreeMap::new();
        for g in grants {
            let Some(role) = role_of(&g.spec, caller) else {
                continue;
            };
            let rules = servers.entry(g.spec.server.clone()).or_default();
            rules.require_run |= g.spec.require_run;
            rules.rules.push(GrantRule::new(g, role));
        }
        Self { servers }
    }

    /// Verlangt eine anwendbare Freigabe des Servers eine Laufkennung (`requireRun`)?
    pub fn requires_run(&self, server: &str) -> bool {
        self.servers.get(server).is_some_and(|r| r.require_run)
    }

    /// Darf der Key den Server überhaupt nutzen?
    pub fn server_allowed(&self, server: &str) -> bool {
        self.servers.get(server).is_some_and(ServerRules::allowed)
    }

    /// Darf der Key das Tool `tool` (Name beim Upstream) des Servers aufrufen?
    pub fn tool_allowed(&self, server: &str, tool: &str) -> bool {
        self.servers
            .get(server)
            .is_some_and(|r| r.tool_allowed(tool))
    }

    /// Freigegebene Server (sortiert).
    pub fn servers(&self) -> impl Iterator<Item = &str> {
        self.servers
            .iter()
            .filter(|(_, r)| r.allowed())
            .map(|(s, _)| s.as_str())
    }

    /// Erklärung für ein Tool: welche anwendbaren Freigaben es erteilen, begrenzen,
    /// einschränken bzw. ausschließen („Wirksam für …“, §13).
    pub fn explain_tool(&self, server: &str, tool: &str) -> ToolExplanation {
        let mut out = ToolExplanation {
            allowed: self.tool_allowed(server, tool),
            ..ToolExplanation::default()
        };
        let Some(r) = self.servers.get(server) else {
            return out;
        };
        for g in &r.rules {
            if g.excludes(tool) {
                out.excluded_by.push(g.name.clone());
            }
            if !g.admits(tool) {
                continue;
            }
            match g.role {
                GrantRole::Grant => out.granted_by.push(g.name.clone()),
                GrantRole::Limit => out.limited_by.push(g.name.clone()),
                GrantRole::Restrict => out.restricted_by.push(g.name.clone()),
            }
        }
        // Ebenen mit Grenze bzw. Einschränkung, an denen keine Freigabe das Tool zulässt.
        for role in [GrantRole::Limit, GrantRole::Restrict] {
            for level in r.levels(role) {
                let ok = r
                    .rules
                    .iter()
                    .any(|g| g.role == role && g.level.as_str() == level && g.admits(tool));
                if !ok {
                    out.outside.push(format!("{}:{level}", role.as_str()));
                }
            }
        }
        out
    }

    /// Zugriff auf alle Server und Tools (ohne Snapshot/Key, z. B. [`AllowAll`]-Betrieb in
    /// Tests).
    ///
    /// [`AllowAll`]: https://docs.rs/aigw-proxy
    pub fn all(snap: &Snapshot) -> Self {
        let servers = snap
            .mcp_servers
            .keys()
            .map(|s| {
                (
                    s.clone(),
                    ServerRules {
                        rules: vec![GrantRule {
                            name: String::new(),
                            level: ScopeLevel::Global,
                            role: GrantRole::Grant,
                            all: true,
                            allow: Vec::new(),
                            deny: Vec::new(),
                        }],
                        require_run: false,
                    },
                )
            })
            .collect();
        Self { servers }
    }
}

/// Begründung der Entscheidung für ein Tool (Namen der Freigaben).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolExplanation {
    /// Ergebnis.
    pub allowed: bool,
    /// Erteilende Freigaben, die das Tool umfassen.
    pub granted_by: Vec<String>,
    /// Obergrenzen (`limit`), die das Tool umfassen.
    pub limited_by: Vec<String>,
    /// Key-Freigaben (Einschränkung), die das Tool umfassen.
    pub restricted_by: Vec<String>,
    /// Freigaben, deren `!muster` das Tool ausschließt.
    pub excluded_by: Vec<String>,
    /// Ebenen mit Grenze/Einschränkung, die das Tool nicht umfassen (`limit:organization`,
    /// `restrict:api-key`).
    pub outside: Vec<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aigw_core::resource::{
        ApiKey, ApiKeySpec, ApiKeyStatus, McpServer, McpServerSpec, Object, ObjectMeta, Scope,
        Team, TeamSpec, new_id,
    };
    use aigw_core::snapshot::McpServerCtx;

    use super::*;

    fn obj<S>(name: &str, spec: S) -> Object<S> {
        Object {
            id: new_id(),
            metadata: ObjectMeta::named(name),
            spec,
        }
    }

    fn grant(
        name: &str,
        server: &str,
        level: ScopeLevel,
        target: &str,
        tools: &[&str],
    ) -> Arc<McpGrant> {
        Arc::new(obj(
            name,
            McpGrantSpec {
                server: server.into(),
                subject: Scope {
                    level,
                    target: Some(target.into()),
                },
                mode: Allow,
                tools: tools.iter().map(|s| (*s).to_owned()).collect(),
                require_run: false,
            },
        ))
    }

    /// Freigabe mit Ebene und Modus (`target` leer bei `global`).
    fn grant_m(
        name: &str,
        level: ScopeLevel,
        target: &str,
        mode: McpGrantMode,
        tools: &[&str],
    ) -> Arc<McpGrant> {
        Arc::new(obj(
            name,
            McpGrantSpec {
                server: "gh".into(),
                subject: Scope {
                    level,
                    target: (level != ScopeLevel::Global).then(|| target.into()),
                },
                mode,
                tools: tools.iter().map(|s| (*s).to_owned()).collect(),
                require_run: false,
            },
        ))
    }

    fn snap(grants: Vec<Arc<McpGrant>>) -> Snapshot {
        let mut s = Snapshot::default();
        for n in ["gh", "fs", "off"] {
            if n == "off" {
                continue;
            }
            let server: McpServer = obj(
                n,
                McpServerSpec {
                    secret: None,
                    url: "https://x.example/mcp".into(),
                    transport: Default::default(),
                    credential: None,
                    enabled: true,
                    settings: Default::default(),
                    classification: None,
                    auth: None,
                    auth_profiles: Default::default(),
                },
            );
            s.mcp_servers.insert(
                n.into(),
                Arc::new(McpServerCtx {
                    server,
                    credential: None,
                }),
            );
        }
        s.mcp_grants = grants;
        s
    }

    fn key(team: Option<&str>) -> KeyCtx {
        key_in("k1", team, "o")
    }

    /// Key `name` (Team optional) in Organisation `org`.
    fn key_in(name: &str, team: Option<&str>, org: &str) -> KeyCtx {
        let key: ApiKey = ApiKey {
            id: new_id(),
            metadata: ObjectMeta::named(name),
            spec: ApiKeySpec {
                team: team.map(str::to_owned),
                organization: org.into(),
                ..ApiKeySpec::default()
            },
            status: ApiKeyStatus {
                prefix: "sk-aigw-test".into(),
                state: aigw_core::resource::ApiKeyState::Active,
                last_used_at: None,
            },
        };
        KeyCtx {
            key,
            team: team.map(|t| {
                let t: Team = obj(
                    t,
                    TeamSpec {
                        organization: org.into(),
                        ..TeamSpec::default()
                    },
                );
                Arc::new(t)
            }),
            organization: None,
            user: None,
            expires_at: None,
        }
    }

    #[test]
    fn default_deny_and_key_grants() {
        let s = snap(vec![]);
        let a = Access::for_key(&s, &key(None));
        assert!(!a.server_allowed("gh"));
        assert_eq!(a.servers().count(), 0);

        let s = snap(vec![
            grant(
                "g1",
                "gh",
                ScopeLevel::ApiKey,
                "k1",
                &["get_*", "!get_secret"],
            ),
            grant("g2", "gh", ScopeLevel::ApiKey, "k1", &["search"]),
            grant("g3", "fs", ScopeLevel::ApiKey, "other", &[]),
            grant("g4", "off", ScopeLevel::ApiKey, "k1", &[]),
        ]);
        let a = Access::for_key(&s, &key(None));
        assert_eq!(a.servers().collect::<Vec<_>>(), vec!["gh"]);
        assert!(a.tool_allowed("gh", "get_issue"));
        assert!(a.tool_allowed("gh", "search"));
        assert!(!a.tool_allowed("gh", "get_secret"));
        assert!(!a.tool_allowed("gh", "delete_repo"));
        assert!(!a.tool_allowed("fs", "read"));
        assert!(!a.server_allowed("off"));
    }

    #[test]
    fn team_is_ceiling() {
        // Key im Team: Key-Freigabe allein reicht nicht.
        let s = snap(vec![grant("g1", "gh", ScopeLevel::ApiKey, "k1", &[])]);
        assert!(!Access::for_key(&s, &key(Some("t"))).server_allowed("gh"));
        // Team-Freigabe genügt; Key-Freigabe schränkt ein; Ausschlüsse beider Ebenen gelten.
        let s = snap(vec![
            grant("t1", "gh", ScopeLevel::Team, "t", &["!admin_*"]),
            grant("k1", "gh", ScopeLevel::ApiKey, "k1", &["get_*", "admin_x"]),
            grant("t2", "fs", ScopeLevel::Team, "t", &[]),
        ]);
        let a = Access::for_key(&s, &key(Some("t")));
        assert!(a.server_allowed("gh") && a.server_allowed("fs"));
        assert!(a.tool_allowed("gh", "get_issue"));
        assert!(!a.tool_allowed("gh", "search"), "Key-Freigabe schränkt ein");
        assert!(!a.tool_allowed("gh", "admin_x"), "Team-Ausschluss gewinnt");
        assert!(a.tool_allowed("fs", "anything"));
        // anderes Team
        assert!(!Access::for_key(&s, &key(Some("u"))).server_allowed("gh"));
    }

    use McpGrantMode::{Allow, Limit};
    use ScopeLevel::{ApiKey as K, Global as G, Organization as O, Team as T};

    /// Erlaubte Tools aus einer festen Auswahl (für die Tabellentests).
    fn allowed(a: &Access) -> Vec<&'static str> {
        [
            "get_issue",
            "search_code",
            "create_issue",
            "delete_repo",
            "delete_branch",
            "merge_pr",
        ]
        .into_iter()
        .filter(|t| a.tool_allowed("gh", t))
        .collect()
    }

    const ALL: &[&str] = &[
        "get_issue",
        "search_code",
        "create_issue",
        "delete_repo",
        "delete_branch",
        "merge_pr",
    ];

    /// Beispieltabelle aus `docs/konzept/20-mcp-upstream-anmeldung.md` §3.3 (Zeilen 1–10).
    #[test]
    fn example_table() {
        let k1 = key_in("k1", Some("platform"), "acme");
        let k2 = key_in("k2", None, "acme");
        let k3 = key_in("k3", Some("ops"), "acme");
        let other = key_in("kx", Some("web"), "beta");
        let eval = |grants: Vec<Arc<McpGrant>>, k: &KeyCtx| Access::for_key(&snap(grants), k);

        // 1: team:platform allow [] → alle Tools (wie heute).
        let a = eval(vec![grant_m("t", T, "platform", Allow, &[])], &k1);
        assert!(a.server_allowed("gh"));
        assert_eq!(allowed(&a), ALL);
        // 2: + api-key:k1 allow [get_*] → get_* (wie heute).
        let a = eval(
            vec![
                grant_m("t", T, "platform", Allow, &[]),
                grant_m("k", K, "k1", Allow, &["get_*"]),
            ],
            &k1,
        );
        assert_eq!(allowed(&a), ["get_issue"]);
        // 3: api-key:k2 allow [] bei Key ohne Team → alle (wie heute).
        let a = eval(vec![grant_m("k", K, "k2", Allow, &[])], &k2);
        assert_eq!(allowed(&a), ALL);
        // 4: api-key:k1 allow [] bei Key im Team ohne Team-Freigabe → nicht erlaubt.
        let a = eval(vec![grant_m("k", K, "k1", Allow, &[])], &k1);
        assert!(!a.server_allowed("gh"));
        assert!(allowed(&a).is_empty());
        // 5: global allow [search_*] → search_* für jeden Key.
        for k in [&k1, &k2, &k3, &other] {
            let a = eval(vec![grant_m("g", G, "", Allow, &["search_*"])], k);
            assert!(a.server_allowed("gh"));
            assert_eq!(allowed(&a), ["search_code"]);
        }
        // 6: global allow [search_*] + team:platform allow [create_issue] → Vereinigung.
        let a = eval(
            vec![
                grant_m("g", G, "", Allow, &["search_*"]),
                grant_m("t", T, "platform", Allow, &["create_issue"]),
            ],
            &k1,
        );
        assert_eq!(allowed(&a), ["search_code", "create_issue"]);
        // 7: org:acme limit [get_*, search_*] + team:platform allow [] → get_* ∪ search_*.
        let g7 = vec![
            grant_m("o", O, "acme", Limit, &["get_*", "search_*"]),
            grant_m("t", T, "platform", Allow, &[]),
        ];
        assert_eq!(
            allowed(&eval(g7.clone(), &k1)),
            ["get_issue", "search_code"]
        );
        // Eine Grenze allein erteilt nichts.
        assert!(!eval(g7, &k3).server_allowed("gh"));
        // 8: global allow [!delete_*] + team:platform allow [delete_repo] → Ausschluss gewinnt.
        let a = eval(
            vec![
                grant_m("g", G, "", Allow, &["!delete_*"]),
                grant_m("t", T, "platform", Allow, &["delete_repo"]),
            ],
            &k1,
        );
        assert_eq!(
            allowed(&a),
            ["get_issue", "search_code", "create_issue", "merge_pr"]
        );
        // 9: org:acme allow [] + api-key:k3 allow [get_*] (k3 im Team ops) → get_*.
        let a = eval(
            vec![
                grant_m("o", O, "acme", Allow, &[]),
                grant_m("k", K, "k3", Allow, &["get_*"]),
            ],
            &k3,
        );
        assert_eq!(allowed(&a), ["get_issue"]);
        // 10: org:acme limit [!*] + global allow [] → in acme nicht erlaubt, sonst alle.
        let g10 = vec![
            grant_m("o", O, "acme", Limit, &["!*"]),
            grant_m("g", G, "", Allow, &[]),
        ];
        for k in [&k1, &k2, &k3] {
            let a = eval(g10.clone(), k);
            assert!(!a.server_allowed("gh"));
            assert_eq!(a.servers().count(), 0);
            assert!(allowed(&a).is_empty());
        }
        assert_eq!(allowed(&eval(g10, &other)), ALL);
    }

    /// AIGW-157: Freigaben auf `agent:A` schränken ein (mit und ohne Team) und gelten nur für
    /// genau diese Identität.
    #[test]
    fn agent_grants_restrict() {
        const A: ScopeLevel = ScopeLevel::Agent;
        let agent = "entra/11112222-bbbb-3333-cccc-4444dddd5555";
        let k1 = key_in("k1", Some("platform"), "acme");
        let k2 = key_in("k2", None, "acme");
        let grants = vec![
            grant_m("t", ScopeLevel::Team, "platform", Allow, &[]),
            grant_m("k", ScopeLevel::ApiKey, "k2", Allow, &[]),
            grant_m("a", A, agent, Allow, &["get_*", "!get_secret"]),
        ];
        let s = snap(grants);
        // Ohne Agent: Team bzw. Key erteilt alles.
        assert_eq!(allowed(&Access::for_key(&s, &k1)), ALL);
        assert_eq!(allowed(&Access::for_key(&s, &k2)), ALL);
        // Mit Agent: eingeschränkt auf get_* (auch beim Key ohne Team).
        for k in [&k1, &k2] {
            let a = Access::for_key_agent(&s, k, Some(agent));
            assert_eq!(allowed(&a), ["get_issue"]);
            assert!(!a.tool_allowed("gh", "get_secret"));
        }
        // Anderer Agent: Freigabe nicht anwendbar.
        let a = Access::for_key_agent(&s, &k1, Some("entra/other"));
        assert_eq!(allowed(&a), ALL);
        // Agent-Freigabe allein erteilt nichts.
        let s = snap(vec![grant_m("a", A, agent, Allow, &[])]);
        assert!(!Access::for_key_agent(&s, &k1, Some(agent)).server_allowed("gh"));
        assert_eq!(
            role_of(
                &s.mcp_grants[0].spec,
                &Caller::of(&k1).with_agent(Some(agent))
            ),
            Some(GrantRole::Restrict)
        );
    }

    #[test]
    fn limits_intersect_and_order_is_irrelevant() {
        let k1 = key_in("k1", Some("platform"), "acme");
        let mut grants = vec![
            grant_m("g", G, "", Allow, &[]),
            grant_m("gl", G, "", Limit, &["get_*", "search_*", "create_*"]),
            grant_m("ol1", O, "acme", Limit, &["get_*"]),
            grant_m("ol2", O, "acme", Limit, &["create_issue"]),
            grant_m(
                "tl",
                T,
                "platform",
                Limit,
                &["get_*", "create_*", "merge_pr"],
            ),
            // Fremde Ebenen wirken nicht.
            grant_m("x1", O, "beta", Limit, &["!*"]),
            grant_m("x2", T, "web", Limit, &["!*"]),
            grant_m("x3", K, "k9", Allow, &["!*"]),
        ];
        let expect = ["get_issue", "create_issue"];
        assert_eq!(
            allowed(&Access::for_key(&snap(grants.clone()), &k1)),
            expect
        );
        // Deterministisch unabhängig von der Reihenfolge.
        grants.reverse();
        assert_eq!(
            allowed(&Access::for_key(&snap(grants.clone()), &k1)),
            expect
        );
        grants.rotate_left(3);
        assert_eq!(allowed(&Access::for_key(&snap(grants), &k1)), expect);
    }

    #[test]
    fn explanation_names_grants() {
        let k1 = key_in("k1", Some("platform"), "acme");
        let a = Access::for_key(
            &snap(vec![
                grant_m("everyone", G, "", Allow, &["search_*", "!delete_*"]),
                grant_m("ceiling", O, "acme", Limit, &["get_*", "search_*"]),
                grant_m("team", T, "platform", Allow, &[]),
                grant_m("key", K, "k1", Allow, &["search_*"]),
            ]),
            &k1,
        );
        let e = a.explain_tool("gh", "search_code");
        assert!(e.allowed);
        assert_eq!(e.granted_by, ["everyone", "team"]);
        assert_eq!(e.limited_by, ["ceiling"]);
        assert_eq!(e.restricted_by, ["key"]);
        assert!(e.excluded_by.is_empty() && e.outside.is_empty());
        let e = a.explain_tool("gh", "get_issue");
        assert!(!e.allowed);
        assert_eq!(e.outside, ["restrict:api-key"]);
        let e = a.explain_tool("gh", "delete_repo");
        assert!(!e.allowed);
        assert_eq!(e.excluded_by, ["everyone"]);
        assert_eq!(e.outside, ["limit:organization", "restrict:api-key"]);
        // requireRun aus einer Grenze gilt ebenfalls.
        let mut g = (*grant_m("ceil", O, "acme", Limit, &[])).clone();
        g.spec.require_run = true;
        let a = Access::for_key(
            &snap(vec![grant_m("t", T, "platform", Allow, &[]), Arc::new(g)]),
            &k1,
        );
        assert!(a.requires_run("gh"));
    }
}
