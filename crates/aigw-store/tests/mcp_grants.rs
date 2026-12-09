// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-153 (E37, Konzept 20 §3.4/§15): MCP-Freigaben auf allen Ebenen im Store.
//!
//! - **Migrationstest 0022 mit Bestandsdaten:** Datenbank bis Migration 0021 aufbauen,
//!   Freigaben in der alten Form (`team`/`api-key`, ohne `mode`) direkt per SQL anlegen,
//!   migrieren – die Freigaben lesen sich unverändert (Modus `allow`), neue Ebenen sind
//!   möglich, die Datenbank prüft Ebene, Modus und Ziel.
//! - GitOps-Rundreise mit `global`/`organization`/`limit` (Export ohne `mode: allow`).
//! - Geltungsbereich der Liste und Löschen der Organisation (Freigaben fallen mit).
//! - AIGW-157 (Migration 0025): Ebene `agent` mit Ziel als Text (`subject_text`).
//!
//! SQLite (Datei) und – mit `AIGW_TEST_POSTGRES_URL` – Postgres (Wegwerf-Datenbank).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use aigw_core::resource::{
    ApiKeySpec, McpGrantMode, McpGrantSpec, ObjectMeta, OrganizationSpec, ResourceKind, Scope,
    ScopeLevel, TeamSpec, new_id,
};
use aigw_store::gitops::{ApiKeyMode, ApplyOptions, apply, export_yaml, parse_documents};
use aigw_store::{
    AuditScope, Backend, Keyring, ListFilter, ListQuery, MasterKey, ScopeRule, Store, load_snapshot,
};
use sqlx::AssertSqlSafe;

const ACTOR: &str = "test";

/// Rohzugriff auf dieselbe Datenbank (für Bestandsdaten in der alten Form).
enum Raw {
    Sqlite(sqlx::SqlitePool),
    Postgres(sqlx::PgPool),
}

impl Raw {
    async fn exec(&self, sql: &str) -> Result<(), sqlx::Error> {
        match self {
            Self::Sqlite(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .execute(p)
                .await
                .map(drop),
            Self::Postgres(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .execute(p)
                .await
                .map(drop),
        }
    }

    async fn exists(&self, sql: &str) -> bool {
        match self {
            Self::Sqlite(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .fetch_optional(p)
                .await
                .unwrap()
                .is_some(),
            Self::Postgres(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .fetch_optional(p)
                .await
                .unwrap()
                .is_some(),
        }
    }

    fn now(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "1767225600000",
            Self::Postgres(_) => "now()",
        }
    }

    fn bool(&self, v: bool) -> &'static str {
        match (self, v) {
            (Self::Sqlite(_), true) => "1",
            (Self::Sqlite(_), false) => "0",
            (Self::Postgres(_), true) => "TRUE",
            (Self::Postgres(_), false) => "FALSE",
        }
    }

    /// Freigabe in der Form vor 0022 (ohne `mode`).
    async fn legacy_grant(
        &self,
        name: &str,
        level: &str,
        table: &str,
        target: &str,
        tools: &str,
        require_run: bool,
    ) {
        let now = self.now();
        let rr = self.bool(require_run);
        self.exec(&format!(
            "INSERT INTO mcp_grant (id, name, labels, mcp_server_id, subject_level, subject_id, \
             tools, created_at, updated_at, require_run) VALUES ('{id}', '{name}', '{{}}', \
             (SELECT id FROM mcp_server WHERE name = 'github'), '{level}', \
             (SELECT id FROM {table} WHERE name = '{target}'), '{tools}', {now}, {now}, {rr})",
            id = new_id(),
        ))
        .await
        .unwrap();
    }
}

fn spec(
    level: ScopeLevel,
    target: Option<&str>,
    mode: McpGrantMode,
    tools: &[&str],
) -> McpGrantSpec {
    McpGrantSpec {
        server: "github".into(),
        subject: Scope {
            level,
            target: target.map(Into::into),
        },
        mode,
        tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        require_run: false,
    }
}

async fn base_objects(store: &Store, raw: &Raw) {
    store
        .create(
            ACTOR,
            ObjectMeta::named("acme"),
            OrganizationSpec::default(),
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("platform"),
            TeamSpec {
                organization: "acme".into(),
                ..TeamSpec::default()
            },
        )
        .await
        .unwrap();
    for (name, team) in [("k-team", Some("platform")), ("k-solo", None)] {
        store
            .create_api_key(
                ACTOR,
                ObjectMeta::named(name),
                ApiKeySpec {
                    organization: "acme".into(),
                    team: team.map(Into::into),
                    ..ApiKeySpec::default()
                },
            )
            .await
            .unwrap();
    }
    // Seit Migration 0023 (AIGW-154) hat `mcp_server` weitere Spalten: Bestand per SQL in der
    // Form vor 0023 anlegen (Store-API schreibt immer den aktuellen Stand).
    raw.exec(&format!(
        "INSERT INTO mcp_server (id, name, labels, url, transport, enabled, settings, created_at, \
         updated_at) VALUES ('{id}', 'github', '{{}}', 'https://mcp.example.org/mcp', \
         'streamable-http', {yes}, '{{}}', {now}, {now})",
        id = new_id(),
        yes = raw.bool(true),
        now = raw.now(),
    ))
    .await
    .unwrap();
}

/// Bestandsdaten bis Migration 0021 anlegen; danach wird wie bei einem Versionswechsel mit einer
/// neuen Verbindung migriert ([`migration`]).
async fn legacy(store: &Store, raw: &Raw) {
    store.migrate_until(21).await.unwrap();
    base_objects(store, raw).await;
    raw.legacy_grant("gh-team", "team", "team", "platform", "[]", false)
        .await;
    raw.legacy_grant(
        "gh-key",
        "api-key",
        "api_key",
        "k-team",
        "[\"get_*\"]",
        false,
    )
    .await;
    raw.legacy_grant(
        "gh-solo",
        "api-key",
        "api_key",
        "k-solo",
        "[\"search_*\",\"!delete_*\"]",
        true,
    )
    .await;
    assert!(
        raw.exists("SELECT 1 FROM mcp_grant WHERE name = 'gh-team'")
            .await
    );
}

async fn migration(store: &Store, raw: &Raw) {
    // --- Migration 0022 --------------------------------------------------------------------
    store.migrate().await.unwrap();
    assert!(
        raw.exists("SELECT 1 FROM mcp_grant WHERE name = 'gh-team' AND mode = 'allow'")
            .await,
        "Bestand nach der Migration vorhanden"
    );
    store.migrate().await.unwrap();
    let grants = store.list::<McpGrantSpec>().await.unwrap();
    let got: Vec<(String, McpGrantSpec)> = grants
        .into_iter()
        .map(|g| (g.metadata.name, g.spec))
        .collect();
    let mut solo = spec(
        ScopeLevel::ApiKey,
        Some("k-solo"),
        McpGrantMode::Allow,
        &["search_*", "!delete_*"],
    );
    solo.require_run = true;
    assert_eq!(
        got,
        vec![
            (
                "gh-key".to_owned(),
                spec(
                    ScopeLevel::ApiKey,
                    Some("k-team"),
                    McpGrantMode::Allow,
                    &["get_*"]
                )
            ),
            ("gh-solo".to_owned(), solo),
            (
                "gh-team".to_owned(),
                spec(ScopeLevel::Team, Some("platform"), McpGrantMode::Allow, &[])
            ),
        ],
        "Bestand unverändert, Modus allow"
    );
    // Snapshot lädt (Auswertung unverändert: siehe aigw-mcp grants::tests und
    // aigw-proxy/tests/mcp.rs).
    let (master, _) = MasterKey::generate().unwrap();
    let ring = Keyring::new(master);
    let snap = load_snapshot(store, &ring).await.unwrap();
    assert_eq!(snap.mcp_grants.len(), 3);
    // Export der Bestandsdaten ohne `mode` (kein Diff-Rauschen).
    let exported = export_yaml(store, ApiKeyMode::Ignore).await.unwrap();
    assert!(exported.contains("kind: McpGrant"));
    assert!(!exported.contains("mode:"), "{exported}");

    // --- Neue Ebenen nach der Migration ---------------------------------------------------
    store
        .create(
            ACTOR,
            ObjectMeta::named("gh-global"),
            spec(ScopeLevel::Global, None, McpGrantMode::Allow, &["search_*"]),
        )
        .await
        .unwrap();
    let lim = store
        .create(
            ACTOR,
            ObjectMeta::named("gh-acme-ceiling"),
            spec(
                ScopeLevel::Organization,
                Some("acme"),
                McpGrantMode::Limit,
                &["get_*", "search_*"],
            ),
        )
        .await
        .unwrap();
    assert_eq!(lim.spec.mode, McpGrantMode::Limit);
    assert_eq!(
        store
            .get::<McpGrantSpec>("gh-acme-ceiling")
            .await
            .unwrap()
            .spec,
        lim.spec
    );
    assert_eq!(
        store
            .get::<McpGrantSpec>("gh-global")
            .await
            .unwrap()
            .spec
            .subject,
        Scope::global()
    );
    // Store prüft wie Admin-API/GitOps: `limit` nicht auf `api-key`, global ohne Ziel.
    assert!(
        store
            .create(
                ACTOR,
                ObjectMeta::named("bad1"),
                spec(ScopeLevel::ApiKey, Some("k-solo"), McpGrantMode::Limit, &[]),
            )
            .await
            .is_err()
    );
    assert!(
        store
            .create(
                ACTOR,
                ObjectMeta::named("bad2"),
                spec(ScopeLevel::ModelGroup, Some("m"), McpGrantMode::Allow, &[]),
            )
            .await
            .is_err()
    );
    // Datenbank-Prüfungen (CHECK): Ebene, Modus, Ziel bei `global`.
    let now = raw.now();
    for (level, subject, mode) in [
        ("'model-group'", "NULL", "'allow'"),
        (
            "'global'",
            "(SELECT id FROM organization WHERE name = 'acme')",
            "'allow'",
        ),
        ("'organization'", "NULL", "'allow'"),
        ("'global'", "NULL", "'deny'"),
    ] {
        let r = raw
            .exec(&format!(
                "INSERT INTO mcp_grant (id, name, mcp_server_id, subject_level, subject_id, \
                 created_at, updated_at, mode) VALUES ('{}', 'chk', \
                 (SELECT id FROM mcp_server WHERE name = 'github'), {level}, {subject}, {now}, \
                 {now}, {mode})",
                new_id()
            ))
            .await;
        assert!(r.is_err(), "{level} {subject} {mode} muss scheitern");
    }
    let index = match raw {
        Raw::Sqlite(_) => {
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'mcp_grant_server_subject'"
        }
        Raw::Postgres(_) => "SELECT 1 FROM pg_indexes WHERE indexname = 'mcp_grant_server_subject'",
    };
    assert!(raw.exists(index).await, "Index (Server, Ebene, Ziel)");

    // --- AIGW-157: Ebene `agent` (Migration 0025, Ziel als Text) ---------------------------
    let agent = "entra-prod/11112222-bbbb-3333-cccc-4444dddd5555";
    let g = store
        .create(
            ACTOR,
            ObjectMeta::named("gh-agent"),
            spec(
                ScopeLevel::Agent,
                Some(agent),
                McpGrantMode::Allow,
                &["get_*"],
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        store.get::<McpGrantSpec>("gh-agent").await.unwrap().spec,
        g.spec
    );
    let l = store
        .list_page::<McpGrantSpec>(&ListQuery {
            limit: 50,
            filters: vec![ListFilter::Subject(ScopeLevel::Agent, agent.into())],
            scope: AuditScope::All,
            ..ListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(l.items.len(), 1);
    // Store prüft Form und Modus; die Datenbank verlangt das Ziel als Text.
    for bad in [
        spec(ScopeLevel::Agent, Some(agent), McpGrantMode::Limit, &[]),
        spec(
            ScopeLevel::Agent,
            Some("ohne-aussteller"),
            McpGrantMode::Allow,
            &[],
        ),
        spec(ScopeLevel::Agent, None, McpGrantMode::Allow, &[]),
    ] {
        assert!(
            store
                .create(ACTOR, ObjectMeta::named("bad-agent"), bad)
                .await
                .is_err()
        );
    }
    let r = raw
        .exec(&format!(
            "INSERT INTO mcp_grant (id, name, mcp_server_id, subject_level, subject_id, \
             created_at, updated_at, mode) VALUES ('{}', 'chk-agent', \
             (SELECT id FROM mcp_server WHERE name = 'github'), 'agent', NULL, {now}, {now}, \
             'allow')",
            new_id()
        ))
        .await;
    assert!(r.is_err(), "agent ohne subject_text muss scheitern");
    store
        .delete(ACTOR, ResourceKind::McpGrant, "gh-agent")
        .await
        .unwrap();

    // --- Liste: Filter und Geltungsbereich -------------------------------------------------
    let names = |items: Vec<aigw_core::resource::Object<McpGrantSpec>>| -> Vec<String> {
        items.into_iter().map(|o| o.metadata.name).collect()
    };
    let page = |filters: Vec<ListFilter>, scope: AuditScope| ListQuery {
        limit: 50,
        filters,
        scope,
        ..ListQuery::default()
    };
    let l = store
        .list_page::<McpGrantSpec>(&page(
            vec![ListFilter::Mode("limit".into())],
            AuditScope::All,
        ))
        .await
        .unwrap();
    assert_eq!(names(l.items), ["gh-acme-ceiling"]);
    let l = store
        .list_page::<McpGrantSpec>(&page(
            vec![ListFilter::Level("global".into())],
            AuditScope::All,
        ))
        .await
        .unwrap();
    assert_eq!(names(l.items), ["gh-global"]);
    let l = store
        .list_page::<McpGrantSpec>(&page(
            vec![ListFilter::Subject(ScopeLevel::Organization, "acme".into())],
            AuditScope::All,
        ))
        .await
        .unwrap();
    assert_eq!(names(l.items), ["gh-acme-ceiling"]);
    // Org-Rolle: global, eigene Organisation, Team und Keys (auch ohne Team, F193).
    let acme = AuditScope::Within(vec![ScopeRule {
        organization: Some("acme".into()),
        team: None,
    }]);
    let l = store
        .list_page::<McpGrantSpec>(&page(vec![], acme))
        .await
        .unwrap();
    assert_eq!(
        names(l.items),
        [
            "gh-acme-ceiling",
            "gh-global",
            "gh-key",
            "gh-solo",
            "gh-team"
        ]
    );
    // Fremde Organisation: nur global.
    let other = AuditScope::Within(vec![ScopeRule {
        organization: Some("beta".into()),
        team: None,
    }]);
    let l = store
        .list_page::<McpGrantSpec>(&page(vec![], other))
        .await
        .unwrap();
    assert_eq!(names(l.items), ["gh-global"]);

    // --- Organisation löschen: ihre Freigaben fallen mit -----------------------------------
    store
        .create(
            ACTOR,
            ObjectMeta::named("solo-org"),
            OrganizationSpec::default(),
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("gh-solo-org"),
            spec(
                ScopeLevel::Organization,
                Some("solo-org"),
                McpGrantMode::Allow,
                &[],
            ),
        )
        .await
        .unwrap();
    store
        .delete(ACTOR, ResourceKind::Organization, "solo-org")
        .await
        .unwrap();
    assert!(store.get::<McpGrantSpec>("gh-solo-org").await.is_err());
}

/// GitOps-Rundreise mit allen Ebenen und Modi.
async fn gitops_roundtrip(store: &Store) {
    let (master, _) = MasterKey::generate().unwrap();
    let ring = Keyring::new(master);
    let yaml = "\
apiVersion: aigw/v1alpha1
kind: Organization
metadata: {name: gx}
spec: {}
---
apiVersion: aigw/v1alpha1
kind: Team
metadata: {name: gx-team}
spec: {organization: gx}
---
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: docs}
spec: {url: 'https://mcp.example.com/docs'}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: docs-everyone}
spec: {server: docs, subject: {level: global}, tools: ['search_*', 'get_*']}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: docs-gx-ceiling}
spec: {server: docs, subject: {level: organization, target: gx}, mode: limit, tools: ['search_*']}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: docs-gx}
spec: {server: docs, subject: {level: organization, target: gx}, mode: allow, tools: ['create_page']}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: docs-team-ceiling}
spec: {server: docs, subject: {level: team, target: gx-team}, mode: limit, tools: ['!delete_*']}
";
    let docs = parse_documents(yaml).unwrap();
    let opts = ApplyOptions {
        api_keys: ApiKeyMode::Ignore,
        ..ApplyOptions::default()
    };
    let r = apply(
        store,
        &ring,
        &docs,
        &opts,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .unwrap();
    assert!(r.applied, "{}", r.plan.to_text(true));
    let g = store.get::<McpGrantSpec>("docs-gx-ceiling").await.unwrap();
    assert_eq!(g.spec.mode, McpGrantMode::Limit);
    assert_eq!(
        store
            .get::<McpGrantSpec>("docs-everyone")
            .await
            .unwrap()
            .spec
            .subject,
        Scope::global()
    );
    let exported = export_yaml(store, ApiKeyMode::Ignore).await.unwrap();
    assert!(exported.contains("mode: limit"), "{exported}");
    assert!(!exported.contains("mode: allow"), "{exported}");
    let re = parse_documents(&exported).unwrap();
    let r = apply(
        store,
        &ring,
        &re,
        &opts,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .unwrap();
    assert!(!r.plan.has_changes(), "{}", r.plan.to_text(true));
    assert_eq!(
        export_yaml(store, ApiKeyMode::Ignore).await.unwrap(),
        exported
    );
    // Ungültig: `limit` auf api-key, Ziel bei global.
    for bad in [
        "spec: {server: docs, subject: {level: api-key, target: x}, mode: limit}",
        "spec: {server: docs, subject: {level: global, target: gx}}",
        "spec: {server: docs, subject: {level: organization, target: unbekannt}}",
    ] {
        let y =
            format!("apiVersion: aigw/v1alpha1\nkind: McpGrant\nmetadata: {{name: bad}}\n{bad}\n");
        // Abgelehnt beim Einlesen (Ressourcenprüfung) oder beim Planen (Verweise).
        let rejected = match parse_documents(&y) {
            Err(_) => true,
            Ok(docs) => apply(
                store,
                &ring,
                &docs,
                &opts,
                &aigw_store::gitops::ProcessSecrets,
            )
            .await
            .is_err(),
        };
        assert!(rejected, "{bad}");
    }

    // AIGW-157: Ebene `agent` (Freigabe und Bindung) und `entra-agent-id` nur mit YAML-Opt-in
    // des Blueprints – gleiche Prüfung wie die Admin-API.
    let agent_yaml = "\
apiVersion: aigw/v1alpha1
kind: Secret
metadata: {name: bp-cred}
spec: {data: {value: {valueFrom: {env: PATH}}}}
---
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: agentsrv}
spec:
  url: 'https://agent-mcp.example.com/mcp'
  auth:
    method: entra-agent-id
    mode: app
    issuer: entra-prod
    blueprint: {credential: clientSecret, tenantId: t-1, clientId: bp-app, secret: {name: bp-cred}}
    agents: [a9e00000-0000-0000-0000-00000000000a]
    scopes: ['api://agent-mcp/.default']
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: agentsrv-agent}
spec: {server: agentsrv, subject: {level: agent, target: entra-prod/a9e00000-0000-0000-0000-00000000000a}, tools: ['get_*']}
---
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: agentsrv-agent}
spec: {server: agentsrv, subject: {level: agent, target: entra-prod/a9e00000-0000-0000-0000-00000000000a}, profile: default}
";
    let mut agent_docs = parse_documents(yaml).unwrap();
    agent_docs.extend(parse_documents(agent_yaml).unwrap());
    let targets = vec![aigw_core::config::McpTokenTarget {
        scope_prefix: "api://agent-mcp/".into(),
        hosts: vec!["agent-mcp.example.com".into()],
    }];
    let closed = ApplyOptions {
        api_keys: ApiKeyMode::Ignore,
        mcp_token_targets: targets.clone(),
        ..ApplyOptions::default()
    };
    let e = apply(
        store,
        &ring,
        &agent_docs,
        &closed,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .map(|r| r.plan.to_text(true))
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(e.contains("agent_blueprints"), "Opt-in fehlt: {e}");
    let open = ApplyOptions {
        mcp_agent_blueprints: vec![aigw_core::config::McpAgentBlueprint {
            client_id: "bp-app".into(),
            modes: Vec::new(),
            agents: Vec::new(),
        }],
        ..closed
    };
    let r = apply(
        store,
        &ring,
        &agent_docs,
        &open,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .unwrap();
    assert!(r.applied, "{}", r.plan.to_text(true));
    let g = store.get::<McpGrantSpec>("agentsrv-agent").await.unwrap();
    assert_eq!(g.spec.subject.level, ScopeLevel::Agent);
    let exported = export_yaml(store, ApiKeyMode::Ignore).await.unwrap();
    assert!(exported.contains("level: agent"), "{exported}");
    assert!(exported.contains("method: entra-agent-id"), "{exported}");
    assert!(
        !exported.contains(&std::env::var("PATH").unwrap_or_else(|_| "§".into())),
        "kein Geheimnis im Export"
    );
}

#[tokio::test]
async fn sqlite_file() {
    let dir = std::env::temp_dir().join(format!("aigw-mcp-grants-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}/aigw.db?mode=rwc", dir.display());
    let old = Store::connect(&url).await.unwrap();
    assert_eq!(old.backend(), Backend::Sqlite);
    old.migrate_until(21).await.unwrap();
    let raw = Raw::Sqlite(sqlx::SqlitePool::connect(&url).await.unwrap());
    legacy(&old, &raw).await;
    old.close().await;
    // Neuer Stand: frische Verbindung (wie nach einem Update), dann migrieren.
    let store = Store::connect(&url).await.unwrap();
    migration(&store, &raw).await;
    gitops_roundtrip(&store).await;
    store.close().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_test_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let url = format!("{prefix}/{db}");
    let old = Store::connect(&url).await.unwrap();
    assert_eq!(old.backend(), Backend::Postgres);
    let raw = Raw::Postgres(sqlx::PgPool::connect(&url).await.unwrap());
    legacy(&old, &raw).await;
    old.close().await;
    let store = Store::connect(&url).await.unwrap();
    migration(&store, &raw).await;
    gitops_roundtrip(&store).await;
    if let Raw::Postgres(p) = raw {
        p.close().await;
    }
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
