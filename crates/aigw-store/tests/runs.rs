// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-129/131: Läufe (Migration 0016) – Anlegen (Auslöser nicht vertrauenswürdig → tainted),
//! Flags nur setzbar mit Quellen-Ereignis, gepufferte Zähler/Ereignisse, Sperren einzeln und
//! als Not-Aus, Abgleich der Sperren, Liste mit Filtern und Bereichen, Aufräumen, Einstufung
//! und `requireRun` an MCP-Ressourcen, `when`/`appliesTo` an Tool-Richtlinien – gegen SQLite
//! und (mit `AIGW_TEST_POSTGRES_URL`) Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::resource::{
    McpGrantSpec, McpServerSpec, McpTransport, ObjectMeta, Scope, ScopeLevel, TeamSpec, new_id,
};
use aigw_core::runs::{
    NewRun, RunClaims, RunCounts, RunEvent, RunEventKind, RunFlag, RunStore, ToolClassRule,
    ToolClassification, ToolEffect, ToolSource, TriggerKind,
};
use aigw_core::tools::{PolicyTarget, ToolAction, ToolPolicySpec, ToolPolicyWhen};
use aigw_store::runs::{RunListQuery, RunRevokeTarget, RunScope, RunStatusFilter};
use aigw_store::{Keyring, MasterKey, Store};
use sqlx::AssertSqlSafe;

const ACTOR: &str = "test";

fn now_s() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

fn new_run(key: uuid::Uuid, team: Option<(&str, uuid::Uuid)>, trusted: bool, r: &str) -> NewRun {
    let now = now_s();
    NewRun {
        claims: RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: key,
            team_id: team.map(|t| t.1),
            subject: Some("alice".into()),
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some(r.into()),
            trusted,
            issued_at: now,
            expires_at: now + 3600,
        },
        api_key_name: "k1".into(),
        team_name: team.map(|t| t.0.to_owned()),
        organization_id: Some(new_id()),
        organization_name: Some("org".into()),
        workload: None,
    }
}

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let key = new_id();
    let team = new_id();
    // Etwas in der Zukunft: Ereignisse des Tests liegen sicher nach der Ausstellung.
    let now_ms = ms() + 5_000;

    // Anlegen: vertrauenswürdig → sauber; nicht vertrauenswürdig → tainted ab Start.
    let a = new_run(key, Some(("platform", team)), true, "OPS-1");
    let b = new_run(key, None, false, "OPS-2");
    store.create_run(&a).await.unwrap();
    RunStore::create_run(&store, &b).await.unwrap();
    let sa = store.run_state(a.claims.run_id).await.unwrap().unwrap();
    assert!(!sa.tainted && !sa.sensitive && !sa.revoked);
    let sb = store.run_state(b.claims.run_id).await.unwrap().unwrap();
    assert!(sb.tainted);
    assert!(store.run_state(new_id()).await.unwrap().is_none());

    // Flags nur setzbar: erstes Setzen schreibt ein Ereignis, zweites nicht.
    let mut ev = RunEvent::new(a.claims.run_id, RunEventKind::Tainted, now_ms);
    ev.server = Some("web".into());
    ev.tool = Some("fetch".into());
    ev.request_id = Some(uuid::Uuid::now_v7().to_string());
    assert!(
        store
            .set_run_flag(a.claims.run_id, RunFlag::Tainted, &ev)
            .await
            .unwrap()
    );
    let mut ev2 = ev.clone();
    ev2.id = uuid::Uuid::now_v7();
    assert!(
        !store
            .set_run_flag(a.claims.run_id, RunFlag::Tainted, &ev2)
            .await
            .unwrap()
    );
    let mut ev3 = RunEvent::new(a.claims.run_id, RunEventKind::Sensitive, now_ms + 1);
    ev3.server = Some("hr".into());
    assert!(
        store
            .set_run_flag(a.claims.run_id, RunFlag::Sensitive, &ev3)
            .await
            .unwrap()
    );
    let sa = store.run_state(a.claims.run_id).await.unwrap().unwrap();
    assert!(sa.tainted && sa.sensitive);

    // Zähler und Ereignisse (auch für einen unbekannten Lauf – wird übersprungen).
    let mut call = RunEvent::new(a.claims.run_id, RunEventKind::ToolCall, now_ms + 2);
    call.server = Some("gh".into());
    call.tool = Some("create_issue".into());
    call.data = Some(serde_json::json!({"source": "internal", "effect": "write", "outcome": "ok"}));
    let ghost = RunEvent::new(new_id(), RunEventKind::ToolCall, now_ms);
    store
        .record_run_batch(
            &[(
                a.claims.run_id,
                RunCounts {
                    tool_calls: 3,
                    llm_calls: 5,
                    denied: 1,
                    last_call_ms: now_ms + 5,
                },
            )],
            &[call, ghost],
        )
        .await
        .unwrap();
    let row = store.get_run(a.claims.run_id).await.unwrap().unwrap();
    assert_eq!((row.tool_calls, row.llm_calls, row.denied), (3, 5, 1));
    assert_eq!(row.last_call_at, Some(now_ms + 5));
    assert_eq!(row.team_name.as_deref(), Some("platform"));
    assert_eq!(row.trigger_ref.as_deref(), Some("OPS-1"));
    let events = store.run_events(a.claims.run_id, 100).await.unwrap();
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            RunEventKind::Issued,
            RunEventKind::Tainted,
            RunEventKind::Sensitive,
            RunEventKind::ToolCall
        ]
    );
    assert_eq!(events[1].tool.as_deref(), Some("fetch"));
    assert!(events[1].request_id.is_some());
    let eb = store.run_events(b.claims.run_id, 100).await.unwrap();
    assert_eq!(eb[1].kind, RunEventKind::Tainted);
    assert_eq!(eb[1].data.as_ref().unwrap()["source"], "trigger");

    // Liste: Filter, Präfix des Auslösers, Bereiche, Cursor.
    let q = |f: fn(&mut RunListQuery)| {
        let mut q = RunListQuery {
            limit: 50,
            now_ms,
            ..RunListQuery::default()
        };
        f(&mut q);
        q
    };
    assert_eq!(store.list_runs(&q(|_| {})).await.unwrap().len(), 2);
    let l = store
        .list_runs(&q(|q| q.trigger_ref = Some("OPS-*".into())))
        .await
        .unwrap();
    assert_eq!(l.len(), 2);
    let l = store
        .list_runs(&q(|q| q.trigger_ref = Some("OPS-2".into())))
        .await
        .unwrap();
    assert_eq!(l[0].id, b.claims.run_id);
    let l = store
        .list_runs(&q(|q| q.sensitive = Some(true)))
        .await
        .unwrap();
    assert_eq!(l.len(), 1);
    let l = store
        .list_runs(&q(|q| {
            q.scopes = Some(vec![RunScope {
                organization: Some("org".into()),
                team: Some("platform".into()),
            }]);
        }))
        .await
        .unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, a.claims.run_id);
    let l = store
        .list_runs(&q(|q| q.scopes = Some(Vec::new())))
        .await
        .unwrap();
    assert!(l.is_empty());
    let first = store.list_runs(&q(|q| q.limit = 1)).await.unwrap();
    assert_eq!(first[0].id, b.claims.run_id, "neueste zuerst");
    let mut next = q(|q| q.limit = 1);
    next.before = Some((first[0].created_at, first[0].id));
    let second = store.list_runs(&next).await.unwrap();
    assert_eq!(second[0].id, a.claims.run_id);

    // Sperren: einzeln (idempotent), Abgleich, Not-Aus je Key.
    assert_eq!(
        store
            .revoke_run(a.claims.run_id, "user:x", Some("Test"), now_ms + 10)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        store
            .revoke_run(a.claims.run_id, "user:x", None, now_ms + 11)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        store
            .revoke_run(new_id(), "user:x", None, now_ms)
            .await
            .unwrap(),
        None
    );
    assert!(
        store
            .run_state(a.claims.run_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let since = store.runs_revoked_since(now_ms).await.unwrap();
    assert_eq!(since.len(), 1);
    assert_eq!(since[0].0, a.claims.run_id);
    let c = new_run(key, Some(("platform", team)), true, "OPS-3");
    store.create_run(&c).await.unwrap();
    let ids = store
        .revoke_runs(
            RunRevokeTarget::Team(team),
            "user:x",
            Some("Not-Aus"),
            now_ms + 20,
        )
        .await
        .unwrap();
    assert_eq!(ids, vec![c.claims.run_id], "bereits gesperrte nicht erneut");
    let ids = store
        .revoke_runs(RunRevokeTarget::ApiKey(key), "user:x", None, ms() + 30)
        .await
        .unwrap();
    assert_eq!(ids, vec![b.claims.run_id]);
    let l = store
        .list_runs(&q(|q| q.status = Some(RunStatusFilter::Active)))
        .await
        .unwrap();
    assert!(l.is_empty());
    let ev = store.run_events(c.claims.run_id, 10).await.unwrap();
    assert_eq!(ev.last().unwrap().kind, RunEventKind::Revoked);
    assert_eq!(ev.last().unwrap().actor.as_deref(), Some("user:x"));

    // Aufräumen.
    assert_eq!(store.purge_runs(now_ms).await.unwrap(), 0);
    assert_eq!(store.purge_runs(now_ms + 7_200_000).await.unwrap(), 3);
    assert!(
        store
            .run_events(a.claims.run_id, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Einstufung und requireRun an MCP-Ressourcen, when/appliesTo an Tool-Richtlinien.
    store
        .create(
            ACTOR,
            ObjectMeta::named("o"),
            aigw_core::resource::OrganizationSpec::default(),
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("platform"),
            TeamSpec {
                organization: "o".into(),
                ..TeamSpec::default()
            },
        )
        .await
        .unwrap();
    let class = ToolClassification {
        source: Some(ToolSource::Internal),
        effect: None,
        rules: vec![ToolClassRule {
            tools: vec!["get_*".into()],
            source: None,
            effect: Some(ToolEffect::Read),
        }],
    };
    store
        .create(
            ACTOR,
            ObjectMeta::named("gh"),
            McpServerSpec {
                url: "https://mcp.example.org/mcp".into(),
                transport: McpTransport::StreamableHttp,
                credential: None,
                secret: None,
                enabled: true,
                settings: Default::default(),
                classification: Some(class.clone()),
                auth: None,
                auth_profiles: Default::default(),
            },
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("g"),
            McpGrantSpec {
                mode: Default::default(),
                server: "gh".into(),
                subject: Scope {
                    level: ScopeLevel::Team,
                    target: Some("platform".into()),
                },
                tools: Vec::new(),
                require_run: true,
            },
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("p"),
            ToolPolicySpec {
                scope: Scope {
                    level: ScopeLevel::Global,
                    target: None,
                },
                tools: Vec::new(),
                servers: vec!["gh".into()],
                action: ToolAction::RequireApproval,
                unapproved: None,
                locked: false,
                enabled: true,
                description: None,
                when: Some(ToolPolicyWhen {
                    run_tainted: Some(true),
                    effect: vec![ToolEffect::Write],
                    ..ToolPolicyWhen::default()
                }),
                applies_to: vec![PolicyTarget::Mcp],
            },
        )
        .await
        .unwrap();
    let snap = aigw_store::load_snapshot(&store, &Keyring::new(MasterKey::generate().unwrap().0))
        .await
        .unwrap();
    assert_eq!(
        snap.mcp_servers["gh"].server.spec.classification,
        Some(class)
    );
    assert!(snap.mcp_grants[0].spec.require_run);
    let p = &snap.tool_policies[0].spec;
    assert_eq!(p.applies_to, vec![PolicyTarget::Mcp]);
    assert_eq!(p.when.as_ref().unwrap().run_tainted, Some(true));
}

#[tokio::test]
async fn sqlite_in_memory() {
    run(Store::connect("sqlite::memory:").await.unwrap()).await;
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
    run(Store::connect(&format!("{prefix}/{db}")).await.unwrap()).await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}

#[test]
fn derived_keys_are_stable_and_distinct() {
    let (k, hex) = MasterKey::generate().unwrap();
    let ring = Keyring::new(k);
    let a = ring.derive("run-token/v1");
    let b = Keyring::new(MasterKey::parse(&hex).unwrap()).derive("run-token/v1");
    assert_eq!(a, b);
    assert_ne!(a[0].1, ring.derive("other")[0].1);
    assert_eq!(a.len(), 1);
}
