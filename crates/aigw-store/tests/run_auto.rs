// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-163: automatische Läufe (Migration 0026) – Upsert über die ID (zwei Instanzen, gleiche
//! ID), `expires_at` nur verlängert, Zähler und Ereignisse wie bei ausgestellten Läufen, Filter
//! `origin`, Not-Aus lässt Auto-Läufe aus, Aufräumen – gegen SQLite und (mit
//! `AIGW_TEST_POSTGRES_URL`) Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::resource::new_id;
use aigw_core::runs::{
    AutoSessionKind, NewAutoRun, NewRun, RunClaims, RunCounts, RunEvent, RunEventKind, RunOrigin,
    RunStore, TriggerKind,
};
use aigw_store::Store;
use aigw_store::runs::{RunListQuery, RunRevokeTarget, RunStatusFilter};
use sqlx::AssertSqlSafe;

fn ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

fn auto(key: uuid::Uuid, kind: AutoSessionKind, started: i64, expires: i64) -> NewAutoRun {
    NewAutoRun {
        id: uuid::Uuid::now_v7(),
        api_key_id: key,
        api_key_name: "k1".into(),
        team_id: None,
        team_name: Some("platform".into()),
        organization_id: None,
        organization_name: Some("org".into()),
        client: Some("cursor/1.7".into()),
        session_kind: kind,
        session_ref: "9f3a1c07d2e84b16".into(),
        started_ms: started,
        expires_ms: expires,
        workload: None,
    }
}

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let key = new_id();
    let now = ms();

    // Anlegen (zweimal = zweite Instanz bzw. nächster Abgleich): eine Zeile, Ablauf nur länger.
    let a = auto(key, AutoSessionKind::McpSession, now, now + 60_000);
    RunStore::upsert_auto_runs(&store, std::slice::from_ref(&a))
        .await
        .unwrap();
    let mut shorter = a.clone();
    shorter.expires_ms = now + 1_000;
    shorter.started_ms = now + 500;
    shorter.client = Some("anderer".into());
    store
        .upsert_auto_runs(std::slice::from_ref(&shorter))
        .await
        .unwrap();
    let row = store.get_run(a.id).await.unwrap().unwrap();
    assert_eq!(row.origin, RunOrigin::Auto);
    assert_eq!(row.session_kind, Some(AutoSessionKind::McpSession));
    assert_eq!(row.session_ref.as_deref(), Some("9f3a1c07d2e84b16"));
    assert_eq!(
        row.agent.as_deref(),
        Some("cursor/1.7"),
        "erste Zeile gewinnt"
    );
    assert_eq!(row.created_at, now);
    assert_eq!(row.expires_at, now + 60_000, "nicht verkürzt");
    assert!(row.trigger_trusted);
    assert!(!row.tainted);
    let mut longer = a.clone();
    longer.expires_ms = now + 120_000;
    store
        .upsert_auto_runs(std::slice::from_ref(&longer))
        .await
        .unwrap();
    assert_eq!(
        store.get_run(a.id).await.unwrap().unwrap().expires_at,
        now + 120_000
    );

    // Zähler und Ereignisse wie bei ausgestellten Läufen.
    let mut ev = RunEvent::new(a.id, RunEventKind::ToolCall, now + 10);
    ev.server = Some("jira".into());
    ev.tool = Some("get_issue".into());
    store
        .record_run_batch(
            &[(
                a.id,
                RunCounts {
                    tool_calls: 2,
                    llm_calls: 1,
                    denied: 0,
                    last_call_ms: now + 10,
                },
            )],
            &[ev],
        )
        .await
        .unwrap();
    let row = store.get_run(a.id).await.unwrap().unwrap();
    assert_eq!((row.tool_calls, row.llm_calls), (2, 1));
    let evs = store.run_events(a.id, 10).await.unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, RunEventKind::ToolCall);

    // Ein ausgestellter Lauf daneben: Filter nach Herkunft.
    let t = now / 1000;
    let tok = NewRun {
        claims: RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: key,
            team_id: None,
            subject: None,
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Manual,
            trigger_ref: None,
            trusted: true,
            issued_at: t,
            expires_at: t + 3600,
        },
        api_key_name: "k1".into(),
        team_name: None,
        organization_id: None,
        organization_name: None,
        workload: None,
    };
    store.create_run(&tok).await.unwrap();
    let q = |origin| RunListQuery {
        limit: 50,
        now_ms: now,
        origin,
        ..RunListQuery::default()
    };
    assert_eq!(store.list_runs(&q(None)).await.unwrap().len(), 2);
    let l = store.list_runs(&q(Some(RunOrigin::Auto))).await.unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, a.id);
    let l = store.list_runs(&q(Some(RunOrigin::Token))).await.unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, tok.claims.run_id);
    assert_eq!(l[0].origin, RunOrigin::Token);
    assert_eq!(l[0].session_kind, None);
    // Aktiv bis zum Leerlauf-Ende.
    let active = RunListQuery {
        status: Some(RunStatusFilter::Active),
        ..q(Some(RunOrigin::Auto))
    };
    assert_eq!(store.list_runs(&active).await.unwrap().len(), 1);

    // Not-Aus je Key sperrt nur den ausgestellten Lauf.
    let hit = store
        .revoke_runs(RunRevokeTarget::ApiKey(key), "test", None, now)
        .await
        .unwrap();
    assert_eq!(hit, vec![tok.claims.run_id]);
    assert!(
        store
            .get_run(a.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );

    // Aufräumen nach Ablauf (Aufbewahrung wie alle Läufe).
    let old = auto(key, AutoSessionKind::Client, now - 10_000, now - 5_000);
    store
        .upsert_auto_runs(std::slice::from_ref(&old))
        .await
        .unwrap();
    assert_eq!(store.purge_runs(now - 1_000).await.unwrap(), 1);
    assert!(store.get_run(old.id).await.unwrap().is_none());
    assert!(store.get_run(a.id).await.unwrap().is_some());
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
