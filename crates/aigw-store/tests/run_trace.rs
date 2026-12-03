// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-139 Traceability (Migration 0017): Zeitleiste eines Laufs aus `run_event` und
//! Request-Log (gemeinsam sortiert, Keyset-Pagination, Filter nach Art, Anfragen mit Ereignis
//! hängen am Ereignis), unbekannte Ereignisarten neuerer Versionen, append-only (UPDATE wird
//! abgelehnt), Suche der Läufe nach Zeitraum und Ablehnungen – gegen SQLite und (mit
//! `AIGW_TEST_POSTGRES_URL`) Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::resource::new_id;
use aigw_core::runs::{NewRun, RunClaims, RunCounts, RunEvent, RunEventKind, TriggerKind};
use aigw_store::Store;
use aigw_store::observe::RequestLogRow;
use aigw_store::runs::{RunListQuery, TraceItem, TraceQuery};
use sqlx::AssertSqlSafe;

fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

fn new_run(key: uuid::Uuid) -> NewRun {
    let now = now_ms() / 1000;
    NewRun {
        claims: RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: key,
            team_id: None,
            subject: Some("bob".into()),
            agent: Some("trace-agent".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some("STORY-7".into()),
            trusted: true,
            issued_at: now,
            expires_at: now + 3600,
        },
        api_key_name: "k-trace".into(),
        team_name: None,
        organization_id: Some(new_id()),
        organization_name: Some("org".into()),
        workload: None,
    }
}

fn log(run: uuid::Uuid, at: i64, endpoint: &str) -> RequestLogRow {
    RequestLogRow {
        id: uuid::Uuid::now_v7().to_string(),
        at,
        endpoint: endpoint.into(),
        model_group: (endpoint != "mcp").then(|| "gpt".into()),
        status: 200,
        input_tokens: 10,
        output_tokens: 5,
        cost: 1_000,
        latency_ms: 42,
        run_id: Some(run.to_string()),
        ..RequestLogRow::default()
    }
}

fn kinds(items: &[TraceItem]) -> Vec<String> {
    items
        .iter()
        .map(|i| match i {
            TraceItem::Event(e) => e.kind.clone(),
            TraceItem::Request(r) => format!("log:{}", r.endpoint),
        })
        .collect()
}

/// Direkter Datenbankzugriff am Store vorbei (Ereignisse unbekannter Art, UPDATE-Versuch).
enum Raw {
    Sqlite(sqlx::SqlitePool),
    Postgres(sqlx::PgPool),
}

impl Raw {
    async fn exec(&self, sql: &str) -> Result<u64, sqlx::Error> {
        let sql = AssertSqlSafe(sql.to_owned());
        match self {
            Self::Sqlite(p) => sqlx::query(sql).execute(p).await.map(|r| r.rows_affected()),
            Self::Postgres(p) => sqlx::query(sql).execute(p).await.map(|r| r.rows_affected()),
        }
    }

    async fn insert_event(&self, run: uuid::Uuid, at: i64, kind: &str) {
        let id = uuid::Uuid::now_v7();
        let sql = match self {
            Self::Sqlite(_) => format!(
                "INSERT INTO run_event (id, run_id, at, kind) VALUES ('{id}', '{run}', {at}, '{kind}')"
            ),
            Self::Postgres(_) => format!(
                "INSERT INTO run_event (id, run_id, at, kind) VALUES ('{id}', '{run}', \
                 to_timestamp({at} / 1000.0), '{kind}')"
            ),
        };
        self.exec(&sql).await.unwrap();
    }
}

async fn run(store: Store, raw: Raw) {
    store.migrate().await.unwrap();
    let key = new_id();
    let r = new_run(key);
    let id = r.claims.run_id;
    store.create_run(&r).await.unwrap();
    let t0 = now_ms() + 10_000;

    // LLM-Aufruf (ohne Ereignis), MCP-Aufruf mit tool-call-Ereignis, MCP-Aufruf ohne Ereignis
    // (z. B. unbekanntes Tool), Ereignis einer unbekannten Art (neuere Version, z. B. Freigabe).
    let llm = log(id, t0, "openai-chat");
    let mcp_ev = log(id, t0 + 10, "mcp");
    let mcp_plain = log(id, t0 + 20, "mcp");
    let foreign = log(new_id(), t0 + 5, "openai-chat");
    store
        .write_request_batch(&[&llm, &mcp_ev, &mcp_plain, &foreign], &[], &[])
        .await
        .unwrap();
    let mut call = RunEvent::new(id, RunEventKind::ToolCall, t0 + 11);
    call.server = Some("gh".into());
    call.tool = Some("create_issue".into());
    call.request_id = Some(mcp_ev.id.clone());
    call.data = Some(serde_json::json!({"source": "internal", "effect": "write", "outcome": "ok"}));
    let mut egress = RunEvent::new(id, RunEventKind::Egress, t0 + 30);
    egress.server = Some("egress".into());
    egress.tool = Some("pypi.org:443".into());
    store
        .record_run_batch(
            &[(
                id,
                RunCounts {
                    denied: 1,
                    ..RunCounts::default()
                },
            )],
            &[call, egress],
        )
        .await
        .unwrap();
    // Unbekannte Art direkt in die Tabelle (wie eine neuere Version sie schreiben würde).
    raw.insert_event(id, t0 + 40, "approval-requested").await;

    let all = store
        .run_trace(&TraceQuery {
            run_id: id,
            event_kinds: None,
            llm: true,
            mcp: true,
            after: None,
            limit: 100,
        })
        .await
        .unwrap();
    assert_eq!(
        kinds(&all.items),
        [
            "issued",
            "log:openai-chat",
            "tool-call",
            "log:mcp",
            "egress",
            "approval-requested"
        ]
    );
    // Die Anfrage zum tool-call-Ereignis hängt am Ereignis.
    assert_eq!(all.requests.len(), 1);
    assert_eq!(all.requests[&mcp_ev.id].latency_ms, 42);
    // Unbekannte Arten stören die bisherige Detailansicht nicht (übersprungen).
    let events = store.run_events(id, 100).await.unwrap();
    assert_eq!(events.len(), 3);

    // Pagination: zwei Seiten à 3, lückenlos.
    let q = |after, limit| TraceQuery {
        run_id: id,
        event_kinds: None,
        llm: true,
        mcp: true,
        after,
        limit,
    };
    let p1 = store.run_trace(&q(None, 3)).await.unwrap();
    assert_eq!(p1.items.len(), 3);
    let p2 = store
        .run_trace(&q(Some(p1.items[2].key()), 3))
        .await
        .unwrap();
    assert_eq!(
        kinds(&p2.items),
        ["log:mcp", "egress", "approval-requested"]
    );

    // Filter: nur LLM; nur Ereignisarten; keine Ereignisse.
    let only_llm = store
        .run_trace(&TraceQuery {
            event_kinds: Some(Vec::new()),
            mcp: false,
            ..q(None, 100)
        })
        .await
        .unwrap();
    assert_eq!(kinds(&only_llm.items), ["log:openai-chat"]);
    let only_ev = store
        .run_trace(&TraceQuery {
            event_kinds: Some(vec!["tool-call".into(), "egress".into()]),
            llm: false,
            mcp: false,
            ..q(None, 100)
        })
        .await
        .unwrap();
    assert_eq!(kinds(&only_ev.items), ["tool-call", "egress"]);

    // append-only: Ereignisse lassen sich nicht ändern.
    assert!(
        raw.exec("UPDATE run_event SET kind = 'issued'")
            .await
            .is_err(),
        "UPDATE auf run_event muss scheitern"
    );

    // Suche: Zeitraum und Ablehnungen.
    let base = RunListQuery {
        limit: 10,
        now_ms: now_ms(),
        ..RunListQuery::default()
    };
    let hit = |q: RunListQuery| {
        let store = store.clone();
        async move { store.list_runs(&q).await.unwrap().len() }
    };
    assert_eq!(
        hit(RunListQuery {
            denied: Some(true),
            ..base.clone()
        })
        .await,
        1
    );
    assert_eq!(
        hit(RunListQuery {
            denied: Some(false),
            ..base.clone()
        })
        .await,
        0
    );
    assert_eq!(
        hit(RunListQuery {
            from_ms: Some(now_ms() + 60_000),
            ..base.clone()
        })
        .await,
        0
    );
    assert_eq!(
        hit(RunListQuery {
            to_ms: Some(now_ms() + 60_000),
            ..base.clone()
        })
        .await,
        1
    );
    assert_eq!(
        hit(RunListQuery {
            agent: Some("trace-agent".into()),
            subject: Some("bob".into()),
            ..base.clone()
        })
        .await,
        1
    );
}

#[tokio::test]
async fn sqlite_file() {
    let path = std::env::temp_dir().join(format!("aigw-run-trace-{}.db", new_id().simple()));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Store::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let raw = Raw::Sqlite(sqlx::SqlitePool::connect(&url).await.unwrap());
    run(store, raw).await;
    let _ = std::fs::remove_file(&path);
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
    let store = Store::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let raw = Raw::Postgres(sqlx::PgPool::connect(&url).await.unwrap());
    run(store, raw).await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
