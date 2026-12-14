// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-177: Hinweise an die Anwendung im Request-Log – gespeichert in `request_log.metadata`
//! (`{"notices": […]}`, ohne Migration), gelesen auch mit unbekannten Codes einer neueren
//! Version (übersprungen) – gegen SQLite und (mit `AIGW_TEST_POSTGRES_URL`) Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::notice::{Notice, NoticeCode};
use aigw_core::resource::new_id;
use aigw_store::Store;
use aigw_store::observe::RequestLogRow;
use sqlx::AssertSqlSafe;

fn ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let now = ms();
    let with = RequestLogRow {
        id: new_id().to_string(),
        at: now,
        endpoint: "chat".into(),
        status: 200,
        notices: vec![
            Notice::new(NoticeCode::ToolsRemoved)
                .with_count(1)
                .with_source("tool-policy")
                .with_items(["shell_exec"]),
            Notice::new(NoticeCode::ParamsDropped).with_source("anthropic"),
        ],
        ..RequestLogRow::default()
    };
    let without = RequestLogRow {
        id: new_id().to_string(),
        at: now,
        endpoint: "chat".into(),
        status: 200,
        ..RequestLogRow::default()
    };
    store
        .write_request_batch(&[&with, &without], &[], &[])
        .await
        .unwrap();
    let back = store.get_request_log(&with.id).await.unwrap().unwrap();
    assert_eq!(back.notices, with.notices);
    let back = store.get_request_log(&without.id).await.unwrap().unwrap();
    assert!(back.notices.is_empty());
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
