// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Nutzer als Rollup-Dimension (AIGW-191, Migration 0029): Altdaten werden über die heutige
//! Zuordnung `api_key.user_id` nachgetragen, neue Einträge tragen den wirksamen Nutzer, Abfragen
//! gruppieren und filtern nach Nutzer. SQLite-Datei und – mit `AIGW_TEST_POSTGRES_URL` – Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::resource::{ApiKeySpec, ObjectMeta, OrganizationSpec, UserSpec, new_id};
use aigw_store::analytics::{Grouping, KeyFilter, RollupDim, RollupQuery};
use aigw_store::observe::{RequestLogRow, RollupCounts, RollupKey};
use aigw_store::{Backend, Store};
use sqlx::AssertSqlSafe;

const ACTOR: &str = "test";

async fn exec(url: &str, sql: &str) {
    if url.starts_with("sqlite:") {
        let p = sqlx::SqlitePool::connect(url).await.unwrap();
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
    } else {
        let p = sqlx::PgPool::connect(url).await.unwrap();
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
    }
}

async fn cost_by_user(store: &Store, filter: KeyFilter) -> Vec<(String, i64)> {
    let mut rows: Vec<(String, i64)> = store
        .query_rollups(&RollupQuery {
            from_ms: 0,
            to_ms: 600_000,
            step_ms: None,
            grouping: Grouping::Raw(RollupDim::User),
            filter,
            columns: vec!["cost"],
        })
        .await
        .unwrap()
        .into_iter()
        .map(|b| (b.group, b.counts.cost))
        .collect();
    rows.sort();
    rows
}

async fn scenario(store: &Store, url: &str) {
    // Bestand bis 0028: Nutzer anna mit Key, ein Key ohne Nutzer, Rollups ohne Nutzerspalte.
    store.migrate_until(28).await.unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("acme"),
            OrganizationSpec::default(),
        )
        .await
        .unwrap();
    let anna = store
        .create(ACTOR, ObjectMeta::named("anna"), UserSpec::default())
        .await
        .unwrap()
        .id;
    let ben = store
        .create(ACTOR, ObjectMeta::named("ben"), UserSpec::default())
        .await
        .unwrap()
        .id;
    let mut ids = Vec::new();
    for (name, user) in [("k-anna", Some("anna")), ("k-shared", None)] {
        let k = store
            .create_api_key(
                ACTOR,
                ObjectMeta::named(name),
                ApiKeySpec {
                    organization: "acme".into(),
                    user: user.map(Into::into),
                    ..ApiKeySpec::default()
                },
            )
            .await
            .unwrap();
        ids.push(k.key.id);
    }
    let pg = !url.starts_with("sqlite:");
    for (table, cost) in [("usage_rollup", 500), ("usage_rollup_hour", 500)] {
        for (key, c) in [(ids[0], cost), (ids[1], 70)] {
            let (bucket, key) = if pg {
                ("to_timestamp(60)".to_owned(), format!("'{key}'::uuid"))
            } else {
                ("60000".to_owned(), format!("'{key}'"))
            };
            exec(
                url,
                &format!(
                    "INSERT INTO {table} (bucket_start, api_key_id, requests, cost) \
                     VALUES ({bucket}, {key}, 1, {c})"
                ),
            )
            .await;
        }
    }

    // Migration 0029: Nachtrag über die Key-Zuordnung, Key ohne Nutzer bleibt ohne.
    store.migrate().await.unwrap();
    assert_eq!(
        cost_by_user(store, KeyFilter::default()).await,
        vec![(String::new(), 70), (anna.to_string(), 500)]
    );

    // Neuer Eintrag mit wirksamem Nutzer ben (delegiert über den geteilten Key).
    let log = RequestLogRow {
        id: new_id().to_string(),
        at: 120_000,
        endpoint: "openai-chat".into(),
        api_key_id: Some(ids[1].to_string()),
        user_id: Some(ben.to_string()),
        status: 200,
        cost: 30,
        ..RequestLogRow::default()
    };
    let key = RollupKey {
        bucket_start: 120_000,
        api_key_id: ids[1].to_string(),
        user_id: ben.to_string(),
        ..RollupKey::default()
    };
    let counts = RollupCounts {
        requests: 1,
        cost: 30,
        ..RollupCounts::default()
    };
    store
        .write_request_batch(&[&log], &[], &[(key, counts)])
        .await
        .unwrap();
    assert_eq!(
        cost_by_user(
            store,
            KeyFilter {
                users: Some(vec![ben.to_string()]),
                ..KeyFilter::default()
            }
        )
        .await,
        vec![(ben.to_string(), 30)]
    );
    let got = store.get_request_log(&log.id).await.unwrap().unwrap();
    assert_eq!(got.user_id.as_deref(), Some(ben.to_string().as_str()));
}

#[tokio::test]
async fn sqlite_file() {
    let dir = std::env::temp_dir().join(format!("aigw-rollup-user-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}/aigw.db?mode=rwc", dir.display());
    let store = Store::connect(&url).await.unwrap();
    assert_eq!(store.backend(), Backend::Sqlite);
    scenario(&store, &url).await;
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
    let store = Store::connect(&url).await.unwrap();
    scenario(&store, &url).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
