// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startup-Overrides (AIGW-145, Migration 0021): Lesen/Schreiben, Revision (`If-Match`),
//! unverändert = kein Schreibvorgang, Audit mit Änderungen, keine neue `config_version`
//! (kein Snapshot-Neubau). SQLite und Postgres (`AIGW_TEST_POSTGRES_URL`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::BTreeMap;

use aigw_core::resource::new_id;
use aigw_store::{Store, StoreError};
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let empty = store.startup_overrides().await.unwrap();
    assert_eq!(empty.revision, 0);
    assert!(empty.values.is_empty());
    let version = store.config_version().await.unwrap();

    let v1: BTreeMap<String, Value> = [
        ("runs.sync_interval_ms".to_owned(), json!(250)),
        ("egress.ports".to_owned(), json!([443, 8443])),
        ("runs.require_run".to_owned(), Value::Null),
    ]
    .into();
    let s = store
        .put_startup_overrides("user:alice", &v1, Some(0))
        .await
        .unwrap();
    assert_eq!(s.revision, 1);
    let got = store.startup_overrides().await.unwrap();
    assert_eq!(got.values, v1);
    assert_eq!(got.revision, 1);
    assert_eq!(got.updated_by.as_deref(), Some("user:alice"));
    // Kein Snapshot-Neubau.
    assert_eq!(store.config_version().await.unwrap(), version);

    // Veraltete Revision → PreconditionFailed.
    let err = store
        .put_startup_overrides("user:bob", &BTreeMap::new(), Some(0))
        .await
        .unwrap_err();
    assert!(
        matches!(err, StoreError::PreconditionFailed { .. }),
        "{err}"
    );

    // Unverändert: Revision bleibt, kein Audit-Eintrag.
    let before = store.audit_log(100).await.unwrap().len();
    let same = store
        .put_startup_overrides("user:bob", &v1, Some(1))
        .await
        .unwrap();
    assert_eq!(same.revision, 1);
    assert_eq!(store.audit_log(100).await.unwrap().len(), before);

    // Zurücksetzen (leer) ohne Revisionsprüfung.
    let s = store
        .put_startup_overrides("user:bob", &BTreeMap::new(), None)
        .await
        .unwrap();
    assert_eq!(s.revision, 2);
    assert!(store.startup_overrides().await.unwrap().values.is_empty());

    let log = store.audit_log(100).await.unwrap();
    let entries: Vec<_> = log
        .iter()
        .filter(|e| e.kind == aigw_store::startup::AUDIT_KIND)
        .collect();
    assert_eq!(entries.len(), 2);
    let last = entries[0];
    assert_eq!(last.actor, "user:bob");
    let after = last.after.as_ref().unwrap();
    assert_eq!(after["revision"], 2);
    assert_eq!(
        after["changes"]["egress.ports"]["before"],
        json!([443, 8443])
    );
    assert_eq!(after["changes"]["egress.ports"]["after"], Value::Null);
    // Hash-Kette bleibt gültig.
    assert!(store.verify_audit_chain().await.unwrap().ok);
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
    let db = format!("aigw_startup_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let store = Store::connect(&format!("{prefix}/{db}")).await.unwrap();
    run(store.clone()).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
