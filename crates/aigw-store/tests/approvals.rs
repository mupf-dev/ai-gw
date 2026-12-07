// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-132: Freigabeanträge (Migration 0018) – Anlegen und Wiedererkennen (kein Duplikat),
//! Entscheidung nur einmal, atomarer Verbrauch genau einmal (auch gleichzeitig), geänderte
//! Argumente → neuer Antrag, Ablauf, Lauf-Ereignisse, Liste mit Filtern/Bereichen, Aufräumen –
//! gegen SQLite und (mit `AIGW_TEST_POSTGRES_URL`) Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_core::approvals::{ApprovalStatus, NewApproval, args_hash, canonical_json};
use aigw_core::resource::new_id;
use aigw_core::runs::{NewRun, RunClaims, RunStore, TriggerKind};
use aigw_store::Store;
use aigw_store::approvals::{ApprovalListQuery, DecideOutcome};
use aigw_store::runs::RunScope;
use serde_json::json;
use sqlx::AssertSqlSafe;

fn ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

fn new_run(key: uuid::Uuid) -> NewRun {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    NewRun {
        claims: RunClaims {
            run_id: uuid::Uuid::now_v7(),
            api_key_id: key,
            team_id: None,
            subject: Some("alice".into()),
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some("OPS-9".into()),
            trusted: true,
            issued_at: now,
            expires_at: now + 3600,
        },
        api_key_name: "k1".into(),
        team_name: Some("platform".into()),
        organization_id: Some(new_id()),
        organization_name: Some("org".into()),
        workload: None,
    }
}

fn approval(
    run: Option<uuid::Uuid>,
    key: uuid::Uuid,
    args: &serde_json::Value,
    now: i64,
) -> NewApproval {
    let c = canonical_json(args);
    NewApproval {
        id: uuid::Uuid::now_v7(),
        run_id: run,
        api_key_id: key,
        api_key_name: "k1".into(),
        api_key_user: Some("bob".into()),
        team_id: None,
        team_name: Some("platform".into()),
        organization_id: None,
        organization_name: Some("org".into()),
        subject: Some("alice".into()),
        agent: Some("claude-code".into()),
        trigger_ref: Some("OPS-9".into()),
        server: "github".into(),
        tool: "create_issue".into(),
        args_hash: args_hash(&c),
        arguments: c,
        source: "internal".into(),
        effect: "write".into(),
        rule: "builtin:tainted-write".into(),
        reason: "Freigabe erforderlich".into(),
        request_id: Some(uuid::Uuid::now_v7().to_string()),
        created_at_ms: now,
        expires_at_ms: now + 60_000,
    }
}

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let key = new_id();
    let r = new_run(key);
    let run_id = r.claims.run_id;
    store.create_run(&r).await.unwrap();
    let now = ms() + 1_000;
    let args = json!({"title": "Bug", "labels": ["a", "b"], "n": 1.0});

    // Anlegen, dann wiedererkennen (gleiche Argumente in anderer Schreibweise: kein Duplikat).
    let a = approval(Some(run_id), key, &args, now);
    let m = RunStore::open_approval(&store, &a, now).await.unwrap();
    assert!(m.created);
    assert_eq!(m.status, ApprovalStatus::Pending);
    let same = approval(
        Some(run_id),
        key,
        &serde_json::from_str(r#"{"n":1,"labels":["a","b"],"title":"Bug"}"#).unwrap(),
        now + 1,
    );
    let m2 = store.open_approval(&same, now + 1).await.unwrap();
    assert!(!m2.created);
    assert_eq!(m2.id, a.id);
    // Gleichzeitig mehrfach: genau ein Antrag.
    let mut tasks = Vec::new();
    let other_args = json!({"title": "parallel"});
    for i in 0..8 {
        let s = store.clone();
        let x = approval(Some(run_id), key, &other_args, now + i);
        tasks.push(tokio::spawn(async move {
            s.open_approval(&x, now + 10).await.unwrap()
        }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        ids.push(t.await.unwrap().id);
    }
    ids.dedup();
    assert_eq!(ids.len(), 1, "{ids:?}");

    // Nicht freigegeben → nicht verbrauchbar.
    assert!(
        store
            .consume_approval(a.id, "x", now + 2)
            .await
            .unwrap()
            .is_none()
    );
    // Entscheiden: freigeben genau einmal.
    let d = store
        .decide_approval(a.id, true, "user:carol", Some("ok"), now + 3)
        .await
        .unwrap();
    let DecideOutcome::Decided(row) = d else {
        panic!("{d:?}")
    };
    assert_eq!(row.status, ApprovalStatus::Approved);
    assert_eq!(row.decided_by.as_deref(), Some("user:carol"));
    assert!(matches!(
        store
            .decide_approval(a.id, false, "user:dave", None, now + 4)
            .await
            .unwrap(),
        DecideOutcome::NotPending(_)
    ));
    assert!(matches!(
        store
            .decide_approval(new_id(), true, "x", None, now)
            .await
            .unwrap(),
        DecideOutcome::NotFound
    ));
    // Wiedererkennen liefert jetzt die Freigabe.
    let m3 = store.open_approval(&same, now + 5).await.unwrap();
    assert_eq!((m3.id, m3.status), (a.id, ApprovalStatus::Approved));

    // Verbrauch genau einmal, auch gleichzeitig.
    let rid = uuid::Uuid::now_v7().to_string();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let s = store.clone();
        let rid = rid.clone();
        tasks.push(tokio::spawn(async move {
            s.consume_approval(a.id, &rid, now + 6).await.unwrap()
        }));
    }
    let mut won = Vec::new();
    for t in tasks {
        if let Some(args) = t.await.unwrap() {
            won.push(args);
        }
    }
    assert_eq!(won.len(), 1);
    assert_eq!(won[0], canonical_json(&args));
    let row = store.get_approval(a.id).await.unwrap().unwrap();
    assert_eq!(row.status, ApprovalStatus::Executed);
    assert_eq!(row.executed_request_id.as_deref(), Some(rid.as_str()));
    // Danach: identischer Aufruf → neuer Antrag.
    let again = approval(Some(run_id), key, &args, now + 7);
    let m4 = store.open_approval(&again, now + 7).await.unwrap();
    assert!(m4.created);
    assert_ne!(m4.id, a.id);
    // Abgelehnt → wird wiedererkannt (kein neuer Antrag bis zum Ablauf).
    let DecideOutcome::Decided(rej) = store
        .decide_approval(m4.id, false, "user:carol", Some("nein"), now + 8)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(rej.status, ApprovalStatus::Rejected);
    let m5 = store.open_approval(&again, now + 9).await.unwrap();
    assert_eq!((m5.id, m5.status), (m4.id, ApprovalStatus::Rejected));
    assert_eq!(m5.comment.as_deref(), Some("nein"));

    // Ablauf: offener Antrag nach expires_at → neuer Antrag; nicht entscheidbar.
    let late_args = json!({"title": "spät"});
    let late = approval(Some(run_id), key, &late_args, now);
    let ml = store.open_approval(&late, now).await.unwrap();
    assert!(matches!(
        store
            .decide_approval(ml.id, true, "user:carol", None, now + 60_000)
            .await
            .unwrap(),
        DecideOutcome::NotPending(_)
    ));
    let late2 = approval(Some(run_id), key, &late_args, now + 60_001);
    let ml2 = store.open_approval(&late2, now + 60_001).await.unwrap();
    assert!(ml2.created);
    assert_eq!(
        store.get_approval(ml.id).await.unwrap().unwrap().status,
        ApprovalStatus::Expired
    );

    // Ohne Lauf: an den Key gebunden (eigene Bindung).
    let keyed = approval(None, key, &args, now);
    let mk = store.open_approval(&keyed, now).await.unwrap();
    assert!(mk.created);

    // Lauf-Ereignisse.
    let kinds: Vec<_> = store
        .run_events(run_id, 100)
        .await
        .unwrap()
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    for k in [
        "approval-requested",
        "approval-decided",
        "approval-executed",
    ] {
        assert!(kinds.contains(&k), "{k} fehlt in {kinds:?}");
    }

    // Liste: offen, erledigt, Zustand, Lauf, Bereiche, Cursor.
    let base = ApprovalListQuery {
        limit: 100,
        now_ms: now + 10,
        ..ApprovalListQuery::default()
    };
    let open = store
        .list_approvals(&ApprovalListQuery {
            open: Some(true),
            ..base.clone()
        })
        .await
        .unwrap();
    assert!(open.iter().all(|r| r.status == ApprovalStatus::Pending));
    assert!(open.iter().any(|r| r.id == mk.id));
    let executed = store
        .list_approvals(&ApprovalListQuery {
            status: Some(ApprovalStatus::Executed),
            ..base.clone()
        })
        .await
        .unwrap();
    assert_eq!(executed.len(), 1);
    let done = store
        .list_approvals(&ApprovalListQuery {
            open: Some(false),
            run_id: Some(run_id),
            ..base.clone()
        })
        .await
        .unwrap();
    assert!(done.iter().any(|r| r.id == a.id) && done.iter().any(|r| r.id == m4.id));
    let scoped = store
        .list_approvals(&ApprovalListQuery {
            scopes: Some(vec![RunScope {
                organization: Some("andere".into()),
                team: None,
            }]),
            ..base.clone()
        })
        .await
        .unwrap();
    assert!(scoped.is_empty());
    let page1 = store
        .list_approvals(&ApprovalListQuery {
            limit: 2,
            ..base.clone()
        })
        .await
        .unwrap();
    let last = page1.last().unwrap();
    let page2 = store
        .list_approvals(&ApprovalListQuery {
            before: Some((last.created_at, last.id)),
            ..base.clone()
        })
        .await
        .unwrap();
    assert!(page2.iter().all(|r| !page1.iter().any(|p| p.id == r.id)));

    // Aufräumen mit dem Lauf.
    store.purge_runs(now + 10_000_000).await.unwrap();
    assert!(store.get_approval(a.id).await.unwrap().is_none());
}

/// AIGW-140: Status nur innerhalb der Bindung, Weckrufe bei Entscheidung, Verbrauch und
/// Sperre. `b`: zweite Instanz (eigener Store auf derselben Datenbank) – bei Postgres über
/// `LISTEN`, sonst `None`.
async fn status_and_signals(a: Store, b: Option<Store>) {
    let key = new_id();
    let r = new_run(key);
    let run_id = r.claims.run_id;
    a.create_run(&r).await.unwrap();
    let now = ms();
    let binding = format!("run:{run_id}");
    let x = approval(Some(run_id), key, &json!({"t": "status"}), now);
    a.open_approval(&x, now).await.unwrap();

    // Nur dieselbe Bindung sieht den Antrag – ohne Argumente.
    let s = a
        .approval_state(x.id, &binding, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.status, ApprovalStatus::Pending);
    assert_eq!(s.args_hash, x.args_hash);
    assert!(!s.run_revoked);
    assert!(
        a.approval_state(x.id, &format!("key:{key}"), now)
            .await
            .unwrap()
            .is_none(),
        "an den Lauf gebunden, nicht an den Key"
    );
    assert!(
        a.approval_state(x.id, &format!("run:{}", new_id()), now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        a.approval_state(new_id(), &binding, now)
            .await
            .unwrap()
            .is_none()
    );
    // Wirksamer Zustand: nach Ablauf `expired`.
    let s = a
        .approval_state(x.id, &binding, x.expires_at_ms + 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.status, ApprovalStatus::Expired);

    // Weckrufe im eigenen Prozess.
    let mut local = a.subscribe_approval_signals();
    a.decide_approval(x.id, false, "user:carol", Some("nein"), now + 1)
        .await
        .unwrap();
    assert_eq!(local.recv().await.unwrap(), x.id);
    let s = a
        .approval_state(x.id, &binding, now + 2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.status, ApprovalStatus::Rejected);
    assert_eq!(s.comment.as_deref(), Some("nein"));
    assert!(s.decided_at_ms.is_some());

    // Zweite Instanz: Weckruf über NOTIFY/LISTEN.
    if let Some(b) = b {
        let listener = b.spawn_approval_listener().unwrap();
        let mut remote = b.subscribe_approval_signals();
        let mut got = false;
        for i in 0..40 {
            let y = approval(Some(run_id), key, &json!({"t": "remote", "i": i}), now);
            a.open_approval(&y, now).await.unwrap();
            a.decide_approval(y.id, true, "user:carol", None, now + 1)
                .await
                .unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
            while let Ok(Ok(sig)) = tokio::time::timeout_at(deadline, remote.recv()).await {
                if sig == y.id {
                    got = true;
                    break;
                }
            }
            if got {
                break;
            }
        }
        listener.abort();
        assert!(got, "kein Weckruf über LISTEN");
    }

    // Sperre des Laufs weckt (ID des Laufs) und wird im Status gemeldet.
    a.revoke_run(run_id, "user:test", None, now + 3)
        .await
        .unwrap();
    let mut seen = false;
    while let Ok(sig) = local.try_recv() {
        seen |= sig == run_id;
    }
    assert!(seen, "Sperre ohne Weckruf");
    let s = a
        .approval_state(x.id, &binding, now + 4)
        .await
        .unwrap()
        .unwrap();
    assert!(s.run_revoked);
}

#[tokio::test]
async fn sqlite_in_memory() {
    run(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test]
async fn sqlite_status_and_signals() {
    let s = Store::connect("sqlite::memory:").await.unwrap();
    s.migrate().await.unwrap();
    assert!(s.spawn_approval_listener().is_none());
    status_and_signals(s, None).await;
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
    let a = Store::connect(&format!("{prefix}/{db}")).await.unwrap();
    let b = Store::connect(&format!("{prefix}/{db}")).await.unwrap();
    status_and_signals(a.clone(), Some(b.clone())).await;
    a.close().await;
    b.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
