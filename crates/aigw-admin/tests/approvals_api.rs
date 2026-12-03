// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Freigabeanträge über die Admin-API (AIGW-132): Liste mit Filtern, Detail mit Argumenten und
//! Hash, Freigeben/Ablehnen mit Kommentar, Vier-Augen-Prinzip (Subjekt des Laufs, Inhaber des
//! Keys; Admin-Keys zählen als ihr Ersteller), gesperrter Lauf, Audit, Webhook
//! `approval.decided`, Metrik. SQLite und – mit `AIGW_TEST_POSTGRES_URL` – Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::sync::{Arc, Mutex};

use aigw_admin::{AdminState, ApprovalHooks};
use aigw_core::approvals::{NewApproval, args_hash, canonical_json};
use aigw_core::config::AdminAuthConfig;
use aigw_core::resource::{Id, new_id};
use aigw_core::runs::{NewRun, RunClaims, TriggerKind};
use aigw_store::Store;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

struct Env {
    addr: std::net::SocketAddr,
    token: String,
    events: Arc<Mutex<Vec<(String, Value)>>>,
    metrics: Arc<aigw_proxy::runs::RunMetrics>,
}

impl Env {
    async fn call_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}/admin/api/v1{path}", self.addr))
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                Bytes::from(b.to_string())
            }
            None => Bytes::new(),
        };
        let res = client
            .request(req.body(Full::new(body)).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call_as(&self.token.clone(), method, path, body).await
    }
}

async fn start(store: Store) -> Env {
    store.migrate().await.unwrap();
    let (token, secret) = aigw_admin::BootstrapToken::generate().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let metrics = Arc::new(aigw_proxy::runs::RunMetrics::default());
    // Bootstrap bleibt an, damit der Test einen zweiten Admin (Admin-Key) anlegen kann.
    let cfg = AdminAuthConfig {
        bootstrap: aigw_core::config::BootstrapMode::On,
        ..AdminAuthConfig::default()
    };
    let state = AdminState::from_config(store.clone(), &cfg, Some(token), None)
        .unwrap()
        .with_approval_hooks(ApprovalHooks {
            metrics: Some(Arc::clone(&metrics)),
            emit: Some(Arc::new(move |name: &str, data: Value| {
                seen.lock().unwrap().push((name.to_owned(), data));
            })),
        });
    let app = aigw_admin::router_with(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr,
        token: secret,
        events,
        metrics,
    }
}

fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}

fn new_run(key: Id, team: Id, subject: &str) -> NewRun {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    NewRun {
        claims: RunClaims {
            run_id: new_id(),
            api_key_id: key,
            team_id: Some(team),
            subject: Some(subject.into()),
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some("OPS-5".into()),
            trusted: false,
            issued_at: now,
            expires_at: now + 3600,
        },
        api_key_name: "k1".into(),
        team_name: Some("platform".into()),
        organization_id: None,
        organization_name: Some("o".into()),
        workload: None,
    }
}

async fn request(store: &Store, run: &NewRun, user: Option<&str>, args: Value) -> Id {
    let c = canonical_json(&args);
    let now = now_ms();
    let a = NewApproval {
        id: new_id(),
        run_id: Some(run.claims.run_id),
        api_key_id: run.claims.api_key_id,
        api_key_name: "k1".into(),
        api_key_user: user.map(str::to_owned),
        team_id: run.claims.team_id,
        team_name: Some("platform".into()),
        organization_id: None,
        organization_name: Some("o".into()),
        subject: run.claims.subject.clone(),
        agent: run.claims.agent.clone(),
        trigger_ref: run.claims.trigger_ref.clone(),
        server: "github".into(),
        tool: "create_issue".into(),
        args_hash: args_hash(&c),
        arguments: c,
        source: "internal".into(),
        effect: "write".into(),
        rule: "builtin:tainted-write".into(),
        reason: "Freigabe erforderlich".into(),
        request_id: None,
        created_at_ms: now,
        expires_at_ms: now + 3_600_000,
    };
    store.open_approval(&a, now).await.unwrap().id
}

async fn scenario(store: Store) {
    let env = start(store.clone()).await;
    for (path, body) in [
        (
            "/organizations",
            json!({"metadata": {"name": "o"}, "spec": {}}),
        ),
        (
            "/teams",
            json!({"metadata": {"name": "platform"}, "spec": {"organization": "o"}}),
        ),
        (
            "/api-keys",
            json!({"metadata": {"name": "k1"}, "spec": {"organization": "o", "team": "platform"}}),
        ),
    ] {
        let (s, v) = env.call(Method::POST, path, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{path}: {v}");
    }
    // Zweiter Admin (Admin-API-Key, angelegt vom Bootstrap-Admin; Geheimnis nur einmal).
    let (s, second) = env
        .call(
            Method::POST,
            "/admin-api-keys",
            Some(json!({"name": "approver", "roles": [{"role": "admin"}]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{second}");
    let approver = second["secret"].as_str().unwrap().to_owned();
    let (_, key) = env.call(Method::GET, "/api-keys/k1", None).await;
    let key_id: Id = key["id"].as_str().unwrap().parse().unwrap();
    let (_, team) = env.call(Method::GET, "/teams/platform", None).await;
    let team_id: Id = team["id"].as_str().unwrap().parse().unwrap();

    // Lauf im Auftrag von alice: der Bootstrap-Admin darf entscheiden.
    let alice = new_run(key_id, team_id, "alice");
    store.create_run(&alice).await.unwrap();
    let id = request(&store, &alice, Some("bob"), json!({"title": "Bug", "n": 1})).await;

    // Liste (offen) und Detail mit Argumenten und Hash.
    let (s, list) = env.call(Method::GET, "/approvals?open=true", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let item = &list["items"][0];
    assert_eq!(item["id"], id.to_string());
    assert_eq!(item["status"], "pending");
    assert_eq!(item["canDecide"], true);
    assert_eq!(item["arguments"], json!({"n": 1, "title": "Bug"}));
    assert_eq!(item["argsHash"].as_str().unwrap().len(), 64);
    let (s, detail) = env
        .call(Method::GET, &format!("/approvals/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(detail["subject"], "alice");
    assert_eq!(detail["triggerRef"], "OPS-5");
    assert_eq!(detail["apiKeyUser"], "bob");
    let (s, _) = env
        .call(Method::GET, &format!("/approvals/{}", new_id()), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = env.call(Method::GET, "/approvals?status=bogus", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Kommentar zu lang → 400.
    let long = "x".repeat(3000);
    let (s, _) = env
        .call(
            Method::POST,
            &format!("/approvals/{id}/approve"),
            Some(json!({"comment": long})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Freigeben mit Kommentar.
    let (s, v) = env
        .call(
            Method::POST,
            &format!("/approvals/{id}/approve"),
            Some(json!({"comment": "passt"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "approved");
    assert_eq!(v["decidedBy"], "bootstrap-admin");
    assert_eq!(v["comment"], "passt");
    assert_eq!(v["canDecide"], false);
    // Zweite Entscheidung → 409.
    let (s, _) = env
        .call(Method::POST, &format!("/approvals/{id}/reject"), None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Webhook und Metrik.
    {
        let ev = env.events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].0, "approval.decided");
        assert_eq!(ev[0].1["decision"], "approve");
        assert_eq!(ev[0].1["approvalId"], id.to_string());
    }
    let mut out = String::new();
    env.metrics.render_prometheus(&mut out);
    assert!(out.contains("aigw_run_approvals_total{event=\"approved\"} 1"));

    // Vier-Augen-Prinzip: Lauf im Auftrag des Bootstrap-Admins selbst.
    let own = new_run(key_id, team_id, "bootstrap-admin");
    store.create_run(&own).await.unwrap();
    let own_id = request(&store, &own, None, json!({"x": 1})).await;
    let (_, v) = env
        .call(Method::GET, &format!("/approvals/{own_id}"), None)
        .await;
    assert_eq!(v["canDecide"], false);
    assert!(v["decideHint"].as_str().unwrap().contains("Vier-Augen"));
    let (s, v) = env
        .call(Method::POST, &format!("/approvals/{own_id}/approve"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // Ein anderer Admin (Admin-Key) darf; ablehnen mit Kommentar.
    let (s, v) = env
        .call_as(
            &approver,
            Method::POST,
            &format!("/approvals/{own_id}/reject"),
            Some(json!({"comment": "nein"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "rejected");
    assert_eq!(v["decidedBy"], "admin-key:approver");

    // Inhaber des Keys (`apiKeyUser`) darf den Aufruf seines Keys nicht freigeben.
    let carol = new_run(key_id, team_id, "carol");
    store.create_run(&carol).await.unwrap();
    let held = request(&store, &carol, Some("bootstrap-admin"), json!({"y": 2})).await;
    let (s, v) = env
        .call(Method::POST, &format!("/approvals/{held}/approve"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("Inhaber"));

    // Gesperrter Lauf → keine Freigabe (409).
    store
        .revoke_run(carol.claims.run_id, "user:x", None, now_ms())
        .await
        .unwrap();
    let (s, v) = env
        .call_as(
            &approver,
            Method::POST,
            &format!("/approvals/{held}/approve"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Filter: erledigt, Zustand, Lauf.
    let (_, v) = env.call(Method::GET, "/approvals?open=false", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let (_, v) = env
        .call(Method::GET, "/approvals?status=rejected", None)
        .await;
    assert_eq!(v["items"][0]["id"], own_id.to_string());
    let (_, v) = env
        .call(
            Method::GET,
            &format!("/approvals?runId={}", alice.claims.run_id),
            None,
        )
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let (_, v) = env.call(Method::GET, "/approvals?limit=1", None).await;
    let cursor = v["nextCursor"].as_str().unwrap().to_owned();
    let (_, v2) = env
        .call(
            Method::GET,
            &format!("/approvals?limit=10&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(v2["items"].as_array().unwrap().len(), 2);

    // Audit.
    let (_, v) = env
        .call(Method::GET, "/audit-log?kind=approval", None)
        .await;
    let actions: Vec<_> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    assert!(actions.contains(&"approve".to_owned()), "{actions:?}");
    assert!(actions.contains(&"reject".to_owned()), "{actions:?}");
}

#[tokio::test]
async fn sqlite() {
    scenario(Store::connect("sqlite::memory:").await.unwrap()).await;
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
    scenario(Store::connect(&format!("{prefix}/{db}")).await.unwrap()).await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
