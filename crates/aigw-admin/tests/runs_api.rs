// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Läufe über die Admin-API (AIGW-129/131): Liste mit Filtern, Detail mit Taint-Quellen und
//! Ereignissen, Sperre einzeln und Not-Aus je Key/Team, Audit, Einstufung an `McpServer`
//! (Prüfung, Anzeige), `requireRun` an `McpGrant`, `when`/`appliesTo` an Tool-Richtlinien.
//! SQLite und – mit `AIGW_TEST_POSTGRES_URL` – Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use aigw_admin::AdminState;
use aigw_core::config::AdminAuthConfig;
use aigw_core::resource::new_id;
use aigw_core::runs::{NewRun, RunClaims, RunEvent, RunEventKind, RunFlag, TriggerKind};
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
}

impl Env {
    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let write = matches!(method, Method::PUT | Method::PATCH | Method::DELETE);
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}/admin/api/v1{path}", self.addr))
            .header("authorization", format!("Bearer {}", self.token));
        if write {
            req = req.header("if-match", "*");
        }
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
}

async fn start(store: Store) -> Env {
    store.migrate().await.unwrap();
    let (token, secret) = aigw_admin::BootstrapToken::generate().unwrap();
    let state = AdminState::from_config(
        store.clone(),
        &AdminAuthConfig::default(),
        Some(token),
        None,
    )
    .unwrap();
    let app = aigw_admin::router_with(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr,
        token: secret,
    }
}

fn now_s() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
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
    let (_, key) = env.call(Method::GET, "/api-keys/k1", None).await;
    let key_id: aigw_core::resource::Id = key["id"].as_str().unwrap().parse().unwrap();
    let (_, team) = env.call(Method::GET, "/teams/platform", None).await;
    let team_id: aigw_core::resource::Id = team["id"].as_str().unwrap().parse().unwrap();

    let mk = |r: &str, trusted: bool| NewRun {
        claims: RunClaims {
            run_id: new_id(),
            api_key_id: key_id,
            team_id: Some(team_id),
            subject: Some("alice".into()),
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Ticket,
            trigger_ref: Some(r.into()),
            trusted,
            issued_at: now_s(),
            expires_at: now_s() + 3600,
        },
        api_key_name: "k1".into(),
        team_name: Some("platform".into()),
        organization_id: None,
        organization_name: Some("o".into()),
        workload: None,
    };
    let a = mk("OPS-1", true);
    let b = mk("OPS-2", false);
    store.create_run(&a).await.unwrap();
    store.create_run(&b).await.unwrap();
    let mut ev = RunEvent::new(a.claims.run_id, RunEventKind::Tainted, (now_s() + 5) * 1000);
    ev.server = Some("web".into());
    ev.tool = Some("fetch".into());
    ev.data = Some(json!({"source": "tool"}));
    store
        .set_run_flag(a.claims.run_id, RunFlag::Tainted, &ev)
        .await
        .unwrap();

    // Liste und Filter.
    let (s, v) = env.call(Method::GET, "/runs", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert_eq!(v["items"][0]["status"], "active");
    let (_, v) = env.call(Method::GET, "/runs?triggerRef=OPS-1", None).await;
    assert_eq!(v["items"][0]["id"], a.claims.run_id.to_string());
    assert_eq!(v["items"][0]["trigger"]["ref"], "OPS-1");
    let (_, v) = env
        .call(Method::GET, "/runs?apiKey=k1&team=platform&limit=1", None)
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let cursor = v["nextCursor"].as_str().unwrap().to_owned();
    let (_, v) = env
        .call(Method::GET, &format!("/runs?limit=1&cursor={cursor}"), None)
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert!(v.get("nextCursor").is_none());
    let (s, _) = env.call(Method::GET, "/runs?apiKey=unbekannt", None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = env.call(Method::GET, "/runs?status=kaputt", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Detail mit Taint-Quellen und Ereignissen.
    let (s, v) = env
        .call(Method::GET, &format!("/runs/{}", a.claims.run_id), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["tainted"], true);
    assert_eq!(v["flagSources"][0]["tool"], "fetch");
    assert_eq!(v["flagSources"][0]["source"], "tool");
    assert_eq!(v["events"][0]["kind"], "issued");
    let (_, v) = env
        .call(Method::GET, &format!("/runs/{}", b.claims.run_id), None)
        .await;
    assert_eq!(v["flagSources"][0]["source"], "trigger");
    let (s, _) = env
        .call(Method::GET, &format!("/runs/{}", new_id()), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = env.call(Method::GET, "/runs/kein-uuid", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Sperre einzeln (mit und ohne Body), Not-Aus je Team.
    let (s, v) = env
        .call(
            Method::POST,
            &format!("/runs/{}/revoke", a.claims.run_id),
            Some(json!({"reason": "Verdacht"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "revoked");
    assert_eq!(v["revokeReason"], "Verdacht");
    let (s, _) = env
        .call(
            Method::POST,
            &format!("/runs/{}/revoke", a.claims.run_id),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "idempotent");
    let (s, _) = env
        .call(Method::POST, "/runs:revoke-all", Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = env
        .call(
            Method::POST,
            "/runs:revoke-all",
            Some(json!({"team": "platform", "reason": "Not-Aus"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1);
    assert_eq!(v["runIds"][0], b.claims.run_id.to_string());
    let (_, v) = env.call(Method::GET, "/runs?status=active", None).await;
    assert!(v["items"].as_array().unwrap().is_empty());
    let (_, v) = env.call(Method::GET, "/runs?status=revoked", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    // Audit.
    let (_, v) = env.call(Method::GET, "/audit-log?kind=run", None).await;
    let actions: Vec<_> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    assert!(actions.contains(&"revoke".to_owned()), "{v}");
    assert!(actions.contains(&"revoke-all".to_owned()), "{v}");

    // Einstufung am McpServer: Prüfung und Rückgabe; requireRun an der Freigabe.
    let (s, v) = env
        .call(
            Method::POST,
            "/mcp-servers",
            Some(json!({"metadata": {"name": "gh"}, "spec": {
                "url": "https://mcp.example.org/mcp",
                "classification": {"rules": [{"tools": ["get_*"]}]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/mcp-servers",
            Some(json!({"metadata": {"name": "gh"}, "spec": {
                "url": "https://mcp.example.org/mcp",
                "classification": {"source": "internal",
                    "rules": [{"tools": ["get_*", "search_*"], "effect": "read"},
                              {"tools": ["send_*"], "effect": "egress"}]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["spec"]["classification"]["rules"][1]["effect"], "egress");
    let (s, v) = env
        .call(
            Method::POST,
            "/mcp-grants",
            Some(json!({"metadata": {"name": "g"}, "spec": {
                "server": "gh", "subject": {"level": "team", "target": "platform"},
                "requireRun": true}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["spec"]["requireRun"], true);

    // Tool-Richtlinien mit Bedingungen.
    let (s, v) = env
        .call(
            Method::POST,
            "/tool-policies",
            Some(json!({"metadata": {"name": "tw"}, "spec": {
                "scope": {"level": "global"}, "action": "require-approval",
                "when": {"runTainted": true, "effect": ["write"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["spec"]["when"]["runTainted"], true);
    let (s, v) = env
        .call(
            Method::POST,
            "/tool-policies",
            Some(json!({"metadata": {"name": "bad"}, "spec": {
                "scope": {"level": "global"}, "action": "block-reject",
                "appliesTo": ["llm"], "when": {"runSensitive": true}}})),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite() {
    scenario(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
