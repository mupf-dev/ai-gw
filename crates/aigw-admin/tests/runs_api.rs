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
        let token = self.token.clone();
        self.call_as(&token, method, path, body).await
    }

    /// GET als Text (Export): Status, Content-Type, Content-Disposition, Body.
    async fn text(&self, path: &str) -> (StatusCode, String, String, String) {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let req = Request::builder()
            .uri(format!("http://{}/admin/api/v1{path}", self.addr))
            .header("authorization", format!("Bearer {}", self.token))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let res = client.request(req).await.unwrap();
        let h = |n: &str| {
            res.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        let (ct, cd) = (h("content-type"), h("content-disposition"));
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, ct, cd, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn call_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let write = matches!(method, Method::PUT | Method::PATCH | Method::DELETE)
            || path.ends_with("/suspend");
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}/admin/api/v1{path}", self.addr))
            .header("authorization", format!("Bearer {token}"));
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
    start_with(store, None).await
}

async fn start_with(
    store: Store,
    runs: Option<std::sync::Arc<aigw_proxy::runs::RunService>>,
) -> Env {
    store.migrate().await.unwrap();
    let (token, secret) = aigw_admin::BootstrapToken::generate().unwrap();
    let state = AdminState::from_config(
        store.clone(),
        &AdminAuthConfig::default(),
        Some(token),
        None,
    )
    .unwrap()
    .with_run_service(runs);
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

    trace_section(&env, &store, a.claims.run_id, key_id, team_id).await;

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

/// AIGW-139: Zeitleiste (Ereignisse + Request-Log), Filter, Pagination, Export mit Audit,
/// Suche nach Zeitraum/Ablehnungen, Rechte (fremdes Team sieht den Lauf nicht).
async fn trace_section(
    env: &Env,
    store: &Store,
    run: aigw_core::resource::Id,
    key: aigw_core::resource::Id,
    team: aigw_core::resource::Id,
) {
    use aigw_store::observe::{GuardrailRow, RequestLogRow};
    let t0 = (now_s() + 10) * 1000;
    let row = |at: i64, endpoint: &str| RequestLogRow {
        id: new_id().to_string(),
        at,
        endpoint: endpoint.into(),
        api_key_id: Some(key.to_string()),
        team_id: Some(team.to_string()),
        model_group: (endpoint != "mcp").then(|| "gpt".into()),
        status: 200,
        input_tokens: 100,
        output_tokens: 20,
        cost: 2_500_000,
        latency_ms: 321,
        run_id: Some(run.to_string()),
        ..RequestLogRow::default()
    };
    let mut llm = row(t0, "openai-chat");
    llm.guardrails = vec![GuardrailRow {
        plugin: "pii".into(),
        category: "email".into(),
        action: "mask".into(),
        count: 2,
    }];
    let mcp = row(t0 + 10, "mcp");
    store
        .write_request_batch(&[&llm, &mcp], &[], &[])
        .await
        .unwrap();
    let mut call = RunEvent::new(run, RunEventKind::ToolCall, t0 + 11);
    call.server = Some("gh".into());
    call.tool = Some("create_issue".into());
    call.request_id = Some(mcp.id.clone());
    call.data = Some(json!({"source": "internal", "effect": "write", "outcome": "ok"}));
    store.record_run_batch(&[], &[call]).await.unwrap();

    let path = format!("/runs/{run}/trace");
    let (s, v) = env.call(Method::GET, &path, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let kinds: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["issued", "tainted", "llm", "tool-call"], "{v}");
    assert_eq!(v["run"]["traceId"], run.simple().to_string());
    let llm_e = &v["items"][2];
    assert_eq!(llm_e["source"], "request-log");
    assert_eq!(llm_e["request"]["modelGroup"], "gpt");
    assert_eq!(llm_e["request"]["guardrails"][0]["count"], 2);
    assert_eq!(llm_e["request"]["apiKey"], "k1");
    let call_e = &v["items"][3];
    assert_eq!(call_e["source"], "event");
    assert_eq!(call_e["request"]["latencyMs"], 321);
    assert_eq!(call_e["data"]["effect"], "write");
    // Filter und Pagination.
    let (_, v) = env
        .call(Method::GET, &format!("{path}?kind=llm,tool-call"), None)
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let (_, v) = env
        .call(Method::GET, &format!("{path}?limit=3"), None)
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 3);
    let c = v["nextCursor"].as_str().unwrap().to_owned();
    let (_, v) = env
        .call(Method::GET, &format!("{path}?limit=3&cursor={c}"), None)
        .await;
    assert_eq!(v["items"][0]["kind"], "tool-call");
    assert!(v.get("nextCursor").is_none());
    let (s, _) = env
        .call(Method::GET, &format!("{path}?kind=Kaputt!"), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Export NDJSON (Standard) und JSON, jeweils auditiert.
    let (s, ct, cd, body) = env.text(&format!("{path}/export")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(ct.starts_with("application/x-ndjson"), "{ct}");
    assert!(cd.contains(&format!("run-{run}.ndjson")), "{cd}");
    let lines: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["kind"], "run");
    assert_eq!(lines[0]["data"]["run"]["id"], run.to_string());
    assert!(lines.iter().all(|l| l["runId"] == run.to_string()));
    let (s, ct, _, body) = env
        .text(&format!("{path}/export?format=json&kind=llm"))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(ct.starts_with("application/json"));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["items"].as_array().unwrap().len(), 1);
    let (_, v) = env
        .call(Method::GET, "/audit-log?kind=run&action=export", None)
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2, "{v}");

    // Suche: Zeitraum, Ablehnungen.
    let (_, v) = env
        .call(
            Method::GET,
            "/runs?from=2000-01-01T00:00:00Z&denied=false",
            None,
        )
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2, "{v}");
    let (_, v) = env
        .call(Method::GET, "/runs?to=2000-01-01T00:00:00Z", None)
        .await;
    assert!(v["items"].as_array().unwrap().is_empty());
    let (_, v) = env.call(Method::GET, "/runs?denied=true", None).await;
    assert!(v["items"].as_array().unwrap().is_empty());

    // Rechte wie Logs: Betrachter eines fremden Teams sieht weder Lauf noch Zeitleiste;
    // Betrachter des eigenen Teams schon.
    for (path, body) in [(
        "/teams",
        json!({"metadata": {"name": "other"}, "spec": {"organization": "o"}}),
    )] {
        let (s, v) = env.call(Method::POST, path, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    let key_for = |name: &str, team: &str| json!({"name": name, "roles": [{"role": "viewer", "organization": "o", "team": team}]});
    let (s, other) = env
        .call(
            Method::POST,
            "/admin-api-keys",
            Some(key_for("v-other", "other")),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{other}");
    let (_, own) = env
        .call(
            Method::POST,
            "/admin-api-keys",
            Some(key_for("v-own", "platform")),
        )
        .await;
    let other = other["secret"].as_str().unwrap();
    let own = own["secret"].as_str().unwrap();
    let (s, _) = env.call_as(other, Method::GET, &path, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = env
        .call_as(other, Method::GET, &format!("{path}/export"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = env.call_as(other, Method::GET, "/runs", None).await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
    let (s, v) = env.call_as(own, Method::GET, &path, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 4);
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

/// AIGW-143: Admins stellen Laufkennungen für einen gewählten Key aus (`POST /admin/api/v1/runs`):
/// Kennung einmal in der Antwort, prüfbar, Lauf gespeichert, Audit ohne Kennung, Rechte wie
/// beim Sperren, nur aktive Keys, ohne Lauf-Kontrolle `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_issues_run_token() {
    use std::sync::Arc;
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let signer = || aigw_core::runs::RunSigner::new([("k".to_owned(), [7u8; 32])]);
    let runs = Arc::new(aigw_proxy::runs::RunService::new(
        aigw_proxy::runs::RunSettings::default(),
        signer(),
        Arc::new(store.clone()),
    ));
    let env = start_with(store.clone(), Some(runs)).await;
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
            "/teams",
            json!({"metadata": {"name": "other"}, "spec": {"organization": "o"}}),
        ),
        (
            "/api-keys",
            json!({"metadata": {"name": "k1"}, "spec": {"organization": "o", "team": "platform"}}),
        ),
        (
            "/api-keys",
            json!({"metadata": {"name": "k2"}, "spec": {"organization": "o", "team": "platform"}}),
        ),
    ] {
        let (s, v) = env.call(Method::POST, path, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{path}: {v}");
    }
    let (_, key) = env.call(Method::GET, "/api-keys/k1", None).await;

    // Ausstellen: Ticket-Auslöser → tainted; Kennung gültig und an den Key gebunden.
    let (s, v) = env
        .call(
            Method::POST,
            "/runs",
            Some(
                json!({"apiKey": "k1", "agent": "claude-code", "subject": "alice@example.org",
                        "trigger": {"kind": "ticket", "ref": "OPS-7"}, "ttlSecs": 600}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["header"], "x-aigw-run");
    assert_eq!(v["tainted"], true);
    let token = v["token"].as_str().unwrap().to_owned();
    let claims = signer().verify(&token, now_s()).unwrap();
    assert_eq!(claims.api_key_id.to_string(), key["id"].as_str().unwrap());
    assert_eq!(claims.subject.as_deref(), Some("alice@example.org"));
    assert!(claims.expires_at <= now_s() + 600);
    let run_id = v["runId"].as_str().unwrap().to_owned();
    let (s, r) = env
        .call(Method::GET, &format!("/runs/{run_id}"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["apiKey"], "k1");
    assert_eq!(r["team"], "platform");
    assert_eq!(r["agent"], "claude-code");
    assert_eq!(r["trigger"]["ref"], "OPS-7");
    assert_eq!(r["tainted"], true);
    // Lauf ist sperrbar wie jeder andere.
    let (s, _) = env
        .call(Method::POST, &format!("/runs/{run_id}/revoke"), None)
        .await;
    assert_eq!(s, StatusCode::OK);

    // Audit: Aktion issue, nie die Kennung.
    let (_, a) = env.call(Method::GET, "/audit-log?kind=run", None).await;
    let issue = a["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "issue")
        .unwrap_or_else(|| panic!("kein Audit-Eintrag: {a}"));
    assert!(!issue.to_string().contains(&token), "{issue}");
    assert_eq!(issue["after"]["runId"], run_id.as_str(), "{issue}");

    // Manuell = vertrauenswürdig, nicht tainted.
    let (s, v) = env
        .call(Method::POST, "/runs", Some(json!({"apiKey": "k1"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["tainted"], false);

    // Fehler: unbekannter Key, ungültige Gültigkeit, unbekanntes Feld, gesperrter Key.
    for (body, want) in [
        (json!({"apiKey": "nope"}), StatusCode::UNPROCESSABLE_ENTITY),
        (
            json!({"apiKey": "k1", "ttlSecs": 0}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"apiKey": "k1", "agent": ""}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"apiKey": "k1", "foo": 1}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (json!({}), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (s, v) = env.call(Method::POST, "/runs", Some(body.clone())).await;
        assert!(s == want || s == StatusCode::BAD_REQUEST, "{body}: {s} {v}");
    }
    let (s, v) = env.call(Method::POST, "/api-keys/k2/suspend", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = env
        .call(Method::POST, "/runs", Some(json!({"apiKey": "k2"})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("nicht aktiv"), "{v}");

    // Rechte: Team-Admin eines fremden Teams darf nicht; Viewer des eigenen auch nicht.
    let mk = |name: &str, role: &str, team: &str| json!({"name": name, "roles": [{"role": role, "organization": "o", "team": team}]});
    for (name, role, team, want) in [
        ("ta-other", "team-admin", "other", StatusCode::FORBIDDEN),
        ("v-own", "viewer", "platform", StatusCode::FORBIDDEN),
        ("ta-own", "team-admin", "platform", StatusCode::CREATED),
    ] {
        let (s, k) = env
            .call(Method::POST, "/admin-api-keys", Some(mk(name, role, team)))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{k}");
        let secret = k["secret"].as_str().unwrap();
        let (s, v) = env
            .call_as(secret, Method::POST, "/runs", Some(json!({"apiKey": "k1"})))
            .await;
        assert!(
            s == want || (want == StatusCode::FORBIDDEN && s == StatusCode::NOT_FOUND),
            "{name}: {s} {v}"
        );
    }

    // Ohne Lauf-Kontrolle: 404.
    let env2 = start(Store::connect("sqlite::memory:").await.unwrap()).await;
    let (s, _) = env2
        .call(Method::POST, "/runs", Some(json!({"apiKey": "k1"})))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// AIGW-163: automatische Läufe in der Admin-API – Herkunft und Session-Zuordnung in Liste und
/// Detail, Filter `origin`, Sperren nicht möglich (`409`), Not-Aus lässt sie aus.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_runs_listed_and_not_revocable() {
    use aigw_core::runs::{AutoSessionKind, NewAutoRun, RunStore};
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let env = start(store.clone()).await;
    for (path, body) in [
        (
            "/organizations",
            json!({"metadata": {"name": "o"}, "spec": {}}),
        ),
        (
            "/api-keys",
            json!({"metadata": {"name": "k1"}, "spec": {"organization": "o"}}),
        ),
    ] {
        let (s, v) = env.call(Method::POST, path, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{path}: {v}");
    }
    let (_, key) = env.call(Method::GET, "/api-keys/k1", None).await;
    let key_id: aigw_core::resource::Id = key["id"].as_str().unwrap().parse().unwrap();
    let now = now_s() * 1000;
    let auto = NewAutoRun {
        id: new_id(),
        api_key_id: key_id,
        api_key_name: "k1".into(),
        team_id: None,
        team_name: None,
        organization_id: None,
        organization_name: Some("o".into()),
        client: Some("cursor/1.7".into()),
        session_kind: AutoSessionKind::McpSession,
        session_ref: "9f3a1c07d2e84b16".into(),
        started_ms: now,
        expires_ms: now + 1_800_000,
        workload: None,
    };
    RunStore::upsert_auto_runs(&store, std::slice::from_ref(&auto))
        .await
        .unwrap();
    let tok = NewRun {
        claims: RunClaims {
            run_id: new_id(),
            api_key_id: key_id,
            team_id: None,
            subject: None,
            agent: Some("claude-code".into()),
            trigger_kind: TriggerKind::Manual,
            trigger_ref: None,
            trusted: true,
            issued_at: now_s(),
            expires_at: now_s() + 3600,
        },
        api_key_name: "k1".into(),
        team_name: None,
        organization_id: None,
        organization_name: Some("o".into()),
        workload: None,
    };
    store.create_run(&tok).await.unwrap();

    let (s, v) = env.call(Method::GET, "/runs?origin=auto", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["origin"], "auto");
    assert_eq!(items[0]["sessionKind"], "mcp-session");
    assert_eq!(items[0]["sessionRef"], "9f3a1c07d2e84b16");
    assert_eq!(items[0]["agent"], "cursor/1.7");
    assert_eq!(items[0]["status"], "active");
    let (_, v) = env.call(Method::GET, "/runs?origin=token", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["origin"], "token");
    assert!(v["items"][0].get("sessionKind").is_none());
    let (s, v) = env.call(Method::GET, "/runs?origin=quatsch", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    let (s, v) = env
        .call(Method::GET, &format!("/runs/{}", auto.id), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["origin"], "auto");
    let (s, v) = env
        .call(
            Method::POST,
            &format!("/runs/{}/revoke", auto.id),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/runs:revoke-all",
            Some(json!({"apiKey": "k1"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "nur der ausgestellte Lauf: {v}");
}
