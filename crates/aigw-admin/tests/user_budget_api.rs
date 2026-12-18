// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Nutzerbudget in der Budget-Übersicht (AIGW-189): Nutzer mit Budget, Limits und Modellen über
//! die Admin-API anlegen, Verbrauch im Ledger erscheint unter `GET /usage/budgets?level=user`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::sync::Arc;

use aigw_admin::AdminState;
use aigw_admin::usage::{UsageState, router as usage_router};
use aigw_billing::{BudgetKey, BudgetLevel};
use aigw_core::config::{AdminAuthConfig, CounterBackendKind};
use aigw_core::resource::{BudgetPeriod, UserSpec};
use aigw_store::Store;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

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
            // F38: If-Match ist Pflicht.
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
    let usage = usage_router(UsageState {
        store: store.clone(),
        calendar: Arc::new(aigw_billing::Calendar::utc()),
        auth: Arc::clone(&state.auth),
        counters: CounterBackendKind::Local,
    });
    let app = aigw_admin::router_with(state).merge(usage);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr,
        token: secret,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_budget_in_overview() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let env = start(store.clone()).await;

    let (s, v) = env
        .call(
            Method::POST,
            "/users",
            Some(json!({"metadata": {"name": "anna"}, "spec": {
                "allowedModels": ["gpt-4o"],
                "limits": [{"metric": "requests", "limit": 10, "window": "minute"}],
                "budget": {"amount": "50", "period": "month", "hardLimit": true}
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["spec"]["budget"]["amount"], "50", "{v}");
    assert_eq!(v["spec"]["allowedModels"][0], "gpt-4o", "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/users",
            Some(json!({"metadata": {"name": "ohne-budget"}, "spec": {}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let (s, v) = env
        .call(Method::GET, "/usage/budgets?level=user", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "nur Nutzer mit Budget: {v}");
    let i = &items[0];
    assert_eq!(i["level"], "user");
    assert_eq!(i["targetName"], "anna");
    assert_eq!(i["used"], "0");

    // Verbrauch im Ledger (wie vom Gateway geschrieben) erscheint in der Übersicht.
    let id = store.get::<UserSpec>("anna").await.unwrap().id;
    let start_ms = time::OffsetDateTime::parse(
        i["periodStart"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp()
        * 1000;
    let key = BudgetKey {
        level: BudgetLevel::User,
        target: id,
        period: BudgetPeriod::Month,
        period_start_ms: start_ms,
    };
    store
        .sync_budget_usage(&[(key, 40_000_000_000)], &[], 1)
        .await
        .unwrap();
    let (_, v) = env
        .call(Method::GET, "/usage/budgets?level=user", None)
        .await;
    let i = &v["items"][0];
    assert_eq!(i["used"], "40", "{v}");
    assert_eq!(i["percent"], 80, "{v}");

    // Ohne Filter ist die Nutzerebene dabei, mit anderem Filter nicht.
    let (_, v) = env.call(Method::GET, "/usage/budgets", None).await;
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["level"] == "user"),
        "{v}"
    );
    let (_, v) = env
        .call(Method::GET, "/usage/budgets?level=team", None)
        .await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
}
