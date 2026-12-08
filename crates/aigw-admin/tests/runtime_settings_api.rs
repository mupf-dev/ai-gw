// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Laufzeit-Einstellungen über die Admin-API (AIGW-144): `GatewaySettings` (Singleton, Prüfung
//! wie YAML, wirksame Werte mit Herkunft), `EgressPolicy` (Rechte je Ebene), `Webhook`
//! (Secret-Verweis, SSRF, Webhooks der Startkonfiguration, Testversand), Audit ohne
//! Geheimnisse, Modus „nur YAML“ und Hot Reload auf einer zweiten Instanz (eigener Reloader
//! auf derselben Datenbank). SQLite und Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use aigw_admin::admin_keys::AdminKeyAuthenticator;
use aigw_admin::runtime_settings::{ConfigWebhook, RuntimeAdmin, WebhookTestResult, WebhookTester};
use aigw_admin::{AdminState, AuthChain, BootstrapToken};
use aigw_core::resource::new_id;
use aigw_core::runtime_settings::{RuntimeBase, WebhookSpec};
use aigw_core::snapshot::SnapshotHandle;
use aigw_store::{Keyring, MasterKey, ReloadOptions, Reloader, ReloaderTask, Store};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

async fn send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder()
        .method(method.clone())
        .uri(format!("http://{addr}/admin/api/v1{path}"))
        .header("authorization", format!("Bearer {token}"));
    if matches!(method, Method::PUT | Method::DELETE) {
        req = req.header("if-match", "*");
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Bytes::from(serde_json::to_vec(&b).unwrap())
        }
        None => Bytes::new(),
    };
    let res = client
        .request(req.body(Full::new(body)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

/// Testversand ohne Netz.
struct FakeTester;

impl WebhookTester for FakeTester {
    fn test<'a>(
        &'a self,
        _name: &'a str,
        spec: &'a WebhookSpec,
    ) -> Pin<Box<dyn Future<Output = WebhookTestResult> + Send + 'a>> {
        Box::pin(async move {
            WebhookTestResult {
                ok: true,
                status: Some(204),
                error: None,
                signed: spec.secret.is_some(),
                duration_ms: 1,
            }
        })
    }
}

struct Env {
    addr: SocketAddr,
    token: String,
    second: SnapshotHandle,
    _tasks: (ReloaderTask, ReloaderTask),
}

async fn reloader(store: &Store, ring: &Arc<Keyring>) -> Reloader {
    Reloader::bootstrap(
        store.clone(),
        Arc::clone(ring),
        ReloadOptions {
            poll_interval: Some(Duration::from_millis(100)),
            debounce: Duration::from_millis(10),
            ..ReloadOptions::default()
        },
    )
    .await
    .unwrap()
}

async fn start(store: Store, read_only: bool) -> Env {
    store.migrate().await.unwrap();
    let ring = Arc::new(Keyring::new(MasterKey::generate().unwrap().0));
    let first = reloader(&store, &ring).await;
    // Zweite Instanz: eigener Reloader (Abfrage bzw. NOTIFY), keine Admin-API.
    let second = reloader(&store, &ring).await;
    let second_handle = second.handle().clone();
    let (token, secret) = BootstrapToken::generate().unwrap();
    let chain: Arc<dyn aigw_admin::AdminAuthenticator> = Arc::new(
        AuthChain::new()
            .bearer(Arc::new(AdminKeyAuthenticator::new(store.clone())))
            .bearer(Arc::new(token)),
    );
    let cfg = aigw_core::Config::from_yaml(
        "runs:\n  retention_days: 9\nevents:\n  webhooks:\n    - name: yaml-hook\n      url: https://yaml.example.org/h\n      events: [budget.*]\n      secret: {env: HOOK_SECRET_ENV}\n",
    )
    .unwrap();
    let admin = aigw_admin::router_with(
        AdminState::new(store.clone(), chain)
            .with_keyring(Arc::clone(&ring))
            .with_read_only(read_only)
            .with_runtime(RuntimeAdmin {
                base: RuntimeBase::from_config(&cfg),
                config_webhooks: cfg
                    .events
                    .webhooks
                    .iter()
                    .map(ConfigWebhook::from_config)
                    .collect(),
                tester: Some(Arc::new(FakeTester)),
            }),
    );
    let admin = aigw_admin::read_only::apply(admin, read_only);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, admin).await.unwrap() });
    Env {
        addr,
        token: secret,
        second: second_handle,
        _tasks: (first.spawn(), second.spawn()),
    }
}

impl Env {
    async fn call(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(self.addr, m, path, &self.token, body).await
    }
    async fn as_(
        &self,
        t: &str,
        m: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        send(self.addr, m, path, t, body).await
    }
}

async fn scenario(store: Store) {
    let env = start(store, false).await;
    let ok = |r: (StatusCode, Value), s: StatusCode| {
        assert_eq!(r.0, s, "{}", r.1);
        r.1
    };

    // --- GatewaySettings: Singleton `default`, Prüfung wie YAML --------------------------------
    ok(
        env.call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": "other"}, "spec": {}})),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
    );
    ok(
        env.call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": ""}, "spec": {"runs": {"approvalTtlSecs": 30}}})),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
    );
    ok(
        env.call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": ""},
                "spec": {"mcpGuard": {"sensitivePii": {"enabled": true, "config": {"acton": "mask"}}}}})),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
    );
    let v = ok(
        env.call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": ""},
                "spec": {"runs": {"profile": "strict", "approvalTtlSecs": 900},
                         "traces": {"perRun": false}}})),
        )
        .await,
        StatusCode::CREATED,
    );
    assert_eq!(v["metadata"]["name"], "default");
    ok(
        env.call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": "default"}, "spec": {}})),
        )
        .await,
        StatusCode::CONFLICT,
    );
    let eff = ok(
        env.call(Method::GET, "/gateway-settings:effective", None)
            .await,
        StatusCode::OK,
    );
    assert_eq!(eff["exists"], true);
    let field = |p: &str| {
        eff["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == p)
            .unwrap_or_else(|| panic!("{p} fehlt"))
            .clone()
    };
    assert_eq!(field("runs.profile")["source"], "resource");
    assert_eq!(field("runs.profile")["effective"], "strict");
    assert_eq!(field("runs.profile")["yaml"], "compat");
    assert_eq!(field("runs.retentionDays")["source"], "yaml");
    assert_eq!(field("runs.retentionDays")["effective"], 9);
    assert_eq!(field("runs.taintedWrite")["effective"], true);
    assert!(eff["restartOnly"].as_array().unwrap().len() > 3);

    // Zweite Instanz sieht die Änderung ohne Neustart.
    for _ in 0..100 {
        if env.second.load().runtime.settings().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let s = env
        .second
        .load()
        .runtime
        .settings()
        .cloned()
        .expect("zweite Instanz");
    assert_eq!(s.runs.approval_ttl_secs, Some(900));

    // Zurücksetzen eines Felds auf YAML = Feld leeren (PUT).
    ok(
        env.call(
            Method::PUT,
            "/gateway-settings/default",
            Some(json!({"metadata": {"name": "default"},
                "spec": {"runs": {"profile": "strict"}}})),
        )
        .await,
        StatusCode::OK,
    );
    for _ in 0..100 {
        if env
            .second
            .load()
            .runtime
            .settings()
            .is_some_and(|s| s.runs.approval_ttl_secs.is_none())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        env.second
            .load()
            .runtime
            .settings()
            .unwrap()
            .runs
            .approval_ttl_secs,
        None
    );

    // --- Webhook: Secret-Verweis, SSRF, nie Klartext ------------------------------------------
    ok(
        env.call(
            Method::POST,
            "/secrets",
            Some(json!({"metadata": {"name": "hook-hmac"},
                "spec": {"data": {"value": {"value": "hmac-sehr-geheim"}}}})),
        )
        .await,
        StatusCode::CREATED,
    );
    for (body, why) in [
        (json!({"url": "http://127.0.0.1:9/x"}), "privat"),
        (
            json!({"url": "https://h.example.org/", "secret": {"secret": "fehlt"}}),
            "Secret",
        ),
        (
            json!({"url": "https://h.example.org/", "secret": {"secret": "hook-hmac", "field": "x"}}),
            "Feld",
        ),
        (
            json!({"url": "https://h.example.org/", "events": ["a*b"]}),
            "Muster",
        ),
        (
            json!({"url": "https://h.example.org/", "secret": "klartext"}),
            "Klartext",
        ),
    ] {
        let (s, v) = env
            .call(
                Method::POST,
                "/webhooks",
                Some(json!({"metadata": {"name": "bad"}, "spec": body})),
            )
            .await;
        assert!(s.is_client_error(), "{why}: {s} {v}");
    }
    let w = ok(
        env.call(
            Method::POST,
            "/webhooks",
            Some(json!({"metadata": {"name": "ops"}, "spec": {
                "url": "https://hooks.example.org/aigw",
                "events": ["approval.requested", "approval.decided", "run.policy_denied"],
                "secret": {"secret": "hook-hmac"}}})),
        )
        .await,
        StatusCode::CREATED,
    );
    assert_eq!(w["spec"]["secret"], json!({"secret": "hook-hmac"}));
    let t = ok(
        env.call(Method::POST, "/webhooks/ops/test", None).await,
        StatusCode::OK,
    );
    assert_eq!(t["ok"], true);
    assert_eq!(t["signed"], true);
    let cfg = ok(
        env.call(Method::GET, "/webhooks:config", None).await,
        StatusCode::OK,
    );
    assert_eq!(cfg["webhooks"][0]["name"], "yaml-hook");
    assert_eq!(cfg["webhooks"][0]["secretSource"], "env");
    assert!(!cfg.to_string().contains("HOOK_SECRET_ENV"));
    assert!(
        cfg["knownEvents"]
            .as_array()
            .unwrap()
            .contains(&json!("approval.requested"))
    );
    // Secret in Verwendung.
    let (s, _) = env.call(Method::DELETE, "/secrets/hook-hmac", None).await;
    assert!(s.is_client_error(), "{s}");

    // --- EgressPolicy: Rechte je Ebene --------------------------------------------------------
    ok(
        env.call(
            Method::POST,
            "/organizations",
            Some(json!({"metadata": {"name": "acme"}, "spec": {}})),
        )
        .await,
        StatusCode::CREATED,
    );
    for team in ["dev", "ops"] {
        ok(
            env.call(
                Method::POST,
                "/teams",
                Some(json!({"metadata": {"name": team}, "spec": {"organization": "acme"}})),
            )
            .await,
            StatusCode::CREATED,
        );
    }
    let ta = ok(
        env.call(
            Method::POST,
            "/admin-api-keys",
            Some(json!({"name": "dev-admin", "roles": [
                {"role": "team-admin", "organization": "acme", "team": "dev"}]})),
        )
        .await,
        StatusCode::CREATED,
    )["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let policy = |name: &str, level: &str, target: Option<&str>| {
        let mut scope = json!({"level": level});
        if let Some(t) = target {
            scope["target"] = json!(t);
        }
        json!({"metadata": {"name": name}, "spec": {"scope": scope, "allow": ["pypi.org"], "deny": ["evil.example"]}})
    };
    ok(
        env.as_(
            &ta,
            Method::POST,
            "/egress-policies",
            Some(policy("dev-pypi", "team", Some("dev"))),
        )
        .await,
        StatusCode::CREATED,
    );
    ok(
        env.as_(
            &ta,
            Method::POST,
            "/egress-policies",
            Some(policy("ops-pypi", "team", Some("ops"))),
        )
        .await,
        StatusCode::FORBIDDEN,
    );
    ok(
        env.as_(
            &ta,
            Method::POST,
            "/egress-policies",
            Some(policy("all", "global", None)),
        )
        .await,
        StatusCode::FORBIDDEN,
    );
    ok(
        env.call(
            Method::POST,
            "/egress-policies",
            Some(policy("all", "global", None)),
        )
        .await,
        StatusCode::CREATED,
    );
    ok(
        env.call(
            Method::POST,
            "/egress-policies",
            Some(policy("mg", "model-group", Some("x"))),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
    );
    let list = ok(
        env.as_(&ta, Method::GET, "/egress-policies?level=team", None)
            .await,
        StatusCode::OK,
    );
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    // team-admin: keine globalen Einstellungen/Webhooks.
    ok(
        env.as_(
            &ta,
            Method::PUT,
            "/gateway-settings/default",
            Some(json!({"metadata": {"name": "default"}, "spec": {}})),
        )
        .await,
        StatusCode::FORBIDDEN,
    );
    ok(
        env.as_(&ta, Method::POST, "/webhooks/ops/test", None).await,
        StatusCode::FORBIDDEN,
    );
    for _ in 0..100 {
        if env.second.load().egress_policies.teams.contains_key("dev") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        env.second.load().egress_policies.teams["dev"].deny,
        vec!["evil.example"]
    );

    // --- Audit ohne Geheimnisse -----------------------------------------------------------------
    let log = ok(
        env.call(Method::GET, "/audit-log?limit=200", None).await,
        StatusCode::OK,
    );
    let text = log.to_string();
    assert!(text.contains("gateway-settings"), "{text}");
    assert!(text.contains("egress-policy"));
    assert!(text.contains("\"webhook\""));
    assert!(!text.contains("hmac-sehr-geheim"), "Geheimnis im Audit-Log");
}

/// Modus „nur YAML“: Schreiben gesperrt, Lesen und Testversand erlaubt.
async fn read_only(store: Store) {
    let env = start(store, true).await;
    let (s, _) = env
        .call(
            Method::POST,
            "/gateway-settings",
            Some(json!({"metadata": {"name": "default"}, "spec": {}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .call(
            Method::POST,
            "/webhooks",
            Some(json!({"metadata": {"name": "x"}, "spec": {"url": "https://h.example.org/"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .call(Method::GET, "/gateway-settings:effective", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    // Testversand ist kein Schreibzugriff (404: Webhook gibt es nicht).
    let (s, _) = env.call(Method::POST, "/webhooks/x/test", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_in_memory() {
    scenario(Store::connect("sqlite::memory:").await.unwrap()).await;
    read_only(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_runtime_api_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let store = Store::connect(&format!("{prefix}/{db}")).await.unwrap();
    scenario(store.clone()).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
