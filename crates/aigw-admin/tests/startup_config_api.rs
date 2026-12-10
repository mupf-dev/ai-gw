// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startkonfiguration über die Admin-API (AIGW-145): wirksame Werte mit Herkunft und
//! Redaktion (kein Geheimnis in der Antwort), Startup-Overrides (aktuell ↔ nächster Start,
//! Prüfung mit den Start-Validatoren, Vorrang YAML/Umgebung, `If-Match`, Audit), Nur-YAML
//! (`admin.ui_startup_overrides: false`, `gitops.read_only_admin`), nur globale Admins.
//! SQLite und Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::net::SocketAddr;
use std::sync::Arc;

use aigw_admin::admin_keys::AdminKeyAuthenticator;
use aigw_admin::runtime_settings::RuntimeAdmin;
use aigw_admin::startup_config::StartupAdmin;
use aigw_admin::{AdminState, AuthChain, BootstrapToken};
use aigw_core::resource::new_id;
use aigw_core::runtime_settings::RuntimeBase;
use aigw_core::startup::{ConfigSources, StartupReport};
use aigw_store::{Keyring, MasterKey, Store};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

const YAML: &str = r#"
store:
  url: "postgres://aigw:PG-GEHEIM@db.internal:5432/aigw?sslpassword=SSL-GEHEIM"
counters:
  redis_url: "redis://:REDIS-GEHEIM@redis:6379/0"
observe:
  otlp:
    headers:
      authorization: "Bearer OTLP-GEHEIM"
runs:
  max_ttl_secs: 72000
mcp:
  auth:
    token_targets:
      - scope_prefix: "https://graph.microsoft.com/"
        hosts: ["mcp.example.org"]
admin:
  auth:
    oidc:
      client_secret_env: OIDC_SECRET_VAR_GEHEIM
"#;

async fn send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    token: &str,
    if_match: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}/admin/api/v1{path}"))
        .header("authorization", format!("Bearer {token}"));
    if let Some(m) = if_match {
        req = req.header("if-match", m);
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
    let etag = res
        .headers()
        .get("etag")
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    for secret in [
        "PG-GEHEIM",
        "SSL-GEHEIM",
        "REDIS-GEHEIM",
        "OTLP-GEHEIM",
        "OIDC_SECRET_VAR_GEHEIM",
        "ENV-GEHEIM",
    ] {
        assert!(
            !text.contains(secret),
            "{secret} in Antwort auf {path}: {text}"
        );
    }
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::Null),
        etag,
    )
}

struct Env {
    addr: SocketAddr,
    token: String,
}

impl Env {
    async fn call(
        &self,
        m: Method,
        path: &str,
        if_match: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value, Option<String>) {
        send(self.addr, m, path, &self.token, if_match, body).await
    }
}

async fn start(store: Store, yaml: &str, read_only: bool, report: StartupReport) -> Env {
    store.migrate().await.unwrap();
    let ring = Arc::new(Keyring::new(MasterKey::generate().unwrap().0));
    let (token, secret) = BootstrapToken::generate().unwrap();
    let chain: Arc<dyn aigw_admin::AdminAuthenticator> = Arc::new(
        AuthChain::new()
            .bearer(Arc::new(AdminKeyAuthenticator::new(store.clone())))
            .bearer(Arc::new(token)),
    );
    let vars = vec![
        ("AIGW_RUNS__SYNC_INTERVAL_MS".to_owned(), "500".to_owned()),
        (
            "AIGW_COUNTERS__REDIS_URL".to_owned(),
            "redis://:ENV-GEHEIM@r2:6379".to_owned(),
        ),
    ];
    let base = aigw_core::Config::from_yaml_with_env(yaml, vars.clone()).unwrap();
    let sources = ConfigSources::from_yaml_and_env(yaml, vars);
    let admin = aigw_admin::router_with(
        AdminState::new(store.clone(), chain)
            .with_keyring(ring)
            .with_read_only(read_only)
            .with_runtime(RuntimeAdmin {
                base: RuntimeBase::from_config(&base),
                ..RuntimeAdmin::default()
            })
            .with_startup(StartupAdmin {
                running: base.clone(),
                base,
                sources,
                report,
            }),
    );
    let admin = aigw_admin::read_only::apply(admin, read_only);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, admin).await.unwrap() });
    Env {
        addr,
        token: secret,
    }
}

fn field<'a>(fields: &'a Value, path: &str) -> &'a Value {
    fields
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("Feld {path} fehlt"))
}

async fn scenario(store: Store) {
    let report = StartupReport {
        enabled: true,
        error: Some("runs.sync_interval_ms: 100–60000".into()),
        ..StartupReport::default()
    };
    let env = start(store, YAML, false, report).await;

    // --- Wirksame Startkonfiguration ------------------------------------------------------------
    let (s, eff, _) = env.call(Method::GET, "/config/effective", None, None).await;
    assert_eq!(s, StatusCode::OK, "{eff}");
    let f = &eff["fields"];
    assert_eq!(
        field(f, "store.url")["value"],
        "postgres://db.internal:5432/aigw"
    );
    assert_eq!(field(f, "store.url")["origin"], "yaml");
    assert_eq!(field(f, "store.url")["overridable"], false);
    assert_eq!(field(f, "counters.redis_url")["origin"], "env");
    assert_eq!(
        field(f, "counters.redis_url")["envVar"],
        "AIGW_COUNTERS__REDIS_URL"
    );
    assert_eq!(field(f, "observe.otlp.headers")["value"], "<redacted>");
    assert_eq!(field(f, "observe.otlp.headers")["redacted"], true);
    assert_eq!(field(f, "runs.max_ttl_secs")["value"], 72000);
    assert_eq!(field(f, "runs.max_ttl_secs")["origin"], "yaml");
    assert_eq!(field(f, "runs.max_ttl_secs")["locked"], true);
    assert_eq!(field(f, "runs.enabled")["origin"], "default");
    assert_eq!(field(f, "runs.enabled")["restartRequired"], true);
    // Laufzeit-Einstellung (GatewaySettings): ohne Neustart änderbar.
    assert_eq!(field(f, "runs.profile")["restartRequired"], false);
    assert_eq!(eff["startup"]["error"], "runs.sync_interval_ms: 100–60000");

    // Ressource GatewaySettings setzt runs.profile → Herkunft „resource“.
    let (s, b, _) = env
        .call(
            Method::POST,
            "/gateway-settings",
            None,
            Some(json!({"metadata": {"name": "default"}, "spec": {"runs": {"profile": "strict"}}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (_, eff, _) = env.call(Method::GET, "/config/effective", None, None).await;
    assert_eq!(field(&eff["fields"], "runs.profile")["origin"], "resource");
    assert_eq!(field(&eff["fields"], "runs.profile")["value"], "strict");

    // --- Overrides -------------------------------------------------------------------------------
    let (s, v, etag) = env
        .call(Method::GET, "/config/startup-overrides", None, None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revision"], 0);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["pendingRestart"], false);
    let etag = etag.unwrap();
    let sync = field(&v["fields"], "runs.sync_interval_ms");
    assert_eq!(sync["locked"], true);
    assert_eq!(sync["origin"], "env");
    assert_eq!(field(&v["fields"], "runs.enabled")["locked"], false);

    // If-Match fehlt → 428.
    let body = json!({"values": {
        "runs.enabled": false,
        "egress.ports": [443, 8443],
        // AIGW-160: MCP-Upstream-Anmeldung.
        "mcp.auth.state_ttl_secs": 300,
        "mcp.auth.claims_challenge": "tool-error",
        "mcp.auth.public_base_url": "https://gw.example.org",
        "mcp.upstream.identity_idle_secs": 120,
        "mcp.max_sessions_per_user": 20,
    }});
    let (s, _, _) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            None,
            Some(body.clone()),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_REQUIRED);
    // Durch Deployment festgelegt → 409.
    for locked in ["runs.sync_interval_ms", "runs.max_ttl_secs"] {
        let (s, p, _) = env
            .call(
                Method::PUT,
                "/config/startup-overrides",
                Some("*"),
                Some(json!({"values": {locked: 1000}})),
            )
            .await;
        assert_eq!(s, StatusCode::CONFLICT, "{locked}: {p}");
    }
    // Nie per UI: Store, Secrets, Admin, web_fetch.allow_private_targets → 422.
    for path in [
        "store.url",
        "secrets.master_key_env",
        "server.control.listen",
        "admin.auth.bootstrap",
        "mcp.builtin.web_fetch.allow_private_targets",
        "observe.otlp.headers",
        // AIGW-160: Vertrauensanker der MCP-Upstream-Anmeldung (K8/E44).
        "mcp.auth.token_targets",
        "mcp.auth.agent_blueprints",
        "mcp.auth.allow_dynamic_registration",
    ] {
        let (s, p, _) = env
            .call(
                Method::PUT,
                "/config/startup-overrides",
                Some("*"),
                Some(json!({"values": {path: "x"}})),
            )
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {p}");
    }
    // Start-Validatoren: Grenzen und Typen → 422.
    for (path, value) in [
        ("runs.default_ttl_secs", json!(0)),
        ("events.concurrency", json!(0)),
        ("egress.listen", json!("kein-socket")),
        ("server.roles", json!(["quatsch"])),
        ("runs.enabled", json!("ja")),
        ("observe.otlp.endpoint", json!("https://user:pw@otel:4318")),
        // AIGW-160: Grenzen wie beim Start.
        ("mcp.upstream.identity_idle_secs", json!(1)),
        (
            "mcp.upstream.max_identity_connections_per_server",
            json!(999_999),
        ),
        ("mcp.max_sessions_per_user", json!(0)),
        ("mcp.auth.claims_challenge", json!("redirect")),
        ("mcp.auth.public_base_url", json!("gateway.example.org")),
        ("mcp.auth.state_ttl_secs", json!(10)),
        ("mcp.auth.token_cache_entries", json!(0)),
        ("mcp.auth.refresh_skew_secs", json!(9999)),
        ("mcp.auth.max_refresh_per_minute", json!(0)),
    ] {
        let (s, p, _) = env
            .call(
                Method::PUT,
                "/config/startup-overrides",
                Some("*"),
                Some(json!({"values": {path: value}})),
            )
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {p}");
    }
    // Gültig, mit ETag.
    let (s, v, etag2) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            Some(&etag),
            Some(body),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revision"], 1);
    assert_eq!(v["pendingRestart"], true);
    let en = field(&v["fields"], "runs.enabled");
    assert_eq!(en["current"], true);
    assert_eq!(en["next"], false);
    assert_eq!(en["value"], false);
    assert_eq!(en["pendingRestart"], true);
    assert!(v["yaml"].as_str().unwrap().contains("egress:"), "{v}");
    let ttl = field(&v["fields"], "mcp.auth.state_ttl_secs");
    assert_eq!(ttl["group"], "mcp.auth");
    assert_eq!(ttl["current"], 600);
    assert_eq!(ttl["next"], 300);
    assert_eq!(
        field(&v["fields"], "mcp.auth.claims_challenge")["next"],
        "tool-error"
    );
    assert_eq!(
        field(&v["fields"], "mcp.max_sessions_per_user")["group"],
        "mcp"
    );
    assert!(
        v["yaml"].as_str().unwrap().contains("state_ttl_secs: 300"),
        "{v}"
    );
    assert_ne!(etag2.as_deref(), Some(etag.as_str()));
    // Alter ETag → 412.
    let (s, _, _) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            Some(&etag),
            Some(json!({"values": {}})),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);

    // Wirksam erst nach Neustart: effektive Konfiguration unverändert.
    let (_, eff, _) = env.call(Method::GET, "/config/effective", None, None).await;
    assert_eq!(field(&eff["fields"], "runs.enabled")["value"], true);
    // AIGW-160: Vertrauensanker lesbar, gruppiert unter mcp, nicht änderbar.
    for path in [
        "mcp.auth.token_targets",
        "mcp.auth.agent_blueprints",
        "mcp.auth.allow_dynamic_registration",
    ] {
        let f = field(&eff["fields"], path);
        assert_eq!(f["section"], "mcp", "{path}");
        assert_eq!(f["redacted"], false, "{path}: {f}");
        assert_eq!(f["overridable"], false, "{path}");
    }
    assert_eq!(
        field(&eff["fields"], "mcp.auth.token_targets")["value"][0]["hosts"][0],
        "mcp.example.org"
    );
    assert_eq!(
        field(&eff["fields"], "mcp.auth.token_targets")["origin"],
        "yaml"
    );
    assert_eq!(
        field(&eff["fields"], "mcp.auth.state_ttl_secs")["value"],
        600
    );
    assert_eq!(
        field(&eff["fields"], "mcp.auth.state_ttl_secs")["overridable"],
        true
    );

    // Audit-Eintrag mit Änderungen.
    let (s, log, _) = env
        .call(Method::GET, "/audit-log?limit=50", None, None)
        .await;
    assert_eq!(s, StatusCode::OK, "{log}");
    let text = log.to_string();
    assert!(text.contains("startup-overrides"), "{text}");
    assert!(text.contains("egress.ports"), "{text}");

    // Nur globale Admins (auch lesend).
    let (_, k, _) = env
        .call(
            Method::POST,
            "/admin-api-keys",
            None,
            Some(json!({"name": "viewer", "roles": [{"role": "viewer"}]})),
        )
        .await;
    let viewer = k["secret"].as_str().unwrap().to_owned();
    for path in ["/config/effective", "/config/startup-overrides"] {
        let (s, _, _) = send(env.addr, Method::GET, path, &viewer, None, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
    }

    // Zurücksetzen.
    let (s, v, _) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            Some("*"),
            Some(json!({"values": {}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRestart"], false);
    assert_eq!(v["yaml"], "");
}

/// `admin.ui_startup_overrides: false` und Modus „nur YAML“: Lesen ja, Schreiben nein.
async fn locked_down(store: Store) {
    let env = start(
        store.clone(),
        "admin:\n  ui_startup_overrides: false\n",
        false,
        StartupReport::default(),
    )
    .await;
    let (s, v, _) = env
        .call(Method::GET, "/config/startup-overrides", None, None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["enabled"], false);
    let (s, _, _) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            Some("*"),
            Some(json!({"values": {"runs.enabled": false}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let env = start(store, "", true, StartupReport::default()).await;
    let (s, _, _) = env.call(Method::GET, "/config/effective", None, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, p, _) = env
        .call(
            Method::PUT,
            "/config/startup-overrides",
            Some("*"),
            Some(json!({"values": {"runs.enabled": false}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        p["type"].as_str().map(|t| t.ends_with("read-only")),
        Some(true),
        "{p}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_in_memory() {
    scenario(Store::connect("sqlite::memory:").await.unwrap()).await;
    locked_down(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_startup_api_{}", new_id().simple());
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
