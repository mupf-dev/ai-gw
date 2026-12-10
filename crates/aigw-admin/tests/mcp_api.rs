// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Integrationstests AIGW-41: MCP-Server und -Freigaben über die Admin-API (CRUD, ETag,
//! Prüfungen inkl. SSRF, Rollen), GitOps-Regeln und Ende-zu-Ende über Snapshot (Hot Reload,
//! entschlüsselte Zugangsdaten) bis zum MCP-Endpunkt der Datenebene.
//!
//! Läuft gegen SQLite und – mit `AIGW_TEST_POSTGRES_URL` bzw. `scripts/check.sh` mit
//! `AIGW_TEST_POSTGRES=docker` – gegen Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aigw_admin::admin_keys::AdminKeyAuthenticator;
use aigw_admin::{AdminState, AuthChain, BootstrapToken, UpstreamPolicy};
use aigw_core::config::{AdminConfig, McpAgentBlueprint, McpConfig, McpTokenTarget};
use aigw_core::resource::new_id;
use aigw_core::snapshot::SnapshotHandle;
use aigw_proxy::{McpGateway, ProxyState, SnapshotAuthenticator};
use aigw_store::{Keyring, MasterKey, ReloadOptions, Reloader, ReloaderTask, Store};
use axum::response::IntoResponse;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

const UP_SECRET: &str = "mcp-upstream-geheimnis-0001";

struct Env {
    addr: SocketAddr,
    token: String,
    store: Store,
    keyring: Arc<Keyring>,
    snapshot: SnapshotHandle,
    reloader: ReloaderTask,
    fake: SocketAddr,
    fake_auth: Arc<Mutex<Vec<String>>>,
    _mcp: aigw_mcp::GatewayTask,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "kein JSON ({e}), Status {}: {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("Header {name} fehlt"))
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[track_caller]
    fn expect(self, status: StatusCode) -> Self {
        assert_eq!(self.status, status, "Antwort: {}", self.text());
        self
    }

    #[track_caller]
    fn detail(self, status: StatusCode) -> String {
        assert_eq!(self.status, status, "Antwort: {}", self.text());
        self.json()["detail"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

async fn send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Bytes::from(serde_json::to_vec(&b).unwrap())
        }
        None => Bytes::new(),
    };
    let res = client
        .request(with_if_match(req).body(Full::new(body)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body,
    }
}

/// Minimaler MCP-Upstream (Streamable HTTP, nur JSON-Antworten).
async fn start_fake(auth: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let app = axum::Router::new().route(
        "/mcp",
        axum::routing::post(move |headers: HeaderMap, body: Bytes| {
            let auth = Arc::clone(&auth);
            async move {
                if let Some(a) = headers.get("authorization") {
                    auth.lock().unwrap().push(a.to_str().unwrap().to_owned());
                }
                let msg: Value = serde_json::from_slice(&body).unwrap();
                let Some(id) = msg.get("id").cloned() else {
                    return StatusCode::ACCEPTED.into_response();
                };
                let result = match msg["method"].as_str().unwrap() {
                    "initialize" => json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}),
                    "tools/list" => json!({"tools": [{"name": "echo", "inputSchema": {"type": "object"}}, {"name": "drop_db", "inputSchema": {"type": "object"}}]}),
                    "tools/call" => json!({"content": [{"type": "text", "text": msg["params"]["arguments"]["text"].clone()}]}),
                    _ => json!({}),
                };
                let mut res = axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
                res.headers_mut().insert("mcp-session-id", axum::http::HeaderValue::from_static("s1"));
                res
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

impl Env {
    async fn start(store: Store) -> Self {
        store.migrate().await.unwrap();
        let keyring = Arc::new(Keyring::new(MasterKey::generate().unwrap().0));
        let reloader = Reloader::bootstrap(
            store.clone(),
            Arc::clone(&keyring),
            ReloadOptions {
                poll_interval: None,
                debounce: Duration::from_millis(10),
                ..ReloadOptions::default()
            },
        )
        .await
        .unwrap();
        let snapshot = reloader.handle().clone();
        let proxy = ProxyState {
            auth: Arc::new(SnapshotAuthenticator::new(snapshot.clone())),
            ..ProxyState::mock()
        };
        let admin_cfg = AdminConfig {
            allow_insecure_upstreams: vec!["127.0.0.1".into()],
            allow_private_upstreams: vec!["127.0.0.1".into()],
            ..AdminConfig::default()
        };
        let policy = UpstreamPolicy::from_config(&admin_cfg).unwrap();
        let gateway = Arc::new(McpGateway::new(&McpConfig::default(), policy.clone()).unwrap());
        let task = gateway.spawn(snapshot.clone());
        let (token, secret) = BootstrapToken::generate().unwrap();
        let chain: Arc<dyn aigw_admin::AdminAuthenticator> = Arc::new(
            AuthChain::new()
                .bearer(Arc::new(AdminKeyAuthenticator::new(store.clone())))
                .bearer(Arc::new(token)),
        );
        let admin = aigw_admin::router_with(
            AdminState::new(store.clone(), Arc::clone(&chain))
                .with_keyring(Arc::clone(&keyring))
                .with_upstream_policy(policy)
                // AIGW-156: Token-Ziel für entra-obo (Mock-Server auf 127.0.0.1).
                .with_mcp_token_targets(vec![McpTokenTarget {
                    scope_prefix: "api://m365-mcp/".into(),
                    hosts: vec!["127.0.0.1".into()],
                }])
                // AIGW-157: YAML-Opt-in für Agent-Blueprints (einer nur mit mode: obo).
                .with_mcp_agent_blueprints(vec![
                    McpAgentBlueprint {
                        client_id: "bp-app".into(),
                        modes: Vec::new(),
                        agents: Vec::new(),
                    },
                    McpAgentBlueprint {
                        client_id: "bp-obo".into(),
                        modes: vec![aigw_core::resource::McpAgentMode::Obo],
                        agents: Vec::new(),
                    },
                ]),
        )
        .merge(aigw_admin::mcp_status::router(
            aigw_admin::mcp_status::McpStatusState {
                store: store.clone(),
                auth: chain,
                gateway: Some(Arc::clone(&gateway)),
            },
        ));
        let app = aigw_proxy::mcp::router(proxy, gateway).merge(admin);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let fake_auth = Arc::new(Mutex::new(Vec::new()));
        let fake = start_fake(Arc::clone(&fake_auth)).await;
        Self {
            addr,
            token: secret,
            store,
            keyring,
            snapshot,
            reloader: reloader.spawn(),
            fake,
            fake_auth,
            _mcp: task,
        }
    }

    async fn as_(&self, token: &str, method: Method, path: &str, body: Option<Value>) -> Resp {
        let auth = format!("Bearer {token}");
        let mut h = vec![("authorization", auth.as_str())];
        let tag;
        if let Some(Value::String(t)) = body.as_ref().and_then(|b| b.get("_ifMatch")) {
            tag = t.clone();
            h.push(("if-match", tag.as_str()));
        }
        let body = body.map(|mut b| {
            if let Some(o) = b.as_object_mut() {
                o.remove("_ifMatch");
            }
            b
        });
        let r = send(self.addr, method, &format!("/admin/api/v1{path}"), &h, body).await;
        assert!(
            !r.text().contains(UP_SECRET),
            "Geheimnis in Antwort: {}",
            r.text()
        );
        r
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        let t = self.token.clone();
        self.as_(&t, method, path, body).await
    }

    async fn mcp(&self, key: &str, session: Option<&str>, path: &str, body: Value) -> Resp {
        let auth = format!("Bearer {key}");
        let mut h = vec![
            ("authorization", auth.as_str()),
            ("accept", "application/json, text/event-stream"),
        ];
        if let Some(s) = session {
            h.push(("mcp-session-id", s));
        }
        send(self.addr, Method::POST, path, &h, Some(body)).await
    }

    /// Wartet, bis die Datenebene für `key` die Tools `want` zeigt (Hot Reload).
    async fn wait_tools(&self, key: &str, want: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let init = self
                .mcp(key, None, "/mcp", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}))
                .await
                .expect(StatusCode::OK);
            let sid = init.header("mcp-session-id");
            let r = self
                .mcp(
                    key,
                    Some(&sid),
                    "/mcp",
                    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                )
                .await;
            let names: Vec<String> = r.json()["result"]["tools"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|t| t["name"].as_str().unwrap().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            if names == want {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "Tools {names:?} statt {want:?}: {}",
                r.text()
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

async fn scenario(store: Store) {
    let env = Env::start(store).await;
    send(
        env.addr,
        Method::GET,
        "/admin/api/v1/mcp-servers",
        &[],
        None,
    )
    .await
    .expect(StatusCode::UNAUTHORIZED);
    let fake_url = format!("http://{}/mcp", env.fake);

    // --- Grundlagen: Organisation, Team, Keys, Zugangsdaten ---
    env.admin(
        Method::POST,
        "/organizations",
        Some(json!({"metadata": {"name": "o1"}, "spec": {}})),
    )
    .await
    .expect(StatusCode::CREATED);
    env.admin(
        Method::POST,
        "/teams",
        Some(json!({"metadata": {"name": "t1"}, "spec": {"organization": "o1"}})),
    )
    .await
    .expect(StatusCode::CREATED);
    let key_solo = env
        .admin(
            Method::POST,
            "/api-keys",
            Some(json!({"metadata": {"name": "solo"}, "spec": {"organization": "o1"}})),
        )
        .await
        .expect(StatusCode::CREATED)
        .json()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let key_team = env
        .admin(
            Method::POST,
            "/api-keys",
            Some(json!({"metadata": {"name": "member"}, "spec": {"organization": "o1", "team": "t1"}})),
        )
        .await
        .expect(StatusCode::CREATED)
        .json()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    env.admin(Method::POST, "/provider-credentials", Some(json!({"metadata": {"name": "mcp-cred"}, "spec": {"provider": "openai-compatible", "data": {"apiKey": {"value": UP_SECRET}}}})))
        .await
        .expect(StatusCode::CREATED);

    // --- Server: Prüfungen ---
    for (spec, want) in [
        (json!({"url": "https://169.254.169.254/mcp"}), "url:"),
        (json!({"url": "http://mcp.example.org/mcp"}), "http://"),
        (
            json!({"url": "https://10.0.0.1/mcp", "transport": "sse"}),
            "privat",
        ),
        (
            json!({"url": fake_url, "settings": {"headers": {"Authorization": "x"}}}),
            "reserviert",
        ),
        (
            json!({"url": fake_url, "settings": {"timeoutMS": 5}}),
            "settings",
        ),
        (
            json!({"url": "relative/cmd", "transport": "stdio"}),
            "absoluten Pfad",
        ),
    ] {
        let d = env
            .admin(
                Method::POST,
                "/mcp-servers",
                Some(json!({"metadata": {"name": "bad"}, "spec": spec})),
            )
            .await
            .detail(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(d.contains(want), "{want} fehlt in {d}");
    }
    let d = env
        .admin(
            Method::POST,
            "/mcp-servers",
            Some(json!({"metadata": {"name": "a__b"}, "spec": {"url": fake_url}})),
        )
        .await
        .detail(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(d.contains("__"), "{d}");
    env.admin(
        Method::POST,
        "/mcp-servers",
        Some(json!({"metadata": {"name": "x"}, "spec": {"url": fake_url, "credential": "nope"}})),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // AIGW-90: Secret-Verweis muss existieren und das Token-Feld liefern (422 mit issues).
    env.admin(
        Method::POST,
        "/secrets",
        Some(
            json!({"metadata": {"name": "mcp-other"}, "spec": {"data": {"token": {"value": "t"}}}}),
        ),
    )
    .await
    .expect(StatusCode::CREATED);
    for (spec, needle) in [
        (
            json!({"url": fake_url, "secret": "fehlt"}),
            "existiert nicht",
        ),
        (
            json!({"url": fake_url, "secret": "mcp-other"}),
            "\"apiKey\"",
        ),
        (
            json!({"url": fake_url, "credential": "mcp-cred", "settings": {"credentialField": "token"}}),
            "\"token\"",
        ),
    ] {
        let r = env
            .admin(
                Method::POST,
                "/mcp-servers",
                Some(json!({"metadata": {"name": "x"}, "spec": spec})),
            )
            .await
            .expect(StatusCode::UNPROCESSABLE_ENTITY)
            .json();
        let issues = r["issues"]
            .as_array()
            .unwrap_or_else(|| panic!("issues fehlt: {r}"));
        assert_eq!(issues[0]["name"], "x", "{r}");
        let m = issues[0]["message"].as_str().unwrap();
        assert!(m.contains(needle), "{needle}: {m}");
    }

    // --- Server: CRUD ---
    let r = env
        .admin(Method::POST, "/mcp-servers", Some(json!({"metadata": {"name": "fake", "labels": {"env": "test"}}, "spec": {"url": fake_url, "credential": "mcp-cred", "settings": {"timeoutMs": 5000}}})))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.header("location"), "/admin/api/v1/mcp-servers/fake");
    let etag = r.header("etag");
    env.admin(
        Method::POST,
        "/mcp-servers",
        Some(json!({"metadata": {"name": "fake"}, "spec": {"url": fake_url}})),
    )
    .await
    .expect(StatusCode::CONFLICT);
    env.admin(Method::POST, "/mcp-servers", Some(json!({"metadata": {"name": "fs"}, "spec": {"url": "/usr/bin/mcp-fs", "transport": "stdio", "settings": {"args": ["--root", "/srv"]}}})))
        .await
        .expect(StatusCode::CREATED);
    let list = env
        .admin(Method::GET, "/mcp-servers?transport=stdio", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let list = env
        .admin(Method::GET, "/mcp-servers?q=127.0.0.1", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(list["items"][0]["metadata"]["name"], "fake");
    let got = env
        .admin(Method::GET, "/mcp-servers/fake", None)
        .await
        .expect(StatusCode::OK);
    assert_eq!(got.header("etag"), etag);
    assert_eq!(
        got.json()["spec"]["transport"].as_str(),
        None,
        "Standard-Transport wird weggelassen"
    );
    // PUT mit falschem ETag → 412, richtig → 200
    env.admin(Method::PUT, "/mcp-servers/fake", Some(json!({"_ifMatch": "\"x\"", "metadata": {"name": "fake"}, "spec": {"url": fake_url, "credential": "mcp-cred"}})))
        .await
        .expect(StatusCode::PRECONDITION_FAILED);
    env.admin(Method::PUT, "/mcp-servers/fake", Some(json!({"_ifMatch": etag, "metadata": {"name": "fake"}, "spec": {"url": fake_url, "credential": "mcp-cred"}})))
        .await
        .expect(StatusCode::OK);
    env.admin(Method::DELETE, "/mcp-servers/fs", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    env.admin(Method::GET, "/mcp-servers/fs", None)
        .await
        .expect(StatusCode::NOT_FOUND);
    // Zugangsdaten in Benutzung → 409
    env.admin(Method::DELETE, "/provider-credentials/mcp-cred", None)
        .await
        .expect(StatusCode::CONFLICT);

    // --- Freigaben: Prüfungen ---
    for (spec, status) in [
        (
            json!({"server": "nope", "subject": {"level": "api-key", "target": "solo"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "team", "target": "nope"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "api-key", "target": "nope"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // E37: Organisation/global sind Ebenen; unbekannte Organisation, Ziel bei `global`,
        // `limit` auf `api-key` und Modellgruppen nicht.
        (
            json!({"server": "fake", "subject": {"level": "organization", "target": "nope"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "global", "target": "o1"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "api-key", "target": "solo"}, "mode": "limit"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "model-group", "target": "m"}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "global"}, "mode": "deny"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"server": "fake", "subject": {"level": "team", "target": "t1"}, "tools": ["bad tool"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        env.admin(
            Method::POST,
            "/mcp-grants",
            Some(json!({"metadata": {"name": "g-bad"}, "spec": spec})),
        )
        .await
        .expect(status);
    }

    // --- Ende zu Ende: ohne Freigabe nichts, mit Freigabe Tools (Hot Reload) ---
    env.wait_tools(&key_solo, &[]).await;
    let r = env
        .admin(Method::POST, "/mcp-grants", Some(json!({"metadata": {"name": "solo-fake"}, "spec": {"server": "fake", "subject": {"level": "api-key", "target": "solo"}, "tools": ["*", "!drop_*"]}})))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.header("location"), "/admin/api/v1/mcp-grants/solo-fake");
    env.wait_tools(&key_solo, &["fake__echo"]).await;
    // Snapshot trägt die entschlüsselten Zugangsdaten; der Upstream erhält das Token.
    let snap = env.snapshot.load();
    assert!(snap.mcp_servers["fake"].credential.is_some());
    let init = env.mcp(&key_solo, None, "/mcp/fake", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})).await.expect(StatusCode::OK);
    let sid = init.header("mcp-session-id");
    let r = env.mcp(&key_solo, Some(&sid), "/mcp/fake", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}})).await;
    assert!(r.text().contains("\"hi\""), "{}", r.text());
    assert!(
        env.fake_auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == &format!("Bearer {UP_SECRET}"))
    );
    let r = env.mcp(&key_solo, Some(&sid), "/mcp/fake", json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "drop_db"}})).await;
    assert!(r.text().contains("\"status\":403"), "{}", r.text());
    // Zustand der Upstreams (AIGW-41-Folge): fake ist verbunden.
    let st = env
        .admin(Method::GET, "/mcp-servers:status", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(st["gatewayEnabled"], true, "{st}");
    let fake = st["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "fake")
        .cloned()
        .unwrap();
    assert_eq!(fake["state"], "up", "{st}");
    assert_eq!(fake["failures"], 0);

    // Team-Key: Key-Freigabe allein genügt nicht, Team-Freigabe schon.
    env.admin(Method::POST, "/mcp-grants", Some(json!({"metadata": {"name": "member-fake"}, "spec": {"server": "fake", "subject": {"level": "api-key", "target": "member"}}})))
        .await
        .expect(StatusCode::CREATED);
    env.wait_tools(&key_team, &[]).await;
    env.admin(Method::POST, "/mcp-grants", Some(json!({"metadata": {"name": "t1-fake"}, "spec": {"server": "fake", "subject": {"level": "team", "target": "t1"}, "tools": ["echo"]}})))
        .await
        .expect(StatusCode::CREATED);
    env.wait_tools(&key_team, &["fake__echo"]).await;

    // Filter und Lesen.
    let l = env
        .admin(Method::GET, "/mcp-grants?team=t1", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    let l = env
        .admin(Method::GET, "/mcp-grants?server=fake&limit=2", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(l["items"].as_array().unwrap().len(), 2);
    assert!(l["nextCursor"].is_string());
    let g = env
        .admin(Method::GET, "/mcp-grants/t1-fake", None)
        .await
        .expect(StatusCode::OK);
    let gtag = g.header("etag");
    env.admin(Method::PUT, "/mcp-grants/t1-fake", Some(json!({"_ifMatch": gtag, "metadata": {"name": "t1-fake"}, "spec": {"server": "fake", "subject": {"level": "team", "target": "t1"}}})))
        .await
        .expect(StatusCode::OK);

    // --- Rollen: Team-Admin von t1 ---
    let ta = env
        .admin(Method::POST, "/admin-api-keys", Some(json!({"name": "ta", "roles": [{"role": "team-admin", "organization": "o1", "team": "t1"}]})))
        .await
        .expect(StatusCode::CREATED)
        .json()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    // Katalog lesen ja, schreiben nein.
    env.as_(&ta, Method::GET, "/mcp-servers/fake", None)
        .await
        .expect(StatusCode::OK);
    env.as_(
        &ta,
        Method::POST,
        "/mcp-servers",
        Some(json!({"metadata": {"name": "y"}, "spec": {"url": fake_url}})),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    // Freigaben für Keys im eigenen Team ja, für das Team selbst nein, für fremde Keys nein.
    env.as_(&ta, Method::PUT, "/mcp-grants/member-fake", Some(json!({"metadata": {"name": "member-fake"}, "spec": {"server": "fake", "subject": {"level": "api-key", "target": "member"}, "tools": ["echo"]}})))
        .await
        .expect(StatusCode::OK);
    env.as_(&ta, Method::POST, "/mcp-grants", Some(json!({"metadata": {"name": "t1-more"}, "spec": {"server": "fake", "subject": {"level": "team", "target": "t1"}}})))
        .await
        .expect(StatusCode::FORBIDDEN);
    env.as_(&ta, Method::DELETE, "/mcp-grants/solo-fake", None)
        .await
        .expect(StatusCode::FORBIDDEN);
    let l = env
        .as_(&ta, Method::GET, "/mcp-grants", None)
        .await
        .expect(StatusCode::OK)
        .json();
    let names: Vec<&str> = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["member-fake", "t1-fake"],
        "nur der eigene Bereich"
    );

    // --- Löschen: Server mit Freigaben (Freigaben werden mitgelöscht) ---
    env.admin(Method::DELETE, "/mcp-grants/solo-fake", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    env.wait_tools(&key_solo, &[]).await;

    levels_and_modes(&env, &key_solo, &key_team, &ta).await;
    credential_bindings(&env, &key_team, &ta).await;
    obo_profiles(&env).await;
    agent_profiles(&env, &ta).await;
    auth_policy(&env, &ta).await;
    env.admin(Method::DELETE, "/mcp-servers/fake", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    let l = env
        .admin(Method::GET, "/mcp-grants", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert!(l["items"].as_array().unwrap().is_empty(), "{l}");

    gitops_rules(&env).await;
    env.reloader.shutdown().await;
}

/// AIGW-160: Vertrauensanker der Upstream-Anmeldung nur lesend (`GET /mcp/auth-policy`): wer
/// MCP-Server lesen darf, sieht Token-Ziele, Blueprints und DCR; schreiben geht nicht.
async fn auth_policy(env: &Env, ta: &str) {
    send(
        env.addr,
        Method::GET,
        "/admin/api/v1/mcp/auth-policy",
        &[],
        None,
    )
    .await
    .expect(StatusCode::UNAUTHORIZED);
    let want = json!({
        "tokenTargets": [{"scopePrefix": "api://m365-mcp/", "hosts": ["127.0.0.1"]}],
        "agentBlueprints": [
            {"clientId": "bp-app", "modes": [], "agents": []},
            {"clientId": "bp-obo", "modes": ["obo"], "agents": []},
        ],
        "allowDynamicRegistration": false,
    });
    let p = env
        .admin(Method::GET, "/mcp/auth-policy", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(p, want);
    // Team-Admin (Leserecht auf den Katalog) darf lesen.
    let p = env
        .as_(ta, Method::GET, "/mcp/auth-policy", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(p, want);
    // Nur lesend.
    let r = env
        .admin(
            Method::PUT,
            "/mcp/auth-policy",
            Some(json!({"allowDynamicRegistration": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{}", r.text());
}

/// AIGW-154 (Konzept 20 §4/§5/§8, Stufe 2): Anmeldeprofile am Server (Secret-Feld, Token-Ziele),
/// Bindungen mit Rechten (`assignableTo`, eigene Anmeldung nur globaler admin, eine je Ebene),
/// Datenebene nutzt die Team-Bindung (Header beim Upstream), „Wirksam für …“ und `409` beim
/// Entfernen eines gebundenen Profils.
async fn credential_bindings(env: &Env, key_team: &str, ta: &str) {
    let url = format!("http://{}/mcp", env.fake);
    env.admin(
        Method::POST,
        "/secrets",
        Some(json!({"metadata": {"name": "bind-ci"}, "spec": {"data": {"value": {"value": "ci-token-154"}}}})),
    )
    .await
    .expect(StatusCode::CREATED);
    let profiles = json!({
        "ci": {"method": "static", "secret": {"name": "bind-ci"},
            "assignableTo": [{"level": "team", "target": "t1"}]},
        "other": {"method": "static", "secret": {"name": "bind-ci"},
            "assignableTo": [{"level": "organization", "target": "o1"}]}
    });
    // E47: Managed Identity ohne mcp.auth.token_targets → 422; fehlendes Secret-Feld → 422.
    for (auth, needle) in [
        (
            json!({"method": "entra-managed-identity", "scope": "api://x/.default"}),
            "token_targets",
        ),
        (
            json!({"method": "static", "secret": {"name": "bind-ci", "field": "fehlt"}}),
            "fehlt",
        ),
        (
            json!({"method": "static", "secret": {"name": "gibt-es-nicht"}}),
            "existiert nicht",
        ),
    ] {
        let d = env
            .admin(
                Method::POST,
                "/mcp-servers",
                Some(json!({"metadata": {"name": "auth-srv"}, "spec": {"url": url, "auth": auth}})),
            )
            .await
            .detail(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(d.contains(needle), "{d}");
    }
    // Altweg und Profil schließen sich aus.
    env.admin(
        Method::POST,
        "/mcp-servers",
        Some(
            json!({"metadata": {"name": "auth-srv"}, "spec": {"url": url, "secret": "bind-ci",
            "auth": {"method": "static", "secret": {"name": "bind-ci"}}}}),
        ),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // Profile schreibt nur der globale admin (Katalog).
    let server =
        json!({"metadata": {"name": "auth-srv"}, "spec": {"url": url, "authProfiles": profiles}});
    env.as_(ta, Method::POST, "/mcp-servers", Some(server.clone()))
        .await
        .expect(StatusCode::FORBIDDEN);
    let created = env
        .admin(Method::POST, "/mcp-servers", Some(server))
        .await
        .expect(StatusCode::CREATED)
        .json();
    assert_eq!(created["spec"]["authProfiles"], profiles);
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(json!({"metadata": {"name": "auth-srv-t1"}, "spec": {"server": "auth-srv", "subject": {"level": "team", "target": "t1"}}})),
    )
    .await
    .expect(StatusCode::CREATED);

    let binding = |name: &str, profile: &str| json!({"metadata": {"name": name}, "spec": {"server": "auth-srv", "subject": {"level": "team", "target": "t1"}, "profile": profile}});
    // Team-Admin: nicht zuordenbares Profil → 403; eigene Anmeldung → 403; zuordenbares → 201.
    env.as_(
        ta,
        Method::POST,
        "/mcp-credential-bindings",
        Some(binding("b-other", "other")),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    env.as_(
        ta,
        Method::POST,
        "/mcp-credential-bindings",
        Some(json!({"metadata": {"name": "b-inline"}, "spec": {"server": "auth-srv", "subject": {"level": "team", "target": "t1"}, "auth": {"method": "static", "secret": {"name": "bind-ci"}}}})),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    env.as_(
        ta,
        Method::POST,
        "/mcp-credential-bindings",
        Some(binding("b-unknown", "nope")),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let b = env
        .as_(
            ta,
            Method::POST,
            "/mcp-credential-bindings",
            Some(binding("b-ci", "ci")),
        )
        .await
        .expect(StatusCode::CREATED)
        .json();
    assert_eq!(b["spec"]["profile"], "ci");
    // Je (Server, Ebene, Ziel) eine Bindung.
    env.admin(
        Method::POST,
        "/mcp-credential-bindings",
        Some(binding("b-ci-2", "other")),
    )
    .await
    .expect(StatusCode::CONFLICT);
    let l = env
        .as_(
            ta,
            Method::GET,
            "/mcp-credential-bindings?server=auth-srv&profile=ci",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "{l}");

    // Datenebene: der Team-Key meldet sich beim Upstream mit dem Profil ci an.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let init = env
            .mcp(key_team, None, "/mcp/auth-srv", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}))
            .await;
        if init.status == StatusCode::OK {
            let sid = init.header("mcp-session-id");
            let r = env
                .mcp(
                    key_team,
                    Some(&sid),
                    "/mcp/auth-srv",
                    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                )
                .await;
            if r.text().contains("echo")
                && env
                    .fake_auth
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|a| a == "Bearer ci-token-154")
            {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "Profil-Token beim Upstream erwartet"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // „Wirksam für …“: Bindung → Profil → Verfahren.
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/auth-srv/effective?apiKey=member",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["auth"]["origin"], "binding", "{e}");
    assert_eq!(e["auth"]["binding"], "b-ci");
    assert_eq!(e["auth"]["profile"], "ci");
    assert_eq!(e["auth"]["method"], "static");
    assert_eq!(e["auth"]["bindings"][0]["chosen"], true);
    // Gebundenes Profil entfernen → 409.
    let d = env
        .admin(
            Method::PUT,
            "/mcp-servers/auth-srv",
            Some(json!({"metadata": {"name": "auth-srv"}, "spec": {"url": url, "authProfiles": {"other": profiles["other"]}}})),
        )
        .await
        .detail(StatusCode::CONFLICT);
    assert!(d.contains("b-ci"), "{d}");
    // Server löschen nimmt Bindungen mit.
    env.admin(Method::DELETE, "/mcp-servers/auth-srv", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    let l = env
        .admin(Method::GET, "/mcp-credential-bindings", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert!(l["items"].as_array().unwrap().is_empty(), "{l}");
}

/// AIGW-156 (Konzept 20 §5.3/§12/§13, Stufe 3): Profil `entra-obo` – Token-Ziele (E47),
/// Rückfall erst mit Stufe 4, Felderhalt; „Wirksam für …“ mit und ohne Nutzer.
async fn obo_profiles(env: &Env) {
    let url = format!("http://{}/mcp", env.fake);
    env.admin(
        Method::POST,
        "/secrets",
        Some(json!({"metadata": {"name": "gw-app"}, "spec": {"data": {"value": {"value": "gw-s3cret"}}}})),
    )
    .await
    .expect(StatusCode::CREATED);
    let obo = |scopes: Value, extra: Value| {
        let mut a = json!({"method": "entra-obo", "issuer": "entra-prod",
            "entra": {"credential": "clientSecret", "tenantId": "t-1", "clientId": "gw-app",
                "secret": {"name": "gw-app"}},
            "scopes": scopes});
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        json!({"metadata": {"name": "m365"}, "spec": {"url": url, "auth": a}})
    };
    for (body, needle) in [
        // Graph-Scope ohne Eintrag in mcp.auth.token_targets (E47).
        (
            obo(json!(["https://graph.microsoft.com/Mail.Read"]), json!({})),
            "token_targets",
        ),
        (
            obo(
                json!(["api://m365-mcp/Mail.Read"]),
                json!({"fallback": "oauth2-user:graph"}),
            ),
            // AIGW-155: Rückfall erlaubt, das Profil muss aber existieren und oauth2-user sein.
            "kein Profil",
        ),
        (
            obo(
                json!(["api://m365-mcp/Mail.Read", "offline_access"]),
                json!({}),
            ),
            "offline_access",
        ),
    ] {
        let d = env
            .admin(Method::POST, "/mcp-servers", Some(body))
            .await
            .detail(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(d.contains(needle), "{d}");
    }
    let created = env
        .admin(
            Method::POST,
            "/mcp-servers",
            Some(obo(
                json!(["api://m365-mcp/Mail.Read"]),
                json!({"fallback": "none", "audiences": ["api://ai-gw"]}),
            )),
        )
        .await
        .expect(StatusCode::CREATED)
        .json();
    assert_eq!(created["spec"]["auth"]["method"], "entra-obo");
    assert_eq!(created["spec"]["auth"]["audiences"], json!(["api://ai-gw"]));
    assert!(!created.to_string().contains("gw-s3cret"));
    env.admin(
        Method::POST,
        "/users",
        Some(json!({"metadata": {"name": "anna-obo"}, "spec": {}})),
    )
    .await
    .expect(StatusCode::CREATED);
    // Ohne Nutzer: Anmeldung per API-Key reicht nicht (obo_token_required).
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/m365/effective?apiKey=member",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["auth"]["method"], "entra-obo", "{e}");
    assert_eq!(e["auth"]["userBound"], true);
    assert_eq!(e["auth"]["errorCode"], "obo_token_required");
    // Mit Nutzer: Upstream-Identität je Nutzer.
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/m365/effective?apiKey=member&user=anna-obo",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["auth"]["user"], "anna-obo", "{e}");
    assert_eq!(e["auth"]["identity"], "default#obo:anna-obo");
    assert!(e["auth"].get("error").is_none(), "{e}");
    env.admin(
        Method::GET,
        "/mcp-servers/m365/effective?apiKey=member&user=gibt-es-nicht",
        None,
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    env.admin(Method::DELETE, "/mcp-servers/m365", None)
        .await
        .expect(StatusCode::NO_CONTENT);
}

/// AIGW-157 (Konzept 20 §3/§4/§5.3/§6, E44, Stufe 5): `entra-agent-id` (Prüfung, YAML-Opt-in
/// des Blueprints), Ebene `agent` für Freigaben und Bindungen (Rechte wie der Key, an dem die
/// Identität hängt) und „Wirksam für …“ mit Agent.
async fn agent_profiles(env: &Env, ta: &str) {
    const AGENT: &str = "a9e00000-0000-0000-0000-00000000000a";
    const SOLO_AGENT: &str = "a9e00000-0000-0000-0000-00000000000c";
    let url = format!("http://{}/mcp", env.fake);
    env.admin(
        Method::POST,
        "/secrets",
        Some(json!({"metadata": {"name": "bp-cred"}, "spec": {"data": {"value": {"value": "bp-s3cret"}}}})),
    )
    .await
    .expect(StatusCode::CREATED);
    // Agent-Identitäten an Keys: eine im Team t1, eine am Key ohne Team.
    for (name, team, agent) in [
        ("agent-key", Some("t1"), AGENT),
        ("agent-solo", None, SOLO_AGENT),
    ] {
        let mut spec = json!({"organization": "o1", "workloadIdentities": [
            {"issuer": "entra-prod", "subject": agent}]});
        if let Some(t) = team {
            spec["team"] = json!(t);
        }
        env.admin(
            Method::POST,
            "/api-keys",
            Some(json!({"metadata": {"name": name}, "spec": spec})),
        )
        .await
        .expect(StatusCode::CREATED);
    }
    let profile = |mode: &str, bp: &str, scopes: Value, extra: Value| {
        let mut a = json!({"method": "entra-agent-id", "mode": mode, "issuer": "entra-prod",
            "blueprint": {"credential": "clientSecret", "tenantId": "t-1", "clientId": bp,
                "secret": {"name": "bp-cred"}},
            "agents": [AGENT], "scopes": scopes});
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    };
    let server = |auth: Value| {
        json!({"metadata": {"name": "agentsrv"}, "spec": {"url": url, "auth": {"method": "static",
            "secret": {"name": "bp-cred"}}, "authProfiles": {"agent": auth}}})
    };
    for (auth, needle) in [
        // Opt-in verweigert: Blueprint nicht in mcp.auth.agent_blueprints.
        (
            profile(
                "app",
                "bp-fremd",
                json!(["api://m365-mcp/.default"]),
                json!({}),
            ),
            "agent_blueprints",
        ),
        // Modus nicht freigegeben.
        (
            profile(
                "app",
                "bp-obo",
                json!(["api://m365-mcp/.default"]),
                json!({}),
            ),
            "mode",
        ),
        // E47: Scope ohne token_targets.
        (
            profile(
                "app",
                "bp-app",
                json!(["https://graph.microsoft.com/.default"]),
                json!({}),
            ),
            "token_targets",
        ),
        // app: genau ein `/.default`-Scope, keine audiences.
        (
            profile(
                "app",
                "bp-app",
                json!(["api://m365-mcp/Mail.Read"]),
                json!({}),
            ),
            ".default",
        ),
        (
            profile(
                "app",
                "bp-app",
                json!(["api://m365-mcp/.default"]),
                json!({"audiences": ["x"]}),
            ),
            "audiences",
        ),
        (
            profile(
                "obo",
                "bp-app",
                json!(["api://m365-mcp/Mail.Read"]),
                json!({"agents": []}),
            ),
            "agents",
        ),
        (
            profile(
                "obo",
                "bp-app",
                json!(["api://m365-mcp/Mail.Read", "offline_access"]),
                json!({}),
            ),
            "offline_access",
        ),
    ] {
        let d = env
            .admin(Method::POST, "/mcp-servers", Some(server(auth)))
            .await
            .detail(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(d.contains(needle), "{needle}: {d}");
    }
    let created = env
        .admin(
            Method::POST,
            "/mcp-servers",
            Some(server(profile(
                "app",
                "bp-app",
                json!(["api://m365-mcp/.default"]),
                json!({}),
            ))),
        )
        .await
        .expect(StatusCode::CREATED)
        .json();
    assert_eq!(
        created["spec"]["authProfiles"]["agent"]["method"],
        "entra-agent-id"
    );
    assert!(!created.to_string().contains("bp-s3cret"));

    // Ebene `agent`: Ziel muss an einem Key hängen (422), Rechte wie der Key.
    let target = format!("entra-prod/{AGENT}");
    let grant = |name: &str, t: &str| {
        json!({"metadata": {"name": name}, "spec": {"server": "agentsrv",
            "subject": {"level": "agent", "target": t}, "tools": ["get_*"]}})
    };
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(grant(
            "g-unknown",
            "entra-prod/a9e00000-0000-0000-0000-0000000000ff",
        )),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(grant(
            "g-upper",
            &format!("entra-prod/{}", AGENT.to_ascii_uppercase()),
        )),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let mut limit = grant("g-limit", &target);
    limit["spec"]["mode"] = json!("limit");
    env.admin(Method::POST, "/mcp-grants", Some(limit))
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // Team-Admin: Agent am Key im eigenen Team ja, Agent am Key ohne Team nein.
    env.as_(
        ta,
        Method::POST,
        "/mcp-grants",
        Some(grant("g-agent", &target)),
    )
    .await
    .expect(StatusCode::CREATED);
    env.as_(
        ta,
        Method::POST,
        "/mcp-grants",
        Some(grant("g-solo-agent", &format!("entra-prod/{SOLO_AGENT}"))),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    let l = env
        .admin(
            Method::GET,
            &format!("/mcp-grants?level=agent&agent={target}"),
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "{l}");
    assert_eq!(l["items"][0]["spec"]["subject"]["target"], target.as_str());
    // Bindung auf Ebene `agent` (Team-Admin, Profil ohne assignableTo).
    env.as_(
        ta,
        Method::POST,
        "/mcp-credential-bindings",
        Some(
            json!({"metadata": {"name": "b-agent"}, "spec": {"server": "agentsrv",
            "subject": {"level": "agent", "target": target}, "profile": "agent"}}),
        ),
    )
    .await
    .expect(StatusCode::CREATED);
    env.admin(
        Method::POST,
        "/mcp-credential-bindings",
        Some(
            json!({"metadata": {"name": "b-agent-2"}, "spec": {"server": "agentsrv",
            "subject": {"level": "agent", "target": target}, "profile": "default"}}),
        ),
    )
    .await
    .expect(StatusCode::CONFLICT);
    let l = env
        .admin(
            Method::GET,
            &format!("/mcp-credential-bindings?level=agent&target={target}"),
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "{l}");

    // „Wirksam für …“ mit Agent: Freigabe schränkt ein, Bindung agent > api-key, Verfahren.
    let e = env
        .admin(
            Method::GET,
            &format!(
                "/mcp-servers/agentsrv/effective?apiKey=agent-key&agent={target}&tools=get_x,put_x"
            ),
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["agent"], target.as_str(), "{e}");
    assert_eq!(e["auth"]["binding"], "b-agent", "{e}");
    assert_eq!(e["auth"]["method"], "entra-agent-id");
    assert_eq!(e["auth"]["identity"], format!("agent#agent:{AGENT}"));
    assert_eq!(e["auth"]["actingAgent"], AGENT);
    assert!(e["auth"].get("errorCode").is_none(), "{e}");
    assert_eq!(e["auth"]["bindings"][0]["subject"]["level"], "agent");
    assert!(
        e["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "g-agent" && g["role"] == "restrict"),
        "{e}"
    );
    // Ohne Agent: Server-Standard (static).
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/agentsrv/effective?apiKey=agent-key",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["auth"]["method"], "static", "{e}");
    // Agent nicht am Key: 422.
    env.admin(
        Method::GET,
        &format!("/mcp-servers/agentsrv/effective?apiKey=member&agent={target}"),
        None,
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);

    // Aufräumen: Server löscht Freigaben und Bindungen mit.
    env.admin(Method::DELETE, "/mcp-servers/agentsrv", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    for k in ["agent-key", "agent-solo"] {
        env.admin(Method::DELETE, &format!("/api-keys/{k}"), None)
            .await
            .expect(StatusCode::NO_CONTENT);
    }
}

/// AIGW-153 (E37, Konzept 20 §3/§4): Ebenen `global`/`organization`, `mode: limit`, Rechte je
/// Ebene, Warnungen, Filter und „Wirksam für …“.
async fn levels_and_modes(env: &Env, key_solo: &str, key_team: &str, ta: &str) {
    let oa = env
        .admin(
            Method::POST,
            "/admin-api-keys",
            Some(json!({"name": "oa", "roles": [{"role": "org-admin", "organization": "o1"}]})),
        )
        .await
        .expect(StatusCode::CREATED)
        .json()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let grant = |name: &str, subject: Value, mode: &str, tools: Value| json!({"metadata": {"name": name}, "spec": {"server": "fake", "subject": subject, "mode": mode, "tools": tools}});
    let org = json!({"level": "organization", "target": "o1"});
    let global = json!({"level": "global"});

    // Rechte: Team-Admin schreibt weder Org-Grenze noch Org-/globale Freigabe (403).
    for body in [
        grant("x", org.clone(), "limit", json!([])),
        grant("x", org.clone(), "allow", json!([])),
        grant("x", global.clone(), "allow", json!([])),
    ] {
        env.as_(ta, Method::POST, "/mcp-grants", Some(body))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    // Org-Admin: Org-Freigabe ja, Org-Grenze und global nein.
    env.as_(
        &oa,
        Method::POST,
        "/mcp-grants",
        Some(grant("x", org.clone(), "limit", json!(["!*"]))),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    env.as_(
        &oa,
        Method::POST,
        "/mcp-grants",
        Some(grant("x", global.clone(), "allow", json!([]))),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    let r = env
        .as_(
            &oa,
            Method::POST,
            "/mcp-grants",
            Some(grant("o1-fake", org.clone(), "allow", json!(["echo"]))),
        )
        .await
        .expect(StatusCode::CREATED);
    assert!(r.json().get("warnings").is_none(), "{}", r.text());
    // Key ohne Team in o1 erhält den Server über die Organisation (Standard-Erteilung).
    env.wait_tools(key_solo, &["fake__echo"]).await;
    // Bestandsform: `mode: allow` wird nicht ausgegeben (Export ohne Diff-Rauschen).
    let g = env
        .admin(Method::GET, "/mcp-grants/o1-fake", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert!(g["spec"].get("mode").is_none(), "{g}");
    assert_eq!(g["spec"]["subject"], org);

    // Org-Grenze `!*` (nur globaler Admin) sperrt den Server für alle Keys in o1.
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(grant("o1-block", org.clone(), "limit", json!(["!*"]))),
    )
    .await
    .expect(StatusCode::CREATED);
    env.wait_tools(key_solo, &[]).await;
    env.wait_tools(key_team, &[]).await;
    // Org-Admin darf die Grenze weder ändern (auch nicht auf `allow`) noch löschen.
    env.as_(
        &oa,
        Method::PUT,
        "/mcp-grants/o1-block",
        Some(grant("o1-block", org.clone(), "allow", json!([]))),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    env.as_(&oa, Method::DELETE, "/mcp-grants/o1-block", None)
        .await
        .expect(StatusCode::FORBIDDEN);
    env.admin(Method::DELETE, "/mcp-grants/o1-block", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    env.wait_tools(key_solo, &["fake__echo"]).await;

    // Globale Freigabe (globaler Admin) und Grenze mit Warnung für Freigaben außerhalb.
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(grant(
            "everyone",
            global.clone(),
            "allow",
            json!(["echo", "!drop_*"]),
        )),
    )
    .await
    .expect(StatusCode::CREATED);
    env.admin(
        Method::POST,
        "/mcp-grants",
        Some(grant("o1-lim", org.clone(), "limit", json!(["get_*"]))),
    )
    .await
    .expect(StatusCode::CREATED);
    let r = env
        .as_(
            &oa,
            Method::POST,
            "/mcp-grants",
            Some(grant("o1-other", org.clone(), "allow", json!(["echo"]))),
        )
        .await
        .expect(StatusCode::CREATED);
    let w = r.json()["warnings"].to_string();
    assert!(
        w.contains("Obergrenze organization:o1") && w.contains("o1-lim"),
        "{w}"
    );
    // Der ETag der Antwort hängt nicht an den Warnungen.
    let etag = r.header("etag");
    let g = env
        .admin(Method::GET, "/mcp-grants/o1-other", None)
        .await
        .expect(StatusCode::OK);
    assert_eq!(g.header("etag"), etag);
    env.wait_tools(key_solo, &[]).await;

    // Filter: Ebene, Organisation, Modus.
    let names = |v: Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["metadata"]["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let l = env
        .admin(Method::GET, "/mcp-grants?level=organization", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(names(l), ["o1-fake", "o1-lim", "o1-other"]);
    let l = env
        .admin(Method::GET, "/mcp-grants?mode=limit", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(names(l), ["o1-lim"]);
    let l = env
        .admin(Method::GET, "/mcp-grants?organization=o1&mode=allow", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(names(l), ["o1-fake", "o1-other"]);
    let l = env
        .admin(Method::GET, "/mcp-grants?level=global", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(names(l), ["everyone"]);
    env.admin(Method::GET, "/mcp-grants?level=model-group", None)
        .await
        .expect(StatusCode::BAD_REQUEST);
    // Lesen im Bereich: Team-Admin (Zuweisung nennt o1) sieht global und Organisation.
    let l = env
        .as_(ta, Method::GET, "/mcp-grants", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(
        names(l),
        [
            "everyone",
            "member-fake",
            "o1-fake",
            "o1-lim",
            "o1-other",
            "t1-fake"
        ]
    );
    env.as_(ta, Method::GET, "/mcp-grants/o1-lim", None)
        .await
        .expect(StatusCode::OK);

    // „Wirksam für …“: Herkunft je Freigabe und Begründung je Tool.
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/fake/effective?apiKey=member&tools=echo,get_x,drop_db",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["team"], "t1");
    assert_eq!(e["organization"], "o1");
    assert_eq!(e["serverAllowed"], true, "{e}");
    let roles: Vec<(String, String)> = e["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["name"].as_str().unwrap().to_owned(),
                g["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("everyone", "grant"),
        ("o1-fake", "grant"),
        ("o1-lim", "limit"),
        ("o1-other", "grant"),
        ("t1-fake", "grant"),
        ("member-fake", "restrict"),
    ]
    .iter()
    .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
    .collect();
    assert_eq!(roles, want, "{e}");
    let tools = e["tools"].as_array().unwrap();
    assert_eq!(tools[0]["name"], "echo");
    assert_eq!(tools[0]["allowed"], false);
    assert_eq!(tools[0]["outside"], json!(["limit:organization"]));
    assert_eq!(tools[2]["excludedBy"], json!(["everyone"]));
    // Team-Admin darf für Keys des eigenen Teams auswerten, nicht für fremde.
    env.as_(
        ta,
        Method::GET,
        "/mcp-servers/fake/effective?apiKey=member",
        None,
    )
    .await
    .expect(StatusCode::OK);
    env.as_(
        ta,
        Method::GET,
        "/mcp-servers/fake/effective?apiKey=solo",
        None,
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    env.admin(Method::GET, "/mcp-servers/fake/effective?apiKey=nope", None)
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    env.admin(
        Method::GET,
        "/mcp-servers/nope/effective?apiKey=member",
        None,
    )
    .await
    .expect(StatusCode::NOT_FOUND);

    // Grenze entfernen: Team-Key wieder wie vorher (Team-Freigabe ∩ Key-Freigabe = echo).
    env.admin(Method::DELETE, "/mcp-grants/o1-lim", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    env.wait_tools(key_team, &["fake__echo"]).await;
    env.wait_tools(key_solo, &["fake__echo"]).await;
    let e = env
        .admin(
            Method::GET,
            "/mcp-servers/fake/effective?apiKey=member&tools=echo",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(e["tools"][0]["allowed"], true, "{e}");
    assert_eq!(
        e["tools"][0]["grantedBy"],
        json!(["everyone", "o1-fake", "o1-other", "t1-fake"])
    );
    assert_eq!(e["tools"][0]["restrictedBy"], json!(["member-fake"]));
}

async fn gitops_rules(env: &Env) {
    use aigw_store::gitops::{self, ApplyOptions, GitopsError, ProcessSecrets};
    let yaml = "\
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: meta}
spec: {url: 'https://169.254.169.254/mcp'}
---
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: a__b}
spec: {url: 'https://mcp.example.org/mcp'}
---
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: ok}
spec: {url: 'https://mcp.example.org/mcp', settings: {unknownKey: 1}}
---
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: ohne-feld}
spec: {url: 'https://mcp.example.org/mcp', secret: mcp-other}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: g}
spec: {server: ok, subject: {level: team, target: t1}, tools: ['a b']}
";
    let docs = gitops::parse_documents(yaml).unwrap();
    let opts = ApplyOptions {
        dry_run: true,
        ..ApplyOptions::default()
    };
    let err = gitops::plan(&env.store, &env.keyring, &docs, &opts, &ProcessSecrets)
        .await
        .unwrap_err();
    let GitopsError::Invalid(issues) = err else {
        panic!("Validierungsfehler erwartet: {err}");
    };
    let text: Vec<String> = issues.iter().map(ToString::to_string).collect();
    let text = text.join("\n");
    for want in [
        "169.254.169.254",
        "__",
        "unknownKey",
        "ungültiges Muster",
        // AIGW-90: Secret ohne Token-Feld.
        "\"mcp-other\" enthält kein Feld \"apiKey\"",
    ] {
        assert!(text.contains(want), "{want} fehlt in:\n{text}");
    }
    // Gültiges Manifest wird angewendet.
    let yaml = "\
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: git-mcp}
spec: {url: 'https://mcp.example.org/mcp', settings: {timeoutMs: 1000}}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: git-grant}
spec: {server: git-mcp, subject: {level: team, target: t1}, tools: ['get_*', '!get_secret']}
";
    let docs = gitops::parse_documents(yaml).unwrap();
    gitops::plan(&env.store, &env.keyring, &docs, &opts, &ProcessSecrets)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_in_memory() {
    scenario(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_mcp_test_{}", new_id().simple());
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

/// F38: `If-Match` ist Pflicht – Anfragen ohne eigenen ETag schreiben hier mit `If-Match: *`
/// (eigene Tests prüfen 428/412 ausdrücklich).
fn with_if_match(req: axum::http::request::Builder) -> axum::http::request::Builder {
    use axum::http::Method as M;
    let action = req.uri_ref().is_some_and(|u| {
        let p = u.path();
        ["/revoke", "/suspend", "/resume", "/rotate"]
            .iter()
            .any(|s| p.ends_with(s))
    });
    let write = req
        .method_ref()
        .is_some_and(|m| matches!(*m, M::PUT | M::PATCH | M::DELETE) || (*m == M::POST && action));
    if write
        && !req
            .headers_ref()
            .is_some_and(|h| h.contains_key("if-match"))
    {
        req.header("if-match", "*")
    } else {
        req
    }
}
