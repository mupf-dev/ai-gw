// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-156 (Konzept 20 §6.1/§10/§11, Stufe 3): `entra-obo` über den HTTP-Endpunkt `/mcp` mit
//! echten (Test-)Entra-Tokens, Mock-Entra und Mock-MCP-Server:
//!
//! - delegiertes Token → wirksamer Nutzer über die OIDC-Verknüpfung, OBO-Tausch, Request-Log mit
//!   Anmeldung und Nutzer, das Eingangstoken erreicht den Upstream nie;
//! - Session-Bindung an den Nutzer (K13): fremdes Token mit derselben Session-ID → `404`;
//! - Claims-Challenge → HTTP 401 mit `WWW-Authenticate: Bearer … error="insufficient_claims",
//!   claims="…"`, Session bleibt; Modus `tool-error`;
//! - Anmeldung per API-Key → Tool-Ergebnis `obo_token_required`, aggregierte Liste mit
//!   `_meta.aigw.unavailable`, Einzel-Endpunkt `-32003`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aigw_core::config::{AdminConfig, ClaimsChallengeMode, McpConfig, McpTokenTarget};
use aigw_core::observe::{McpOutcome, RequestObserver, RequestRecord};
use aigw_core::resource::{
    ApiKey, ApiKeySpec, ApiKeyState, ApiKeyStatus, CredentialData, McpGrantSpec, McpServerSpec,
    Object, ObjectMeta, Scope, ScopeLevel, SecretString, new_id,
};
use aigw_core::snapshot::{KeyCtx, McpServerCtx, Snapshot, SnapshotHandle};
use aigw_core::upstream::UpstreamPolicy;
use aigw_core::workload::{JwtAuthConfig, JwtIssuerConfig, JwtProfile, WorkloadIdentity};
use aigw_jwt::testkit::{JwksServer, TestIssuer, now};
use aigw_proxy::auth::hash_key;
use aigw_proxy::{McpGateway, ProxyState, SnapshotAuthenticator};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

const TID: &str = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
const GW: &str = "00001111-aaaa-2222-bbbb-3333cccc4444";
const CLIENT_APP: &str = "22223333-cccc-4444-dddd-5555eeee6666";
const KEY_ANNA: &str = "sk-aigw-key-anna";
const CLAIMS: &str = r#"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#;

// ---------------------------------------------------------------------------------------------
// Mock-Entra und Mock-MCP
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mocks {
    /// Assertion → Nutzer (bzw. `claims` für eine Claims-Challenge).
    users: Mutex<HashMap<String, String>>,
    issued: AtomicU64,
    assertions: Mutex<Vec<String>>,
    seen: Mutex<Vec<String>>,
}

fn form(body: &[u8]) -> HashMap<String, String> {
    let dec = |s: &str| {
        let s = s.replace('+', " ");
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                out.push(
                    u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap(),
                );
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    };
    std::str::from_utf8(body)
        .unwrap()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (dec(k), dec(v)))
        .collect()
}

async fn entra_token(State(m): State<Arc<Mocks>>, body: Bytes) -> Response {
    let f = form(&body);
    let a = f.get("assertion").cloned().unwrap_or_default();
    m.assertions.lock().unwrap().push(a.clone());
    if f.get("requested_token_use").map(String::as_str) != Some("on_behalf_of")
        || f.get("client_secret").map(String::as_str) != Some("gw-s3cret")
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_request"})),
        )
            .into_response();
    }
    let user = m.users.lock().unwrap().get(&a).cloned();
    match user.as_deref() {
        Some("claims") => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "interaction_required", "claims": CLAIMS})),
        )
            .into_response(),
        Some(u) => {
            let n = m.issued.fetch_add(1, Ordering::SeqCst) + 1;
            axum::Json(json!({"token_type": "Bearer", "expires_in": 3600,
                "access_token": format!("obo-{u}-{n}")}))
            .into_response()
        }
        None => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_grant"})),
        )
            .into_response(),
    }
}

async fn mcp_post(State(m): State<Arc<Mocks>>, headers: HeaderMap, body: Bytes) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();
    m.seen.lock().unwrap().push(auth.clone());
    let msg: Value = serde_json::from_slice(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => json!({"protocolVersion": msg["params"]["protocolVersion"],
            "capabilities": {"tools": {}}, "serverInfo": {"name": "m365", "version": "1"}}),
        "tools/list" => json!({"tools": [{"name": "whoami", "inputSchema": {"type": "object"}}]}),
        "tools/call" => json!({"content": [{"type": "text", "text": auth}]}),
        _ => json!({}),
    };
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

async fn start_mocks() -> (SocketAddr, Arc<Mocks>) {
    let m = Arc::new(Mocks::default());
    let app = axum::Router::new()
        .route(
            "/{tenant}/oauth2/v2.0/token",
            axum::routing::post(entra_token),
        )
        .route(
            "/mcp",
            axum::routing::post(mcp_post)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .delete(|| async { StatusCode::OK }),
        )
        .with_state(Arc::clone(&m));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, m)
}

// ---------------------------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Capture(Mutex<Vec<RequestRecord>>);

impl RequestObserver for Capture {
    fn record(&self, record: RequestRecord) {
        self.0.lock().unwrap().push(record);
    }
}

fn obj<S>(name: &str, spec: S) -> Object<S> {
    Object {
        id: new_id(),
        metadata: ObjectMeta::named(name),
        spec,
    }
}

fn key(name: &str, spec: ApiKeySpec) -> Arc<KeyCtx> {
    Arc::new(KeyCtx {
        key: ApiKey {
            id: new_id(),
            metadata: ObjectMeta::named(name),
            spec,
            status: ApiKeyStatus {
                prefix: "sk-aigw-x".into(),
                state: ApiKeyState::Active,
                last_used_at: None,
            },
        },
        team: None,
        organization: None,
        user: None,
        expires_at: None,
    })
}

struct Env {
    addr: SocketAddr,
    mock: SocketAddr,
    mocks: Arc<Mocks>,
    issuer: TestIssuer,
    records: Arc<Capture>,
    _jwks: JwksServer,
    _task: aigw_mcp::GatewayTask,
}

impl Env {
    /// Delegiertes Entra-Token (v2) eines Nutzers für die Gateway-App; `as_user` = Verhalten
    /// des Mock-Entra für diese Assertion.
    fn token(&self, oid: &str, as_user: &str) -> String {
        let now = now();
        let t = self.issuer.sign(&json!({
            "aud": GW, "iss": format!("https://login.microsoftonline.com/{TID}/v2.0"),
            "iat": now, "nbf": now, "exp": now + 3600,
            "azp": CLIENT_APP, "idtyp": "user", "oid": oid, "tid": TID,
            "scp": "access_as_user", "sub": format!("sub-{oid}"), "ver": "2.0",
            "uti": format!("uti-{}", self.mocks.users.lock().unwrap().len()),
        }));
        self.mocks
            .users
            .lock()
            .unwrap()
            .insert(t.clone(), as_user.to_owned());
        t
    }

    fn last_mcp_record(&self) -> RequestRecord {
        self.records
            .0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|r| r.mcp.is_some())
            .cloned()
            .unwrap()
    }
}

async fn start(mode: ClaimsChallengeMode) -> Env {
    let (addr, mocks) = start_mocks().await;
    let issuer = TestIssuer::rsa("k");
    let jwks = JwksServer::start(issuer.jwks()).await;
    let verifier = aigw_proxy::WorkloadVerifier::new(&JwtAuthConfig {
        issuers: vec![JwtIssuerConfig {
            name: "entra-prod".into(),
            profile: JwtProfile::Entra,
            tenant_id: Some(TID.into()),
            jwks_uri: Some(jwks.jwks_uri()),
            audiences: vec![GW.into(), format!("api://{GW}")],
            ..Default::default()
        }],
        ..Default::default()
    })
    .unwrap()
    .map(Arc::new);

    let mut snap = Snapshot::default();
    // Client-App (delegierte Tokens vieler Nutzer) und persönlicher Key von anna.
    let copilot = key(
        "copilot",
        ApiKeySpec {
            organization: "acme".into(),
            workload_identities: vec![WorkloadIdentity {
                issuer: "entra-prod".into(),
                subject: CLIENT_APP.into(),
                description: None,
            }],
            ..ApiKeySpec::default()
        },
    );
    let personal = key(
        "k-anna",
        ApiKeySpec {
            organization: "acme".into(),
            user: Some("anna".into()),
            ..ApiKeySpec::default()
        },
    );
    snap.keys.insert(hash_key("unbenutzt"), copilot);
    snap.keys.insert(hash_key(KEY_ANNA), personal);
    snap.rebuild_workload_index();
    // Wirksamer Nutzer: OIDC-Verknüpfung wie beim Admin-Login mit Profil entra (§6.1).
    snap.user_oidc.insert(
        (
            format!("https://login.microsoftonline.com/{TID}/v2.0"),
            "oid-anna".into(),
        ),
        "anna".into(),
    );
    snap.secret_data.insert(
        "gw-secret".into(),
        Arc::new(CredentialData(
            [("value".to_owned(), SecretString::new("gw-s3cret"))].into(),
        )),
    );
    let spec: McpServerSpec = serde_json::from_value(json!({
        "url": format!("http://{addr}/mcp"),
        "auth": {"method": "entra-obo", "issuer": "entra-prod",
            "entra": {"credential": "clientSecret", "tenantId": TID, "clientId": GW,
                "authority": format!("http://{addr}"), "secret": {"name": "gw-secret"}},
            "scopes": ["api://m365-mcp/Mail.Read"]}
    }))
    .unwrap();
    snap.mcp_servers.insert(
        "m365".into(),
        Arc::new(McpServerCtx {
            server: obj("m365", spec),
            credential: None,
        }),
    );
    for k in ["copilot", "k-anna"] {
        snap.mcp_grants.push(Arc::new(obj(
            &format!("m365-{k}"),
            McpGrantSpec {
                mode: Default::default(),
                server: "m365".into(),
                subject: Scope {
                    level: ScopeLevel::ApiKey,
                    target: Some(k.into()),
                },
                tools: vec![],
                require_run: false,
            },
        )));
    }
    let snapshot = SnapshotHandle::new(snap);
    let records = Arc::new(Capture::default());
    let state = ProxyState {
        auth: Arc::new(SnapshotAuthenticator::new(snapshot.clone()).with_jwt(verifier)),
        observer: Arc::clone(&records) as Arc<dyn RequestObserver>,
        ..ProxyState::mock()
    };
    let policy = UpstreamPolicy::from_config(&AdminConfig {
        allow_insecure_upstreams: vec!["127.0.0.1".into()],
        allow_private_upstreams: vec!["127.0.0.1".into()],
        ..AdminConfig::default()
    })
    .unwrap();
    let mut cfg = McpConfig {
        call_timeout_secs: 10,
        ..McpConfig::default()
    };
    cfg.auth.token_targets = vec![McpTokenTarget {
        scope_prefix: "api://m365-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }];
    cfg.auth.claims_challenge = mode;
    let gateway = Arc::new(McpGateway::new(&cfg, policy).unwrap());
    let task = gateway.spawn(snapshot.clone());
    let app = aigw_proxy::mcp::router(state, gateway);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr: gw_addr,
        mock: addr,
        mocks,
        issuer,
        records,
        _jwks: jwks,
        _task: task,
    }
}

// ---------------------------------------------------------------------------------------------
// Minimaler Client
// ---------------------------------------------------------------------------------------------

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn post(env: &Env, path: &str, bearer: &str, session: Option<&str>, msg: Value) -> Resp {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("http://{}{path}", env.addr))
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"));
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    let res = client
        .request(
            req.body(Full::new(Bytes::from(serde_json::to_vec(&msg).unwrap())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body: if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    }
}

async fn initialize(env: &Env, path: &str, bearer: &str) -> String {
    let r = post(
        env,
        path,
        bearer,
        None,
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.headers
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
}

fn whoami() -> Value {
    rpc(
        "tools/call",
        json!({"name": "m365__whoami", "arguments": {}}),
    )
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obo_over_http_with_user_and_session_binding() {
    let env = start(ClaimsChallengeMode::Http401).await;
    let anna = env.token("oid-anna", "anna");
    let s = initialize(&env, "/mcp", &anna).await;
    let r = post(&env, "/mcp", &anna, Some(&s), rpc("tools/list", json!({}))).await;
    assert_eq!(
        r.body["result"]["tools"][0]["name"], "m365__whoami",
        "{}",
        r.body
    );
    let r = post(&env, "/mcp", &anna, Some(&s), whoami()).await;
    assert_eq!(
        r.body["result"]["content"][0]["text"], "Bearer obo-anna-1",
        "{}",
        r.body
    );
    // Das Eingangstoken wurde getauscht, nie durchgereicht.
    assert_eq!(env.mocks.assertions.lock().unwrap()[0], anna);
    assert!(
        env.mocks
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.starts_with("Bearer obo-") && !a.contains(&anna))
    );
    // Request-Log: Verfahren, Identität je Nutzer, wirksamer Nutzer über die OIDC-Verknüpfung.
    let rec = env.last_mcp_record();
    let mcp = rec.mcp.as_ref().unwrap();
    assert_eq!(mcp.outcome, McpOutcome::Ok);
    let auth = mcp.auth.as_ref().unwrap();
    assert_eq!(auth.method, "entra-obo");
    assert_eq!(auth.identity, "obo");
    assert_eq!(auth.profile.as_deref(), Some("default"));
    assert_eq!(auth.user.as_deref(), Some("anna"));
    assert_eq!(
        rec.workload.as_ref().unwrap().user.as_deref(),
        Some("oid-anna")
    );

    // K13: bob (derselbe Key über die Client-App) kann annas Session nicht verwenden.
    let bob = env.token("oid-bob", "bob");
    let r = post(&env, "/mcp", &bob, Some(&s), rpc("ping", json!({}))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.body["error"]["data"]["code"], "session_not_found");
    // Mit eigener Session: eigenes Token beim Upstream (unbekannter Nutzer → ohne Name).
    let sb = initialize(&env, "/mcp", &bob).await;
    let r = post(&env, "/mcp", &bob, Some(&sb), whoami()).await;
    assert_eq!(r.body["result"]["content"][0]["text"], "Bearer obo-bob-2");
    assert_eq!(
        env.last_mcp_record().mcp.unwrap().auth.unwrap().user,
        None,
        "kein Auto-Provisioning"
    );
    // Ein neues Token desselben Nutzers passt zur Session.
    let anna2 = env.token("oid-anna", "anna");
    let r = post(&env, "/mcp", &anna2, Some(&s), whoami()).await;
    assert_eq!(r.body["result"]["content"][0]["text"], "Bearer obo-anna-3");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claims_challenge_returns_401_with_www_authenticate() {
    let env = start(ClaimsChallengeMode::Http401).await;
    let carla = env.token("oid-carla", "claims");
    let s = initialize(&env, "/mcp", &carla).await;
    let r = post(&env, "/mcp", &carla, Some(&s), whoami()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let www = r
        .headers
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let b64 = aigw_proxy_b64(CLAIMS);
    assert!(www.starts_with("Bearer realm=\"\""), "{www}");
    assert!(www.contains("error=\"insufficient_claims\""), "{www}");
    assert!(www.contains(&format!("claims=\"{b64}\"")), "{www}");
    assert!(
        www.contains(&format!(
            "authorization_uri=\"http://{}/{TID}/oauth2/v2.0/authorize\"",
            env.mock
        )),
        "{www}"
    );
    assert_eq!(r.body["error"]["code"], -32001);
    assert_eq!(r.body["error"]["data"]["reason"], "claims_challenge");
    assert_eq!(r.body["error"]["data"]["claims"], b64);
    // Kein Ausweichen auf eine andere Identität: der Upstream hat nichts gesehen.
    assert!(env.mocks.seen.lock().unwrap().is_empty());
    assert_eq!(
        env.last_mcp_record().mcp.unwrap().outcome,
        McpOutcome::AuthRequired
    );
    // Session bleibt bestehen; mit neuem Token (Claims erfüllt) geht es weiter.
    let r = post(&env, "/mcp", &carla, Some(&s), rpc("ping", json!({}))).await;
    assert_eq!(r.status, StatusCode::OK);
    let carla2 = env.token("oid-carla", "carla");
    let r = post(&env, "/mcp", &carla2, Some(&s), whoami()).await;
    assert_eq!(
        r.body["result"]["content"][0]["text"], "Bearer obo-carla-1",
        "{}",
        r.body
    );

    // Einzel-Endpunkt: auch tools/list liefert die Challenge als 401.
    let dora = env.token("oid-dora", "claims");
    let sd = initialize(&env, "/mcp/m365", &dora).await;
    let r = post(
        &env,
        "/mcp/m365",
        &dora,
        Some(&sd),
        rpc("tools/list", json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers.get("www-authenticate").is_some());

    // Modus tool-error: Tool-Ergebnis mit Code und Claims statt 401.
    let env = start(ClaimsChallengeMode::ToolError).await;
    let carla = env.token("oid-carla", "claims");
    let s = initialize(&env, "/mcp", &carla).await;
    let r = post(&env, "/mcp", &carla, Some(&s), whoami()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["result"]["isError"], true);
    assert_eq!(
        r.body["result"]["_meta"]["aigw"]["code"],
        "claims_challenge"
    );
    assert_eq!(r.body["result"]["_meta"]["aigw"]["claims"], b64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_key_without_entra_token_gets_obo_token_required() {
    let env = start(ClaimsChallengeMode::Http401).await;
    let s = initialize(&env, "/mcp", KEY_ANNA).await;
    // Aggregiert: Server fehlt, Grund in _meta.aigw.unavailable.
    let r = post(
        &env,
        "/mcp",
        KEY_ANNA,
        Some(&s),
        rpc("tools/list", json!({})),
    )
    .await;
    assert_eq!(r.body["result"]["tools"], json!([]), "{}", r.body);
    assert_eq!(
        r.body["result"]["_meta"]["aigw"]["unavailable"],
        json!([{"server": "m365", "code": "obo_token_required"}])
    );
    // tools/call: Tool-Ergebnis isError mit Code (§11), kein stiller Rückfall.
    let r = post(&env, "/mcp", KEY_ANNA, Some(&s), whoami()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["result"]["isError"], true, "{}", r.body);
    assert_eq!(
        r.body["result"]["_meta"]["aigw"]["code"],
        "obo_token_required"
    );
    assert_eq!(r.body["result"]["_meta"]["aigw"]["server"], "m365");
    let rec = env.last_mcp_record();
    assert_eq!(rec.mcp.unwrap().outcome, McpOutcome::AuthRequired);
    // Einzel-Endpunkt: JSON-RPC -32003 (403).
    let s1 = initialize(&env, "/mcp/m365", KEY_ANNA).await;
    let r = post(
        &env,
        "/mcp/m365",
        KEY_ANNA,
        Some(&s1),
        rpc("tools/list", json!({})),
    )
    .await;
    assert_eq!(r.body["error"]["code"], -32003, "{}", r.body);
    assert_eq!(r.body["error"]["data"]["code"], "obo_token_required");
    assert!(env.mocks.assertions.lock().unwrap().is_empty());
}

fn aigw_proxy_b64(s: &str) -> String {
    use std::fmt::Write as _;
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                let _ = write!(out, "{}", A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
