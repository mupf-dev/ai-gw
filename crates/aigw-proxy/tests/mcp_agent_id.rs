// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-157 (Konzept 20 §6/§7.4/§15, Stufe 5): Ebene `agent` und `entra-agent-id` über den
//! HTTP-Endpunkt `/mcp` mit (Test-)Entra-Tokens von Agent-Identitäten, Mock-Entra (Blueprint,
//! Agent-Identitäten) und Mock-MCP-Server:
//!
//! - Bindung auf Ebene `agent` gewinnt gegen die Key-Ebene: Agent A handelt mit seinem eigenen
//!   Token (`mode: app`, T1 mit `fmi_path`), dieselbe Anmeldung per API-Key nutzt das geteilte
//!   Geheimnis; das Eingangstoken erreicht den Upstream nie.
//! - Freigabe auf Ebene `agent` schränkt ein (Agent B darf das Tool nicht).
//! - `mode: obo`: Agent im Auftrag eines Nutzers (Token mit `aud` = Blueprint).
//! - Agent nicht in der Positivliste → Tool-Ergebnis `agent_not_allowed`, Lauf-Ereignis
//!   `mcp.authorization_required` mit Agent.
//! - Request-Log (`mcp.auth`): Verfahren, Art `agent`, Agent des Aufrufers und handelnder Agent.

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

use aigw_core::config::{AdminConfig, McpAgentBlueprint, McpConfig, McpTokenTarget};
use aigw_core::observe::{RequestObserver, RequestRecord};
use aigw_core::resource::{
    ApiKey, ApiKeySpec, ApiKeyState, ApiKeyStatus, CredentialData, McpCredentialBindingSpec,
    McpGrantSpec, McpServerSpec, Object, ObjectMeta, Scope, ScopeLevel, SecretString, new_id,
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
/// App-Registrierung des Gateways.
const GW: &str = "00001111-aaaa-2222-bbbb-3333cccc4444";
/// Agent Identity Blueprint.
const BP: &str = "b1ue0000-aaaa-2222-bbbb-3333cccc4444";
const AGENT_A: &str = "a9e00000-0000-0000-0000-00000000000a";
const AGENT_B: &str = "a9e00000-0000-0000-0000-00000000000b";
const STRANGER: &str = "a9e00000-0000-0000-0000-0000000000ff";
const KEY: &str = "sk-aigw-key-agents";

// ---------------------------------------------------------------------------------------------
// Mock-Entra und Mock-MCP
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mocks {
    issued: AtomicU64,
    forms: Mutex<Vec<HashMap<String, String>>>,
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
    m.forms.lock().unwrap().push(f.clone());
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    let n = m.issued.fetch_add(1, Ordering::SeqCst) + 1;
    let bad = || {
        (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_request"})),
        )
            .into_response()
    };
    if get("client_id") == BP {
        if get("client_secret") != "bp-s3cret" || get("fmi_path").is_empty() {
            return bad();
        }
        return axum::Json(json!({"token_type": "Bearer", "expires_in": 3600,
            "access_token": format!("t1-{}-{n}", get("fmi_path"))}))
        .into_response();
    }
    let agent = get("client_id").to_owned();
    if !get("client_assertion").starts_with(&format!("t1-{agent}-")) {
        return bad();
    }
    let token = if get("requested_token_use") == "on_behalf_of" {
        // Nutzer aus dem `oid` des (Test-)Tokens ist hier nicht nötig: Zähler genügt.
        format!("obo-{agent}-{n}")
    } else {
        format!("app-{agent}-{n}")
    };
    axum::Json(json!({"token_type": "Bearer", "expires_in": 3600, "access_token": token}))
        .into_response()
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
            "capabilities": {"tools": {}}, "serverInfo": {"name": "agent-mcp", "version": "1"}}),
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

fn agent_target(agent: &str) -> String {
    format!("entra-prod/{agent}")
}

struct Env {
    addr: SocketAddr,
    mocks: Arc<Mocks>,
    issuer: TestIssuer,
    records: Arc<Capture>,
    store: aigw_store::Store,
    runs: Arc<aigw_proxy::runs::RunService>,
    _jwks: JwksServer,
    _task: aigw_mcp::GatewayTask,
}

impl Env {
    /// App-Token (autonomer Agent) für die Gateway-App.
    fn app_token(&self, agent: &str) -> String {
        let now = now();
        self.issuer.sign(&json!({
            "aud": GW, "iss": format!("https://login.microsoftonline.com/{TID}/v2.0"),
            "iat": now, "nbf": now, "exp": now + 3600, "azp": agent, "idtyp": "app",
            "oid": format!("sp-{agent}"), "tid": TID, "roles": ["Tools.Call"],
            "sub": format!("sp-{agent}"), "ver": "2.0", "xms_act_fct": "11",
            "xms_par_app_azp": BP,
        }))
    }

    /// Delegiertes Token: Agent im Auftrag von `oid` (aud = Blueprint, Agent-OBO).
    fn user_token(&self, agent: &str, oid: &str) -> String {
        let now = now();
        self.issuer.sign(&json!({
            "aud": BP, "iss": format!("https://login.microsoftonline.com/{TID}/v2.0"),
            "iat": now, "nbf": now, "exp": now + 3600, "azp": agent, "idtyp": "user",
            "oid": oid, "tid": TID, "scp": "access_agent", "sub": format!("sub-{oid}"),
            "ver": "2.0", "xms_act_fct": "11", "xms_par_app_azp": BP,
        }))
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

fn agent_profile(addr: SocketAddr, mode: &str, scope: &str) -> Value {
    json!({"method": "entra-agent-id", "mode": mode, "issuer": "entra-prod",
        "blueprint": {"credential": "clientSecret", "tenantId": TID, "clientId": BP,
            "authority": format!("http://{addr}"), "secret": {"name": "bp-secret"}},
        "agents": [AGENT_A, AGENT_B], "scopes": [scope]})
}

async fn start() -> Env {
    let (addr, mocks) = start_mocks().await;
    let issuer = TestIssuer::rsa("k");
    let jwks = JwksServer::start(issuer.jwks()).await;
    let verifier = aigw_proxy::WorkloadVerifier::new(&JwtAuthConfig {
        issuers: vec![JwtIssuerConfig {
            name: "entra-prod".into(),
            profile: JwtProfile::Entra,
            tenant_id: Some(TID.into()),
            jwks_uri: Some(jwks.jwks_uri()),
            // Gateway-App (App-Tokens) und Blueprint (Agent-OBO, §7.4).
            audiences: vec![GW.into(), BP.into()],
            ..Default::default()
        }],
        ..Default::default()
    })
    .unwrap()
    .map(Arc::new);

    let mut snap = Snapshot::default();
    let key = Arc::new(KeyCtx {
        key: ApiKey {
            id: new_id(),
            metadata: ObjectMeta::named("agents"),
            spec: ApiKeySpec {
                organization: "acme".into(),
                workload_identities: [AGENT_A, AGENT_B, STRANGER]
                    .into_iter()
                    .map(|a| WorkloadIdentity {
                        issuer: "entra-prod".into(),
                        subject: a.into(),
                        description: None,
                    })
                    .collect(),
                ..ApiKeySpec::default()
            },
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
    });
    snap.keys.insert(hash_key(KEY), key);
    snap.rebuild_workload_index();
    for (name, value) in [("bp-secret", "bp-s3cret"), ("pat", "shared-pat")] {
        snap.secret_data.insert(
            name.into(),
            Arc::new(CredentialData(
                [("value".to_owned(), SecretString::new(value))].into(),
            )),
        );
    }
    // `tools`: geteiltes Geheimnis als Standard, Agent A per Bindung mit eigenem Token.
    let tools: McpServerSpec = serde_json::from_value(json!({
        "url": format!("http://{addr}/mcp"),
        "auth": {"method": "static", "secret": {"name": "pat"}},
        "authProfiles": {"agent-app": agent_profile(addr, "app", "api://agent-mcp/.default")}
    }))
    .unwrap();
    // `mail`: Agent im Auftrag des Nutzers.
    let mail: McpServerSpec = serde_json::from_value(json!({
        "url": format!("http://{addr}/mcp"),
        "auth": agent_profile(addr, "obo", "api://agent-mcp/Mail.Read"),
    }))
    .unwrap();
    for (name, spec) in [("tools", tools), ("mail", mail)] {
        snap.mcp_servers.insert(
            name.into(),
            Arc::new(McpServerCtx {
                server: obj(name, spec),
                credential: None,
            }),
        );
        snap.mcp_grants.push(Arc::new(obj(
            &format!("{name}-agents"),
            McpGrantSpec {
                mode: Default::default(),
                server: name.into(),
                subject: Scope {
                    level: ScopeLevel::ApiKey,
                    target: Some("agents".into()),
                },
                tools: vec![],
                require_run: false,
            },
        )));
    }
    // Ebene `agent`: Agent B darf whoami nicht (schränkt die Key-Freigabe ein).
    snap.mcp_grants.push(Arc::new(obj(
        "tools-agent-b",
        McpGrantSpec {
            mode: Default::default(),
            server: "tools".into(),
            subject: Scope {
                level: ScopeLevel::Agent,
                target: Some(agent_target(AGENT_B)),
            },
            tools: vec!["!whoami".into()],
            require_run: false,
        },
    )));
    snap.mcp_credential_bindings.push(Arc::new(obj(
        "tools-agent-a",
        McpCredentialBindingSpec {
            server: "tools".into(),
            subject: Scope {
                level: ScopeLevel::Agent,
                target: Some(agent_target(AGENT_A)),
            },
            profile: Some("agent-app".into()),
            auth: None,
        },
    )));
    let snapshot = SnapshotHandle::new(snap);
    let records = Arc::new(Capture::default());
    let store = aigw_store::Store::connect("sqlite::memory:").await.unwrap();
    store.migrate().await.unwrap();
    let runs = Arc::new(aigw_proxy::runs::RunService::new(
        aigw_proxy::runs::RunSettings::default(),
        aigw_core::runs::RunSigner::new([("k".to_owned(), [7u8; 32])]),
        Arc::new(store.clone()),
    ));
    let state = ProxyState {
        auth: Arc::new(SnapshotAuthenticator::new(snapshot.clone()).with_jwt(verifier)),
        observer: Arc::clone(&records) as Arc<dyn RequestObserver>,
        runs: Some(Arc::clone(&runs)),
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
        scope_prefix: "api://agent-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }];
    cfg.auth.agent_blueprints = vec![McpAgentBlueprint {
        client_id: BP.into(),
        modes: Vec::new(),
        agents: Vec::new(),
    }];
    let gateway = Arc::new(McpGateway::new(&cfg, policy).unwrap());
    let task = gateway.spawn(snapshot.clone());
    let app = aigw_proxy::router(state.clone()).merge(aigw_proxy::mcp::router(state, gateway));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr: gw_addr,
        mocks,
        issuer,
        records,
        store,
        runs,
        _jwks: jwks,
        _task: task,
    }
}

// ---------------------------------------------------------------------------------------------
// Minimaler Client
// ---------------------------------------------------------------------------------------------

async fn post(
    env: &Env,
    path: &str,
    bearer: &str,
    headers: &[(&str, &str)],
    msg: Value,
) -> (StatusCode, HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("http://{}{path}", env.addr))
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = client
        .request(
            req.body(Full::new(Bytes::from(serde_json::to_vec(&msg).unwrap())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let h = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let v = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (status, h, v)
}

async fn initialize(env: &Env, bearer: &str, run: Option<&str>) -> String {
    let mut h = Vec::new();
    if let Some(r) = run {
        h.push(("x-aigw-run", r));
    }
    let (st, headers, body) = post(
        env,
        "/mcp",
        bearer,
        &h,
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    headers
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

async fn whoami(env: &Env, bearer: &str, server: &str, run: Option<&str>) -> Value {
    let sid = initialize(env, bearer, run).await;
    let mut h = vec![("mcp-session-id", sid.as_str())];
    if let Some(r) = run {
        h.push(("x-aigw-run", r));
    }
    post(
        env,
        "/mcp",
        bearer,
        &h,
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": format!("{server}__whoami"), "arguments": {}}}),
    )
    .await
    .2
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_level_binding_grant_and_attribution() {
    let env = start().await;
    // Anmeldung per API-Key: geteiltes Geheimnis (Server-Standard).
    let v = whoami(&env, KEY, "tools", None).await;
    assert_eq!(
        v["result"]["content"][0]["text"], "Bearer shared-pat",
        "{v}"
    );

    // Agent A mit App-Token: Bindung `agent` → eigenes Token als Agent (T1 mit fmi_path).
    let ta = env.app_token(AGENT_A);
    let v = whoami(&env, &ta, "tools", None).await;
    let text = v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.starts_with(&format!("Bearer app-{AGENT_A}-")), "{v}");
    let forms = env.mocks.forms.lock().unwrap().clone();
    assert_eq!(forms[0]["client_id"], BP);
    assert_eq!(forms[0]["fmi_path"], AGENT_A);
    assert_eq!(forms[0]["scope"], "api://AzureADTokenExchange/.default");
    assert_eq!(forms[1]["client_id"], AGENT_A);
    assert_eq!(forms[1]["scope"], "api://agent-mcp/.default");
    // Kein Token-Passthrough.
    assert!(
        env.mocks
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|h| !h.contains(&ta) && !h.contains("t1-"))
    );
    // Request-Log: Verfahren, Art, Agent des Aufrufers und handelnder Agent.
    let rec = env.last_mcp_record();
    let auth = rec.mcp.as_ref().unwrap().auth.clone().unwrap();
    assert_eq!(auth.method, "entra-agent-id");
    assert_eq!(auth.identity, "agent");
    assert_eq!(auth.binding.as_deref(), Some("tools-agent-a"));
    assert_eq!(auth.agent, Some(agent_target(AGENT_A)));
    assert_eq!(auth.acting_agent.as_deref(), Some(AGENT_A));
    assert_eq!(
        rec.workload.as_ref().unwrap().blueprint.as_deref(),
        Some(BP)
    );

    // Agent B: Freigabe auf Ebene `agent` schließt whoami aus.
    let tb = env.app_token(AGENT_B);
    let v = whoami(&env, &tb, "tools", None).await;
    assert!(v["error"].is_object(), "{v}");
    assert_ne!(
        v["result"]["content"][0]["text"], "Bearer shared-pat",
        "{v}"
    );

    // mode: obo – Agent A im Auftrag von anna (aud = Blueprint).
    let tu = env.user_token(AGENT_A, "oid-anna");
    let v = whoami(&env, &tu, "mail", None).await;
    let text = v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.starts_with(&format!("Bearer obo-{AGENT_A}-")), "{v}");
    let f = env.mocks.forms.lock().unwrap().last().cloned().unwrap();
    assert_eq!(f["requested_token_use"], "on_behalf_of");
    assert_eq!(f["assertion"], tu);
    assert_eq!(f["client_id"], AGENT_A);
    let auth = env.last_mcp_record().mcp.unwrap().auth.unwrap();
    assert_eq!(auth.identity, "agent");
    assert!(
        env.mocks
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|h| !h.contains(&tu)),
        "Nutzer-Token nie am Upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_not_allowed_is_tool_error_and_run_event() {
    let env = start().await;
    let ts = env.user_token(STRANGER, "oid-anna");
    // Lauf für den Agenten ausstellen.
    let (st, _, issued) = post(
        &env,
        "/v1/runs",
        &ts,
        &[],
        json!({"agent": "stranger", "trigger": {"kind": "manual"}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{issued}");
    let token = issued["token"].as_str().unwrap().to_owned();
    let run_id: uuid::Uuid = issued["runId"].as_str().unwrap().parse().unwrap();

    let v = whoami(&env, &ts, "mail", Some(&token)).await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(v["result"]["_meta"]["aigw"]["code"], "agent_not_allowed");
    assert!(
        env.mocks.forms.lock().unwrap().is_empty(),
        "kein Token-Abruf"
    );

    env.runs.sync().await;
    let events = env.store.run_events(run_id, 100).await.unwrap();
    let ev = events
        .iter()
        .find(|e| e.kind.as_str() == "mcp.authorization_required")
        .unwrap_or_else(|| panic!("kein mcp.authorization_required in {events:?}"));
    assert_eq!(ev.server.as_deref(), Some("mail"));
    assert_eq!(ev.tool.as_deref(), Some("whoami"));
    let data = ev.data.clone().unwrap();
    assert_eq!(data["code"], "agent_not_allowed");
    assert_eq!(data["agent"], agent_target(STRANGER));
    assert!(!data.to_string().contains(&ts), "keine Tokens");
}
