// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-157 (Konzept 20 §7.4, E44, Stufe 5): `entra-agent-id` gegen einen Mock-Entra-Token-
//! Endpunkt (Agent Identity Blueprint, Agent-Identitäten) und einen Mock-MCP-Server.
//!
//! - `mode: app`: Blueprint-Token T1 (`client_credentials`, `client_id` = Blueprint,
//!   `scope=api://AzureADTokenExchange/.default`, `fmi_path` = Agent-Identität, Blueprint-Secret),
//!   dann Token **als** Agent-Identität (`client_id` = Agent, `client_assertion` = T1,
//!   `client_assertion_type` JWT-Bearer, `scope` des Profils). Cache je Agent, Verbindung je
//!   Agent, das Eingangstoken erreicht nie den Upstream.
//! - `mode: obo`: T1 wie oben, dann `grant_type` JWT-Bearer mit `assertion` = Token des Nutzers,
//!   `requested_token_use=on_behalf_of`, `client_id` = Agent, `client_assertion` = T1.
//! - Fehler: Agent nicht in der Positivliste (`agent_not_allowed`, ohne Token-Abruf), Opt-in
//!   verweigert (`agent_blueprint_not_allowed`: Blueprint bzw. Modus nicht in
//!   `mcp.auth.agent_blueprints`), App-Profil mit delegiertem Token
//!   (`agent_app_token_required`), OBO ohne Nutzer-Token bzw. falsche Zielgruppe,
//!   Blueprint-Credential abgelehnt (`invalid_client`), Agent-OBO `invalid_grant`, Scope außerhalb
//!   von `token_targets`.
//!
//! Nur gegen Mocks geprüft – das Verhalten eines echten Entra-Tenants (Parameterformat von T1 mit
//! Client-Secret, Lebensdauer von T1, Fehlercodes) ist nicht verifiziert.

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
use aigw_core::resource::{
    CredentialData, McpAgentMode, McpServerSpec, Object, ObjectMeta, SecretString, new_id,
};
use aigw_core::snapshot::{McpServerCtx, Snapshot};
use aigw_core::upstream::UpstreamPolicy;
use aigw_core::workload::WorkloadTokenKind;
use aigw_mcp::session::Scope as ViewScope;
use aigw_mcp::{Access, AuthCaller, ClientError, DelegatedToken, McpGateway, RpcError, View};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde_json::{Value, json};

const TID: &str = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
/// App-ID des Agent Identity Blueprints.
const BP: &str = "b1ue0000-aaaa-2222-bbbb-3333cccc4444";
/// Agent-Identitäten (Kinder des Blueprints).
const AGENT_A: &str = "a9e00000-0000-0000-0000-00000000000a";
const AGENT_B: &str = "a9e00000-0000-0000-0000-00000000000b";
/// Agent-Identität, die nicht in der Positivliste steht.
const STRANGER: &str = "a9e00000-0000-0000-0000-0000000000ff";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

// ---------------------------------------------------------------------------------------------
// Mock-Entra: Blueprint-Token T1 und Tokens als Agent-Identität
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Entra {
    issued: AtomicU64,
    forms: Mutex<Vec<HashMap<String, String>>>,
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

/// Nachbildung nach Microsoft „agent-autonomous-app-oauth-flow“ und
/// „agent-on-behalf-of-oauth-flow“. T1 heißt im Test `t1-<agent>-<n>`.
async fn entra_token(State(e): State<Arc<Entra>>, body: Bytes) -> Response {
    let f = form(&body);
    e.forms.lock().unwrap().push(f.clone());
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    let bad = |s: StatusCode, v: Value| (s, axum::Json(v)).into_response();
    let n = e.issued.fetch_add(1, Ordering::SeqCst) + 1;
    // Schritt 1: Blueprint holt T1 für die Agent-Identität (fmi_path).
    if get("client_id") == BP {
        if get("grant_type") != "client_credentials"
            || get("scope") != "api://AzureADTokenExchange/.default"
        {
            return bad(StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
        }
        if get("client_secret") != "bp-s3cret" {
            return bad(
                StatusCode::UNAUTHORIZED,
                json!({"error": "invalid_client", "error_description": "AADSTS7000215"}),
            );
        }
        let agent = get("fmi_path");
        if ![AGENT_A, AGENT_B].contains(&agent) {
            return bad(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_request", "error_description": "kein Kind des Blueprints"}),
            );
        }
        return axum::Json(json!({"token_type": "Bearer", "expires_in": 3600,
            "access_token": format!("t1-{agent}-{n}")}))
        .into_response();
    }
    // Schritt 2: als Agent-Identität mit T1 als client_assertion.
    let agent = get("client_id").to_owned();
    if get("client_assertion_type") != ASSERTION_TYPE
        || !get("client_assertion").starts_with(&format!("t1-{agent}-"))
    {
        return bad(
            StatusCode::UNAUTHORIZED,
            json!({"error": "invalid_client", "error_description": "AADSTS700211"}),
        );
    }
    match get("grant_type") {
        "client_credentials" => axum::Json(json!({"token_type": "Bearer", "expires_in": 3600,
            "access_token": format!("app-{agent}-{n}")}))
        .into_response(),
        JWT_BEARER if get("requested_token_use") == "on_behalf_of" => {
            let a = get("assertion");
            if a.starts_with("bad-") {
                return bad(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid_grant", "error_description": "AADSTS50013"}),
                );
            }
            let user = a
                .strip_prefix("tc-")
                .and_then(|r| r.split('-').next())
                .unwrap_or("?");
            axum::Json(json!({"token_type": "Bearer", "expires_in": 3600,
                "access_token": format!("obo-{user}-{agent}-{n}")}))
            .into_response()
        }
        _ => bad(
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported_grant_type"}),
        ),
    }
}

async fn start_entra() -> (SocketAddr, Arc<Entra>) {
    let e = Arc::new(Entra::default());
    let app = axum::Router::new()
        .route(
            "/{tenant}/oauth2/v2.0/token",
            axum::routing::post(entra_token),
        )
        .with_state(Arc::clone(&e));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, e)
}

// ---------------------------------------------------------------------------------------------
// Mock-MCP: zeigt das empfangene Token
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mcp {
    initializes: AtomicU64,
    seen: Mutex<Vec<String>>,
}

async fn mcp_post(State(m): State<Arc<Mcp>>, headers: HeaderMap, body: Bytes) -> Response {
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
        "initialize" => {
            m.initializes.fetch_add(1, Ordering::SeqCst);
            json!({"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                "serverInfo": {"name": "agent-mcp", "version": "1"}})
        }
        "tools/list" => json!({"tools": [{"name": "whoami", "inputSchema": {"type": "object"}}]}),
        "tools/call" => json!({"content": [{"type": "text", "text": auth}]}),
        _ => json!({}),
    };
    let mut res = axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    if msg["method"] == "initialize" {
        let n = m.initializes.load(Ordering::SeqCst);
        res.headers_mut()
            .insert("mcp-session-id", format!("s-{n}").parse().unwrap());
    }
    res
}

async fn start_mcp() -> (SocketAddr, Arc<Mcp>) {
    let m = Arc::new(Mcp::default());
    let app = axum::Router::new()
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
// Gateway und Aufrufer
// ---------------------------------------------------------------------------------------------

fn obj<S>(name: &str, spec: S) -> Object<S> {
    Object {
        id: new_id(),
        metadata: ObjectMeta::named(name),
        spec,
    }
}

fn agent_spec(mcp: SocketAddr, entra: SocketAddr, mode: &str, scope: &str, secret: &str) -> Value {
    json!({"url": format!("http://{mcp}/mcp"), "auth": {
        "method": "entra-agent-id", "mode": mode, "issuer": "entra-prod",
        "blueprint": {"credential": "clientSecret", "tenantId": TID, "clientId": BP,
            "authority": format!("http://{entra}"), "secret": {"name": secret}},
        "agents": [AGENT_A, AGENT_B],
        "scopes": [scope]}})
}

fn snapshot(mcp: SocketAddr, entra: SocketAddr) -> Arc<Snapshot> {
    let mut snap = Snapshot::default();
    for (name, value) in [("bp-secret", "bp-s3cret"), ("bp-wrong", "falsch")] {
        snap.secret_data.insert(
            name.into(),
            Arc::new(CredentialData(
                [("value".to_owned(), SecretString::new(value))].into(),
            )),
        );
    }
    let mut server = |name: &str, spec: Value| {
        let spec: McpServerSpec = serde_json::from_value(spec).unwrap();
        snap.mcp_servers.insert(
            name.into(),
            Arc::new(McpServerCtx {
                server: obj(name, spec),
                credential: None,
            }),
        );
    };
    server(
        "app",
        agent_spec(mcp, entra, "app", "api://agent-mcp/.default", "bp-secret"),
    );
    server(
        "obo",
        agent_spec(mcp, entra, "obo", "api://agent-mcp/Mail.Read", "bp-secret"),
    );
    // Blueprint-Credential abgelehnt.
    server(
        "wrong",
        agent_spec(mcp, entra, "app", "api://agent-mcp/.default", "bp-wrong"),
    );
    // Scope ohne Eintrag in token_targets.
    server(
        "graph",
        agent_spec(
            mcp,
            entra,
            "app",
            "https://graph.microsoft.com/.default",
            "bp-secret",
        ),
    );
    Arc::new(snap)
}

fn gateway(blueprints: Vec<McpAgentBlueprint>) -> McpGateway {
    let policy = UpstreamPolicy::from_config(&AdminConfig {
        allow_insecure_upstreams: vec!["127.0.0.1".into()],
        allow_private_upstreams: vec!["127.0.0.1".into()],
        ..AdminConfig::default()
    })
    .unwrap();
    let mut c = McpConfig {
        call_timeout_secs: 10,
        ..McpConfig::default()
    };
    c.auth.token_targets = vec![McpTokenTarget {
        scope_prefix: "api://agent-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }];
    c.auth.agent_blueprints = blueprints;
    McpGateway::new(&c, policy).unwrap()
}

fn opt_in() -> Vec<McpAgentBlueprint> {
    vec![McpAgentBlueprint {
        client_id: BP.into(),
        modes: Vec::new(),
        agents: Vec::new(),
    }]
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// Delegiertes Token des Nutzers `user` für den Agenten (aud = Blueprint).
fn user_token(user: &str, aud: &str) -> DelegatedToken {
    DelegatedToken {
        issuer: "entra-prod".into(),
        kind: WorkloadTokenKind::Delegated,
        tenant: Some(TID.into()),
        user: Some(format!("oid-{user}")),
        audiences: vec![aud.into()],
        expires_at: now() + 3600,
        token: SecretString::new(format!("tc-{user}-1")),
    }
}

/// App-Token des Agenten (nur für die Prüfung, dass es den Upstream nie erreicht).
fn app_token(agent: &str) -> DelegatedToken {
    DelegatedToken {
        issuer: "entra-prod".into(),
        kind: WorkloadTokenKind::App,
        tenant: Some(TID.into()),
        user: None,
        audiences: vec!["api://ai-gw".into()],
        expires_at: now() + 3600,
        token: SecretString::new(format!("ta-{agent}")),
    }
}

fn view(
    snap: &Arc<Snapshot>,
    agent: Option<&str>,
    kind: WorkloadTokenKind,
    delegated: Option<DelegatedToken>,
) -> View {
    View {
        snap: Arc::clone(snap),
        access: Access::all(snap),
        scope: ViewScope::Aggregate,
        caller: Some(AuthCaller {
            api_key: "agents".into(),
            organization: Some("acme".into()),
            agent: agent.map(|a| format!("entra-prod/{a}")),
            agent_kind: agent.map(|_| kind),
            delegated: delegated.map(Arc::new),
            ..AuthCaller::default()
        }),
    }
}

type CallError = (String, i64);

fn rpc_error(e: &RpcError) -> CallError {
    (e.kind().unwrap_or_default().to_owned(), e.code)
}

async fn call(gw: &McpGateway, v: &View, server: &str) -> Result<String, CallError> {
    let t = gw
        .resolve_tool(v, &format!("{server}__whoami"))
        .await
        .map_err(|e| rpc_error(&e.error))?;
    gw.prepare_call(&t)
        .await
        .map_err(|e: ClientError| rpc_error(&e.to_rpc(server)))?;
    let r = gw
        .call_tool(&t, json!({"arguments": {}}), None)
        .await
        .map_err(|e: ClientError| rpc_error(&e.to_rpc(server)))?;
    Ok(r["content"][0]["text"].as_str().unwrap().to_owned())
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_mode_exchanges_t1_and_acts_as_agent() {
    let (entra_addr, entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(opt_in());

    let a = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::App,
        Some(app_token(AGENT_A)),
    );
    assert_eq!(
        call(&gw, &a, "app").await.unwrap(),
        format!("Bearer app-{AGENT_A}-2")
    );
    // Exakte Parameter beider Schritte.
    let forms = entra.forms.lock().unwrap().clone();
    assert_eq!(forms.len(), 2);
    let t1 = &forms[0];
    assert_eq!(t1["grant_type"], "client_credentials");
    assert_eq!(t1["client_id"], BP);
    assert_eq!(t1["scope"], "api://AzureADTokenExchange/.default");
    assert_eq!(t1["fmi_path"], AGENT_A);
    assert_eq!(t1["client_secret"], "bp-s3cret");
    let t2 = &forms[1];
    assert_eq!(t2["grant_type"], "client_credentials");
    assert_eq!(t2["client_id"], AGENT_A);
    assert_eq!(t2["client_assertion_type"], ASSERTION_TYPE);
    assert_eq!(t2["client_assertion"], format!("t1-{AGENT_A}-1"));
    assert_eq!(t2["scope"], "api://agent-mcp/.default");
    assert!(!t2.contains_key("client_secret") && !t2.contains_key("fmi_path"));
    assert!(!t2.contains_key("resource"), "Entra: nur scope (K15)");

    // Cache je Agent: kein neuer Abruf.
    call(&gw, &a, "app").await.unwrap();
    assert_eq!(entra.forms.lock().unwrap().len(), 2, "Cache je Agent");
    // Zweiter Agent: eigenes T1, eigenes Token, eigene Verbindung.
    let b = view(
        &snap,
        Some(AGENT_B),
        WorkloadTokenKind::App,
        Some(app_token(AGENT_B)),
    );
    assert_eq!(
        call(&gw, &b, "app").await.unwrap(),
        format!("Bearer app-{AGENT_B}-4")
    );
    assert_eq!(entra.forms.lock().unwrap()[2]["fmi_path"], AGENT_B);
    assert_eq!(
        mcp.initializes.load(Ordering::SeqCst),
        2,
        "Verbindung je Agent"
    );
    // Kein Token-Passthrough: Eingangstokens erreichen den Upstream nie.
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|h| !h.contains("ta-") && !h.contains("t1-"))
    );
    let mut out = String::new();
    gw.render_auth_prometheus(&mut out);
    assert!(
        out.contains("method=\"entra-agent-id\",outcome=\"ok\"}"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obo_mode_acts_for_user_through_agent() {
    let (entra_addr, entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(opt_in());

    let anna = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::Delegated,
        Some(user_token("anna", BP)),
    );
    assert_eq!(
        call(&gw, &anna, "obo").await.unwrap(),
        format!("Bearer obo-anna-{AGENT_A}-2")
    );
    let forms = entra.forms.lock().unwrap().clone();
    assert_eq!(forms[0]["fmi_path"], AGENT_A);
    assert_eq!(forms[0]["client_id"], BP);
    let f = &forms[1];
    assert_eq!(f["grant_type"], JWT_BEARER);
    assert_eq!(f["requested_token_use"], "on_behalf_of");
    assert_eq!(f["assertion"], "tc-anna-1");
    assert_eq!(f["client_id"], AGENT_A);
    assert_eq!(f["client_assertion"], format!("t1-{AGENT_A}-1"));
    assert_eq!(f["scope"], "api://agent-mcp/Mail.Read");
    // bob über denselben Agenten: eigene Verbindung.
    let bob = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::Delegated,
        Some(user_token("bob", BP)),
    );
    assert_eq!(
        call(&gw, &bob, "obo").await.unwrap(),
        format!("Bearer obo-bob-{AGENT_A}-4")
    );
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 2);
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|h| !h.contains("tc-") && !h.contains("t1-"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_id_errors_and_opt_in() {
    let (entra_addr, entra) = start_entra().await;
    let (mcp_addr, _mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(opt_in());

    // Nicht in der Positivliste: kein Token-Abruf.
    let s = view(&snap, Some(STRANGER), WorkloadTokenKind::App, None);
    let e = call(&gw, &s, "app").await.unwrap_err();
    assert_eq!(e.0, "agent_not_allowed");
    assert_eq!(e.1, aigw_mcp::jsonrpc::FORBIDDEN);
    // Anmeldung per API-Key (kein Agent-Token).
    let k = view(&snap, None, WorkloadTokenKind::App, None);
    assert_eq!(
        call(&gw, &k, "app").await.unwrap_err().0,
        "agent_token_required"
    );
    // App-Profil mit delegiertem Token: kein stiller Wechsel auf App-Rechte.
    let d = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::Delegated,
        Some(user_token("anna", BP)),
    );
    assert_eq!(
        call(&gw, &d, "app").await.unwrap_err().0,
        "agent_app_token_required"
    );
    // OBO-Profil ohne Nutzer-Token bzw. mit falscher Zielgruppe.
    let a = view(&snap, Some(AGENT_A), WorkloadTokenKind::App, None);
    assert_eq!(
        call(&gw, &a, "obo").await.unwrap_err().0,
        "obo_token_required"
    );
    let w = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::Delegated,
        Some(user_token("anna", "api://ai-gw")),
    );
    assert_eq!(
        call(&gw, &w, "obo").await.unwrap_err().0,
        "obo_audience_mismatch"
    );
    assert!(entra.forms.lock().unwrap().is_empty(), "kein Abruf bisher");
    // Scope außerhalb von token_targets (E47).
    assert_eq!(
        call(&gw, &a, "graph").await.unwrap_err().0,
        "token_target_not_allowed"
    );
    // Blueprint-Credential abgelehnt.
    let e = call(&gw, &a, "wrong").await.unwrap_err();
    assert_eq!(e.0, "upstream_auth_failed", "{e:?}");
    // Agent-OBO abgelehnt (invalid_grant).
    let mut bad = user_token("anna", BP);
    bad.token = SecretString::new("bad-assertion");
    let b = view(
        &snap,
        Some(AGENT_A),
        WorkloadTokenKind::Delegated,
        Some(bad),
    );
    assert_eq!(
        call(&gw, &b, "obo").await.unwrap_err().0,
        "obo_invalid_grant"
    );

    // Opt-in verweigert: Blueprint nicht in mcp.auth.agent_blueprints.
    let before = entra.forms.lock().unwrap().len();
    let closed = gateway(Vec::new());
    let e = call(&closed, &a, "app").await.unwrap_err();
    assert_eq!(e.0, "agent_blueprint_not_allowed");
    // Modus nicht freigegeben (nur obo erlaubt) bzw. Agent außerhalb der YAML-Obergrenze.
    let only_obo = gateway(vec![McpAgentBlueprint {
        client_id: BP.into(),
        modes: vec![McpAgentMode::Obo],
        agents: Vec::new(),
    }]);
    assert_eq!(
        call(&only_obo, &a, "app").await.unwrap_err().0,
        "agent_blueprint_not_allowed"
    );
    let only_b = gateway(vec![McpAgentBlueprint {
        client_id: BP.into(),
        modes: Vec::new(),
        agents: vec![AGENT_B.into()],
    }]);
    assert_eq!(
        call(&only_b, &a, "app").await.unwrap_err().0,
        "agent_blueprint_not_allowed"
    );
    assert_eq!(
        entra.forms.lock().unwrap().len(),
        before,
        "ohne Opt-in kein Abruf"
    );
}
