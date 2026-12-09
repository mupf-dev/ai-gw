// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-156 (Konzept 20 §6/§7.2/§10/§11, Stufe 3): `entra-obo` gegen einen Mock-Entra-Token-
//! Endpunkt und einen Mock-MCP-Server, der den Nutzer am Token erkennt.
//!
//! - OBO-Tausch mit exakten Parametern (`grant_type` JWT-Bearer, `assertion`,
//!   `requested_token_use=on_behalf_of`, `scope`, Client-Secret), Cache je Assertion, neuer
//!   Tausch für ein neues Eingangstoken und nach Ablauf – ohne neue Verbindung.
//! - Upstream-Verbindung je Nutzer (`tid`/`oid`), eingehende Tokens erreichen den Upstream nie.
//! - Fehler: kein Entra-Token / App-Token / anderer Aussteller → `obo_token_required`, falsche
//!   Zielgruppe → `obo_audience_mismatch` (ohne Token-Abruf), Claims-Challenge, `interaction_required`
//!   ohne Claims und `invalid_grant` mit `suberror: consent_required` → `consent_required`,
//!   `invalid_grant` → `obo_invalid_grant`; Scope nicht in `token_targets`; SSRF der Authority.
//! - Grenzen und Leerlauf-Abbau der nutzergebundenen Verbindungen.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::config::{AdminConfig, McpConfig, McpTokenTarget};
use aigw_core::resource::{
    CredentialData, McpServerSpec, Object, ObjectMeta, SecretString, new_id,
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
const GW: &str = "00001111-aaaa-2222-bbbb-3333cccc4444";

// ---------------------------------------------------------------------------------------------
// Mock-Entra (Token-Endpunkt mit OBO)
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Entra {
    issued: AtomicU64,
    expires_in: AtomicU64,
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

const CLAIMS: &str = r#"{"access_token":{"polids":{"essential":true,"values":["p1"]}}}"#;

/// Assertions sind im Test `tc-<nutzer>-<n>` bzw. mit Präfix für Fehlerfälle.
async fn entra_token(State(e): State<Arc<Entra>>, body: Bytes) -> Response {
    let f = form(&body);
    e.forms.lock().unwrap().push(f.clone());
    let bad = |v: Value| (StatusCode::BAD_REQUEST, axum::Json(v)).into_response();
    if f.get("grant_type").map(String::as_str)
        != Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
        || f.get("requested_token_use").map(String::as_str) != Some("on_behalf_of")
    {
        return bad(json!({"error": "unsupported_grant_type"}));
    }
    if f.get("client_id").map(String::as_str) != Some(GW)
        || f.get("client_secret").map(String::as_str) != Some("gw-s3cret")
    {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error": "invalid_client", "error_description": "AADSTS7000215"})),
        )
            .into_response();
    }
    let a = f.get("assertion").cloned().unwrap_or_default();
    if a.starts_with("claims-") {
        return bad(json!({"error": "interaction_required",
            "error_description": "AADSTS50079: MFA", "error_codes": [50079], "claims": CLAIMS}));
    }
    if a.starts_with("interact-") {
        return bad(json!({"error": "interaction_required", "error_description": "AADSTS50076"}));
    }
    if a.starts_with("consent-") {
        return bad(
            json!({"error": "invalid_grant", "suberror": "consent_required",
            "error_description": "AADSTS65001"}),
        );
    }
    if a.starts_with("bad-") {
        return bad(json!({"error": "invalid_grant", "error_description": "AADSTS500133"}));
    }
    let user = a
        .strip_prefix("tc-")
        .and_then(|r| r.split('-').next())
        .unwrap_or("?")
        .to_owned();
    let n = e.issued.fetch_add(1, Ordering::SeqCst) + 1;
    axum::Json(json!({"token_type": "Bearer", "scope": f["scope"],
        "expires_in": e.expires_in.load(Ordering::SeqCst),
        "access_token": format!("obo-{user}-{n}")}))
    .into_response()
}

async fn start_entra() -> (SocketAddr, Arc<Entra>) {
    let e = Arc::new(Entra::default());
    e.expires_in.store(3600, Ordering::SeqCst);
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
// Mock-MCP: erkennt den Nutzer am Token
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mcp {
    initializes: AtomicUsize,
    deletes: AtomicUsize,
    seen: Mutex<Vec<String>>,
    sessions: AtomicUsize,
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
    // Nutzer aus dem OBO-Token `obo-<nutzer>-<n>`.
    let user = auth
        .strip_prefix("Bearer obo-")
        .and_then(|r| r.split('-').next())
        .unwrap_or("?")
        .to_owned();
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => {
            m.initializes.fetch_add(1, Ordering::SeqCst);
            json!({"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                "serverInfo": {"name": "m365", "version": "1"}})
        }
        "tools/list" => json!({"tools": [{"name": "whoami", "inputSchema": {"type": "object"}}]}),
        "tools/call" => json!({"content": [{"type": "text", "text": format!("{user}|{auth}")}]}),
        _ => json!({}),
    };
    let mut res = axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    if msg["method"] == "initialize" {
        let n = m.sessions.fetch_add(1, Ordering::SeqCst);
        res.headers_mut()
            .insert("mcp-session-id", format!("s-{n}").parse().unwrap());
    }
    res
}

async fn start_mcp() -> (SocketAddr, Arc<Mcp>) {
    let m = Arc::new(Mcp::default());
    let del = Arc::clone(&m);
    let app = axum::Router::new()
        .route(
            "/mcp",
            axum::routing::post(mcp_post)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .delete(move || {
                    let d = Arc::clone(&del);
                    async move {
                        d.deletes.fetch_add(1, Ordering::SeqCst);
                        StatusCode::OK
                    }
                }),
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

fn server(snap: &mut Snapshot, name: &str, spec: Value) {
    let spec: McpServerSpec = serde_json::from_value(spec).unwrap();
    snap.mcp_servers.insert(
        name.into(),
        Arc::new(McpServerCtx {
            server: obj(name, spec),
            credential: None,
        }),
    );
}

fn obo_spec(mcp: SocketAddr, entra: &str, scope: &str) -> Value {
    json!({"url": format!("http://{mcp}/mcp"), "auth": {
        "method": "entra-obo", "issuer": "entra-prod",
        "entra": {"credential": "clientSecret", "tenantId": TID, "clientId": GW,
            "authority": entra, "secret": {"name": "gw-secret"}},
        "scopes": [scope, "api://m365-mcp/Files.Read"]}})
}

fn snapshot(mcp: SocketAddr, entra: SocketAddr) -> Arc<Snapshot> {
    let mut snap = Snapshot::default();
    snap.secret_data.insert(
        "gw-secret".into(),
        Arc::new(CredentialData(
            [("value".to_owned(), SecretString::new("gw-s3cret"))].into(),
        )),
    );
    let authority = format!("http://{entra}");
    server(
        &mut snap,
        "m365",
        obo_spec(mcp, &authority, "api://m365-mcp/Mail.Read"),
    );
    // Scope ohne Eintrag in token_targets (Graph an fremdem Host).
    server(
        &mut snap,
        "graph",
        obo_spec(mcp, &authority, "https://graph.microsoft.com/Mail.Read"),
    );
    // SSRF: Authority auf Cloud-Metadaten.
    server(
        &mut snap,
        "meta",
        obo_spec(mcp, "http://169.254.169.254", "api://m365-mcp/Mail.Read"),
    );
    Arc::new(snap)
}

fn targets() -> Vec<McpTokenTarget> {
    vec![McpTokenTarget {
        scope_prefix: "api://m365-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }]
}

fn gateway(cfg: impl FnOnce(&mut McpConfig)) -> McpGateway {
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
    c.auth.token_targets = targets();
    cfg(&mut c);
    McpGateway::new(&c, policy).unwrap()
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

fn token(user: &str, n: u32) -> DelegatedToken {
    DelegatedToken {
        issuer: "entra-prod".into(),
        kind: WorkloadTokenKind::Delegated,
        tenant: Some(TID.into()),
        user: Some(format!("oid-{user}")),
        audiences: vec![GW.into()],
        expires_at: now() + 3600,
        token: SecretString::new(format!("tc-{user}-{n}")),
    }
}

fn view(snap: &Arc<Snapshot>, delegated: Option<DelegatedToken>) -> View {
    View {
        snap: Arc::clone(snap),
        access: Access::all(snap),
        scope: ViewScope::Aggregate,
        caller: Some(AuthCaller {
            api_key: "copilot".into(),
            organization: Some("acme".into()),
            delegated: delegated.map(Arc::new),
            ..AuthCaller::default()
        }),
    }
}

type CallError = (String, i64, Option<Value>);

fn rpc_error(e: &RpcError) -> CallError {
    (
        e.kind().unwrap_or_default().to_owned(),
        e.code,
        e.data.clone(),
    )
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
async fn obo_exchange_cache_identity_and_expiry() {
    let (entra_addr, entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(|_| {});

    // anna: OBO-Tausch mit exakten Parametern, danach aus dem Cache.
    let anna = view(&snap, Some(token("anna", 1)));
    assert_eq!(
        call(&gw, &anna, "m365").await.unwrap(),
        "anna|Bearer obo-anna-1"
    );
    assert_eq!(
        call(&gw, &anna, "m365").await.unwrap(),
        "anna|Bearer obo-anna-1"
    );
    assert_eq!(entra.issued.load(Ordering::SeqCst), 1, "Cache je Assertion");
    let f = entra.forms.lock().unwrap()[0].clone();
    assert_eq!(
        f["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    assert_eq!(f["requested_token_use"], "on_behalf_of");
    assert_eq!(f["assertion"], "tc-anna-1");
    assert_eq!(f["client_id"], GW);
    assert_eq!(f["client_secret"], "gw-s3cret");
    assert_eq!(
        f["scope"],
        "api://m365-mcp/Mail.Read api://m365-mcp/Files.Read"
    );
    assert!(!f.contains_key("resource"), "Entra: nur scope (K15)");

    // bob: eigene Upstream-Verbindung und eigenes Token.
    let bob = view(&snap, Some(token("bob", 1)));
    assert_eq!(
        call(&gw, &bob, "m365").await.unwrap(),
        "bob|Bearer obo-bob-2"
    );
    assert_eq!(
        mcp.initializes.load(Ordering::SeqCst),
        2,
        "Session je Nutzer"
    );

    // Neues Eingangstoken von anna: neuer Tausch, dieselbe Verbindung.
    let anna2 = view(&snap, Some(token("anna", 2)));
    assert_eq!(
        call(&gw, &anna2, "m365").await.unwrap(),
        "anna|Bearer obo-anna-3"
    );
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 2);

    // Ablauf: Laufzeit 2 s → nach Ablauf neuer Tausch ohne neue Verbindung.
    entra.expires_in.store(2, Ordering::SeqCst);
    let anna3 = view(&snap, Some(token("anna", 3)));
    assert_eq!(
        call(&gw, &anna3, "m365").await.unwrap(),
        "anna|Bearer obo-anna-4"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        call(&gw, &anna3, "m365").await.unwrap(),
        "anna|Bearer obo-anna-5"
    );
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 2);

    // Eingehende Tokens erreichen den Upstream nie.
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.starts_with("Bearer obo-") && !a.contains("tc-"))
    );
    let m = gw.auth_metrics();
    assert!(m.token_requests("m365", "ok") >= 5);
    assert!(m.token_requests("m365", "cache_hit") >= 1);
    let mut out = String::new();
    gw.render_auth_prometheus(&mut out);
    assert!(
        out.contains("aigw_mcp_upstream_connections{server=\"m365\",kind=\"identity\"} 2"),
        "{out}"
    );
    assert!(out.contains("method=\"entra-obo\",outcome=\"ok\""), "{out}");
    assert!(
        !out.contains("tc-anna") && !out.contains("obo-anna"),
        "keine Tokens"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obo_requires_user_token_and_audience() {
    let (entra_addr, entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(|_| {});

    // Anmeldung per API-Key (kein Eingangstoken).
    let e = call(&gw, &view(&snap, None), "m365").await.unwrap_err();
    assert_eq!(e.0, "obo_token_required");
    assert_eq!(e.1, aigw_mcp::jsonrpc::FORBIDDEN);
    // App-Token (autonomer Agent) ist nicht tauschbar (§6.3 Zeile 6).
    let mut app = token("agent", 1);
    app.kind = WorkloadTokenKind::App;
    let e = call(&gw, &view(&snap, Some(app)), "m365")
        .await
        .unwrap_err();
    assert_eq!(e.0, "obo_token_required");
    // Anderer Aussteller.
    let mut other = token("anna", 1);
    other.issuer = "entra-test".into();
    let e = call(&gw, &view(&snap, Some(other)), "m365")
        .await
        .unwrap_err();
    assert_eq!(e.0, "obo_token_required");
    // Falsche Zielgruppe (Token für eine andere App).
    let mut aud = token("anna", 1);
    aud.audiences = vec!["api://andere-app".into()];
    let e = call(&gw, &view(&snap, Some(aud)), "m365")
        .await
        .unwrap_err();
    assert_eq!(e.0, "obo_audience_mismatch");
    // Agent im Auftrag eines Nutzers (agent-user) wird wie ein Nutzer behandelt.
    let mut au = token("carla", 1);
    au.kind = WorkloadTokenKind::AgentUser;
    assert_eq!(
        call(&gw, &view(&snap, Some(au)), "m365").await.unwrap(),
        "carla|Bearer obo-carla-1"
    );
    // Abgelaufenes Eingangstoken.
    let mut old = token("dora", 1);
    old.expires_at = now() - 10;
    let e = call(&gw, &view(&snap, Some(old)), "m365")
        .await
        .unwrap_err();
    assert_eq!(e.0, "obo_token_required");

    // E47: Scope nicht in token_targets → kein Tausch.
    let before = entra.forms.lock().unwrap().len();
    let e = call(&gw, &view(&snap, Some(token("anna", 1))), "graph")
        .await
        .unwrap_err();
    assert_eq!(e.0, "token_target_not_allowed");
    // SSRF: Authority auf Cloud-Metadaten wird nicht angefragt.
    let e = call(&gw, &view(&snap, Some(token("anna", 1))), "meta")
        .await
        .unwrap_err();
    assert_eq!(e.0, "auth_misconfigured", "{e:?}");
    assert_eq!(entra.forms.lock().unwrap().len(), before);
    assert_eq!(gw.auth_metrics().token_requests("graph", "blocked"), 1);
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.starts_with("Bearer obo-carla"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obo_errors_claims_consent_invalid_grant() {
    let (entra_addr, _entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(|_| {});
    let with = |a: &str| {
        let mut t = token("anna", 1);
        t.token = SecretString::new(a);
        view(&snap, Some(t))
    };

    // Claims-Challenge: -32001 mit Claims (Base64) und authorization_uri; kein App-only.
    let e = call(&gw, &with("claims-anna"), "m365").await.unwrap_err();
    assert_eq!(e.0, "claims_challenge");
    assert_eq!(e.1, aigw_mcp::jsonrpc::UNAUTHORIZED);
    let d = e.2.unwrap();
    assert_eq!(d["status"], 401);
    let claims = aigw_oauth::codec::base64_decode(d["claims"].as_str().unwrap()).unwrap();
    assert_eq!(String::from_utf8(claims).unwrap(), CLAIMS);
    assert_eq!(
        d["authorizationUri"],
        format!("http://{entra_addr}/{TID}/oauth2/v2.0/authorize")
    );
    // interaction_required ohne Claims und invalid_grant mit suberror → consent_required.
    for a in ["interact-anna", "consent-anna"] {
        let e = call(&gw, &with(a), "m365").await.unwrap_err();
        assert_eq!(e.0, "consent_required", "{a}");
        assert_eq!(e.1, aigw_mcp::jsonrpc::UPSTREAM_AUTH);
    }
    let e = call(&gw, &with("bad-anna"), "m365").await.unwrap_err();
    assert_eq!(e.0, "obo_invalid_grant");
    let m = gw.auth_metrics();
    assert_eq!(m.token_requests("m365", "interaction_required"), 2);
    assert_eq!(m.token_requests("m365", "invalid_grant"), 2);
    // Nach den Fehlern klappt ein gültiges Token desselben Nutzers.
    assert_eq!(
        call(&gw, &view(&snap, Some(token("anna", 9))), "m365")
            .await
            .unwrap(),
        "anna|Bearer obo-anna-1"
    );
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.starts_with("Bearer obo-"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_connections_limited_and_evicted_when_idle() {
    let (entra_addr, _entra) = start_entra().await;
    let (mcp_addr, mcp) = start_mcp().await;
    let snap = snapshot(mcp_addr, entra_addr);
    let gw = gateway(|c| {
        c.upstream.max_identity_connections = 10;
        c.upstream.max_identity_connections_per_server = 2;
        c.upstream.identity_idle_secs = 1;
    });
    for u in ["u1", "u2", "u3"] {
        call(&gw, &view(&snap, Some(token(u, 1))), "m365")
            .await
            .unwrap();
    }
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 3);
    // Grenze je Server 2: die am längsten ungenutzte Verbindung (u1) wurde abgebaut.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mcp.deletes.load(Ordering::SeqCst), 1);
    let mut out = String::new();
    gw.render_auth_prometheus(&mut out);
    assert!(
        out.contains("aigw_mcp_upstream_connections{server=\"m365\",kind=\"identity\"} 2"),
        "{out}"
    );
    // Leerlauf: nach identity_idle_secs abgebaut.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(gw.evict_idle_identities(), 2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mcp.deletes.load(Ordering::SeqCst), 3);
    // Neuaufbau bei Bedarf.
    call(&gw, &view(&snap, Some(token("u1", 2))), "m365")
        .await
        .unwrap();
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 4);
}
