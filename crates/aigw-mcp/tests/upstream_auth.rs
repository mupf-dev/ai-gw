// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-154 (Konzept 20 §5/§6/§10, Stufe 2): Upstream-Anmeldung gegen einen Mock-IdP und einen
//! Mock-MCP-Server, der die Header je Anfrage prüft.
//!
//! - `oauth2-client-credentials` (Token-Endpunkt fest): Header je Anfrage, Erneuerung vor Ablauf
//!   **ohne** neue Verbindung, `401` des Upstreams → genau ein Neuabruf und Wiederholung.
//! - Discovery (RFC 9728 → RFC 8414) mit `client_secret_post` laut Metadaten, `resource` = URL.
//! - Bindungen: Key-/Team-Bindung wählt das Profil, eigene Verbindung je Profil.
//! - `entra-managed-identity` über `IDENTITY_ENDPOINT` (App Service) mit `token_targets`;
//!   Scope außerhalb der Liste → Laufzeitfehler ohne Token-Abruf.
//! - SSRF: Token-Endpunkt auf Cloud-Metadaten bzw. nicht freigegebener Adresse wird abgelehnt;
//!   `invalid_client` → Fehler mit Grund, Metrik.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::config::{AdminConfig, McpConfig, McpTokenTarget};
use aigw_core::resource::{
    CredentialData, McpCredentialBindingSpec, McpServerSpec, Object, ObjectMeta, Scope, ScopeLevel,
    SecretString, new_id,
};
use aigw_core::snapshot::{McpServerCtx, Snapshot};
use aigw_core::upstream::UpstreamPolicy;
use aigw_mcp::session::Scope as ViewScope;
use aigw_mcp::{Access, AuthCaller, ClientError, McpGateway, RpcError, View};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Mock-IdP
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Idp {
    issued: AtomicU64,
    expires_in: AtomicU64,
    /// Formulare der Token-Anfragen (Schlüssel → Wert), plus `_basic` bei Basic-Auth.
    forms: Mutex<Vec<HashMap<String, String>>>,
    mi_calls: Mutex<Vec<HashMap<String, String>>>,
    addr: Mutex<Option<SocketAddr>>,
}

fn form(body: &[u8]) -> HashMap<String, String> {
    let dec = |s: &str| {
        let s = s.replace('+', " ");
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                let h =
                    u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap();
                out.push(h);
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

async fn idp_token(State(idp): State<Arc<Idp>>, headers: HeaderMap, body: Bytes) -> Response {
    let mut f = form(&body);
    let mut secret = f.get("client_secret").cloned();
    if let Some(b) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
    {
        let raw = String::from_utf8(aigw_oauth::codec::base64_decode(b).unwrap()).unwrap();
        let (id, s) = raw.split_once(':').unwrap();
        f.insert("_basic".into(), id.into());
        secret = Some(s.to_owned());
    }
    idp.forms.lock().unwrap().push(f.clone());
    // Entra-Pfad (`/{tenant}/oauth2/v2.0/token`) und generisch: Secret muss stimmen.
    if secret.as_deref() != Some("s3cret") {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(
                json!({"error": "invalid_client", "error_description": "AADSTS7000215: geheim"}),
            ),
        )
            .into_response();
    }
    let n = idp.issued.fetch_add(1, Ordering::SeqCst) + 1;
    let exp = idp.expires_in.load(Ordering::SeqCst);
    axum::Json(
        json!({"access_token": format!("cc-{n}"), "token_type": "Bearer", "expires_in": exp}),
    )
    .into_response()
}

async fn idp_msi(
    State(idp): State<Arc<Idp>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if headers
        .get("x-identity-header")
        .and_then(|v| v.to_str().ok())
        != Some("hdr")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    idp.mi_calls.lock().unwrap().push(q);
    let n = idp.issued.fetch_add(1, Ordering::SeqCst) + 1;
    axum::Json(
        json!({"access_token": format!("mi-{n}"), "expires_on": "9999999999", "resource": "x"}),
    )
    .into_response()
}

async fn idp_meta(State(idp): State<Arc<Idp>>) -> Response {
    let a = idp.addr.lock().unwrap().unwrap();
    axum::Json(json!({
        "issuer": format!("http://{a}"),
        "token_endpoint": format!("http://{a}/token"),
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }))
    .into_response()
}

async fn start_idp() -> (SocketAddr, Arc<Idp>) {
    let idp = Arc::new(Idp::default());
    idp.expires_in.store(3600, Ordering::SeqCst);
    let app = axum::Router::new()
        .route("/token", axum::routing::post(idp_token))
        .route(
            "/{tenant}/oauth2/v2.0/token",
            axum::routing::post(idp_token),
        )
        .route("/msi", axum::routing::get(idp_msi))
        .route(
            "/.well-known/oauth-authorization-server",
            axum::routing::get(idp_meta),
        )
        .with_state(Arc::clone(&idp));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    *idp.addr.lock().unwrap() = Some(addr);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, idp)
}

// ---------------------------------------------------------------------------------------------
// Mock-MCP-Server
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mcp {
    initializes: AtomicUsize,
    /// Abgelehnte Tokens (Upstream antwortet 401).
    revoked: Mutex<HashSet<String>>,
    /// Gesehene Werte der Header `authorization` bzw. `x-ci-token` je Anfrage.
    seen: Mutex<Vec<String>>,
    idp: Mutex<Option<SocketAddr>>,
}

fn cred(h: &HeaderMap) -> String {
    h.get("authorization")
        .or_else(|| h.get("x-ci-token"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned()
}

async fn mcp_post(State(m): State<Arc<Mcp>>, headers: HeaderMap, body: Bytes) -> Response {
    let c = cred(&headers);
    m.seen.lock().unwrap().push(c.clone());
    if m.revoked.lock().unwrap().contains(&c) {
        return (StatusCode::UNAUTHORIZED, "token abgelehnt").into_response();
    }
    let msg: Value = serde_json::from_slice(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => {
            m.initializes.fetch_add(1, Ordering::SeqCst);
            json!({"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1"}})
        }
        "tools/list" => json!({"tools": [{"name": "whoami", "inputSchema": {"type": "object"}}]}),
        "tools/call" => json!({"content": [{"type": "text", "text": c}]}),
        _ => json!({}),
    };
    let mut res = axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    res.headers_mut()
        .insert("mcp-session-id", "s-1".parse().unwrap());
    res
}

async fn mcp_prm(State(m): State<Arc<Mcp>>) -> Response {
    let idp = m.idp.lock().unwrap().unwrap();
    axum::Json(json!({"resource": "x", "authorization_servers": [format!("http://{idp}")]}))
        .into_response()
}

async fn start_mcp(idp: SocketAddr) -> (SocketAddr, Arc<Mcp>) {
    let m = Arc::new(Mcp::default());
    *m.idp.lock().unwrap() = Some(idp);
    let app = axum::Router::new()
        .route(
            "/mcp",
            axum::routing::post(mcp_post)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .delete(|| async { StatusCode::OK }),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            axum::routing::get(mcp_prm),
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

fn secret(snap: &mut Snapshot, name: &str, value: &str) {
    snap.secret_data.insert(
        name.into(),
        Arc::new(CredentialData(
            [("value".to_owned(), SecretString::new(value))].into(),
        )),
    );
}

fn gateway(targets: Vec<McpTokenTarget>) -> McpGateway {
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
    cfg.auth.token_targets = targets;
    McpGateway::new(&cfg, policy).unwrap()
}

fn view(snap: &Arc<Snapshot>, key: &str, team: Option<&str>) -> View {
    View {
        snap: Arc::clone(snap),
        access: Access::all(snap),
        scope: ViewScope::Aggregate,
        caller: Some(AuthCaller {
            api_key: key.into(),
            team: team.map(str::to_owned),
            organization: Some("acme".into()),
            ..AuthCaller::default()
        }),
    }
}

/// Fehler als (Grund aus `data.code`, JSON-RPC-Code, Meldung).
type CallError = (String, i64, String);

fn rpc_error(e: &RpcError) -> CallError {
    let reason = e
        .data
        .as_ref()
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (reason, e.code, e.message.clone())
}

async fn call(gw: &McpGateway, v: &View, server: &str) -> Result<String, CallError> {
    let t = gw
        .resolve_tool(v, &format!("{server}__whoami"))
        .await
        .map_err(|e| rpc_error(&e.error))?;
    let r = gw
        .call_tool(&t, json!({"arguments": {}}), None)
        .await
        .map_err(|e: ClientError| rpc_error(&e.to_rpc(server)))?;
    Ok(r["content"][0]["text"].as_str().unwrap().to_owned())
}

fn auth_reason(e: &CallError) -> &str {
    &e.0
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_credentials_header_per_request_refresh_and_401_retry() {
    let (idp_addr, idp) = start_idp().await;
    let (mcp_addr, mcp) = start_mcp(idp_addr).await;
    let mut snap = Snapshot::default();
    secret(&mut snap, "idp-secret", "s3cret");
    server(
        &mut snap,
        "cc",
        json!({"url": format!("http://{mcp_addr}/mcp"), "auth": {
            "method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "none", "tokenEndpoint": format!("http://{idp_addr}/token")},
            "client": {"clientId": "gateway", "secret": {"name": "idp-secret"}},
            "scopes": ["mcp:tools", "mcp:read"]}}),
    );
    let snap = Arc::new(snap);
    let gw = gateway(vec![]);
    let v = view(&snap, "k1", None);

    assert_eq!(call(&gw, &v, "cc").await.unwrap(), "Bearer cc-1");
    assert_eq!(call(&gw, &v, "cc").await.unwrap(), "Bearer cc-1");
    assert_eq!(idp.issued.load(Ordering::SeqCst), 1, "Token aus dem Cache");
    let f = idp.forms.lock().unwrap()[0].clone();
    assert_eq!(f["grant_type"], "client_credentials");
    assert_eq!(f["scope"], "mcp:tools mcp:read");
    assert_eq!(f["resource"], format!("http://{mcp_addr}/mcp"), "RFC 8707");
    assert_eq!(f["_basic"], "gateway", "client_secret_basic ohne Metadaten");

    // 401 des Upstreams: genau ein Neuabruf, Wiederholung, keine neue Verbindung.
    mcp.revoked.lock().unwrap().insert("Bearer cc-1".into());
    assert_eq!(call(&gw, &v, "cc").await.unwrap(), "Bearer cc-2");
    assert_eq!(idp.issued.load(Ordering::SeqCst), 2);
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 1);

    // Erneuerung vor Ablauf (Laufzeit 2 s → gültig 1 s), weiterhin dieselbe Verbindung.
    idp.expires_in.store(2, Ordering::SeqCst);
    mcp.revoked.lock().unwrap().insert("Bearer cc-2".into());
    assert_eq!(call(&gw, &v, "cc").await.unwrap(), "Bearer cc-3");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(call(&gw, &v, "cc").await.unwrap(), "Bearer cc-4");
    assert_eq!(
        mcp.initializes.load(Ordering::SeqCst),
        1,
        "Refresh ohne Verbindungsabbruch"
    );
    let m = gw.auth_metrics();
    assert!(m.token_requests("cc", "ok") >= 4);
    assert!(m.token_requests("cc", "cache_hit") >= 1);
    // Eingehende Tokens erreichen den Upstream nie: nur Profil-Tokens.
    assert!(
        mcp.seen
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.starts_with("Bearer cc-"))
    );
    let mut out = String::new();
    gw.render_auth_prometheus(&mut out);
    assert!(out.contains("aigw_mcp_auth_token_requests_total{server=\"cc\",method=\"oauth2-client-credentials\",outcome=\"ok\"}"), "{out}");
    assert!(
        out.contains("aigw_mcp_auth_refresh_total{server=\"cc\",outcome=\"retry\"}"),
        "{out}"
    );
    assert!(!out.contains("cc-1"), "keine Tokens in Metriken");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_post_auth_and_bindings_per_profile() {
    let (idp_addr, idp) = start_idp().await;
    let (mcp_addr, mcp) = start_mcp(idp_addr).await;
    let mut snap = Snapshot::default();
    secret(&mut snap, "idp-secret", "s3cret");
    secret(&mut snap, "default-tok", "standard");
    secret(&mut snap, "ci-tok", "ci-geheim");
    server(
        &mut snap,
        "multi",
        json!({"url": format!("http://{mcp_addr}/mcp"),
        "auth": {"method": "static", "secret": {"name": "default-tok"}},
        "authProfiles": {
            "ci": {"method": "static", "secret": {"name": "ci-tok"}, "header": "x-ci-token"},
            "svc": {"method": "oauth2-client-credentials",
                "authorizationServer": {"discovery": "mcp"},
                "client": {"clientId": "gateway", "secret": {"name": "idp-secret"}}}
        }}),
    );
    let binding = |name: &str, level: ScopeLevel, target: &str, profile: &str| {
        Arc::new(obj(
            name,
            McpCredentialBindingSpec {
                server: "multi".into(),
                subject: Scope {
                    level,
                    target: Some(target.into()),
                },
                profile: Some(profile.into()),
                auth: None,
            },
        ))
    };
    snap.mcp_credential_bindings = vec![
        binding("b-team", ScopeLevel::Team, "platform", "ci"),
        binding("b-key", ScopeLevel::ApiKey, "k-svc", "svc"),
        binding("b-org", ScopeLevel::Organization, "acme", "svc"),
    ];
    let snap = Arc::new(snap);
    let gw = gateway(vec![]);
    // Key-Bindung schlägt Team, Team schlägt Organisation (§6.2).
    assert_eq!(
        call(&gw, &view(&snap, "k-team", Some("platform")), "multi")
            .await
            .unwrap(),
        "ci-geheim"
    );
    assert_eq!(
        call(&gw, &view(&snap, "k-svc", Some("platform")), "multi")
            .await
            .unwrap(),
        "Bearer cc-1"
    );
    // Organisation → svc (gleiche Identität wie k-svc: geteilte Verbindung).
    assert_eq!(
        call(&gw, &view(&snap, "k-org", None), "multi")
            .await
            .unwrap(),
        "Bearer cc-1"
    );
    // Ohne Aufrufer: Standardprofil.
    let mut nobody = view(&snap, "x", None);
    nobody.caller = None;
    assert_eq!(
        call(&gw, &nobody, "multi").await.unwrap(),
        "Bearer standard"
    );
    // Je Profil eine Verbindung: ci, svc, default.
    assert_eq!(mcp.initializes.load(Ordering::SeqCst), 3);
    // Discovery: Metadaten verlangen client_secret_post.
    let f = idp.forms.lock().unwrap()[0].clone();
    assert!(!f.contains_key("_basic"));
    assert_eq!(f["client_id"], "gateway");
    assert_eq!(f["client_secret"], "s3cret");
    assert_eq!(f["resource"], format!("http://{mcp_addr}/mcp"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_identity_with_token_targets() {
    let (idp_addr, idp) = start_idp().await;
    let (mcp_addr, mcp) = start_mcp(idp_addr).await;
    let mut snap = Snapshot::default();
    server(
        &mut snap,
        "mi",
        json!({"url": format!("http://{mcp_addr}/mcp"),
            "auth": {"method": "entra-managed-identity", "scope": "api://mi-mcp/.default"}}),
    );
    server(
        &mut snap,
        "arm",
        json!({"url": format!("http://{mcp_addr}/mcp"),
            "auth": {"method": "entra-managed-identity", "scope": "https://management.azure.com/.default"}}),
    );
    let snap = Arc::new(snap);
    let gw = gateway(vec![McpTokenTarget {
        scope_prefix: "api://mi-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }]);
    gw.set_entra_env(aigw_oauth::entra::EntraEnv {
        identity_endpoint: Some(format!("http://{idp_addr}/msi")),
        identity_header: Some(SecretString::new("hdr")),
        ambient_identity: true,
        ..Default::default()
    });
    let v = view(&snap, "k1", None);
    assert_eq!(call(&gw, &v, "mi").await.unwrap(), "Bearer mi-1");
    let q = idp.mi_calls.lock().unwrap()[0].clone();
    assert_eq!(q["resource"], "api://mi-mcp");
    // E47: Scope außerhalb von token_targets → kein Token-Abruf.
    let e = call(&gw, &v, "arm").await.unwrap_err();
    assert_eq!(auth_reason(&e), "token_target_not_allowed");
    assert_eq!(idp.mi_calls.lock().unwrap().len(), 1);
    assert_eq!(gw.auth_metrics().token_requests("arm", "blocked"), 1);
    // Ohne ambient_identity: abgelehnt.
    let gw2 = gateway(vec![McpTokenTarget {
        scope_prefix: "api://mi-mcp/".into(),
        hosts: vec!["127.0.0.1".into()],
    }]);
    gw2.set_entra_env(aigw_oauth::entra::EntraEnv {
        identity_endpoint: Some(format!("http://{idp_addr}/msi")),
        identity_header: Some(SecretString::new("hdr")),
        ambient_identity: false,
        ..Default::default()
    });
    let e = call(&gw2, &v, "mi").await.unwrap_err();
    assert_eq!(auth_reason(&e), "ambient_identity_disabled");
    let _ = mcp;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_invalid_client_and_entra_client_secret() {
    let (idp_addr, idp) = start_idp().await;
    let (mcp_addr, mcp) = start_mcp(idp_addr).await;
    let mut snap = Snapshot::default();
    secret(&mut snap, "idp-secret", "s3cret");
    secret(&mut snap, "wrong", "falsch");
    let cc = |endpoint: String, secret: &str| {
        json!({"url": format!("http://{mcp_addr}/mcp"), "auth": {
            "method": "oauth2-client-credentials",
            "authorizationServer": {"discovery": "none", "tokenEndpoint": endpoint},
            "client": {"clientId": "gateway", "secret": {"name": secret}}}})
    };
    server(
        &mut snap,
        "meta",
        cc("http://169.254.169.254/token".into(), "idp-secret"),
    );
    server(
        &mut snap,
        "private",
        cc("https://10.1.2.3/token".into(), "idp-secret"),
    );
    server(
        &mut snap,
        "bad",
        cc(format!("http://{idp_addr}/token"), "wrong"),
    );
    server(
        &mut snap,
        "entra",
        json!({"url": format!("http://{mcp_addr}/mcp"), "auth": {
            "method": "oauth2-client-credentials",
            "entra": {"credential": "clientSecret", "tenantId": "contoso.onmicrosoft.com",
                "clientId": "app-1", "authority": format!("http://{idp_addr}"),
                "secret": {"name": "idp-secret"}},
            "scopes": ["api://mcp/.default"]}}),
    );
    // Profil fehlt (Bindung zeigt ins Leere) → abgelehnt, kein stiller Rückfall.
    server(
        &mut snap,
        "missing",
        json!({"url": format!("http://{mcp_addr}/mcp"), "auth": {"method": "static", "secret": {"name": "idp-secret"}}}),
    );
    snap.mcp_credential_bindings = vec![Arc::new(obj(
        "dangling",
        McpCredentialBindingSpec {
            server: "missing".into(),
            subject: Scope {
                level: ScopeLevel::ApiKey,
                target: Some("k1".into()),
            },
            profile: Some("nope".into()),
            auth: None,
        },
    ))];
    let snap = Arc::new(snap);
    let gw = gateway(vec![]);
    let v = view(&snap, "k1", None);
    for s in ["meta", "private"] {
        let e = call(&gw, &v, s).await.unwrap_err();
        assert_eq!(auth_reason(&e), "token_endpoint_blocked", "{s}: {e:?}");
    }
    let e = call(&gw, &v, "bad").await.unwrap_err();
    assert_eq!(auth_reason(&e), "upstream_auth_failed");
    assert!(!e.2.contains("AADSTS"), "keine Texte des IdP: {e:?}");
    assert_eq!(gw.auth_metrics().token_requests("bad", "invalid_client"), 1);
    // Entra (gemeinsamer Baustein): Token-URL {authority}/{tenant}/oauth2/v2.0/token.
    assert_eq!(call(&gw, &v, "entra").await.unwrap(), "Bearer cc-1");
    let f = idp.forms.lock().unwrap().last().cloned().unwrap();
    assert_eq!(f["scope"], "api://mcp/.default");
    assert_eq!(f["client_id"], "app-1");
    let e = call(&gw, &v, "missing").await.unwrap_err();
    assert_eq!(auth_reason(&e), "auth_misconfigured");
    // Das JSON-RPC-Ergebnis trägt den Grund (§11: -32005).
    assert_eq!(e.1, aigw_mcp::jsonrpc::UPSTREAM_ERROR);
    assert!(
        mcp.seen.lock().unwrap().iter().all(|c| c == "Bearer cc-1"),
        "nur das Entra-Token erreicht den Upstream"
    );
}
