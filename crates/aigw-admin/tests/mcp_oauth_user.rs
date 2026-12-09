// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-155 (Konzept 20 §5.3–§5.5, §7.1, §8.3, §11, §13, Stufe 4): Verfahren `oauth2-user` und
//! `user-token` Ende zu Ende gegen einen Mini-IdP (Admin-Login, Self-Service), einen
//! Mock-Authorization-Server (Discovery RFC 8414, Authorize mit PKCE und `iss`, Token mit
//! Refresh-Rotation, Widerruf RFC 7009, DCR RFC 7591) und einen Mock-MCP-Server (RFC 9728,
//! `401` mit `WWW-Authenticate`, `403 insufficient_scope`).
//!
//! - Verbinden im Browser: Session nötig, `state`-Cookie, PKCE S256, `resource`, `iss`;
//!   Phishing (anderer Nutzer schließt den Vorgang ab) und fehlendes Cookie werden abgelehnt.
//! - Datenebene: ohne Verbindung Tool-Fehler `authorization_required` mit `connectUrl`, danach
//!   Aufruf mit dem Nutzer-Token, `401` → Refresh (Rotation) und Wiederholung, Ablauf →
//!   Refresh, `invalid_grant` → `expired`, `403 insufficient_scope` → `needs-consent`.
//! - Refresh genau einmal über zwei Instanzen (DB-Lease).
//! - `user-token` per Self-Service (Admins können es nicht setzen), Trennen mit Widerruf,
//!   Admin-Liste und -Widerruf, Löschen des Nutzers löscht Tokens, Export ohne Tokens, DCR,
//!   Discovery-Vorschau.
//!
//! Läuft gegen SQLite (Datei) und – mit `AIGW_TEST_POSTGRES_URL` – gegen Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::type_complexity
)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_admin::AdminState;
use aigw_admin::mcp_connections::McpConnections;
use aigw_core::config::{AdminAuthConfig, AdminConfig, BootstrapMode, McpConfig, OidcConfig};
use aigw_core::resource::new_id;
use aigw_core::snapshot::SnapshotHandle;
use aigw_core::upstream::UpstreamPolicy;
use aigw_mcp::session::Scope as ViewScope;
use aigw_mcp::{
    Access, AuthCaller, McpGateway, RpcError, UserTokenProvider as _, UserTokenRequest, View,
};
use aigw_store::{Keyring, MasterKey, Store};
use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

const OIDC_CLIENT: &str = "aigw-test";
const OIDC_SECRET: &str = "test-secret";
const GH_CLIENT: &str = "gh-app";
const GH_SECRET: &str = "gh-s3cret";

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

// =============================================================================================
// Mini-IdP (Admin-Login per OIDC, RS256)
// =============================================================================================

fn rsa_components(der: &[u8]) -> (&[u8], &[u8]) {
    fn tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = b[0];
        let (len, hdr) = if b[1] < 0x80 {
            (usize::from(b[1]), 2)
        } else {
            let n = usize::from(b[1] & 0x7f);
            let len = b[2..2 + n]
                .iter()
                .fold(0usize, |a, x| (a << 8) | usize::from(*x));
            (len, 2 + n)
        };
        (tag, &b[hdr..hdr + len], &b[hdr + len..])
    }
    let (_, seq, _) = tlv(der);
    let (_, n, rest) = tlv(seq);
    let (_, e, _) = tlv(rest);
    (n.strip_prefix(&[0]).unwrap_or(n), e)
}

struct Idp {
    issuer: String,
    key: RsaKeyPair,
    next: Mutex<(String, Vec<String>)>,
    codes: Mutex<HashMap<String, (String, String, (String, Vec<String>))>>,
}

impl Idp {
    async fn start() -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let idp = Arc::new(Self {
            issuer: format!("http://{addr}"),
            key: RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
            next: Mutex::new((String::new(), Vec::new())),
            codes: Mutex::new(HashMap::new()),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(idp_discovery))
            .route("/jwks", get(idp_jwks))
            .route("/authorize", get(idp_authorize))
            .route("/token", post(idp_token))
            .with_state(Arc::clone(&idp));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        idp
    }

    fn id_token(&self, nonce: &str, sub: &str, groups: &[String]) -> String {
        let header = json!({"alg": "RS256", "kid": "k1", "typ": "JWT"});
        let t = now();
        let c = json!({"iss": self.issuer, "sub": sub, "aud": OIDC_CLIENT, "azp": OIDC_CLIENT,
            "iat": t, "exp": t + 300, "nonce": nonce, "groups": groups,
            "preferred_username": sub, "email": format!("{sub}@example.org"),
            "email_verified": true});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(c.to_string().as_bytes())
        );
        let mut sig = vec![0u8; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .unwrap();
        format!("{input}.{}", b64(&sig))
    }
}

async fn idp_discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let i = &idp.issuer;
    Json(
        json!({"issuer": i, "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"), "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"]}),
    )
}

async fn idp_jwks(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let (n, e) = rsa_components(idp.key.public_key().as_ref());
    Json(
        json!({"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
        "n": b64(n), "e": b64(e)}]}),
    )
}

async fn idp_authorize(
    State(idp): State<Arc<Idp>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let code = b64(&new_id().into_bytes());
    let user = idp.next.lock().unwrap().clone();
    idp.codes.lock().unwrap().insert(
        code.clone(),
        (q["nonce"].clone(), q["code_challenge"].clone(), user),
    );
    let mut url = url::Url::parse(&q["redirect_uri"]).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q["state"]);
    Redirect::to(url.as_str()).into_response()
}

async fn idp_token(State(idp): State<Arc<Idp>>, body: Bytes) -> Response {
    let f = form(&body);
    let Some((nonce, challenge, (sub, groups))) = idp.codes.lock().unwrap().remove(&f["code"])
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    };
    let v = b64(digest::digest(&digest::SHA256, f["code_verifier"].as_bytes()).as_ref());
    assert_eq!(v, challenge);
    Json(
        json!({"access_token": "x", "token_type": "Bearer", "expires_in": 300,
        "id_token": idp.id_token(&nonce, &sub, &groups)}),
    )
    .into_response()
}

// =============================================================================================
// Mock-Authorization-Server (MCP-Upstream) und Mock-MCP-Server
// =============================================================================================

#[derive(Default)]
struct As {
    issuer: Mutex<String>,
    /// Gültige Access-Tokens (teilt der Mock-MCP-Server).
    valid: Arc<Mutex<HashSet<String>>>,
    /// Ausgestellte Refresh-Tokens → Nutzer (rotierend: nach Gebrauch entfernt).
    refresh: Mutex<HashMap<String, String>>,
    codes: Mutex<HashMap<String, Value>>,
    authorize_queries: Mutex<Vec<HashMap<String, String>>>,
    token_forms: Mutex<Vec<HashMap<String, String>>>,
    revoked: Mutex<Vec<HashMap<String, String>>>,
    registrations: AtomicUsize,
    refreshes: AtomicUsize,
    issued: AtomicU64,
    expires_in: AtomicU64,
    refresh_delay_ms: AtomicU64,
    wrong_iss: AtomicBool,
    next_user: Mutex<String>,
}

impl As {
    fn issuer(&self) -> String {
        self.issuer.lock().unwrap().clone()
    }

    fn issue(&self, user: &str, scope: &str) -> Value {
        let n = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
        let at = format!("at-{user}-{n}");
        let rt = format!("rt-{user}-{n}");
        self.valid.lock().unwrap().insert(at.clone());
        self.refresh.lock().unwrap().insert(rt.clone(), user.into());
        json!({"access_token": at, "refresh_token": rt, "token_type": "Bearer",
            "expires_in": self.expires_in.load(Ordering::SeqCst), "scope": scope})
    }
}

fn client_ok(headers: &HeaderMap) -> bool {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    [(GH_CLIENT, GH_SECRET), ("dyn-1", "dyn-secret")]
        .iter()
        .any(|(c, s)| auth == format!("Basic {}", STANDARD.encode(format!("{c}:{s}"))))
}

async fn as_metadata(State(a): State<Arc<As>>) -> Json<Value> {
    let i = a.issuer();
    Json(
        json!({"issuer": i, "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"), "revocation_endpoint": format!("{i}/revoke"),
        "registration_endpoint": format!("{i}/register"),
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": ["repo", "offline_access"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"]}),
    )
}

async fn as_authorize(
    State(a): State<Arc<As>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    a.authorize_queries.lock().unwrap().push(q.clone());
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    let code = format!("code-{}", new_id().simple());
    a.codes.lock().unwrap().insert(
        code.clone(),
        json!({"challenge": q["code_challenge"], "redirect": q["redirect_uri"],
            "client": q["client_id"], "resource": q.get("resource"),
            "scope": q.get("scope"), "user": *a.next_user.lock().unwrap()}),
    );
    let mut url = url::Url::parse(&q["redirect_uri"]).unwrap();
    let iss = if a.wrong_iss.load(Ordering::SeqCst) {
        "http://evil.example".to_owned()
    } else {
        a.issuer()
    };
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q["state"])
        .append_pair("iss", &iss);
    Redirect::to(url.as_str()).into_response()
}

async fn as_token(State(a): State<Arc<As>>, headers: HeaderMap, body: Bytes) -> Response {
    let f = form(&body);
    a.token_forms.lock().unwrap().push(f.clone());
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    if !client_ok(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(g) = a.codes.lock().unwrap().remove(&f["code"]) else {
                return bad("invalid_grant");
            };
            let v = b64(digest::digest(&digest::SHA256, f["code_verifier"].as_bytes()).as_ref());
            if v != g["challenge"]
                || f.get("redirect_uri").map(String::as_str) != g["redirect"].as_str()
                || f.get("resource").map(String::as_str) != g["resource"].as_str()
            {
                return bad("invalid_grant");
            }
            Json(a.issue(g["user"].as_str().unwrap(), "repo")).into_response()
        }
        Some("refresh_token") => {
            let delay = a.refresh_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let Some(user) = a.refresh.lock().unwrap().remove(&f["refresh_token"]) else {
                return bad("invalid_grant");
            };
            assert!(f.contains_key("resource"), "RFC 8707 auch beim Refresh");
            a.refreshes.fetch_add(1, Ordering::SeqCst);
            Json(a.issue(&user, "repo")).into_response()
        }
        _ => bad("unsupported_grant_type"),
    }
}

async fn as_revoke(State(a): State<Arc<As>>, headers: HeaderMap, body: Bytes) -> Response {
    assert!(client_ok(&headers));
    let f = form(&body);
    a.refresh.lock().unwrap().remove(&f["token"]);
    a.revoked.lock().unwrap().push(f);
    StatusCode::OK.into_response()
}

async fn as_register(State(a): State<Arc<As>>, Json(v): Json<Value>) -> Response {
    a.registrations.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        v["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert!(
        v["redirect_uris"][0]
            .as_str()
            .unwrap()
            .ends_with("/admin/auth/mcp/callback")
    );
    (
        StatusCode::CREATED,
        Json(json!({"client_id": "dyn-1", "client_secret": "dyn-secret",
            "client_secret_expires_at": 0, "token_endpoint_auth_method": "client_secret_basic"})),
    )
        .into_response()
}

#[derive(Default)]
struct Mcp {
    base: Mutex<String>,
    issuer: Mutex<String>,
    valid: Arc<Mutex<HashSet<String>>>,
    /// Tool-Aufrufe enden mit `403 insufficient_scope`.
    scope_denied: AtomicBool,
    seen: Mutex<Vec<String>>,
}

async fn mcp_prm(State(m): State<Arc<Mcp>>) -> Json<Value> {
    Json(
        json!({"resource": format!("{}/mcp", m.base.lock().unwrap()),
        "authorization_servers": [*m.issuer.lock().unwrap()], "scopes_supported": ["repo"]}),
    )
}

async fn mcp_post(State(m): State<Arc<Mcp>>, headers: HeaderMap, body: Bytes) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let token = auth.strip_prefix("Bearer ").unwrap_or_default().to_owned();
    let challenge = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"repo\"",
        m.base.lock().unwrap()
    );
    if !(m.valid.lock().unwrap().contains(&token) || token.starts_with("pat-")) {
        let mut res = StatusCode::UNAUTHORIZED.into_response();
        res.headers_mut()
            .insert("www-authenticate", challenge.parse().unwrap());
        return res;
    }
    m.seen.lock().unwrap().push(auth.clone());
    let msg: Value = serde_json::from_slice(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => json!({"protocolVersion": msg["params"]["protocolVersion"],
            "capabilities": {"tools": {}}, "serverInfo": {"name": "gh", "version": "1"}}),
        "tools/list" => json!({"tools": [{"name": "whoami", "inputSchema": {"type": "object"}}]}),
        "tools/call" => {
            if m.scope_denied.load(Ordering::SeqCst) {
                let mut res = StatusCode::FORBIDDEN.into_response();
                res.headers_mut().insert(
                    "www-authenticate",
                    "Bearer error=\"insufficient_scope\", scope=\"repo admin:org\""
                        .parse()
                        .unwrap(),
                );
                return res;
            }
            json!({"content": [{"type": "text", "text": auth}]})
        }
        _ => json!({}),
    };
    let mut res = Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    if msg["method"] == "initialize" {
        res.headers_mut().insert(
            "mcp-session-id",
            format!("s-{}", new_id().simple()).parse().unwrap(),
        );
    }
    res
}

async fn start_upstreams() -> (Arc<As>, Arc<Mcp>) {
    let a = Arc::new(As::default());
    a.expires_in.store(3600, Ordering::SeqCst);
    *a.next_user.lock().unwrap() = "anna".into();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    *a.issuer.lock().unwrap() = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/authorize", get(as_authorize))
        .route("/token", post(as_token))
        .route("/revoke", post(as_revoke))
        .route("/register", post(as_register))
        .with_state(Arc::clone(&a));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let m = Arc::new(Mcp {
        valid: Arc::clone(&a.valid),
        ..Mcp::default()
    });
    *m.issuer.lock().unwrap() = a.issuer();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    *m.base.lock().unwrap() = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/mcp",
            post(mcp_post)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .delete(|| async { StatusCode::OK }),
        )
        .route("/.well-known/oauth-protected-resource/mcp", get(mcp_prm))
        .with_state(Arc::clone(&m));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (a, m)
}

// =============================================================================================
// HTTP-Hilfen
// =============================================================================================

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

    fn location(&self) -> String {
        self.headers
            .get("location")
            .unwrap_or_else(|| panic!("Location fehlt (Status {})", self.status))
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn cookie(&self, name: &str) -> Option<(String, String)> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .find(|v| v.starts_with(&format!("{name}=")))
            .map(|full| {
                let value = full.split(';').next().unwrap().split_once('=').unwrap().1;
                (value.to_owned(), full.clone())
            })
    }

    #[track_caller]
    fn expect(self, status: StatusCode) -> Self {
        assert_eq!(
            self.status,
            status,
            "Antwort: {}",
            String::from_utf8_lossy(&self.body)
        );
        self
    }
}

async fn send(method: Method, url: &str, headers: &[(&str, &str)], body: Option<Value>) -> Resp {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder().method(method.clone()).uri(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if matches!(method, Method::PUT | Method::DELETE)
        && !headers.iter().any(|(k, _)| *k == "if-match")
    {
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
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body,
    }
}

// =============================================================================================
// Gateway (Steuer- und Datenebene)
// =============================================================================================

#[derive(Clone)]
struct Session {
    cookie: String,
    csrf: String,
}

struct Gw {
    addr: SocketAddr,
    bootstrap: String,
    store: Store,
    keyring: Arc<Keyring>,
    snapshot: SnapshotHandle,
    svc: Arc<McpConnections>,
    gateway: McpGateway,
    db_url: String,
}

fn policy() -> UpstreamPolicy {
    UpstreamPolicy::from_config(&AdminConfig {
        allow_insecure_upstreams: vec!["127.0.0.1".into()],
        allow_private_upstreams: vec!["127.0.0.1".into()],
        ..AdminConfig::default()
    })
    .unwrap()
}

fn mcp_config(base: &str) -> McpConfig {
    let mut c = McpConfig {
        call_timeout_secs: 10,
        ..McpConfig::default()
    };
    c.auth.public_base_url = Some(base.into());
    // Kurzer Vorlauf, damit der Test Abläufe in Sekunden prüfen kann.
    c.auth.refresh_skew_secs = 2;
    c.auth.allow_dynamic_registration = true;
    c
}

impl Gw {
    async fn start(store: Store, db_url: &str, idp: &Idp) -> Self {
        store.migrate().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let cfg = AdminAuthConfig {
            bootstrap: BootstrapMode::On,
            oidc: OidcConfig {
                issuer: Some(idp.issuer.clone()),
                client_id: OIDC_CLIENT.into(),
                redirect_url: Some(format!("{base}/admin/auth/callback")),
                provision_users: false,
                self_service: true,
                group_roles: vec![aigw_core::config::GroupRoleMapping {
                    group: "aigw-admins".into(),
                    role: aigw_core::resource::Role::Admin,
                    organization: None,
                    team: None,
                }],
                ..OidcConfig::default()
            },
            ..AdminAuthConfig::default()
        };
        let (master, _) = MasterKey::generate().unwrap();
        let keyring = Arc::new(Keyring::new(master));
        let snapshot =
            SnapshotHandle::new(aigw_store::load_snapshot(&store, &keyring).await.unwrap());
        let mcfg = mcp_config(&base);
        let svc = Arc::new(
            McpConnections::new(
                store.clone(),
                Some(Arc::clone(&keyring)),
                snapshot.clone(),
                Arc::new(policy()),
                &mcfg.auth,
                Some(base.clone()),
            )
            .unwrap(),
        );
        svc.spawn();
        let (token, secret) = aigw_admin::BootstrapToken::generate().unwrap();
        let state =
            AdminState::from_config(store.clone(), &cfg, Some(token), Some(OIDC_SECRET.into()))
                .unwrap()
                .with_keyring(Arc::clone(&keyring))
                .with_upstream_policy(policy())
                .with_mcp_dynamic_registration(true)
                .with_mcp_connections(Arc::clone(&svc));
        let app = aigw_admin::router_with(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = McpGateway::new(&mcfg, policy()).unwrap();
        gateway.set_user_tokens(Arc::clone(&svc) as Arc<dyn aigw_mcp::UserTokenProvider>);
        gateway.set_public_base_url(Some(base));
        Self {
            addr,
            bootstrap: secret,
            store,
            keyring,
            snapshot,
            svc,
            gateway,
            db_url: db_url.to_owned(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn reload(&self) {
        self.snapshot.store(
            aigw_store::load_snapshot(&self.store, &self.keyring)
                .await
                .unwrap(),
        );
    }

    async fn boot(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        let auth = format!("Bearer {}", self.bootstrap);
        send(
            method,
            &self.url(&format!("/admin/api/v1{path}")),
            &[("authorization", &auth)],
            body,
        )
        .await
    }

    async fn sess(&self, s: &Session, method: Method, path: &str, body: Option<Value>) -> Resp {
        let cookie = format!("__Host-aigw-session={}", s.cookie);
        send(
            method,
            &self.url(&format!("/admin/api/v1{path}")),
            &[("cookie", &cookie), ("x-csrf-token", &s.csrf)],
            body,
        )
        .await
    }

    async fn login(&self, idp: &Idp, sub: &str, groups: &[&str]) -> Session {
        *idp.next.lock().unwrap() = (sub.into(), groups.iter().map(|g| (*g).to_owned()).collect());
        let r = send(
            Method::GET,
            &self.url("/admin/auth/login?returnTo=/admin/connections"),
            &[],
            None,
        )
        .await
        .expect(StatusCode::SEE_OTHER);
        let (login, _) = r.cookie("__Host-aigw-login").unwrap();
        let back = send(Method::GET, &r.location(), &[], None).await.location();
        let cb = send(
            Method::GET,
            &back,
            &[("cookie", &format!("__Host-aigw-login={login}"))],
            None,
        )
        .await
        .expect(StatusCode::SEE_OTHER);
        assert_eq!(cb.location(), "/admin/connections", "Login abgelehnt");
        let (sid, _) = cb.cookie("__Host-aigw-session").unwrap();
        let mut s = Session {
            cookie: sid,
            csrf: String::new(),
        };
        let info = self
            .sess(&s, Method::GET, "/session", None)
            .await
            .expect(StatusCode::OK)
            .json();
        s.csrf = info["csrfToken"].as_str().unwrap().to_owned();
        s
    }

    /// Verbinden im Browser: Einstieg mit Session, Authorization Server, Callback. Liefert den
    /// Ort nach dem Callback.
    async fn connect(&self, s: &Session, server: &str, profile: &str) -> String {
        let (loc, cookie) = self.start_connect(s, server, profile).await;
        let back = send(Method::GET, &loc, &[], None).await.location();
        self.callback(s, &back, &cookie).await
    }

    async fn start_connect(&self, s: &Session, server: &str, profile: &str) -> (String, String) {
        let r = send(
            Method::GET,
            &self.url(&format!("/admin/connect/{server}?profile={profile}")),
            &[("cookie", &format!("__Host-aigw-session={}", s.cookie))],
            None,
        )
        .await
        .expect(StatusCode::SEE_OTHER);
        let (state, full) = r
            .cookie("__Host-aigw-mcp-connect")
            .unwrap_or_else(|| panic!("kein Verbinden-Cookie, Location {}", r.location()));
        for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/;"] {
            assert!(full.contains(part), "{full}");
        }
        (r.location(), state)
    }

    async fn callback(&self, s: &Session, back: &str, state_cookie: &str) -> String {
        assert!(
            back.starts_with(&self.url("/admin/auth/mcp/callback?")),
            "{back}"
        );
        let cookie = format!(
            "__Host-aigw-session={}; __Host-aigw-mcp-connect={state_cookie}",
            s.cookie
        );
        let cb = send(Method::GET, back, &[("cookie", &cookie)], None)
            .await
            .expect(StatusCode::SEE_OTHER);
        assert!(
            cb.cookie("__Host-aigw-mcp-connect")
                .unwrap()
                .1
                .contains("Max-Age=0")
        );
        cb.location()
    }

    async fn count(&self, sql: &str) -> i64 {
        if self.db_url.starts_with("sqlite:") {
            let p = sqlx::SqlitePool::connect(&self.db_url).await.unwrap();
            sqlx::query_scalar(AssertSqlSafe(sql.to_owned()))
                .fetch_one(&p)
                .await
                .unwrap()
        } else {
            let p = sqlx::PgPool::connect(&self.db_url).await.unwrap();
            sqlx::query_scalar(AssertSqlSafe(sql.to_owned()))
                .fetch_one(&p)
                .await
                .unwrap()
        }
    }

    fn view(&self, key: &str, user: Option<&str>) -> View {
        let snap = self.snapshot.load();
        View {
            access: Access::all(&snap),
            snap,
            scope: ViewScope::Aggregate,
            caller: Some(AuthCaller {
                api_key: key.into(),
                organization: Some("acme".into()),
                user: user.map(str::to_owned),
                ..AuthCaller::default()
            }),
        }
    }
}

type CallError = (String, Option<Value>);

fn rpc_error(e: &RpcError) -> CallError {
    (e.kind().unwrap_or_default().to_owned(), e.data.clone())
}

async fn call(gw: &Gw, v: &View, server: &str) -> Result<String, CallError> {
    let t = gw
        .gateway
        .resolve_tool(v, &format!("{server}__whoami"))
        .await
        .map_err(|e| rpc_error(&e.error))?;
    gw.gateway
        .prepare_call(&t)
        .await
        .map_err(|e| rpc_error(&e.to_rpc(server)))?;
    let r = gw
        .gateway
        .call_tool(&t, json!({"arguments": {}}), None)
        .await
        .map_err(|e| rpc_error(&e.to_rpc(server)))?;
    Ok(r["content"][0]["text"].as_str().unwrap().to_owned())
}

fn query_of(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

// =============================================================================================
// Szenario
// =============================================================================================

async fn scenario(store: Store, db_url: &str) {
    let idp = Idp::start().await;
    let (asrv, mcp) = start_upstreams().await;
    let gw = Gw::start(store, db_url, &idp).await;
    let mcp_url = format!("{}/mcp", mcp.base.lock().unwrap());

    // Bestand: Organisation, Nutzer (bekannt, ohne Rolle), Key von anna, Server mit
    // oauth2-user (Discovery mcp) und user-token, Freigabe.
    gw.boot(
        Method::POST,
        "/organizations",
        Some(json!({"metadata": {"name": "acme"}, "spec": {}})),
    )
    .await
    .expect(StatusCode::CREATED);
    for u in ["anna", "bob"] {
        gw.boot(
            Method::POST,
            "/users",
            Some(
                json!({"metadata": {"name": u}, "spec": {"oidcIssuer": idp.issuer,
                "oidcSubject": format!("sub-{u}")}}),
            ),
        )
        .await
        .expect(StatusCode::CREATED);
    }
    gw.boot(
        Method::POST,
        "/api-keys",
        Some(json!({"metadata": {"name": "k-anna"}, "spec": {"organization": "acme", "user": "anna"}})),
    )
    .await
    .expect(StatusCode::CREATED);
    gw.boot(
        Method::POST,
        "/secrets",
        Some(json!({"metadata": {"name": "gh-app"}, "spec": {"data": {"clientSecret": {"value": GH_SECRET}}}})),
    )
    .await
    .expect(StatusCode::CREATED);
    let server = json!({"metadata": {"name": "github"}, "spec": {"url": mcp_url, "auth": {
        "method": "oauth2-user",
        "client": {"clientId": GH_CLIENT, "secret": {"name": "gh-app", "field": "clientSecret"}},
        "scopes": ["repo"]},
        "authProfiles": {"pat": {"method": "user-token", "help": "PAT anlegen", "expiresDays": 30}}}});
    gw.boot(Method::POST, "/mcp-servers", Some(server))
        .await
        .expect(StatusCode::CREATED);
    gw.boot(
        Method::POST,
        "/mcp-grants",
        Some(
            json!({"metadata": {"name": "acme-github"}, "spec": {"server": "github",
            "subject": {"level": "organization", "target": "acme"}}}),
        ),
    )
    .await
    .expect(StatusCode::CREATED);
    // DCR nur per Opt-in: hier freigegeben (mcp.auth.allow_dynamic_registration).
    gw.boot(
        Method::POST,
        "/mcp-servers",
        Some(
            json!({"metadata": {"name": "dyn"}, "spec": {"url": mcp_url, "auth": {
            "method": "oauth2-user", "client": {"registration": "dcr"}}}}),
        ),
    )
    .await
    .expect(StatusCode::CREATED);
    gw.reload().await;
    let anna_view = gw.view("k-anna", Some("anna"));

    // Discovery-Vorschau (RFC 9728 über die Challenge, RFC 8414).
    let d = gw
        .boot(
            Method::POST,
            "/mcp-servers/github/auth:discover",
            Some(json!({})),
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(d["issuer"], asrv.issuer());
    assert_eq!(d["pkceS256"], true);
    assert_eq!(d["scopes"], json!(["repo"]));
    assert_eq!(d["suggestedAuthorizationServer"]["discovery"], "none");

    // Ohne Nutzer: user_required (403); ohne Verbindung: authorization_required mit Link.
    let e = call(&gw, &gw.view("k-anon", None), "github")
        .await
        .unwrap_err();
    assert_eq!(e.0, "user_required");
    let e = call(&gw, &anna_view, "github").await.unwrap_err();
    assert_eq!(e.0, "authorization_required", "{e:?}");
    let connect_url = gw.url("/admin/connect/github?profile=default");
    assert_eq!(e.1.as_ref().unwrap()["connectUrl"], connect_url);
    let list = gw.gateway.list_tools(&anna_view).await.unwrap();
    let unavailable = list["_meta"]["aigw"]["unavailable"].as_array().unwrap();
    assert!(unavailable.iter().any(|u| u["server"] == "github"
        && u["code"] == "authorization_required"
        && u["connectUrl"] == connect_url));

    // Verbinden-Link ohne Session → Login und zurück.
    let r = send(Method::GET, &connect_url, &[], None)
        .await
        .expect(StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/admin/auth/login?returnTo=%2Fadmin%2Fconnect%2Fgithub%3Fprofile%3Ddefault"
    );

    // Self-Service-Login (bekannter Nutzer ohne Rolle): nur eigene Verbindungen.
    let anna = gw.login(&idp, "sub-anna", &[]).await;
    gw.sess(
        &anna,
        Method::POST,
        "/organizations",
        Some(json!({"metadata": {"name": "x"}, "spec": {}})),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(me["user"], "anna");
    let item = |me: &Value, profile: &str| {
        me["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["server"] == "github" && i["profile"] == profile)
            .cloned()
            .unwrap_or_else(|| panic!("{profile} fehlt: {me}"))
    };
    assert_eq!(item(&me, "default")["status"], "not-connected");
    assert_eq!(item(&me, "default")["connectUrl"], connect_url);
    assert_eq!(item(&me, "pat")["help"], "PAT anlegen");
    // Bootstrap-Token ist kein Nutzer: keine eigenen Verbindungen.
    gw.boot(Method::GET, "/me/mcp-connections", None)
        .await
        .expect(StatusCode::FORBIDDEN);

    // Phishing/Account-Mix-up: bob schließt den Vorgang von anna ab → abgelehnt.
    let bob = gw.login(&idp, "sub-bob", &[]).await;
    let (loc, state) = gw.start_connect(&anna, "github", "default").await;
    let back = send(Method::GET, &loc, &[], None).await.location();
    let to = gw.callback(&bob, &back, &state).await;
    assert!(to.contains("connect_error=user_mismatch"), "{to}");
    // Fehlendes bzw. falsches Cookie → state.
    let (loc, _) = gw.start_connect(&anna, "github", "default").await;
    let back = send(Method::GET, &loc, &[], None).await.location();
    let to = gw.callback(&anna, &back, "falsch").await;
    assert!(to.contains("connect_error=state"), "{to}");
    // Falsches iss (RFC 9207) → abgelehnt.
    asrv.wrong_iss.store(true, Ordering::SeqCst);
    let to = gw.connect(&anna, "github", "default").await;
    assert!(to.contains("connect_error=iss_mismatch"), "{to}");
    asrv.wrong_iss.store(false, Ordering::SeqCst);

    // Verbinden: PKCE S256, resource, Scopes (+ offline_access, weil angeboten), Callback.
    let to = gw.connect(&anna, "github", "default").await;
    assert_eq!(to, "/admin/connections?connected=default&server=github");
    let q = asrv
        .authorize_queries
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(q["client_id"], GH_CLIENT);
    assert_eq!(q["resource"], mcp_url);
    assert_eq!(q["scope"], "repo offline_access");
    assert_eq!(q["redirect_uri"], gw.url("/admin/auth/mcp/callback"));
    assert_eq!(q["code_challenge"].len(), 43);
    assert!(!q.contains_key("user") && !q.values().any(|v| v.contains("anna")));
    let f = asrv.token_forms.lock().unwrap().last().cloned().unwrap();
    assert_eq!(f["grant_type"], "authorization_code");
    assert_eq!(f["resource"], mcp_url);
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .json();
    assert_eq!(item(&me, "default")["status"], "connected");
    assert_eq!(item(&me, "default")["issuer"], asrv.issuer());
    assert!(!me.to_string().contains("at-anna") && !me.to_string().contains("rt-anna"));

    // Aufruf mit dem Token von anna (eingehende Tokens erreichen den Upstream nie).
    let first = call(&gw, &anna_view, "github").await.unwrap();
    assert!(first.starts_with("Bearer at-anna-"), "{first}");
    assert_eq!(
        call(&gw, &anna_view, "github").await.unwrap(),
        first,
        "Cache"
    );

    // 401 des Upstreams (Token widerrufen) → Refresh (Rotation) und Wiederholung.
    let old = first.trim_start_matches("Bearer ").to_owned();
    asrv.valid.lock().unwrap().remove(&old);
    let second = call(&gw, &anna_view, "github").await.unwrap();
    assert_ne!(second, first);
    assert_eq!(asrv.refreshes.load(Ordering::SeqCst), 1);

    // Ablauf: Token gilt 3 s (Vorlauf 2 s) – nach gut einer Sekunde wird es vor dem Abruf
    // erneuert, ohne 401 und ohne neue Verbindung.
    asrv.expires_in.store(3, Ordering::SeqCst);
    asrv.valid
        .lock()
        .unwrap()
        .remove(second.trim_start_matches("Bearer "));
    let third = call(&gw, &anna_view, "github").await.unwrap();
    assert_eq!(asrv.refreshes.load(Ordering::SeqCst), 2);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let fourth = call(&gw, &anna_view, "github").await.unwrap();
    assert_ne!(third, fourth, "abgelaufenes Token wird erneuert");
    assert_eq!(asrv.refreshes.load(Ordering::SeqCst), 3);
    asrv.expires_in.store(3600, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Refresh genau einmal über zwei Instanzen (DB-Lease).
    let snap = gw.snapshot.load();
    let ctx = snap.mcp_servers.get("github").unwrap();
    let req = UserTokenRequest {
        server: "github".into(),
        server_url: mcp_url.clone(),
        profile: "default".into(),
        user: "anna".into(),
        auth: Arc::new(ctx.server.spec.auth.clone().unwrap()),
        secrets: Arc::new(
            [(
                ("gh-app".to_owned(), "clientSecret".to_owned()),
                aigw_core::resource::SecretString::new(GH_SECRET),
            )]
            .into(),
        ),
    };
    let second_instance = Arc::new(
        McpConnections::new(
            gw.store.clone(),
            Some(Arc::clone(&gw.keyring)),
            gw.snapshot.clone(),
            Arc::new(policy()),
            &mcp_config(&gw.url("")).auth,
            Some(gw.url("")),
        )
        .unwrap(),
    );
    // Token aus der vorigen Runde (Laufzeit 3 s) ist fällig – beide Instanzen gleichzeitig.
    asrv.refresh_delay_ms.store(400, Ordering::SeqCst);
    let before = asrv.refreshes.load(Ordering::SeqCst);
    let (a, b) = tokio::join!(
        gw.svc.access_token(&req),
        second_instance.access_token(&req)
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(
        asrv.refreshes.load(Ordering::SeqCst),
        before + 1,
        "genau ein Refresh"
    );
    assert_eq!(a.token.expose(), b.token.expose());
    asrv.refresh_delay_ms.store(0, Ordering::SeqCst);

    // 403 insufficient_scope → needs-consent, Fehler mit Link.
    mcp.scope_denied.store(true, Ordering::SeqCst);
    let e = call(&gw, &anna_view, "github").await.unwrap_err();
    assert_eq!(e.0, "consent_required", "{e:?}");
    assert_eq!(e.1.as_ref().unwrap()["connectUrl"], connect_url);
    mcp.scope_denied.store(false, Ordering::SeqCst);
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .json();
    assert_eq!(item(&me, "default")["status"], "needs-consent");

    // Neu verbinden, dann Refresh-Token widerrufen → invalid_grant → expired.
    let to = gw.connect(&anna, "github", "default").await;
    assert!(to.contains("connected="), "{to}");
    let ok = call(&gw, &anna_view, "github").await.unwrap();
    asrv.refresh.lock().unwrap().clear();
    asrv.valid
        .lock()
        .unwrap()
        .remove(ok.trim_start_matches("Bearer "));
    let e = call(&gw, &anna_view, "github").await.unwrap_err();
    assert_eq!(e.0, "connection_expired", "{e:?}");
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .json();
    assert_eq!(item(&me, "default")["status"], "expired");
    let audit = gw
        .boot(Method::GET, "/audit-log?kind=mcp-connection", None)
        .await
        .expect(StatusCode::OK);
    let text = String::from_utf8_lossy(&audit.body).into_owned();
    for action in ["\"connect\"", "\"expired\"", "\"needs-consent\""] {
        assert!(text.contains(action), "{action} fehlt: {text}");
    }
    assert!(
        !text.contains("at-anna") && !text.contains("rt-anna"),
        "Audit ohne Tokens"
    );

    // Wieder verbinden, dann trennen: Widerruf (RFC 7009) mit dem Refresh-Token, Zeile weg.
    gw.connect(&anna, "github", "default").await;
    call(&gw, &anna_view, "github").await.unwrap();
    gw.sess(
        &anna,
        Method::DELETE,
        "/me/mcp-connections/github?profile=default",
        None,
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    let rv = asrv.revoked.lock().unwrap().last().cloned().unwrap();
    assert_eq!(rv["token_type_hint"], "refresh_token");
    assert!(rv["token"].starts_with("rt-anna-"));
    let e = call(&gw, &anna_view, "github").await.unwrap_err();
    assert_eq!(e.0, "authorization_required");

    // user-token: nur der Nutzer selbst (Admins nie), dann per Bindung genutzt.
    gw.boot(
        Method::PUT,
        "/me/mcp-connections/github/token?profile=pat",
        Some(json!({"token": "pat-x"})),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    gw.sess(
        &anna,
        Method::PUT,
        "/me/mcp-connections/github/token?profile=pat",
        Some(json!({"token": ""})),
    )
    .await
    .expect(StatusCode::UNPROCESSABLE_ENTITY);
    gw.sess(
        &anna,
        Method::PUT,
        "/me/mcp-connections/github/token?profile=pat",
        Some(json!({"token": "pat-anna"})),
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    gw.boot(
        Method::POST,
        "/mcp-credential-bindings",
        Some(
            json!({"metadata": {"name": "anna-pat"}, "spec": {"server": "github",
            "subject": {"level": "api-key", "target": "k-anna"}, "profile": "pat"}}),
        ),
    )
    .await
    .expect(StatusCode::CREATED);
    gw.reload().await;
    let anna_view = gw.view("k-anna", Some("anna"));
    assert_eq!(
        call(&gw, &anna_view, "github").await.unwrap(),
        "Bearer pat-anna"
    );
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .json();
    assert_eq!(item(&me, "pat")["status"], "connected");
    assert!(
        item(&me, "pat")["accessExpiresAt"].is_string(),
        "expiresDays"
    );
    // „Wirksam für …“ zeigt den Zustand der Verbindung (ohne Token).
    let eff = gw
        .boot(
            Method::GET,
            "/mcp-servers/github/effective?apiKey=k-anna&user=anna",
            None,
        )
        .await
        .expect(StatusCode::OK)
        .json();
    assert_eq!(eff["auth"]["method"], "user-token");
    assert_eq!(eff["auth"]["connection"], "connected");
    assert_eq!(eff["auth"]["identity"], "pat#user:anna");

    // Admin: Liste (Metadaten) und Widerruf; nie Tokens.
    let list = gw
        .boot(Method::GET, "/mcp-connections?server=github", None)
        .await
        .expect(StatusCode::OK);
    assert!(!String::from_utf8_lossy(&list.body).contains("pat-anna"));
    let items = list.json()["items"].as_array().unwrap().clone();
    let pat = items.iter().find(|i| i["profile"] == "pat").unwrap();
    assert_eq!(pat["user"], "anna");
    let id = pat["id"].as_str().unwrap().to_owned();
    gw.sess(
        &bob,
        Method::DELETE,
        &format!("/mcp-connections/{id}"),
        None,
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    gw.sess(&bob, Method::GET, "/mcp-connections", None)
        .await
        .expect(StatusCode::FORBIDDEN);
    gw.boot(Method::DELETE, &format!("/mcp-connections/{id}"), None)
        .await
        .expect(StatusCode::NO_CONTENT);
    let e = call(&gw, &anna_view, "github").await.unwrap_err();
    assert_eq!(e.0, "authorization_required");
    let me = gw
        .sess(&anna, Method::GET, "/me/mcp-connections", None)
        .await
        .json();
    assert_eq!(item(&me, "pat")["status"], "revoked");

    // DCR: einmal registrieren, Authorize mit der vergebenen Client-ID.
    let to = gw.connect(&anna, "dyn", "default").await;
    assert!(to.contains("connected=default&server=dyn"), "{to}");
    assert_eq!(asrv.registrations.load(Ordering::SeqCst), 1);
    let q = asrv
        .authorize_queries
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(q["client_id"], "dyn-1");
    gw.connect(&anna, "dyn", "default").await;
    assert_eq!(
        asrv.registrations.load(Ordering::SeqCst),
        1,
        "Registrierung wiederverwendet"
    );

    // Export ohne Tokens, Verbindungen und Registrierungen.
    let text = aigw_store::gitops::export_yaml(&gw.store, aigw_store::gitops::ApiKeyMode::Ignore)
        .await
        .unwrap();
    assert!(text.contains("method: oauth2-user"), "{text}");
    for s in [
        "at-anna",
        "rt-anna",
        "pat-anna",
        "dyn-secret",
        "mcp_user_token",
    ] {
        assert!(!text.contains(s), "{s} im Export");
    }

    // Löschen des Nutzers löscht seine Tokens (Fremdschlüssel).
    assert!(gw.count("SELECT COUNT(*) FROM mcp_user_token").await >= 1);
    gw.boot(Method::DELETE, "/api-keys/k-anna", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    gw.boot(Method::DELETE, "/users/anna", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(gw.count("SELECT COUNT(*) FROM mcp_user_token").await, 0);
    assert_eq!(gw.count("SELECT COUNT(*) FROM mcp_oauth_state").await, 0);
    let _ = query_of;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oauth2_user_sqlite() {
    let dir = std::env::temp_dir().join(format!("aigw-mcp-oauth-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}/aigw.db?mode=rwc", dir.display());
    scenario(Store::connect(&url).await.unwrap(), &url).await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oauth2_user_postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_mcp_oauth_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let url = format!("{prefix}/{db}");
    let store = Store::connect(&url).await.unwrap();
    scenario(store.clone(), &url).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
