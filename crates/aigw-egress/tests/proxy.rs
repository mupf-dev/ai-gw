// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Integrationstests Egress-Proxy (AIGW-138) gegen lokale Upstreams (Echo-Server, einfacher
//! HTTP-Server) mit rohem TCP-Client: CONNECT-Tunnel Ende-zu-Ende, 407, 403 (Regeln, Port,
//! SSRF), SNI-Abgleich, Limits (Tunnel je Key, Leerlauf), HTTP-Forwarding, Laufzustand über
//! die Schnittstelle `RunControl`, Herunterfahren.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aigw_core::egress::{EgressConfig, SniMode};
use aigw_egress::metrics::{Kind, Outcome};
use aigw_egress::sni::test_client_hello;
use aigw_egress::{
    EgressEvent, EgressServer, Principal, ProxyCredentials, RunBinding, RunControl, RunState,
    StaticAuth,
};
use aigw_outbound::{AddressGuard, StaticResolver};
use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const KEY: &str = "sk-egress-test";

fn principal() -> Principal {
    Principal {
        key_id: "key-1".into(),
        key_name: "agent".into(),
        team: Some("dev".into()),
        organization: None,
    }
}

/// Echo-Server: schickt alles zurück; zählt Verbindungen.
async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// HTTP-Server: merkt sich den Anfragekopf, antwortet `hello`.
async fn http_server() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = Arc::clone(&s2);
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                seen.lock().unwrap().push(head);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(1) => buf.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn basic(secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("agent:{secret}"))
    )
}

struct Proxy {
    addr: SocketAddr,
    server: EgressServer,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

fn config(port: u16) -> EgressConfig {
    let mut c: EgressConfig = serde_saphyr::from_str(
        "enabled: true\nallow: [allowed.test, '*.allowed.test', internal.corp]\ndeny: [bad.allowed.test]\nteams:\n  dev: {allow: [team.test]}\ninternal: [internal.corp]\nsni: off\n",
    )
    .unwrap();
    c.ports = vec![port];
    c
}

async fn start(
    cfg: EgressConfig,
    guard: Option<AddressGuard>,
    runs: Option<Arc<dyn RunControl>>,
) -> Proxy {
    let resolver = StaticResolver::new()
        .with("allowed.test", ["127.0.0.1".parse().unwrap()])
        .with("sub.allowed.test", ["127.0.0.1".parse().unwrap()])
        .with("bad.allowed.test", ["127.0.0.1".parse().unwrap()])
        .with("team.test", ["127.0.0.1".parse().unwrap()])
        .with("internal.corp", ["127.0.0.1".parse().unwrap()])
        .with("evil.test", ["127.0.0.1".parse().unwrap()]);
    let mut b = EgressServer::builder(&cfg)
        .auth(Arc::new(StaticAuth::new().with(KEY, principal())))
        .resolver(Arc::new(resolver));
    if let Some(g) = guard {
        b = b.guard(g);
    }
    if let Some(r) = runs {
        b = b.runs(r);
    }
    let server = b.build().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let s2 = server.clone();
    let done = tokio::spawn(async move {
        s2.run(l, async {
            let _ = rx.await;
        })
        .await;
    });
    Proxy {
        addr,
        server,
        stop: Some(tx),
        done,
    }
}

/// Schickt eine Proxy-Anfrage, liefert Status, Kopf und offene Verbindung.
async fn request(proxy: SocketAddr, line: &str, auth: Option<&str>) -> (u16, String, TcpStream) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut req = format!("{line}\r\n");
    if let Some(a) = auth {
        req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut s).await;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, head, s)
}

async fn connect(proxy: SocketAddr, target: &str, auth: Option<&str>) -> (u16, String, TcpStream) {
    request(
        proxy,
        &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}"),
        auth,
    )
    .await
}

async fn eventually(f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("Bedingung nicht erreicht");
}

async fn read_eof(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn connect_tunnel_end_to_end() {
    let up = echo_server().await;
    let p = start(config(up.port()), Some(AddressGuard::Trusted), None).await;
    let (st, head, mut s) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200, "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("x-aigw-egress-decision: allow")
    );
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
    let m = p.server.metrics();
    assert_eq!(m.active(), 1);
    drop(s);
    eventually(|| m.count(Kind::Connect, Outcome::Allowed) == 1).await;
    eventually(|| m.active() == 0).await;
    let mut out = String::new();
    m.render_prometheus(&mut out);
    assert!(
        out.contains("aigw_egress_bytes_total{direction=\"up\"} 4"),
        "{out}"
    );
    // Team-Regel und Unterdomain.
    let (st, _, _s) = connect(
        p.addr,
        &format!("team.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _s) = connect(
        p.addr,
        &format!("sub.allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn auth_required() {
    let up = echo_server().await;
    let p = start(config(up.port()), Some(AddressGuard::Trusted), None).await;
    let target = format!("allowed.test:{}", up.port());
    let (st, head, _) = connect(p.addr, &target, None).await;
    assert_eq!(st, 407);
    assert!(
        head.to_ascii_lowercase()
            .contains("proxy-authenticate: basic"),
        "{head}"
    );
    let (st, _, _) = connect(p.addr, &target, Some(&basic("wrong"))).await;
    assert_eq!(st, 407);
    let (st, _, _) = connect(p.addr, &target, Some(&format!("Bearer {KEY}"))).await;
    assert_eq!(st, 200);
    let m = p.server.metrics();
    assert_eq!(m.count(Kind::Connect, Outcome::AuthMissing), 1);
    assert_eq!(m.count(Kind::Connect, Outcome::AuthFailed), 1);
}

#[tokio::test]
async fn forbidden_targets() {
    let up = echo_server().await;
    let p = start(config(up.port()), Some(AddressGuard::Trusted), None).await;
    let auth = basic(KEY);
    for (target, outcome) in [
        (format!("evil.test:{}", up.port()), "not_allowed"),
        (format!("bad.allowed.test:{}", up.port()), "excluded"),
        ("allowed.test:22".to_owned(), "port"),
    ] {
        let (st, head, _) = connect(p.addr, &target, Some(&auth)).await;
        assert_eq!(st, 403, "{target}: {head}");
        assert!(head.contains(outcome), "{target}: {head}");
    }
    // Kein Port bzw. kein Proxy-Ziel.
    let (st, _, _) = request(
        p.addr,
        "CONNECT allowed.test HTTP/1.1\r\nHost: allowed.test",
        Some(&auth),
    )
    .await;
    assert_eq!(st, 400);
    let (st, _, _) = request(p.addr, "GET /x HTTP/1.1\r\nHost: allowed.test", Some(&auth)).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn ssrf_blocks_private_targets() {
    let up = echo_server().await;
    // Standard: SSRF-Schutz (allowed.test → 127.0.0.1 ist gesperrt).
    let p = start(config(up.port()), None, None).await;
    let (st, head, _) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 403, "{head}");
    assert!(head.contains("ssrf"), "{head}");
    // Freischaltung über egress.allow_private.
    let mut cfg = config(up.port());
    cfg.allow_private = vec!["allowed.test".into()];
    let p = start(cfg, None, None).await;
    let (st, _, _) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn sni_must_match_connect_target() {
    let up = echo_server().await;
    let mut cfg = config(up.port());
    cfg.sni = SniMode::Require;
    let p = start(cfg, Some(AddressGuard::Trusted), None).await;
    let target = format!("allowed.test:{}", up.port());
    // Passende SNI (über zwei TLS-Records) wird durchgereicht.
    let hello = test_client_hello(Some("allowed.test"), true);
    let (st, _, mut s) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 200);
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(back, hello);
    // Abweichende SNI: Tunnel wird geschlossen, nichts erreicht das Ziel.
    let (st, _, mut s) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 200);
    s.write_all(&test_client_hello(Some("evil.test"), false))
        .await
        .unwrap();
    assert!(read_eof(&mut s).await);
    // Kein TLS im Tunnel (require).
    let (st, _, mut s) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 200);
    s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(read_eof(&mut s).await);
    let m = p.server.metrics();
    eventually(|| m.count(Kind::Connect, Outcome::SniMismatch) == 2).await;
}

#[tokio::test]
async fn limits_per_key_and_idle() {
    let up = echo_server().await;
    let mut cfg = config(up.port());
    cfg.max_tunnels_per_key = 1;
    cfg.idle_timeout_secs = 1;
    let p = start(cfg, Some(AddressGuard::Trusted), None).await;
    let target = format!("allowed.test:{}", up.port());
    let (st, _, mut first) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 200);
    let (st, head, _) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 429, "{head}");
    // Leerlauf: Tunnel wird nach 1 s geschlossen, danach ist wieder Platz.
    assert!(read_eof(&mut first).await);
    let m = p.server.metrics();
    eventually(|| m.active() == 0).await;
    let (st, _, _s) = connect(p.addr, &target, Some(&basic(KEY))).await;
    assert_eq!(st, 200);
    let mut out = String::new();
    m.render_prometheus(&mut out);
    assert!(
        out.contains("aigw_egress_tunnel_end_total{cause=\"idle\"} 1"),
        "{out}"
    );
}

#[tokio::test]
async fn http_forwarding() {
    let (up, seen) = http_server().await;
    let p = start(config(up.port()), Some(AddressGuard::Trusted), None).await;
    let line = format!(
        "GET http://allowed.test:{0}/pfad?q=1 HTTP/1.1\r\nHost: allowed.test:{0}\r\nConnection: close\r\nX-Test: 1",
        up.port()
    );
    let (st, head, mut s) = request(p.addr, &line, Some(&basic(KEY))).await;
    assert_eq!(st, 200, "{head}");
    let mut body = String::new();
    s.read_to_string(&mut body).await.unwrap();
    assert_eq!(body, "hello");
    let got = seen.lock().unwrap().join("");
    assert!(got.starts_with("GET /pfad?q=1 HTTP/1.1\r\n"), "{got}");
    assert!(got.to_ascii_lowercase().contains("x-test: 1"));
    assert!(
        !got.to_ascii_lowercase().contains("proxy-authorization"),
        "{got}"
    );
    // Verbotenes Ziel und https in absoluter Form.
    let (st, _, _) = request(
        p.addr,
        &format!(
            "GET http://evil.test:{}/ HTTP/1.1\r\nHost: evil.test",
            up.port()
        ),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) = request(
        p.addr,
        "GET https://allowed.test/ HTTP/1.1\r\nHost: allowed.test",
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 400);
    let m = p.server.metrics();
    eventually(|| m.count(Kind::Http, Outcome::Allowed) == 1).await;
}

/// Lauf-Schnittstelle mit festem Token, `sensitive`-Flag und Ereignisliste.
#[derive(Debug, Default)]
struct TestRuns {
    sensitive: bool,
    tainted: Mutex<Vec<String>>,
    events: Mutex<Vec<EgressEvent>>,
}

impl RunControl for TestRuns {
    fn resolve<'a>(
        &'a self,
        creds: &'a ProxyCredentials,
    ) -> aigw_egress::auth::BoxFuture<'a, Option<RunBinding>> {
        let r = (creds.secret == "run-token").then(|| RunBinding {
            run_id: "run-1".into(),
            principal: principal(),
        });
        Box::pin(std::future::ready(r))
    }
    fn state<'a>(&'a self, _run_id: &'a str) -> aigw_egress::auth::BoxFuture<'a, RunState> {
        Box::pin(std::future::ready(RunState {
            tainted: false,
            sensitive: self.sensitive,
        }))
    }
    fn taint<'a>(&'a self, run_id: &'a str, host: &'a str) -> aigw_egress::auth::BoxFuture<'a, ()> {
        self.tainted
            .lock()
            .unwrap()
            .push(format!("{run_id}:{host}"));
        Box::pin(std::future::ready(()))
    }
    fn record(&self, event: EgressEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn run_token_taint_and_sensitive() {
    let up = echo_server().await;
    let runs = Arc::new(TestRuns::default());
    let p = start(
        config(up.port()),
        Some(AddressGuard::Trusted),
        Some(runs.clone()),
    )
    .await;
    let (st, _, s) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic("run-token")),
    )
    .await;
    assert_eq!(st, 200);
    drop(s);
    let (st, _, s) = connect(
        p.addr,
        &format!("internal.corp:{}", up.port()),
        Some(&basic("run-token")),
    )
    .await;
    assert_eq!(st, 200);
    drop(s);
    eventually(|| runs.events.lock().unwrap().len() == 2).await;
    assert_eq!(
        *runs.tainted.lock().unwrap(),
        vec!["run-1:allowed.test".to_owned()]
    );
    let ev = runs.events.lock().unwrap().clone();
    assert!(
        ev.iter()
            .all(|e| e.run_id == "run-1" && e.decision == "allow")
    );
    assert!(ev.iter().any(|e| e.host == "internal.corp" && e.internal));

    let runs = Arc::new(TestRuns {
        sensitive: true,
        ..TestRuns::default()
    });
    let p = start(
        config(up.port()),
        Some(AddressGuard::Trusted),
        Some(runs.clone()),
    )
    .await;
    let (st, head, _) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic("run-token")),
    )
    .await;
    assert_eq!(st, 403);
    assert!(head.contains("run_sensitive"), "{head}");
    let (st, _, _s) = connect(
        p.addr,
        &format!("internal.corp:{}", up.port()),
        Some(&basic("run-token")),
    )
    .await;
    assert_eq!(st, 200);
    // API-Key ohne Lauf: keine Laufregeln.
    let (st, _, _s) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200);
    eventually(|| {
        runs.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.decision == "run_sensitive")
    })
    .await;
}

#[tokio::test]
async fn shutdown_closes_tunnels() {
    let up = echo_server().await;
    let mut cfg = config(up.port());
    cfg.shutdown_grace_secs = 0;
    let mut p = start(cfg, Some(AddressGuard::Trusted), None).await;
    let (st, _, mut s) = connect(
        p.addr,
        &format!("allowed.test:{}", up.port()),
        Some(&basic(KEY)),
    )
    .await;
    assert_eq!(st, 200);
    let _ = p.stop.take().unwrap().send(());
    assert!(read_eof(&mut s).await);
    tokio::time::timeout(Duration::from_secs(5), &mut p.done)
        .await
        .expect("Server beendet")
        .unwrap();
    assert!(TcpStream::connect(p.addr).await.is_err());
}
