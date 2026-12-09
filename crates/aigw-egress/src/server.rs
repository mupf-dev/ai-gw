// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Listener, Anfragebehandlung (`CONNECT` und HTTP-Forwarding), Limits und Herunterfahren.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aigw_core::config::AdminConfig;
use aigw_core::egress::{EgressConfig, SniMode};
use aigw_core::upstream::UpstreamPolicy;
use aigw_outbound::{AddressGuard, OutboundError, Resolve, SystemResolver, connect_tcp};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;

use crate::auth::{EgressAuth, Principal, StaticAuth, parse_proxy_authorization};
use crate::metrics::{EgressMetrics, End, Kind, Outcome};
use crate::relay::{RelayLimits, relay};
use crate::rules::{Deny, EgressRules, normalize_host};
use crate::run::{EgressEvent, NoRuns, RunControl};
use crate::sni::{Hello, MAX_HELLO_BYTES, parse_client_hello};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Quelle der `EgressPolicy`-Listen (AIGW-144; Betrieb: der aktuelle Snapshot – Änderungen
/// wirken ohne Neustart).
pub trait PolicySource: Send + Sync + std::fmt::Debug {
    /// Aktueller Index.
    fn policies(&self) -> Arc<aigw_core::runtime_settings::EgressPolicyIndex>;
}

impl PolicySource for aigw_core::snapshot::SnapshotHandle {
    fn policies(&self) -> Arc<aigw_core::runtime_settings::EgressPolicyIndex> {
        Arc::clone(&self.load().egress_policies)
    }
}
type Body = BoxBody<Bytes, BoxError>;

/// Realm in `Proxy-Authenticate`.
const REALM: &str = "Basic realm=\"ai-gw egress\"";
/// Header mit der Entscheidung (Fehlersuche bei Clients).
const DECISION_HEADER: &str = "x-aigw-egress-decision";

/// Aufbau eines [`EgressServer`].
#[derive(Debug)]
pub struct EgressBuilder {
    cfg: EgressConfig,
    policies: Option<Arc<dyn PolicySource>>,
    auth: Arc<dyn EgressAuth>,
    runs: Arc<dyn RunControl>,
    guard: Option<AddressGuard>,
    resolver: Arc<dyn Resolve>,
}

impl EgressBuilder {
    /// Anmeldung (Standard: lehnt alles ab).
    #[must_use]
    pub fn auth(mut self, auth: Arc<dyn EgressAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// Zusätzliche Regeln aus Ressourcen `EgressPolicy` (AIGW-144; Betrieb: Snapshot).
    #[must_use]
    pub fn policies(mut self, policies: Arc<dyn PolicySource>) -> Self {
        self.policies = Some(policies);
        self
    }

    /// Laufkennung (Standard: [`NoRuns`]).
    #[must_use]
    pub fn runs(mut self, runs: Arc<dyn RunControl>) -> Self {
        self.runs = runs;
        self
    }

    /// Adressregeln statt SSRF-Schutz aus `egress.allow_private` (Tests).
    #[must_use]
    pub fn guard(mut self, guard: AddressGuard) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Namensauflösung (Tests).
    #[must_use]
    pub fn resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Prüft die Konfiguration und baut den Server.
    pub fn build(self) -> Result<EgressServer, String> {
        let cfg = self.cfg;
        cfg.validate()?;
        let guard = match self.guard {
            Some(g) => g,
            None => AddressGuard::policy(
                UpstreamPolicy::from_config(&AdminConfig {
                    allow_private_upstreams: cfg.allow_private.clone(),
                    ..AdminConfig::default()
                })
                .map_err(|e| e.replace("admin.allow_private_upstreams", "egress.allow_private"))?,
            ),
        };
        let secs = Duration::from_secs;
        let (stop_tx, _) = watch::channel(false);
        let (soft_tx, _) = watch::channel(false);
        Ok(EgressServer {
            inner: Arc::new(Inner {
                rules: EgressRules::from_config(&cfg),
                policies: self.policies,
                listen: cfg.listen,
                sni: cfg.sni,
                max_connections: cfg.max_connections,
                max_per_key: cfg.max_tunnels_per_key,
                handshake: secs(cfg.handshake_timeout_secs),
                connect: secs(cfg.connect_timeout_secs),
                idle: secs(cfg.idle_timeout_secs),
                max_duration: secs(cfg.max_duration_secs),
                grace: secs(cfg.shutdown_grace_secs),
                auth: self.auth,
                runs: self.runs,
                guard,
                resolver: self.resolver,
                metrics: Arc::new(EgressMetrics::default()),
                per_key: Arc::new(Mutex::new(HashMap::new())),
                active: AtomicUsize::new(0),
                idle_notify: Notify::new(),
                stop_tx,
                soft_tx,
            }),
        })
    }
}

/// Egress-Proxy (günstig klonbar).
#[derive(Debug, Clone)]
pub struct EgressServer {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    rules: EgressRules,
    policies: Option<Arc<dyn PolicySource>>,
    listen: SocketAddr,
    sni: SniMode,
    max_connections: usize,
    max_per_key: usize,
    handshake: Duration,
    connect: Duration,
    idle: Duration,
    max_duration: Duration,
    grace: Duration,
    auth: Arc<dyn EgressAuth>,
    runs: Arc<dyn RunControl>,
    guard: AddressGuard,
    resolver: Arc<dyn Resolve>,
    metrics: Arc<EgressMetrics>,
    per_key: Arc<Mutex<HashMap<String, usize>>>,
    /// Offene Verbindungen und Tunnel (für das Herunterfahren).
    active: AtomicUsize,
    idle_notify: Notify,
    /// Harter Abbruch nach der Schonfrist.
    stop_tx: watch::Sender<bool>,
    /// Keine neuen Anfragen mehr (Keep-Alive-Verbindungen schließen).
    soft_tx: watch::Sender<bool>,
}

impl EgressServer {
    /// Neuer Aufbau aus `egress:`.
    pub fn builder(cfg: &EgressConfig) -> EgressBuilder {
        EgressBuilder {
            cfg: cfg.clone(),
            policies: None,
            auth: Arc::new(StaticAuth::new()),
            runs: Arc::new(NoRuns),
            guard: None,
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Metriken für `/metrics`.
    pub fn metrics(&self) -> Arc<EgressMetrics> {
        Arc::clone(&self.inner.metrics)
    }

    /// Bindet `egress.listen`.
    pub async fn bind(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(self.inner.listen).await
    }

    /// Nimmt Verbindungen an, bis `shutdown` endet; wartet dann bis `shutdown_grace_secs` auf
    /// offene Tunnel und schließt den Rest.
    pub async fn run(&self, listener: TcpListener, shutdown: impl Future<Output = ()>) {
        let inner = &self.inner;
        let sem = Arc::new(Semaphore::new(inner.max_connections));
        tokio::pin!(shutdown);
        loop {
            let permit = tokio::select! {
                p = Arc::clone(&sem).acquire_owned() => p,
                () = &mut shutdown => break,
            };
            let Ok(permit) = permit else { break };
            let (stream, peer) = tokio::select! {
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(error = %e, "Egress-Proxy: accept fehlgeschlagen");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                () = &mut shutdown => break,
            };
            let _ = stream.set_nodelay(true);
            let inner = Arc::clone(inner);
            let track = Track::new(&inner);
            tokio::spawn(async move {
                serve_conn(inner, stream, peer).await;
                drop(track);
                drop(permit);
            });
        }
        drop(listener);
        inner.soft_tx.send_replace(true);
        let open = inner.active.load(Ordering::Acquire);
        if open > 0 {
            tracing::info!(
                open,
                grace_secs = inner.grace.as_secs(),
                "Egress-Proxy: warte auf offene Tunnel"
            );
        }
        let _ = tokio::time::timeout(inner.grace, inner.wait_idle()).await;
        inner.stop_tx.send_replace(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), inner.wait_idle()).await;
        tracing::info!("Egress-Proxy beendet");
    }
}

impl Inner {
    async fn wait_idle(&self) {
        loop {
            let n = self.idle_notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            n.await;
        }
    }
}

/// Zählt eine offene Verbindung bzw. einen Tunnel.
struct Track(Arc<Inner>);

impl Track {
    fn new(inner: &Arc<Inner>) -> Self {
        inner.active.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(inner))
    }
}

impl Drop for Track {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle_notify.notify_waiters();
        }
    }
}

/// Belegter Platz im Limit `max_tunnels_per_key`.
struct KeySlot {
    map: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

fn acquire_slot(inner: &Inner, key: &str) -> Option<Option<KeySlot>> {
    if inner.max_per_key == 0 {
        return Some(None);
    }
    let mut m = inner.per_key.lock().unwrap_or_else(PoisonError::into_inner);
    let n = m.entry(key.to_owned()).or_insert(0);
    if *n >= inner.max_per_key {
        return None;
    }
    *n += 1;
    Some(Some(KeySlot {
        map: Arc::clone(&inner.per_key),
        key: key.to_owned(),
    }))
}

async fn serve_conn(inner: Arc<Inner>, stream: TcpStream, peer: SocketAddr) {
    let svc_inner = Arc::clone(&inner);
    let svc = service_fn(move |req| {
        let inner = Arc::clone(&svc_inner);
        async move { Ok::<_, Infallible>(handle(inner, req, peer).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(inner.handshake)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades();
    tokio::pin!(conn);
    let mut soft = inner.soft_tx.subscribe();
    let mut hard = inner.stop_tx.subscribe();
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = soft.wait_for(|v| *v) => conn.as_mut().graceful_shutdown(),
    }
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = hard.wait_for(|v| *v) => {}
    }
}

/// Ziel einer Proxy-Anfrage.
#[derive(Debug, Clone)]
struct Target {
    host: String,
    port: u16,
}

fn target_of(req: &Request<Incoming>) -> Result<Target, &'static str> {
    let uri = req.uri();
    let auth = uri
        .authority()
        .ok_or("keine Proxy-Anfrage (Ziel fehlt: absolute URI bzw. CONNECT host:port)")?;
    if auth.as_str().contains('@') {
        return Err("Zugangsdaten im Ziel nicht erlaubt");
    }
    let port = if req.method() == Method::CONNECT {
        auth.port_u16().ok_or("CONNECT ohne Port")?
    } else {
        match uri.scheme_str() {
            Some("http") => auth.port_u16().unwrap_or(80),
            Some("https") => return Err("https-Ziele nur über CONNECT"),
            _ => return Err("nur http-Ziele werden weitergeleitet"),
        }
    };
    let host = normalize_host(auth.host());
    let valid = !host.is_empty()
        && host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')));
    if !valid {
        return Err("ungültiger Zielhost");
    }
    Ok(Target { host, port })
}

/// Log, Metriken und Laufereignis einer Verbindung – geschrieben beim Drop (Ende des Tunnels
/// bzw. des weitergeleiteten Antwort-Bodys, sofort bei Ablehnungen).
struct ConnLog {
    inner: Arc<Inner>,
    kind: Kind,
    method: String,
    peer: SocketAddr,
    start: Instant,
    host: String,
    port: u16,
    who: Option<Principal>,
    run_id: Option<String>,
    internal: bool,
    outcome: Outcome,
    end: Option<End>,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    active: bool,
}

impl ConnLog {
    fn set_active(&mut self) {
        if !self.active {
            self.active = true;
            self.inner.metrics.active_add(1);
        }
    }

    fn reject(mut self, outcome: Outcome, status: StatusCode, msg: &str) -> Response<Body> {
        self.outcome = outcome;
        drop(self);
        let mut r = Response::new(full(format!("SymphonAI egress: {msg}\n")));
        *r.status_mut() = status;
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        h.insert(DECISION_HEADER, HeaderValue::from_static(outcome.as_str()));
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            h.insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static(REALM));
        }
        r
    }
}

impl Drop for ConnLog {
    fn drop(&mut self) {
        let up = self.up.load(Ordering::Relaxed);
        let down = self.down.load(Ordering::Relaxed);
        let dur = self.start.elapsed();
        let m = &self.inner.metrics;
        m.record(self.kind, self.outcome, up, down, dur);
        if let Some(e) = self.end {
            m.tunnel_end(e);
        }
        if self.active {
            m.active_add(-1);
        }
        let who = self.who.as_ref();
        tracing::info!(
            target: "aigw::egress",
            method = %self.method,
            host = %self.host,
            port = self.port,
            decision = self.outcome.as_str(),
            end = self.end.map(End::as_str),
            key_id = who.map(|w| w.key_id.as_str()),
            key = who.map(|w| w.key_name.as_str()),
            team = who.and_then(|w| w.team.as_deref()),
            run_id = self.run_id.as_deref(),
            internal = self.internal,
            bytes_up = up,
            bytes_down = down,
            duration_ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX),
            peer = %self.peer,
            "Egress-Verbindung"
        );
        if let Some(run_id) = self.run_id.take() {
            self.inner.runs.record(EgressEvent {
                run_id,
                method: std::mem::take(&mut self.method),
                host: std::mem::take(&mut self.host),
                port: self.port,
                decision: self.outcome.as_str(),
                bytes_up: up,
                bytes_down: down,
                duration_ms: u64::try_from(dur.as_millis()).unwrap_or(u64::MAX),
                internal: self.internal,
            });
        }
    }
}

fn full(s: String) -> Body {
    Full::new(Bytes::from(s)).map_err(|e| match e {}).boxed()
}

fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed()
}

impl From<Deny> for Outcome {
    fn from(d: Deny) -> Self {
        match d {
            Deny::Port => Self::Port,
            Deny::NotAllowed => Self::NotAllowed,
            Deny::Excluded => Self::Excluded,
            Deny::RunSensitive => Self::RunSensitive,
        }
    }
}

async fn handle(inner: Arc<Inner>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    let kind = if req.method() == Method::CONNECT {
        Kind::Connect
    } else {
        Kind::Http
    };
    let mut log = ConnLog {
        inner: Arc::clone(&inner),
        kind,
        method: req.method().as_str().to_owned(),
        peer,
        start: Instant::now(),
        host: String::new(),
        port: 0,
        who: None,
        run_id: None,
        internal: false,
        outcome: Outcome::Allowed,
        end: None,
        up: Arc::new(AtomicU64::new(0)),
        down: Arc::new(AtomicU64::new(0)),
        active: false,
    };
    let target = match target_of(&req) {
        Ok(t) => t,
        Err(msg) => return log.reject(Outcome::BadRequest, StatusCode::BAD_REQUEST, msg),
    };
    log.host.clone_from(&target.host);
    log.port = target.port;
    let Some(creds) = req
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(parse_proxy_authorization)
    else {
        return log.reject(
            Outcome::AuthMissing,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "Anmeldung erforderlich (Proxy-Authorization: API-Key oder Run-Token)",
        );
    };
    let (who, run_id) = if let Some(b) = inner.runs.resolve(&creds).await {
        (b.principal, Some(b.run_id))
    } else if let Some(p) = inner.auth.authenticate(&creds).await {
        (p, None)
    } else {
        return log.reject(
            Outcome::AuthFailed,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "Anmeldung ungültig",
        );
    };
    drop(creds);
    log.who = Some(who.clone());
    log.run_id.clone_from(&run_id);
    let sensitive = match &run_id {
        Some(id) => inner.runs.state(id).await.sensitive,
        None => false,
    };
    let extra = inner.policies.as_ref().map(|p| p.policies());
    if let Err(d) =
        inner
            .rules
            .decide_with(&target.host, target.port, &who, sensitive, extra.as_deref())
    {
        let msg = match d {
            Deny::Port => "Zielport nicht erlaubt",
            Deny::NotAllowed => "Ziel nicht freigegeben",
            Deny::Excluded => "Ziel gesperrt",
            Deny::RunSensitive => "Lauf ist sensibel: nur interne Ziele",
        };
        return log.reject(d.into(), StatusCode::FORBIDDEN, msg);
    }
    let Some(slot) = acquire_slot(&inner, &who.key_id) else {
        return log.reject(
            Outcome::Limit,
            StatusCode::TOO_MANY_REQUESTS,
            "zu viele gleichzeitige Verbindungen für diesen Key",
        );
    };
    log.internal = inner.rules.is_internal(&target.host);
    if let Some(id) = &run_id
        && !log.internal
    {
        inner.runs.taint(id, &target.host).await;
    }
    let upstream = match connect_tcp(
        &inner.guard,
        inner.resolver.as_ref(),
        &target.host,
        target.port,
        inner.connect,
    )
    .await
    {
        Ok((s, _)) => s,
        Err(OutboundError::Blocked(_)) => {
            return log.reject(
                Outcome::Ssrf,
                StatusCode::FORBIDDEN,
                "Ziel gesperrt (private Adresse, SSRF-Schutz)",
            );
        }
        Err(OutboundError::Timeout(_)) => {
            return log.reject(
                Outcome::UpstreamTimeout,
                StatusCode::GATEWAY_TIMEOUT,
                "Zeitlimit beim Verbindungsaufbau",
            );
        }
        Err(e) => {
            tracing::debug!(host = %target.host, error = %e, "Egress: Ziel nicht erreichbar");
            return log.reject(
                Outcome::UpstreamError,
                StatusCode::BAD_GATEWAY,
                "Ziel nicht erreichbar",
            );
        }
    };
    match kind {
        Kind::Connect => tunnel(&inner, req, upstream, target, log, slot),
        Kind::Http => forward(&inner, req, upstream, target, log, slot).await,
    }
}

/// Ergebnis der SNI-Prüfung.
enum SniCheck {
    /// Weiter; bereits gelesene Bytes an das Ziel schicken.
    Pass(Vec<u8>),
    /// Client hat vorher geschlossen.
    Eof,
    /// Ablehnen.
    Mismatch(&'static str),
}

async fn check_sni<R: AsyncRead + Unpin>(inner: &Inner, client: &mut R, host: &str) -> SniCheck {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let read = async {
        loop {
            match parse_client_hello(&buf) {
                Hello::NeedMore => {
                    if buf.len() > MAX_HELLO_BYTES + 1024 {
                        return Some(Hello::Malformed);
                    }
                    buf.reserve(4096);
                    match client.read_buf(&mut buf).await {
                        Ok(0) | Err(_) => return None,
                        Ok(_) => {}
                    }
                }
                other => return Some(other),
            }
        }
    };
    let res = tokio::time::timeout(inner.handshake, read).await;
    let require = inner.sni == SniMode::Require;
    let is_ip = host.parse::<IpAddr>().is_ok();
    let verdict = match res {
        Err(_) if require => Err("kein TLS-ClientHello innerhalb des Zeitlimits"),
        Err(_) => Ok(()),
        Ok(None) => return SniCheck::Eof,
        Ok(Some(Hello::Parsed(Some(sni)))) => {
            if sni == host {
                Ok(())
            } else {
                Err("SNI passt nicht zum CONNECT-Ziel")
            }
        }
        Ok(Some(Hello::Parsed(None))) if require && !is_ip => Err("ClientHello ohne SNI"),
        Ok(Some(Hello::Parsed(None))) => Ok(()),
        Ok(Some(Hello::NotTls)) if require => Err("kein TLS im Tunnel"),
        Ok(Some(Hello::NotTls | Hello::NeedMore)) => Ok(()),
        Ok(Some(Hello::Malformed)) => Err("fehlerhaftes ClientHello"),
    };
    match verdict {
        Ok(()) => SniCheck::Pass(buf),
        Err(m) => SniCheck::Mismatch(m),
    }
}

fn tunnel(
    inner: &Arc<Inner>,
    req: Request<Incoming>,
    mut upstream: TcpStream,
    target: Target,
    mut log: ConnLog,
    slot: Option<KeySlot>,
) -> Response<Body> {
    let inner = Arc::clone(inner);
    let track = Track::new(&inner);
    log.set_active();
    tokio::spawn(async move {
        // Drop-Reihenfolge: erst Key-Platz und Zählung frei, dann Log/Metriken.
        let mut log = log;
        let _slot = slot;
        let _track = track;
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(error = %e, "Egress: Upgrade fehlgeschlagen");
                log.end = Some(End::Error);
                return;
            }
        };
        let mut client = TokioIo::new(upgraded);
        if inner.sni != SniMode::Off {
            match check_sni(&inner, &mut client, &target.host).await {
                SniCheck::Pass(buf) => {
                    if !buf.is_empty() {
                        if upstream.write_all(&buf).await.is_err() {
                            log.end = Some(End::Error);
                            return;
                        }
                        log.up.fetch_add(buf.len() as u64, Ordering::Relaxed);
                    }
                }
                SniCheck::Eof => {
                    log.end = Some(End::Closed);
                    return;
                }
                SniCheck::Mismatch(why) => {
                    tracing::warn!(host = %target.host, reason = why, "Egress: Tunnel wegen SNI geschlossen");
                    log.outcome = Outcome::SniMismatch;
                    log.end = Some(End::Closed);
                    let _ = upstream.shutdown().await;
                    return;
                }
            }
        }
        let limits = RelayLimits {
            idle: inner.idle,
            deadline: log.start + inner.max_duration,
        };
        let (up, down, end) = relay(client, upstream, limits, inner.stop_tx.subscribe()).await;
        log.up.fetch_add(up, Ordering::Relaxed);
        log.down.fetch_add(down, Ordering::Relaxed);
        log.end = Some(end);
    });
    let mut r = Response::new(empty());
    r.headers_mut()
        .insert(DECISION_HEADER, HeaderValue::from_static("allow"));
    r
}

/// Hop-by-Hop-Header (RFC 9110 §7.6.1) plus Proxy-Anmeldung.
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("proxy-connection"),
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHORIZATION,
    header::PROXY_AUTHENTICATE,
    header::TE,
    header::TRAILER,
    header::UPGRADE,
];

fn strip_hop_by_hop(h: &mut HeaderMap) {
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    for n in HOP_BY_HOP.iter().chain(&named) {
        h.remove(n);
    }
}

async fn forward(
    inner: &Arc<Inner>,
    req: Request<Incoming>,
    upstream: TcpStream,
    target: Target,
    mut log: ConnLog,
    slot: Option<KeySlot>,
) -> Response<Body> {
    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake::<_, Body>(TokioIo::new(upstream)).await {
            Ok(x) => x,
            Err(_) => {
                return log.reject(
                    Outcome::UpstreamError,
                    StatusCode::BAD_GATEWAY,
                    "Ziel nicht erreichbar",
                );
            }
        };
    let track = Track::new(inner);
    let mut stop = inner.stop_tx.subscribe();
    let max = inner.max_duration;
    tokio::spawn(async move {
        let _track = track;
        tokio::select! {
            _ = conn => {}
            () = tokio::time::sleep(max) => {}
            _ = stop.wait_for(|v| *v) => {}
        }
    });
    let (mut parts, body) = req.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let pq = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    parts.uri = Uri::try_from(pq).unwrap_or_else(|_| Uri::from_static("/"));
    let host_header = if target.port == 80 {
        target.host.clone()
    } else if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    if let Ok(v) = HeaderValue::from_str(&host_header) {
        parts.headers.insert(header::HOST, v);
    }
    let up = Arc::clone(&log.up);
    let body = body
        .map_frame(move |f| {
            if let Some(d) = f.data_ref() {
                up.fetch_add(d.len() as u64, Ordering::Relaxed);
            }
            f
        })
        .map_err(BoxError::from)
        .boxed();
    let resp = match sender.send_request(Request::from_parts(parts, body)).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(host = %target.host, error = %e, "Egress: Weiterleitung fehlgeschlagen");
            return log.reject(
                Outcome::UpstreamError,
                StatusCode::BAD_GATEWAY,
                "Ziel antwortet nicht",
            );
        }
    };
    log.set_active();
    log.end = Some(End::Closed);
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let down = Arc::clone(&log.down);
    // Log und Key-Platz leben bis zum Ende des Antwort-Bodys.
    let hold = (log, slot);
    let body = body
        .map_frame(move |f| {
            let _ = &hold;
            if let Some(d) = f.data_ref() {
                down.fetch_add(d.len() as u64, Ordering::Relaxed);
            }
            f
        })
        .map_err(BoxError::from)
        .boxed();
    Response::from_parts(parts, body)
}
