// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! TLS-Status über die Admin-API (AIGW-148): wirksamer Schlüsselaustausch mit Herkunft
//! (Standard, YAML, Umgebung, Override), angebotene Gruppen, Listener ohne Dateipfade,
//! Handshake-Zähler; ohne Anmeldung `401`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use aigw_admin::startup_config::StartupAdmin;
use aigw_admin::{AdminState, AuthChain, BootstrapToken};
use aigw_core::startup::{ConfigSources, StartupReport};
use aigw_core::tls::{Direction, record_handshake};
use aigw_store::Store;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

async fn start(
    yaml: &str,
    vars: &[(&str, &str)],
    applied: &[(&str, Value)],
) -> (SocketAddr, String) {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    store.migrate().await.unwrap();
    let (token, secret) = BootstrapToken::generate().unwrap();
    let chain: Arc<dyn aigw_admin::AdminAuthenticator> =
        Arc::new(AuthChain::new().bearer(Arc::new(token)));
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let base = aigw_core::Config::from_yaml_with_env(yaml, vars.clone()).unwrap();
    let sources = ConfigSources::from_yaml_and_env(yaml, vars);
    let applied: BTreeMap<String, Value> = applied
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    let running = aigw_core::startup::apply_overrides(&base, &applied).unwrap();
    let admin = aigw_admin::router_with(AdminState::new(store, chain).with_startup(StartupAdmin {
        running,
        base,
        sources,
        report: StartupReport {
            enabled: true,
            applied,
            ..StartupReport::default()
        },
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, admin).await.unwrap() });
    (addr, secret)
}

async fn get(addr: SocketAddr, token: Option<&str>) -> (StatusCode, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder().uri(format!("http://{addr}/admin/api/v1/tls"));
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let res = client
        .request(req.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_status_shows_key_exchange_origin_and_counts() {
    // Standard: hybrid-preferred, zwei Listener ohne TLS.
    let (addr, token) = start("", &[], &[]).await;
    let (s, _) = get(addr, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    record_handshake(Direction::Outbound, Some("X25519MLKEM768"));
    let (s, v) = get(addr, Some(&token)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["keyExchange"], "hybrid-preferred");
    assert_eq!(v["origin"], "default");
    assert_eq!(
        v["groups"],
        json!(["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"])
    );
    assert_eq!(v["listeners"][0]["listener"], "data");
    assert_eq!(v["listeners"][0]["tls"], false);
    assert_eq!(v["listeners"][1]["listener"], "control");
    assert!(v["outbound"]["postQuantum"].as_u64().unwrap() >= 1, "{v}");
    assert!(v["outbound"]["groups"]["X25519MLKEM768"].as_u64().unwrap() >= 1);

    // YAML mit TLS am Listener: keine Dateipfade in der Antwort.
    let yaml = "server:\n  data:\n    tls:\n      cert_file: /etc/aigw/GEHEIM-PFAD.crt\n      key_file: /etc/aigw/GEHEIM-PFAD.key\ntls:\n  key_exchange: hybrid-only\n";
    let (addr, token) = start(yaml, &[], &[]).await;
    let (_, v) = get(addr, Some(&token)).await;
    assert_eq!(v["keyExchange"], "hybrid-only");
    assert_eq!(v["origin"], "yaml");
    assert_eq!(v["groups"], json!(["X25519MLKEM768"]));
    assert_eq!(v["listeners"][0]["tls"], true);
    assert!(!v.to_string().contains("GEHEIM-PFAD"), "{v}");

    // Umgebung.
    let (addr, token) = start("", &[("AIGW_TLS__KEY_EXCHANGE", "classic")], &[]).await;
    let (_, v) = get(addr, Some(&token)).await;
    assert_eq!(v["keyExchange"], "classic");
    assert_eq!(v["origin"], "env");

    // Override aus der UI: gilt für die Datenebene, die Steuerebene behält YAML/Umgebung (E34).
    let (addr, token) = start("", &[], &[("tls.key_exchange", json!("hybrid-only"))]).await;
    let (_, v) = get(addr, Some(&token)).await;
    assert_eq!(v["keyExchange"], "hybrid-only");
    assert_eq!(v["origin"], "override");
    assert_eq!(v["listeners"][0]["keyExchange"], "hybrid-only");
    assert_eq!(v["listeners"][1]["keyExchange"], "hybrid-preferred");
}
