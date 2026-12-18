// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! LiteLLM-kompatible Admin-API (AIGW-183, E58): stellt die Aufrufe eines KI-Desktop-Hubs
//! nach (Fähigkeitserkennung, Nutzer und Teams anlegen bzw. aktualisieren, persönliche Keys
//! mit Budget, Sperren, Neu-Erzeugen, Löschen, Tagesauswertung) und prüft die Abbildung auf
//! das Ressourcenmodell. SQLite und – mit `AIGW_TEST_POSTGRES_URL` – Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::sync::Arc;

use aigw_admin::AuthChain;
use aigw_admin::admin_keys::AdminKeyAuthenticator;
use aigw_admin::litellm::{LiteLlmState, router};
use aigw_core::resource::{
    Amount, ApiKeyState, BudgetPeriod, LimitMetric, Role, RoleBinding, TeamSpec, UserSpec, new_id,
};
use aigw_store::Store;
use aigw_store::admin_auth::AdminApiKeySpec;
use aigw_store::observe::{RollupCounts, RollupKey};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

struct Env {
    addr: std::net::SocketAddr,
    admin: String,
    viewer: String,
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Res {
    fn notices(&self) -> String {
        self.headers
            .get_all("x-aigw-notice")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

impl Env {
    async fn call_as(
        &self,
        token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Res {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.addr))
            .header("accept", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let body = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                Bytes::from(b.to_string())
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
        Res {
            status,
            headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        }
    }

    async fn post(&self, path: &str, body: Value) -> Res {
        self.call_as(Some(&self.admin), Method::POST, path, Some(body))
            .await
    }

    async fn get(&self, path: &str) -> Res {
        self.call_as(Some(&self.admin), Method::GET, path, None)
            .await
    }
}

async fn start(store: Store, read_only: bool) -> Env {
    store.migrate().await.unwrap();
    let key = |roles: Vec<RoleBinding>| AdminApiKeySpec {
        description: None,
        roles,
        expires_at: None,
    };
    let global = |role| RoleBinding {
        role,
        organization: None,
        team: None,
    };
    let admin = store
        .create_admin_api_key(
            "test",
            &format!("hub-{}", new_id().simple()),
            key(vec![global(Role::Admin)]),
        )
        .await
        .unwrap()
        .secret;
    let viewer = store
        .create_admin_api_key(
            "test",
            &format!("viewer-{}", new_id().simple()),
            key(vec![global(Role::Viewer)]),
        )
        .await
        .unwrap()
        .secret;
    let auth =
        Arc::new(AuthChain::new().bearer(Arc::new(AdminKeyAuthenticator::new(store.clone()))));
    let app = router(LiteLlmState {
        store,
        auth,
        calendar: Arc::new(aigw_billing::Calendar::utc()),
        organization: "litellm".into(),
        currency: "USD".into(),
        read_only,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        addr,
        admin,
        viewer,
    }
}

fn sha256_hex(s: &str) -> String {
    aigw_store::hash_api_key(s).to_hex()
}

fn today() -> String {
    let d = time::OffsetDateTime::now_utc().date();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

async fn scenario(store: Store) {
    let env = start(store.clone(), false).await;
    let day = today();

    // --- Anmeldung und Fähigkeitserkennung (wie litellm-check.ts) --------------------------
    let r = env
        .call_as(None, Method::POST, "/key/update", Some(json!({"key": "x"})))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(r.body["error"]["message"].is_string(), "{}", r.body);
    let r = env
        .call_as(Some("sk-aigw-admin-falsch"), Method::GET, "/key/info", None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Eigener Schlüssel: Admin-API-Key ist kein virtueller Key → 404 (Rolle bleibt unbekannt).
    let r = env.get("/key/info").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    // Leserecht auf die Tagesauswertung.
    let r = env
        .get(&format!(
            "/user/daily/activity?start_date={day}&end_date={day}&page=1&page_size=1"
        ))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["results"], json!([]));
    assert_eq!(r.body["metadata"]["has_more"], false);
    // Schreibprobe auf einen nicht vorhandenen Schlüssel: Admin → 404, Viewer → 403.
    let probe = json!({"key": "aidesk-probe-kein-schluessel"});
    let r = env.post("/key/update", probe.clone()).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    let r = env
        .call_as(Some(&env.viewer), Method::POST, "/key/update", Some(probe))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // Viewer darf lesen.
    let r = env
        .call_as(
            Some(&env.viewer),
            Method::GET,
            &format!("/user/daily/activity?start_date={day}&end_date={day}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // --- Team anlegen (upsertTeam) -----------------------------------------------------------
    let team_id = "hub:team-1";
    let r = env
        .get(&format!("/team/info?team_id={}", enc(team_id)))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    let r = env
        .post(
            "/team/new",
            json!({"team_id": team_id, "team_alias": "hub: Entwicklung", "max_budget": 20, "budget_duration": "7d"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["team_id"], team_id);
    assert_eq!(r.body["max_budget"], 20.0);
    assert_eq!(r.body["budget_duration"], "7d");
    let r = env
        .get(&format!("/team/info?team_id={}", enc(team_id)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["team_info"]["team_alias"], "hub: Entwicklung");
    let r = env
        .post(
            "/team/update",
            json!({"team_id": team_id, "team_alias": "hub: Entwicklung", "max_budget": 30, "budget_duration": "1mo"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["max_budget"], 30.0);
    // Abbildung: Team in der Organisation „litellm“ mit Monatsbudget.
    let teams = store.list::<TeamSpec>().await.unwrap();
    let team = teams
        .iter()
        .find(|t| t.spec.metadata.get("litellm.id").map(String::as_str) == Some(team_id))
        .unwrap();
    assert_eq!(team.spec.organization, "litellm");
    let tb = team.spec.budget.as_ref().unwrap();
    assert_eq!(tb.period, BudgetPeriod::Month);
    assert_eq!(tb.amount, Amount::from_nanos(30_000_000_000));
    // Doppelt anlegen → Fehler.
    let r = env.post("/team/new", json!({"team_id": team_id})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // --- Nutzer anlegen (upsertUser) -----------------------------------------------------------
    let uid = "hub:user-1";
    let r = env.get(&format!("/user/info?user_id={}", enc(uid))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = env
        .post(
            "/user/new",
            json!({"user_id": uid, "user_alias": "Anna", "user_email": "anna@example.org",
                   "max_budget": 5, "budget_duration": "1mo", "metadata": {"hub_user_id": "user-1"},
                   "auto_create_key": false, "send_invite_email": false, "user_role": "internal_user"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.get("key").is_none(), "{}", r.body);
    let r = env.get(&format!("/user/info?user_id={}", enc(uid))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let info = &r.body["user_info"];
    assert_eq!(info["user_role"], "internal_user");
    assert_eq!(info["user_email"], "anna@example.org");
    assert_eq!(info["max_budget"], 5.0);
    assert_eq!(info["budget_duration"], "1mo");
    assert_eq!(info["metadata"]["hub_user_id"], "user-1");
    assert!(
        info["metadata"].get("litellm.id").is_none(),
        "reservierte Metadaten verborgen"
    );
    // E-Mail eines anderen Nutzers → 409 „User with email … already exists“ (isEmailTaken).
    let r = env
        .post(
            "/user/new",
            json!({"user_id": "hub:user-2", "user_email": "ANNA@example.org", "user_alias": "Zweit",
                   "auto_create_key": false, "user_role": "internal_user"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    let msg = r.body["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("email") && msg.contains("already exists"),
        "{msg}"
    );
    // Rückfall des Hubs: ohne E-Mail anlegen.
    let r = env
        .post(
            "/user/new",
            json!({"user_id": "hub:user-2", "user_alias": "Zweit", "auto_create_key": false,
                   "user_role": "internal_user", "metadata": {"hub_email": "anna@example.org"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Aktualisieren: Budget, Limits, Modelle.
    let r = env
        .post(
            "/user/update",
            json!({"user_id": uid, "user_alias": "Anna B.", "max_budget": 6, "budget_duration": "1mo",
                   "soft_budget": 3, "tpm_limit": 10000, "rpm_limit": 60, "models": ["gpt-4o"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["user_alias"], "Anna B.");
    assert_eq!(r.body["soft_budget"], 3.0);
    assert_eq!(r.body["tpm_limit"], 10000);
    let users = store.list::<UserSpec>().await.unwrap();
    let anna = users
        .iter()
        .find(|u| u.spec.metadata.get("litellm.id").map(String::as_str) == Some(uid))
        .unwrap();
    let ub = anna.spec.budget.as_ref().unwrap();
    assert!(ub.hard_limit);
    assert_eq!(ub.amount, Amount::from_nanos(6_000_000_000));
    assert_eq!(ub.warn_at_percent, vec![50]);
    assert_eq!(anna.spec.allowed_models, vec!["gpt-4o".to_owned()]);
    assert!(
        anna.spec
            .limits
            .iter()
            .any(|l| l.metric == LimitMetric::Requests && l.limit == 60)
    );
    // Nicht unterstützte Dauer → klarer Fehler.
    let r = env
        .post(
            "/user/update",
            json!({"user_id": uid, "max_budget": 6, "budget_duration": "3h"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("budget_duration")
    );

    // --- Mitglied aufnehmen (addTeamMember) ----------------------------------------------------
    let member = json!({"team_id": team_id, "member": {"user_id": uid, "role": "user"}});
    let r = env.post("/team/member_add", member.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = env.post("/team/member_add", member).await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "schon Mitglied: {}",
        r.body
    );
    let r = env
        .get(&format!("/team/info?team_id={}", enc(team_id)))
        .await;
    assert_eq!(
        r.body["team_info"]["members_with_roles"][0]["user_id"], uid,
        "{}",
        r.body
    );
    let r = env.get(&format!("/user/info?user_id={}", enc(uid))).await;
    assert_eq!(r.body["user_info"]["teams"], json!([team_id]));

    // --- Persönlicher Key (generateKey) --------------------------------------------------------
    let alias = "hub:miefda:user-1:abcd1234";
    let r = env
        .post(
            "/key/generate",
            json!({"key_alias": alias, "user_id": uid, "team_id": team_id, "max_budget": 5,
                   "budget_duration": "1mo", "spend": 1.25,
                   "metadata": {"created_by": "KI-Desktop Hub", "hub_user_id": "user-1"},
                   "guardrails": ["x"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let key = r.body["key"].as_str().unwrap().to_owned();
    assert!(key.starts_with("sk-aigw-"), "{key}");
    let hash = sha256_hex(&key);
    assert_eq!(r.body["token"], hash);
    assert_eq!(r.body["key_alias"], alias);
    let n = r.notices();
    assert!(
        n.contains("fields-dropped") && n.contains("guardrails"),
        "{n}"
    );
    // Alias doppelt → Fehler.
    let r = env
        .post("/key/generate", json!({"key_alias": alias, "user_id": uid}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // Eigener Schlüsselwert → klarer Fehler.
    let r = env
        .post(
            "/key/generate",
            json!({"key": "sk-eigener", "user_id": uid}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // keyInfo (über Hash und Klartext): Startverbrauch übernommen.
    for k in [&hash, &key] {
        let r = env.get(&format!("/key/info?key={}", enc(k))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let i = &r.body["info"];
        assert_eq!(i["spend"], 1.25, "{i}");
        assert_eq!(i["max_budget"], 5.0);
        assert_eq!(i["blocked"], false);
        assert_eq!(i["team_id"], team_id);
        assert_eq!(i["user_id"], uid);
        assert!(i["expires"].is_null());
    }
    let stored = store
        .find_api_key_by_hash(&aigw_store::hash_api_key(&key))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.spec.user.as_deref(),
        Some(anna.metadata.name.as_str())
    );
    assert_eq!(
        stored.spec.team.as_deref(),
        Some(team.metadata.name.as_str())
    );
    assert_eq!(stored.spec.organization, "litellm");
    assert_eq!(stored.spec.metadata["created_by"], "KI-Desktop Hub");

    // updateKey: Team entfernen, Budget ändern, Ablauf setzen.
    let r = env
        .post(
            "/key/update",
            json!({"key": hash, "max_budget": 8, "budget_duration": "1mo", "team_id": null,
                   "duration": "30d"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = env.get(&format!("/key/info?key={hash}")).await;
    let i = &r.body["info"];
    assert_eq!(i["max_budget"], 8.0);
    assert!(i["team_id"].is_null(), "{i}");
    assert!(i["expires"].is_string(), "{i}");
    assert_eq!(i["spend"], 1.25, "Verbrauch bleibt im selben Zeitraum");

    // block/unblock.
    let r = env.post("/key/block", json!({"key": hash})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["blocked"], true);
    let k = store.get_api_key(&stored.metadata.name).await.unwrap();
    assert_eq!(k.status.state, ApiKeyState::Suspended);
    let r = env.post("/key/unblock", json!({"key": hash})).await;
    assert_eq!(r.body["blocked"], false);

    // regenerate: neuer Klartext, alter ungültig, Budgetstand bleibt (gleiche ID).
    let r = env
        .post(&format!("/key/{}/regenerate", enc(&hash)), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let key2 = r.body["key"].as_str().unwrap().to_owned();
    assert_ne!(key2, key);
    let hash2 = sha256_hex(&key2);
    assert_eq!(r.body["token"], hash2);
    assert_eq!(r.body["spend"], 1.25);
    let r = env.get(&format!("/key/info?key={hash}")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let regenerated = store
        .find_api_key_by_hash(&aigw_store::hash_api_key(&key2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(regenerated.id, stored.id);
    // Variante mit Körper.
    let r = env.post("/key/regenerate", json!({"key": key2})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let key3 = r.body["key"].as_str().unwrap().to_owned();
    let hash3 = sha256_hex(&key3);

    // Zweiter Nutzer mit eigenem Key (für den Filter der Tagesauswertung).
    let r = env
        .post(
            "/key/generate",
            json!({"key_alias": "hub:miefda:user-2:x", "user_id": "hub:user-2"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let other_hash = r.body["token"].as_str().unwrap().to_owned();
    let other = store
        .find_api_key_by_hash(&aigw_store::hash_api_key(r.body["key"].as_str().unwrap()))
        .await
        .unwrap()
        .unwrap();

    // --- Tagesauswertung -----------------------------------------------------------------------
    let now_ms =
        i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap();
    let bucket = now_ms / 60_000 * 60_000;
    let counts = |cost: i64, req: i64| RollupCounts {
        requests: req,
        errors: 1,
        input_tokens: 100 * req,
        output_tokens: 50 * req,
        cost,
        ..RollupCounts::default()
    };
    let rk = |key: &str, group: &str| RollupKey {
        bucket_start: bucket,
        api_key_id: key.to_owned(),
        team_id: String::new(),
        organization_id: String::new(),
        model_group: group.to_owned(),
        deployment_id: String::new(),
        error_class: String::new(),
        user_id: String::new(),
    };
    store
        .write_request_batch(
            &[],
            &[],
            &[
                (
                    rk(&stored.id.to_string(), "gpt-4o"),
                    counts(2_500_000_000, 2),
                ),
                (rk(&stored.id.to_string(), "claude"), counts(500_000_000, 1)),
                (
                    rk(&other.id.to_string(), "gpt-4o"),
                    counts(1_000_000_000, 1),
                ),
            ],
        )
        .await
        .unwrap();
    let r = env
        .get(&format!(
            "/user/daily/activity?start_date={day}&end_date={day}&user_id={}&page=1&page_size=1000",
            enc(uid)
        ))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let res = r.body["results"].as_array().unwrap();
    assert_eq!(res.len(), 1, "{}", r.body);
    let d = &res[0];
    assert_eq!(d["date"], day);
    assert_eq!(d["metrics"]["spend"], 3.0);
    assert_eq!(d["metrics"]["api_requests"], 3);
    assert_eq!(d["metrics"]["prompt_tokens"], 300);
    assert_eq!(d["metrics"]["completion_tokens"], 150);
    let k = &d["breakdown"]["api_keys"][&hash3];
    assert_eq!(k["metrics"]["spend"], 3.0, "{}", d);
    assert_eq!(k["metadata"]["key_alias"], alias);
    assert!(d["breakdown"]["api_keys"].get(&other_hash).is_none());
    let m = &d["breakdown"]["models"]["gpt-4o"];
    assert_eq!(m["metrics"]["spend"], 2.5);
    assert_eq!(m["api_key_breakdown"][&hash3]["metrics"]["api_requests"], 2);
    assert_eq!(r.body["metadata"]["total_pages"], 1);
    assert_eq!(r.body["metadata"]["has_more"], false);
    // Ohne Filter: beide Nutzer.
    let r = env
        .get(&format!(
            "/user/daily/activity?start_date={day}&end_date={day}"
        ))
        .await;
    let d = &r.body["results"][0];
    assert_eq!(d["metrics"]["spend"], 4.0, "{}", r.body);
    assert_eq!(
        d["breakdown"]["api_keys"][&other_hash]["metrics"]["spend"],
        1.0
    );
    // Ungültige Daten.
    let r = env
        .get("/user/daily/activity?start_date=2026-13-01&end_date=2026-12-01")
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Key ohne Budget: Verbrauch = Summe der Kosten.
    let r = env.get(&format!("/key/info?key={other_hash}")).await;
    assert_eq!(r.body["info"]["spend"], 1.0, "{}", r.body);

    // --- Löschen: Key widerrufen, Hash bleibt der Auswertung zugeordnet ----------------------
    let r = env
        .post("/key/delete", json!({"keys": [hash3, "unbekannt"]}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["deleted_keys"], json!([hash3]));
    let r = env.get(&format!("/key/info?key={hash3}")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let k = store.get_api_key(&stored.metadata.name).await.unwrap();
    assert_eq!(k.status.state, ApiKeyState::Revoked);
    let r = env
        .get(&format!(
            "/user/daily/activity?start_date={day}&end_date={day}&user_id={}",
            enc(uid)
        ))
        .await;
    assert_eq!(
        r.body["results"][0]["breakdown"]["api_keys"][&hash3]["metrics"]["spend"],
        3.0
    );

    // auto_create_key (Standard bei LiteLLM): Nutzer samt Key.
    let r = env
        .post("/user/new", json!({"user_id": "u3", "max_budget": 1}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["key"].as_str().unwrap().starts_with("sk-aigw-"));

    // Modus „nur YAML“: schreibende Routen gesperrt, lesende erlaubt.
    let ro = start(store.clone(), true).await;
    let r = ro.post("/team/new", json!({"team_id": "t9"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = ro
        .get(&format!("/team/info?team_id={}", enc(team_id)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

/// Prozentkodierung für Abfrageparameter.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
    let db = format!("aigw_litellm_test_{}", new_id().simple());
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
