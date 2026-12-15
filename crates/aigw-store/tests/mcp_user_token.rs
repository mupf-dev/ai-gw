// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-155 (Konzept 20 §8.3/§8.4, Stufe 4): Token-Speicher je (Nutzer, Server, Profil) im Store.
//!
//! - **Migrationstest 0024:** Datenbank bis Migration 0023 mit Nutzer und MCP-Server, migrieren –
//!   Bestand unverändert, neue Tabellen und Spalte `request_log.mcp_auth` nutzbar.
//! - Verschlüsselung mit AAD (vertauschte Zeilen entschlüsseln nicht), Ersetzen mit neuer ID,
//!   Lease genau einmal, Ergebnis nur mit eigener Lease, Zustände, Verbinden-Vorgang einmalig,
//!   DCR-Client, Rotation des Master-Keys, Löschen von Nutzer und Server löscht Tokens.
//!
//! SQLite (Datei) und – mit `AIGW_TEST_POSTGRES_URL` – Postgres (Wegwerf-Datenbank).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use aigw_core::resource::{
    McpServerSpec, ObjectMeta, ResourceKind, SecretString, UserSpec, new_id,
};
use aigw_store::mcp_tokens::{
    McpConnectionStatus, McpOAuthClientRow, McpOAuthState, McpTokenSecret, McpUserTokenQuery,
    NewMcpUserToken,
};
use aigw_store::observe::{McpAuthRow, RequestLogRow};
use aigw_store::{Keyring, MasterKey, Store};
use serde_json::json;
use sqlx::AssertSqlSafe;

const ACTOR: &str = "test";

fn ring() -> Keyring {
    let (master, _) = MasterKey::generate().unwrap();
    Keyring::new(master)
}

fn secret(access: &str, refresh: Option<&str>) -> McpTokenSecret {
    McpTokenSecret {
        access_token: access.into(),
        refresh_token: refresh.map(str::to_owned),
        token_type: Some("Bearer".into()),
    }
}

async fn exec(url: &str, sql: &str) {
    if url.starts_with("sqlite:") {
        let p = sqlx::SqlitePool::connect(url).await.unwrap();
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&p)
            .await
            .unwrap();
    } else {
        let p = sqlx::PgPool::connect(url).await.unwrap();
        sqlx::query(AssertSqlSafe(sql.to_owned()))
            .execute(&p)
            .await
            .unwrap();
    }
}

async fn scenario(store: &Store, url: &str) {
    // Bestand bis 0023.
    store.migrate_until(23).await.unwrap();
    let spec: McpServerSpec = serde_json::from_value(json!({
        "url": "https://mcp.example.org/mcp",
        "auth": {"method": "static", "secret": {"name": "x"}}
    }))
    .unwrap();
    store
        .create(ACTOR, ObjectMeta::named("github"), spec.clone())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    assert_eq!(
        store.get::<McpServerSpec>("github").await.unwrap().spec,
        spec,
        "Bestand unverändert"
    );
    // Nutzer erst nach der vollständigen Migration (die Spalten aus 0028 kennt der Stand 0023
    // noch nicht, AIGW-183).
    for u in ["anna", "bob"] {
        store
            .create(ACTOR, ObjectMeta::named(u), UserSpec::default())
            .await
            .unwrap();
    }

    let ring = ring();
    let anna = store.get::<UserSpec>("anna").await.unwrap().id;
    let bob = store.get::<UserSpec>("bob").await.unwrap().id;
    let server = store.get::<McpServerSpec>("github").await.unwrap().id;
    let t0 = 1_767_225_600_000;
    let new = |user, profile: &str, s: McpTokenSecret| NewMcpUserToken {
        user_id: user,
        server_id: server,
        profile: profile.into(),
        method: "oauth2-user".into(),
        issuer: Some("https://as.example.org".into()),
        client_id: Some("gh-app".into()),
        scopes: Some("repo".into()),
        config_hash: "h1".into(),
        access_expires_at: Some(t0 + 3_600_000),
        secret: s,
    };
    let a = store
        .put_mcp_user_token(
            &ring,
            &new(anna, "default", secret("at-a", Some("rt-a"))),
            t0,
        )
        .await
        .unwrap();
    assert_eq!(a.status, McpConnectionStatus::Connected);
    assert!(a.has_refresh && a.version == 1);
    let b = store
        .put_mcp_user_token(&ring, &new(bob, "default", secret("at-b", None)), t0)
        .await
        .unwrap();
    let (row, s) = store
        .load_mcp_user_token(&ring, "anna", "github", "default")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.id, s.access_token.as_str()), (a.id, "at-a"));
    assert_eq!(s.refresh_token.as_deref(), Some("rt-a"));
    assert!(!format!("{s:?}").contains("at-a"), "Debug ohne Tokens");
    // Chiffrat im Klartext nicht lesbar.
    let raw_hit = if url.starts_with("sqlite:") {
        let p = sqlx::SqlitePool::connect(url).await.unwrap();
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM mcp_user_token WHERE instr(ciphertext, 'at-a') > 0",
        )
        .fetch_one(&p)
        .await
        .unwrap()
    } else {
        0
    };
    assert_eq!(raw_hit, 0);

    // AAD: vertauschte Zeilen entschlüsseln nicht.
    exec(
        url,
        &format!(
            "UPDATE mcp_user_token SET key_id = (SELECT key_id FROM mcp_user_token WHERE id = '{a}'), \
             nonce = (SELECT nonce FROM mcp_user_token WHERE id = '{a}'), \
             ciphertext = (SELECT ciphertext FROM mcp_user_token WHERE id = '{a}') WHERE id = '{b}'",
            a = a.id,
            b = b.id
        ),
    )
    .await;
    assert!(
        store
            .load_mcp_user_token(&ring, "bob", "github", "default")
            .await
            .is_err()
    );
    // Ersetzen: neue ID, alte Zeile weg.
    let b2 = store
        .put_mcp_user_token(&ring, &new(bob, "default", secret("at-b2", None)), t0)
        .await
        .unwrap();
    assert_ne!(b2.id, b.id);
    assert!(store.get_mcp_user_token(b.id).await.unwrap().is_none());

    // Lease genau einmal; Ergebnis nur mit eigener Lease und passender Version.
    assert!(
        store
            .try_lease_mcp_user_token(a.id, 1, "i1", t0, t0 + 30_000)
            .await
            .unwrap()
    );
    assert!(
        !store
            .try_lease_mcp_user_token(a.id, 1, "i2", t0 + 1, t0 + 30_001)
            .await
            .unwrap()
    );
    assert!(
        !store
            .save_refreshed_mcp_user_token(&ring, &a, "i2", &secret("x", None), None, None, t0)
            .await
            .unwrap()
    );
    assert!(
        store
            .save_refreshed_mcp_user_token(
                &ring,
                &a,
                "i1",
                &secret("at-a2", Some("rt-a2")),
                Some(t0 + 7_200_000),
                Some("repo read:org"),
                t0 + 10,
            )
            .await
            .unwrap()
    );
    let (row, s) = store
        .load_mcp_user_token_by_id(&ring, a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.version, s.access_token.as_str()), (2, "at-a2"));
    assert_eq!(row.scopes.as_deref(), Some("repo read:org"));
    assert!(row.refresh_lease_until.is_none());
    // Abgelaufene Lease einer anderen Instanz kann übernommen werden.
    assert!(
        store
            .try_lease_mcp_user_token(a.id, 2, "i1", t0, t0 + 1)
            .await
            .unwrap()
    );
    assert!(
        store
            .try_lease_mcp_user_token(a.id, 2, "i2", t0 + 2, t0 + 30_000)
            .await
            .unwrap()
    );
    store
        .record_mcp_user_token_failure(a.id, "i2", "token_endpoint_unavailable", t0 + 3)
        .await
        .unwrap();
    let row = store.get_mcp_user_token(a.id).await.unwrap().unwrap();
    assert_eq!(row.failures, 1);
    assert_eq!(
        row.last_error.as_deref(),
        Some("token_endpoint_unavailable")
    );

    // Zustände, Weckruf.
    let mut rx = store.subscribe_mcp_token_signals();
    assert!(
        store
            .set_mcp_user_token_status(
                a.id,
                McpConnectionStatus::Expired,
                Some("invalid_grant"),
                t0
            )
            .await
            .unwrap()
    );
    assert_eq!(rx.recv().await.unwrap(), a.id);
    let list = store
        .list_mcp_user_tokens(&McpUserTokenQuery {
            status: Some(McpConnectionStatus::Expired),
            ..McpUserTokenQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].user, "anna");
    let changed = store
        .mark_mcp_user_tokens_changed("github", "default", "h2", t0)
        .await
        .unwrap();
    assert_eq!(
        changed,
        vec![b2.id],
        "nur verbundene mit anderem Fingerabdruck"
    );
    assert_eq!(store.count_mcp_user_tokens().await.unwrap().len(), 2);

    // Verbinden-Vorgang: einmalig, Ablauf.
    let st = |exp: i64| McpOAuthState {
        user_id: anna,
        server_id: server,
        profile: "default".into(),
        issuer: "https://as.example.org".into(),
        client_id: "gh-app".into(),
        config_hash: "h1".into(),
        verifier: SecretString::new("verifier-123"),
        scopes: Some("repo".into()),
        return_to: None,
        created_at: t0,
        expires_at: exp,
    };
    store
        .put_mcp_oauth_state(&ring, "hash-1", &st(t0 + 600_000))
        .await
        .unwrap();
    let got = store
        .take_mcp_oauth_state(&ring, "hash-1", t0 + 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.verifier.expose(), "verifier-123");
    assert_eq!(got.scopes.as_deref(), Some("repo"));
    assert!(
        store
            .take_mcp_oauth_state(&ring, "hash-1", t0 + 2)
            .await
            .unwrap()
            .is_none(),
        "einmalig"
    );
    store
        .put_mcp_oauth_state(&ring, "hash-2", &st(t0 + 10))
        .await
        .unwrap();
    assert!(
        store
            .take_mcp_oauth_state(&ring, "hash-2", t0 + 11)
            .await
            .unwrap()
            .is_none(),
        "abgelaufen"
    );

    // DCR-Client (Secret verschlüsselt).
    let c = McpOAuthClientRow {
        client_id: "dyn-1".into(),
        auth_method: "client_secret_basic".into(),
        client_secret: Some(SecretString::new("dyn-secret")),
        secret_expires_at: None,
    };
    store
        .put_mcp_oauth_client(&ring, server, "https://as", "https://gw/cb", &c, t0)
        .await
        .unwrap();
    let back = store
        .mcp_oauth_client(&ring, server, "https://as", "https://gw/cb")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.client_id, "dyn-1");
    assert_eq!(back.client_secret.unwrap().expose(), "dyn-secret");

    // request_log.mcp_auth (Migration 0024).
    let id = new_id().to_string();
    let log = RequestLogRow {
        id: id.clone(),
        at: t0,
        endpoint: "mcp".into(),
        status: 200,
        mcp_auth: Some(McpAuthRow {
            method: "oauth2-user".into(),
            profile: Some("default".into()),
            binding: None,
            identity: "user".into(),
            user: Some("anna".into()),
            ..McpAuthRow::default()
        }),
        ..RequestLogRow::default()
    };
    store.write_request_batch(&[&log], &[], &[]).await.unwrap();
    let back = store.get_request_log(&id).await.unwrap().unwrap();
    assert_eq!(back.mcp_auth, log.mcp_auth);

    // Löschen von Nutzer bzw. Server löscht Tokens und Vorgänge.
    store
        .put_mcp_oauth_state(&ring, "hash-3", &st(t0 + 600_000))
        .await
        .unwrap();
    store
        .delete(ACTOR, ResourceKind::User, "anna")
        .await
        .unwrap();
    assert!(store.get_mcp_user_token(a.id).await.unwrap().is_none());
    assert!(store.get_mcp_user_token(b2.id).await.unwrap().is_some());
    store
        .delete(ACTOR, ResourceKind::McpServer, "github")
        .await
        .unwrap();
    assert!(store.get_mcp_user_token(b2.id).await.unwrap().is_none());
}

/// Rotation: Tokens, die mit einem früheren Key verschlüsselt sind, werden neu verschlüsselt.
async fn rotation(store: &Store) {
    store.migrate().await.unwrap();
    store
        .create(ACTOR, ObjectMeta::named("carl"), UserSpec::default())
        .await
        .unwrap();
    let spec: McpServerSpec =
        serde_json::from_value(json!({"url": "https://mcp2.example.org/mcp"})).unwrap();
    store
        .create(ACTOR, ObjectMeta::named("gl"), spec)
        .await
        .unwrap();
    let user = store.get::<UserSpec>("carl").await.unwrap().id;
    let server = store.get::<McpServerSpec>("gl").await.unwrap().id;
    let old_bytes = MasterKey::random_bytes().unwrap();
    let old = Keyring::new(MasterKey::from_bytes(&old_bytes).unwrap());
    store
        .put_mcp_user_token(
            &old,
            &NewMcpUserToken {
                user_id: user,
                server_id: server,
                profile: "default".into(),
                method: "user-token".into(),
                issuer: None,
                client_id: None,
                scopes: None,
                config_hash: "user-token".into(),
                access_expires_at: None,
                secret: secret("pat-carl", None),
            },
            1,
        )
        .await
        .unwrap();
    let (new_key, _) = MasterKey::generate().unwrap();
    let both = Keyring::new(new_key).with_previous(MasterKey::from_bytes(&old_bytes).unwrap());
    assert_eq!(store.rotate_mcp_tokens(&both).await.unwrap(), 1);
    assert_eq!(store.rotate_mcp_tokens(&both).await.unwrap(), 0);
    let (_, s) = store
        .load_mcp_user_token(&both, "carl", "gl", "default")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.access_token, "pat-carl");
    // Ohne den alten Key ist das Token jetzt mit dem neuen lesbar, mit dem alten allein nicht.
    assert!(
        store
            .load_mcp_user_token(&old, "carl", "gl", "default")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sqlite_file() {
    let dir = std::env::temp_dir().join(format!("aigw-mcp-token-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}/aigw.db?mode=rwc", dir.display());
    let store = Store::connect(&url).await.unwrap();
    scenario(&store, &url).await;
    rotation(&store).await;
    store.close().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_token_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let url = format!("{prefix}/{db}");
    let store = Store::connect(&url).await.unwrap();
    scenario(&store, &url).await;
    rotation(&store).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
