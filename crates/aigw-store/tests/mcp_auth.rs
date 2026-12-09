// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! AIGW-154 (Konzept 20 §8/§15, Stufe 2): Upstream-Anmeldung der MCP-Server im Store.
//!
//! - **Migrationstest 0023 mit Bestandsdaten:** Datenbank bis Migration 0022, MCP-Server im
//!   Altweg (`secret`) per SQL, migrieren – der Server liest sich unverändert (ohne `auth`), der
//!   Snapshot löst das Secret wie bisher auf, der Export bleibt ohne Diff-Rauschen.
//! - Profile und Bindungen: Speichern/Lesen, eine Bindung je (Server, Ebene, Ziel), Löschen des
//!   Teams bzw. Servers nimmt Bindungen mit, Snapshot enthält die Bindungen.
//! - GitOps-Rundreise mit Profilen und Bindungen; Prüfungen (Profil existiert, Secret-Feld,
//!   Token-Ziele für Managed Identity).
//!
//! SQLite (Datei) und – mit `AIGW_TEST_POSTGRES_URL` – Postgres (Wegwerf-Datenbank).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;

use aigw_core::config::McpTokenTarget;
use aigw_core::resource::{
    ApiKeySpec, McpCredentialBindingSpec, McpServerSpec, ObjectMeta, OrganizationSpec,
    ResourceKind, Scope, ScopeLevel, SecretRef, SecretSpec, TeamSpec, new_id,
};
use aigw_store::gitops::{ApiKeyMode, ApplyOptions, apply, export_yaml, parse_documents};
use aigw_store::{Backend, Keyring, MasterKey, Store, StoreError, load_snapshot};
use serde_json::json;
use sqlx::AssertSqlSafe;

const ACTOR: &str = "test";

enum Raw {
    Sqlite(sqlx::SqlitePool),
    Postgres(sqlx::PgPool),
}

impl Raw {
    async fn exec(&self, sql: &str) {
        match self {
            Self::Sqlite(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .execute(p)
                .await
                .map(drop),
            Self::Postgres(p) => sqlx::query(AssertSqlSafe(sql.to_owned()))
                .execute(p)
                .await
                .map(drop),
        }
        .unwrap();
    }

    fn now(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "1767225600000",
            Self::Postgres(_) => "now()",
        }
    }

    fn yes(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "1",
            Self::Postgres(_) => "TRUE",
        }
    }
}

fn ring() -> Keyring {
    let (master, _) = MasterKey::generate().unwrap();
    Keyring::new(master)
}

/// Bestand bis Migration 0022: Organisation, Team, Key, Secret und ein MCP-Server im Altweg.
async fn legacy(store: &Store, raw: &Raw, ring: &Keyring) {
    store.migrate_until(22).await.unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("acme"),
            OrganizationSpec::default(),
        )
        .await
        .unwrap();
    store
        .create(
            ACTOR,
            ObjectMeta::named("platform"),
            TeamSpec {
                organization: "acme".into(),
                ..TeamSpec::default()
            },
        )
        .await
        .unwrap();
    store
        .create_api_key(
            ACTOR,
            ObjectMeta::named("k1"),
            ApiKeySpec {
                organization: "acme".into(),
                team: Some("platform".into()),
                ..ApiKeySpec::default()
            },
        )
        .await
        .unwrap();
    store
        .create_secret(
            ACTOR,
            ring,
            ObjectMeta::named("gh-pat"),
            SecretSpec {
                description: None,
                data: BTreeMap::from([
                    ("apiKey".to_owned(), SecretRef::value("alt-token")),
                    ("ci".to_owned(), SecretRef::value("ci-token")),
                ]),
            },
        )
        .await
        .unwrap();
    let now = raw.now();
    raw.exec(&format!(
        "INSERT INTO mcp_server (id, name, labels, url, transport, enabled, settings, created_at, \
         updated_at, secret_id) VALUES ('{id}', 'github', '{{}}', 'https://mcp.example.org/mcp', \
         'streamable-http', {yes}, '{{}}', {now}, {now}, (SELECT id FROM secret WHERE name = 'gh-pat'))",
        id = new_id(),
        yes = raw.yes(),
    ))
    .await;
}

async fn migration_and_bindings(store: &Store, ring: &Keyring) {
    store.migrate().await.unwrap();
    // Altobjekt unverändert: Altweg, ohne Profile.
    let s = store.get::<McpServerSpec>("github").await.unwrap();
    assert_eq!(s.spec.secret.as_deref(), Some("gh-pat"));
    assert!(s.spec.auth.is_none());
    assert!(s.spec.auth_profiles.is_empty());
    let snap = load_snapshot(store, ring).await.unwrap();
    let ctx = &snap.mcp_servers["github"];
    assert_eq!(
        ctx.credential
            .as_ref()
            .unwrap()
            .get("apiKey")
            .unwrap()
            .expose(),
        "alt-token"
    );
    // Export ohne Diff-Rauschen (keine neuen Felder).
    let exported = export_yaml(store, ApiKeyMode::Ignore).await.unwrap();
    assert!(exported.contains("secret: gh-pat"), "{exported}");
    assert!(!exported.contains("authProfiles"), "{exported}");
    assert!(!exported.contains("auth:"), "{exported}");

    // Profile anlegen (neue Form ersetzt den Altweg).
    let mut spec = s.spec.clone();
    spec.secret = None;
    spec.auth = Some(
        serde_json::from_value(
            json!({"method": "static", "secret": {"name": "gh-pat", "field": "apiKey"}}),
        )
        .unwrap(),
    );
    spec.auth_profiles = serde_json::from_value(json!({
        "ci": {"method": "static", "secret": {"name": "gh-pat", "field": "ci"},
            "assignableTo": [{"level": "team", "target": "platform"}]}
    }))
    .unwrap();
    store
        .update(ACTOR, ObjectMeta::named("github"), spec.clone())
        .await
        .unwrap();
    let back = store.get::<McpServerSpec>("github").await.unwrap();
    assert_eq!(back.spec, spec);

    // Bindung Team → Profil ci; zweite Bindung auf dieselbe Ebene → Konflikt.
    let binding = McpCredentialBindingSpec {
        server: "github".into(),
        subject: Scope {
            level: ScopeLevel::Team,
            target: Some("platform".into()),
        },
        profile: Some("ci".into()),
        auth: None,
    };
    store
        .create(ACTOR, ObjectMeta::named("gh-platform"), binding.clone())
        .await
        .unwrap();
    let dup = store
        .create(ACTOR, ObjectMeta::named("gh-platform-2"), binding.clone())
        .await
        .unwrap_err();
    assert!(matches!(dup, StoreError::Conflict(_)), "{dup:?}");
    // Weder Profil noch eigene Anmeldung → ungültig.
    let mut none = binding.clone();
    none.profile = None;
    assert!(
        store
            .create(ACTOR, ObjectMeta::named("gh-none"), none)
            .await
            .is_err()
    );
    // Ebene global → ungültig.
    let mut global = binding.clone();
    global.subject = Scope::global();
    assert!(
        store
            .create(ACTOR, ObjectMeta::named("gh-global"), global)
            .await
            .is_err()
    );
    let read = store
        .get::<McpCredentialBindingSpec>("gh-platform")
        .await
        .unwrap();
    assert_eq!(read.spec, binding);
    let snap = load_snapshot(store, ring).await.unwrap();
    assert_eq!(snap.mcp_credential_bindings.len(), 1);
    assert_eq!(snap.mcp_credential_bindings[0].spec, binding);

    // Team löschen nimmt die Bindung mit (cascade=remove wie bei Freigaben).
    store
        .create(
            ACTOR,
            ObjectMeta::named("tmp-team"),
            TeamSpec {
                organization: "acme".into(),
                ..TeamSpec::default()
            },
        )
        .await
        .unwrap();
    let mut tmp = binding.clone();
    tmp.subject.target = Some("tmp-team".into());
    store
        .create(ACTOR, ObjectMeta::named("gh-tmp"), tmp)
        .await
        .unwrap();
    store
        .delete(ACTOR, ResourceKind::Team, "tmp-team")
        .await
        .unwrap();
    assert!(
        store
            .get::<McpCredentialBindingSpec>("gh-tmp")
            .await
            .is_err()
    );
}

async fn gitops_roundtrip(store: &Store, ring: &Keyring) {
    let yaml = "\
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: docs}
spec:
  url: 'https://docs.example.org/mcp'
  auth:
    method: oauth2-client-credentials
    authorizationServer: {discovery: none, tokenEndpoint: 'https://auth.example.org/token'}
    client: {clientId: gateway, secret: {name: gh-pat, field: apiKey}}
    scopes: [docs.read]
  authProfiles:
    mi:
      method: entra-managed-identity
      scope: 'api://docs-mcp/.default'
---
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: docs-platform}
spec: {server: docs, subject: {level: team, target: platform}, profile: mi}
";
    let docs = parse_documents(yaml).unwrap();
    let opts = ApplyOptions {
        api_keys: ApiKeyMode::Ignore,
        ..ApplyOptions::default()
    };
    // E47: Managed Identity ohne Eintrag in mcp.auth.token_targets → abgelehnt.
    assert!(
        apply(
            store,
            ring,
            &docs,
            &opts,
            &aigw_store::gitops::ProcessSecrets
        )
        .await
        .is_err()
    );
    let opts = ApplyOptions {
        mcp_token_targets: vec![McpTokenTarget {
            scope_prefix: "api://docs-mcp/".into(),
            hosts: vec!["docs.example.org".into()],
        }],
        ..opts
    };
    let r = apply(
        store,
        ring,
        &docs,
        &opts,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .unwrap();
    assert!(r.applied, "{}", r.plan.to_text(true));
    let exported = export_yaml(store, ApiKeyMode::Ignore).await.unwrap();
    assert!(
        exported.contains("kind: McpCredentialBinding"),
        "{exported}"
    );
    assert!(
        exported.contains("method: oauth2-client-credentials"),
        "{exported}"
    );
    assert!(!exported.contains("alt-token"), "{exported}");
    // Erneutes Anwenden ändert nichts, der Export bleibt stabil (Geheimnisse nur als Verweise).
    let r = apply(
        store,
        ring,
        &docs,
        &opts,
        &aigw_store::gitops::ProcessSecrets,
    )
    .await
    .unwrap();
    assert!(!r.plan.has_changes(), "{}", r.plan.to_text(true));
    assert_eq!(
        export_yaml(store, ApiKeyMode::Ignore).await.unwrap(),
        exported
    );
    // Ungültig: unbekanntes Profil, fehlendes Secret-Feld, unbekanntes Verfahren.
    for bad in [
        "kind: McpCredentialBinding\nmetadata: {name: bad}\nspec: {server: docs, subject: {level: team, target: platform}, profile: nope}",
        "kind: McpServer\nmetadata: {name: bad}\nspec: {url: 'https://x.example.org/mcp', auth: {method: static, secret: {name: gh-pat, field: fehlt}}}",
        "kind: McpServer\nmetadata: {name: bad}\nspec: {url: 'https://x.example.org/mcp', auth: {method: oauth2-user}}",
    ] {
        let y = format!("apiVersion: aigw/v1alpha1\n{bad}\n");
        let rejected = match parse_documents(&y) {
            Err(_) => true,
            Ok(docs) => apply(
                store,
                ring,
                &docs,
                &opts,
                &aigw_store::gitops::ProcessSecrets,
            )
            .await
            .is_err(),
        };
        assert!(rejected, "{bad}");
    }
}

#[tokio::test]
async fn sqlite_file() {
    let dir = std::env::temp_dir().join(format!("aigw-mcp-auth-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}/aigw.db?mode=rwc", dir.display());
    let ring = ring();
    let old = Store::connect(&url).await.unwrap();
    assert_eq!(old.backend(), Backend::Sqlite);
    let raw = Raw::Sqlite(sqlx::SqlitePool::connect(&url).await.unwrap());
    legacy(&old, &raw, &ring).await;
    old.close().await;
    let store = Store::connect(&url).await.unwrap();
    migration_and_bindings(&store, &ring).await;
    gitops_roundtrip(&store, &ring).await;
    store.close().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_test_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let url = format!("{prefix}/{db}");
    let ring = ring();
    let old = Store::connect(&url).await.unwrap();
    assert_eq!(old.backend(), Backend::Postgres);
    let raw = Raw::Postgres(sqlx::PgPool::connect(&url).await.unwrap());
    legacy(&old, &raw, &ring).await;
    old.close().await;
    let store = Store::connect(&url).await.unwrap();
    migration_and_bindings(&store, &ring).await;
    gitops_roundtrip(&store, &ring).await;
    if let Raw::Postgres(p) = raw {
        p.close().await;
    }
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
