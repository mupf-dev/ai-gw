// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Laufzeit-Ressourcen (AIGW-144): `GatewaySettings`, `EgressPolicy`, `Webhook` über GitOps
//! (Manifeste `aigw/v1alpha1`) und Repository – Snapshot vollständig und inkrementell,
//! Vorrang Umgebungsvariable > YAML-Datei > Standard und darüber die Ressource, Export ohne
//! Geheimnisse, Kaskade beim Löschen des Teams, Prüfungen. SQLite und – mit
//! `AIGW_TEST_POSTGRES_URL` – Postgres.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::BTreeMap;

use aigw_core::config::RunProfile;
use aigw_core::resource::{ObjectMeta, ResourceKind, new_id};
use aigw_core::runtime_settings::{
    EgressPolicySpec, GatewaySettingsSpec, RuntimeBase, SettingSource, WebhookSpec,
};
use aigw_store::gitops::{ApplyOptions, SecretSource, apply, export_yaml, parse_documents};
use aigw_store::{Incremental, Keyring, MasterKey, Store, load_incremental, load_snapshot};
use sqlx::AssertSqlSafe;

#[derive(Default)]
struct Env(BTreeMap<String, String>);

impl SecretSource for Env {
    fn env(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
    fn file(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }
}

const MANIFESTS: &str = r"
apiVersion: aigw/v1alpha1
kind: Organization
metadata: {name: acme}
spec: {}
---
apiVersion: aigw/v1alpha1
kind: Team
metadata: {name: dev}
spec: {organization: acme}
---
apiVersion: aigw/v1alpha1
kind: Secret
metadata: {name: hook-hmac}
spec:
  data:
    value: {valueFrom: {env: AIGW_SECRET_HOOK_HMAC}}
---
apiVersion: aigw/v1alpha1
kind: GatewaySettings
metadata: {name: default}
spec:
  runs: {profile: strict}
  webFetch: {enabled: true, denyDomains: [evil.example]}
---
apiVersion: aigw/v1alpha1
kind: EgressPolicy
metadata: {name: dev-pypi}
spec:
  scope: {level: team, target: dev}
  allow: [pypi.org, files.pythonhosted.org]
  deny: [evil.example]
---
apiVersion: aigw/v1alpha1
kind: Webhook
metadata: {name: ops}
spec:
  url: https://hooks.example.org/aigw
  events: [approval.requested, approval.decided, run.policy_denied]
  secret: {secret: hook-hmac}
";

fn env() -> Env {
    let mut e = Env::default();
    e.0.insert("AIGW_SECRET_HOOK_HMAC".into(), "hmac-geheim-123".into());
    e
}

async fn run(store: Store) {
    store.migrate().await.unwrap();
    let ring = Keyring::new(MasterKey::generate().unwrap().0);
    let docs = parse_documents(MANIFESTS).unwrap();
    let opts = ApplyOptions::default();
    apply(&store, &ring, &docs, &opts, &env()).await.unwrap();

    // --- Snapshot enthält die Ressourcen; Egress-Index vorberechnet --------------------------
    let snap = load_snapshot(&store, &ring).await.unwrap();
    let settings = snap.runtime.settings().cloned().expect("GatewaySettings");
    assert_eq!(settings.runs.profile, Some(RunProfile::Strict));
    assert_eq!(snap.runtime.webhooks.len(), 1);
    assert_eq!(snap.egress_policies.teams["dev"].allow.len(), 2);
    assert_eq!(snap.egress_policies.teams["dev"].deny, vec!["evil.example"]);

    // --- Vorrang: Umgebungsvariable > YAML > Standard, darüber die Ressource ----------------
    let cfg = aigw_core::Config::from_yaml_with_env(
        "runs:\n  approval_ttl_secs: 3600\n  retention_days: 7\n",
        [("AIGW_RUNS__APPROVAL_TTL_SECS".to_owned(), "600".to_owned())],
    )
    .unwrap();
    let base = RuntimeBase::from_config(&cfg);
    assert_eq!(base.runs.approval_ttl_secs, 600, "ENV überschreibt YAML");
    let eff = settings.apply(&base);
    assert!(eff.runs.strict(), "Ressource überschreibt YAML");
    assert!(
        eff.runs.tainted_write(),
        "taintedWrite folgt dem Profil der Ressource"
    );
    assert_eq!(eff.runs.approval_ttl_secs, 600, "leeres Feld = Startwert");
    assert_eq!(eff.runs.retention_days, 7);
    assert!(eff.builtin.web_fetch.enabled);
    let fields = GatewaySettingsSpec::fields(Some(&settings), &base);
    let f = |p: &str| fields.iter().find(|f| f.path == p).unwrap().clone();
    assert_eq!(f("runs.profile").source, SettingSource::Resource);
    assert_eq!(f("runs.approvalTtlSecs").source, SettingSource::Yaml);
    assert_eq!(f("runs.approvalTtlSecs").yaml, serde_json::json!(600));

    // --- Export: Manifeste mit Secret-Verweis, kein Klartext ---------------------------------
    let yaml = export_yaml(&store, aigw_store::gitops::ApiKeyMode::Ignore)
        .await
        .unwrap();
    assert!(yaml.contains("kind: GatewaySettings"), "{yaml}");
    assert!(yaml.contains("kind: EgressPolicy"));
    assert!(yaml.contains("kind: Webhook"));
    assert!(yaml.contains("hook-hmac"));
    assert!(!yaml.contains("hmac-geheim-123"), "Geheimnis im Export");
    // Export → Apply ist ein No-op.
    let again = apply(
        &store,
        &ring,
        &parse_documents(&yaml).unwrap(),
        &opts,
        &env(),
    )
    .await
    .unwrap();
    for c in again.plan.changes.iter().filter(|c| {
        matches!(
            c.kind,
            ResourceKind::GatewaySettings | ResourceKind::EgressPolicy | ResourceKind::Webhook
        )
    }) {
        assert_eq!(
            c.action,
            aigw_store::gitops::ChangeAction::Unchanged,
            "{c:?}"
        );
    }

    // --- Inkrementell = vollständig ------------------------------------------------------------
    let mut s2 = settings.clone();
    s2.runs.profile = Some(RunProfile::Compat);
    s2.runs.approval_ttl_secs = Some(120);
    store
        .update("test", ObjectMeta::named("default"), s2.clone())
        .await
        .unwrap();
    let mut w: WebhookSpec = store.get::<WebhookSpec>("ops").await.unwrap().spec;
    w.enabled = false;
    store
        .update("test", ObjectMeta::named("ops"), w)
        .await
        .unwrap();
    let inc = match load_incremental(&store, &ring, &snap, 1000).await.unwrap() {
        Incremental::Built { snapshot, .. } => *snapshot,
        other => panic!("inkrementell erwartet: {other:?}"),
    };
    let full = load_snapshot(&store, &ring).await.unwrap();
    assert_eq!(inc, full);
    assert_eq!(full.runtime.settings(), Some(&s2));
    assert!(!full.runtime.webhooks[0].spec.enabled);

    // --- Team löschen entfernt seine Egress-Regeln --------------------------------------------
    store
        .delete("test", ResourceKind::Team, "dev")
        .await
        .unwrap();
    assert!(store.get::<EgressPolicySpec>("dev-pypi").await.is_err());
    let inc2 = match load_incremental(&store, &ring, &full, 1000).await.unwrap() {
        Incremental::Built { snapshot, .. } => *snapshot,
        other => panic!("inkrementell erwartet: {other:?}"),
    };
    assert!(inc2.egress_policies.teams.is_empty());
    assert_eq!(inc2, load_snapshot(&store, &ring).await.unwrap());

    // --- Prüfungen wie beim Start / SSRF ------------------------------------------------------
    for m in [
        "apiVersion: aigw/v1alpha1\nkind: GatewaySettings\nmetadata: {name: other}\nspec: {}\n",
        "apiVersion: aigw/v1alpha1\nkind: GatewaySettings\nmetadata: {name: default}\nspec: {runs: {approvalTtlSecs: 5}}\n",
        "apiVersion: aigw/v1alpha1\nkind: Webhook\nmetadata: {name: intern}\nspec: {url: 'http://127.0.0.1:9/x'}\n",
        "apiVersion: aigw/v1alpha1\nkind: Webhook\nmetadata: {name: nosecret}\nspec: {url: 'https://x.example.org/', secret: {secret: fehlt}}\n",
        "apiVersion: aigw/v1alpha1\nkind: EgressPolicy\nmetadata: {name: g}\nspec: {scope: {level: model-group, target: x}}\n",
    ] {
        // Abgelehnt beim Lesen (Spezifikation) oder beim Planen (Name, Verweise, SSRF).
        let rejected = match parse_documents(m) {
            Err(_) => true,
            Ok(docs) => apply(&store, &ring, &docs, &opts, &env()).await.is_err(),
        };
        assert!(rejected, "nicht abgelehnt: {m}");
    }
    // Secret mit Webhook-Verweis lässt sich nicht löschen.
    assert!(
        store
            .delete("test", ResourceKind::Secret, "hook-hmac")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sqlite_in_memory() {
    run(Store::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test]
async fn postgres() {
    let Ok(base) = std::env::var("AIGW_TEST_POSTGRES_URL") else {
        eprintln!("AIGW_TEST_POSTGRES_URL nicht gesetzt – Postgres-Test übersprungen");
        return;
    };
    let db = format!("aigw_runtime_{}", new_id().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {db}")))
        .execute(&admin)
        .await
        .unwrap();
    let (prefix, _) = base.rsplit_once('/').expect("URL mit Datenbankpfad");
    let store = Store::connect(&format!("{prefix}/{db}")).await.unwrap();
    run(store.clone()).await;
    store.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
