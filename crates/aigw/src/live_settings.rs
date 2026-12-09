// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Laufzeit-Einstellungen im Binary (AIGW-144, `docs/konzept/19-lauf-kontrolle.md` §15).
//!
//! - [`spawn_settings`]: hört auf neue Snapshots und setzt die wirksamen Werte aus
//!   Startkonfiguration + `GatewaySettings` in die laufenden Komponenten (Lauf-Kontrolle,
//!   Prüfung auf `/mcp`, eingebaute Werkzeuge, Lauf-Traces). Weitere Instanzen erfahren
//!   Änderungen über den Reloader (Postgres `NOTIFY` bzw. Abfrage) – kein Neustart.
//! - [`SnapshotTargets`]: Ressourcen `Webhook` als zusätzliche Empfänger der
//!   Ereignis-Webhooks (zwischengespeichert je Snapshot-Version).
//! - [`Tester`]: „Test senden“ der Admin-API.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use aigw_core::runtime_settings::{GatewaySettingsSpec, RuntimeBase, WebhookSpec};
use aigw_core::snapshot::SnapshotHandle;

/// Komponenten, die Laufzeit-Einstellungen übernehmen.
pub(crate) struct Appliers {
    pub(crate) runs: Option<Arc<aigw_proxy::runs::RunService>>,
    pub(crate) guard: Arc<aigw_proxy::mcp::McpGuard>,
    pub(crate) gateway: Option<Arc<aigw_proxy::McpGateway>>,
    pub(crate) traces: aigw_observe::otel::TraceActivator,
}

/// Wendet die wirksamen Werte an; Fehler (sollten nach der Prüfung beim Schreiben nicht
/// vorkommen) lassen die betroffene Komponente auf ihrem bisherigen Stand.
pub(crate) fn apply(base: &RuntimeBase, spec: Option<&GatewaySettingsSpec>, a: &Appliers) {
    let eff = spec.map_or_else(|| base.clone(), |s| s.apply(base));
    if let Err(e) = eff.validate() {
        tracing::error!(error = %e, "GatewaySettings ungültig – bisherige Werte bleiben");
        return;
    }
    if let Some(r) = &a.runs {
        r.set_settings(aigw_proxy::runs::RunSettings::from(&eff.runs));
    }
    if let Err(e) = a.guard.reconfigure(&eff.guard, eff.runs.strict()) {
        tracing::error!(error = %e, "mcp.guard aus GatewaySettings ungültig – bisherige Werte bleiben");
    }
    if let Some(g) = &a.gateway {
        match aigw_mcp::builtin::Builtins::new(&eff.builtin) {
            Ok(b) => g.set_builtins(b),
            Err(e) => tracing::error!(error = %e, "mcp.builtin aus GatewaySettings ungültig"),
        }
    }
    a.traces.set_per_run(eff.traces_per_run);
}

/// Startet die Übernahme: sofort mit dem aktuellen Snapshot, danach bei jeder Änderung von
/// `GatewaySettings`.
pub(crate) fn spawn_settings(
    base: RuntimeBase,
    snapshot: SnapshotHandle,
    appliers: Appliers,
) -> tokio::task::JoinHandle<()> {
    // Erst abonnieren, dann lesen: keine Änderung zwischen Lesen und Warten verpassen.
    let mut rx = snapshot.subscribe();
    let mut last = snapshot.load().runtime.settings().cloned();
    if last.is_some() {
        tracing::info!("Laufzeit-Einstellungen aus GatewaySettings übernommen");
    }
    apply(&base, last.as_ref(), &appliers);
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let now = snapshot.load().runtime.settings().cloned();
            if now != last {
                tracing::info!("GatewaySettings geändert – Laufzeit-Einstellungen neu");
                apply(&base, now.as_ref(), &appliers);
                last = now;
            }
        }
    })
}

/// Ressourcen `Webhook` aus dem Snapshot als Empfänger (zwischengespeichert je Version).
#[derive(Debug)]
pub(crate) struct SnapshotTargets {
    pub(crate) client: aigw_webhook::WebhookClient,
    pub(crate) snapshot: SnapshotHandle,
    cache: Mutex<(i64, Arc<Vec<Arc<aigw_webhook::EventTarget>>>)>,
}

impl SnapshotTargets {
    pub(crate) fn new(client: aigw_webhook::WebhookClient, snapshot: SnapshotHandle) -> Self {
        Self {
            client,
            snapshot,
            cache: Mutex::new((i64::MIN, Arc::default())),
        }
    }

    fn build(&self) -> Vec<Arc<aigw_webhook::EventTarget>> {
        let snap = self.snapshot.load();
        let source: Arc<dyn aigw_webhook::CredentialSource> = Arc::new(self.snapshot.clone());
        snap.runtime
            .webhooks
            .iter()
            .filter(|w| w.spec.enabled)
            .filter_map(|w| {
                aigw_webhook::EventTarget::from_resource(
                    &self.client,
                    &w.metadata.name,
                    &w.spec,
                    Some(Arc::clone(&source)),
                )
                .inspect_err(|e| tracing::warn!(error = %e, "Webhook übersprungen"))
                .ok()
                .map(Arc::new)
            })
            .collect()
    }
}

impl aigw_webhook::TargetSource for SnapshotTargets {
    fn targets(&self) -> Arc<Vec<Arc<aigw_webhook::EventTarget>>> {
        let version = self.snapshot.version();
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if c.0 != version {
            *c = (version, Arc::new(self.build()));
        }
        Arc::clone(&c.1)
    }
}

/// „Test senden“ (Admin-API): ein Versuch mit Ereignis `webhook.test`.
#[derive(Debug)]
pub(crate) struct Tester {
    pub(crate) client: aigw_webhook::WebhookClient,
    pub(crate) snapshot: SnapshotHandle,
}

impl aigw_admin::runtime_settings::WebhookTester for Tester {
    fn test<'a>(
        &'a self,
        name: &'a str,
        spec: &'a WebhookSpec,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = aigw_admin::runtime_settings::WebhookTestResult> + Send + 'a>,
    > {
        Box::pin(async move {
            let started = Instant::now();
            let source: Arc<dyn aigw_webhook::CredentialSource> = Arc::new(self.snapshot.clone());
            let target = match aigw_webhook::EventTarget::from_resource(
                &self.client,
                name,
                spec,
                Some(source),
            ) {
                Ok(t) => t,
                Err(e) => {
                    return aigw_admin::runtime_settings::WebhookTestResult {
                        ok: false,
                        status: None,
                        error: Some(e),
                        signed: false,
                        duration_ms: 0,
                    };
                }
            };
            let ev = aigw_webhook::Event::new(
                "webhook.test",
                serde_json::json!({ "webhook": name, "message": "Testereignis von SymphonAI" }),
            );
            let d = aigw_webhook::deliver_once(&self.client, &target, &ev).await;
            aigw_admin::runtime_settings::WebhookTestResult {
                ok: d.ok(),
                status: d.status,
                error: d.error,
                signed: d.signed,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::time::Duration;

    use aigw_core::resource::{Object, ObjectMeta, new_id};
    use aigw_core::runtime_settings::RuntimeResources;
    use aigw_core::snapshot::{Snapshot, SnapshotParts};

    use super::*;

    fn snap(version: i64, spec: Option<GatewaySettingsSpec>) -> Snapshot {
        Snapshot::from_parts(SnapshotParts {
            version,
            runtime: RuntimeResources {
                gateway_settings: spec
                    .map(|s| Object {
                        id: new_id(),
                        metadata: ObjectMeta::named("default"),
                        spec: s,
                    })
                    .into_iter()
                    .collect(),
                ..RuntimeResources::default()
            },
            ..SnapshotParts::default()
        })
    }

    async fn until(f: impl Fn() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("Bedingung nicht erreicht");
    }

    /// AIGW-144: Änderungen an `GatewaySettings` wirken ohne Neustart; Zurücksetzen (Ressource
    /// gelöscht) stellt die Startwerte wieder her.
    #[tokio::test]
    async fn hot_reload_applies_and_resets() {
        let store = aigw_store::Store::connect("sqlite::memory:").await.unwrap();
        store.migrate().await.unwrap();
        let base = RuntimeBase::default();
        let runs = Arc::new(aigw_proxy::runs::RunService::new(
            aigw_proxy::runs::RunSettings::from(&base.runs),
            aigw_core::runs::RunSigner::new([("k".to_owned(), [5u8; 32])]),
            Arc::new(store),
        ));
        let guard = Arc::new(aigw_proxy::mcp::McpGuard::new(&base.guard, false).unwrap());
        let gateway = Arc::new(
            aigw_proxy::McpGateway::new(
                &aigw_core::config::McpConfig::default(),
                aigw_core::upstream::UpstreamPolicy::strict(),
            )
            .unwrap(),
        );
        let (_sub, traces) = aigw_observe::otel::test_subscriber();
        let handle = SnapshotHandle::new(snap(1, None));
        let task = spawn_settings(
            base.clone(),
            handle.clone(),
            Appliers {
                runs: Some(Arc::clone(&runs)),
                guard: Arc::clone(&guard),
                gateway: Some(Arc::clone(&gateway)),
                traces,
            },
        );
        assert!(!runs.settings().strict);
        assert!(!guard.masks_sensitive());
        assert!(gateway.builtins().web_fetch().is_none());

        let spec: GatewaySettingsSpec = serde_json::from_value(serde_json::json!({
            "runs": {"profile": "strict", "approvalTtlSecs": 120, "retentionDays": 3},
            "webFetch": {"enabled": true},
            "approvalStatus": {"maxWaitSecs": 5},
            "mcpGuard": {"injection": {"enabled": false}}
        }))
        .unwrap();
        handle.store(snap(2, Some(spec)));
        until(|| runs.settings().strict).await;
        let s = runs.settings();
        assert!(s.tainted_write && s.require_run);
        assert_eq!(s.approval_ttl_secs, 120);
        assert_eq!(s.retention_days, 3);
        // `sensitive_pii` folgt dem Profil strict.
        assert!(guard.masks_sensitive());
        assert!(guard.injection().is_none());
        assert!(gateway.builtins().web_fetch().is_some());
        assert_eq!(
            gateway
                .builtins()
                .approval_status()
                .map(|c| c.max_wait_secs),
            Some(5)
        );

        // Ressource gelöscht → Startwerte.
        handle.store(snap(3, None));
        until(|| !runs.settings().strict).await;
        assert_eq!(
            runs.settings().approval_ttl_secs,
            base.runs.approval_ttl_secs
        );
        assert!(!guard.masks_sensitive());
        assert!(guard.injection().is_some());
        assert!(gateway.builtins().web_fetch().is_none());
        task.abort();
    }
}
