// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Startup-Overrides beim Start übernehmen (AIGW-145, `aigw_core::startup`).
//!
//! Vor dem Aufbau der Laufzeit liest eine kurze eigene Verbindung die gespeicherten Overrides
//! (Migration 0021) und wendet sie auf die Startkonfiguration an. Durch YAML/Umgebung gesetzte
//! Werte gewinnen; ungültige oder nicht lesbare Overrides brechen den Start nie ab – es gelten
//! die YAML-Werte, mit Warnung im Log, Metrik `aigw_startup_overrides_invalid` und Banner in der
//! Admin-UI.

use std::time::Duration;

use aigw_core::Config;
use aigw_core::startup::{ConfigSources, IgnoreReason, StartupReport};
use aigw_store::Store;
use aigw_store::startup::StartupOverrides;

/// Höchstdauer für das Lesen der Overrides (danach Start mit YAML-Werten).
const READ_TIMEOUT: Duration = Duration::from_secs(5);

async fn read(base: &Config) -> Result<StartupOverrides, String> {
    let work = async {
        let store = Store::connect_with(&base.store)
            .await
            .map_err(|e| e.to_string())?;
        let out = async {
            store.migrate().await?;
            store.startup_overrides().await
        }
        .await
        .map_err(|e| e.to_string());
        store.close().await;
        out
    };
    tokio::time::timeout(READ_TIMEOUT, work)
        .await
        .map_err(|_| "Zeitüberschreitung".to_owned())?
}

/// Startkonfiguration mit Overrides; nie ein Fehler.
pub(crate) async fn resolve(base: &Config, sources: &ConfigSources) -> (Config, StartupReport) {
    let stored = match read(base).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "Startup-Overrides nicht lesbar – Start mit den Werten aus YAML/Umgebung");
            return (
                base.clone(),
                StartupReport {
                    enabled: base.admin.ui_startup_overrides,
                    error: Some(format!("Startup-Overrides nicht lesbar: {e}")),
                    ..StartupReport::default()
                },
            );
        }
    };
    let (config, report) =
        aigw_core::startup::resolve(base, sources, &stored.values, stored.revision);
    log(&report);
    (config, report)
}

fn log(report: &StartupReport) {
    for i in &report.ignored {
        match i.reason {
            IgnoreReason::Deployment => tracing::info!(
                path = %i.path,
                "Startup-Override ignoriert: Wert durch YAML/Umgebung festgelegt (Configuration as Code hat Vorrang)"
            ),
            IgnoreReason::Disabled => tracing::info!(
                path = %i.path,
                "Startup-Override ignoriert: admin.ui_startup_overrides ist false"
            ),
            IgnoreReason::NotOverridable => tracing::warn!(
                path = %i.path,
                "Startup-Override ignoriert: Wert ist nicht (mehr) per Admin-UI änderbar"
            ),
        }
    }
    if let Some(e) = &report.error {
        tracing::warn!(
            error = %e,
            revision = report.revision,
            "UNGÜLTIGE Startup-Overrides – Start mit den Werten aus YAML/Umgebung; bitte in der \
             Admin-UI (Einstellungen → Startkonfiguration) korrigieren"
        );
    } else if !report.applied.is_empty() {
        tracing::info!(
            revision = report.revision,
            paths = ?report.applied.keys().collect::<Vec<_>>(),
            "Startup-Overrides aus der Admin-UI angewandt"
        );
    }
}

/// Start mit Overrides fehlgeschlagen: zurück auf die YAML-Werte.
pub(crate) fn fall_back(report: &mut StartupReport, what: &str, err: &dyn std::fmt::Display) {
    tracing::error!(
        error = %err,
        paths = ?report.applied.keys().collect::<Vec<_>>(),
        "{what} mit Startup-Overrides fehlgeschlagen – weiter mit den Werten aus YAML/Umgebung"
    );
    report.error = Some(format!(
        "{what} mit Startup-Overrides fehlgeschlagen: {err}"
    ));
    report.applied.clear();
}

/// `aigw_startup_overrides_*` für `/metrics`.
pub(crate) fn render_prometheus(out: &mut String, report: &StartupReport) {
    out.push_str(&format!(
        "# HELP aigw_startup_overrides_applied Beim Start angewandte Startup-Overrides (Admin-UI).\n\
         # TYPE aigw_startup_overrides_applied gauge\n\
         aigw_startup_overrides_applied {}\n\
         # HELP aigw_startup_overrides_ignored Gespeicherte, aber nicht angewandte Startup-Overrides (YAML/Umgebung hat Vorrang oder abgeschaltet).\n\
         # TYPE aigw_startup_overrides_ignored gauge\n\
         aigw_startup_overrides_ignored {}\n\
         # HELP aigw_startup_overrides_invalid 1 = Startup-Overrides ungültig oder nicht lesbar, Start mit YAML-Werten.\n\
         # TYPE aigw_startup_overrides_invalid gauge\n\
         aigw_startup_overrides_invalid {}\n",
        report.applied.len(),
        report.ignored.len(),
        u8::from(report.error.is_some()),
    ));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::collections::BTreeMap;

    fn sqlite(dir: &std::path::Path) -> Config {
        let mut c = Config::default();
        c.store.url = format!("sqlite://{}?mode=rwc", dir.join("aigw.db").display());
        c
    }

    #[tokio::test]
    async fn invalid_override_starts_with_yaml_values() {
        let dir = std::env::temp_dir().join(format!(
            "aigw-startup-{}",
            aigw_core::resource::new_id().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let base = sqlite(&dir);
        let store = Store::connect_with(&base.store).await.unwrap();
        store.migrate().await.unwrap();
        let stored: BTreeMap<String, serde_json::Value> =
            [("runs.sync_interval_ms".to_owned(), serde_json::json!(5))].into();
        store
            .put_startup_overrides("t", &stored, None)
            .await
            .unwrap();
        store.close().await;
        let (cfg, report) = resolve(&base, &ConfigSources::default()).await;
        assert_eq!(cfg.runs.sync_interval_ms, base.runs.sync_interval_ms);
        assert!(report.error.is_some());
        let mut out = String::new();
        render_prometheus(&mut out, &report);
        assert!(out.contains("aigw_startup_overrides_invalid 1\n"), "{out}");

        // Gültiger Override wird angewandt.
        let store = Store::connect_with(&base.store).await.unwrap();
        let ok: BTreeMap<String, serde_json::Value> =
            [("runs.sync_interval_ms".to_owned(), serde_json::json!(250))].into();
        store.put_startup_overrides("t", &ok, None).await.unwrap();
        store.close().await;
        let (cfg, report) = resolve(&base, &ConfigSources::default()).await;
        assert_eq!(cfg.runs.sync_interval_ms, 250);
        assert!(report.error.is_none());
        assert_eq!(report.revision, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unreadable_store_starts_with_yaml_values() {
        let mut base = Config::default();
        base.store.url = "sqlite:///nonexistent-dir-aigw/x.db".into();
        let (cfg, report) = resolve(&base, &ConfigSources::default()).await;
        assert_eq!(cfg, base);
        assert!(report.error.unwrap().contains("nicht lesbar"));
    }
}
