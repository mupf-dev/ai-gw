// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Verdrahtung des Egress-Proxys (AIGW-138) im Binary.
//!
//! - Anmeldung: dieselbe Snapshot-Prüfung wie die Datenebene (API-Keys inkl. Ablauf/Sperre,
//!   Access-Tokens von Workload-Identitäten über `auth.jwt`).
//! - **Andockstelle Laufkennung (AIGW-129/131/139):** `runs` ist vorerst
//!   [`aigw_egress::NoRuns`]; nach dem Merge der Laufkennung hier eine Implementierung von
//!   [`aigw_egress::RunControl`] auf Run-Tokens, Laufzustand und Ereignistabelle einsetzen.
//! - **Andockstelle Rollen (AIGW-135):** gestartet wird nur bei `egress.enabled`; mit
//!   `server.roles` kommt die Rolle `egress` hinzu (Start nur, wenn die Rolle aktiv ist).

use std::sync::Arc;

use aigw_egress::auth::BoxFuture;
use aigw_egress::{EgressAuth, Principal, ProxyCredentials};
use aigw_proxy::{ApiKey, Authenticator as _, KeySource, SnapshotAuthenticator};

/// API-Key-/Token-Prüfung über den Konfigurations-Snapshot.
#[derive(Debug)]
pub(crate) struct SnapshotEgressAuth(pub(crate) SnapshotAuthenticator);

impl EgressAuth for SnapshotEgressAuth {
    fn authenticate<'a>(&'a self, creds: &'a ProxyCredentials) -> BoxFuture<'a, Option<Principal>> {
        Box::pin(async move {
            let key = ApiKey {
                source: KeySource::Bearer,
                secret: creds.secret.clone(),
            };
            self.0.prepare(Some(&key)).await;
            let ctx = self.0.authenticate(Some(&key)).ok()?;
            let k = ctx.key?;
            Some(Principal {
                key_id: k.key.id.to_string(),
                key_name: k.key.metadata.name.clone(),
                team: k.team.as_ref().map(|t| t.metadata.name.clone()),
                organization: k.organization.as_ref().map(|o| o.metadata.name.clone()),
            })
        })
    }
}

/// Baut den Egress-Proxy (nur bei `egress.enabled`).
pub(crate) fn build(
    config: &aigw_core::Config,
    auth: SnapshotAuthenticator,
) -> Result<Option<aigw_egress::EgressServer>, String> {
    // Nur mit Rolle `egress` (AIGW-135, Standard aktiv) **und** `egress.enabled`.
    if !config.egress.enabled || !config.server.roles.egress() {
        if config.egress.enabled {
            tracing::info!(
                "Egress-Proxy: egress.enabled, aber Rolle egress fehlt in server.roles – nicht gestartet"
            );
        }
        return Ok(None);
    }
    aigw_egress::EgressServer::builder(&config.egress)
        .auth(Arc::new(SnapshotEgressAuth(auth)))
        .runs(Arc::new(aigw_egress::NoRuns))
        .build()
        .map(Some)
        .map_err(|e| format!("egress: {e}"))
}
