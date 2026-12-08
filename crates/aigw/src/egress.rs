// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Verdrahtung des Egress-Proxys (AIGW-138) im Binary.
//!
//! - Anmeldung: dieselbe Snapshot-Prüfung wie die Datenebene (API-Keys inkl. Ablauf/Sperre,
//!   Access-Tokens von Workload-Identitäten über `auth.jwt`).
//! - **Laufkennung (AIGW-129/131):** [`RunServiceEgress`] verbindet den Proxy mit der
//!   Lauf-Kontrolle: Passwort = Laufkennung (`aigwr1.…`) → Lauf und sein Key; Zustand aus der
//!   Datenbank (`sensitive` ⇒ nur `egress.internal`); erlaubte externe Ziele setzen `tainted`;
//!   je Verbindung ein Lauf-Ereignis `egress`. Ohne Lauf-Kontrolle (`runs.enabled: false`)
//!   gilt [`aigw_egress::NoRuns`].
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

/// Laufkennung, Laufzustand und Ereignisse für den Egress-Proxy (AIGW-129/131/138).
#[derive(Debug)]
pub(crate) struct RunServiceEgress {
    pub(crate) runs: Arc<aigw_proxy::runs::RunService>,
    pub(crate) snapshot: aigw_core::snapshot::SnapshotHandle,
}

impl aigw_egress::RunControl for RunServiceEgress {
    fn resolve<'a>(
        &'a self,
        creds: &'a ProxyCredentials,
    ) -> BoxFuture<'a, Option<aigw_egress::RunBinding>> {
        Box::pin(async move {
            let token = creds.secret.trim();
            if !token.starts_with(&format!("{}.", aigw_core::runs::TOKEN_PREFIX)) {
                return None;
            }
            let claims = self.runs.verify_standalone(token).ok()?;
            let snap = self.snapshot.load();
            let k = snap
                .key_ids
                .get(&claims.api_key_id)
                .and_then(|h| snap.key(h))?;
            if !k.is_valid_at(time::OffsetDateTime::now_utc()) {
                return None;
            }
            Some(aigw_egress::RunBinding {
                run_id: claims.run_id.to_string(),
                principal: Principal {
                    key_id: k.key.id.to_string(),
                    key_name: k.key.metadata.name.clone(),
                    team: k.team.as_ref().map(|t| t.metadata.name.clone()),
                    organization: k.organization.as_ref().map(|o| o.metadata.name.clone()),
                },
            })
        })
    }

    fn state<'a>(&'a self, run_id: &'a str) -> BoxFuture<'a, aigw_egress::RunState> {
        Box::pin(async move {
            let Ok(id) = run_id.parse() else {
                return aigw_egress::RunState::default();
            };
            match self.runs.state_of(id).await {
                Ok(Some(r)) => aigw_egress::RunState {
                    tainted: r.tainted,
                    // Gesperrt oder unlesbar: wie `sensitive` behandeln (nur interne Ziele).
                    sensitive: r.sensitive || r.revoked,
                },
                Ok(None) => aigw_egress::RunState::default(),
                Err(e) => {
                    tracing::warn!(error = %e, "Egress: Laufzustand nicht lesbar – nur interne Ziele");
                    aigw_egress::RunState {
                        tainted: true,
                        sensitive: true,
                    }
                }
            }
        })
    }

    fn taint<'a>(&'a self, run_id: &'a str, host: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(id) = run_id.parse() else {
                return;
            };
            if let Err(e) = self
                .runs
                .set_flag_id(
                    id,
                    aigw_core::runs::RunFlag::Tainted,
                    "egress",
                    host,
                    None,
                    "egress",
                )
                .await
            {
                tracing::warn!(error = %e, "Egress: tainted nicht speicherbar");
            }
        })
    }

    fn record(&self, ev: aigw_egress::EgressEvent) {
        let Ok(id) = ev.run_id.parse() else {
            return;
        };
        let now = i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .unwrap_or(i64::MAX);
        // Span im Trace des Laufs (AIGW-139); Dauer als Attribut, da erst am Ende gemeldet.
        let run: aigw_core::resource::Id = id;
        let r = run.simple().to_string();
        drop(tracing::info_span!(
            target: aigw_core::observe::TRACE_TARGET,
            "egress",
            otel.name = "egress",
            otel.kind = "client",
            otel.run_id = r.as_str(),
            aigw.run_id = %run,
            server.address = ev.host.as_str(),
            server.port = u64::from(ev.port),
            http.request.method = ev.method.as_str(),
            aigw.egress.decision = ev.decision,
            aigw.egress.internal = ev.internal,
            aigw.egress.bytes_up = ev.bytes_up,
            aigw.egress.bytes_down = ev.bytes_down,
            aigw.egress.duration_ms = ev.duration_ms,
        ));
        let mut e = aigw_core::runs::RunEvent::new(id, aigw_core::runs::RunEventKind::Egress, now);
        e.server = Some("egress".into());
        e.tool = Some(format!("{}:{}", ev.host, ev.port));
        e.data = Some(serde_json::json!({
            "method": ev.method,
            "decision": ev.decision,
            "internal": ev.internal,
            "bytesUp": ev.bytes_up,
            "bytesDown": ev.bytes_down,
            "durationMs": ev.duration_ms,
        }));
        self.runs.note_event(e);
    }
}

/// Baut den Egress-Proxy (nur bei `egress.enabled`).
pub(crate) fn build(
    config: &aigw_core::Config,
    auth: SnapshotAuthenticator,
    runs: Option<Arc<dyn aigw_egress::RunControl>>,
    snapshot: aigw_core::snapshot::SnapshotHandle,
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
        .runs(runs.unwrap_or_else(|| Arc::new(aigw_egress::NoRuns)))
        // AIGW-144: `EgressPolicy`-Ressourcen aus dem Snapshot (Hot Reload).
        .policies(Arc::new(snapshot))
        .build()
        .map(Some)
        .map_err(|e| format!("egress: {e}"))
}
