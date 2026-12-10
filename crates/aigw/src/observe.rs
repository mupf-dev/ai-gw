// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Beobachtung starten: Request-Log (AIGW-43), Prometheus-Metriken (AIGW-44), OTLP-Traces und
//! -Logs (AIGW-45), OTLP-Metriken nach den GenAI-Semantic-Conventions (AIGW-149); `/metrics`
//! der Steuerebene.

use std::sync::Arc;
use std::time::Duration;

use aigw_core::Config;
use aigw_core::observe::RequestObserver;
use aigw_core::snapshot::SnapshotHandle;
use aigw_observe::otel::{
    GenAiMetrics, GenAiMetricsObserver, MetricsExporter, OtlpLogExporter, OtlpMetrics,
    TraceActivator, TraceExporter,
};
use aigw_observe::{GatewayMetrics, ObserveBuilder, ObserveHandle, ObserveMetrics};
use aigw_store::{ReloadMetrics, Store};
use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

/// Laufende Beobachtung.
#[derive(Debug)]
pub(crate) struct Observe {
    pub(crate) log: ObserveHandle,
    pub(crate) otlp_metrics: Arc<OtlpMetrics>,
    pub(crate) traces: Option<TraceExporter>,
    /// OTLP-Metriken (AIGW-149): Aggregation und Export.
    pub(crate) genai: Option<(Arc<GenAiMetrics>, MetricsExporter)>,
}

impl Observe {
    /// Beobachter für den Proxy: OTLP-Metriken (falls aktiv), Gateway-Metriken, Request-Log.
    pub(crate) fn observer(&self) -> Arc<dyn RequestObserver> {
        let next = self.log.observer();
        match &self.genai {
            Some((m, _)) => Arc::new(GenAiMetricsObserver::new(Arc::clone(m), next)),
            None => next,
        }
    }

    /// Exportiert gepufferte Spans und Metriken und leert das Request-Log.
    pub(crate) async fn shutdown(self) -> bool {
        let traces_ok = match self.traces {
            Some(t) => t.shutdown(Duration::from_secs(5)).await,
            None => true,
        };
        let log_ok = self.log.shutdown().await;
        let metrics_ok = match self.genai {
            Some((_, e)) => e.shutdown(Duration::from_secs(5)).await,
            None => true,
        };
        traces_ok && log_ok && metrics_ok
    }
}

/// Startet Request-Log, Metriken und – falls konfiguriert – den OTLP-Export.
pub(crate) fn start(
    config: &Config,
    store: &Store,
    traces: &TraceActivator,
) -> Result<Observe, Box<dyn std::error::Error>> {
    let otlp = &config.observe.otlp;
    let otlp_metrics = Arc::new(OtlpMetrics::default());
    let mut builder = ObserveBuilder::new(config.observe.clone()).store(store.clone());
    if otlp.logs_active() {
        builder = builder.exporter(Arc::new(OtlpLogExporter::new(
            otlp,
            Arc::clone(&otlp_metrics),
        )?));
    }
    let traces = if otlp.traces_active() {
        Some(traces.activate(otlp, Arc::clone(&otlp_metrics))?)
    } else {
        None
    };
    let genai = if otlp.metrics_active() {
        let m = Arc::new(GenAiMetrics::new(otlp.metrics.max_series));
        let e = MetricsExporter::start(otlp, Arc::clone(&m), Arc::clone(&otlp_metrics))?;
        Some((m, e))
    } else {
        None
    };
    let log = builder.start();
    tracing::info!(
        payload = config.observe.payload.as_str(),
        request_log = config.observe.request_log,
        jsonl = config.observe.jsonl.enabled,
        metrics = config.observe.metrics.enabled,
        otlp_traces = otlp.traces_active(),
        otlp_logs = otlp.logs_active(),
        otlp_metrics = otlp.metrics_active(),
        otlp_content = otlp.content.as_str(),
        otlp_endpoint = %otlp.endpoint,
        sampling_ratio = otlp.traces.sampling_ratio.get(),
        "Beobachtung gestartet"
    );
    Ok(Observe {
        log,
        otlp_metrics,
        traces,
        genai,
    })
}

/// Quellen für `/metrics`.
#[derive(Debug, Clone)]
pub(crate) struct MetricsSources {
    pub(crate) log: Arc<ObserveMetrics>,
    pub(crate) gateway: Option<Arc<GatewayMetrics>>,
    pub(crate) otlp: Arc<OtlpMetrics>,
    pub(crate) snapshot: SnapshotHandle,
    pub(crate) reload: Arc<ReloadMetrics>,
    /// Ereignis-Webhooks (AIGW-61), falls konfiguriert.
    pub(crate) events: Option<Arc<aigw_webhook::EventMetrics>>,
    /// Antwort-Cache (AIGW-39/40).
    pub(crate) cache: Option<Arc<aigw_cache::ResponseCache>>,
    /// Plugin-Kette: `aigw_plugin_failmode_triggered_total` (F148).
    pub(crate) plugins: Option<Arc<aigw_plugins::PluginMetrics>>,
    /// Verbindungen der Listener: `aigw_server_*` (S-32, AIGW-80).
    pub(crate) server: Option<ServerMetricsSource>,
    /// Tool-Richtlinien und Tool-Inventar (AIGW-87).
    pub(crate) tools: Option<Arc<aigw_proxy::tools::ToolMetrics>>,
    /// Egress-Proxy: `aigw_egress_*` (AIGW-138).
    pub(crate) egress: Option<Arc<aigw_egress::EgressMetrics>>,
    /// Rollen der Instanz: `aigw_server_role{role}` (AIGW-135; llm, mcp, egress).
    pub(crate) roles: Option<aigw_core::config::ServerRoles>,
    /// Lauf-Kontrolle: `aigw_run_*` (AIGW-129/131).
    pub(crate) runs: Option<Arc<aigw_proxy::runs::RunMetrics>>,
    /// Prüfung auf `/mcp`: `aigw_mcp_guard_*`, `aigw_mcp_injection_signals_total` (AIGW-134).
    pub(crate) mcp_guard: Option<Arc<aigw_proxy::mcp::McpGuardMetrics>>,
    /// MCP-Upstream-Anmeldung: `aigw_mcp_auth_*`, `aigw_mcp_upstream_connections` (AIGW-154).
    pub(crate) mcp_gateway: Option<Arc<aigw_proxy::McpGateway>>,
    /// Verbindungen je Nutzer: `aigw_mcp_user_connections{server,status}` (AIGW-157).
    pub(crate) mcp_connections: Option<Arc<aigw_admin::mcp_connections::McpConnections>>,
    /// Startup-Overrides: `aigw_startup_overrides_*` (AIGW-145).
    pub(crate) startup: Option<aigw_core::startup::StartupReport>,
    /// WASM-Plugins: `aigw_wasm_*` (AIGW-63).
    #[cfg(feature = "wasm")]
    pub(crate) wasm: Option<Arc<aigw_wasm::WasmMetrics>>,
}

/// Verbindungsmetriken der Listener für `/metrics`.
#[derive(Debug, Clone)]
pub(crate) struct ServerMetricsSource {
    pub(crate) metrics: Arc<crate::serve::ServerMetrics>,
    /// Getrennter Steuer-Listener (sonst nur `listener="data"`).
    pub(crate) with_control: bool,
}

impl MetricsSources {
    fn render(&self) -> String {
        let mut out = String::with_capacity(16 * 1024);
        if let Some(g) = &self.gateway {
            g.render_prometheus(&mut out);
        }
        aigw_observe::prom::render_snapshot(&mut out, self.snapshot.version(), &self.reload);
        self.log.render_prometheus(&mut out);
        self.otlp.render_prometheus(&mut out);
        if let Some(e) = &self.events {
            e.render_prometheus(&mut out);
        }
        if let Some(c) = &self.cache {
            c.render_prometheus(&mut out);
        }
        if let Some(p) = &self.plugins {
            p.render_prometheus(&mut out);
        }
        if let Some(s) = &self.server {
            s.metrics.render_prometheus(&mut out, s.with_control);
        }
        if let Some(t) = &self.tools {
            t.render_prometheus(&mut out);
        }
        if let Some(e) = &self.egress {
            e.render_prometheus(&mut out);
        }
        if let Some(r) = &self.roles {
            render_roles(&mut out, r);
        }
        if let Some(r) = &self.runs {
            r.render_prometheus(&mut out);
        }
        if let Some(g) = &self.mcp_guard {
            g.render_prometheus(&mut out);
        }
        if let Some(g) = &self.mcp_gateway {
            g.render_auth_prometheus(&mut out);
        }
        if let Some(c) = &self.mcp_connections {
            c.render_prometheus(&mut out);
        }
        if let Some(s) = &self.startup {
            crate::startup_overrides::render_prometheus(&mut out, s);
        }
        #[cfg(feature = "wasm")]
        if let Some(w) = &self.wasm {
            w.render_prometheus(&mut out);
        }
        out
    }
}

/// `aigw_server_role{role="llm|mcp"}` 1/0 (AIGW-135).
fn render_roles(out: &mut String, roles: &aigw_core::config::ServerRoles) {
    use aigw_core::config::ServerRole;
    out.push_str(
        "# HELP aigw_server_role Rollen dieser Instanz (server.roles): 1 = aktiv.\n\
         # TYPE aigw_server_role gauge\n",
    );
    for r in [ServerRole::Llm, ServerRole::Mcp, ServerRole::Egress] {
        out.push_str(&format!(
            "aigw_server_role{{role=\"{}\"}} {}\n",
            r.as_str(),
            u8::from(roles.has(r))
        ));
    }
}

/// Router mit `GET /metrics` (Prometheus-Textformat 0.0.4) für die Steuerebene.
pub(crate) fn metrics_router(sources: MetricsSources) -> Router {
    let sources = Arc::new(sources);
    Router::new().route(
        "/metrics",
        get(move || {
            let sources = Arc::clone(&sources);
            async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    sources.render(),
                )
                    .into_response()
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aigw_core::config::{ServerRole, ServerRoles};

    #[test]
    fn roles_gauge() {
        let mut out = String::new();
        render_roles(&mut out, &ServerRoles::only(&[ServerRole::Mcp]));
        assert!(out.contains("aigw_server_role{role=\"llm\"} 0\n"), "{out}");
        assert!(out.contains("aigw_server_role{role=\"mcp\"} 1\n"), "{out}");
        assert!(
            out.contains("aigw_server_role{role=\"egress\"} 0\n"),
            "{out}"
        );
    }
}
