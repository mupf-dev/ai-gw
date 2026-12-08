// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Prüfung von Tool-Argumenten und -Ergebnissen auf `/mcp tools/call` (AIGW-134,
//! `docs/konzept/19-lauf-kontrolle.md` §9).
//!
//! - **Plugin-Kette:** Bindungen mit `spec.mcp` (Server-/Tool-Muster,
//!   [`aigw_plugins::PluginIndex::mcp_chain`]) prüfen die Argumente mit ihren Anfrage-Haken und
//!   das Ergebnis mit ihren Antwort-Haken. Texte (String-Blätter der Argumente; `text`-Inhalte,
//!   eingebettete Ressourcen mit `text` und alle Strings in `structuredContent` des
//!   Ergebnisses) werden dafür als Textteile einer IR-Nachricht dargestellt und nach der Kette
//!   an dieselben Stellen zurückgeschrieben – vorhandene Guardrails (auch WASM) arbeiten
//!   unverändert.
//! - **PII-Maskierung** der Ergebnisse von Werkzeugen mit `source: sensitive`
//!   (`mcp.guard.sensitive_pii`, Plugin `pii` mit `direction: output`), als innerstes Glied –
//!   alle Bindungen sehen nur maskierte Werte.
//! - **Injection-Erkennung** auf Ergebnissen (`mcp.guard.injection`, Heuristik von
//!   `prompt-filter`): **nur Signal** – Lauf `tainted` (vor der Auslieferung, fail closed),
//!   Lauf-Ereignis `injection-signal`, Metrik, Webhook `run.injection_signal`; mit
//!   `action: block` zusätzlich Ergebnis zurückhalten. Entscheidungen der Lauf-Kontrolle
//!   bleiben metadatenbasiert (§5); die Erkennung kann sie nur verschärfen (über `tainted`),
//!   nie lockern.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aigw_core::config::{InjectionAction, McpGuardConfig};
use aigw_core::ir::{
    ApiError, ChatRequest, ChatResponse, Choice, Content, Message, Part, PartKind, Role, StopReason,
};
use aigw_core::observe::{GuardrailHits, PluginCalls};
use aigw_core::resource::Id;
use aigw_core::runs::{RunEvent, RunEventKind, RunFlag, ToolClass, ToolSource};
use aigw_core::wire::WireFormat;
use aigw_plugins::{
    CallInfo, Chain, Entry, FailMode, Flow, Meta, PluginFactory as _, ReqCtx, RespCtx,
    ResponseHeaders,
};
use axum::http::HeaderMap;
use serde::Serialize;
use serde_json::{Value, json};

use crate::auth::AuthContext;
use crate::runs::{RunCtx, RunService};

/// Name der eingebauten Bindung für `mcp.guard.sensitive_pii`.
pub const SENSITIVE_PII_BINDING: &str = "mcp-guard:sensitive-pii";
/// Webhook-Ereignis einer erkannten Injection.
pub const INJECTION_EVENT: &str = "run.injection_signal";

/// Gemeldete Injection (Webhook `run.injection_signal`, ohne Inhalte).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InjectionReport {
    /// Lauf (fehlt ohne Laufkennung).
    pub run_id: Option<Id>,
    /// API-Key.
    pub api_key_id: Option<Id>,
    /// Team.
    pub team_id: Option<Id>,
    /// Organisation.
    pub organization_id: Option<Id>,
    /// Server.
    pub server: String,
    /// Tool.
    pub tool: String,
    /// Erkannte Signale (z. B. `ignore_instructions`).
    pub signals: Vec<&'static str>,
    /// Wirkung (`signal` | `block`).
    pub action: &'static str,
    /// Einstufung.
    pub source: &'static str,
    /// Wirkung des Tools laut Einstufung.
    pub effect: &'static str,
    /// Request-ID.
    pub request_id: String,
}

/// Empfänger erkannter Injections (Webhook).
pub type InjectionHook = Arc<dyn Fn(&InjectionReport) + Send + Sync>;

/// Zähler (`/metrics`).
#[derive(Debug, Default)]
pub struct McpGuardMetrics {
    args_modified: AtomicU64,
    args_blocked: AtomicU64,
    results_modified: AtomicU64,
    results_blocked: AtomicU64,
    injection_signal: AtomicU64,
    injection_block: AtomicU64,
    state_errors: AtomicU64,
}

fn inc(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

impl McpGuardMetrics {
    /// Prometheus-Textformat.
    pub fn render_prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# HELP aigw_mcp_guard_total Geprüfte Tool-Argumente/-Ergebnisse auf /mcp mit Wirkung (AIGW-134).\n\
             # TYPE aigw_mcp_guard_total counter\n\
             aigw_mcp_guard_total{{direction=\"arguments\",outcome=\"modified\"}} {}\n\
             aigw_mcp_guard_total{{direction=\"arguments\",outcome=\"blocked\"}} {}\n\
             aigw_mcp_guard_total{{direction=\"result\",outcome=\"modified\"}} {}\n\
             aigw_mcp_guard_total{{direction=\"result\",outcome=\"blocked\"}} {}\n\
             # HELP aigw_mcp_injection_signals_total Mögliche Prompt-Injection in Tool-Ergebnissen (nur Signal).\n\
             # TYPE aigw_mcp_injection_signals_total counter\n\
             aigw_mcp_injection_signals_total{{action=\"signal\"}} {}\n\
             aigw_mcp_injection_signals_total{{action=\"block\"}} {}\n\
             # HELP aigw_mcp_guard_state_errors_total Laufzustand nach Injection-Signal nicht speicherbar (Ergebnis zurückgehalten).\n\
             # TYPE aigw_mcp_guard_state_errors_total counter\n\
             aigw_mcp_guard_state_errors_total {}",
            g(&self.args_modified),
            g(&self.args_blocked),
            g(&self.results_modified),
            g(&self.results_blocked),
            g(&self.injection_signal),
            g(&self.injection_block),
            g(&self.state_errors),
        );
    }
}

/// Regeln der Prüfung (austauschbar, AIGW-144).
struct GuardRules {
    /// `pii` für Ergebnisse `sensitive`r Werkzeuge (`None` = aus).
    sensitive_pii: Option<Arc<Entry>>,
    /// Injection-Erkennung (`None` = aus).
    injection: Option<(InjectionAction, Vec<ToolSource>)>,
}

impl GuardRules {
    fn new(cfg: &McpGuardConfig, strict: bool) -> Result<Self, String> {
        let sensitive_pii = if cfg.sensitive_pii.enabled(strict) {
            let plugin = aigw_plugins::builtin::pii::Factory
                .build(&cfg.sensitive_pii.plugin_config())
                .map_err(|e| format!("mcp.guard.sensitive_pii.config: {e}"))?;
            Some(Arc::new(
                Entry::new(SENSITIVE_PII_BINDING, plugin)
                    .with_order(i32::MAX)
                    .with_fail_mode(FailMode::Closed),
            ))
        } else {
            None
        };
        let injection = cfg
            .injection
            .enabled
            .then(|| (cfg.injection.action, cfg.injection.sources.clone()));
        Ok(Self {
            sensitive_pii,
            injection,
        })
    }
}

/// Einstellungen der Prüfung (aus `mcp.guard`, zur Laufzeit über `GatewaySettings`
/// austauschbar), je Instanz.
pub struct McpGuard {
    rules: arc_swap::ArcSwap<GuardRules>,
    metrics: Arc<McpGuardMetrics>,
    hook: Option<InjectionHook>,
}

impl fmt::Debug for McpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.rules.load();
        f.debug_struct("McpGuard")
            .field("sensitive_pii", &r.sensitive_pii.is_some())
            .field("injection", &r.injection)
            .finish_non_exhaustive()
    }
}

impl Default for McpGuard {
    /// Standard: Injection-Signal an, PII-Maskierung aus (Profil `compat`).
    fn default() -> Self {
        Self::new(&McpGuardConfig::default(), false)
            .unwrap_or_else(|_| unreachable!("Standardkonfiguration ist gültig"))
    }
}

impl McpGuard {
    /// Aus `mcp.guard`; `strict` = `runs.profile: strict` (schaltet `sensitive_pii` ohne
    /// Angabe ein). Fehler bei ungültiger `pii`-Konfiguration (Startabbruch).
    pub fn new(cfg: &McpGuardConfig, strict: bool) -> Result<Self, String> {
        Ok(Self {
            rules: arc_swap::ArcSwap::from_pointee(GuardRules::new(cfg, strict)?),
            metrics: Arc::default(),
            hook: None,
        })
    }

    /// Ersetzt die Regeln (AIGW-144, Hot Reload über `GatewaySettings`); Zähler und Webhook
    /// bleiben. Laufende Aufrufe behalten die Regeln, mit denen sie begonnen haben.
    pub fn reconfigure(&self, cfg: &McpGuardConfig, strict: bool) -> Result<(), String> {
        self.rules.store(Arc::new(GuardRules::new(cfg, strict)?));
        Ok(())
    }

    /// Maskierung `sensitive`r Ergebnisse aktiv?
    pub fn masks_sensitive(&self) -> bool {
        self.rules.load().sensitive_pii.is_some()
    }

    /// Injection-Erkennung (Wirkung, Herkunftsfilter), falls aktiv.
    pub fn injection(&self) -> Option<(InjectionAction, Vec<ToolSource>)> {
        self.rules.load().injection.clone()
    }

    /// Meldet erkannte Injections zusätzlich an `hook` (Webhook `run.injection_signal`).
    #[must_use]
    pub fn with_hook(mut self, hook: InjectionHook) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Zähler für `/metrics`.
    pub fn metrics(&self) -> Arc<McpGuardMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Prüfung eines Tool-Aufrufs vorbereiten; `None`, wenn nichts zu prüfen ist (keine
    /// MCP-Bindungen, keine Maskierung für diese Einstufung, keine Erkennung).
    pub(crate) fn begin(
        self: &Arc<Self>,
        plugins: &aigw_plugins::PluginChains,
        auth: &AuthContext,
        call: CallMeta,
    ) -> Option<ToolGuard> {
        let chain = plugins.mcp_chain_for(
            auth.snapshot.as_deref(),
            auth.key.as_deref(),
            &call.server,
            &call.tool,
        );
        let rules = self.rules.load_full();
        let pii = rules
            .sensitive_pii
            .as_ref()
            .filter(|_| call.class.source == ToolSource::Sensitive);
        let scan = rules
            .injection
            .as_ref()
            .is_some_and(|(_, s)| s.is_empty() || s.contains(&call.class.source));
        if chain.is_empty() && pii.is_none() && !scan {
            return None;
        }
        let result_chain = match pii {
            Some(e) => {
                let mut entries = chain.entries().to_vec();
                entries.push(Arc::clone(e));
                Arc::new(Chain::new(entries))
            }
            None => Arc::clone(&chain),
        };
        let info = Arc::new(CallInfo {
            request_id: call.request_id.clone(),
            ingress: WireFormat::Mcp,
            key: auth.key.clone(),
            model_group: None,
            stream: false,
            guardrails: GuardrailHits::default(),
            plugin_calls: PluginCalls::default(),
        });
        let injection = rules.injection.as_ref().map(|(a, _)| *a);
        Some(ToolGuard {
            guard: Arc::clone(self),
            injection,
            chain,
            result_chain,
            scan,
            info,
            meta: Meta::new(),
            ids: (auth.api_key_id(), auth.team_id(), auth.organization_id()),
            call,
        })
    }
}

/// Angaben zu einem Tool-Aufruf.
#[derive(Debug, Clone)]
pub(crate) struct CallMeta {
    pub(crate) server: String,
    pub(crate) tool: String,
    pub(crate) class: ToolClass,
    pub(crate) request_id: String,
}

/// Ergebnis einer abgelehnten Prüfung: Tool-Ergebnis mit `isError` (für das Modell lesbar)
/// oder JSON-RPC-Fehler (Laufzustand nicht speicherbar).
#[derive(Debug)]
pub(crate) enum GuardReply {
    /// Tool-Ergebnis mit `isError: true`.
    ToolError(Value),
    /// Interner Fehler (fail closed).
    StateError,
}

impl GuardReply {
    /// JSON-RPC-Antwort.
    pub(crate) fn into_message(self, id: aigw_mcp::RequestId) -> aigw_mcp::Message {
        match self {
            Self::ToolError(v) => aigw_mcp::Message::result(id, v),
            Self::StateError => aigw_mcp::Message::error(
                Some(id),
                aigw_mcp::RpcError::gateway(
                    aigw_mcp::jsonrpc::INTERNAL_ERROR,
                    500,
                    "run_state_unavailable",
                    "Laufzustand nicht speicherbar – Ergebnis zurückgehalten",
                ),
            ),
        }
    }

    /// Eintrag im Request-Log (Ergebnis, Status, Fehlerart).
    pub(crate) fn outcome(
        &self,
    ) -> (
        aigw_core::observe::McpOutcome,
        u16,
        Option<aigw_core::ir::ErrorKind>,
    ) {
        use aigw_core::observe::McpOutcome;
        match self {
            Self::ToolError(_) => (McpOutcome::ToolError, 200, None),
            Self::StateError => (
                McpOutcome::UpstreamError,
                500,
                Some(aigw_core::ir::ErrorKind::Internal),
            ),
        }
    }
}

/// Prüfung für einen aufgelösten, zugelassenen Tool-Aufruf vorbereiten (Einstufung aus der
/// Lauf-Kontrolle bzw. aus dem Snapshot).
pub(super) fn begin(
    st: &super::McpState,
    caller: &super::Caller,
    server: &str,
    tool: &str,
    request_id: &str,
    gate: Option<&super::Gate>,
) -> Option<ToolGuard> {
    let class = gate.map_or_else(
        || super::tool_class(&caller.view.snap, server, tool),
        |g| g.class,
    );
    st.guard.begin(
        &st.proxy.plugins,
        &caller.auth,
        CallMeta {
            server: server.to_owned(),
            tool: tool.to_owned(),
            class,
            request_id: request_id.to_owned(),
        },
    )
}

/// Prüfung eines Tool-Aufrufs (Argumente, dann Ergebnis), Meta zwischen den Phasen.
pub(crate) struct ToolGuard {
    guard: Arc<McpGuard>,
    /// Wirkung der Injection-Erkennung beim Beginn des Aufrufs.
    injection: Option<InjectionAction>,
    chain: Arc<Chain>,
    result_chain: Arc<Chain>,
    scan: bool,
    info: Arc<CallInfo>,
    meta: Meta,
    ids: (Option<Id>, Option<Id>, Option<Id>),
    call: CallMeta,
}

impl ToolGuard {
    /// Sammelstellen für den Recorder (Guardrail-Treffer, Modellaufrufe der Plugins).
    pub(crate) fn sinks(&self) -> (GuardrailHits, PluginCalls) {
        (self.info.guardrails.clone(), self.info.plugin_calls.clone())
    }

    /// Anfrage-Haken auf den Argumenten (`params.arguments`); Änderungen werden übernommen.
    pub(crate) async fn check_arguments(&mut self, params: &mut Value) -> Result<(), GuardReply> {
        if !self.chain.has_request() {
            return Ok(());
        }
        let Some(args) = params.get_mut("arguments") else {
            return Ok(());
        };
        let mut leaves = Vec::new();
        collect_strings(args, &mut String::new(), &mut leaves);
        if leaves.is_empty() {
            return Ok(());
        }
        let request = ChatRequest {
            model: format!(
                "mcp:{}{}{}",
                self.call.server,
                aigw_core::mcp::NAMESPACE_SEP,
                self.call.tool
            ),
            messages: vec![Message {
                role: Role::User,
                content: Content::Parts(leaves.iter().map(|(_, t)| Part::text(t)).collect()),
                name: None,
                extra: Default::default(),
            }],
            ..ChatRequest::default()
        };
        let headers = HeaderMap::new();
        let mut ctx = ReqCtx {
            info: &self.info,
            request,
            client_headers: &headers,
            upstream_headers: HeaderMap::new(),
            response_headers: ResponseHeaders::default(),
            meta: std::mem::take(&mut self.meta),
        };
        let flow = self.chain.run_request(&mut ctx).await;
        let ReqCtx {
            request,
            response_headers,
            meta,
            ..
        } = ctx;
        self.meta = meta;
        let m = &self.guard.metrics;
        match flow {
            Flow::Continue => {
                let texts = request
                    .messages
                    .first()
                    .map(|msg| part_texts(&msg.content))
                    .unwrap_or_default();
                if texts.len() != leaves.len() {
                    inc(&m.args_blocked);
                    return Err(GuardReply::ToolError(tool_error(
                        "Tool-Argumente: Prüfung hat die Struktur verändert – Aufruf abgelehnt",
                        "arguments_rejected",
                        None,
                    )));
                }
                if write_back(args, &leaves, texts) {
                    inc(&m.args_modified);
                }
                Ok(())
            }
            Flow::Respond(resp) => {
                // Ein Plugin antwortet selbst: kein Upstream-Aufruf.
                inc(&m.args_blocked);
                let text = resp
                    .choices
                    .first()
                    .map(|c| c.message.content.text())
                    .unwrap_or_default();
                Err(GuardReply::ToolError(json!({
                    "content": [{"type": "text", "text": text}],
                    "_meta": {"aigw": {"code": "plugin_response"}},
                })))
            }
            Flow::Reject(err) | Flow::Block(err) => {
                inc(&m.args_blocked);
                Err(GuardReply::ToolError(tool_error(
                    &format!("Tool-Argumente abgelehnt: {}", err.message),
                    err.code.as_deref().unwrap_or("arguments_rejected"),
                    guardrail_of(&response_headers),
                )))
            }
        }
    }

    /// Ergebnis prüfen: Injection-Erkennung (Signal), dann Antwort-Haken der Kette (mit
    /// PII-Maskierung bei `sensitive`). Liefert das (ggf. veränderte) Ergebnis.
    pub(crate) async fn check_result(
        &mut self,
        mut result: Value,
        runs: Option<&Arc<RunService>>,
        run: Option<&RunCtx>,
    ) -> Result<Value, GuardReply> {
        let mut leaves = Vec::new();
        collect_result_strings(&result, &mut leaves);
        if leaves.is_empty() {
            return Ok(result);
        }
        if self.scan {
            let mut signals: Vec<&'static str> = Vec::new();
            for (_, t) in &leaves {
                for s in aigw_plugins::builtin::prompt_filter::injection_signals(t) {
                    if !signals.contains(&s) {
                        signals.push(s);
                    }
                }
            }
            if !signals.is_empty() {
                self.injection_signal(signals, runs, run).await?;
                if self.injection == Some(InjectionAction::Block) {
                    return Err(GuardReply::ToolError(tool_error(
                        "Tool-Ergebnis zurückgehalten: mögliche Prompt-Injection erkannt",
                        "injection_detected",
                        None,
                    )));
                }
            }
        }
        if !self.result_chain.has_response() {
            return Ok(result);
        }
        let response = ChatResponse {
            id: self.call.request_id.clone(),
            model: format!(
                "mcp:{}{}{}",
                self.call.server,
                aigw_core::mcp::NAMESPACE_SEP,
                self.call.tool
            ),
            choices: vec![Choice {
                index: 0,
                message: Message {
                    role: Role::Assistant,
                    content: Content::Parts(leaves.iter().map(|(_, t)| Part::text(t)).collect()),
                    name: None,
                    extra: Default::default(),
                },
                stop_reason: Some(StopReason::EndTurn),
                stop_sequence: None,
                extra: Default::default(),
            }],
            ..ChatResponse::default()
        };
        let mut headers = ResponseHeaders::default();
        let mut ctx = RespCtx {
            info: &self.info,
            response,
            response_headers: &mut headers,
            meta: &mut self.meta,
        };
        let flow = self.result_chain.run_response(&mut ctx).await;
        let response = ctx.response;
        let m = &self.guard.metrics;
        let blocked = |err: Option<ApiError>| {
            inc(&m.results_blocked);
            let msg = err.map_or_else(
                || "Tool-Ergebnis durch Guardrail zurückgehalten".to_owned(),
                |e| format!("Tool-Ergebnis zurückgehalten: {}", e.message),
            );
            GuardReply::ToolError(tool_error(&msg, "result_blocked", guardrail_of(&headers)))
        };
        let choice = match flow {
            Flow::Continue | Flow::Respond(_) => response.choices.into_iter().next(),
            Flow::Reject(err) | Flow::Block(err) => return Err(blocked(Some(err))),
        };
        let Some(choice) = choice else {
            return Err(blocked(None));
        };
        if choice.stop_reason == Some(StopReason::ContentFilter) {
            return Err(blocked(None));
        }
        let texts = part_texts(&choice.message.content);
        if texts.len() == leaves.len() {
            if write_back(&mut result, &leaves, texts) {
                inc(&m.results_modified);
            }
        } else {
            // Ein Plugin hat das Ergebnis ersetzt: nur noch dessen Text ausliefern.
            inc(&m.results_modified);
            let is_error = result.get("isError").cloned();
            let mut v = json!({
                "content": [{"type": "text", "text": choice.message.content.text()}],
            });
            if let (Some(e), Some(o)) = (is_error, v.as_object_mut()) {
                o.insert("isError".into(), e);
            }
            result = v;
        }
        Ok(result)
    }

    /// Treffer der Injection-Erkennung: `tainted` setzen (fail closed), Ereignis, Metrik,
    /// Webhook, Log.
    async fn injection_signal(
        &self,
        signals: Vec<&'static str>,
        runs: Option<&Arc<RunService>>,
        run: Option<&RunCtx>,
    ) -> Result<(), GuardReply> {
        let action = self.injection.unwrap_or(InjectionAction::Signal);
        let m = &self.guard.metrics;
        inc(match action {
            InjectionAction::Signal => &m.injection_signal,
            InjectionAction::Block => &m.injection_block,
        });
        for s in &signals {
            self.info
                .guardrails
                .add("mcp-injection", s, action.as_str(), 1);
        }
        let c = &self.call;
        tracing::warn!(
            request_id = %c.request_id,
            run_id = ?run.map(RunCtx::id),
            server = %c.server,
            tool = %c.tool,
            signals = ?signals,
            action = action.as_str(),
            source = c.class.source.as_str(),
            "Mögliche Prompt-Injection im Tool-Ergebnis (Signal)"
        );
        if let (Some(runs), Some(run)) = (runs, run) {
            if let Err(e) = runs
                .set_flag_id(
                    run.id(),
                    RunFlag::Tainted,
                    &c.server,
                    &c.tool,
                    Some(&c.request_id),
                    "injection-signal",
                )
                .await
            {
                inc(&m.state_errors);
                tracing::error!(error = %e, "Laufzustand tainted nicht speicherbar – Ergebnis zurückgehalten");
                return Err(GuardReply::StateError);
            }
            let mut ev = RunEvent::new(run.id(), RunEventKind::InjectionSignal, now_ms());
            ev.server = Some(c.server.clone());
            ev.tool = Some(c.tool.clone());
            ev.request_id = Some(c.request_id.clone());
            ev.data = Some(json!({
                "signals": signals,
                "action": action.as_str(),
                "source": c.class.source.as_str(),
                "effect": c.class.effect.as_str(),
            }));
            runs.note_event(ev);
        }
        if let Some(h) = &self.guard.hook {
            h(&InjectionReport {
                run_id: run.map(RunCtx::id),
                api_key_id: self.ids.0,
                team_id: self.ids.1,
                organization_id: self.ids.2,
                server: c.server.clone(),
                tool: c.tool.clone(),
                signals,
                action: action.as_str(),
                source: c.class.source.as_str(),
                effect: c.class.effect.as_str(),
                request_id: c.request_id.clone(),
            });
        }
        Ok(())
    }
}

fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(i64::MAX)
}

/// Tool-Ergebnis mit `isError` und `_meta.aigw`.
fn tool_error(text: &str, code: &str, guardrail: Option<String>) -> Value {
    let mut aigw = json!({"code": code});
    if let (Some(g), Some(o)) = (guardrail, aigw.as_object_mut()) {
        o.insert("guardrail".into(), Value::String(g));
    }
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": true,
        "_meta": {"aigw": aigw},
    })
}

/// Plugin aus `x-aigw-guardrail` (gesetzt bei Guardrail-Ablehnungen).
fn guardrail_of(h: &ResponseHeaders) -> Option<String> {
    h.set
        .get(aigw_plugins::GUARDRAIL_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Texte der Textteile (andere Teile werden ausgelassen).
fn part_texts(c: &Content) -> Vec<String> {
    match c {
        Content::Text(t) => vec![t.clone()],
        Content::Parts(parts) => parts
            .iter()
            .filter_map(|p| match &p.kind {
                PartKind::Text { text } => Some(text.clone()),
                _ => None,
            })
            .collect(),
    }
}

/// Höchstzahl geprüfter Textstellen je Wert (Schutz vor sehr verschachtelten Eingaben; die
/// Größe begrenzen `max_body_bytes` bzw. `mcp.max_message_bytes`).
const MAX_LEAVES: usize = 10_000;

fn escape_pointer(seg: &str, out: &mut String) {
    for ch in seg.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            c => out.push(c),
        }
    }
}

/// Alle String-Blätter von `v` als (JSON-Pointer relativ zu `v`, Text).
fn collect_strings(v: &Value, path: &mut String, out: &mut Vec<(String, String)>) {
    if out.len() >= MAX_LEAVES {
        return;
    }
    match v {
        Value::String(s) => out.push((path.clone(), s.clone())),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                let len = path.len();
                path.push('/');
                path.push_str(&i.to_string());
                collect_strings(x, path, out);
                path.truncate(len);
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                let len = path.len();
                path.push('/');
                escape_pointer(k, path);
                collect_strings(x, path, out);
                path.truncate(len);
            }
        }
        _ => {}
    }
}

/// Textstellen eines `tools/call`-Ergebnisses: `content[].text` (Typ `text`),
/// `content[].resource.text` (eingebettete Ressource) und alle Strings in
/// `structuredContent`. Bilder, Audio und Binärdaten bleiben unberührt.
fn collect_result_strings(result: &Value, out: &mut Vec<(String, String)>) {
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        for (i, item) in items.iter().enumerate() {
            match item.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = item.get("text").and_then(Value::as_str) {
                        out.push((format!("/content/{i}/text"), t.to_owned()));
                    }
                }
                Some("resource") => {
                    if let Some(t) = item
                        .get("resource")
                        .and_then(|r| r.get("text"))
                        .and_then(Value::as_str)
                    {
                        out.push((format!("/content/{i}/resource/text"), t.to_owned()));
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(sc) = result.get("structuredContent") {
        collect_strings(sc, &mut String::from("/structuredContent"), out);
    }
}

/// Schreibt geänderte Texte zurück; `true`, wenn sich etwas geändert hat.
fn write_back(target: &mut Value, leaves: &[(String, String)], texts: Vec<String>) -> bool {
    let mut changed = false;
    for ((ptr, old), new) in leaves.iter().zip(texts) {
        if *old != new
            && let Some(slot) = target.pointer_mut(ptr)
        {
            *slot = Value::String(new);
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_of_arguments_with_escaped_keys() {
        let v = json!({"a/b": "x", "n": 1, "l": ["y", {"~k": "z"}]});
        let mut out = Vec::new();
        collect_strings(&v, &mut String::new(), &mut out);
        let ptrs: Vec<&str> = out.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(ptrs, ["/a~1b", "/l/0", "/l/1/~0k"]);
        for (p, t) in &out {
            assert_eq!(v.pointer(p).and_then(Value::as_str), Some(t.as_str()));
        }
    }

    #[test]
    fn result_leaves_and_write_back() {
        let mut r = json!({
            "content": [
                {"type": "text", "text": "eins"},
                {"type": "image", "data": "AAAA", "mimeType": "image/png"},
                {"type": "resource", "resource": {"uri": "x://1", "text": "zwei"}},
                {"type": "resource", "resource": {"uri": "x://2", "blob": "AAAA"}}
            ],
            "structuredContent": {"a": ["drei", 4]}
        });
        let mut out = Vec::new();
        collect_result_strings(&r, &mut out);
        let texts: Vec<&str> = out.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts, ["eins", "zwei", "drei"]);
        let changed = write_back(
            &mut r,
            &out,
            vec!["EINS".into(), "zwei".into(), "DREI".into()],
        );
        assert!(changed);
        assert_eq!(r["content"][0]["text"], "EINS");
        assert_eq!(r["content"][2]["resource"]["text"], "zwei");
        assert_eq!(r["structuredContent"]["a"][0], "DREI");
        assert_eq!(r["content"][1]["data"], "AAAA");
    }

    #[test]
    fn default_guard_scans_but_does_not_mask() {
        let g = McpGuard::default();
        assert!(!g.masks_sensitive());
        assert!(g.injection().is_some());
        let strict = McpGuard::new(&McpGuardConfig::default(), true).unwrap();
        assert!(strict.masks_sensitive());
        // AIGW-144: zur Laufzeit umschalten, Zähler bleiben.
        let m = g.metrics();
        g.reconfigure(&McpGuardConfig::default(), true).unwrap();
        assert!(g.masks_sensitive());
        assert!(Arc::ptr_eq(&m, &g.metrics()));
        let mut off = McpGuardConfig::default();
        off.injection.enabled = false;
        g.reconfigure(&off, false).unwrap();
        assert!(g.injection().is_none());
    }

    #[test]
    fn invalid_pii_config_is_rejected() {
        let mut cfg = McpGuardConfig::default();
        cfg.sensitive_pii.enabled = Some(true);
        cfg.sensitive_pii
            .config
            .insert("acton".into(), Value::from("mask"));
        assert!(McpGuard::new(&cfg, false).is_err());
    }

    #[test]
    fn metrics_render() {
        let g = McpGuard::default();
        inc(&g.metrics.injection_signal);
        let mut out = String::new();
        g.metrics().render_prometheus(&mut out);
        assert!(out.contains("aigw_mcp_injection_signals_total{action=\"signal\"} 1"));
    }
}
