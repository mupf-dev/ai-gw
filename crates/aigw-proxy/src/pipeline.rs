// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Gemeinsamer Ablauf aller Endpunkte der Datenebene (Chat/Messages, Responses, Embeddings,
//! Bilder, Audio; AIGW-21/AIGW-78):
//!
//! ```text
//! Recorder ─► Auth (Key) ─► Body (Größe, Payload-Mitschnitt) ─► IR ─► Modellfreigabe
//!          ─► Route + Fähigkeit der Gruppe ─► Limits/Budgets ─► [Plugins, Cache]
//!          ─► Routing (exec: Auswahl, Retries, Fallbacks)
//!          ─► Antwort bzw. Fehler im Eingangsformat (+ Routing-Header, Request-Log)
//! ```
//!
//! Limits und Budgets (AIGW-30/31) greifen mit genau einer Reservierung je Client-Anfrage
//! ([`Pipeline::route`]; Tokens geschätzt je Endpunkt, abgerechnet mit der tatsächlichen
//! Usage). Die Plugin-Kette (AIGW-36) arbeitet auf der Chat-IR und läuft für Chat/Messages
//! und `/v1/responses`; Embeddings, Bilder und Audio haben die Anfrage-Haken über eine
//! Chat-Sicht der Eingabe ([`crate::plugins::PluginRun::check_input`]).

use std::sync::Arc;
use std::time::SystemTime;

use aigw_core::ir::{ApiError, ChatRequest, ErrorKind, UpstreamError};
use aigw_core::observe::error_type;
use aigw_core::snapshot::ModelGroupCtx;
use aigw_core::wire::WireFormat;
use axum::body::Body;
use axum::extract::rejection::BytesRejection;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use tracing::Span;

use crate::ProxyState;
use crate::auth::{AuthContext, extract_api_key};
use crate::error::ErrorFormat;
use crate::handlers::{RouteInfo, body_error};
use crate::limits::{TokenEstimate, retry_after_secs};
use crate::observe::Recorder;
use crate::provider::Capability;
use crate::request_id::{RequestId, RequestStart};
use crate::routing::GroupRoute;
use crate::routing::exec::{self, Operation, Outcome};
use crate::{COST_CURRENCY_HEADER, COST_HEADER, LITELLM_COST_HEADER};

/// Zustand einer Anfrage auf dem Weg durch die Pipeline.
pub(crate) struct Pipeline<'a> {
    st: &'a ProxyState,
    rid: &'a RequestId,
    pub(crate) rec: Recorder,
    info: RouteInfo,
    /// Wurzel-Span (OpenTelemetry, AIGW-45); der Handler führt die Anfrage darin aus.
    pub(crate) span: Span,
    /// Geschätzter Token-Bedarf (Limits und Deployment-Kapazität).
    est: TokenEstimate,
    /// Geprüfter Key (Freigaben der Fallback-Gruppen, F80).
    auth: Option<AuthContext>,
    /// Format der Fehlerantworten und Rate-Limit-Header (Chat: OpenAI oder Anthropic).
    format: ErrorFormat,
    /// Eingangsformat (für Plugins).
    ingress: WireFormat,
    /// Vorab geprüfter Key (Playground der Admin-UI, AIGW-54): ersetzt die Prüfung des
    /// Headers, alle übrigen Schritte (Freigaben, Limits, Budgets, Plugins) bleiben gleich.
    preset: Option<AuthContext>,
    /// Anfrage ohne Laufkennung: automatischer Lauf nach dem Lesen des Bodys (AIGW-163).
    auto_pending: bool,
}

impl<'a> Pipeline<'a> {
    /// Beginnt eine Anfrage (der Recorder liefert in jedem Fall genau einen Datensatz).
    pub(crate) fn new(
        st: &'a ProxyState,
        rid: &'a RequestId,
        started: RequestStart,
        ingress: WireFormat,
        headers: &HeaderMap,
        operation: &'static str,
    ) -> Self {
        let run = st.runs.as_ref().and_then(|r| r.trace_hint(headers));
        let span = crate::trace::request_span_op(&rid.0, ingress, headers, operation, run);
        let mut rec = Recorder::new(st.observer.clone(), rid.0.clone(), started, ingress);
        rec.set_span(span.clone());
        rec.set_client_request_id(headers);
        Self {
            st,
            rid,
            rec,
            info: RouteInfo::default(),
            span,
            est: TokenEstimate::default(),
            auth: None,
            format: ErrorFormat::OpenAi,
            ingress,
            preset: None,
            auto_pending: false,
        }
    }

    /// Key-Kontext vorgeben statt ihn aus den Headern zu prüfen (AIGW-54).
    #[must_use]
    pub(crate) fn with_auth(mut self, auth: Option<AuthContext>) -> Self {
        self.preset = auth;
        self
    }

    /// Fehler und Rate-Limit-Header in diesem Format (Standard OpenAI).
    #[must_use]
    pub(crate) fn with_error_format(mut self, format: ErrorFormat) -> Self {
        self.format = format;
        self
    }

    /// Zustand der Datenebene.
    pub(crate) fn state(&self) -> &'a ProxyState {
        self.st
    }

    /// Sammelstelle der Hinweise (AIGW-177): für [`aigw_core::notice::scope`] um den
    /// Handler, damit tiefe Stellen (Anbieter-Adapter, Tool-Richtlinien) melden können.
    pub(crate) fn notices(&self) -> aigw_core::notice::Notices {
        self.rec.notices()
    }

    /// Request-ID.
    pub(crate) fn request_id(&self) -> &str {
        &self.rid.0
    }

    /// Routing-/Plugin-Informationen für die Antwort-Header.
    pub(crate) fn info_mut(&mut self) -> &mut RouteInfo {
        &mut self.info
    }

    /// Schlüsselprüfung (Architektur §3, Schritt 1).
    pub(crate) fn authenticate(
        &mut self,
        headers: &HeaderMap,
    ) -> Result<AuthContext, UpstreamError> {
        let auth = if let Some(auth) = self.preset.take() {
            auth
        } else {
            let span = crate::trace::auth_span();
            let _g = span.enter();
            let auth = self
                .st
                .auth
                .authenticate(extract_api_key(headers).as_ref())
                .inspect_err(|e| crate::trace::fail(&span, error_type(e.kind)))?;
            crate::trace::record_auth(&span, &auth);
            // AIGW-129: Laufkennung prüfen (gesperrter Lauf: kein Modellaufruf).
            if let Some(runs) = &self.st.runs {
                match runs.verify(headers, &auth) {
                    Ok(Some(run)) => {
                        self.rec.set_run(run.id());
                        runs.note_llm_call(run.id());
                    }
                    // AIGW-163: ohne Laufkennung → automatischer Lauf ([`Self::observe_run`]).
                    Ok(None) => self.auto_pending = true,
                    Err(r) => {
                        crate::trace::fail(&span, r.code());
                        self.rec.set_key(&auth);
                        return Err(UpstreamError::from(r.api_error()));
                    }
                }
            }
            auth
        };
        self.rec.set_key(&auth);
        self.auth = Some(auth.clone());
        Ok(auth)
    }

    /// Automatischer Lauf (AIGW-163) für eine Anfrage ohne Laufkennung: Zuordnung über die
    /// Gesprächskennung (`req`, Header) bzw. Key + Client. Nur Beobachtung (Request-Log
    /// `run_id`, Zähler) – keine Entscheidung hängt daran. Höchstens einmal je Anfrage.
    pub(crate) fn observe_run(&mut self, headers: &HeaderMap, req: Option<&ChatRequest>) {
        if !std::mem::take(&mut self.auto_pending) {
            return;
        }
        let (Some(runs), Some(auth)) = (&self.st.runs, &self.auth) else {
            return;
        };
        let client = self.st.tools.client(headers);
        let (kind, value) = crate::runs::llm_session(headers, req, client.as_deref());
        let caller = crate::runs::AutoCaller {
            auth,
            client: client.as_deref(),
        };
        if let Some(id) = runs.auto_run(caller, kind, &value) {
            self.rec.set_run(id);
            runs.note_llm_call(id);
        }
    }

    /// Body übernehmen (Grenze `limit`; größer → `413`) und ggf. mitschneiden.
    pub(crate) fn body(
        &mut self,
        headers: &HeaderMap,
        body: Result<Bytes, BytesRejection>,
        limit: usize,
    ) -> Result<Bytes, UpstreamError> {
        let body = body.map_err(|r| body_error(&r, self.st.config.max_body_bytes))?;
        if body.len() > limit {
            return Err(UpstreamError::from(ApiError::new(
                ErrorKind::RequestTooLarge,
                format!("Request-Body ist größer als {limit} Bytes"),
            )));
        }
        self.rec.set_request_payload(headers, &body);
        Ok(body)
    }

    /// Modellfreigabe des Keys, Route der Modellgruppe und deren Fähigkeit – ohne Limits
    /// (auch für `count_tokens`, AIGW-172).
    pub(crate) fn resolve_route(
        &mut self,
        auth: &AuthContext,
        model: &str,
        cap: Capability,
    ) -> Result<(Arc<GroupRoute>, Option<Arc<ModelGroupCtx>>), UpstreamError> {
        if model.trim().is_empty() {
            return Err(UpstreamError::from(
                ApiError::invalid_request("model darf nicht leer sein").with_param("model"),
            ));
        }
        let group = auth.authorize_model(model)?;
        let route_span = crate::trace::route_span(model);
        let route = route_span
            // S-31: Route zur freigegebenen Gruppe aus derselben Konfigurationsversion.
            .in_scope(|| {
                self.st
                    .routes
                    .route_for(model, auth.snapshot.as_deref(), group.as_deref())
            })
            .ok_or_else(|| {
                crate::trace::fail(&route_span, "not_found");
                ApiError::new(
                    ErrorKind::NotFound,
                    format!("Modell {model:?} ist nicht konfiguriert"),
                )
                .with_param("model")
                .with_code("model_not_found")
            })?;
        route_span.record("aigw.model_group", route.name());
        if !route.supports(cap) {
            crate::trace::fail(&route_span, "unsupported_capability");
            return Err(UpstreamError::from(route.unsupported_error(cap)));
        }
        drop(route_span);
        Ok((route, group))
    }

    /// Modellfreigabe des Keys, Route der Modellgruppe und deren Fähigkeit, danach Limits und
    /// Budgets (eine Reservierung je Anfrage mit dem geschätzten Bedarf `est`).
    pub(crate) async fn route(
        &mut self,
        auth: &AuthContext,
        model: &str,
        cap: Capability,
        est: TokenEstimate,
    ) -> Result<Arc<GroupRoute>, UpstreamError> {
        let (route, group) = self.resolve_route(auth, model, cap)?;
        // Limits und Budgets (Architektur §3, Schritt 4; AIGW-30/31), abgeschlossen im
        // Recorder (Kosten, Budget, Abgleich mit der Usage).
        match self
            .st
            .limits
            .admit(auth, group.as_ref(), est, SystemTime::now())
            .await
        {
            Ok(admission) => {
                if self.st.limits.response_headers() && !admission.headers().is_empty() {
                    self.info.ratelimit = Some(admission.headers().clone());
                }
                self.rec.set_admission(admission);
            }
            Err(denied) => {
                let denied = *denied;
                self.info.ratelimit = (!denied.headers.is_empty()).then_some(denied.headers);
                return Err(denied.error);
            }
        }
        self.est = est;
        Ok(route)
    }

    /// S-38: Nach den Pre-Plugins die Eingabe neu schätzen; ist sie gewachsen, die Differenz
    /// nachreservieren (siehe [`Admission::grow_input`](crate::limits::Admission::grow_input)).
    /// Abgelehnt wird mit derselben Meldung wie bei der Admission.
    pub(crate) async fn grow_input(
        &mut self,
        req: &ChatRequest,
        group: Option<&Arc<ModelGroupCtx>>,
    ) -> Result<(), UpstreamError> {
        let Some(admission) = self.rec.admission_mut() else {
            return Ok(());
        };
        let est = self.st.limits.estimate(req, group);
        if let Err(denied) = admission.grow_input(est.input, SystemTime::now()).await {
            let denied = *denied;
            self.info.ratelimit = (!denied.headers.is_empty()).then_some(denied.headers);
            return Err(denied.error);
        }
        self.est.input = self.est.input.max(est.input);
        Ok(())
    }

    /// Anfrage-Haken der Plugin-Kette auf den Eingabetexten eines Endpunkts ohne Chat-Ausgabe
    /// (nach der Admission, vor dem Routing; siehe
    /// [`PluginRun::check_input`](crate::plugins::PluginRun::check_input)). Liefert die ggf.
    /// veränderten Texte.
    pub(crate) async fn input_plugins(
        &mut self,
        auth: &AuthContext,
        route: &GroupRoute,
        model: &str,
        texts: Vec<String>,
        headers: &HeaderMap,
    ) -> Result<Vec<String>, UpstreamError> {
        let mut plugins = crate::plugins::PluginRun::new(
            self.st,
            auth,
            Some(route.name()),
            &self.rid.0,
            self.ingress,
            false,
        );
        let hooks = plugins.hooks(crate::plugins::PluginPhase::Request);
        if hooks == 0 {
            return Ok(texts);
        }
        if let Some(sinks) = plugins.plugin_sinks() {
            self.rec.set_plugin_sinks(sinks);
        }
        let span = crate::trace::plugins_span("request", hooks);
        let out = {
            use tracing::Instrument as _;
            plugins
                .check_input(model, texts, headers, &mut self.info.plugin_headers)
                .instrument(span.clone())
                .await
                .inspect_err(|e| crate::trace::fail(&span, error_type(e.kind)))?
        };
        Ok(out)
    }

    /// Wirksame Cache-Richtlinie (Plugin `cache`) für Key und Modellgruppe.
    pub(crate) fn cache_policy(
        &self,
        auth: &AuthContext,
        route: &GroupRoute,
    ) -> Option<Arc<aigw_plugins::builtin::cache::CachePolicy>> {
        crate::plugins::PluginRun::new(
            self.st,
            auth,
            Some(route.name()),
            &self.rid.0,
            self.ingress,
            false,
        )
        .cache_policy()
    }

    /// Führt die Anfrage über das Routing aus (Retries, Fallbacks, Breaker).
    pub(crate) async fn execute<O: Operation>(
        &mut self,
        route: Arc<GroupRoute>,
        op: &O,
        req: O::Req,
    ) -> Result<Outcome<O::Out>, UpstreamError> {
        // Deployment-Budgets (AIGW-126): Reservierung bis zur Abrechnung im Recorder.
        let slot = self.rec.admission_mut().map(|a| a.deployment_slot());
        let auth = self.auth.as_ref();
        let grants = |name: &str| auth.is_none_or(|a| a.allows_group(name));
        let cap = exec::CapacityCtx {
            counters: self.st.limits.counters(),
            tokens: self.est.total(),
            grants: auth
                .is_some_and(|a| a.key.is_some())
                .then_some(&grants as exec::Grants<'_>),
            estimate: (self.est.input, self.est.output),
            budget_slot: slot.as_deref(),
        };
        let mut routed = exec::execute_op(self.st.routes.as_ref(), route, op, req, cap).await;
        self.info
            .take_routed(&mut routed, &mut self.rec, &self.span);
        routed.result
    }

    fn headers(&self, res: &mut Response) {
        apply_headers(self.st, &self.info, self.format, res);
    }

    /// Routing-/Plugin-Informationen (lesend).
    pub(crate) fn info(&self) -> &RouteInfo {
        &self.info
    }

    /// Erfolgreiche, vollständige Antwort.
    pub(crate) fn reply(mut self, content_type: &'static str, body: Vec<u8>) -> Response {
        // Hinweise (AIGW-177) vor dem Abschluss: der Recorder entnimmt sie in `finish`.
        let notices = self.rec.current_notices();
        let st = self.st;
        let cfg = &st.config.notices;
        let body = if content_type == "application/json" {
            crate::notices::insert_body(cfg, self.ingress, &notices, body)
        } else {
            body
        };
        let body = Bytes::from(body);
        if self.rec.captures() {
            self.rec.set_response_payload(body.clone());
        }
        self.rec.finish(false);
        let mut res = Response::new(Body::from(body));
        res.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        self.headers(&mut res);
        crate::notices::apply_headers(cfg, &notices, res.headers_mut());
        cost_headers(self.st, self.rec.final_cost(), &mut res);
        res
    }

    /// Gestreamte Antwort: `build` erhält den Recorder (er gibt den Datensatz am Ende des
    /// Stroms ab) und baut die Antwort.
    pub(crate) fn stream(self, build: impl FnOnce(Recorder) -> Response) -> Response {
        let Self {
            st,
            info,
            rec,
            format,
            ..
        } = self;
        // Hinweise bis zum ersten Byte (AIGW-177); spätere (z. B. Maskierung im Stream) nur im
        // Request-Log.
        let notices = rec.current_notices();
        let mut res = build(rec);
        apply_headers(st, &info, format, &mut res);
        crate::notices::apply_headers(&st.config.notices, &notices, res.headers_mut());
        res
    }

    /// Fehlerantwort im Format des Endpunkts.
    pub(crate) fn fail(mut self, e: UpstreamError) -> Response {
        tracing::debug!(request_id = %self.rid.0, error = %e, "Anfrage abgelehnt");
        let mut res = self.format.response(&e.error, Some(&self.rid.0));
        if let Some(after) = e.retry_after {
            let secs = retry_after_secs(after);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        let notices = self.rec.current_notices();
        self.rec.fail(res.status().as_u16(), &e);
        self.rec.finish(false);
        self.headers(&mut res);
        crate::notices::apply_headers(&self.st.config.notices, &notices, res.headers_mut());
        res
    }
}

/// Kosten-Header einer vollständigen Antwort (`server.data.cost_headers`, AIGW-180). Ohne
/// bekannten Preis fehlen sie; `x-litellm-response-cost` nur bei Währung `USD`.
pub(crate) fn cost_headers(
    st: &ProxyState,
    cost: Option<aigw_core::resource::Amount>,
    res: &mut Response,
) {
    let (true, Some(cost)) = (st.config.cost_headers, cost) else {
        return;
    };
    let Ok(v) = HeaderValue::from_str(&cost.to_string()) else {
        return;
    };
    let h = res.headers_mut();
    if st.config.litellm_compat && st.config.currency == "USD" {
        h.insert(LITELLM_COST_HEADER, v.clone());
    }
    h.insert(COST_HEADER, v);
    if let Ok(c) = HeaderValue::from_str(&st.config.currency) {
        h.insert(COST_CURRENCY_HEADER, c);
    }
}

/// Routing-Header (falls eingeschaltet) und Rate-Limit-Header.
fn apply_headers(st: &ProxyState, info: &RouteInfo, format: ErrorFormat, res: &mut Response) {
    if st.config.routing_headers {
        info.apply(res);
    }
    if let Some(h) = &info.ratelimit {
        h.apply(format, res.headers_mut(), SystemTime::now());
    }
    if st.config.deprecation_headers
        && let Some((d, model)) = &info.deprecation
    {
        crate::deprecation::apply(d, model, res.headers_mut());
    }
    info.apply_plugins(res);
}

/// `Content-Type` eines Requests (leer, wenn nicht gesetzt).
pub(crate) fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

/// Status `200` mit Body und `Content-Type`.
pub(crate) fn ok_with(content_type: &str, body: Body) -> Response {
    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    if let Ok(v) = HeaderValue::from_str(content_type) {
        res.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

#[cfg(test)]
mod cost_header_tests {
    use aigw_core::resource::Amount;
    use axum::body::Body;
    use axum::response::Response;

    use super::*;

    fn res() -> Response {
        Response::new(Body::empty())
    }

    #[test]
    fn cost_headers_by_config() {
        let mut st = ProxyState::mock();
        let mut r = res();
        cost_headers(&st, Some(Amount::from_nanos(1_234_500)), &mut r);
        assert_eq!(r.headers()[COST_HEADER], "0.0012345");
        assert_eq!(r.headers()[COST_CURRENCY_HEADER], "USD");
        assert_eq!(r.headers()[LITELLM_COST_HEADER], "0.0012345");

        // Andere Währung: kein LiteLLM-Header (der erwartet USD).
        st.config.currency = "EUR".into();
        let mut r = res();
        cost_headers(&st, Some(Amount::from_nanos(1)), &mut r);
        assert_eq!(r.headers()[COST_CURRENCY_HEADER], "EUR");
        assert!(r.headers().get(LITELLM_COST_HEADER).is_none());

        // Ohne Preis bzw. abgeschaltet: nichts.
        let mut r = res();
        cost_headers(&st, None, &mut r);
        assert!(r.headers().is_empty());
        st.config.cost_headers = false;
        let mut r = res();
        cost_headers(&st, Some(Amount::from_nanos(5)), &mut r);
        assert!(r.headers().is_empty());
    }
}
