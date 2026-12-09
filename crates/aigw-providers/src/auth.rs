// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Tokenbasierte Anbieter-Authentifizierung (Vertex-OAuth, Azure Entra ID).
//!
//! - [`TokenSource`] – der Hot Path ruft [`TokenSource::bearer_token`] synchron auf:
//!   Implementierungen halten ein gültiges Token im RAM (kein Netzwerkzugriff pro Anfrage).
//! - [`RefreshingToken`] – gemeinsamer Token-Cache für abrufbare Tokens (Vertex-Service-Account,
//!   Entra ID): Ein [`TokenFetcher`] holt ein Token samt Laufzeit, der Cache hält es bis
//!   Ablauf − [`SAFETY_MARGIN`] und erneuert ab [`DEFAULT_REFRESH_LEAD`] vor Ablauf im
//!   Hintergrund (die Anfrage nutzt das noch gültige Token). Nur ohne gültiges Token wartet eine
//!   Anfrage; alle dabei wartenden Anfragen teilen sich **einen** Abruf und dessen Ergebnis –
//!   auch einen Fehler (kein Thundering Herd gegen den Token-Endpunkt). Nach einer
//!   gescheiterten Hintergrund-Erneuerung wird frühestens nach [`BACKGROUND_RETRY`] erneut
//!   versucht.
//!
//! Tokens erscheinen nie in Logs oder `Debug`-Ausgaben ([`SecretString`]).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use aigw_core::ir::{ApiError, ErrorClass, ErrorKind, UpstreamError};
use aigw_core::resource::SecretString;
use http::Uri;
use tokio::time::Instant;

use crate::client::UpstreamClient;

/// Liefert das aktuelle Bearer-Token eines Anbieters.
pub trait TokenSource: Send + Sync + fmt::Debug {
    /// Aktuelles Token (ohne `Bearer `-Präfix). Fehler, wenn (noch) keines vorliegt.
    fn bearer_token(&self) -> Result<SecretString, ApiError>;
}

/// Festes Token (Tests, kurzlebige Umgebungen).
#[derive(Debug, Clone)]
pub struct StaticToken(pub SecretString);

impl TokenSource for StaticToken {
    fn bearer_token(&self) -> Result<SecretString, ApiError> {
        Ok(self.0.clone())
    }
}

/// Erneuerung im Hintergrund ab dieser Restlaufzeit.
pub const DEFAULT_REFRESH_LEAD: Duration = Duration::from_secs(300);
/// Ein Token mit weniger Restlaufzeit gilt als abgelaufen (Laufzeit der Anfrage, Uhrenversatz);
/// bei sehr kurzen Laufzeiten höchstens die halbe Laufzeit.
pub const SAFETY_MARGIN: Duration = Duration::from_secs(30);
/// Abstand nach einer gescheiterten Hintergrund-Erneuerung.
pub const BACKGROUND_RETRY: Duration = Duration::from_secs(5);

/// Abgerufenes Token samt Laufzeit (gemeinsamer Typ aus `aigw-oauth`, AIGW-154).
pub use aigw_oauth::token::FetchedToken;

/// Zukunft eines Token-Abrufs.
pub type FetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<FetchedToken, UpstreamError>> + Send + 'a>>;

/// Holt ein Token beim Aussteller (Token-Endpunkt, Metadaten-Dienst …).
pub trait TokenFetcher: Send + Sync + fmt::Debug + 'static {
    /// Ein Abruf über `client` (immer über aigw-outbound).
    fn fetch<'a>(&'a self, client: &'a UpstreamClient) -> FetchFuture<'a>;

    /// Bezeichnung für Logs (z. B. „Vertex“, „Entra ID“).
    fn label(&self) -> &'static str;

    /// HTTP-Client für den Abruf aus dem Client des Deployments (Standard: derselbe).
    /// Managed Identity schaltet hier gezielt den Metadaten-Endpunkt frei.
    fn client_for(&self, deployment: &UpstreamClient) -> Result<UpstreamClient, UpstreamError> {
        Ok(deployment.clone())
    }
}

#[derive(Clone)]
struct Cached {
    token: SecretString,
    /// Ab hier ungültig (Ablauf − Sicherheitsabstand).
    valid_until: Instant,
}

/// Zustand des Vordergrund-Abrufs (unter dem Abruf-Mutex).
#[derive(Default)]
struct Flight {
    /// Fehler des letzten Abrufs (für Anfragen, die auf ihn gewartet haben).
    last_error: Option<UpstreamError>,
}

/// Token-Cache mit Hintergrund-Erneuerung und gebündeltem Abruf (siehe Modul-Doku).
pub struct RefreshingToken<F> {
    fetcher: F,
    refresh_lead: Duration,
    cached: RwLock<Option<Cached>>,
    flight: tokio::sync::Mutex<Flight>,
    /// Zählt abgeschlossene Vordergrund-Abrufe (erkennt „während des Wartens abgerufen“).
    generation: AtomicU64,
    background: AtomicBool,
    background_not_before: Mutex<Option<Instant>>,
    fetches: AtomicU64,
    client: OnceLock<Result<UpstreamClient, UpstreamError>>,
}

impl<F: TokenFetcher> fmt::Debug for RefreshingToken<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshingToken")
            .field("fetcher", &self.fetcher)
            .field("fetches", &self.fetches.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Fehler beim Token-Abruf (gemeinsam mit `aigw-oauth`).
pub(crate) fn token_error(
    class: ErrorClass,
    message: impl Into<String>,
    status: Option<u16>,
) -> UpstreamError {
    aigw_oauth::token::token_error(class, message, status)
}

impl<F: TokenFetcher> RefreshingToken<F> {
    /// Neuer, leerer Cache.
    pub fn with_fetcher(fetcher: F) -> Self {
        Self {
            fetcher,
            refresh_lead: DEFAULT_REFRESH_LEAD,
            cached: RwLock::new(None),
            flight: tokio::sync::Mutex::new(Flight::default()),
            generation: AtomicU64::new(0),
            background: AtomicBool::new(false),
            background_not_before: Mutex::new(None),
            fetches: AtomicU64::new(0),
            client: OnceLock::new(),
        }
    }

    /// Setzt die Vorlaufzeit der Hintergrund-Erneuerung.
    #[must_use]
    pub fn with_refresh_lead(mut self, lead: Duration) -> Self {
        self.refresh_lead = lead;
        self
    }

    /// Der Abrufer.
    pub fn fetcher(&self) -> &F {
        &self.fetcher
    }

    /// Anzahl der bisherigen Token-Abrufe (Diagnose, Tests).
    pub fn fetch_count(&self) -> u64 {
        self.fetches.load(Ordering::Relaxed)
    }

    fn current(&self) -> Option<Cached> {
        self.cached
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// HTTP-Client für den Token-Abruf: aus dem Client des Deployments (gleiche SSRF-Regeln und
    /// Vertrauensanker; gesetzt beim ersten `Provider::prepare`). Teilen sich mehrere
    /// Deployments eine Token-Quelle, gilt der Client des ersten.
    pub fn use_client(&self, client: &UpstreamClient) {
        if self.client.get().is_none() {
            let _ = self.client.set(self.fetcher.client_for(client));
        }
    }

    fn client(&self) -> Result<&UpstreamClient, UpstreamError> {
        self.client
            .get_or_init(|| {
                UpstreamClient::with_defaults()
                    .map_err(|e| {
                        token_error(
                            ErrorClass::Internal,
                            format!("HTTP-Client für Token-Abruf: {e}"),
                            Some(500),
                        )
                    })
                    .and_then(|c| self.fetcher.client_for(&c))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Sorgt für ein gültiges Token: sofort zurück, wenn eines im Cache liegt (ggf. mit
    /// Erneuerung im Hintergrund), sonst Abruf (einer für alle wartenden Anfragen).
    pub async fn ensure(self: &Arc<Self>) -> Result<(), UpstreamError> {
        let now = Instant::now();
        if let Some(c) = self.current()
            && c.valid_until > now
        {
            if c.valid_until <= now + self.refresh_lead {
                self.spawn_background(now);
            }
            return Ok(());
        }
        let seen = self.generation.load(Ordering::Acquire);
        let mut flight = self.flight.lock().await;
        if self
            .current()
            .is_some_and(|c| c.valid_until > Instant::now())
        {
            return Ok(());
        }
        // Während des Wartens lief ein Abruf: dessen Fehler teilen statt sofort neu abzurufen.
        if self.generation.load(Ordering::Acquire) != seen
            && let Some(e) = &flight.last_error
        {
            return Err(e.clone());
        }
        let result = self.fetch().await;
        flight.last_error = result.as_ref().err().cloned();
        self.generation.fetch_add(1, Ordering::AcqRel);
        result
    }

    fn spawn_background(self: &Arc<Self>, now: Instant) {
        if self
            .background_not_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|t| now < t)
            || self.background.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let flight = me.flight.lock().await;
            let still_due = me
                .current()
                .is_none_or(|c| c.valid_until <= Instant::now() + me.refresh_lead);
            if still_due && let Err(e) = me.fetch().await {
                tracing::warn!(
                    source = me.fetcher.label(),
                    error = %e.error.message,
                    "Token-Erneuerung im Hintergrund fehlgeschlagen"
                );
                *me.background_not_before
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) =
                    Some(Instant::now() + BACKGROUND_RETRY);
            }
            drop(flight);
            me.background.store(false, Ordering::Release);
        });
    }

    async fn fetch(&self) -> Result<(), UpstreamError> {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let client = self.client()?;
        let got = self.fetcher.fetch(client).await.inspect_err(|e| {
            tracing::warn!(
                source = self.fetcher.label(),
                class = e.class.as_str(),
                status = e.upstream_status,
                error = %e.error.message,
                "Token-Abruf fehlgeschlagen"
            );
        })?;
        // Sehr kurze Laufzeiten: höchstens die Hälfte als Sicherheitsabstand.
        let margin = SAFETY_MARGIN.min(got.expires_in / 2);
        let valid_until = started + got.expires_in - margin;
        *self.cached.write().unwrap_or_else(PoisonError::into_inner) = Some(Cached {
            token: got.token,
            valid_until,
        });
        Ok(())
    }
}

impl<F: TokenFetcher> TokenSource for RefreshingToken<F> {
    fn bearer_token(&self) -> Result<SecretString, ApiError> {
        match self.current() {
            Some(c) if c.valid_until > Instant::now() => Ok(c.token),
            _ => Err(ApiError::new(
                ErrorKind::BadGateway,
                "kein gültiges Zugriffstoken für den Anbieter",
            )
            .with_code("upstream_authentication_error")),
        }
    }
}

/// Formular an den Token-Endpunkt (über `aigw-oauth`, gleiche Limits und Auswertung).
pub(crate) async fn post_token_form(
    client: &UpstreamClient,
    token_url: &Uri,
    body: String,
) -> Result<FetchedToken, UpstreamError> {
    aigw_oauth::token::post_token_form(client.outbound(), token_url, body)
        .await
        .map_err(UpstreamError::from)
}
