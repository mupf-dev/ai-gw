// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Token-Cache für die MCP-Upstream-Anmeldung (AIGW-154, Konzept 20 §8.3/§10).
//!
//! - [`TokenCell`]: ein Token je Profil im RAM, gültig bis `Ablauf − skew` (höchstens die
//!   halbe Laufzeit). Fehlt ein gültiges Token, holt **ein** Aufrufer es; alle anderen warten
//!   und teilen das Ergebnis. Ein Fehlschlag wird eine Sekunde lang geteilt (kein Sturm gegen
//!   den Token-Endpunkt). [`TokenCell::invalidate`] verwirft genau die Generation, die der
//!   Upstream mit `401` abgelehnt hat – parallele `401` lösen nur einen Neuabruf aus.
//! - [`RefreshLimiter`]: höchstens `n` Token-Abrufe je Minute und Instanz.
//! - [`TokenRegistry`]: begrenzte Zuordnung Schlüssel → [`TokenCell`] (LRU).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use aigw_core::ir::ErrorClass;
use aigw_core::resource::SecretString;
use tokio::time::Instant;

use crate::token::{FetchedToken, TokenError, TokenOutcome};

/// Zukunft eines Token-Abrufs.
pub type FetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<FetchedToken, TokenError>> + Send + 'a>>;

/// Quelle eines Tokens (hält ihren HTTP-Client selbst).
pub trait TokenFetch: Send + Sync + fmt::Debug + 'static {
    /// Holt ein neues Token.
    fn fetch(&self) -> FetchFuture<'_>;
}

/// Begrenzung der Token-Abrufe je Minute und Instanz.
#[derive(Debug)]
pub struct RefreshLimiter {
    max: u32,
    window: Mutex<(Instant, u32)>,
}

impl RefreshLimiter {
    /// Höchstens `max` Abrufe je Minute.
    pub fn new(max: u32) -> Self {
        Self {
            max: max.max(1),
            window: Mutex::new((Instant::now(), 0)),
        }
    }

    /// Einen Abruf anmelden; `false` = Grenze erreicht.
    pub fn try_acquire(&self) -> bool {
        let mut w = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if now.duration_since(w.0) >= Duration::from_secs(60) {
            *w = (now, 0);
        }
        if w.1 >= self.max {
            return false;
        }
        w.1 += 1;
        true
    }
}

#[derive(Clone)]
struct Cached {
    token: SecretString,
    valid_until: Instant,
    generation: u64,
}

/// Ausgegebenes Token mit seiner Generation (für [`TokenCell::invalidate`]).
#[derive(Clone)]
pub struct TokenLease {
    /// Token.
    pub token: SecretString,
    /// Generation des Tokens.
    pub generation: u64,
    /// Aus dem Cache (kein Abruf).
    pub cached: bool,
}

impl fmt::Debug for TokenLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenLease")
            .field("generation", &self.generation)
            .field("cached", &self.cached)
            .finish_non_exhaustive()
    }
}

/// Zuletzt geteilter Fehler.
struct Failure {
    at: Instant,
    error: TokenError,
}

/// Token eines Profils mit Cache und gemeinsamem Abruf.
pub struct TokenCell {
    fetcher: Box<dyn TokenFetch>,
    skew: Duration,
    limiter: Option<Arc<RefreshLimiter>>,
    cached: RwLock<Option<Cached>>,
    flight: tokio::sync::Mutex<Option<Failure>>,
    generation: AtomicU64,
    fetches: AtomicU64,
}

impl fmt::Debug for TokenCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenCell")
            .field("fetcher", &self.fetcher)
            .field("fetches", &self.fetches.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Wie lange ein Fehlschlag geteilt wird.
const FAILURE_SHARE: Duration = Duration::from_secs(1);

impl TokenCell {
    /// Neue Zelle; Tokens gelten bis `Ablauf − skew`.
    pub fn new(
        fetcher: Box<dyn TokenFetch>,
        skew: Duration,
        limiter: Option<Arc<RefreshLimiter>>,
    ) -> Self {
        Self {
            fetcher,
            skew,
            limiter,
            cached: RwLock::new(None),
            flight: tokio::sync::Mutex::new(None),
            generation: AtomicU64::new(0),
            fetches: AtomicU64::new(0),
        }
    }

    fn current(&self) -> Option<Cached> {
        self.cached
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|c| c.valid_until > Instant::now())
    }

    /// Anzahl der Abrufe (Tests, Diagnose).
    pub fn fetch_count(&self) -> u64 {
        self.fetches.load(Ordering::Relaxed)
    }

    /// Gültiges Token (aus dem Cache oder neu geholt).
    pub async fn get(&self) -> Result<TokenLease, TokenError> {
        if let Some(c) = self.current() {
            return Ok(TokenLease {
                token: c.token,
                generation: c.generation,
                cached: true,
            });
        }
        let mut flight = self.flight.lock().await;
        if let Some(c) = self.current() {
            return Ok(TokenLease {
                token: c.token,
                generation: c.generation,
                cached: true,
            });
        }
        if let Some(f) = flight.as_ref()
            && f.at.elapsed() < FAILURE_SHARE
        {
            return Err(f.error.clone());
        }
        if let Some(l) = &self.limiter
            && !l.try_acquire()
        {
            return Err(TokenError::new(
                TokenOutcome::Error,
                ErrorClass::RateLimit,
                "zu viele Token-Abrufe (mcp.auth.max_refresh_per_minute)",
                None,
            ));
        }
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        match self.fetcher.fetch().await {
            Ok(got) => {
                let margin = self.skew.min(got.expires_in / 2);
                let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
                let c = Cached {
                    token: got.token,
                    valid_until: started + got.expires_in.saturating_sub(margin),
                    generation,
                };
                *self.cached.write().unwrap_or_else(PoisonError::into_inner) = Some(c.clone());
                *flight = None;
                Ok(TokenLease {
                    token: c.token,
                    generation,
                    cached: false,
                })
            }
            Err(e) => {
                *flight = Some(Failure {
                    at: Instant::now(),
                    error: e.clone(),
                });
                Err(e)
            }
        }
    }

    /// Verwirft das Token der Generation `generation` (Upstream antwortete `401`). Ein
    /// inzwischen neueres Token bleibt erhalten.
    pub fn invalidate(&self, generation: u64) {
        let mut c = self.cached.write().unwrap_or_else(PoisonError::into_inner);
        if c.as_ref().is_some_and(|c| c.generation == generation) {
            *c = None;
        }
    }
}

/// Begrenzte Zuordnung Schlüssel → [`TokenCell`] (am längsten ungenutzt fliegt zuerst).
pub struct TokenRegistry<K> {
    cap: usize,
    cells: Mutex<HashMap<K, (Arc<TokenCell>, Instant)>>,
}

impl<K> fmt::Debug for TokenRegistry<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRegistry")
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl<K: Hash + Eq + Clone> TokenRegistry<K> {
    /// Höchstens `cap` Einträge.
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            cells: Mutex::new(HashMap::new()),
        }
    }

    /// Zelle für `key`, sonst mit `make` angelegt.
    pub fn get_or_insert<E>(
        &self,
        key: &K,
        make: impl FnOnce() -> Result<TokenCell, E>,
    ) -> Result<Arc<TokenCell>, E> {
        let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some((cell, used)) = cells.get_mut(key) {
            *used = now;
            return Ok(Arc::clone(cell));
        }
        let cell = Arc::new(make()?);
        while cells.len() >= self.cap {
            let Some(oldest) = cells
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cells.remove(&oldest);
        }
        cells.insert(key.clone(), (Arc::clone(&cell), now));
        Ok(cell)
    }

    /// Anzahl der Einträge.
    pub fn len(&self) -> usize {
        self.cells
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Keine Einträge?
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::AtomicU32;

    use super::*;

    #[derive(Debug)]
    struct Counter {
        n: Arc<AtomicU32>,
        fail: bool,
        secs: u64,
    }

    impl TokenFetch for Counter {
        fn fetch(&self) -> FetchFuture<'_> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail {
                    return Err(TokenError::auth("nein"));
                }
                Ok(FetchedToken {
                    token: SecretString::new(format!("t{n}")),
                    expires_in: Duration::from_secs(self.secs),
                })
            })
        }
    }

    fn cell(fail: bool, secs: u64) -> (Arc<TokenCell>, Arc<AtomicU32>) {
        let n = Arc::new(AtomicU32::new(0));
        let c = TokenCell::new(
            Box::new(Counter {
                n: Arc::clone(&n),
                fail,
                secs,
            }),
            Duration::from_secs(120),
            None,
        );
        (Arc::new(c), n)
    }

    #[tokio::test]
    async fn single_flight_cache_and_invalidate() {
        let (c, n) = cell(false, 3600);
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let c = Arc::clone(&c);
            tasks.push(tokio::spawn(async move { c.get().await.unwrap() }));
        }
        let mut gens = Vec::new();
        for t in tasks {
            gens.push(t.await.unwrap().generation);
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert!(gens.iter().all(|g| *g == 1));
        let l = c.get().await.unwrap();
        assert!(l.cached);
        // Veraltete Generation: kein Neuabruf; aktuelle: genau einer.
        c.invalidate(0);
        assert!(c.get().await.unwrap().cached);
        c.invalidate(1);
        let l = c.get().await.unwrap();
        assert!(!l.cached);
        assert_eq!(l.token.expose(), "t2");
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn short_lifetime_uses_half_as_margin_and_failures_are_shared() {
        let (c, _) = cell(false, 2);
        assert!(!c.get().await.unwrap().cached);
        assert!(c.get().await.unwrap().cached);
        let (f, n) = cell(true, 60);
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let f = Arc::clone(&f);
            tasks.push(tokio::spawn(async move { f.get().await.is_err() }));
        }
        for t in tasks {
            assert!(t.await.unwrap());
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn limiter_and_registry_bound() {
        let l = RefreshLimiter::new(2);
        assert!(l.try_acquire() && l.try_acquire());
        assert!(!l.try_acquire());
        let r: TokenRegistry<u32> = TokenRegistry::new(2);
        for k in 0..5u32 {
            r.get_or_insert::<()>(&k, || {
                Ok(TokenCell::new(
                    Box::new(Counter {
                        n: Arc::default(),
                        fail: false,
                        secs: 60,
                    }),
                    Duration::ZERO,
                    None,
                ))
            })
            .unwrap();
        }
        assert_eq!(r.len(), 2);
    }
}
