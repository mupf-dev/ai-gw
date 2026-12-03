// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! **Andockstelle Laufkennung** (AIGW-129/131, Traceability AIGW-139).
//!
//! Der Egress-Proxy kennt Läufe nur über diese Schnittstelle. Bis die Laufkennung
//! (`x-aigw-run`, Run-Token, Laufzustand `tainted`/`sensitive`, append-only Ereignistabelle je
//! `run_id`) gemergt ist, gilt [`NoRuns`]: kein Passwort ist ein Run-Token, kein Lauf ist
//! sensibel, Ereignisse werden verworfen. Die Verdrahtung im Binary (`crates/aigw/src/egress.rs`)
//! tauscht nach dem Merge nur die Implementierung aus.
//!
//! Ablauf je Verbindung:
//! 1. [`RunControl::resolve`] – ist das Passwort ein gültiges Run-Token, gilt der Lauf samt
//!    zugehörigem Key; sonst Prüfung als API-Key.
//! 2. [`RunControl::state`] – ist der Lauf `sensitive`, sind nur Ziele aus `egress.internal`
//!    erreichbar (Abflusssperre).
//! 3. [`RunControl::taint`] – erlaubter Aufruf eines Ziels außerhalb von `egress.internal`
//!    markiert den Lauf als `tainted` (Flags sind nur setzbar).
//! 4. [`RunControl::record`] – ein Ereignis je Verbindung (auch Ablehnungen) für die
//!    Traceability-Sicht.

use std::fmt;

use crate::auth::{BoxFuture, Principal, ProxyCredentials};

/// Über ein Run-Token angemeldeter Lauf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunBinding {
    /// Laufkennung.
    pub run_id: String,
    /// Key/Team, dem der Lauf gehört (Regeln und Limits wie bei Anmeldung mit diesem Key).
    pub principal: Principal,
}

/// Zustand eines Laufs (nur setzbare Flags).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunState {
    /// Lauf hat nicht vertrauenswürdige Daten gesehen.
    pub tainted: bool,
    /// Lauf hat sensible Daten gesehen → nur interne Ziele.
    pub sensitive: bool,
}

/// Ereignis einer Proxy-Verbindung (für die append-only Ereignistabelle je `run_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEvent {
    /// Laufkennung.
    pub run_id: String,
    /// `CONNECT` oder HTTP-Methode.
    pub method: String,
    /// Zielhost.
    pub host: String,
    /// Zielport.
    pub port: u16,
    /// `allow` oder Ablehnungsgrund.
    pub decision: &'static str,
    /// Bytes Client → Ziel.
    pub bytes_up: u64,
    /// Bytes Ziel → Client.
    pub bytes_down: u64,
    /// Dauer in Millisekunden.
    pub duration_ms: u64,
    /// Ziel liegt in `egress.internal`.
    pub internal: bool,
}

/// Laufkennung, Laufzustand und Ereignisse (siehe Moduldoku).
pub trait RunControl: Send + Sync + fmt::Debug + 'static {
    /// Lauf zu einem Run-Token; `None` = kein (gültiges) Run-Token.
    fn resolve<'a>(&'a self, creds: &'a ProxyCredentials) -> BoxFuture<'a, Option<RunBinding>>;
    /// Aktueller Zustand des Laufs.
    fn state<'a>(&'a self, run_id: &'a str) -> BoxFuture<'a, RunState>;
    /// Markiert den Lauf als `tainted` (Quelle: Egress-Ziel `host`).
    fn taint<'a>(&'a self, run_id: &'a str, host: &'a str) -> BoxFuture<'a, ()>;
    /// Meldet ein Ereignis (darf nicht blockieren; Puffern ist Sache der Implementierung).
    fn record(&self, event: EgressEvent);
}

/// Platzhalter ohne Laufkennung (bis AIGW-129/131 verdrahtet sind).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRuns;

impl RunControl for NoRuns {
    fn resolve<'a>(&'a self, _creds: &'a ProxyCredentials) -> BoxFuture<'a, Option<RunBinding>> {
        Box::pin(std::future::ready(None))
    }

    fn state<'a>(&'a self, _run_id: &'a str) -> BoxFuture<'a, RunState> {
        Box::pin(std::future::ready(RunState::default()))
    }

    fn taint<'a>(&'a self, _run_id: &'a str, _host: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(std::future::ready(()))
    }

    fn record(&self, _event: EgressEvent) {}
}
