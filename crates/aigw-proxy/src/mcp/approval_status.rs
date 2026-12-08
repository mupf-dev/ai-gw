// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Werkzeug `aigw__approval_status` (AIGW-140): Status eines eigenen Freigabeantrags lesen und
//! auf die Entscheidung warten (Long-Poll).
//!
//! - **Zugriff:** nur Anträge derselben Bindung (`run:<id>` bzw. ohne Laufkennung
//!   `key:<id>`); fremde oder unbekannte IDs ergeben dieselbe Antwort „nicht gefunden“.
//! - **Warten:** bis zur Entscheidung, zum Ablauf oder `waitSecs`. Geweckt wird über die
//!   Weckrufe des Speichers (im Prozess direkt, Postgres `NOTIFY aigw_approval` von anderen
//!   Instanzen) und zusätzlich durch eine Fallback-Abfrage im Takt `poll_interval_ms`.
//! - **Beenden:** Trennt der Client (Future fallengelassen) oder bricht er per
//!   `notifications/cancelled` ab, endet das Warten sofort. Eine Sperre bzw. ein Not-Aus des
//!   Laufs beendet das Warten mit `run_revoked`.
//! - **Ressourcen:** Gleichzeitig Wartende sind je Instanz (`max_waiters`) und je API-Key
//!   (`max_waiters_per_key`) begrenzt; darüber hinaus wird ohne Warten geantwortet.
//! - **Nie ausführend:** Das Werkzeug liest nur. Ausgeführt wird ausschließlich durch die
//!   Wiederholung des identischen Aufrufs (genau einmal, §7.2).

use std::sync::Arc;
use std::time::Duration;

use aigw_core::approvals::{ApprovalState, ApprovalStatus};
use aigw_core::config::ApprovalStatusConfig;
use aigw_core::resource::Id;
use aigw_mcp::ClientError;
use aigw_mcp::RpcError;
use aigw_mcp::builtin::approval_status::{self as tool, Input};
use dashmap::DashMap;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tokio::time::Instant;

use crate::runs::RunService;

/// Begrenzung gleichzeitig Wartender (je Instanz und je API-Key).
#[derive(Debug)]
pub(crate) struct Waiters {
    cfg: ApprovalStatusConfig,
    global: Arc<Semaphore>,
    per_key: DashMap<Id, u32>,
}

/// Warteplatz; gibt ihn beim Fallenlassen frei (auch bei Abbruch).
pub(crate) struct WaitPermit {
    _global: OwnedSemaphorePermit,
    waiters: Arc<Waiters>,
    key: Option<Id>,
}

impl Drop for WaitPermit {
    fn drop(&mut self) {
        if let Some(k) = self.key {
            self.waiters.per_key.remove_if_mut(&k, |_, n| {
                *n = n.saturating_sub(1);
                *n == 0
            });
        }
    }
}

impl Waiters {
    pub(crate) fn new(cfg: ApprovalStatusConfig) -> Self {
        let n = usize::try_from(cfg.max_waiters).unwrap_or(1).max(1);
        Self {
            global: Arc::new(Semaphore::new(n)),
            per_key: DashMap::new(),
            cfg,
        }
    }

    pub(crate) fn config(&self) -> &ApprovalStatusConfig {
        &self.cfg
    }

    /// Warteplatz ohne Blockieren (`None`: alle Plätze belegt).
    pub(crate) fn try_acquire(self: &Arc<Self>, key: Option<Id>) -> Option<WaitPermit> {
        let global = Arc::clone(&self.global).try_acquire_owned().ok()?;
        if let Some(k) = key {
            let mut slot = self.per_key.entry(k).or_insert(0);
            if *slot >= self.cfg.max_waiters_per_key {
                return None;
            }
            *slot += 1;
        }
        Some(WaitPermit {
            _global: global,
            waiters: Arc::clone(self),
            key,
        })
    }

    /// Belegte Warteplätze (für Tests).
    #[cfg(test)]
    pub(crate) fn in_use(&self) -> usize {
        usize::try_from(self.cfg.max_waiters).unwrap_or(0) - self.global.available_permits()
    }
}

/// Ein Aufruf von `approval_status` mit seiner Bindung.
pub(crate) struct StatusCall {
    pub(crate) runs: Arc<RunService>,
    pub(crate) waiters: Arc<Waiters>,
    /// Lauf (Bindung `run:<id>`).
    pub(crate) run_id: Option<Id>,
    /// API-Key (Bindung `key:<id>` ohne Lauf; Begrenzung je Key).
    pub(crate) api_key_id: Option<Id>,
    /// Obergrenze für `waitSecs` (aktueller Stand, AIGW-144).
    pub(crate) max_wait_secs: u64,
}

const BUSY_NOTE: &str = "Alle Warteplätze sind belegt – ohne Warten beantwortet; in einigen \
                         Sekunden erneut abfragen.";

fn unavailable(e: &str) -> ClientError {
    tracing::error!(error = %e, "Freigabestatus nicht lesbar");
    ClientError::Rpc(RpcError::gateway(
        aigw_mcp::jsonrpc::INTERNAL_ERROR,
        500,
        "approval_unavailable",
        "Freigabestatus nicht lesbar",
    ))
}

fn revoked(s: &ApprovalState) -> Value {
    let mut v = tool::tool_error(
        "run_revoked",
        &format!(
            "Lauf gesperrt – Warten auf Antrag {} beendet; der Aufruf wird nicht ausgeführt.",
            s.id
        ),
    );
    v["_meta"]["aigw"]["approvalId"] = Value::String(s.id.to_string());
    v["_meta"]["aigw"]["status"] = Value::String(s.status.as_str().to_owned());
    v
}

impl StatusCall {
    fn binding(&self) -> Option<String> {
        match (self.run_id, self.api_key_id) {
            (Some(r), _) => Some(format!("run:{r}")),
            (None, Some(k)) => Some(format!("key:{k}")),
            // Ohne Key (AllowAll) gibt es keine Bindung und damit keine Anträge.
            (None, None) => None,
        }
    }

    fn run_revoked(&self, s: &ApprovalState) -> bool {
        s.run_revoked || self.run_id.is_some_and(|r| self.runs.is_revoked(r))
    }

    async fn read(&self, id: Id, binding: &str) -> Result<Option<ApprovalState>, ClientError> {
        self.runs
            .approval_state(id, binding)
            .await
            .map_err(|e| unavailable(&e))
    }

    /// Führt den Aufruf aus (`arguments` des `tools/call`).
    pub(crate) async fn call(self, args: &Value) -> Result<Value, ClientError> {
        let cfg = self.waiters.config().clone();
        let Input {
            approval_id: id,
            wait_secs,
        } = match tool::parse_input(args, self.max_wait_secs) {
            Ok(i) => i,
            Err(m) => {
                return Ok(tool::tool_error(
                    "invalid_arguments",
                    &format!("Ungültige Eingabe: {m}"),
                ));
            }
        };
        let Some(binding) = self.binding() else {
            return Ok(tool::not_found(id));
        };
        // Vor dem ersten Lesen abonnieren: kein verpasster Weckruf zwischen Lesen und Warten.
        let mut signals = if wait_secs > 0 {
            self.runs.approval_signals()
        } else {
            None
        };
        let started = Instant::now();
        let Some(mut state) = self.read(id, &binding).await? else {
            return Ok(tool::not_found(id));
        };
        if self.run_revoked(&state) {
            return Ok(revoked(&state));
        }
        if state.status != ApprovalStatus::Pending || wait_secs == 0 {
            return Ok(tool::render(&state, 0, None));
        }
        let Some(_permit) = self.waiters.try_acquire(self.api_key_id) else {
            return Ok(tool::render(&state, 0, Some(BUSY_NOTE)));
        };
        let deadline = started + Duration::from_secs(wait_secs);
        let poll = Duration::from_millis(cfg.poll_interval_ms);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let next = (now + poll).min(deadline);
            let wake = match signals.as_mut() {
                Some(rx) => tokio::select! {
                    r = rx.recv() => match r {
                        Ok(sig) => Wake::Signal(sig == id || Some(sig) == self.run_id),
                        Err(broadcast::error::RecvError::Lagged(_)) => Wake::Signal(true),
                        Err(broadcast::error::RecvError::Closed) => Wake::Closed,
                    },
                    () = tokio::time::sleep_until(next) => Wake::Signal(true),
                },
                None => {
                    tokio::time::sleep_until(next).await;
                    Wake::Signal(true)
                }
            };
            match wake {
                Wake::Signal(false) => continue,
                Wake::Closed => signals = None,
                Wake::Signal(true) => {}
            }
            let Some(s) = self.read(id, &binding).await? else {
                return Ok(tool::not_found(id));
            };
            state = s;
            if self.run_revoked(&state) {
                return Ok(revoked(&state));
            }
            if state.status != ApprovalStatus::Pending {
                break;
            }
        }
        let waited = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(tool::render(&state, waited, None))
    }
}

enum Wake {
    /// Weckruf bzw. Takt; `false`: Ruf für einen anderen Antrag (nicht neu lesen).
    Signal(bool),
    /// Kanal geschlossen: nur noch Fallback-Abfrage.
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiters_limit_global_and_per_key() {
        let w = Arc::new(Waiters::new(ApprovalStatusConfig {
            max_waiters: 3,
            max_waiters_per_key: 2,
            ..ApprovalStatusConfig::default()
        }));
        let a = Some(Id::now_v7());
        let b = Some(Id::now_v7());
        let p1 = w.try_acquire(a).unwrap();
        let p2 = w.try_acquire(a).unwrap();
        assert!(w.try_acquire(a).is_none(), "je Key höchstens 2");
        let p3 = w.try_acquire(b).unwrap();
        assert!(w.try_acquire(b).is_none(), "global höchstens 3");
        assert_eq!(w.in_use(), 3);
        drop(p1);
        let p4 = w.try_acquire(a).unwrap();
        drop((p2, p3, p4));
        assert_eq!(w.in_use(), 0);
        assert!(w.per_key.is_empty(), "Zähler je Key aufgeräumt");
    }
}
