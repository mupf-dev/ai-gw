// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Egress-Proxy von SymphonAI (AIGW-138, `docs/konzept/19-lauf-kontrolle.md`).
//!
//! Forward-Proxy als eigener Listener (`egress.listen`, Standard `:4003`, nur mit
//! `egress.enabled`) für den übrigen ausgehenden Verkehr von Agenten und Sandboxes
//! (Paketquellen, git, curl …). Zusammen mit einer Firewall („nach außen nur Proxy,
//! LLM-Gateway, Tool-Gateway“) ist er der einzige Weg ins Internet.
//!
//! - **HTTP `CONNECT`** (HTTPS-Tunnel ohne TLS-Aufbruch) und **einfaches HTTP-Forwarding**
//!   (`GET http://host/…`).
//! - **Anmeldung** über `Proxy-Authorization` (Basic mit API-Key bzw. Run-Token als
//!   Passwort, oder Bearer), sonst `407` ([`auth`]).
//! - **Regeln** nach Host (CONNECT-Ziel bzw. URI): Port-Allowlist, Allow-/Denylist (Glob)
//!   global, je Team und je Key; Ausschluss gewinnt, Standard: alles verboten ([`rules`]).
//! - **SNI-Abgleich** im Tunnel gegen das `CONNECT`-Ziel ([`sni`]).
//! - **SSRF-Schutz** beim Verbindungsaufbau über [`aigw_outbound::connect_tcp`] (dieselbe
//!   geprüfte Namensauflösung wie alle anderen ausgehenden Verbindungen); private Ziele nur
//!   über `egress.allow_private`.
//! - **Laufzuordnung** über die Schnittstelle [`run::RunControl`] (Andockstelle für
//!   AIGW-129/131/139; bis dahin [`run::NoRuns`]).
//! - **Log je Verbindung** (Ziel, Entscheidung, Bytes, Dauer, Key/Team, `run_id`),
//!   Metriken `aigw_egress_*` ([`metrics`]), Limits (gleichzeitige Tunnel je Key, Leerlauf,
//!   Höchstdauer), geordnetes Herunterfahren.

pub mod auth;
pub mod metrics;
mod relay;
pub mod rules;
pub mod run;
mod server;
pub mod sni;

pub use auth::{EgressAuth, Principal, ProxyCredentials, StaticAuth, parse_proxy_authorization};
pub use metrics::EgressMetrics;
pub use rules::EgressRules;
pub use run::{EgressEvent, NoRuns, RunBinding, RunControl, RunState};
pub use server::{EgressBuilder, EgressServer, PolicySource};
