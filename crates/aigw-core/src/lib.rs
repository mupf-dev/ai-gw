// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Gemeinsame Grundlagen von ai-gw: Typen, Fehler, Konfigurationsmodell, kanonische IR
//! ([`ir`]) und Wire-Formate mit Konvertern ([`wire`]).
//!
//! Die Konfiguration liegt zur Laufzeit vollständig im RAM (E4); dieses Crate enthält nur das
//! Datenmodell und das Laden aus einer Datei, keinen Zugriff auf Persistenz.

pub mod approvals;
pub mod config;
pub mod deprecations;
pub mod egress;
pub mod error;
pub mod ir;
pub mod mcp;
pub mod mcp_auth;
pub mod notice;
pub mod observe;
pub mod paths;
pub mod resource;
pub mod runs;
pub mod runtime_settings;
pub mod snapshot;
pub mod startup;
pub mod tls;
pub mod tools;
pub mod types;
pub mod upstream;
pub mod validate;
pub mod wasm;
pub mod wire;
pub mod workload;

pub use config::Config;
pub use error::{Error, Result};

/// Version des Gateways (aus `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Produktname, wie er in API-Antworten und Logs erscheint.
pub const NAME: &str = "SymphonAI";
