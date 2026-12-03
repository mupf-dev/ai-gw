// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! `aigw run-token` – holt eine Laufkennung über `POST /v1/runs` (AIGW-129).
//!
//! Standardausgabe ist ein JSON-Objekt mit dem Header, z. B. `{"x-aigw-run": "aigwr1.…"}` –
//! passend für Claude Codes `headersHelper` (ein Befehl, der die Header eines MCP-Servers als
//! JSON-Objekt ausgibt). Mit `--cache` wird eine noch gültige Kennung wiederverwendet: der
//! Helfer läuft bei jedem Verbindungsaufbau, ein Agentenlauf soll aber **eine** Laufkennung
//! behalten.
//!
//! Zugang: `--api-key` bzw. `AIGW_API_KEY` (oder ein Workload-Access-Token). Ziel:
//! `--url` bzw. `AIGW_URL` (Basis der Datenebene, z. B. `https://gw.example.org`).

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use aigw_outbound::{AddressGuard, FetchLimits, OutboundClient};
use bytes::Bytes;
use clap::{Args, ValueEnum};
use serde_json::{Value, json};

/// Ausgabeformat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum RunTokenFormat {
    /// `{"x-aigw-run": "…"}` (Claude Code `headersHelper`).
    Headers,
    /// Nur das Token.
    Token,
    /// Vollständige Antwort (`runId`, `token`, `expiresAt`, `tainted`).
    Json,
}

/// Argumente von `aigw run-token`.
#[derive(Debug, Args)]
pub(crate) struct RunTokenArgs {
    /// Basis-URL der Datenebene (z. B. `https://gw.example.org`).
    #[arg(long, env = "AIGW_URL", default_value = "http://127.0.0.1:4000")]
    url: String,
    /// API-Key (oder Workload-Access-Token) – besser über `AIGW_API_KEY`.
    #[arg(long, env = "AIGW_API_KEY", hide_env_values = true)]
    api_key: String,
    /// Name des Agenten.
    #[arg(long, env = "AIGW_RUN_AGENT")]
    agent: Option<String>,
    /// Mensch, in dessen Auftrag der Lauf läuft.
    #[arg(long, env = "AIGW_RUN_SUBJECT")]
    subject: Option<String>,
    /// Art des Auslösers: `ticket`, `mail`, `webhook`, `manual`.
    #[arg(long, env = "AIGW_RUN_TRIGGER", default_value = "manual")]
    trigger: String,
    /// Bezug des Auslösers (z. B. Ticket-Schlüssel).
    #[arg(long = "trigger-ref", env = "AIGW_RUN_TRIGGER_REF")]
    trigger_ref: Option<String>,
    /// Auslöser ausdrücklich als nicht vertrauenswürdig kennzeichnen (Lauf startet `tainted`).
    #[arg(long, conflicts_with = "trusted")]
    untrusted: bool,
    /// Auslöser ausdrücklich als vertrauenswürdig kennzeichnen.
    #[arg(long)]
    trusted: bool,
    /// Gültigkeit in Sekunden (Standard: Gateway, `runs.default_ttl_secs`).
    #[arg(long)]
    ttl: Option<u64>,
    /// Datei zum Wiederverwenden einer noch gültigen Kennung (Rechte 0600).
    #[arg(long, env = "AIGW_RUN_CACHE")]
    cache: Option<PathBuf>,
    /// Ausgabe.
    #[arg(long, value_enum, default_value_t = RunTokenFormat::Headers)]
    format: RunTokenFormat,
    /// Zeitlimit (Sekunden).
    #[arg(long, default_value_t = 15)]
    timeout: u64,
}

/// Restlaufzeit, unter der eine gecachte Kennung nicht mehr verwendet wird (Sekunden).
const MIN_REMAINING_SECS: i64 = 300;

pub(crate) fn run(args: &RunTokenArgs) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e.to_string()),
    };
    match rt.block_on(exec(args)) {
        Ok(out) => {
            let _ = writeln!(std::io::stdout(), "{out}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn fail(msg: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "aigw run-token: {msg}");
    ExitCode::FAILURE
}

fn render(format: RunTokenFormat, reply: &Value) -> Result<String, String> {
    let token = reply
        .get("token")
        .and_then(Value::as_str)
        .ok_or("Antwort ohne token")?;
    Ok(match format {
        RunTokenFormat::Headers => json!({ aigw_core::runs::RUN_HEADER: token }).to_string(),
        RunTokenFormat::Token => token.to_owned(),
        RunTokenFormat::Json => reply.to_string(),
    })
}

/// Noch gültige Kennung aus dem Cache (gleiche URL, Restlaufzeit ≥ 5 Minuten).
fn cached(args: &RunTokenArgs) -> Option<Value> {
    let path = args.cache.as_ref()?;
    let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if v.get("url").and_then(Value::as_str) != Some(args.url.as_str()) {
        return None;
    }
    let exp = v.get("expiresAt").and_then(Value::as_str)?;
    let exp =
        time::OffsetDateTime::parse(exp, &time::format_description::well_known::Rfc3339).ok()?;
    let left = exp.unix_timestamp() - time::OffsetDateTime::now_utc().unix_timestamp();
    (left >= MIN_REMAINING_SECS).then_some(v)
}

fn store_cache(path: &PathBuf, v: &Value) -> Result<(), String> {
    let data = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&data).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

async fn exec(args: &RunTokenArgs) -> Result<String, String> {
    if let Some(v) = cached(args) {
        return render(args.format, &v);
    }
    let trigger_kind = aigw_core::runs::TriggerKind::parse(&args.trigger)
        .ok_or("--trigger: ticket, mail, webhook oder manual")?;
    let mut trigger = json!({"kind": trigger_kind.as_str()});
    if let Some(r) = &args.trigger_ref {
        trigger["ref"] = json!(r);
    }
    if args.untrusted {
        trigger["trusted"] = json!(false);
    } else if args.trusted {
        trigger["trusted"] = json!(true);
    }
    let mut body = json!({"trigger": trigger});
    if let Some(a) = &args.agent {
        body["agent"] = json!(a);
    }
    if let Some(s) = &args.subject {
        body["subject"] = json!(s);
    }
    if let Some(t) = args.ttl {
        body["ttlSecs"] = json!(t);
    }
    let base = args.url.trim_end_matches('/');
    let uri = format!("{base}/v1/runs");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", args.api_key),
        )
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::USER_AGENT, "aigw-run-token")
        .body(Bytes::from(body.to_string()))
        .map_err(|e| format!("--url: {e}"))?;
    // Ziel kommt vom Aufrufer selbst (Kommandozeile/Umgebung) – kein Adressfilter.
    let client = OutboundClient::new(AddressGuard::Trusted).map_err(|e| e.to_string())?;
    let limits = FetchLimits::new(Duration::from_secs(args.timeout.max(1)), 64 * 1024);
    let reply = client
        .fetch(req, &limits)
        .await
        .map_err(|e| format!("{uri}: {e}"))?;
    let v: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
    if !reply.status.is_success() {
        let msg = v
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("ohne Meldung");
        return Err(format!("{uri}: HTTP {} – {msg}", reply.status.as_u16()));
    }
    if let Some(path) = &args.cache {
        let mut c = v.clone();
        c["url"] = json!(args.url);
        if let Err(e) = store_cache(path, &c) {
            tracing::warn!(error = %e, "Cache der Laufkennung nicht schreibbar");
        }
    }
    render(args.format, &v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_output_is_json_object() {
        let v = json!({"token": "aigwr1.k.p.s", "runId": "x"});
        assert_eq!(
            render(RunTokenFormat::Headers, &v).unwrap(),
            r#"{"x-aigw-run":"aigwr1.k.p.s"}"#
        );
        assert_eq!(render(RunTokenFormat::Token, &v).unwrap(), "aigwr1.k.p.s");
        assert!(render(RunTokenFormat::Headers, &json!({})).is_err());
    }
}
