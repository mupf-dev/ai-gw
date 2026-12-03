// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! `aigw run-token` – holt eine Laufkennung über `POST /v1/runs` (AIGW-129).
//!
//! Standardausgabe ist ein JSON-Objekt mit dem Header, z. B. `{"x-aigw-run": "aigwr1.…"}` –
//! passend für Claude Codes `headersHelper` (ein Befehl, der die Header eines MCP-Servers als
//! JSON-Objekt ausgibt). Mit `--cache` wird eine noch gültige Kennung wiederverwendet: der
//! Helfer läuft bei jedem Verbindungsaufbau (und nach `401`/`403` erneut), ein Agentenlauf soll
//! aber **eine** Laufkennung behalten. Der Cache gilt nur für dieselben Angaben (URL, Agent,
//! Subjekt, Auslöser, Gültigkeit) – ein neuer Auslöser (`--trigger-ref`) ergibt einen neuen Lauf.
//! Eine gesperrte Kennung bleibt im Cache: Nach einem Not-Aus holt der Helfer **keinen**
//! frischen Lauf (Cache-Datei löschen = bewusst neuer Lauf).
//!
//! Zugang: `--api-key` bzw. `AIGW_API_KEY`, oder `--api-key-file` bzw. `AIGW_API_KEY_FILE`
//! (Datei mit dem Key; Claude Code entfernt Variablen mit `KEY`/`TOKEN` im Namen aus der
//! Umgebung von Helfern aus Projekt-Konfigurationen). Ziel: `--url` bzw. `AIGW_URL` (Basis der
//! Datenebene, z. B. `https://gw.example.org`). Zeitlimit Standard 8 s (Claude Code bricht
//! einen `headersHelper` nach 10 s ab).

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
    #[arg(
        long,
        env = "AIGW_API_KEY",
        hide_env_values = true,
        required_unless_present = "api_key_file"
    )]
    api_key: Option<String>,
    /// Datei mit dem API-Key (erste Zeile; Alternative zu `--api-key`).
    #[arg(long, env = "AIGW_API_KEY_FILE", conflicts_with = "api_key")]
    api_key_file: Option<PathBuf>,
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
    /// Bei `--format headers` zusätzlich `authorization: Bearer <API-Key>` ausgeben – dann
    /// braucht die MCP-Konfiguration des Clients keinen Key (Claude Code `headersHelper`).
    #[arg(long)]
    include_authorization: bool,
    /// Zeitlimit (Sekunden; unter den 10 s, nach denen Claude Code einen `headersHelper`
    /// abbricht).
    #[arg(long, default_value_t = 8)]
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

fn render(format: RunTokenFormat, reply: &Value, auth: Option<&str>) -> Result<String, String> {
    let token = reply
        .get("token")
        .and_then(Value::as_str)
        .ok_or("Antwort ohne token")?;
    Ok(match format {
        RunTokenFormat::Headers => {
            let mut h = json!({ aigw_core::runs::RUN_HEADER: token });
            if let Some(key) = auth {
                h["authorization"] = json!(format!("Bearer {key}"));
            }
            h.to_string()
        }
        RunTokenFormat::Token => token.to_owned(),
        RunTokenFormat::Json => reply.to_string(),
    })
}

/// Noch gültige Kennung aus dem Cache (gleiche URL und Angaben, Restlaufzeit ≥ 5 Minuten).
fn cached(args: &RunTokenArgs, body: &Value) -> Option<Value> {
    let path = args.cache.as_ref()?;
    let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if v.get("url").and_then(Value::as_str) != Some(args.url.as_str())
        || v.get("request") != Some(body)
    {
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
    ensure_parent(path)?;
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

/// Legt das Verzeichnis der Cache-Datei an (Rechte 0700).
fn ensure_parent(path: &std::path::Path) -> Result<(), String> {
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    if dir.exists() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Exklusive Sperre neben der Cache-Datei (`<cache>.lock`): Claude Code ruft den Helfer für
/// mehrere MCP-Server gleichzeitig auf – ohne Sperre entstünden mehrere Läufe. Die Sperre
/// endet mit dem Prozess (bzw. dem Schließen der Datei).
fn lock_cache(path: &std::path::Path) -> Result<std::fs::File, String> {
    ensure_parent(path)?;
    let lock = path.with_extension("lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .map_err(|e| format!("{}: {e}", lock.display()))?;
    f.lock().map_err(|e| format!("{}: {e}", lock.display()))?;
    Ok(f)
}

/// API-Key aus `--api-key` oder der ersten Zeile von `--api-key-file`.
fn api_key(args: &RunTokenArgs) -> Result<String, String> {
    if let Some(k) = &args.api_key {
        return Ok(k.clone());
    }
    let path = args.api_key_file.as_ref().ok_or("--api-key fehlt")?;
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = raw.lines().next().unwrap_or("").trim();
    if key.is_empty() {
        return Err(format!("{}: leer", path.display()));
    }
    Ok(key.to_owned())
}

/// Body von `POST /v1/runs` aus den Argumenten.
fn request_body(args: &RunTokenArgs) -> Result<Value, String> {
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
    Ok(body)
}

async fn exec(args: &RunTokenArgs) -> Result<String, String> {
    let body = request_body(args)?;
    let api_key = api_key(args)?;
    let auth = args.include_authorization.then_some(api_key.as_str());
    let _lock = match &args.cache {
        Some(p) => Some(lock_cache(p)?),
        None => None,
    };
    if let Some(v) = cached(args, &body) {
        return render(args.format, &v, auth);
    }
    let base = args.url.trim_end_matches('/');
    let uri = format!("{base}/v1/runs");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header(http::header::AUTHORIZATION, format!("Bearer {api_key}"))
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
        c["request"] = body;
        if let Err(e) = store_cache(path, &c) {
            tracing::warn!(error = %e, "Cache der Laufkennung nicht schreibbar");
        }
    }
    render(args.format, &v, auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_output_is_json_object() {
        let v = json!({"token": "aigwr1.k.p.s", "runId": "x"});
        assert_eq!(
            render(RunTokenFormat::Headers, &v, None).unwrap(),
            r#"{"x-aigw-run":"aigwr1.k.p.s"}"#
        );
        let h: Value =
            serde_json::from_str(&render(RunTokenFormat::Headers, &v, Some("sk-1")).unwrap())
                .unwrap();
        assert_eq!(
            h,
            json!({"x-aigw-run": "aigwr1.k.p.s", "authorization": "Bearer sk-1"})
        );
        assert_eq!(
            render(RunTokenFormat::Token, &v, Some("sk-1")).unwrap(),
            "aigwr1.k.p.s"
        );
        assert!(render(RunTokenFormat::Headers, &json!({}), None).is_err());
    }

    #[derive(clap::Parser)]
    struct T {
        #[command(flatten)]
        args: RunTokenArgs,
    }

    fn parse(argv: &[&str]) -> RunTokenArgs {
        use clap::Parser as _;
        let mut all = vec!["t"];
        all.extend_from_slice(argv);
        T::try_parse_from(all).unwrap().args
    }

    #[test]
    fn cache_only_for_same_request_and_url() {
        let dir = std::env::temp_dir().join(format!("aigw-run-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("neu").join("run.json");
        let cache_s = cache.to_str().unwrap();
        let a = parse(&[
            "--api-key",
            "k",
            "--trigger",
            "ticket",
            "--trigger-ref",
            "OPS-1",
            "--cache",
            cache_s,
        ]);
        let body = request_body(&a).unwrap();
        assert_eq!(body, json!({"trigger": {"kind": "ticket", "ref": "OPS-1"}}));
        let exp = (time::OffsetDateTime::now_utc() + time::Duration::hours(1))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let entry =
            json!({"token": "aigwr1.k.p.s", "expiresAt": exp, "url": a.url, "request": body});
        store_cache(&cache, &entry).unwrap();
        assert!(cached(&a, &body).is_some());
        // Sperre: ein zweiter Halter wartet, bis der erste freigibt.
        let l = lock_cache(&cache).unwrap();
        let c2 = cache.clone();
        let t = std::thread::spawn(move || lock_cache(&c2).map(|_| ()));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t.is_finished());
        drop(l);
        t.join().unwrap().unwrap();
        // Anderer Auslöser → neuer Lauf.
        let b = parse(&[
            "--api-key",
            "k",
            "--trigger",
            "ticket",
            "--trigger-ref",
            "OPS-2",
            "--cache",
            cache_s,
        ]);
        assert!(cached(&b, &request_body(&b).unwrap()).is_none());
        // Andere URL → neuer Lauf.
        let c = parse(&[
            "--api-key",
            "k",
            "--url",
            "http://other:4000",
            "--trigger",
            "ticket",
            "--trigger-ref",
            "OPS-1",
            "--cache",
            cache_s,
        ]);
        assert!(cached(&c, &body).is_none());
        // Bald abgelaufen → neuer Lauf.
        let soon = (time::OffsetDateTime::now_utc() + time::Duration::minutes(2))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        store_cache(
            &cache,
            &json!({"token": "t", "expiresAt": soon, "url": a.url, "request": body}),
        )
        .unwrap();
        assert!(cached(&a, &body).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn api_key_from_file_and_defaults() {
        let dir = std::env::temp_dir().join(format!("aigw-run-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("key");
        std::fs::write(&f, "sk-aigw-abc\n").unwrap();
        let a = parse(&["--api-key-file", f.to_str().unwrap()]);
        assert_eq!(api_key(&a).unwrap(), "sk-aigw-abc");
        assert_eq!(a.timeout, 8);
        std::fs::write(&f, "\n").unwrap();
        assert!(api_key(&a).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        // Ohne Key und Datei: Fehler beim Parsen (sofern AIGW_API_KEY nicht gesetzt ist).
        if std::env::var_os("AIGW_API_KEY").is_none()
            && std::env::var_os("AIGW_API_KEY_FILE").is_none()
        {
            use clap::Parser as _;
            assert!(T::try_parse_from(["t"]).is_err());
        }
    }
}
