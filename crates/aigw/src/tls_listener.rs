// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! TLS direkt am Listener (AIGW-148, `server.data.tls`, `server.control.tls`).
//!
//! - rustls mit aws-lc-rs, Gruppen nach `tls.key_exchange` ([`aigw_outbound::crypto_provider`]):
//!   `hybrid-preferred` nimmt `X25519MLKEM768`, wenn der Client es anbietet (sonst klassisch),
//!   `hybrid-only` lehnt Clients ohne ML-KEM ab, `classic` nimmt nur klassische Gruppen.
//! - ALPN `h2` und `http/1.1`; TLS 1.2 und 1.3 (`hybrid-only`: nur 1.3).
//! - Zertifikat und Schlüssel (PEM) werden beim Start geprüft und danach höchstens alle
//!   [`RELOAD_CHECK`] auf Änderungen (Größe, Änderungszeit) geprüft und neu geladen – ein
//!   erneuertes Zertifikat (ACME, cert-manager) gilt ohne Neustart. Ein fehlerhaftes neues Paar
//!   wird verworfen (Warnung), das alte bleibt aktiv.
//! - Die ausgehandelte Gruppe zählt `aigw_tls_handshakes_total{direction="inbound"}`,
//!   gescheiterte Handshakes `aigw_tls_handshake_failures_total`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use aigw_core::tls::{KeyExchange, ListenerTls};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

/// Höchstens so oft wird auf geänderte Zertifikatsdateien geprüft.
pub(crate) const RELOAD_CHECK: Duration = Duration::from_secs(30);

/// TLS-Acceptor eines Listeners (mit `Debug` für [`crate::server::Listeners`]).
#[derive(Clone)]
pub(crate) struct Acceptor(pub(crate) TlsAcceptor);

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Acceptor")
    }
}

/// Baut den TLS-Acceptor eines Listeners; Fehler (Datei fehlt, Schlüssel passt nicht) brechen
/// den Start ab.
pub(crate) fn acceptor(
    name: &str,
    cfg: &ListenerTls,
    kx: KeyExchange,
) -> Result<Option<Acceptor>, String> {
    let (Some(cert), Some(key)) = (&cfg.cert_file, &cfg.key_file) else {
        return Ok(None);
    };
    let provider = Arc::new(aigw_outbound::crypto_provider(kx));
    let resolver = ReloadingCert::new(cert.clone(), key.clone(), Arc::clone(&provider))
        .map_err(|e| format!("{name}: {e}"))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{name}: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(Acceptor(TlsAcceptor::from(Arc::new(config)))))
}

/// Größe und Änderungszeit beider Dateien.
type Fingerprint = [(u64, u128); 2];

fn fingerprint(cert: &Path, key: &Path) -> std::io::Result<Fingerprint> {
    let one = |p: &Path| -> std::io::Result<(u64, u128)> {
        let m = std::fs::metadata(p)?;
        let mtime = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        Ok((m.len(), mtime))
    };
    Ok([one(cert)?, one(key)?])
}

fn load(cert: &Path, key: &Path, provider: &CryptoProvider) -> Result<CertifiedKey, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("cert_file {}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "cert_file {}: keine Zertifikate (PEM erwartet)",
            cert.display()
        ));
    }
    let key_der = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("key_file {}: {e}", key.display()))?;
    CertifiedKey::from_der(certs, key_der, provider).map_err(|e| format!("cert_file/key_file: {e}"))
}

struct Current {
    checked: Instant,
    fingerprint: Fingerprint,
    key: Arc<CertifiedKey>,
}

/// Zertifikat aus Dateien, bei Änderung neu geladen.
struct ReloadingCert {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    current: Mutex<Current>,
}

impl fmt::Debug for ReloadingCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadingCert")
            .field("cert", &self.cert)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl ReloadingCert {
    fn new(cert: PathBuf, key: PathBuf, provider: Arc<CryptoProvider>) -> Result<Self, String> {
        let fp = fingerprint(&cert, &key).map_err(|e| format!("Zertifikatsdateien: {e}"))?;
        let loaded = load(&cert, &key, &provider)?;
        Ok(Self {
            current: Mutex::new(Current {
                checked: Instant::now(),
                fingerprint: fp,
                key: Arc::new(loaded),
            }),
            cert,
            key,
            provider,
        })
    }

    /// Prüft (höchstens alle [`RELOAD_CHECK`]) auf geänderte Dateien.
    fn refresh(&self, cur: &mut Current) {
        if cur.checked.elapsed() < RELOAD_CHECK {
            return;
        }
        cur.checked = Instant::now();
        let Ok(fp) = fingerprint(&self.cert, &self.key) else {
            tracing::warn!(cert = %self.cert.display(), "TLS-Zertifikat nicht lesbar – bisheriges bleibt aktiv");
            return;
        };
        if fp == cur.fingerprint {
            return;
        }
        match load(&self.cert, &self.key, &self.provider) {
            Ok(k) => {
                cur.key = Arc::new(k);
                cur.fingerprint = fp;
                tracing::info!(cert = %self.cert.display(), "TLS-Zertifikat neu geladen");
            }
            // Halb geschriebene Dateien: beim nächsten Prüfen erneut versuchen.
            Err(e) => {
                tracing::warn!(error = %e, "TLS-Zertifikat ungültig – bisheriges bleibt aktiv")
            }
        }
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let mut cur = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        self.refresh(&mut cur);
        Some(Arc::clone(&cur.key))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Testzertifikat für `localhost`/`127.0.0.1` (ECDSA P-256, gültig bis 2126), ausgestellt
    /// von der Test-CA `CA` (mit openssl erzeugt, nur für Tests).
    pub(crate) const CERT: &str = include_str!("../tests/fixtures/tls/localhost.crt.testpem");
    pub(crate) const KEY: &str = include_str!("../tests/fixtures/tls/localhost.key.testpem");
    pub(crate) const CA: &str = include_str!("../tests/fixtures/tls/ca.crt.testpem");

    pub(crate) fn write_pair(dir: &Path) -> (PathBuf, PathBuf) {
        std::fs::create_dir_all(dir).unwrap();
        let (c, k) = (dir.join("tls.crt"), dir.join("tls.key"));
        std::fs::write(&c, CERT).unwrap();
        std::fs::write(&k, KEY).unwrap();
        (c, k)
    }

    #[test]
    fn missing_or_broken_files_fail_at_start() {
        let dir = std::env::temp_dir().join(format!("aigw-tls-listener-{}", std::process::id()));
        let (c, k) = write_pair(&dir);
        let ok = ListenerTls {
            cert_file: Some(c.clone()),
            key_file: Some(k.clone()),
        };
        assert!(
            acceptor("server.data.tls", &ok, KeyExchange::HybridOnly)
                .unwrap()
                .is_some()
        );
        assert!(
            acceptor("x", &ListenerTls::default(), KeyExchange::Classic)
                .unwrap()
                .is_none()
        );
        let swapped = ListenerTls {
            cert_file: Some(k),
            key_file: Some(c),
        };
        let e = acceptor("server.data.tls", &swapped, KeyExchange::HybridPreferred).unwrap_err();
        assert!(e.starts_with("server.data.tls: "), "{e}");
        let missing = ListenerTls {
            cert_file: Some(dir.join("fehlt.crt")),
            key_file: Some(dir.join("fehlt.key")),
        };
        assert!(acceptor("server.control.tls", &missing, KeyExchange::HybridPreferred).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
