// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Roher TCP-Verbindungsaufbau mit denselben SSRF-Regeln wie [`crate::OutboundClient`]
//! (Egress-Proxy, AIGW-138): Namensauflösung über [`Resolve`], Prüfung jeder Adresse mit
//! [`AddressGuard::allows`], Verbindung nur zu erlaubten Adressen (der Reihe nach, bis eine
//! klappt). Der Name wird genau einmal aufgelöst und mit der geprüften Adresse verbunden –
//! kein Zeitfenster für DNS-Rebinding.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;

use crate::error::OutboundError;
use crate::resolve::{AddressGuard, Resolve};

/// Baut eine TCP-Verbindung zu `host:port` auf (`host` ohne Klammern bei IPv6 oder mit).
///
/// Fehler: [`OutboundError::Blocked`] (keine erlaubte Adresse), [`OutboundError::Timeout`]
/// (Gesamtzeit `timeout` für Auflösung und Aufbau), sonst [`OutboundError::Connect`].
pub async fn connect_tcp(
    guard: &AddressGuard,
    resolver: &dyn Resolve,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), OutboundError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let fut = async {
        let ips: Vec<IpAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => resolver
                .resolve(bare)
                .await
                .map_err(|e| OutboundError::Connect(format!("{bare}: Namensauflösung: {e}")))?,
        };
        let allowed: Vec<SocketAddr> = ips
            .iter()
            .copied()
            .filter(|ip| guard.allows(bare, *ip))
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if allowed.is_empty() {
            let addrs = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            tracing::warn!(host = %bare, addrs = %addrs, "TCP-Verbindung durch SSRF-Regeln gesperrt");
            return Err(OutboundError::Blocked(format!(
                "{bare} löst nur auf nicht erlaubte Adressen auf ({addrs})"
            )));
        }
        let mut last = None;
        for addr in allowed {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok((s, addr));
                }
                Err(e) => last = Some(format!("{addr}: {e}")),
            }
        }
        Err(OutboundError::Connect(last.unwrap_or_default()))
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => Err(OutboundError::Timeout(timeout)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StaticResolver;

    #[tokio::test]
    async fn blocks_private_and_connects_allowed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let r = StaticResolver::new().with("rebind.example", ["127.0.0.1".parse().unwrap()]);
        let t = Duration::from_secs(2);
        let err = connect_tcp(&AddressGuard::strict(), &r, "rebind.example", port, t)
            .await
            .err();
        assert!(matches!(err, Some(OutboundError::Blocked(_))), "{err:?}");
        let err = connect_tcp(&AddressGuard::strict(), &r, "127.0.0.1", port, t)
            .await
            .err();
        assert!(matches!(err, Some(OutboundError::Blocked(_))), "{err:?}");
        let ok = connect_tcp(&AddressGuard::Trusted, &r, "rebind.example", port, t).await;
        assert!(ok.is_ok());
    }
}
