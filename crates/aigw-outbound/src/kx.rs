// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Sichtbarkeit des Schlüsselaustauschs ausgehender Verbindungen (AIGW-148).
//!
//! [`KxRecorder`] umhüllt den HTTPS-Connector: Nach jedem neuen TLS-Handshake zählt er die
//! ausgehandelte Gruppe (`aigw_tls_handshakes_total{direction="outbound"}`) und schreibt sie
//! auf `debug` ins Log (Feld `tls_group`, mit Host). Wiederverwendete Pool-Verbindungen zählen
//! nicht erneut. Klartext-Verbindungen (`http://`) werden nicht gezählt.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use aigw_core::tls::{Direction, record_handshake};
use http::Uri;
use hyper_rustls::MaybeHttpsStream;
use tower_service::Service;

use crate::tls::negotiated_group;

/// Connector-Hülle, die die ausgehandelte Gruppe neuer TLS-Verbindungen meldet.
#[derive(Debug, Clone)]
pub(crate) struct KxRecorder<C> {
    pub(crate) inner: C,
}

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<C, T> Service<Uri> for KxRecorder<C>
where
    C: Service<Uri, Response = MaybeHttpsStream<T>>,
    C::Future: Send + 'static,
    T: 'static,
{
    type Response = MaybeHttpsStream<T>;
    type Error = C::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let fut = self.inner.call(dst.clone());
        Box::pin(async move {
            let stream = fut.await?;
            if let MaybeHttpsStream::Https(s) = &stream {
                let (_, conn) = s.inner().get_ref();
                let group = negotiated_group(conn);
                record_handshake(Direction::Outbound, group);
                tracing::debug!(
                    host = dst.host().unwrap_or_default(),
                    tls_group = group.unwrap_or("none"),
                    tls_version = ?conn.protocol_version(),
                    "TLS-Verbindung aufgebaut"
                );
            }
            Ok(stream)
        })
    }
}
