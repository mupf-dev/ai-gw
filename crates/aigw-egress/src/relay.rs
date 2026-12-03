// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Bidirektionale Weiterleitung eines Tunnels mit Leerlauf-/Gesamtzeitlimit, Halbschließen
//! und Abbruch beim Herunterfahren.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use crate::metrics::End;

/// Puffergröße je Richtung.
const BUF: usize = 32 * 1024;

/// Zeitlimits eines Tunnels.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayLimits {
    /// Ohne Daten in beide Richtungen.
    pub(crate) idle: Duration,
    /// Gesamtdauer ab Beginn.
    pub(crate) deadline: Instant,
}

/// Ergebnis: Bytes Client → Ziel, Ziel → Client, Ende.
pub(crate) async fn relay<A, B>(
    client: A,
    upstream: B,
    limits: RelayLimits,
    mut stop: watch::Receiver<bool>,
) -> (u64, u64, End)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let mut cbuf = vec![0u8; BUF];
    let mut ubuf = vec![0u8; BUF];
    let (mut up, mut down) = (0u64, 0u64);
    let (mut c_open, mut u_open) = (true, true);
    let mut idle = Instant::now() + limits.idle;
    if *stop.borrow() {
        return (0, 0, End::Shutdown);
    }
    let end = loop {
        if !c_open && !u_open {
            break End::Closed;
        }
        tokio::select! {
            r = cr.read(&mut cbuf), if c_open => match r {
                Ok(0) => {
                    c_open = false;
                    let _ = uw.shutdown().await;
                }
                Ok(n) => {
                    if uw.write_all(&cbuf[..n]).await.is_err() {
                        break End::Error;
                    }
                    up += n as u64;
                    idle = Instant::now() + limits.idle;
                }
                Err(_) => break End::Error,
            },
            r = ur.read(&mut ubuf), if u_open => match r {
                Ok(0) => {
                    u_open = false;
                    let _ = cw.shutdown().await;
                }
                Ok(n) => {
                    if cw.write_all(&ubuf[..n]).await.is_err() {
                        break End::Error;
                    }
                    down += n as u64;
                    idle = Instant::now() + limits.idle;
                }
                Err(_) => break End::Error,
            },
            () = sleep_until(idle) => break End::Idle,
            () = sleep_until(limits.deadline) => break End::MaxDuration,
            r = stop.changed() => {
                if r.is_err() || *stop.borrow() {
                    break End::Shutdown;
                }
            }
        }
    };
    if end != End::Closed {
        let _ = cw.shutdown().await;
        let _ = uw.shutdown().await;
    }
    (up, down, end)
}
