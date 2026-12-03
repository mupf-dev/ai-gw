// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

//! SNI aus dem TLS-ClientHello lesen (ohne TLS aufzubrechen), um Host-Spoofing im
//! `CONNECT`-Tunnel zu erkennen: Ein Client, der `CONNECT erlaubt.example:443` schickt, darf im
//! Tunnel keine TLS-Verbindung zu `verboten.example` aufbauen (Domain Fronting über ein
//! erlaubtes CDN bleibt möglich, wenn beide Namen dieselbe Adresse haben – dagegen hilft nur
//! TLS-Inspektion, siehe Konzept 19).
//!
//! Unterstützt ClientHellos über mehrere TLS-Records (große Schlüsselanteile, z. B. hybride
//! Post-Quanten-Verfahren). Encrypted Client Hello (ECH) zeigt nur die äußere SNI – sie muss
//! ebenfalls passen.

/// Größte gelesene ClientHello-Nachricht (Byte).
pub const MAX_HELLO_BYTES: usize = 64 * 1024;

/// Ergebnis von [`parse_client_hello`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// Noch nicht genug Daten.
    NeedMore,
    /// Kein TLS-Handshake (anderes Protokoll).
    NotTls,
    /// TLS, aber kein gültiges ClientHello.
    Malformed,
    /// ClientHello mit SNI (klein geschrieben) oder ohne.
    Parsed(Option<String>),
}

/// Liest das ClientHello aus den ersten Bytes eines Tunnels.
pub fn parse_client_hello(buf: &[u8]) -> Hello {
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0;
    loop {
        if pos == 0 && buf.first().is_some_and(|&b| b != 0x16) {
            return Hello::NotTls;
        }
        if pos == 0 && buf.get(1).is_some_and(|&b| b != 3) {
            return Hello::NotTls;
        }
        let Some(head) = buf.get(pos..pos + 5) else {
            return Hello::NeedMore;
        };
        if head[0] != 0x16 {
            return Hello::Malformed;
        }
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if len == 0 || len > 16_384 + 256 {
            return Hello::Malformed;
        }
        let Some(body) = buf.get(pos + 5..pos + 5 + len) else {
            return Hello::NeedMore;
        };
        hs.extend_from_slice(body);
        pos += 5 + len;
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return Hello::Malformed;
            }
            let mlen = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
            if mlen > MAX_HELLO_BYTES {
                return Hello::Malformed;
            }
            if let Some(msg) = hs.get(4..4 + mlen) {
                return parse_body(msg).map_or(Hello::Malformed, Hello::Parsed);
            }
        }
    }
}

/// Lesekopf über einem Byte-Slice.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }
}

/// ClientHello-Körper → SNI (`Some(None)` = keine SNI, `None` = fehlerhaft).
fn parse_body(msg: &[u8]) -> Option<Option<String>> {
    let mut c = Cur(msg);
    c.take(2 + 32)?; // legacy_version, random
    c.vec8()?; // session id
    c.vec16()?; // cipher suites
    c.vec8()?; // compression
    if c.0.is_empty() {
        return Some(None);
    }
    let mut ext = Cur(c.vec16()?);
    while !ext.0.is_empty() {
        let ty = ext.u16()?;
        let data = ext.vec16()?;
        if ty != 0 {
            continue;
        }
        let mut list = Cur(Cur(data).vec16()?);
        while !list.0.is_empty() {
            let kind = list.u8()?;
            let name = list.vec16()?;
            if kind == 0 {
                let ok = !name.is_empty()
                    && name.len() <= 253
                    && name
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
                if !ok {
                    return None;
                }
                return Some(Some(
                    String::from_utf8_lossy(name)
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                ));
            }
        }
        return Some(None);
    }
    Some(None)
}

/// Baut ein minimales ClientHello (Tests, auch für Integrationstests anderer Crates).
#[doc(hidden)]
pub fn test_client_hello(sni: Option<&str>, split_records: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(0); // session id
    body.extend_from_slice(&[0, 2, 0x13, 0x01]); // eine Cipher Suite
    body.extend_from_slice(&[1, 0]); // compression null
    let mut exts = Vec::new();
    // Füll-Extension (Padding, Typ 21) zuerst.
    exts.extend_from_slice(&[0, 21, 0, 4, 0, 0, 0, 0]);
    if let Some(name) = sni {
        let n = name.as_bytes();
        let nl = u16::try_from(n.len()).unwrap_or(0);
        let list_len = nl + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&[0, 0]);
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&nl.to_be_bytes());
        exts.extend_from_slice(n);
    }
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    let l = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    hs.extend_from_slice(&l[1..]);
    hs.extend_from_slice(&body);
    let record = |payload: &[u8]| {
        let mut r = vec![0x16, 3, 1];
        r.extend_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
        r.extend_from_slice(payload);
        r
    };
    if split_records {
        let (a, b) = hs.split_at(hs.len() / 2);
        let mut out = record(a);
        out.extend(record(b));
        out
    } else {
        record(&hs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni() {
        let h = test_client_hello(Some("Example.COM"), false);
        assert_eq!(
            parse_client_hello(&h),
            Hello::Parsed(Some("example.com".into()))
        );
        let h = test_client_hello(Some("a.example"), true);
        assert_eq!(
            parse_client_hello(&h),
            Hello::Parsed(Some("a.example".into()))
        );
        for n in 0..h.len() {
            assert_eq!(parse_client_hello(&h[..n]), Hello::NeedMore, "{n}");
        }
        let h = test_client_hello(None, false);
        assert_eq!(parse_client_hello(&h), Hello::Parsed(None));
    }

    #[test]
    fn rejects_other() {
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), Hello::NotTls);
        assert_eq!(parse_client_hello(b"SSH-2.0"), Hello::NotTls);
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]),
            Hello::Malformed
        );
        assert_eq!(parse_client_hello(&[0x16, 3, 1, 0, 0]), Hello::Malformed);
    }
}
