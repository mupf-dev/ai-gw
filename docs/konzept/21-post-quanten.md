# 21 – Post-Quanten-Kryptografie (AIGW-148)

**Status: umgesetzt mit AIGW-148 (Entscheidung E49 in [00-entscheidungen.md](00-entscheidungen.md)).**
Betrieb: [konfiguration.md](../betrieb/konfiguration.md) (`tls`, `server.*.tls`),
[haertung.md](../betrieb/haertung.md), Sicherheitsreview S-45.

Ziel: Verkehr, der heute mitgeschnitten wird, soll auch mit einem künftigen
kryptografisch relevanten Quantenrechner nicht entschlüsselbar sein („harvest now, decrypt later“).
Das betrifft den **Schlüsselaustausch** jeder TLS-Verbindung. Signaturen (Zertifikate, JWT,
Sigstore) sind nur gegen Fälschung *zum Zeitpunkt der Prüfung* zu schützen; dort ist die Lage
weniger dringend und hängt an externen Ökosystemen (§4).

Grundsatz: **keine eigene Krypto.** SymphonAI wählt und sortiert nur Algorithmen, die rustls mit
aws-lc-rs bereitstellt (ML-KEM nach FIPS 203; aws-lc gibt es auch als FIPS-validierte Variante,
die SymphonAI derzeit nicht baut).

## 1 Recherche-Stand (Dezember 2026)

| Quelle | Stand |
|---|---|
| NIST FIPS 203 (ML-KEM) | final seit 13.08.2024 |
| NIST FIPS 204 (ML-DSA) | final seit 13.08.2024 (Errata-Hinweis 07/2026, keine inhaltliche Änderung) |
| NIST FIPS 205 (SLH-DSA) | final seit 13.08.2024 |
| IETF draft-ietf-tls-ecdhe-mlkem | veröffentlicht als **RFC 10024** (Proposed Standard, August 2026): `X25519MLKEM768` = `0x11EC` (empfohlen), `SecP256r1MLKEM768` = `0x11EB`, `SecP384r1MLKEM1024` = `0x11ED`; Key Share Client 1216 Byte, Server 1120 Byte |
| rustls 0.23.46 (im Lock) | Provider aws-lc-rs bringt `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM768`, `MLKEM1024`. Mit dem Crate-Feature `prefer-post-quantum` steht `X25519MLKEM768` in `DEFAULT_KX_GROUPS` **vorne**, ohne das Feature **hinten** |
| Browser/CDNs | Chrome, Firefox, Edge, Safari (seit 2025) und Cloudflare sprechen `X25519MLKEM768` standardmäßig |

**Befund vor AIGW-148:** Der Workspace bindet rustls mit `default-features = false` und ohne
`prefer-post-quantum`; kein anderes Crate im Baum schaltet die Standard-Features ein (geprüft mit
`cargo tree -e features -i rustls`). Damit stand `X25519MLKEM768` zwar in der Liste, aber an
letzter Stelle. Der rustls-Client schickt seinen Key Share für die erste Gruppe (`X25519`); ein
Server wählt dann `X25519`. **Effektiv war jeder ausgehende Handshake klassisch.** Eingehend gab
es kein TLS im Gateway (Reverse Proxy).

## 2 Bestandsaufnahme

| Stelle | Krypto | PQ-Stand nach AIGW-148 |
|---|---|---|
| Listener Daten-/Steuerebene | bisher nur Klartext hinter Reverse Proxy; neu optional TLS (`server.*.tls`, rustls) | hybrid nach `tls.key_exchange`; hinter einem Proxy entscheidet dessen TLS-Stack |
| Anbieter (OpenAI, Anthropic, Azure, Bedrock, Vertex …) | `aigw-outbound` (hyper-rustls, rustls/aws-lc-rs) | hybrid nach `tls.key_exchange` |
| MCP-Upstreams, Token-/Discovery-Endpunkte, OAuth (AIGW-154/155/156/157) | `aigw-outbound` | hybrid |
| Webhooks, externe Guardrails, OIDC-Login/JWKS, Workload-JWKS, OTLP | `aigw-outbound` (eigene CA-Dateien über `TlsOptions`) | hybrid |
| Redis (redis-rs, `tokio-rustls-comp`) | `ClientConfig::builder()` → Prozess-Provider | hybrid nach YAML/Umgebung (ohne UI-Override, der Provider wird vor dem Lesen der Overrides gesetzt) |
| Postgres (sqlx `tls-rustls-aws-lc-rs`) | baut `aws_lc_rs::default_provider()` selbst | immer `X25519MLKEM768` zuerst (Feature `prefer-post-quantum`), nicht konfigurierbar |
| Egress-Proxy (`CONNECT`) | kein TLS-Aufbruch | Ende-zu-Ende zwischen Agent und Ziel, SymphonAI sieht nur SNI |
| Secrets (Master-Key) | AES-256-GCM, Schlüsselableitung HMAC-SHA-256 je Key-ID | quantenresistent (§5) |
| API-Keys, Admin-Keys, Audit-Kette | SHA-256 | quantenresistent als Hash (§5) |
| Webhook-Signatur, Laufkennungen | HMAC-SHA-256 | quantenresistent (§5) |
| JWT-Prüfung (Workload/Agent, OIDC) | RS256, ES256, EdDSA über aws-lc-rs | klassisch, abhängig vom IdP (§4) |
| Client-Assertions (Entra, Vertex) | RS256 / ES256 | klassisch, abhängig vom IdP (§4) |
| WASM-Module | Ed25519, Sigstore (ECDSA P-256/P-384 über Fulcio, Rekor) | klassisch (§4) |
| Release | Sigstore-Attestierungen (SLSA, SBOM), `SHA256SUMS`, signierter Tag | klassisch, abhängig von Sigstore (§4) |

## 3 Schlüsselaustausch: `tls.key_exchange`

```yaml
tls:
  key_exchange: hybrid-preferred   # hybrid-preferred | hybrid-only | classic
```

| Wert | Gruppen (Reihenfolge) | Wirkung |
|---|---|---|
| `hybrid-preferred` (Standard) | `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | Client schickt Key Shares für `X25519MLKEM768` **und** `X25519` (rustls-Optimierung, kein zusätzlicher Round Trip bei klassischen Servern). Server nimmt hybrid, wenn der Client es anbietet |
| `hybrid-only` | nur `X25519MLKEM768`, nur TLS 1.3 | Gegenstellen ohne ML-KEM scheitern im Handshake – für Umgebungen mit Pflicht zu PQ |
| `classic` | `X25519`, `secp256r1`, `secp384r1` | Rückweg bei Middleboxes, die große ClientHellos (> 1 MTU) nicht vertragen |

- **Vorrang wie bei allen Startwerten:** YAML bzw. `AIGW_TLS__KEY_EXCHANGE` vor Startup-Override
  aus der Admin-UI vor Standard. Neustart nötig.
- **Steuerebene:** Der Listener der Steuerebene (und ein gemeinsamer Listener) nimmt nur den
  Wert aus YAML/Umgebung – ein Override aus der UI soll Admins nicht aussperren (wie E34).
- **Geltung:** Outbound-Client (alle Clients oben) und Datenebene: wirksamer Wert; Redis:
  YAML/Umgebung; Postgres: immer hybrid bevorzugt (§2).
- Umsetzung: `aigw_outbound::crypto_provider` setzt `CryptoProvider::kx_groups` aus den statischen
  Gruppen von `rustls::crypto::aws_lc_rs::kx_group`; `hybrid-only` entfernt zusätzlich die
  TLS-1.2-Suiten. Der Wert ist Teil des Cache-Schlüssels der Client-Konfigurationen.

### TLS am Listener

```yaml
server:
  data:
    tls:
      cert_file: /etc/aigw/tls/tls.crt   # Kette, Blatt zuerst
      key_file:  /etc/aigw/tls/tls.key   # PKCS#8, PKCS#1 oder SEC1
```

Optional; ohne bleibt der Listener Klartext (Reverse Proxy). Damit ist Ende-zu-Ende-PQ bis ins
Gateway möglich, auch wenn der vorgeschaltete Load Balancer (L4) kein ML-KEM kann. ALPN `h2` und
`http/1.1`, Handshake-Frist = `server.http.header_read_timeout_secs` (ohne: 10 s), Handshake in
der Verbindungsaufgabe (die Accept-Schleife blockiert nie). Zertifikat und Schlüssel werden beim
Start geprüft (passendes Paar, sonst Abbruch) und danach höchstens alle 30 s auf Änderungen
geprüft – ein erneuertes Zertifikat gilt ohne Neustart, ein fehlerhaftes neues Paar wird mit
Warnung verworfen. Keine Client-Zertifikate (mTLS) in dieser Stufe.

## 4 Signaturen: Bewertung

| Bereich | Heute | PQ-Option | Bewertung |
|---|---|---|---|
| Server-Zertifikate (WebPKI) | ECDSA/RSA | ML-DSA-Zertifikate sind in der WebPKI noch nicht ausrollbar (CA/B-Forum, Browser); Merkle Tree Certificates in Erprobung | Abwarten. Signaturen schützen nur gegen Fälschung **im Moment** des Handshakes, nicht gegen späte Entschlüsselung. rustls kann ML-DSA prüfen, sobald Provider und webpki es anbieten |
| JWT (Entra, OIDC, Workload) | RS256/ES256/EdDSA, vorgegeben vom IdP | JOSE-Entwürfe für ML-DSA existieren; Entra/Okta bieten nichts an | Abwarten; `aigw-jwt` ist algorithmusagil (Tabelle Alg ↔ Schlüsseltyp), neue Algorithmen sind eine Zeile plus Test |
| Client-Assertions (Entra, Vertex) | RS256/ES256 | abhängig vom IdP | Abwarten |
| WASM-Module | Ed25519, Sigstore (Fulcio ECDSA) | Sigstore plant PQ erst nach Fulcio/Rekor | Abwarten; Ed25519-Schlüssel sind Betreibersache und kurzlebig austauschbar |
| Release (Sigstore-Attestierungen) | ECDSA P-256 | dito | Abwarten; `SHA256SUMS` (SHA-256) bleibt als hashbasierter Anker |
| Lange Archivsignaturen (Audit-Kette) | SHA-256-Hashkette, keine Signatur | – | Hashketten sind nicht von Shor betroffen |

Fazit: **Kein Handlungsbedarf bei Signaturen jetzt.** Die Bedrohung „jetzt speichern, später
entschlüsseln“ trifft nur den Schlüsselaustausch. Sobald IdPs, Sigstore und die WebPKI ML-DSA
anbieten, folgen wir; die Prüfungen sind jeweils als Tabelle Algorithmus → aws-lc-rs-Verfahren
gebaut (Krypto-Agilität, §6).

## 5 Symmetrische Verfahren und Hashes

- **AES-256-GCM** (Secrets, Nutzer-Tokens): Grover halbiert die effektive Schlüssellänge auf
  128 Bit – ausreichend (NIST-Kategorie 5 entspricht AES-256). Keine Änderung.
- **SHA-256** (API-Keys, Audit-Kette, Digests), **HMAC-SHA-256** (Webhooks, Laufkennungen,
  Schlüsselableitung): Kollisionsresistenz ~2^85 bzw. Urbildresistenz ~2^128 unter Quantenangriffen
  – ausreichend. **SHA-384** nur, wo Protokolle es vorgeben (TLS-Suiten, Sigstore P-384).
- **TLS-Suiten:** `TLS13_AES_256_GCM_SHA384` ist in rustls vorne; keine Änderung.

## 6 Krypto-Agilität

- Ein Provider (aws-lc-rs) für TLS und Anwendungskrypto; Auswahl zentral in
  `aigw_outbound::crypto_provider` bzw. als Tabellen (JWS-Algorithmen, Sigstore-Schlüsseltypen).
- `tls.key_exchange` ist ein Startwert mit UI-Override – ein Wechsel (z. B. auf `classic` bei
  Interop-Problemen oder `hybrid-only` bei Vorgaben) braucht keinen neuen Build.
- Secrets tragen Key-IDs und lassen sich rotieren (`aigw config rekey`); ein Wechsel des
  AEAD-Verfahrens wäre ein neues Schlüsselformat mit derselben Mechanik.
- Neue Gruppen (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) zählen bereits in den Metriken; sie
  anzubieten ist eine Erweiterung der Gruppenliste, sobald Bedarf besteht.

## 7 Sichtbarkeit

- **Metrik** `aigw_tls_handshakes_total{direction="inbound|outbound",group}` (Gruppen:
  `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`,
  `X25519`, `secp256r1`, `secp384r1`, `other`, `none`) und
  `aigw_tls_handshake_failures_total{direction="inbound"}`. Ausgehend zählt jede **neue**
  TLS-Verbindung (Pool-Wiederverwendung nicht).
- **Log** auf `debug`: `TLS-Verbindung aufgebaut` (Feld `tls_group`, `host`, `tls_version`) bzw.
  `TLS-Handshake (eingehend)`. Beim Start: `tls_key_exchange`, `data_tls`, `control_tls`.
- **Admin-API/UI:** `GET /admin/api/v1/tls` und Karte „TLS & Post-Quanten“ unter Einstellungen:
  wirksamer Wert mit Herkunft, angebotene Gruppen, TLS je Listener, Zähler eingehend/ausgehend
  mit Anteil hybrid; der Startwert ist unter „Startkonfiguration“ änderbar.

## 8 Grenzen und Restrisiken

- Hinter einem Reverse Proxy bestimmt dessen TLS-Stack den eingehenden Schlüsselaustausch
  (nginx/HAProxy mit OpenSSL ≥ 3.5, Envoy mit BoringSSL, Caddy/Go ≥ 1.24 können `X25519MLKEM768`).
- `hybrid-only` bricht Verbindungen zu Anbietern ohne ML-KEM ab – vorher die Metrik
  `aigw_tls_handshakes_total{direction="outbound",group!="X25519MLKEM768"}` prüfen.
- Größere ClientHellos (~1,2 KB Key Share) können alte Middleboxes stören (tldr.fail) – dann
  `classic`.
- Signaturen bleiben klassisch (§4).
