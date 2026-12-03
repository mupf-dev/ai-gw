# 19 – Lauf-Kontrolle

Stand: Phase 16 · Herkunft: Kundenanforderung „Laufkennung und Pförtner“

> Dieses Dokument wird von mehreren Paketen der Phase 16 ergänzt; hier steht der Abschnitt
> des Egress-Proxys (AIGW-138).

## Egress-Proxy (AIGW-138)

### Zweck und Einordnung

Agenten und ihre Sandboxes brauchen außer LLM-Gateway (`:4000`) und Tool-Gateway (`/mcp`)
weiteren ausgehenden Verkehr: Paketquellen (npm, PyPI, crates.io), git-Hosts, Dokumentation.
Der Egress-Proxy ist dafür der **einzige** Weg nach außen. Erzwungen wird das durch die
Firewall der Sandbox: nach außen nur **Proxy, LLM-Gateway, Tool-Gateway**.

Der Proxy ist ein eigener Listener (`egress.listen`, Standard `:4003`) im selben Binary,
standardmäßig aus (`egress.enabled: false`). Er ist kein Paket-Proxy/Cache und keine
Firewall; er entscheidet je Verbindung nach Metadaten (Ziel, Port, Key/Team, Laufzustand) –
nie nach Inhalt.

### Protokolle

- **HTTP `CONNECT`** für HTTPS: Tunnel ohne TLS-Aufbruch. Sichtbar sind Ziel (`host:port`),
  SNI, Zeit und Bytemengen, nicht der Inhalt.
- **Einfaches HTTP-Forwarding** (`GET http://host/pfad`): Anfrage wird mit Origin-Form-URI,
  ohne Hop-by-Hop-Header und ohne `Proxy-Authorization` an das Ziel geschickt; `Host` wird
  aus dem Ziel gesetzt. `https://…` in absoluter Form wird abgelehnt (`400`, dafür CONNECT).
- Kein SOCKS (Claude Code, npm, pip, git, curl und docker können HTTP-Proxys).

### Anmeldung

`Proxy-Authorization: Basic base64(name:geheimnis)` – das Passwort ist ein API-Key oder ein
Run-Token; ohne Passwort gilt der Benutzername als Geheimnis. Alternativ `Bearer <geheimnis>`
(auch Access-Tokens von Workload-Identitäten, AIGW-115). Fehlt die Anmeldung oder ist sie
ungültig (unbekannt, gesperrt, abgelaufen): `407` mit `Proxy-Authenticate: Basic`.
Clients setzen das über `HTTPS_PROXY=http://agent:<key>@gateway:4003`.

### Regeln

Reihenfolge, deterministisch:

1. Port in `egress.ports` (Standard `443`, `80`), sonst `403 port`.
2. Ein `deny`-Muster aus global, Team oder Key passt → `403 excluded` (**Ausschluss
   gewinnt**).
3. Kein `allow`-Muster aus global, Team oder Key passt → `403 not_allowed` (**Standard:
   alles verboten**).
4. Lauf `sensitive` und Ziel nicht in `egress.internal` → `403 run_sensitive`
   (Abflusssperre; interne Ziele brauchen trotzdem ein `allow`).
5. Gleichzeitige Verbindungen des Keys ≥ `max_tunnels_per_key` → `429 limit`.
6. Verbindungsaufbau mit SSRF-Schutz (siehe unten) → `403 ssrf`, `502`, `504`.

Muster sind Globs ohne Groß-/Kleinschreibung, `*` steht für beliebige Zeichen auch über
Punkte hinweg: `*.github.com` passt auf `api.github.com` und `a.b.github.com`, nicht auf
`github.com`. Team-Regeln gelten über den Team-**Namen**, Key-Regeln über den Key-**Namen**.

Die Entscheidung steht im Antwort-Header `x-aigw-egress-decision` (Fehlersuche am Client).

**Ressource oder Konfiguration?** Erste Ausbaustufe: Regeln in der Startkonfiguration
(`egress:`), damit der Proxy ohne Datenbankschema-Änderung auskommt. Folgeschritt: Ressource
`EgressPolicy` (Admin-API, GitOps, Audit, Hot Reload) analog `ToolPolicy`; `EgressRules`
ist so geschnitten, dass es aus dem Snapshot statt aus `egress:` befüllt werden kann.

### Host-Spoofing: SNI-Abgleich

Im CONNECT-Tunnel liest der Proxy das TLS-ClientHello (auch über mehrere Records, z. B. mit
hybriden Post-Quanten-Schlüsseln), ohne TLS aufzubrechen, und vergleicht die SNI mit dem
CONNECT-Ziel (`egress.sni`):

| Modus | Verhalten |
|---|---|
| `require` (Standard) | Erste Daten müssen ein ClientHello sein; SNI muss gleich dem Ziel sein; ohne SNI nur bei IP-Zielen. |
| `match` | Ist eine SNI vorhanden, muss sie passen; andere Protokolle (z. B. Server-spricht-zuerst) sind erlaubt. |
| `off` | Kein Abgleich. |

Bei Abweichung wird der Tunnel geschlossen, bevor ein Byte das Ziel erreicht (Ergebnis
`sni_mismatch`). Grenze: Domain Fronting über ein CDN, bei dem erlaubter und verbotener Name
dieselbe Adresse und dieselbe SNI haben, erkennt nur TLS-Inspektion. Bei Encrypted Client
Hello (ECH) wird die äußere SNI geprüft.

### SSRF-Schutz

Der Verbindungsaufbau nutzt `aigw_outbound::connect_tcp` – dieselbe geprüfte Namensauflösung
wie alle anderen ausgehenden Verbindungen (AIGW-72): Der Name wird genau einmal aufgelöst,
jede Adresse gegen die SSRF-Regeln geprüft und nur mit erlaubten Adressen verbunden (kein
Zeitfenster für DNS-Rebinding). Private, lokale und Link-Local-Ziele (inkl. Cloud-Metadaten)
sind gesperrt, Freigaben nur über `egress.allow_private` (Hostname, `*.endung`, IP, CIDR –
gleiche Syntax wie `admin.allow_private_upstreams`, aber getrennt davon).

### Laufzuordnung (Andockstelle AIGW-129/131/139)

Der Proxy spricht Läufe ausschließlich über den Trait `aigw_egress::RunControl` an:

| Methode | Zweck |
|---|---|
| `resolve(creds)` | Ist das Passwort ein gültiges Run-Token → `run_id` und Key/Team des Laufs; sonst Prüfung als API-Key. |
| `state(run_id)` | `tainted`/`sensitive`; `sensitive` ⇒ nur `egress.internal` (Abflusssperre). |
| `taint(run_id, host)` | Erlaubter Aufruf eines Ziels außerhalb von `egress.internal` markiert den Lauf als `tainted` (nur setzbar). |
| `record(event)` | Ein Ereignis je Verbindung (auch Ablehnungen): Methode, Ziel, Entscheidung, Bytes, Dauer, intern ja/nein – für die append-only Ereignistabelle und die Traceability-Sicht (AIGW-139). |

Bis zum Merge der Laufkennung gilt `NoRuns` (kein Run-Token, nie sensibel, Ereignisse
verworfen); die Verdrahtung steht in `crates/aigw/src/egress.rs`. Eine Laufkennung nur über
den Benutzernamen (ohne Run-Token) wird bewusst nicht angenommen – sonst könnte ein
Key-Inhaber fremde Läufe als `tainted` markieren.

### Rolle `egress` (Andockstelle AIGW-135)

Mit `server.roles` (llm, mcp) kommt die Rolle `egress` hinzu: Der Listener startet dann nur,
wenn die Rolle aktiv ist **und** `egress.enabled` gesetzt ist. Bis dahin entscheidet
`egress.enabled` allein. Für getrennten Betrieb (eigene Instanz nur als Pförtner) reicht eine
Instanz mit `egress.enabled: true` hinter einer eigenen Firewall-Regel.

### Log, Metriken, Limits, Herunterfahren

- **Log je Verbindung** (Ziel `aigw::egress`, Stufe `info`): Methode, Host, Port, Entscheidung,
  Ende, Key-ID/-Name, Team, `run_id`, intern, Bytes hin/zurück, Dauer, Client-Adresse. Nie
  das Geheimnis, nie Inhalte.
- **Metriken:** `aigw_egress_requests_total{kind,outcome}`, `aigw_egress_tunnel_end_total{cause}`,
  `aigw_egress_bytes_total{direction}`, `aigw_egress_active`,
  `aigw_egress_duration_seconds` (Histogramm). Keine Hosts/Keys als Label.
- **Limits:** `max_connections` am Listener, `max_tunnels_per_key`, `handshake_timeout_secs`
  (Proxy-Anfrage und ClientHello), `connect_timeout_secs`, `idle_timeout_secs` (ohne Daten in
  beide Richtungen), `max_duration_secs`.
- **Herunterfahren:** Mit dem Signal nimmt der Listener nichts mehr an, Keep-Alive-Verbindungen
  werden geschlossen, offene Tunnel bekommen `shutdown_grace_secs`, dann werden sie getrennt.

### TLS-Inspektion (Folgeschritt, reserviert)

Bewusst nicht in der ersten Stufe (Empfehlung: erst ohne). Reserviert ist
`egress.inspect` (`enabled`, `ca_cert_file`, `ca_key_file`, `hosts`); `enabled: true` bricht
den Start ab. Geplant:

- eigene CA, Blatt-Zertifikate je SNI on-the-fly (kurzlebig, im RAM gecacht);
- **nur** für ausdrücklich gelistete Ziele (`inspect.hosts`), LLM- und Tool-Gateway nie
  (Inhalte gehen dort ohnehin über die eigenen Pipelines);
- danach Regeln auf Methode/Pfad, Größenlimits, Guardrails auf Downloads;
- Clients müssen der CA vertrauen (`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`,
  `GIT_SSL_CAINFO`, System-Store); Certificate Pinning schlägt fehl.
