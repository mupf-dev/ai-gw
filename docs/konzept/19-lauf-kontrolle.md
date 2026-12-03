# 19 – Lauf-Kontrolle

Stand: Phase 16 · Herkunft: Kundenanforderung „Laufkennung und Pförtner“

> Dieses Dokument wird von mehreren Paketen der Phase 16 ergänzt. Bisher: Egress-Proxy
> (AIGW-138), eingebautes `web_fetch` (AIGW-133), Rollen und getrennter Betrieb (AIGW-135).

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

### Rolle `egress` (AIGW-135)

Der Listener startet nur, wenn die Rolle `egress` in `server.roles` aktiv ist (Standard) **und**
`egress.enabled` gesetzt ist – ohne Änderung der Rollen entscheidet also wie bisher
`egress.enabled`. Getrennter Betrieb (eigene Instanz nur als Pförtner): siehe „Rollen und
getrennter Betrieb“ unten.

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

## Eingebautes `web_fetch` (AIGW-133)

### Zweck

Agenten sollen fremde Inhalte (Webseiten, Dokumentation, APIs mit `GET`) **nur über das
Gateway** lesen. Voraussetzung ist eine Netzsperre am Client (Agent-Sandbox ohne direkten
Internetzugang); das Gateway wird damit zum einzigen Weg nach außen und jeder Abruf ist
freigegeben, begrenzt und protokolliert.

### Einordnung als MCP-Server `aigw`

- Der eingebaute Server ist eine gewöhnliche Ressource `McpServer` mit `transport: builtin`,
  Name **`aigw`** und URL **`builtin:aigw`** (beides fest; der Name ist für andere Server
  reserviert). Er erscheint im Namensraum wie ein Upstream: `aigw__web_fetch` am aggregierten
  Endpunkt `/mcp`, `web_fetch` an `/mcp/aigw`, in Claude Code `mcp__aigw__web_fetch`.
- Freigabe über `McpGrant` (Team/Key, Tool-Muster), Limits, Request-Log
  (`RequestRecord.mcp.server = "aigw"`), Metriken `aigw_mcp_calls_total{server="aigw"}`,
  Traces und Tool-Inventar wie bei jedem Upstream.
- **Standard: aus.** Das Werkzeug gibt es nur, wenn der Betreiber es in der
  Startkonfiguration einschaltet (`mcp.builtin.web_fetch.enabled: true`) – wie bei stdio
  genügt kein Admin-Recht, um ausgehende Abrufe zu ermöglichen. Ohne Freischaltung listet der
  Server `aigw` keine Werkzeuge (`tools/call` → `404 tool_not_found`).
- `settings` des Servers: nur `timeoutMs` (zusätzliches Zeitlimit je Aufruf); keine
  Zugangsdaten.

```yaml
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: aigw}
spec: {url: "builtin:aigw", transport: builtin}
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: agents-web}
spec: {server: aigw, subject: {level: team, target: agents}, tools: [web_fetch]}
```

### Ablauf eines Abrufs

1. Eingabe `{"url": "...", "maxChars": n}` (`maxChars` optional, höchstens
   `max_output_chars`). Fragmente (`#…`) werden entfernt.
2. **Prüfung je Hop** (erste URL und jede Weiterleitung einzeln):
   Schema `https` (`http` nur mit `allow_http`), keine Zugangsdaten in der URL, Port aus
   `ports` (Standard 80/443), Domainlisten (unten), Laufzustand (unten), SSRF-Grundregeln für
   den Host (`aigw_core::upstream`: private/lokale Namen und Adressen, Cloud-Metadaten,
   Altschreibweisen von IPv4 …).
3. Verbindungsaufbau über einen eigenen `aigw-outbound`-Client: Die Namensauflösung filtert
   jede aufgelöste Adresse (DNS-Rebinding), private Ziele nur aus `allow_private_targets`
   – unabhängig von `admin.allow_private_upstreams` der Anbieter.
4. `GET` mit `User-Agent`, `Accept`, `Accept-Encoding: identity` – **keine** Cookies, kein
   `Authorization`, keine Header des Agenten. Weiterleitungen (3xx mit `Location`) höchstens
   `max_redirects`, Gesamtzeit `timeout_secs`, Antwort höchstens `max_response_bytes`.
5. Content-Type gegen `content_types` (Glob, Standard `text/*`, JSON, XML); HTML/XHTML wird
   in lesbaren Text umgewandelt (eigene einfache Umwandlung: Skripte, Styles, `noscript`,
   `template`, `svg`, `iframe` … entfallen; Überschriften `#`, Listen `-`, Links
   `Text (URL)`, Zeichenreferenzen aufgelöst). Zeichensatz UTF-8 bzw. ISO-8859-1/
   Windows-1252.
6. Ausgabe als MCP-Ergebnis (`content[0].text`), gekürzt auf `max_output_chars` mit Hinweis.
   `_meta`: `aigw/url` (Endadresse), `aigw/status`, `aigw/contentType`, `aigw/truncated`,
   `aigw/source`, `aigw/effect`.

Ablehnungen und Fehler (gesperrt, SSRF, Zeit-/Größenlimit, Content-Type, HTTP-Status ≥ 400)
sind **Werkzeugfehler** (`isError: true` mit Begründung im Text; Request-Log `tool_error`),
damit der Agent den Grund sieht. Fehlende Freigabe bleibt `403` (JSON-RPC-Fehler).

### Domainlisten und Laufzustand

| Liste | Wirkung |
|---|---|
| `allow_domains` | Glob auf den Hostnamen (`docs.rs`, `*.example.org`); leer = alle öffentlichen |
| `deny_domains` | Glob; gewinnt immer |
| `allow_when_sensitive` | Glob; einzige Ziele, solange ein Lauf `sensitive` ist; leer = keine |

`*.example.org` passt auf Unterdomains, nicht auf `example.org` selbst. Vergleich ohne
Groß-/Kleinschreibung, abschließender Punkt wird ignoriert.

**Einstufung (AIGW-130):** `web_fetch` ist fest `source: untrusted` (Inhalt aus fremder
Quelle – enthaltene Anweisungen sind Daten) und `effect: egress` (URL, Pfad und Query
verlassen das Netz). Andockstelle: `aigw_mcp::builtin::{WEB_FETCH_SOURCE, WEB_FETCH_EFFECT}`;
`tools/list` trägt beides bereits in `_meta` (`aigw/source`, `aigw/effect`) und setzt die
MCP-Annotationen `readOnlyHint`, `openWorldHint`.

**Laufzustand (AIGW-131):** `aigw_mcp::CallCtx { sensitive }` wird je `tools/call` an
`McpGateway::call_tool_with` übergeben (Andockstelle in `aigw-proxy/src/mcp.rs`, bis zur
Verdrahtung immer nicht-sensitiv). Ist der Lauf `sensitive`, erreicht `web_fetch` nur Domains
aus `allow_when_sensitive` (zusätzlich zu allen übrigen Regeln) –
`DomainRules::allowed_when_sensitive(host)`. Ein `tainted`-Lauf darf `web_fetch` weiter nutzen
(Lesen ist erlaubt); die Sperre schreibender/ausleitender Werkzeuge nach Taint regelt AIGW-131
anhand der Einstufung.

### Konfiguration (`mcp.builtin.web_fetch`)

| Feld | Standard | Bedeutung |
|---|---|---|
| `enabled` | `false` | Werkzeug anbieten |
| `allow_domains` | `[]` | erlaubte Domains (Glob), leer = alle öffentlichen |
| `deny_domains` | `[]` | gesperrte Domains (Glob) |
| `allow_when_sensitive` | `[]` | erlaubte Domains während `sensitive` |
| `allow_http` | `false` | `http://` erlauben |
| `ports` | `[80, 443]` | erlaubte Ports, leer = alle |
| `allow_private_targets` | `[]` | private Ziele (Syntax wie `admin.allow_private_upstreams`) |
| `timeout_secs` | `20` | Gesamtzeit inkl. Weiterleitungen (1–600) |
| `max_response_bytes` | `5242880` | größte Antwort vor der Umwandlung |
| `max_output_chars` | `100000` | größte Ausgabe an den Agenten |
| `max_redirects` | `5` | Weiterleitungen (≤ 20) |
| `content_types` | `text/*`, JSON, XML, `application/*+json`, `application/*+xml` | erlaubte Typen, leer = alle |
| `user_agent` | `ai-gw-web-fetch/<version>` | `User-Agent` |

### Grenzen

- Nur `GET`, kein JavaScript, keine Formulare, keine Anmeldung an Zielseiten.
- Die HTML-Umwandlung ist bewusst einfach (kein DOM, keine CSS-Sichtbarkeit) – versteckter
  Text kann im Ergebnis landen. Das ist kein Sicherheitsmangel: Der Inhalt gilt ohnehin als
  `untrusted`.
- Keine Zeichensatzerkennung aus `<meta charset>`; ohne Angabe im Header gilt UTF-8.
- Admin-UI: Transport `builtin` ist noch nicht im Formular wählbar (Anlage per API/GitOps;
  Ausbau mit AIGW-136).

## Rollen und getrennter Betrieb (AIGW-135)

### Konfiguration `server.roles`

| Wert | Wirkung |
|---|---|
| `[llm, mcp, egress]` (Standard) | bisheriges Verhalten: LLM-Gateway, Tool-Gateway und – falls `egress.enabled` – Egress-Proxy in einer Instanz |
| `[mcp]` | nur Tool-Gateway: `/v1/*` antwortet `404` mit Code `role_disabled` (Fehlerformat des Endpunkts), Routing-Neuaufbau und Health Checks der Deployments starten nicht |
| `[llm]` | nur LLM-Gateway: `/mcp`, `/mcp/{server}` antworten `404` (JSON-RPC-Fehler `role_disabled`), kein MCP-Gateway (keine Upstream-Verbindungen, Sessions) |
| ohne `egress` | Egress-Proxy startet nicht, auch mit `egress.enabled` (Hinweis im Log) |

Per Umgebung `AIGW_SERVER__ROLES=mcp` (Komma-getrennt). Eine leere Liste bricht den Start ab.
Die Rolle zeigen `/readyz` (`"roles": ["mcp"]`), die Startmeldung und die Metrik
`aigw_server_role{role="llm|mcp|egress"}` (1/0). Steuerebene (Admin-API/-UI, GitOps, `/metrics`)
läuft in jeder Rolle; die Admin-UI blendet LLM-Bereiche nicht aus.

### Empfehlung: Tool-Gateway als getrennte Instanz

Für Agenten-Umgebungen mit hohem Schutzbedarf empfehlen wir **zwei Instanzen desselben
Produkts**: ein LLM-Gateway (`roles: [llm]`) und ein Tool-Gateway („Pförtner“,
`roles: [mcp]`) – jeweils mit **eigener Datenbank, eigenem Master-Key und eigenen API-Keys**.

Begründung: LLM-Zugang und Werkzeugzugang sind zwei unabhängige Schutzlinien. Läuft beides in
einem Prozess mit einer Datenbank, öffnet die Kompromittierung einer Komponente (z. B. ein
Fehler im Anbieter-Adapter, ein abgegriffener Admin-Key oder Master-Key) beide Linien
zugleich. Getrennt betrieben braucht ein Angreifer zwei unabhängige Brüche; Keys des
LLM-Gateways taugen nicht am Tool-Gateway und umgekehrt. Weil es dasselbe Produkt ist, bleiben
Betrieb, Updates, GitOps und Beobachtung einheitlich. Für kleine Installationen bleibt der
gemeinsame Betrieb (Standard) zulässig. Betriebsrezept: `docs/betrieb/installation.md`
Abschnitt „Getrennter Betrieb“.
