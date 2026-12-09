# 20 – MCP: Upstream-Anmeldung und Freigaben auf allen Ebenen (AIGW-151/152)

**Status: freigegeben am 2026-12-09, Umsetzung in Stufen (§16).** Das Kapitel beschreibt das Konzept
(Entscheidungen E37–E48 in [00-entscheidungen.md](00-entscheidungen.md), Status „entschieden“).
Erst nach der Freigabe beginnt die Umsetzung in den Ausbaustufen aus §16.

**Umsetzungsstand:** Stufe 1 (Freigaben `global`/`organization`, `mode: limit`, Rechte §4,
Migration 0022, „Wirksam für …“ nur Tools) ist mit AIGW-153 umgesetzt, Stufe 2 (Profile,
geteilte Verfahren, `McpCredentialBinding`, Crate `aigw-oauth`, Migration 0023) mit AIGW-154,
Stufe 3 (`entra-obo`, wirksamer Nutzer, Sessions und Verbindungen je Nutzer, ohne Migration) mit
AIGW-156 – Details und Abweichungen in §16 („Umsetzung Stufe 1/2/3“). Stufe 4 (`oauth2-user`,
`user-token`, Token-Speicher, Self-Service, Migration 0024) mit AIGW-155 – Details und Abweichungen
in §17; nur gegen Mock-Authorization-Server geprüft. Stufe 3 ist **nur gegen
Mock-IdP geprüft**, nicht gegen einen echten Entra-Tenant (§16, „Umsetzung Stufe 3“). Stufe 5
(`entra-agent-id`, Ebene `agent`, Attribution, Migration 0025) mit AIGW-157 – Details,
Recherche-Stand und Abweichungen in §18; ebenfalls nur gegen Mock-Entra geprüft. Betrieb:
[docs/betrieb/mcp-anmeldung.md](../betrieb/mcp-anmeldung.md).

Es geht um zwei Fragen. Erstens: **Wer** darf einen Upstream-MCP-Server nutzen? Das regeln die
Freigaben auf den Ebenen global, Organisation, Team und Key. Zweitens: **Mit welcher Identität**
ruft SymphonAI den Upstream auf? Möglich sind ein geteiltes Geheimnis, die Dienstidentität des
Gateways, ein OAuth-Token je Nutzer, Entra On-Behalf-Of oder eine Entra-Agent-Identität. Die
Antwort auf die zweite Frage ist je Server konfigurierbar und lässt sich je Ebene überschreiben.

Grundsätze:

- **Sicher per Default:** Es gibt kein Token-Passthrough. Jedes Upstream-Token ist für die
  Audience des Upstreams ausgestellt. Ohne passende Freigabe wird nichts erlaubt. Fehlt eine
  Anmeldung, wird der Aufruf abgelehnt und nie still mit einer anderen Identität ausgeführt.
- **Deterministisch:** Freigabe und Anmeldung hängen nur von Metadaten ab (Key, Team,
  Organisation, Nutzer, Agent-Identität, Server). Sie sind in der Admin-UI je Server als
  „wirksam für …“ prüfbar.
- **Configuration as Code bleibt führend:** Server, Profile, Bindungen und Freigaben sind
  GitOps-Ressourcen. Sicherheitsrelevante Schalter gibt es nur in YAML bzw. per Umgebung (wie
  E31/E34). Nutzer-Tokens sind Laufzeitzustand und werden nie exportiert.
- **Wiederverwendung:** Die Token-Quellen aus `aigw-providers::entra`, `aigw-outbound`
  (SSRF), `aigw-jwt`, den Keyring (Master-Key), den OIDC-Login der Admin-UI, Audit und
  Metriken gibt es schon. Neu ist ein gemeinsamer OAuth-Baustein (§5.6).

## 1. Abweichungen, Konflikte und Gegenvorschläge

Beim Abgleich der Aufgabe mit dem Ist-Stand (0.5.0), der MCP-Spezifikation und der
Microsoft-Dokumentation sind folgende Punkte aufgefallen. Jeder Punkt nennt eine Empfehlung,
und das Konzept folgt in den weiteren Abschnitten jeweils dieser Empfehlung. Punkte, die eine
echte Entscheidung brauchen, stehen gesammelt in §19.

### K1 – „Konsistent mit Modellfreigaben“ trägt nicht für Organisation und global

**Ist:** Modellfreigaben sind Positivlisten nach dem Muster „leer = alle“ und kennen nur Team
und Key (`TeamSpec.allowedModels`, `ApiKeySpec.allowedModels`). Die Organisation hat keine
Modellliste. MCP-Freigaben folgen dagegen „Standard nichts“: Das Team ist Obergrenze, der Key
schränkt ein, ein Key ohne Team braucht eine Key-Freigabe (`aigw-mcp/src/grants.rs`).

**Problem:** Die Aufgabe will zwei Dinge auf einmal. Eine globale bzw. Organisations-Freigabe
soll als **Standard** wirken: Neue Teams und Keys bekommen den Server ohne eigene Freigabe. Die
Organisation soll aber auch **Obergrenze** für Teams sein. Fasst man beides in dieselbe
Freigabe, hat das Folgen. Ein Team kann dann nie mehr Tools bekommen als die
Organisations-Freigabe. Und eine einzige Org-Freigabe „nur lesen“ würde die bestehenden
Team-Freigaben aller Teams beschneiden, sobald sie angelegt ist. Das ist eine
Verhaltensänderung durch einen scheinbar harmlosen Eintrag.

**Gegenvorschlag (E37):** Erteilen und Begrenzen werden getrennt.

- `mode: allow` (Standard) **erteilt**. Auf den äußeren Ebenen (global, Organisation, Team)
  werden die Freigaben **vereinigt**: Global für alle, Organisation für alle Keys der
  Organisation, Team für das Team.
- `mode: limit` **begrenzt** ausdrücklich, und zwar auf der eigenen Ebene und darunter. Das ist
  die Obergrenze „Organisation für Teams“. Setzen darf sie nur die übergeordnete Rolle (§4).
- Freigaben auf den inneren Ebenen (Key, später Agent) **schränken immer nur ein**, wie heute.
  Einzige Ausnahme sind Keys ohne Team: Dort erteilt die Key-Freigabe weiterhin, aus
  Kompatibilitätsgründen und weil sie ein Org-Admin schreibt.
- „Ausschluss gewinnt“ bleibt über alle Ebenen bestehen.

Ohne neue Freigaben (globale, Organisations- oder `limit`-Freigaben) ist das Ergebnis
**identisch** mit heute. Damit kommt die Migration ohne Verhaltensänderung aus (§3.4).

### K2 – Ebene `user` bei Freigaben: Nutzer gehören keiner Organisation an

**Ist:** Eine Ressource `User` gibt es: Admin-Nutzer mit OIDC-Verknüpfung
(`oidcIssuer`/`oidcSubject`) und Rollen. Nutzer sind aber **kein Mitglied** von Organisation
oder Team, die Zugehörigkeit läuft nur über Rollenbindungen. Auf der Datenebene ist ein Nutzer
bisher nur als `ApiKey.spec.user` bekannt (Besitzer des Keys) bzw. als `oid` eines delegierten
JWT (`WorkloadPrincipal.user`, nur im Request-Log).

**Problem:** Für eine Freigabe an „Nutzer anna“ ist unklar, wer sie schreiben darf, denn ein
Org-Admin hat keine Hoheit über Nutzer. Unklar ist auch, welche Obergrenze dann gilt. Und ein
„wirksamer Nutzer“ existiert auf der Datenebene noch gar nicht.

**Empfehlung:**

1. Der **wirksame Nutzer** wird deterministisch definiert (§6.1) und für Anmeldung, Audit und
   Sessions eingeführt.
2. `user` als **Freigabe-Ebene** wird **zurückgestellt**. Den Zugang regeln Key bzw. Team.
   Nutzerbezogen ist ohnehin die **Anmeldung**: Wer sich nicht verbunden hat, kann
   nutzergebundene Server nicht verwenden. Bei Bedarf käme später eine einschränkende
   `user`-Ebene, die nur der globale `admin` schreibt.

### K3 – Ebene `agent`: keine Ressource, und die Reihenfolge `api-key > agent` ist umgekehrt

**Ist:** Eine Agent-Identität ist ein Eintrag `workloadIdentities[]` an genau **einem** Key
(AIGW-115, Eindeutigkeit wird erzwungen). Ein Key kann mehrere Agenten tragen.

**Problem:** Jeder Agent liegt damit in genau einem Key, ist also **spezifischer** als der Key.
Die Reihenfolge `api-key > agent` aus der Aufgabe widerspricht dieser Teilmengenbeziehung. Dazu
kommt, dass es kein Objekt gibt, auf das `subject.target` zeigen könnte.

**Empfehlung:** Die Ebene `agent` bekommt als Ziel `"<aussteller>/<kennung>"`, also den Wert
aus `workloadIdentities`. Gültig ist sie nur, solange die Identität an einem Key hängt. Es gelten
die Rechte dieses Keys. Die Reihenfolge wird **agent > api-key**. In Stufe 1 ist die Ebene noch
nicht nötig (Empfehlung: ein Key je Agent). Sie kommt mit Stufe 5.

### K4 – Reihenfolge `api-key > agent > user` für Zugangsdaten: Nutzer und Key sind nicht geschachtelt

**Problem:** Ein persönlicher Key gehört genau einem Nutzer (Key ⊂ Nutzer). Ein Key einer
Client-Anwendung mit delegierten Tokens bedient dagegen viele Nutzer (Nutzer ⊂ Key). Eine feste
Reihenfolge zwischen beiden ist in einem der Fälle immer falsch. Hinzu kommt: Eine
`user`-Bindung („anna nutzt Secret X“) schreibt ein Admin, obwohl das Geheimnis eigentlich
Annas persönliches Token ist. Das ist Impersonation durch Admins.

**Gegenvorschlag (E39):** Die Ebene `user` entfällt bei `McpCredentialBinding`. Persönliche
Zugänge werden zu einem **Verfahren** statt zu einer Ebene:

- `oauth2-user`: OAuth je Nutzer, Token-Speicher je (Nutzer, Server).
- **neu `user-token`**: Der Nutzer hinterlegt im Self-Service sein **eigenes** persönliches
  Token, zum Beispiel einen GitHub-PAT oder ein Atlassian-API-Token. Gespeichert wird es wie
  OAuth-Tokens, Admins können es nicht setzen. Viele MCP-Server ohne OAuth werden damit
  nutzbar, und das entspricht genau dem Muster „URL-Modus-Elicitation für sensible Daten“ der
  MCP-Spezifikation.

Die Reihenfolge der Bindungen ist dann **agent > api-key > team > organization >
Server-Standard**. Sie ist streng geschachtelt und damit eindeutig.

### K5 – `entra-agent-id` (a) „eigenes Token des Agenten“ ist so nicht machbar

**Microsoft-Doku:** OBO funktioniert nur für User-Principals. App-only-Tokens lassen sich nicht
per OBO tauschen ([OBO-Flow][obo]). Ein Token **als** Agent-Identität kann nur bekommen, wer die
Credentials des **Agent Identity Blueprint** hält. Der Ablauf ist zweistufig: Zuerst
Blueprint-Token T1 mit `fmi_path=<Agent-Identity>`, dann `client_credentials` als
Agent-Identität mit T1 als `client_assertion` ([autonomer Agent-Flow][agent-app]).
Agent-Identitäten selbst haben keine Credentials ([Agent identities][agent-ids]).

**Folge:** Das Gateway empfängt das App-Token des Agenten mit `aud` = Gateway. Daraus kann es
kein Token „als Agent“ für den Upstream machen. Die Alternativen:

- Das Token durchreichen. Das ist verboten (MCP: „MUST NOT accept or transit any other tokens“).
- Der Agent schickt ein zweites Token, ausgestellt für den Upstream. Auch das ist nach der
  Spezifikation unzulässiges „transit“.

**Empfehlung (E44):** (a) gibt es nur als **„Gateway als Agent-Host“**. Der Betreiber hinterlegt
das Blueprint-Credential beim Gateway, Variante (a1). Das Gateway holt dann für die anmeldende
Agent-Identität T1 und Ressourcen-Token selbst. Erlaubt ist das nur für Agent-Identitäten, die
ausdrücklich der Blueprint-Konfiguration zugeordnet sind. Denn `xms_par_app_azp` darf laut Doku
nicht zur Autorisierung dienen ([Agent token claims][agent-claims]). Hält das Gateway den
Blueprint nicht, bleibt für autonome Agenten nur `oauth2-client-credentials` bzw.
`entra-managed-identity`, also die Identität des Gateways, mit Attribution des Agenten in
Audit und Log.

### K6 – `entra-agent-id` (b) ist technisch OBO

Ein Agent, der für einen Nutzer handelt, schickt ein **delegiertes** Token: `idtyp=user`, `oid`
= Mensch, `azp` = Agent-Identität, `aud` = Gateway. Für das Gateway ist das ein ganz normales
OBO-Eingangstoken, die Bedingung `aud` = Middle-Tier ist erfüllt.

Microsofts eigener „Agent-OBO“ ([agent-on-behalf-of][agent-obo]) verlangt dagegen `aud` =
**Blueprint** und das Blueprint-Credential. Das ist die Sicht des **Agenten** auf **seine**
Downstream-API, nicht die Sicht eines Gateways zwischen Agent und Upstream.

**Empfehlung (E44):** (b) wird **kein eigenes Verfahren**. Es ist `entra-obo` und funktioniert
mit Tokens von Menschen, Agenten im Nutzerauftrag und Agent-Usern (`xms_sub_fct` ∋ 13). Die
Agent-Identität wird in Audit, Request-Log und Lauf mitgeführt.

**Offen bleibt** (nicht dokumentiert): ob Entra ein Agent-OBO-Token als `assertion` im zweiten
OBO-Hop annimmt. Das muss vor Stufe 5 gegen einen echten Tenant geprüft werden (§19, F3). Nur
wenn das Gateway Agent-Host ist (a1), kann es zusätzlich den Agent-OBO-Weg von Microsoft gehen.
Dann trägt das Upstream-Token den Agenten als Akteur statt des Gateways.

### K7 – Reihenfolge der Ausbaustufen

**Problem:** Stufe 3 (`oauth2-user`) bringt die teuersten Teile mit: Token-Speicher,
Self-Service-Login, Callback, Refresh-Koordination über Instanzen und UI. `entra-obo` (Stufe 4)
braucht nichts davon. Es hat keinen Refresh-Token und keinen Browser-Flow, nur einen Cache im
RAM. Trotzdem schafft es die gemeinsame Infrastruktur für nutzergebundene Zugänge:
Upstream-Session je Identität, wirksamer Nutzer, Fehler mit Claims-Challenge.

**Empfehlung (E48):** Stufe 3 wird **`entra-obo`**, Stufe 4 wird **`oauth2-user` +
`user-token`**. Der Rückfall „Key ohne Entra-Token → gespeicherter `oauth2-user`-Zugang“ kommt
damit in Stufe 4. Wer M365/Graph zuerst braucht, profitiert davon. Wer GitHub/Atlassian zuerst
braucht, behält die Reihenfolge der Aufgabe (§19, F2).

### K8 – Managed Identity mit beliebigem Scope widerspricht AIGW-82/90

**Ist:** Für Workload- und Managed Identity der Gateway-Prozessidentität erlaubt
`aigw-providers::entra` nur die Cognitive-Services-Scopes (`AMBIENT_SCOPES`), und das auch nur
mit `upstream.entra.ambient_identity: true`. Der Grund: Ein Admin könnte sonst Tokens der
Gateway-Identität für **beliebige** Azure-Ressourcen (z. B. ARM `management.azure.com`) holen
und an eine frei gewählte URL schicken.

**Problem:** `entra-managed-identity` mit „Scope je Server“ hebelt genau diese Sperre aus.

**Empfehlung (E47):** Es gibt eine **Positivliste in YAML** (`mcp.auth.token_targets`, §12),
die einen Scope bzw. eine Audience an erlaubte Ziel-Hosts bindet. Sie gilt für
`entra-managed-identity` **und** für `entra-obo`. Bei OBO wiegt das noch schwerer, denn ein
Graph-Token **des Nutzers** an einem fremden Host wäre ein Datenabfluss. Über die Admin-API ist
die Liste nicht erweiterbar.

### K9 – Zugangsdaten je Ebene vs. Hoheit über Geheimnisse

**Ist:** `Secret` und `ProviderCredential` sind globale Objekte. Bindungen mit Verweis auf ein
Geheimnis schreibt nur der globale `admin` (AIGW-58, Plugin-Bindungen).

**Problem:** Darf ein Team-Admin in einer `McpCredentialBinding` beliebige Secrets referenzieren,
nutzt er zum Beispiel das GitHub-App-Token von Team B. Darf er es nicht, kann er die Bindungen
seines Teams gar nicht pflegen.

**Gegenvorschlag (E38/E39):** Am Server gibt es **benannte Anmeldeprofile**
(`spec.auth` = Standard, `spec.authProfiles.<name>`). Sie schreibt nur der globale `admin`, denn
sie gehören zum Katalog. Eine Bindung **wählt ein Profil** und enthält selbst kein Geheimnis.
Eingeschränkte Rollen dürfen Bindungen in ihrem Bereich setzen, aber nur auf Profile, deren
`assignableTo` ihren Bereich enthält. Eine Bindung mit eigener Anmeldung (`auth` inline)
schreibt nur der globale `admin`.

### K10 – Überschneidung mit `ProviderCredential`, `Secret`, `web_fetch` und Egress

- **ProviderCredential:** Für MCP bleibt sie nur als Altweg (`spec.credential`, gelesen als
  `static`). Neue Verfahren verweisen **nur auf `Secret`**. Begründung: `ProviderCredential` hat
  Anbieter-Pflichtfelder und Entra-Sonderregeln, die für MCP nicht passen. Seit F149 ist `Secret`
  ohnehin bevorzugt.
- **Entra-Einstellungen:** Die Felder heißen wie bei `ProviderCredential.spec.entra`
  (`credential`, `tenantId`, `clientId`, `authority`, `sendX5c`), und der Code ist derselbe
  (gemeinsamer Baustein, §5.6). Es gibt keine zweite Implementierung.
- **`web_fetch` (E10) und Egress-Proxy (AIGW-138):** Sie setzen **nie** Zugangsdaten und
  bleiben davon getrennt. Der Token-Speicher ist nur für MCP-Upstreams da, eine Nutzung durch
  `web_fetch` ist ausdrücklich ausgeschlossen (sonst entstünde ein Exfiltrationskanal).
  Discovery-, Token- und Authorize-Endpunkte laufen über `aigw-outbound` mit den vollen
  SSRF-Regeln. Sie kommen ja aus Admin-Eingaben bzw. Discovery und nicht wie das JWKS aus der
  Startkonfiguration.

### K11 – Self-Service braucht eine Anmeldung ohne Admin-Rolle

**Ist:** Der OIDC-Login der Admin-UI endet ohne wirksame Rolle mit `auth_error=no-access`
(08-admin-api §5.2).

**Problem:** Der Verbinden-Flow **muss** im Browser feststellen, dass die Person, die den Link
öffnet, derselbe Nutzer ist, für den er erzeugt wurde. Die MCP-Spezifikation verlangt das
ausdrücklich gegen Phishing und Account-Übernahme ([Elicitation, Phishing][mcp-elicit]). Ein
Link allein reicht dafür nicht.

**Empfehlung (E42):** Es kommt eine **Self-Service-Session**. Ein per OIDC angemeldeter,
bekannter `User` ohne Rolle bekommt nur die implizite Berechtigung `self`: eigene Verbindungen
ansehen, verbinden, trennen, eigenes Token hinterlegen. Der Schalter dafür ist
`admin.auth.oidc.self_service: true` (Standard `false`). Die UI zeigt dann nur die Seite „Meine
Verbindungen“.

Der Callback liegt unter der Steuerebene. Der IdP leitet nur **den Browser** dorthin um, darum
muss die Steuerebene für Nutzer im Browser erreichbar sein, nicht aus dem Internet.

### K12 – MCP-Protokollstand und Elicitation

**Ist:** Das Gateway unterstützt Protokollversionen bis `2025-11-25` und meldet keine
Elicitation an.

**Recherche:** Aktuell ist die Revision **`2026-07-28`** ([Versionierung][mcp-versioning]). Sie
regelt Elicitation über `InputRequiredResult` (Multi-Round-Trip) mit `mode: "url"` und nennt
genau diesen Anwendungsfall: Ein MCP-Server ist OAuth-Client eines Drittdienstes, Tokens werden
an den Nutzer gebunden und nie über den Client gereicht ([Elicitation][mcp-elicit]). In
`2025-11-25` gab es dafür den Fehler `URLElicitationRequiredError` (`-32042`).

**Empfehlung (E46):** Als Grundlage dient ein **Tool-Ergebnis mit Verbinden-Link**. Es
funktioniert mit jedem Client und folgt dem Muster von `approval_required` (E23). Die
URL-Elicitation ist zusätzlich nutzbar, wenn der Client `elicitation.url` anmeldet. Die
Unterstützung von `2026-07-28` am Client-Endpunkt wird ein eigenes Ticket, Voraussetzung für
diesen Weg. Die Angabe „`2025-11-25` (neueste)“ in 15-mcp-gateway.md ist veraltet.

### K13 – Client-Session an den Nutzer binden

**Ist:** Client-Sessions (`Mcp-Session-Id`) sind an den **Key** gebunden.

**Problem:** Ein Client-Key mit delegierten JWT kann viele Nutzer bedienen. Ist die Session nur
an den Key gebunden, könnte eine Session-ID unter einem fremden Nutzer-Token weiterverwendet
werden, mit den Upstream-Tokens des ersten Nutzers.

**Empfehlung (E45):** Die Session wird an (Key, wirksamer Nutzer, Agent) gebunden. Bei
Abweichung gibt es `404` und der Client initialisiert neu. Die MCP-Spezifikation verlangt das
für Elicitation-Zustand ohnehin („bind … to the client and user identity“).

### K14 – Upstream-Header werden heute nur beim Verbindungsaufbau gesetzt

**Ist:** `http_headers` in `aigw-mcp/src/client.rs` rechnet die Header einmal je Verbindung aus.

**Problem:** Ablaufende Tokens (Client Credentials, OBO, OAuth) würden dann bei langen
Verbindungen ungültig.

**Empfehlung:** Die Header kommen je Anfrage aus einem `UpstreamAuth`-Anbieter, mit Refresh vor
Ablauf. Bei `401` des Upstreams wird einmal erneuert und wiederholt. Das ist auch bei
`tools/call` sicher, denn ein `401` heißt „nicht verarbeitet“.

### K15 – Kleinere Punkte

- **RFC 8707 bei Entra:** Die MCP-Spezifikation verlangt `resource` in Authorization- und
  Token-Request. Entra v2 arbeitet mit `scope`, ob `resource` dort angenommen wird, ist nicht
  belegt. Für Entra-Verfahren sendet SymphonAI deshalb nur `scope`. Für generische OAuth-Server
  sendet es immer `resource` (§9).
- **Client-Registrierung:** In `2026-07-28` ist DCR (RFC 7591) **deprecated**, bevorzugt wird
  die Reihenfolge Vorab-Registrierung → Client ID Metadata Document (CIMD) → DCR. SymphonAI
  folgt dem: DCR gibt es nur per Opt-in.
- **Enterprise-Managed Authorization (ID-JAG)** und die MCP-Erweiterung **OAuth Client
  Credentials** sind seit `2026-07-28` stabile Erweiterungen ([ext-auth][mcp-ext-cc],
  [EMA][mcp-ext-ema]). Client Credentials deckt `oauth2-client-credentials` ab. ID-JAG wäre
  langfristig der saubere Ersatz für „Token je Nutzer ohne Browser“. Entra steht aber nicht in
  der Implementierungstabelle, darum kommt es nur als spätere Option in Frage (§16, Ausblick).

## 2. Begriffe

| Begriff | Bedeutung |
|---|---|
| **Freigabe** (`McpGrant`) | Darf ein Aufrufer einen Server bzw. ein Tool nutzen? |
| **Anmeldeprofil** | Benannte Beschreibung, wie SymphonAI sich beim Upstream anmeldet (`spec.auth`, `spec.authProfiles`) |
| **Bindung** (`McpCredentialBinding`) | Ordnet einer Ebene (Organisation, Team, Key, Agent) ein Profil des Servers zu |
| **Verfahren** (`method`) | `static`, `oauth2-client-credentials`, `entra-managed-identity`, `oauth2-user`, `user-token`, `entra-obo`, `entra-agent-id` |
| **geteilt / nutzergebunden** | Bei geteilten Verfahren handeln alle Aufrufer eines Profils mit derselben Upstream-Identität. Bei nutzergebundenen (`oauth2-user`, `user-token`, `entra-obo`) mit der des wirksamen Nutzers. |
| **wirksamer Nutzer** | Der Mensch (oder Agent-User), in dessen Namen eine Anfrage läuft (§6.1) |
| **Verbindung** | Gespeicherter Zugang eines Nutzers zu einem Server (`oauth2-user`, `user-token`) |
| **Upstream-Identität** | Schlüssel, unter dem der Pool Upstream-Verbindungen hält (§10) |

## 3. Freigaben auf allen Ebenen (Teil A)

### 3.1 Datenmodell

```yaml
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: everyone-docs}
spec:
  server: docs
  subject: {level: global}                       # global | organization | team | api-key | agent (Stufe 5)
  mode: allow                                    # allow (Standard) | limit
  tools: ["search_*", "get_*"]                   # leer = alle; "!muster" schließt aus
  requireRun: false
---
kind: McpGrant
metadata: {name: acme-github-ceiling}
spec:
  server: github
  subject: {level: organization, target: acme}
  mode: limit                                    # Obergrenze für alle Teams/Keys in acme
  tools: ["get_*", "search_*", "create_issue"]
```

- `subject.level` bekommt die Werte `global` (ohne `target`) und `organization`. Mit Stufe 5
  kommt `agent` hinzu (`target: "<aussteller>/<kennung>"`, K3). `user` ist zurückgestellt (K2).
- `mode: limit` ist auf `global`, `organization` und `team` erlaubt. Auf `api-key`/`agent`
  wird `422` gemeldet, denn diese Ebenen schränken ohnehin ein.
- `requireRun` wirkt wie bisher, sobald **irgendeine** anwendbare Freigabe es verlangt (auch
  eine `limit`-Freigabe).

### 3.2 Auswertung (deterministisch)

Anwendbar sind für einen Aufrufer mit Key K (Organisation O, Team T?, Agent A?) die Freigaben
des Servers S auf `global`, `organization:O`, `team:T`, `api-key:K` und `agent:A`.

1. **Erteilung E:** Vereinigung aller `allow`-Freigaben auf `global`, `organization:O` und
   `team:T`. Bei Keys **ohne Team** zählen zusätzlich die `allow`-Freigaben auf `api-key:K`
   (heutiges Verhalten). Ist E leer, ist der Server nicht freigegeben (`server_not_allowed`).
2. **Obergrenzen L:** Für jede Ebene mit `limit`-Freigaben wird deren Vereinigung gebildet.
   Alle diese Ebenen werden geschnitten.
3. **Innere Einschränkung I:** Für Keys **mit Team** schneidet die Vereinigung der Freigaben
   auf `api-key:K` (falls vorhanden), ebenso `agent:A` (falls vorhanden).
4. **Ausschlüsse X:** Alle `!muster` aus **allen** anwendbaren Freigaben, egal welcher Ebene
   und welchen Modus.
5. Ein Tool t ist erlaubt ⇔ t ∈ E ∩ L ∩ I und t ∉ X. „Leer bzw. nur Ausschlüsse“ heißt je
   Freigabe „alle“ (wie heute).

Ressourcen und Prompts sind erlaubt, sobald der Server erlaubt ist (E nicht leer, keine
Obergrenze schließt ihn mit leerer Menge aus). Ein `limit` mit `tools: ["!*"]` sperrt den Server
für den Bereich vollständig.

### 3.3 Beispieltabelle

| # | Anwendbare Freigaben für Server `github` | Key | Ergebnis |
|---|---|---|---|
| 1 | team:platform allow `[]` | k1 (Team platform) | alle Tools (wie heute) |
| 2 | team:platform allow `[]`; api-key:k1 allow `[get_*]` | k1 (platform) | `get_*` (wie heute) |
| 3 | api-key:k2 allow `[]` | k2 (ohne Team, Org acme) | alle (wie heute) |
| 4 | api-key:k1 allow `[]` | k1 (platform), keine Team-Freigabe | **nicht erlaubt** (wie heute) |
| 5 | global allow `[search_*]` | jeder Key | `search_*` |
| 6 | global allow `[search_*]`; team:platform allow `[create_issue]` | k1 (platform) | `search_*` ∪ `create_issue` |
| 7 | org:acme limit `[get_*, search_*]`; team:platform allow `[]` | k1 (platform in acme) | `get_*` ∪ `search_*` |
| 8 | global allow `[!delete_*]`; team:platform allow `[delete_repo]` | k1 (platform) | alle außer `delete_*` (Ausschluss gewinnt) |
| 9 | org:acme allow `[]`; api-key:k3 allow `[get_*]` | k3 (Team ops in acme) | `get_*` |
| 10 | org:acme limit `[!*]`; global allow `[]` | jeder Key in acme | nicht erlaubt |

### 3.4 Migration ohne Verhaltensänderung

Der Bestand kennt nur `team`/`api-key` und `mode` fehlt (= `allow`). Damit ist E = Team-Freigabe
(mit Team) bzw. Key-Freigabe (ohne Team), L ist leer und I = Key-Freigabe. Das ist exakt die
heutige Regel aus `grants.rs`. Abgesichert wird das durch einen Migrationstest: Die bestehenden
Testfälle aus `aigw-mcp`/`aigw-proxy/tests/mcp.rs` laufen unverändert gegen die neue Auswertung,
dazu kommt ein Tabellentest mit allen Zeilen aus §3.3.

**Migration 0022** (beide Dialekte):

- `mcp_grant.subject_id` darf `NULL` sein (für `global`). Unter SQLite heißt das: Tabelle neu
  aufbauen.
- `CHECK (subject_level IN ('global','organization','team','api-key','agent'))`.
- Neue Spalte `mode TEXT NOT NULL DEFAULT 'allow'`.
- Index `(mcp_server_id, subject_level, subject_id)`.

Organisationen und Teams referenzieren eine Freigabe über `subject_id`. Beim Löschen eines
Teams bzw. einer Organisation werden die Freigaben mit entfernt (`cascade=remove`, wie heute bei
Teams).

## 4. Rechte je Ebene

| Objekt | Lesen | Schreiben |
|---|---|---|
| `McpServer` inkl. `spec.auth`, `spec.authProfiles` | jede wirksame Rolle (Katalog), Geheimnisse nie | globaler `admin` |
| `McpGrant` `global` | jede wirksame Rolle | globaler `admin` |
| `McpGrant` `organization` `allow` | im Bereich | `admin` der Org, `org-admin` (O) – entspricht heute „Team-Freigaben schreibt der Org-Admin“ |
| `McpGrant` `organization` `limit` | im Bereich | **nur globaler `admin`** (sonst setzt sich der Org-Admin seine Grenze selbst) |
| `McpGrant` `team` `allow`/`limit` | im Bereich | `org-admin` (O), `admin` der Org (wie heute); `team-admin` nicht |
| `McpGrant` `api-key` | im Bereich | wie der Key: `InTeam` (auch `team-admin`) bzw. `InOrganization` |
| `McpGrant` `agent` (Stufe 5) | im Bereich | wie der Key, an dem die Identität hängt |
| `McpCredentialBinding` mit `profile` | im Bereich | Ebene wie bei Freigaben (`organization`: `InOrganization`, `team`: `InTeam`, `api-key`/`agent`: wie der Key) **und** Profil-`assignableTo` umfasst das Ziel |
| `McpCredentialBinding` mit eigener `auth` | im Bereich | nur globaler `admin` (Geheimnis-Verweise, AIGW-58) |
| eigene Verbindungen (`oauth2-user`, `user-token`) | der Nutzer selbst | der Nutzer selbst (verbinden, trennen, Token hinterlegen) |
| fremde Verbindungen | globaler `admin`, `auditor` (nur Metadaten) | globaler `admin`: nur **widerrufen/löschen**, nie anlegen oder Token setzen |

Eingeschränkte Rollen können nichts freigeben, was über ihre Obergrenze hinausgeht. Das ist bei
der Auswertung nach §3.2 garantiert, denn `limit` liegt immer eine Ebene höher als ihr
Schreibrecht. Zusätzlich warnt die Admin-API: Liegt eine Freigabe vollständig außerhalb einer
Obergrenze, wird sie trotzdem gespeichert, im Ergebnis aber als `warnings[]` gemeldet. Es gibt
kein `422`, damit ein Senken der Obergrenze keine Kaskade erzwingt.

## 5. Upstream-Anmeldung je Server (Teil B)

### 5.1 `McpServer.spec.auth` und Profile

```yaml
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: github}
spec:
  url: https://api.githubcopilot.com/mcp/
  auth:                                  # Standardprofil
    method: oauth2-user
    authorizationServer: {discovery: mcp}      # RFC 9728 → RFC 8414/OIDC
    client:
      clientId: Iv1.abc123
      auth: client-secret
      secret: {name: github-oauth-app, field: clientSecret}
    scopes: [repo, read:org]
  authProfiles:
    ci:                                  # für Bindungen (K9)
      method: static
      secret: {name: github-ci-pat}
      assignableTo: [{level: team, target: platform}, {level: organization, target: acme}]
    pat:
      method: user-token
      header: authorization
      scheme: Bearer
      help: "Fine-grained PAT mit repo:read anlegen: https://github.com/settings/tokens"
```

- `spec.auth` ist das Profil `default`. `authProfiles` darf `default` nicht enthalten. Namen
  folgen den Ressourcen-Namensregeln, höchstens 16 Profile.
- `assignableTo` (optional, je Profil) begrenzt, welchen Zielen eingeschränkte Rollen das
  Profil zuordnen dürfen. Leer heißt: jedem Ziel im eigenen Bereich. Der globale `admin` ist
  nicht begrenzt.
- `spec.credential`/`spec.secret` (Altweg) und `spec.auth` schließen sich aus (`422`). Ein
  Altobjekt wird intern als `{method: static, …}` gelesen (§15).
- Rust: `enum McpAuth` mit `#[serde(tag = "method", rename_all = "kebab-case")]`,
  `deny_unknown_fields` je Variante, Prüfung in `aigw_core::mcp::validate_auth` (Admin-API und
  GitOps).

### 5.2 Gemeinsame Bausteine

```yaml
authorizationServer:          # generisches OAuth
  discovery: mcp              # mcp (RFC 9728 am Server, dann RFC 8414/OIDC) | issuer | none
  issuer: https://auth.example.org         # bei discovery: issuer (RFC 8414 / OIDC Discovery)
  authorizationEndpoint: …                 # bei discovery: none (alle https)
  tokenEndpoint: …
  revocationEndpoint: …                    # optional (RFC 7009)
client:
  clientId: …                              # Pflicht, außer registration: cimd|dcr
  registration: static                     # static (Standard) | cimd | dcr  (K15)
  auth: client-secret                      # none | client-secret | private-key-jwt | entra-federated
  secret: {name: …, field: clientSecret}   # bei client-secret
  key: {name: …, field: privateKey}        # bei private-key-jwt (PEM, RS256/ES256), optional kid
  managedIdentityClientId: …               # bei entra-federated (UAMI als FIC, §7.3)
entra:                                     # Entra-Verfahren
  tenantId: …
  authority: https://login.microsoftonline.com    # Sovereign Clouds; SSRF-Regeln
  clientId: …                              # App-Registrierung des Gateways
  credential: clientSecret                 # clientSecret | clientCertificate | workloadIdentity | federatedManagedIdentity
  secret: {name: …}                        # clientSecret bzw. clientCertificate (PEM) aus Secret
  sendX5c: false
```

Geheimnisse sind **immer** Verweise auf `Secret` mit Feld. Beim Schreiben müssen Secret und
Feld existieren (`422`, wie AIGW-90).

### 5.3 Verfahren

| `method` | Identität beim Upstream | Felder (Auszug) | Token-Haltung |
|---|---|---|---|
| `static` | geteiltes Geheimnis | `secret`, `header` (Standard `authorization`), `scheme` (`Bearer` \| `none`) | Snapshot (wie heute) |
| `oauth2-client-credentials` | Dienstidentität des Gateways | `authorizationServer`, `client`, `scopes`, `resource` (Standard: Server-URL, RFC 8707), `entra` statt `authorizationServer`/`client` für Entra | RAM-Cache je Profil bis `exp − skew` |
| `entra-managed-identity` | Managed/Workload Identity des Prozesses | `scope` (muss in `mcp.auth.token_targets` stehen, K8), `clientId` (UAMI), `kind: managed \| workload` | RAM-Cache; nur mit `upstream.entra.ambient_identity` |
| `oauth2-user` | der wirksame Nutzer (Auth-Code + PKCE) | `authorizationServer`, `client`, `scopes`, `resource`, `refresh: true` | Token-Speicher je (Nutzer, Server, Profil), verschlüsselt (§8) |
| `user-token` (neu, K4) | der wirksame Nutzer (eigenes Token) | `header`, `scheme`, `help` (Text/Link für den Nutzer), optional `expiresDays` | Token-Speicher wie `oauth2-user` |
| `entra-obo` | der wirksame Nutzer (Entra OBO) | `entra`, `scopes`, `issuer` (Name aus `auth.jwt.issuers`, Profil `entra`), `fallback: none \| oauth2-user:<profil>` | RAM-Cache je (Assertion-Hash, Scopes) |
| `entra-agent-id` | Agent-Identität (nur Agent-Host, K5) | `blueprint` (Client-ID, `credential` wie `entra`), `agents: [<App-ID>…]`, `scopes`, `mode: app \| obo` | RAM-Cache je (Agent, Scopes[, Assertion-Hash]) |

`header`/`scheme` sind bei allen Verfahren einstellbar (Standard `Authorization: Bearer`).
Protokoll-Header (`mcp-session-id`, `cookie` …) bleiben gesperrt wie heute.

### 5.4 Discovery nach MCP-Spezifikation (`discovery: mcp`)

1. Der Upstream antwortet auf eine Anfrage ohne Token mit `401` und `WWW-Authenticate: Bearer
   resource_metadata="…"`. Fehlt der Header, folgt ein Abruf von
   `/.well-known/oauth-protected-resource` (pfadbezogen, dann Wurzel) nach RFC 9728.
2. Aus `authorization_servers` wird der erste Eintrag genommen (oder der konfigurierte
   `issuer`, falls gesetzt und in der Liste).
3. Danach werden die Metadaten des Authorization Servers gelesen, in der Reihenfolge der
   Spezifikation: `oauth-authorization-server`, dann `openid-configuration` (Pfad eingefügt,
   dann angehängt). `issuer` muss exakt passen. Fehlt `code_challenge_methods_supported` mit
   `S256`, wird abgebrochen.
4. Scopes: zuerst die konfigurierten `scopes`, sonst `scope` aus der Challenge, sonst
   `scopes_supported` aus dem Protected-Resource-Dokument. `offline_access` wird nur dann
   ergänzt, wenn der Authorization Server es anbietet und `refresh: true` gesetzt ist.

Alle Abrufe laufen über `aigw-outbound`: nur `https`, keine Weiterleitungen, Größenlimit
64 KiB, SSRF nach DNS-Auflösung. Ergebnisse werden je Server `mcp.auth.discovery_cache_secs`
gecacht. Die Admin-API bietet eine **Vorschau** (`POST …/mcp-servers/{name}/auth:discover`, §13),
die das Ergebnis zeigt und in `spec.auth` übernehmen kann (Configuration as Code: das Ergebnis
wird festgeschrieben, statt zur Laufzeit zu raten).

### 5.5 Client-Registrierung

- `registration: static` (Standard): Die Client-ID kommt vorab registriert, das Secret als
  Verweis.
- `registration: cimd`: SymphonAI veröffentlicht ein Client-ID-Metadatendokument unter
  `<public_base_url>/.well-known/aigw/mcp-client.json`. Die Client-ID ist diese URL,
  `redirect_uris` = Callback. Nur möglich, wenn der Authorization Server
  `client_id_metadata_document_supported` meldet.
- `registration: dcr`: RFC 7591, nur mit `mcp.auth.allow_dynamic_registration: true` (YAML,
  Standard aus). Das Ergebnis (Client-ID, Secret, Registration-Token) landet verschlüsselt in
  `mcp_oauth_client` (§8.3). Es ist Laufzeitzustand, wird nicht exportiert und bei geändertem
  Issuer neu registriert.

### 5.6 Code-Bausteine

- Neues Crate **`aigw-oauth`**: Token-Quellen (Client Credentials generisch und Entra, OBO,
  Refresh, Agent-T1-Tausch), PKCE/State, Discovery (RFC 9728/8414/OIDC), JWT-Client-Assertion
  (RS256/ES256 über aws-lc-rs), Fehlerabbildung (`invalid_grant`, `interaction_required` mit
  `claims`).
- `aigw-providers::entra` zieht dorthin um, ohne Verhaltensänderung. Anbieter und MCP teilen
  sich damit eine Implementierung.
- In `aigw-mcp`: Trait `UpstreamAuth` (`async fn headers(&self, ctx) -> Result<HeaderMap,
  AuthError>`, `fn identity_key()`, `async fn on_unauthorized(…)`), Implementierungen je
  Verfahren. `http_headers` wird je Anfrage aufgerufen (K14).

## 6. Auflösung der Anmeldung (Teil C)

### 6.1 Eingaben

- **Key K** (Organisation O, Team T?), immer vorhanden.
- **Agent A**: Anmeldung per JWT einer Identität aus `K.workloadIdentities`, `agent: true`.
- **Eingehendes Entra-Token**: wenn die Anmeldung per JWT eines Ausstellers mit Profil `entra`
  lief. Es bleibt nur in den Request-Extensions (nie im Log, nie in Sessions) und dient
  ausschließlich als OBO-Assertion.
- **Wirksamer Nutzer U**, in dieser Reihenfolge:
  1. Delegiertes JWT (`kind` = `delegated` oder `agent-user`): der `User` mit `oidcIssuer` =
     `auth.jwt.issuers[].user_issuer` und `oidcSubject` = Nutzer-Claim (Entra: `oid`). Für das
     Profil `entra` ist `user_issuer` standardmäßig `https://login.microsoftonline.com/<tid>/v2.0`,
     passend zum Admin-Login mit Profil `entra`. Kein Treffer heißt: U unbekannt. Ein Nutzer wird
     **nicht** automatisch angelegt.
  2. Sonst `K.spec.user`, falls gesetzt.
  3. Sonst gibt es keinen Nutzer.

  Ein delegiertes Token **gewinnt** gegen den Key-Besitzer. Das Token belegt, wer handelt,
  `spec.user` sagt nur, wem der Key gehört.

### 6.2 Regel

1. Bindungen des Servers in der Reihenfolge **agent:A > api-key:K > team:T >
   organization:O**: Die erste vorhandene gewinnt. Je (Server, Ebene, Ziel) ist höchstens eine
   Bindung erlaubt (eindeutiger Index), es gibt also nie zwei Kandidaten.
2. Gibt es keine Bindung, gilt `spec.auth` (Profil `default`), ersatzweise der Altweg
   `credential`/`secret` (= `static`). Fehlt auch das, wird ohne Anmeldung verbunden (wie heute).
3. Das gewählte Profil wird nach Verfahren aufgelöst:
   - **geteilt** (`static`, `oauth2-client-credentials`, `entra-managed-identity`): fertig,
     die Upstream-Identität ist `profil`.
   - `oauth2-user` / `user-token`: U wird benötigt (sonst `user_required`), ebenso eine
     Verbindung (U, Server, Profil) im Zustand `connected` (sonst `authorization_required` mit
     Link).
   - `entra-obo`: Es wird ein eingehendes Entra-Token des konfigurierten Ausstellers mit
     `idtyp=user` benötigt. Fehlt es (Anmeldung per Key oder App-Token), greift `fallback`:
     `oauth2-user:<profil>` nutzt die gespeicherte Verbindung von U, `none` liefert
     `obo_token_required`.
   - `entra-agent-id`: A muss in `agents` des Profils stehen (sonst `agent_not_allowed`). Bei
     `mode: obo` braucht es zusätzlich ein delegiertes Eingangstoken.
4. **Kein stiller Rückfall** auf ein anderes Verfahren oder eine geteilte Identität. Erlaubt ist
   nur der ausdrücklich konfigurierte `fallback`. Das gilt auch für Claims-Challenges: kein
   Ausweichen auf App-only.

### 6.3 Beispieltabelle

Server `m365` hat das Standardprofil `entra-obo` (`fallback: oauth2-user:graph-user`), dazu die
Profile `svc` (Client Credentials) und `graph-user` (`oauth2-user`). Bindung team:ops → `svc`,
api-key:ci-bot → `svc`.

| # | Aufruf | Bindung | Verfahren | Upstream-Identität |
|---|---|---|---|---|
| 1 | anna, Entra-Token über Client-App-Key `copilot` (Team support) | – | entra-obo | (m365, obo, oid=anna) |
| 2 | anna, persönlicher Key (`spec.user: anna`, Team support), verbunden | – | entra-obo → fallback | (m365, graph-user, anna) |
| 3 | wie 2, nicht verbunden | – | – | Fehler `authorization_required` + Link |
| 4 | Key `ci-bot` (Team ops) | api-key:ci-bot | client-credentials | (m365, svc) |
| 5 | Key `k7` im Team ops, Nutzer bob | team:ops | client-credentials | (m365, svc) – Team-Bindung gilt auch für bob |
| 6 | Agent `support-bot` (autonom, App-Token) über Key `agents` (Team support) | – | entra-obo | Fehler `obo_token_required` (App-Token nicht tauschbar, K5) |
| 7 | Agent `support-bot` im Auftrag von anna (delegiert) | – | entra-obo | (m365, obo, oid=anna), Agent im Audit |
| 8 | Key ohne `spec.user`, kein JWT | – | entra-obo → fallback | Fehler `user_required` |

## 7. Abläufe

### 7.1 `oauth2-user`: Verbinden und Aufruf

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP-Client
    participant G as SymphonAI /mcp
    participant B as Browser (Nutzer)
    participant A as SymphonAI Steuerebene
    participant AS as Authorization Server
    participant U as Upstream-MCP
    C->>G: tools/call github__create_issue (Key, Nutzer anna)
    G->>G: Freigabe ok, Auflösung → oauth2-user, keine Verbindung
    G-->>C: Ergebnis isError + _meta.aigw {code: authorization_required, connectUrl}<br/>(bzw. URL-Elicitation, falls angemeldet)
    C->>B: Nutzer öffnet connectUrl (/admin/connect/github)
    B->>A: GET /admin/connect/github
    A->>A: Session? sonst OIDC-Login (Self-Service)<br/>Sessionnutzer == anna? (gegen Phishing)
    A->>A: state, PKCE-Verifier (S256), nonce → mcp_oauth_state (10 min)
    A-->>B: 303 → authorization_endpoint?…&code_challenge&state&resource=<Server-URL>
    B->>AS: Anmeldung + Zustimmung
    AS-->>B: 302 → /admin/auth/mcp/callback?code&state&iss
    B->>A: Callback (Cookie __Host-aigw-mcp-connect = state)
    A->>A: state einmalig, Cookie passt, Sessionnutzer == state.user, iss == gespeicherter Issuer (RFC 9207)
    A->>AS: POST token (code, code_verifier, resource, Client-Auth)
    AS-->>A: access_token, refresh_token, expires_in, scope
    A->>A: verschlüsseln (Master-Key, AAD = Zeile+Nutzer+Server+Profil) → mcp_user_token
    A-->>B: „Verbunden“ (Audit mcp-connection/connect)
    C->>G: tools/call (Wiederholung)
    G->>G: Token laden (Cache/DB), ggf. Refresh mit DB-Lease
    G->>U: POST (Authorization: Bearer <Nutzer-Token>) – Session je (github, graph-user, anna)
    U-->>G: Ergebnis
    G-->>C: Ergebnis
```

Für `user-token` gibt es denselben Einstieg (`connectUrl`). Die Seite zeigt dann ein
Eingabefeld statt der OAuth-Umleitung. Der Wert geht direkt an die Steuerebene und nie über den
MCP-Client.

### 7.2 `entra-obo`

```mermaid
sequenceDiagram
    autonumber
    participant C as Client / Agent (im Auftrag von anna)
    participant E as Entra ID
    participant G as SymphonAI /mcp
    participant U as Upstream (z. B. M365-MCP / Graph-API)
    C->>E: Token für api://ai-gw (delegiert, ggf. xms_cc=cp1)
    E-->>C: Tc (aud=Gateway, idtyp=user, oid=anna, azp=Client/Agent)
    C->>G: tools/call m365__list_mail (Bearer Tc)
    G->>G: JWT prüfen (aigw-jwt), Key zuordnen, Freigabe, Auflösung → entra-obo
    G->>G: Scope in mcp.auth.token_targets für Ziel-Host? Cache (SHA-256(Tc), Scopes)?
    G->>E: POST /oauth2/v2.0/token grant_type=jwt-bearer, assertion=Tc,<br/>requested_token_use=on_behalf_of, scope, client_id + Secret/Zertifikat/FIC
    alt Erfolg
        E-->>G: access_token (aud=Upstream, sub=anna, azp=Gateway)
        G->>U: POST (Bearer OBO-Token), Session je (m365, obo, tid/oid)
        U-->>G: Ergebnis
        G-->>C: Ergebnis
    else interaction_required + claims (Conditional Access/MFA)
        E-->>G: 400 {error: interaction_required, claims}
        G-->>C: HTTP 401 WWW-Authenticate: Bearer error="insufficient_claims",<br/>claims="<base64>", authorization_uri=… + JSON-RPC -32001 data.claims
        C->>E: neues Tc mit claims-Anforderung
    end
```

### 7.3 Client-Anmeldung des Gateways bei Entra (OBO und Client Credentials)

Möglich sind `clientSecret`, `clientCertificate` (wie AIGW-82/94), `workloadIdentity` (AKS) und
**`federatedManagedIdentity`**. Beim letzten holt das Gateway ein Token der
**benutzerzugewiesenen** Managed Identity für `api://AzureADTokenExchange` und schickt es als
`client_assertion` mit. Auf der App-Registrierung ist dafür ein FIC mit `issuer` =
`https://login.microsoftonline.com/<tenant>/v2.0` und `subject` = Objekt-ID der MI eingetragen.
Laut Doku geht das nur mit benutzerzugewiesener MI, im selben Tenant (oder mit Multi-Tenant-App,
die im Ziel-Tenant provisioniert ist) und mit höchstens 20 FICs ([FIC mit MI][fic-mi]). Für OBO
ist die Kombination nur indirekt dokumentiert (allgemeine `client_assertion`-Regel, explizit nur
in den Agent-ID-Flows). Sie ist darum als „zu verifizieren“ markiert (§19, F3).

### 7.4 `entra-agent-id`

(a) **Autonom, Gateway als Agent-Host (a1).** Das Gateway hält das Blueprint-Credential:

```mermaid
sequenceDiagram
    autonumber
    participant AG as Agent (Agent-Identität X)
    participant E as Entra ID
    participant G as SymphonAI (hält Blueprint-Credential)
    participant U as Upstream
    AG->>E: client_credentials für api://ai-gw (als X)
    E-->>AG: Ta (aud=Gateway, idtyp=app, azp=X, xms_act_fct∋11)
    AG->>G: tools/call (Bearer Ta)
    G->>G: JWT prüfen, Key zuordnen, Freigabe; Profil entra-agent-id, X ∈ agents
    G->>E: client_credentials client_id=<Blueprint>, scope=api://AzureADTokenExchange/.default,<br/>fmi_path=X, client_assertion=<Blueprint-Credential/UAMI-Token>
    E-->>G: T1
    G->>E: client_credentials client_id=X, scope=<Upstream>/.default, client_assertion=T1
    E-->>G: Token als X (App-Rechte von X)
    G->>U: POST (Bearer), Session je (Server, agent X)
    U-->>G: Ergebnis
    G-->>AG: Ergebnis (Audit: Agent X, Blueprint)
```

(b) **Im Auftrag eines Nutzers.** Der Standardfall ist `entra-obo` (§7.2) mit dem delegierten
Agent-Token als Assertion. Ob Entra das annimmt, ist undokumentiert (K6). Nur als Agent-Host
und mit `mode: obo` geht das Gateway den Agent-OBO-Weg von Microsoft:

```mermaid
sequenceDiagram
    autonumber
    participant AG as Agent X (im Auftrag von anna)
    participant E as Entra ID
    participant G as SymphonAI (Agent-Host)
    participant U as Upstream
    AG->>G: tools/call (Bearer Tc, aud = Client-ID des Blueprints, idtyp=user, oid=anna)
    G->>G: Tc prüfen (Aussteller mit audiences = Blueprint-Client-ID), X ∈ agents
    G->>E: T1 holen (fmi_path=X, wie (a))
    G->>E: grant_type=jwt-bearer, client_id=X, client_assertion=T1,<br/>assertion=Tc, requested_token_use=on_behalf_of, scope
    E-->>G: Token (sub=anna, Akteur X)
    G->>U: POST (Bearer), Session je (Server, X, anna)
    U-->>G: Ergebnis
    G-->>AG: Ergebnis
```

Hier muss `Tc.aud` die Client-ID des **Blueprints** sein, andere Audiences weist Entra mit
`AADSTS50013` ab ([Agent-OBO][agent-obo]). Das Gateway muss diese Audience also in
`auth.jwt.issuers[].audiences` annehmen. Ein Agent-User (`xms_sub_fct` ∋ 13) wird wie ein Nutzer
behandelt. Der Rohablauf des Agent-User-Flows ist nur über das SDK dokumentiert („Don't
implement the token exchange directly“, [Agent-User-Flow][agent-user]). Er ist deshalb **nicht**
im Umfang.

## 8. Datenmodell und Speicher

### 8.1 `McpCredentialBinding`

```yaml
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: github-platform}
spec:
  server: github
  subject: {level: team, target: platform}     # organization | team | api-key | agent
  profile: ci                                   # Profil des Servers …
  # auth: {method: static, secret: {name: …}}   # … oder eigene Anmeldung (nur globaler admin)
```

Tabelle `mcp_credential_binding`:

- `id`, `name`, `labels`, `mcp_server_id` (FK, `ON DELETE CASCADE`), `subject_level`,
  `subject_id` (bzw. `subject_text` für `agent`), `profile TEXT NULL`, `auth JSONB NULL`
  (genau eines von beiden gesetzt), Zeitstempel.
- `UNIQUE (mcp_server_id, subject_level, subject_id, subject_text)`.
- Im Snapshot: ein Index (Server, Ebene, Ziel) → Profil.
- Ein gelöschtes Profil, auf das Bindungen zeigen: `409` mit Liste.

### 8.2 `McpServer`

Neue Spalten `auth JSONB NULL` und `auth_profiles JSONB NOT NULL DEFAULT '{}'`. Sie enthalten
keine Geheimnisse, nur Verweise. Die Secret-Verweise werden beim Snapshot aufgelöst wie heute
`secret`.

### 8.3 Token-Speicher je (Nutzer, Server, Profil) – nicht im Snapshot

Tabelle `mcp_user_token`:

| Spalte | Inhalt |
|---|---|
| `id` UUID | |
| `user_id` | FK `app_user` **`ON DELETE CASCADE`** (Löschen des Nutzers löscht Tokens) |
| `mcp_server_id` | FK, `ON DELETE CASCADE` |
| `profile` | Profilname |
| `method` | `oauth2-user` \| `user-token` |
| `status` | `connected` \| `expired` (Refresh endgültig fehlgeschlagen) \| `revoked` \| `needs-consent` (Step-up/Scope fehlt) |
| `issuer` | Issuer des Authorization Servers zum Zeitpunkt der Verbindung (Wechsel ⇒ ungültig) |
| `scopes` | erteilte Scopes |
| `access_expires_at`, `refresh_expires_at` | soweit bekannt |
| `key_id`, `nonce`, `ciphertext` | AES-256-GCM (Keyring), Klartext = JSON `{access_token, refresh_token?, token_type}`; **AAD = id ‖ user_id ‖ server_id ‖ profile** (vertauschte Zeilen entschlüsseln nicht) |
| `version` | Zähler für optimistische Sperre |
| `refresh_lease_until`, `refresh_lease_owner` | Refresh-Koordination über Instanzen |
| `failures`, `last_error` (Code, kein Text des Authorization Servers) | |
| `created_at`, `updated_at`, `last_used_at` | |

`UNIQUE (user_id, mcp_server_id, profile)`.

**Refresh:** Erneuert wird, sobald `access_expires_at − mcp.auth.refresh_skew_secs` erreicht ist.

1. Lease per bedingtem `UPDATE … SET refresh_lease_until = now + 30 s WHERE id = ? AND
   version = ? AND (refresh_lease_until IS NULL OR refresh_lease_until < now)`. Wer die Lease
   nicht bekommt, wartet auf den neuen Stand (kurzes Abfragen, höchstens Lease-Dauer).
2. Damit gibt es auch bei **rotierenden Refresh-Tokens** genau einen Refresh über alle
   Instanzen (Muster aus E21).
3. Ergebnis schreiben, `version + 1`.
4. `invalid_grant` ⇒ `expired` (Audit, Nutzer muss neu verbinden).
5. Vorübergehende Fehler ⇒ Backoff je Verbindung (1 s … 5 min), höchstens
   `mcp.auth.max_refresh_per_minute` Refreshes je Instanz (Schutz des Authorization Servers).

**Cache:** Entschlüsselte Access-Tokens liegen im RAM, begrenzt (LRU,
`mcp.auth.token_cache_entries`) und höchstens bis zum Ablauf. Bei Änderungen kommt eine
Invalidierung per Postgres `NOTIFY aigw_mcp_token`, unter SQLite gibt es nur eine Instanz.

**Widerruf:** Beim Trennen wird, falls vorhanden, `revocation_endpoint` (RFC 7009) mit dem
Refresh-Token aufgerufen (Fehler nur protokolliert), danach wird die Zeile gelöscht. Ein Admin
kann widerrufen (Audit `admin-revoke`). Wird der Server gelöscht, verschwinden die Tokens per
Fremdschlüssel. Ändert sich das Profil (Issuer, Client-ID, Scopes), werden die Verbindungen
`needs-consent`.

**Weitere Tabellen:**

- `mcp_oauth_state`: state-Hash, Nutzer, Server, Profil, PKCE-Verifier (verschlüsselt), nonce,
  `return_to`, `expires_at` (10 min), einmalig.
- `mcp_oauth_client`: Ergebnisse von DCR, verschlüsselt, je (Server, Issuer).

**OBO- und Agent-Tokens** liegen nur im RAM (LRU je Instanz, Schlüssel SHA-256 der Assertion +
Authority + Client-ID + Scopes, wie MSAL). Sie landen nie in der Datenbank und erhalten keinen
Refresh-Token. Microsoft empfiehlt für OBO zwar einen verteilten Cache ([MSAL OBO][msal-obo]).
Ein Fehlschlag kostet aber nur einen weiteren Token-Abruf, deshalb bleibt es bewusst beim
RAM-Cache.

### 8.4 Migrationen

Je Stufe gibt es eine eigene Migration in beiden Dialekten:

| Stufe | Migration | Inhalt |
|---|---|---|
| 1 | 0022 | `mcp_grant` (siehe §3.4) |
| 2 | 0023 | `mcp_server.auth`, `auth_profiles`; `mcp_credential_binding` |
| 3 (OBO) | – | keine (RAM) |
| 4 | 0024 | `mcp_user_token`, `mcp_oauth_state`, `mcp_oauth_client` |
| 5 | 0025 | `mcp_grant.subject_text` für die Ebene `agent` (Bindungen nutzen `subject_text` aus 0023; Abweichung, §18) |

## 9. Sicherheitsbetrachtung

| Risiko | Maßnahme |
|---|---|
| Token-Passthrough | Eingehende Tokens/Header erreichen nie einen Upstream (bestehender Test `agent_token_on_mcp_gateway` bleibt, je Verfahren erweitert). OBO tauscht, reicht nicht durch. Das Eingangstoken lebt nur in den Request-Extensions. |
| Falsche Audience | Generisches OAuth: `resource` = kanonische Server-URL in Authorization- und Token-Request (RFC 8707, MCP MUST). Entra: `scope` der Ressource, dazu `mcp.auth.token_targets` (Scope ↔ erlaubte Hosts, YAML-only) für OBO und Managed Identity (K8). Upstream-Token geht nur an die URL des Servers, für den es geholt wurde; keine Weiterleitungen. |
| SSRF über Discovery/Token-/Authorize-Endpunkte | Alle Abrufe über `aigw-outbound` mit DNS-Filter, nur `https`, keine Redirects, Größen- und Zeitlimits. Authorize-URL wird nur als Redirect an den Browser gegeben (kein Serverabruf), muss aber `https` sein und zum Issuer des Metadatendokuments gehören. Entra-`authority` nur `https://host` (wie AIGW-84). |
| Login-CSRF / Account-Mix-up / Phishing | `state` (256 Bit, einmalig, 10 min) + gebundenes Cookie `__Host-aigw-mcp-connect`; Self-Service-Session muss **derselbe Nutzer** sein, für den der Link erzeugt wurde (MCP-Elicitation-Anforderung); PKCE S256 Pflicht; `iss` in der Antwort prüfen (RFC 9207, MCP `2026-07-28`); `redirect_uri` fest. Der Verbinden-Link enthält **keine** Geheimnisse und ist nicht vorab angemeldet (`/admin/connect/<server>`). |
| Token im Ruhezustand | AES-256-GCM mit Master-Key, AAD bindet an Zeile/Nutzer/Server/Profil; Master-Key-Rotation re-verschlüsselt wie bei Secrets. |
| Redaktion | Kein Token, Code, Verifier, Secret oder `claims`-Inhalt in Logs, Audit, Fehlertexten, OTel. Antworten des Authorization Servers nur als Fehlercode (`invalid_grant` …), Beschreibungstexte nur `debug` und gekürzt. Header `set_sensitive`. |
| Refresh-Stürme / Missbrauch | DB-Lease je Verbindung, Backoff, Instanzgrenze `max_refresh_per_minute`; Token-Endpunkt-Aufrufe in Metriken; OBO-Cache verhindert Tausch je Aufruf. |
| Rechteausweitung über Bindungen | Profile nur durch globalen `admin`, `assignableTo`, inline-Anmeldung nur globaler `admin` (K9). |
| Session-Übernahme zwischen Nutzern | Client-Session an (Key, Nutzer, Agent) gebunden (K13); Upstream-Sessions je Identität (§10). |
| Managed Identity / Blueprint-Credential | nur mit `upstream.entra.ambient_identity` bzw. ausdrücklicher Blueprint-Konfiguration; Scopes nur aus `token_targets`. |
| Self-Service-Login | nur bekannte Nutzer (kein Auto-Provisioning über `self_service`), Recht `self` ohne jede Admin-Sicht; abschaltbar. |
| Claims-Challenge | wird unverändert weitergegeben (Base64-JSON, Größe ≤ 4 KiB); kein Ausweichen auf eine andere Identität. |

## 10. Session-Modell

- **Upstream-Identitätsschlüssel**: `(server, profil)` für geteilte Verfahren;
  `(server, profil, user_id)` für `oauth2-user`/`user-token`; `(server, profil, tid, oid)` für
  `entra-obo`; `(server, profil, agent[, oid])` für `entra-agent-id`.
- Der Pool hält **eine initialisierte Verbindung je Identitätsschlüssel**. Heute gibt es eine
  je Server, und geteilte Profile behalten genau dieses Verhalten. Der Fingerabdruck umfasst
  zusätzlich das Profil.
- **Grenzen:** `mcp.upstream.max_identity_connections` (Standard 2000 je Instanz) und
  `max_identity_connections_per_server` (500). Darüber werden die am längsten ungenutzten
  nutzergebundenen Verbindungen abgebaut (`DELETE` der Upstream-Session).
- **Leerlauf:** `mcp.upstream.identity_idle_secs` (Standard 300) für nutzergebundene
  Verbindungen. Geteilte bleiben wie heute.
- **Listen-Cache** je Identitätsschlüssel, denn Tools können je Nutzer verschieden sein.
  `list_changed` eines Upstreams geht nur an die Client-Sessions dieser Identität.
- **Health/Backoff** je Identitätsschlüssel. Ein abgelaufenes Nutzer-Token markiert nicht den
  ganzen Server als gestört.
- **Aggregierter Endpunkt `/mcp`:** Server ohne Verbindung des Nutzers fehlen in `tools/list`.
  Das Ergebnis trägt `_meta.aigw.unavailable = [{server, code: authorization_required,
  connectUrl}]`. Das eingebaute Werkzeug `aigw__connections` (Stufe 4, sichtbar mit Freigabe
  des Servers `aigw`) listet Status und Links, damit auch ein Modell den Nutzer darauf hinweisen
  kann.
- **Client-Session** an (Key, wirksamer Nutzer, Agent) gebunden (K13). `max_sessions_per_key`
  bleibt, neu ist `max_sessions_per_user` (Standard 100).
- **Mehrere Instanzen:** Tokens liegen geteilt in der Datenbank, Verbindungen je Instanz (Sticky
  Sessions wie bisher).

## 11. Fehlerverhalten

| Lage | `tools/call` | andere Methoden (`resources/read`, `prompts/get`, Einzel-Endpunkt `tools/list`) |
|---|---|---|
| keine Verbindung / abgelaufen / Scope fehlt | Tool-Ergebnis `isError: true`, Text „Für *github* ist eine Anmeldung nötig: <connectUrl>“, `_meta.aigw = {code: authorization_required \| connection_expired \| consent_required, server, connectUrl}`. Meldet der Client `elicitation.url` an (ab `2026-07-28` am Client-Endpunkt): `InputRequiredResult` mit `elicitation/create` (`mode: url`, `url` = connectUrl). | JSON-RPC `-32007` (neu, `UPSTREAM_AUTH`) mit `data = {status: 401, reason, server, connectUrl}` |
| kein Nutzer (`user_required`), Agent nicht erlaubt, kein OBO-Token | Tool-Ergebnis `isError` mit `_meta.aigw.code` (`user_required`, `agent_not_allowed`, `obo_token_required`) | `-32003` mit `data.status = 403` und `reason` |
| Claims-Challenge (OBO `interaction_required` mit `claims`) | **HTTP 401** auf die Anfrage mit `WWW-Authenticate: Bearer realm="", authorization_uri="https://login.microsoftonline.com/<tid>/oauth2/v2.0/authorize", error="insufficient_claims", claims="<base64>"` ([Claims-Challenge][claims]) und JSON-RPC-Fehler `-32001` mit `data = {reason: claims_challenge, claims}`; Session bleibt bestehen | gleich |
| `interaction_required` ohne `claims` / `consent_required` beim OBO | Tool-Ergebnis `isError`, `_meta.aigw.code = consent_required` (Admin-Consent für Gateway-App fehlt) | `-32007` |
| Token-Endpunkt nicht erreichbar / `5xx` | `-32005` (`data.reason = token_endpoint_unavailable`), Metrik | gleich |
| Upstream `401` trotz frischem Token | einmal Refresh + Wiederholung; danach Verbindung `needs-consent` (oauth2-user) bzw. `-32005` | gleich |
| Upstream `403 insufficient_scope` | `consent_required` mit den geforderten Scopes (Vereinigung mit den bisherigen, MCP `2026-07-28`); bei geteilten Verfahren `-32005` (Admin muss Scopes ändern) | gleich |

`connectUrl` = `<mcp.auth.public_base_url>/admin/connect/<server>?profile=<p>`. Es gibt darin
keine Nutzerkennung und kein Token. Die Identität ergibt sich aus der Browser-Session.

Clients mit `xms_cc=cp1` sind die Voraussetzung dafür, dass Graph u. a. überhaupt
Claims-Challenges senden ([Claims-Challenge][claims]). Die Dokumentation empfiehlt Agenten, das
anzumelden.

## 12. Konfiguration

**Startkonfiguration (YAML/Env, Betreiber):**

```yaml
mcp:
  auth:
    enabled: true
    public_base_url: https://gateway.example.org   # Callback, Verbinden-Links, CIMD
    state_ttl_secs: 600
    refresh_skew_secs: 120
    max_refresh_per_minute: 600                    # je Instanz
    token_cache_entries: 10000
    discovery_cache_secs: 3600
    allow_dynamic_registration: false              # nur YAML (K15)
    token_targets:                                 # nur YAML (K8): Entra-Scopes ↔ erlaubte Hosts
      - scope_prefix: "https://graph.microsoft.com/"
        hosts: ["graph.microsoft.com"]
      - scope_prefix: "api://11111111-…/"
        hosts: ["m365-mcp.intern.example.org"]
    claims_challenge: http-401                     # http-401 (Standard) | tool-error
  upstream:
    max_identity_connections: 2000
    max_identity_connections_per_server: 500
    identity_idle_secs: 300
  max_sessions_per_user: 100
admin:
  auth:
    oidc:
      self_service: false                          # Self-Service-Login ohne Rolle (K11)
auth:
  jwt:
    issuers:
      - name: entra-prod
        profile: entra
        user_issuer: https://login.microsoftonline.com/<tid>/v2.0   # Standard bei entra (§6.1)
```

Env wie üblich, zum Beispiel `AIGW_MCP__AUTH__PUBLIC_BASE_URL`.

**Laufzeit-Einstellungen (`GatewaySettings`, E31):** Änderbar sind nur unkritische Werte
(`refresh_skew_secs`, `identity_idle_secs`, `max_sessions_per_user`). **Nie** über die UI:
`token_targets`, `allow_dynamic_registration`, `self_service`, `public_base_url`.

**Ressourcen (GitOps, Admin-API, UI):** `McpServer.spec.auth/authProfiles`,
`McpCredentialBinding`, `McpGrant`. Configuration as Code bleibt führend: Was im Nur-YAML-Modus
festgelegt ist, ist in der UI nur lesbar.

## 13. Admin-API

| Methode | Pfad | Inhalt / Rechte |
|---|---|---|
| GET/POST, GET/PUT/DELETE | `/admin/api/v1/mcp-servers[/{name}]` | wie bisher, plus `spec.auth`, `spec.authProfiles` (globaler `admin`) |
| POST | `/admin/api/v1/mcp-servers/{name}/auth:discover` | Discovery-Vorschau (RFC 9728/8414), SSRF-geprüft, Ergebnis ohne Speichern; globaler `admin` |
| GET | `/admin/api/v1/mcp-servers/{name}/effective?apiKey=&user=&agent=` | **„Wirksam für …“**: erlaubte Tools (mit Begründung je Ebene: welche Freigabe erteilt/begrenzt/ausschließt), gewählte Bindung, Profil, Verfahren, Status der Verbindung des Nutzers (ohne Token); Leserecht auf den Key |
| GET/POST, GET/PUT/DELETE | `/admin/api/v1/mcp-grants[/{name}]` | Ebenen `global`/`organization`, Feld `mode`; Filter zusätzlich `level`, `organization`, `mode` |
| GET/POST, GET/PUT/DELETE | `/admin/api/v1/mcp-credential-bindings[/{name}]` | Rechte §4; Filter `server`, `level`, `target`, `profile` |
| GET | `/admin/api/v1/me/mcp-connections` | eigene Verbindungen + Server, die eine Verbindung erfordern und für mindestens einen eigenen Key freigegeben sind; Recht `self` |
| PUT | `/admin/api/v1/me/mcp-connections/{server}/token?profile=` | `user-token` hinterlegen (Wert nur schreibbar) |
| DELETE | `/admin/api/v1/me/mcp-connections/{server}?profile=` | trennen (Widerruf beim Authorization Server, Löschen) |
| GET | `/admin/connect/{server}?profile=` | Browser-Einstieg (Login, Nutzerprüfung, Redirect zum Authorization Server bzw. Eingabeseite) |
| GET | `/admin/auth/mcp/callback` | OAuth-Callback |
| GET | `/admin/api/v1/mcp-connections?server=&user=&status=` | alle Verbindungen (Metadaten); globaler `admin`, `auditor` |
| DELETE | `/admin/api/v1/mcp-connections/{id}` | Admin-Widerruf; globaler `admin` |
| GET | `/.well-known/aigw/mcp-client.json` | CIMD (nur mit `registration: cimd`) |

OpenAPI: Varianten von `McpAuth` als `oneOf` mit Diskriminator `method`. Antworten zu
Verbindungen tragen `Cache-Control: no-store`.

## 14. UI-Skizze

- **MCP-Server → Reiter „Anmeldung“:** Verfahren wählen (Formular je Verfahren, Secret-Auswahl,
  Knopf „Discovery ausführen“ mit Vorschau), Profile als Liste (Name, Verfahren,
  `assignableTo`), dazu Hinweise wie „nur mit `token_targets`“ oder „ambient_identity aus“.
- **Reiter „Freigaben“:** Tabelle nach Ebenen (global → Organisation → Team → Key) mit
  Kennzeichen Erteilen/Grenze/Ausschluss.
- **Reiter „Bindungen“:** Ebene, Ziel, Profil.
- **Reiter „Wirksam für …“:** Key bzw. Nutzer bzw. Agent auswählen, dann zeigt die Seite die
  Erklärkette: „Erteilt durch *global/everyone-docs*, begrenzt durch *org/acme-ceiling*,
  Anmeldung: Bindung *team/platform* → Profil *ci* (static)“, dazu Verbindungsstatus.
- **Reiter „Verbindungen“** (globaler `admin`/`auditor`): Nutzer, Profil, Status, letzter
  Refresh, Widerrufen.
- **„Meine Verbindungen“** (jeder Nutzer, auch nur mit `self`): Karten je Server mit „Mit GitHub
  verbinden“, „Token hinterlegen“, „Trennen“ und Status (verbunden, abgelaufen, Zustimmung
  nötig).
- **Teams/Organisationen:** Abschnitt „MCP-Server“ mit wirksamen Freigaben und Grenzen.

## 15. Migrationspfad, GitOps, Metriken, Audit

**Migration und Kompatibilität:**

- Bestehende Freigaben ändern ihr Verhalten nicht (§3.4).
- `spec.credential`/`spec.secret` bleiben gültig, werden als `static` gelesen und **in
  unveränderter Form** exportiert (kein Diff-Rauschen).
- Die UI schreibt beim Bearbeiten die neue Form, also `spec.auth`, und entfernt dabei die
  Altfelder.
- Abkündigung der Altfelder frühestens eine Minor-Version nach Stufe 2, mit Warnung in
  `config validate`.

**GitOps / Export:**

- `McpServer` (mit `auth`/`authProfiles`, Geheimnisse nur als Verweise), `McpGrant`,
  `McpCredentialBinding` sind Kinds mit denselben Prüfungen (`check_rules`).
- **Nie** exportiert werden Nutzer-Tokens, OAuth-Zustände, DCR-Registrierungen, OBO-Caches und
  Verbindungsstatus.
- `config apply` löscht keine Verbindungen. Bei einem Profilwechsel werden sie `needs-consent`
  (siehe §8.3).

**Metriken** (keine Nutzer- oder Agent-Labels):

- `aigw_mcp_auth_token_requests_total{server,method,outcome}`, `outcome` ∈ `ok`, `cache_hit`,
  `invalid_grant`, `interaction_required`, `consent_required`, `error`, `timeout`, `blocked`
- `aigw_mcp_auth_token_duration_seconds{method}`
- `aigw_mcp_auth_refresh_total{server,outcome}`
- `aigw_mcp_user_connections{server,status}` (Gauge aus DB, alle 60 s)
- `aigw_mcp_upstream_connections{server,kind=shared|identity}`
- `aigw_mcp_calls_total` erhält `status="auth_required"`

**Audit:**

- `mcp-credential-binding` CRUD; `mcp-server` (Profiländerungen ohne Werte).
- `mcp-connection`: `connect`, `disconnect`, `expired`, `needs-consent`, `admin-revoke`,
  `token-set` (user-token), Akteur `user:<name>`.
- Das sind keine Snapshot-Objekte: Das Journal des inkrementellen Snapshots muss die Art
  ignorieren (Prüfung in der Umsetzung).
- Refreshes werden nicht auditiert (nur Metrik).

**Request-Log / Lauf:**

- `RequestRecord.mcp.auth = {method, profile, binding?, identity: shared|user|obo|agent}`,
  Nutzername (nur für `admin`/`auditor` sichtbar wie F147).
- Die Agent-Identität steht wie bisher in `workload` (Aussteller, Kennung, Blueprint).
- `run_event` `mcp.authorization_required` (generische Art, E18), damit die Zeitleiste eines
  Laufs zeigt, warum ein Tool nicht lief.
- OTel: Span `mcp auth <method>` mit `aigw.mcp.auth.method|profile|outcome`.

## 16. Ausbaustufen, Abnahme, Tests

Reihenfolge nach Empfehlung K7. Die Nummern der Aufgabe stehen in Klammern.

| Stufe | Umfang | Abnahmekriterien | Tests |
|---|---|---|---|
| **1** (1) | Freigaben `global`/`organization`, `mode: limit`, Rechte §4, Migration 0022, UI-Reiter Freigaben, „Wirksam für“ (nur Tools) | Bestandstests unverändert grün; Tabelle §3.3 als Unit-Test; Team-Admin kann keine Org-Grenze schreiben (`403`); GitOps-Rundreise; Migrationstest mit Bestandsdaten (SQLite+Postgres) | `aigw-mcp` Unit (Auswertung), `aigw-admin/tests/mcp_api.rs` (Rechte, 422), Migration, UI-E2E Freigaben |
| **2** (2) | `spec.auth`, Profile, `static`, `oauth2-client-credentials` (generisch + Entra inkl. `federatedManagedIdentity`), `entra-managed-identity` mit `token_targets`, `McpCredentialBinding` (ohne `agent`), Pool je (Server, Profil), Header je Anfrage, Crate `aigw-oauth` (Umzug `entra`), Migration 0023 | Altobjekte unverändert; Token-Refresh ohne Verbindungsabbruch; Bindung je Team wirkt; `assignableTo`/Inline-Rechte; MI-Scope außerhalb `token_targets` → `422`/Laufzeitfehler; Anbieter-Entra unverändert (Regressionstests) | Mock-IdP (Token-Endpunkt, Ablauf, `invalid_client`), Mock-MCP prüft Header je Profil; SSRF auf Token-Endpunkt; Auflösungs-Unit-Tests (§6.3) |
| **3** (4) | `entra-obo`: wirksamer Nutzer (§6.1), Session-Bindung an Nutzer, Pool je Identität mit Grenzen/Leerlauf, Claims-Challenge, OBO-Cache | OBO gegen Mock-Entra; `interaction_required`+`claims` → 401 mit korrektem Header; App-Token → `obo_token_required`; keine Session-Nutzung über Nutzergrenzen; Grenzen/Leerlauf-Abbau | Mock-IdP OBO (Assertion-Prüfung, Claims), Mock-MCP mit Nutzer-Erkennung, Session-Tests; manueller Test gegen echten Tenant (Checkliste im Betriebshandbuch) |
| **4** (3) | `oauth2-user` + `user-token`: Discovery, CIMD/DCR, Self-Service-Login, Connect/Callback, Token-Speicher (0024), Refresh-Lease, Widerruf, Fehler mit `connectUrl`, `aigw__connections`, OBO-`fallback`, UI „Meine Verbindungen“ | Komplettfluss mit Mock-AS (PKCE, state, iss); Phishing-Test (anderer Nutzer öffnet Link → abgelehnt); paralleler Refresh auf 2 Instanzen (Postgres) genau einmal; Nutzer löschen löscht Tokens; Export enthält keine Tokens | Mock-AS (Auth-Code, Refresh mit Rotation, Revocation, `insufficient_scope`), E2E in `ui/e2e/tests` (Verbinden/Trennen), Migrationstest |
| **5** (5) | `entra-agent-id` (Agent-Host, `mode: app`/`obo`), Ebene `agent` für Freigaben und Bindungen, Attribution in Lauf-Kontrolle | T1/Agent-Token-Tausch gegen Mock-Entra mit exakten Parametern (`fmi_path`, `client_assertion`); nicht gelistete Agenten abgelehnt; Agent im Audit/Request-Log/`run_event`; vorher F3 gegen echten Tenant geklärt | Mock-Entra Agent-Flows, Auflösungs-Unit-Tests `agent > api-key` |

**Umsetzung Stufe 1 (AIGW-153):**

- Auswertung `aigw_mcp::grants` (`Access`, `role_of`, `explain_tool`) für Datenebene und
  Admin-API; Tabelle §3.3 als Unit-Test, Bestandstests unverändert.
- Eine `limit`-Freigabe sperrt den Server nur, wenn sie einen Ausschluss enthält, der auf jeden
  Namen passt (`!*`, `!**`). Andere Grenzen ohne Überschneidung lassen den Server sichtbar, aber
  ohne Tools (die Leere einer Glob-Menge ist nicht allgemein entscheidbar).
- Die Warnung „vollständig außerhalb einer Obergrenze“ (§4) ist eine Näherung: Zwei Muster
  gelten als überschneidend, wenn eines auf den Text des anderen passt. Im Zweifel wird nicht
  gewarnt.
- „Wirksam für …“ prüft die Tool-Namen aus `?tools=` (kommagetrennt, höchstens 100); die
  Tool-Liste des Upstreams lädt der Endpunkt nicht selbst. `user`/`agent` folgen mit Stufe 3/5.
- Rechte §4: Ändern oder Löschen verlangt das Schreibrecht für den bisherigen **und** den neuen
  Stand (eine Org-Grenze lässt sich also nicht durch Umstellen auf `allow` entfernen).
- Die Freigabeliste zeigt eingeschränkten Rollen globale Freigaben, Freigaben ihrer
  Organisation und – wie bei den Keys (F193) – Freigaben teamloser Keys der Organisation.

**Umsetzung Stufe 2 (AIGW-154):**

- Typen `aigw_core::resource::McpAuth` (`#[serde(tag = "method")]`, `deny_unknown_fields` je
  Verfahren) und `McpCredentialBindingSpec`; Prüfung in `aigw_core::mcp_auth` (Admin-API und
  GitOps gleich): Verfahren und Felder, Endpunkte gegen die SSRF-Regeln, Secret und Feld
  existieren, `mcp.auth.token_targets` (`check_token_target`), Bindung gegen den Server.
- Crate `aigw-oauth`: `entra` (umgezogen, Anbieter unverändert über Konstruktoren und
  Wiederexport in `aigw-providers::entra`), `client_credentials`, `jwt`, `discovery`, `cache`
  (`TokenCell` mit gemeinsamem Abruf, Invalidierung nach Generation, `TokenRegistry` als LRU,
  `RefreshLimiter`), `token` (Fehler mit Ergebnisklasse für Metriken).
- `aigw-mcp`: `auth::resolve` (§6.2 ohne `agent`) und `UpstreamAuth` (Header je Anfrage, `401` →
  einmal erneuern und wiederholen, auch beim älteren SSE-Transport); Pool je (Server,
  Upstream-Identität = Profil bzw. `@bindung` für eine eigene Anmeldung).
- **Abweichungen bzw. Präzisierungen:**
  - Profile gibt es nur für HTTP-Transporte; stdio-Server behalten den Altweg
    (`settings.credentialEnv`), weil ein Token in der Prozessumgebung nicht erneuert werden kann.
  - `client.auth: entra-federated` im **generischen** Client wird abgelehnt (`422`): Das Token der
    Managed Identity für `api://AzureADTokenExchange` ginge sonst an einen frei gewählten
    Token-Endpunkt. Die Föderation gibt es nur als `entra.credential: federatedManagedIdentity`
    mit Entra-Authority aus der Prozessumgebung (wie `workloadIdentity`).
  - `token_targets` gelten neben `entra-managed-identity` auch für Entra-Client-Credentials mit
    `workloadIdentity`/`federatedManagedIdentity` (beides ist die Identität des Gateways); für
    `clientSecret`/`clientCertificate` (Geheimnis des Admins) nicht.
  - `client_secret_basic` ist Standard; `client_secret_post` nur, wenn die Metadaten des
    Authorization Servers es als einziges Secret-Verfahren nennen.
  - `discovery: mcp` liest in Stufe 2 nur das Protected-Resource-Dokument per well-known-URL;
    der Weg über `WWW-Authenticate: … resource_metadata` (401 ohne Token) und
    `POST …/auth:discover` folgen mit Stufe 4 (dort wird Discovery für den Browser-Flow nötig).
  - Request-Log und OTel tragen die Anmeldung noch nicht (`RequestRecord.mcp.auth`); sichtbar
    sind Verfahren und Profil in Metriken, Logs und „Wirksam für …“. Neuer Ergebniswert
    `aigw_mcp_calls_total{status="auth_failed"}` statt `auth_required` (nutzergebundene Fehler
    folgen mit Stufe 3/4).
  - Secret-Verweise in Profilen sind keine Fremdschlüssel: Ein gelöschtes Secret wird erst zur
    Laufzeit bemerkt (`auth_misconfigured`, Aufruf abgelehnt) – wie bei Plugin-Bindungen.
  - Die Admin-UI behält den Altweg, bis im Server-Formular „Anmeldeprofil“ gewählt wird (keine
    stille Umwandlung, da `ProviderCredential` kein Gegenstück in der neuen Form hat).
  - `mcp-servers:status` fasst mehrere Verbindungen eines Servers (Profile) zu einem Eintrag
    zusammen (verbunden, sobald eine steht).

**Umsetzung Stufe 3 (AIGW-156):**

- `McpAuth::EntraObo` (`entra`, `scopes`, `issuer`, optional `audiences`, `fallback`, `header`,
  `scheme`, `assignableTo`); Prüfung in `aigw_core::mcp_auth` (Admin-API und GitOps gleich):
  `scopes` 1–32 ohne `offline_access`/`openid`, **alle** Scopes in `mcp.auth.token_targets`
  (`target_scopes`), `entra.clientId` Pflicht, `fallback` nur `none`.
- `aigw-oauth`: `EntraFetcher::on_behalf_of` mit denselben Client-Nachweisen wie Client
  Credentials (Secret, Zertifikat, Workload Identity, Managed Identity als FIC);
  Fehlerantworten tragen `claims` (≤ 4 KiB, gültiges JSON) und `suberror`.
- Wirksamer Nutzer (§6.1): `auth.jwt.issuers[].user_issuer` (Entra-Standard
  `<authority>/<tid>/v2.0`), Index (OIDC-Issuer, Kennung) → `User` im Snapshot (Nutzer gehören
  jetzt zum Snapshot, inkrementell über das Journal). `WorkloadPrincipal` merkt sich die passenden
  `aud` (nicht protokolliert).
- `aigw-mcp`: Upstream-Identität `<profil>#obo:<tid>/<oid>`, OBO-Cache in einer eigenen LRU je
  (Server, Profil, Nutzer, SHA-256 der Assertion); Pool mit nutzergebundenen Verbindungen
  (`mcp.upstream.max_identity_connections[_per_server]`, `identity_idle_secs`, Abbau mit
  `DELETE`), Fehler der Nutzeranmeldung ohne Backoff und ohne Einfluss auf den Serverstatus;
  Client-Sessions an (Key, Nutzer, Workload-Identität) gebunden, `mcp.max_sessions_per_user`.
- Fehler nach §11: `obo_token_required`/`obo_audience_mismatch` (`-32003`), `consent_required`
  und `obo_invalid_grant` (`-32007`, neu `UPSTREAM_AUTH`), Claims-Challenge als HTTP 401 mit
  `WWW-Authenticate` und `-32001`; `tools/call` als Tool-Ergebnis `isError` mit
  `_meta.aigw.code`, aggregiertes `tools/list` mit `_meta.aigw.unavailable`. Vor dem Antwortstrom
  eines `tools/call` wird das Token geholt (`prepare_call`), damit auch bei SSE eine
  Claims-Challenge als 401 ankommt.
- Request-Log (`McpCall.auth`: Verfahren, Profil, Bindung, `shared`/`obo`, Nutzer), Metriken
  `kind="identity"` und `status="auth_required"`, OTel-Attribut `aigw.mcp.auth.method`.
- Admin-API: `…/effective?apiKey=&user=` mit `userBound`, `user`, `errorCode`; UI-Formular für
  `entra-obo` mit Felderhalt, Feld „Nutzer“ in „Wirksam für …“.
- **Abweichungen bzw. Präzisierungen:**
  - Cache-Schlüssel: Konzept „Assertion-Hash + Scopes“ (E43), umgesetzt als (Server, Profil inkl.
    Client/Scopes/Geheimnisse, Nutzer `tid`/`oid`, SHA-256 der Assertion) – strenger, ein neues
    Eingangstoken führt immer zu einem neuen Tausch.
  - Neues optionales Feld `audiences` (erlaubte `aud` des Eingangstokens, Standard `clientId` und
    `api://<clientId>`): Das Gateway prüft die Zielgruppe vor dem Tausch (`obo_audience_mismatch`),
    statt sich nur auf Entra zu verlassen.
  - `fallback: oauth2-user:<profil>` wird bis Stufe 4 mit `422` abgelehnt; ohne Entra-Token gilt
    `obo_token_required` (auch dort, wo §6.3 Zeilen 2/3/8 den Rückfall zeigen). Seit Stufe 4 erlaubt (§17).
  - Ob `issuer` in `auth.jwt.issuers` existiert, prüft nur die Laufzeit (Admin-API und GitOps
    kennen die Startkonfiguration der Datenebene nicht); Ergebnis `obo_token_required`.
  - Mehrere gleichzeitige Eingangstokens desselben Nutzers teilen sich die Verbindung; das zuletzt
    gesehene Token dient als Assertion für Hintergrundanfragen (z. B. Session-Ende).
  - `invalid_grant` beim OBO (ohne `suberror: consent_required`) erhält den eigenen Code
    `obo_invalid_grant` (`-32007`); §11 nennt den Fall nicht.
  - `list_changed` einer Nutzerverbindung geht weiter an alle Sessions des Servers (nur ein
    erneutes Listen, kein Datenabfluss); die Filterung je Identität folgt mit Stufe 4 (erledigt, §17).
  - Das persistierte Request-Log (`request_log`) trägt wie bisher `workload` (mit `oid`); die
    Anmeldung des MCP-Aufrufs steht im Eintrag (`McpCall.auth`) für Beobachter, Metriken und Log,
    eine eigene Spalte folgt mit der Migration der Stufe 4.
- **Nicht gegen einen echten Entra-Tenant geprüft** (Entscheidung des Users, nur Mock-IdP):
  Managed Identity/FIC als Client-Nachweis beim OBO (F3a), das genaue Claims-Challenge-Verhalten
  (Inhalt von `claims`, `suberror`-Werte, Verhalten realer Clients auf `401`), der
  `resource`-Parameter bei Entra (SymphonAI sendet nur `scope`, K15) und Agent-Tokens als
  Assertion (K6). Checkliste für den manuellen Abnahmetest:
  [Betriebshandbuch §7.8](../betrieb/mcp-anmeldung.md).

**Doku je Stufe:**

- Betriebshandbuch (`docs/betrieb/`): Rezepte „M365/Graph per OBO“ (Stufe 3) und „GitHub je
  Nutzer per OAuth“ (Stufe 4).
- `konfiguration.md`, CHANGELOG, Sicherheitsreview (neue S-Punkte für Token-Speicher,
  Connect-Flow, Token-Ziele).

**Ausblick (nicht im Umfang):** Enterprise-Managed Authorization (ID-JAG) als Weg zu
Nutzer-Tokens ohne Browser, sobald IdPs es anbieten; Freigabe-Ebene `user`; MCP-Erweiterung
OAuth Client Credentials am **eigenen** Client-Endpunkt.

## 17. Umsetzung Stufe 4 (AIGW-155)

Umgesetzt sind `oauth2-user` und `user-token` mit Token-Speicher, Verbinden-Flow, Self-Service und
Admin-Sicht sowie die offenen Punkte aus Stufe 3 (Rückfall `oauth2-user` bei `entra-obo`,
`list_changed` je Identität, Spalte `request_log.mcp_auth`). Betrieb:
[mcp-anmeldung.md §8](../betrieb/mcp-anmeldung.md).

- **Typen und Prüfung:** `McpAuth::OAuth2User` (`authorizationServer`, `client` mit
  `registration` `static`/`cimd`/`dcr`, `scopes`, `resource`, `refresh`) und `McpAuth::UserToken`
  (`help`, `expiresDays`); Prüfung in `aigw_core::mcp_auth` (Admin-API und GitOps gleich):
  `discovery: none` verlangt Authorize- und Token-Endpunkt, `cimd`/`dcr` ohne Client-ID und
  Secret, `dcr` nur mit `mcp.auth.allow_dynamic_registration` (`check_registration`), Rückfall
  `fallback: oauth2-user:<profil>` nur auf ein vorhandenes `oauth2-user`-Profil
  (`check_fallback`). `connection_fingerprint` bindet eine Verbindung an Authorization Server,
  Client, Registrierung, Scopes und `resource`.
- **`aigw-oauth::authorization_code`:** PKCE S256, `state`, Authorize-URL mit `resource`,
  Code-Tausch, Refresh, Widerruf (RFC 7009), DCR (RFC 7591); `discovery` liest zusätzlich
  Authorize-/Revocation-/Registrierungs-Endpunkt, `code_challenge_methods_supported`,
  `authorization_response_iss_parameter_supported`, `client_id_metadata_document_supported`,
  `scopes_supported`, RFC 9728 mit `resource_metadata` aus `WWW-Authenticate` und Prüfung von
  `resource`.
- **Speicher (Migration 0024):** `mcp_user_token`, `mcp_oauth_state`, `mcp_oauth_client` wie §8.3,
  dazu `request_log.mcp_auth`. AAD = Tabellenkennung ‖ Zeile ‖ Nutzer ‖ Server ‖ Profil.
  Weckrufe über `NOTIFY aigw_mcp_token`; Master-Key-Rotation (`config rekey`) schließt Tokens und
  DCR-Secrets ein.
- **Datenebene:** Trait `aigw_mcp::UserTokenProvider`; die Implementierung
  `aigw_admin::mcp_connections::McpConnections` ist zugleich Token-Speicher der Datenebene und
  Logik des Verbinden-Flows (Store, Keyring, OAuth-Client an einer Stelle). Upstream-Identität
  `<profil>#user:<nutzer>`; Fehler als `ClientError::UserAuth` mit `connect_url`
  (`authorization_required`, `connection_expired`, `consent_required`; `-32007` bzw. Tool-Ergebnis
  mit `_meta.aigw.connectUrl`, aggregiertes `tools/list` mit `unavailable[].connectUrl`).
- **Steuerebene:** `/admin/connect/{server}`, `/admin/auth/mcp/callback`,
  `/.well-known/aigw/mcp-client.json`, `/admin/api/v1/me/mcp-connections…`,
  `/admin/api/v1/mcp-connections…`, `POST …/mcp-servers/{name}/auth:discover`; Self-Service über
  `admin.auth.oidc.self_service`. Admin-UI: Seite „Meine Verbindungen“, Formulare für beide
  Verfahren und den Rückfall, Reiter „Verbindungen“, Zustand der Verbindung in „Wirksam für …“.
- **Abweichungen bzw. Präzisierungen:**
  - Kapitelnummer: Die Umsetzung steht hier als §17, die offenen Fragen sind jetzt §18 (seit
    Stufe 5 §19).
  - Rückfall von `entra-obo` (§6.2/§6.3): Er greift nur, wenn **kein** Eingangstoken vorliegt
    (Anmeldung per API-Key). Ein vorhandenes, aber nicht tauschbares Token (App-Token, anderer
    Aussteller, falsche `aud`) bleibt beim OBO-Fehler – so passen §6.3 Zeile 6 und Zeilen 2/3/8
    zusammen (der Text in §6.2 nennt App-Tokens beim Rückfall).
  - Upstream-Identität enthält den **Namen** des Nutzers (`#user:<name>`), nicht die ID.
  - Admin-Widerruf setzt den Zustand `revoked` und behält die Zeile (die Person sieht
    „widerrufen“); Trennen durch die Person löscht sie. `revoked` meldet die Datenebene als
    `authorization_required`.
  - `needs-consent` nach Profiländerung wird **beim nächsten Abruf** erkannt (Fingerabdruck der
    Verbindung ≠ Profil), nicht schon beim Schreiben bzw. `config apply` – deckt Admin-API und
    GitOps gleich ab. `403 insufficient_scope` setzt `needs-consent`; die geforderten Scopes der
    Challenge werden **nicht** automatisch zur nächsten Anfrage ergänzt (Profil anpassen).
  - Der Verbinden-Link führt ohne Session zum OIDC-Login und zurück; bei `user-token` leitet er auf
    „Meine Verbindungen“ mit Eingabedialog weiter.
  - „Meine Verbindungen“ listet bestehende Verbindungen und Server, die für einen **eigenen Key**
    (`spec.user`) freigegeben sind; Server, die nur über eine Client-App mit delegiertem Token
    erreicht werden, erscheinen erst mit Verbindung bzw. über den Link aus der Fehlermeldung.
  - Die Authorize-URL wird nur gegen die SSRF-Regeln geprüft (Schema, Host-Regeln), nicht auf
    denselben Host wie der Issuer.
  - DCR-Ergebnisse gelten je (Server, Issuer, Callback-URL) statt je (Server, Issuer).
  - `mcp_oauth_state` hat zusätzlich `scopes` (angefragte Scopes für die Verbindung);
    `return_to` bleibt ungenutzt.
  - Das Recht `self` ist keine eigene Rolle: Eine Session ohne Rolle darf nur die
    `/me`-Routen; alle anderen antworten wie bisher mit `403`. Die Admin-Liste der Verbindungen
    verlangt das Leserecht für Payloads auf globaler Ebene (globaler `admin`, `auditor`).
  - `list_changed` einer nutzergebundenen Verbindung trägt die Upstream-Identität; der GET-Strom
    einer Client-Session reicht es nur weiter, wenn der Aufrufer für diesen Server dieselbe
    Identität auflöst (geteilte Verbindungen wie bisher an alle).
  - **Nicht umgesetzt** (Folgetickets): URL-Elicitation (`elicitation/create`, `mode: url`; braucht
    `2026-07-28` am Client-Endpunkt, K12), eingebautes Werkzeug `aigw__connections`, Lauf-Ereignis
    `mcp.authorization_required`, Gauge `aigw_mcp_user_connections` (Zählung im Store vorhanden:
    `count_mcp_user_tokens`).
- **Nur gegen Mocks geprüft:** Mock-Authorization-Server (Discovery, PKCE, `iss`, Refresh mit
  Rotation, Widerruf, DCR) und Mock-MCP-Server in `aigw-admin/tests/mcp_oauth_user.rs` (SQLite und
  Postgres, inkl. Refresh genau einmal über zwei Instanzen) sowie Fake-IdP/-AS/-MCP im Browser-Test
  `ui/e2e/tests/aigw155.spec.js`. Nicht gegen echte Anbieter (GitHub, Atlassian, Slack, Entra als
  Authorization Server für `oauth2-user`) und nicht mit CIMD bei einem echten Authorization Server.

## 18. Umsetzung Stufe 5 (AIGW-157)

Umgesetzt sind die Ebene `agent` für Freigaben und Bindungen, das Verfahren `entra-agent-id`
(Gateway als Agent-Host, `mode: app | obo`), die Agent-Attribution sowie zwei Folgetickets aus
Stufe 4. Betrieb: [mcp-anmeldung.md §9](../betrieb/mcp-anmeldung.md).

**Recherche (Microsoft Learn, abgerufen am 09.12.2026):**

- Agent ID ist **allgemein verfügbar**; in Preview sind u. a. Single-Instance-Blueprints, lokale
  Agenten (Public Client mit PKCE) und CIMD ([What's new][agent-new]).
- **Blueprint** hält die einzigen Zugangsdaten (FIC mit Managed Identity empfohlen, Zertifikat,
  Client-Secret nur zum Testen); **Agent-Identitäten haben keine Credentials** und sind immer
  Single-Tenant; ein Blueprint kann nur die eigenen Kinder impersonieren
  ([Agent identities][agent-ids], [Blueprint][agent-bp], [Blueprint anlegen][agent-bp-create]).
- **Autonom:** T1 = `client_credentials` mit `client_id` = Blueprint,
  `scope=api://AzureADTokenExchange/.default`, `fmi_path` = App-ID der Agent-Identität und dem
  Nachweis des Blueprints (dokumentiert nur mit MI-Token als `client_assertion`); danach
  `client_credentials` mit `client_id` = Agent, `client_assertion_type=…jwt-bearer`,
  `client_assertion` = T1, `scope=<ressource>/.default` ([autonomer Flow][agent-app]).
- **Im Auftrag:** T1 wie oben, dann `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  `client_id` = Agent, `client_assertion` = T1, `assertion` = Token des Nutzers mit `aud` =
  **Blueprint** (sonst `AADSTS50013`), `requested_token_use=on_behalf_of`, delegierte Scopes;
  delegierte Rechte als vererbbare Berechtigungen am Blueprint ([Agent-OBO][agent-obo]).
- **Claims:** `azp`/`appid` = Agent-Identität, `idtyp` `app`/`user`, `xms_act_fct`/`xms_sub_fct`/
  `xms_tnt_fct` (mehrwertig; `11` = Agent-Identität, `13` = Agent-User), `xms_par_app_azp` =
  Blueprint (nur Audit, nicht zur Autorisierung empfohlen); `idtyp` allein unterscheidet Mensch und
  Agent-User nicht ([Token-Claims][agent-claims], [Tokens prüfen][agent-validate]).
- Microsoft **empfiehlt** die eigenen SDKs (Microsoft.Identity.Web, Auth-Sidecar) statt eigener
  Protokollaufrufe; für den Agent-User-Flow heißt es „Don't implement the token exchange directly“
  ([Protokolle][agent-protocols], [Agent-User-Flow][agent-user]).
- **Nicht dokumentiert:** Host/Tenant des Token-Endpunkts (nur der Pfad), T1 mit Secret bzw.
  Zertifikat als konkrete Parameter, Lebensdauer und Wiederverwendung von T1, ob die
  `xms_*`-Claims ohne optionale Claims im Token stehen.

**Umsetzung:**

- **Typen und Prüfung:** `ScopeLevel::Agent` (Ziel `<aussteller>/<kennung>`, normalisiert wie
  `WorkloadKey`, GUIDs klein; Prüfung `WorkloadKey::parse_target`), `McpAuth::EntraAgentId`
  (`mode`, `blueprint` wie `entra`, `agents`, `scopes`, `issuer`, optional `audiences`, `header`,
  `scheme`, `assignableTo`), Prüfung in `aigw_core::mcp_auth` (Admin-API und GitOps gleich):
  `blueprint.clientId` Pflicht, `agents` 1–100 ohne Doppelte, `app` genau ein `…/.default`-Scope
  ohne `audiences`, `obo` 1–32 Scopes, nie `offline_access`/`openid`, alle Scopes in
  `mcp.auth.token_targets` (E47) und Blueprint in `mcp.auth.agent_blueprints`
  (`check_agent_blueprint`, auch zur Laufzeit).
- **`aigw-oauth`:** `EntraFetcher::agent_identity` (Grant `agentIdentity`): T1 über die
  Token-Quelle des Blueprints (Secret, Zertifikat, Workload Identity, MI als FIC) mit `fmi_path`,
  dann Client Credentials bzw. OBO als Agent mit T1 als `client_assertion`.
- **Auflösung (§6.2):** Bindungen `agent > api-key > team > organization`; Freigaben `agent`
  schränken ein (`Access::for_key_agent`). `entra-agent-id`: Aussteller, Positivliste (`azp`),
  `app` verlangt `idtyp=app`, `obo` ein delegiertes Token mit `aud` aus `audiences` (Standard
  Blueprint-ID und `api://<Blueprint-ID>`). Upstream-Identität `<profil>#agent:<id>` bzw.
  `…/<tid>/<oid>`; Tokens nur im RAM (Cache je Profil und Agent bzw. je Assertion).
- **Speicher:** Migration 0025 (`mcp_grant.subject_text`, CHECK, Index), Liste mit Filter
  `?agent=` (Freigaben) bzw. `?target=` (Bindungen).
- **Attribution:** `McpCallAuth.agent` (Agent des Aufrufers) und `acting_agent` (Agent, als der
  das Gateway handelt) im Request-Log (`request_log.mcp_auth`), Art `agent`; OTel
  `aigw.mcp.auth.identity` und `aigw.mcp.auth.agent`; Lauf-Ereignis `mcp.authorization_required`
  mit Code, Verfahren, Profil, Agent; Metriken mit `method="entra-agent-id"`.
- **Folgetickets aus Stufe 4:** Lauf-Ereignis `mcp.authorization_required` (für alle nutzer- und
  agentgebundenen Anmeldefehler eines `tools/call` mit Laufkennung) und Gauge
  `aigw_mcp_user_connections{server,status}` (Zählung aus der Datenbank alle 60 s).
- **Admin-API/UI:** „Wirksam für …“ mit `?agent=` (muss am Key hängen, sonst `422`; Annahme eines
  passenden Tokens), Antwort mit `agent` und `auth.actingAgent`; Formular für `entra-agent-id`,
  Ebene `agent` in Freigabe- und Bindungsformular, Agent-Auswahl aus den `workloadIdentities` der
  Keys.

**Abweichungen bzw. Präzisierungen:**

- **Migration 0025** statt „keine“ (§8.4): `mcp_grant` hatte im Gegensatz zu
  `mcp_credential_binding` keine Spalte `subject_text`.
- **YAML-Opt-in** als `mcp.auth.agent_blueprints[]` mit `client_id`, optional `modes` und
  `agents` (Obergrenze). Das Konzept nannte nur „YAML-Opt-in“ ohne Schlüssel.
- **Profilfelder:** zusätzlich `issuer` (wie `entra-obo`) und `audiences` (nur `obo`). Das
  Gateway prüft die Zielgruppe vor dem Tausch (`obo_audience_mismatch`) statt nur auf
  `AADSTS50013` zu warten.
- **`mode: app` verlangt `idtyp=app`** (`agent_app_token_required`): Ein Agent im Auftrag eines
  Nutzers bekäme sonst still die App-Rechte des Agenten (§6.2 Schritt 4, kein stiller Rückfall).
  Neue Codes: `agent_token_required`, `agent_not_allowed`, `agent_app_token_required`
  (`-32003`), `agent_blueprint_not_allowed` (`-32005`).
- **Ebene `agent` für jede Workload-Identität**, nicht nur für Tokens mit `xms_act_fct` ∋ 11
  (§6.1 nannte `agent: true`): Die Claims sind laut Doku nicht zur Autorisierung gedacht und
  möglicherweise optional; Ziel ist der Eintrag in `workloadIdentities`.
- **Agent-Freigaben schränken immer ein**, auch bei Keys ohne Team (§3.2 Schritt 3 nannte nur
  Keys mit Team); `mode: limit` auf `agent` → `422`.
- **Rechte:** Admin-API wie der Key, an dem die Identität hängt (nicht zugeordnet → `422`).
  GitOps prüft nur die Form; eingeschränkte GitOps-Rollen dürfen `agent` nicht schreiben. Listen
  eingeschränkter Rollen enthalten Objekte der Ebene `agent` nicht (der Bereich ergibt sich erst
  aus den `workloadIdentities` der Keys; SQL-Filter je Dialekt ist ein Folgeticket); Abruf per Name
  und Schreiben gehen.
- **Kein Fremdschlüssel:** Entfernte Identitäten bzw. Keys lassen Freigaben und Bindungen der Ebene
  `agent` wirkungslos zurück (kein Kaskadenlöschen).
- **T1 ohne eigenen Cache:** T1 wird je Abruf des Agent-Tokens neu geholt; das Agent-Token selbst
  ist gecacht (undokumentiert, ob T1 wiederverwendet werden darf).
- **Lauf-Ereignis** heißt wie im Konzept `mcp.authorization_required` (die übrigen Arten sind
  kebab-case); der Filter `kind=` der Zeitleiste erlaubt dafür zusätzlich `.` und `_`.
- **Metriken ohne Agent-Label** (§15, Kardinalität); der Agent steht in Request-Log, OTel und Lauf.
- **Nicht umgesetzt:** URL-Elicitation (Protokoll `2026-07-28`, eigenes Ticket), eingebautes
  Werkzeug `aigw__connections`, Agent-User-Flow (nur per SDK dokumentiert), SQL-Sichtbarkeit der
  Ebene `agent` für eingeschränkte Rollen, Existenzprüfung des Agent-Ziels in GitOps.
- **Nur gegen Mocks geprüft** (Entscheidung des Users, kein Tenant): Mock-Entra mit exakten
  Formularparametern für T1, Agent-Token und Agent-OBO (`aigw-mcp/tests/upstream_agent_id.rs`),
  HTTP über `/mcp` mit Test-Entra-Tokens (`aigw-proxy/tests/mcp_agent_id.rs`), Admin-API
  (`aigw-admin/tests/mcp_api.rs`), Browser (`ui/e2e/tests/aigw157.spec.js`). Ungeprüft: T1 mit
  Secret/Zertifikat, Token-Endpunkt-Host, Lebensdauer von T1, Vorhandensein der `xms_*`-Claims,
  Agent-OBO bei realen Rechten, Agent-User als Nutzer, zweiter OBO-Hop über `entra-obo` (F3b).
  Checkliste: [Betriebshandbuch §9.10](../betrieb/mcp-anmeldung.md).

## 19. Offene Fragen an den User

Priorisiert, nur echte Entscheidungen:

- **F1 – Freigabe-Semantik (K1):** Getrennt nach `allow` (vereinigt) und `limit` (Grenze) wie
  vorgeschlagen? Oder einfacher: „Org-Freigabe = Obergrenze, die zugleich erteilt“ (weniger
  flexibel, ändert Verhalten beim ersten Org-Eintrag)? *Empfehlung: getrennt.*
- **F2 – Stufenreihenfolge (K7):** OBO vor `oauth2-user`? *Empfehlung: ja*, außer GitHub/Atlassian
  je Nutzer hat Vorrang.
- **F3 – Verifikation gegen echten Entra-Tenant:** Vor Stufe 3/5 braucht es einen Test-Tenant
  für (a) OBO mit FIC/Managed Identity als Client-Credential, (b) zweiter OBO-Hop mit einem
  Agent-OBO-Token als Assertion. Beides ist nicht dokumentiert. Steht ein Tenant zur Verfügung
  (wie früher die Azure-Testinstanz)?
- **F4 – Gateway als Agent-Host (K5):** Soll SymphonAI überhaupt Blueprint-Credentials halten
  dürfen? Damit könnte es als jede Agent-Identität dieses Blueprints handeln. *Empfehlung: ja,
  aber nur per YAML-Opt-in und Agenten-Positivliste.* Sonst entfällt (a) ersatzlos und Stufe 5
  schrumpft auf Ebene `agent` + Attribution.
- **F5 – Ebene `user` (K2/K4):** Einverstanden, dass `user` weder Freigabe- noch Bindungsebene
  wird und stattdessen das Verfahren `user-token` kommt?
- **F6 – Self-Service-Login (K11):** Dürfen Nutzer ohne Admin-Rolle die Admin-UI (nur „Meine
  Verbindungen“) öffnen, oder soll es eine getrennte Self-Service-Oberfläche geben? *Empfehlung:
  dieselbe UI mit Recht `self`, per Schalter.*

## Quellen

Abgerufen am 09.12.2026.

- MCP-Spezifikation `2026-07-28`, Authorization: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- MCP `2025-11-25`, Authorization: <https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization>
- MCP Versionierung: <https://modelcontextprotocol.io/specification/versioning>
- MCP `2026-07-28`, Elicitation: <https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation>
- MCP-Erweiterung OAuth Client Credentials: <https://modelcontextprotocol.io/extensions/auth/oauth-client-credentials>
- MCP-Erweiterung Enterprise-Managed Authorization: <https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization>
- Entra On-Behalf-Of: <https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow>
- MSAL.NET On-Behalf-Of (Caching): <https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/web-apps-apis/on-behalf-of-flow>
- Claims-Challenges und Client-Capabilities: <https://learn.microsoft.com/en-us/entra/identity-platform/claims-challenge>
- Managed Identity als Federated Identity Credential: <https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-config-app-trust-managed-identity>
- Agent identities: <https://learn.microsoft.com/en-us/entra/agent-id/agent-identities>
- Agent Identity Blueprint: <https://learn.microsoft.com/en-us/entra/agent-id/agent-blueprint>
- Agent ID: autonomer App-Flow: <https://learn.microsoft.com/en-us/entra/agent-id/agent-autonomous-app-oauth-flow>
- Agent ID: On-Behalf-Of-Flow: <https://learn.microsoft.com/en-us/entra/agent-id/agent-on-behalf-of-oauth-flow>
- Agent ID: Agent-User-Flow: <https://learn.microsoft.com/en-us/entra/agent-id/agent-user-oauth-flow>
- Agent ID: Token-Claims: <https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims>
- Agent ID: Protokolle (SDK-Empfehlung): <https://learn.microsoft.com/en-us/entra/agent-id/agent-oauth-protocols>
- Agent ID: Blueprint anlegen: <https://learn.microsoft.com/en-us/entra/agent-id/create-blueprint>
- Agent-Tokens in einer Downstream-API prüfen: <https://learn.microsoft.com/en-us/entra/agent-id/how-to-validate-agent-tokens-downstream-api>
- Neuerungen Agent ID (GA-Status): <https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id>
- Conditional Access für Agenten: <https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id>
- RFC 9728 (Protected Resource Metadata), RFC 8414 (AS Metadata), RFC 7591 (DCR), RFC 8707
  (Resource Indicators), RFC 7636 (PKCE), RFC 9207 (iss in der Authorization-Antwort), RFC 7009
  (Revocation), RFC 7523 (JWT-Client-Assertion)

[mcp-versioning]: https://modelcontextprotocol.io/specification/versioning
[mcp-elicit]: https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation
[mcp-ext-cc]: https://modelcontextprotocol.io/extensions/auth/oauth-client-credentials
[mcp-ext-ema]: https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization
[obo]: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow
[msal-obo]: https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/web-apps-apis/on-behalf-of-flow
[claims]: https://learn.microsoft.com/en-us/entra/identity-platform/claims-challenge
[fic-mi]: https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-config-app-trust-managed-identity
[agent-ids]: https://learn.microsoft.com/en-us/entra/agent-id/agent-identities
[agent-app]: https://learn.microsoft.com/en-us/entra/agent-id/agent-autonomous-app-oauth-flow
[agent-obo]: https://learn.microsoft.com/en-us/entra/agent-id/agent-on-behalf-of-oauth-flow
[agent-user]: https://learn.microsoft.com/en-us/entra/agent-id/agent-user-oauth-flow
[agent-claims]: https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims
[agent-bp]: https://learn.microsoft.com/en-us/entra/agent-id/agent-blueprint
[agent-bp-create]: https://learn.microsoft.com/en-us/entra/agent-id/create-blueprint
[agent-new]: https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id
[agent-validate]: https://learn.microsoft.com/en-us/entra/agent-id/how-to-validate-agent-tokens-downstream-api
[agent-protocols]: https://learn.microsoft.com/en-us/entra/agent-id/agent-oauth-protocols
