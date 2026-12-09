# MCP-Upstream-Anmeldung (Betriebshandbuch)

Stand: AIGW-156 (Stufen 2 und 3 aus [Konzept 20](../konzept/20-mcp-upstream-anmeldung.md)) ·
Zielgruppe: Betrieb, Plattform-Teams, Admins des MCP-Katalogs

SymphonAI ruft Upstream-MCP-Server mit einer **eigenen** Identität auf. Eingehende Tokens der
Clients (API-Key, Entra-Token eines Agenten) erreichen nie einen Upstream. Welche Identität
verwendet wird, legen **Anmeldeprofile** am Server und **Bindungen** je Organisation, Team oder
API-Key fest. Bei den **geteilten** Verfahren (Stufe 2) handeln alle Aufrufer eines Profils beim
Upstream mit derselben Identität; beim **nutzergebundenen** Verfahren `entra-obo` (Stufe 3) mit der
des jeweiligen Nutzers (§7).

| Verfahren (`method`) | Identität beim Upstream | Typischer Einsatz |
|---|---|---|
| `static` | geteiltes Geheimnis aus einem `Secret` | PAT, API-Token eines Dienstkontos |
| `oauth2-client-credentials` | Dienstidentität des Gateways (OAuth 2.0 oder Entra ID) | interne MCP-Server hinter einem IdP, Entra-geschützte APIs |
| `entra-managed-identity` | Managed bzw. Workload Identity des Gateway-Prozesses | MCP-Server in Azure, die Entra-Tokens der Gateway-Identität annehmen |
| `entra-obo` | der Nutzer der Anfrage (Entra On-Behalf-Of, §7) | M365-/Graph-nahe MCP-Server, die Daten im Namen des Nutzers lesen |

`oauth2-user`, `user-token` (Stufe 4) und die Ebene `agent` (Stufe 5) folgen.

## 1. Profile am Server

Profile schreibt nur der globale `admin` (sie gehören zum Katalog). `spec.auth` ist das Profil
`default`, `spec.authProfiles` enthält bis zu 16 weitere Profile für Bindungen. Geheimnisse sind
**immer** Verweise auf ein `Secret` mit Feld (Standard `value`); Secret und Feld müssen beim
Schreiben existieren (`422`).

```yaml
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: github}
spec:
  url: https://mcp.github.example/mcp
  auth:                                  # Profil "default"
    method: static
    secret: {name: github-mcp-token, field: apiKey}
  authProfiles:
    ci:
      method: static
      secret: {name: github-ci-pat}
      header: x-ci-token                 # Standard: authorization
      scheme: none                       # Standard: Bearer bei authorization
      assignableTo:                      # eingeschränkte Rollen dürfen nur diese Ziele binden
        - {level: team, target: platform}
    svc:
      method: oauth2-client-credentials
      authorizationServer:
        discovery: none                  # none | issuer | mcp (RFC 9728 am Server)
        tokenEndpoint: https://auth.example.org/oauth/token
      client:
        clientId: aigw-gateway
        auth: client-secret              # client-secret | private-key-jwt | none
        secret: {name: github-oauth, field: clientSecret}
      scopes: [mcp:tools]
      # resource: Standard = URL des Servers (RFC 8707)
```

**Altweg:** `spec.credential`/`spec.secret` bleiben gültig und werden als `static` gelesen
(Feld `settings.credentialField`, Standard `apiKey`, ersatzweise `value`). Der Export gibt sie
unverändert aus. `spec.auth` und der Altweg schließen sich aus (`422`). Die Admin-UI schreibt die
neue Form erst, wenn im Server-Formular „Anmeldeprofil“ gewählt wird.

**stdio-Server** nutzen weiterhin nur den Altweg (`settings.credentialEnv`); Profile gibt es für
HTTP-Transporte.

### Generisches OAuth (`oauth2-client-credentials`)

- `discovery: none`: `tokenEndpoint` angeben.
- `discovery: issuer`: `issuer` angeben; SymphonAI liest `/.well-known/oauth-authorization-server`
  bzw. `openid-configuration` (Pfad eingefügt, dann angehängt) und prüft `issuer` exakt.
- `discovery: mcp`: das Protected-Resource-Dokument des MCP-Servers (RFC 9728,
  `/.well-known/oauth-protected-resource[/pfad]`) nennt den Authorization Server; ein
  konfigurierter `issuer` muss in `authorization_servers` stehen.
- Discovery-Ergebnisse gelten `mcp.auth.discovery_cache_secs` (Standard 1 h).
- Client-Secret wird als `client_secret_basic` gesendet, außer die Metadaten bieten nur
  `client_secret_post` an. `private-key-jwt`: PEM (PKCS#8 RSA oder EC P-256, bzw. PKCS#1 RSA)
  im Secret, Signatur RS256 bzw. ES256, optional `kid`.

### Entra ID (`oauth2-client-credentials` mit `entra`)

```yaml
auth:
  method: oauth2-client-credentials
  entra:
    credential: clientSecret      # clientSecret | clientCertificate | workloadIdentity | federatedManagedIdentity
    tenantId: 72f988bf-86f1-41af-91ab-2d7cd011db47
    clientId: 5b1f6c2e-0d4a-4c43-9b6e-2f1a9e8d7c10
    secret: {name: m365-gateway, field: clientSecret}   # bei clientCertificate: PEM
    # password: {name: …}   (verschlüsselter Zertifikatsschlüssel), sendX5c: true (SNI)
    # authority: https://login.microsoftonline.us        (Sovereign Clouds)
  scopes: [api://11111111-2222-3333-4444-555555555555/.default]   # genau einer
```

Die Implementierung ist dieselbe wie für die Anbieter (Crate `aigw-oauth`). Neu für MCP ist
`federatedManagedIdentity`: Das Gateway holt ein Token seiner **benutzerzugewiesenen** Managed
Identity (`managedIdentityClientId`) für `api://AzureADTokenExchange` und nutzt es als
`client_assertion` der App-Registrierung. Auf der App-Registrierung ist dafür ein Federated
Identity Credential mit `issuer = https://login.microsoftonline.com/<tenant>/v2.0` und
`subject = <Objekt-ID der Managed Identity>` einzutragen.

### Managed/Workload Identity (`entra-managed-identity`)

```yaml
auth:
  method: entra-managed-identity
  scope: api://11111111-2222-3333-4444-555555555555/.default
  # clientId: <benutzerzugewiesene Identität>, kind: workload (AKS)
```

Endpunkte wie bei den Anbietern: IMDS, `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` (App Service,
Container Apps), Azure Arc; `kind: workload` liest `AZURE_FEDERATED_TOKEN_FILE`,
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_AUTHORITY_HOST`.

## 2. Token-Ziele der Gateway-Identität (`mcp.auth.token_targets`, E47)

Verfahren mit der Identität des Gateway-Prozesses (`entra-managed-identity`, Entra mit
`workloadIdentity` bzw. `federatedManagedIdentity`) brauchen

1. `upstream.entra.ambient_identity: true` und
2. einen Eintrag in `mcp.auth.token_targets`, der den Scope an den Host des MCP-Servers bindet.

```yaml
upstream:
  entra:
    ambient_identity: true
mcp:
  auth:
    token_targets:
      - scope_prefix: "api://11111111-2222-3333-4444-555555555555/"
        hosts: ["m365-mcp.intern.example.org"]
      - scope_prefix: "https://graph.microsoft.com/"
        hosts: ["*.graph-mcp.example.org"]       # *.domain = jede Subdomain
```

Ohne passenden Eintrag lehnen Admin-API und GitOps das Profil ab (`422`), die Datenebene liefert
`token_target_not_allowed` ohne Token-Abruf. Die Liste ist **nur** in der Startkonfiguration
(YAML/Umgebung) änderbar – nie über Admin-API oder UI. Die Sperre der Anbieter (nur
Cognitive-Services-Scopes, `AMBIENT_SCOPES`) bleibt davon unberührt.

## 3. Bindungen (`McpCredentialBinding`)

```yaml
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: github-platform}
spec:
  server: github
  subject: {level: team, target: platform}   # organization | team | api-key
  profile: ci                                 # oder: auth: {…} (nur globaler admin)
```

**Auflösung je Aufruf:** Bindung auf `api-key` vor `team` vor `organization`, sonst `spec.auth`,
sonst Altweg, sonst ohne Anmeldung. Je (Server, Ebene, Ziel) gibt es höchstens eine Bindung
(`409`). Zeigt eine Bindung auf ein fehlendes Profil, wird der Aufruf abgelehnt – nie still mit
einer anderen Identität ausgeführt. Ein Profil, auf das Bindungen zeigen, lässt sich nicht
entfernen (`409` mit Liste).

**Rechte:** `organization` schreiben `admin` der Organisation und `org-admin`; `team` auch der
`team-admin`; `api-key` wie der Key. Eingeschränkte Rollen dürfen nur Profile wählen, deren
`assignableTo` das Ziel enthält (leer = jedes Ziel im eigenen Bereich). Eine Bindung mit eigener
Anmeldung (`auth`) schreibt nur der globale `admin`. Löschen eines Teams, Keys, einer
Organisation oder des Servers entfernt die Bindungen mit.

**Prüfen:** Admin-UI → MCP-Server → **Wirksam für …** (API-Key wählen) zeigt „Bindung … →
Profil … (Verfahren)“ und welche Bindungen verdeckt sind;
`GET /admin/api/v1/mcp-servers/{name}/effective?apiKey=…` liefert dasselbe als `auth`.

## 4. Laufzeitverhalten

- **Header je Anfrage** (K14): Tokens liegen im RAM je Profil und werden ab
  `Ablauf − mcp.auth.refresh_skew_secs` (Standard 120 s, höchstens die halbe Laufzeit) neu
  geholt – ohne die Upstream-Verbindung abzubauen.
- **401 des Upstreams:** Token verwerfen, einmal neu holen, Anfrage wiederholen. Bleibt es bei
  401, meldet `tools/call` den Fehler `-32005`.
- **Verbindungen:** eine Upstream-Verbindung je (Server, Profil); Profile teilen sich ihre
  Verbindung über alle Bindungen.
- **Grenzen:** höchstens `mcp.auth.token_cache_entries` Tokens je Instanz (LRU, Standard 10 000),
  höchstens `mcp.auth.max_refresh_per_minute` Token-Abrufe je Minute und Instanz (Standard 600).
  Ein Fehlschlag wird eine Sekunde lang geteilt (kein Sturm gegen den Token-Endpunkt).
- **SSRF:** Token-, Discovery- und Entra-Authority-Endpunkte laufen über denselben Client wie die
  Upstreams (`admin.allow_*_upstreams`, DNS-Filter, keine Weiterleitungen, 64 KiB, 30 s).
  Managed Identity nimmt nur genau den Metadaten-Endpunkt aus.

### Fehlerbilder (`data.code` des JSON-RPC-Fehlers `-32005`)

| Code | Bedeutung | Abhilfe |
|---|---|---|
| `token_endpoint_unavailable` | Token-Endpunkt nicht erreichbar, Zeitlimit, 5xx | Netz/IdP prüfen; Metrik `outcome="timeout"`/`"error"` |
| `token_endpoint_blocked` | Endpunkt durch SSRF-Regeln gesperrt | `admin.allow_private_upstreams`/`allow_insecure_upstreams` bewusst setzen |
| `upstream_auth_failed` | IdP lehnt ab (`invalid_client`, `invalid_grant` …) | Client-ID/Secret/Zertifikat, Berechtigungen der App |
| `token_target_not_allowed` | Scope nicht in `mcp.auth.token_targets` | Eintrag ergänzen (Startkonfiguration) |
| `ambient_identity_disabled` | Gateway-Identität nicht freigegeben | `upstream.entra.ambient_identity: true` |
| `auth_misconfigured` | Profil fehlt, Secret/Feld fehlt, ungültiger Schlüssel | Bindung/Profil/Secret korrigieren |
| `token_rate_limited` | `max_refresh_per_minute` erreicht | Grenze prüfen, Laufzeit der Tokens |

Antworten des Authorization Servers erscheinen nur als Code im Log (`warn`, gekürzt), nie in
Fehlertexten an Clients; Tokens erscheinen nirgends (Header als sensibel markiert).

## 5. Metriken und Audit

- `aigw_mcp_auth_token_requests_total{server,method,outcome}` – `ok`, `cache_hit`,
  `invalid_grant`, `invalid_client`, `interaction_required`, `consent_required`, `timeout`,
  `blocked`, `error`
- `aigw_mcp_auth_token_duration_seconds{method}` (Summe/Anzahl der Abrufe)
- `aigw_mcp_auth_refresh_total{server,outcome="retry"}` – Erneuerungen nach `401`
- `aigw_mcp_upstream_connections{server,kind="shared"|"identity"}` – initialisierte Verbindungen
  (geteilt bzw. je Nutzer)
- `aigw_mcp_calls_total{…,status="auth_failed"}` – Tool-Aufrufe, deren Anmeldung scheiterte;
  `status="auth_required"` – nutzergebundene Anmeldung fehlt (kein Entra-Token,
  Claims-Challenge, Zustimmung)

Audit: `mcp-credential-binding` (anlegen, ändern, löschen) und `mcp-server` (Profiländerungen,
nur Verweise). Token-Abrufe und OBO-Tausche werden nicht auditiert (nur Metrik). Im Request-Log
trägt jeder `tools/call` die gewählte Anmeldung (Verfahren, Profil, Bindung, Art `shared`/`obo`,
wirksamer Nutzer) und – bei Anmeldung per Access-Token – wie bisher die Workload-Identität mit
`oid`; Tokens erscheinen nirgends. OTel: Attribut `aigw.mcp.auth.method` am Anfrage-Span.

## 6. Checkliste Einführung

1. Secrets anlegen (`/admin/api/v1/secrets` bzw. GitOps mit `valueFrom`).
2. Für Gateway-Identität: `upstream.entra.ambient_identity` und `mcp.auth.token_targets` setzen,
   Instanz neu starten.
3. Profile am Server anlegen (UI: MCP-Server → Bearbeiten → „Anmeldeprofil“ bzw. „Profil
   hinzufügen“) und `assignableTo` für delegierte Bindungen setzen.
4. Bindungen anlegen (UI-Reiter **Bindungen** oder GitOps), Ergebnis unter **Wirksam für …**
   prüfen.
5. Metriken beobachten: `outcome="ok"` steigt bei Abrufen, `cache_hit` bei jeder weiteren
   Anfrage; `aigw_mcp_auth_refresh_total` sollte selten steigen.

## 7. Je Nutzer: Entra On-Behalf-Of (`entra-obo`, Stufe 3)

Das Gateway ist **Middle-Tier**: Ein Client (z. B. Copilot-App, Agent im Auftrag eines Nutzers)
meldet sich mit einem **delegierten** Entra-Token des Nutzers an (`aud` = App-Registrierung des
Gateways, `idtyp=user`). Für ein Profil `entra-obo` tauscht SymphonAI dieses Token per
On-Behalf-Of gegen ein Token für die Scopes des Profils und ruft damit den Upstream auf. Das
Eingangstoken wird **nie** weitergereicht, gespeichert oder geloggt.

### 7.1 Voraussetzungen in der Startkonfiguration

```yaml
auth:
  jwt:
    issuers:
      - name: entra-prod
        profile: entra
        tenant_id: 72f988bf-86f1-41af-91ab-2d7cd011db47
        audiences: ["0c2f7a51-6b3e-4d1a-9f2e-7d8c6b5a4e31", "api://ai-gw"]  # Client-ID (v2) bzw. App-ID-URI (v1)
        required_scopes: ["access_as_user"]          # optional: nur Tokens mit diesem delegierten Scope
        # user_issuer: Standard https://login.microsoftonline.com/<tid>/v2.0 (wie der Admin-Login mit Profil entra)
mcp:
  auth:
    token_targets:                                    # E47 – gilt auch für OBO-Scopes
      - scope_prefix: "api://m365-mcp/"
        hosts: ["m365-mcp.intern.example.org"]
    claims_challenge: http-401                        # http-401 (Standard) | tool-error
  upstream:
    max_identity_connections: 2000                    # Verbindungen je Nutzer, je Instanz
    max_identity_connections_per_server: 500
    identity_idle_secs: 300                           # Abbau nach Leerlauf
  max_sessions_per_user: 100                          # Client-Sessions je Nutzer
```

Die Client-Anwendung braucht einen API-Key mit `workloadIdentities: [{issuer: entra-prod,
subject: <Client-ID der Client-App>}]` (AIGW-115); Freigaben, Limits und Budgets gelten für
diesen Key.

### 7.2 Profil

```yaml
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: m365}
spec:
  url: https://m365-mcp.intern.example.org/mcp
  auth:
    method: entra-obo
    issuer: entra-prod                     # Aussteller aus auth.jwt.issuers (Profil entra)
    entra:                                 # App-Registrierung des Gateways (Middle-Tier)
      credential: clientSecret             # clientSecret | clientCertificate | workloadIdentity | federatedManagedIdentity
      tenantId: 72f988bf-86f1-41af-91ab-2d7cd011db47
      clientId: 0c2f7a51-6b3e-4d1a-9f2e-7d8c6b5a4e31
      secret: {name: gateway-app, field: clientSecret}
    scopes: [api://m365-mcp/Mail.Read, api://m365-mcp/Calendars.Read]   # delegiert, alle aus token_targets
    # audiences: [api://ai-gw]             # erlaubte aud des Eingangstokens; Standard: clientId und api://<clientId>
    # fallback: none                       # Stufe 4: oauth2-user:<profil>
```

Regeln (Admin-API, GitOps und Laufzeit gleich): `scopes` 1–32, kein `offline_access`/`openid`
(OBO-Tokens werden nicht erneuert), jeder Scope braucht einen Eintrag in
`mcp.auth.token_targets` für den Host des Servers (sonst `422` bzw. `token_target_not_allowed`),
`entra.clientId` ist Pflicht, `fallback` nur `none`. Ob der genannte `issuer` in
`auth.jwt.issuers` existiert, prüft erst die Laufzeit (sonst `obo_token_required`). Gesendet wird
nur `scope`, kein `resource` (K15).

### 7.3 Ablauf je Anfrage

1. Anmeldung per Access-Token (`auth.jwt`), Zuordnung zum Key über `workloadIdentities`.
2. **Wirksamer Nutzer:** delegiertes Token → `User` mit `oidcIssuer` = `user_issuer` und
   `oidcSubject` = `oid`; ohne Treffer bleibt der Nutzer unbekannt (kein Auto-Provisioning, der
   Aufruf funktioniert trotzdem, das Request-Log zeigt dann nur `oid`). Ohne delegiertes Token gilt
   `ApiKey.spec.user`.
3. Freigaben wie bisher, dann Auflösung der Anmeldung (Bindungen, `spec.auth`).
4. `entra-obo`: Token des konfigurierten Ausstellers mit `idtyp=user` (auch Agent im Auftrag eines
   Nutzers bzw. Agent-User) und passender `aud` nötig. OBO-Tausch
   (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `requested_token_use=on_behalf_of`,
   `assertion`, `scope`, Client-Nachweis) gegen `<authority>/<tenant>/oauth2/v2.0/token`.
5. **Cache:** OBO-Tokens im RAM je (Server, Profil, Nutzer, SHA-256 der Assertion), bis
   `Ablauf − refresh_skew_secs`, LRU `mcp.auth.token_cache_entries`; nie in der Datenbank, kein
   Refresh-Token. Ein neues Eingangstoken führt zu einem neuen Tausch.
6. **Verbindung je Nutzer** (`tid`/`oid`): eigene Upstream-Session je (Server, Profil, Nutzer),
   begrenzt durch `mcp.upstream.*`, nach `identity_idle_secs` abgebaut (Upstream-Session wird mit
   `DELETE` beendet). Fehler einer Nutzerverbindung markieren den Server nicht als gestört und
   lösen keinen Backoff aus.
7. **Client-Session** an Key, Nutzer und Workload-Identität gebunden: Wer die Session-ID mit dem
   Token eines anderen Nutzers verwendet, erhält `404` (neu initialisieren).

### 7.4 Fehlerbilder

| Lage | `tools/call` | andere Methoden |
|---|---|---|
| kein Entra-Token (Anmeldung per API-Key), App-Token, anderer Aussteller, abgelaufen → `obo_token_required`; falsche `aud` → `obo_audience_mismatch` | Tool-Ergebnis `isError: true`, `_meta.aigw = {code, server}` | `-32003` (403); aggregiertes `tools/list`: Server fehlt, `_meta.aigw.unavailable = [{server, code}]` |
| Claims-Challenge (`interaction_required` mit `claims`, z. B. MFA/Conditional Access) | **HTTP 401** mit `WWW-Authenticate: Bearer realm="", authorization_uri="<authority>/<tid>/oauth2/v2.0/authorize", error="insufficient_claims", claims="<Base64>"` und JSON-RPC `-32001` (`data.reason = claims_challenge`, `data.claims`); Session bleibt. Mit `claims_challenge: tool-error`: Tool-Ergebnis mit `code: claims_challenge` und `claims` | immer HTTP 401 wie links |
| `interaction_required` ohne `claims`, `consent_required`, `invalid_grant` mit `suberror: consent_required` → `consent_required` | Tool-Ergebnis `isError` | `-32007` (401) |
| `invalid_grant` (Zusicherung abgelehnt) → `obo_invalid_grant` | Tool-Ergebnis `isError` | `-32007` (401) |
| Token-Endpunkt nicht erreichbar, `invalid_client` | `-32005` wie §4 | gleich |

Es gibt **keinen** stillen Rückfall auf eine geteilte Identität oder App-only.

### 7.5 Prüfen

**Wirksam für …** (UI oder `GET …/effective?apiKey=<key>&user=<nutzer>`): ohne Nutzer zeigt das
Profil `obo_token_required` (Anmeldung per API-Key reicht nicht), mit Nutzer die Identität
`<profil>#obo:<nutzer>` und `userBound: true`.

### 7.6 Rezept: M365/Graph per OBO

**App-Registrierungen** (Entra-Admin-Center):

1. **Gateway-App** (Middle-Tier): „Expose an API“ mit App-ID-URI (z. B. `api://ai-gw`) und einem
   delegierten Scope (z. B. `access_as_user`); Client-Secret, Zertifikat oder Federated Identity
   Credential als Nachweis. Unter „API permissions“ die **delegierten** Berechtigungen der
   Ziel-API eintragen (z. B. die Scopes des M365-MCP-Servers bzw. Microsoft Graph `Mail.Read`).
2. **Client-App** (Copilot, Agent, Web-App): API-Berechtigung auf den Scope der Gateway-App. Für
   eine gemeinsame Zustimmung kann die Gateway-App die Client-App als `knownClientApplications`
   führen (bzw. als `preAuthorizedApplications` vorab berechtigen).
3. **Admin-Consent** für die Gateway-App erteilen – OBO hat keine Nutzerinteraktion; fehlt die
   Zustimmung, meldet das Gateway `consent_required`.
4. Für Claims-Challenges (Conditional Access) muss die Client-App die Client-Capability `cp1`
   anmelden (`xms_cc`) und `401 insufficient_claims` auswerten können.

**Ziel-API:** Erwartet der MCP-Server Tokens für seine **eigene** API (`api://m365-mcp/...`),
gehören diese Scopes ins Profil und ein `token_targets`-Eintrag bindet `api://m365-mcp/` an seinen
Host. Erwartet er **Graph-Tokens** (`https://graph.microsoft.com/...`), braucht es einen Eintrag
`scope_prefix: "https://graph.microsoft.com/"` mit **genau** dem Host dieses MCP-Servers – ein
Graph-Token des Nutzers an einem fremden Host wäre ein Datenabfluss (E47).

```yaml
apiVersion: aigw/v1alpha1
kind: ApiKey
metadata: {name: copilot}
spec:
  organization: acme
  workloadIdentities:
    - {issuer: entra-prod, subject: 22223333-cccc-4444-dddd-5555eeee6666}   # Client-ID der Client-App
---
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: copilot-m365}
spec: {server: m365, subject: {level: api-key, target: copilot}}
```

### 7.7 Nicht gegen einen echten Tenant geprüft

Die Umsetzung ist mit Mock-Entra und Mock-MCP-Servern getestet (exakte Formularparameter,
Fehlerantworten nach dem Beispiel der Microsoft-Dokumentation). **Nicht** gegen einen echten
Entra-Tenant geprüft sind:

- **Managed Identity bzw. FIC als Client-Nachweis beim OBO** (`federatedManagedIdentity`,
  `workloadIdentity`): für Client Credentials dokumentiert, für OBO nur über die allgemeine
  `client_assertion`-Regel (Konzept §7.3, F3).
- **Genaues Claims-Challenge-Verhalten:** Form und Inhalt von `claims` bei realen
  Conditional-Access-Richtlinien, Verhalten realer Clients auf `401 insufficient_claims`;
  `suberror`-Werte bei fehlender Zustimmung.
- **`resource`-Parameter bei Entra:** SymphonAI sendet beim OBO nur `scope` (kein RFC-8707-
  `resource`); ob Entra `resource` zusätzlich akzeptiert, ist nicht geprüft.
- Annahme von Agent-Tokens (Agent im Auftrag eines Nutzers, Agent-User) als OBO-Assertion (K6).

### 7.8 Checkliste: manueller Abnahmetest gegen den eigenen Tenant (Betreiber)

1. App-Registrierungen wie §7.6 anlegen, Admin-Consent erteilen; `auth.jwt.issuers` und
   `mcp.auth.token_targets` setzen, Instanz neu starten.
2. Mit der Client-App ein delegiertes Token für den Scope der Gateway-App holen, `aud`, `idtyp`,
   `oid`, `tid` prüfen; `initialize` + `tools/list` an `/mcp` → der Server erscheint.
3. `tools/call` → Upstream erhält ein Token mit `aud` = Ziel-API und dem Nutzer als Subjekt
   (beim MCP-Server bzw. in den Entra-Anmeldeprotokollen „On-Behalf-Of“ prüfen).
4. Zweiter Aufruf mit demselben Token → Metrik `outcome="cache_hit"`, kein neuer Tausch.
5. Zweiter Nutzer über dieselbe Client-App → eigene Verbindung
   (`aigw_mcp_upstream_connections{kind="identity"}` = 2); Session-ID des ersten Nutzers mit dem
   Token des zweiten → `404`.
6. Anmeldung nur mit API-Key → Tool-Ergebnis `obo_token_required`.
7. Admin-Consent entziehen → `consent_required` (Code und `suberror` im Log notieren).
8. Conditional-Access-Richtlinie mit MFA für die Ziel-API aktivieren, Client mit `xms_cc=cp1` →
   HTTP 401 mit `insufficient_claims` und `claims`; nach erneuter Anmeldung mit den Claims läuft der
   Aufruf. Inhalt von `claims` dokumentieren.
9. Falls genutzt: `credential: federatedManagedIdentity` bzw. `workloadIdentity` statt Secret
   (mit `upstream.entra.ambient_identity: true`) – Schritt 3 wiederholen.
10. Ergebnisse (insbesondere zu §7.7) an das Projekt melden.
