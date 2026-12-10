# MCP-Upstream-Anmeldung (Betriebshandbuch)

Stand: AIGW-157 (Stufen 2–5 aus [Konzept 20](../konzept/20-mcp-upstream-anmeldung.md)) ·
Zielgruppe: Betrieb, Plattform-Teams, Admins des MCP-Katalogs

SymphonAI ruft Upstream-MCP-Server mit einer **eigenen** Identität auf. Eingehende Tokens der
Clients (API-Key, Entra-Token eines Agenten) erreichen nie einen Upstream. Welche Identität
verwendet wird, legen **Anmeldeprofile** am Server und **Bindungen** je Organisation, Team oder
API-Key fest. Bei den **geteilten** Verfahren (Stufe 2) handeln alle Aufrufer eines Profils beim
Upstream mit derselben Identität; bei den **nutzergebundenen** Verfahren `entra-obo` (Stufe 3, §7),
`oauth2-user` und `user-token` (Stufe 4, §8) mit der des jeweiligen Nutzers.

| Verfahren (`method`) | Identität beim Upstream | Typischer Einsatz |
|---|---|---|
| `static` | geteiltes Geheimnis aus einem `Secret` | PAT, API-Token eines Dienstkontos |
| `oauth2-client-credentials` | Dienstidentität des Gateways (OAuth 2.0 oder Entra ID) | interne MCP-Server hinter einem IdP, Entra-geschützte APIs |
| `entra-managed-identity` | Managed bzw. Workload Identity des Gateway-Prozesses | MCP-Server in Azure, die Entra-Tokens der Gateway-Identität annehmen |
| `entra-obo` | der Nutzer der Anfrage (Entra On-Behalf-Of, §7) | M365-/Graph-nahe MCP-Server, die Daten im Namen des Nutzers lesen |
| `oauth2-user` | der wirksame Nutzer (OAuth, einmal im Browser verbunden, §8) | GitHub, Atlassian, Slack u. a. je Person |
| `user-token` | der wirksame Nutzer (eigenes Token im Self-Service, §8) | Dienste ohne OAuth: persönlicher Zugriffsschlüssel |
| `entra-agent-id` | die Agent-Identität selbst bzw. der Agent im Auftrag des Nutzers (Microsoft Entra Agent ID, Gateway als Agent-Host, §9) | Agenten mit eigenen App-Rechten beim Upstream |

Freigaben und Bindungen gibt es zusätzlich auf der Ebene `agent` (Workload-/Agent-Identität eines
Keys, §9.2).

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

**In der Admin-UI sichtbar (AIGW-160):** Das Profilformular zeigt die konfigurierten Werte dieser
Instanz – erlaubte Token-Ziele (Scope-Präfix → Hosts, passend zum Host der Server-URL; ein Klick
übernimmt den Präfix bzw. `<präfix>.default`, freie Eingabe bleibt möglich, Scopes außerhalb der
Liste werden markiert), bei `entra-agent-id` die freigegebenen Blueprints und bei `oauth2-user`,
ob DCR erlaubt ist. Quelle ist `GET /admin/api/v1/mcp/auth-policy` (nur lesend, für alle mit
Leserecht auf MCP-Server). Die übrigen Startwerte der Anmeldung (`mcp.auth.claims_challenge`,
`public_base_url`, `state_ttl_secs`, `token_cache_entries`, `refresh_skew_secs`,
`max_refresh_per_minute`, `mcp.upstream.*`, `mcp.max_sessions_per_user`) lassen sich unter
Einstellungen → „Startkonfiguration“ als Startup-Override ändern (wirksam nach Neustart, siehe
[Konfiguration](konfiguration.md#startkonfiguration-in-der-admin-ui-aigw-145)); die drei
Vertrauensanker `token_targets`, `agent_blueprints` und `allow_dynamic_registration` bleiben
reines YAML.

## 3. Bindungen (`McpCredentialBinding`)

```yaml
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: github-platform}
spec:
  server: github
  subject: {level: team, target: platform}   # organization | team | api-key | agent (§9.2)
  profile: ci                                 # oder: auth: {…} (nur globaler admin)
```

**Auflösung je Aufruf:** Bindung auf `agent` (nur bei Anmeldung per Access-Token, §9.2) vor
`api-key` vor `team` vor `organization`, sonst `spec.auth`,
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

Audit: `mcp-credential-binding` (anlegen, ändern, löschen), `mcp-server` (Profiländerungen,
nur Verweise) und `mcp-connection` (Verbindungen je Nutzer, §8.7). Token-Abrufe und OBO-Tausche werden nicht auditiert (nur Metrik). Im Request-Log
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
    # fallback: oauth2-user:graph-user      # ohne Entra-Token: Verbindung des Nutzers (§8.4)
```

Regeln (Admin-API, GitOps und Laufzeit gleich): `scopes` 1–32, kein `offline_access`/`openid`
(OBO-Tokens werden nicht erneuert), jeder Scope braucht einen Eintrag in
`mcp.auth.token_targets` für den Host des Servers (sonst `422` bzw. `token_target_not_allowed`),
`entra.clientId` ist Pflicht, `fallback` ist `none` oder `oauth2-user:<profil>` (das Profil muss
am Server existieren und `oauth2-user` sein, §8.4). Ob der genannte `issuer` in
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

## 8. Je Nutzer: OAuth (`oauth2-user`) und eigenes Token (`user-token`, Stufe 4)

Bei beiden Verfahren hat **jede Person ihre eigene Verbindung** je (Nutzer, Server, Profil). Die
Tokens liegen verschlüsselt (AES-256-GCM, Master-Key) im Token-Speicher `mcp_user_token` – nie im
Snapshot, nie im Export, nie im Audit, nie in Antworten der Admin-API. Der Upstream bekommt nur
das Token dieser Person, nie den API-Key oder ein Eingangstoken.

| | `oauth2-user` | `user-token` |
|---|---|---|
| Verbinden | einmal im Browser („Meine Verbindungen“ bzw. Link aus der Fehlermeldung): Authorization Code + PKCE S256 | Token unter „Meine Verbindungen“ hinterlegen (nur schreibbar) |
| Erneuern | automatisch per Refresh-Token (genau einmal über alle Instanzen) | nicht; nach `expiresDays` abgelaufen |
| Trennen | Widerruf beim Authorization Server (RFC 7009), dann gelöscht | gelöscht |
| Wer darf | nur die Person selbst; Admins sehen den Status und dürfen widerrufen | nur die Person selbst; Admins können es nie setzen |

### 8.1 Startkonfiguration

```yaml
mcp:
  auth:
    public_base_url: https://gateway.example.org   # Steuerebene, wie Nutzer sie im Browser erreichen
    state_ttl_secs: 600                            # Verbinden-Vorgang (60–3600)
    allow_dynamic_registration: false              # nur YAML: client.registration: dcr
admin:
  auth:
    oidc:
      issuer: https://login.example.org/realms/acme
      client_id: aigw-admin
      redirect_url: https://gateway.example.org/admin/auth/callback
      self_service: true                           # bekannte Nutzer ohne Rolle: nur „Meine Verbindungen“
```

- **`public_base_url`** ergibt den Callback `<url>/admin/auth/mcp/callback`, die Verbinden-Links
  `<url>/admin/connect/<server>?profile=<p>` und (bei `registration: cimd`) die Client-ID
  `<url>/.well-known/aigw/mcp-client.json`. Ohne Angabe gilt der Ursprung von
  `admin.auth.oidc.redirect_url`. Die Steuerebene muss für Nutzer im **Browser** erreichbar sein,
  nicht aus dem Internet (der Authorization Server leitet nur den Browser um).
- **Self-Service** (`admin.auth.oidc.self_service`, Standard aus): Ein per OIDC angemeldeter,
  **bekannter** `User` ohne Rolle erhält eine Session mit dem Recht `self` – nur
  `/admin/api/v1/me/mcp-connections…` und die Seite „Meine Verbindungen“; jede andere Route
  antwortet mit `403`. Es gibt kein Auto-Provisioning über diesen Weg. Ohne Self-Service können
  sich nur Nutzer mit Rolle verbinden.
- Verbinden geht **nur** mit Browser-Session eines Nutzers (OIDC). Admin-API-Keys und das
  Bootstrap-Token haben keine eigenen Verbindungen (`403`).

### 8.2 Profile

```yaml
apiVersion: aigw/v1alpha1
kind: McpServer
metadata: {name: github}
spec:
  url: https://api.githubcopilot.com/mcp/
  auth:                                    # oauth2-user
    method: oauth2-user
    authorizationServer:
      discovery: mcp                       # mcp (RFC 9728, Standard) | issuer | none
      # issuer: https://auth.example.org   # bei issuer Pflicht; bei mcp/none: erwarteter Issuer (iss)
      # authorizationEndpoint/tokenEndpoint: nur bei discovery: none (beide Pflicht)
      # revocationEndpoint: optional (sonst aus der Discovery)
    client:
      clientId: Iv23liEXAMPLE0000000       # registration: static (Standard) | cimd | dcr
      auth: client-secret                  # client-secret | private-key-jwt | none
      secret: {name: github-oauth-app, field: clientSecret}
    scopes: [repo, read:org]               # leer: scope der Challenge bzw. scopes_supported
    # resource: Standard = URL des Servers (RFC 8707, in Authorize-, Token- und Refresh-Anfrage)
    # refresh: true                        # offline_access ergänzen, falls angeboten
  authProfiles:
    pat:
      method: user-token
      help: "Fine-grained PAT mit Lesezugriff anlegen: https://github.com/settings/personal-access-tokens"
      expiresDays: 90                      # optional (1–3650)
      # header/scheme wie bei allen Verfahren (Standard Authorization: Bearer)
```

- **Discovery** (`mcp`): Das Gateway fragt den MCP-Server ohne Token an und liest
  `WWW-Authenticate: Bearer resource_metadata="…", scope="…"` der `401`-Antwort; fehlt der Header,
  folgen die well-known-URLs von RFC 9728 (pfadbezogen, dann Wurzel). Das Feld `resource` des
  Dokuments muss zur Server-URL passen. Danach RFC 8414 bzw. OIDC Discovery am Issuer; ohne
  `code_challenge_methods_supported` mit `S256` wird abgebrochen (`pkce_unsupported`).
- **Discovery-Vorschau:** `POST /admin/api/v1/mcp-servers/{name}/auth:discover` (globaler `admin`)
  liefert Issuer, Endpunkte, PKCE/CIMD/`iss`-Unterstützung, Scopes und einen Vorschlag
  `suggestedAuthorizationServer` (`discovery: none` mit Endpunkten) zum Festschreiben – ohne zu
  speichern.
- **Registrierung:** `static` (vorab registriert, Callback beim Anbieter eintragen), `cimd` (nur,
  wenn der Authorization Server `client_id_metadata_document_supported` meldet; öffentlicher
  Client) und `dcr` (RFC 7591, nur mit `mcp.auth.allow_dynamic_registration: true`; das Ergebnis
  liegt verschlüsselt in `mcp_oauth_client` je Server, Issuer und Callback und wird
  wiederverwendet). Bei `cimd`/`dcr` keine `clientId`/`secret` angeben (`422`).
- **Profiländerung:** Ändern sich Authorization Server, Client-ID, Registrierung, Scopes oder
  `resource`, sind bestehende Verbindungen beim nächsten Aufruf `needs-consent` (neu verbinden).

### 8.3 Verbinden (Browser) und Self-Service

1. Ein Aufruf ohne Verbindung liefert den Verbinden-Link (§8.5), alternativ öffnet die Person
   **Meine Verbindungen** (`/admin/connections`).
2. `GET /admin/connect/<server>?profile=<p>`: ohne Session → OIDC-Login und zurück. Mit Session
   erzeugt das Gateway `state` (256 Bit, einmalig, `state_ttl_secs`) und den PKCE-Verifier
   (verschlüsselt in `mcp_oauth_state`), setzt das Cookie `__Host-aigw-mcp-connect` und leitet
   zum Authorization Server (`response_type=code`, `code_challenge_method=S256`, `resource`,
   `scope`).
3. `GET /admin/auth/mcp/callback?code&state&iss`: Cookie = `state`, Vorgang einmalig und nicht
   abgelaufen, **Sessionnutzer = Nutzer des Vorgangs** (sonst `user_mismatch` – Schutz vor
   Phishing und Account-Mix-up), `iss` = Issuer des Vorgangs (RFC 9207; Pflicht, wenn der Server
   `authorization_response_iss_parameter_supported` meldet), Profil unverändert; dann Code-Tausch
   mit Verifier, Callback und `resource`.
4. Ergebnis: `/admin/connections?connected=<profil>&server=<s>` bzw. `?connect_error=<code>`
   (`state`, `user_mismatch`, `iss_mismatch`, `iss_missing`, `access_denied`, `token`,
   `pkce_unsupported`, `discovery_failed`, `profile_changed` …).

Self-Service-API (Browser-Session, CSRF wie üblich): `GET /admin/api/v1/me/mcp-connections`
(eigene Verbindungen und Server mit `oauth2-user`/`user-token`, die für mindestens einen eigenen Key
freigegeben sind), `PUT …/me/mcp-connections/{server}/token?profile=` (`user-token` hinterlegen,
`{"token": "…"}`), `DELETE …/me/mcp-connections/{server}?profile=` (trennen).

Admin-API: `GET /admin/api/v1/mcp-connections?server=&user=&status=` (globaler `admin`,
`auditor`; nur Metadaten), `DELETE /admin/api/v1/mcp-connections/{id}` (globaler `admin`:
Zustand `revoked`, Widerruf beim Authorization Server). In der Admin-UI: MCP-Server → Reiter
**Verbindungen**; **Wirksam für …** mit Nutzer zeigt Identität `<profil>#user:<nutzer>` und den
Zustand der Verbindung.

### 8.4 Laufzeit

- **Auflösung:** wie §3 (Bindungen, `spec.auth`); `oauth2-user`/`user-token` brauchen einen
  wirksamen Nutzer (delegiertes Token bzw. `ApiKey.spec.user`), sonst `user_required` (`-32003`).
  Verbindung und Session je (Server, Profil, Nutzer), Grenzen und Leerlauf wie §7.1
  (`mcp.upstream.*`).
- **Rückfall von `entra-obo`:** Mit `fallback: oauth2-user:<profil>` nutzt eine Anfrage **ohne**
  Entra-Token (Anmeldung per API-Key) die gespeicherte Verbindung des wirksamen Nutzers (§6.3
  Zeilen 2/3/8). Ein vorhandenes, aber nicht tauschbares Token (App-Token, anderer Aussteller,
  falsche `aud`) bleibt beim OBO-Fehler (Zeile 6) – kein stiller Rückfall.
- **Cache:** Access-Tokens im RAM je (Nutzer, Server, Profil) bis `Ablauf − refresh_skew_secs`
  (LRU `token_cache_entries`); Trennen, Widerruf und Refresh anderer Instanzen leeren ihn (im
  Prozess sofort, Postgres per `NOTIFY aigw_mcp_token`).
- **Refresh:** fällig ab `Ablauf − refresh_skew_secs` bzw. nach `401` des Upstreams. Genau einmal
  über alle Instanzen (bedingte Lease 30 s auf `version`); andere warten auf das Ergebnis.
  Rotierende Refresh-Tokens werden übernommen. `invalid_grant` ⇒ `expired`; vorübergehende Fehler
  ⇒ Backoff je Verbindung (1 s … 5 min), höchstens `max_refresh_per_minute` je Instanz.
- **Upstream lehnt ab:** `401` trotz Erneuerung bzw. `403` mit `error="insufficient_scope"` ⇒
  Verbindung `needs-consent`, Fehler `consent_required` mit Link (neu verbinden; zusätzliche
  Scopes im Profil ergänzen).

### 8.5 Fehlerbilder

| Lage | `tools/call` | andere Methoden |
|---|---|---|
| keine Verbindung bzw. widerrufen → `authorization_required`; abgelaufen → `connection_expired`; neue Zustimmung nötig → `consent_required` | Tool-Ergebnis `isError: true`, Text „Für den MCP-Server … ist eine Anmeldung nötig: <connectUrl>“, `_meta.aigw = {code, server, connectUrl}` | `-32007` (401), `data = {reason, server, connectUrl}`; aggregiertes `tools/list`: Server fehlt, `_meta.aigw.unavailable = [{server, code, connectUrl}]` |
| kein wirksamer Nutzer → `user_required` | Tool-Ergebnis `isError` | `-32003` (403) |
| Authorization Server nicht erreichbar, Refresh pausiert → `token_endpoint_unavailable` | `-32005` | gleich |

`connectUrl` = `<public_base_url>/admin/connect/<server>?profile=<p>` – ohne Nutzerkennung und
ohne Token; wer verbunden wird, ergibt sich aus der Browser-Session.

### 8.6 Rezept: GitHub je Nutzer per OAuth

1. **GitHub-App** (empfohlen) bzw. OAuth-App anlegen (GitHub → Settings → Developer settings):
   Callback-URL `https://gateway.example.org/admin/auth/mcp/callback`; bei einer GitHub-App
   „Expire user authorization tokens“ aktiv lassen (dann gibt es Refresh-Tokens) und die
   Berechtigungen (z. B. Repository-Inhalte lesen, Issues) setzen. Client-ID notieren,
   Client-Secret erzeugen.
2. Secret anlegen: `kind: Secret`, `metadata: {name: github-oauth-app}`,
   `data: {clientSecret: {valueFrom: {env: AIGW_SECRET_GITHUB_APP}}}`.
3. Profil am Server `github` (Beispiel `github-user` in `config/examples/mcp/resources.yaml`): `oauth2-user` mit
   `clientId` und dem Secret. GitHub veröffentlicht für `github.com` keine RFC-8414-Metadaten –
   daher `discovery: none` mit `issuer: https://github.com/login/oauth`,
   `authorizationEndpoint: https://github.com/login/oauth/authorize` und
   `tokenEndpoint: https://github.com/login/oauth/access_token`; meldet der MCP-Server selbst
   RFC-9728-Metadaten, zuerst `auth:discover` ausführen und das Ergebnis übernehmen. Scopes nur bei
   OAuth-Apps (z. B. `repo`, `read:org`); GitHub-Apps nutzen ihre Berechtigungen.
4. Optional zusätzlich ein Profil `pat` (`user-token`) für Personen, die einen fein granularen
   PAT verwenden wollen, und eine Bindung (z. B. `api-key:ci-bot` → Profil mit Dienst-Token).
5. Freigabe (`McpGrant`) für Organisation/Team, `mcp.auth.public_base_url` und
   `admin.auth.oidc.self_service: true` setzen.
6. Nutzer: Admin-UI → **Meine Verbindungen** → „Mit github verbinden“; danach ruft der eigene
   API-Key (`spec.user`) bzw. eine Client-App mit delegiertem Token `github__…` mit dem eigenen
   GitHub-Token auf.

### 8.7 Metriken und Audit

- `aigw_mcp_auth_token_requests_total{server,method="oauth2-user"|"user-token",outcome}` –
  `ok`, `cache_hit`, `auth_required` (keine bzw. ungültige Verbindung), `error`;
  `aigw_mcp_auth_refresh_total{outcome="retry"}` nach `401`.
- `aigw_mcp_calls_total{status="auth_required"}`, `aigw_mcp_upstream_connections{kind="identity"}`.
- Request-Log: Spalte `request_log.mcp_auth` (Verfahren, Profil, Bindung, Art `shared`/`obo`/
  `user`, wirksamer Nutzer – den Nutzer sehen nur `admin`/`auditor`).
- Audit `mcp-connection`: `connect`, `token-set`, `disconnect`, `admin-revoke`, `expired`,
  `needs-consent` (Akteur `user:<name>` bzw. `system`), Details nur Server, Profil, Verfahren,
  Issuer, Scopes – nie Tokens. Refreshes werden nicht auditiert.
- Löschen eines Nutzers bzw. Servers löscht dessen Verbindungen und Verbinden-Vorgänge
  (Fremdschlüssel); Master-Key-Rotation (`aigw config rekey`) verschlüsselt sie mit neu.

### 8.8 Nur gegen Mocks geprüft

Getestet mit einem Mock-Authorization-Server (Discovery, Authorize mit PKCE und `iss`, Token mit
Refresh-Rotation, Widerruf, DCR) und Mock-MCP-Servern. **Nicht** gegen echte Anbieter geprüft:
GitHub (Verhalten von GitHub-Apps ohne `resource`-Unterstützung, Ablauf der Nutzer-Tokens),
Atlassian, Slack; CIMD bei einem echten Authorization Server.

## 9. Agenten: Ebene `agent` und Microsoft Entra Agent ID (`entra-agent-id`, Stufe 5)

Ein Agent meldet sich mit dem Access-Token seiner **Agent-Identität** an (Microsoft Entra Agent ID
bzw. jede andere Workload-Identität aus `auth.jwt.issuers`). Über `ApiKey.spec.workloadIdentities`
ist er einem Key zugeordnet (AIGW-115) und erbt dessen Freigaben, Limits und Bindungen. Stufe 5
ergänzt zwei Dinge:

1. **Ebene `agent`** für Freigaben und Bindungen: Ziel `<aussteller>/<kennung>` (Name aus
   `auth.jwt.issuers` und Wert aus `workloadIdentities`, GUIDs klein geschrieben), z. B.
   `entra-prod/7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47`.
2. **Verfahren `entra-agent-id`:** SymphonAI ist **Agent-Host**. Es hält das Credential des
   **Agent Identity Blueprints** und holt damit ein Token **als** Agent-Identität – autonom
   (`mode: app`) oder im Auftrag des Nutzers, für den der Agent handelt (`mode: obo`).

### 9.1 Microsoft Entra Agent ID in Kürze

Stand der Microsoft-Dokumentation am 09.12.2026 (Agent ID ist allgemein verfügbar; Quellen im
[Konzept §18](../konzept/20-mcp-upstream-anmeldung.md#18-umsetzung-stufe-5-aigw-157)):

- Ein **Agent Identity Blueprint** ist eine App-Registrierung, die Agent-Identitäten erzeugt und
  deren **einzige** Zugangsdaten hält (Federated Identity Credential mit Managed Identity
  empfohlen, Zertifikat, Client-Secret nur für Tests). Agent-Identitäten haben **keine** eigenen
  Credentials.
- **Token als Agent:** Der Blueprint holt per `client_credentials` das Token T1
  (`scope=api://AzureADTokenExchange/.default`, `fmi_path=<App-ID der Agent-Identität>`). Mit T1 als
  `client_assertion` holt die Agent-Identität ihr Token: `client_credentials` (autonom) bzw.
  `grant_type=…jwt-bearer` mit `assertion` = Token des Nutzers und
  `requested_token_use=on_behalf_of` (im Auftrag). Beim OBO muss das Token des Nutzers für den
  **Blueprint** ausgestellt sein (`aud` = App-ID des Blueprints), sonst `AADSTS50013`.
- **Claims im Token des Agenten:** `azp`/`appid` = App-ID der Agent-Identität, `idtyp` = `app`
  bzw. `user`, `xms_act_fct` enthält `11` (Agent-Identität), `xms_sub_fct` enthält `13` beim
  Agent-User, `xms_par_app_azp` = Blueprint (nur Protokoll, **nicht** zur Autorisierung).
- Microsoft empfiehlt, den Austausch über die eigenen SDKs (Microsoft.Identity.Web bzw. den
  Auth-Sidecar) zu machen. SymphonAI implementiert die dokumentierten HTTP-Schritte selbst (wie
  OBO in Stufe 3); den Agent-User-Flow (nur per SDK dokumentiert) **nicht**.

### 9.2 Ebene `agent` (Freigaben und Bindungen)

```yaml
apiVersion: aigw/v1alpha1
kind: McpGrant
metadata: {name: ticket-agent-servicedesk}
spec:
  server: servicedesk
  subject: {level: agent, target: entra-prod/7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47}
  tools: [get_*, search_*, create_ticket]
---
apiVersion: aigw/v1alpha1
kind: McpCredentialBinding
metadata: {name: servicedesk-ticket-agent}
spec:
  server: servicedesk
  subject: {level: agent, target: entra-prod/7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47}
  profile: agent-app
```

- **Freigaben:** `agent` schränkt **immer** ein (wie `api-key` bei Keys mit Team), auch bei Keys
  ohne Team; `mode: limit` ist nicht erlaubt. Erteilen muss eine äußere Ebene (bzw. die
  Key-Freigabe bei Keys ohne Team). Ausschlüsse (`!muster`) gelten wie überall.
- **Bindungen:** Reihenfolge `agent > api-key > team > organization > Server-Standard`. Eine
  `agent`-Bindung wirkt nur, wenn die Anfrage mit dem Token genau dieser Identität kommt; mit dem
  Klartext-Key gilt die Key-Bindung.
- **Rechte:** wie der Key, an dem die Identität hängt (Admin-API prüft die Zuordnung, sonst `422`).
  GitOps prüft nur die Form (`<aussteller>/<kennung>`) – siehe §9.8.
- **Lebensdauer:** Das Ziel ist kein Fremdschlüssel. Wird die Identität vom Key entfernt oder der
  Key gelöscht, bleiben Freigaben und Bindungen bestehen, wirken aber nicht mehr (keine Anmeldung
  dieser Identität möglich). Aufräumen per Filter `?level=agent`.
- **Liste:** Rollen mit eingeschränktem Bereich sehen Objekte der Ebene `agent` in der Liste nicht
  (Abruf per Name und Schreiben gehen); globale Rollen sehen alle.

### 9.3 Startkonfiguration (Opt-in, nur YAML)

```yaml
mcp:
  auth:
    agent_blueprints:                 # ohne Eintrag ist entra-agent-id gesperrt (E44)
      - client_id: "9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64"   # App-ID des Blueprints
        modes: [app, obo]             # optional, leer = beide
        agents: []                    # optional: Obergrenze der Agent-Identitäten, leer = alle
    token_targets:                    # Scopes des Profils (E47)
      - scope_prefix: "api://servicedesk-mcp/"
        hosts: ["servicedesk-mcp.intern.example.org"]
auth:
  jwt:
    issuers:
      - name: entra-prod
        profile: entra
        tenant_id: "<tid>"
        # Gateway-App (App-Tokens der Agenten) und – für mode: obo – der Blueprint.
        audiences: ["<client-id-gateway>", "api://<client-id-gateway>", "<app-id-blueprint>"]
upstream:
  entra:
    ambient_identity: true            # nur bei credential federatedManagedIdentity/workloadIdentity
```

Admin-API, GitOps und Laufzeit prüfen gleich: Blueprint nicht freigegeben, Modus nicht erlaubt
oder Agent außerhalb der YAML-Obergrenze → `422` beim Schreiben bzw.
`agent_blueprint_not_allowed` (`-32005`) zur Laufzeit, wenn die Startkonfiguration später enger
wurde. Über Admin-API und UI lässt sich die Liste nicht erweitern.

### 9.4 Profil

```yaml
spec:
  authProfiles:
    agent-app:
      method: entra-agent-id
      mode: app                         # app | obo
      issuer: entra-prod                # auth.jwt.issuers, Profil entra
      blueprint:                        # wie `entra` (credential, tenantId, clientId, …)
        credential: federatedManagedIdentity
        tenantId: "<tid>"
        clientId: "9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64"
        managedIdentityClientId: "<client-id-uami>"
      agents: ["7c1e2a90-4b6d-4f0e-9a3c-2d5e8f1b6a47"]   # Positivliste (App-IDs), 1–100
      scopes: ["api://servicedesk-mcp/.default"]        # app: genau einer, …/.default
      # audiences: [...]                # nur obo; Standard: Blueprint-ID und api://<Blueprint-ID>
```

Prüfungen (Admin-API und GitOps gleich, so streng wie `entra-obo`): `blueprint.clientId` Pflicht,
`blueprint` wie `entra` (Credential, Secret-Verweise, Authority nur `https://host`), `agents`
1–100 App-IDs ohne Doppelte, `mode: app` genau ein Scope auf `/.default` und keine `audiences`,
`mode: obo` 1–32 delegierte Scopes, nie `offline_access`/`openid`, alle Scopes in
`mcp.auth.token_targets`, Blueprint in `mcp.auth.agent_blueprints`.

### 9.5 Ablauf je Anfrage

1. Der Agent ruft `/mcp` mit seinem Token auf (`mode: app`: App-Token mit `aud` = Gateway;
   `mode: obo`: delegiertes Token des Nutzers mit `aud` = Blueprint und `azp` = Agent).
2. JWT prüfen, Key zuordnen, Freigaben (inkl. `agent`), Bindung `agent > api-key > …`.
3. `entra-agent-id`: Aussteller passt, Agent (`azp`) steht in `agents`; `app` verlangt
   `idtyp=app`, `obo` ein delegiertes Token mit passender Zielgruppe.
4. T1 holen (Blueprint, `fmi_path` = Agent), damit das Token **als** Agent holen; Cache im RAM
   je (Profil, Agent[, Token des Nutzers]), nie in der Datenbank, kein Refresh-Token.
5. Upstream-Verbindung je (Server, Profil, Agent) bzw. je (Server, Profil, Agent, `tid`, `oid`).

### 9.6 Fehlerbilder

| Code | Wo | Bedeutung | Abhilfe |
|---|---|---|---|
| `agent_token_required` | Tool-Ergebnis / `-32003` | Anmeldung per API-Key oder Token eines anderen Ausstellers | Agent meldet sich mit seinem Entra-Token an |
| `agent_not_allowed` | Tool-Ergebnis / `-32003` | Agent nicht in `agents` des Profils | Positivliste ergänzen |
| `agent_app_token_required` | Tool-Ergebnis / `-32003` | `mode: app`, aber delegiertes Token (kein stiller Wechsel auf App-Rechte) | `mode: obo` verwenden oder App-Token |
| `obo_token_required` / `obo_audience_mismatch` | Tool-Ergebnis / `-32003` | `mode: obo` ohne Nutzer-Token bzw. `aud` ≠ Blueprint | Token für den Scope des Blueprints holen |
| `obo_invalid_grant`, `consent_required`, Claims-Challenge | wie §7.4 | Entra lehnt den Agent-OBO ab | Berechtigungen (vererbbare Rechte am Blueprint), Consent |
| `upstream_auth_failed` | `-32005` | T1 bzw. Agent-Token abgelehnt (`invalid_client` …) | Blueprint-Credential, Agent ist Kind des Blueprints? |
| `agent_blueprint_not_allowed` | `-32005` | Blueprint/Modus/Agent nicht in `mcp.auth.agent_blueprints` | Startkonfiguration |
| `token_target_not_allowed` | `-32005` | Scope nicht in `mcp.auth.token_targets` | Startkonfiguration |

### 9.7 Rezept: Agent mit Entra Agent ID

1. **Entra (Betreiber, nicht über SymphonAI):** Agent Identity Blueprint anlegen; als Credential
   eine Federated Identity Credential mit der benutzerzugewiesenen Managed Identity des Gateways
   (`audiences: [api://AzureADTokenExchange]`, `subject` = Principal-ID der MI) – außerhalb von
   Azure ein Zertifikat. Agent-Identität(en) aus dem Blueprint erzeugen. Der Ziel-API (MCP-Server)
   App-Rollen für die Agent-Identität zuweisen (`mode: app`) bzw. delegierte Rechte als vererbbare
   Berechtigungen am Blueprint mit Admin-Consent (`mode: obo`). Für `mode: obo` am Blueprint einen
   Scope veröffentlichen (z. B. `api://<blueprint>/access_agent`), damit Clients Tokens für den
   Blueprint bekommen.
2. **Startkonfiguration:** `mcp.auth.agent_blueprints` (Blueprint, Modi), `mcp.auth.token_targets`
   (Scope ↔ Host des MCP-Servers), `auth.jwt.issuers` (Profil `entra`, `audiences` mit Gateway-App
   und ggf. Blueprint), bei Managed Identity `upstream.entra.ambient_identity: true`. Neu starten.
3. **Key:** Agent-Identität an den Key hängen (`workloadIdentities: [{issuer: entra-prod, subject:
   <App-ID des Agenten>}]`).
4. **Server:** Profil `entra-agent-id` anlegen (UI: MCP-Server → Bearbeiten → „Profil hinzufügen“
   → Verfahren `entra-agent-id`), optional ein geteiltes Standardprofil für Aufrufe ohne Agent.
5. **Freigaben/Bindung:** Key- bzw. Team-Freigabe für den Server; optional Freigabe auf Ebene
   `agent` zum Einschränken; Bindung Ebene `agent` → Profil.
6. **Prüfen:** **Wirksam für …** mit Key und Agent (`?agent=entra-prod/<App-ID>`) zeigt Bindung,
   Profil, „als Agent …“ und die Upstream-Identität `<profil>#agent:<App-ID>`; Tool-Liste zeigt, was
   die Agent-Freigabe einschränkt.

### 9.8 Attribution, Metriken, Lauf-Kontrolle

- **Request-Log** (`request_log.mcp_auth`): Verfahren, Profil, Bindung, Art `agent`, Agent des
  Aufrufers (`agent`, `<aussteller>/<kennung>`, auch bei geteilten Verfahren) und handelnder Agent
  (`actingAgent`, App-ID); dazu wie bisher `workload` mit Blueprint (`xms_par_app_azp`).
- **OTel:** `aigw.mcp.auth.method`, `aigw.mcp.auth.identity` und `aigw.mcp.auth.agent` (handelnder
  Agent) am Anfrage-Span; `aigw.workload.*` wie bisher.
- **Lauf-Kontrolle:** Ereignis `mcp.authorization_required` in der Zeitleiste, wenn ein
  Tool-Aufruf an der Upstream-Anmeldung scheitert (Code, Verfahren, Profil, Agent, handelnder
  Agent – nie Tokens). Gilt für alle nutzer- und agentgebundenen Verfahren.
- **Metriken** (keine Agent-Labels, Kardinalität): `aigw_mcp_auth_token_requests_total{method=
  "entra-agent-id"}`, `aigw_mcp_upstream_connections{kind="identity"}`,
  `aigw_mcp_calls_total{status="auth_required"}`. Neu für Stufe 4:
  `aigw_mcp_user_connections{server,status}` (Gauge aus der Datenbank, alle 60 s).
- **Audit:** Freigaben, Bindungen und Profile der Ebene `agent` wie alle Ressourcen (`mcp-grant`,
  `mcp-credential-binding`, `mcp-server`); Token-Abrufe nur als Metrik.

### 9.9 Nur gegen Mocks geprüft – offene Punkte

Getestet mit einem Mock-Entra (Blueprint-T1, Agent-Token, Agent-OBO mit exakten
Formularparametern), Mock-MCP-Servern und (Test-)Entra-Tokens über `/mcp`. **Nicht** gegen einen
echten Tenant geprüft (kein Zugang):

- **T1 mit Client-Secret bzw. Zertifikat:** Microsoft dokumentiert T1 nur mit Managed Identity als
  `client_assertion`; SymphonAI sendet bei `clientSecret` das übliche `client_secret` und bei
  `clientCertificate` eine signierte Assertion (wie Client Credentials).
- **Host/Tenant des Token-Endpunkts** für T1 und das Agent-Token: SymphonAI nutzt
  `<authority>/<tenantId des Blueprints>/oauth2/v2.0/token` (die Doku zeigt nur den Pfad).
- **Lebensdauer und Wiederverwendung von T1:** T1 wird je Abruf des Agent-Tokens neu geholt (kein
  eigener Cache); undokumentiert, ob T1 wiederverwendet werden darf.
- **Claims im Agent-Token:** ob `xms_act_fct`, `xms_sub_fct`, `xms_par_app_azp` ohne optionale
  Claims im Token stehen. SymphonAI **autorisiert nicht** über diese Claims, sondern über die
  Positivliste (`azp`) – fehlen sie, fehlt nur die Attribution des Blueprints.
- **Agent-OBO:** Annahme eines Nutzer-Tokens mit `aud` = Blueprint, Verhalten bei fehlenden
  vererbbaren Rechten (`consent_required` vs. `invalid_grant`), Claims-Challenges.
- **Agent-User** (`xms_sub_fct` ∋ 13) als Nutzer im `mode: obo` – der Agent-User-Flow selbst ist
  nicht im Umfang.
- Zweiter OBO-Hop über `entra-obo` mit einem Agent-Token als Assertion (K6, weiterhin offen).

### 9.10 Checkliste: Abnahme gegen den eigenen Tenant (Betreiber)

1. Blueprint mit FIC (Managed Identity) bzw. Zertifikat, zwei Agent-Identitäten A und B, Ziel-API
   mit App-Rolle für A; Startkonfiguration wie §9.3; Instanz neu starten.
2. A holt ein App-Token für die Gateway-App; `azp`, `idtyp=app`, `xms_act_fct`, `xms_par_app_azp`
   prüfen und dokumentieren.
3. `tools/call` über `/mcp` → in den Entra-Anmeldeprotokollen erscheinen T1 (Blueprint, `fmi_path`
   = A) und die Anmeldung **als** A; der MCP-Server sieht ein Token mit `azp`/`appid` = A und den
   App-Rollen von A.
4. Zweiter Aufruf → `aigw_mcp_auth_token_requests_total{method="entra-agent-id",outcome=
   "cache_hit"}` steigt, kein neuer Abruf.
5. B (nicht in `agents`) → Tool-Ergebnis `agent_not_allowed`, kein Token-Abruf.
6. Blueprint aus `mcp.auth.agent_blueprints` entfernen, neu starten → `agent_blueprint_not_allowed`.
7. `mode: obo`: Client holt für eine Person ein Token mit `aud` = Blueprint (Scope des Blueprints);
   `tools/call` → MCP-Server sieht die Person als Subjekt und A als Akteur. Ohne vererbbare
   Rechte: Fehlercode notieren.
8. Mit Laufkennung (`x-aigw-run`) einen abgelehnten Aufruf auslösen → Zeitleiste zeigt
   `mcp.authorization_required` mit Agent.
9. Ergebnisse (insbesondere zu §9.9) an das Projekt melden.
