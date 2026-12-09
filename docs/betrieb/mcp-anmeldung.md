# MCP-Upstream-Anmeldung (Betriebshandbuch)

Stand: AIGW-154 (Stufe 2 aus [Konzept 20](../konzept/20-mcp-upstream-anmeldung.md)) ·
Zielgruppe: Betrieb, Plattform-Teams, Admins des MCP-Katalogs

SymphonAI ruft Upstream-MCP-Server mit einer **eigenen** Identität auf. Eingehende Tokens der
Clients (API-Key, Entra-Token eines Agenten) erreichen nie einen Upstream. Welche Identität
verwendet wird, legen **Anmeldeprofile** am Server und **Bindungen** je Organisation, Team oder
API-Key fest. In Stufe 2 gibt es die **geteilten** Verfahren: Alle Aufrufer eines Profils handeln
beim Upstream mit derselben Identität.

| Verfahren (`method`) | Identität beim Upstream | Typischer Einsatz |
|---|---|---|
| `static` | geteiltes Geheimnis aus einem `Secret` | PAT, API-Token eines Dienstkontos |
| `oauth2-client-credentials` | Dienstidentität des Gateways (OAuth 2.0 oder Entra ID) | interne MCP-Server hinter einem IdP, Entra-geschützte APIs |
| `entra-managed-identity` | Managed bzw. Workload Identity des Gateway-Prozesses | MCP-Server in Azure, die Entra-Tokens der Gateway-Identität annehmen |

Nutzergebundene Verfahren (`entra-obo`, `oauth2-user`, `user-token`) und die Ebene `agent` folgen
mit den Stufen 3 bis 5.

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
- `aigw_mcp_upstream_connections{server,kind="shared"}` – initialisierte Verbindungen
- `aigw_mcp_calls_total{…,status="auth_failed"}` – Tool-Aufrufe, deren Anmeldung scheiterte

Audit: `mcp-credential-binding` (anlegen, ändern, löschen) und `mcp-server` (Profiländerungen,
nur Verweise). Token-Abrufe werden nicht auditiert (nur Metrik).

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
