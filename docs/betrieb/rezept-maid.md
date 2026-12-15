# Rezept: KI-Desktop (MAID) über SymphonAI

AIGW-178/184 · Konzept: [10-routing.md §11](../konzept/10-routing.md) (Modellliste, Kosten,
Tags), [19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md) (Läufe) · Entscheidung E57

Ziel: Ein KI-Desktop wie **MAID** – Chat, Agenten (Claude Agent SDK), Diktat und Vorlesen,
Projektwissen mit Embeddings, optional ein zentraler Hub mit Relay – nutzt SymphonAI als
Gateway, ohne seinen Code umzubauen. Der Desktop spricht bisher ein LiteLLM-kompatibles
Gateway an; SymphonAI bietet dafür die nötigen Endpunkte und Header im selben Format.

## 1. Was ohne Änderung funktioniert

| Funktion des Desktops | Endpunkt | Hinweis |
|---|---|---|
| Agenten, Chat, Titel (Agent SDK, `ANTHROPIC_BASE_URL`) | `POST /v1/messages` (SSE) | `anthropic-beta`, Thinking, Prompt-Caching, `context_management`, `output_config` gehen durch; Nicht-Claude-Modelle übersetzt das Gateway |
| Kontextgröße prüfen | `POST /v1/messages/count_tokens` | **Schätzung** mit dem Tokenizer der Modellgruppe (`x-aigw-token-count: estimate`), keine Kosten |
| Modellkatalog | `GET /model_group/info`, Rückfall `GET /v1/models` | Fähigkeiten im LiteLLM-Format (siehe §3) |
| Erreichbarkeit | `GET /health/liveliness` | wie `/healthz` |
| Embeddings (Projektwissen) | `POST /v1/embeddings` | Modellgruppe mit `capabilities: [embeddings]` |
| Diktat, Vorlesen | `POST /v1/audio/transcriptions`, `POST /v1/audio/speech` | Gruppen mit `audio-transcription` bzw. `audio-speech`; Abkündigungen meldet das Gateway per `Deprecation`/`Sunset` |
| Kosten je Antwort | Header `x-litellm-response-cost` (USD), `x-aigw-cost` | nur bei vollständigen Antworten; bei Streams stehen die Kosten im Request-Log |
| Projekt-Zuordnung | `metadata.tags` | Filter `tag` im Log-Explorer, Auswertung `GET /admin/api/v1/costs/tags` |

Abschaltbar sind die Kompatibilitätsteile mit `server.data.litellm_compat: false`
(`/model_group/info`, `/health/*`, `x-litellm-response-cost`) bzw. `server.data.cost_headers: false`.

## 2. Einrichtung im Desktop

- **Basis-URL** des Gateways **ohne** `/v1` eintragen (eine URL für Anthropic- und OpenAI-Pfade).
- **Key:** ein virtueller API-Key von SymphonAI (Bearer bzw. `x-api-key`). Für Budgets und Sperren
  je Person braucht es **einen Key je Nutzer** (Limits und Budgets gelten je Key, Team und
  Organisation – nicht je Endnutzer-Kennung im Body).
- **Header für Läufe und Clients** (empfohlen):
  - `x-aigw-session: <Unterhaltungs-ID>` – jede Unterhaltung wird ein eigener, beobachteter Lauf
    mit Zeitleiste (`runs.auto: session`, Standard). Ohne Header ordnet das Gateway nach
    `metadata.user_id` bzw. Key + Client zu – gröber.
  - `x-aigw-client: maid/<version>` – Client im Tool-Inventar und in den Läufen.
  - Im Agent SDK über `ANTHROPIC_CUSTOM_HEADERS` (eine Zeile je Header, `Name: Wert`).
- **Hub mit Relay:** Leitet ein zentraler Hub die Anfragen weiter, muss er die `x-aigw-*`-Header
  (und `metadata.tags`) mitgeben – Relays mit Positivliste der Header entfernen sie sonst.
- **Laufkennung (optional, stärker):** Für Agentenläufe mit eigener Steuerung (Sperren, Not-Aus,
  Regeln auf `/mcp`) holt der Desktop je Lauf eine Kennung über `POST /v1/runs` und sendet sie als
  `x-aigw-run` an LLM- und MCP-Aufrufe. Rezept dazu: [rezept-claude-code.md](rezept-claude-code.md).
- **MCP:** Server können zentral im Gateway liegen (`/mcp` als Streamable-HTTP-Server mit dem Key
  als statischem Header). Tools erscheinen dann im Tool-Inventar und lassen sich freigeben oder
  sperren; nutzerbezogene Anmeldung (OAuth je Nutzer, Entra OBO) siehe
  [mcp-anmeldung.md](mcp-anmeldung.md).

## 3. Modellkatalog: Fähigkeiten pflegen

Der Desktop zeigt Reasoning-Stufen, Bild-Eingabe und Kontextgröße nur an, wenn das Gateway sie
meldet. SymphonAI meldet nur, was es sicher weiß; den Rest pflegt man an der Modellgruppe:

```yaml
apiVersion: aigw/v1alpha1
kind: ModelGroup
metadata:
  name: claude-sonnet
spec:
  modelInfo:
    displayName: Claude Sonnet
    reasoningEfforts: [low, medium, high]
    maxInputTokens: 200000
    maxOutputTokens: 64000
---
apiVersion: aigw/v1alpha1
kind: ModelGroup
metadata:
  name: text-embedding
spec:
  capabilities: [embeddings]   # → mode: embedding
```

Ohne `modelInfo` leitet das Gateway bei Claude ab Generation 4 (Anthropic, Bedrock, Vertex AI)
Reasoning, Bilder, Tools und Prompt-Caching ab, bei Gemini ab 2.0 (Gemini API, Vertex AI) Bilder,
Tools, JSON-Schema und ab 2.5 Reasoning und Caching (E61; `supports_prompt_caching`,
`supports_response_schema` lassen sich mit `promptCaching`/`responseSchema` setzen).
Reasoning-Stufen fehlen dann (der Desktop nimmt in diesem Fall alle Stufen an). Dasselbe Formular
gibt es in der Admin-UI unter **Modelle → Gruppe → Bearbeiten → Fähigkeiten für Clients**.

## 4. Grenzen (Stand 0.13.0)

- **Realtime** (`/v1/realtime`, WebSocket – z. B. Telefon-Agent) bietet das Gateway nicht an;
  solche Verbindungen bleiben direkt beim Anbieter (AIGW-182). Ab 06.01.2027 gibt es bei OpenAI
  für `/v1/audio/speech` keine Modelle mehr – Vorlesen dann über einen anderen Anbieter.
- **Keys und Budgets je Nutzer** verwaltet ein Hub über die LiteLLM-kompatible Admin-API (§5,
  AIGW-183; abschaltbar, Standard aus).
- **Kosten bei Streams** stehen nicht in der Antwort, sondern im Request-Log
  (`GET /admin/api/v1/request-logs`) und in der Kostenanalyse.
- **Server-Werkzeuge** wie die Websuche von Anthropic funktionieren nur mit Anthropic-Upstreams.

## 5. Hub: Keys, Nutzer, Teams und Budgets (LiteLLM-kompatible Admin-API)

AIGW-183 · Entscheidung E58 · Konzept: [08-admin-api.md §LiteLLM](../konzept/08-admin-api.md),
[11-limits-und-budgets.md §6.7](../konzept/11-limits-und-budgets.md)

Ein zentraler Hub eines KI-Desktops legt persönliche Schlüssel, Nutzer und Teams mit Budgets über
die Admin-API von LiteLLM an und liest die Tagesauswertung. SymphonAI bietet dieselben Routen im
selben Format an der Wurzel der **Datenebene** an – der Hub braucht nur die Gateway-URL und einen
Admin-Schlüssel, keinen Umbau.

### 5.1 Einschalten

```yaml
admin:
  litellm_api:
    enabled: true          # Standard false
    organization: litellm  # Organisation für darüber angelegte Keys und Teams
```

bzw. `AIGW_ADMIN__LITELLM_API__ENABLED=true` (und `AIGW_ADMIN__LITELLM_API__ORGANIZATION`). Nur
per YAML/Umgebung, nicht über die Admin-UI. Die Instanz braucht die Rolle `llm`
(`server.roles`). Ist die Organisation nicht vorhanden, legt das Gateway sie beim ersten Schreiben
an.

**Admin-Schlüssel für den Hub** (an der Stelle des LiteLLM-Master-Keys):

```sh
# Admin-UI → Einstellungen → Admin-API-Keys, oder per Admin-API (Steuerebene):
curl -sS -X POST "$AIGW_ADMIN/admin/api/v1/admin-api-keys" -H "authorization: Bearer $ADMIN_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name": "hub-admin", "roles": [{"role": "admin"}]}'   # Klartext steht nur in der Antwort
```

- Rolle **`admin` (global)** = LiteLLM `proxy_admin`: Schlüssel, Nutzer und Teams verwalten,
  Auswertung lesen.
- Rolle **`viewer`/`auditor` (global)** = LiteLLM `proxy_admin_viewer`: nur lesen (`/key/info`,
  `/user/info`, `/team/info`, `/user/daily/activity`); schreibende Aufrufe → `403`. Der Hub
  erkennt das und schaltet persönliche Schlüssel ab.
- Im Modus „nur YAML“ (`gitops.read_only_admin: true`) sind die schreibenden Routen gesperrt
  (`403`).
- Der Admin-Schlüssel ist kein virtueller Key: `GET /key/info` ohne `key` antwortet `404` (wie
  beim LiteLLM-Master-Key).

### 5.2 Routen und Abbildung

| Route | in SymphonAI |
|---|---|
| `POST /key/generate` | `ApiKey` in der Organisation (bzw. der des Teams); `key_alias` → Metadaten `litellm.key_alias`, Klartext `sk-aigw-…` nur in der Antwort, `token` = SHA-256 (hex) |
| `POST /key/update`, `GET /key/info` | Key per Klartext oder `token`; Budget, Team, Nutzer, Ablauf (`duration`), Modelle, Limits, Metadaten |
| `POST /key/block`, `/key/unblock` | Zustand `suspended` bzw. `active` |
| `POST /key/delete` | Key **widerrufen** (endgültig); Hash und Auswertung bleiben zuordenbar |
| `POST /key/{key}/regenerate`, `/key/regenerate` | neues Geheimnis für **denselben** Key: alter Wert sofort ungültig, Budgetstand, Nutzer, Team und Auswertung bleiben (bei LiteLLM nur Enterprise – hier immer verfügbar) |
| `POST /user/new`, `/user/update`, `GET /user/info` | `User` mit Budget, Limits, Modellen, Metadaten; `user_role` `proxy_admin`/`proxy_admin_viewer` → globale Rolle `admin`/`viewer`, `internal_user` → keine Rolle; `auto_create_key` (Standard true) legt einen Key an |
| `POST /team/new`, `/team/update`, `GET /team/info` | `Team` in der Organisation; `team_alias` → Anzeigename |
| `POST /team/member_add` | Mitgliedschaft im Nutzer (`spec.teams`); Rolle `admin` zusätzlich als `team-admin`; schon Mitglied → `400` |
| `GET /user/daily/activity` | Tagesauswertung (UTC-Tage) aus den Rollups: `metrics`, `breakdown.models` (je Modellgruppe, mit `api_key_breakdown`), `breakdown.api_keys` (je Key-Hash mit `key_alias`, `team_id`); Filter `user_id`, `api_key`, `model`; Seiten über Tage |

Feldabbildung für Keys, Nutzer und Teams:

| LiteLLM | SymphonAI |
|---|---|
| `max_budget` + `budget_duration` | `budget` mit harter Grenze; `1d`/`7d`/`1mo` → Kalendertag, -woche, -monat in `billing.timezone`; `null` → ohne Zurücksetzen (`total`) |
| `soft_budget` | Warnschwelle (`warnAtPercent`) bzw. ohne `max_budget` ein Budget ohne harte Grenze |
| `tpm_limit`, `rpm_limit` | Limit `tokens` bzw. `requests` je Minute |
| `max_parallel_requests` | Limit `concurrency` |
| `models` | `allowedModels` (leer bzw. `all-proxy-models` = alle) |
| `metadata` | Metadaten (Text; andere Werte als JSON-Text) |
| `spend` (Key anlegen) | Startwert des Budgetstands im laufenden Zeitraum (Übernahme beim Ersetzen eines Keys) |

Gemeldeter Verbrauch (`spend`): mit Budget der Stand im laufenden Zeitraum (wie LiteLLM, das
`spend` mit `budget_duration` zurücksetzt), ohne Budget die Summe aller Kosten des Keys, Nutzers
bzw. Teams.

**Durchgesetzt** wird alles im Request-Pfad wie bei Keys aus der Admin-UI: Budget und Limits des
Nutzers gelten über **alle** seine Keys (Budgetebene und Zählerebene `user`), zusätzlich zu Key,
Team und Organisation; die Modellfreigabe des Nutzers schränkt jeden seiner Keys ein. Ein
erschöpftes Nutzerbudget lehnt mit `429 budget_exceeded` („Budget erschöpft (Nutzer, …)“) ab.

### 5.3 Abweichungen von LiteLLM

- **Hinweise:** Nicht unterstützte Felder ignoriert das Gateway und meldet sie im Header
  `x-aigw-notice: fields-dropped; source="litellm-admin"; items="…"`; angenäherte Werte als
  `params-changed` (z. B. `budget_duration=30d→Kalendermonat`, `max_budget=0→gesperrt`, Beträge in
  einer anderen Abrechnungswährung als USD: `currency=EUR`).
- **Budgetzeiträume** sind Kalenderzeiträume in `billing.timezone`, nicht ab Anlage rollierend.
  Andere Dauern als `1d`, `7d`, `1mo` (Näherungen `24h`, `1w`, `30d`) → `400` mit Hinweis.
- **Beträge** gelten in der Abrechnungswährung (`billing.currency`); LiteLLM rechnet in USD.
- **Eigene Schlüsselwerte** (`key` in `/key/generate`) → `400`; das Gateway erzeugt den Schlüssel.
- **IDs**, die keine gültigen Ressourcennamen sind (z. B. mit `:` oder Großbuchstaben), werden zu
  einem Namen mit Hash-Suffix; die Original-ID steht in den Metadaten (`litellm.id`) und kommt in
  allen Antworten unverändert zurück.
- **E-Mail-Adressen** sind eindeutig: eine Adresse eines anderen Nutzers → `409` „User with email
  … already exists“ (wie LiteLLM).
- **Tagesauswertung:** Modelle sind Modellgruppen, Seiten zählen Tage (nicht Einzelzeilen);
  `providers` und `mcp_servers` bleiben leer.
- **Nicht angeboten:** Organisationen der LiteLLM-API, Budgets je Modell (`model_max_budget`),
  Guardrails, Tags und Aliasse je Key, Einladungs-Mails.

## 6. Weitere Anbieter

E61 · Konzept: [06-streaming-und-anbieter.md](../konzept/06-streaming-und-anbieter.md)

Die Wege des KI-Desktops (Modellkatalog, Chat mit Bildern, Tools und JSON-Schema, `/v1/messages`
mit Streaming, `tool_use`, `cache_control` und Thinking, Kosten-Header, Tags, Sitzung, Hinweise,
Budgets je Nutzer) funktionieren auch mit direkt angebundenem Anthropic, der Gemini API (AI
Studio), Vertex AI (Gemini und Claude) und Bedrock. Geprüft sind sie gegen Ersatz-Server im
Format des jeweiligen Anbieters (`crates/aigw-proxy/tests/desktop_upstreams.rs`), nicht gegen
die echten Dienste.

```yaml
apiVersion: aigw/v1alpha1
kind: Deployment
metadata: {name: claude-direkt}
spec:
  modelGroup: claude-opus
  provider: anthropic
  providerModel: claude-opus-4-6
  credential: anthropic            # apiKey
---
apiVersion: aigw/v1alpha1
kind: Deployment
metadata: {name: gemini-studio}
spec:
  modelGroup: gemini-flash
  provider: vertex                 # Gemini API: nur apiKey in den Zugangsdaten
  providerModel: gemini-3.6-flash
  credential: gemini-api-key       # apiKey
---
apiVersion: aigw/v1alpha1
kind: Deployment
metadata: {name: vertex-gemini}
spec:
  modelGroup: gemini-pro
  provider: vertex
  providerModel: gemini-3.6-pro
  credential: gcp-sa               # serviceAccountJson
  settings: {api: vertex, location: europe-west4}
---
apiVersion: aigw/v1alpha1
kind: Deployment
metadata: {name: vertex-claude}
spec:
  modelGroup: claude-opus
  provider: vertex                 # Modell claude-… → :rawPredict
  providerModel: claude-opus-4-6
  credential: gcp-sa
  settings: {api: vertex, location: europe-west1}
---
apiVersion: aigw/v1alpha1
kind: Deployment
metadata: {name: bedrock-claude}
spec:
  modelGroup: claude-opus
  provider: bedrock                # Converse
  providerModel: eu.anthropic.claude-opus-4-6-v1:0
  credential: aws                  # accessKeyId + secretAccessKey bzw. apiKey
  settings:
    region: eu-central-1
    # bei einer ARN als providerModel: modelRulesModel: claude-opus-4-6
```

Was das Gateway dabei angleicht:

- **Modellkatalog:** Fähigkeiten werden je Feld nur gemeldet, wenn alle Deployments der Gruppe
  übereinstimmen. Für Deployment-Namen ohne Modellnamen (Azure, Bedrock-ARNs) `modelInfo` bzw.
  `settings.modelRulesModel` setzen.
- **Claude auf Vertex AI:** `provider: vertex` mit Modell `claude-…` spricht
  `…/publishers/anthropic/models/{model}:rawPredict` an (Thinking, `cache_control`,
  `anthropic-beta` wie bei Anthropic). JSON-Schema wird nicht abgeleitet (`responseSchema` in
  `modelInfo` setzen, wenn das Modell es dort kann).
- **Bedrock:** `reasoning_effort` aus dem Chat wird adaptives Thinking mit
  `output_config.effort` (ältere Modelle: Thinking-Budget); `cache_control` wird zu Cache-Punkten.
  Bilder nur als Base64 (keine URLs).
- **Gemini:** `cache_control` gibt es nicht (Gemini cached implizit) – Hinweis
  `x-aigw-notice: params-dropped`. Prefill (letzte Nachricht vom Assistenten) lehnt Gemini ab
  3.6 ab; das Gateway verwirft ihn mit demselben Hinweis (`settings.dropPrefill: false`
  schaltet das ab). Claude ab 4.6 lehnt Prefill weiter mit `400 prefill_not_supported` ab.
- **Fehler** kommen im Format des Endpunkts (OpenAI bzw. Anthropic), mit `Retry-After`, wenn der
  Anbieter eine Wartezeit nennt (Bedrock nennt keine).
- **Kosten** gelten nach der Preistabelle je Anbieter und Modell (`provider` im Preis), inklusive
  Cache-Lesen und -Schreiben; Budgets je Nutzer greifen über alle Anbieter.
