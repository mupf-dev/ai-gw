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

Ohne `modelInfo` leitet das Gateway bei Claude ab Generation 4 Reasoning, Bilder und Tools ab;
Reasoning-Stufen fehlen dann (der Desktop nimmt in diesem Fall alle Stufen an). Dasselbe Formular
gibt es in der Admin-UI unter **Modelle → Gruppe → Bearbeiten → Fähigkeiten für Clients**.

## 4. Grenzen (Stand 0.13.0)

- **Realtime** (`/v1/realtime`, WebSocket – z. B. Telefon-Agent) bietet das Gateway nicht an;
  solche Verbindungen bleiben direkt beim Anbieter (AIGW-182). Ab 06.01.2027 gibt es bei OpenAI
  für `/v1/audio/speech` keine Modelle mehr – Vorlesen dann über einen anderen Anbieter.
- **Keys und Budgets je Nutzer** verwaltet ein Hub bisher über die LiteLLM-Admin-API
  (`/key/generate`, `/user/new` …). SymphonAI hat stattdessen `/admin/api/v1/api-keys`, `teams`,
  `costs/*`; ein Adapter im Hub oder eine kompatible Admin-API ist offen (AIGW-183).
- **Kosten bei Streams** stehen nicht in der Antwort, sondern im Request-Log
  (`GET /admin/api/v1/request-logs`) und in der Kostenanalyse.
- **Server-Werkzeuge** wie die Websuche von Anthropic funktionieren nur mit Anthropic-Upstreams.
