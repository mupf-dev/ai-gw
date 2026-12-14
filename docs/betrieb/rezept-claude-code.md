# Rezept: Claude Code über SymphonAI (LLM, Werkzeuge, Netz)

AIGW-137 · Konzept: [19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md) · Beispieldateien:
[`config/examples/claude-code/`](../../config/examples/claude-code/) · Test:
`crates/aigw/tests/claude_code.rs`

Ziel: Claude Code (oder ein anderer Coding-Agent) erreicht nach außen **nur drei Dinge** –
das **LLM-Gateway**, das **Tool-Gateway** (MCP mit Laufkennung) und den **Egress-Proxy**. Jede
Sitzung ist ein **Lauf** mit einer Laufkennung; jeder Modell-, Werkzeug- und Netzaufruf ist
diesem Lauf zugeordnet, nach Metadaten geregelt und in einer Zeitleiste nachvollziehbar.

## 1. Zielbild

```text
Entwickler-Rechner / Sandbox                                  Firewall: nur diese drei
┌──────────────────────────────────────┐
│ claude-run OPS-1234                  │
│  └─ aigw run-token ─────────────────────▶ Tool-Gateway  POST /v1/runs → Laufkennung
│  claude (Claude Code)                │
│   ├─ Modell ── ANTHROPIC_BASE_URL ──────▶ LLM-Gateway   /v1/messages (Key, ggf. x-aigw-run)
│   ├─ MCP ───── managed-mcp.json ────────▶ Tool-Gateway  /mcp (headersHelper: Key + x-aigw-run)
│   │            (tickets, crm, web_fetch)                  ├─ Einstufung, Laufzustand, Regeln
│   │                                                       ├─ Freigaben (Vier-Augen)
│   │                                                       └─ Guardrails: PII-Maskierung, Injection-Signal
│   └─ Bash/npm/git ── HTTPS_PROXY ───────▶ Egress-Proxy  :4003 (Allowlist, Abflusssperre)
└──────────────────────────────────────┘
```

| Baustein | Wo | Zweck |
|---|---|---|
| LLM-Gateway | SymphonAI, `server.roles: [llm]` | Modelle, Budgets, Guardrails; entfernt eingebaute Web-Werkzeuge aus den Anfragen |
| Tool-Gateway („Pförtner“) | SymphonAI, `server.roles: [mcp, egress]`, **eigene DB, eigener Master-Key, eigene Keys** | `/mcp` mit Laufkennung, `web_fetch`, Egress-Proxy, Freigaben, Not-Aus |
| Claude Code | `managed-mcp.json`, `managed-settings.json` (zentral verteilt) | MCP nur über das Tool-Gateway, eingebaute Web-Werkzeuge gesperrt, Sandbox |
| Firewall | Rechner/Sandbox bzw. Netz | ausgehend **nur** LLM-Gateway, Tool-Gateway, Egress-Proxy (auch kein DNS nach außen, wenn möglich) |

**Kleine Installationen** dürfen beides in einer Instanz betreiben (Rollen weglassen). Dann
kann auch jede LLM-Anfrage die Laufkennung tragen (`AIGW_SAME_INSTANCE=1` in `claude-run`,
§4) – der Not-Aus sperrt Werkzeuge **und** Modell. Bei getrennten Instanzen gilt die
Laufkennung nur am Tool-Gateway (eigener Master-Key); „gar nichts mehr“ am LLM-Gateway heißt
dort den Key sperren. Begründung der Trennung: [installation.md](installation.md) §6.

## 2. Gateway einrichten

### 2.1 Tool-Gateway

Startkonfiguration [`aigw.yaml`](../../config/examples/claude-code/aigw.yaml) (Auszug):

```yaml
server:
  roles: [mcp, egress]
mcp:
  enabled: true
  builtin:
    web_fetch:
      enabled: true
      allow_domains: ["docs.rs", "*.python.org", "developer.mozilla.org", "*.example.org"]
      allow_when_sensitive: ["docs.intern.example"]
  # guard: sensitive_pii (Standard im Profil strict: an), injection (Standard: signal)
runs:
  profile: strict                # Laufkennung Pflicht, sensitive + egress gesperrt
  rules:
    tainted_write: false         # ersetzt durch die Tool-Richtlinie tainted-write-approval
egress:
  enabled: true
  listen: "0.0.0.0:4003"
  allow: [github.com, "*.github.com", registry.npmjs.org, pypi.org, index.crates.io, …]
  internal: ["*.intern.example"] # einzige Ziele, solange ein Lauf sensitive ist
observe:
  otlp:
    endpoint: "http://otel-collector.intern.example:4318"
    traces: {enabled: true, per_run: true}   # Trace-ID = run_id
```

Ressourcen [`resources.yaml`](../../config/examples/claude-code/resources.yaml) per
`aigw config apply` bzw. `POST /admin/api/v1/config:apply`. Prüfen:
`aigw config check --config aigw.yaml` und `aigw config validate resources.yaml`.

### 2.2 Einstufung der Werkzeuge

| Server | Standard | Regeln | Bedeutung |
|---|---|---|---|
| `tickets` | `internal` / `write` | `get_comments` → `untrusted`/`read`; `get_*`, `list_*`, `search_*` → `read` | Ticketsystem: interne Daten, Kommentare Dritter sind fremde Inhalte |
| `crm` | `sensitive` / `read` | `create_*`, `update_*` → `write` | Kundendaten: nach dem Lesen kein Abfluss mehr |
| `aigw` (eingebaut) | fest `untrusted` / `egress` | `approval_status` fest `internal` / `read` | `web_fetch`, Status von Freigaben |

Ohne Einstufung gilt `untrusted` + `write` – konservativ.

### 2.3 Tool-Richtlinien

```yaml
# Jede schreibende Aktion eines tainted Laufs braucht eine Freigabe …
kind: ToolPolicy
metadata: {name: tainted-write-approval}
spec:
  scope: {level: global}
  action: require-approval
  when: {runTainted: true, effect: [write]}
---
# … außer ausdrücklich harmlosen (allow geht require-approval vor):
kind: ToolPolicy
metadata: {name: tickets-comment-allow}
spec:
  scope: {level: team, target: agents}
  servers: [tickets]
  tools: [add_comment]
  action: allow
  appliesTo: [mcp]
---
# Löschen nie (locked: auch per allow nicht aufhebbar):
kind: ToolPolicy
metadata: {name: no-delete}
spec: {scope: {level: global}, tools: ["delete_*"], action: block-reject, locked: true, appliesTo: [mcp]}
```

Warum `runs.rules.tainted_write: false`? Die eingebaute Regel „`tainted` + `write` → Freigabe“
lässt sich durch kein `allow` aufheben (§5 des Konzepts). Wer harmlose Schreibaktionen erlauben
will, ersetzt sie durch die gleichwertige Richtlinie `tainted-write-approval` und ergänzt
gezielte `allow`-Richtlinien. Ohne Ausnahmen: `tainted_write` auf Standard lassen.

Auf dem **LLM-Gateway** ([`resources-llm.yaml`](../../config/examples/claude-code/resources-llm.yaml))
entfernt `block-strip` die eingebauten Web-Werkzeuge von Claude Code (`WebFetch`, `WebSearch`)
und serverseitige Web-Tools des Anbieters (`web_search`, `web_fetch`) aus jeder Anfrage –
zusätzlich zur Sperre in `managed-settings.json`, damit auch ein lokal umkonfigurierter Client
nicht am Pförtner vorbei ins Netz kommt.

### 2.4 Guardrails auf Werkzeugen (AIGW-134)

- **PII-Maskierung:** Ergebnisse von `sensitive`-Werkzeugen (`crm`) laufen im Profil `strict`
  durch das Plugin `pii` (`mcp.guard.sensitive_pii`) – der Agent sieht `[EMAIL]` statt der
  Adresse. Der Laufzustand `sensitive` wird trotzdem gesetzt.
- **Injection-Signal:** Enthält ein Ergebnis Muster wie „Ignore all previous instructions“
  (`mcp.guard.injection`), wird der Lauf `tainted` (Quelle `injection-signal`), die Zeitleiste
  bekommt ein Ereignis `injection-signal`, dazu Metrik und Webhook `run.injection_signal`. Das ist
  nur ein **zusätzliches** Signal – es kann Regeln verschärfen, nie lockern.
- Weitere Prüfungen per `PluginBinding.spec.mcp` (z. B. `content-safety` auf Ergebnisse).

Alle Richtlinien und Bindungen dieses Rezepts sind YAML (`aigw config apply`) **und** in der
Admin-UI bearbeitbar (AIGW-143: „Tools → Richtlinien“ mit Bedingungen, „Guardrails“ mit „Wirkt
auf: Tool-Aufrufe über /mcp“); Export → Import erhält `when`, `appliesTo` und `spec.mcp`
unverändert.

## 3. Claude Code konfigurieren

Verteilung zentral (MDM, Konfigurationsmanagement); Nutzer können verwaltete Dateien nicht
überschreiben.

| Datei | macOS | Linux/WSL | Windows |
|---|---|---|---|
| `managed-mcp.json` | `/Library/Application Support/ClaudeCode/` | `/etc/claude-code/` | `C:\Program Files\ClaudeCode\` |
| `managed-settings.json` | `/Library/Application Support/ClaudeCode/` | `/etc/claude-code/` | `C:\Program Files\ClaudeCode\` |

### 3.1 `managed-mcp.json`: nur das Tool-Gateway

```json
{
  "mcpServers": {
    "aigw": {
      "type": "http",
      "url": "https://tools-gw.intern.example/mcp",
      "headersHelper": "/usr/local/bin/aigw-mcp-headers"
    }
  }
}
```

- `managed-mcp.json` ist **exklusiv**: Server aus `.mcp.json`, `~/.claude.json`, Plugins oder
  `--mcp-config` werden nicht geladen, `claude mcp add` schlägt fehl.
- Der aggregierte Endpunkt `/mcp` liefert alle freigegebenen Werkzeuge; in Claude Code heißen
  sie `mcp__aigw__tickets__create_issue`, `mcp__aigw__aigw__web_fetch` usw. Alternativ je Server
  ein Eintrag auf `/mcp/<server>` (gleicher Helfer, der Cache hält **einen** Lauf).
- **`headersHelper`** ist ein Shell-Befehl, der ein JSON-Objekt mit Headern auf stdout schreibt.
  Claude Code ruft ihn bei jedem Verbindungsaufbau (Sitzungsstart, Wiederverbindung) und erneut
  nach `401`/`403` eines Tool-Aufrufs (dann ein Wiederholversuch) auf; Zeitlimit **10 s**;
  Umgebung mit `CLAUDE_CODE_MCP_SERVER_NAME`/`CLAUDE_CODE_MCP_SERVER_URL`. Bei Helfern aus
  Projekt- oder Plugin-Konfigurationen entfernt Claude Code Variablen mit `TOKEN`, `SECRET`,
  `PASSWORD`, `KEY`, `AUTH` im Namen – deshalb liest der Helfer den Key aus einer Datei.

Helfer [`aigw-mcp-headers`](../../config/examples/claude-code/aigw-mcp-headers):

```sh
#!/bin/sh
: "${AIGW_API_KEY_FILE:=$HOME/.config/aigw/tools-key}"
: "${AIGW_RUN_CACHE:=$HOME/.cache/aigw/run.json}"
: "${AIGW_RUN_SUBJECT:=$(id -un)}"
export AIGW_API_KEY_FILE AIGW_RUN_CACHE AIGW_RUN_SUBJECT
exec aigw run-token --agent claude-code --untrusted --include-authorization "$@"
# → {"x-aigw-run":"aigwr1.…","authorization":"Bearer sk-aigw-…"}
```

`aigw run-token` im Überblick:

| Option | Wirkung |
|---|---|
| `--include-authorization` | gibt zusätzlich `authorization: Bearer <Key>` aus – kein Key in `managed-mcp.json` |
| `--api-key-file` / `AIGW_API_KEY_FILE` | Key aus Datei (erste Zeile, Rechte `0600`) statt `AIGW_API_KEY` |
| `--cache` / `AIGW_RUN_CACHE` | noch ≥ 5 min gültige Kennung wiederverwenden – nur bei **gleichen Angaben** (URL, Agent, Subjekt, Auslöser, Gültigkeit); Sperrdatei `<cache>.lock` verhindert mehrere Läufe bei gleichzeitigen Verbindungen; Verzeichnis wird mit `0700` angelegt |
| `--untrusted` | Lauf startet `tainted` (für Coding-Agenten empfohlen, §7) |
| `--timeout` | Standard **8 s** (unter dem Zeitlimit des Helfers) |
| `--format token\|json` | nur das Token bzw. die ganze Antwort (`runId`, `expiresAt`, `tainted`) |

Ohne Helfer: Laufkennung per API (`POST /v1/runs` mit dem Key) oder – für einen einzelnen,
manuell gestarteten Lauf – in der Admin-UI unter „Läufe → Laufkennung ausstellen“
(`POST /admin/api/v1/runs`, AIGW-143; Kennung nur einmal sichtbar). Für Claude Code bleibt
`aigw run-token` der vorgesehene Weg.

Eine **gesperrte** Kennung bleibt im Cache: Nach einem Not-Aus holt der Helfer keinen frischen
Lauf, auch nicht beim erneuten Aufruf nach `403`. Neuer Lauf = neue Sitzung (`claude-run`) oder
Cache-Datei löschen; „gar nichts mehr“ = Key sperren.

### 3.2 `managed-settings.json`

```json
{
  "permissions": {
    "deny": ["WebFetch", "WebSearch", "Bash(curl *)", "Bash(wget *)", "Bash(nc *)",
             "Bash(ssh *)", "Bash(scp *)"],
    "disableBypassPermissionsMode": "disable"
  },
  "allowManagedPermissionRulesOnly": true,
  "apiKeyHelper": "/usr/local/bin/aigw-llm-key",
  "sandbox": {
    "enabled": true,
    "network": {
      "allowedDomains": ["github.com", "*.github.com", "registry.npmjs.org", "pypi.org", "…"],
      "allowManagedDomainsOnly": true
    }
  },
  "env": {
    "ANTHROPIC_BASE_URL": "https://llm-gw.intern.example",
    "AIGW_URL": "https://tools-gw.intern.example",
    "NO_PROXY": "llm-gw.intern.example,tools-gw.intern.example,localhost,127.0.0.1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
    "OTEL_LOGS_EXPORTER": "otlp",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://otel-collector.intern.example:4318",
    "OTEL_LOG_TOOL_DETAILS": "1"
  }
}
```

Vollständig: [`managed-settings.json`](../../config/examples/claude-code/managed-settings.json).

- **Regelsyntax:** `Bash(curl *)` (Leerzeichen + Platzhalter; die ältere Form `Bash(curl:*)`
  ist nicht mehr die dokumentierte). `WebSearch` nur ohne Angabe, `WebFetch` ohne Angabe sperrt
  alle Domains. Bash-Regeln erfassen Umwege (`sh -c`, absoluter Pfad, Skripte) **nicht** – die
  wirksame Grenze sind Sandbox und Firewall, die Regeln sind Bequemlichkeit.
- `disableBypassPermissionsMode: "disable"` verbietet `--dangerously-skip-permissions`;
  `allowManagedPermissionRulesOnly` macht die verwalteten Regeln zur einzigen Quelle.
- **Sandbox:** gilt nur für Bash und deren Unterprozesse – **nicht** für `WebFetch`/`WebSearch`
  (dafür die `deny`-Regeln und die LLM-Richtlinie). Mit gesetztem `HTTPS_PROXY` prüft der
  Sandbox-Proxy erst `allowedDomains` und tunnelt erlaubte Verbindungen dann über den
  Egress-Proxy (Basic-Auth in der Proxy-URL geht) – zwei Allowlists hintereinander.
  `allowManagedDomainsOnly` lehnt nicht gelistete Domains ohne Rückfrage ab. Ein eigener
  Proxy über `sandbox.network.httpProxyPort` ist möglich, schaltet aber die Prüfungen der
  Sandbox ab (er muss alles selbst filtern) – nicht nötig.
- **LLM-Gateway:** `ANTHROPIC_BASE_URL` auf das LLM-Gateway; Key über `apiKeyHelper` (gibt nur
  den Key aus, wird 5 min gecacht, `CLAUDE_CODE_API_KEY_HELPER_TTL_MS`) oder
  `ANTHROPIC_AUTH_TOKEN` (`Authorization: Bearer`). SymphonAI spricht das Anthropic-Messages-Format
  (`/v1/messages` und seit 0.13.0 `/v1/messages/count_tokens` – eine **Schätzung** mit dem
  Tokenizer der Modellgruppe, Header `x-aigw-token-count: estimate`, ohne Kosten) und reicht
  `anthropic-beta` durch (Gruppen-Einstellung
  `clientBetas`). Neuere Versionen von Claude Code können mit `allowedProviders:
  ["customEndpoint"]` auf das Gateway festgelegt werden.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` schaltet Updates, Telemetrie an Anthropic,
  Feedback und Feature-Flags ab (sonst blockiert sie die Firewall ohnehin).

### 3.3 Netz: Proxy-Variablen und Firewall

Claude Code liest `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` (auch kleingeschrieben; kein SOCKS),
eigene CAs über `NODE_EXTRA_CA_CERTS` (nur bei TLS-Inspektion oder interner CA der Gateways),
mTLS über `CLAUDE_CODE_CLIENT_CERT`/`CLAUDE_CODE_CLIENT_KEY`. LLM- und Tool-Gateway gehören in
`NO_PROXY` (direkt), alles andere geht über den Egress-Proxy.

Firewall der Sandbox bzw. des Rechners: ausgehend nur LLM-Gateway (`:443`/`:4000`),
Tool-Gateway (`/mcp`) und Egress-Proxy (`:4003`). Ohne diese Netzsperre sind alle Regeln
dieses Rezepts umgehbar (§7).

## 4. Ablauf für den Entwickler

Einmalig: zwei Keys vom Plattform-Team (Team `agents`) in `~/.config/aigw/tools-key` und
`~/.config/aigw/llm-key` (Rechte `0600`; bei gemeinsamer Instanz derselbe Key in beiden
Dateien, sonst lehnt das Gateway die Laufkennung mit `run_key_mismatch` ab), dazu in der
Shell-Umgebung (z. B. `/etc/profile.d/aigw.sh`) `AIGW_URL` und `AIGW_EGRESS_HOST`.

```sh
claude-run OPS-1234          # statt `claude`
# SymphonAI: Lauf 0193…  (OPS-1234)
```

[`claude-run`](../../config/examples/claude-code/claude-run) stellt einen Lauf mit Auslöser
`ticket`/`OPS-1234` aus (Cache je Sitzung), setzt `HTTPS_PROXY` mit der Laufkennung als
Passwort, `OTEL_RESOURCE_ATTRIBUTES` mit `aigw.run_id` und – nur bei gemeinsamer Instanz –
`ANTHROPIC_CUSTOM_HEADERS: x-aigw-run: …`. Danach nutzen Helfer, Proxy und Telemetrie
denselben Lauf. Wer `claude` direkt startet, bekommt einen Lauf über den gemeinsamen Cache des
Helfers, aber keinen Egress (kein Proxy – die Firewall sperrt).

**Freigabe aus Sicht des Entwicklers:**

1. Claude Code ruft `mcp__aigw__tickets__create_issue` auf. Der Lauf ist `tainted` → das
   Tool-Gateway antwortet mit einem Werkzeugfehler „Freigabe ausstehend – …“
   (`_meta.aigw.code = approval_required`, `approvalId`). Der Upstream wird nicht aufgerufen.
2. Das Gateway meldet den Antrag per Webhook `approval.requested` (z. B. Chat-Kanal oder
   Ticket, ohne Argumente) mit Link `/admin/approvals?id=…`.
3. Ein **zweiter Mensch** (nicht der Entwickler = Subjekt, nicht der Key-Inhaber) prüft
   Argumente und SHA-256 in der Admin-UI „Freigaben“ und gibt frei oder lehnt ab.
4. Claude Code wartet mit `mcp__aigw__aigw__approval_status`
   (`{"approvalId": "…", "waitSecs": 60}`, AIGW-140) auf die Entscheidung – die Antwort
   `approval_required` nennt das Werkzeug. Bei `approved` wiederholt es den **identischen**
   Aufruf; er läuft genau einmal (mit den gespeicherten Argumenten). Geänderte Argumente
   ergeben einen neuen Antrag, ein weiterer identischer Aufruf ebenfalls. Bei `rejected` sieht
   es den Kommentar und wiederholt nicht. Ohne das Werkzeug genügt weiterhin „Freigabe
   erteilt, bitte erneut ausführen“.

Das Status-Werkzeug liest nur (fest `internal`/`read`), sieht nur Anträge des eigenen Laufs und
löst selbst nie eine Freigabe aus. Freigegeben wird es in
[`resources.yaml`](../../config/examples/claude-code/resources.yaml) (`McpGrant` `agents-web`:
`approval_status`); [`managed-settings.json`](../../config/examples/claude-code/managed-settings.json)
erlaubt es ohne Rückfrage (`permissions.allow: ["mcp__aigw__aigw__approval_status"]`), damit
das Warten den Entwickler nicht unterbricht. Grenzen: `mcp.builtin.approval_status` in
`aigw.yaml` (Standard 60 s, 256 Wartende je Instanz, 8 je Key).

Harmlose Schreibaktionen (`add_comment`) laufen ohne Freigabe, Löschen nie.

## 5. Nachvollziehbarkeit

- **Lauf-Seite** (Admin-UI „Läufe“, `/admin/runs/{id}`): Zeitleiste mit Ausstellung (Auslöser
  `OPS-1234`), Taint-Quellen (`trigger`, `web_fetch`, `injection-signal`, `egress`), jedem LLM-
  und Werkzeugaufruf, Freigaben (beantragt/entschieden/ausgeführt), Ablehnungen,
  Egress-Verbindungen und Sperre. Suche „alle Läufe zu OPS-1234“: `triggerRef=OPS-1234`.
  Export NDJSON für das SIEM: `GET /admin/api/v1/runs/{id}/trace/export?format=ndjson`.
- **OTel-Korrelation:** SymphonAI exportiert einen Trace je Lauf (**Trace-ID = `run_id`** ohne
  Bindestriche). Claude Code exportiert eigene Logs/Metriken (`claude_code.api_request`,
  `claude_code.tool_result` mit `session.id`, `prompt.id`, `tool_use_id`; mit
  `OTEL_LOG_TOOL_DETAILS=1` auch MCP-Server- und Werkzeugnamen). `claude-run` setzt das
  Ressourcenattribut `aigw.run_id` – im Collector/Backend verbindet `aigw.run_id` (Claude Code)
  = Trace-ID (SymphonAI) beide Seiten. Mit den Traces von Claude Code (Beta,
  `CLAUDE_CODE_ENHANCED_TELEMETRY_BETA=1`, `OTEL_TRACES_EXPORTER=otlp`) schickt Claude Code
  `traceparent` an HTTP-MCP-Server; an ein eigenes `ANTHROPIC_BASE_URL` nur mit
  `CLAUDE_CODE_PROPAGATE_TRACEPARENT=1`. SymphonAI übernimmt ihn bei Anfragen mit Laufkennung nicht
  als Eltern-Kontext, sondern als Attribut `aigw.client.traceparent` – so lässt sich jeder
  Span des Gateways dem Span von Claude Code zuordnen, ohne den Lauf-Trace zu zerreißen.

## 6. Not-Aus

```sh
curl -X POST https://tools-gw.intern.example:4001/admin/api/v1/runs:revoke-all \
  -H "authorization: Bearer $ADMIN" -d '{"apiKey": "claude-dev-alice", "reason": "Vorfall"}'
```

Werkzeugaufrufe sind sofort gesperrt (`403`, `run_revoked`), LLM-Anfragen mit Laufkennung nach
dem Abgleich (≤ 1–2 s); der Egress-Proxy behandelt einen gesperrten Lauf wie `sensitive`
(nur noch Ziele aus `egress.internal`). Der Helfer liefert
danach keinen frischen Lauf (Cache). Für „gar nichts mehr“ zusätzlich die Keys sperren.

## 7. Grenzen

- **Eingebaute Werkzeuge laufen nicht über MCP.** `Read`, `Edit`, `Bash`, `WebFetch`,
  `WebSearch` usw. sieht das Tool-Gateway nicht. Deshalb: Netzsperre (Firewall), Sandbox für
  Bash, `deny`-Regeln und die LLM-Richtlinie gegen die Web-Werkzeuge. Ohne Netzsperre kann ein
  Agent per Bash direkt nach außen – dann ist das Tool-Gateway nur noch Protokoll.
- **Coding-Agenten sind praktisch immer `tainted`:** Repository-Inhalte, Abhängigkeiten,
  Issue-Texte und Webseiten sind fremde Inhalte, die das Gateway nicht sieht. Der Helfer stellt
  Läufe deshalb mit `--untrusted` aus; jede schreibende Werkzeugaktion braucht eine Freigabe,
  außer ausdrücklich harmlose.
- **Ein Lauf je Sitzung**, nicht je Aufgabe: Wechselt der Entwickler die Aufgabe in derselben
  Sitzung, bleibt der Lauf (und sein Zustand). Neue Aufgabe = neue Sitzung mit `claude-run`.
- Der Laufzustand ist **nur setzbar**: Nach `sensitive` bleibt `web_fetch` auf
  `allow_when_sensitive` und der Egress-Proxy auf `egress.internal` beschränkt – bis zum Ende
  des Laufs.
- Guardrails auf Inhalten (PII-Maskierung, Injection-Signal) sind Heuristiken: Umformulierte
  Angriffe entgehen ihnen. Die Schutzwirkung kommt aus den Regeln auf Metadaten.
- Laufkennung als Pflicht auch für LLM-Anfragen gibt es noch nicht (offen, Konzept §12).

## 8. Geprüft

`crates/aigw/tests/claude_code.rs` startet das echte Binary und spielt das Szenario über HTTP
durch: Laufkennung über `aigw run-token` wie der `headersHelper` (Cache, ein Lauf), `web_fetch`
gegen einen lokalen Testserver (in einem vertrauenswürdigen Lauf → `tainted`), Injection-Signal
aus einem internen Werkzeug, harmlose Schreibaktion erlaubt, Schreibaufruf „Freigabe
ausstehend“, Freigabe durch einen zweiten Menschen über die Admin-API, genau eine Ausführung,
PII-maskiertes Ergebnis eines `sensitive`-Werkzeugs, danach `web_fetch` und Egress-`CONNECT`
abgelehnt, Not-Aus (Werkzeug und LLM verweigert, Helfer liefert keinen neuen Lauf) und die
Zeitleiste mit allen Ereignissen in Reihenfolge unter derselben `run_id`. Die Beispieldateien
prüfen `config_examples_are_valid` (YAML gegen die echten Validatoren) und
`claude_code_example_files_are_consistent` (JSON).

## Quellen (Claude Code, Stand Dezember 2026)

- MCP, `headersHelper`: <https://code.claude.com/docs/en/mcp>
- `managed-mcp.json`: <https://code.claude.com/docs/en/managed-mcp>
- `managed-settings.json`, Einstellungen: <https://code.claude.com/docs/en/managed-settings>,
  <https://code.claude.com/docs/en/settings-reference>
- Berechtigungsregeln: <https://code.claude.com/docs/en/permissions>
- Sandbox: <https://code.claude.com/docs/en/sandboxing>
- Netz (Proxy, CA, mTLS): <https://code.claude.com/docs/en/network-config>
- LLM-Gateway: <https://code.claude.com/docs/en/llm-gateway-connect>,
  <https://code.claude.com/docs/en/llm-gateway-protocol>
- Umgebungsvariablen: <https://code.claude.com/docs/en/env-vars>
- Telemetrie: <https://code.claude.com/docs/en/monitoring-usage>
- Werkzeuge: <https://code.claude.com/docs/en/tools-reference>
