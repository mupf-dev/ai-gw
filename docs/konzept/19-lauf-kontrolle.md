# 19 – Lauf-Kontrolle (Phase 16, AIGW-128)

SymphonAI wird zum kontrollierten einzigen Weg von KI-Agenten zu Zielsystemen: Jeder Agentenlauf
bekommt eine **Laufkennung**, jedes Werkzeug eine **Einstufung**, jeder Lauf einen
**Zustand** (`tainted`, `sensitive` – nur setzbar). Regeln auf diesen Metadaten entscheiden
über jeden Tool-Aufruf über `/mcp`; Ablehnungen sind Sicherheitsereignisse. Ein Lauf lässt sich
einzeln oder per Not-Aus je Key/Team sperren – dann bekommt er weder Werkzeuge noch Modelle.

Herkunft: Kundenanforderung „Laufkennung und Pförtner“.

**Grundsatz:** Entscheidungen fallen deterministisch nach Metadaten (Tool, Einstufung,
Laufzustand), **nie nach Inhalten** – ein Prompt-Injection-Text kann eine Entscheidung nicht
umstimmen. Standards sind konservativ (ohne Einstufung: `untrusted` + `write`).

**Nicht Teil von SymphonAI:** Paket-Proxy, Egress-Firewall, Kontext-Depot, die Werkzeuge selbst
(z. B. SAP-/DB-Zugriffe sind Upstream-MCP-Server), SIEM-Abgleich (nur Export).

| Paket | Inhalt | Stand |
|---|---|---|
| AIGW-129 | Laufkennung: ausstellen, prüfen, sperren | §2 |
| AIGW-130 | Einstufung der Werkzeuge (`source`/`effect`) | §3 |
| AIGW-131 | Laufzustand und Regeln auf `/mcp tools/call` | §4, §5 |
| AIGW-132 | Freigabe schreibender Aufrufe, gebunden an Parameter-Hash | §7 |
| AIGW-133 | Eingebautes Egress-Werkzeug `web_fetch` (Server `aigw`) | §8 |
| AIGW-138 | Egress-Proxy für Agenten/Sandboxes | §8a |
| AIGW-134 | Guardrails auf Tool-Argumente und -Ergebnisse | §9 |
| AIGW-135 | Getrennter Betrieb: Rolle nur Tool-Gateway | §10 |
| AIGW-136 | UI: Läufe, Freigaben, Einstufung | §11 |
| AIGW-137 | Claude-Code-Anbindung (Rezept, `headersHelper`, e2e) | §2.5, [Rezept](../betrieb/rezept-claude-code.md) |
| AIGW-139 | Traceability: ein Lauf lückenlos in einer Sicht (Zeitleiste, Export, OTel) | §14 |
| AIGW-144 | Laufzeit-Einstellungen als Ressourcen (`GatewaySettings`, `EgressPolicy`, `Webhook`) | §15 |

## 1. Überblick

```text
Agent ──POST /v1/runs (API-Key/JWT)──▶ Laufkennung (signiert, kurzlebig)  ──▶ run + run_event
  │
  ├──/v1/* + x-aigw-run ──▶ Prüfung (Signatur, Ablauf, Sperre, Key) ──▶ LLM (run_id im Log/Trace)
  │
  └──/mcp  + x-aigw-run ──▶ Prüfung ──▶ tools/call: Einstufung ─▶ Laufzustand ─▶ Regeln
                                              │                                     │
                                untrusted → tainted (vorher)        erlaubt / Freigabe nötig /
                                sensitive → sensitive (nachher)     gesperrt (Sicherheitsereignis)
```

| Ort | Inhalt |
|---|---|
| `aigw-core/src/runs.rs` | Laufkennung (`RunClaims`, `RunSigner`), Einstufung (`ToolClassification`), Zustand (`RunFacts`), Persistenz-Schnittstelle `RunStore` |
| `aigw-core/src/tools.rs` | `ToolPolicySpec.when`/`appliesTo`, `ToolPolicyIndex::decide_mcp` |
| `aigw-proxy/src/runs.rs` | `RunService` (Ausstellen, Prüfen, Sperren im Speicher, Zustand, Zähler, Abgleich), `decide_tool_call`, `POST /v1/runs` |
| `aigw-proxy/src/mcp.rs` | `run_gate` je `tools/call` |
| `aigw-store/src/runs.rs` | Tabellen `run`, `run_event`; Abfragen und Sperren |
| `aigw-admin/src/runs.rs` | Admin-API `/admin/api/v1/runs` |
| `aigw/src/run_token.rs` | CLI `aigw run-token` |
| `aigw-store/src/runs.rs` (`run_trace`) | Zeitleiste aus `run_event` + Request-Log (AIGW-139) |
| `aigw-admin/src/runs.rs` (`/trace`, `/trace/export`) | Zeitleiste und Export (AIGW-139) |
| `aigw-observe/src/otel/trace.rs` | ein OTel-Trace je Lauf (`otel.run_id`, AIGW-139) |
| `ui/src/routes/Runs.svelte`, `ui/src/routes/runs/RunDetail.svelte` | Seite „Läufe“, Lauf-Detail mit Zeitleiste |
| Migration `0017_run_trace` | `run_event` append-only (Trigger), Indizes für Suche und Zeitleiste |
| `aigw-core/src/approvals.rs` | Freigabeanträge: RFC-8785-Kanonisierung, SHA-256, Zustände (AIGW-132) |
| `aigw-store/src/approvals.rs` | Tabelle `tool_approval`: wiedererkennen/anlegen, verbrauchen, entscheiden, Liste |
| `aigw-admin/src/approvals.rs` | Admin-API `/admin/api/v1/approvals` |
| Migration `0018_tool_approval` | `tool_approval` |
| Migration `0016_run_control` | `run`, `run_event`, `mcp_server.classification`, `mcp_grant.require_run`, `tool_policy.when_cond/applies_to`, `request_log.run_id` |

## 2. Laufkennung (AIGW-129)

### 2.1 Ausstellen: `POST /v1/runs`

Datenebene, Anmeldung wie `/v1/*` (API-Key oder Access-Token einer Workload-/Agent-Identität,
[18-workload-identitaeten.md](18-workload-identitaeten.md)).

```json
{"agent": "claude-code", "subject": "alice@example.org",
 "trigger": {"kind": "ticket", "ref": "OPS-1234", "trusted": false},
 "ttlSecs": 28800}
```

| Feld | Bedeutung |
|---|---|
| `agent` | Name des Agenten (≤ 128 Zeichen) |
| `subject` | Mensch, in dessen Auftrag der Lauf läuft (≤ 256; **Zuordnung, keine Anmeldung** – der Key-Inhaber bestimmt sie) |
| `trigger.kind` | `ticket`, `mail`, `webhook`, `manual` (Standard) |
| `trigger.ref` | Bezug, z. B. Ticket-Schlüssel oder Message-ID (≤ 512, durchsuchbar) |
| `trigger.trusted` | Auslöser vertrauenswürdig? Standard: `true` nur bei `manual`, sonst `false` → der Lauf **startet `tainted`** |
| `ttlSecs` | Gültigkeit; Standard `runs.default_ttl_secs` (8 h), höchstens `runs.max_ttl_secs` (24 h), nie länger als der Key |

Antwort `201`: `{"runId", "token", "header": "x-aigw-run", "expiresAt", "tainted"}`.

**Ausstellen durch Admins (AIGW-143):** `POST /admin/api/v1/runs` mit denselben Feldern plus
`apiKey` (Name, Pflicht) – für Agenten, die `POST /v1/runs` nicht selbst aufrufen (z. B. eine
Kennung für einen manuell gestarteten Lauf). Rechte wie beim Sperren (wer den Key ändern darf),
nur für aktive, nicht abgelaufene Keys; auditiert (`kind: run`, `action: issue`, ohne Kennung),
auch im Modus „nur YAML“ erlaubt (Betrieb). Die Kennung steht nur in dieser Antwort
(`Cache-Control: no-store`). Ohne UI bleibt der Weg per API (`POST /v1/runs` mit dem Key) bzw.
CLI `aigw run-token` (§2.5) – die UI ist nur eine Bequemlichkeit.

### 2.2 Format und Signatur

`aigwr1.<schlüssel-id>.<base64url(json)>.<base64url(hmac)>` – Inhalt: `rid` (Lauf), `kid`
(API-Key), `tid` (Team), `sub`, `agt`, Auslöser (`trk`, `trr`, `trt`), `iat`, `exp`.
HMAC-SHA-256 mit einem aus dem **Master-Key abgeleiteten** Schlüssel
(`Keyring::derive("run-token/v1")` = HMAC(Master-Key, `aigw-derive/run-token/v1`)); die
Schlüssel-ID ist die des Master-Keys. Nach einer Rotation (`secrets.previous_key_files`)
prüfen frühere Master-Keys noch ausgestellte Kennungen. Alle Instanzen mit demselben
Master-Key prüfen ohne Datenbankzugriff. Die Kennung ist signiert, nicht verschlüsselt – sie
enthält keine Geheimnisse; sie ist kein Ersatz für den API-Key (beide werden gesendet).

### 2.3 Prüfen

Header `x-aigw-run` auf `/mcp`, `/mcp/{server}` und den LLM-Endpunkten (`/v1/chat/completions`,
`/v1/messages`, `/v1/responses`, `/v1/embeddings`, Bilder, Audio). Ohne Header: wie bisher.
Mit Header, aber ungültig → `403`:

| Code | Grund |
|---|---|
| `run_invalid` | Format/Signatur falsch, unbekannte Schlüssel-ID |
| `run_expired` | abgelaufen |
| `run_revoked` | gesperrt – **weder Tools noch Modelle** |
| `run_key_mismatch` | Kennung gehört zu einem anderen Key |
| `run_unknown` | Lauf nicht (mehr) in der Datenbank (nur `/mcp tools/call`) |

Auf `/mcp` gilt das für **alle** Methoden (auch `initialize`, Listen) als HTTP `403` mit
JSON-RPC-Fehler `-32003`; auf `/v1/*` im Fehlerformat des Eingangs.

**Erzwingen:** `McpGrant.spec.requireRun: true` (Team- oder Key-Freigabe; eine anwendbare
genügt) bzw. global `runs.require_run` (Standard: im Profil `strict` an) – `tools/call` ohne
gültige Kennung → `-32003`, `data.code = run_required`. Für LLM-Anfragen gibt es noch keine
Pflicht (offen, §12).

**Korrelation:** `run_id` steht im Request-Log (Spalte `request_log.run_id`, Filter
`runId` im Log-Explorer `GET /admin/api/v1/request-logs?runId=`), im OTel-Log-Attribut
`aigw.run_id` und als Span-Attribut `aigw.run_id` am Wurzel-Span – für LLM- und MCP-Aufrufe.

### 2.4 Sperren und Not-Aus

- Einzeln: `POST /admin/api/v1/runs/{id}/revoke` `{reason?}`.
- Not-Aus: `POST /admin/api/v1/runs:revoke-all` `{apiKey | team, reason?}` – alle aktiven Läufe
  des Keys bzw. Teams. (Für „gar nichts mehr“ zusätzlich den Key sperren.)
- Wirkung: `/mcp tools/call` liest den Zustand je Aufruf aus der Datenbank → **sofort** auf
  allen Instanzen. Alle anderen Prüfungen (LLM, `/mcp`-Listen) nutzen eine Sperrliste im
  Speicher, die jede Instanz alle `runs.sync_interval_ms` (Standard 1 s) mit der Datenbank
  abgleicht (`run.revoked_at >= letzter Abgleich − 10 s`) → **≤ 1–2 s** auf allen Instanzen.
  Gemeinsamer Speicher ist die Datenbank (wie bei Key-Sperren über den Snapshot); Redis ist
  nicht nötig.
- Sperren sind auditiert (`kind: run`, `action: revoke|revoke-all`) und auch im Modus „nur
  YAML“ erlaubt (Betrieb, keine Konfiguration).

### 2.5 CLI `aigw run-token` (Claude Code `headersHelper`)

```sh
AIGW_URL=https://gw.example.org AIGW_API_KEY=sk-aigw-… \
  aigw run-token --agent claude-code --trigger ticket --trigger-ref OPS-1234 \
  --cache ~/.cache/aigw/run.json
# → {"x-aigw-run":"aigwr1.…"}
```

Ausgabe standardmäßig als JSON-Objekt der Header – das erwartet Claude Code von einem
`headersHelper` (Shell-Befehl, stdout = JSON-Objekt der Header, Zeitlimit 10 s, Aufruf bei
jedem Verbindungsaufbau und erneut nach `401`/`403`). `--format token|json` für andere Clients.

- `--include-authorization`: zusätzlich `authorization: Bearer <Key>` – der Key steht dann
  nicht in der MCP-Konfiguration; `--api-key-file` liest ihn aus einer Datei (Claude Code
  entfernt Variablen mit `KEY`/`TOKEN` im Namen aus der Umgebung von Projekt-Helfern).
- `--cache` verwendet eine noch ≥ 5 Minuten gültige Kennung wieder (Datei `0600`, Verzeichnis
  `0700`) – nur bei gleichen Angaben (URL, Agent, Subjekt, Auslöser, Gültigkeit); eine Sperrdatei
  `<cache>.lock` verhindert mehrere Läufe, wenn Claude Code mehrere Verbindungen gleichzeitig
  aufbaut. Eine gesperrte Kennung bleibt im Cache: Nach dem Not-Aus holt der Helfer **keinen**
  frischen Lauf.
- Zeitlimit Standard 8 s (unter dem Abbruch des Helfers).
- `POST /v1/runs` gibt es auch auf einer Instanz ohne Rolle `llm` (§10) – ein reines
  Tool-Gateway stellt seine Laufkennungen selbst aus.

Rezept: [rezept-claude-code.md](../betrieb/rezept-claude-code.md); e2e-Szenario:
`crates/aigw/tests/claude_code.rs` (§13).

## 3. Einstufung der Werkzeuge (AIGW-130)

```yaml
kind: McpServer
metadata: {name: github}
spec:
  url: https://mcp.example.org/mcp
  classification:
    source: internal          # Server-Standard (fehlt: untrusted)
    effect: write             # Server-Standard (fehlt: write)
    rules:                    # erste passende Regel gilt; fehlende Felder: Server-Standard
      - tools: ["get_*", "search_*", "list_*"]
        effect: read
      - tools: ["get_issue_comments", "search_issues"]   # Texte von außen
        source: untrusted
      - tools: ["create_gist"]
        effect: egress
```

| `source` | Bedeutung | Wirkung |
|---|---|---|
| `untrusted` | fremde Inhalte (Web, Mail, externe Tickets) | Aufruf setzt `tainted` **vor** der Ausführung |
| `internal` | vertrauenswürdige interne Daten | – |
| `sensitive` | vertrauliche Daten | erfolgreiches Ergebnis setzt `sensitive` **bevor** der Client es sieht |

| `effect` | Bedeutung |
|---|---|
| `read` | nur lesen |
| `write` | ändert Zielsysteme |
| `egress` | sendet Daten nach außen |

- Muster wie bei `McpGrant.tools` (Glob `*`/`?`, `!muster` schließt aus), auf den Tool-Namen
  beim Upstream. Ohne `classification` gilt für alle Tools **`untrusted` + `write`**.
- Prüfung in Admin-API und GitOps (`aigw_core::mcp::validate_server`): höchstens 128 Regeln, je
  Regel 1–256 gültige Muster und `source` und/oder `effect`.
- Änderungen sind normale Ressourcen-Änderungen (Audit, Snapshot, GitOps-Export).
- **Tool-Inventar:** Einträge mit `gatewayMcp: true` tragen `classification` (wirksame
  Einstufung). UI-Formular und -Anzeige: AIGW-136.

## 4. Laufzustand (AIGW-131)

Je Lauf serverseitig (Tabelle `run`): `tainted`, `sensitive` mit Zeitpunkt; **nur setzbar,
nie rücksetzbar** (`UPDATE … SET tainted = TRUE WHERE … AND tainted = FALSE`). Jeder Wechsel
schreibt ein Ereignis mit Quelle (Server, Tool, Request-ID bzw. `source: trigger`).

- Auslöser `trusted: false` → Lauf startet `tainted`.
- `untrusted`-Tool → `tainted` wird **vor** dem Upstream-Aufruf gesetzt (schlägt das Speichern
  fehl: Aufruf abgelehnt, fail closed). Damit sieht jeder Aufruf, den der Agent nach dem
  Lesen des Ergebnisses stellt, den Zustand. Gleichzeitig laufende Aufrufe können das Ergebnis
  noch nicht kennen.
- `sensitive`-Tool → `sensitive` nach erfolgreichem Ergebnis, bevor der Client es erhält
  (schlägt das Speichern fehl: Ergebnis zurückgehalten).
- Zustand je Aufruf aus der Datenbank (ein Primärschlüssel-Lesezugriff), ergänzt um gesetzte
  Flags im Speicher der Instanz – da Flags nur gesetzt werden, ist ein gespeichertes `true`
  nie veraltet.

## 5. Regeln auf `/mcp tools/call` (AIGW-131)

Reihenfolge je Aufruf (nach Auflösung, Freigabe `McpGrant` und Limits):

1. **Laufkennung Pflicht?** (`requireRun`) → sonst `run_required`.
2. **Tool-Richtlinien** (`ToolPolicy`, [16-tools.md](16-tools.md)) – jetzt auch auf `/mcp`:
   Sperre (`block-*`) → `tool_blocked`; `require-approval` → Freigabe erforderlich.
3. **Eingebaut `sensitive` + `egress`** → `egress_blocked`. Ausgenommen sind eingebaute
   Egress-Werkzeuge mit eigener Zielprüfung: `web_fetch` (Server `aigw`, fest `untrusted` +
   `egress`) erhält den Zustand über `CallCtx { sensitive }` und erreicht dann nur Domains aus
   `mcp.builtin.web_fetch.allow_when_sensitive` (§8).
4. **Eingebaut `tainted` + `write`** → Freigabe erforderlich (`builtin:tainted-write`).
5. Sonst erlaubt. Sperren gehen vor Freigaben; ein `allow` hebt eingebaute Regeln nicht auf.

### 5.1 Bedingungen an Tool-Richtlinien

```yaml
kind: ToolPolicy
metadata: {name: tainted-write}
spec:
  scope: {level: team, target: platform}
  servers: [github]
  action: require-approval
  when:
    runTainted: true          # Lauf tainted
    # runSensitive: true
    effect: [write, egress]   # Einstufung des Tools
    # source: [untrusted]
    # requireRun: true        # greift nur OHNE gültige Laufkennung („nur innerhalb eines Laufs“)
  # appliesTo: [mcp]          # Standard mit when
```

- `appliesTo: [llm|mcp]`: wo die Richtlinie wirkt. **Leer = Standard:** mit `when` nur `mcp`;
  ohne `when` nur `llm` – im Profil `strict` zusätzlich `mcp`. So ändert sich ein bestehendes
  Setup ohne Profil nicht.
- `when` gibt es nur für `mcp` (`appliesTo: [llm]` mit `when` → `422`); `appliesTo: mcp` nicht
  auf Ebene `model-group`.
- Muster auf `/mcp`: `tools` passt auf `<server>__<tool>` und `<tool>`, `servers` auf den
  MCP-Server.

### 5.2 Profile (`runs.profile`)

| | `compat` (Standard) | `strict` |
|---|---|---|
| Laufkennung für `tools/call` | freiwillig (außer `McpGrant.requireRun`) | Pflicht (`runs.require_run`) |
| `tainted` + `write` | – | Freigabe erforderlich |
| `sensitive` + `egress` | – | gesperrt |
| Richtlinien ohne `appliesTo`/`when` auf `/mcp` | nein | ja |

Einzeln überschreibbar: `runs.require_run`, `runs.rules.tainted_write`,
`runs.rules.sensitive_egress`. **Rückwärtskompatibel:** Ohne Laufkennung, ohne
`classification`, ohne `when`/`appliesTo` und im Profil `compat` verhält sich ein bestehendes
Setup wie bisher – einzige Ausnahme: `x-aigw-run` mit ungültigem Inhalt wird abgewiesen.

### 5.3 Antworten

- **Gesperrt / ohne Laufkennung:** JSON-RPC-Fehler `-32003`, `data = {status: 403, code, rule}`.
- **Freigabe erforderlich:** Tool-Ergebnis mit `isError: true`, Text „Freigabe ausstehend –
  Freigabe erforderlich …“ (für das Modell lesbar), `_meta.aigw = {code: "approval_required",
  status: "pending", rule, approvalId, expiresAt}` (§7). Der Upstream wird nicht aufgerufen.
  Nur ohne API-Key (keine Bindung möglich) bleibt `approvalId: null`.

### 5.4 Sicherheitsereignis

Jede Ablehnung (gesperrt, Freigabe erforderlich, ohne Laufkennung):

- Log `warn` (Server, Tool, Entscheidung, Regel, Einstufung, Zustand – nie Argumente),
- Metrik `aigw_run_policy_denials_total{decision="blocked|approval_required|run_required"}`,
- Webhook `run.policy_denied` (`events.webhooks`; Daten: `runId`, `apiKeyId`, `teamId`,
  `organizationId`, `server`, `tool`, `decision`, `code`, `rule`, `source`, `effect`,
  `tainted`, `sensitive`, `requestId`),
- Lauf-Ereignis `denied` und Zähler `run.denied`, Request-Log-Eintrag mit Status `403`.

Weitere Metriken: `aigw_run_tokens_issued_total`,
`aigw_run_tokens_rejected_total{reason}`, `aigw_run_flags_total{flag}`,
`aigw_run_sync_errors_total`, `aigw_run_events_dropped_total`, `aigw_runs_revoked_cached`.

## 6. Datenmodell und Nachvollziehbarkeit (Migration 0016)

- `run`: Kennung, Key/Team/Organisation (IDs und Namen bei Ausstellung), Subjekt, Agent,
  Auslöser (`trigger_ref` indiziert, Suche genau oder Präfix `OPS-*`), Workload-Identität,
  Ablauf, Sperre (Zeit, Akteur, Grund), Flags mit Zeit, Zähler (`tool_calls`, `llm_calls`,
  `denied`, `last_call_at`). Kein Fremdschlüssel auf `api_key` – Läufe bleiben als Nachweis.
- `run_event` – **append-only Zeitleiste je Lauf** (nur Metadaten, nie Inhalte): `issued`,
  `revoked`, `tainted`/`sensitive` (Quelle), `denied` (Entscheidung, Regel, Einstufung,
  Zustand), `tool-call` (Verweis auf das Request-Log über `request_id`, Einstufung, Ergebnis), `egress` (Verbindung über den Egress-Proxy: Ziel, Entscheidung, Bytes).
  LLM-Aufrufe stehen im Request-Log mit `run_id`. Spätere Pakete schreiben hier ebenfalls
  (Freigaben AIGW-132, Egress AIGW-133); die Zeitleisten-Sicht (UI, Export, ein OTel-Trace je
  Lauf) baut darauf auf.
- Zähler und `tool-call`/`denied`-Ereignisse werden gepuffert und mit dem Abgleich geschrieben
  (höchstens 100 000 im Puffer); Ausstellung, Sperre und Zustandswechsel synchron.
- Aufräumen: Läufe, die vor mehr als `runs.retention_days` (30) abgelaufen sind, samt
  Ereignissen (stündlich); `0` = unbegrenzt aufbewahren (wie `observe.retention`).
- **Append-only** (Migration 0017): Ein Trigger lehnt jedes `UPDATE` auf `run_event` ab
  (SQLite `RAISE(ABORT)`, Postgres `RAISE EXCEPTION`); gelöscht wird nur über die Aufbewahrung.

### 6.1 Admin-API

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/admin/api/v1/runs` | Liste: `apiKey`, `team`, `status` (`active|revoked|expired`), `tainted`, `sensitive`, `denied` (mit/ohne Ablehnungen), `triggerRef` (Präfix mit `*`), `agent`, `subject`, `from`/`to` (Ausstellung), Cursor |
| GET | `/admin/api/v1/runs/{id}` | Detail: Flags, `flagSources` (Taint-Quellen), Zähler, `events` (≤ 1000) |
| GET | `/admin/api/v1/runs/{id}/trace` | Zeitleiste (§14): `kind`, `limit` (≤ 1000), Cursor |
| GET | `/admin/api/v1/runs/{id}/trace/export` | Export `format=json|ndjson`, `kind` – auditiert |
| POST | `/admin/api/v1/runs/{id}/revoke` | sperren `{reason?}` |
| POST | `/admin/api/v1/runs:revoke-all` | Not-Aus `{apiKey | team, reason?}` |
| POST | `/admin/api/v1/runs` | Laufkennung für einen Key ausstellen `{apiKey, agent?, subject?, trigger?, ttlSecs?}` (AIGW-143, §2.1) |

Rechte: lesen jede Rolle im Bereich des Laufs (Team bzw. Organisation des Keys, Filter in SQL);
sperren und ausstellen wer Keys dieses Bereichs ändern darf (`admin`, `org-admin`, `team-admin`).

## 7. Freigabe schreibender Aufrufe (AIGW-132)

Verlangt eine Regel auf `/mcp tools/call` eine Freigabe (Tool-Richtlinie `require-approval`,
eingebaut `tainted` + `write`), entsteht ein **Freigabeantrag**. Ein Mensch entscheidet; nach
der Freigabe führt **genau der identische** Aufruf **genau einmal** aus.

### 7.1 Bindung und Parameter-Hash

- Bindung: Lauf (`run_id`) – ohne Laufkennung der API-Key –, Server, Tool und
  `argsHash = SHA-256(JCS(arguments))` mit JCS = JSON Canonicalization Scheme (RFC 8785:
  Schlüssel nach UTF-16 sortiert, keine Leerzeichen, minimale Maskierung, Zahlen wie
  ECMAScript). `{"n":1.0,"title":"Bug"}` und `{ "title": "Bug", "n": 1 }` ergeben denselben
  Hash. Abweichung von RFC 8785: Ganzzahlen jenseits ±2^53 bleiben exakt (sonst fielen
  verschiedene große Zahlen zusammen). Fehlt `arguments`, gilt `{}`; höchstens 256 KiB.
- Der Antrag speichert die **kanonischen Argumente**; ausgeführt werden genau diese (die der
  Mensch gesehen hat), mit den Upstream-Zugangsdaten des Gateways.
- Höchstens **ein offener Antrag** je Bindung, Server, Tool und Hash (eindeutiger Teilindex in
  der Datenbank) – gleichzeitige Aufrufe auf mehreren Instanzen ergeben einen Antrag.

### 7.2 Ablauf

```text
Agent tools/call ──▶ Regel: Freigabe nötig ──▶ Antrag (bestehend?) ──┬─ pending  → isError „Freigabe ausstehend“ (approvalId)
                                                                    ├─ rejected → isError „Freigabe abgelehnt“ (+ Kommentar)
                                                                    └─ approved → UPDATE … SET status='executed'
                                                                                  WHERE status='approved' AND expires_at > now
                                                                                  ├─ 1 Zeile → Ausführung (genau einmal)
                                                                                  └─ 0 Zeilen → neuer Antrag
Mensch (Admin-UI/-API) ──▶ approve/reject {comment} ──▶ Audit, Webhook approval.decided, Lauf-Ereignis
```

| Zustand | Bedeutung |
|---|---|
| `pending` | wartet; der identische Aufruf liefert denselben Antrag (kein Duplikat) |
| `approved` | freigegeben, noch nicht ausgeführt |
| `executed` | einmal ausgeführt; ein weiterer identischer Aufruf erzeugt einen **neuen** Antrag |
| `rejected` | abgelehnt; bis zum Ablauf wiedererkannt (Agent sieht Ablehnung und Kommentar) |
| `expired` | `expires_at` überschritten (offen oder freigegeben, aber nicht ausgeführt) |

- **Ablauf:** `runs.approval_ttl_secs` (Standard 24 h, 60 s – 7 Tage), nie länger als der Lauf.
- **Geänderte Argumente** → anderer Hash → neuer Antrag.
- **Gesperrter oder abgelaufener Lauf:** keine Ausführung – `/mcp` liest den Laufzustand je
  Aufruf aus der Datenbank (`run_revoked`), abgelaufene Kennungen werden vorher abgewiesen. Die
  Admin-API lehnt das Freigeben dann mit `409` ab.
- **Antwort an den Agenten** (Tool-Ergebnis, `isError: true`):
  `_meta.aigw = {code: "approval_required", status: "pending", rule, approvalId, expiresAt}` bzw.
  `{code: "approval_rejected", status: "rejected", rule, approvalId, comment}`. Der Text sagt dem
  Modell, dass es nach der Freigabe denselben Aufruf mit identischen Argumenten wiederholen
  soll. Ist das Status-Werkzeug für den Key sichtbar (§7.7), nennt der Text es zusätzlich und
  `_meta.aigw.statusTool = {name, endpoint}` (z. B. `aigw__approval_status`, `/mcp`).
- Speicherfehler → JSON-RPC-Fehler `approval_unavailable` (fail closed, keine Ausführung);
  zu große Argumente → `approval_args_too_large`.
- Die Ablehnung bleibt ein Sicherheitsereignis wie bisher (§5.4: Metrik
  `aigw_run_policy_denials_total{decision="approval_required"}`, Webhook `run.policy_denied`,
  Lauf-Ereignis `denied`); die Ausführung nach Freigabe nicht.

### 7.3 Entscheiden (Vier-Augen-Prinzip)

- Recht: wer Keys im Bereich des Antrags ändern darf (`admin`, `org-admin` der Organisation,
  `team-admin` des Teams) – wie das Sperren von Läufen.
- **Nicht** das Subjekt des Laufs (`subject`) und **nicht** der Inhaber des Keys
  (`ApiKeySpec.user`); verglichen ohne Groß-/Kleinschreibung mit Nutzername
  (`user:<name>`), Kennung und E-Mail der anfragenden Person. Admin-API-Keys zählen als die
  Person, die sie angelegt hat (rekursiv, wie AIGW-106).
- `canDecide`/`decideHint` in Liste und Detail zeigen der UI vorab, ob die Person entscheiden
  darf; der Server prüft trotzdem (`403`).
- Entscheiden ist Betrieb, keine Konfiguration: auch im Modus „nur YAML“ erlaubt.

### 7.4 Admin-API

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/admin/api/v1/approvals` | Liste (neueste zuerst): `open` (`true` offen, `false` erledigt), `status`, `runId`, `apiKey`, `team`, `server`, `tool`, Cursor |
| GET | `/admin/api/v1/approvals/{id}` | Detail mit `arguments` (kanonisch), `argsHash`, Lauf, Agent, Subjekt, Auslöser, Einstufung, Regel, Ablauf, Entscheidung, Ausführung |
| POST | `/admin/api/v1/approvals/{id}/approve` | freigeben `{comment?}` |
| POST | `/admin/api/v1/approvals/{id}/reject` | ablehnen `{comment?}` |

Lesen: jede Rolle im Bereich (Team bzw. Organisation des Keys, Filter in SQL). Audit:
`kind: approval`, `action: approve|reject` mit Hash und Kommentar (nie Argumente).

### 7.5 Benachrichtigung, Metriken, Zeitleiste

- **Webhooks** (`events.webhooks`, z. B. für Teams- oder Jira-Anbindung):
  `approval.requested` (`approvalId`, `status`, `runId`, `apiKeyId`, `apiKey`, `team`,
  `organization`, `subject`, `agent`, `triggerRef`, `server`, `tool`, `argsHash`, `source`,
  `effect`, `rule`, `reason`, `requestId`, `createdAtMs`, `expiresAtMs`, `adminPath`) und
  `approval.decided` (`approvalId`, `status`, `decision`, `decidedBy`, `comment`, Lauf-/Key-
  Angaben, `server`, `tool`, `argsHash`). **Ohne Argumente** – die sieht nur, wer in der
  Admin-API/UI angemeldet ist (`adminPath` = `/admin/approvals?id=…`).
- **Metriken:** `aigw_run_approvals_total{event="requested|approved|rejected|executed"}`,
  `aigw_run_approvals_deduplicated_total` (identische Wiederholung eines offenen Antrags).
- **Lauf-Ereignisse** (`run_event`, gleiche Transaktion wie der Zustandswechsel):

| Art | Wann | `data` |
|---|---|---|
| `approval-requested` | Antrag angelegt | `approvalId`, `argsHash`, `rule`, `source`, `effect`, `expiresAt`; `request_id` = auslösender Aufruf |
| `approval-decided` | freigegeben/abgelehnt | `approvalId`, `decision` (`approved`/`rejected`), `argsHash`; `actor` = Entscheider |
| `approval-executed` | genau einmal ausgeführt | `approvalId`, `argsHash`; `request_id` = ausführender Aufruf (Request-Log) |

Danach folgt wie bei jedem Aufruf das Ereignis `tool-call` mit Ergebnisklasse.

### 7.6 Datenmodell (Migration 0018)

`tool_approval`: `id`, `binding` (`run:<id>` bzw. `key:<id>`), Lauf, Key (ID, Name, Inhaber),
Team, Organisation, Subjekt, Agent, Auslöser, Server, Tool, `arguments` (kanonisch),
`args_hash`, Einstufung, Regel, Begründung, auslösende Request-ID, `status`, `created_at`,
`expires_at`, Entscheidung (`decided_at`, `decided_by`, `decision_comment`), Ausführung
(`executed_at`, `executed_request_id`). Eindeutiger Teilindex
`(binding, server, tool, args_hash) WHERE status = 'pending'`. Aufgeräumt mit den Läufen
(`runs.retention_days`).

### 7.7 Status-Werkzeug `approval_status` (AIGW-140)

Statt den Aufruf blind zu wiederholen, fragt der Agent den Status seines Antrags ab bzw.
wartet auf die Entscheidung. Werkzeug des eingebauten Servers `aigw` (§8): `aigw__approval_status`
am aggregierten Endpunkt, `approval_status` an `/mcp/aigw`, in Claude Code
`mcp__aigw__aigw__approval_status`.

- **Eingabe:** `{"approvalId": "<uuid>", "waitSecs": 0–60}` (`waitSecs` optional, Standard 0;
  Werte über `mcp.builtin.approval_status.max_wait_secs` werden gekürzt).
- **Ausgabe** (`structuredContent` und `_meta.aigw` mit `code: approval_status`): `approvalId`,
  `status` (`pending`/`approved`/`rejected`/`executed`/`expired`, wirksamer Zustand),
  `comment`, `decidedAt`, `expiresAt`, `executedAt`, `server`, `tool`, `argsHash`, `hint`,
  `waitedMs`. **Keine Argumente**, keine Personenangaben. Der Hinweis bei `approved` lautet
  „identischen Aufruf jetzt wiederholen“, bei `rejected` „nicht wiederholen“.
- **Long-Poll:** Ist der Antrag `pending` und `waitSecs > 0`, antwortet das Werkzeug bei der
  Entscheidung (bzw. Ausführung, Ablauf) sofort, sonst nach `waitSecs` mit `pending`.
  Geweckt wird über Weckrufe des Speichers: im eigenen Prozess direkt, zwischen Instanzen über
  Postgres `NOTIFY aigw_approval, '<id>'` (in der Transaktion von Entscheidung, Verbrauch und
  Sperre; eigene `LISTEN`-Verbindung mit Neuaufbau). Zusätzlich fragt der Wartende im Takt
  `poll_interval_ms` (Standard 1 s) selbst ab – ohne Postgres und bei Verbindungsausfall gilt
  nur dieser Weg.
- **Abbruch:** Trennt der Client die Verbindung bzw. sendet `notifications/cancelled`, endet das
  Warten sofort. Sperre oder Not-Aus des Laufs wecken (die Lauf-ID ist ebenfalls ein Weckruf)
  und beenden das Warten mit `isError`, `_meta.aigw.code = run_revoked`.
- **Ressourcen:** höchstens `max_waiters` (Standard 256) Wartende je Instanz und
  `max_waiters_per_key` (8) je API-Key; darüber antwortet das Werkzeug ohne Warten mit dem
  aktuellen Status und dem Hinweis, später erneut abzufragen. Jeder Aufruf zählt als eine
  Anfrage gegen die Limits des Keys; seine `concurrency` belegt er bis zur Antwort.
- **Zugriff:** nur Anträge **derselben Bindung** (§7.1): gleicher Lauf bzw. ohne Laufkennung
  gleicher API-Key. Fremde und unbekannte IDs erhalten dieselbe Antwort
  `approval_not_found` (kein Existenz-Leak). Die Abfrage `WHERE id = $1 AND binding = $2`
  prüft das in der Datenbank.
- **Einstufung:** fest `internal`/`read`; das Werkzeug löst **nie** selbst eine Freigabe aus
  (auch nicht im Profil `strict` oder über eine `require-approval`-Richtlinie) und funktioniert
  bei `tainted` und `sensitive`. Sperren (`deny`-Richtlinie, `requireRun`) gelten weiter.
- **Ausführung unverändert:** Das Werkzeug liest nur. Ausgeführt wird ausschließlich durch die
  Wiederholung des identischen Aufrufs – genau einmal (§7.2).
- **Sichtbarkeit:** eingeschaltet (`mcp.builtin.approval_status.enabled`, Standard an), Server
  `aigw` vorhanden und per `McpGrant` mit `approval_status` freigegeben. Nur dann nennt die
  Antwort `approval_required` das Werkzeug. Ohne Lauf-Kontrolle (`runs.enabled: false`) gibt
  es keine Anträge; das Werkzeug antwortet dann mit `approval_unavailable`.
- Request-Log, Metriken und Zeitleiste wie bei jedem Werkzeug (`server = aigw`,
  `tool = approval_status`).

| Feld (`mcp.builtin.approval_status`) | Standard | Bedeutung |
|---|---|---|
| `enabled` | `true` | Werkzeug anbieten |
| `max_wait_secs` | `60` | Obergrenze für `waitSecs` (0–300) |
| `max_waiters` | `256` | gleichzeitig Wartende je Instanz |
| `max_waiters_per_key` | `8` | gleichzeitig Wartende je API-Key und Instanz |
| `poll_interval_ms` | `1000` | Fallback-Abfrage während des Wartens (100–10000) |

## 8. Eingebautes Egress-Werkzeug `web_fetch` (AIGW-133)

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
  Server `aigw` `web_fetch` nicht (`tools/call` → `404 tool_not_found`).
- Zweites Werkzeug: `approval_status` (§7.7, AIGW-140) – nur lesend, fest `internal`/`read`,
  Standard an (`mcp.builtin.approval_status.enabled`); erreichbar ebenfalls nur über eine
  `McpGrant` des Servers `aigw`.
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
- Admin-UI: Transport `builtin` ist im MCP-Server-Formular wählbar (Name `aigw` und URL
  `builtin:aigw` werden gesetzt, keine Anmeldung, Einstufung fest; AIGW-136).

## 8a. Egress-Proxy (AIGW-138)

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

Verdrahtet in `crates/aigw/src/egress.rs` (`RunServiceEgress` auf `RunService`): Passwort mit
Präfix `aigwr1.` = Laufkennung (Signatur, Ablauf, Sperre; Key muss aktiv sein); Zustand aus
der Tabelle `run` (gesperrt oder unlesbar ⇒ wie `sensitive`, nur interne Ziele); `taint`
setzt `tainted` mit Quelle `egress`; je Verbindung ein Lauf-Ereignis `egress` (Ziel,
Entscheidung, Bytes, Dauer). Mit `runs.enabled: false` gilt `NoRuns`. Eine Laufkennung nur über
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

## 9. Guardrails auf Tool-Argumente und -Ergebnisse (AIGW-134)

Die vorhandenen Guardrails und Plugins (auch WASM) prüfen jetzt auch `/mcp tools/call`:
Argumente vor dem Upstream-Aufruf, Ergebnisse vor der Auslieferung an den Agenten. Dazu kommen
zwei eingebaute Prüfungen auf Ergebnissen: PII-Maskierung für `sensitive`-Werkzeuge und eine
Injection-Erkennung als Warnsignal.

**Grundsatz bleibt (E12):** Erlauben, Sperren und Freigaben entscheiden die Regeln aus §5 nach
Metadaten. Die Inhaltsprüfung hier ist **nur ein zusätzliches Signal**: Ein Treffer kann den
Lauf auf `tainted` setzen und damit Regeln verschärfen (z. B. `tainted` + `write` → Freigabe),
aber keine Entscheidung lockern. Wer der Erkennung entgeht, ist nicht freigegeben – er wird
nur nicht zusätzlich markiert. Umformulierte Angriffe entgehen jeder Heuristik.

### 9.1 Ablauf je `tools/call`

```text
Auflösung → Freigabe (McpGrant) → Limits → Lauf-Kontrolle (§5, run_gate)
  → Anfrage-Haken der MCP-Bindungen auf den Argumenten   (Ablehnung → isError, kein Upstream)
  → Upstream
  → tool-call-Ereignis, sensitive (§4)
  → Injection-Erkennung auf dem Ergebnis                 (Signal: tainted, Ereignis, Metrik, Webhook; ggf. Block)
  → Antwort-Haken der MCP-Bindungen + PII-Maskierung (sensitive)
  → Client
```

Die Prüfung läuft **nach** der Lauf-Kontrolle: abgelehnte Aufrufe kosten keine Plugin-Aufrufe,
und die Entscheidung bleibt unabhängig vom Inhalt. Bei einem freigegebenen Aufruf (§7) prüft
sie die gespeicherten, vom Menschen gesehenen Argumente, die ausgeführt werden; der
Parameter-Hash der Freigabe bezieht sich auf die Argumente vor der Prüfung (Maskierung kann
den Aufruf nur entschärfen, nicht erweitern). Ohne MCP-Bindungen, ohne Maskierung und ohne
Erkennung kostet sie einen Index-Vergleich.

### 9.2 Bindung: `PluginBinding.spec.mcp`

Bestehende Bindungen (Ebenen, Vererbung, `order`, `failMode`, Admin-API, GitOps) bleiben der
Mechanismus. Neu ist das optionale Feld `mcp` mit Server- und Tool-Mustern (Glob, `!` =
Ausschluss, Abgleich wie bei `ToolPolicy`: `tools` auf `<server>__<tool>` und `<tool>`):

```yaml
kind: PluginBinding
metadata: {name: crm-pii}
spec:
  scope: {level: team, target: support}   # global | organization | team | api-key
  plugin: pii
  order: 10
  config: {action: mask, direction: both}
  mcp:
    servers: [crm, "!crm-test"]
    tools: ["get_*"]                      # leer = alle Tools
```

- Mit `mcp` wirkt die Bindung **nur** auf passende Tool-Aufrufe, ohne `mcp` wie bisher nur auf
  LLM-Anfragen – bestehende Ketten ändern sich nicht.
- Ebene `model-group` mit `mcp` → `422` (Tool-Aufrufe haben keine Modellgruppe).
- Erlaubte Plugin-Arten: `pii`, `prompt-filter`, `prompt-leak`, `content-safety`, `link-guard`,
  `language`, `webhook`, `wasm`. Arten, die Modellanfragen steuern (`cache`,
  `request-transform`, `schema-guard`, `header`), → `422`.
- Die Kette wird je Aufruf aus den vorberechneten MCP-Bindungen des Snapshots zusammengesetzt
  (Ebene passend zum Key, Muster passend, dann Vererbung/Sortierung wie bei LLM-Ketten).
- Speicherung: Spalte `plugin_binding.mcp` (JSON, Migration 0019).

**Darstellung für die Plugins:** Texte werden als Textteile einer IR-Nachricht übergeben und nach
der Kette an dieselbe Stelle zurückgeschrieben:

| Richtung | Haken | Nachricht | Textstellen |
|---|---|---|---|
| Argumente | Anfrage (`on_request`) | Rolle `user`, Modell `mcp:<server>__<tool>` | alle String-Werte in `arguments` (beliebig tief) |
| Ergebnis | Antwort (`on_response`, Zwiebelprinzip) | Rolle `assistant` | `content[].text` (Typ `text`), `content[].resource.text`, alle Strings in `structuredContent` |

Bilder, Audio und Binärdaten (`blob`) bleiben unberührt. `Meta` wandert von den Argumenten zum
Ergebnis – `pii` mit `pseudonymize` übersetzt Platzhalter im Ergebnis zurück.

**Wirkungen:**

- Veränderte Texte (z. B. `mask`) gehen an den Upstream bzw. an den Client.
- Ablehnung der Argumente (`Reject`/`Block`, `failMode: closed`): kein Upstream-Aufruf; Antwort
  ist ein Tool-Ergebnis mit `isError: true`, Text „Tool-Argumente abgelehnt: …“ und
  `_meta.aigw = {code, guardrail}` (z. B. `pii_detected`, `prompt_rejected`) – für das Modell
  lesbar, wie „Freigabe erforderlich“. Request-Log `denied`/400.
- Ablehnung des Ergebnisses (auch `outputRejectMode: finish`): Ergebnis zurückgehalten,
  `isError: true`, `_meta.aigw.code = result_blocked`.
- Ein Plugin antwortet selbst (`Respond`): dessen Text als Tool-Ergebnis, kein Upstream-Aufruf.
- Treffer der Guardrails zählen wie auf dem LLM-Pfad im Request-Log (`guardrails`) und in
  `aigw_guardrail_hits_total`.

### 9.3 PII-Maskierung sensibler Ergebnisse (`mcp.guard.sensitive_pii`)

Ergebnisse von Werkzeugen mit Einstufung `source: sensitive` (§3) laufen zusätzlich durch das
Plugin `pii` (Engine `aigw-pii`) in Ausgaberichtung – als **innerstes** Glied der Kette, so
dass alle Bindungen (Webhooks, externe Prüfdienste) nur maskierte Werte sehen.

```yaml
mcp:
  guard:
    sensitive_pii:
      enabled: null          # null = nach runs.profile (strict: an, compat: aus)
      config:                # Konfiguration des Plugins pii; leer = {action: mask}
        action: mask
        categories: {ipAddress: log-only}
        allow: ["*@example.com"]
```

`direction` ist immer `output`. Eine ungültige Konfiguration bricht den Start ab.
Standard aus im Profil `compat` (Ergebnisse unverändert wie bisher), an im Profil `strict`.
Der Laufzustand `sensitive` (§4) wird unabhängig davon gesetzt – die Maskierung schützt den
Agenten-Kontext, die Regeln aus §5 schützen die Wege nach draußen.

### 9.4 Injection-Erkennung als Signal (`mcp.guard.injection`)

```yaml
mcp:
  guard:
    injection:
      enabled: true          # Standard
      action: signal         # signal (Standard) | block
      sources: []            # nur diese Einstufungen prüfen (z. B. [internal, sensitive]); leer = alle
```

Geprüft werden die Textstellen des Ergebnisses (Tabelle oben) mit der Heuristik von
`prompt-filter` (eingebaute Signale, Schwelle 1,0, unsichtbare Zeichen und Unicode-Tags; siehe
13-guardrails.md §4) – vor den Plugins, auf dem unveränderten Upstream-Ergebnis. Ein Treffer:

1. **Lauf `tainted`** (falls noch nicht), Quelle `injection-signal` im `tainted`-Ereignis –
   **vor** der Auslieferung; schlägt das Speichern fehl, wird das Ergebnis zurückgehalten
   (JSON-RPC-Fehler `run_state_unavailable`, fail closed). Ohne Laufkennung entfällt das.
2. Lauf-Ereignis **`injection-signal`** (`server`, `tool`, `requestId`, `data: {signals,
   action, source, effect}` – nie Inhalte). Die Zeitleiste (§14) zeigt die Art generisch.
3. Metrik `aigw_mcp_injection_signals_total{action="signal|block"}`, Guardrail-Treffer
   `mcp-injection` je Signal im Request-Log.
4. Webhook **`run.injection_signal`** (`events.webhooks`; Daten: `runId`, `apiKeyId`, `teamId`,
   `organizationId`, `server`, `tool`, `signals`, `action`, `source`, `effect`, `requestId`).
5. Log `warn` (ohne Inhalte).
6. Nur mit `action: block`: Ergebnis zurückgehalten, `isError: true`,
   `_meta.aigw.code = injection_detected`.

Untrusted-Werkzeuge setzen `tainted` ohnehin vor dem Aufruf (§4); wertvoll ist das Signal vor
allem bei `internal`/`sensitive`-Quellen (z. B. ein vergiftetes Wiki) und als Hinweis im SIEM.
Wer mehr Abdeckung will, bindet zusätzlich `content-safety` mit einem Prüfmodell (z. B. Prompt
Guard) per `spec.mcp` an die Ergebnisse – dessen Ablehnung hält das Ergebnis zurück (§9.2).

### 9.5 Metriken

| Metrik | Bedeutung |
|---|---|
| `aigw_mcp_guard_total{direction="arguments|result",outcome="modified|blocked"}` | Wirkung der Kette bzw. Maskierung |
| `aigw_mcp_injection_signals_total{action}` | Treffer der Injection-Erkennung |
| `aigw_mcp_guard_state_errors_total` | `tainted` nicht speicherbar, Ergebnis zurückgehalten |

Code: `crates/aigw-proxy/src/mcp/guard.rs`, `PluginIndex::mcp_chain`
(`crates/aigw-plugins/src/index.rs`), Konfiguration `aigw_core::config::McpGuardConfig`.

## 10. Getrennter Betrieb: Rollen (AIGW-135)

### Konfiguration `server.roles`

| Wert | Wirkung |
|---|---|
| `[llm, mcp, egress]` (Standard) | bisheriges Verhalten: LLM-Gateway, Tool-Gateway und – falls `egress.enabled` – Egress-Proxy in einer Instanz |
| `[mcp]` | nur Tool-Gateway: `/v1/*` antwortet `404` mit Code `role_disabled` (Fehlerformat des Endpunkts) – außer `POST /v1/runs` (Laufkennung, AIGW-137) –, Routing-Neuaufbau und Health Checks der Deployments starten nicht |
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

## 11. UI: Läufe, Freigaben, Einstufung (AIGW-136)

Admin-API und OpenAPI-Typen (`Run`, `RunDetail`, `RunEventInfo`, `ToolClassification`,
`Approval`, `ApprovalList`, `ApprovalDecision`) stehen. Seite **„Läufe“** und Lauf-Detail mit
Zeitleiste kamen mit AIGW-139 (§14.5).


- **Freigaben** (`/admin/approvals`, Navigation „Gateway“): Reiter „Offen“ mit einer Karte je
  Antrag – Tool (`server__tool`), Lauf (Link zum Lauf-Detail `/admin/runs/{id}`), Agent, Subjekt, Auslöser, Key/
  Team/Inhaber, Regel, Einstufung, SHA-256 (kopierbar), Ablauf, Argumente lesbar (JSON);
  „Freigeben …“/„Ablehnen …“ mit Kommentar (Dialog zeigt Argumente und Hash noch einmal). Darf
  die angemeldete Person nicht entscheiden (Vier-Augen-Prinzip, fehlendes Recht), steht statt
  der Buttons der Grund (`decideHint`). Reiter „Erledigt“ als Tabelle, filterbar nach Zustand,
  Detail im Seitenblatt. Direktlink `?id=…` (aus dem Webhook).
- **Einstufung im MCP-Server-Formular:** Quelle und Wirkung als Server-Standard (leer =
  `untrusted` + `write`) und Regeln je Tool-Muster (Glob je Zeile, `!muster`, Quelle und/oder
  Wirkung; erste passende Regel gilt). Tabelle: Spalte „Einstufung“. Transport `builtin`
  wählbar (siehe §8).
- **Tool-Inventar:** Einstufung (`classification`) als Abzeichen bei Gateway-MCP-Tools.
- **Tool-Richtlinien (AIGW-143):** Formular mit Abschnitt „Bedingungen (Lauf-Kontrolle)“:
  `runTainted`, `runSensitive` (egal/ja/nein), `requireRun` (egal / nur ohne / nur mit
  Laufkennung), Wirkung und Quelle der Einstufung (Mehrfachauswahl) und „Wirkt auf“
  (`appliesTo`: LLM-Anfragen, `/mcp`; leer = Standard, §5.1). Tabelle: Abzeichen „wenn …“ und
  `llm`/`mcp`. Beim Bearbeiten wird die geladene Spec übernommen und nur die Formularfelder
  überschrieben – Felder, die das Formular nicht kennt, gehen nicht verloren (vorher fielen
  `when`/`appliesTo` beim Speichern weg). Dasselbe Muster jetzt auch bei MCP-Servern und
  MCP-Freigaben (dort fiel `requireRun` weg; jetzt als Feld „Laufkennung“ schaltbar, Abzeichen
  „nur mit Laufkennung“).
- **Plugin-Bindungen (AIGW-143):** Abschnitt „Wirkt auf“ – LLM-Anfragen oder Tool-Aufrufe über
  `/mcp` (`spec.mcp`) mit Server- und Tool-Mustern je Zeile (`!` = Ausschluss); Hinweis bei
  Plugin-Arten, die auf `/mcp` nicht erlaubt sind; Abzeichen `/mcp …` in der Tabelle.
- **Config-Export:** Art „Tool-Richtlinien“ (`ToolPolicy`) auswählbar. `when`/`appliesTo`,
  `spec.mcp`, `requireRun` und `classification` überstehen Export → Import unverändert (Test
  `phase16_fields_survive_export_and_import`); alles bleibt per Configuration as Code steuerbar.
- **Laufkennung ausstellen (AIGW-143):** Seite „Läufe“, Aktion für alle, die Keys ändern dürfen:
  Team (Filter), API-Key (nur aktive), Agent, Subjekt, Auslöser mit Bezug, vertrauenswürdig
  (Standard/ja/nein), Gültigkeit. Die Kennung wird einmal angezeigt (kopierbar, Schließen erst
  nach Bestätigung) und danach verworfen; der Lauf erscheint sofort in der Liste.
- **Zeitleiste im Lauf-Detail:** Freigabe-Ereignisse (`approval-requested`, `approval-decided`,
  `approval-executed`) mit eigener Farbe und Bezeichnung, Hash/Entscheidung und Sprung zur
  Freigabe (`/admin/approvals?id=…`).

## 12. Offene Punkte

- Laufkennung als Pflicht auch für LLM-Anfragen (je Key/Team).
- `when`-Bedingungen auch für Tools in LLM-Anfragen (Entfernen schreibender Tools bei
  `tainted`).
- Kurzes Zeitfenster zwischen Not-Aus und gleichzeitig ausgestellter Kennung (Ausstellung
  wenige Millisekunden vor dem Not-Aus, Eintrag danach) – Gegenmittel: Key sperren.
- Läufe in GitOps sind bewusst kein Ressourcentyp (Laufzeitdaten); Freigabeanträge ebenso.
- Freigaben: Argumente optional im Webhook (heute bewusst nicht), mehrstufige Freigaben (zwei
  Personen).

## 13. Tests

- `aigw-core`: Signatur (Rundreise, Manipulation, Rotation, Ablauf), Einstufung, Auslöser.
- `aigw-proxy` (Unit): Entscheidung je Profil, Bedingungen, `appliesTo`, Egress-Allowlist.
- `aigw-proxy/tests/mcp.rs`: Ende zu Ende mit Fake-Upstream – Ausstellung, Pflicht,
  `tainted` vor Ausführung, Freigabe ohne Upstream-Aufruf, `sensitive` → egress gesperrt,
  fremder Key/kaputte Kennung, Request-Log mit `run_id`, Webhook-Haken, Sperre auf `/mcp`
  sofort und auf dem LLM-Pfad nach dem Abgleich; Profil `compat` rückwärtskompatibel,
  `requireRun` an der Freigabe.
- `aigw-store/tests/runs.rs` (SQLite, Postgres): Anlegen, Flags, Ereignisse, Zähler,
  Sperren, Not-Aus, Liste/Bereiche/Cursor, Aufräumen, neue Spalten an Ressourcen.
- `aigw-core` (Unit): RFC-8785-Kanonisierung (Beispiele aus dem RFC, UTF-16-Sortierung,
  ECMAScript-Zahlen), SHA-256, Zustände.
- `aigw-store/tests/approvals.rs` (SQLite, Postgres): Wiedererkennen statt Duplikat (auch
  gleichzeitig), Entscheidung nur einmal, Verbrauch genau einmal bei 8 gleichzeitigen Versuchen,
  neuer Antrag danach, Ablehnung wiedererkannt, Ablauf, Ereignisse, Liste/Bereiche/Cursor,
  Aufräumen.
- `aigw-proxy/tests/mcp.rs` (`approval_bound_to_argument_hash_executes_once`): Antrag über
  `/mcp`, gleiche Argumente anders geschrieben → derselbe Antrag, geänderte → neuer, Webhook
  ohne Argumente, Freigabe → genau eine Ausführung mit den gespeicherten Argumenten, danach
  neuer Antrag, Ablehnung mit Kommentar, gesperrter Lauf führt nicht aus, Metriken.
- `aigw-admin/tests/approvals_api.rs` (SQLite, Postgres): Liste/Filter/Cursor, Detail,
  Kommentar-Prüfung, Vier-Augen-Prinzip (Subjekt, Inhaber, Admin-Key als zweite Person),
  `409` bei Doppelentscheidung und gesperrtem Lauf, Audit, Webhook, Metrik.
- `aigw-proxy/tests/mcp.rs` (AIGW-140, `approval_status_*`): Status-Werkzeug sichtbar mit
  fester Einstufung, Hinweis in `approval_required`, Abfrage ohne Argumente, Warten →
  Freigabe weckt sofort, keine Ausführung und kein neuer Antrag durch das Werkzeug, Zeitlimit,
  Ablehnung mit Kommentar, fremder Lauf/fremder Key/unbekannte ID gleich „nicht gefunden“,
  Sperre beendet das Warten; Entscheidung über einen zweiten Store (andere Instanz) weckt über
  die Fallback-Abfrage. `aigw-store/tests/approvals.rs`: Status nur in der Bindung, Weckrufe
  bei Entscheidung und Sperre, Postgres `LISTEN` zwischen zwei Stores. Unit: Eingabe,
  Darstellung, Warteplätze.
- `ui/e2e/tests/aigw132.spec.js`: Antrag über `/mcp` (eingebautes `web_fetch`), Seite
  „Freigaben“ mit Hash und Vier-Augen-Hinweis, Freigabe mit Kommentar, genau einmal
  ausgeführt, „Erledigt“-Filter; Einstufung im MCP-Server-Formular.
- `aigw-admin/tests/runs_api.rs` (SQLite, Postgres): Liste, Detail, Sperren, Audit,
  Prüfungen von `classification`/`when`/`appliesTo`.
- `aigw-store/tests/run_trace.rs` (SQLite-Datei, Postgres): Zeitleiste gemischt und sortiert,
  Anfragen mit Ereignis am Ereignis, unbekannte Ereignisart, Pagination, Filter, `UPDATE` auf
  `run_event` scheitert, Suche nach Zeitraum/Ablehnungen/Agent/Subjekt.
- `aigw-admin/tests/runs_api.rs`: `/trace` (Arten, Request-Details mit Guardrails, Cursor,
  ungültige Art), Export NDJSON/JSON mit Audit, Suche, Rechte (fremdes Team: 404, eigenes Team: lesbar).
- `aigw-observe` (Unit): Lauf-Span, Anfrage-Span und Kind-Span im Trace des Laufs, eingehender
  `traceparent` nur Attribut, Spans ohne Lauf unberührt.
- `aigw-proxy/tests/mcp_guard.rs` (AIGW-134): `pii` auf Argumenten (Upstream sieht
  Platzhalter), Server-/Tool-Muster und Ebene API-Key, LLM-Bindung wirkt nicht auf `/mcp`,
  `prompt-filter` lehnt Argumente ab (kein Upstream-Aufruf), PII-Maskierung des Ergebnisses
  eines `sensitive`-Werkzeugs (Text, Ressource, `structuredContent`), im Profil `compat` aus;
  Injection-Signal setzt `tainted` mit Ereignis, Webhook-Haken und Metrik, Block-Modus und
  Einschränkung auf Herkünfte. Unit: Textstellen/JSON-Pointer, Rückschreiben, Konfiguration.
- `ui/e2e/tests/aigw139.spec.js`: Liste mit Suche und Flags, Detail mit Zeitleiste/Filter/Export/
  Log-Sprung/Trace-ID, Sperren (Wirkung 403) und Not-Aus je Key.

- `crates/aigw/tests/claude_code.rs` (AIGW-137): echtes Binary, Claude-Code-Verhalten über
  HTTP – Laufkennung über `aigw run-token` (Cache, `--include-authorization`), `web_fetch`
  (tainted), Injection-Signal, harmlose Schreibaktion erlaubt, Freigabe durch zweiten
  Menschen und genau eine Ausführung, PII-Maskierung, `sensitive` ⇒ `web_fetch` und
  Egress-`CONNECT` abgelehnt, Not-Aus ⇒ Tool und LLM verweigert, Zeitleiste in Reihenfolge;
  Beispieldateien `config/examples/claude-code/`.

## 14. Traceability (AIGW-139)

Ziel: Ein Agentenlauf ist in **einer** Sicht lückenlos nachvollziehbar – vom Auslöser über jeden
LLM- und Tool-Aufruf bis zur Sperre –, verknüpft über `run_id`. Herkunft: Kundenanforderung
„alle Teile je Lauf verknüpft“.

### 14.1 Datenquellen

| Quelle | Inhalt | Verknüpfung |
|---|---|---|
| `run_event` (append-only) | `issued` (Auslöser), `revoked` (Akteur, Grund, Bereich), `tainted`/`sensitive` (Quelle: Server/Tool, `trigger`, `egress`), `denied` (Entscheidung, Regel, Einstufung, Zustand), `tool-call` (Einstufung, Ergebnis), `egress` (Ziel, Entscheidung, Bytes, Dauer), künftige Arten (Freigaben AIGW-132) | `run_id`; `request_id` → Request-Log |
| Request-Log | LLM-Aufrufe: Modell, Anbieter, Tokens, Kosten, Guardrail-Treffer, Status, Dauer; MCP-Aufrufe: Status, Dauer, Fehlerklasse | `request_log.run_id` |
| Egress-Proxy | je Verbindung ein `egress`-Ereignis (seit AIGW-138, über `RunControl::record`) | `run_id` aus der Laufkennung im `Proxy-Authorization` |

Die Zeitleiste mischt beide Tabellen nach (Zeit, ID) – beide IDs sind UUIDv7. Eine Anfrage, auf die
ein Ereignis verweist (`tool-call`, `denied`, Zustandswechsel), erscheint **nicht** einzeln,
sondern hängt als `request` am Ereignis (so steht ein Tool-Aufruf mit Einstufung, Ergebnis **und**
Dauer in einer Zeile). Übrige Anfragen erscheinen als Art `llm` bzw. `mcp` (MCP-Anfrage ohne
Tool-Ereignis, z. B. unbekanntes Tool oder Limit).

**Unbekannte Arten:** Die Zeitleiste liest die Art als Text. Arten, die eine neuere Version
schreibt (z. B. Freigaben), erscheinen unverändert mit ihren Metadaten (`data`) und werden in der
UI generisch dargestellt (Art als Badge, Metadaten als Schlüssel/Wert). Das bisherige Detail
`GET /runs/{id}` überspringt sie (Typ `RunEventKind`).

### 14.2 Admin-API

- `GET /admin/api/v1/runs/{id}/trace?kind=&limit=&cursor=` → `{run, items, nextCursor}`.
  `run` enthält `traceId`. `items[]` (`RunTraceEntry`): `id`, `runId`, `at`, `kind`, `source`
  (`event` | `request-log`), `server`, `tool`, `requestId`, `actor`, `data`, `request`
  (`RequestLogItem` wie im Log-Explorer; Client-Adresse nur für `admin`/`auditor`).
  `kind`: Komma-Liste der Ereignisarten sowie `llm`, `mcp`; ohne Angabe alle.
- `GET /admin/api/v1/runs/{id}/trace/export?format=ndjson|json&kind=` – Datei
  (`Content-Disposition: attachment`), höchstens 100 000 Einträge (`truncated`). NDJSON: erste
  Zeile `kind: run` mit dem Lauf in `data.run`, dann je Zeile ein Eintrag – jede Zeile trägt
  `runId` (für SIEM). Jeder Export steht im Audit-Log (`kind: run`, `action: export`, Format,
  Arten, Anzahl).
- Suche der Läufe (`GET /runs`): zusätzlich `from`/`to` (Ausstellung) und `denied`;
  „alle Läufe zu Story X“ = `triggerRef=OPS-1234` bzw. Präfix `triggerRef=OPS-*`.
- **Rechte wie Logs:** Lesen darf jede Rolle im Bereich des Laufs (Team bzw. Organisation des
  Keys); fremde Läufe sind `404`. Anfragen im Request-Log werden zusätzlich je Zeile gegen den
  Bereich geprüft. Export = Leserecht (auditiert).

### 14.3 OpenTelemetry: ein Trace je Lauf

- **Trace-ID = `run_id`** (16 Byte, 32 Hex-Zeichen ohne Bindestriche,
  `aigw_core::runs::run_trace_id`). Jede Instanz bildet denselben Trace ohne Abstimmung; ein
  SIEM oder das Audit-Log eines Zielsystems findet den Lauf über die `run_id` direkt als Trace.
- **Lauf-Span** (Wurzel, Name `run`): bei der Ausstellung (`POST /v1/runs`), Span-ID = untere
  8 Byte der `run_id` (`run_span_id`), Attribute `aigw.run_id`, `aigw.api_key_id`,
  `aigw.team_id`, `aigw.run.agent`, `aigw.run.subject`, `aigw.run.trigger.*`,
  `aigw.run.expires_at`.
- **Kinder:** Wurzel-Span jeder LLM-Anfrage (`chat`, `embeddings` …) und jedes
  `/mcp tools/call` mit gültig signierter Laufkennung, Span `egress` je Proxy-Verbindung, Span
  `run.revoke` je Sperre (Admin-API). Darunter wie bisher `auth`, `route`, Upstream-Versuche.
  Alle tragen `aigw.run_id`.
- Der Wurzel-Span entsteht vor der Schlüsselprüfung; deshalb entscheidet die **Signatur und
  Gültigkeit** der Kennung (ohne Datenbank) über die Zuordnung. Eine danach abgewiesene Anfrage
  (gesperrt, fremder Key) erscheint mit Fehlerstatus im Lauf-Trace – als Nachweis des Versuchs.
- Ein eingehender `traceparent` gilt mit Laufkennung nicht als Eltern-Kontext, sondern steht als
  Attribut `aigw.client.traceparent` am Span (Abgleich mit dem Trace des Clients).
- Sampling nach Trace-ID (`sampling_ratio`) – für alle Spans eines Laufs auf allen Instanzen
  gleich (ganz oder gar nicht).
- Schalter `observe.otlp.traces.per_run` (Standard `true`); `false` = bisheriges Verhalten, nur
  das Attribut `aigw.run_id`.
- Grenze: Der Lauf-Span ist kurz (Ausstellung); seine Kinder liegen über die ganze Laufzeit
  verteilt. Tracing-Backends zeigen den Lauf trotzdem als einen Trace.

### 14.4 Aufbewahrung und Unveränderlichkeit

`run_event` ist append-only (§6, Trigger). Aufbewahrung über `runs.retention_days` (Standard 30
Tage nach Ablauf, `0` = unbegrenzt); das Request-Log hat seine eigene Frist
(`observe.retention.request_log_days`) – ist eine Anfrage schon gelöscht, bleibt das Ereignis
ohne `request` in der Zeitleiste.

### 14.5 UI

- **Läufe** (`/runs`, Navigation „Beobachten“): Liste mit Suche (Auslöser-Bezug mit Präfix `*`,
  Agent, Subjekt, Key), Filter Zustand, Flags (`tainted`, `sensitive`, mit Ablehnungen),
  Zeitraum; Team aus dem Kontext. Zustand aktiv/gesperrt/abgelaufen und Flags als Badges.
  Sperren je Lauf und **Not-Aus** je Key/Team mit Bestätigung (nur mit Schreibrecht).
- **Lauf-Detail** (`/runs/{id}`): Reiter Zeitleiste (Einträge farbig nach Art, Filter, Sprung
  zum Log-Detail, Taint-Quellen und Ablehnungen hervorgehoben, „Weitere laden“, Export NDJSON/
  JSON) und Übersicht (IDs, Trace-ID zum Kopieren, Auslöser, Zustand mit Taint-Quellen).
- Log-Explorer: Suchfeld „Lauf“ (`runId`).


## 15. Laufzeit-Einstellungen als Ressourcen (AIGW-144)

Einstellungen der Lauf-Kontrolle und der Werkzeuge standen bisher nur in der
Startkonfiguration. Drei Ressourcen (`aigw/v1alpha1`, Migration 0020) machen sie in der Admin-UI,
über die Admin-API und per GitOps änderbar – **ohne Neustart und auf allen Instanzen** (Snapshot
und Reloader wie bei jeder Ressource: In-Prozess-Commit, Postgres `NOTIFY`, Abfrage
`store.reload_poll_secs`). Audit je Objekt, `If-Match`, Export/Apply, Modus „nur YAML“ wie gehabt.

### 15.1 `GatewaySettings` (E31)

Genau ein Objekt mit dem Namen `default` (andere Namen: `422`). Jedes Feld ist optional; ein
gesetztes Feld überschreibt den Startwert, ein leeres („Zurücksetzen“) lässt den Startwert
gelten. Vorrang, von schwach nach stark:

1. eingebauter Standardwert,
2. YAML-Datei (`aigw serve --config`),
3. Umgebungsvariable `AIGW_<ABSCHNITT>__<FELD>` (z. B. `AIGW_RUNS__APPROVAL_TTL_SECS=600`),
4. gesetztes Feld der Ressource `GatewaySettings`.

Geprüft wird mit **denselben Grenzen wie beim Start** (`RunsConfig::validate`,
`McpBuiltinConfig::validate`, Plugin-Konfiguration von `pii`); ungültige Werte → `422` bzw.
Fehler im GitOps-Plan.

| Feld (Ressource) | Startwert (YAML) |
|---|---|
| `runs.profile` | `runs.profile` |
| `runs.approvalTtlSecs` | `runs.approval_ttl_secs` |
| `runs.retentionDays` | `runs.retention_days` |
| `runs.taintedWrite` | `runs.rules.tainted_write` |
| `mcpGuard.sensitivePii.{enabled,config}` | `mcp.guard.sensitive_pii.*` |
| `mcpGuard.injection.{enabled,action,sources}` | `mcp.guard.injection.*` |
| `webFetch.{enabled,allowDomains,denyDomains,allowWhenSensitive,allowHttp,ports,timeoutSecs,maxResponseBytes,maxOutputChars,maxRedirects,contentTypes,userAgent}` | `mcp.builtin.web_fetch.*` |
| `approvalStatus.{enabled,maxWaitSecs}` | `mcp.builtin.approval_status.*` |
| `traces.perRun` | `observe.otlp.traces.per_run` |

Abgeleitete Werte folgen dem wirksamen Profil: Setzt die Ressource `runs.profile: strict` und
lässt `taintedWrite` leer, gilt die Regel (wie in YAML ohne `rules.tainted_write`). Dasselbe
gilt für `mcp.guard.sensitive_pii` und `runs.require_run`.

`GET /admin/api/v1/gateway-settings:effective` liefert je Feld Pfad, YAML-Schlüssel, YAML-Wert,
gesetzten Wert, wirksamen Wert und Herkunft (`yaml`/`resource`) sowie die Liste der nur mit
Neustart änderbaren Startwerte. Die UI (Einstellungen → „Lauf-Kontrolle & Werkzeuge“) zeigt das
je Feld mit „Ändern“ und „Zurücksetzen auf YAML“.

Übernahme im Prozess: Ein Task hört auf neue Snapshots und setzt bei Änderungen die wirksamen
Werte in Lauf-Kontrolle (`RunService::set_settings`), Prüfung auf `/mcp`
(`McpGuard::reconfigure`), eingebaute Werkzeuge (`McpGateway::set_builtins`, Clients erhalten
`notifications/tools/list_changed`) und Tracer (`TraceActivator::set_per_run`). Laufende Aufrufe
behalten die Einstellungen, mit denen sie begonnen haben.

**Bewusst nicht in der Ressource** (Startkonfiguration, Neustart; seit AIGW-145 großteils als
Startup-Override in der UI änderbar, siehe §16):
`runs.enabled`, `runs.default_ttl_secs`, `runs.max_ttl_secs`, `runs.sync_interval_ms`,
`runs.require_run`, `runs.rules.sensitive_egress`,
`mcp.builtin.web_fetch.allow_private_targets` (SSRF-Ausnahmen bleiben Betreiberentscheidung),
`mcp.builtin.approval_status.{max_waiters,max_waiters_per_key,poll_interval_ms}` (Semaphore
beim Start), `egress.{enabled,listen,ports,internal,allow_private,sni,max_*,*_timeout_secs}`,
`events.{queue_capacity,concurrency,retry_*,dedup}`, `observe.otlp.*` außer `traces.per_run`.

### 15.2 `EgressPolicy` (E32)

Zusätzliche Allow-/Denylisten des Egress-Proxys (§8a) je Ebene `global`, `organization`, `team`
oder `api-key` (`scope`, wie Tool-Richtlinien; `model-group` → `422`). Muster wie `egress.allow`
(Glob, `validate_pattern`). Entscheidung je Verbindung:

1. Port in `egress.ports` (nur YAML),
2. **ein `deny` aus irgendeiner Quelle** – YAML global/Team/Key oder Ressource
   global/Organisation/Team/Key – lehnt ab (`excluded`),
3. sonst genügt ein `allow` aus irgendeiner Quelle,
4. Lauf `sensitive` → nur `egress.internal`.

Ressourcen erweitern also die YAML-Listen; sie können eine YAML-Sperre nicht aufheben, wohl aber
ein YAML-`allow` durch ein eigenes `deny` überstimmen. Deaktivierte Regeln (`enabled: false`)
wirken nicht. Der Snapshot hält einen vorberechneten Index (`Snapshot.egress_policies`); der
Proxy liest ihn je Verbindung (`PolicySource`). Löschen des Ziels (Organisation, Team, Key)
löscht seine Regeln mit. Rechte: `global` nur globaler `admin`; `organization` auch `org-admin`
der Organisation; `team` auch `team-admin` des Teams; `api-key` wie der Key. Lesen: jede wirksame
Rolle (wie Tool-Richtlinien). Listener, Ports und Anmeldung des Proxys bleiben YAML.

### 15.3 `Webhook` (E33)

Ereignis-Empfänger als Ressource, zusätzlich zu `events.webhooks` (beide gelten). Felder: `url`
(SSRF-Prüfung wie Deployments beim Schreiben und nach der Namensauflösung beim Senden),
`events` (Typen, `präfix.*`, `*`; leer = alle), `secret: {secret, field?}` (Verweis auf ein
`Secret`, Standardfeld `value` – nie ein Wert in Ressource, Audit oder Export; das Secret kann
per GitOps aus `valueFrom.env`/`file` kommen), `enabled`, `timeoutMs` (100–60 000, Standard
5 000), `maxAttempts` (1–20, Standard 6), `description`. Ein `Secret` mit Webhook-Verweis lässt
sich nicht löschen. Bekannte Ereignisse: `budget.warning`, `budget.exhausted`, `tool.changed`,
`tool.suspicious`, `run.policy_denied`, `run.injection_signal`, `approval.requested`,
`approval.decided`, `webhook.test`.

Der Ereignis-Dispatcher läuft jetzt immer (auch ohne `events.webhooks`) und fragt je Ereignis
die Empfänger aus dem Snapshot ab (zwischengespeichert je Version; Geheimnis bei jedem Versand
aus dem Snapshot – Rotation ohne Neustart). Signatur, Wiederholung, Dead Letter und
Deduplizierung wie bei YAML-Webhooks.

- `GET /admin/api/v1/webhooks:config` – Empfänger aus `events.webhooks` (Name, URL, Ereignisse,
  Art der Geheimnisquelle; nie Werte oder Variablennamen) und bekannte Ereignistypen. Die UI
  zeigt sie als „aus Konfigurationsdatei, nur lesbar“.
- `POST /admin/api/v1/webhooks/{name}/test` – sendet `webhook.test` genau einmal (auch an
  deaktivierte), Antwort `{ok, status, error, signed, durationMs}`. Kein Schreibzugriff: auch
  im Modus „nur YAML“ erlaubt.

Rechte: `GatewaySettings` und `Webhook` lesen/schreiben nur globale Rollen (`admin` schreibt).

### 15.4 Tests

`aigw-core` (Anwenden, Feldansicht, Grenzen), `aigw-egress` (`decide_with`: Vereinigung,
Vorrang `deny`), `aigw-webhook` (Empfänger zur Laufzeit, Signatur über Secret-Verweis,
Testversand, SSRF), `aigw-store` (GitOps-Manifeste, Export ohne Geheimnis, inkrementell =
vollständig, Kaskade, Vorrang Umgebungsvariable/YAML/Ressource; SQLite + Postgres),
`aigw-admin` (CRUD, Prüfungen, Rechte, Audit ohne Geheimnis, Nur-YAML, zweite Instanz mit
eigenem Reloader; SQLite + Postgres), Binary (Übernahme ohne Neustart und Zurücksetzen), e2e
(`ui/e2e/tests/aigw144.spec.js`).

## 16. Startkonfiguration und Startup-Overrides (AIGW-145)

Die neustartpflichtigen Werte aus §15.1 („bewusst nicht in der Ressource“) lassen sich in der
Admin-UI (Einstellungen → „Startkonfiguration“) als **Startup-Override** ändern; sie gelten ab
dem nächsten Start jeder Instanz. Ausgenommen bleibt
`mcp.builtin.web_fetch.allow_private_targets` (E31). Anders als bei `GatewaySettings` hat
**Configuration as Code Vorrang**: per YAML oder `AIGW_…` gesetzte Startwerte gewinnen über
Overrides und sind in der UI „durch Deployment festgelegt“ (E34). Ungültige Overrides führen nie
zum Startabbruch (Start mit YAML-Werten, Warnung in Log, Metrik und UI). Einzelheiten, Feldliste
und Redaktion der Anzeige: [konfiguration.md](../betrieb/konfiguration.md#startkonfiguration-in-der-admin-ui-aigw-145).

## 17. Automatische Läufe (AIGW-163)

Bisher entstand ein Lauf nur mit ausdrücklicher Laufkennung (`POST /v1/runs`, Header
`x-aigw-run`). Anwendungen, die das Gateway einfach nutzen, tauchten unter „Läufe“ nicht auf.
Seit AIGW-163 legt das Gateway für solche Aufrufe selbst einen **beobachteten Lauf** an
(Entscheidung E52).

### 17.1 Zuordnung

| Aufruf | Zuordnung (`session_kind`) | Kennung |
|---|---|---|
| `/mcp tools/call` | `mcp-session` | Header `Mcp-Session-Id` |
| LLM-Endpunkte (Chat, Messages, Responses) | `conversation` | Header `x-aigw-session` bzw. `x-session-id`, sonst `metadata.session_id\|conversation_id\|thread_id`, sonst OpenAI `user` bzw. Anthropic `metadata.user_id` |
| sonst (auch Embeddings, Bilder, Audio) | `client` | Key + Client (`tools.client_headers`, sonst `user-agent`) |

- Gleiche Kennung desselben Keys → derselbe Lauf, bis `runs.auto_idle_secs` (Standard 1800 s,
  60 s – 24 h) lang kein Aufruf kam; danach beginnt der nächste Aufruf einen neuen Lauf.
- Ohne API-Key (z. B. `AllowAll`) und im Playground der Admin-UI entsteht kein Auto-Lauf.
- Bei `/mcp` entsteht der Lauf erst mit dem ersten `tools/call` (nicht schon bei
  `initialize`/`tools/list`).

### 17.2 Hot Path und Mehrinstanzbetrieb

- Die Zuordnung Kennung → Lauf liegt im Speicher der Instanz (höchstens 100 000 aktive
  Auto-Läufe, darüber gezählt in `aigw_runs_auto_dropped_total`).
- Angelegt bzw. verlängert wird **gepuffert** mit dem Abgleich (`RunService::sync`, Takt
  `runs.sync_interval_ms`): `upsert_auto_runs` vor den Zählern und Ereignissen derselben Runde
  (Fremdschlüssel). `expires_at` = letzter Aufruf + Leerlauf und wird nur verlängert.
- Lauf-ID: UUIDv7-Form mit dem Beginn des Leerlauf-Fensters als Zeitstempel und BLAKE3 aus
  Key, Art, Kennung und Fenster. Sehen zwei Instanzen dieselbe Session im selben Fenster zuerst,
  kommen sie auf dieselbe ID (Upsert, erste Zeile gewinnt). Beginnt eine zweite Instanz erst in
  einem späteren Fenster, entsteht ein zweiter Lauf – mit Sticky Sessions (MCP ohnehin üblich)
  tritt das nicht auf.

### 17.3 Abgrenzung zu ausgestellten Läufen

Auto-Läufe sind **reine Beobachtung**:

- Keine Flags (`tainted`/`sensitive`), keine Regeln auf den Laufzustand – `RunFacts` bleibt
  `NONE`, Entscheidungen sind unverändert.
- `require_run` (Profil `strict`, `McpGrant.requireRun`) gilt weiterhin als **nicht erfüllt**.
- Nicht sperrbar: `POST /admin/api/v1/runs/{id}/revoke` → `409`; der Not-Aus
  (`runs:revoke-all`) lässt sie aus. Wirksam bleiben Key sperren und Tool-Richtlinien.
- Ablehnungen stehen in der Zeitleiste und im Zähler des Auto-Laufs; der Webhook
  `run.policy_denied` trägt weiter nur die ID eines ausgestellten Laufs.
- Kein eigener Trace je Lauf (E17 gilt nur mit Laufkennung); die `run_id` steht aber im
  Request-Log und als `aigw.run_id` am Span.

### 17.4 Datenmodell (Migration 0027)

`run.origin` (`token` | `auto`, Bestand `token`), `run.session_kind`, `run.session_ref`
(16 Hex-Zeichen eines Hashes – nie die Session-ID oder Nutzerkennung selbst), Index
`(origin, created_at)`. Auto-Läufe nutzen `agent` für den Client, `trigger_kind = manual`,
`trigger_trusted = true`. Aufbewahrung wie alle Läufe (`runs.retention_days`).

### 17.5 Admin-API und UI

- `GET /admin/api/v1/runs?origin=auto|token`; `Run` enthält `origin`, `sessionKind`,
  `sessionRef`.
- UI „Läufe“: Badge „auto“, Filter „Herkunft“, Spalte „Auslöser / Session“, kein „Sperren“ für
  Auto-Läufe. Liste und Zeitleiste eines aktiven Laufs aktualisieren sich live (Polling alle
  5 s bei sichtbarem Tab, abschaltbar über „Live“).

### 17.6 Konfiguration

```yaml
runs:
  auto: session          # session (Standard) | off
  auto_idle_secs: 1800   # Leerlauf bis zum Ende eines automatischen Laufs (60–86400)
```

Umgebung `AIGW_RUNS__AUTO`, `AIGW_RUNS__AUTO_IDLE_SECS`; beide auch als Startup-Override in der
Admin-UI (neustartpflichtig, §16).

### 17.7 Metriken und Tests

Metriken `aigw_runs_auto_started_total`, `aigw_runs_auto_dropped_total`, `aigw_runs_auto_active`.
Tests: `aigw-store` (`tests/run_auto.rs`: Upsert, Ablauf nur verlängert, Filter, Not-Aus,
Aufräumen; SQLite + Postgres), `aigw-proxy` (Zuordnung, deterministische ID, Leerlauf,
gepuffertes Schreiben; `tests/mcp.rs` `auto_runs_per_mcp_session`), `aigw-admin`
(`auto_runs_listed_and_not_revocable`), e2e `ui/e2e/tests/aigw163.spec.js`.
