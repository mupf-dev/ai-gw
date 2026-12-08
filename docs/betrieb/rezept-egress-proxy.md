# Rezept: Egress-Proxy für Agenten und Sandboxes

AIGW-138 · Konzept: [19-lauf-kontrolle.md](../konzept/19-lauf-kontrolle.md#egress-proxy-aigw-138)

Ziel: Agenten (z. B. Claude Code in einer Sandbox) erreichen nach außen nur drei Dinge –
**Egress-Proxy, LLM-Gateway, Tool-Gateway**. Alles andere (Paketquellen, git, Downloads) geht
über den Proxy und dessen Allowlist; jede Verbindung ist einem Key (später: Lauf) zugeordnet
und protokolliert.

## 1. Gateway konfigurieren

```yaml
egress:
  enabled: true
  listen: 0.0.0.0:4003
  ports: [443, 80]
  allow:                       # global; Standard ohne Einträge: alles verboten
    - github.com
    - "*.github.com"
    - "*.githubusercontent.com"
    - registry.npmjs.org
    - pypi.org
    - files.pythonhosted.org
    - static.crates.io
    - index.crates.io
  deny:
    - gist.github.com          # Ausschluss gewinnt immer
  teams:
    data-science:
      allow: [huggingface.co, "*.hf.co"]
  keys:
    ci-runner:
      allow: [registry-1.docker.io, auth.docker.io, production.cloudflare.docker.com]
  internal: ["*.intern.example"]   # Abflusssperre für sensible Läufe (mit Laufkennung)
  sni: require
  max_tunnels_per_key: 64
  idle_timeout_secs: 300
  max_duration_secs: 3600
```

Prüfen: `aigw config check --config aigw.yaml`. Der Proxy nutzt die API-Keys der Datenebene;
für Agenten einen eigenen Key (z. B. `agent-sandbox`) anlegen.

**Listen ohne Neustart ergänzen (AIGW-144):** Ressource `EgressPolicy` (UI „Egress“, Admin-API
`/egress-policies` oder GitOps) je Ebene global, Organisation, Team oder Key. Sie gilt
zusätzlich zu den Listen oben; ein `deny` aus irgendeiner Quelle (YAML oder Ressource) gewinnt
immer, sonst genügt ein `allow`. Team-Admins pflegen die Regeln ihres Teams selbst. Listener,
Ports, Anmeldung und `internal` bleiben in der Startkonfiguration.

```yaml
apiVersion: aigw/v1alpha1
kind: EgressPolicy
metadata: {name: data-science-hf}
spec:
  scope: {level: team, target: data-science}
  allow: [huggingface.co, "*.hf.co"]
  deny: [gist.github.com]
```

## 2. Firewall der Sandbox

Ausgehend erlauben: Gateway-Host Port `4000` (LLM), Port des Tool-Gateways (gleich `4000`,
`/mcp`, bzw. eigene Instanz) und `4003` (Egress). Alles andere sperren – inklusive DNS nach
außen, wenn möglich (der Proxy löst Namen selbst auf).

## 3. Clients

Allgemein (curl, npm, pip, git, Go, Rust/cargo, Python requests, Node ≥ 24 mit
`NODE_USE_ENV_PROXY=1`):

```sh
export HTTPS_PROXY="http://agent:${AIGW_KEY}@gateway.intern:4003"
export HTTP_PROXY="$HTTPS_PROXY"
export NO_PROXY="gateway.intern,localhost,127.0.0.1"   # LLM-/Tool-Gateway direkt
```

| Client | Hinweis |
|---|---|
| **Claude Code** | Liest `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` (auch über `env` in `settings.json`). `ANTHROPIC_BASE_URL` auf das LLM-Gateway zeigen lassen und dessen Host in `NO_PROXY` aufnehmen. Mit gesetztem `HTTPS_PROXY` prüft die Sandbox von Claude Code erst ihre `allowedDomains` und tunnelt erlaubte Verbindungen dann über diesen Proxy (Basic-Auth in der URL) – zwei Allowlists hintereinander. Vollständig: [rezept-claude-code.md](rezept-claude-code.md). `NODE_EXTRA_CA_CERTS` ist **nur** bei TLS-Inspektion nötig (noch nicht umgesetzt). |
| **npm/pnpm/yarn** | `HTTPS_PROXY` genügt; alternativ `npm config set proxy/https-proxy`. |
| **pip/uv** | `HTTPS_PROXY` genügt; `pip --proxy` ebenso. |
| **git** | `HTTPS_PROXY` oder `git config --global http.proxy http://agent:KEY@gateway.intern:4003`. git über SSH (Port 22) geht nicht über den Proxy – HTTPS-Remotes verwenden. |
| **curl** | `curl -x http://agent:KEY@gateway.intern:4003 https://…` oder ENV. |
| **docker** | Daemon: `/etc/systemd/system/docker.service.d/proxy.conf` mit `Environment=HTTPS_PROXY=…`; Builds: `--build-arg HTTPS_PROXY=…`. Registry-Hosts in die Allowlist. |

Der Key steht in der Proxy-URL im Klartext in der Umgebung des Agenten – wie beim LLM-Key.
Später ersetzt ein kurzlebiges **Run-Token** (Laufkennung, AIGW-129) den Key.

## 4. Fehlersuche

| Antwort | Ursache |
|---|---|
| `407` | Keine/ungültige `Proxy-Authorization` (Key unbekannt, gesperrt, abgelaufen). |
| `403` + `x-aigw-egress-decision: not_allowed` | Kein `allow`-Muster passt. |
| `403 excluded` / `port` / `ssrf` | `deny`-Muster, Port nicht in `egress.ports`, privates Ziel ohne `egress.allow_private`. |
| `403 run_sensitive` | Lauf ist sensibel, Ziel nicht in `egress.internal`. |
| `429 limit` | `max_tunnels_per_key` erreicht. |
| `502`/`504` | Ziel nicht erreichbar / Zeitlimit beim Verbindungsaufbau. |
| Tunnel bricht direkt nach `200` ab | SNI passt nicht zum CONNECT-Ziel oder kein TLS im Tunnel (`sni: require`); Log `Egress: Tunnel wegen SNI geschlossen`. |

Log: Ziel `aigw::egress`, eine Zeile je Verbindung. Metriken: `aigw_egress_*` unter
`/metrics` der Steuerebene.
