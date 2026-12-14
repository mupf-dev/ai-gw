# Betriebshandbuch

Stand: 0.1.0 (MVP) · Zielgruppe: Betrieb/Plattform-Teams

| Dokument | Inhalt |
|---|---|
| [installation.md](installation.md) | Release-Artefakte, Binary, Container-Image, Docker Compose, Kubernetes, Image-Größe, Multi-Arch |
| [helm.md](helm.md) | Helm-Chart: Werte, Secrets, SQLite vs. Postgres, Ingress, ServiceMonitor, Prüfung |
| [release.md](release.md) | Release erstellen (Maintainer): Vorbereitung, Probelauf, Tag, Nacharbeiten |
| [konfiguration.md](konfiguration.md) | Startkonfiguration (YAML + `AIGW_<ABSCHNITT>__<FELD>`), Prüfen, Beispiele, Master-Key und Rotation, GitOps-Grenzen |
| [datenhaltung.md](datenhaltung.md) | SQLite vs. Postgres, Zähler-Backends/Redis, mehrere Instanzen (HA), Backup/Restore, Upgrade und Migrationen |
| [monitoring.md](monitoring.md) | Health-Endpunkte, Prometheus-Metriken, OpenTelemetry (Traces/Logs), Request-Log |
| [oidc.md](oidc.md) | Anmeldung an Admin-UI/-API über OIDC (Microsoft Entra ID, Keycloak), Rollen |
| [fehlersuche.md](fehlersuche.md) | Häufige Fehlerbilder und Diagnose |
| [haertung.md](haertung.md) | Härtung und sicherer Betrieb (aus dem Sicherheitsreview) |
| [leistung.md](leistung.md) | Last- und Latenzmessungen, Empfehlungen für Lastbetrieb |
| [mcp-anmeldung.md](mcp-anmeldung.md) | MCP-Upstream-Anmeldung: Anmeldeprofile (static, OAuth Client Credentials, Entra, Managed Identity), Bindungen je Organisation/Team/Key, `mcp.auth.token_targets`, Fehlerbilder, Metriken |
| [rezept-claude-code.md](rezept-claude-code.md) | Rezept: Claude Code über SymphonAI – LLM-Gateway, Tool-Gateway mit Laufkennung (`headersHelper`), Egress-Proxy, Freigaben, Not-Aus, Nachvollziehbarkeit |
| [rezept-maid.md](rezept-maid.md) | Rezept: KI-Desktop (MAID) über SymphonAI – LiteLLM-kompatible Modellliste (`/model_group/info`), Kosten-Header, Tags, Läufe je Unterhaltung, Grenzen |
| [rezept-egress-proxy.md](rezept-egress-proxy.md) | Rezept: Egress-Proxy für Agenten/Sandboxes (Allowlist, Firewall, Claude Code, npm/pip/git/curl/docker) |
| [rezept-accounts-rotieren.md](rezept-accounts-rotieren.md) | Rezept: mehrere Anbieter-Accounts mit Budget je Deployment nacheinander oder verteilt nutzen |
| [sicherheitsreview.md](sicherheitsreview.md) | Befunde des Sicherheitsreviews (AIGW-58) |

Schnellstart mit Docker: [README](../../README.md#schnellstart-mit-docker).

Architektur und Begriffe (Modellgruppe, Deployment, Snapshot, Plugin-Kette …):
[docs/konzept/01-architektur.md](../konzept/01-architektur.md).
