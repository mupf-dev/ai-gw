# 04 – UX-Konzept und Design-System der Admin-UI

> Status: **Entwurf zur Abnahme** (AIGW-48, Verwaltungsseiten AIGW-49, Nacharbeiten AIGW-77) · Stand: 2026-11-13 · Grundlage: cloud-project-Portal, Variante C
> „Technisch“ (CLOU-106), Vorbild Cloudflare-Dashboard · Umsetzung: `ui/` (Svelte 5, Vite, Bits UI, Tailwind 4)
>
> Designfragen D1–D11 sind entschieden (§9); D7–D11 sind mit AIGW-77 umgesetzt (§5.6), D12 mit AIGW-74. Ältere Hinweise auf
> „umschaltbare Alternativen“ betreffen nur noch das Farbschema; die Musterseiten zeigen jeweils den Vorschlag, Alternativen sind umschaltbar.

## 1. Ziel und Prinzipien

Die Admin-UI soll sich wie ein hochwertiges SaaS-Produkt anfühlen (Cloudflare, Vercel, Portkey), nicht wie ein
technisches Konfigurationsformular. Inhaltlich orientiert sie sich an LiteLLM Admin UI, Kong Konnect AI Gateway,
Azure API Management/AI Foundry, Portkey und Cloudflare AI Gateway.

1. **Übersicht zuerst.** Jede Bereichsseite beginnt mit dem Zustand (Kennzahlen, Status), dann folgt die Liste,
   dann das Detail. Zahlen immer mit Einheit und Vergleich (Vorperiode).
2. **Ruhig und dicht.** Neutrale Flächen, eine Akzentfarbe nur für Aktion/Auswahl, Statusfarben nur für Status.
   14-px-Grundschrift, 4-px-Raster, kleine Radien (Variante C). Tabellen sind das Hauptwerkzeug.
3. **Detail ohne Kontextverlust.** Details als Sheet (Seitenpanel) oder Master/Detail statt Seitenwechsel; Dialoge
   nur für Bestätigungen und kurze Formulare.
4. **Sicher by Design.** Secrets werden genau einmal im Klartext gezeigt; destruktive Aktionen brauchen Bestätigung
   mit Klartext-Folgen; Mock-Daten sind immer sichtbar gekennzeichnet.
5. **Barrierefrei.** Bits UI für alle komplexen Widgets (Fokusfalle, Tastatur, ARIA); Status nie nur über Farbe
   (immer Text/Icon); Fokus-Ring über Token; `prefers-reduced-motion` schaltet Bewegung ab.
6. **Strikte CSP ohne Ausnahme.** Keine Inline-Skripte/-Styles, keine externen Fonts/CDNs; Geometrie über
   SVG-Attribute oder CSSOM (siehe §7).
7. **Alles per Tastatur.** Befehlspalette (⌘K/Strg+K) für Navigation und häufige Aktionen.

## 2. Design-Tokens

Quelle: `ui/src/styles/tokens.css` (Tailwind-4-`@theme`). Die Standardpalette von Tailwind ist abgeschaltet
(`--color-*: initial`), es gibt nur semantische Tokens. Aus Variante C übernommen: neutrale Flächen, Radien,
Monospace für Zahlen in Tabellen, dunkle Seitenleiste auch im Hellmodus; für SymphonAI eigenständig benannt
(Utilities `bg-surface`, `text-fg-muted`, `border-line`, `bg-accent` …).

### 2.1 Farben (hell / dunkel)

| Token | Hell | Dunkel | Verwendung |
|---|---|---|---|
| `bg` | `#f1f3f5` | `#0a0c0f` | Seitenhintergrund |
| `surface` / `surface-2` / `surface-hover` | `#ffffff` / `#edf0f3` / `#e5e9ed` | `#111418` / `#171b20` / `#1d2228` | Karten, Tabellenkopf, Hover |
| `line` / `line-strong` | `#d6dbe1` / `#7b8592` | `#242a32` / `#66717e` | Ränder, Eingabe-Hover |
| `fg` / `fg-muted` / `fg-subtle` | `#101418` / `#505965` / `#6b7480` | `#e1e6eb` / `#98a2ae` / `#7f8995` | Text |
| `accent` (+ `-hover`, `on-accent`, `accent-text`, `accent-soft`, `accent-soft-fg`, `focus`) | `#5b45d6` | `#9d8cff` | Primäraktion, Auswahl, Fokus |
| `success` / `warning` / `danger` / `info` / `neutral` (je `-bg`, `-fg`) | z. B. `#e5f4ea`/`#17652f` | `#143120`/`#86dba0` | nur Status |
| `sidebar`, `sidebar-line` | `#0c0e11` | `#0c0e11` | Seitenleiste (immer dunkel) |
| `code`, `code-fg`, `code-*` | `#0e1115` | `#0b0c0e` | Code-/Key-Anzeige (immer dunkel) |
| `chart-1` … `chart-6` | `#2a78d6` `#eb6834` `#1baf7a` `#eda100` `#e87ba4` `#6250d6` | `#3987e5` `#d95926` `#199e70` `#c98500` `#d55181` `#9085e9` | Diagramm-Serien, feste Reihenfolge |

Hell/Dunkel: helle Werte im `@theme`, dunkle als Block für `<html data-theme="dark">` **und** für Teilbäume mit
`.scheme-dark` (Seitenleiste, Code). Bewusst ohne `light-dark()`, weil Lightning CSS es für ältere Browser durch am
`<html>` aufgelöste Variablen ersetzt – dunkle Teilbäume im Hellmodus funktionierten damit nicht (im Browser geprüft).

Diagrammfarben: kategoriale Reihenfolge ist fest (nie zyklisch, nie nach Rang), Statusfarben sind keine Serien;
eine Serie = eine Achse, Kreuz + Tooltip beim Überfahren, Bildschirmleser-Zusammenfassung (min/max/zuletzt).

### 2.2 Typografie, Abstände, Radien, Schatten, Bewegung

| Kategorie | Werte |
|---|---|
| Schrift | Systemschriften (`system-ui …`), Monospace `ui-monospace …`; keine Webfonts (CSP, Größe) |
| Größen | `2xs` 11 · `xs` 12 · `sm` 13 · **`base` 14** · `md` 16 · `lg` 18 · `xl` 22 · `2xl` 28 px |
| Zahlen | `.num` = Monospace + Tabellenziffern für **alle** Zahlen (Tabellen, IDs, KPI-Kacheln; D4) |
| Etiketten | `.label-caps` 11 px, Versalien, Laufweite 0,08 em (Gruppenüberschriften) |
| Abstände | Tailwind-Raster 4 px; Seitenränder 16/24/32 px; Kartenabstand 16 px |
| Radien | `xs` 2 · `sm` 3 · `md` 4 · `lg` 6 · `xl` 8 px (Dialoge) |
| Schatten | `card` (Kontur + 1 px), `pop` (Menüs/Popover), `dialog` (Dialoge/Sheets) |
| Bewegung | 140–240 ms, `ease-out`; Pop/Fade/Dialog/Sheet/Toast; aus bei `prefers-reduced-motion` |
| Layout | Seitenleiste 240 px (ab `lg` = 1024 px), Topbar 56 px, Inhalt max. 1440 px |

### 2.3 Farbschema-Umschaltung

`System | Hell | Dunkel` im Nutzer-Menü, in den Einstellungen und in der Befehlspalette (`prefs.svelte.ts`,
gespeichert in `localStorage`). Am `<html>` steht immer das wirksame Schema (`data-theme`), damit ändert sich bei
„System“ die Darstellung live mit dem Betriebssystem. Vorbelegung per URL: `?theme=dark&mock=1`.

## 3. App-Shell und Navigation

![Übersicht hell](ux/uebersicht-hell-desktop.png)

- **Seitenleiste** (dunkel, ab 1024 px fest, darunter als Sheet hinter dem Menü-Button) mit Gruppen:

| Gruppe | Einträge |
|---|---|
| – | Übersicht, Playground |
| Gateway | Modelle & Routen, Anbieter, Secrets, Preise, Guardrails & Plugins, Tools, Cache, MCP-Server |
| Zugriff | Keys, Teams & Nutzer, Limits & Budgets, Admin-API-Keys (nur globale Admins) |
| Beobachten | Logs, Audit |
| (unten) | Einstellungen |

- **Topbar:** Organisation/Team-Umschalter (Dropdown mit Radiogruppen; Team filtert Listen), Suche als Auslöser der
  **Befehlspalette** (⌘K/Strg+K: Seiten, Aktionen, Modellgruppen, Keys), Hinweis „Mock-Daten“ (klickbar zum
  Ausschalten), Hilfe, **Nutzer-Menü** (Identität/Rolle, Farbschema, Mock-Daten, Einstellungen, API-Doku, Abmelden).
- **Routing:** echte Pfade unter `/admin/…` (History-API; aigw-admin liefert für Pfade ohne Endung `index.html`),
  Seiten per dynamic import, Fokus nach Seitenwechsel auf die `h1`, „Zum Inhalt springen“-Link.
- **Responsiv:** < 640 px eine Spalte, Tabellen blenden Nebenspalten aus (`from: 'md' | 'lg' | 'xl'`), Filter
  umbrechen; Dialoge maximal Bildschirmhöhe mit scrollendem Inhalt.

| Befehlspalette | Übersicht (dunkel, Mock) |
|---|---|
| ![](ux/befehlspalette-hell-desktop.png) | ![](ux/uebersicht-dunkel-desktop.png) |

## 4. Komponenten

Alle interaktiven Bausteine basieren auf **Bits UI 2** (headless) und werden über Klassen-Rezepte
(`ui/src/lib/ui/styles.ts`) gestylt; Übersicht unter `/admin/design`.

| Komponente | Datei | Basis | Hinweise |
|---|---|---|---|
| Button (primary, secondary, ghost, danger, link; sm/md/icon; loading; als Link) | `Button.svelte` | `<button>`/`<a>` | Rezept `btn()` auch für Bits-Trigger |
| Input (Icon, Suffix), Formularmuster `Field` | `Input.svelte`, `Field.svelte` | nativ | Label oben, Hilfe/Fehler per `aria-describedby`, Fehler ersetzt Hilfe, Validierung beim Absenden, Fokus aufs erste fehlerhafte Feld |
| Select | `Select.svelte` | Bits `Select` | Typeahead, Hinweiszeile je Option |
| Checkbox, RadioGroup (Karten), Switch | direkt Bits | Bits | Karten-Radio für Entscheidungen mit Erklärung |
| Dialog | `Dialog.svelte` | Bits `Dialog` | Kopf/Inhalt/Fußzeile, `dismissible=false` für Pflichtbestätigung |
| Sheet | `Sheet.svelte` | Bits `Dialog` | rechts (Details) / links (mobile Navigation) |
| Dropdown-Menü | Bits `DropdownMenu` + `menuItem` | Bits | Radio-/Checkbox-Einträge, Gefahrenaktion rot und zuletzt |
| Tabs, Segment-Umschalter | Bits `Tabs`, `ToggleGroup` + Rezepte | Bits | Unterstrich-Tabs, Segment für Zeitraum |
| Tooltip | `Tooltip.svelte` | Bits `Tooltip` | nur ergänzend, Trigger bleibt eigenes Element |
| Badge / Status | `Badge.svelte` | – | Töne neutral/accent/success/warning/danger/info/outline, Punkt, Monospace |
| Tabelle | `DataTable.svelte` | Bits `Pagination` | Suche, Filter-Slot, Sortierung (`aria-sort`), Pagination + Zeilen/Seite, Kein-Treffer-Zustand mit „Filter zurücksetzen“, klickbare Zeilen |
| Karte, KPI-Kachel, Sparkline, Meter | `Card`, `KpiTile`, `Sparkline`, `Meter` | SVG | Veränderung als Pfeil + Text, Bewertung „besser = hoch/niedrig“; Budget-Meter ab 80 % gelb, ab 95 % rot |
| Zeitreihen-Diagramm | `TimeSeriesChart.svelte` | uPlot | Token-Farben, Kreuz + Tooltip, Neuzeichnen bei Schemawechsel |
| Leerer Zustand | `EmptyState.svelte` | – | Icon, Titel, Erklärung, nächste Aktion; auch „API noch nicht verfügbar“ |
| Toast | `Toaster.svelte`, `toast.svelte.ts` | aria-live | pausiert bei Hover/Fokus, Fehler als `role=alert` |
| Code-/JSON-Anzeige | `CodeBlock.svelte` | – | immer dunkel, Hervorhebung ohne `{@html}`, Kopieren |
| Einmalige Key-Anzeige | `SecretReveal.svelte` | Bits `Checkbox` | Warnhinweis, Kopieren, Verbergen, „gespeichert“-Bestätigung schaltet „Fertig“ frei |
| Kopieren | `CopyButton.svelte` | Clipboard-API | sichtbare + vorgelesene Bestätigung |
| Seitenkopf | `PageHeader.svelte` | – | Titel, Beschreibung, Badge, Aktionen |
| Shell | `lib/shell/*` | Bits | Seitenleiste, Topbar, Kontext-Umschalter, Nutzer-Menü, Befehlspalette |

Befehlspalette: eigenes APG-Muster (Combobox + Listbox mit `aria-activedescendant`) im Bits-Dialog, weil
**Bits UI `Command` statische `style`-Attribute rendert** (CSP `style-src-attr`) – Befund aus dem cloud-project-Spike,
für bits-ui 2.20.6 im Quelltext erneut bestätigt (einzige Bits-Komponente mit statischen Styles).

## 5. Musterseiten (klickbar, Mock-Daten)

Mock-Modus (D6): **standardmäßig aus**; mit `admin.ui.mock: false` (D7/F135, Feld `uiMock` in `GET /auth/info`)
gibt es ihn gar nicht – Schalter in Einstellungen, Nutzer-Menü, Befehlspalette, Anmelde-Hinweis und Token-Dialog
sind dann ausgeblendet, `?mock=1` wirkt nicht. Sonst einschalten nur per Schalter (Einstellungen, Nutzer-Menü, Befehlspalette)
oder `?mock=1` (gilt nur für den Aufruf). Eingeschaltet ist er **deutlich gekennzeichnet**: gelbes Band unter der
Topbar („Mock-Modus: Beispieldaten …“, mit „Mock ausschalten“) plus Badge in der Topbar. Übersicht und Logs zeigen
im Mock-Modus die Musterseiten mit Beispieldaten (`routes/overview/OverviewMock.svelte`, `routes/logs/LogsMock.svelte`,
fester Seed), sonst die echten Seiten gegen die Analytics- und Request-Log-API (§5.6). Die Verwaltungsseiten (§5.5) laufen im Mock-Modus über dasselbe API-Modul gegen ein
In-Memory-Backend (`lib/mock/backend.ts`). Die Gateway-Version kommt immer von der echten API.

### 5.1 Übersicht

KPI-Kacheln (Requests, Tokens, Kosten, p95-Latenz, Fehlerquote, Cache-Treffer; Veränderung zur Vorperiode und
Mini-Verlauf), Zeitraum 24 Std./7 Tage/30 Tage, Zeitreihe je Kennzahl (Tabs), Top-Modellgruppen, Anbieter mit
Zustand und Verkehrsanteil, letzte Fehler (→ Log-Explorer), Gateway-Info (Version live).

| Hell | Dunkel |
|---|---|
| ![](ux/uebersicht-hell-desktop.png) | ![](ux/uebersicht-dunkel-desktop.png) |

### 5.2 Keys

Seit AIGW-49 echte Seite (§5.5); die Bilder unten zeigen sie im Mock-Modus. Kennzahlen (aktiv, laufen in 14 Tagen
ab, gesperrt, abgelaufen), Tabelle mit Name + `sk-aigw-<Präfix>…`, Team, Modellen, Budget & Limits, Ablauf, letzter
Nutzung, Status; Filter Status/Team (serverseitig), Suche, Sortierung, Pagination; Zeilenmenü (Bearbeiten, Rotieren,
Name kopieren, Sperren/Entsperren, Löschen – je mit Bestätigung). **„Key erstellen“**: Formular (Name, Team, Ablauf,
Nutzer, Modellzugriff alle/ausgewählte, Budget mit Zeitraum, RPM/TPM) → **einmalige Klartext-Anzeige** mit
Schnellstart-Snippet. Verbrauch je Budget (Meter) folgt mit `GET /usage/budgets` (AIGW-30/31) in AIGW-50.

| Liste | Erstellen (dunkel) | Einmalige Anzeige |
|---|---|---|
| ![](ux/keys-hell-desktop.png) | ![](ux/key-erstellen-dunkel-desktop.png) | ![](ux/key-anzeige-hell-desktop.png) |

### 5.3 Modelle & Routen

Seit AIGW-49 echte Seite (§5.5). Master/Detail: Modellgruppen (Name, Strategie, Aliasse, aktive/alle Deployments)
→ Detail mit Aliassen, Strategie, **Fallback-Kette** (klickbar, Auslöser je Ziel), Einstellungen (JSON) und
**Deployments nach Prioritätsgruppen** (Anbieter, Zugangsdaten, Anbieter-Modell, Endpunkt, Gewichtsanteil,
Kapazität, aktiv-Schalter). Die Musterseite aus AIGW-48 zeigte zusätzlich Zustand/p95/Erfolgsquote je Deployment
und einen Tab „Routing-Regeln“ – Laufzeitwerte folgen mit AIGW-46, Routing-Regeln gibt es in der API nicht
(Aliasse übernehmen die Aufgabe, siehe §9 D10).

| Muster (Mock, AIGW-48) | Deployment bearbeiten (echt) | Deployment-Detail (echt, Mock-Anbieter) |
|---|---|---|
| ![](ux/modelle-hell-desktop.png) | ![](ux/echt-deployment-bearbeiten-hell-desktop.png) | ![](ux/echt-deployment-detail-hell-desktop.png) |

### 5.4 Logs-Explorer

Kennzahlen der Auswahl, Filter (Status, Modell, Cache, Suche nach Request-ID/Key/Modell), dichte Tabelle
(Zeit, Status, Modell + Anbieter + Fallback-/Messages-Hinweis, Key, Tokens ein→aus, Kosten, Latenz, Cache),
Live/Pause. **Detail-Sheet**: Übersicht (Endpunkt, Eingangsformat, Key, Team, Deployment, Tokens, Kosten, Latenz,
TTFB, Cache, Streaming, **Versuche** inkl. Fallback), Request- und Response-JSON, Zeitleiste der Gateway-Schritte
(Auth, Limits, Guardrails, Übersetzung über die IR, Upstream …).

| Liste (Mock) | Detail (dunkel, Mock) |
|---|---|
| ![](ux/logs-hell-desktop.png) | ![](ux/log-detail-dunkel-desktop.png) |

Im Repo liegen nur Desktop-Screenshots hell/dunkel, auf 1200 px Breite und 64 Farben reduziert, nur die hier eingebundenen
(`docs/konzept/ux/`, `python3 ui/e2e/docs-screens.py ui/e2e/results/screens docs/konzept/ux`). Alle weiteren
Varianten (schmal 390 px, Detailzustände) erzeugt `ui/e2e/run.sh` als nicht eingechecktes Artefakt
(`ui/e2e/results/screens/`).

### 5.5 Verwaltungsseiten gegen die echte Admin-API (AIGW-49)

Screenshots mit Präfix `echt-` entstehen gegen ein echtes `aigw serve` (Daten per Admin-API angelegt,
Anmeldung per Bootstrap-Token, `ui/e2e/tests/real-screens.spec.js`; hell und dunkel).

| Keys | Modelle & Routen (dunkel) | Anbieter: Zugangsdaten anlegen |
|---|---|---|
| ![](ux/echt-keys-hell-desktop.png) | ![](ux/echt-modelle-dunkel-desktop.png) | ![](ux/echt-zugangsdaten-anlegen-hell-desktop.png) |
| **Preise** | **Teams** | **GitOps-Trockenlauf (Diff)** |
| ![](ux/echt-preise-hell-desktop.png) | ![](ux/echt-teams-hell-desktop.png) | ![](ux/echt-gitops-trockenlauf-hell-desktop.png) |

| Seite | Inhalt | Schreibaktionen sichtbar für (Admin-API §5.4) |
|---|---|---|
| `/teams` (Tabs Organisationen, Teams, Nutzer) | Liste, Detail-Sheet (Metadaten + `spec`), Anlegen/Bearbeiten/Löschen; Nutzer mit Rollen-Editor (Rolle + Organisation/Team) und OIDC-Verknüpfung | Organisation anlegen und Nutzer: globaler Admin; Organisation ändern: Admin der Organisation; Teams: Admin/Org-Admin |
| `/keys` | wie §5.2; Rotation mit Name + Übergangszeit → neuer Klartext einmalig | Admin/Org-Admin/Team-Admin im Bereich des Teams; Keys ohne Team nur global |
| `/models` | wie §5.3; Formulare für Gruppe (Aliasse, Strategie, Fallbacks mit Auslösern und Reihenfolge, Einstellungen als JSON mit Feldliste) und Deployment (Anbieter, Modell, Endpunkt je Anbieter Pflicht/optional, Zugangsdaten desselben Anbieters, Priorität, Gewicht, RPM/TPM, aktiv, Einstellungen mit Hinweisen je Anbieter) | globaler Admin (Katalog) |
| `/providers` | Anbieter-Zugangsdaten **ohne Werte** (Feldnamen, Labels, Verwendung durch Deployments); Anlegen und „Alle Werte ersetzen“ (PUT) mit Pflichtfeldern je Anbieter und Alternativen (z. B. Azure: API-Key **oder** Entra ID), „Werte ändern“ (PATCH/Merge Patch: einzeln setzen/entfernen) | globaler Admin |
| `/prices` | Versionen je (Anbieter, Modell) mit Zustand gültig/abgelöst/künftig; „Neue Version“ mit Vorlage; künftige ändern/löschen | globaler Admin |
| `/admin-keys` | Admin-API-Keys mit Rollen, Ablauf, letzter Nutzung; Anlegen → Klartext einmalig; Bearbeiten, Widerrufen | nur globaler Admin (auch der Navigationseintrag) |
| `/settings` | Anmeldung (Name, Verfahren, Rollen, Ablauf, Abmelden), Hinweis Nur-YAML-Modus, GitOps-Export (Download) und -Apply (Trockenlauf → Diff → Anwenden), Datenquelle, Darstellung | Export: globale Leserolle; Apply: globaler Admin |

**API-Client** (`ui/src/lib/api/client.ts`, `resources.ts`): openapi-fetch mit den generierten Typen
(`schema.d.ts`); generische Abläufe je Ressource (`list` folgt `nextCursor` bis zum Ende, `listPage` liefert eine
Seite, `get` liefert das ETag, `update`/`remove`/Aktionen senden es als `If-Match`); Fehler als `ApiError` aus
Problem Details. Einheitliche Behandlung in `lib/admin/errors.svelte.ts`:

| Antwort | UI |
|---|---|
| `412 precondition-failed` | Konflikt-Dialog „Zwischenzeitlich geändert“ mit **Neu laden** (verwirft die Eingaben, lädt Stand + ETag) |
| `400/409/422` im Formular | Fehlermeldung (Problem-`detail`) im Formular, Dialog bleibt offen; außerhalb von Formularen Toast |
| `403 read-only` | Toast + Hinweis „Nur-YAML-Modus“ in den Einstellungen |
| `403` beim Laden | Leerzustand „Keine Berechtigung“ |
| `401` | mit OIDC: Weiterleitung zum Login (`returnTo`); ohne OIDC: Token-Dialog |
| Netzwerk | Fehlerzustand mit „Erneut versuchen“ |

**Anmeldung** (`lib/session.svelte.ts`): Start mit `GET /auth/info`. Mit OIDC wie bisher Login-Weiterleitung und
CSRF-Token der Session für schreibende Anfragen. Ohne OIDC (Bootstrap-Token bzw. Admin-API-Keys) öffnen „Anmelden“
(Topbar, Nutzer-Menü, Einstellungen, Seitenhinweis) bzw. ein 401 den **Token-Dialog**; das Token wird über
`auth/info` geprüft und **nur im `sessionStorage`** des Tabs gehalten (nie `localStorage`), Abmelden löscht es.
Ohne OIDC und ohne Token öffnet sich der Token-Dialog beim Start (Mock ist standardmäßig aus); Verwaltungsseiten
ohne Anmeldung zeigen statt Abfragen einen Anmelde-Hinweis (keine 401-Flut).

**Rollen** (`lib/rbac.svelte.ts`): Nachbau von `aigw-admin/src/rbac.rs`, nur zum **Ausblenden** von
Schreibaktionen (Buttons, Zeilenmenüs, Schalter, Navigationseintrag Admin-API-Keys); entscheiden tut der Server.

**Zustände**: Laden (Skelett), Fehler (mit Wiederholen), leer (Erklärung + nächste Aktion nur mit Schreibrecht),
keine Treffer (Filter zurücksetzen). Destruktive Aktionen mit Bestätigungsdialog und Klartext-Folgen; Secrets
(API-Keys, Admin-API-Keys) einmalig über `SecretDialog`, Werte von Zugangsdaten nur als Passwortfelder.

**Mock-Backend** (`lib/mock/backend.ts`, eigener Chunk, nur im Mock-Modus geladen): bedient dieselben Pfade wie die
Admin-API mit ETag/If-Match, Cursor-Pagination, Problem Details und den wichtigsten Prüfungen (Namen, Verweise,
Löschsperren, Alias-Kollision, Pflichtfelder der Zugangsdaten, unveränderliche Preise) – ein Code-Pfad für Mock und
Echtbetrieb. Audit-Log (`/audit`, AIGW-66) und Budget-Verbrauch (AIGW-30/31) sind noch nicht angebunden (AIGW-50).

**E2E** (`ui/e2e/tests/admin.spec.js`, gegen `aigw serve` mit Bootstrap-Token aus `run.sh`): Anmeldung per
Token-Dialog (falsches Token → Fehler, richtiges → echte Daten, Token nur im sessionStorage); Key anlegen →
Klartext genau einmal, Liste und API zeigen nur das Präfix, Klartext nach Schließen/Neuladen nicht im DOM;
Modellgruppe + Mock-Deployment anlegen; ETag-Konflikt (paralleles PUT) → Dialog → Neu laden → Speichern;
Viewer-Admin-API-Key sieht keine Schreibaktionen.


### 5.6 Nacharbeiten AIGW-77

**Detailseiten (D8/F136).** Keys, Teams, Organisationen, Modellgruppen und Deployments haben eine eigene Seite
(`/keys/{name}`, `/teams/{name}`, `/organizations/{name}`, `/models/{name}`, `/deployments/{name}`; Zuordnung in
`lib/nav.ts` `DETAIL_ROUTES`, Layout `lib/admin/DetailLayout.svelte`): Kopf mit Name, Status und Aktionen, Tabs
**Übersicht** (Zuordnung, Modelle, Limits, Budgetverbrauch aus `GET /usage/budgets`, Plugin-Bindungen mit wirksamem
`failMode`, Limit-Hinweise), **Nutzung** (`lib/admin/UsagePanel.svelte`: KPIs mit Vorperiode, Requests/Kosten mit uPlot,
Tokens nach Art gestapelt mit LayerChart, Link in den Log-Explorer mit Filter) und **Audit** (`lib/admin/AuditTrail.svelte`:
`GET /audit-log?kind=…&object=…`, serverseitig geblättert, je Eintrag aufklappbar mit Feld-Diff Vorher → Nachher).
Der Tab steht in der URL (`?tab=audit`). Anlegen bleibt ein Dialog; Bearbeiten öffnet denselben Dialog auf der
Detailseite. Nutzer bleiben im Seitenpanel (dort auch die Einladung). Alte Links `/models?group=x` leiten weiter.

**Strukturierte Routing-Einstellungen (D9/F137).** `routes/models/SettingsEditor.svelte` mit Feldbeschreibung in
`routes/models/settings.ts`: Modellgruppe – Wiederholungen (`retry`), Circuit Breaker, Health Checks, Zeitlimits
(`timeouts`), Verhalten (`responseModel`, `exposeReasoning`, `clientBetas` + `betaAllowlist`, `fallbackIgnoresGrants`,
`thinkingBudgetPolicy`, `propagateTraceContext`); Deployment – Zeitlimits, `thinkingBudgetPolicy`,
`propagateTraceContext`. Leeres Feld = Standard (Schlüssel entfällt, Standardwert als Platzhalter), Zahlen werden mit
Bereich geprüft, unbekannte Schlüssel bleiben erhalten. **„Erweitert (JSON)“** zeigt bzw. bearbeitet das ganze
`settings`-Objekt (anbieterspezifische Felder wie `apiVersion`, `maxTokensField`); ungültiges JSON sperrt den Wechsel
zurück. Die Detailseite zeigt gesetzte Werte je Abschnitt (`SettingsView.svelte`). `capabilities` ist seit AIGW-78 ein
eigenes Feld (Formular: Fähigkeiten).

**Limits, Payload-Modus, Reasoning.** Formulare für Organisation/Team (`routes/teams/EntityFormDialog.svelte`) und Key
haben einen Limit-Editor (`lib/admin/LimitsEditor.svelte`: Kennzahl, Grenze, Fenster gleitend `second` … `30d` oder
Kalender `calendar-day|week|month` (F25), optional Modellgruppe) sowie `payloadMode` und `exposeReasoning` mit
„erben – <wirksamer Wert> (<Herkunft>)“ (Key → Team → Organisation → global; `InheritFields.svelte`,
`InheritedSettings.svelte`). Beim Key bleiben RPM/TPM als Schnellfelder, weitere Limits im Editor. Hinweise aus
`GET /usage/limit-warnings` (F29, Sekundenlimits mit `postgres-sync`) erscheinen auf „Limits & Budgets“ und den
Detailseiten.

**Serverseitige Pagination (D11/F139).** `lib/admin/paged.svelte.ts` (`Paged`: eine Seite je Abfrage, Cursor-Stapel
für Zurück, Seitengröße 10/25/50/100, Suche `?q=` entprellt) und `DataTable` im Server-Modus (`server={paged}`:
Filter/Suche auf dem Server, keine Sortierung im Browser, Vor/Zurück statt Seitenzahlen). Umgestellt: Keys (Status,
Team, Organisation), Organisationen, Teams (Organisation), Nutzer, Modellgruppen, Secrets, Plugin-Bindungen,
MCP-Server, Audit-Log, Log-Explorer. **Bewusst im Browser** bleiben die Kataloglisten Anbieter-Zugangsdaten, Preise
und Admin-API-Keys: Sie brauchen Querbezüge über die ganze Menge (Verwendung durch Deployments, Zustand
gültig/abgelöst/künftig je Modell) und bleiben klein; die Admin-API-Key-Liste hat serverseitig keine Seiten.
Die Kennzahlen der Key-Liste zählen je Zustand höchstens 500 (darüber „500+“).

**Übersicht, Log-Explorer, Audit, Budgets.** Echte Übersicht (`overview/OverviewReal.svelte`): KPIs (Quoten mit
Änderung in Prozentpunkten, `deltaPoints`, F144), Zeitreihe je Kennzahl, Kosten-Treemap nach Team bzw. Modellgruppe
(LayerChart), Anbieter-Anteile, Fehler nach Klasse (`groupBy`/`dimension=error_class`, F47), letzte Fehler,
Gateway-/Snapshot-Info; Organisation/Team aus dem Kontext-Umschalter filtern. Mit `rollups: false` in der Antwort
(F33) erscheint ein Hinweis, dass Dashboards leer bleiben. Log-Explorer (`logs/LogsReal.svelte`): Filter Status,
Cache (inkl. `cache-embedding`, F191), Stream und ein Suchfeld (Request-, Client-Request-, Trace-, Eltern-ID,
Modellgruppe, Deployment, Key, Fehlerklasse) – alles serverseitig und in der URL; Detail-Sheet mit Fehlerklasse,
Trace-ID (Link über `admin.ui.trace_url`, `{traceId}` wird ersetzt), Guardrail-Treffern (F161), Eltern-Anfrage,
Upstream-Versuchen und Payload. Audit (`/audit`): Filter Art (kebab-case, F115), Aktion, Akteursart, Akteur,
Objekt, Zeitraum; **Export (JSON Lines)** mit denselben Filtern; **Kette prüfen** (`GET /audit-log/verify`, F116) für
globale `admin`/`auditor`. Limits & Budgets (`/limits`): alle Budgets mit Meter je Ebene.

**Hinweise und Banner** (`lib/admin/Banners.svelte`, unter der Topbar): Konfiguration veraltet bzw. nicht
abgeglichen (`snapshot.stale`/`failing` aus `GET /version`, alle 30 s abgefragt, F15); Bootstrap-Token aktiv (F56);
Nur-YAML-Modus (`readOnly`, F56) – Schreibaktionen sind dann über `rbac.svelte.ts` ausgeblendet (außer GitOps-Apply).
Deployments mit `provider: mock` tragen „Mock-Anbieter“ (Liste, Detail mit Hinweis auf `admin.allow_mock`, F85).
Plugin-Bindungen zeigen den wirksamen Fehlermodus samt Herkunft (F148). Admin-API-Keys, die länger als
`admin.auth.max_admin_key_lifetime` gelten, sind markiert und oben zusammengefasst (F201; Wert aus `auth/info`
`maxAdminKeyLifetimeSecs`, nur angemeldet).

**Key-Zustände (F37).** Liste und Detail zeigen Aktiv / Gesperrt (suspended) / Widerrufen (revoked) / Abgelaufen /
läuft ab; Filter und Kennzahl-Kacheln je Zustand (serverseitig `state`). Aktionen: **Sperren** (umkehrbar),
**Entsperren**, **Endgültig widerrufen** (Bestätigung erst nach Eingabe des Key-Namens; danach keine Änderung,
kein Rotieren) und Löschen (`routes/keys/KeyActionDialog.svelte`).

**Einladungen (F90).** Im Nutzer-Panel: Stand der Einladung (offen/abgelaufen, gültig bis, von wem), Link erzeugen
(einmalig angezeigt, kopierbar; ersetzt eine frühere Einladung), widerrufen; nur mit OIDC und für Nutzer ohne
Identität. Das Nutzerformular nimmt OIDC-Issuer und -Kennung vorab auf (beide oder keines).

**Secrets, MCP, Plugins (AIGW-78).** `/secrets`: Liste mit Feldnamen, Anlegen, „Werte ändern“ (PATCH: einzelne Felder
setzen/entfernen, Werte nie lesbar), Löschen (409 nennt Verweise). `/mcp`: MCP-Server mit Verbindungszustand aus
`GET /mcp-servers:status` (verbunden, gestört, unbenutzt, deaktiviert; letzter Fehler, Fehlversuche).
`/guardrails`: Plugin-Bindungen aller Ebenen mit Formular für die Steuerfelder (`inherit`, `locked`, `failMode`,
`timeoutMs`, `outputRejectMode`, F117) und die Plugin-Konfiguration als JSON.

**Guardrail-Profile (AIGW-86).** Dritter Reiter *Profile* (`/guardrails?tab=profiles`): je Standard-Profil
(Basis, Streng, Offen) eine Karte mit Kurzbeschreibung, Erklärungstext, Version, den Bindungen (Plugin, Reihenfolge,
gesperrt, optional, Erklärung), der Payload-Logging-Obergrenze und einer aufklappbaren Vorschau der Specs.
„Anwenden auf …“ öffnet einen Dialog mit Ebene + Ziel, bei „Streng“ optional der externen Inhaltsprüfung (Azure,
OpenAI, Prüfmodell über eine Modellgruppe) und dem Schalter für die Logging-Obergrenze. Erst „Diff anzeigen“
(Dry-Run: neu/ändern/entfernen/unverändert, Hinweise), dann „Anwenden (n)“; jede Eingabe verwirft den Diff. Ist keine
Guardrail-Bindung (`pii`, `prompt-filter`, `content-safety`) aktiv, zeigen Übersicht und `/guardrails` einen Hinweis
mit Link zu den Profilen.

**Editoren (AIGW-52).** `/guardrails` hat zwei Reiter. *Bindungen*: Formular mit strukturierten Feldern je Plugin
(F214) für `pii` (Standardaktion/-richtung, „alle Kategorien“ oder Auswahl je Kategorie mit Aktion/Richtung,
Allowlist, Entropie, Stream-Fenster), `prompt-filter` (Rollen, Wortliste, Regex-Regeln, Injection, Grenzen),
`content-safety` (Anbieter, Endpunkt bzw. Modellgruppe, Schwellen, Richtung, Ausgabeprüfung) und `webhook` (URL,
Phasen, Signatur, Header-Allowlist, Größen); die übrigen (`header`, `request-transform`, `cache`) als JSON. Das
Formular arbeitet auf dem Konfigurationsobjekt – unbekannte Schlüssel bleiben erhalten, „JSON bearbeiten“ zeigt alles.
Geheimnisse nur als **Verweis** (Secret bzw. Anbieter-Zugangsdaten aus Auswahllisten, nie Werte); diese Auswahl
sieht nur ein globaler Admin – Org-/Team-Admins sehen den vorhandenen Verweis mit Hinweis (AIGW-58: sonst `403`). Der Standard-
Fehlermodus und das Standard-Zeitlimit je Plugin-Art kommen aus `GET /plugins` (F148). **Testlauf**: die
ungespeicherte Konfiguration läuft über `POST /plugin-bindings:test` auf einem Beispieltext (Eingabe oder Ausgabe);
angezeigt werden Ergebnis (unverändert, verändert, gefiltert, abgelehnt mit Status/Code), der Text danach und die
Treffer je Kategorie – nur für lokale Plugins (`pii`, `prompt-filter`), externe Dienste werden nie aufgerufen.
*Kette*: wirksame Kette für Organisation/Team/Key/Modellgruppe nach den Regeln aus 12-plugins.md §4 (Reihenfolge,
`override`/`disable`, `locked`) als Schichten; Anfrage 1 → n, Antwort/Stream n → 1 (Zwiebelprinzip, F167b), entfallene
und wirkungslose Bindungen werden genannt. Die Vorschau rechnet im Browser aus den sichtbaren Bindungen.

`/mcp` hat die Reiter *Server* (registrieren, bearbeiten, löschen: Transport, URL bzw. Programmpfad, aktiv, Anmeldung
per Secret oder Anbieter-Zugangsdaten mit Feld/Header bzw. Umgebungsvariable, Zeitlimit, nicht geheime Header bzw.
Argumente/Umgebung für stdio; unbekannte `settings` bleiben erhalten) und *Freigaben* (Server, Team oder API-Key,
Tool-Muster mit `*`/`?` und `!`-Ausschluss). Schreibaktionen erscheinen nach RBAC (Server: globaler Admin; Freigaben im
Bereich des Teams), entscheidend bleibt der Server.

AIGW-153 (E37): Freigaben gibt es auf den Ebenen Global, Organisation, Team und Key, mit Modus *erteilt* (`allow`) bzw.
*Obergrenze* (`limit`, nicht für Keys). Die Tabelle zeigt die Herkunft (Ebene · Ziel) mit Kennzeichen „erteilt“ bzw.
„Obergrenze“ und filtert nach Ebene und Modus; das Formular blendet Ziel und Modus je Ebene ein und übernimmt beim
Bearbeiten alle übrigen Felder. Speichert der Server mit `warnings` (Freigabe außerhalb einer Obergrenze), erscheint
ein Hinweis-Toast. Der Reiter *Wirksam für …* wertet für Server und API-Key die anwendbaren Freigaben mit ihrer Rolle
(erteilt, Obergrenze, schränkt ein) und je eingegebenem Tool die Entscheidung mit Begründung aus.

| MCP-Freigaben auf allen Ebenen | Wirksam für … |
|---|---|
| ![](ux/echt-mcp-freigaben-ebenen-hell-desktop.png) | ![](ux/echt-mcp-wirksam-hell-desktop.png) |

AIGW-154 (Konzept 20 §14, Stufe 2): Im Server-Formular wählt „Anmeldung“ neben dem Altweg (Secret/Zugangsdaten) ein
*Anmeldeprofil* (Standardprofil `default`) mit Formular je Verfahren (`static`, `oauth2-client-credentials` generisch
oder Entra, `entra-managed-identity`; Geheimnisse nur als Secret-Auswahl mit Feld). Der Abschnitt *Weitere
Anmeldeprofile* verwaltet benannte Profile mit „Zuordenbar an“ (`assignableTo`). Hinweise nennen die Schalter der
Startkonfiguration (`upstream.entra.ambient_identity`, `mcp.auth.token_targets`), die die UI nicht ändert. Felderhalt:
Beim Bearbeiten startet jedes Profil mit dem geladenen Stand, unbekannte Felder bleiben erhalten. Der Reiter
*Bindungen* zeigt Server, Ebene · Ziel und Profil (bzw. „eigene Anmeldung“, nur lesbar); das Formular bietet nur die
Profile des gewählten Servers an, mit Hinweis „zuordenbar an …“. *Wirksam für …* ergänzt die Anmeldung: „Bindung … →
Profil … (Verfahren)“ und welche Bindungen verdeckt sind.

| Anmeldeprofile am Server | Bindungen | Wirksam für … (Anmeldung) |
|---|---|---|
| ![](ux/echt-mcp-anmeldeprofile-hell-desktop.png) | ![](ux/echt-mcp-bindungen-hell-desktop.png) | ![](ux/echt-mcp-wirksam-anmeldung-hell-desktop.png) |

AIGW-156 (Konzept 20 §14, Stufe 3): Das Verfahren `entra-obo` hat ein eigenes Formular – Hinweis „je Nutzer, nie
weitergereicht“, Aussteller aus `auth.jwt.issuers`, optional erlaubte Zielgruppen, Anmeldung der Gateway-App bei Entra
(Secret, Zertifikat, Workload Identity, Managed Identity als FIC) und delegierte Scopes (je Zeile, Prüfung auf
`offline_access`). Felder, die das Formular nicht kennt (`fallback`, weitere Entra-Felder), bleiben beim Bearbeiten
erhalten. *Wirksam für …* hat das Feld „Nutzer“: Ohne Nutzer zeigt ein nutzergebundenes Profil
`obo_token_required`, mit Nutzer das Kennzeichen „je Nutzer · <name>“ und die Upstream-Identität
`<profil>#obo:<nutzer>`.

| Profil `entra-obo` | Wirksam für … (je Nutzer) |
|---|---|
| ![](ux/echt-mcp-obo-profil-hell-desktop.png) | ![](ux/echt-mcp-wirksam-obo-hell-desktop.png) |

AIGW-155 (Konzept 20 §14, Stufe 4): Formulare für `oauth2-user` (Discovery `mcp`/`issuer`/`none`, Client-Registrierung
vorab/CIMD/DCR mit Hinweis auf das YAML-Opt-in, Client-Anmeldung, Scopes, Refresh) und `user-token` (Hinweis für Nutzer,
Gültigkeit), Feld „Rückfall ohne Entra-Token“ bei `entra-obo`. Neue Seite **Meine Verbindungen** (`/connections`): Karte je
Server und Profil mit Zustand (verbunden, abgelaufen, widerrufen, Zustimmung nötig, nicht verbunden), Anbieter, Scopes,
Zeitpunkten und den Aktionen „Mit … verbinden“ (ganze Seite, Weiterleitung zum Anbieter), „Token hinterlegen“ (Dialog,
Wert nur schreibbar) und „Trennen“ (Bestätigung). Rückmeldungen des Verbinden-Flows erscheinen als Hinweisband
(`?connected=`, `?connect_error=`). Self-Service-Nutzer ohne Rolle sehen nur diese Seite. Reiter **Verbindungen** auf der
MCP-Seite (globaler Admin, Auditor): Nutzer, Server/Profil, Verfahren, Zustand, letzte Nutzung, Fehlercode, „Widerrufen“.

| Profil `oauth2-user` | Meine Verbindungen | Verbindungen (Admin) |
|---|---|---|
| ![](ux/echt-mcp-oauth2-user-profil-hell-desktop.png) | ![](ux/echt-meine-verbindungen-hell-desktop.png) | ![](ux/echt-mcp-verbindungen-hell-desktop.png) |

AIGW-157 (Konzept 20 §14/§18, Stufe 5): Formular für `entra-agent-id` – Warnhinweis „Gateway als Agent-Host, nur mit
Freigabe in `mcp.auth.agent_blueprints`“, Modus (`app`/`obo`), Aussteller, Agent-Identitäten (je Zeile, Positivliste),
Anmeldung des Blueprints bei Entra (Managed Identity als FIC empfohlen, Zertifikat, Client-Secret nur zum Testen,
Workload Identity), erlaubte Zielgruppen nur bei `obo`, Scope (bei `app` genau einer mit `/.default`). Freigabe- und
Bindungsformular haben die Ebene **Agent** (Ziel `aussteller/kennung`, Vorschläge aus den Workload-Identitäten der Keys,
Prüfung „GUID klein“, bei Freigaben kein Modus). *Wirksam für …* hat das Feld „Agent“; das Ergebnis zeigt den Agenten als
Badge, „als Agent <id>“ und die Einschränkung durch die Agent-Freigabe je Tool („Einschränkung Agent“). Die Zeitleiste
eines Laufs zeigt das Ereignis „Anmeldung nötig“ (`mcp.authorization_required`).

| Profil `entra-agent-id` | Wirksam für … (mit Agent) |
|---|---|
| ![](ux/echt-mcp-agent-profil-hell-desktop.png) | ![](ux/echt-mcp-wirksam-agent-hell-desktop.png) |

**Feldgenaue Fehler.** Die Admin-API stellt bei Validierungsfehlern das Feld der Meldung voran (`scope.target: …`,
`url: …`, `settings.headers.x: …`, `tools: …`); `problemField` in `lib/admin/errors.svelte.ts` zerlegt das, und
`handleError(…, { field })` zeigt die Meldung am betroffenen Feld statt im Formularkopf. Meldungen der Plugin-Registry
(`Plugin-Bindung (pii): …`) landen beim Steuerfeld (`timeoutMs`, `failMode` …) bzw. bei der Konfiguration.

| PII-Formular mit Testlauf | Kettenvorschau | MCP-Freigaben |
|---|---|---|
| ![](ux/echt-guardrails-pii-hell-desktop.png) | ![](ux/echt-plugin-kette-hell-desktop.png) | ![](ux/echt-mcp-freigaben-hell-desktop.png) |

| Guardrail-Profile (AIGW-86) | Diff vor dem Anwenden |
|---|---|
| ![](ux/echt-guardrail-profile-hell-desktop.png) | ![](ux/echt-guardrail-profil-diff-hell-desktop.png) |

**Playground (AIGW-54).** `/playground`: Key wählen (aktive Keys mit Schreibrecht), Modellgruppen
aus `GET /playground/models`, bis zu drei Spalten mit eigenem Verlauf, gemeinsamer Eingabe (Strg+Enter) und
Parametern. Antworten laufen über `POST /admin/api/v1/playground/chat` (fetch-Stream, SSE selbst geparst) und
werden mit einem eigenen kleinen Markdown-Parser (`routes/playground/markdown.ts`) als Svelte-Elemente
dargestellt – **kein `{@html}`**, Text bleibt Text, Links nur `http(s)`/`mailto` mit `rel="noopener noreferrer"`
(XSS- und CSP-sicher). Kennzahlen sofort aus Antwort/Headern (TTFT und Latenz im Browser, Tokens, Deployment,
Cache), danach aus dem Request-Log (Kosten, Guardrail-Treffer); die Request-ID verlinkt auf
`/logs?requestId=…`. Code-Beispiele mit Platzhaltern `$AIGW_URL`/`$AIGW_API_KEY` (der Key-Klartext ist der UI
nie bekannt). Im Mock-Modus antwortet ein Mock-Chat (Markdown-Beispiel).

**YAML-Import/-Export (AIGW-55).** `/config` ersetzt die GitOps-Karte der Einstellungen (dort nur noch ein
Verweis). Details in [09-gitops.md](09-gitops.md) §5.

| Playground | YAML-Import (angewendet, Diff) |
|---|---|
| ![](ux/echt-playground-hell-desktop.png) | ![](ux/echt-yaml-import-hell-desktop.png) |

**Diagramme (F18).** LayerChart 2.9 nur per dynamic import auf Übersicht und Nutzung (`lib/charts/CostTreemap.svelte`
mit `layerchart/hierarchy` + `d3-hierarchy`, `lib/charts/StackedArea.svelte`); Rechtecke/Flächen als SVG mit
Token-Klassen, Achsen über die `lc-*`-Klassen in `app.css` (die Tailwind-Klassen von `@layerstack` sind bewusst nicht
eingebunden). uPlot bleibt für einfache Zeitreihen.

| Übersicht (echt) | Routing-Einstellungen | Audit mit Kettenprüfung |
|---|---|---|
| ![](ux/echt-uebersicht-hell-desktop.png) | ![](ux/echt-routing-einstellungen-hell-desktop.png) | ![](ux/echt-audit-hell-desktop.png) |

**Kostenanalyse (AIGW-117).** Seite `/costs` („Kosten“, Gruppe Beobachten): KPI-Kacheln mit Vorperiode, Kostenverlauf
gestapelt (StackedArea mit `format`, Top 5 + Übrige, Farben `chart-1…6` in fester Reihenfolge) mit aufklappbarer
Tabelle als Alternative, Aufschlüsselung als Meter-Liste, Ersparnis (Gateway-Cache mit Badge „Schätzung“),
Kostentreiber-Tabelle (Klick filtert die Seite und wechselt die Gruppierung eine Ebene tiefer, Link „Logs“ für
Modellgruppe/Deployment/Key), Budgets mit Zustand und Prognosetext, Burn-down (uPlot: Verbraucht, Prognose, Budget)
und Chargeback-Export. Filter, Zeitraum, Gruppierung und Schritt stehen in der URL.

| Kosten (hell) | Kosten (dunkel) |
|---|---|
| ![](ux/echt-kosten-hell-desktop.png) | ![](ux/echt-kosten-dunkel-desktop.png) |

**Budgets in der UI (AIGW-150).** Gemeinsamer Budget-Editor (`ui/src/lib/admin/BudgetEditor.svelte`, Logik und
Prüfung in `budget.ts` mit `node:test`-Unit-Tests) in den Formularen von Organisation, Team, Key und Deployment:
Schalter „Budget festlegen“, Betrag, Zeitraum, Warnschwellen als Chips (1–100, sortiert, eindeutig), harte Grenze
(nicht am Deployment) und Durchsetzung strict/soft als Karten mit Erklärung (nur bei harter Grenze); am Deployment
zusätzlich „Umschalten bei %“. Nicht angezeigte Felder bleiben erhalten. „Limits & Budgets“ listet alle Ebenen inkl.
Deployments; „Bearbeiten“ je Zeile öffnet das Formular des Trägers (nur mit Schreibrecht, nicht im Nur-YAML-Modus),
der Leerzustand nennt die Orte, an denen Budgets angelegt werden.

| Budget-Formular (Organisation, hell) | Limits & Budgets (hell) |
|---|---|
| ![](ux/budget-formular-hell-desktop.png) | ![](ux/budgets-hell-desktop.png) |

## 6. Seitenkatalog (alle geplanten Seiten)

| Seite | Pfad | Inhalt | Stand |
|---|---|---|---|
| Übersicht | `/` | Kennzahlen, Zeitreihen, Kosten-Treemap, Top-Modelle, Anbieter, Fehler nach Klasse, letzte Fehler, Gateway-Info | **echt** (AIGW-77) |
| Playground | `/playground` | Chat im Namen eines Keys gegen Modellgruppen (SSE-Streaming oder JSON), Systemprompt, Parameter (temperature, max_tokens, n), Vergleich bis zu drei Modelle nebeneinander, Reasoning (falls `exposeReasoning`), Kennzahlen je Antwort (TTFT, Latenz, Tokens, Kosten, Deployment, Cache, Guardrails, Request-ID → Log), Code-Beispiele (curl, OpenAI-/Anthropic-SDK) | **echt** (AIGW-54) |
| Modelle & Routen | `/models`, `/models/{name}`, `/deployments/{name}` | Modellgruppen (Liste) → Detail mit Deployments, Fallbacks, strukturierten Einstellungen, Nutzung, Plugins, Audit | **echt** (AIGW-49/77) |
| Secrets | `/secrets` | Geheimnisse für Webhooks/content-safety/MCP (Werte nur schreibbar) | **echt** (AIGW-77) |
| Anbieter | `/providers` | Anbieter-Zugangsdaten (nie Klartext), Verwendung; später Health-Checks, Circuit-Breaker-Zustand | **echt** (Zugangsdaten) |
| Preise | `/prices` | Preisversionen je Anbieter-Modell | **echt** |
| Keys | `/keys`, `/keys/{name}` | Virtuelle Keys: erstellen (einmalige Anzeige), rotieren, sperren/entsperren/widerrufen; Detail mit Budget, Nutzung, Audit | **echt** |
| Teams & Nutzer | `/teams`, `/teams/{name}`, `/organizations/{name}` | Organisationen, Teams (Detailseiten), Nutzer, Rollen, Einladungen | **echt** |
| Admin-API-Keys | `/admin-keys` | Zugänge für Automatisierung mit Rollen und Ablauf | **echt** |
| Limits & Budgets | `/limits` | Budgetverbrauch je Org/Team/Key, Hinweise zu ungenauen Limits; Prognose auf der Seite Kosten | **echt** (Budgets) |
| Kosten | `/costs` | Kostenverlauf gestapelt nach Dimension, Vorperiode, Kosten je Anfrage/Token, Aufschlüsselung, Ersparnis, Plugin-Kosten, Kostentreiber mit Drilldown, Budget-Prognose mit Burn-down, Chargeback-Export CSV/JSON | **echt** (AIGW-117) |
| Guardrails & Plugins | `/guardrails` | Plugin-Bindungen je Ebene mit Steuerfeldern, wirksamem Fehlermodus, Formularen je Plugin, Testlauf und Kettenvorschau; Standard-Profile mit Diff und Anwenden | **echt** (AIGW-52, AIGW-86) |
| Tools | `/tools` | Tool-Inventar (Name, Art, Herkunft/MCP-Server, Gateway-MCP, Client, Team/Key, Anfragen/Aufrufe/blockiert, zuletzt gesehen) mit Filtern (Status inkl. geändert/verdächtig, Herkunft, Client, Team), Badges „geändert“/„verdächtig“, Aktionen Freigeben/Sperren je Ebene (global, Organisation, Team, Key; entfernen oder ablehnen), Änderung bestätigen; Detail-Sheet mit Beschreibung, Schema, Hash-Verlauf, passenden Richtlinien; Reiter „Richtlinien“ (CRUD `ToolPolicy`) | **echt** (AIGW-87) |
| Cache | `/cache` | Exakt/semantisch, Trefferquote, Ersparnis, TTL-Regeln, Vektorindex, gezieltes Leeren | geplant |
| MCP-Server | `/mcp` | MCP-Server registrieren/bearbeiten (Anmeldeprofile static/OAuth/Entra/Managed Identity, Altweg per Secret-Verweis), Verbindungszustand, Freigaben je Ebene (global/Organisation/Team/Key, erteilt/Obergrenze) mit Tool-Mustern, Bindungen (Organisation/Team/Key → Profil), „Wirksam für …“ mit Anmeldung, Nutzer und Zustand der Verbindung, Profile `entra-obo`/`oauth2-user`/`user-token`/`entra-agent-id`, Ebene Agent, Reiter Verbindungen | **echt** (AIGW-52, AIGW-153, AIGW-154, AIGW-156, AIGW-155, AIGW-157) |
| Meine Verbindungen | `/connections` | Eigene Verbindungen je Server/Profil (OAuth verbinden, Token hinterlegen, trennen); einzige Seite für Self-Service-Nutzer | **echt** (AIGW-155) |
| Logs | `/logs` | Request-Explorer mit Filtern, Detail-Sheet (Versuche, Guardrails, Trace-Link, Payload) | **echt** (AIGW-77) |
| Läufe | `/runs`, `/runs/{id}` | Agentenläufe: Suche (Auslöser-Bezug, Agent, Subjekt, Key), Filter Zustand/Flags/Zeitraum, Flags als Badges, Sperren und Not-Aus mit Bestätigung; Detail mit Zeitleiste (farbig nach Art, Filter, Sprung zum Log-Detail, Taint-Quellen, Export NDJSON/JSON) – Mock-Daten in `lib/mock/runs.ts` | **echt** (AIGW-139) |
| Audit | `/audit` | Änderungsprotokoll mit Diff, Filter, NDJSON-Export, Kettenprüfung | **echt** (AIGW-77) |
| YAML-Import/-Export | `/config` | Export gesamt/je Art/Organisation/Team/Ressource mit Vorschau und Download, Import mit Editor, Trockenlauf (Diff), Fehlern mit Zeilenbezug und Bestätigung; „YAML“-Link auf Detailseiten | **echt** (AIGW-55) |
| Einstellungen | `/settings` | Anmeldung/Rollen, Nur-YAML-Hinweis, Verweis auf YAML-Import/-Export, Datenquelle, Darstellung, Über | **echt** |
| Design-System | `/design` | Komponentenübersicht (Entwicklerseite, nicht in der Navigation, über Befehlspalette) | Muster |

Detailseiten (`/keys/{name}` usw., §5.6) folgen dem Muster Kopf mit Status + Aktionen, Tabs (Übersicht, Nutzung,
Audit, ggf. Plugins).

## 7. CSP-Prüfung (Bits UI, Diagramm)

aigw-admin liefert die UI mit `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; …`
(`crates/aigw-admin/src/ui.rs`, unverändert). Geprüft im echten Chromium (Playwright 1.64.1) gegen das echte
`aigw serve` mit eingebetteter UI (`ui/e2e/run.sh`, Tests `ui/e2e/tests/csp.spec.js`):

| Geprüft | Ergebnis |
|---|---|
| Bits Select, DropdownMenu (Radio/Checkbox), Dialog, Sheet, Tooltip, Tabs, ToggleGroup, RadioGroup, Checkbox, Switch, Pagination | funktionieren, **0 CSP-Verstöße** |
| uPlot-Diagramm inkl. Hover-Tooltip, Theme-Wechsel | funktioniert, **0 CSP-Verstöße** |
| Befehlspalette, Toasts, mobile Navigation, Seitenwechsel | funktionieren, 0 Verstöße |
| Verwaltungsseiten gegen echtes `aigw serve` (Token-Dialog, Formulare, Konflikt-Dialog, Sheets, Rollen-Ausblendung) | funktionieren, 0 CSP-Verstöße (`admin.spec.js`, `real-screens.spec.js`) |
| LayerChart (Treemap, gestapelte Flächen; lazy) auf Übersicht und Nutzung, echte Detailseiten, Banner, Einladungen (`aigw77.spec.js`) | 0 CSP-Verstöße |
| Konsole (`securitypolicyviolation` + Konsolenfehler) | leer in allen 66 Tests; einzige erlaubte Meldung: Chromiums „Failed to load resource … 412“ im absichtlich provozierten ETag-Konflikt |

Warum es ohne Nonce/Hash geht: Bits UI (Floating-Positionierung, CSS-Variablen wie `--bits-select-anchor-width`)
und uPlot setzen Styles per **CSSOM** (`element.style…`, Svelte `set_style` → `style.cssText`); das ist von
`style-src` nicht erfasst. Verboten wären nur statische `style="…"`-Attribute im HTML/Template (betrifft Bits
`Command`, deshalb nicht verwendet) und `<style>`-Elemente zur Laufzeit. Regeln für eigenen Code: keine
`style="…"`-Attribute in Templates, Breiten/Positionen als SVG-Attribute (Meter, Sparkline, Zeitleiste) oder per
CSSOM; Vite baut CSS als Datei (`assetsInlineLimit: 0`). Eine CSP-Anpassung war **nicht nötig**.

## 8. Bundle und Qualität

| Messung (gzip -9, `pnpm sizes`) | AIGW-48 | AIGW-49 | AIGW-77 |
|---|---|---|---|
| initial JS (Shell, Svelte, Bits-Grundlagen; ab AIGW-49 + API-Client, Anmeldung, Token-/Konflikt-Dialog; ab AIGW-77 + Banner) | 80,3 KiB | 91,6 KiB (Brotli 81,3 KiB; Budget ≤ 120 KiB) | 96,7 KiB (Brotli 85,5 KiB) |
| initial CSS | ≈ 8,5 KiB | ≈ 8,7 KiB | ≈ 8,9 KiB |
| alle Chunks JS (alle Seiten inkl. uPlot, LayerChart und Mock-Backend) | ≈ 164 KiB | ≈ 215 KiB | ≈ 473 KiB (LayerChart-Chunks nur auf Übersicht/Nutzung) |

Seiten werden per dynamic import geladen; uPlot (~20 KiB gzip) nur mit der Übersicht, das Mock-Backend nur im
Mock-Modus. `svelte-check`, `vite build`
und `scripts/check.sh` sind grün; Browser-Tests: `ui/e2e/run.sh` (eigenes pnpm-Projekt, nicht im Bundle).

## 9. Offene Designfragen (Entscheidung durch den User)

| # | Frage | Optionen | Empfehlung |
|---|---|---|---|
| D1 | Akzentfarbe | Violett · Petrol · Bernstein | **entschieden: Violett `#5b45d6`** (Umschalter entfernt) |
| D2 | Diagramm-Bibliothek | uPlot · LayerChart · Eigenbau SVG | **entschieden: uPlot + eigene SVG-Bausteine**; LayerChart nur zusätzlich, wo sinnvoll, und dann per dynamic import |
| D3 | Schrift | Systemschrift · Inter selbst gehostet | **entschieden: Systemschrift** |
| D4 | Zahlen in Monospace | alle · gemischt | **entschieden: alle Zahlen Monospace** (auch KPI-Kacheln) |
| D5 | Seitenleiste im Hellmodus | dunkel · hell | **entschieden: immer dunkel** |
| D6 | Mock-Modus Standard | an · automatisch · aus | **entschieden: aus**; nur per Schalter/`?mock=1`, dann deutlich gekennzeichnet (Band + Badge) |
| D7 | Mock-Schalter in Produktion | immer sichtbar · per Konfiguration ausblendbar | **entschieden, umgesetzt (AIGW-77):** `admin.ui.mock: false` blendet aus, Standard sichtbar |
| D8 | Bearbeiten | Dialog · Detailseite je Objekt | **entschieden, umgesetzt:** Detailseiten mit Übersicht/Nutzung/Audit; Anlegen/Bearbeiten weiter als Dialog |
| D9 | Einstellungen von Gruppen/Deployments | JSON-Feld · strukturierte Formulare | **entschieden, umgesetzt:** strukturierte Felder, JSON als „Erweitert“ |
| D10 | Routing-Regeln aus der Musterseite | entfallen · eigene Ressource | **entschieden:** entfallen (Aliasse) |
| D11 | Große Listen | im Browser filtern · serverseitige Pagination | **entschieden, umgesetzt:** serverseitig (Ausnahmen: kleine Kataloglisten, §5.6) |
| D12 | Bootstrap/Nur-YAML erkennen | Token-Dialog immer ohne OIDC, Nur-YAML erst beim ersten 403 (heute) · `auth/info` meldet `bootstrap` und `readOnly` | kleine API-Erweiterung von `auth/info` (zwei Felder), dann gezielte Hinweise vorab |
