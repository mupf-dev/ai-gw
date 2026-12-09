#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mupf-dev
# SPDX-License-Identifier: FSL-1.1-ALv2
#
# Browser-Tests der Admin-UI gegen ein echtes `aigw serve` (UI eingebettet, CSP aus crates/aigw-admin):
# CSP-Prüfung der Overlays/Diagramme, Verwaltungsseiten gegen die echte Admin-API (Bootstrap-Token, ohne OIDC)
# und Screenshots (Musterseiten im Mock-Modus, echte Seiten mit per API angelegten Daten).
#
# Voraussetzung: ui/dist gebaut (pnpm build) – das aigw-Binary bettet es beim Übersetzen ein.
#   AIGW_BIN   fertiges Binary (Standard: target/debug/aigw, wird sonst gebaut)
#   E2E_OUT    Ergebnisordner (Standard: ui/e2e/results; Screenshots unter screens/)
#   E2E_GREP   nur passende Tests (Playwright --grep)
#   E2E_ARGS   weitere Playwright-Argumente (z. B. "--repeat-each 10" gegen sporadische Fehler)
set -euo pipefail

E2E=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
OUT=${E2E_OUT:-$E2E/results}
PORT=${AIGW_E2E_PORT:-4899}
BIN=${AIGW_BIN:-$ROOT/target/debug/aigw}

[[ -f "$ROOT/ui/dist/index.html" ]] || { echo "FEHLER: ui/dist fehlt – zuerst 'pnpm build' in ui/" >&2; exit 1; }
if [[ -z "${AIGW_BIN:-}" ]]; then (cd "$ROOT" && cargo build -q -p aigw); fi

rm -rf "$OUT" && mkdir -p "$OUT/screens"
RUN=$(mktemp -d)
printf 'server:\n  data:\n    listen: "127.0.0.1:%s"\n  control:\n    listen: "127.0.0.1:%s"\nstore:\n  url: "sqlite://%s/aigw.db?mode=rwc"\n' \
  "$PORT" "$PORT" "$RUN" > "$RUN/aigw.yaml"
# AIGW-77: Link-Vorlage zum Tracing-System (Log-Explorer).
printf 'admin:\n  ui:\n    trace_url: "https://tracing.example.org/trace/{traceId}"\n' >> "$RUN/aigw.yaml"
# AIGW-85: Preisvorschläge gegen eine lokale Fake-Retail-API (kein Internet nötig).
RETAIL_PORT=$((PORT + 2))
printf 'billing:\n  price_suggestions:\n    azure:\n      api_url: "http://127.0.0.1:%s/api/retail/prices"\n' "$RETAIL_PORT" >> "$RUN/aigw.yaml"
# AIGW-132: eingebauter MCP-Server aigw (web_fetch) für Freigabeanträge über /mcp.
# AIGW-157: Agent-Blueprint per YAML-Opt-in freigegeben (entra-agent-id, Gateway als Agent-Host).
printf 'mcp:\n  builtin:\n    web_fetch:\n      enabled: true\n  auth:\n    token_targets:\n      - scope_prefix: "api://e2e-mcp/"\n        hosts: ["mcp.example.org"]\n    agent_blueprints:\n      - client_id: "9d4e1b7a-2c6f-4a8e-b3d1-5f0a7c9e2b64"\n' >> "$RUN/aigw.yaml"
# AIGW-90: Managed Identity muss ausdrücklich freigegeben sein (AIGW-84-Tests mit Foundry-MI-Endpunkt).
printf 'upstream:\n  entra:\n    ambient_identity: true\n' >> "$RUN/aigw.yaml"
# AIGW-101: Signaturprüfung der WASM-Module mit einem Testschlüssel (privater Teil nur in tests/aigw101.spec.js);
# Übergangsmodus, damit die unsignierten Uploads von AIGW-63 weiter funktionieren.
printf 'wasm:\n  require_signature: false\n  trusted_keys:\n    - id: e2e-test\n      public_key: "MCowBQYDK2VwAyEAzE7fgt1PTL6EqPFBijaqM3R4YvdTwI3prnZJgrtvzc0="\n' >> "$RUN/aigw.yaml"
# AIGW-115: JWT-Aussteller (Entra) der Datenebene – der JWKS-Abruf erfolgt erst bei der ersten Token-Anfrage
# (im Test nicht erreichbar → 401); die UI bietet den Aussteller für Workload-Identitäten an.
printf 'auth:\n  jwt:\n    issuers:\n      - name: entra-e2e\n        profile: entra\n        tenant_id: "72f988bf-86f1-41af-91ab-2d7cd011db47"\n        audiences: ["api://ai-gw-e2e"]\n        jwks_uri: "http://127.0.0.1:9/keys"\n' >> "$RUN/aigw.yaml"
# Zweiter Server mit OIDC (Einladungen, F90): Issuer wird erst beim Login abgefragt, der Test meldet sich per
# Bootstrap-Token an (sessionStorage) und erzeugt nur Einladungslinks.
OIDC_PORT=$((PORT + 1))
mkdir -p "$RUN/oidc"
printf 'server:\n  data:\n    listen: "127.0.0.1:%s"\n  control:\n    listen: "127.0.0.1:%s"\nstore:\n  url: "sqlite://%s/oidc/aigw.db?mode=rwc"\nadmin:\n  auth:\n    oidc:\n      issuer: "http://127.0.0.1:9/realms/e2e"\n      client_id: aigw-e2e\n      redirect_url: "http://127.0.0.1:%s/admin/auth/callback"\n' \
  "$OIDC_PORT" "$OIDC_PORT" "$RUN" "$OIDC_PORT" > "$RUN/oidc/aigw.yaml"
# Wegwerf-Master-Key, -Bootstrap-Token und -Datenbank nur für diesen Lauf (ohne Key startet `aigw serve` nicht).
# AIGW-106: dritter Server mit Vier-Augen-Freigabe und Sigstore (Trust-Root aus den Test-Bundles);
# Bootstrap bleibt an, damit der Test einen zweiten Admin (Admin-Key) anlegen kann.
FOUR_PORT=$((PORT + 3))
mkdir -p "$RUN/four"
printf 'server:\n  data:\n    listen: "127.0.0.1:%s"\n  control:\n    listen: "127.0.0.1:%s"\nstore:\n  url: "sqlite://%s/four/aigw.db?mode=rwc"\nadmin:\n  auth:\n    bootstrap: "on"\n' \
  "$FOUR_PORT" "$FOUR_PORT" "$RUN" > "$RUN/four/aigw.yaml"
printf 'wasm:\n  four_eyes: true\n  require_signature: false\n  sigstore:\n    trusted_root: "%s"\n    identities:\n      - issuer: "https://token\\\\.actions\\\\.githubusercontent\\\\.com"\n        subject: "https://github\\\\.com/sigstore-conformance/.*"\n' \
  "$ROOT/crates/aigw-sigstore/tests/data/trusted_root.public-good.json" >> "$RUN/four/aigw.yaml"
# AIGW-155: Self-Service-Instanz (OIDC gegen fake-oauth.py, Nutzer ohne Rolle) mit MCP-Server, dessen Authorization
# Server und IdP ebenfalls fake-oauth.py ist (nur 127.0.0.1, ohne TLS erlaubt).
SELF_PORT=$((PORT + 4))
FAKE_OAUTH_PORT=$((PORT + 5))
mkdir -p "$RUN/self"
printf 'server:\n  data:\n    listen: "127.0.0.1:%s"\n  control:\n    listen: "127.0.0.1:%s"\nstore:\n  url: "sqlite://%s/self/aigw.db?mode=rwc"\n' \
  "$SELF_PORT" "$SELF_PORT" "$RUN" > "$RUN/self/aigw.yaml"
printf 'admin:\n  allow_private_upstreams: ["127.0.0.1"]\n  allow_insecure_upstreams: ["127.0.0.1"]\n  auth:\n    oidc:\n      issuer: "http://127.0.0.1:%s/oidc"\n      client_id: aigw-e2e\n      redirect_url: "http://127.0.0.1:%s/admin/auth/callback"\n      provision_users: false\n      self_service: true\n' \
  "$FAKE_OAUTH_PORT" "$SELF_PORT" >> "$RUN/self/aigw.yaml"
printf 'mcp:\n  auth:\n    public_base_url: "http://127.0.0.1:%s"\n' "$SELF_PORT" >> "$RUN/self/aigw.yaml"
TOKEN="aigw-admin-e2e-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
# AIGW-145: ein Startwert aus der Umgebung („durch Deployment festgelegt“ in der Startkonfiguration).
(cd "$RUN" && AIGW_MASTER_KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n') AIGW_BOOTSTRAP_TOKEN="$TOKEN" \
  AIGW_EVENTS__CONCURRENCY=4 exec "$BIN" serve --config "$RUN/aigw.yaml") > "$OUT/server.log" 2>&1 &
PID=$!
(cd "$RUN/oidc" && AIGW_MASTER_KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n') AIGW_BOOTSTRAP_TOKEN="$TOKEN" \
  exec "$BIN" serve --config "$RUN/oidc/aigw.yaml") > "$OUT/server-oidc.log" 2>&1 &
PID2=$!
(cd "$RUN/four" && AIGW_MASTER_KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n') AIGW_BOOTSTRAP_TOKEN="$TOKEN" \
  exec "$BIN" serve --config "$RUN/four/aigw.yaml") > "$OUT/server-four-eyes.log" 2>&1 &
PID4=$!
python3 "$E2E/fake-retail.py" "$RETAIL_PORT" > "$OUT/fake-retail.log" 2>&1 &
PID3=$!
(cd "$RUN/self" && AIGW_MASTER_KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n') AIGW_BOOTSTRAP_TOKEN="$TOKEN" \
  exec "$BIN" serve --config "$RUN/self/aigw.yaml") > "$OUT/server-self.log" 2>&1 &
PID5=$!
python3 "$E2E/fake-oauth.py" "$FAKE_OAUTH_PORT" > "$OUT/fake-oauth.log" 2>&1 &
PID6=$!
trap 'kill $PID $PID2 $PID3 $PID4 $PID5 $PID6 2>/dev/null || true; rm -rf "$RUN"' EXIT
for _ in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$PORT/admin/" && break; sleep 0.2; done
for _ in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$OIDC_PORT/admin/api/v1/version" && break; sleep 0.2; done
for _ in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$FOUR_PORT/admin/api/v1/version" && break; sleep 0.2; done
for _ in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$SELF_PORT/admin/api/v1/version" && break; sleep 0.2; done
for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:$FAKE_OAUTH_PORT/.well-known/oauth-authorization-server" && break; sleep 0.2; done
curl -fsS -D "$OUT/headers-admin.txt" -o /dev/null "http://127.0.0.1:$PORT/admin/"
grep -qi '^content-security-policy:' "$OUT/headers-admin.txt"

cd "$E2E"
if [[ -f pnpm-lock.yaml ]]; then pnpm install --frozen-lockfile; else pnpm install; fi
if ! ls "${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}" 2>/dev/null | grep -q chromium; then
  pnpm exec playwright install --with-deps chromium > "$OUT/playwright-install.log" 2>&1
fi
AIGW_SELF_URL="http://127.0.0.1:$SELF_PORT" AIGW_FAKE_OAUTH_URL="http://127.0.0.1:$FAKE_OAUTH_PORT" AIGW_FOUR_EYES_URL="http://127.0.0.1:$FOUR_PORT" AIGW_OIDC_URL="http://127.0.0.1:$OIDC_PORT" AIGW_URL="http://127.0.0.1:$PORT" AIGW_TOKEN="$TOKEN" E2E_OUT="$OUT" pnpm exec playwright test ${E2E_GREP:+--grep "$E2E_GREP"} ${E2E_ARGS:-}
