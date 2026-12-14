-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-163 Automatische Läufe (postgres; Gegenstück in migrations/sqlite/0027_run_auto.sql,
-- Konzept 19 §11):
--   * run.origin: `token` (ausgestellte Laufkennung, Bestand) | `auto` (beobachteter Lauf
--     ohne Laufkennung, `runs.auto: session`).
--   * run.session_kind: `mcp-session` | `conversation` | `client` (nur bei `auto`).
--   * run.session_ref: gekürzter Hash der Kennung – nie die Session-ID oder Nutzerkennung selbst.
-- Auto-Läufe werden gepuffert per Upsert über die (deterministische) ID angelegt; `expires_at`
-- (letzter Aufruf + Leerlauf) wird nur verlängert. Aufbewahrung wie alle Läufe.
ALTER TABLE run ADD COLUMN origin TEXT NOT NULL DEFAULT 'token';
ALTER TABLE run ADD COLUMN session_kind TEXT;
ALTER TABLE run ADD COLUMN session_ref TEXT;
CREATE INDEX run_origin ON run (origin, created_at);
