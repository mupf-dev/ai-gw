-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-157 Ebene `agent` für MCP-Freigaben, Stufe 5 (sqlite; Gegenstück in
-- migrations/postgres/0025_mcp_agent_level.sql, Konzept 20 §3.1/§8.4, K3):
--   * mcp_grant.subject_text: Ziel der Ebene `agent` als Text `<aussteller>/<kennung>` (Wert aus
--     ApiKey.spec.workloadIdentities) – kein Fremdschlüssel. Genau eines von subject_id und
--     subject_text, außer bei `global` (beide leer). Unter SQLite heißt das (neuer CHECK):
--     Tabelle neu aufbauen.
--   * Bestand bleibt unverändert (subject_text NULL).
CREATE TABLE mcp_grant_new (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    labels        TEXT NOT NULL DEFAULT '{}',
    mcp_server_id TEXT NOT NULL REFERENCES mcp_server (id) ON DELETE CASCADE,
    subject_level TEXT NOT NULL
        CHECK (subject_level IN ('global', 'organization', 'team', 'api-key', 'agent')),
    subject_id    TEXT,
    tools         TEXT NOT NULL DEFAULT '[]',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    require_run   INTEGER NOT NULL DEFAULT 0,
    mode          TEXT NOT NULL DEFAULT 'allow' CHECK (mode IN ('allow', 'limit')),
    subject_text  TEXT,
    CHECK ((subject_level IN ('global', 'agent')) = (subject_id IS NULL)),
    CHECK ((subject_level = 'agent') = (subject_text IS NOT NULL))
);
INSERT INTO mcp_grant_new (id, name, labels, mcp_server_id, subject_level, subject_id, tools,
                           created_at, updated_at, require_run, mode, subject_text)
    SELECT id, name, labels, mcp_server_id, subject_level, subject_id, tools, created_at,
           updated_at, require_run, mode, NULL
    FROM mcp_grant;
DROP TABLE mcp_grant;
ALTER TABLE mcp_grant_new RENAME TO mcp_grant;
CREATE INDEX mcp_grant_subject ON mcp_grant (subject_level, subject_id);
CREATE INDEX mcp_grant_server_subject ON mcp_grant (mcp_server_id, subject_level, subject_id);
CREATE INDEX mcp_grant_subject_text ON mcp_grant (mcp_server_id, subject_level, subject_text);
