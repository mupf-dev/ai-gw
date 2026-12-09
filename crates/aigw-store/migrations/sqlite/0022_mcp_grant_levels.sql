-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-153 MCP-Freigaben auf allen Ebenen (sqlite; Gegenstück in
-- migrations/postgres/0022_mcp_grant_levels.sql, Konzept 20 §3.4, E37):
--   * subject_id darf NULL sein (Ebene `global`) – unter SQLite heißt das: Tabelle neu aufbauen.
--   * CHECK auf subject_level (`global`, `organization`, `team`, `api-key`, `agent`).
--   * mode: `allow` (Standard, erteilt) | `limit` (Obergrenze). Bestand = `allow`, damit ist die
--     Auswertung exakt die bisherige (Team-Freigabe Obergrenze, Key schränkt ein).
--   * Index (mcp_server_id, subject_level, subject_id) für die Auswertung je Server.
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
    CHECK ((subject_level = 'global') = (subject_id IS NULL))
);
INSERT INTO mcp_grant_new (id, name, labels, mcp_server_id, subject_level, subject_id, tools,
                           created_at, updated_at, require_run, mode)
    SELECT id, name, labels, mcp_server_id, subject_level, subject_id, tools, created_at,
           updated_at, require_run, 'allow'
    FROM mcp_grant;
DROP TABLE mcp_grant;
ALTER TABLE mcp_grant_new RENAME TO mcp_grant;
CREATE INDEX mcp_grant_subject ON mcp_grant (subject_level, subject_id);
CREATE INDEX mcp_grant_server_subject ON mcp_grant (mcp_server_id, subject_level, subject_id);
