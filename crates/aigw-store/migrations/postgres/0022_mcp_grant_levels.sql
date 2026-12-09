-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-153 MCP-Freigaben auf allen Ebenen (postgres; Gegenstück in
-- migrations/sqlite/0022_mcp_grant_levels.sql, Konzept 20 §3.4, E37):
--   * subject_id darf NULL sein (Ebene `global`).
--   * CHECK auf subject_level (`global`, `organization`, `team`, `api-key`, `agent`).
--   * mode: `allow` (Standard, erteilt) | `limit` (Obergrenze). Bestand = `allow`, damit ist die
--     Auswertung exakt die bisherige (Team-Freigabe Obergrenze, Key schränkt ein).
--   * Index (mcp_server_id, subject_level, subject_id) für die Auswertung je Server.
ALTER TABLE mcp_grant ALTER COLUMN subject_id DROP NOT NULL;
ALTER TABLE mcp_grant ADD CONSTRAINT mcp_grant_subject_level
    CHECK (subject_level IN ('global', 'organization', 'team', 'api-key', 'agent'));
ALTER TABLE mcp_grant ADD CONSTRAINT mcp_grant_global_target
    CHECK ((subject_level = 'global') = (subject_id IS NULL));
ALTER TABLE mcp_grant ADD COLUMN mode TEXT NOT NULL DEFAULT 'allow';
ALTER TABLE mcp_grant ADD CONSTRAINT mcp_grant_mode CHECK (mode IN ('allow', 'limit'));
CREATE INDEX mcp_grant_server_subject ON mcp_grant (mcp_server_id, subject_level, subject_id);
