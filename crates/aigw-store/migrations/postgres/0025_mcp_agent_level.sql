-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-157 Ebene `agent` für MCP-Freigaben, Stufe 5 (postgres; Gegenstück in
-- migrations/sqlite/0025_mcp_agent_level.sql, Konzept 20 §3.1/§8.4, K3):
--   * mcp_grant.subject_text: Ziel der Ebene `agent` als Text `<aussteller>/<kennung>` (Wert aus
--     ApiKey.spec.workloadIdentities) – kein Fremdschlüssel. Wie mcp_credential_binding
--     (Migration 0023) gilt: genau eines von subject_id und subject_text, außer bei `global`
--     (beide leer).
--   * Bestand bleibt unverändert (subject_text NULL).
ALTER TABLE mcp_grant ADD COLUMN subject_text TEXT;
ALTER TABLE mcp_grant DROP CONSTRAINT mcp_grant_global_target;
ALTER TABLE mcp_grant ADD CONSTRAINT mcp_grant_subject_target CHECK (
    ((subject_level IN ('global', 'agent')) = (subject_id IS NULL))
    AND ((subject_level = 'agent') = (subject_text IS NOT NULL))
);
CREATE INDEX mcp_grant_subject_text ON mcp_grant (mcp_server_id, subject_level, subject_text)
    WHERE subject_text IS NOT NULL;
