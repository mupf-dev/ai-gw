-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-154 Upstream-Anmeldung der MCP-Server, Stufe 2 (sqlite; Gegenstück in
-- migrations/postgres/0023_mcp_auth.sql, Konzept 20 §8.1/§8.2):
--   * mcp_server.auth (Profil `default`) und auth_profiles (benannte Profile): nur Verfahren
--     und Secret-Verweise, nie Werte. Bestand: NULL bzw. {} → Altweg credential/secret = static.
--   * mcp_credential_binding: ordnet einer Ebene (organization, team, api-key; agent ab Stufe 5
--     über subject_text) ein Profil (profile) oder eine eigene Anmeldung (auth) zu – genau eines.
--     Je (Server, Ebene, Ziel) höchstens eine Bindung.
ALTER TABLE mcp_server ADD COLUMN auth TEXT;
ALTER TABLE mcp_server ADD COLUMN auth_profiles TEXT NOT NULL DEFAULT '{}';

CREATE TABLE mcp_credential_binding (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    labels        TEXT NOT NULL DEFAULT '{}',
    mcp_server_id TEXT NOT NULL REFERENCES mcp_server (id) ON DELETE CASCADE,
    subject_level TEXT NOT NULL
        CHECK (subject_level IN ('organization', 'team', 'api-key', 'agent')),
    subject_id    TEXT,
    subject_text  TEXT,
    profile       TEXT,
    auth          TEXT,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    CHECK ((profile IS NULL) <> (auth IS NULL)),
    CHECK ((subject_id IS NULL) <> (subject_text IS NULL))
);
CREATE UNIQUE INDEX mcp_credential_binding_subject_id
    ON mcp_credential_binding (mcp_server_id, subject_level, subject_id)
    WHERE subject_id IS NOT NULL;
CREATE UNIQUE INDEX mcp_credential_binding_subject_text
    ON mcp_credential_binding (mcp_server_id, subject_level, subject_text)
    WHERE subject_text IS NOT NULL;
CREATE INDEX mcp_credential_binding_subject ON mcp_credential_binding (subject_level, subject_id);
