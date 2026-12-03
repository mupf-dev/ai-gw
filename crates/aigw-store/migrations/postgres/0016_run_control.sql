-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-129/130/131 Lauf-Kontrolle (postgres; Gegenstück in migrations/sqlite/0016_run_control.sql):
--   * run: ein Agentenlauf (Laufkennung, Auslöser, Zustand tainted/sensitive – nur setzbar –,
--     Sperre, Zähler). Kein Fremdschlüssel auf api_key: Läufe bleiben als Nachweis erhalten,
--     auch wenn der Key gelöscht wird (Namen werden zur Anzeige mitgeschrieben).
--   * run_event: append-only Ereignisse je Lauf (Ausstellung, Sperre, Zustandswechsel mit
--     Quelle, Ablehnung, Verweis auf Tool-Aufrufe). Nur Metadaten, nie Inhalte – Grundlage der
--     späteren Zeitleiste (Traceability).
--   * mcp_server.classification: Einstufung der Tools (source/effect, AIGW-130).
--   * mcp_grant.require_run: Tool-Aufrufe nur mit gültiger Laufkennung.
--   * tool_policy.when_cond/applies_to: Bedingungen auf den Laufzustand, Geltung LLM/MCP.
--   * request_log.run_id: Korrelation von LLM- und MCP-Aufrufen eines Laufs.
CREATE TABLE run (
    id                UUID PRIMARY KEY,
    api_key_id        UUID NOT NULL,
    api_key_name      TEXT NOT NULL,
    team_id           UUID,
    team_name         TEXT,
    organization_id   UUID,
    organization_name TEXT,
    subject           TEXT,
    agent             TEXT,
    trigger_kind      TEXT NOT NULL,
    trigger_ref       TEXT,
    trigger_trusted   BOOLEAN NOT NULL,
    workload          JSONB,
    created_at        TIMESTAMPTZ NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    revoked_by        TEXT,
    revoke_reason     TEXT,
    tainted           BOOLEAN NOT NULL DEFAULT FALSE,
    tainted_at        TIMESTAMPTZ,
    sensitive         BOOLEAN NOT NULL DEFAULT FALSE,
    sensitive_at      TIMESTAMPTZ,
    tool_calls        BIGINT NOT NULL DEFAULT 0,
    llm_calls         BIGINT NOT NULL DEFAULT 0,
    denied            BIGINT NOT NULL DEFAULT 0,
    last_call_at      TIMESTAMPTZ
);
CREATE INDEX run_key ON run (api_key_id, created_at);
CREATE INDEX run_team ON run (team_id, created_at);
CREATE INDEX run_created ON run (created_at);
CREATE INDEX run_revoked ON run (revoked_at);
CREATE INDEX run_expires ON run (expires_at);
CREATE INDEX run_trigger_ref ON run (trigger_ref);

CREATE TABLE run_event (
    id         UUID PRIMARY KEY,           -- UUIDv7 (zeitlich sortierbar)
    run_id     UUID NOT NULL REFERENCES run (id) ON DELETE CASCADE,
    at         TIMESTAMPTZ NOT NULL,
    kind       TEXT NOT NULL,              -- issued | revoked | tainted | sensitive | denied | tool-call
    server     TEXT,
    tool       TEXT,
    request_id UUID,
    actor      TEXT,
    data       JSONB                       -- kleine Metadaten (JSON), nie Inhalte
);
CREATE INDEX run_event_run ON run_event (run_id, at);

ALTER TABLE mcp_server ADD COLUMN classification JSONB;
ALTER TABLE mcp_grant ADD COLUMN require_run BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE tool_policy ADD COLUMN when_cond JSONB;
ALTER TABLE tool_policy ADD COLUMN applies_to JSONB NOT NULL DEFAULT '[]';
ALTER TABLE request_log ADD COLUMN run_id UUID;
CREATE INDEX request_log_run ON request_log (run_id) WHERE run_id IS NOT NULL;
