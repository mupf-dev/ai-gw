-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-132 Freigabe schreibender Tool-Aufrufe (postgres; Gegenstück in
-- migrations/sqlite/0018_tool_approval.sql):
--   * tool_approval: ein Freigabeantrag, gebunden an Lauf (bzw. Key ohne Lauf), Server, Tool und
--     den SHA-256 der kanonischen Argumente (RFC 8785). Zustände pending → approved → executed
--     bzw. pending → rejected; Ablauf über expires_at. Kein Fremdschlüssel auf run/api_key:
--     Anträge bleiben als Nachweis, bis sie mit dem Lauf aufgeräumt werden.
--   * binding: `run:<id>` bzw. `key:<id>` – höchstens ein offener Antrag je Bindung, Server,
--     Tool und Hash (eindeutiger Teilindex, Wiedererkennung über Instanzen).
--   * Ereignisse in run_event: approval-requested, approval-decided, approval-executed.
CREATE TABLE tool_approval (
    id                UUID PRIMARY KEY,
    binding           TEXT NOT NULL,
    run_id            UUID,
    api_key_id        UUID NOT NULL,
    api_key_name      TEXT NOT NULL,
    api_key_user      TEXT,
    team_id           UUID,
    team_name         TEXT,
    organization_id   UUID,
    organization_name TEXT,
    subject           TEXT,
    agent             TEXT,
    trigger_ref       TEXT,
    server            TEXT COLLATE "C" NOT NULL,
    tool              TEXT COLLATE "C" NOT NULL,
    arguments         TEXT NOT NULL,
    args_hash         TEXT NOT NULL,
    source            TEXT NOT NULL,
    effect            TEXT NOT NULL,
    rule              TEXT NOT NULL,
    reason            TEXT NOT NULL,
    request_id        UUID,
    status            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    decided_at        TIMESTAMPTZ,
    decided_by        TEXT,
    decision_comment  TEXT,
    executed_at       TIMESTAMPTZ,
    executed_request_id UUID
);
CREATE UNIQUE INDEX tool_approval_open ON tool_approval (binding, server, tool, args_hash)
    WHERE status = 'pending';
CREATE INDEX tool_approval_lookup ON tool_approval (binding, server, tool, args_hash, created_at);
CREATE INDEX tool_approval_status ON tool_approval (status, created_at);
CREATE INDEX tool_approval_created ON tool_approval (created_at);
CREATE INDEX tool_approval_run ON tool_approval (run_id) WHERE run_id IS NOT NULL;
