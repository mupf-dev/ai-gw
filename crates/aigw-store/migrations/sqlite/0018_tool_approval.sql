-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-132 Freigabe schreibender Tool-Aufrufe (sqlite; Gegenstück in
-- migrations/postgres/0018_tool_approval.sql):
--   * tool_approval: ein Freigabeantrag, gebunden an Lauf (bzw. Key ohne Lauf), Server, Tool und
--     den SHA-256 der kanonischen Argumente (RFC 8785). Zustände pending → approved → executed
--     bzw. pending → rejected; Ablauf über expires_at. Kein Fremdschlüssel auf run/api_key:
--     Anträge bleiben als Nachweis, bis sie mit dem Lauf aufgeräumt werden.
--   * binding: `run:<id>` bzw. `key:<id>` – höchstens ein offener Antrag je Bindung, Server,
--     Tool und Hash (eindeutiger Teilindex, Wiedererkennung über Instanzen).
--   * Ereignisse in run_event: approval-requested, approval-decided, approval-executed.
CREATE TABLE tool_approval (
    id                TEXT PRIMARY KEY,
    binding           TEXT NOT NULL,
    run_id            TEXT,
    api_key_id        TEXT NOT NULL,
    api_key_name      TEXT NOT NULL,
    api_key_user      TEXT,
    team_id           TEXT,
    team_name         TEXT,
    organization_id   TEXT,
    organization_name TEXT,
    subject           TEXT,
    agent             TEXT,
    trigger_ref       TEXT,
    server            TEXT NOT NULL,
    tool              TEXT NOT NULL,
    arguments         TEXT NOT NULL,
    args_hash         TEXT NOT NULL,
    source            TEXT NOT NULL,
    effect            TEXT NOT NULL,
    rule              TEXT NOT NULL,
    reason            TEXT NOT NULL,
    request_id        TEXT,
    status            TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    decided_at        INTEGER,
    decided_by        TEXT,
    decision_comment  TEXT,
    executed_at       INTEGER,
    executed_request_id TEXT
);
CREATE UNIQUE INDEX tool_approval_open ON tool_approval (binding, server, tool, args_hash)
    WHERE status = 'pending';
CREATE INDEX tool_approval_lookup ON tool_approval (binding, server, tool, args_hash, created_at);
CREATE INDEX tool_approval_status ON tool_approval (status, created_at);
CREATE INDEX tool_approval_created ON tool_approval (created_at);
CREATE INDEX tool_approval_run ON tool_approval (run_id) WHERE run_id IS NOT NULL;
