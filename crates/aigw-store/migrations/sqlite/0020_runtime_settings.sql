-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-144 Laufzeit-Einstellungen als Ressourcen (sqlite; Gegenstück in
-- migrations/postgres/0020_runtime_settings.sql):
--   * gateway_settings: Ressource `GatewaySettings` (genau ein Objekt `default`), gesetzte
--     Felder als JSON; leere Felder = Wert aus der Startkonfiguration.
--   * egress_policy: Ressource `EgressPolicy`, zusätzliche Allow-/Denylisten des Egress-Proxys
--     je Ebene (global, organization, team, api-key).
--   * webhook: Ressource `Webhook`, Ereignis-Empfänger; Signatur-Geheimnis nur als Verweis auf
--     ein `Secret` (nie Klartext).
CREATE TABLE gateway_settings (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    labels     TEXT NOT NULL DEFAULT '{}',
    settings   TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE egress_policy (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    labels      TEXT NOT NULL DEFAULT '{}',
    level       TEXT NOT NULL,
    target_id   TEXT,
    allow_list  TEXT NOT NULL DEFAULT '[]',
    deny_list   TEXT NOT NULL DEFAULT '[]',
    enabled     INTEGER NOT NULL DEFAULT 1,
    description TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX egress_policy_target ON egress_policy (level, target_id);

CREATE TABLE webhook (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    labels       TEXT NOT NULL DEFAULT '{}',
    url          TEXT NOT NULL,
    events       TEXT NOT NULL DEFAULT '[]',
    secret_id    TEXT REFERENCES secret (id),
    secret_field TEXT,
    enabled      INTEGER NOT NULL DEFAULT 1,
    timeout_ms   INTEGER,
    max_attempts INTEGER,
    description  TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
