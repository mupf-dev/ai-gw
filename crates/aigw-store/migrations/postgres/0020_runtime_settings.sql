-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-144 Laufzeit-Einstellungen als Ressourcen (postgres; Gegenstück in
-- migrations/sqlite/0020_runtime_settings.sql):
--   * gateway_settings: Ressource `GatewaySettings` (genau ein Objekt `default`), gesetzte
--     Felder als JSON; leere Felder = Wert aus der Startkonfiguration.
--   * egress_policy: Ressource `EgressPolicy`, zusätzliche Allow-/Denylisten des Egress-Proxys
--     je Ebene (global, organization, team, api-key).
--   * webhook: Ressource `Webhook`, Ereignis-Empfänger; Signatur-Geheimnis nur als Verweis auf
--     ein `Secret` (nie Klartext).
CREATE TABLE gateway_settings (
    id         UUID PRIMARY KEY,
    name       TEXT COLLATE "C" NOT NULL UNIQUE,
    labels     JSONB NOT NULL DEFAULT '{}',
    settings   JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE egress_policy (
    id          UUID PRIMARY KEY,
    name        TEXT COLLATE "C" NOT NULL UNIQUE,
    labels      JSONB NOT NULL DEFAULT '{}',
    level       TEXT NOT NULL,
    target_id   UUID,
    allow_list  JSONB NOT NULL DEFAULT '[]',
    deny_list   JSONB NOT NULL DEFAULT '[]',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX egress_policy_target ON egress_policy (level, target_id);

CREATE TABLE webhook (
    id           UUID PRIMARY KEY,
    name         TEXT COLLATE "C" NOT NULL UNIQUE,
    labels       JSONB NOT NULL DEFAULT '{}',
    url          TEXT NOT NULL,
    events       JSONB NOT NULL DEFAULT '[]',
    secret_id    UUID REFERENCES secret (id),
    secret_field TEXT,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    timeout_ms   BIGINT,
    max_attempts BIGINT,
    description  TEXT,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);
