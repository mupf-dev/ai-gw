-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-155 Upstream-Anmeldung der MCP-Server, Stufe 4 (postgres; Gegenstück in
-- migrations/sqlite/0024_mcp_user_token.sql, Konzept 20 §8.3/§8.4):
--   * mcp_user_token: Verbindung je (Nutzer, Server, Profil) der Verfahren oauth2-user und
--     user-token. Access-/Refresh-Token AES-256-GCM mit dem Master-Key (key_id, nonce,
--     ciphertext); AAD = id ‖ user_id ‖ server_id ‖ profile. Löschen des Nutzers bzw. Servers
--     löscht die Tokens. Refresh genau einmal über alle Instanzen (bedingte Lease,
--     refresh_lease_until/owner, version). last_error nur als Code, nie Text des Servers.
--   * mcp_oauth_state: laufender Verbinden-Vorgang (state-Hash, PKCE-Verifier verschlüsselt),
--     einmalig, Ablauf mcp.auth.state_ttl_secs.
--   * mcp_oauth_client: Ergebnis einer dynamischen Registrierung (RFC 7591) je (Server, Issuer),
--     Client-Secret verschlüsselt.
--   * request_log.mcp_auth: gewählte Upstream-Anmeldung eines tools/call (Verfahren, Profil,
--     Bindung, Art, wirksamer Nutzer) – nie Tokens.
CREATE TABLE mcp_user_token (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    mcp_server_id       UUID NOT NULL REFERENCES mcp_server (id) ON DELETE CASCADE,
    profile             TEXT COLLATE "C" NOT NULL,
    method              TEXT NOT NULL CHECK (method IN ('oauth2-user', 'user-token')),
    status              TEXT NOT NULL
        CHECK (status IN ('connected', 'expired', 'revoked', 'needs-consent')),
    issuer              TEXT,
    client_id           TEXT,
    scopes              TEXT,
    config_hash         TEXT NOT NULL,
    access_expires_at   TIMESTAMPTZ,
    refresh_expires_at  TIMESTAMPTZ,
    has_refresh         BOOLEAN NOT NULL DEFAULT FALSE,
    key_id              TEXT NOT NULL,
    nonce               BYTEA NOT NULL,
    ciphertext          BYTEA NOT NULL,
    version             BIGINT NOT NULL DEFAULT 1,
    refresh_lease_until TIMESTAMPTZ,
    refresh_lease_owner TEXT,
    failures            INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    last_used_at        TIMESTAMPTZ,
    UNIQUE (user_id, mcp_server_id, profile)
);
CREATE INDEX mcp_user_token_server ON mcp_user_token (mcp_server_id, status);

CREATE TABLE mcp_oauth_state (
    state_hash    TEXT PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    mcp_server_id UUID NOT NULL REFERENCES mcp_server (id) ON DELETE CASCADE,
    profile       TEXT COLLATE "C" NOT NULL,
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    config_hash   TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    nonce         BYTEA NOT NULL,
    ciphertext    BYTEA NOT NULL,
    scopes        TEXT,
    return_to     TEXT,
    created_at    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX mcp_oauth_state_expires ON mcp_oauth_state (expires_at);

CREATE TABLE mcp_oauth_client (
    id            UUID PRIMARY KEY,
    mcp_server_id UUID NOT NULL REFERENCES mcp_server (id) ON DELETE CASCADE,
    issuer        TEXT NOT NULL,
    redirect_uri  TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    auth_method   TEXT NOT NULL,
    key_id        TEXT,
    nonce         BYTEA,
    ciphertext    BYTEA,
    secret_expires_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (mcp_server_id, issuer, redirect_uri)
);

ALTER TABLE request_log ADD COLUMN mcp_auth JSONB;
