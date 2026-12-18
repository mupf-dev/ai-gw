-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-191 Nutzung und Kosten je Nutzer (SQLite; Gegenstück in
-- migrations/postgres/0029_rollup_user.sql, Entscheidung AIGW-190: eigene Spalte statt Ableitung):
--   * request_log.user_id und user_id als weitere Schlüsselspalte der Minuten-/Stunden-Rollups
--     ('' = kein Nutzer). Gezählt wird der wirksame Nutzer: delegierter Nutzer (Workload-Token,
--     zuordenbar über oidcIssuer/oidcSubject), sonst Besitzer des Keys.
--   * Altdaten: Nachtrag über die heutige Zuordnung api_key.user_id (genauer geht es nicht).
--   * SQLite kann den Primärschlüssel nicht ändern: die Rollup-Tabellen werden neu aufgebaut.

ALTER TABLE request_log ADD COLUMN user_id TEXT;
UPDATE request_log SET user_id = (SELECT k.user_id FROM api_key k WHERE k.id = request_log.api_key_id)
    WHERE api_key_id IS NOT NULL;
CREATE INDEX request_log_user_at ON request_log (user_id, at) WHERE user_id IS NOT NULL;

CREATE TABLE usage_rollup_new (
    bucket_start       INTEGER NOT NULL,
    api_key_id         TEXT NOT NULL DEFAULT '',
    team_id            TEXT NOT NULL DEFAULT '',
    organization_id    TEXT NOT NULL DEFAULT '',
    model_group        TEXT NOT NULL DEFAULT '',
    deployment_id      TEXT NOT NULL DEFAULT '',
    error_class        TEXT NOT NULL DEFAULT '',
    requests           INTEGER NOT NULL DEFAULT 0,
    errors             INTEGER NOT NULL DEFAULT 0,
    cache_hits         INTEGER NOT NULL DEFAULT 0,
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cached_tokens      INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens   INTEGER NOT NULL DEFAULT 0,
    cost               INTEGER NOT NULL DEFAULT 0,
    latency_ms_sum     INTEGER NOT NULL DEFAULT 0,
    estimated          INTEGER NOT NULL DEFAULT 0,
    aborted            INTEGER NOT NULL DEFAULT 0,
    ttft_ms_sum        INTEGER NOT NULL DEFAULT 0,
    ttft_count         INTEGER NOT NULL DEFAULT 0,
    lat_le_25          INTEGER NOT NULL DEFAULT 0,
    lat_le_50          INTEGER NOT NULL DEFAULT 0,
    lat_le_100         INTEGER NOT NULL DEFAULT 0,
    lat_le_250         INTEGER NOT NULL DEFAULT 0,
    lat_le_500         INTEGER NOT NULL DEFAULT 0,
    lat_le_1000        INTEGER NOT NULL DEFAULT 0,
    lat_le_2500        INTEGER NOT NULL DEFAULT 0,
    lat_le_5000        INTEGER NOT NULL DEFAULT 0,
    lat_le_10000       INTEGER NOT NULL DEFAULT 0,
    lat_le_30000       INTEGER NOT NULL DEFAULT 0,
    lat_le_60000       INTEGER NOT NULL DEFAULT 0,
    lat_inf            INTEGER NOT NULL DEFAULT 0,
    ttft_le_25         INTEGER NOT NULL DEFAULT 0,
    ttft_le_50         INTEGER NOT NULL DEFAULT 0,
    ttft_le_100        INTEGER NOT NULL DEFAULT 0,
    ttft_le_250        INTEGER NOT NULL DEFAULT 0,
    ttft_le_500        INTEGER NOT NULL DEFAULT 0,
    ttft_le_1000       INTEGER NOT NULL DEFAULT 0,
    ttft_le_2500       INTEGER NOT NULL DEFAULT 0,
    ttft_le_5000       INTEGER NOT NULL DEFAULT 0,
    ttft_le_10000      INTEGER NOT NULL DEFAULT 0,
    ttft_le_30000      INTEGER NOT NULL DEFAULT 0,
    ttft_le_60000      INTEGER NOT NULL DEFAULT 0,
    ttft_inf           INTEGER NOT NULL DEFAULT 0,
    cost_input         INTEGER NOT NULL DEFAULT 0,
    cost_cache_read    INTEGER NOT NULL DEFAULT 0,
    cost_cache_write   INTEGER NOT NULL DEFAULT 0,
    cost_output        INTEGER NOT NULL DEFAULT 0,
    cache_read_saved   INTEGER NOT NULL DEFAULT 0,
    plugin_cost        INTEGER NOT NULL DEFAULT 0,
    plugin_input_tokens INTEGER NOT NULL DEFAULT 0,
    plugin_output_tokens INTEGER NOT NULL DEFAULT 0,
    user_id            TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class,
                 user_id)
);
INSERT INTO usage_rollup_new (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class, requests, errors, cache_hits, input_tokens, output_tokens, cached_tokens, cache_write_tokens, reasoning_tokens, cost, latency_ms_sum, estimated, aborted, ttft_ms_sum, ttft_count, lat_le_25, lat_le_50, lat_le_100, lat_le_250, lat_le_500, lat_le_1000, lat_le_2500, lat_le_5000, lat_le_10000, lat_le_30000, lat_le_60000, lat_inf, ttft_le_25, ttft_le_50, ttft_le_100, ttft_le_250, ttft_le_500, ttft_le_1000, ttft_le_2500, ttft_le_5000, ttft_le_10000, ttft_le_30000, ttft_le_60000, ttft_inf, cost_input, cost_cache_read, cost_cache_write, cost_output, cache_read_saved, plugin_cost, plugin_input_tokens, plugin_output_tokens, user_id)
    SELECT r.bucket_start, r.api_key_id, r.team_id, r.organization_id, r.model_group, r.deployment_id, r.error_class, r.requests, r.errors, r.cache_hits, r.input_tokens, r.output_tokens, r.cached_tokens, r.cache_write_tokens, r.reasoning_tokens, r.cost, r.latency_ms_sum, r.estimated, r.aborted, r.ttft_ms_sum, r.ttft_count, r.lat_le_25, r.lat_le_50, r.lat_le_100, r.lat_le_250, r.lat_le_500, r.lat_le_1000, r.lat_le_2500, r.lat_le_5000, r.lat_le_10000, r.lat_le_30000, r.lat_le_60000, r.lat_inf, r.ttft_le_25, r.ttft_le_50, r.ttft_le_100, r.ttft_le_250, r.ttft_le_500, r.ttft_le_1000, r.ttft_le_2500, r.ttft_le_5000, r.ttft_le_10000, r.ttft_le_30000, r.ttft_le_60000, r.ttft_inf, r.cost_input, r.cost_cache_read, r.cost_cache_write, r.cost_output, r.cache_read_saved, r.plugin_cost, r.plugin_input_tokens, r.plugin_output_tokens,
           COALESCE((SELECT k.user_id FROM api_key k WHERE k.id = r.api_key_id), '')
    FROM usage_rollup r;
DROP TABLE usage_rollup;
ALTER TABLE usage_rollup_new RENAME TO usage_rollup;
CREATE INDEX usage_rollup_team ON usage_rollup (team_id, bucket_start);
CREATE INDEX usage_rollup_model ON usage_rollup (model_group, bucket_start);
CREATE INDEX usage_rollup_deployment ON usage_rollup (deployment_id, bucket_start);
CREATE INDEX usage_rollup_key ON usage_rollup (api_key_id, bucket_start);
CREATE INDEX usage_rollup_org ON usage_rollup (organization_id, bucket_start);
CREATE INDEX usage_rollup_user ON usage_rollup (user_id, bucket_start);

CREATE TABLE usage_rollup_hour_new (
    bucket_start       INTEGER NOT NULL,
    api_key_id         TEXT NOT NULL DEFAULT '',
    team_id            TEXT NOT NULL DEFAULT '',
    organization_id    TEXT NOT NULL DEFAULT '',
    model_group        TEXT NOT NULL DEFAULT '',
    deployment_id      TEXT NOT NULL DEFAULT '',
    error_class        TEXT NOT NULL DEFAULT '',
    requests           INTEGER NOT NULL DEFAULT 0,
    errors             INTEGER NOT NULL DEFAULT 0,
    cache_hits         INTEGER NOT NULL DEFAULT 0,
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cached_tokens      INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens   INTEGER NOT NULL DEFAULT 0,
    cost               INTEGER NOT NULL DEFAULT 0,
    latency_ms_sum     INTEGER NOT NULL DEFAULT 0,
    estimated          INTEGER NOT NULL DEFAULT 0,
    aborted            INTEGER NOT NULL DEFAULT 0,
    ttft_ms_sum        INTEGER NOT NULL DEFAULT 0,
    ttft_count         INTEGER NOT NULL DEFAULT 0,
    lat_le_25          INTEGER NOT NULL DEFAULT 0,
    lat_le_50          INTEGER NOT NULL DEFAULT 0,
    lat_le_100         INTEGER NOT NULL DEFAULT 0,
    lat_le_250         INTEGER NOT NULL DEFAULT 0,
    lat_le_500         INTEGER NOT NULL DEFAULT 0,
    lat_le_1000        INTEGER NOT NULL DEFAULT 0,
    lat_le_2500        INTEGER NOT NULL DEFAULT 0,
    lat_le_5000        INTEGER NOT NULL DEFAULT 0,
    lat_le_10000       INTEGER NOT NULL DEFAULT 0,
    lat_le_30000       INTEGER NOT NULL DEFAULT 0,
    lat_le_60000       INTEGER NOT NULL DEFAULT 0,
    lat_inf            INTEGER NOT NULL DEFAULT 0,
    ttft_le_25         INTEGER NOT NULL DEFAULT 0,
    ttft_le_50         INTEGER NOT NULL DEFAULT 0,
    ttft_le_100        INTEGER NOT NULL DEFAULT 0,
    ttft_le_250        INTEGER NOT NULL DEFAULT 0,
    ttft_le_500        INTEGER NOT NULL DEFAULT 0,
    ttft_le_1000       INTEGER NOT NULL DEFAULT 0,
    ttft_le_2500       INTEGER NOT NULL DEFAULT 0,
    ttft_le_5000       INTEGER NOT NULL DEFAULT 0,
    ttft_le_10000      INTEGER NOT NULL DEFAULT 0,
    ttft_le_30000      INTEGER NOT NULL DEFAULT 0,
    ttft_le_60000      INTEGER NOT NULL DEFAULT 0,
    ttft_inf           INTEGER NOT NULL DEFAULT 0,
    cost_input         INTEGER NOT NULL DEFAULT 0,
    cost_cache_read    INTEGER NOT NULL DEFAULT 0,
    cost_cache_write   INTEGER NOT NULL DEFAULT 0,
    cost_output        INTEGER NOT NULL DEFAULT 0,
    cache_read_saved   INTEGER NOT NULL DEFAULT 0,
    plugin_cost        INTEGER NOT NULL DEFAULT 0,
    plugin_input_tokens INTEGER NOT NULL DEFAULT 0,
    plugin_output_tokens INTEGER NOT NULL DEFAULT 0,
    user_id            TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class,
                 user_id)
);
INSERT INTO usage_rollup_hour_new (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class, requests, errors, cache_hits, input_tokens, output_tokens, cached_tokens, cache_write_tokens, reasoning_tokens, cost, latency_ms_sum, estimated, aborted, ttft_ms_sum, ttft_count, lat_le_25, lat_le_50, lat_le_100, lat_le_250, lat_le_500, lat_le_1000, lat_le_2500, lat_le_5000, lat_le_10000, lat_le_30000, lat_le_60000, lat_inf, ttft_le_25, ttft_le_50, ttft_le_100, ttft_le_250, ttft_le_500, ttft_le_1000, ttft_le_2500, ttft_le_5000, ttft_le_10000, ttft_le_30000, ttft_le_60000, ttft_inf, cost_input, cost_cache_read, cost_cache_write, cost_output, cache_read_saved, plugin_cost, plugin_input_tokens, plugin_output_tokens, user_id)
    SELECT r.bucket_start, r.api_key_id, r.team_id, r.organization_id, r.model_group, r.deployment_id, r.error_class, r.requests, r.errors, r.cache_hits, r.input_tokens, r.output_tokens, r.cached_tokens, r.cache_write_tokens, r.reasoning_tokens, r.cost, r.latency_ms_sum, r.estimated, r.aborted, r.ttft_ms_sum, r.ttft_count, r.lat_le_25, r.lat_le_50, r.lat_le_100, r.lat_le_250, r.lat_le_500, r.lat_le_1000, r.lat_le_2500, r.lat_le_5000, r.lat_le_10000, r.lat_le_30000, r.lat_le_60000, r.lat_inf, r.ttft_le_25, r.ttft_le_50, r.ttft_le_100, r.ttft_le_250, r.ttft_le_500, r.ttft_le_1000, r.ttft_le_2500, r.ttft_le_5000, r.ttft_le_10000, r.ttft_le_30000, r.ttft_le_60000, r.ttft_inf, r.cost_input, r.cost_cache_read, r.cost_cache_write, r.cost_output, r.cache_read_saved, r.plugin_cost, r.plugin_input_tokens, r.plugin_output_tokens,
           COALESCE((SELECT k.user_id FROM api_key k WHERE k.id = r.api_key_id), '')
    FROM usage_rollup_hour r;
DROP TABLE usage_rollup_hour;
ALTER TABLE usage_rollup_hour_new RENAME TO usage_rollup_hour;
CREATE INDEX usage_rollup_hour_team ON usage_rollup_hour (team_id, bucket_start);
CREATE INDEX usage_rollup_hour_key ON usage_rollup_hour (api_key_id, bucket_start);
CREATE INDEX usage_rollup_hour_org ON usage_rollup_hour (organization_id, bucket_start);
CREATE INDEX usage_rollup_hour_model ON usage_rollup_hour (model_group, bucket_start);
CREATE INDEX usage_rollup_hour_deployment ON usage_rollup_hour (deployment_id, bucket_start);
CREATE INDEX usage_rollup_hour_user ON usage_rollup_hour (user_id, bucket_start);
