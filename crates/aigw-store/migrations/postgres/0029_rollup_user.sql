-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-191 Nutzung und Kosten je Nutzer (Postgres; Gegenstück in
-- migrations/sqlite/0029_rollup_user.sql, Entscheidung AIGW-190: eigene Spalte statt Ableitung):
--   * request_log.user_id und user_id als weitere Schlüsselspalte der Minuten-/Stunden-Rollups
--     (Null-UUID = kein Nutzer). Gezählt wird der wirksame Nutzer: delegierter Nutzer
--     (Workload-Token, zuordenbar über oidcIssuer/oidcSubject), sonst Besitzer des Keys.
--   * Altdaten: Nachtrag über die heutige Zuordnung api_key.user_id (genauer geht es nicht).

ALTER TABLE request_log ADD COLUMN user_id UUID;
UPDATE request_log r SET user_id = k.user_id
    FROM api_key k WHERE k.id = r.api_key_id AND k.user_id IS NOT NULL;
CREATE INDEX request_log_user_at ON request_log (user_id, at) WHERE user_id IS NOT NULL;

ALTER TABLE usage_rollup
    ADD COLUMN user_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';
UPDATE usage_rollup r SET user_id = k.user_id
    FROM api_key k WHERE k.id = r.api_key_id AND k.user_id IS NOT NULL;
ALTER TABLE usage_rollup DROP CONSTRAINT usage_rollup_pkey;
ALTER TABLE usage_rollup ADD PRIMARY KEY
    (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class,
     user_id);
CREATE INDEX usage_rollup_user ON usage_rollup (user_id, bucket_start);

ALTER TABLE usage_rollup_hour
    ADD COLUMN user_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';
UPDATE usage_rollup_hour r SET user_id = k.user_id
    FROM api_key k WHERE k.id = r.api_key_id AND k.user_id IS NOT NULL;
ALTER TABLE usage_rollup_hour DROP CONSTRAINT usage_rollup_hour_pkey;
ALTER TABLE usage_rollup_hour ADD PRIMARY KEY
    (bucket_start, api_key_id, team_id, organization_id, model_group, deployment_id, error_class,
     user_id);
CREATE INDEX usage_rollup_hour_user ON usage_rollup_hour (user_id, bucket_start);
