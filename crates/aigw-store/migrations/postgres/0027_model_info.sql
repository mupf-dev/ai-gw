-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-179 Fähigkeiten der Modellgruppen für Clients (postgres; Gegenstück in
-- migrations/sqlite/0027_model_info.sql, Konzept 10 §11):
--   * model_group.model_info: `spec.modelInfo` als JSON (Anzeigename, Reasoning und -Stufen,
--     Bilder, Tools, Token-Grenzen) oder NULL. Nur Angaben für `GET /v1/models` und
--     `GET /model_group/info`; das Gateway prüft Anfragen nicht dagegen.
ALTER TABLE model_group ADD COLUMN model_info JSONB;
