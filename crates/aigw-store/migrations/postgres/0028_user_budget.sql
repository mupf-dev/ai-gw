-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-183 Budgets je Nutzer (postgres; Gegenstück in migrations/sqlite/0028_user_budget.sql,
-- Konzept 11 §11, LiteLLM-kompatible Admin-API):
--   * app_user.teams: Team-Mitgliedschaften (Namen, JSON-Liste).
--   * app_user.allowed_models, limits, budget, metadata: Modellfreigabe, Limits und Budget
--     über alle Keys des Nutzers (Zählerebene `user`, Budgetebene `user`), freie Metadaten.
ALTER TABLE app_user ADD COLUMN teams JSONB NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN allowed_models JSONB NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN limits JSONB NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN budget JSONB;
ALTER TABLE app_user ADD COLUMN metadata JSONB NOT NULL DEFAULT '{}';
