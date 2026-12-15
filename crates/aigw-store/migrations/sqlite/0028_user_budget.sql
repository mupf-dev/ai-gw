-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-183 Budgets je Nutzer (sqlite; Gegenstück in migrations/postgres/0028_user_budget.sql,
-- Konzept 11 §11, LiteLLM-kompatible Admin-API):
--   * app_user.teams: Team-Mitgliedschaften (Namen, JSON-Liste).
--   * app_user.allowed_models, limits, budget, metadata: Modellfreigabe, Limits und Budget
--     über alle Keys des Nutzers (Zählerebene `user`, Budgetebene `user`), freie Metadaten.
ALTER TABLE app_user ADD COLUMN teams TEXT NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN allowed_models TEXT NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN limits TEXT NOT NULL DEFAULT '[]';
ALTER TABLE app_user ADD COLUMN budget TEXT;
ALTER TABLE app_user ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';
