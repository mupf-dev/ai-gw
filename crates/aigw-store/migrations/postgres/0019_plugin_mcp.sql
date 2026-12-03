-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-134 Guardrails auf /mcp (postgres; Gegenstück in migrations/sqlite/0019_plugin_mcp.sql):
-- Plugin-Bindungen können statt an LLM-Anfragen an Tool-Aufrufe gebunden werden
-- (`spec.mcp`: Server-/Tool-Muster, JSON). NULL = wie bisher nur LLM-Anfragen.
ALTER TABLE plugin_binding ADD COLUMN mcp JSONB;
