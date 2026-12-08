-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-145 Startup-Overrides (postgres; Gegenstück in migrations/sqlite/0021_startup_overrides.sql):
-- neustartpflichtige Startwerte, in der Admin-UI geändert und beim nächsten Start übernommen.
-- Genau eine Zeile (id = 1); `doc` = JSON-Objekt {YAML-Pfad: Wert}. Betriebszustand, keine
-- Ressource (kein Snapshot, kein GitOps-Export, E34); Änderungen stehen im Audit-Log.
CREATE TABLE startup_override (
    id         SMALLINT PRIMARY KEY CHECK (id = 1),
    doc        JSONB NOT NULL DEFAULT '{}',
    revision   BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL
);
