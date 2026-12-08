-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-145 Startup-Overrides (sqlite; Gegenstück in migrations/postgres/0021_startup_overrides.sql):
-- neustartpflichtige Startwerte, in der Admin-UI geändert und beim nächsten Start übernommen.
-- Genau eine Zeile (id = 1); `doc` = JSON-Objekt {YAML-Pfad: Wert}. Betriebszustand, keine
-- Ressource (kein Snapshot, kein GitOps-Export, E34); Änderungen stehen im Audit-Log.
CREATE TABLE startup_override (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    doc        TEXT NOT NULL DEFAULT '{}',
    revision   INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL
);
