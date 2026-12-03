-- SPDX-FileCopyrightText: 2026 mupf-dev
-- SPDX-License-Identifier: FSL-1.1-ALv2
--
-- AIGW-139 Traceability (postgres; Gegenstück in migrations/sqlite/0017_run_trace.sql):
--   * run_event ist append-only – Änderungen bestehender Ereignisse lehnt die Datenbank ab
--     (Löschen bleibt für die Aufbewahrung `runs.retention_days` erlaubt).
--   * Suche der Läufe nach Agent/Subjekt (Zeitraum) und Zeitleiste je Lauf aus dem Request-Log
--     (run_id, at) ohne Sortierung im Speicher.
CREATE FUNCTION run_event_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'run_event ist append-only';
END;
$$;
CREATE TRIGGER run_event_append_only BEFORE UPDATE ON run_event
    FOR EACH ROW EXECUTE FUNCTION run_event_append_only();

CREATE INDEX run_agent ON run (agent, created_at);
CREATE INDEX run_subject ON run (subject, created_at);
DROP INDEX request_log_run;
CREATE INDEX request_log_run ON request_log (run_id, at) WHERE run_id IS NOT NULL;
