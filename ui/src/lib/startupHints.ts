// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2

// Hinweise und Auswahlwerte für Startwerte der Admin-UI (AIGW-149): OpenTelemetry-Inhaltsaufzeichnung
// (`observe.otlp.content`, E50) mit PII-Hinweis, OTLP-Metriken. Ohne Abhängigkeiten (Unit-Tests mit Node).

/** Stufen der Inhaltsaufzeichnung in Traces und Logs (`observe.otlp.content`). */
export const OTLP_CONTENT = ['off', 'masked', 'full'] as const;

/** Hinweise je Pfad im Bearbeiten-Dialog. */
export const STARTUP_HINTS: Record<string, string> = {
  'observe.otlp.content':
    'Prompts, Antworten und Tool-Argumente als gen_ai.*-Attribute bzw. Log-Body. Enthält personenbezogene Daten (PII) und ggf. Geheimnisse – nur mit Rechtsgrundlage einschalten. Höchstens so viel, wie der Payload-Modus der Anfrage (observe.payload/payloadMode) erlaubt; „masked“ maskiert mit der PII-Engine.',
  'observe.otlp.metrics.enabled': 'GenAI- und MCP-Metriken nach OpenTelemetry Semantic Conventions an {endpoint}/v1/metrics; Prometheus /metrics bleibt unabhängig.',
  'observe.otlp.metrics.interval_ms': 'Export-Intervall der OTLP-Metriken (1000–3600000 ms).',
  'observe.otlp.metrics.max_series': 'Höchstzahl Attributkombinationen je Metrik (1–100000); darüber zählt eine Sammelreihe.',
  'runs.auto':
    'session: Aufrufe ohne Laufkennung (x-aigw-run) landen automatisch in einem beobachteten Lauf je MCP-Session, Gesprächskennung bzw. Key + Client – sichtbar unter „Läufe“. Nur Beobachtung: erfüllt require_run nicht. off: nur ausdrücklich ausgestellte Läufe.',
  'runs.auto_idle_secs': 'Leerlauf, nach dem ein automatischer Lauf endet (60–86400 s); der nächste Aufruf beginnt einen neuen.',
};

/** Hinweis zu einem Startwert (`undefined` = keiner). */
export function startupHint(path: string): string | undefined {
  return STARTUP_HINTS[path];
}

/** `true`, wenn der Wert Inhalte (PII) in die Telemetrie schreibt. */
export function capturesContent(path: string, value: unknown): boolean {
  return path === 'observe.otlp.content' && (value === 'masked' || value === 'full');
}
