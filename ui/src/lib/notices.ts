// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// AIGW-177: Hinweise an die Anwendung (Header x-aigw-notice, Request-Log `notices`) – Bezeichnungen je Code.

/** Klartext je Hinweis-Code (unbekannte Codes erscheinen unverändert). */
export const NOTICE_LABELS: Record<string, string> = {
  'tools-removed': 'Tools entfernt (Tool-Richtlinie)',
  'tool-choice-changed': 'tool_choice angepasst',
  'tool-call-blocked': 'Tool-Aufruf des Modells unterbunden',
  'tools-hidden': 'Tools in tools/list ausgeblendet',
  'params-dropped': 'Parameter für den Anbieter verworfen',
  'fields-dropped': 'Unbekannte Felder verworfen',
  'betas-dropped': 'anthropic-beta verworfen',
  'content-masked': 'Inhalte maskiert',
  'content-modified': 'Inhalte verändert',
  'output-retried': 'Antwort neu angefordert (Schema)',
  'params-changed': 'Parameter durch Plugin geändert',
  'reasoning-hidden': 'Reasoning nicht ausgegeben',
};

/** Bezeichnung eines Codes. */
export const noticeLabel = (code: string): string => NOTICE_LABELS[code] ?? code;
