// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// TLS-Status (AIGW-148): Bezeichnungen und Auswertung der Handshake-Zähler – ohne UI-Abhängigkeiten (Unit-Tests).

export type KeyExchange = 'hybrid-preferred' | 'hybrid-only' | 'classic';

export interface HandshakeCounts {
  groups: Record<string, number>;
  postQuantum: number;
  total: number;
  failed: number;
}

export const KEY_EXCHANGE_LABEL: Record<KeyExchange, string> = {
  'hybrid-preferred': 'Hybrid bevorzugt',
  'hybrid-only': 'Nur hybrid',
  classic: 'Klassisch',
};

export const KEY_EXCHANGE_HINT: Record<KeyExchange, string> = {
  'hybrid-preferred': 'X25519MLKEM768 (ML-KEM-768 + X25519) zuerst, klassische Gruppen als Rückfall für Gegenstellen ohne ML-KEM.',
  'hybrid-only': 'Nur X25519MLKEM768 und TLS 1.3 – Gegenstellen ohne ML-KEM scheitern im Handshake.',
  classic: 'Nur klassische Gruppen (X25519, secp256r1, secp384r1) – kein Schutz gegen „jetzt speichern, später entschlüsseln“.',
};

/** Hybride bzw. post-quanten-sichere Gruppe (enthält ML-KEM)? */
export function isPostQuantum(group: string): boolean {
  return group.includes('MLKEM');
}

/** Anteil hybrider Handshakes in Prozent (gerundet), `null` ohne Handshakes. */
export function pqShare(c: HandshakeCounts): number | null {
  return c.total > 0 ? Math.round((c.postQuantum / c.total) * 100) : null;
}

/** Gruppen absteigend nach Anzahl (bei Gleichstand nach Name). */
export function groupRows(c: HandshakeCounts): { group: string; count: number; pq: boolean }[] {
  return Object.entries(c.groups)
    .filter(([, n]) => n > 0)
    .map(([group, count]) => ({ group, count, pq: isPostQuantum(group) }))
    .sort((a, b) => b.count - a.count || a.group.localeCompare(b.group));
}

/** Ton der Statusanzeige: `classic` warnt, `hybrid-only` ist streng (accent), Standard ok. */
export function keyExchangeTone(kx: KeyExchange): 'success' | 'accent' | 'warning' {
  return kx === 'classic' ? 'warning' : kx === 'hybrid-only' ? 'accent' : 'success';
}
