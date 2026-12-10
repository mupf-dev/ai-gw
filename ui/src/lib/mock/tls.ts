// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Mock des TLS-Status (AIGW-148): Standard hybrid-preferred, Datenebene mit TLS am Gateway, Steuerebene hinter dem
// Reverse Proxy; ausgehend überwiegend X25519MLKEM768, einzelne Anbieter noch klassisch.
export function tlsMock() {
  return {
    keyExchange: 'hybrid-preferred',
    origin: 'default',
    groups: ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'],
    listeners: [
      { listener: 'data', tls: true, keyExchange: 'hybrid-preferred' },
      { listener: 'control', tls: false, keyExchange: 'hybrid-preferred' },
    ],
    inbound: { groups: { X25519MLKEM768: 1840, X25519: 212 }, postQuantum: 1840, total: 2052, failed: 3 },
    outbound: { groups: { X25519MLKEM768: 931, X25519: 57, secp256r1: 4 }, postQuantum: 931, total: 992, failed: 0 },
  };
}
