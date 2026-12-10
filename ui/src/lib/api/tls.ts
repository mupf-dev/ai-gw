// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// TLS-Status der Instanz (AIGW-148): Schlüsselaustausch, Listener, ausgehandelte Gruppen seit dem Start.
import { api, unwrap, type Schemas } from './client';

export type TlsStatus = Schemas['TlsStatus'];

export const tlsStatus = {
  get: () => unwrap<TlsStatus>(api.GET('/admin/api/v1/tls')),
};
