// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Live-Aktualisierung per Polling (AIGW-163): ruft `fn` alle `ms` Millisekunden auf – nur bei sichtbarem Tab und
// wenn `enabled()` gilt – und sofort, wenn der Tab wieder sichtbar wird. Liefert die Aufräumfunktion (für `$effect`).

/** Standardabstand der Live-Ansichten (Millisekunden). */
export const LIVE_INTERVAL_MS = 5000;

export function autoRefresh(fn: () => unknown, ms = LIVE_INTERVAL_MS, enabled: () => boolean = () => true): () => void {
  const visible = () => typeof document === 'undefined' || document.visibilityState === 'visible';
  const tick = () => {
    if (visible() && enabled()) void fn();
  };
  const timer = setInterval(tick, ms);
  const onVisible = () => {
    if (visible()) tick();
  };
  if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisible);
  return () => {
    clearInterval(timer);
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisible);
  };
}
