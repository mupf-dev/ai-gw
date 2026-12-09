// SPDX-FileCopyrightText: 2026 mupf-dev
// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Budget-Formular (AIGW-150): Umwandlung Budget ↔ Formularzustand, Prüfung wie im Backend
// (aigw_core::validate::budget / deployment_budget, Amount-Format) und Erhalt unbekannter Felder.
// Rein und ohne Laufzeit-Importe, damit `node --test` (tests/unit/budget.test.ts) die Datei direkt lädt.
import type { S } from '../api/resources';

export type Budget = S['Budget'];
export type DeploymentBudget = S['DeploymentBudget'];
export type BudgetPeriod = S['BudgetPeriod'];
export type BudgetEnforcement = S['BudgetEnforcement'];
/** `tenant` = Organisation, Team, Key (harte Grenze schaltbar); `deployment` = Konto eines Deployments (Umschalten bei %). */
export type BudgetVariant = 'tenant' | 'deployment';

export const PERIOD_OPTIONS: { value: BudgetPeriod; label: string; hint: string }[] = [
  { value: 'day', label: 'Kalendertag', hint: 'ab 0 Uhr (billing.timezone)' },
  { value: 'week', label: 'Kalenderwoche', hint: 'ab Montag' },
  { value: 'month', label: 'Kalendermonat', hint: 'ab dem 1.' },
  { value: 'total', label: 'Gesamt', hint: 'ohne Zurücksetzen, z. B. Guthaben' },
];
export const periodLabel = (p: string) => PERIOD_OPTIONS.find((x) => x.value === p)?.label ?? p;

/** Formularzustand; `amount`/`switchAt` als Text (Eingabefelder). */
export interface BudgetForm {
  enabled: boolean;
  amount: string;
  period: BudgetPeriod;
  /** Warnschwellen in Prozent, sortiert und eindeutig. */
  warn: number[];
  hardLimit: boolean;
  enforcement: BudgetEnforcement;
  /** Nur Deployment: Umschalten ab … % (leer = 100). */
  switchAt: string;
}

export type BudgetErrors = Partial<Record<'amount' | 'warn' | 'switchAt', string>>;

/** Größter Betrag: i64 Nano-Einheiten (≈ 9,22 Mrd.). */
const MAX_NANOS = 9_223_372_036_854_775_807n;

/** Neue Warnschwellen-Liste: ganze Zahlen 1–100, sortiert, ohne Doppelte (ungültige Werte entfallen). */
export function normalizeWarn(list: readonly number[]): number[] {
  return [...new Set(list.filter((p) => Number.isInteger(p) && p >= 1 && p <= 100))].sort((a, b) => a - b);
}

/** Eine Warnschwelle aus der Eingabe („80“, „80 %“); `null` = ungültig. */
export function parseWarn(s: string): number | null {
  const t = s.trim().replace(/\s*%$/, '');
  if (!/^\d{1,3}$/.test(t)) return null;
  const n = Number(t);
  return n >= 1 && n <= 100 ? n : null;
}

/**
 * Betrag normalisieren wie `Amount::from_str` im Backend: Dezimalzahl mit Punkt oder Komma, höchstens 9
 * Nachkommastellen, > 0 und ≤ i64-Nano-Grenze. Ergebnis ohne führende/abschließende Nullen; `null` = ungültig.
 */
export function parseAmount(s: string): string | null {
  const t = s.trim().replace(',', '.');
  const m = /^(\d*)(?:\.(\d*))?$/.exec(t);
  if (!m || (!m[1] && !m[2])) return null;
  const int = m[1] ?? '';
  const frac = m[2] ?? '';
  if (frac.length > 9) return null;
  const nanos = BigInt(int || '0') * 1_000_000_000n + BigInt((frac + '000000000').slice(0, 9));
  if (nanos <= 0n || nanos > MAX_NANOS) return null;
  const i = int.replace(/^0+(?=\d)/, '') || '0';
  const f = frac.replace(/0+$/, '');
  return f ? `${i}.${f}` : i;
}

/** Standard für ein neues Budget (wie bisher am Key: harte Grenze, Warnung bei 80 %). */
export function blankBudget(variant: BudgetVariant = 'tenant'): BudgetForm {
  return { enabled: false, amount: '', period: variant === 'deployment' ? 'total' : 'month', warn: [80], hardLimit: true, enforcement: 'strict', switchAt: '' };
}

/** Gespeichertes Budget → Formular (fehlende Felder mit den Backend-Standards). */
export function toForm(b: Budget | DeploymentBudget | null | undefined, variant: BudgetVariant = 'tenant'): BudgetForm {
  if (!b) return blankBudget(variant);
  const r = b as Partial<Budget & DeploymentBudget>;
  return {
    enabled: true,
    amount: String(b.amount ?? ''),
    period: b.period ?? (variant === 'deployment' ? 'total' : 'month'),
    warn: normalizeWarn(r.warnAtPercent ?? []),
    hardLimit: r.hardLimit !== false,
    enforcement: r.enforcement === 'soft' ? 'soft' : 'strict',
    switchAt: r.switchAtPercent != null ? String(r.switchAtPercent) : '',
  };
}

/** Prüft das Formular wie das Backend; leeres Objekt = gültig. Ausgeschaltetes Budget ist immer gültig. */
export function validateBudget(f: BudgetForm, variant: BudgetVariant = 'tenant'): BudgetErrors {
  const e: BudgetErrors = {};
  if (!f.enabled) return e;
  if (!f.amount.trim()) e.amount = 'Bitte einen Betrag angeben (oder das Budget ausschalten).';
  else if (parseAmount(f.amount) === null) e.amount = 'Positive Zahl mit höchstens 9 Nachkommastellen.';
  if (f.warn.some((p) => !Number.isInteger(p) || p < 1 || p > 100)) e.warn = 'Warnschwellen sind ganze Zahlen von 1 bis 100.';
  if (variant === 'deployment' && f.switchAt.trim()) {
    const n = Number(f.switchAt.trim());
    if (!Number.isInteger(n) || n < 1 || n > 100) e.switchAt = 'Ganze Zahl 1–100.';
  }
  return e;
}

/**
 * Formular → Budget für `spec.budget`. `base` ist das geladene Budget: Felder, die das Formular nicht kennt,
 * bleiben erhalten (AIGW-143-Grundsatz). Ausgeschaltet → `null` (Budget entfernen). Vorher `validateBudget`.
 */
export function fromForm(f: BudgetForm, base: Budget | null | undefined, variant: 'tenant'): Budget | null;
export function fromForm(f: BudgetForm, base: DeploymentBudget | null | undefined, variant: 'deployment'): DeploymentBudget | null;
export function fromForm(f: BudgetForm, base: Budget | DeploymentBudget | null | undefined, variant: BudgetVariant = 'tenant'): Budget | DeploymentBudget | null {
  if (!f.enabled) return null;
  const amount = parseAmount(f.amount) ?? f.amount.trim();
  const common = { ...(base ?? {}), amount, period: f.period, warnAtPercent: normalizeWarn(f.warn), enforcement: f.enforcement };
  if (variant === 'deployment') {
    const sw = f.switchAt.trim() === '' ? null : Number(f.switchAt.trim());
    return { ...common, switchAtPercent: sw } as DeploymentBudget;
  }
  return { ...common, hardLimit: f.hardLimit } as Budget;
}
