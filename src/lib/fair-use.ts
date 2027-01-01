/**
 * MR-3029 (owner 2026-11-13, MR-2169): "Unlimited" always says what it means.
 * The words are the website's `unlimitedQualifier` (birdo-web lib/plans.ts)
 * and the mobile apps' (Android `fair_use_note`, iOS `FairUse`), so one plan
 * reads the same on every client. The link is the Terms' "Description of
 * Service", as on the website and both mobile apps.
 */
import { normalizePlan, type PlanId } from '@/lib/plan';

export const FAIR_USE_TERMS_URL = 'https://birdo.app/terms#2-description-of-service';

/** The device connections each plan's card names (Pricing). */
export const PLAN_DEVICES: Readonly<Record<PlanId, number>> = { RECON: 1, OPERATIVE: 3, SOVEREIGN: 5 };

const upTo = (devices: number) => `up to ${devices} ${devices === 1 ? 'device' : 'devices'}`;

/** "Fair use; up to 5 devices; some ports blocked (see Terms)": a line of its own. */
export function fairUseSentence(devices: number): string {
  return `Fair use; ${upTo(devices)}; some ports blocked (see Terms)`;
}

/** "(fair use; up to 3 devices; some ports blocked, see Terms)": right after "unlimited data". */
export function fairUseClause(devices: number): string {
  return `(fair use; ${upTo(devices)}; some ports blocked, see Terms)`;
}

/**
 * The account's own device limit (`/auth/me`'s `devicesLimit`) once it is
 * known, else the count its plan's card names.
 */
export function accountDevices(maxDevices: number | null | undefined, plan: string | null | undefined): number {
  if (typeof maxDevices === 'number' && Number.isInteger(maxDevices) && maxDevices > 0) return maxDevices;
  return PLAN_DEVICES[normalizePlan(plan ?? 'RECON')];
}
