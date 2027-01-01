/**
 * MR-3029: the fair-use words are the website's `unlimitedQualifier` and the
 * mobile apps', byte for byte, and the link is the Terms' "Description of
 * Service".
 *
 * Run: npx vitest run src/lib/fair-use.test.ts
 */
import { describe, it, expect } from 'vitest';
import { FAIR_USE_TERMS_URL, PLAN_DEVICES, accountDevices, fairUseClause, fairUseSentence } from '@/lib/fair-use';

describe('fair use (MR-3029)', () => {
  it('says it as the website and the mobile apps do', () => {
    expect(fairUseSentence(5)).toBe('Fair use; up to 5 devices; some ports blocked (see Terms)');
    expect(fairUseSentence(1)).toBe('Fair use; up to 1 device; some ports blocked (see Terms)');
    expect(fairUseClause(3)).toBe('(fair use; up to 3 devices; some ports blocked, see Terms)');
    expect(fairUseClause(1)).toBe('(fair use; up to 1 device; some ports blocked, see Terms)');
  });

  it("links the Terms' Description of Service", () => {
    expect(FAIR_USE_TERMS_URL).toBe('https://birdo.app/terms#2-description-of-service');
  });

  it("names the account's own device limit, else its plan card's", () => {
    expect(PLAN_DEVICES).toEqual({ RECON: 1, OPERATIVE: 3, SOVEREIGN: 5 });
    expect(accountDevices(10, 'SOVEREIGN')).toBe(10);
    expect(accountDevices(0, 'SOVEREIGN')).toBe(5);
    expect(accountDevices(null, 'operative')).toBe(3);
    expect(accountDevices(undefined, null)).toBe(1);
    expect(accountDevices(2.5, 'OPERATIVE')).toBe(3);
  });
});
