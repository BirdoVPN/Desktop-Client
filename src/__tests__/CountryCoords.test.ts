/**
 * Where a server is drawn on the globe. A server without a country, or with
 * one this version does not know, has no place there; it must not break it.
 *
 * Run: npx vitest run src/__tests__/CountryCoords.test.ts
 */
import { describe, it, expect } from 'vitest';
import { countryCoords } from '@/utils/country-coords';

describe('countryCoords', () => {
  it('knows a country, however the code is written', () => {
    const germany = countryCoords('DE');
    expect(germany).not.toBeNull();
    const [lat, lng] = germany!;
    // Somewhere in Germany, latitude first.
    expect(lat).toBeGreaterThan(47);
    expect(lat).toBeLessThan(55.1);
    expect(lng).toBeGreaterThan(5.8);
    expect(lng).toBeLessThan(15.1);
    expect(countryCoords('de')).toEqual(germany);
  });

  it.each([null, undefined, '', 'XX'])('has no place for %s', (code) => {
    expect(countryCoords(code)).toBeNull();
  });
});
