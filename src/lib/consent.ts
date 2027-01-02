/**
 * Which consent text the user has accepted (owner decision D7: versioned
 * re-consent; Android's `CONSENT_VERSION` / `ConsentCopyTest` parity).
 *
 * The app used to store a BOOLEAN, so a user who accepted one text never saw
 * a later one. It now stores the version of the text accepted, and the
 * consent screen shows again whenever that is older than this:
 *
 *  - 1: the text accepted before versioning (stored as `hasAcceptedConsent`);
 *  - 2: the text rewritten by the 29 Sep 2026 audit remediation
 *    (REMEDIATION-DECISIONS §1.5: the live session record, the backups, the
 *    opt-in crash and error reports). Since 1.4.57 it is shown without the
 *    last item: the app sends no such reports any more. Since 1.4.59 it says
 *    that data use is counted on the free plan only (MR-2185), and that the
 *    Privacy Policy is read, not accepted (MR-3424).
 *
 * Bump it with ANY change to `CONSENT_COPY` (`components/ConsentScreen.tsx`),
 * except one that only takes something away, as 1.4.57 and 1.4.59 did: who
 * agreed to more has agreed to less, and nobody is asked again.
 * `ConsentScreen.test.tsx` pins the copy to this number and fails until it is
 * told of the new text.
 */
export const CONSENT_VERSION = 2;

/** Whether the version a user accepted is the current one. */
export function hasCurrentConsent(acceptedVersion: number): boolean {
  return acceptedVersion >= CONSENT_VERSION;
}
