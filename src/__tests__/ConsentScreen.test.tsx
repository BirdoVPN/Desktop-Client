/**
 * Consent screen copy and controls (audit 2026-09-29: P0-1, B-1, B-3, B-13,
 * C-3, D-1). The text is fixed by REMEDIATION-DECISIONS.md §1.5; these tests
 * pin what it must say and, just as much, what it must never say again.
 *
 * Run: npx vitest run src/__tests__/ConsentScreen.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { openUrl as openExternal } from '@tauri-apps/plugin-opener';
import {
  ConsentScreen,
  CONSENT_COPY,
  TERMS_URL,
  PRIVACY_URL,
} from '@/components/ConsentScreen';
import { createHash } from 'node:crypto';
import { CONSENT_VERSION } from '@/lib/consent';

vi.mock('@tauri-apps/plugin-opener', () => ({
  openUrl: vi.fn().mockResolvedValue(undefined),
}));

function stripMotion(props: Record<string, unknown>) {
  const {
    initial: _i,
    animate: _a,
    exit: _e,
    transition: _t,
    whileHover: _h,
    whileTap: _p,
    ...rest
  } = props;
  return rest;
}
type MotionProps = React.PropsWithChildren<Record<string, unknown>>;
vi.mock('framer-motion', () => ({
  motion: {
    div: ({ children, ...props }: MotionProps) => (
      <div {...(stripMotion(props) as React.HTMLAttributes<HTMLDivElement>)}>{children}</div>
    ),
    button: ({ children, ...props }: MotionProps) => (
      <button {...(stripMotion(props) as React.ButtonHTMLAttributes<HTMLButtonElement>)}>
        {children}
      </button>
    ),
    p: ({ children, ...props }: MotionProps) => (
      <p {...(stripMotion(props) as React.HTMLAttributes<HTMLParagraphElement>)}>{children}</p>
    ),
    h1: ({ children, ...props }: MotionProps) => (
      <h1 {...(stripMotion(props) as React.HTMLAttributes<HTMLHeadingElement>)}>{children}</h1>
    ),
  },
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
}));

const onAccept = vi.fn();
const onDecline = vi.fn();

beforeEach(() => {
  onAccept.mockReset();
  onDecline.mockReset();
  vi.mocked(openExternal).mockClear();
});

describe('ConsentScreen copy', () => {
  it('states the decided privacy model verbatim', () => {
    render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    expect(screen.getByText(CONSENT_COPY.noActivityLogs)).toBeInTheDocument();
    expect(screen.getByText(CONSENT_COPY.accountHolds)).toBeInTheDocument();
    expect(screen.getByText(CONSENT_COPY.noAds)).toBeInTheDocument();
    expect(CONSENT_COPY.noActivityLogs).toContain('keeps a live record of your session');
    // Second-pass #2: the nightly dump leaves it out; the 7-day PITR copy can hold it.
    expect(CONSENT_COPY.noActivityLogs).toContain('is left out of our nightly backups');
    // MR-2185: only the free plan has a cap, so only its data use is counted.
    expect(CONSENT_COPY.noActivityLogs).toContain(
      'For accounts on the free plan we also count data use per billing period.',
    );
    expect(CONSENT_COPY.accountHolds).toContain('and, on the free plan, your usage totals.');
  });

  it('never repeats a withdrawn claim', () => {
    const { container } = render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    const text = container.textContent ?? '';
    for (const banned of [
      /RAM-only/i,
      /volatile/i,
      /diskless/i,
      /zero[- ]logs?/i,
      /no personal data/i,
      /non-reversible/i,
      /IP addresses are logged/i,
      /connection timestamps/i,
      /never included in backups/i,
      /never in backups/i,
      /not in any backup/i,
      // MR-2185: not on a paid plan.
      /count your data use/i,
      // MR-3424: the policy informs; nobody accepts it.
      /(accept|agree to)[^.]*(and|or) the Privacy Policy/i,
    ]) {
      expect(text).not.toMatch(banned);
    }
  });

  it('states the age requirement, and agrees to the Terms only (MR-3424)', () => {
    render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    expect(screen.getByText(/You must be 18 or over to use BirdoVPN/)).toBeInTheDocument();
    expect(
      screen.getByText(
        /By selecting .I Agree & Continue. you agree to the Terms of Service and acknowledge that you have read the Privacy Policy\.$/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        'To use BirdoVPN, you must agree to the Terms of Service and acknowledge that you have read the Privacy Policy.',
      ),
    ).toBeInTheDocument();
  });
});

describe('ConsentScreen controls', () => {
  it('links both the Terms of Service and the Privacy Policy in the system browser', async () => {
    render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    await userEvent.click(screen.getByRole('button', { name: /terms of service/i }));
    await userEvent.click(screen.getByRole('button', { name: /privacy policy/i }));
    expect(openExternal).toHaveBeenCalledWith(TERMS_URL);
    expect(openExternal).toHaveBeenCalledWith(PRIVACY_URL);
    expect(TERMS_URL).toBe('https://birdo.app/terms');
    expect(PRIVACY_URL).toBe('https://birdo.app/privacy');
  });

  // 1.4.57: there is nothing left to choose, so the screen has no switch.
  it('accepting is one button, with nothing to switch on or off', async () => {
    const { container } = render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
    expect(container.textContent).not.toMatch(/crash|report/i);
    await userEvent.click(screen.getByRole('button', { name: /i agree & continue/i }));
    expect(onAccept).toHaveBeenCalledTimes(1);
  });

  it('Decline declines', async () => {
    render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    await userEvent.click(screen.getByRole('button', { name: /^decline$/i }));
    expect(onDecline).toHaveBeenCalled();
    expect(onAccept).not.toHaveBeenCalled();
  });
});

/**
 * Owner decision D7 (versioned re-consent): every text the screen has shown,
 * by the version that stands for it. A user who accepted an older version
 * sees the screen again, so the text must never change under the same
 * number. The fingerprint is of everything the screen says, not only
 * CONSENT_COPY, so a heading or the age line changing counts too.
 *
 * A tripwire, not a lock (REVIEW-WIN2-028): it fires when the text changes,
 * but a hash edited in place under the same number would pass. What stops
 * that is review: an entry here is never changed, only added — one list per
 * version, which the first test checks. Another text under the same number is
 * for a change that only takes something away, a use of data or a part of the
 * agreement (`src/lib/consent.ts`): what the user agreed to before still
 * covers it, so nobody is asked again.
 */
const CONSENT_TEXT_FINGERPRINTS: Record<number, string[]> = {
  2: [
    '5fcddce0de685ce26e80ef04a509b9b0bd694e5bb4f11a2d40c15ca31628bf49',
    // 1.4.57: the crash-report item and its switch are gone, and nothing else.
    'daee175519a3432a818ce0f3e6e2615ee45508d0837c69eb60c138c0ab29a93b',
    // 1.4.59: data use is counted on the free plan only (MR-2185), and the
    // Privacy Policy is read, not accepted (MR-3424).
    'cd41017ce4ea1c4f7bc737cdae7b6183bbeba2d29acc8118ca6fd04c42b9e399',
  ],
};

describe('consent version (D7)', () => {
  it('every version since versioning began keeps its fingerprint', () => {
    const versions = Object.keys(CONSENT_TEXT_FINGERPRINTS).map(Number);
    expect(versions).toEqual(Array.from({ length: CONSENT_VERSION - 1 }, (_, i) => i + 2));
  });

  it('the text on screen is the one CONSENT_VERSION stands for', () => {
    const { container } = render(<ConsentScreen onAccept={onAccept} onDecline={onDecline} />);
    const texts = CONSENT_TEXT_FINGERPRINTS[CONSENT_VERSION];
    const digest = createHash('sha256').update(container.textContent ?? '').digest('hex');
    expect(
      digest,
      'The consent text changed: bump CONSENT_VERSION (src/lib/consent.ts) so every user sees it ' +
        'once, and record the new text fingerprint here under the new number.',
    ).toBe(texts[texts.length - 1]);
  });
});
