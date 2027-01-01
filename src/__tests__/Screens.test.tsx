/**
 * Loading, empty and error states per screen, and the canonical wording.
 *
 *  - Limit tab (P1-parity-009): loading, error + Retry, unlimited, capped,
 *    near-cap, never synced — Profile's old card rendered nothing for most;
 *    and (owner 2026-10-21) mobile's layout with the speed-dial gauge.
 *  - Profile (W2-011, P1-parity-033): an unknown plan is not "Free plan";
 *    the connection status row; "MMM d, yyyy" dates; canonical chips; the
 *    plan's date and credit worded as the website's (MR-2396).
 *  - Port Forwarding (W2-030): a failed load is not "No rules yet". A plan
 *    without it (MR-1517) still lists and deletes its rules (MR-1706).
 *  - Kill Switch Exceptions (W2-043): the banner does not claim exceptions
 *    are active while the feature is off.
 *  - Offline banner (P1-parity-029), the update wall's Disconnect (W2-025),
 *    the updater surviving a remount (W2-024), Pricing (W2-042).
 *  - An update download held by the kill switch (MR-1824): it waits, says
 *    why, starts by itself only once nothing is active, and is offered again
 *    (never installed unattended) once the tunnel is up.
 *
 * Run: npx vitest run src/__tests__/Screens.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, act, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Limit } from '@/screens/Limit';
import { Profile } from '@/screens/Profile';
import { PortForward } from '@/screens/PortForward';
import { SplitTunnel } from '@/screens/SplitTunnel';
import { Pricing } from '@/screens/Pricing';
import { OfflineBanner } from '@/components/OfflineBanner';
import { UpdateRequired } from '@/components/UpdateRequired';
import { UpdateChecker } from '@/components/UpdateChecker';
import { defaultSettings, useAppStore } from '@/store/app-store';
import {
  cancelUpdateWait,
  checkForUpdates,
  heldUpdateStep,
  installUpdate,
  resetUpdater,
  UPDATE_BLOCKED_HINT,
  UPDATE_CHECK_FAILED_COPY,
  UPDATE_DOWNLOAD_FAILED_COPY,
  UPDATE_INSTALL_FAILED_COPY,
  UPDATE_WAITING_COPY,
  useUpdater,
} from '@/session/updater';
import { loadSubscription, resetSessionData } from '@/session/session-data';
import { failedPaymentNote, planDateLine, type PlanDates } from '@/screens/profile/ProfileCards';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: vi.fn(), exit: vi.fn() }));
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

beforeEach(() => {
  mockedInvoke.mockReset();
  mockedInvoke.mockResolvedValue(undefined);
  resetUpdater();
  resetSessionData();
  useAppStore.getState().logout();
  useAppStore.setState({ isAuthenticated: true, settings: { ...defaultSettings } });
});

describe('Limit tab', () => {
  // The plan table is not an account field, so logout() leaves it: reset it
  // here, once the screen is gone (a reset under a mounted screen re-renders it).
  afterEach(() => {
    cleanup();
    useAppStore.setState({ planPrices: {} });
  });

  const usage = (fields: Record<string, unknown>) => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_usage_stats'
        ? { plan: 'RECON', bandwidthLimitGb: 10, bandwidthUsedGb: 4, bandwidthPeriodEnd: '2026-10-31T23:59:59Z',
            bandwidthLastSyncAt: new Date().toISOString(), bandwidthIsFresh: true, ...fields }
        : undefined,
    );
  };

  it('says it is loading, instead of rendering nothing', () => {
    mockedInvoke.mockImplementation(() => new Promise(() => {}));
    render(<Limit />);
    expect(screen.getByText('Loading your usage…')).toBeInTheDocument();
  });

  it('a failed load says so and Retry asks again', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_usage_stats') throw 'offline';
      return undefined;
    });
    render(<Limit />);
    expect(await screen.findByText("Couldn't load your usage.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(callsTo('get_usage_stats')).toHaveLength(2));
  });

  it('an uncapped plan reads "Unlimited data", with the fair-use note (MR-3029)', async () => {
    usage({ bandwidthLimitGb: 0, plan: 'SOVEREIGN' });
    render(<Limit />);
    expect(await screen.findByText('Unlimited data')).toBeInTheDocument();
    expect(screen.getByText('Your plan has no monthly data cap.')).toBeInTheDocument();
    // The account's limit is not known yet: the count of its plan's card.
    expect(
      screen.getByRole('button', { name: 'Fair use; up to 5 devices; some ports blocked (see Terms)' }),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/as much as you like/);
  });

  it("the fair-use note names the account's own device limit (MR-3029)", async () => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: 'SOVEREIGN', maxDevices: 10 } });
    usage({ bandwidthLimitGb: 0, plan: 'SOVEREIGN' });
    render(<Limit />);
    expect(
      await screen.findByRole('button', { name: 'Fair use; up to 10 devices; some ports blocked (see Terms)' }),
    ).toBeInTheDocument();
  });

  it('a capped plan shows the gauge, the freshness line, Refresh, and the upgrade card', async () => {
    usage({});
    render(<Limit />);
    const meter = await screen.findByRole('meter', { name: 'Data used this month' });
    expect(meter).toHaveAttribute('aria-valuenow', '40');
    expect(meter).toHaveAttribute('aria-valuetext', '4.0 of 10 GB used, 40%');
    expect(screen.getByText('Updated just now')).toBeInTheDocument();
    expect(screen.getByText('Need more data?')).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: 'Refresh usage' }));
    await waitFor(() => expect(callsTo('get_usage_stats')).toHaveLength(2));
    await userEvent.click(screen.getByRole('button', { name: 'View plans' }));
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
    // MR-3029: a capped plan has no fair-use note: it is not unlimited.
    expect(screen.queryByRole('button', { name: /^Fair use;/ })).not.toBeInTheDocument();
  });

  // Owner 2026-10-21: the Limit tab as on mobile (Android LimitScreen.kt /
  // iOS LimitView.swift), with the speed-dial gauge.
  it('is laid out as mobile: plan header, speed-dial gauge, stat cells, upgrade card', async () => {
    usage({ bandwidthLimitGb: 50, bandwidthUsedGb: 12.4 });
    const { container } = render(<Limit />);
    const meter = await screen.findByRole('meter', { name: 'Data used this month' });
    // The dial: a 270° track, the used share dashed onto the same arc, the
    // knob a one-dot dash at the reading, the figure in the centre, % in the gap.
    const track = container.querySelector('.birdo-gauge__track') as SVGPathElement;
    const fill = container.querySelector('.birdo-gauge__fill') as SVGPathElement;
    expect(track.getAttribute('stroke-width')).toBe('18');
    expect(fill.getAttribute('d')).toBe(track.getAttribute('d'));
    expect(fill.getAttribute('pathLength')).toBe('1');
    expect(fill.getAttribute('stroke-dasharray')).toBe('1 2');
    expect(Number(fill.style.strokeDashoffset)).toBeCloseTo(1 - 12.4 / 50, 6);
    const knob = [...container.querySelectorAll('.birdo-gauge__knob')] as SVGPathElement[];
    expect(knob.map((k) => k.getAttribute('stroke-width'))).toEqual(['26', '11']);
    for (const k of knob) {
      expect(k.getAttribute('d')).toBe(track.getAttribute('d'));
      expect(k.getAttribute('stroke-dasharray')).toBe('0 2');
      expect(Number(k.style.strokeDashoffset)).toBeCloseTo(-12.4 / 50, 6);
    }
    expect(meter).toHaveTextContent('12');
    expect(meter).toHaveTextContent('of 50 GB used');
    expect(meter).toHaveTextContent('25%');
    // Plan header and the pill.
    expect(screen.getByRole('heading', { name: 'Your plan' })).toBeInTheDocument();
    expect(screen.getByText('Free plan')).toBeInTheDocument();
    expect(screen.getByText('50 GB / month')).toBeInTheDocument();
    // Used / Left / Resets.
    expect(screen.getByText('12 GB')).toBeInTheDocument();
    expect(screen.getByText('38 GB')).toBeInTheDocument();
    expect(screen.getByText('Oct 31')).toBeInTheDocument();
    expect(screen.getByText('Counts uploads and downloads · Updates about every minute')).toBeInTheDocument();
    // Mobile's upgrade copy, while the server's plan table says Operative is
    // uncapped, with the fair-use note of Operative's card (MR-3029).
    expect(
      screen.getByText(
        'Free accounts include 50 GB per month. Upgrade to Operative for unlimited data on every server (fair use; up to 3 devices; some ports blocked, see Terms).',
      ),
    ).toBeInTheDocument();
  });

  it('does not promise unlimited data when no paid plan is uncapped (MR-2030)', async () => {
    useAppStore.setState({
      planPrices: {
        OPERATIVE: { monthlyPrice: 3.99, yearlyPrice: 38, currency: 'GBP', bandwidthLimitGb: 500 },
        SOVEREIGN: { monthlyPrice: 9.99, yearlyPrice: 99, currency: 'GBP', bandwidthLimitGb: 2000 },
      },
    });
    usage({});
    render(<Limit />);
    expect(await screen.findByText('Free accounts include 10 GB per month. Paid plans include more data.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'View plans' })).toBeInTheDocument();
    expect(screen.queryByText(/unlimited/i)).not.toBeInTheDocument();
  });

  it('Refresh says it is updating while the request is out', async () => {
    usage({});
    render(<Limit />);
    const refresh = await screen.findByRole('button', { name: 'Refresh usage' });
    const reading = await mockedInvoke('get_usage_stats');
    let release: (v: unknown) => void = () => {};
    mockedInvoke.mockImplementation(() => new Promise((r) => { release = r; }));
    await userEvent.click(refresh);
    expect(screen.getByRole('button', { name: 'Updating…' })).toBeDisabled();
    await act(async () => release(reading));
    expect(await screen.findByRole('button', { name: 'Refresh usage' })).toBeEnabled();
  });

  it('warns before the cap', async () => {
    usage({ bandwidthUsedGb: 9.6 });
    render(<Limit />);
    expect(await screen.findByText("You're almost out of data")).toBeInTheDocument();
  });

  it('over the cap: the gauge is full and red, and nothing is left', async () => {
    usage({ bandwidthLimitGb: 50, bandwidthUsedGb: 63.4 });
    const { container } = render(<Limit />);
    const meter = await screen.findByRole('meter', { name: 'Data used this month' });
    expect(meter).toHaveAttribute('aria-valuenow', '100');
    expect(meter).toHaveTextContent('100%');
    expect((container.querySelector('.birdo-gauge__fill') as SVGPathElement).getAttribute('stroke')).toBe('#F87171');
    expect(screen.getByText('0.0 GB')).toBeInTheDocument();
    expect(screen.getByText("You're almost out of data")).toBeInTheDocument();
  });

  it('a held reading stays up when a refresh fails, with the reason above it', async () => {
    usage({});
    render(<Limit />);
    await screen.findByRole('meter', { name: 'Data used this month' });
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_usage_stats') throw 'offline';
      return undefined;
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Refresh usage' }));
    expect(await screen.findByRole('alert')).toHaveTextContent("Couldn't refresh your usage. Showing the last reading.");
    expect(screen.getByRole('meter', { name: 'Data used this month' })).toHaveAttribute('aria-valuenow', '40');
  });

  it('a never-synced node says so rather than showing a frozen 0', async () => {
    usage({ bandwidthUsedGb: 0, bandwidthLastSyncAt: null, bandwidthIsFresh: false });
    render(<Limit />);
    expect(await screen.findByText('Awaiting first sync — connect to start counting')).toBeInTheDocument();
  });
});

describe('Profile', () => {
  it('an unknown plan is "Loading your plan…", never "Free plan", and a failure offers Retry (W2-011)', async () => {
    useAppStore.setState({ planStatus: 'error', account: { ...useAppStore.getState().account, plan: null } });
    render(<Profile />);
    expect(screen.queryByText('Free plan')).not.toBeInTheDocument();
    expect(screen.queryByText('0 devices')).not.toBeInTheDocument();
    expect(screen.getByText("Couldn't load your plan.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(callsTo('get_subscription_status')).toHaveLength(1));
  });

  it('shows the connection status row and canonical dates and chips (P1-parity-033)', () => {
    useAppStore.setState({
      planStatus: 'ready',
      connectionState: 'connected',
      liveServerName: 'Frankfurt #1',
      account: {
        ...useAppStore.getState().account,
        email: 'me@example.com',
        plan: 'SOVEREIGN',
        status: 'active',
        expiresAt: '2099-11-03',
        maxDevices: 10,
        bandwidthLimit: 0,
      },
    });
    render(<Profile />);
    expect(screen.getByText('Protected')).toBeInTheDocument();
    expect(screen.getByText('Connected · Frankfurt #1')).toBeInTheDocument();
    expect(screen.getByText('Renews Nov 3, 2099')).toBeInTheDocument();
    for (const chip of ['10 devices', 'Unlimited data', 'Premium servers']) {
      expect(screen.getByText(chip)).toBeInTheDocument();
    }
    // MR-3029: "Unlimited data" with the fair-use note, the account's own limit.
    expect(
      screen.getByRole('button', { name: 'Fair use; up to 10 devices; some ports blocked (see Terms)' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Manage Subscription')).toBeInTheDocument();
    expect(screen.getByText('Delete Account')).toBeInTheDocument();
  });

  // MR-2260: a free account's period end is a monthly metering window, not a
  // renewal, and a past date is never a renewal either.
  it.each([
    ['RECON', 'active', '2099-01-01T00:00:00.000Z'],
    ['RECON', 'active', '2026-08-01T00:00:00.000Z'],
    ['OPERATIVE', 'active', '2026-08-01T00:00:00.000Z'],
  ])('shows no renewal line for %s/%s with expiresAt %s', (plan, status, expiresAt) => {
    useAppStore.setState({
      planStatus: 'ready',
      account: { ...useAppStore.getState().account, plan, status: status as 'active', expiresAt, maxDevices: 1, bandwidthLimit: 0 },
    });
    render(<Profile />);
    expect(document.body.textContent).not.toMatch(/Renews|Access until/);
  });

  // MR-2396 (owner 2026-12-13, "mirror the website"): /auth/me's expiresAt is
  // when access ends, credit included; the next charge is nextBillingDate.
  it('names the next charge, not the end of access, and the credit after it (MR-2396)', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status'
        ? {
            plan: 'operative',
            status: 'active',
            expiresAt: '2099-02-10T12:00:00.000Z',
            nextBillingDate: '2099-01-31T12:00:00.000Z',
            cancelAtPeriodEnd: false,
            renews: true,
            creditDays: 10,
            accessUntil: '2099-02-10T12:00:00.000Z',
            devicesUsed: 1,
            devicesLimit: 5,
            bandwidthLimit: null,
          }
        : undefined,
    );
    await loadSubscription(true);
    render(<Profile />);
    expect(screen.getByText('Renews Jan 31, 2099')).toBeInTheDocument();
    expect(
      screen.getByText('10 more days from vouchers, referrals or grants are kept for after your card subscription ends.'),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/Feb 10, 2099/);
  });

  it('a plan set to end says "Access until", and no credit line (MR-2396)', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status'
        ? {
            plan: 'sovereign',
            status: 'active',
            expiresAt: '2099-02-10T12:00:00.000Z',
            nextBillingDate: '2099-02-10T12:00:00.000Z',
            cancelAtPeriodEnd: true,
            renews: false,
            creditDays: null,
            accessUntil: null,
            devicesUsed: 1,
            devicesLimit: 10,
            bandwidthLimit: null,
          }
        : undefined,
    );
    await loadSubscription(true);
    render(<Profile />);
    expect(screen.getByText('Access until Feb 10, 2099')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/Renews|more days? from vouchers/);
  });

  it("an older server's answer, without the billing dates, loads and reads as before (MR-2396)", async () => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status'
        ? { plan: 'operative', status: 'active', expiresAt: '2099-11-03', devicesUsed: 1, devicesLimit: 5, bandwidthLimit: null }
        : undefined,
    );
    await loadSubscription(true);
    expect(useAppStore.getState().planStatus).toBe('ready');
    render(<Profile />);
    expect(screen.getByText('Renews Nov 3, 2099')).toBeInTheDocument();
    expect(screen.getByText('ACTIVE')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/more days? from vouchers/);
  });

  it('a trial is an active plan that renews, as on the website (MR-2396)', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status'
        ? {
            plan: 'operative',
            status: 'trialing',
            expiresAt: '2099-01-31T12:00:00.000Z',
            nextBillingDate: '2099-01-31T12:00:00.000Z',
            cancelAtPeriodEnd: false,
            renews: true,
            creditDays: null,
            accessUntil: null,
            devicesUsed: 1,
            devicesLimit: 5,
            bandwidthLimit: null,
          }
        : undefined,
    );
    await loadSubscription(true);
    render(<Profile />);
    expect(screen.getByText('Renews Jan 31, 2099')).toBeInTheDocument();
    expect(screen.getByText('ACTIVE')).toBeInTheDocument();
  });

  describe('planDateLine, worded as the website (MR-2396)', () => {
    const NOW = Date.parse('2099-01-15T00:00:00.000Z');
    const NEXT = '2099-01-31T12:00:00.000Z';
    const END = '2099-02-10T12:00:00.000Z';
    const PAST = '2099-01-10T12:00:00.000Z';
    const base: PlanDates = { plan: 'OPERATIVE', accountStatus: 'active', expiresAt: END };

    it.each<[string, Partial<PlanDates>, string]>([
      ['a card subscription that renews', { nextBillingDate: NEXT, renews: true }, 'Renews Jan 31, 2099'],
      ['a trial, as an active plan', { accountStatus: 'trialing', nextBillingDate: NEXT, renews: true }, 'Renews Jan 31, 2099'],
      ['an older server without renews', { nextBillingDate: NEXT }, 'Renews Jan 31, 2099'],
      ['a plan set to end', { nextBillingDate: END, cancelAtPeriodEnd: true, renews: false }, 'Access until Feb 10, 2099'],
      ['a voucher, referral, grant or crypto plan', { nextBillingDate: END, renews: false }, 'Access until Feb 10, 2099'],
      ['a store plan whose payment failed (MR-3307)', { nextBillingDate: END, renews: false, inGracePeriod: true }, 'Access until Feb 10, 2099'],
      ['the same without a word about renewing (MR-3307)', { nextBillingDate: END, inGracePeriod: true }, 'Access until Feb 10, 2099'],
      ['a plan that neither renews nor is set to end', { accountStatus: 'unknown', nextBillingDate: END }, 'Expires Feb 10, 2099'],
      ['a server older than web #1185: expiresAt', {}, 'Renews Feb 10, 2099'],
      ['a server older than web #1185, a plan not active: as before', { accountStatus: 'unknown' }, 'Access until Feb 10, 2099'],
      ['a charge date gone, the credit still running', { nextBillingDate: PAST, accessUntil: END }, 'Access until Feb 10, 2099'],
      ['every date gone', { nextBillingDate: PAST, expiresAt: PAST }, 'Active subscription'],
      ['the free plan', { plan: 'RECON', nextBillingDate: NEXT }, 'Free tier — upgrade for premium'],
    ])('%s', (_name, over, subtitle) => {
      expect(planDateLine({ ...base, ...over }, NOW).subtitle).toBe(subtitle);
    });

    it('says how many credit days are kept, one or more, and none on the free plan', () => {
      const line = (over: Partial<PlanDates>) => planDateLine({ ...base, nextBillingDate: NEXT, ...over }, NOW).credit;
      expect(line({ creditDays: 10 })).toBe(
        '10 more days from vouchers, referrals or grants are kept for after your card subscription ends.',
      );
      expect(line({ creditDays: 1 })).toBe(
        '1 more day from vouchers, referrals or grants is kept for after your card subscription ends.',
      );
      expect(line({ creditDays: 0 })).toBeNull();
      expect(line({ creditDays: null })).toBeNull();
      expect(line({ plan: 'RECON', creditDays: 10 })).toBeNull();
    });
  });

  // MR-3307: a store that could not take the payment goes on trying; the plan
  // works until its date. It does not say "Renews", and "Access until" comes
  // with the reason.
  describe('a store payment that failed (MR-3307)', () => {
    const END = '2099-02-10T12:00:00.000Z';
    const answer = (over: Record<string, unknown>) =>
      mockedInvoke.mockImplementation(async (cmd: string) =>
        cmd === 'get_subscription_status'
          ? {
              plan: 'operative',
              status: 'active',
              expiresAt: END,
              nextBillingDate: END,
              cancelAtPeriodEnd: false,
              renews: false,
              creditDays: null,
              accessUntil: null,
              devicesUsed: 1,
              devicesLimit: 5,
              bandwidthLimit: null,
              ...over,
            }
          : undefined,
      );

    it.each([
      ['GOOGLE_PLAY', /^Payment failed\. Google Play will try again\. .* in the Play Store under /],
      ['APPLE_APP_STORE', /^Payment failed\. Apple will try again\. .* Apple Account /],
    ])('from %s is named, with the date and what to do', async (source, note) => {
      answer({ inGracePeriod: true, source });
      await loadSubscription(true);
      render(<Profile />);
      expect(screen.getByText('Access until Feb 10, 2099')).toBeInTheDocument();
      expect(screen.getByText(note)).toBeInTheDocument();
      expect(screen.getAllByText(/Payment failed/)).toHaveLength(1);
      expect(document.body.textContent).not.toMatch(/Renews/);
    });

    it.each<[string, Record<string, unknown>]>([
      ['the store took the payment', { inGracePeriod: false, source: 'GOOGLE_PLAY', renews: true }],
      ['an older server says nothing about it', {}],
      ['the server names no store', { inGracePeriod: true }],
      ['the plan was bought on the website', { inGracePeriod: true, source: 'WEB' }],
    ])('nothing is said when %s', async (_name, over) => {
      answer(over);
      await loadSubscription(true);
      render(<Profile />);
      expect(screen.getByText(/^(Renews|Access until) Feb 10, 2099$/)).toBeInTheDocument();
      expect(document.body.textContent).not.toMatch(/Payment failed/);
    });

    it('is not told any more once its date has passed, or for a plan that is over', () => {
      const failed: PlanDates = {
        plan: 'OPERATIVE',
        accountStatus: 'active',
        expiresAt: END,
        nextBillingDate: END,
        renews: false,
        inGracePeriod: true,
        planSource: 'GOOGLE_PLAY',
      };
      expect(failedPaymentNote(failed, Date.parse('2099-02-09T00:00:00.000Z'))).toMatch(/^Payment failed/);
      expect(failedPaymentNote(failed, Date.parse('2099-02-11T00:00:00.000Z'))).toBeNull();
      expect(failedPaymentNote({ ...failed, accountStatus: 'expired' }, Date.parse('2099-02-09T00:00:00.000Z'))).toBeNull();
      expect(failedPaymentNote({ ...failed, nextBillingDate: null }, Date.parse('2099-02-09T00:00:00.000Z'))).toBeNull();
    });
  });

  // Owner 2026-10-21: the free plan read "53687091200 GB / month". `/auth/me`
  // sends `bandwidthLimit` in BYTES (`bandwidthLimitGb × 2^30`; null = none).
  it.each([
    [53_687_091_200, '50 GB / month'],
    [1024 ** 4, '1024 GB / month'],
    [null, 'Unlimited data'],
  ])("shows /auth/me's bandwidthLimit %s (bytes) as %s", async (bandwidthLimit, chip) => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status'
        ? { plan: 'recon', status: 'active', expiresAt: null, devicesUsed: 0, devicesLimit: 1, bandwidthLimit }
        : undefined,
    );
    await loadSubscription(true);
    render(<Profile />);
    expect(screen.getByText(chip)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\d{5,} GB/);
  });

  // Account API contract 2026-10-01, item 86.
  it("shows the server's account number, masked until asked, and copies all of it", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    useAppStore.setState({
      account: {
        ...useAppStore.getState().account,
        email: null,
        isAnonymous: true,
        accountNumber: '123456789012345678901234',
        plan: 'RECON',
      },
    });
    render(<Profile />);
    // The identity card and the Sign out row both say so.
    expect(screen.getAllByText('Anonymous account').length).toBeGreaterThan(0);
    expect(screen.getByTestId('account-number')).toHaveTextContent('•••• •••• •••• •••• •••• 1234');
    expect(document.body.textContent).not.toContain('1234 5678');
    await userEvent.click(screen.getByRole('button', { name: 'Show account number' }));
    expect(screen.getByTestId('account-number')).toHaveTextContent('1234 5678 9012 3456 7890 1234');
    const realUserAgent = navigator.userAgent;
    const setUserAgent = (ua: string) =>
      Object.defineProperty(window.navigator, 'userAgent', { value: ua, configurable: true });
    try {
      // MR-1723, Windows: through Rust's copy_sensitive (kept out of clipboard
      // history, cleared after a minute), not the webview's ordinary clipboard.
      setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/141.0');
      mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'copy_sensitive' ? true : undefined));
      await userEvent.click(screen.getByRole('button', { name: 'Copy account number' }));
      await waitFor(() =>
        expect(callsTo('copy_sensitive')).toEqual([['copy_sensitive', { text: '123456789012345678901234' }]]),
      );
      expect(writeText).not.toHaveBeenCalled();
      // macOS / Linux: the ordinary copy, at once (inside the click), no IPC.
      setUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15');
      await userEvent.click(screen.getByRole('button', { name: 'Copy account number' }));
      expect(writeText).toHaveBeenCalledWith('123456789012345678901234');
      expect(callsTo('copy_sensitive')).toHaveLength(1);
    } finally {
      setUserAgent(realUserAgent);
    }
  });

  it('a server that sends no number: still "Anonymous account", no number, and says why', () => {
    useAppStore.setState({
      account: {
        ...useAppStore.getState().account,
        email: 'member@anonymous.local',
        isAnonymous: true,
        accountNumber: null,
        plan: 'RECON',
      },
    });
    render(<Profile />);
    expect(screen.getAllByText('Anonymous account').length).toBeGreaterThan(0);
    expect(screen.queryByTestId('account-number')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Copy account number' })).not.toBeInTheDocument();
    expect(screen.getByText(/shown once, when this account was created/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('member@');
  });

  // MR-918: the number comes from `/auth/me`'s accountNumber only; the
  // synthetic email beside it (phase 1) is neither parsed nor rendered.
  it('the account number comes from accountNumber, never from the synthetic email', () => {
    useAppStore.setState({
      account: {
        ...useAppStore.getState().account,
        email: 'anon_111122223333444455556666@anonymous.local',
        isAnonymous: true,
        accountNumber: '999988887777666655554321',
        plan: 'RECON',
      },
    });
    render(<Profile />);
    // The identity card and the Sign out row both say so.
    expect(screen.getAllByText('Anonymous account').length).toBeGreaterThan(0);
    expect(screen.getByTestId('account-number')).toHaveTextContent('•••• •••• •••• •••• •••• 4321');
    expect(document.body.textContent).not.toContain('anon_');
    expect(document.body.textContent).not.toContain('6666');
  });

  // MR-2014: the identity card never shows the synthetic address, even
  // before `/auth/me` has said the account is anonymous.
  it('the identity card never shows the synthetic address before /auth/me answers', () => {
    useAppStore.setState({
      userEmail: 'anon_111122223333444455556666@anonymous.local',
      account: {
        ...useAppStore.getState().account,
        email: null,
        isAnonymous: null,
        accountNumber: null,
        plan: 'RECON',
      },
    });
    render(<Profile />);
    expect(document.body.textContent).not.toContain('anon_');
    expect(document.body.textContent).not.toContain('@anonymous.local');
    expect(screen.getByText('Signed in')).toBeInTheDocument();
  });

  // MR-2014: a busy (or held) 5xx on redeem says the service is busy and for
  // how long. On main it read "Something went wrong on our side". The
  // rejection is exactly what Rust serialises for ServerBusy/Held{503, 20}
  // (vouchers.rs, `a_busy_or_held_5xx_crosses_ipc_with_its_wait`).
  it('a busy voucher service says so, and how long to wait', async () => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: 'RECON' } });
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'redeem_voucher') {
        throw {
          code: 'server_error',
          message: 'The voucher service is busy right now. Please try again in 20 seconds.',
          retryable: true,
          retry_after_secs: 20,
        };
      }
      return undefined;
    });
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /Redeem voucher/ }));
    await userEvent.type(screen.getByLabelText('Voucher code'), 'BIRD-AAAA-BBBB-CCCC');
    await userEvent.click(screen.getByRole('button', { name: 'Redeem' }));
    expect(
      await screen.findByText('The voucher service is busy right now. Please try again in 20 seconds.'),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('Something went wrong');
  });

  // MR-2672: the server refusing the code itself (here birdo-web #999's 409
  // `subscription_changed`, Polar's period unknown, a card subscription that
  // sets the plan, and a code already redeemed) reaches the dialog as
  // `voucher_refused` with Rust's sentence for it, and the dialog shows that
  // sentence. On main every 404, 409 and 410 arrived as `server_unavailable`
  // and read "This server isn't available right now. Try another location."
  // Each rejection is exactly what Rust serialises (vouchers.rs,
  // `the_servers_refusals_reach_the_dialog_in_the_voucher_copy`).
  it.each([
    [
      'Your subscription changed while this code was being applied. Nothing was redeemed. Please try again.',
      true,
    ],
    [
      "We couldn't check your card subscription just now, so this voucher wasn't applied. Please try again in a few minutes.",
      true,
    ],
    [
      "Your card subscription sets your plan, so this higher-tier voucher wasn't applied. Redeem it after the card subscription ends.",
      false,
    ],
    [
      "This code can't be applied — it may already have been redeemed, or it would downgrade your current plan.",
      false,
    ],
  ])('a refused voucher says why: %s', async (message, retryable) => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: 'RECON' } });
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'redeem_voucher') {
        throw { code: 'voucher_refused', message, retryable, retry_after_secs: null };
      }
      return undefined;
    });
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /Redeem voucher/ }));
    await userEvent.type(screen.getByLabelText('Voucher code'), 'BIRD-AAAA-BBBB-CCCC');
    await userEvent.click(screen.getByRole('button', { name: 'Redeem' }));
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('another location');
    expect(document.body.textContent).not.toContain("Couldn't redeem that voucher");
  });

  it('not connected: "Not connected · Click Connect to start"', () => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: 'RECON' } });
    render(<Profile />);
    expect(screen.getByText('Not connected')).toBeInTheDocument();
    expect(screen.getByText('Click Connect to start')).toBeInTheDocument();
  });

  // W2-005: whatever the state, a held block included, the session ends in
  // Rust's `logout` (contract §3.2, `end_session(SignOut)`). MR-2532, owner
  // decision 2026-11-24 ("never refresh at sign-out"): never through
  // `disconnect_vpn` first, whose peer release refreshes on a 401.
  it.each<[string, Record<string, unknown>]>([
    ['a held block', { connectionState: 'error', killSwitchBlocking: true }],
    ['the tunnel up', { connectionState: 'connected' }],
  ])('Sign out with %s ends the session in logout alone (W2-005, MR-2532)', async (_name, state) => {
    useAppStore.setState(state);
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /Sign out/ }));
    await waitFor(() => expect(useAppStore.getState().isAuthenticated).toBe(false));
    const order = mockedInvoke.mock.calls.map(([c]) => c);
    expect(order).toContain('logout');
    expect(order).not.toContain('disconnect_vpn');
  });
});

describe('Port Forwarding (W2-030)', () => {
  it('a failed load shows an error with Retry, and never "No port forwarding rules yet"', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_port_forwards') throw { code: 'server_error', message: '502' };
      return undefined;
    });
    render(<PortForward />);
    expect(await screen.findByText("Couldn't load your rules")).toBeInTheDocument();
    expect(screen.queryByText(/No port forwarding rules yet/)).not.toBeInTheDocument();
    mockedInvoke.mockImplementation(async () => []);
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('No port forwarding rules yet')).toBeInTheDocument();
  });
});

/**
 * MR-1517 with birdo-web MR-1706: a plan without Port Forwarding gets the
 * upgrade in place of the add form, but still sees and can delete its rules.
 * After a downgrade the backend detaches a rule (no DNAT) and keeps it listed,
 * and this screen is the only place a user can delete it.
 */
describe('Port Forwarding on a plan without it (MR-1517, MR-1706)', () => {
  const rule = { id: 'pf-1', externalPort: 40001, internalPort: 8080, protocol: 'tcp', enabled: true };
  const setPlan = (plan: string | null) =>
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan } });
  const rules = (list: unknown[]) =>
    mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'get_port_forwards' ? list : undefined));

  // The gating table is not an account field, so logout() leaves it.
  afterEach(() => {
    cleanup();
    useAppStore.setState({ planGates: {} });
  });

  it('an Operative user still sees a rule made on Sovereign and can delete it; the add form is the upgrade', async () => {
    setPlan('OPERATIVE');
    rules([rule]);
    render(<PortForward />);
    expect(await screen.findByText('40001')).toBeInTheDocument();
    expect(screen.getByText('Port Forwarding is a Sovereign feature. Upgrade to enable.')).toBeInTheDocument();
    expect(screen.getByText('The rules below are paused on your plan. You can still delete them.')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Internal port' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add rule' })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Delete rule 40001' }));
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(callsTo('delete_port_forward')).toEqual([['delete_port_forward', { id: 'pf-1' }]]));
    expect(await screen.findByText('No port forwarding rules yet')).toBeInTheDocument();
    expect(callsTo('create_port_forward')).toHaveLength(0);
  });

  it("View plans goes to the plans, naming the lowest plan the server's table gives it", async () => {
    setPlan('RECON');
    useAppStore.setState({ planGates: { OPERATIVE: { portForwarding: true } } });
    rules([]);
    render(<PortForward />);
    expect(await screen.findByText('No port forwarding rules yet')).toBeInTheDocument();
    expect(screen.getByText('Port Forwarding is an Operative feature. Upgrade to enable.')).toBeInTheDocument();
    // Nothing to pause, and no form "above" to add one with.
    expect(screen.queryByText(/paused/)).not.toBeInTheDocument();
    expect(screen.queryByText('Add one above to get started.')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'View plans' }));
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
  });

  it('a plan with it, or one not known yet (W2-011), keeps the add form and shows no upsell', async () => {
    for (const plan of ['SOVEREIGN', null]) {
      setPlan(plan);
      rules([]);
      const { unmount } = render(<PortForward />);
      expect(await screen.findByText('No port forwarding rules yet')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Add rule' })).toBeInTheDocument();
      expect(screen.queryByText(/Upgrade to enable/)).not.toBeInTheDocument();
      unmount();
    }
  });
});

describe('Kill Switch Exceptions (W2-043)', () => {
  it('while off, the banner says exceptions are off instead of counting apps that "keep access"', () => {
    Object.defineProperty(window.navigator, 'userAgent', { value: 'Windows NT 10.0', configurable: true });
    useAppStore.setState({ settings: { ...defaultSettings, splitTunnelingEnabled: false, splitTunnelApps: ['a.exe'] } });
    render(<SplitTunnel />);
    expect(screen.getByText(/Exceptions are off/)).toBeInTheDocument();
    expect(screen.queryByText(/keeps internet access/)).not.toBeInTheDocument();
  });
});

describe('Offline banner (P1-parity-029)', () => {
  it('is hidden over a live tunnel and shown without one', async () => {
    useAppStore.setState({ isOnline: false, connectionState: 'connected' });
    const { rerender } = render(<OfflineBanner />);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });
    expect(screen.queryByText('No internet connection')).not.toBeInTheDocument();
    act(() => {
      useAppStore.setState({ connectionState: 'disconnected' });
    });
    rerender(<OfflineBanner />);
    expect(await screen.findByText('No internet connection')).toBeInTheDocument();
  });
});

describe('Update wall (W2-025) and updater (W2-024)', () => {
  it('the wall says the tunnel is still up and offers Disconnect', async () => {
    useAppStore.setState({ connectionState: 'connected' });
    render(<UpdateRequired info={{}} />);
    expect(screen.getByText("You're still connected")).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(callsTo('disconnect_vpn')).toHaveLength(1));
  });

  it('with no tunnel it says so, and there is nothing to disconnect', () => {
    render(<UpdateRequired info={{}} />);
    expect(screen.getByText("You're not connected")).toBeInTheDocument();
    expect(screen.queryByText("You're still connected")).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disconnect' })).not.toBeInTheDocument();
    expect(screen.getByText('This version of BirdoVPN is no longer supported. Update to keep connecting.')).toBeInTheDocument();
  });

  it('a block or a re-dial is called that, and can still be ended', async () => {
    Object.defineProperty(window.navigator, 'userAgent', { value: 'Windows NT 10.0', configurable: true });
    useAppStore.setState({ connectionState: 'error', killSwitchBlocking: true });
    render(<UpdateRequired info={{}} />);
    const says = (heading: string, detail: string) => {
      expect(screen.getByText(heading)).toBeInTheDocument();
      expect(screen.getByText(detail)).toBeInTheDocument();
    };
    says("You're not connected", 'Kill Switch — all traffic blocked. Installing the update lifts the block.');
    expect(screen.queryByText("You're still connected")).not.toBeInTheDocument();

    act(() => useAppStore.setState({ connectionState: 'reconnecting', killSwitchBlocking: false }));
    const endsSession = 'Installing the update disconnects the VPN and lifts any Kill Switch block.';
    says("You're not connected", `Reconnecting… ${endsSession}`);
    // The block stays up behind a tunnel on macOS and Linux.
    act(() => useAppStore.setState({ connectionState: 'connected', killSwitchBlocking: true }));
    says("You're still connected", `Protected. ${endsSession}`);

    act(() => useAppStore.setState({ connectionState: 'error' }));
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(callsTo('disconnect_vpn')).toHaveLength(1));
  });

  it('asks before installing while only the block is up, and says the block goes', async () => {
    Object.defineProperty(window.navigator, 'userAgent', { value: 'Windows NT 10.0', configurable: true });
    useAppStore.setState({ connectionState: 'error', killSwitchBlocking: true });
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'check_for_updates' ? { version: '9.9.9', currentVersion: '1.0.0' } : undefined,
    );
    render(<UpdateChecker />);
    await userEvent.click(await screen.findByRole('button', { name: /Download|Install and restart/ }));
    expect(screen.getByText('Installing will lift the Kill Switch block and restart BirdoVPN.')).toBeInTheDocument();
    expect(callsTo('install_update')).toHaveLength(0);
  });

  it('a check or a download that fails behind a block says what to do', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'check_for_updates') throw 'Update check failed';
      if (cmd === 'install_update') throw { code: 'download_failed', message: 'x', reconnect: 'none' };
      return undefined;
    });
    const errors = async () => {
      await checkForUpdates(true);
      const check = useUpdater.getState().error;
      await installUpdate();
      return [check, useUpdater.getState().error];
    };
    useAppStore.setState({ connectionState: 'error', killSwitchBlocking: true });
    expect(await errors()).toEqual([
      UPDATE_CHECK_FAILED_COPY + UPDATE_BLOCKED_HINT,
      UPDATE_DOWNLOAD_FAILED_COPY + UPDATE_BLOCKED_HINT,
    ]);
    useAppStore.setState({ connectionState: 'connected' });
    expect(await errors()).toEqual([UPDATE_CHECK_FAILED_COPY, UPDATE_DOWNLOAD_FAILED_COPY]);
    useAppStore.setState({ connectionState: 'disconnected', killSwitchBlocking: false });
    expect(await errors()).toEqual([UPDATE_CHECK_FAILED_COPY, UPDATE_DOWNLOAD_FAILED_COPY]);
  });

  it('an install in progress survives leaving Settings: coming back re-offers nothing', async () => {
    useUpdater.setState({ phase: 'installing', progress: 40, info: { version: '9.9.9', currentVersion: '1.0.0' } });
    const { unmount } = render(<UpdateChecker />);
    unmount();
    render(<UpdateChecker />);
    expect(screen.getByRole('progressbar', { name: 'Update download' })).toHaveAttribute('aria-valuenow', '40');
    expect(screen.queryByRole('button', { name: /Download|Install/ })).not.toBeInTheDocument();
    expect(callsTo('check_for_updates')).toHaveLength(0);
  });

  it('asks before installing while connected (installing ends the session)', async () => {
    Object.defineProperty(window.navigator, 'userAgent', { value: 'Windows NT 10.0', configurable: true });
    useAppStore.setState({ connectionState: 'connected' });
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'check_for_updates' ? { version: '9.9.9', currentVersion: '1.0.0' } : undefined,
    );
    render(<UpdateChecker />);
    await userEvent.click(await screen.findByRole('button', { name: /Download|Install and restart/ }));
    expect(
      screen.getByText('Installing will disconnect the VPN, lift any Kill Switch block and restart BirdoVPN.'),
    ).toBeInTheDocument();
    expect(callsTo('install_update')).toHaveLength(0);
  });

  // REVIEW-WIN-002: an install that fails after Rust ended the session for it.
  const installFails = (reconnect: string) =>
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'install_update') {
        throw { code: 'install_failed', message: 'Update failed: os error 225', reconnect };
      }
      return cmd === 'check_for_updates' ? { version: '9.9.9', currentVersion: '1.0.0' } : undefined;
    });

  it('a failed install says the INSTALL failed and offers to reconnect', async () => {
    installFails('offered');
    render(<UpdateChecker />);
    await userEvent.click(await screen.findByRole('button', { name: /Download|Install and restart/ }));
    expect(await screen.findByText(UPDATE_INSTALL_FAILED_COPY)).toBeInTheDocument();
    expect(screen.queryByText(UPDATE_DOWNLOAD_FAILED_COPY)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Reconnect' }));
    // Rust has no list yet in this test, so the reconnect goes through its own
    // best-server pick.
    await waitFor(() => expect(callsTo('quick_connect')).toHaveLength(1));
    expect(screen.queryByRole('button', { name: 'Reconnect' })).not.toBeInTheDocument();
  });

  it('under always-on Rust reconnects by itself, so nothing is offered', async () => {
    installFails('automatic');
    await installUpdate();
    expect(useUpdater.getState().error).toMatch(/could not be installed\. BirdoVPN is reconnecting/);
    expect(useUpdater.getState().reconnectOffered).toBe(false);
  });

  it('a download or verification failure keeps its own wording', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'install_update') throw { code: 'download_failed', message: 'x', reconnect: 'none' };
      return undefined;
    });
    await installUpdate();
    expect(useUpdater.getState().error).toBe(UPDATE_DOWNLOAD_FAILED_COPY);
    expect(useUpdater.getState().reconnectOffered).toBe(false);
  });
});

describe('Update held by the kill switch (MR-1824)', () => {
  const HELD = { code: 'held_by_kill_switch', message: 'The kill switch is blocking the update download', reconnect: 'none' };

  /** Rust holds the first `held` installs, then installs. */
  const rustHolds = (held: number) => {
    let calls = 0;
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'install_update') {
        calls += 1;
        if (calls <= held) throw HELD;
        return true;
      }
      return cmd === 'check_for_updates' ? { version: '9.9.9', currentVersion: '1.0.0' } : undefined;
    });
  };

  const blockedNoTunnel = () =>
    useAppStore.setState({ connectionState: 'reconnecting', killSwitchBlocking: true, pendingAction: null });

  /** Let any resume the store change kicked off settle. */
  const settle = () => act(async () => {
    await new Promise((r) => setTimeout(r, 0));
  });

  it('decides from the status: resume only with nothing active, ask once the tunnel is up', () => {
    const at = (connectionState: string, killSwitchBlocking: boolean, pendingAction: string | null = null) =>
      heldUpdateStep({ connectionState, killSwitchBlocking, pendingAction } as Parameters<typeof heldUpdateStep>[0]);
    expect(at('reconnecting', true)).toBe('wait');
    expect(at('error', true)).toBe('wait');
    // The block is gone but a session the install would end is not.
    expect(at('error', false)).toBe('wait');
    expect(at('reconnecting', false)).toBe('wait');
    expect(at('disconnected', false, 'disconnecting')).toBe('wait');
    // Nothing active: no session to end.
    expect(at('disconnected', false)).toBe('resume');
    // The tunnel is up (the Unix block is held while connected): ask again.
    expect(at('connected', true)).toBe('ask');
    expect(at('connected', false)).toBe('ask');
  });

  it('waits and says why, instead of failing the download', async () => {
    blockedNoTunnel();
    rustHolds(1);
    useUpdater.setState({ phase: 'available', info: { version: '9.9.9', currentVersion: '1.0.0' } });
    await installUpdate();
    expect(useUpdater.getState().phase).toBe('waiting');
    expect(useUpdater.getState().error).toBeNull();

    render(<UpdateChecker />);
    expect(screen.getByText(UPDATE_WAITING_COPY)).toBeInTheDocument();
    expect(screen.queryByText(UPDATE_DOWNLOAD_FAILED_COPY)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Download|Install|Retry/ })).not.toBeInTheDocument();
    // A revisit (or the daily check) does not clobber the wait.
    expect(callsTo('check_for_updates')).toHaveLength(0);
  });

  // Review of #259 (M1): an auto-reconnect hours later must not end the
  // session it just restored, and lift the block, with nobody watching.
  it('once the tunnel is up it offers the update again, and installs nothing by itself', async () => {
    blockedNoTunnel();
    rustHolds(1);
    useUpdater.setState({ info: { version: '9.9.9', currentVersion: '1.0.0' } });
    await installUpdate();

    useAppStore.setState({ connectionState: 'connected' });
    await settle();
    expect(useUpdater.getState().phase).toBe('available');
    expect(callsTo('install_update')).toHaveLength(1);

    // The next click goes through the confirm: installing ends the session. On
    // a Mac: Windows never holds the download.
    Object.defineProperty(window.navigator, 'userAgent', { value: 'Macintosh; Intel Mac OS X 10_15_7', configurable: true });
    render(<UpdateChecker />);
    await userEvent.click(await screen.findByRole('button', { name: /Download|Install and restart/ }));
    expect(
      screen.getByText(/^Installing will disconnect the VPN and lift any Kill Switch block\./),
    ).toBeInTheDocument();
    expect(callsTo('install_update')).toHaveLength(1);

    // And a later drop and recovery does not pick the old wait back up.
    blockedNoTunnel();
    useAppStore.setState({ connectionState: 'disconnected', killSwitchBlocking: false });
    await settle();
    expect(callsTo('install_update')).toHaveLength(1);
  });

  it('starts by itself once a disconnect leaves nothing active', async () => {
    blockedNoTunnel();
    rustHolds(1);
    await installUpdate();

    // Disconnect lands in steps: the command, the block lifting, then the state.
    useAppStore.setState({ pendingAction: 'disconnecting' });
    useAppStore.setState({ killSwitchBlocking: false });
    useAppStore.setState({ connectionState: 'disconnecting' });
    await settle();
    expect(callsTo('install_update')).toHaveLength(1);
    useAppStore.setState({ connectionState: 'disconnected', pendingAction: null });
    await waitFor(() => expect(useUpdater.getState().phase).toBe('ready'));
    expect(callsTo('install_update')).toHaveLength(2);
  });

  it('a block lifted under a session it would end (a give-up error) keeps waiting', async () => {
    blockedNoTunnel();
    rustHolds(1);
    await installUpdate();

    useAppStore.setState({ connectionState: 'error', killSwitchBlocking: false });
    useAppStore.setState({ connectionState: 'reconnecting' });
    await settle();
    expect(callsTo('install_update')).toHaveLength(1);
    expect(useUpdater.getState().phase).toBe('waiting');
  });

  it('a status that disagrees with Rust cannot spin it', async () => {
    // The status says nothing is active; Rust keeps holding the download.
    useAppStore.setState({ connectionState: 'disconnected', killSwitchBlocking: false, pendingAction: null });
    rustHolds(Number.MAX_SAFE_INTEGER);
    await installUpdate();
    await settle();
    // The click, and ONE immediate retry for a status that moved on.
    expect(callsTo('install_update')).toHaveLength(2);
    useAppStore.setState({ connectionState: 'disconnected' });
    useAppStore.setState({ settings: { ...useAppStore.getState().settings } });
    await settle();
    expect(callsTo('install_update')).toHaveLength(2);
    expect(useUpdater.getState().phase).toBe('waiting');
  });

  it('a hold answered while the tunnel is already up asks at once', async () => {
    useAppStore.setState({ connectionState: 'connected', killSwitchBlocking: true });
    rustHolds(Number.MAX_SAFE_INTEGER);
    await installUpdate();
    await settle();
    expect(callsTo('install_update')).toHaveLength(1);
    expect(useUpdater.getState().phase).toBe('available');
  });

  it('Cancel stops the wait and offers the update again', async () => {
    blockedNoTunnel();
    rustHolds(1);
    useUpdater.setState({ info: { version: '9.9.9', currentVersion: '1.0.0' } });
    await installUpdate();
    render(<UpdateChecker />);
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(useUpdater.getState().phase).toBe('available');

    useAppStore.setState({ connectionState: 'disconnected', killSwitchBlocking: false });
    await settle();
    expect(callsTo('install_update')).toHaveLength(1);
    cancelUpdateWait(); // idempotent once nothing waits
    expect(useUpdater.getState().phase).toBe('available');
  });

  // Review of #259 (L4): a stuck wait still has a way out on the wall.
  it('the update wall says why it waits and keeps its button', async () => {
    blockedNoTunnel();
    rustHolds(1);
    await installUpdate();
    render(<UpdateRequired info={{}} />);
    expect(screen.getByRole('status')).toHaveTextContent(
      'The Kill Switch stopped the download. Press Disconnect first. That lifts the block, and the update then starts by itself.',
    );
    expect(screen.getByRole('button', { name: 'Disconnect' })).toBeEnabled();
    const button = screen.getByRole('button', { name: /Update now|Install and restart/ });
    expect(button).toBeEnabled();
    await userEvent.click(button);
    await waitFor(() => expect(callsTo('install_update')).toHaveLength(2));
  });
});

describe('Pricing (W2-042, W2-011)', () => {
  it('reads cleanly and marks no plan current while the plan is unknown', () => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: null } });
    render(<Pricing />);
    expect(screen.getByText(/every server location and more devices\. Billing/)).toBeInTheDocument();
    expect(screen.queryByText('Current plan')).not.toBeInTheDocument();
    expect(screen.getAllByText('Checking your plan…').length).toBeGreaterThan(0);
  });
});
