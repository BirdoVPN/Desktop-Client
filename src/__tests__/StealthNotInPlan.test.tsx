/**
 * Stealth Mode is switched on, and the plan does not include it (any more, or
 * for the account that is signed in now). The server then connects without it
 * and says why, and Rust goes on and marks the session (`stealthNotInPlan`).
 * Every connect used to end in an error instead, while VPN Settings showed the
 * switch off and locked, so there was nothing to turn off.
 *
 * Pinned here: Home and the announcer say it while connected, Home offers the
 * way to turn it off, the saved choice is never changed for the user, and the
 * plan locks only turning it ON. Once the plan includes it, Home says that this
 * connection still runs without it, and offers a new one (MR-3549).
 *
 * Against the real store, from the status as Rust sends it.
 *
 * Run: npx vitest run src/__tests__/StealthNotInPlan.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import {
  HomeBanners,
  RECONNECT_LABEL,
  STEALTH_AFTER_RECONNECT_COPY,
  STEALTH_NOT_IN_PLAN_COPY,
  TURN_OFF_STEALTH_LABEL,
} from '@/components/home/HomeBanners';
import { LiveAnnouncer } from '@/components/LiveAnnouncer';
import { parseVpnStatus } from '@/lib/ipc';
import { STEALTH_NO_EFFECT_COPY, VpnSettings } from '@/screens/VpnSettings';
import { loadSubscription } from '@/session/session-data';
import { cancelScheduledReapply, forgetKillSwitchChoices } from '@/session/settings-persist';
import { defaultSettings, useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);
let saveFails = false;

/** The status Rust sends for a session, with `fields` over it. */
function status(fields: Record<string, unknown> = {}): void {
  const parsed = parseVpnStatus({
    state: 'connected',
    serverId: 'de-fra-1',
    stealthActive: false,
    stealthNotInPlan: true,
    error: null,
    ...fields,
  });
  if (!parsed) throw new Error('not a status');
  act(() => {
    useAppStore.getState().applyVpnStatus(parsed);
  });
}

const setPlan = (plan: string | null) =>
  useAppStore.setState({ account: { ...useAppStore.getState().account, plan } });

const calls = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
const saves = () => calls('save_settings').map(([, a]) => (a as { settings: Record<string, unknown> }).settings);

beforeEach(() => {
  saveFails = false;
  cancelScheduledReapply();
  forgetKillSwitchChoices();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    dnsDegraded: [],
    statusSeq: -1,
    navStack: [],
    notice: null,
    planGates: {},
    settings: { ...defaultSettings, stealthMode: true },
  });
  setPlan('RECON');
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'save_settings' && saveFails) throw 'disk full';
    return undefined;
  });
});

afterEach(() => cancelScheduledReapply());

describe('Home, connected without the Stealth Mode that is switched on', () => {
  it("says it in Android's words, and leaves the saved choice alone", () => {
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.queryByText(STEALTH_NOT_IN_PLAN_COPY)).not.toBeInTheDocument();
    status();
    expect(screen.getByText(STEALTH_NOT_IN_PLAN_COPY)).toBeInTheDocument();
    expect(STEALTH_NOT_IN_PLAN_COPY).toBe(
      "Stealth Mode isn't included in your plan, so this connection isn't disguised.",
    );
    expect(useAppStore.getState().settings.stealthMode).toBe(true);
    expect(saves()).toHaveLength(0);
  });

  it('a screen reader hears it with the state', () => {
    render(<LiveAnnouncer />);
    expect(screen.getByTestId('vpn-announcer')).not.toHaveTextContent(STEALTH_NOT_IN_PLAN_COPY);
    status();
    expect(screen.getByTestId('vpn-announcer')).toHaveTextContent(STEALTH_NOT_IN_PLAN_COPY);
    // After a switch that failed the error stands beside it, with its full stop.
    status({ error: { code: 'server_unreachable', message: '' } });
    expect(screen.getByTestId('vpn-announcer')).toHaveTextContent(STEALTH_NOT_IN_PLAN_COPY);
    expect(screen.getByTestId('vpn-announcer').textContent).not.toContain('..');
  });

  it('turns the switch off, and does not rebuild a tunnel that has no Stealth Mode', async () => {
    vi.useFakeTimers();
    try {
      status();
      render(<HomeBanners onAction={() => {}} />);
      fireEvent.click(screen.getByRole('button', { name: TURN_OFF_STEALTH_LABEL }));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(saves()).toHaveLength(1);
      expect(saves()[0].stealth_mode).toBe(false);
      expect(calls('reapply_vpn_settings')).toHaveLength(0);
      expect(screen.queryByText(STEALTH_NOT_IN_PLAN_COPY)).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('still says it when the switch could not be saved off', async () => {
    saveFails = true;
    status();
    render(<HomeBanners onAction={() => {}} />);
    await userEvent.click(screen.getByRole('button', { name: TURN_OFF_STEALTH_LABEL }));
    await waitFor(() => expect(useAppStore.getState().notice).not.toBeNull());
    expect(useAppStore.getState().settings.stealthMode).toBe(true);
    expect(screen.getByText(STEALTH_NOT_IN_PLAN_COPY)).toBeInTheDocument();
  });

  it.each([
    ['the session has what it asked for', { stealthNotInPlan: false }],
    ['Rust does not say', { stealthNotInPlan: undefined }],
    ['what Rust says is no boolean', { stealthNotInPlan: 'entitlement' }],
    ['the tunnel is not up yet', { state: 'connecting' }],
    ['the app is reconnecting', { state: 'reconnecting' }],
    ['the session has ended', { state: 'disconnected' }],
  ])('says nothing when %s', (_when, fields: Record<string, unknown>) => {
    status(fields);
    render(
      <>
        <HomeBanners onAction={() => {}} />
        <LiveAnnouncer />
      </>,
    );
    expect(document.body.textContent).not.toContain('Stealth Mode');
  });

  it('says nothing when the switch is off', () => {
    useAppStore.setState({ settings: { ...defaultSettings, stealthMode: false } });
    status();
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.queryByText(STEALTH_NOT_IN_PLAN_COPY)).not.toBeInTheDocument();
  });

  it('is gone with the next session that has it', () => {
    status();
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(STEALTH_NOT_IN_PLAN_COPY)).toBeInTheDocument();
    status({ stealthActive: true, stealthNotInPlan: false });
    expect(screen.queryByText(STEALTH_NOT_IN_PLAN_COPY)).not.toBeInTheDocument();
  });
});

describe('Home, once the plan includes the Stealth Mode this connection does not have', () => {
  // As Rust writes it, with nanoseconds.
  const CONNECTED_AT = '2026-12-25T10:00:00.250999999+00:00';
  const CAME_UP = Date.parse('2026-12-25T10:00:00.250Z');
  const setPlanAsked = (plan: string | null, planAskedAt: number | null) =>
    act(() =>
      useAppStore.setState({
        account: { ...useAppStore.getState().account, plan, planAskedAt, status: 'active' },
      }),
    );

  it('says that it takes a new connection, and offers one', async () => {
    status({ connectedAt: CONNECTED_AT });
    render(
      <>
        <HomeBanners onAction={() => {}} />
        <LiveAnnouncer />
      </>,
    );
    setPlanAsked('OPERATIVE', CAME_UP + 1);
    expect(STEALTH_AFTER_RECONNECT_COPY).toBe(
      "Your plan includes Stealth Mode now, but this connection isn't disguised until you reconnect.",
    );
    expect(screen.getByText(STEALTH_AFTER_RECONNECT_COPY)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer')).toHaveTextContent(STEALTH_AFTER_RECONNECT_COPY);
    expect(document.body.textContent).not.toContain(STEALTH_NOT_IN_PLAN_COPY);
    expect(screen.queryByRole('button', { name: TURN_OFF_STEALTH_LABEL })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: RECONNECT_LABEL }));
    // Owed: a rebuild that fails leaves Stealth Mode switched on.
    await waitFor(() => expect(calls('reapply_vpn_settings').map(([, a]) => a)).toEqual([{ owed: true }]));
    expect(saves()).toHaveLength(0);
    expect(useAppStore.getState().settings.stealthMode).toBe(true);
  });

  it.each<[string, string | null, number | null, Record<string, unknown>]>([
    ['the answer is older than the connection', 'OPERATIVE', CAME_UP - 1, {}],
    ['nobody knows when the plan was asked for', 'OPERATIVE', null, {}],
    ['Rust does not say since when it is connected', 'OPERATIVE', CAME_UP + 1, { connectedAt: null }],
    ['the plan still does not include it', 'RECON', CAME_UP + 1, {}],
    ['the plan is not known', null, CAME_UP + 1, {}],
  ])('goes on naming the plan when %s', (_when, plan, askedAt, fields) => {
    status({ connectedAt: CONNECTED_AT, ...fields });
    setPlanAsked(plan, askedAt);
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(STEALTH_NOT_IN_PLAN_COPY)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: TURN_OFF_STEALTH_LABEL })).toBeInTheDocument();
    expect(screen.queryByText(STEALTH_AFTER_RECONNECT_COPY)).not.toBeInTheDocument();
  });

  // The server names the stored plan whatever its state, and gives nothing for
  // one that is not paid for: a new connection would come up as this one did.
  it.each([
    ['active', STEALTH_AFTER_RECONNECT_COPY],
    ['trialing', STEALTH_AFTER_RECONNECT_COPY],
    ['past_due', STEALTH_NOT_IN_PLAN_COPY],
    ['expired', STEALTH_NOT_IN_PLAN_COPY],
  ])('goes by the state of the plan: %s', async (planStatus, copy) => {
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'get_subscription_status' ? { plan: 'operative', status: planStatus } : undefined,
    );
    status({ connectedAt: new Date(Date.now() - 60_000).toISOString() });
    render(<HomeBanners onAction={() => {}} />);
    await act(() => loadSubscription(true));
    expect(useAppStore.getState().account.plan).toBe('OPERATIVE');
    expect(screen.getByText(copy)).toBeInTheDocument();
  });

  it("goes by the server's table of what a plan includes", () => {
    status({ connectedAt: CONNECTED_AT });
    setPlanAsked('OPERATIVE', CAME_UP + 1);
    act(() => useAppStore.setState({ planGates: { OPERATIVE: { stealthMode: false } } }));
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(STEALTH_NOT_IN_PLAN_COPY)).toBeInTheDocument();
  });

  it('counts a plan from when it was asked for, not from when the answer came', async () => {
    vi.useFakeTimers({ now: CAME_UP });
    try {
      mockedInvoke.mockImplementation(async (cmd: string) => {
        if (cmd !== 'get_subscription_status') return undefined;
        await new Promise((resolve) => setTimeout(resolve, 5000));
        return { plan: 'operative', status: 'active' };
      });
      const loaded = loadSubscription(true);
      await vi.advanceTimersByTimeAsync(5000);
      await loaded;
      expect(useAppStore.getState().account).toMatchObject({ plan: 'OPERATIVE', planAskedAt: CAME_UP });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('the Stealth Mode row in VPN Settings', () => {
  const row = () => screen.getByRole('switch', { name: 'Stealth Mode' });

  it('on, on a plan without it: shown on, says it has no effect, and can be turned off', async () => {
    render(<VpnSettings />);
    expect(row()).toHaveAttribute('aria-checked', 'true');
    expect(row()).not.toHaveAttribute('aria-disabled');
    expect(row()).toHaveAccessibleDescription(STEALTH_NO_EFFECT_COPY);

    await userEvent.click(row());
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0].stealth_mode).toBe(false);
    expect(useAppStore.getState().navStack).toEqual([]);
  });

  it('off, on a plan without it: locked, and a click goes to the plans and turns nothing on', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, stealthMode: false } });
    render(<VpnSettings />);
    expect(screen.queryByRole('switch', { name: 'Stealth Mode' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Stealth Mode\s*Requires Operative$/ }));
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
    expect(useAppStore.getState().settings.stealthMode).toBe(false);
    expect(saves()).toHaveLength(0);
  });

  it('locks as soon as it was turned off', async () => {
    render(<VpnSettings />);
    await userEvent.click(row());
    expect(await screen.findByRole('button', { name: /^Stealth Mode\s*Requires Operative$/ })).toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: 'Stealth Mode' })).not.toBeInTheDocument();
  });

  it('on, with a plan that is not known yet: can be turned off, and then waits for the plan', async () => {
    setPlan(null);
    render(<VpnSettings />);
    expect(row()).toHaveAttribute('aria-checked', 'true');
    expect(row()).toHaveAccessibleDescription('');
    expect(screen.queryByText('Checking your plan…')).not.toBeInTheDocument();

    await userEvent.click(row());
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0].stealth_mode).toBe(false);
    expect(row()).toHaveAttribute('aria-disabled', 'true');
    expect(row()).toHaveAccessibleDescription('Checking your plan…');
    await userEvent.click(row());
    expect(saves()).toHaveLength(1);
  });

  it.each<[string, boolean, number]>([
    ['a session that already runs without it is left alone', true, 0],
    ['a session that has it is rebuilt', false, 1],
  ])('turned off while connected: %s', async (_what, stealthNotInPlan, rebuilds) => {
    vi.useFakeTimers();
    try {
      status({ stealthNotInPlan, stealthActive: !stealthNotInPlan });
      render(<VpnSettings />);
      fireEvent.click(row());
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(saves().map((s) => s.stealth_mode)).toEqual([false]);
      expect(calls('reapply_vpn_settings')).toHaveLength(rebuilds);
    } finally {
      vi.useRealTimers();
    }
  });

  it('on, on a plan with it: says nothing more', () => {
    setPlan('OPERATIVE');
    render(<VpnSettings />);
    expect(row()).toHaveAttribute('aria-checked', 'true');
    expect(row()).toHaveAccessibleDescription('');
  });
});
