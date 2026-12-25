/**
 * Stealth Mode is switched on, and the plan does not include it (any more, or
 * for the account that is signed in now). The server then connects without it
 * and says why, and Rust goes on and marks the session (`stealthNotInPlan`).
 * Every connect used to end in an error instead, while VPN Settings showed the
 * switch off and locked, so there was nothing to turn off.
 *
 * Pinned here: Home and the announcer say it while connected, Home offers the
 * way to turn it off, the saved choice is never changed for the user, and the
 * plan locks only turning it ON.
 *
 * Against the real store, from the status as Rust sends it.
 *
 * Run: npx vitest run src/__tests__/StealthNotInPlan.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { HomeBanners, STEALTH_NOT_IN_PLAN_COPY, TURN_OFF_STEALTH_LABEL } from '@/components/home/HomeBanners';
import { LiveAnnouncer } from '@/components/LiveAnnouncer';
import { parseVpnStatus } from '@/lib/ipc';
import { STEALTH_NO_EFFECT_COPY, VpnSettings } from '@/screens/VpnSettings';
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

  it('on, on a plan with it: says nothing more', () => {
    setPlan('OPERATIVE');
    render(<VpnSettings />);
    expect(row()).toHaveAttribute('aria-checked', 'true');
    expect(row()).toHaveAccessibleDescription('');
  });
});
