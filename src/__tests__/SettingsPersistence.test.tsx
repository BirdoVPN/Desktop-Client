/**
 * Settings writes: drafts, validation, rollback (W2-007, W2-013, P1-parity-042).
 *
 * W2-007, reproduced by reading the old code: each keystroke in a Custom DNS
 * field saved only the VALID entries, compacted, and mirrored the saved list
 * back into BOTH inputs — the first Backspace in "1.1.1.1" emptied the field,
 * an invalid primary moved the secondary up into it, and a connected user got
 * a fail-closed tunnel rebuild per pause in typing. Port and MTU saved "5" on
 * the way to "51820". W2-013: a failed save kept the optimistic value.
 *
 * These drive the real Settings / VPN Settings screens over the real store.
 *
 * Run: npx vitest run src/__tests__/SettingsPersistence.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { ALWAYS_ON_OFF_NEXT_COPY, MACOS_IPV6_NOTE, Settings } from '@/components/Settings';
import { VpnSettings } from '@/screens/VpnSettings';
import { HomeBanners } from '@/components/home/HomeBanners';
import { defaultSettings, useAppStore } from '@/store/app-store';
import {
  ALWAYS_ON_FALLBACK_COPY,
  askToResetSettings,
  cancelScheduledReapply,
  forgetKillSwitchChoices,
  KILL_SWITCH_ON_FAILED_COPY,
  KILL_SWITCH_OFF_THIS_CONNECTION_COPY,
  persistSettings,
  reloadSettings,
  resetSettings,
  setKillSwitch,
  useResetPrompt,
  MAX_OWED_TRIES,
  REAPPLY_GAVE_UP_COPY,
  REAPPLY_KEPT_COPY,
  REAPPLY_REVERTED_COPY,
  REAPPLY_WAIT_MS,
  REAPPLY_WAITING_COPY,
  RESET_WAITING_COPY,
  scheduleReapply,
  SETTLE_MS,
  watchKillSwitchAcrossDials,
  watchOwedReapply,
} from '@/session/settings-persist';
import { settingsToRust } from '@/utils/helpers';
import { resetUpdater } from '@/session/updater';
import { SETTINGS_UNVERIFIED_COPY } from '@/lib/errors';
import { ResetSettingsDialog, RESET_SETTINGS_BODY } from '@/components/ResetSettingsDialog';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);
let saveFails = false;

beforeEach(() => {
  saveFails = false;
  resetUpdater();
  cancelScheduledReapply();
  forgetKillSwitchChoices();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    connectionState: 'disconnected',
    notice: null,
    settings: { ...defaultSettings },
    account: { ...useAppStore.getState().account, plan: 'OPERATIVE' },
    customDnsByPlan: {},
    planGates: {},
  });
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'save_settings' && saveFails) throw 'disk full';
    if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
    if (cmd === 'get_app_version') return '1.4.45';
    return undefined;
  });
});

afterEach(() => cancelScheduledReapply());

const saves = () =>
  mockedInvoke.mock.calls
    .filter(([c]) => c === 'save_settings')
    .map(([, a]) => (a as { settings: Record<string, unknown> }).settings);
const reapplies = () => mockedInvoke.mock.calls.filter(([c]) => c === 'reapply_vpn_settings');

describe('Custom DNS: draft fields, saved on leave', () => {
  it('typing never saves; an invalid value is explained on blur and not saved; a valid one is', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, customDnsEnabled: true } });
    render(<Settings />);
    const primary = screen.getByRole('textbox', { name: 'Primary DNS' });

    await userEvent.type(primary, '1.1.1.');
    expect(saves()).toHaveLength(0);
    fireEvent.blur(primary);
    expect(await screen.findByText('Enter a valid IPv4 address (e.g. 1.1.1.1)')).toBeInTheDocument();
    expect(saves()).toHaveLength(0);

    await userEvent.type(primary, '1');
    fireEvent.blur(primary);
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0].custom_dns).toEqual(['1.1.1.1']);
  });

  it('editing the primary never empties it or pulls the secondary into it (the W2-007 trace)', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['1.1.1.1', '8.8.8.8'] } });
    render(<Settings />);
    const primary = screen.getByRole('textbox', { name: 'Primary DNS' });
    const secondary = screen.getByRole('textbox', { name: 'Secondary DNS (optional)' });

    await userEvent.type(primary, '{Backspace}');
    expect(primary).toHaveValue('1.1.1.');
    expect(secondary).toHaveValue('8.8.8.8');

    await userEvent.clear(primary);
    expect(primary).toHaveValue('');
    expect(secondary).toHaveValue('8.8.8.8');
    expect(saves()).toHaveLength(0);
  });

  it('while connected, typing rebuilds nothing; leaving the field schedules ONE reapply', async () => {
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, customDnsEnabled: true } });
    render(<Settings />);
    const primary = screen.getByRole('textbox', { name: 'Primary DNS' });
    await userEvent.type(primary, '9.9.9.9');
    expect(reapplies()).toHaveLength(0);
    fireEvent.blur(primary);
    await waitFor(() => expect(reapplies()).toHaveLength(1), { timeout: 3000 });
  });

  it('the switch turns Custom DNS off WITHOUT losing the addresses (P1-parity-042)', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['1.1.1.1'] } });
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Custom DNS Servers' }));
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0].custom_dns).toBeNull();
    expect(useAppStore.getState().settings.customDns).toEqual(['1.1.1.1']);
    expect(screen.queryByRole('textbox', { name: 'Primary DNS' })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('switch', { name: 'Custom DNS Servers' }));
    expect(screen.getByRole('textbox', { name: 'Primary DNS' })).toHaveValue('1.1.1.1');
    await waitFor(() => expect(saves()).toHaveLength(2));
    expect(saves()[1].custom_dns).toEqual(['1.1.1.1']);
  });

  const DIRECT = 'A DNS server on your own network is reached directly, outside the VPN tunnel.';
  const EITHER = 'A DNS server on your own network may be reached outside the VPN tunnel, or not at all.';
  it.each([
    [
      'Windows NT 10.0; Win64; x64',
      'A DNS server on your own network can be reached only with Local Network Sharing on.',
      DIRECT,
    ],
    ['Macintosh; Intel Mac OS X 10_15_7', EITHER, DIRECT],
    ['X11; Linux x86_64', EITHER, DIRECT],
  ])('a resolver on your own network says how it is reached (REVIEW-WIN2-006): %s', async (system, without, withSharing) => {
    const agent = vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(`Mozilla/5.0 (${system})`);
    try {
      useAppStore.setState({ settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['9.9.9.9'] } });
      const { unmount } = render(<Settings />);
      expect(screen.queryByText(/on your own network/)).not.toBeInTheDocument();

      const secondary = screen.getByRole('textbox', { name: 'Secondary DNS (optional)' });
      await userEvent.type(secondary, '192.168.1.2');
      expect(screen.getByText(/on your own network/).textContent).toBe(without);
      unmount();

      useAppStore.setState({
        settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['192.168.1.2'], localNetworkSharing: true },
      });
      render(<Settings />);
      expect(screen.getByText(/on your own network/).textContent).toBe(withSharing);
    } finally {
      agent.mockRestore();
    }
  });

  // Owner, 2026-10-21: no helper lines under the fields, as mobile (label and
  // placeholder only). The MR-689 CGNAT note and the popular-resolver list
  // went with it; the warning above, about an address actually typed, stays.
  it('the fields carry no static helper lines (owner, 2026-10-21)', () => {
    useAppStore.setState({
      settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['100.100.100.100'], localNetworkSharing: true },
    });
    render(<Settings />);
    expect(screen.getByRole('textbox', { name: 'Primary DNS' })).toHaveValue('100.100.100.100');
    expect(screen.queryByText(/carrier-grade NAT/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Popular: 1\.1\.1\.1/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Saved when you leave a field/)).not.toBeInTheDocument();
    expect(screen.queryByText(/on your own network is reached directly/)).not.toBeInTheDocument();
  });
});

describe('Custom DNS is on every plan (owner decision D6, Account API item 40)', () => {
  it.each(['RECON', 'OPERATIVE', 'SOVEREIGN', null])('plan %s: the switch works and nothing upsells it', async (plan) => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan } });
    render(<Settings />);
    const toggle = screen.getByRole('switch', { name: 'Custom DNS Servers' });
    expect(toggle).not.toBeDisabled();
    expect(toggle).not.toHaveAttribute('aria-disabled', 'true');
    await userEvent.click(toggle);
    expect(screen.getByRole('textbox', { name: 'Primary DNS' })).toBeInTheDocument();
    await waitFor(() => expect(saves()).toHaveLength(1));
    // Nothing upsells Custom DNS. Port Forwarding's lock (MR-1517) is the one
    // plan name a Free or Operative user sees on this tab.
    const portForward = screen.getByRole('button', { name: /^Port Forwarding/ });
    const rest = (document.body.textContent ?? '').replace(portForward.textContent ?? '', '');
    expect(rest).not.toMatch(/sovereign|upgrade|view plans/i);
  });
});

describe('Custom DNS follows the server flag for the plan (client-config features.customDns)', () => {
  it('an explicit false for this plan: the row reads off, cannot be switched on, and the fields go', async () => {
    useAppStore.setState({
      settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['9.9.9.9'] },
      customDnsByPlan: { OPERATIVE: false, RECON: true },
    });
    render(<Settings />);
    const toggle = screen.getByRole('switch', { name: 'Custom DNS Servers' });
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    expect(toggle).toHaveAttribute('aria-disabled', 'true');
    expect(toggle).toHaveAccessibleDescription('Custom DNS is not available on your plan right now.');
    expect(screen.queryByRole('textbox', { name: 'Primary DNS' })).not.toBeInTheDocument();
    await userEvent.click(toggle);
    expect(saves()).toHaveLength(0);
    // Not an upsell: nothing offers a plan for it.
    expect(document.body.textContent).not.toMatch(/upgrade|view plans/i);
  });

  it('true, or a false for another plan, leaves it as it is', () => {
    useAppStore.setState({
      settings: { ...defaultSettings, customDnsEnabled: true, customDns: ['9.9.9.9'] },
      customDnsByPlan: { OPERATIVE: true, SOVEREIGN: false },
    });
    render(<Settings />);
    const toggle = screen.getByRole('switch', { name: 'Custom DNS Servers' });
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(toggle).not.toHaveAttribute('aria-disabled', 'true');
    expect(screen.getByRole('textbox', { name: 'Primary DNS' })).toBeInTheDocument();
  });
});

/**
 * MR-1517: Stealth Mode follows the server's plan-gating table. On main the
 * row was hard-coded to Operative and up.
 */
describe("Stealth Mode follows the server's plan-gating table", () => {
  it('the built-in table without one: open to an Operative user', () => {
    render(<VpnSettings />);
    expect(screen.getByRole('switch', { name: /Stealth Mode/ })).toBeEnabled();
  });

  it('a server that keeps it for Sovereign locks it for an Operative user, naming Sovereign', async () => {
    useAppStore.setState({
      planGates: { OPERATIVE: { stealthMode: false }, SOVEREIGN: { stealthMode: true } },
    });
    render(<VpnSettings />);
    // Locked while it is off. One that is on: StealthNotInPlan.test.tsx.
    expect(screen.queryByRole('switch', { name: /Stealth Mode/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Stealth Mode\s*Requires Sovereign$/ }));
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
  });
});

/**
 * MR-1517: Port Forwarding follows the server's plan-gating table too. On
 * main the row showed no plan at all, and a Free or Operative user's first
 * add met the backend's refusal as a generic error. A locked row still opens
 * the screen (the upgrade replaces its add form there, see Screens.test.tsx):
 * a user who made rules on a higher plan must still see and delete them after
 * a downgrade (birdo-web MR-1706 keeps them listed, detached).
 */
describe("Port Forwarding follows the server's plan-gating table", () => {
  const setPlan = (plan: string | null) =>
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan } });

  it('the built-in table without one: locked for an Operative user, naming Sovereign, and it still opens the screen', async () => {
    render(<Settings />);
    // The lock is decorative, so the name says what it means.
    await userEvent.click(screen.getByRole('button', { name: /^Port Forwarding\s*Requires Sovereign$/ }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('a server that opens it to Operative opens the screen for an Operative user, unlocked', async () => {
    useAppStore.setState({ planGates: { OPERATIVE: { portForwarding: true } } });
    render(<Settings />);
    await userEvent.click(screen.getByRole('button', { name: 'Port Forwarding' }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it("a server that closes it for Sovereign locks it for a Sovereign user (the server's table wins both ways)", async () => {
    setPlan('SOVEREIGN');
    useAppStore.setState({ planGates: { SOVEREIGN: { portForwarding: false } } });
    render(<Settings />);
    expect(screen.queryByRole('button', { name: 'Port Forwarding' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Port Forwarding\s*Requires / }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
  });

  it("names the lowest plan the server's table gives it", async () => {
    setPlan('RECON');
    useAppStore.setState({ planGates: { OPERATIVE: { portForwarding: true } } });
    render(<Settings />);
    await userEvent.click(screen.getByRole('button', { name: /^Port Forwarding\s*Requires Operative$/ }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
  });

  it('a plan that is not known yet: no lock and no upsell (W2-011)', async () => {
    setPlan(null);
    render(<Settings />);
    await userEvent.click(screen.getByRole('button', { name: 'Port Forwarding' }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
  });

  it('a Sovereign user opens the screen', async () => {
    setPlan('SOVEREIGN');
    render(<Settings />);
    await userEvent.click(screen.getByRole('button', { name: 'Port Forwarding' }));
    expect(useAppStore.getState().navStack).toEqual(['portForward']);
  });
});

describe('a settings file that cannot be verified (review of #222)', () => {
  const unverified = {
    code: 'settings_unverified',
    message: 'the settings file could not be verified, so it was left as it is',
    retryable: true,
    retry_after_secs: null,
  };

  it('says so instead of "please try again", and offers the reset', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'save_settings') throw unverified;
      return undefined;
    });
    expect(await persistSettings({ autoConnect: true })).toBe(false);
    const notice = useAppStore.getState().notice;
    expect(notice?.text).toBe(SETTINGS_UNVERIFIED_COPY);
    expect(notice?.actionLabel).toBe('Reset settings');
    expect(useAppStore.getState().settings.autoConnect).toBe(defaultSettings.autoConnect);

    // The notice only ASKS (round 3 of the review): nothing is reset until
    // the user confirms, and then the screen shows what is saved.
    render(<ResetSettingsDialog />);
    act(() => notice?.onAction?.());
    expect(await screen.findByText(RESET_SETTINGS_BODY)).toBeInTheDocument();
    expect(mockedInvoke.mock.calls.some(([c]) => c === 'reset_settings')).toBe(false);
    mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'reset_settings' ? true : undefined));
    await userEvent.click(screen.getByRole('button', { name: 'Reset settings' }));
    await waitFor(() => {
      const order = mockedInvoke.mock.calls.map(([c]) => c);
      expect(order.indexOf('reset_settings')).toBeGreaterThan(-1);
      expect(order.lastIndexOf('get_settings')).toBeGreaterThan(order.indexOf('reset_settings'));
    });
    expect(useAppStore.getState().notice?.text).toBe('Your settings were reset to their defaults.');
  });

  it('the first save that lands after an unverifiable start-up marks the settings as loaded (round 6, P3-4)', async () => {
    useAppStore.setState({ settingsHydrated: false });
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'save_settings') throw unverified;
      return undefined;
    });
    await persistSettings({ autoConnect: true }, { quiet: true });
    expect(useAppStore.getState().settingsHydrated).toBe(false);
    // The file can be verified again: this save lands, and the store is
    // what the file holds.
    mockedInvoke.mockImplementation(async () => undefined);
    expect(await persistSettings({ autoConnect: true })).toBe(true);
    expect(useAppStore.getState().settingsHydrated).toBe(true);
  });

  it('the reset is not run when the confirmation is cancelled', async () => {
    render(<ResetSettingsDialog />);
    act(() => askToResetSettings());
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
    expect(mockedInvoke.mock.calls.some(([c]) => c === 'reset_settings')).toBe(false);
    expect(useResetPrompt.getState().open).toBe(false);
  });

  it('a file that verifies again is not reset, and the user is told', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'reset_settings' ? false : undefined));
    await resetSettings();
    expect(useAppStore.getState().notice?.text).toBe(
      'Your saved settings can be read again, so nothing was reset.',
    );
  });

  it('any other failed save keeps the plain message, with no reset', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'save_settings') throw { ...unverified, code: 'unknown' };
      return undefined;
    });
    await persistSettings({ autoConnect: true });
    const notice = useAppStore.getState().notice;
    expect(notice?.text).toMatch(/Couldn't save that setting/);
    expect(notice?.actionLabel).toBeUndefined();
  });
});

describe('a kill switch OFF whose save is refused (round 4 of the review of #222, P3-1)', () => {
  // The next dial ends "this connection" (round 5: through the watcher).
  let stopWatching: () => void = () => {};
  beforeEach(() => {
    stopWatching = watchKillSwitchAcrossDials();
  });
  afterEach(() => stopWatching());

  it('the toggle shows what is live, OFF for this connection, and what is saved again at the next dial', async () => {
    useAppStore.setState({
      connectionState: 'reconnecting',
      settings: { ...defaultSettings, killSwitchEnabled: true },
    });
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'save_settings') {
        throw {
          code: 'settings_unverified',
          message: 'the settings file could not be verified, so it was left as it is',
          retryable: true,
          retry_after_secs: null,
        };
      }
      if (cmd === 'get_settings') return settingsToRust({ ...defaultSettings, killSwitchEnabled: true });
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    render(<Settings />);
    const killSwitch = () => screen.getByRole('switch', { name: /kill switch/i });
    await userEvent.click(killSwitch());
    await userEvent.click(await screen.findByRole('button', { name: /turn off anyway/i }));
    await waitFor(() => {
      expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_OFF_THIS_CONNECTION_COPY);
    });
    expect(useAppStore.getState().notice?.actionLabel).toBe('Reset settings');
    expect(mockedInvoke).toHaveBeenCalledWith('set_killswitch_live', { enabled: false });
    // It used to go back to ON here, over a kill switch that was off.
    expect(killSwitch()).toHaveAttribute('aria-checked', 'false');

    // The next dial arms from the file, which still says ON; so does the toggle.
    act(() => useAppStore.setState({ connectionState: 'connecting' }));
    await waitFor(() => expect(killSwitch()).toHaveAttribute('aria-checked', 'true'));
  });
});

describe('the kill switch across dials (round 5 of the review of #222)', () => {
  const UNVERIFIED = {
    code: 'settings_unverified',
    message: 'the settings file could not be verified, so it was left as it is',
    retryable: true,
    retry_after_secs: null,
  };
  /** Rust's intent, as `set_killswitch_live` and the dial's own arm leave it. */
  let intent = false;
  /** The intent's sequence: every live push moves it. */
  let seq = 0;
  let saveRefused = false;
  let stopWatching: () => void = () => {};
  beforeEach(() => {
    intent = false;
    seq = 0;
    saveRefused = false;
    stopWatching = watchKillSwitchAcrossDials();
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings' && saveRefused) throw UNVERIFIED;
      if (cmd === 'set_killswitch_live') {
        intent = (args as { enabled: boolean }).enabled;
        seq += 1;
        return true;
      }
      if (cmd === 'get_killswitch_status') return { enabled: intent, active: false, blocking_connections: 0 };
      if (cmd === 'reset_settings') return true;
      // What get_settings served for an unverifiable file before this round:
      // the stand-in defaults.
      if (cmd === 'get_settings') return settingsToRust(defaultSettings);
      return undefined;
    });
  });
  afterEach(() => stopWatching());
  const statusChecks = () => mockedInvoke.mock.calls.filter(([c]) => c === 'get_killswitch_status');

  it('a refused OFF that lands during a dial still holds once that dial has armed ON (N1)', async () => {
    useAppStore.setState({ connectionState: 'connecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    expect(intent).toBe(false);
    expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_OFF_THIS_CONNECTION_COPY);
    // The dial ends: its own arm read the file (or the defaults standing in
    // for it) and armed ON.
    intent = true;
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(intent).toBe(false));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
  });

  // Round 6 (P3-1): Rust publishes Connected BEFORE the dial's arm, so the
  // check above usually runs first and finds the OFF in force. The dial's arm
  // then takes the sequence read when the dial began and stands aside, since
  // the OFF moved it (killswitch `an_off_during_the_dial_makes_its_arm_stand_aside`,
  // session `the_dials_arm_takes_the_intent_sequence_from_the_dials_start`).
  it('a refused OFF during a dial holds when the dial\'s arm lands after `connected` (round 6, P3-1)', async () => {
    useAppStore.setState({ connectionState: 'connecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const dialBegan = seq; // Rust: connect_session_for reads intent_seq()
    saveRefused = true;
    await setKillSwitch(false);
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(statusChecks()).toHaveLength(1));
    // The dial's arm lands now: arm_since(dialBegan) stores ON only if
    // nothing wrote the intent since the dial began.
    if (seq === dialBegan) intent = true;
    await new Promise((r) => setTimeout(r, 0));
    expect(intent).toBe(false);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
  });

  // Round 7 (N2): a dial that Rust starts itself (the tray's Quick Connect)
  // can take an older OFF from the UI before the UI has seen it begin. The
  // dial's arm stands aside for it, then the UI ends "this connection" and
  // shows ON again: the end of that dial must put the intent back.
  it('a stale OFF that lands inside a dial Rust started is undone when that dial ends (round 7, N2)', async () => {
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const dialBegan = seq; // the tray's dial begins in Rust; the UI has not seen it yet
    saveRefused = true;
    await setKillSwitch(false); // its push lands inside that dial
    expect(intent).toBe(false);
    act(() => useAppStore.setState({ connectionState: 'switching' }));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    if (seq === dialBegan) intent = true; // the dial's arm: it stands aside
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(intent).toBe(true));
  });

  it('an ON the dial-end check could not push says so (round 7, N2)', async () => {
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'set_killswitch_live' && (args as { enabled: boolean }).enabled) throw 'arm failed';
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connecting', settings: { ...defaultSettings, killSwitchEnabled: false } });
    await setKillSwitch(true);
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_ON_FAILED_COPY));
    expect(intent).toBe(false);
  });

  it('an ON saved during connecting is pushed once the dial is up without it, and never on a failed dial', async () => {
    useAppStore.setState({ connectionState: 'connecting', settings: { ...defaultSettings, killSwitchEnabled: false } });
    await setKillSwitch(true);
    // Not pushed while connecting; the dial read the file before the save.
    expect(mockedInvoke.mock.calls.some(([c]) => c === 'set_killswitch_live')).toBe(false);
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(intent).toBe(true));

    // A dial that fails gets no ON of its own.
    intent = false;
    act(() => useAppStore.setState({ connectionState: 'switching' }));
    act(() => useAppStore.setState({ connectionState: 'error' }));
    await waitFor(() => expect(statusChecks()).toHaveLength(2));
    await new Promise((r) => setTimeout(r, 0));
    expect(intent).toBe(false);
  });

  // Round 6 (P2-2) kept the toggle OFF when a later save had written the OFF
  // to the file. Round 7 (N4): no unrelated save writes it any more — the
  // notice promised the saved ON back at the next connection — so the file
  // keeps ON, the toggle shows the live OFF, and the next dial brings ON back.
  it('a refused OFF is not written to the file by a later save of another setting (round 7, N4)', async () => {
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    // The file can be verified again; another setting's save lands.
    saveRefused = false;
    expect(await persistSettings({ autoConnect: true })).toBe(true);
    expect(saves()[saves().length - 1]?.killswitch_enabled).toBe(true);
    expect(saves()[saves().length - 1]?.auto_connect).toBe(true);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    // The next dial arms from that file, ON, and the toggle says so.
    act(() => useAppStore.setState({ connectionState: 'connecting' }));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
  });

  it('a reset drops the standing choice, so the next dial is not pushed back to it (round 6, P3-2)', async () => {
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: true } });
    await setKillSwitch(false);
    expect(intent).toBe(false);
    await resetSettings();
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    // The session is rebuilt on the defaults, and that dial arms ON.
    act(() => useAppStore.setState({ connectionState: 'switching' }));
    intent = true;
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await new Promise((r) => setTimeout(r, 0));
    expect(intent).toBe(true);
  });

  // Round 8 (E2): the reapply after a reset runs only while connected, and
  // the auto-reconnect never arms, so a reset while reconnecting or in error
  // left a this-connection OFF in force under a toggle reading ON.
  it('a reset while reconnecting gives the session the defaults\' kill switch at once (round 8, E2)', async () => {
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    expect(intent).toBe(false);
    await resetSettings();
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(intent).toBe(true);
  });

  it('a reset whose kill switch cannot be pushed says so (round 8, E2)', async () => {
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'set_killswitch_live' && (args as { enabled: boolean }).enabled) throw 'arm failed';
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'error', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    await resetSettings();
    expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_ON_FAILED_COPY);
    expect(intent).toBe(false);
  });

  // Round 8 (E1), reproduced: OFF for this connection (the file could not
  // be verified), the key comes back, Reset finds nothing to reset and the
  // screen re-reads the file. The toggle read ON while the intent was OFF.
  it('a re-read over a this-connection OFF keeps it on screen: Reset that finds nothing to reset (round 8, E1)', async () => {
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    expect(intent).toBe(false);
    // The key is back: nothing to reset, and the file (ON) is re-read.
    saveRefused = false;
    mockedInvoke.mockImplementation(
      ((base) => async (cmd: string, args?: unknown) =>
        cmd === 'reset_settings' ? false : base(cmd, args as never))(mockedInvoke.getMockImplementation()!),
    );
    await resetSettings();
    expect(useAppStore.getState().notice?.text).toBe(
      'Your saved settings can be read again, so nothing was reset.',
    );
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(intent).toBe(false);
    // The file's ON is what comes back at the next dial, and what a save of
    // anything else writes meanwhile.
    expect(await persistSettings({ autoConnect: true })).toBe(true);
    expect(saves()[saves().length - 1]?.killswitch_enabled).toBe(true);
    act(() => useAppStore.setState({ connectionState: 'switching' }));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
  });

  it('every re-read keeps a this-connection OFF on screen, and only the file\'s value changes (round 8, E1)', async () => {
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    saveRefused = true;
    await setKillSwitch(false);
    saveRefused = false;
    // The file now says OFF (saved elsewhere); the re-read takes that as the
    // value to give way to, and the toggle still shows the live OFF.
    mockedInvoke.mockImplementation(
      ((base) => async (cmd: string, args?: unknown) =>
        cmd === 'get_settings'
          ? settingsToRust({ ...defaultSettings, killSwitchEnabled: false, autoConnect: true })
          : base(cmd, args as never))(mockedInvoke.getMockImplementation()!),
    );
    await reloadSettings();
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(useAppStore.getState().settings.autoConnect).toBe(true);
    act(() => useAppStore.setState({ connectionState: 'connecting' }));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);

    // And no path re-reads around it.
    const source = readFileSync(resolve(__dirname, '../session/settings-persist.ts'), 'utf8');
    expect(source.match(/(await|void) loadSettings\(/g)).toEqual(['await loadSettings(']);
    const controller = readFileSync(resolve(__dirname, '../session/controller.tsx'), 'utf8');
    expect(controller).not.toMatch(/(await|void) loadSettings\(/);
  });

  it('the next dial puts back the kill switch alone, never an unverifiable file\'s stand-in defaults (N2)', async () => {
    const real = { ...defaultSettings, killSwitchEnabled: true, autoConnect: true, localNetworkSharing: true };
    useAppStore.setState({ connectionState: 'reconnecting', settings: real });
    saveRefused = true;
    await setKillSwitch(false);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    act(() => useAppStore.setState({ connectionState: 'connecting' }));
    await waitFor(() => expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true));
    await new Promise((r) => setTimeout(r, 0));
    expect(useAppStore.getState().settings).toEqual(real);
  });

  // Round 6 (P3-3): round 5 copied Rust's intent into settings that had not
  // come from Rust. That read can precede the dial's arm, and a later save
  // then wrote it over the file. With no choice made, nothing is touched.
  it('with no choice made, the dial end leaves the settings alone, hydrated or not (round 6, P3-3)', async () => {
    for (const settingsHydrated of [false, true]) {
      useAppStore.setState({
        connectionState: 'connecting',
        settingsHydrated,
        settings: { ...defaultSettings, killSwitchEnabled: false },
      });
      intent = true;
      act(() => useAppStore.setState({ connectionState: 'connected' }));
      await new Promise((r) => setTimeout(r, 0));
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    }
    expect(statusChecks()).toHaveLength(0);
  });

  const pushesOn = () =>
    mockedInvoke.mock.calls.filter(
      ([c, a]) => c === 'set_killswitch_live' && (a as { enabled: boolean }).enabled,
    );

  // Follow-up 1 to the review of #222: the reset pushed ON whatever Rust's
  // intent was. The push re-arms, and while reconnecting in Windows lockdown
  // no tunnel LUID is published: activate_blocking refuses and arm falls
  // back to the reactive kill switch for the rest of the session
  // (killswitch.rs, arm_with_preference) — a kill switch that was already on
  // lost its lockdown.
  describe('a reset leaves a kill switch that is already on alone (follow-up 1)', () => {
    /** The session's lockdown: an ON pushed while reconnecting drops it. */
    let lockdown = true;
    beforeEach(() => {
      lockdown = true;
      const base = mockedInvoke.getMockImplementation()!;
      mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
        if (
          cmd === 'set_killswitch_live' &&
          (args as { enabled: boolean }).enabled &&
          useAppStore.getState().connectionState === 'reconnecting'
        ) {
          lockdown = false;
        }
        return base(cmd, args as never);
      });
    });

    it('reconnecting in lockdown with the kill switch on: nothing is pushed, and lockdown stays', async () => {
      intent = true; // the session's dial armed it
      useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
      await resetSettings();
      expect(useAppStore.getState().notice?.text).toBe(RESET_WAITING_COPY);
      expect(pushesOn()).toHaveLength(0);
      expect(lockdown).toBe(true);
      expect(intent).toBe(true);
    });

    it('nor is an ON the user chose earlier pushed again', async () => {
      useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
      await setKillSwitch(true);
      expect(intent).toBe(true);
      act(() => useAppStore.setState({ connectionState: 'reconnecting' }));
      const before = pushesOn().length;
      await resetSettings();
      expect(pushesOn()).toHaveLength(before);
      expect(lockdown).toBe(true);
    });

    it('an intent that cannot be read is pushed, as before: OFF under a toggle reading ON is worse', async () => {
      const base = mockedInvoke.getMockImplementation()!;
      mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
        if (cmd === 'get_killswitch_status') throw 'status unavailable';
        return base(cmd, args as never);
      });
      useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
      saveRefused = true;
      await setKillSwitch(false);
      expect(intent).toBe(false);
      await resetSettings();
      expect(intent).toBe(true);
    });
  });

  // Follow-up 2: an OFF clicked while reset_settings is in flight. Its save
  // was refused (the file could not be verified yet) and the refusal
  // answered after the reset: the reset forgot the OFF and pushed ON, and
  // the OFF then put the toggle back to OFF — the toggle OFF, the intent ON.
  it('an OFF made while reset_settings runs keeps the kill switch: not forgotten, no ON pushed over it (follow-up 2)', async () => {
    let answerReset: (reset: boolean) => void = () => {};
    let refuseSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'reset_settings') return new Promise((r) => (answerReset = r));
      if (cmd === 'save_settings') return new Promise((_, reject) => (refuseSave = () => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    intent = true;
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const reset = resetSettings();
    const off = setKillSwitch(false);
    await waitFor(() => expect(intent).toBe(false)); // an OFF goes out before its save
    answerReset(true);
    await reset;
    refuseSave();
    await off;
    expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_OFF_THIS_CONNECTION_COPY);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(intent).toBe(false);
    expect(pushesOn()).toHaveLength(0);
    // It holds for this connection only: the next dial brings back the file's ON.
    act(() => useAppStore.setState({ connectionState: 'connecting' }));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
  });

  it('an OFF made while reset_settings runs, whose save lands after the re-read, stays on the toggle (follow-up 2)', async () => {
    let answerReset: (reset: boolean) => void = () => {};
    let landSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'reset_settings') return new Promise((r) => (answerReset = r));
      if (cmd === 'save_settings') return new Promise<void>((r) => (landSave = r));
      return base(cmd, args as never);
    });
    intent = true;
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const reset = resetSettings();
    const off = setKillSwitch(false);
    await waitFor(() => expect(intent).toBe(false));
    answerReset(true);
    await reset;
    landSave();
    await off;
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(intent).toBe(false);
  });

  // Review of #255, L1: the reset left the kill switch to an ON still being
  // made, whose save was then refused. The toggle went back to OFF and the
  // intent stayed OFF while the file held the defaults' ON: honest on screen,
  // but the reset's kill switch was lost. It now finishes once the ON ends.
  it('a reset left to an ON that is then refused finishes: the defaults\' kill switch, on screen and live (L1)', async () => {
    let refuseSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise((_, reject) => (refuseSave = () => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
    const on = setKillSwitch(true);
    await resetSettings(); // the defaults are saved; the toggle is left to the ON
    expect(intent).toBe(false);
    refuseSave();
    await on;
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(intent).toBe(true);
    expect(pushesOn()).toHaveLength(1);
  });

  it('a reset left to a choice that takes stays left to it: nothing re-read, no ON pushed (L1)', async () => {
    let landSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise<void>((r) => (landSave = r));
      return base(cmd, args as never);
    });
    intent = true;
    useAppStore.setState({ connectionState: 'reconnecting', settings: { ...defaultSettings, killSwitchEnabled: true } });
    // Made before the reset, saved after it.
    const off = setKillSwitch(false);
    await waitFor(() => expect(intent).toBe(false));
    await resetSettings();
    landSave();
    await off;
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(intent).toBe(false);
    expect(pushesOn()).toHaveLength(0);
    expect(mockedInvoke.mock.calls.filter(([c]) => c === 'get_settings')).toHaveLength(1);
  });

  // Review of #261.
  it('two choices in flight at the reset, both refused: it finishes once, after the last (REVIEW-E)', async () => {
    const refusals: Array<() => void> = [];
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise((_, reject) => refusals.push(() => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
    const a = setKillSwitch(true);
    const b = setKillSwitch(true);
    await waitFor(() => expect(refusals).toHaveLength(2));
    await resetSettings();
    refusals[0]();
    await a;
    expect(pushesOn()).toHaveLength(0);
    refusals[1]();
    await b;
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(intent).toBe(true);
    expect(pushesOn()).toHaveLength(1);
  });

  it('a this-connection OFF made during the reset stands when an older ON in flight is refused (REVIEW-F)', async () => {
    let answerReset: (r: boolean) => void = () => {};
    const refusals: Array<() => void> = [];
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'reset_settings') return new Promise((r) => (answerReset = r));
      if (cmd === 'save_settings') return new Promise((_, reject) => refusals.push(() => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
    const on = setKillSwitch(true);
    await waitFor(() => expect(refusals).toHaveLength(1));
    const reset = resetSettings();
    const off = setKillSwitch(false);
    await waitFor(() => expect(refusals).toHaveLength(2));
    refusals[1]();
    await off;
    answerReset(true);
    await reset;
    refusals[0]();
    await on;
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(intent).toBe(false);
    expect(pushesOn()).toHaveLength(0);
  });

  it('a reset that finishes for a refused ON says so last, over the refusal (REVIEW-N)', async () => {
    let refuseSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise((_, reject) => (refuseSave = () => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
    const on = setKillSwitch(true);
    await resetSettings();
    refuseSave();
    await on;
    // Not the refusal's "could not be verified ... Reset settings".
    expect(useAppStore.getState().notice?.text).toBe('Your settings were reset to their defaults.');
    expect(useAppStore.getState().notice?.actionLabel).toBeUndefined();
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(intent).toBe(true);
  });

  // REVIEW-P/Q: ON is not pushed during a dial; the dial's own arm brings it.
  // But that arm stands aside when the intent moved after the dial began (an
  // OFF pushed during it: arm_since), and the reset has just forgotten the
  // choice the dial-end check would compare, so the dial came up OFF under a
  // toggle reading ON.
  it('a reset during a switch that an OFF already moved: the dial comes up ON (REVIEW-P)', async () => {
    useAppStore.setState({ connectionState: 'switching', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const dialBegan = seq;
    saveRefused = true;
    await setKillSwitch(false); // pushed: the dial's arm will stand aside
    expect(intent).toBe(false);
    saveRefused = false;
    await resetSettings();
    expect(pushesOn()).toHaveLength(0); // not during the dial
    if (seq === dialBegan) intent = true; // the dial's arm_since
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(intent).toBe(true));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(pushesOn()).toHaveLength(1);
  });

  it('a waiting reset finished during a switch that an OFF already moved: the dial comes up ON (REVIEW-Q)', async () => {
    useAppStore.setState({ connectionState: 'switching', settings: { ...defaultSettings, killSwitchEnabled: true } });
    const dialBegan = seq;
    saveRefused = true;
    await setKillSwitch(false); // this-connection OFF, pushed: the dial's arm will stand aside
    expect(intent).toBe(false);
    saveRefused = false;
    let refuseSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise((_, reject) => (refuseSave = () => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    const on = setKillSwitch(true); // persisted-only while switching; its save is refused
    await resetSettings();
    refuseSave();
    await on;
    expect(pushesOn()).toHaveLength(0); // not during the dial
    if (seq === dialBegan) intent = true; // the dial's arm_since
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await waitFor(() => expect(intent).toBe(true));
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    expect(pushesOn()).toHaveLength(1);
  });

  it('a sign-out while a reset waits ends it: a refused choice in the next session re-runs nothing', async () => {
    const refusals: Array<() => void> = [];
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === 'save_settings') return new Promise((_, reject) => refusals.push(() => reject(UNVERIFIED)));
      return base(cmd, args as never);
    });
    useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
    const old = setKillSwitch(true);
    await resetSettings(); // left to the ON
    // Sign-out (the session controller's teardown), then the next session.
    forgetKillSwitchChoices();
    useAppStore.getState().logout();
    useAppStore.setState({
      isAuthenticated: true,
      connectionState: 'connected',
      settings: { ...defaultSettings, killSwitchEnabled: false },
    });
    const reads = mockedInvoke.mock.calls.filter(([c]) => c === 'get_settings').length;
    const next = setKillSwitch(true);
    await waitFor(() => expect(refusals).toHaveLength(2));
    refusals[0]();
    await old;
    refusals[1]();
    await next;
    expect(mockedInvoke.mock.calls.filter(([c]) => c === 'get_settings')).toHaveLength(reads);
    expect(pushesOn()).toHaveLength(0);
    expect(intent).toBe(false);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
  });

  // Follow-up 4: a re-read in flight while the toggle moved hydrated the file
  // as it was before the save, so the toggle read ON beside an OFF that had
  // been pushed and saved — and the next save of anything wrote that ON.
  describe('a re-read keeps a kill switch toggle that moved under it (follow-up 4)', () => {
    let answerRead: (rs: unknown) => void = () => {};
    beforeEach(() => {
      const base = mockedInvoke.getMockImplementation()!;
      mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
        if (cmd === 'get_settings') return new Promise((r) => (answerRead = r));
        return base(cmd, args as never);
      });
    });

    it('a choice made while get_settings is in flight; every other field is hydrated', async () => {
      useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: true } });
      const read = reloadSettings();
      await setKillSwitch(false);
      expect(intent).toBe(false);
      expect(saves()[saves().length - 1]?.killswitch_enabled).toBe(false);
      // The read answers with the file as it was before that save.
      answerRead(settingsToRust({ ...defaultSettings, killSwitchEnabled: true, autoConnect: true }));
      await read;
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
      expect(useAppStore.getState().settings.autoConnect).toBe(true);
      expect(await persistSettings({ autoConnect: false })).toBe(true);
      expect(saves()[saves().length - 1]?.killswitch_enabled).toBe(false);
    });

    it('a choice still being made when the read lands', async () => {
      let landSave: () => void = () => {};
      const base = mockedInvoke.getMockImplementation()!;
      mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
        if (cmd === 'save_settings') return new Promise<void>((r) => (landSave = r));
        return base(cmd, args as never);
      });
      useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: true } });
      const off = setKillSwitch(false);
      await waitFor(() => expect(intent).toBe(false));
      const read = reloadSettings();
      answerRead(settingsToRust({ ...defaultSettings, killSwitchEnabled: true }));
      await read;
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
      landSave();
      await off;
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
      expect(intent).toBe(false);
    });

    it('a choice that did not take leaves the toggle to what is read', async () => {
      useAppStore.setState({ connectionState: 'connected', settings: { ...defaultSettings, killSwitchEnabled: false } });
      const read = reloadSettings();
      saveRefused = true;
      await setKillSwitch(true); // refused: the toggle goes back to OFF
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
      // The file says ON: a stale OFF kept here would be written over it.
      answerRead(settingsToRust({ ...defaultSettings, killSwitchEnabled: true }));
      await read;
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    });
  });
});

describe('a failed save is rolled back and reported (W2-013)', () => {
  it('the toggle goes back and the user is told', async () => {
    saveFails = true;
    render(<Settings />);
    const row = screen.getByRole('switch', { name: 'Auto-Connect' });
    expect(row).toHaveAttribute('aria-checked', 'false');
    await userEvent.click(row);
    await waitFor(() => expect(useAppStore.getState().settings.autoConnect).toBe(false));
    expect(screen.getByRole('switch', { name: 'Auto-Connect' })).toHaveAttribute('aria-checked', 'false');
    expect(useAppStore.getState().notice?.text).toMatch(/Couldn't save that setting/);
  });

  it('a successful save keeps the new value and says nothing', async () => {
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Auto-Connect' }));
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(useAppStore.getState().settings.autoConnect).toBe(true);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('a failed live reapply is reported with a Retry', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') throw 'tunnel rebuild failed';
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Quantum Protection' }));
    await waitFor(() => expect(useAppStore.getState().notice?.actionLabel).toBe('Retry'), { timeout: 3000 });
    expect(useAppStore.getState().notice?.text).toBe("Couldn't apply that change to your live connection.");
  });

  // WIN-FIX-3: Rust could not apply the change, saved the previous settings
  // back and reconnected on them. The screen shows what is really in force
  // and says what happened — not a stranded error.
  it('a change the live connection could not take is put back, and the user is told', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') return 'reverted';
      if (cmd === 'get_settings') return settingsToRust(defaultSettings);
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    const pq = screen.getByRole('switch', { name: 'Quantum Protection' });
    expect(pq).toHaveAttribute('aria-checked', 'true');
    await userEvent.click(pq);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(REAPPLY_REVERTED_COPY), {
      timeout: 3000,
    });
    expect(REAPPLY_REVERTED_COPY).toBe("Couldn't apply that change — your previous setting was restored.");
    expect(useAppStore.getState().notice?.actionLabel).toBeUndefined();
    expect(useAppStore.getState().settings.quantumProtection).toBe(true);
    expect(screen.getByRole('switch', { name: 'Quantum Protection' })).toHaveAttribute('aria-checked', 'true');
  });

  // WIN3-002: the user pressed Disconnect while the change was being put
  // back. Rust saved the previous settings and did not reconnect; the screen
  // shows what is saved, and the Disconnect the user asked for is not
  // reported as a failure.
  it('a revert the user disconnected under says nothing and shows the saved settings', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      // Rust had saved the previous settings back before the Disconnect.
      if (cmd === 'reapply_vpn_settings') throw { code: 'cancelled', message: 'Cancelled.', settings_restored: true };
      if (cmd === 'get_settings') return settingsToRust(defaultSettings);
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Quantum Protection' }));
    await waitFor(() => expect(reapplies()).toHaveLength(1), { timeout: 3000 });
    await waitFor(() => expect(useAppStore.getState().reapplying).toBe(false));
    expect(useAppStore.getState().notice).toBeNull();
    expect(useAppStore.getState().settings.quantumProtection).toBe(true);
  });

  // WIN3-009: Rust is putting Quantum Protection back (the change failed) when
  // the user flips Auto-Connect. That full-object save must not write the
  // failed Quantum value back over the restored one: it waits for the
  // reapply and goes on top of what was saved.
  it('a save during a reapply that reverts goes on top of the restored settings', async () => {
    let finishReapply: (outcome: string) => void = () => {};
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') return new Promise((resolve) => (finishReapply = resolve));
      if (cmd === 'get_settings') return settingsToRust(defaultSettings);
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Quantum Protection' }));
    await waitFor(() => expect(reapplies()).toHaveLength(1), { timeout: 3000 });
    expect(saves()).toHaveLength(1);
    expect(saves()[0].quantum_protection).toBe(false);

    await userEvent.click(screen.getByRole('switch', { name: 'Auto-Connect' }));
    expect(saves()).toHaveLength(1);
    expect(useAppStore.getState().settings.autoConnect).toBe(true);

    await act(async () => finishReapply('reverted'));
    await waitFor(() => expect(saves()).toHaveLength(2));
    expect(saves()[1].quantum_protection).toBe(true);
    expect(saves()[1].auto_connect).toBe(true);
    expect(useAppStore.getState().settings.quantumProtection).toBe(true);
    expect(useAppStore.getState().settings.autoConnect).toBe(true);
  });

  // REVIEW-WIN4-004: a failure with nothing saved back (a refused restore: the
  // settings file could not be verified) leaves the screen as it is. Re-reading
  // would hydrate the defaults Rust refused to save, and the next save would
  // write them over the user's file.
  it('a failed reapply that restored nothing does not re-read the settings', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') throw { code: 'server_unreachable', message: 'Unreachable.' };
      if (cmd === 'get_settings') return settingsToRust(defaultSettings);
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    const reads = () => mockedInvoke.mock.calls.filter(([c]) => c === 'get_settings').length;
    const readsBefore = reads();
    await userEvent.click(screen.getByRole('switch', { name: 'Quantum Protection' }));
    await waitFor(() => expect(reapplies()).toHaveLength(1), { timeout: 3000 });
    await waitFor(() => expect(useAppStore.getState().reapplying).toBe(false));
    expect(reads()).toBe(readsBefore);
    expect(useAppStore.getState().settings.quantumProtection).toBe(false);
    expect(useAppStore.getState().notice?.text).toBe("Couldn't apply that change to your live connection.");
  });

  // REVIEW-WIN4-003: a reapply that never answers holds a save only so long;
  // then the save re-reads the file and goes on top of it.
  it('a save waits for a wedged reapply only so long', async () => {
    vi.useFakeTimers();
    try {
      mockedInvoke.mockImplementation(async (cmd: string) => {
        if (cmd === 'reapply_vpn_settings') return new Promise(() => {});
        if (cmd === 'get_settings') return settingsToRust(defaultSettings);
        return undefined;
      });
      useAppStore.setState({ connectionState: 'connected' });
      scheduleReapply();
      await vi.advanceTimersByTimeAsync(1000);
      expect(reapplies()).toHaveLength(1);

      const saved = persistSettings({ killSwitchEnabled: false });
      await vi.advanceTimersByTimeAsync(REAPPLY_WAIT_MS - 1000);
      expect(saves()).toHaveLength(0);
      await vi.advanceTimersByTimeAsync(2000);
      await expect(saved).resolves.toBe(true);
      expect(saves()).toHaveLength(1);
      expect(saves()[0].killswitch_enabled).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('an applied change says nothing', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') return 'applied';
      if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
      return undefined;
    });
    useAppStore.setState({ connectionState: 'connected' });
    render(<Settings />);
    await userEvent.click(screen.getByRole('switch', { name: 'Quantum Protection' }));
    await waitFor(() => expect(reapplies()).toHaveLength(1), { timeout: 3000 });
    await waitFor(() => expect(useAppStore.getState().reapplying).toBe(false));
    expect(useAppStore.getState().notice).toBeNull();
    expect(useAppStore.getState().settings.quantumProtection).toBe(false);
  });
});

// The auto-reconnect re-dials on the session's own settings. A change
// saved meanwhile is applied once the tunnel is back and has settled.
describe('a change saved while reconnecting', () => {
  type State = ReturnType<typeof useAppStore.getState>['connectionState'];
  const to = (connectionState: State) => useAppStore.setState({ connectionState });
  let tunnels = 0;
  /** Rust brought up a new tunnel: `connected`, with its own `connectedAt`. */
  const newTunnel = () =>
    useAppStore.setState({ connectionState: 'connected', connectedAt: `2026-12-14T00:00:0${tunnels++ % 10}Z` });
  const after = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  /** `after`, with a screen on show. */
  const shownAfter = (ms: number) =>
    act(async () => {
      await after(ms);
    });
  const notice = () => useAppStore.getState().notice;
  const GAME = ['C:\\Games\\game.exe'];
  /** What Rust answers to each `reapply_vpn_settings`, in order; then `applied`. */
  const rustAnswers = (...answers: string[]) =>
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'reapply_vpn_settings' ? (answers.shift() ?? 'applied') : undefined,
    );
  let stopWatching = () => {};

  beforeEach(() => {
    vi.useFakeTimers();
    stopWatching = watchOwedReapply();
  });
  afterEach(() => {
    stopWatching();
    vi.useRealTimers();
  });

  it('is saved at once and applied when the tunnel has been up for 30 s: one rebuild for all of them', async () => {
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    await persistSettings({ splitTunnelApps: GAME }, { reapply: true });
    expect(saves()).toHaveLength(2);
    expect(saves()[1].split_tunnel_apps).toEqual(GAME);
    await after(60_000);
    expect(reapplies()).toHaveLength(0);

    to('connected');
    await after(SETTLE_MS - 1);
    expect(SETTLE_MS).toBe(30_000);
    expect(reapplies()).toHaveLength(0);
    await after(1);
    expect(reapplies()).toEqual([['reapply_vpn_settings', { owed: true }]]);

    // Paid: the next reconnect rebuilds nothing.
    to('reconnecting');
    to('connected');
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
  });

  it('a tunnel that drops again before it settled starts the wait again', async () => {
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('connected');
    await after(20_000);
    to('reconnecting');
    useAppStore.setState({ notice: null });
    await after(15_000);
    expect(notice()).toBeNull();
    to('connected');
    await after(SETTLE_MS - 1);
    expect(reapplies()).toHaveLength(0);
    await after(1);
    expect(reapplies()).toHaveLength(1);
  });

  // Not two reconnects, and not a switch that waits in silence.
  it('a change made while the tunnel settles joins that one rebuild, and the app says it waits', async () => {
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    expect(notice()?.text).toBe(REAPPLY_WAITING_COPY);
    to('connected');
    await after(20_000);
    useAppStore.setState({ notice: null });
    await persistSettings({ quantumProtection: false }, { reapply: true });
    expect(notice()?.text).toBe(REAPPLY_WAITING_COPY);
    await after(9_999);
    expect(reapplies()).toHaveLength(0);
    await after(1);
    expect(reapplies()).toHaveLength(1);
    await after(60_000);
    expect(reapplies()).toHaveLength(1);

    // Settled: applied at once again, as a change to a live connection is.
    useAppStore.setState({ notice: null });
    await persistSettings({ quantumProtection: true }, { reapply: true });
    expect(notice()).toBeNull();
    await after(1000);
    expect(reapplies()).toHaveLength(2);
    expect(reapplies()[1]).toEqual(['reapply_vpn_settings']);
  });

  it('a background save waits without a word', async () => {
    to('reconnecting');
    await persistSettings({ customDnsEnabled: false }, { reapply: true, quiet: true });
    expect(notice()).toBeNull();
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(1);
  });

  it.each([1000, 200])('covers a tunnel that drops inside the debounce, back after %i ms', async (gap) => {
    to('connected');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('reconnecting');
    await after(gap);
    to('connected');
    await after(SETTLE_MS - gap);
    expect(reapplies()).toHaveLength(0);
    await after(gap);
    expect(reapplies()).toHaveLength(1);
  });

  it('covers a tunnel Rust saw go down first, and asks again only once it is back', async () => {
    rustAnswers('not_connected');
    to('connected');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
    to('reconnecting');
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(2);
    to('reconnecting');
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(2);
  });

  // And it stays paid: the next drop of the new session rebuilds nothing.
  it.each<[string, State[]]>([
    ['a connect', ['connecting']],
    ['a server switch', ['switching']],
    ['Disconnect, then a connect', ['disconnecting', 'disconnected', 'connecting']],
    ['an error, then a connect', ['error', 'connecting']],
  ])('is paid by %s: a new tunnel was dialled from the file', async (_how, states) => {
    newTunnel();
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    newTunnel();
    await after(10_000);
    states.forEach(to);
    newTunnel();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
    to('reconnecting');
    newTunnel();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  // The dial that failed applied nothing, and the session runs on as it was.
  it.each<State>(['switching', 'connecting'])(
    'outlives a dial (%s) that failed and kept the old session: the wait starts again',
    async (state) => {
      to('reconnecting');
      await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
      newTunnel();
      await after(20_000);
      to(state);
      await after(15_000);
      to('connected'); // the same tunnel
      await after(SETTLE_MS - 1);
      expect(reapplies()).toHaveLength(0);
      await after(1);
      expect(reapplies()).toEqual([['reapply_vpn_settings', { owed: true }]]);
    },
  );

  it.each([
    ['failed: it is applied to the old session', false, 1],
    ['worked: the new one has it', true, 0],
  ])('covers a server switch right after the change that %s', async (_how, worked, rebuilds) => {
    newTunnel();
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('switching');
    await after(5_000);
    if (worked) newTunnel();
    else to('connected');
    await after(60_000);
    expect(reapplies()).toHaveLength(rebuilds);
  });

  it('a change whose session ends right after it is left to the next connect', async () => {
    newTunnel();
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('disconnected');
    await after(5_000);
    newTunnel(); // The store may not have seen `connecting`.
    to('reconnecting');
    newTunnel();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  // The change was made on a stable connection, so nothing was owed before.
  describe('a rebuild that a server switch overtakes', () => {
    /** Its rebuild runs, a switch starts, and `end` is how that comes out. */
    const overtaken = async (end: () => void, answerFirst: boolean, more: object = {}) => {
      let overtake = () => {};
      mockedInvoke.mockImplementation(async (cmd: string) => {
        if (cmd !== 'reapply_vpn_settings') return undefined;
        if (reapplies().length > 1) return 'applied';
        return new Promise((_, reject) => {
          overtake = () => reject({ code: 'cancelled', message: '', ...more });
        });
      });
      newTunnel();
      await persistSettings({ quantumProtection: false }, { reapply: true });
      await after(1000);
      expect(reapplies()).toEqual([['reapply_vpn_settings']]);
      to('switching');
      if (!answerFirst) end();
      overtake();
      await after(0);
      if (answerFirst) end();
    };

    it.each([
      ['the answer comes before that', true],
      ['the answer comes after that', false],
    ])('the switch fails: the change waits, and the old session gets it (%s)', async (_how, answerFirst) => {
      await overtaken(() => to('connected'), answerFirst);
      expect(useAppStore.getState().settings.quantumProtection).toBe(false);
      expect(notice()).toMatchObject({ text: REAPPLY_WAITING_COPY, tone: 'info' });
      await after(SETTLE_MS - 1);
      expect(reapplies()).toHaveLength(1);
      await after(1);
      expect(reapplies()).toHaveLength(2);
      expect(reapplies()[1]).toEqual(['reapply_vpn_settings', { owed: true }]);
      await after(60_000);
      expect(reapplies()).toHaveLength(2);
    });

    it.each<[string, () => void, boolean, object?]>([
      ['the switch works', () => newTunnel(), true],
      ['the switch works before the answer comes', () => newTunnel(), false],
      ['the user disconnects', () => ['disconnecting', 'disconnected'].forEach((s) => to(s as State)), true],
      ['Rust had put the previous settings back', () => to('connected'), true, { settings_restored: true }],
    ])('nothing is left to apply: %s', async (_how, end, answerFirst, more) => {
      await overtaken(end, answerFirst, more);
      await after(60_000);
      to('reconnecting');
      to('connected');
      await after(60_000);
      expect(reapplies()).toHaveLength(1);
    });
  });

  it('has its tries whole after an earlier change the app had given up on', async () => {
    rustAnswers('owed', 'owed', 'not_connected');
    const comesBack = async () => {
      to('reconnecting');
      to('connected');
      await after(SETTLE_MS);
    };
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    await comesBack();
    await comesBack();
    expect(notice()?.text).toBe(REAPPLY_GAVE_UP_COPY);
    to('switching');
    newTunnel(); // It has that change.
    await persistSettings({ quantumProtection: false }, { reapply: true });
    await after(1000);
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES + 1);
    await comesBack();
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES + 2);
  });

  it('outlives its own rebuild when a newer dial supersedes that, and that one fails', async () => {
    const answers = [
      () => {
        to('switching');
        throw { code: 'cancelled', message: '' };
      },
      () => 'applied',
    ];
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'reapply_vpn_settings' ? answers.shift()?.() : undefined,
    );
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    newTunnel();
    useAppStore.setState({ notice: null });
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(1);
    expect(notice()).toBeNull();
    to('connected'); // the newer dial failed too, and the old session stays
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(2);
  });

  it('is not asked for by a setting that does not shape the tunnel', async () => {
    to('reconnecting');
    await persistSettings({ autoConnect: true });
    expect(notice()).toBeNull();
    to('connected');
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  it('a save Rust refuses owes nothing: the setting goes back, and the notice is the refusal', async () => {
    to('reconnecting');
    saveFails = true;
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    expect(useAppStore.getState().settings.splitTunnelingEnabled).toBe(false);
    expect(notice()?.text).toMatch(/Couldn't save that setting/);
    to('connected');
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  it('a refused save does not cancel what an earlier one owes', async () => {
    to('reconnecting');
    await persistSettings({ splitTunnelApps: GAME }, { reapply: true });
    saveFails = true;
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(1);
    expect(useAppStore.getState().settings.splitTunnelApps).toEqual(GAME);
  });

  it('a settings reset is applied the same way, and says when', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'reset_settings' ? true : undefined));
    to('reconnecting');
    await resetSettings();
    expect(notice()?.text).toBe(RESET_WAITING_COPY);
    to('connected');
    await after(SETTLE_MS - 1);
    expect(reapplies()).toHaveLength(0);
    await after(1);
    expect(reapplies()).toHaveLength(1);
  });

  // Rust's `owed`: the rebuild failed. An app just taken off the exceptions
  // must not come back on to the list by itself.
  it('survives a rebuild that fails: nothing is put back, the app says so, and it is tried once more', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd !== 'reapply_vpn_settings') return undefined;
      // The old tunnel went with the rebuild: Rust reconnects the session.
      to('switching');
      to('reconnecting');
      return 'owed';
    });
    useAppStore.setState({ settings: { ...defaultSettings, splitTunnelingEnabled: true, splitTunnelApps: GAME } });
    to('reconnecting');
    await persistSettings({ splitTunnelApps: [] }, { reapply: true });
    const comesBack = async () => {
      to('reconnecting');
      to('connected');
      await after(SETTLE_MS);
    };
    await comesBack();
    expect(reapplies()).toHaveLength(1);
    expect(useAppStore.getState().settings.splitTunnelApps).toEqual([]);
    expect(saves()).toHaveLength(1);
    expect(mockedInvoke.mock.calls.some(([c]) => c === 'get_settings')).toBe(false);
    expect(notice()).toMatchObject({ text: REAPPLY_KEPT_COPY, tone: 'danger', actionLabel: 'Retry' });

    await comesBack();
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES);
    expect(notice()).toMatchObject({ text: REAPPLY_GAVE_UP_COPY, tone: 'danger', actionLabel: 'Retry' });
    // A setting that cannot work here must not cut the connection for ever.
    await comesBack();
    await comesBack();
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES);

    // The next change gets its own tries, and takes this one with it.
    to('reconnecting');
    await persistSettings({ quantumProtection: false }, { reapply: true });
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES + 1);
    expect(reapplies().slice(-1)[0]).toEqual(['reapply_vpn_settings', { owed: true }]);
  });

  it('survives a rebuild that failed and kept the old session, also when that status comes after the answer', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd !== 'reapply_vpn_settings') return undefined;
      to('switching');
      return 'owed';
    });
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('connected');
    await after(SETTLE_MS);
    expect(notice()?.text).toBe(REAPPLY_KEPT_COPY);
    to('connected');
    // Not by itself on this session: after the next reconnect.
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
    to('reconnecting');
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(2);
  });

  it('Retry applies it at once, and while reconnecting it waits again', async () => {
    rustAnswers('owed', 'owed');
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('connected');
    await after(SETTLE_MS);
    notice()?.onAction?.();
    await after(0);
    expect(reapplies()).toHaveLength(2);
    to('reconnecting');
    notice()?.onAction?.();
    await after(60_000);
    expect(reapplies()).toHaveLength(2);
    expect(notice()?.text).toBe(REAPPLY_WAITING_COPY);
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(3);
  });

  // The notice is gone after 8 seconds; the change may be owed for hours.
  it.each([
    ['Home', () => <HomeBanners onAction={() => {}} />],
    ['VPN Settings', () => <VpnSettings />],
  ])('%s shows it with Retry for as long as it is owed, and says when the app stops trying', async (_screen, ui) => {
    rustAnswers('owed', 'owed', 'owed');
    to('reconnecting');
    const { unmount } = render(ui());
    const retry = () => screen.queryByRole('button', { name: 'Retry' });
    const comesBack = async () => {
      act(() => to('reconnecting'));
      act(() => to('connected'));
      await shownAfter(SETTLE_MS);
    };
    await act(async () => {
      await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    });
    expect(retry()).toBeNull(); // It waits, and nothing has failed.

    await comesBack();
    expect(screen.getByText(REAPPLY_KEPT_COPY)).toBeInTheDocument();
    await comesBack();
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES);
    expect(screen.queryByText(REAPPLY_KEPT_COPY)).toBeNull();
    const line = screen.getByText(REAPPLY_GAVE_UP_COPY);
    // A screen reader hears the notice, once. The line itself is not read out
    // again each time a screen shows it.
    expect(line.closest('[aria-live], [role="status"], [role="alert"]')).toBeNull();
    useAppStore.setState({ notice: null });
    await shownAfter(60 * 60_000);
    act(() => to('reconnecting'));
    expect(retry()).not.toBeNull();
    expect(notice()).toBeNull();
    act(() => to('connected'));

    // Retry that fails too: still owed, still there. Retry that works: gone.
    fireEvent.click(retry()!);
    await shownAfter(0);
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES + 1);
    expect(retry()).not.toBeNull();
    fireEvent.click(retry()!);
    await shownAfter(0);
    expect(reapplies()).toHaveLength(MAX_OWED_TRIES + 2);
    expect(retry()).toBeNull();
    unmount();
  });

  it.each<State>(['disconnected', 'error'])('the line goes when the session ends (%s)', async (state) => {
    rustAnswers('owed');
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    newTunnel();
    await after(SETTLE_MS);
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(REAPPLY_KEPT_COPY)).toBeInTheDocument();
    act(() => to(state));
    act(() => newTunnel());
    expect(screen.queryByText(REAPPLY_KEPT_COPY)).toBeNull();
  });

  it('the line goes during a server switch, comes back with the old session, and goes with a new one', async () => {
    rustAnswers('owed');
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    newTunnel();
    await after(SETTLE_MS);
    render(<HomeBanners onAction={() => {}} />);
    const line = () => screen.queryByText(REAPPLY_KEPT_COPY);
    expect(line()).not.toBeNull();
    act(() => to('switching'));
    expect(line()).toBeNull();
    notice()?.onAction?.(); // Retry on the notice: the dial reads the file itself.
    act(() => to('connected'));
    expect(line()).not.toBeNull();
    act(() => to('switching'));
    act(() => newTunnel());
    expect(line()).toBeNull();
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
  });

  it('a session that ended with the rebuild owes nothing', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd !== 'reapply_vpn_settings') return undefined;
      to('switching');
      to('error');
      throw { code: 'server_error', message: 'x' };
    });
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    to('connected');
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(1);
    render(<HomeBanners onAction={() => {}} />);
    act(() => newTunnel());
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  });

  it('a drop right at the rebuild is not a try', async () => {
    rustAnswers('not_connected', 'owed', 'owed');
    const comesBack = async () => {
      to('reconnecting');
      to('connected');
      await after(SETTLE_MS);
    };
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    for (let i = 0; i < 4; i++) await comesBack();
    expect(reapplies()).toHaveLength(1 + MAX_OWED_TRIES);
    expect(notice()?.text).toBe(REAPPLY_GAVE_UP_COPY);
  });

  it('the next change on a settled connection takes what is owed along, with its tries whole', async () => {
    rustAnswers('owed', 'owed', 'owed');
    const comesBack = async () => {
      to('reconnecting');
      to('connected');
      await after(SETTLE_MS);
    };
    to('reconnecting');
    await persistSettings({ splitTunnelingEnabled: true }, { reapply: true });
    await comesBack();
    await comesBack();
    expect(notice()?.text).toBe(REAPPLY_GAVE_UP_COPY);
    await persistSettings({ quantumProtection: false }, { reapply: true });
    await after(1000);
    expect(reapplies()).toHaveLength(3);
    expect(reapplies()[2]).toEqual(['reapply_vpn_settings', { owed: true }]);
    expect(notice()?.text).toBe(REAPPLY_KEPT_COPY);
  });

  it('VPN Settings says when a change applies while reconnecting', () => {
    to('reconnecting');
    render(<VpnSettings />);
    expect(
      screen.getByText('Changes apply once you have been connected again for 30 seconds (brief reconnect).'),
    ).toBeInTheDocument();
  });

  it('is watched by the session controller', () => {
    const controller = readFileSync(resolve(__dirname, '../session/controller.tsx'), 'utf8');
    expect(controller).toContain('useEffect(() => watchOwedReapply(), []);');
    const mounted = controller.slice(controller.indexOf('export function VpnSessionController()'));
    expect(mounted).toContain('useOwedReapply();');
  });
});

// Windows: ON is applied to the session that runs, OFF at the next connection,
// and the row says which mode the session has while that is not the saved one.
describe('the always-on switch and the session that runs', () => {
  type State = ReturnType<typeof useAppStore.getState>['connectionState'];
  const SOON = 'Changes apply to your current connection automatically (brief reconnect).';
  const WAITS = 'Changes apply once you have been connected again for 30 seconds (brief reconnect).';
  const toggle = () => screen.getByRole('switch', { name: 'Always-on Kill Switch' });
  const called = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
  const notice = () => useAppStore.getState().notice;
  /** Time passes, with the screen on show. */
  const after = (ms: number) =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  let tunnels = 0;
  /** Rust's status: the state, and whether this session has the always-on mode. */
  const status = (connectionState: State, has: boolean) =>
    act(() => useAppStore.setState({ connectionState, killSwitchAlwaysOn: has }));
  const newTunnel = (has: boolean) => {
    act(() => useAppStore.setState({ connectedAt: `tunnel ${tunnels++}` }));
    status('connected', has);
  };
  /** The screen over a live session; saved and in force alike, as after a connect. */
  const show = (state: State, on: boolean) => {
    useAppStore.setState({ settings: { ...defaultSettings, killSwitchEnabled: true, lockdownMode: on } });
    newTunnel(on);
    if (state !== 'connected') status(state, on);
    render(<Settings />);
  };
  const click = async () => {
    fireEvent.click(toggle());
    await after(0);
  };
  const realUserAgent = window.navigator.userAgent;
  const setUserAgent = (value: string) =>
    Object.defineProperty(window.navigator, 'userAgent', { value, configurable: true });
  let stopWatching = () => {};

  beforeEach(() => {
    setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36');
    vi.useFakeTimers();
    stopWatching = watchOwedReapply();
  });
  afterEach(() => {
    stopWatching();
    vi.useRealTimers();
    setUserAgent(realUserAgent);
    // Never an edit of the block in place, and never a dial of its own.
    expect(called('set_killswitch_live')).toHaveLength(0);
    expect(called('connect_vpn')).toHaveLength(0);
    expect(called('disconnect_vpn')).toHaveLength(0);
  });

  it('ON: the note says it costs a brief reconnect, before the click and until it starts; then one rebuild', async () => {
    let applied = () => {};
    mockedInvoke.mockImplementation(async (cmd: string) =>
      cmd === 'reapply_vpn_settings'
        ? new Promise((resolve) => {
            applied = () => resolve('applied');
          })
        : undefined,
    );
    show('connected', false);
    expect(screen.getByText(SOON)).toBeInTheDocument();
    await click();
    expect(saves()).toHaveLength(1);
    expect(saves()[0].lockdown_mode).toBe(true);
    await after(800);
    expect(reapplies()).toHaveLength(0);
    expect(screen.getByText(SOON)).toBeInTheDocument();
    await after(200);
    expect(reapplies()).toHaveLength(1);
    expect(screen.getByText('Applying settings — reconnecting…')).toBeInTheDocument();
    status('switching', true);
    newTunnel(true);
    applied();
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
    expect(toggle()).toHaveAttribute('aria-checked', 'true');
    expect(screen.queryByText(SOON)).toBeNull();
  });

  it('OFF never interrupts the connection: it is saved, and the row says it waits for the next one', async () => {
    show('connected', true);
    expect(screen.queryByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeNull();
    await click();
    expect(saves()).toHaveLength(1);
    expect(saves()[0].lockdown_mode).toBe(false);
    expect(toggle()).toHaveAccessibleDescription(ALWAYS_ON_OFF_NEXT_COPY);
    await after(60 * 60_000);
    // Nor after a reconnect of the same session, which keeps its mode.
    status('reconnecting', true);
    expect(screen.getByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeInTheDocument();
    newTunnel(true);
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
    status('disconnected', true);
    expect(screen.queryByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeNull();
    status('connecting', false);
    newTunnel(false);
    expect(screen.queryByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeNull();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  it.each<State>(['connected', 'reconnecting'])(
    'ON and OFF again before it was applied (%s) ends in no reconnect',
    async (state) => {
      show(state, false);
      await click();
      await after(500);
      await click();
      expect(saves().map((s) => s.lockdown_mode)).toEqual([true, false]);
      if (state === 'reconnecting') newTunnel(false);
      await after(60_000);
      expect(reapplies()).toHaveLength(0);
    },
  );

  it('taken back, it leaves the other changes of the burst their rebuild', async () => {
    show('connected', false);
    await click();
    await act(async () => {
      await persistSettings({ quantumProtection: false }, { reapply: true });
    });
    await click();
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
  });

  it.each<State>(['connected', 'reconnecting'])('OFF and ON again (%s) needs nothing: the session has the mode', async (state) => {
    show(state, true);
    await click();
    await click();
    expect(saves().map((s) => s.lockdown_mode)).toEqual([false, true]);
    expect(notice()).toBeNull();
    expect(screen.queryByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeNull();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
  });

  it('goes back to OFF, and says so, when the rebuild could not take it', async () => {
    const before = { ...defaultSettings, killSwitchEnabled: true, lockdownMode: false };
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'reapply_vpn_settings') return 'reverted';
      if (cmd === 'get_settings') return settingsToRust(before);
      return undefined;
    });
    show('connected', false);
    await click();
    expect(toggle()).toHaveAttribute('aria-checked', 'true');
    await after(1000);
    expect(notice()?.text).toBe(REAPPLY_REVERTED_COPY);
    expect(toggle()).toHaveAttribute('aria-checked', 'false');
  });

  // One reconnect, not two, and never a switch that waits in silence.
  it('ON during a reconnect: it says it waits, and joins the one rebuild after the 30 s', async () => {
    show('reconnecting', false);
    expect(screen.getByText(WAITS)).toBeInTheDocument();
    await click();
    expect(notice()?.text).toBe(REAPPLY_WAITING_COPY);
    newTunnel(false);
    await after(20_000);
    expect(screen.getByText(WAITS)).toBeInTheDocument();
    await act(async () => {
      await persistSettings({ quantumProtection: false }, { reapply: true });
    });
    await after(9_999);
    expect(reapplies()).toHaveLength(0);
    await after(1);
    expect(reapplies()).toHaveLength(1);
    status('switching', true);
    newTunnel(true);
    await after(60_000);
    expect(reapplies()).toHaveLength(1);
  });

  it('taken back while the rebuild for another change runs, it leaves that change to be applied', async () => {
    mockedInvoke.mockImplementation((cmd: string, args?: unknown) => {
      const on = (args as { settings?: { lockdown_mode?: boolean } })?.settings?.lockdown_mode;
      if (cmd === 'save_settings' && on) return new Promise((resolve) => setTimeout(resolve, 500));
      if (cmd !== 'reapply_vpn_settings') return Promise.resolve(undefined);
      // The tunnel goes down under the first rebuild, so its change is owed.
      return reapplies().length > 1
        ? Promise.resolve('applied')
        : new Promise((resolve) => setTimeout(() => resolve('not_connected'), 500));
    });
    show('connected', false);
    await act(async () => {
      await persistSettings({ quantumProtection: false }, { reapply: true });
    });
    await after(700);
    await click(); // ON, and it is saved only after that rebuild has started.
    await after(800);
    expect(reapplies()).toHaveLength(1);
    await click(); // OFF again.
    status('reconnecting', false);
    status('connected', false);
    await after(SETTLE_MS);
    expect(reapplies()).toHaveLength(2);
    expect(reapplies()[1]).toEqual(['reapply_vpn_settings', { owed: true }]);
  });

  describe.each<State>(['connecting', 'switching'])('ON while %s', (state) => {
    it('is applied once the new tunnel has been up for 30 s, and says that it waits', async () => {
      show('connected', false);
      status(state, false);
      await click();
      expect(notice()?.text).toBe(REAPPLY_WAITING_COPY);
      expect(screen.getByText(WAITS)).toBeInTheDocument();
      newTunnel(false); // Rust had read the settings before the click.
      await after(SETTLE_MS - 1);
      expect(reapplies()).toHaveLength(0);
      await after(1);
      expect(reapplies()).toHaveLength(1);
    });

    it('needs nothing when the dial read it', async () => {
      show('connected', false);
      status(state, false);
      await click();
      newTunnel(true);
      expect(screen.queryByText(WAITS)).toBeNull();
      await after(60_000);
      expect(reapplies()).toHaveLength(0);
    });

    it('promises nothing for another change made in the same dial, which waits for the next connect', async () => {
      show('connected', false);
      status(state, false);
      await click();
      act(() => useAppStore.setState({ notice: null }));
      await act(async () => {
        await persistSettings({ quantumProtection: false }, { reapply: true });
      });
      expect(notice()).toBeNull();
    });

    it('is applied to the old session when the dial failed and kept it', async () => {
      show('connected', false);
      status(state, true);
      await click();
      status('connected', false);
      await after(SETTLE_MS);
      expect(reapplies()).toHaveLength(1);
    });
  });

  it.each([
    ['is applied to that session after 30 s', false, 1],
    ['needs nothing once it is taken back', true, 0],
  ])('ON whose rebuild a server switch overtook, and that kept the old session, %s', async (_how, takenBack, more) => {
    let overtake = () => {};
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd !== 'reapply_vpn_settings') return undefined;
      if (reapplies().length > 1) return 'applied';
      return new Promise((_, reject) => {
        overtake = () => reject({ code: 'cancelled', message: '' });
      });
    });
    show('connected', false);
    await click();
    await after(1000);
    expect(reapplies()).toHaveLength(1);
    status('switching', true);
    overtake();
    await after(0);
    status('connected', false);
    expect(toggle()).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByText(WAITS)).toBeInTheDocument();
    if (takenBack) await click();
    await after(SETTLE_MS - 1);
    expect(reapplies()).toHaveLength(1);
    await after(1);
    expect(reapplies()).toHaveLength(1 + more);
  });

  it('switched off while a block is held after a give-up, it only saves: Disconnect lifts the block', async () => {
    show('connected', true);
    act(() => useAppStore.setState({ killSwitchBlocking: true }));
    status('error', true);
    await click();
    expect(saves()).toHaveLength(1);
    expect(saves()[0].lockdown_mode).toBe(false);
    expect(screen.getByText(ALWAYS_ON_OFF_NEXT_COPY)).toBeInTheDocument();
    await after(60_000);
    expect(reapplies()).toHaveLength(0);
    expect(useAppStore.getState().killSwitchBlocking).toBe(true);
  });

  // Rust's `always-on-unavailable` (the notice: SessionController.test.tsx).
  describe.each(['standard', 'none'] as const)('a session that could not hold the block (%s)', (left) => {
    const line = () => screen.queryByText(ALWAYS_ON_FALLBACK_COPY[left]);

    it('a line under the switch says so for as long as that is so, with Retry', async () => {
      show('connected', true);
      act(() => useAppStore.setState({ alwaysOnFallback: left }));
      expect(line()).toBeNull(); // The status decides what is in force.
      status('connected', false);
      await after(60 * 60_000);
      expect(line()).not.toBeNull();
      expect(line()!.closest('[aria-live], [role="status"], [role="alert"]')).toBeNull();
      expect(screen.queryByText(SOON)).toBeNull();
      expect(reapplies()).toHaveLength(0); // Never by itself.

      fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
      await after(0);
      expect(reapplies()).toHaveLength(1);
      expect(line()).not.toBeNull();
      newTunnel(true);
      expect(line()).toBeNull();
    });

    it('it goes with the switch turned off', async () => {
      show('connected', true);
      act(() => useAppStore.setState({ alwaysOnFallback: left }));
      status('connected', false);
      await click();
      expect(line()).toBeNull();
      await after(60_000);
      expect(reapplies()).toHaveLength(0);

      await click(); // ON anew is a new try.
      expect(line()).toBeNull();
      await after(1000);
      expect(reapplies()).toHaveLength(1);
    });
  });

  it('what is said about a session without any block does not name a kill switch that protects it', () => {
    expect(ALWAYS_ON_FALLBACK_COPY.none).not.toMatch(/protect/i);
    expect(ALWAYS_ON_FALLBACK_COPY.none).toMatch(/can't block/);
  });
});

describe('VPN Settings: the port, and MTU as a draft', () => {
  // MR-920 (Android and iOS parity): the relays accept WireGuard on 51820
  // only (WIN-FIX-3), so the port is not a choice. "53" and the custom port
  // failed the handshake on every relay, and "51820" dialled what Automatic
  // dials. The card says so; nothing on the screen picks a port.
  it.each(['auto', '51820'] as const)('offers no port choice (saved %s)', (wireGuardPort) => {
    useAppStore.setState({ settings: { ...defaultSettings, wireGuardPort } });
    render(<VpnSettings />);
    expect(screen.queryByRole('radiogroup', { name: 'WireGuard Port' })).toBeNull();
    expect(screen.queryAllByRole('radio')).toEqual([]);
    expect(screen.queryByRole('textbox', { name: 'Custom WireGuard port' })).toBeNull();
    expect(screen.queryByText(/port 53/)).toBeNull();
    expect(screen.getByText('WireGuard Port')).toBeInTheDocument();
    expect(screen.getByText('Automatic')).toBeInTheDocument();
    // Owner, 2026-10-21: a value row, no description under it.
    expect(screen.queryByText(/port 51820 only/)).toBeNull();
    expect(saves()).toHaveLength(0);
  });

  it('MTU validates on leave (1280–1500)', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, wireGuardMtu: 1420 } });
    render(<VpnSettings />);
    const mtu = screen.getByRole('textbox', { name: 'WireGuard MTU' });
    await userEvent.clear(mtu);
    await userEvent.type(mtu, '900');
    fireEvent.blur(mtu);
    expect(await screen.findByText('Enter a value from 1280 to 1500.')).toBeInTheDocument();
    expect(saves()).toHaveLength(0);
  });

  // WIN-FIX-3: a change Rust put back reaches the field, not only the store.
  it('the MTU field follows a value put back under it', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, wireGuardMtu: 1280 } });
    render(<VpnSettings />);
    expect(screen.getByRole('textbox', { name: 'WireGuard MTU' })).toHaveValue('1280');
    act(() => useAppStore.getState().updateSettings({ wireGuardMtu: 1420 }));
    expect(screen.getByRole('textbox', { name: 'WireGuard MTU' })).toHaveValue('1420');
  });
});

// MR-1124: macOS blocks all IPv6 while connected, kill switch on or off, and
// said so nowhere. The drafted sentence shows on macOS and nowhere else.
describe('the macOS IPv6 note (MR-1124)', () => {
  const realUserAgent = navigator.userAgent;
  const setUserAgent = (ua: string) =>
    Object.defineProperty(window.navigator, 'userAgent', { value: ua, configurable: true });
  afterEach(() => setUserAgent(realUserAgent));

  it('shows on macOS', () => {
    setUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)');
    render(<Settings />);
    expect(screen.getByText(MACOS_IPV6_NOTE)).toBeInTheDocument();
  });

  it.each([
    ['Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/129.0'],
    ['Linux', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko)'],
  ])('not on %s', (_os, ua) => {
    setUserAgent(ua);
    render(<Settings />);
    expect(screen.queryByText(MACOS_IPV6_NOTE)).not.toBeInTheDocument();
  });
});
