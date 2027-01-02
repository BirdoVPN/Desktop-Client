/**
 * The kill-switch rows' copy and the lockdown toggle in Settings (D-7 / D-21),
 * and what a switch with its own command says when the settings file cannot be
 * verified. (Until 1.4.57 in CrashReportsToggle.test.tsx; the crash-report
 * switch is gone, the app sends no such reports.)
 *
 * The lockdown ("always-on") toggle is Windows-only and never edits the kill
 * switch in place.
 *
 * Run: npx vitest run src/__tests__/SettingsSwitches.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Settings } from '@/components/Settings';
import { SETTINGS_UNVERIFIED_COPY } from '@/lib/errors';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));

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
vi.mock('framer-motion', () => ({
  motion: {
    div: ({ children, ...props }: React.PropsWithChildren<Record<string, unknown>>) => (
      <div {...(stripMotion(props) as React.HTMLAttributes<HTMLDivElement>)}>{children}</div>
    ),
    button: ({ children, ...props }: React.PropsWithChildren<Record<string, unknown>>) => (
      <button {...(stripMotion(props) as React.ButtonHTMLAttributes<HTMLButtonElement>)}>
        {children}
      </button>
    ),
  },
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
}));

const updateSettings = vi.fn();
const mockStoreState = {
  connectionState: 'disconnected',
  settings: {
    killSwitchEnabled: true,
    autoConnect: false,
    autostart: false,
    startMinimized: false,
    notifications: true,
    showIpInNotification: false,
    showLocationInNotification: false,
    splitTunnelingEnabled: false,
    splitTunnelApps: [],
    customDns: null,
    protocol: 'wireguard',
    localNetworkSharing: false,
    wireGuardPort: 'auto',
    wireGuardMtu: 0,
    stealthMode: false,
    quantumProtection: true,
    preferredServerId: null,
    lockdownMode: true,
  },
  updateSettings,
  hydrateSettings: vi.fn(),
  showNotice: vi.fn(),
  // Loaded from Rust, so a landed save has nothing to mark (round 6, P3-4).
  settingsHydrated: true,
  windowCorner: 'bottom-left',
  setWindowCorner: vi.fn(),
  pushRoute: vi.fn(),
  // What the Custom DNS row reads (the server's per-plan flag, item 40).
  account: { plan: null },
  customDnsByPlan: {},
};

vi.mock('@/store/app-store', () => {
  const useAppStore = vi.fn((selector) => selector(mockStoreState));
  // `setState`: on Linux the note about the sign-in file writes what it read.
  Object.assign(useAppStore, { getState: () => mockStoreState, setState: vi.fn() });
  return { useAppStore };
});
vi.mock('zustand/react/shallow', () => ({ useShallow: (fn: unknown) => fn }));

const mockedInvoke = vi.mocked(invoke);
const realUserAgent = navigator.userAgent;

function setUserAgent(ua: string) {
  Object.defineProperty(window.navigator, 'userAgent', { value: ua, configurable: true });
}

beforeEach(() => {
  mockedInvoke.mockReset();
  updateSettings.mockReset();
  mockStoreState.settings.killSwitchEnabled = true;
  mockedInvoke.mockImplementation((cmd: string) => {
    switch (cmd) {
      case 'get_app_version':
        return Promise.resolve('1.0.0');
      case 'check_biometric_available':
        return Promise.resolve({ available: false, enabled: false, method: 'none' });
      default:
        return Promise.resolve(undefined);
    }
  });
});

afterEach(() => setUserAgent(realUserAgent));

describe('a settings file that cannot be verified (review of #222, round 3)', () => {
  const unverified = {
    code: 'settings_unverified',
    message: 'the settings file could not be verified, so it was left as it is',
    retryable: true,
    retry_after_secs: null,
  };

  it.each([
    ['Launch at Login', /launch at login/i, 'set_autostart'],
  ])('%s says so and offers the reset, like every other setting', async (_label, name, command) => {
    mockStoreState.showNotice.mockClear();
    mockedInvoke.mockImplementation((cmd: string) =>
      cmd === command
        ? Promise.reject(unverified)
        : cmd === 'check_biometric_available'
          ? Promise.resolve({ available: false, enabled: false, method: 'none' })
          : Promise.resolve(undefined),
    );
    render(<Settings />);
    await userEvent.click(await screen.findByRole('switch', { name }));
    await waitFor(() => {
      expect(mockStoreState.showNotice).toHaveBeenCalledWith(
        expect.objectContaining({ text: SETTINGS_UNVERIFIED_COPY, actionLabel: 'Reset settings' }),
      );
    });
  });
});

describe('Kill switch row and the always-on toggle', () => {
  // Owner, 2026-10-21: no description under a setting. The kill switch row
  // used to carry the D-7 scope sentence and the give-up caveat; both went,
  // and the row promises nothing at all (still no "never leaks").
  it.each([
    ['Linux', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'],
    ['Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'],
  ])('%s: the row is its title and its switch, and promises nothing', async (_os, ua) => {
    setUserAgent(ua);
    const { container } = render(<Settings />);
    const row = await screen.findByRole('switch', { name: /^kill switch/i });
    expect(row).toHaveTextContent(/^Kill Switch$/);
    expect(row).toHaveAccessibleDescription('');
    expect(screen.queryByText(/blocks traffic until it reconnects/)).not.toBeInTheDocument();
    expect(screen.queryByText(/the app stops blocking/)).not.toBeInTheDocument();
    expect(container.textContent ?? '').not.toMatch(/never leak|nothing leaves|tells you/i);
  });

  // It never edits a live session's firewall in place (`set_killswitch_live`).
  // What it does to one: SettingsPersistence.test.tsx. Nothing is live here, so
  // it only saves.
  it('offers the always-on toggle on Windows, which never edits the kill switch in place', async () => {
    setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36');
    render(<Settings />);
    const row = await screen.findByRole('switch', { name: /always-on kill switch/i });
    expect(row).toHaveAttribute('aria-checked', 'true');
    await userEvent.click(row);
    await waitFor(() => {
      expect(mockedInvoke).toHaveBeenCalledWith(
        'save_settings',
        expect.objectContaining({
          settings: expect.objectContaining({ lockdown_mode: false }),
        }),
      );
    });
    expect(mockedInvoke).not.toHaveBeenCalledWith('reapply_vpn_settings');
    expect(mockedInvoke).not.toHaveBeenCalledWith('set_killswitch_live', expect.anything());
  });

  it('hides the always-on toggle off Windows', async () => {
    setUserAgent('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36');
    render(<Settings />);
    await screen.findByRole('switch', { name: /^kill switch/i });
    expect(screen.queryByRole('switch', { name: /always-on kill switch/i })).not.toBeInTheDocument();
  });
});
