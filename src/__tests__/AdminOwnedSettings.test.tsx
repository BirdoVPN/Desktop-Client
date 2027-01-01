/**
 * Settings that belong to a start as root (macOS and Linux).
 *
 * The app connects only as an administrator there, and that start keeps
 * settings.json where no other start can read it. A start from Finder or the
 * desktop menu found "no file yet": the screens showed the defaults as if they
 * were what is saved, and each change went back with "try again".
 *
 * These drive the real screens over the real store.
 *
 * Run: npx vitest run src/__tests__/AdminOwnedSettings.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import { Settings } from '@/components/Settings';
import { VpnSettings } from '@/screens/VpnSettings';
import { defaultSettings, useAppStore } from '@/store/app-store';
import { loadSettings } from '@/session/session-data';
import { cancelScheduledReapply, forgetKillSwitchChoices, persistSettings } from '@/session/settings-persist';
import { resetUpdater } from '@/session/updater';
import { SETTINGS_ADMIN_OWNED_COPY } from '@/lib/errors';
import { settingsToRust } from '@/utils/helpers';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);

/** What Rust answers, code and shape as on the wire. */
const refusal = (code: string) => ({
  code,
  message: 'the settings belong to BirdoVPN started as an administrator',
  retryable: false,
  retry_after_secs: null,
});

/** `get_settings` and `save_settings` answer this (a refusal is thrown). */
let answer: { read: unknown; refuse: string | null };

beforeEach(() => {
  resetUpdater();
  cancelScheduledReapply();
  forgetKillSwitchChoices();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    connectionState: 'disconnected',
    notice: null,
    settings: { ...defaultSettings },
    settingsAdminOwned: false,
  });
  answer = { read: settingsToRust(defaultSettings), refuse: 'settings_admin_owned' };
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'get_settings' || cmd === 'save_settings') {
      if (answer.refuse) throw refusal(answer.refuse);
      return cmd === 'get_settings' ? answer.read : undefined;
    }
    if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
    if (cmd === 'get_app_version') return '1.4.57';
    return undefined;
  });
});

afterEach(() => cancelScheduledReapply());

const screens = [
  ['Settings', Settings],
  ['VPN Settings', VpnSettings],
] as const;

describe('settings that belong to a start as an administrator', () => {
  it.each(screens)('%s says so once, and only after Rust said it', async (_name, Screen) => {
    render(<Screen />);
    expect(screen.queryByText(SETTINGS_ADMIN_OWNED_COPY)).not.toBeInTheDocument();
    await act(async () => {
      expect(await loadSettings()).toBe(false);
    });
    expect(screen.getAllByText(SETTINGS_ADMIN_OWNED_COPY)).toHaveLength(1);
  });

  it('takes nothing over as if it were saved, and nothing that waits for the saved settings goes on', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, wireGuardMtu: 1380 } });
    await loadSettings();
    expect(useAppStore.getState().settings.wireGuardMtu).toBe(1380);
    expect(useAppStore.getState().settingsHydrated).toBe(false);
  });

  it.each(screens)('%s stops saying it once the settings can be read', async (_name, Screen) => {
    render(<Screen />);
    await act(async () => void (await loadSettings()));
    expect(screen.getByText(SETTINGS_ADMIN_OWNED_COPY)).toBeInTheDocument();
    answer.refuse = null;
    await act(async () => {
      expect(await loadSettings()).toBe(true);
    });
    expect(screen.queryByText(SETTINGS_ADMIN_OWNED_COPY)).not.toBeInTheDocument();
  });

  it.each(['settings_unverified', 'unknown'])('another failure (%s) does not say it', async (code) => {
    answer.refuse = code;
    render(<Settings />);
    await act(async () => void (await loadSettings()));
    expect(screen.queryByText(SETTINGS_ADMIN_OWNED_COPY)).not.toBeInTheDocument();
  });

  it('a change that cannot be saved goes back and says why, with no reset to offer', async () => {
    expect(await persistSettings({ autoConnect: !defaultSettings.autoConnect })).toBe(false);
    const { notice, settings } = useAppStore.getState();
    expect(notice?.text).toBe(SETTINGS_ADMIN_OWNED_COPY);
    expect(notice?.actionLabel).toBeUndefined();
    expect(settings.autoConnect).toBe(defaultSettings.autoConnect);
  });
});
