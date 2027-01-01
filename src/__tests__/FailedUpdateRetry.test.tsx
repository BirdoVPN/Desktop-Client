/**
 * MR-3026: an in-app update that could not be installed has closed BirdoVPN all
 * the same, and the installer starts the old version again. Twenty seconds
 * later that version finds the same update. It must only offer it: an install
 * that began by itself would fail again, restart the app again, and so on
 * without end.
 *
 * Run: npx vitest run src/__tests__/FailedUpdateRetry.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import { UpdateChecker } from '@/components/UpdateChecker';
import { defaultSettings, useAppStore } from '@/store/app-store';
import { resetUpdater, useUpdater } from '@/session/updater';
import { CONSENT_VERSION } from '@/lib/consent';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock('@tauri-apps/api/window', () => ({
  getCurrentWindow: () => ({
    isVisible: async () => true,
    onScaleChanged: async () => () => {},
    setDecorations: async () => {},
    setSize: async () => {},
    setPosition: async () => {},
    minimize: async () => {},
    close: async () => {},
  }),
  currentMonitor: async () => null,
  primaryMonitor: async () => null,
}));
vi.mock('@tauri-apps/plugin-process', () => ({ exit: vi.fn().mockResolvedValue(undefined), relaunch: vi.fn() }));
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn() }));
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(false),
  requestPermission: vi.fn().mockResolvedValue('denied'),
  sendNotification: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
const advance = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });

beforeEach(() => {
  // Not the animation frames: the sign-in screen's grid asks for one after
  // another.
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  resetUpdater();
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
    switch (cmd) {
      case 'check_biometric_available':
        return { available: false, enabled: false, method: 'none' };
      case 'get_auth_state':
        return { is_authenticated: true, email: null, account_id: 'acct-test', plan: null };
      case 'record_consent':
        return (args as { version: number }).version;
      // This start follows an update that failed, with no session on record.
      case 'take_failed_update':
        return callsTo('take_failed_update').length === 1;
      case 'check_for_updates':
        return { version: '9.9.9', currentVersion: '1.0.0' };
      default:
        return null;
    }
  });
  useAppStore.getState().logout();
  useAppStore.setState({
    acceptedConsentVersion: CONSENT_VERSION,
    settings: { ...defaultSettings },
    tab: 'home',
    notice: null,
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the start after an update that was not installed (MR-3026)', () => {
  it('offers the same update again, and installs it only on a click', async () => {
    render(
      <>
        <App />
        <UpdateChecker />
      </>,
    );
    await advance(1_000);
    expect(callsTo('take_failed_update')).toHaveLength(1);
    const before = callsTo('check_for_updates').length;

    // The check after the start finds it again, and a minute later nothing more
    // has happened.
    await advance(20_000);
    expect(callsTo('check_for_updates').length).toBe(before + 1);
    await advance(60_000);
    expect(useUpdater.getState().phase).toBe('available');
    expect(callsTo('install_update')).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: /^(Download|Install and restart)$/ }));
    await advance(100);
    expect(callsTo('install_update')).toHaveLength(1);
  });
});
