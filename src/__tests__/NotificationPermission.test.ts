/**
 * Whether BirdoVPN may show notifications at all: allowed already, asked for,
 * refused, or not available. And which changes of the connection are news.
 *
 * The answer is kept in the module, so every test starts with a fresh copy.
 *
 * Run: npx vitest run src/__tests__/NotificationPermission.test.ts
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ConnectionState } from '@/store/app-store';

const isPermissionGranted = vi.fn();
const requestPermission = vi.fn();
const sendNotification = vi.fn();
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: () => isPermissionGranted(),
  requestPermission: () => requestPermission(),
  sendNotification: (...args: unknown[]) => sendNotification(...args),
}));

let notifications: typeof import('@/utils/notifications');
let store: (typeof import('@/store/app-store'))['useAppStore'];

/** The setting "Notifications"; undefined is a settings file without it. */
const setSetting = (on: boolean | undefined) =>
  store.setState((s) => ({ settings: { ...s.settings, notifications: on as boolean } }));

beforeEach(async () => {
  isPermissionGranted.mockReset().mockResolvedValue(false);
  requestPermission.mockReset().mockResolvedValue('denied');
  sendNotification.mockReset();
  vi.resetModules();
  notifications = await import('@/utils/notifications');
  store = (await import('@/store/app-store')).useAppStore;
  setSetting(true);
});

/** One notice of each kind: about the connection, and about an update. */
const sendBoth = () => {
  notifications.notifyConnected('Frankfurt');
  notifications.notifyUpdateAvailable('9.8.7');
};
const sentTitles = () => sendNotification.mock.calls.map(([n]) => n.title);
const BOTH = ['Protected', 'BirdoVPN update available'];

describe('the permission', () => {
  it('nothing is shown before it is known', () => {
    sendBoth();
    expect(sendNotification).not.toHaveBeenCalled();
  });

  it('allowed already: nobody is asked again, and both notices are shown', async () => {
    isPermissionGranted.mockResolvedValue(true);
    await notifications.initNotifications();
    sendBoth();
    expect(requestPermission).not.toHaveBeenCalled();
    expect(sentTitles()).toEqual(BOTH);
    expect(sendNotification.mock.calls[1][0].body).toBe('Version 9.8.7 is ready — open Settings › About to install.');
  });

  it('not given yet: asked for once, and used when it is given', async () => {
    requestPermission.mockResolvedValue('granted');
    await notifications.initNotifications();
    sendBoth();
    expect(requestPermission).toHaveBeenCalledTimes(1);
    expect(sentTitles()).toEqual(BOTH);
  });

  it.each(['denied', 'default'])('asked for and answered "%s": nothing is shown', async (answer) => {
    requestPermission.mockResolvedValue(answer);
    await notifications.initNotifications();
    sendBoth();
    expect(requestPermission).toHaveBeenCalledTimes(1);
    expect(sendNotification).not.toHaveBeenCalled();
  });

  it('no notifications on this computer: nothing is shown, and the start goes on', async () => {
    isPermissionGranted.mockRejectedValue(new Error('no such plugin'));
    await expect(notifications.initNotifications()).resolves.toBeUndefined();
    sendBoth();
    expect(sendNotification).not.toHaveBeenCalled();
  });
});

describe('the setting', () => {
  beforeEach(async () => {
    isPermissionGranted.mockResolvedValue(true);
    await notifications.initNotifications();
  });

  it.each([false, undefined])('%s: no notice about the connection, but the update is still announced', (on) => {
    setSetting(on);
    sendBoth();
    expect(sentTitles()).toEqual(['BirdoVPN update available']);
  });
});

describe('what is news', () => {
  const change = (from: ConnectionState, to: ConnectionState) =>
    notifications.connectionNotification({ state: from, blocking: false }, { state: to, blocking: false }, false);

  it.each<ConnectionState>([
    'disconnected',
    'connecting',
    'connected',
    'disconnecting',
    'reconnecting',
    'switching',
    'error',
  ])('the same state again is not: %s', (state) => {
    expect(change(state, state)).toBeNull();
  });

  it('a drop is news only when there was a connection to lose', () => {
    expect(change('connected', 'reconnecting')).toEqual({ kind: 'reconnecting' });
    for (const from of ['disconnected', 'connecting', 'switching', 'error'] as const) {
      expect(change(from, 'reconnecting')).toBeNull();
    }
  });

  it('a reconnect that ends without a connection sends nothing today', () => {
    expect(change('reconnecting', 'disconnected')).toBeNull();
  });
});
