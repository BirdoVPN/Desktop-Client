import { describe, it, expect, beforeEach, vi } from 'vitest';

// Mock the Tauri notification plugin BEFORE importing the module under test.
const sendNotification = vi.fn();
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(true),
  requestPermission: vi.fn().mockResolvedValue('granted'),
  sendNotification: (...args: unknown[]) => sendNotification(...args),
}));

import {
  connectionNotification,
  initNotifications,
  notifyConnected,
  notifyConnectionError,
  notifyConnectionLost,
  notifyDisconnected,
  notifyKillSwitchActive,
  notifyQuotaGrace,
  notifyReconnected,
  notifyServerNotChanged,
  notifyWithoutStealth,
} from './notifications';
import { useAppStore } from '@/store/app-store';

function setNotificationSettings(opts: {
  notifications: boolean;
  showIp: boolean;
  showLocation: boolean;
}) {
  useAppStore.setState((s) => ({
    settings: {
      ...s.settings,
      notifications: opts.notifications,
      showIpInNotification: opts.showIp,
      showLocationInNotification: opts.showLocation,
    },
  }));
}

describe('notifications — detail toggles + gating', () => {
  beforeEach(async () => {
    sendNotification.mockClear();
    // Grant permission so notify() is allowed to send.
    await initNotifications();
  });

  it('sends a bare body when both detail toggles are off', () => {
    setNotificationSettings({ notifications: true, showIp: false, showLocation: false });
    notifyConnected('Frankfurt', { ip: '1.2.3.4', location: 'Frankfurt, DE' });
    expect(sendNotification).toHaveBeenCalledTimes(1);
    const body = sendNotification.mock.calls[0][0].body as string;
    expect(body).toBe('via Frankfurt');
    // The canonical title, the same word the pill uses (P1-parity-028), with
    // no "BirdoVPN — " prefix (MR-1514).
    expect(sendNotification.mock.calls[0][0].title).toBe('Protected');
  });

  it('no notification title carries the "BirdoVPN" prefix (MR-1514, owner decision: drop)', () => {
    setNotificationSettings({ notifications: true, showIp: false, showLocation: false });
    notifyConnected('Frankfurt');
    notifyReconnected('Frankfurt');
    notifyDisconnected();
    notifyConnectionLost();
    notifyConnectionError('Something went wrong');
    notifyServerNotChanged("You're still connected.");
    notifyQuotaGrace('You have used your free data allowance.');
    notifyKillSwitchActive(false);
    notifyWithoutStealth('This connection is not disguised.');
    const titles = sendNotification.mock.calls.map((call) => call[0].title as string);
    expect(titles).toEqual([
      'Protected',
      'Protected',
      'Not connected',
      'Reconnecting…',
      'Connection error',
      'Server not changed',
      'Free data allowance used',
      'Kill Switch — all traffic blocked',
      'Connected without Stealth Mode',
    ]);
    for (const title of titles) expect(title.startsWith('BirdoVPN')).toBe(false);
  });

  it('appends location then IP, in that order, when both toggles are on', () => {
    setNotificationSettings({ notifications: true, showIp: true, showLocation: true });
    notifyConnected('Frankfurt', { ip: '1.2.3.4', location: 'Frankfurt, DE' });
    const body = sendNotification.mock.calls[0][0].body as string;
    expect(body).toBe('via Frankfurt · Frankfurt, DE · 1.2.3.4');
  });

  it('appends only the location when just that toggle is on', () => {
    setNotificationSettings({ notifications: true, showIp: false, showLocation: true });
    notifyConnected('Frankfurt', { ip: '1.2.3.4', location: 'Frankfurt, DE' });
    const body = sendNotification.mock.calls[0][0].body as string;
    expect(body).toBe('via Frankfurt · Frankfurt, DE');
  });

  it('uses the reconnect prefix for notifyReconnected', () => {
    setNotificationSettings({ notifications: true, showIp: false, showLocation: false });
    notifyReconnected('Frankfurt');
    const body = sendNotification.mock.calls[0][0].body as string;
    expect(body).toBe('Reconnected via Frankfurt');
  });

  // MR-3622 (review): after a lift that failed nothing reconnects.
  it('speaks of a reconnect only while there is one', () => {
    setNotificationSettings({ notifications: true, showIp: false, showLocation: false });
    notifyKillSwitchActive(false);
    notifyKillSwitchActive(true);
    expect(sendNotification.mock.calls.map(([n]) => n.body)).toEqual([
      'Traffic is held until the VPN reconnects. Open BirdoVPN to disconnect.',
      'The VPN is off, but traffic is still blocked. Open BirdoVPN and click Disconnect.',
    ]);
  });

  it('does not send anything when notifications are disabled', () => {
    setNotificationSettings({ notifications: false, showIp: true, showLocation: true });
    notifyConnected('Frankfurt', { ip: '1.2.3.4', location: 'Frankfurt, DE' });
    expect(sendNotification).not.toHaveBeenCalled();
  });
});

describe('connectionNotification — which Rust transitions are news', () => {
  const t = (state: string, blocking = false) => ({ state: state as never, blocking });

  it('announces Protected, and says "reconnected" after a drop', () => {
    expect(connectionNotification(t('connecting'), t('connected'), false)).toEqual({ kind: 'protected', reconnected: false });
    expect(connectionNotification(t('reconnecting'), t('connected'), false)).toEqual({ kind: 'protected', reconnected: true });
  });

  it('announces a drop, a background failure and the kill switch taking hold', () => {
    expect(connectionNotification(t('connected'), t('reconnecting'), false)).toEqual({ kind: 'reconnecting' });
    expect(connectionNotification(t('reconnecting'), t('error'), false)).toEqual({ kind: 'error' });
    expect(connectionNotification(t('reconnecting', false), t('reconnecting', true), false)).toEqual({ kind: 'blocking' });
  });

  it('says nothing about a Disconnect the user pressed, or a failed connect they are watching', () => {
    expect(connectionNotification(t('connected'), t('disconnected'), true)).toBeNull();
    expect(connectionNotification(t('disconnecting'), t('disconnected'), false)).toBeNull();
    expect(connectionNotification(t('connecting'), t('error'), false)).toBeNull();
    // The block outlives the tunnel for a moment under the always-on kill
    // switch, whoever ended the session, and goes with it.
    for (const pressed of [true, false]) {
      expect(connectionNotification(t('connected'), t('disconnecting', true), pressed)).toBeNull();
      expect(connectionNotification(t('disconnecting', true), t('disconnected'), pressed)).toBeNull();
    }
    // An unrequested drop to disconnected IS news.
    expect(connectionNotification(t('connected'), t('disconnected'), false)).toEqual({ kind: 'not_connected' });
  });

  // MR-3622: nothing reconnects a session that is over.
  it('tells the end of a session as an error, whatever becomes of its block', () => {
    const says = (state: string) => ({ ...t(state, true), saysWhatHolds: true });
    for (const from of [t('connected'), t('reconnecting', true)]) {
      // The block goes with it, or the always-on kill switch keeps it.
      expect(connectionNotification(from, t('error'), false)).toEqual({ kind: 'error' });
      expect(connectionNotification(from, says('error'), false)).toEqual({ kind: 'error' });
    }
    // The tunnel is down, the block is off: the same end, told already.
    expect(connectionNotification(t('error'), t('error'), false)).toBeNull();
    // Told once it is known what became of the block, not while it is being lifted.
    const going = { ...t('error', true), ending: true };
    const gone = { ...t('error'), lifted: true };
    for (const from of [t('connected'), t('reconnecting', true)]) {
      expect(connectionNotification(from, going, false)).toBeNull();
      expect(connectionNotification(from, { ...going, saysWhatHolds: true }, false)).toBeNull();
    }
    expect(connectionNotification(going, going, false)).toBeNull();
    // It is gone, at once or by a later lift. A block that stayed is told as such.
    for (const from of [going, t('error', true), t('connected')]) {
      expect(connectionNotification(from, gone, false)).toEqual({ kind: 'error' });
    }
    expect(connectionNotification(gone, gone, false)).toBeNull();
    expect(connectionNotification(going, t('error', true), false)).toEqual({ kind: 'blocking' });
    expect(connectionNotification(going, says('error'), false)).toEqual({ kind: 'error' });
    // The user went on meanwhile: Connect, or Disconnect.
    for (const next of [t('connecting', true), t('disconnecting', true), t('disconnected')]) {
      expect(connectionNotification(going, next, true)).toBeNull();
    }
    // A block that is up behind an error with no words for it, also when a lift
    // failed; and one behind a session that is being restored.
    for (const from of [t('connected'), t('error')]) {
      expect(connectionNotification(from, t('error', true), false)).toEqual({ kind: 'blocking' });
    }
    expect(connectionNotification(t('connected'), says('reconnecting'), false)).toEqual({ kind: 'blocking' });
  });
});
