/**
 * The server ends the sign-in while the VPN is on: Rust takes the
 * tunnel and the kill switch's block down with it, and the user is told so on
 * Login and in a notification. Not after their own Disconnect.
 *
 * Against the real App and the real store.
 *
 * Run: npx vitest run src/__tests__/VpnEndedWithSignIn.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import { expireSession } from '@/session/session';
import { CONSENT_VERSION } from '@/lib/consent';
import { ACCOUNT_ALREADY_DELETED_COPY, SESSION_EXPIRED_COPY, VPN_ENDED_WITH_SIGN_IN_COPY } from '@/lib/errors';
import { defaultSettings, useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
// A scripted event bus: a test emits what Rust would.
const handlers = vi.hoisted(() => new Map<string, Set<(e: { payload: unknown }) => void>>());
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    if (!handlers.has(name)) handlers.set(name, new Set());
    handlers.get(name)!.add(cb);
    return () => handlers.get(name)?.delete(cb);
  }),
}));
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
const sent = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(true),
  requestPermission: vi.fn().mockResolvedValue('granted'),
  sendNotification: (...args: unknown[]) => sent(...args),
}));

const mockedInvoke = vi.mocked(invoke);
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

let seq = 0;
let vpn = { state: 'disconnected', blocking: false };
const statusNow = () => ({ state: vpn.state, seq, killSwitchBlocking: vpn.blocking, error: null });

/** Rust publishes a state of the VPN. */
async function publish(state: string, blocking = false) {
  vpn = { state, blocking };
  seq += 1;
  await act(async () => {
    handlers.get('vpn-status-changed')?.forEach((cb) => cb({ payload: statusNow() }));
  });
}
/** Rust has ended the sign-in, its teardown over. */
async function expired(payload: Record<string, unknown>) {
  await act(async () => {
    handlers.get('session-expired')?.forEach((cb) => cb({ payload }));
  });
}

/** The two lines: the kill switch is named only if it was on. */
const BOTH_OFF = VPN_ENDED_WITH_SIGN_IN_COPY.vpn_and_kill_switch;
const VPN_OFF = VPN_ENDED_WITH_SIGN_IN_COPY.vpn;
const NOT_PROTECTED = { title: 'Not connected', body: 'Your connection is no longer protected.' };
const notProtected = () => sent.mock.calls.filter(([n]) => (n as { title: string }).title === NOT_PROTECTED.title);
const onLogin = (text: string) => screen.findByText(text, undefined, { timeout: 5000 });

/** The app, signed in, with the VPN up. */
async function connected() {
  render(<App />);
  await waitFor(() => expect(handlers.get('vpn-status-changed')?.size).toBeGreaterThan(1));
  await publish('connected');
  await waitFor(() => expect(sent).toHaveBeenCalled());
  sent.mockClear();
}

beforeEach(() => {
  handlers.clear();
  sent.mockClear();
  vpn = { state: 'disconnected', blocking: false };
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'check_biometric_available':
        return { available: false, enabled: false, method: 'none' };
      case 'get_auth_state':
        return { is_authenticated: true, email: 'me@example.com', account_id: null, plan: null };
      case 'get_vpn_status':
        return statusNow();
      case 'get_settings':
        return { auto_connect: false, killswitch_enabled: true, lockdown_mode: true };
      case 'get_servers':
        return [];
      default:
        return null;
    }
  });
  useAppStore.getState().logout();
  useAppStore.getState().setSessionEndedReason(null);
  useAppStore.setState({
    notice: null,
    acceptedConsentVersion: CONSENT_VERSION,
    statusSeq: -1,
    settings: { ...defaultSettings, notifications: true },
  });
});

describe('the server ends the sign-in while the VPN is on', () => {
  it.each([
    ['on', true, BOTH_OFF, VPN_OFF],
    ['off', false, VPN_OFF, BOTH_OFF],
  ])('while reconnecting, with the kill switch %s: Login and a notification say it', async (_word, on, said, not) => {
    await connected();
    await publish('reconnecting', on);
    await publish('disconnected');
    expect(notProtected()).toHaveLength(0);

    await expired({ reason: 'expired', vpnEnded: true, killSwitchEnded: on });
    expect(await onLogin(said)).toBeInTheDocument();
    expect(screen.queryByText(not)).not.toBeInTheDocument();
    expect(screen.getByText(SESSION_EXPIRED_COPY)).toBeInTheDocument();
    expect(notProtected()).toEqual([[NOT_PROTECTED]]);
  });

  it('from "connected", where the change of state says it too: one notification', async () => {
    await connected();
    await publish('disconnected');
    await expired({ reason: 'expired', vpnEnded: true, killSwitchEnded: true });
    expect(await onLogin(BOTH_OFF)).toBeInTheDocument();
    expect(notProtected()).toEqual([[NOT_PROTECTED]]);
  });

  it.each([
    ['reconnecting', true],
    ['connected', false],
  ])('when the window went to Login first, from "%s": said once Rust has ended it, not before', async (state, on) => {
    await connected();
    await publish(state, on);
    act(() => expireSession());
    expect(await onLogin(SESSION_EXPIRED_COPY)).toBeInTheDocument();
    expect(callsTo('end_expired_session')).toHaveLength(1);
    expect(screen.queryByText(BOTH_OFF)).not.toBeInTheDocument();
    expect(notProtected()).toHaveLength(0);

    await expired({ reason: 'expired', vpnEnded: true, killSwitchEnded: true });
    expect(await onLogin(BOTH_OFF)).toBeInTheDocument();
    expect(notProtected()).toEqual([[NOT_PROTECTED]]);
  });

  it('under "your account has been deleted" as well', async () => {
    await connected();
    await publish('disconnected');
    await expired({ reason: 'deleted', vpnEnded: true, killSwitchEnded: true });
    expect(await onLogin(BOTH_OFF)).toBeInTheDocument();
    expect(screen.getByText(ACCOUNT_ALREADY_DELETED_COPY)).toBeInTheDocument();
  });

  it.each([[{ reason: 'expired', vpnEnded: false, killSwitchEnded: false }], [{ reason: 'expired' }]])(
    'says nothing about the VPN when it was off: %j',
    async (payload) => {
      await connected();
      await publish('error');
      await expired(payload);
      expect(await onLogin(SESSION_EXPIRED_COPY)).toBeInTheDocument();
      expect(screen.queryByText(BOTH_OFF)).not.toBeInTheDocument();
      expect(screen.queryByText(VPN_OFF)).not.toBeInTheDocument();
      expect(notProtected()).toHaveLength(0);
    },
  );

  it("the user's own Disconnect while reconnecting is no news to them", async () => {
    await connected();
    await publish('reconnecting', true);
    await publish('disconnected');
    expect(notProtected()).toHaveLength(0);
    expect(useAppStore.getState().vpnEndedWithSignIn).toBeNull();
    expect(useAppStore.getState().isAuthenticated).toBe(true);
  });

  it('a second connection that ends is told again', async () => {
    await connected();
    await publish('disconnected');
    await publish('connecting');
    await publish('connected');
    await publish('disconnected');
    expect(notProtected()).toHaveLength(2);
  });

  it('the next sign-in takes the line away', async () => {
    await connected();
    await expired({ reason: 'expired', vpnEnded: true, killSwitchEnded: true });
    expect(await onLogin(BOTH_OFF)).toBeInTheDocument();
    act(() => useAppStore.getState().setSessionEndedReason(null));
    expect(useAppStore.getState().vpnEndedWithSignIn).toBeNull();
    // Login can be on the screen a moment before it listens to the store.
    await waitFor(() => expect(screen.queryByText(BOTH_OFF)).not.toBeInTheDocument());
  });
});
