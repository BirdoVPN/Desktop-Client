/**
 * MR-3300: when the server ends a sign-in it names why (the refresh's 401), and
 * Rust passes the code on with `session-expired`, after its teardown. Through
 * the whole app: by then nobody is signed in here any more (the command that
 * met the 401 signed out, or the app has only just started), and Login still
 * says why. An ordinary expiry reads as before.
 *
 * Run: npx vitest run src/__tests__/SignedOutReason.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import { useAppStore } from '@/store/app-store';
import { resetSessionData } from '@/session/session-data';
import { CONSENT_VERSION } from '@/lib/consent';
import {
  SESSION_EXPIRED_COPY,
  SIGNED_OUT_DEVICE_CONFLICT_COPY,
  SIGNED_OUT_SESSION_LIMIT_COPY,
  VPN_ENDED_WITH_SIGN_IN_COPY,
} from '@/lib/errors';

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
async function emit(name: string, payload?: unknown) {
  await act(async () => {
    handlers.get(name)?.forEach((cb) => cb({ payload }));
  });
}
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
/** Whether the app starts with a stored session that works. */
let signedInAtStart: boolean;
/** Whether the server has ended it since: the next read is refused. */
let endedSince: boolean;

beforeEach(() => {
  handlers.clear();
  resetSessionData();
  signedInAtStart = true;
  endedSince = false;
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'check_biometric_available':
        return { available: false, enabled: false, method: 'none' };
      case 'get_auth_state':
        return {
          is_authenticated: signedInAtStart,
          email: signedInAtStart ? 'me@example.com' : null,
          account_id: null,
          plan: null,
        };
      case 'get_subscription_status':
        if (endedSince) {
          throw { code: 'session_expired', message: 'Refresh rejected', retryable: false, retry_after_secs: null };
        }
        return { plan: 'RECON', status: 'active' };
      case 'get_vpn_status':
        return { state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null };
      case 'get_servers':
        return [];
      default:
        return null;
    }
  });
  useAppStore.getState().logout();
  useAppStore.setState({
    notice: null,
    sessionEndedReason: null,
    vpnEndedWithSignIn: null,
    acceptedConsentVersion: CONSENT_VERSION,
  });
});

const CASES = [
  ['signed_out_session_limit', SIGNED_OUT_SESSION_LIMIT_COPY],
  ['signed_out_device_conflict', SIGNED_OUT_DEVICE_CONFLICT_COPY],
] as const;

describe('Login says why the server ended the sign-in (MR-3300)', () => {
  it.each(CASES)('after the command that met the 401 has signed out: %s', async (reason, sentence) => {
    endedSince = true;
    render(<App />);
    // The first subscription read is refused, and the UI signs out as expired.
    expect(await screen.findByText(SESSION_EXPIRED_COPY)).toBeInTheDocument();
    expect(useAppStore.getState().isAuthenticated).toBe(false);

    await emit('session-expired', { reason });
    expect(await screen.findByText(sentence)).toBeInTheDocument();
    expect(screen.queryByText(SESSION_EXPIRED_COPY)).not.toBeInTheDocument();
  });

  it.each(CASES)('at a start whose stored session the server refuses: %s', async (reason, sentence) => {
    signedInAtStart = false;
    render(<App />);
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    expect(screen.queryByText(sentence)).not.toBeInTheDocument();

    await emit('session-expired', { reason });
    expect(await screen.findByText(sentence)).toBeInTheDocument();
  });

  // The same event says that the VPN and the kill switch ended with the sign-in.
  it.each(CASES)('beside what ended with the sign-in: %s', async (reason, sentence) => {
    signedInAtStart = false;
    render(<App />);
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();

    await emit('session-expired', { reason, vpnEnded: true, killSwitchEnded: true });
    expect(await screen.findByText(sentence)).toBeInTheDocument();
    expect(screen.getByText(VPN_ENDED_WITH_SIGN_IN_COPY.vpn_and_kill_switch)).toBeInTheDocument();
  });

  it('an ordinary expiry, or a code this build does not know, reads as before', async () => {
    signedInAtStart = false;
    render(<App />);
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    for (const reason of ['expired', 'signed_out_something_new']) {
      // Nobody signed in: nothing to say.
      await emit('session-expired', { reason });
      expect(useAppStore.getState().sessionEndedReason).toBeNull();
    }
    act(() => useAppStore.setState({ isAuthenticated: true }));
    await emit('session-expired', { reason: 'signed_out_something_new' });
    expect(await screen.findByText(SESSION_EXPIRED_COPY)).toBeInTheDocument();
  });
});
