/**
 * After a deletion that leaves store subscriptions billing, the user is told
 * which ones, until they close the notice. The session is over by then: a
 * request when the window gets the focus back, another tab or the biometric
 * cover must not take the notice away, and Login must not say "expired".
 *
 * Against the real App and the real store.
 *
 * Run: npx vitest run src/__tests__/StillBillingAfterDeletion.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import { CONSENT_VERSION } from '@/lib/consent';
import { SESSION_EXPIRED_COPY } from '@/lib/errors';
import { resetSessionData } from '@/session/session-data';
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
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(false),
  requestPermission: vi.fn().mockResolvedValue('denied'),
  sendNotification: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const store = () => useAppStore.getState();

const BOTH = ['Apple App Store', 'Google Play'];
const CONFIRMED = { storeSubscriptionsStillBilling: BOTH, alreadyDeleted: false };
/** What the server says before the deletion about the stores. */
let preflight: { storeSubscriptionsStillBilling: string[] } | null;
/** What Rust answers to the deletion. */
let deletion: () => Promise<unknown>;
/** The server has deleted the account: Rust has no session for a request. */
let deleted: boolean;
let biometric: { available: boolean; enabled: boolean; method: string };

const emit = (name: string, payload: unknown = null) =>
  act(async () => {
    handlers.get(name)?.forEach((cb) => cb({ payload }));
  });
const focusWindow = () =>
  act(async () => {
    window.dispatchEvent(new Event('focus'));
  });
/** Screens change with an animation. */
const shown = (text: string) => screen.findByText(text, undefined, { timeout: 5000 });

beforeEach(() => {
  handlers.clear();
  deleted = false;
  preflight = null;
  biometric = { available: false, enabled: false, method: 'none' };
  deletion = async () => {
    deleted = true;
    return CONFIRMED;
  };
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'check_biometric_available':
        return biometric;
      case 'authenticate_biometric':
        return true;
      case 'get_auth_state':
        return { is_authenticated: true, email: 'me@example.com', account_id: null, plan: null };
      case 'deletion_preflight':
        return preflight;
      case 'delete_account':
        return deletion();
      case 'list_pending_changes':
      case 'get_servers':
      case 'get_subscription_status':
        if (deleted) {
          throw { code: 'session_expired', message: 'no session', retryable: false, retry_after_secs: null };
        }
        return cmd === 'get_subscription_status' ? null : [];
      default:
        return null;
    }
  });
  store().logout();
  store().setSessionEndedReason(null);
  resetSessionData();
  useAppStore.setState({
    acceptedConsentVersion: CONSENT_VERSION,
    settings: { ...defaultSettings },
    notice: null,
    stillBilling: null,
  });
});
afterEach(cleanup);

/** The app, signed in, with the deletion sent from Profile. */
async function deleteTheAccount() {
  render(<App />);
  await waitFor(() => expect(store().isAuthenticated).toBe(true));
  act(() => store().setTab('profile'));
  await userEvent.click(await screen.findByRole('button', { name: /delete account/i }, { timeout: 5000 }));
  await userEvent.type(await screen.findByPlaceholderText('••••••••'), 'hunter2');
  await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
}

/** On Login, with both stores named and nothing about an expired session. */
async function said() {
  await shown('Welcome Back');
  expect(await shown('Google Play')).toBeInTheDocument();
  expect(screen.getByText('Apple App Store')).toBeInTheDocument();
  expect(screen.queryByText(SESSION_EXPIRED_COPY)).not.toBeInTheDocument();
}

describe('a deletion that leaves store subscriptions billing', () => {
  it.each<[string, () => Promise<void>]>([
    ['the window gets the focus back', focusWindow],
    ['the window comes back from the tray', () => emit('app-shown')],
    ['a link opens another tab', () => emit('deep-link', 'birdo://settings')],
    ['Rust says that the session has ended', () => emit('session-expired', { reason: 'expired' })],
  ])('is still said after %s', async (_what, happens) => {
    await deleteTheAccount();
    await shown('Google Play');
    await happens();
    await said();
  });

  it.each<[string, () => Promise<void>]>([
    ['OK', () => userEvent.click(screen.getByRole('button', { name: 'OK' }))],
    ['Escape', async () => void (await userEvent.keyboard('{Escape}'))],
  ])('%s closes the notice, and Login is under it', async (_how, close) => {
    await deleteTheAccount();
    await said();
    await close();
    await waitFor(() => expect(screen.queryByText('Google Play')).not.toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(store().stillBilling).toBeNull();
  });

  it('is not closed by a Return typed once more', async () => {
    await deleteTheAccount();
    await said();
    await userEvent.keyboard('{Enter}');
    expect(store().stillBilling).toEqual(BOTH);
  });

  it('names the stores known before when the answer was lost and the retry finds no account', async () => {
    preflight = { storeSubscriptionsStillBilling: BOTH };
    deletion = async () => {
      throw { code: 'server_unavailable', message: 'lost', retryable: true, retry_after_secs: null };
    };
    await deleteTheAccount();
    deletion = async () => {
      deleted = true;
      return { storeSubscriptionsStillBilling: [], alreadyDeleted: true };
    };
    const again = await screen.findByRole('button', { name: /delete my account/i });
    await waitFor(() => expect(again).toBeEnabled());
    await userEvent.click(again);
    await said();
  });

  it('is there again after the biometric cover', async () => {
    await deleteTheAccount();
    await said();
    biometric = { available: true, enabled: true, method: 'windows_hello' };
    await emit('app-hidden');
    await shown('BirdoVPN is locked');
    expect(screen.queryByText('Google Play')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    await said();
  });

  it('a request that met the end of the session first: "expired" goes when the answer is here', async () => {
    let confirm = () => {};
    deletion = () => {
      deleted = true;
      return new Promise((resolve) => {
        confirm = () => resolve(CONFIRMED);
      });
    };
    await deleteTheAccount();
    await focusWindow();
    expect(await shown(SESSION_EXPIRED_COPY)).toBeInTheDocument();
    await act(async () => confirm());
    await said();
  });
});
