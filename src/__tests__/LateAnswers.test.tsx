/**
 * An answer belongs to the session that asked for it. One that arrives after
 * that session has ended is dropped: it says nothing about the account that is
 * signed in then (`lib/asking-session.ts`).
 *
 * Every test here lets one account ask, ends its session, signs the next one
 * in, and only then hands over the answer.
 *
 * Run: npx vitest run src/__tests__/LateAnswers.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import { Profile } from '@/screens/Profile';
import {
  ReplaceAccountNumberDialog,
  type RotationStep,
} from '@/screens/profile/ReplaceAccountNumberDialog';
import { CONSENT_VERSION } from '@/lib/consent';
import { parseServers } from '@/lib/ipc';
import { command } from '@/session/command';
import { endSession } from '@/session/session';
import { loadServers, loadSubscription, loadUsage, resetSessionData } from '@/session/session-data';
import { connectToServer, switchToServer } from '@/session/vpn-actions';
import { defaultSettings, useAppStore } from '@/store/app-store';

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
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(false),
  requestPermission: vi.fn().mockResolvedValue('denied'),
  sendNotification: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const store = () => useAppStore.getState();

interface Asked {
  resolve: (answer: unknown) => void;
  reject: (error: unknown) => void;
}
/** Commands whose requests wait for the test to answer them, and those requests. */
const held = new Map<string, Asked[]>();
/** What the other commands answer at once. */
let answers: Record<string, unknown>;

const hold = (cmd: string) => held.set(cmd, []);
const asked = (cmd: string) => held.get(cmd) ?? [];
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
/** Hand over the answer to the first request, and let the app act on it. */
const answerFirst = (cmd: string, answer: unknown) =>
  act(async () => {
    asked(cmd)[0].resolve(answer);
  });

const refusal = (code: string) => ({ code, message: code, retryable: false, retry_after_secs: null });
const rawServer = (id: string) => ({
  id,
  name: `Node ${id}`,
  country: 'Germany',
  countryCode: 'DE',
  city: 'Frankfurt',
  load: 10,
  isOnline: true,
  accessible: true,
});
const [serverA, serverB] = parseServers([rawServer('a'), rawServer('b')]);

function signIn(who: 'a' | 'b') {
  const email = `${who}@example.com`;
  act(() =>
    useAppStore.setState({
      isAuthenticated: true,
      sessionEndedReason: null,
      userEmail: email,
      account: { ...store().account, email },
    }),
  );
}

/** What Rust and the session controller do when a session ends. */
function signOut() {
  act(() => {
    endSession('expired');
    resetSessionData();
  });
}

function nextAccount() {
  signOut();
  signIn('b');
}

beforeEach(() => {
  held.clear();
  answers = { check_biometric_available: { available: false, enabled: false, method: 'none' } };
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation((cmd: string) => {
    const requests = held.get(cmd);
    if (requests) return new Promise((resolve, reject) => requests.push({ resolve, reject }));
    // An older server: nothing to say before a deletion.
    if (cmd === 'deletion_preflight') return Promise.reject('Not Found');
    return Promise.resolve(answers[cmd] ?? null);
  });
  store().logout();
  resetSessionData();
  useAppStore.setState({
    acceptedConsentVersion: CONSENT_VERSION,
    settings: { ...defaultSettings },
    commandError: null,
    tab: 'home',
    notice: null,
  });
  signIn('a');
});
afterEach(cleanup);

describe.each([
  {
    what: 'the plan',
    cmd: 'get_subscription_status',
    load: () => loadSubscription(),
    again: () => loadSubscription(true),
    ofA: { plan: 'sovereign', status: 'active' },
    ofB: { plan: 'operative', status: 'active' },
    shown: () => store().account.plan,
    status: () => store().planStatus,
    nothing: null,
    forB: 'OPERATIVE',
  },
  {
    what: 'the servers',
    cmd: 'get_servers',
    load: () => loadServers(),
    again: () => loadServers(true),
    ofA: [rawServer('a')],
    ofB: [rawServer('b')],
    shown: () => store().servers.map((s) => s.id).join(),
    status: () => store().serversStatus,
    nothing: '',
    forB: 'b',
  },
  {
    what: 'the usage',
    cmd: 'get_usage_stats',
    load: () => loadUsage(),
    again: () => loadUsage(),
    ofA: { bandwidthUsedGb: 7 },
    ofB: { bandwidthUsedGb: 3 },
    shown: () => store().usage?.bandwidthUsedGb ?? null,
    status: () => store().usageStatus,
    nothing: null,
    forB: 3,
  },
])('$what of the session that asked', ({ cmd, load, again, ofA, ofB, shown, status, nothing, forB }) => {
  beforeEach(() => {
    hold(cmd);
  });

  it('is not shown in the next session, whose own request goes on', async () => {
    const late = load();
    nextAccount();
    const own = load();
    expect(asked(cmd)).toHaveLength(2);

    asked(cmd)[0].resolve(ofA);
    await late;
    expect(shown()).toBe(nothing);
    expect(status()).toBe('loading');
    // Still the one under way: nobody asks a third time.
    void load();
    expect(asked(cmd)).toHaveLength(2);

    asked(cmd)[1].resolve(ofB);
    await own;
    expect(shown()).toBe(forB);
    expect(status()).toBe('ready');
  });

  it('is asked for again once its answer is here', async () => {
    const first = load();
    asked(cmd)[0].resolve(ofA);
    await first;
    void again();
    expect(asked(cmd)).toHaveLength(2);
  });

  it('is not an error of the next session when it fails', async () => {
    const late = load();
    nextAccount();
    void load();
    asked(cmd)[0].reject(new Error('offline'));
    await late;
    expect(status()).toBe('loading');
  });

  it("does not stand in for the next session's own when it arrives before the sign-in", async () => {
    const late = load();
    signOut();
    asked(cmd)[0].resolve(ofA);
    await late;
    expect(shown()).toBe(nothing);
    expect(status()).toBe('idle');

    signIn('b');
    void load();
    expect(asked(cmd)).toHaveLength(2);
  });
});

describe('a refusal that says the session has expired', () => {
  const EXPIRED = refusal('session_expired');
  beforeEach(() => {
    hold('list_port_forwards');
  });

  it('ends the session that asked', async () => {
    const request = command('list_port_forwards');
    asked('list_port_forwards')[0].reject(EXPIRED);
    await expect(request).rejects.toMatchObject({ code: 'session_expired' });
    expect(store().isAuthenticated).toBe(false);
    expect(callsTo('end_expired_session')).toHaveLength(1);
  });

  it('does not end the next one', async () => {
    const late = command('list_port_forwards');
    nextAccount();
    asked('list_port_forwards')[0].reject(EXPIRED);
    await expect(late).rejects.toMatchObject({ code: 'cancelled' });
    expect(store().isAuthenticated).toBe(true);
    expect(callsTo('end_expired_session')).toHaveLength(0);
  });
});

describe('a connect that finds the session expired (MR-3618)', () => {
  it.each([
    ['a connect', () => connectToServer(serverB)],
    ['a change of server', () => switchToServer(serverB)],
  ])('%s leaves no error and no server for the next sign-in', async (_what, dial) => {
    hold('connect_vpn');
    store().setCurrentServer(serverA);
    const request = dial();
    asked('connect_vpn')[0].reject(refusal('session_expired'));
    expect(await request).toBe(false);
    expect(store().isAuthenticated).toBe(false);
    expect(store().sessionEndedReason).toBe('expired');
    signIn('b');
    expect(store().commandError).toBeNull();
    expect(store().currentServer).toBeNull();
  });
});

describe('a connect of the session that asked', () => {
  beforeEach(() => {
    hold('connect_vpn');
  });

  it("does not become the next session's last server", async () => {
    const late = connectToServer(serverA);
    nextAccount();
    asked('connect_vpn')[0].resolve(null);
    expect(await late).toBe(false);
    expect(store().lastServerId).toBeNull();
  });

  it('does not show its error in the next session', async () => {
    const late = connectToServer(serverA);
    nextAccount();
    asked('connect_vpn')[0].reject(refusal('server_error'));
    expect(await late).toBe(false);
    expect(store().commandError).toBeNull();
  });

  it('does not put its server back on the card when a switch fails', async () => {
    store().setCurrentServer(serverA);
    const late = switchToServer(serverB);
    nextAccount();
    asked('connect_vpn')[0].reject(refusal('server_error'));
    expect(await late).toBe(false);
    expect(store().currentServer).toBeNull();
  });
});

describe('the identity the app asks for again', () => {
  const advance = (ms: number) =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    ['names somebody', { is_authenticated: true, email: 'a@example.com', account_id: 'acct-a', plan: null }],
    ['says that nobody is signed in', { is_authenticated: false, email: null, account_id: null, plan: null }],
  ])('leaves the next session alone when it %s', async (_what, answer) => {
    // Signed in, but the profile could not be read: the app asks again later.
    act(() => useAppStore.setState({ userEmail: null, account: { ...store().account, email: null } }));
    answers.get_auth_state = { is_authenticated: true, email: null, account_id: null, plan: null };
    render(<App />);
    await advance(1_000);
    expect(callsTo('get_auth_state')).toHaveLength(1);
    hold('get_auth_state');
    await advance(4_000);
    expect(asked('get_auth_state')).toHaveLength(1);

    nextAccount();
    await answerFirst('get_auth_state', answer);
    expect(store().isAuthenticated).toBe(true);
    expect(store().userEmail).toBe('b@example.com');
    expect(store().account.email).toBe('b@example.com');
    expect(store().account.accountId).toBeNull();
  });
});

describe('Profile', () => {
  it('saves no export once the session that asked for it has ended', async () => {
    const createObjectURL = vi.fn(() => 'blob:export');
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    hold('export_user_data');
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /export my data/i }));
    expect(asked('export_user_data')).toHaveLength(1);
    nextAccount();
    await answerFirst('export_user_data', { email: 'a@example.com' });
    expect(createObjectURL).not.toHaveBeenCalled();
  });

  describe('a deletion', () => {
    const deleted = (alreadyDeleted: boolean) => ({ storeSubscriptionsStillBilling: [], alreadyDeleted });
    const askForDeletion = async () => {
      hold('delete_account');
      render(<Profile />);
      await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
      await userEvent.type(await screen.findByPlaceholderText('••••••••'), 'hunter2');
      await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
      expect(asked('delete_account')).toHaveLength(1);
    };

    it.each([
      ['confirmed', deleted(false)],
      ['confirmed, with a store that goes on billing,', { ...deleted(false), storeSubscriptionsStillBilling: ['Google Play'] }],
      ['found done already', deleted(true)],
    ])('%s after the next sign-in does not sign that account out', async (_what, answer) => {
      await askForDeletion();
      nextAccount();
      await answerFirst('delete_account', answer);
      expect(store().isAuthenticated).toBe(true);
      expect(store().sessionEndedReason).toBeNull();
      // Not that account's subscription: nothing about it is said there.
      expect(store().stillBilling).toBeNull();
      expect(callsTo('logout')).toHaveLength(0);
    });

    it('found done already is still said on the sign-in screen', async () => {
      await askForDeletion();
      signOut();
      expect(store().sessionEndedReason).toBe('expired');
      await answerFirst('delete_account', deleted(true));
      expect(store().sessionEndedReason).toBe('deleted');
    });
  });
});

describe('a new account number', () => {
  const NEW_NUMBER = '777788889999000011112222';
  const step = (newNumber: string | null): RotationStep => ({
    refusal: null,
    newNumber,
    expiresInSeconds: null,
    retryAfterSecs: null,
  });
  const askForReplacement = async () => {
    answers.rotate_anonymous_number_prepare = step(NEW_NUMBER);
    hold('rotate_anonymous_number_confirm');
    hold('get_auth_state');
    render(<ReplaceAccountNumberDialog open hasPassword={false} onDismiss={() => {}} />);
    await userEvent.type(screen.getByLabelText('Current account number'), '111122223333444455556666');
    await userEvent.click(screen.getByRole('button', { name: 'Get a new number' }));
    await screen.findByTestId('new-account-number');
    await userEvent.click(screen.getByRole('checkbox', { name: "I've saved it" }));
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await userEvent.type(await screen.findByLabelText('New account number'), NEW_NUMBER);
    await userEvent.click(screen.getByRole('button', { name: 'Replace number' }));
    expect(asked('rotate_anonymous_number_confirm')).toHaveLength(1);
  };

  it('confirmed after the next sign-in asks nothing about that account', async () => {
    await askForReplacement();
    nextAccount();
    await answerFirst('rotate_anonymous_number_confirm', step(null));
    expect(asked('get_auth_state')).toHaveLength(0);
  });

  it('is not written into the next account', async () => {
    await askForReplacement();
    await answerFirst('rotate_anonymous_number_confirm', step(null));
    await waitFor(() => expect(asked('get_auth_state')).toHaveLength(1));
    nextAccount();
    await answerFirst('get_auth_state', {
      is_authenticated: true,
      email: null,
      account_id: 'acct-a',
      plan: null,
      is_anonymous: true,
      account_number: NEW_NUMBER,
    });
    expect(store().account.accountNumber).toBeNull();
    expect(store().account.accountId).toBeNull();
  });
});
