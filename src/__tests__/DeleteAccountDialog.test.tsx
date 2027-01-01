/**
 * In-app account deletion (audit 2026-09-29: C-2 / P0-6, A-8 / C-9).
 *
 * - The store-billing warning is shown BEFORE the user confirms.
 * - The dialog never disconnects the VPN itself: the Rust command does, only
 *   after the server confirmed (second-pass #15). A refusal leaves it up.
 * - A server refusal is SHOWN (by its error code: a wrong password reads
 *   "Incorrect password. Please try again.", never Rust's raw text — W2-012)
 *   and signs nobody out.
 * - Store subscriptions the server reports as still billing are listed after
 *   a confirmed deletion, and every way out of that notice signs out.
 *
 * Run: npx vitest run src/__tests__/DeleteAccountDialog.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import {
  Profile,
  PREFLIGHT_WEB_CANCELLED,
  STORE_BILLING_WARNING,
  preflightStoreWarning,
} from '@/screens/Profile';
import type { ConnectionState } from '@/store/app-store';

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

const logout = vi.fn();
const setAuthenticated = vi.fn();
const setConnectionState = vi.fn();
const setSessionEndedReason = vi.fn();
const mockStoreState = {
  isAuthenticated: true,
  setSessionEndedReason,
  connectionState: 'connected' as ConnectionState,
  account: {
    email: 'user@example.com',
    plan: 'OPERATIVE',
    accountId: 'acct',
    maxDevices: 5,
    activeDevices: 1,
    expiresAt: null,
    bandwidthUsed: 0,
    bandwidthLimit: 0,
    status: 'active',
    hasPassword: true,
  },
  userEmail: 'user@example.com',
  setAccount: vi.fn(),
  logout,
  setAuthenticated,
  pushRoute: vi.fn(),
  setConnectionState,
  setCurrentServer: vi.fn(),
  setVpnIp: vi.fn(),
};
vi.mock('@/store/app-store', () => {
  const useAppStore = vi.fn((selector) => selector(mockStoreState));
  (useAppStore as unknown as { getState: () => typeof mockStoreState }).getState = () =>
    mockStoreState;
  return { useAppStore };
});
vi.mock('zustand/react/shallow', () => ({ useShallow: (fn: unknown) => fn }));

const mockedInvoke = vi.mocked(invoke);
let deleteResult: () => Promise<unknown>;
let preflightResult: () => Promise<unknown>;

beforeEach(() => {
  mockedInvoke.mockReset();
  logout.mockReset();
  setAuthenticated.mockReset();
  setConnectionState.mockReset();
  setSessionEndedReason.mockReset();
  mockStoreState.isAuthenticated = true;
  mockStoreState.connectionState = 'connected';
  deleteResult = () => Promise.resolve({ storeSubscriptionsStillBilling: [] });
  // Default: the preflight has nothing to say (an older backend answers 404).
  preflightResult = () => Promise.reject('Not Found');
  mockedInvoke.mockImplementation((cmd: string) => {
    if (cmd === 'delete_account') return deleteResult();
    if (cmd === 'deletion_preflight') return preflightResult();
    return Promise.resolve(undefined);
  });
});

async function openAndConfirm() {
  render(<Profile />);
  await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
  expect(screen.getByText(STORE_BILLING_WARNING)).toBeInTheDocument();
  await userEvent.type(screen.getByPlaceholderText('••••••••'), 'hunter2');
  await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
}

/** The v2 rejection for a wrong password (contract WINDOWS-IPC-V2 §2). */
const WRONG_PASSWORD = {
  code: 'invalid_credentials',
  message: 'Incorrect password',
  retryable: true,
  retry_after_secs: null,
};

const calls = () => mockedInvoke.mock.calls.map(([cmd]) => cmd);

describe('Delete account dialog', () => {
  it('warns that store subscriptions are not cancelled, before anything is sent', async () => {
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
    expect(STORE_BILLING_WARNING).toMatch(/does not cancel an App Store or Google Play subscription/);
    expect(STORE_BILLING_WARNING).toMatch(/web subscription bought on birdo\.app is cancelled automatically/);
    expect(screen.getByText(STORE_BILLING_WARNING)).toBeInTheDocument();
    expect(calls()).not.toContain('delete_account');
  });

  it('shows the tunnel as down only after the server confirmed the deletion', async () => {
    await openAndConfirm();
    await waitFor(() => expect(calls()).toContain('logout'));
    // Second-pass #15: the Rust delete_account disconnects between the 2xx and
    // clearing local state; the dialog must not disconnect before asking.
    expect(calls()).not.toContain('disconnect_vpn');
    expect(mockedInvoke).toHaveBeenCalledWith('delete_account', {
      request: { password: 'hunter2' },
    });
    expect(setConnectionState).toHaveBeenCalledWith('disconnected');
    expect(logout).toHaveBeenCalled();
  });

  it('a refused deletion leaves the VPN connected', async () => {
    deleteResult = () => Promise.reject(WRONG_PASSWORD);
    await openAndConfirm();
    await screen.findByText('Incorrect password. Please try again.');
    expect(calls()).not.toContain('disconnect_vpn');
    expect(setConnectionState).not.toHaveBeenCalled();
  });

  it('shows the server refusal and signs nobody out', async () => {
    deleteResult = () => Promise.reject(WRONG_PASSWORD);
    await openAndConfirm();
    expect(await screen.findByText('Incorrect password. Please try again.')).toBeInTheDocument();
    expect(calls()).not.toContain('logout');
    expect(logout).not.toHaveBeenCalled();
  });

  it('never shows a legacy raw error string; an unclassified refusal gets a sentence about deleting', async () => {
    deleteResult = () => Promise.reject('Account deletion failed: HTTP 502 from api');
    await openAndConfirm();
    expect(
      await screen.findByText("Couldn't delete your account. Please try again."),
    ).toBeInTheDocument();
    expect(screen.queryByText(/HTTP 502/)).not.toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
  });

  it('a 2xx Rust could not read as a deletion asks for a retry and changes nothing (MR-2370)', async () => {
    // What `delete_account` rejects with when the answer's body did not
    // confirm the deletion: `server_error`, before anything local is touched.
    deleteResult = () =>
      Promise.reject({
        code: 'server_error',
        message:
          'Account deletion failed: Failed to parse response: an unreadable answer to the ' +
          'deletion; nothing is assumed deleted',
        retryable: true,
        retry_after_secs: null,
      });
    await openAndConfirm();
    expect(
      await screen.findByText('Something went wrong on our side. Please try again in a moment.'),
    ).toBeInTheDocument();
    expect(screen.queryByText(/unreadable answer/)).not.toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
    expect(setConnectionState).not.toHaveBeenCalled();
    // The dialog stays open with the password kept: the retry is one click.
    const retry = screen.getByRole('button', { name: /delete my account/i });
    expect(retry).toBeEnabled();
    deleteResult = () => Promise.resolve({ storeSubscriptionsStillBilling: [] });
    await userEvent.click(retry);
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'delete_account')).toHaveLength(2);
  });

  it('a retry that finds the account already deleted signs out and says so, never "wrong password" (MR-2483)', async () => {
    deleteResult = () =>
      Promise.reject({
        code: 'server_error',
        message:
          'Account deletion failed: Failed to parse response: an unreadable answer to the ' +
          'deletion; nothing is assumed deleted',
        retryable: true,
        retry_after_secs: null,
      });
    await openAndConfirm();
    await screen.findByText('Something went wrong on our side. Please try again in a moment.');
    // The retry met an account that is gone (the API's own 404, or a session
    // that went with it): Rust cleared everything as for a confirmed deletion.
    deleteResult = () =>
      Promise.resolve({ storeSubscriptionsStillBilling: [], alreadyDeleted: true });
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() => expect(setSessionEndedReason).toHaveBeenCalledWith('deleted'));
    expect(logout).toHaveBeenCalledTimes(1);
    expect(setConnectionState).toHaveBeenCalledWith('disconnected');
    expect(screen.queryByText(/incorrect password/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/session has expired/i)).not.toBeInTheDocument();
    // Rust signed out already: Profile's onDeleted (a second `logout`) is not run.
    expect(mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'logout')).toHaveLength(0);
  });

  it('a retry that meets a 404 not from the API stays a retry, never "deleted" (MR-2483 review L1)', async () => {
    deleteResult = () =>
      Promise.reject({
        code: 'server_error',
        message:
          'Account deletion failed: Failed to parse response: an unreadable answer to the ' +
          'deletion; nothing is assumed deleted',
        retryable: true,
        retry_after_secs: null,
      });
    await openAndConfirm();
    await screen.findByText('Something went wrong on our side. Please try again in a moment.');
    // The retry met an HTML or empty 404 (the same responder as the unreadable
    // 2xx, not the API): Rust answers with an error and has touched nothing.
    deleteResult = () =>
      Promise.reject({
        code: 'server_unavailable',
        message: 'Account deletion failed: Not found',
        retryable: true,
        retry_after_secs: null,
      });
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    expect(
      await screen.findByText("Couldn't delete your account. Please try again."),
    ).toBeInTheDocument();
    expect(setSessionEndedReason).not.toHaveBeenCalled();
    expect(logout).not.toHaveBeenCalled();
    expect(setConnectionState).not.toHaveBeenCalled();
    expect(calls()).not.toContain('logout');
    // Still open, password kept: the next retry is one click.
    expect(screen.getByRole('button', { name: /delete my account/i })).toBeEnabled();
    expect(mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'delete_account')).toHaveLength(2);
  });

  it('a confirmed deletion is not reported as already deleted (MR-2483)', async () => {
    deleteResult = () =>
      Promise.resolve({ storeSubscriptionsStillBilling: [], alreadyDeleted: false });
    await openAndConfirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(setSessionEndedReason).not.toHaveBeenCalled();
    expect(mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'logout')).toHaveLength(1);
  });

  it('lists store subscriptions still billing, and OK finishes the sign-out', async () => {
    deleteResult = () =>
      Promise.resolve({ storeSubscriptionsStillBilling: ['Apple App Store', 'Google Play'] });
    await openAndConfirm();
    expect(await screen.findByText('Apple App Store')).toBeInTheDocument();
    expect(screen.getByText('Google Play')).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: /^ok$/i }));
    await waitFor(() => expect(logout).toHaveBeenCalled());
  });

  it('Escape on the notice also signs out rather than stranding a deleted account', async () => {
    deleteResult = () => Promise.resolve({ storeSubscriptionsStillBilling: ['Google Play'] });
    await openAndConfirm();
    await screen.findByText('Google Play');
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(logout).toHaveBeenCalled());
  });

  it('names the stores the preflight reports, before anything is sent', async () => {
    preflightResult = () =>
      Promise.resolve({
        storeSubscriptionsStillBilling: ['Google Play'],
        webSubscriptionWillBeCancelled: true,
      });
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
    expect(await screen.findByText(preflightStoreWarning(['Google Play']))).toBeInTheDocument();
    expect(screen.getByText(PREFLIGHT_WEB_CANCELLED)).toBeInTheDocument();
    expect(screen.queryByText(STORE_BILLING_WARNING)).not.toBeInTheDocument();
    expect(calls()).toContain('deletion_preflight');
    expect(calls()).not.toContain('delete_account');
  });

  it('a failed preflight keeps the static warning and never blocks the deletion', async () => {
    preflightResult = () => Promise.reject('Service temporarily unavailable');
    await openAndConfirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(mockedInvoke).toHaveBeenCalledWith('delete_account', {
      request: { password: 'hunter2' },
    });
  });

  it('tolerates a backend that returns nothing', async () => {
    deleteResult = () => Promise.resolve(null);
    await openAndConfirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
  });
});

/** Account API contract 2026-10-01, item 85: deletion on an account with 2FA. */
describe('Delete account dialog: two-factor accounts', () => {
  const refusal = (code: string, extra: Record<string, unknown> = {}) => ({
    code,
    message: 'x',
    retryable: true,
    retry_after_secs: null,
    ...extra,
  });
  const deleteCalls = () => mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'delete_account');

  it('asks for the code when the server requires it, then deletes with it', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();

    const field = await screen.findByLabelText('Two-factor code');
    expect(field).toHaveFocus();
    expect(screen.getByText('Enter the 6-digit code from your authenticator, or a backup code')).toBeInTheDocument();
    // Nothing happened yet: no tunnel change, nobody signed out.
    expect(setConnectionState).not.toHaveBeenCalled();
    expect(logout).not.toHaveBeenCalled();
    // The code is required before the retry can be sent.
    expect(screen.getByRole('button', { name: /delete my account/i })).toBeDisabled();

    await userEvent.type(field, '123456');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[1][1]).toEqual({ request: { password: 'hunter2', two_factor_code: '123456' } });
  });

  it('accepts a backup code in the same field', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    await userEvent.type(await screen.findByLabelText('Two-factor code'), 'a1b2-c3d4-e5f6-0789');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[1][1]).toEqual({
      request: { password: 'hunter2', two_factor_code: 'a1b2-c3d4-e5f6-0789' },
    });
  });

  it('a wrong code says so and lets the user try again', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.reject(refusal('two_factor_invalid')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    const field = await screen.findByLabelText('Two-factor code');
    await userEvent.type(field, '000000');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    expect(
      await screen.findByText('That verification code is invalid or has expired. Please try again.'),
    ).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();

    await userEvent.clear(field);
    await userEvent.type(field, '654321');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[2][1]).toEqual({ request: { password: 'hunter2', two_factor_code: '654321' } });
  });

  it('a wrong password at the code step is shown on the password, not on the code', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.reject(refusal('invalid_credentials')),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    const code = await screen.findByLabelText('Two-factor code');
    await userEvent.type(code, '123456');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() =>
      expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Incorrect password. Please try again.'),
    );
    expect(code).toHaveAccessibleDescription('Enter the 6-digit code from your authenticator, or a backup code');
    expect(logout).not.toHaveBeenCalled();
  });

  it('too many attempts get the rate-limit copy, and nothing is deleted', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.reject(refusal('rate_limited', { retryable: true })),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    await userEvent.type(await screen.findByLabelText('Two-factor code'), '111111');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    expect(await screen.findByText('Too many attempts. Please wait a moment.')).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
    expect(setConnectionState).not.toHaveBeenCalled();
  });

  it('a code the server asks for again is an answer, not silence (REVIEW-WIN2-025)', async () => {
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.reject(refusal('two_factor_required')),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    const code = await screen.findByLabelText('Two-factor code');
    await userEvent.type(code, '123456');
    await userEvent.click(screen.getByRole('button', { name: /delete my account/i }));
    await waitFor(() =>
      expect(code).toHaveAccessibleDescription('Enter the 6-digit code from your authenticator app.'),
    );
    expect(logout).not.toHaveBeenCalled();
  });

  it('a 403 with no 2FA reason is not worded as a plan or a server (REVIEW-WIN2-025)', async () => {
    deleteResult = () => Promise.reject(refusal('subscription_required', { retryable: false }));
    await openAndConfirm();
    expect(await screen.findByText("Couldn't delete your account. Please try again.")).toBeInTheDocument();
    expect(screen.queryByText(/Upgrade to unlock/)).not.toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
  });

  it('a 403 that never came from BirdoVPN says what helps (MR-3169)', async () => {
    deleteResult = () => Promise.reject(refusal('request_blocked'));
    await openAndConfirm();
    expect(await screen.findByText(/refused the connection.*different network/)).toBeInTheDocument();
    expect(screen.queryByText(/Upgrade to unlock/)).not.toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
  });

  it('a blocked shared address says what helps (MR-3169)', async () => {
    deleteResult = () => Promise.reject(refusal('address_blocked'));
    await openAndConfirm();
    expect(await screen.findByText(/Try again later, or use a different network/)).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
  });

  it('an account without 2FA (or a server that predates it) never sees a code', async () => {
    await openAndConfirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(screen.queryByLabelText('Two-factor code')).not.toBeInTheDocument();
    expect(deleteCalls()[0][1]).toStrictEqual({ request: { password: 'hunter2' } });
  });
});

/**
 * MR-179 (owner 2026-11-13): a fresh re-auth before deletion. The preflight's
 * `stepUpFactors`, or a refusal by code, makes the dialog ask for the account
 * number (anonymous) or the e-mailed code (SSO); the retry carries the proof.
 */
describe('Delete account dialog: step-up (MR-179)', () => {
  const refusal = (code: string, extra: Record<string, unknown> = {}) => ({
    code,
    message: 'x',
    retryable: true,
    retry_after_secs: null,
    ...extra,
  });
  const deleteCalls = () => mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'delete_account');
  const NUMBER = '123456789012345678901234';
  let sendResult: () => Promise<unknown>;

  afterEach(() => {
    mockStoreState.account.hasPassword = true;
  });

  beforeEach(() => {
    sendResult = () => Promise.resolve({ sentTo: 'o***@example.com' });
    mockedInvoke.mockImplementation((cmd: string) => {
      if (cmd === 'delete_account') return deleteResult();
      if (cmd === 'deletion_preflight') return preflightResult();
      if (cmd === 'send_deletion_code') return sendResult();
      return Promise.resolve(undefined);
    });
  });

  const preflightWith = (stepUpFactors: string[], stepUpEnforced = true) => () =>
    Promise.resolve({
      storeSubscriptionsStillBilling: [],
      webSubscriptionWillBeCancelled: false,
      stepUpFactors,
      stepUpEnforced,
    });

  const openDialog = async () => {
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
  };
  const confirm = () => userEvent.click(screen.getByRole('button', { name: /delete my account/i }));

  it('an anonymous account (preflight says account_number) types its number, which is sent as digits', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['account_number']);
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    const field = await screen.findByLabelText('Account number');
    // Not enough yet: the retry needs the whole number.
    expect(screen.getByRole('button', { name: /delete my account/i })).toBeDisabled();
    await userEvent.type(field, '1234 5678 9012 3456 7890 1234');
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[0][1]).toEqual({ request: { password: 'DELETE', account_number: NUMBER } });
    mockStoreState.account.hasPassword = true;
  });

  it('a refusal for the number asks for it with no error line, then the retry sends it', async () => {
    mockStoreState.account.hasPassword = false;
    const answers = [
      () => Promise.reject(refusal('account_number_required')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await confirm();
    const field = await screen.findByLabelText('Account number');
    expect(field).not.toHaveAccessibleDescription('Enter your 24-digit account number to delete your account.');
    expect(logout).not.toHaveBeenCalled();
    await userEvent.type(field, NUMBER);
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[1][1]).toEqual({ request: { password: 'DELETE', account_number: NUMBER } });
    mockStoreState.account.hasPassword = true;
  });

  it('a wrong number says so under the number and lets the user try again', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['account_number']);
    const answers = [
      () => Promise.reject(refusal('account_number_invalid')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    const field = await screen.findByLabelText('Account number');
    await userEvent.type(field, '999999999999999999999999');
    await confirm();
    await waitFor(() =>
      expect(field).toHaveAccessibleDescription('That account number is not the number of this account.'),
    );
    expect(logout).not.toHaveBeenCalled();
    await userEvent.clear(field);
    await userEvent.type(field, NUMBER);
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    mockStoreState.account.hasPassword = true;
  });

  it('an SSO account (preflight says email_code) sends the code to its address, then deletes with it', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['email_code']);
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await userEvent.click(await screen.findByRole('button', { name: 'Email me a code' }));
    expect(mockedInvoke).toHaveBeenCalledWith('send_deletion_code');
    expect(await screen.findByText(/We emailed a code to o\*\*\*@example\.com/)).toBeInTheDocument();
    // The code field only appears once a code was sent; Delete waits for all 6 digits.
    const field = await screen.findByLabelText('Emailed code');
    expect(screen.getByRole('button', { name: /delete my account/i })).toBeDisabled();
    await userEvent.type(field, '654321');
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[0][1]).toEqual({ request: { password: 'DELETE', email_code: '654321' } });
    mockStoreState.account.hasPassword = true;
  });

  it('a wrong or expired e-mailed code says so, and a rate-limited send shows the rate-limit copy', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['email_code']);
    deleteResult = () => Promise.reject(refusal('email_code_invalid'));
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await userEvent.click(await screen.findByRole('button', { name: 'Email me a code' }));
    const field = await screen.findByLabelText('Emailed code');
    await userEvent.type(field, '111111');
    await confirm();
    await waitFor(() =>
      expect(field).toHaveAccessibleDescription('That code is not valid or has expired. Request a new code.'),
    );
    expect(logout).not.toHaveBeenCalled();

    sendResult = () => Promise.reject(refusal('rate_limited'));
    await userEvent.click(screen.getByRole('button', { name: 'Send a new code' }));
    await waitFor(() =>
      expect(field).toHaveAccessibleDescription('Too many attempts. Please wait a moment.'),
    );
    mockStoreState.account.hasPassword = true;
  });

  it('a refusal for the e-mailed code asks for it without an error line', async () => {
    mockStoreState.account.hasPassword = false;
    deleteResult = () => Promise.reject(refusal('email_code_required'));
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await confirm();
    expect(await screen.findByRole('button', { name: 'Email me a code' })).toBeInTheDocument();
    expect(screen.queryByText("Couldn't delete your account. Please try again.")).not.toBeInTheDocument();
    mockStoreState.account.hasPassword = true;
  });

  it('before the server enforces it, an SSO user with no code still deletes', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['email_code'], false);
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await screen.findByRole('button', { name: 'Email me a code' });
    // Optional: Delete is enabled with no code, and none is sent.
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(deleteCalls()[0][1]).toEqual({ request: { password: 'DELETE' } });
  });

  it('when enforced, Delete waits for the whole number', async () => {
    mockStoreState.account.hasPassword = false;
    preflightResult = preflightWith(['account_number'], true);
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await screen.findByLabelText('Account number');
    expect(screen.getByRole('button', { name: /delete my account/i })).toBeDisabled();
  });

  it('an Apple account with no address is told to use the iOS app', async () => {
    mockStoreState.account.hasPassword = false;
    deleteResult = () => Promise.reject(refusal('apple_reauth_required'));
    await openDialog();
    await userEvent.type(screen.getByPlaceholderText('DELETE'), 'DELETE');
    await confirm();
    expect(await screen.findByText(/open the BirdoVPN app on your iPhone/i)).toBeInTheDocument();
    expect(logout).not.toHaveBeenCalled();
  });

  it('a server that predates the step-up asks for nothing new and sends nothing new', async () => {
    // Default preflight: rejected, as an older backend answers.
    render(<Profile />);
    await userEvent.click(screen.getByRole('button', { name: /delete account/i }));
    await userEvent.type(screen.getByPlaceholderText('\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022'), 'hunter2');
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(screen.queryByLabelText('Account number')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Emailed code')).not.toBeInTheDocument();
    expect(deleteCalls()[0][1]).toStrictEqual({ request: { password: 'hunter2' } });
  });

  it('a password account keeps the password and the 2FA path, with no number or code asked', async () => {
    preflightResult = preflightWith(['password', 'two_factor']);
    const answers = [
      () => Promise.reject(refusal('two_factor_required')),
      () => Promise.resolve({ storeSubscriptionsStillBilling: [] }),
    ];
    deleteResult = () => answers.shift()!();
    await openAndConfirm();
    await userEvent.type(await screen.findByLabelText('Two-factor code'), '123456');
    await confirm();
    await waitFor(() => expect(logout).toHaveBeenCalled());
    expect(screen.queryByLabelText('Account number')).not.toBeInTheDocument();
    expect(deleteCalls()[1][1]).toEqual({ request: { password: 'hunter2', two_factor_code: '123456' } });
  });
});
