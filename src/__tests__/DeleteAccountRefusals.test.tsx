/**
 * Deleting the account: what the server asks for next, and where the dialog
 * says it. A refusal belongs under the field it is about: a wrong code under
 * the code, a wrong number under the number, everything else under the
 * password (or the typed DELETE). Under another field it sends the user to
 * correct what was right.
 *
 * `DeleteAccountDialog.test.tsx` has the ways through, `DeletionHold.test.tsx`
 * the 24-hour hold. Fake numbers only.
 *
 * Run: npx vitest run src/__tests__/DeleteAccountRefusals.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import {
  DeleteAccountDialog,
  HOLD_OFFER_CODE,
  HOLD_OFFER_NUMBER,
} from '@/screens/profile/DeleteAccountDialog';
import { clearHeldDeletion } from '@/lib/held-deletion';
import { useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
vi.mock('@/session/session', () => ({
  signOut: vi.fn(),
  expireSession: vi.fn(),
  endDeletedSession: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

const NUMBER = '123456789012345678901234';
const WRONG_CODE = 'That verification code is invalid or has expired. Please try again.';
const TOO_MANY = 'Too many attempts. Please wait a moment.';
const WRONG_PASSWORD = 'Incorrect password. Please try again.';
const NUMBER_HINT = 'Enter the 24-digit account number you signed up with';
const NUMBER_NEEDED = 'Enter your 24-digit account number to delete your account.';
const WRONG_NUMBER = 'That account number is not the number of this account.';
/** Said before a code was sent, and again as the refusal of a try without one. */
const CODE_NEEDED = 'Enter the code we emailed you to delete your account.';
const WRONG_EMAIL_CODE = 'That code is not valid or has expired. Request a new code.';
const OFFLINE = 'No internet connection. Check your network and try again.';
const COULD_NOT_DELETE = "Couldn't delete your account. Please try again.";

type Answer = () => Promise<unknown>;
const gives = (value: unknown): Answer => () => Promise.resolve(value);
const refuses = (code: string, message = 'raw text from Rust'): Answer => () =>
  Promise.reject({ code, message, retryable: true, retry_after_secs: null });
const NEVER: Answer = () => new Promise<never>(() => {});

/** The answers of each command, in order; the last one stays. */
let answers: Record<string, Answer[]>;

const onDismiss = vi.fn();
const onDeleted = vi.fn();

beforeEach(() => {
  clearHeldDeletion();
  onDismiss.mockReset();
  onDeleted.mockReset();
  answers = {};
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation((cmd: string) => {
    const mine = answers[cmd];
    if (!mine) return Promise.resolve(null);
    return (mine.length > 1 ? mine.shift()! : mine[0])();
  });
  useAppStore.getState().logout();
  useAppStore.setState({ isAuthenticated: true });
});
afterEach(cleanup);

/** Everything that has been answered by now reaches the screen. */
const settle = () =>
  act(async () => {
    for (let i = 0; i < 20; i += 1) await Promise.resolve();
  });

/** The dialog, once the server has said what it will ask for. */
async function open({
  hasPassword = false,
  factors = [],
  enforced = false,
  hold = false,
}: { hasPassword?: boolean; factors?: string[]; enforced?: boolean; hold?: boolean } = {}) {
  answers.deletion_preflight = [
    gives({
      storeSubscriptionsStillBilling: [],
      webSubscriptionWillBeCancelled: false,
      stepUpFactors: factors,
      stepUpEnforced: enforced,
      stepUpHoldAvailable: hold,
    }),
  ];
  render(
    <DeleteAccountDialog open hasPassword={hasPassword} onDismiss={onDismiss} onDeleted={onDeleted} />,
  );
  await settle();
}

const field = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const fill = (label: string, value: string) => fireEvent.change(field(label), { target: { value } });
const press = async (name: string) => {
  await userEvent.click(screen.getByRole('button', { name }));
  await settle();
};
const PASSWORD = 'Password';
const TYPED = 'Type DELETE to confirm';
const CODE = 'Two-factor code';
const ACCOUNT = 'Account number';
const EMAILED = 'Emailed code';
const deleteButton = () => screen.getByRole('button', { name: 'Delete My Account' });

/** Fill in the password, or DELETE, and send it. */
async function tryIt(confirmation: typeof PASSWORD | typeof TYPED) {
  fill(confirmation, confirmation === PASSWORD ? 'hunter2' : 'DELETE');
  await press('Delete My Account');
}

/** Nothing was deleted, and the user can go on in the same dialog. */
function stillThere() {
  expect(onDeleted).not.toHaveBeenCalled();
  expect(onDismiss).not.toHaveBeenCalled();
}

describe('what the dialog asks for', () => {
  it('an account with a password is asked for it, not for DELETE', async () => {
    await open({ hasPassword: true });
    expect(screen.getByText(/Enter your password to confirm\./)).toBeInTheDocument();
    expect(screen.queryByText(/Type DELETE below to confirm\./)).not.toBeInTheDocument();
    expect(field(PASSWORD)).toBeInTheDocument();
  });

  it('an account without one is asked for DELETE, not for a password', async () => {
    await open();
    expect(screen.getByText(/Type DELETE below to confirm\./)).toBeInTheDocument();
    expect(screen.queryByText(/Enter your password to confirm\./)).not.toBeInTheDocument();
    expect(field(TYPED)).toBeInTheDocument();
  });
});

describe('a refusal with nothing else asked for', () => {
  it('too many tries: under the password', async () => {
    await open({ hasPassword: true });
    answers.delete_account = [refuses('rate_limited')];
    await tryIt(PASSWORD);
    expect(field(PASSWORD)).toHaveAccessibleDescription(TOO_MANY);
    stillThere();
  });

  it('one this app has no words for: a sentence about deleting, and the same button tries again', async () => {
    await open({ hasPassword: true });
    answers.delete_account = [refuses('a_code_from_a_newer_version'), gives({ storeSubscriptionsStillBilling: [] })];
    await tryIt(PASSWORD);
    expect(field(PASSWORD)).toHaveAccessibleDescription(COULD_NOT_DELETE);
    expect(document.body).not.toHaveTextContent('raw text from Rust');
    expect(field(PASSWORD)).toHaveValue('hunter2');
    stillThere();
    await press('Delete My Account');
    expect(callsTo('delete_account')).toHaveLength(2);
    expect(onDeleted).toHaveBeenCalledTimes(1);
  });
});

describe('the two-factor code', () => {
  it('a wrong code is said under the code, not under the password', async () => {
    await open({ hasPassword: true });
    answers.delete_account = [refuses('two_factor_required'), refuses('two_factor_invalid')];
    await tryIt(PASSWORD);
    fill(CODE, '000000');
    await press('Delete My Account');
    expect(field(CODE)).toHaveAccessibleDescription(WRONG_CODE);
    expect(field(PASSWORD)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('too many codes: said under the code, not under the password', async () => {
    await open({ hasPassword: true });
    answers.delete_account = [refuses('two_factor_required'), refuses('rate_limited')];
    await tryIt(PASSWORD);
    fill(CODE, '000000');
    await press('Delete My Account');
    expect(field(CODE)).toHaveAccessibleDescription(TOO_MANY);
    expect(field(PASSWORD)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('a server that says "wrong code" before one was asked for still gets one', async () => {
    await open({ hasPassword: true });
    answers.delete_account = [refuses('two_factor_invalid')];
    await tryIt(PASSWORD);
    expect(field(CODE)).toHaveAccessibleDescription(WRONG_CODE);
    expect(deleteButton()).toBeDisabled();
    fill(CODE, '123456');
    expect(deleteButton()).toBeEnabled();
    stillThere();
  });
});

describe('the account number', () => {
  it('left out where it was optional, and then required: says so, and Delete waits for all of it', async () => {
    await open({ factors: ['account_number'] });
    answers.delete_account = [refuses('account_number_required')];
    await tryIt(TYPED);
    expect(callsTo('delete_account')[0][1]).toStrictEqual({ request: { password: 'DELETE' } });
    expect(field(ACCOUNT)).toHaveAccessibleDescription(NUMBER_NEEDED);
    expect(deleteButton()).toBeDisabled();
    fill(ACCOUNT, NUMBER.slice(0, 23));
    expect(deleteButton()).toBeDisabled();
    fill(ACCOUNT, NUMBER);
    expect(deleteButton()).toBeEnabled();
    stillThere();
  });

  it('a server that says "wrong number" before one was asked for still gets one', async () => {
    await open();
    answers.delete_account = [refuses('account_number_invalid')];
    await tryIt(TYPED);
    expect(field(ACCOUNT)).toHaveAccessibleDescription(WRONG_NUMBER);
    expect(deleteButton()).toBeDisabled();
    stillThere();
  });

  it('too many numbers: said under the number, not under DELETE', async () => {
    await open({ factors: ['account_number'], enforced: true });
    answers.delete_account = [refuses('rate_limited')];
    fill(ACCOUNT, NUMBER);
    await tryIt(TYPED);
    expect(field(ACCOUNT)).toHaveAccessibleDescription(TOO_MANY);
    expect(field(TYPED)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('a refusal that is not about the number is not said under it', async () => {
    await open({ factors: ['account_number'], enforced: true });
    answers.delete_account = [refuses('network_offline')];
    fill(ACCOUNT, NUMBER);
    await tryIt(TYPED);
    expect(field(TYPED)).toHaveAccessibleDescription(OFFLINE);
    expect(field(ACCOUNT)).toHaveAccessibleDescription(NUMBER_HINT);
    stillThere();
  });
});

describe('the emailed code', () => {
  it('asked for by the server: the way to get one, no error, and Delete waits for it', async () => {
    await open();
    answers.delete_account = [refuses('email_code_required')];
    await tryIt(TYPED);
    expect(screen.getAllByText(CODE_NEEDED)).toHaveLength(1);
    expect(deleteButton()).toBeDisabled();
    await press('Email me a code');
    fill(EMAILED, '12345');
    expect(deleteButton()).toBeDisabled();
    fill(EMAILED, '123456');
    expect(deleteButton()).toBeEnabled();
    stillThere();
  });

  it('left out where it was optional, and then required: this time it is the refusal too', async () => {
    await open({ factors: ['email_code'] });
    answers.delete_account = [refuses('email_code_required')];
    await tryIt(TYPED);
    expect(screen.getAllByText(CODE_NEEDED)).toHaveLength(2);
    expect(deleteButton()).toBeDisabled();
    stillThere();
  });

  it('a server that says "wrong code" before one was asked for: says so once, and offers a new one', async () => {
    await open();
    answers.delete_account = [refuses('email_code_invalid')];
    await tryIt(TYPED);
    expect(screen.getByText(WRONG_EMAIL_CODE).tagName).toBe('P');
    expect(screen.getByRole('button', { name: 'Email me a code' })).toBeEnabled();
    expect(deleteButton()).toBeDisabled();
    stillThere();
  });

  it('a wrong code is said once, under the code', async () => {
    await open({ factors: ['email_code'], enforced: true });
    answers.delete_account = [refuses('email_code_invalid')];
    await press('Email me a code');
    fill(EMAILED, '111111');
    await tryIt(TYPED);
    expect(field(EMAILED)).toHaveAccessibleDescription(WRONG_EMAIL_CODE);
    expect(screen.getAllByText(WRONG_EMAIL_CODE)).toHaveLength(1);
    expect(field(TYPED)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('too many codes: said under the code, not under DELETE', async () => {
    await open({ factors: ['email_code'], enforced: true });
    answers.delete_account = [refuses('rate_limited')];
    await press('Email me a code');
    fill(EMAILED, '111111');
    await tryIt(TYPED);
    expect(field(EMAILED)).toHaveAccessibleDescription(TOO_MANY);
    expect(field(TYPED)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('a refusal that is not about the code is not said under it', async () => {
    await open({ factors: ['email_code'], enforced: true });
    answers.delete_account = [refuses('network_offline')];
    await press('Email me a code');
    fill(EMAILED, '111111');
    await tryIt(TYPED);
    expect(field(TYPED)).toHaveAccessibleDescription(OFFLINE);
    expect(field(EMAILED)).not.toHaveAccessibleDescription();
    stillThere();
  });

  it('a code that could not be sent: says why, asks for no code, and sends when tried again', async () => {
    await open({ factors: ['email_code'], enforced: true });
    answers.send_deletion_code = [refuses('network_offline'), gives({ sentTo: 'o***@example.com', expiresInMinutes: 15 })];
    await press('Email me a code');
    expect(screen.getByText(OFFLINE).tagName).toBe('P');
    expect(screen.queryByLabelText(EMAILED)).not.toBeInTheDocument();
    await press('Email me a code');
    expect(screen.queryByText(OFFLINE)).not.toBeInTheDocument();
    expect(
      screen.getByText('We emailed a code to o***@example.com. It works once for 15 minutes.'),
    ).toBeInTheDocument();
    expect(field(EMAILED)).toHaveValue('');
  });

  it('no new code can be asked for while the deletion is out', async () => {
    await open({ factors: ['email_code'], enforced: true });
    answers.delete_account = [NEVER];
    await press('Email me a code');
    fill(EMAILED, '123456');
    await tryIt(TYPED);
    expect(screen.getByRole('button', { name: 'Send a new code' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
  });
});

describe('changing to the 24-hour hold and back', () => {
  it('a wrong password is not still said once the hold is chosen', async () => {
    await open({ hasPassword: true, factors: ['account_number'], hold: true });
    answers.delete_account = [refuses('invalid_credentials')];
    await tryIt(PASSWORD);
    expect(field(PASSWORD)).toHaveAccessibleDescription(WRONG_PASSWORD);
    await press(HOLD_OFFER_NUMBER);
    expect(field(PASSWORD)).not.toHaveAccessibleDescription();
    expect(field(PASSWORD)).toHaveValue('hunter2');
  });

  it('a refused hold is not still said after Back', async () => {
    await open({ hasPassword: true, factors: ['account_number'], hold: true });
    answers.request_deletion_hold = [refuses('invalid_credentials')];
    await press(HOLD_OFFER_NUMBER);
    fill(PASSWORD, 'hunter2');
    await press('Delete in 24 hours');
    expect(field(PASSWORD)).toHaveAccessibleDescription(WRONG_PASSWORD);
    await press('Back');
    expect(field(PASSWORD)).not.toHaveAccessibleDescription();
    expect(callsTo('delete_account')).toHaveLength(0);
  });

  it('a wrong number is not still said after going to the hold and back', async () => {
    await open({ factors: ['account_number'], enforced: true, hold: true });
    answers.delete_account = [refuses('account_number_invalid')];
    fill(ACCOUNT, NUMBER);
    await tryIt(TYPED);
    expect(field(ACCOUNT)).toHaveAccessibleDescription(WRONG_NUMBER);
    await press(HOLD_OFFER_NUMBER);
    await press('Back');
    expect(field(ACCOUNT)).toHaveAccessibleDescription(NUMBER_HINT);
  });

  it('nor is a wrong emailed code', async () => {
    await open({ factors: ['email_code'], enforced: true, hold: true });
    answers.delete_account = [refuses('email_code_invalid')];
    await press('Email me a code');
    fill(EMAILED, '111111');
    await tryIt(TYPED);
    expect(field(EMAILED)).toHaveAccessibleDescription(WRONG_EMAIL_CODE);
    await press(HOLD_OFFER_CODE);
    await press('Back');
    expect(field(EMAILED)).not.toHaveAccessibleDescription();
  });

  it('a hold that could not be cancelled: says why and keeps the button', async () => {
    await open({ factors: ['account_number'], hold: true });
    answers.request_deletion_hold = [
      gives({ pendingChangeId: 'hold-1', applyAfter: '2026-11-15T12:00:00.000Z', alreadyPending: false }),
    ];
    answers.cancel_pending_change = [refuses('network_offline')];
    await press(HOLD_OFFER_NUMBER);
    fill(TYPED, 'DELETE');
    await press('Delete in 24 hours');
    await press('Cancel deletion');
    expect(screen.getByText(OFFLINE).tagName).toBe('P');
    expect(screen.getByRole('button', { name: 'Cancel deletion' })).toBeEnabled();
    stillThere();
  });
});
