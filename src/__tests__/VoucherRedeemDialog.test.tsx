/**
 * Redeeming a voucher, from the code to "days added": one press or Enter sends
 * the code once, the plan is read again, each failure gets its own sentence,
 * and the dialog is empty the next time it opens (it stays mounted in Profile).
 *
 * Run: npx vitest run src/__tests__/VoucherRedeemDialog.test.tsx
 */
import { useState } from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { voucherBusyCopy, VoucherRedeemDialog } from '@/screens/profile/VoucherRedeemDialog';
import { VOUCHER_REFUSED_COPY } from '@/lib/errors';

vi.mock('@tauri-apps/api/core');
// No closing animation: a closed dialog is gone at once.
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

const mockedInvoke = vi.mocked(invoke);
const redeemed = () => mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'redeem_voucher');

const onDismiss = vi.fn();
const onRedeemed = vi.fn();

/** Profile's part: it opens and closes the dialog, which stays mounted. */
function Host() {
  const [open, setOpen] = useState(true);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Open
      </button>
      <VoucherRedeemDialog
        open={open}
        onDismiss={() => {
          onDismiss();
          setOpen(false);
        }}
        onRedeemed={onRedeemed}
      />
    </>
  );
}

const CODE = 'BIRD-AAAA-BBBB-CCCC';
const added = (plan: string, durationDays: number) => ({ ok: true, plan, durationDays, extended: true });
const failure = (code: string, message = 'raw text from Rust', retryAfterSecs: number | null = null) => ({
  code,
  message,
  retryable: true,
  retry_after_secs: retryAfterSecs,
});

const codeField = () => screen.getByLabelText<HTMLInputElement>('Voucher code');
const fillCode = (value: string) => fireEvent.change(codeField(), { target: { value } });
const redeemButton = () => screen.getByRole('button', { name: /^Redeem/ });

beforeEach(() => {
  mockedInvoke.mockReset();
  mockedInvoke.mockResolvedValue(added('OPERATIVE', 30));
  onDismiss.mockReset();
  onRedeemed.mockReset();
});
afterEach(cleanup);

describe('a voucher that works', () => {
  it('is sent trimmed and in capitals, says what it added, and has the plan read again', async () => {
    render(<Host />);
    expect(screen.getByRole('dialog', { name: 'Redeem voucher' })).toBeInTheDocument();
    fillCode('  bird-aaaa-bbbb-cccc ');
    await userEvent.click(redeemButton());
    expect(await screen.findByText('30 days added to your Operative plan.')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Voucher redeemed' })).toBeInTheDocument();
    expect(redeemed()).toEqual([['redeem_voucher', { code: CODE }]]);
    expect(onRedeemed).toHaveBeenCalledTimes(1);
    expect(screen.queryByLabelText('Voucher code')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Redeem' })).not.toBeInTheDocument();
  });

  it('one that changes the plan without adding days does not say "0 days"', async () => {
    mockedInvoke.mockResolvedValue(added('SOVEREIGN', 0));
    render(<Host />);
    fillCode(CODE);
    await userEvent.click(redeemButton());
    expect(await screen.findByText('Your Sovereign plan has been updated.')).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('0 days');
  });

  it('Done closes it, and the next time it opens it asks for a code again', async () => {
    render(<Host />);
    fillCode(CODE);
    await userEvent.click(redeemButton());
    await userEvent.click(await screen.findByRole('button', { name: 'Done' }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    expect(screen.getByRole('dialog', { name: 'Redeem voucher' })).toBeInTheDocument();
    expect(codeField()).toHaveValue('');
  });
});

describe('one try, one request', () => {
  it('nothing is sent without a code: not by the button, not by Enter', async () => {
    render(<Host />);
    expect(redeemButton()).toBeDisabled();
    await userEvent.type(codeField(), '  {Enter}');
    expect(redeemButton()).toBeDisabled();
    expect(redeemed()).toHaveLength(0);
  });

  it('typing sends nothing, Enter does', async () => {
    render(<Host />);
    await userEvent.type(codeField(), 'bird-aaaa-bbbb-cccc');
    expect(redeemed()).toHaveLength(0);
    await userEvent.type(codeField(), '{Enter}');
    expect(await screen.findByText('30 days added to your Operative plan.')).toBeInTheDocument();
    expect(redeemed()).toEqual([['redeem_voucher', { code: CODE }]]);
  });

  it('while the answer is out neither a second click nor Enter sends the code again, and Escape does not close it', async () => {
    mockedInvoke.mockReturnValue(new Promise<never>(() => {}));
    render(<Host />);
    fillCode(CODE);
    const button = redeemButton();
    await userEvent.click(button);
    expect(button).toHaveAccessibleName('Redeeming…');
    expect(button).toBeDisabled();
    await userEvent.click(button);
    fireEvent.keyDown(codeField(), { key: 'Enter' });
    expect(redeemed()).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await userEvent.keyboard('{Escape}');
    expect(onDismiss).not.toHaveBeenCalled();
  });
});

describe('a voucher that does not work', () => {
  it.each<[string, ReturnType<typeof failure>, string]>([
    ['refused, with the reason', failure('voucher_refused', ' This code has expired. '), 'This code has expired.'],
    ['refused, without one', failure('voucher_refused', '  '), VOUCHER_REFUSED_COPY],
    ['a refusal this app does not know', failure('a_code_from_a_newer_version'), VOUCHER_REFUSED_COPY],
    ['the service is busy and says how long', failure('server_error', 'x', 1.2), voucherBusyCopy(2)],
    [
      'a server error with no wait',
      failure('server_error'),
      'Something went wrong on our side. Please try again in a moment.',
    ],
    [
      'a server error whose wait is over',
      failure('server_error', 'x', 0),
      'Something went wrong on our side. Please try again in a moment.',
    ],
    [
      'no connection',
      failure('network_offline'),
      'No internet connection. Check your network and try again.',
    ],
    ['too many tries', failure('rate_limited', 'x', 30), 'Too many attempts. Please wait 30 seconds.'],
  ])('%s', async (_name, rejection, sentence) => {
    mockedInvoke.mockRejectedValue(rejection);
    render(<Host />);
    fillCode(CODE);
    await userEvent.click(redeemButton());
    await waitFor(() => expect(codeField()).toHaveAccessibleDescription(sentence));
    expect(document.body).not.toHaveTextContent('raw text from Rust');
    expect(onRedeemed).not.toHaveBeenCalled();
    // The code is kept, so it can be corrected or sent again.
    expect(codeField()).toBeEnabled();
    expect(codeField()).toHaveValue(CODE);
    expect(redeemButton()).toBeEnabled();
  });

  it('one second is not "1 seconds"', () => {
    expect(voucherBusyCopy(1)).toBe('The voucher service is busy right now. Please try again in 1 second.');
    expect(voucherBusyCopy(2)).toBe('The voucher service is busy right now. Please try again in 2 seconds.');
  });

  it('the refusal goes when the code is corrected, and when it is sent again', async () => {
    mockedInvoke.mockRejectedValue(failure('voucher_refused', 'This code has expired.'));
    render(<Host />);
    fillCode(CODE);
    await userEvent.click(redeemButton());
    await waitFor(() => expect(codeField()).toHaveAccessibleDescription('This code has expired.'));
    await userEvent.type(codeField(), 'D');
    expect(codeField()).not.toHaveAccessibleDescription();
    await userEvent.click(redeemButton());
    await waitFor(() => expect(codeField()).toHaveAccessibleDescription('This code has expired.'));
    mockedInvoke.mockReturnValue(new Promise<never>(() => {}));
    await userEvent.click(redeemButton());
    expect(codeField()).not.toHaveAccessibleDescription();
    expect(redeemed()).toHaveLength(3);
  });

  it('Cancel closes it, and the next time it opens it is empty', async () => {
    mockedInvoke.mockRejectedValue(failure('voucher_refused', 'This code has expired.'));
    render(<Host />);
    fillCode(CODE);
    await userEvent.click(redeemButton());
    await waitFor(() => expect(codeField()).toHaveAccessibleDescription('This code has expired.'));
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    expect(codeField()).toHaveValue('');
    expect(codeField()).not.toHaveAccessibleDescription();
  });
});
