/**
 * "Cancel deletion" in the Profile banner: one click sends one request, and a
 * cancel that failed says so and can be tried again. The hold behind the
 * banner is covered in `DeletionHold.test.tsx`.
 *
 * Run: npx vitest run src/__tests__/PendingDeletionBanner.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { PendingDeletionBanner } from '@/screens/profile/PendingDeletion';

vi.mock('@tauri-apps/api/core');
vi.mock('@/session/session', () => ({ expireSession: vi.fn() }));

const mockedInvoke = vi.mocked(invoke);
const cancels = () => mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'cancel_pending_change');
const HOLD = { id: 'hold-1', applyAfter: '2026-11-15T12:00:00.000Z', filedHere: false };
const OFFLINE = 'No internet connection. Check your network and try again.';

/** The answer to each cancel, in order; the last one stays. */
let answers: Array<() => Promise<unknown>>;
const refuses = (code: string) => () =>
  Promise.reject({ code, message: 'raw text from Rust', retryable: true, retry_after_secs: null });
const NEVER = () => new Promise<never>(() => {});

beforeEach(() => {
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation((cmd: string) => {
    if (cmd !== 'cancel_pending_change') return Promise.resolve([]);
    return (answers.length > 1 ? answers.shift()! : answers[0])();
  });
});
afterEach(cleanup);

const button = () => screen.getByRole('button', { name: 'Cancel deletion' });
/** The banner has no line that is there but empty. */
const noEmptyLine = () => {
  for (const line of screen.getByRole('status').querySelectorAll('p')) expect(line).not.toBeEmptyDOMElement();
};

describe('Cancel deletion in the banner', () => {
  it('a second click while the answer is out sends nothing', async () => {
    answers = [NEVER];
    render(<PendingDeletionBanner hold={HOLD} />);
    noEmptyLine();
    await userEvent.click(button());
    expect(button()).toBeDisabled();
    await userEvent.click(button());
    expect(cancels()).toEqual([['cancel_pending_change', { id: 'hold-1' }]]);
  });

  it('a cancel that failed says so and can be tried again; the old failure is gone meanwhile', async () => {
    answers = [refuses('network_offline'), refuses('a_code_from_a_newer_version'), NEVER];
    render(<PendingDeletionBanner hold={HOLD} />);
    await userEvent.click(button());
    expect((await screen.findByText(OFFLINE)).tagName).toBe('P');
    await waitFor(() => expect(button()).toBeEnabled());
    await userEvent.click(button());
    expect(await screen.findByText("Couldn't cancel the deletion. Please try again.")).toBeInTheDocument();
    expect(screen.queryByText(OFFLINE)).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('raw text from Rust');
    await waitFor(() => expect(button()).toBeEnabled());
    await userEvent.click(button());
    expect(cancels()).toHaveLength(3);
    expect(screen.queryByText("Couldn't cancel the deletion. Please try again.")).not.toBeInTheDocument();
    expect(button()).toBeDisabled();
  });
});
