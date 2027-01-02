/**
 * The kill switch's block that a start put back after a run that did not end
 * normally (MR-3329, macOS): the user is told on every screen, and can get the
 * internet back from every screen, signed in or not, locked or not.
 *
 * Against the real App and the real store.
 *
 * Run: npx vitest run src/__tests__/HeldBlock.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import App from '@/App';
import {
  HELD_BLOCK_FAILED_TEXT,
  HELD_BLOCK_RESTART_TEXT,
  HELD_BLOCK_SIGNED_OUT_TEXT,
  HELD_BLOCK_TEXT,
  HELD_BLOCK_TITLE,
} from '@/components/HeldBlock';
import { useAppStore } from '@/store/app-store';
import { CONSENT_VERSION } from '@/lib/consent';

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
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

/** Rust's side: the status it answers and publishes, and the screens' gates. */
const rust = {
  seq: 1,
  state: 'disconnected',
  held: true,
  blocking: true,
  liftFails: false,
  /** The lift is at work until this is settled. */
  lifting: null as Promise<void> | null,
  signedIn: false,
  locked: false,
  updateRequired: false,
};
const start = { ...rust };
const statusNow = () => ({
  state: rust.state,
  seq: rust.seq,
  killSwitchBlocking: rust.blocking,
  killSwitchHeldOver: rust.held,
  error: rust.state === 'error' ? { code: 'server_unreachable', message: 'x', retryable: true } : null,
});
async function publish(change: Partial<typeof rust>) {
  Object.assign(rust, change, { seq: rust.seq + 1 });
  await act(async () => {
    handlers.get('vpn-status-changed')?.forEach((cb) => cb({ payload: statusNow() }));
  });
}

beforeEach(() => {
  handlers.clear();
  Object.assign(rust, start);
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'check_biometric_available':
        return { available: rust.locked, enabled: rust.locked, method: 'none' };
      case 'authenticate_biometric':
        return false;
      case 'get_auth_state':
        return { is_authenticated: rust.signedIn, email: null, account_id: null, plan: null };
      case 'get_required_update':
        return rust.updateRequired ? { requiredVersion: '9.9.9' } : null;
      case 'get_vpn_status':
        return statusNow();
      case 'disconnect_vpn':
        await rust.lifting;
        Object.assign(rust, { held: false, blocking: rust.liftFails, state: 'disconnected', seq: rust.seq + 1 });
        return true;
      case 'get_servers':
        return [];
      default:
        return null;
    }
  });
  useAppStore.getState().logout();
  // The store outlives a test, and it drops a status older than the last one.
  useAppStore.setState({ notice: null, acceptedConsentVersion: CONSENT_VERSION, statusSeq: -1 });
});

const question = () => screen.findByRole('dialog', { name: HELD_BLOCK_TITLE });
const backOn = { name: 'Turn the internet back on' };

describe('a block the last run left (MR-3329)', () => {
  it.each([
    ['sign-in', {}, () => {}],
    ['consent', {}, () => useAppStore.setState({ acceptedConsentVersion: 0 })],
    ['the biometric cover', { signedIn: true, locked: true }, () => {}],
    ['the version wall', { signedIn: true, updateRequired: true }, () => {}],
    ['the app', { signedIn: true }, () => {}],
  ])('says so over %s, and the button there ends it', async (_screen, gates, arrange) => {
    Object.assign(rust, gates);
    arrange();
    render(<App />);
    const dialog = await question();
    expect(within(dialog).getByText(HELD_BLOCK_TEXT)).toBeInTheDocument();
    expect(within(dialog).getByText(HELD_BLOCK_RESTART_TEXT)).toBeInTheDocument();
    await waitFor(() => expect(callsTo('kill_switch_hold_shown')).toHaveLength(1));

    await userEvent.click(within(dialog).getByRole('button', backOn));
    expect(callsTo('disconnect_vpn')).toHaveLength(1);
    await publish({});
    await waitFor(() => expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument());
  });

  it('says nothing, and tells Rust nothing, when no block was put back', async () => {
    Object.assign(rust, { held: false, blocking: true, signedIn: true });
    render(<App />);
    await waitFor(() => expect(callsTo('get_vpn_status').length).toBeGreaterThan(0));
    await publish({});
    expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument();
    expect(callsTo('kill_switch_hold_shown')).toHaveLength(0);
  });

  it('takes the keyboard, on its text: a stray Return answers nothing', async () => {
    Object.assign(rust, { signedIn: true });
    render(<App />);
    const dialog = await question();
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    expect(document.activeElement).toHaveTextContent(HELD_BLOCK_TEXT);
    await userEvent.keyboard('{Enter}');
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
    expect(dialog).toBeInTheDocument();
  });

  it('offers Connect only to someone who can connect', async () => {
    Object.assign(rust, { signedIn: true });
    const { unmount } = render(<App />);
    let dialog = await question();
    expect(await within(dialog).findByRole('button', { name: 'Connect' })).toBeInTheDocument();
    expect(within(dialog).queryByText(HELD_BLOCK_SIGNED_OUT_TEXT)).not.toBeInTheDocument();
    unmount();

    for (const gates of [{ signedIn: false }, { signedIn: true, locked: true }, { signedIn: true, updateRequired: true }]) {
      Object.assign(rust, start, gates);
      useAppStore.setState({ isAuthenticated: false });
      const view = render(<App />);
      dialog = await question();
      await waitFor(() => expect(callsTo('get_auth_state').length).toBeGreaterThan(0));
      expect(within(dialog).queryByRole('button', { name: 'Connect' })).not.toBeInTheDocument();
      view.unmount();
    }
  });

  it('put aside for a sign-in, leaves its button above the screen', async () => {
    render(<App />);
    const dialog = await question();
    expect(within(dialog).getByText(HELD_BLOCK_SIGNED_OUT_TEXT)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Keep it paused' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    expect(screen.getByText(HELD_BLOCK_TITLE)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', backOn));
    expect(callsTo('disconnect_vpn')).toHaveLength(1);
    await publish({});
    await waitFor(() => expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument());
  });

  it('Connect dials and puts the dialog aside; the button stays until the tunnel is up', async () => {
    Object.assign(rust, { signedIn: true });
    render(<App />);
    const dialog = await question();
    await userEvent.click(await within(dialog).findByRole('button', { name: 'Connect' }));
    expect(callsTo('quick_connect')).toHaveLength(1);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    await publish({ state: 'error' });
    expect(screen.getByRole('button', backOn)).toBeInTheDocument();
    await publish({ state: 'connected', held: false, blocking: false });
    await waitFor(() => expect(screen.queryByRole('button', backOn)).not.toBeInTheDocument());
  });

  it('stays through an Auto-Connect that fails, and goes with one that succeeds', async () => {
    Object.assign(rust, { signedIn: true });
    render(<App />);
    await question();
    await publish({ state: 'connecting' });
    expect(screen.getByRole('dialog', { name: HELD_BLOCK_TITLE })).toBeInTheDocument();
    await publish({ state: 'error' });
    expect(screen.getByRole('dialog', { name: HELD_BLOCK_TITLE })).toBeInTheDocument();
    await publish({ state: 'connected', held: false, blocking: false });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('stays when the sign-in turns out to be over, and says how to sign in under it', async () => {
    Object.assign(rust, { signedIn: true });
    render(<App />);
    const dialog = await question();
    await within(dialog).findByRole('button', { name: 'Connect' });
    // Rust leaves the block (`session::keeps_held_block`), and tells the page.
    await publish({ signedIn: false, state: 'disconnected' });
    await act(async () => {
      handlers.get('session-expired')?.forEach((cb) => cb({ payload: { reason: 'expired' } }));
    });
    expect(await within(await question()).findByText(HELD_BLOCK_SIGNED_OUT_TEXT)).toBeInTheDocument();
    expect(within(await question()).queryByRole('button', { name: 'Connect' })).not.toBeInTheDocument();
    expect(within(await question()).getByRole('button', backOn)).toBeInTheDocument();
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
  });

  it.each([
    ['the question', false],
    ['the bar', true],
  ])('%s stays until the block is gone, with its button at work', async (_what, aside) => {
    let lifted = () => {};
    const lifting = new Promise<void>((resolve) => {
      lifted = resolve;
    });
    Object.assign(rust, { lifting });
    render(<App />);
    const dialog = await question();
    if (aside) {
      await userEvent.click(within(dialog).getByRole('button', { name: 'Keep it paused' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    }
    await userEvent.click(screen.getByRole('button', backOn));
    // Rust no longer asks, and its block is still there. A dialog that closes
    // fades out first, so one look right away would not do.
    await publish({ held: false });
    const gone = waitFor(() => expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument());
    await expect(gone).rejects.toThrow();
    expect(screen.queryByRole('dialog') === null).toBe(aside);
    expect(screen.getByRole('button', backOn)).toBeDisabled();
    expect(screen.queryByText(HELD_BLOCK_FAILED_TEXT)).not.toBeInTheDocument();

    await act(async () => lifted());
    await publish({ blocking: false });
    await waitFor(() => expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument());
    expect(callsTo('disconnect_vpn')).toHaveLength(1);
  });

  it('says so when the block would not go, and names the restart', async () => {
    Object.assign(rust, { liftFails: true });
    render(<App />);
    await userEvent.click(within(await question()).getByRole('button', backOn));
    await publish({});
    expect(await screen.findByText(HELD_BLOCK_FAILED_TEXT)).toBeInTheDocument();
    // Rust's next try worked.
    await publish({ blocking: false });
    await waitFor(() => expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument());
    // A connection that drops later has a block of its own.
    await publish({ state: 'reconnecting', blocking: true });
    expect(screen.queryByText(HELD_BLOCK_TITLE)).not.toBeInTheDocument();
    expect(screen.queryByText(HELD_BLOCK_FAILED_TEXT)).not.toBeInTheDocument();
  });
});
