/**
 * A change of server that fails after the old tunnel is gone (MR-3617).
 *
 * Rust ends in `error` and the kill switch holds the internet. The banner says
 * "Try another location" with Choose server, and a pick changed only the card,
 * under a Disconnect button that drops the block. The card had gone back to
 * the old server too, so Try again dialled the one the user had left.
 *
 * Run: npx vitest run src/__tests__/FailedSwitch.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Dashboard } from '@/components/Dashboard';
import { resyncStatus, switchToServer } from '@/session/vpn-actions';
import { defaultSettings, useAppStore, type Server } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
const mockedInvoke = vi.mocked(invoke);

const S = (id: string): Server => ({
  id,
  name: `Node ${id}`,
  country: 'Germany',
  countryCode: 'DE',
  city: 'Frankfurt',
  load: 10,
  isPremium: false,
  isHighSpeed: false,
  isPortForwarding: false,
  isOnline: true,
  isAccessible: true,
});

const refusal = (code: string) => ({ code, message: code, retryable: true, retry_after_secs: null });
const onNodeA = { state: 'connected', seq: null, server_id: 'a', kill_switch_blocking: false, error: null };
/** Rust's end state once the old tunnel is gone. It still names the old server. */
const failedLate = (code: string, blocking = true) => ({
  ...onNodeA,
  state: 'error',
  kill_switch_blocking: blocking,
  error: refusal(code),
});

/** What `get_vpn_status` answers. */
let status: Record<string, unknown>;
/** How the next `connect_vpn` fails, and the status it leaves. */
let failure: { error: unknown; after: Record<string, unknown> } | null;

beforeEach(() => {
  status = onNodeA;
  failure = null;
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'get_vpn_status') return status;
    if (cmd === 'connect_vpn' && failure) {
      const { error, after } = failure;
      failure = null;
      status = after;
      throw error;
    }
    return undefined;
  });
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    statusSeq: -1,
    settings: { ...defaultSettings },
    servers: [S('a'), S('b'), S('c')],
    serversStatus: 'ready',
    account: { ...useAppStore.getState().account, plan: 'OPERATIVE' },
    planGates: {},
  });
});

const store = () => useAppStore.getState();
const dials = () => mockedInvoke.mock.calls.filter(([c]) => c === 'connect_vpn').map(([, args]) => args);
const disconnects = () => mockedInvoke.mock.calls.filter(([c]) => c === 'disconnect_vpn');
const button = (name: string) => screen.getByRole('button', { name });

/** The Connect screen, protected on Node a; then a switch to Node b that fails. */
async function switchToNodeB(code: string, after: Record<string, unknown>) {
  store().setCurrentServer(S('a'));
  await act(async () => {
    await resyncStatus();
  });
  render(<Dashboard />);
  failure = { error: refusal(code), after };
  await act(async () => {
    await switchToServer(S('b'));
  });
  expect(dials()).toEqual([{ serverId: 'b', origin: 'user' }]);
}

/** Choose a server in the open sheet. */
async function pick(id: string) {
  const sheet = await screen.findByRole('dialog', { name: /^Choose / });
  await userEvent.click(within(sheet).getByRole('button', { name: new RegExp(`^Connect to Node ${id},`) }));
}

describe('a switch that failed after the old tunnel was gone', () => {
  it.each(['server_unreachable', 'server_unavailable'])(
    '%s with the internet held: Choose server connects to the server picked',
    async (code) => {
      await switchToNodeB(code, failedLate(code));
      await userEvent.click(button('Choose server'));
      await pick('c');
      await waitFor(() => expect(dials()).toHaveLength(2));
      expect(dials()[1]).toEqual({ serverId: 'c', origin: 'user' });
      expect(store().currentServer?.id).toBe('c');
      // The block is Rust's to lift, once the new tunnel is up.
      expect(disconnects()).toHaveLength(0);
    },
  );

  it.each([
    ['held', true],
    ['open', false],
  ])('the card stays on the server that failed, and Try again dials it (internet %s)', async (_what, blocking) => {
    await switchToNodeB('adapter_failed', failedLate('adapter_failed', blocking));
    expect(store().currentServer?.id).toBe('b');
    expect(screen.getByTestId('server-selector')).toHaveTextContent('Node b');
    await userEvent.click(button('Try again'));
    await waitFor(() => expect(dials()).toHaveLength(2));
    expect(dials()[1]).toEqual({ serverId: 'b', origin: 'user' });
  });

  it('an error with another button: a pick only changes the card, as before', async () => {
    await switchToNodeB('adapter_failed', failedLate('adapter_failed'));
    await userEvent.click(screen.getByTestId('server-selector'));
    await pick('c');
    await waitFor(() => expect(store().currentServer?.id).toBe('c'));
    expect(dials()).toHaveLength(1);
  });

  it('the old connection stayed: the card goes back to its server', async () => {
    await switchToNodeB('server_unreachable', onNodeA);
    expect(store().currentServer?.id).toBe('a');
    expect(screen.getByTestId('server-selector')).toHaveTextContent('Node a');
  });
});

describe('Choose server while the internet is held', () => {
  it('connects from "Not connected" too: a connect refused before it began leaves that state', async () => {
    status = { ...onNodeA, state: 'disconnected', server_id: null, kill_switch_blocking: true };
    await act(async () => {
      await resyncStatus();
    });
    act(() => store().setCommandError({ ...refusal('server_unavailable'), code: 'server_unavailable' }));
    render(<Dashboard />);
    await userEvent.click(button('Choose server'));
    await pick('c');
    await waitFor(() => expect(dials()).toEqual([{ serverId: 'c', origin: 'user' }]));
  });

  // The banner of a give-up has no button. Its words are "Try a different location".
  it('connects after a give-up too, from the server card', async () => {
    status = { ...failedLate('server_unreachable'), server_id: null, gave_up: { attempts: 10 } };
    store().setCurrentServer(S('a'));
    await act(async () => {
      await resyncStatus();
    });
    render(<Dashboard />);
    expect(screen.getByText(/stopped reconnecting after 10 attempts/)).toBeInTheDocument();
    await userEvent.click(screen.getByTestId('server-selector'));
    await pick('c');
    await waitFor(() => expect(dials()).toEqual([{ serverId: 'c', origin: 'user' }]));
    expect(disconnects()).toHaveLength(0);
  });

  it('never replaces a Multi-Hop route by one server', async () => {
    useAppStore.setState({
      settings: { ...defaultSettings, multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'b' },
    });
    status = failedLate('server_unreachable');
    await act(async () => {
      await resyncStatus();
    });
    render(<Dashboard />);
    await userEvent.click(button('Choose server'));
    await pick('c');
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /^Choose / })).not.toBeInTheDocument());
    expect(dials()).toHaveLength(0);
  });
});

/**
 * MR-3654: a connect over a limit of its own shows the server's sentence and
 * no button, and the sentence can say "pick another location". With the
 * internet held the main button is Disconnect, so the pick is the way on.
 */
describe('a connect over a limit of its own', () => {
  const BUSY = 'This server is busy. Please try again shortly or pick another location.';
  /** Rust's end state after such a refusal; without `sentence`, any other rate limit. */
  const limited = (blocking: boolean, sentence?: string) => ({
    ...failedLate('rate_limited', blocking),
    error: { ...refusal('rate_limited'), server_sentence: sentence },
  });

  /** Home in the state `after`, with Node b on the card. */
  async function show(after: Record<string, unknown>) {
    status = after;
    store().setCurrentServer(S('b'));
    await act(async () => {
      await resyncStatus();
    });
    render(<Dashboard />);
  }

  it.each([
    ['a failed change of server', {}],
    ['a give-up', { gave_up: { attempts: 10 } }],
  ])('%s with the internet held: a pick on the server card connects', async (_what, more) => {
    await show({ ...limited(true, BUSY), ...more });
    expect(screen.getByText(BUSY, { exact: false })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Choose server' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByTestId('server-selector'));
    await pick('c');
    await waitFor(() => expect(dials()).toEqual([{ serverId: 'c', origin: 'user' }]));
    // The block is Rust's to lift, once the new tunnel is up.
    expect(disconnects()).toHaveLength(0);
  });

  it.each([
    ['nothing is held', limited(false, BUSY)],
    ['the server sent no such sentence', limited(true)],
  ])('%s: a pick only changes the card, as before', async (_what, after) => {
    await show(after);
    await userEvent.click(screen.getByTestId('server-selector'));
    await pick('c');
    await waitFor(() => expect(store().currentServer?.id).toBe('c'));
    expect(dials()).toHaveLength(0);
  });
});
