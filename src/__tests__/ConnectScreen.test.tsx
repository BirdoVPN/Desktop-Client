/**
 * The Connect screen as a view over the store.
 *
 *  - Disconnect is available in EVERY state that has a dial, a tunnel or a
 *    block (W2-003, W2-004, W2-005, W2-025): the button used to be disabled
 *    and read "Connecting…" through a five-minute reconnect loop, and read
 *    "Connect" over a machine the kill switch was firewalling.
 *  - The pill speaks the canonical vocabulary and never an engine phase
 *    (P1-parity-006, -017) — pinned as a table over every state.
 *  - Background errors are shown with the canonical copy and a way forward
 *    (W2-008, P1-parity-020/021/040); the kill-switch chips (P1-parity-019).
 *  - Locked servers explain the upgrade; offline ones say so (W2-015);
 *    each server is named once, in the sheet and on the card (owner,
 *    2026-10-21: "prints the server names twice just different sizes");
 *    Multi-Hop's route is frozen while a session is up (W2-010);
 *    the synthetic anonymous address is never shown (P1-parity-007).
 *
 * Run: npx vitest run src/__tests__/ConnectScreen.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Dashboard } from '@/components/Dashboard';
import { connectCta, serverSubtitle, serverTitle, statusPill } from '@/lib/vpn-display';
import { parseVpnStatus, type VpnState } from '@/lib/ipc';
import {
  EVICTED_COPY,
  PQ_FAILED_COPY,
  REVOKED_COPY,
  SERVER_UNAVAILABLE_BLOCKED_COPY,
  SESSION_LOST_BLOCKED_COPY,
} from '@/lib/errors';
import { defaultSettings, useAppStore, type Server } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
const mockedInvoke = vi.mocked(invoke);

const S = (id: string, extra: Partial<Server> = {}): Server => ({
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
  ...extra,
});

function setStatus(fields: Record<string, unknown>) {
  const st = parseVpnStatus({ seq: null, kill_switch_blocking: false, error: null, ...fields });
  if (!st) throw new Error('bad fixture');
  useAppStore.setState({ statusSeq: -1 });
  useAppStore.getState().applyVpnStatus(st);
}

beforeEach(() => {
  mockedInvoke.mockReset();
  mockedInvoke.mockResolvedValue(undefined);
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    settings: { ...defaultSettings, killSwitchEnabled: false },
    servers: [S('a'), S('b', { load: 5 })],
    serversStatus: 'ready',
    account: { ...useAppStore.getState().account, plan: 'OPERATIVE' },
    planGates: {},
  });
});

const cta = () => screen.getByTestId('connect-button');
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

describe('connectCta — the action per state (pure)', () => {
  const none = { blocking: false, multiHopArmed: false, multiHopReady: false };
  it.each<[VpnState, string, string]>([
    ['disconnected', 'connect', 'Connect'],
    ['connecting', 'disconnect', 'Cancel'],
    ['connected', 'disconnect', 'Disconnect'],
    ['switching', 'disconnect', 'Disconnect'],
    ['reconnecting', 'disconnect', 'Disconnect'],
    ['disconnecting', 'none', 'Disconnecting…'],
    ['error', 'connect', 'Connect'],
  ])('%s → %s (%s)', (state, action, label) => {
    expect(connectCta(state, none)).toMatchObject({ action, label });
  });

  it.each<VpnState>(['disconnected', 'error'])('%s WHILE BLOCKING → Disconnect, never Connect', (state) => {
    expect(connectCta(state, { ...none, blocking: true })).toMatchObject({ action: 'disconnect', look: 'stop' });
  });

  it('only "disconnecting" (already doing it) is ever without an action on a live session', () => {
    const states: VpnState[] = ['connecting', 'connected', 'switching', 'reconnecting', 'error'];
    for (const s of states) {
      for (const blocking of [false, true]) {
        if (s === 'error' && !blocking) continue;
        expect(connectCta(s, { ...none, blocking }).action).toBe('disconnect');
      }
    }
  });
});

describe('statusPill — the canonical vocabulary (P1-parity-006)', () => {
  it.each<[VpnState, string, string]>([
    ['disconnected', 'Not connected', 'neutral'],
    ['connecting', 'Connecting…', 'warning'],
    ['connected', 'Protected', 'success'],
    ['switching', 'Switching server…', 'warning'],
    ['reconnecting', 'Reconnecting…', 'warning'],
    ['disconnecting', 'Disconnecting…', 'warning'],
    ['error', 'Connection error', 'danger'],
  ])('%s → "%s" (%s)', (state, text, tone) => {
    expect(statusPill(state)).toMatchObject({ text, tone });
  });

  it('never exposes an engine phase or a bare "Error"', () => {
    const all: VpnState[] = ['disconnected', 'connecting', 'connected', 'switching', 'reconnecting', 'disconnecting', 'error'];
    for (const s of all) {
      expect(statusPill(s).text).not.toMatch(/^(Authenticating|Rekeying|Error|Kill Switch)$/);
    }
  });

  it('a Multi-Hop session reads "Protected · Multi-Hop" (P1-parity-017)', () => {
    expect(statusPill('connected', true).text).toBe('Protected · Multi-Hop');
  });
});

describe('Dashboard: Disconnect is always reachable', () => {
  it.each<[string, Record<string, unknown>]>([
    ['connecting (cancels the dial)', { state: 'connecting' }],
    ['connected', { state: 'connected', server_id: 'a' }],
    ['switching', { state: 'switching', server_id: 'a' }],
    ['reconnecting (the loop the tray could not stop)', { state: 'reconnecting', kill_switch_blocking: true }],
    ['error while the kill switch holds the block', { state: 'error', kill_switch_blocking: true }],
    ['always-on block with no tunnel', { state: 'disconnected', kill_switch_blocking: true }],
  ])('%s: the main button is enabled and disconnects', async (_name, fields) => {
    setStatus(fields);
    render(<Dashboard />);
    expect(cta()).toBeEnabled();
    await userEvent.click(cta());
    await waitFor(() => expect(callsTo('disconnect_vpn')).toHaveLength(1));
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  it('a blocking state says so, in the canonical chip', () => {
    setStatus({ state: 'reconnecting', kill_switch_blocking: true });
    render(<Dashboard />);
    expect(screen.getByText('Kill Switch — all traffic blocked')).toBeInTheDocument();
  });

  it('disconnected, no block: Connect dials the fastest server when nothing is chosen (W2-028)', async () => {
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.getByText('Fastest server')).toBeInTheDocument();
    await userEvent.click(cta());
    // MR-2390: the fastest server is the client's pick, and Rust is told so.
    await waitFor(() =>
      expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'b', origin: 'automatic' }]]),
    );
  });
});

describe('Dashboard: errors with a way forward', () => {
  it('a background error shows the canonical copy, not a bare pill (W2-008)', () => {
    setStatus({ state: 'error', error: { code: 'pq_failed', message: 'PQ negotiation failed', retryable: true } });
    render(<Dashboard />);
    expect(screen.getByText(PQ_FAILED_COPY)).toBeInTheDocument();
    expect(screen.queryByText('PQ negotiation failed')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open Settings' })).toBeInTheDocument();
  });

  it('revoked reads as revoked, never "Session expired" (P1-parity-021)', () => {
    setStatus({ state: 'error', error: { code: 'revoked', message: 'x' } });
    render(<Dashboard />);
    expect(screen.getByText(REVOKED_COPY)).toBeInTheDocument();
    expect(screen.queryByText(/session expired/i)).not.toBeInTheDocument();
  });

  it('evicted says another device took over, never "revoked" (MR-2333)', () => {
    setStatus({ state: 'error', error: { code: 'evicted', message: 'Another device on your account took over this connection.' } });
    render(<Dashboard />);
    expect(screen.getByText(EVICTED_COPY)).toBeInTheDocument();
    expect(screen.queryByText(REVOKED_COPY)).not.toBeInTheDocument();
    expect(screen.queryByText(/session expired/i)).not.toBeInTheDocument();
  });

  it('a connection the server has no record of, the block held: says so, and Connect dials', async () => {
    setStatus({
      state: 'error',
      kill_switch_blocking: true,
      error: { code: 'session_lost', message: 'x', retryable: false },
    });
    render(<Dashboard />);
    expect(screen.getByText(SESSION_LOST_BLOCKED_COPY)).toBeInTheDocument();
    expect(screen.getByText('Kill Switch — all traffic blocked')).toBeInTheDocument();
    expect(screen.queryByText(REVOKED_COPY)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(callsTo('connect_vpn')).toHaveLength(1));
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
  });

  it('a reconnect give-up explains what stopped and that the block is still up (P1-parity-020)', () => {
    setStatus({ state: 'reconnecting' });
    const giveUp = parseVpnStatus({
      state: 'error',
      seq: null,
      kill_switch_blocking: true,
      gaveUp: { attempts: 10 },
      error: { code: 'server_unreachable', message: '' },
    })!;
    useAppStore.getState().applyVpnStatus(giveUp);
    render(<Dashboard />);
    expect(
      screen.getByText(/BirdoVPN stopped reconnecting after 10 attempts: the tunnel came up but never reached this server/),
    ).toBeInTheDocument();
    expect(screen.getByText(/The kill switch is still blocking traffic/)).toBeInTheDocument();
  });

  // MR-2390: the session's server was drained with nowhere to move it, and
  // the always-on kill switch holds the block (fail-closed). The screen says
  // the block is on purpose, Choose server opens the picker in one click, and
  // the pick connects there (the block stays until the new tunnel is up).
  describe('a drained server with nowhere to go, the block held', () => {
    const left = { code: 'server_unavailable', message: 'This server was taken out of service.', retryable: false };

    it('says the internet is blocked on purpose, and Choose server opens the picker in one click', async () => {
      setStatus({ state: 'error', kill_switch_blocking: true, error: left });
      render(<Dashboard />);
      expect(screen.getByText(SERVER_UNAVAILABLE_BLOCKED_COPY)).toBeInTheDocument();
      expect(screen.getByText('Kill Switch — all traffic blocked')).toBeInTheDocument();
      expect(screen.queryByRole('dialog', { name: 'Choose a server' })).not.toBeInTheDocument();

      const choose = screen.getAllByRole('button', { name: 'Choose server' });
      expect(choose).toHaveLength(1);
      await userEvent.click(choose[0]);
      const sheet = await screen.findByRole('dialog', { name: 'Choose a server' });

      await userEvent.click(within(sheet).getByRole('button', { name: /^Connect to Node b,/ }));
      await waitFor(() =>
        expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'b', origin: 'user' }]]),
      );
      expect(callsTo('disconnect_vpn')).toHaveLength(0);
    });

    it('without the block, the copy claims none and a pick only changes the card, as before', async () => {
      setStatus({ state: 'error', error: left });
      render(<Dashboard />);
      expect(screen.queryByText(SERVER_UNAVAILABLE_BLOCKED_COPY)).not.toBeInTheDocument();
      expect(screen.getByText("This server isn't available right now. Try another location.")).toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: 'Choose server' }));
      const sheet = await screen.findByRole('dialog', { name: 'Choose a server' });
      await userEvent.click(within(sheet).getByRole('button', { name: /^Connect to Node b,/ }));
      await waitFor(() => expect(useAppStore.getState().currentServer?.id).toBe('b'));
      expect(callsTo('connect_vpn')).toHaveLength(0);
    });
  });

  it('"Kill Switch arms once connected" while it is on but idle (P1-parity-019)', () => {
    useAppStore.setState({ settings: { ...defaultSettings, killSwitchEnabled: true } });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.getByText('Kill Switch arms once connected')).toBeInTheDocument();
  });
});

describe('serverTitle / serverSubtitle — a row never repeats its own name (pure)', () => {
  const N = (name: string, city: string, country: string) => ({ name, city, country });
  it.each<[ReturnType<typeof N>, string, string]>([
    // Nodes are named after their city: the subtitle keeps only what is new.
    [N('birdo-vpn-frankfurt', 'Frankfurt', 'Germany'), 'birdo-vpn-frankfurt', 'Germany'],
    [N('birdo-vpn-losangeles', 'Los Angeles', 'United States'), 'birdo-vpn-losangeles', 'United States'],
    [N('birdo-vpn-saopaulo', 'São Paulo', 'Brazil'), 'birdo-vpn-saopaulo', 'Brazil'],
    [N('Frankfurt #1', 'Frankfurt', 'Germany'), 'Frankfurt #1', 'Germany'],
    // A city the name does not carry is information, and stays.
    [N('birdo-vpn-newyork', 'New Jersey', 'United States'), 'birdo-vpn-newyork', 'New Jersey, United States'],
    [N('birdo-vpn-tokyo', '東京', 'Japan'), 'birdo-vpn-tokyo', '東京, Japan'],
    // Whole words only: "Nice" is not said by "venice".
    [N('birdo-vpn-venice', 'Nice', 'France'), 'birdo-vpn-venice', 'Nice, France'],
    // Everything already said: no subtitle at all.
    [N('birdo-vpn-singapore', 'Singapore', 'Singapore'), 'birdo-vpn-singapore', ''],
    // No name: the place is the title, and is not repeated under it.
    [N('', 'Tokyo', 'Japan'), 'Tokyo', 'Japan'],
    [N('', '', 'Japan'), 'Japan', ''],
  ])('%o → %s / %s', (server, title, subtitle) => {
    expect(serverTitle(server)).toBe(title);
    expect(serverSubtitle(server)).toBe(subtitle);
  });
});

describe('Dashboard: the server sheet', () => {
  it('a plan-locked row is reachable and explains the upgrade; an offline row says "Offline" (W2-015)', async () => {
    useAppStore.setState({
      servers: [S('a'), S('locked', { isAccessible: false, minPlan: 'SOVEREIGN' }), S('down', { isOnline: false })],
    });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    await userEvent.click(screen.getByTestId('server-selector'));
    const sheet = await screen.findByRole('dialog', { name: 'Choose a server' });
    const locked = within(sheet).getByRole('button', { name: /Locked — requires the Sovereign plan/ });
    expect(locked).not.toBeDisabled();
    await userEvent.click(locked);
    expect(useAppStore.getState().notice?.text).toBe('This server requires the Sovereign plan. Upgrade to unlock.');
    expect(within(sheet).getByText('Offline')).toBeInTheDocument();
  });

  it('a failed server load opens to an error with Retry, not "No servers match" (W2-014)', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_servers') throw 'offline';
      return undefined;
    });
    useAppStore.setState({ servers: [], serversStatus: 'error' });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.getByText("Couldn't load servers")).toBeInTheDocument();
    // The card opens the sheet (it used to do nothing on an empty list) and
    // retries on the way.
    await userEvent.click(screen.getByTestId('server-selector'));
    const sheet = await screen.findByRole('dialog');
    expect(await within(sheet).findByText("Couldn't load servers")).toBeInTheDocument();
    const before = callsTo('get_servers').length;
    await userEvent.click(within(sheet).getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(callsTo('get_servers').length).toBe(before + 1));
  });

  // Owner 2026-10-21: the picker "prints the server names twice just
  // different sizes" — "birdo-vpn-frankfurt" over "Frankfurt, Germany", under
  // a pinned "Fastest server" row that named the same server a third time.
  it('names each server once: no pinned "Fastest server" row, and no row or card repeats a name', async () => {
    useAppStore.setState({
      servers: [
        S('fra', { name: 'birdo-vpn-frankfurt', city: 'Frankfurt', country: 'Germany', load: 5 }),
        S('nyc', { name: 'birdo-vpn-newyork', city: 'New Jersey', country: 'United States', countryCode: 'US' }),
      ],
    });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    // The card: the automatic pick, its server named once (W2-028 keeps the title).
    const card = screen.getByTestId('server-selector');
    expect(within(card).getByText('Fastest server')).toBeInTheDocument();
    expect(within(card).getByText('birdo-vpn-frankfurt · Germany')).toBeInTheDocument();
    expect(card.textContent?.match(/frankfurt/gi)).toHaveLength(1);

    await userEvent.click(card);
    const sheet = await screen.findByRole('dialog', { name: 'Choose a server' });
    expect(within(sheet).queryByText('Fastest server')).not.toBeInTheDocument();
    const rows = within(sheet).getAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent?.match(/frankfurt/gi)).toHaveLength(1);
    expect(within(rows[0]).getByText('birdo-vpn-frankfurt')).toBeInTheDocument();
    expect(within(rows[0]).getByText('Germany')).toBeInTheDocument();
    expect(within(rows[0]).getByRole('button', { name: 'Connect to birdo-vpn-frankfurt, Germany' })).toBeInTheDocument();
    expect(within(rows[1]).getByText('New Jersey, United States')).toBeInTheDocument();
  });
});

describe('Dashboard: Multi-Hop and identity', () => {
  it('the route cannot be edited on a live session, and the pill says Multi-Hop (W2-010, P1-017)', async () => {
    useAppStore.setState({
      account: { ...useAppStore.getState().account, plan: 'SOVEREIGN' },
      settings: { ...defaultSettings, killSwitchEnabled: false, multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'b' },
    });
    setStatus({
      state: 'connected',
      multi_hop: { entry_id: 'a', entry_name: 'Node a', exit_id: 'b', exit_name: 'Node b' },
    });
    render(<Dashboard />);
    expect(screen.getByText('Protected · Multi-Hop')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Entry server: Node a/ })).toBeDisabled();
    expect(screen.getByText('Disconnect to change your route.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Multi-Hop/ }));
    expect(useAppStore.getState().settings.multiHopEnabled).toBe(true);
    expect(callsTo('save_settings')).toHaveLength(0);
  });

  describe('Multi-Hop is on, and the session takes one server (a birdo://connect link, MR-3619)', () => {
    const pair = { multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'b' };
    beforeEach(() => {
      useAppStore.setState({
        settings: { ...defaultSettings, killSwitchEnabled: false, ...pair },
        servers: [S('a'), S('b'), S('c')],
        currentServer: S('c'),
      });
    });

    it.each(['connected', 'reconnecting', 'switching'])('%s: the card names that server, not the pair', (state) => {
      setStatus({ state, server_id: 'c' });
      render(<Dashboard />);
      expect(screen.getByTestId('server-selector')).toHaveTextContent('Node c');
      expect(screen.queryByRole('button', { name: /^Entry server/ })).not.toBeInTheDocument();
    });

    it('a Multi-Hop session that reconnects keeps its pair, and no card to click', () => {
      // As Rust sends it: the server id goes with the tunnel, the route stays.
      const multi_hop = { entry_id: 'b', entry_name: 'Node b', exit_id: 'a', exit_name: 'Node a' };
      setStatus({ state: 'connected', server_id: 'a', multi_hop });
      setStatus({ state: 'reconnecting', server_id: null, multi_hop });
      render(<Dashboard />);
      expect(screen.getByRole('button', { name: /^Entry server: Node b/ })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^Exit server: Node a/ })).toBeDisabled();
      expect(screen.queryByTestId('server-selector')).not.toBeInTheDocument();
    });

    it.each(['disconnected', 'connecting', 'error'])('%s: the pair, which is what Connect takes', (state) => {
      setStatus({ state });
      render(<Dashboard />);
      expect(screen.getByRole('button', { name: /^Entry server: Node a/ })).toBeInTheDocument();
      expect(screen.queryByTestId('server-selector')).not.toBeInTheDocument();
    });
  });

  it('an unknown plan shows no lock and routes to no upsell (W2-011)', async () => {
    useAppStore.setState({ account: { ...useAppStore.getState().account, plan: null } });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name: 'Multi-Hop' }));
    expect(useAppStore.getState().navStack).toEqual([]);
  });

  // MR-1517: Multi-Hop follows the server's plan-gating table. On main the
  // rank was hard-coded (Sovereign only), whatever the server said.
  it("Multi-Hop follows the server's plan-gating table, and names the plan it comes with", async () => {
    setStatus({ state: 'disconnected' });
    // The default table: an Operative user sees it locked, for Sovereign.
    const { unmount } = render(<Dashboard />);
    expect(screen.getByRole('button', { name: 'Multi-Hop (Sovereign plan)' })).toBeInTheDocument();
    unmount();

    useAppStore.setState({ planGates: { OPERATIVE: { multiHop: true } } });
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name: 'Multi-Hop' }));
    expect(useAppStore.getState().settings.multiHopEnabled).toBe(true);
    expect(useAppStore.getState().navStack).toEqual([]);
  });

  // MR-918: told by `/auth/me`'s isAnonymous, which the same answer as the
  // synthetic email always carries — not by parsing the email.
  it('never renders the synthetic anonymous address (P1-parity-007)', () => {
    useAppStore.setState({
      userEmail: 'anon_123456789012345678901234@anonymous.local',
      account: { ...useAppStore.getState().account, isAnonymous: true },
    });
    setStatus({ state: 'disconnected' });
    const { container } = render(<Dashboard />);
    expect(screen.getByText('Anonymous account')).toBeInTheDocument();
    expect(container.textContent).not.toContain('anon_');
    expect(container.textContent).not.toContain('1234567890');
  });

  // MR-2014: an email-form sign-in with the synthetic address puts it in
  // `userEmail` before `/auth/me` says the account is anonymous. On main it
  // was shown, credential and all, until that answer came in.
  it('never renders the synthetic address before /auth/me has answered either', () => {
    useAppStore.setState({
      userEmail: 'anon_123456789012345678901234@anonymous.local',
      account: { ...useAppStore.getState().account, email: null, isAnonymous: null },
    });
    setStatus({ state: 'disconnected' });
    const { container } = render(<Dashboard />);
    expect(container.textContent).not.toContain('anon_');
    expect(container.textContent).not.toContain('@anonymous.local');
    expect(container.textContent).not.toContain('1234567890');
  });

  it('a real address is still shown', () => {
    useAppStore.setState({
      userEmail: 'member@example.com',
      account: { ...useAppStore.getState().account, email: null, isAnonymous: false },
    });
    setStatus({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.getByText('member@example.com')).toBeInTheDocument();
  });
});
