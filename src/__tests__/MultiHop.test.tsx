/**
 * Multi-Hop can always be turned off, and a route the plan does not include
 * says so (MR-3510). So does a pair in one country, and a change of
 * only the exit on a live route.
 *
 * After a downgrade the switch comes before the plan check, and a refusal
 * (state `error`) is no session: the pair and the switch can be changed.
 *
 * Against the real store, from the status as Rust sends it.
 *
 * Run: npx vitest run src/__tests__/MultiHop.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Dashboard } from '@/components/Dashboard';
import { LiveAnnouncer } from '@/components/LiveAnnouncer';
import {
  MULTI_HOP_EXIT_CHANGE_COPY,
  MULTI_HOP_NOT_IN_PLAN_COPY,
  MULTI_HOP_SAME_COUNTRY_COPY,
} from '@/lib/errors';
import { parseVpnStatus } from '@/lib/ipc';
import { cancelScheduledReapply, forgetKillSwitchChoices } from '@/session/settings-persist';
import { connectMultiHop, connectPreferred } from '@/session/vpn-actions';
import { defaultSettings, useAppStore, type Server } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');

const mockedInvoke = vi.mocked(invoke);
let saveFails = false;
/** What `get_vpn_status` answers; undefined: the status stays as it is. */
let rust: Record<string, unknown> | undefined;
/** The mark the window had set when Rust got `connect_multi_hop`. */
let marked: unknown;

const server = (id: string, country: string, countryCode: string): Server => ({
  id,
  name: `Node ${id}`,
  country,
  countryCode,
  city: '',
  load: 10,
  isPremium: false,
  isHighSpeed: false,
  isPortForwarding: false,
  isOnline: true,
  isAccessible: true,
});

const failed = (code: string) => ({ state: 'error', error: { code, message: 'x', retryable: false } });
const REFUSED = failed('multi_hop_not_in_plan');
/** Of a live session. After one that broke off, Rust can go on naming it. */
const ROUTE = { multi_hop: { entry_id: 'a', entry_name: 'Node a', exit_id: 'b', exit_name: 'Node b' } };

const OFF = { multi_hop_enabled: false, multi_hop_entry_node_id: null, multi_hop_exit_node_id: null };
const LOCKED_COPY = 'Disconnect to change your route.';

function status(fields: Record<string, unknown>): void {
  const parsed = parseVpnStatus({ seq: null, kill_switch_blocking: false, error: null, ...fields });
  if (!parsed) throw new Error('not a status');
  act(() => {
    useAppStore.getState().applyVpnStatus(parsed);
  });
}

const setPlan = (plan: string | null) =>
  useAppStore.setState({ account: { ...useAppStore.getState().account, plan } });
const settings = () => useAppStore.getState().settings;
const notice = () => useAppStore.getState().notice?.text;
const calls = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
const saves = () => calls('save_settings').map(([, a]) => (a as { settings: Record<string, unknown> }).settings);

const toggle = () => screen.getByRole('button', { name: /^Multi-Hop/ });
const mainButton = () => screen.getByTestId('connect-button');

beforeEach(() => {
  saveFails = false;
  rust = undefined;
  marked = undefined;
  cancelScheduledReapply();
  forgetKillSwitchChoices();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    navStack: [],
    notice: null,
    planGates: {},
    servers: [server('a', 'Germany', 'DE'), server('b', 'Sweden', 'SE'), server('c', 'Japan', 'JP')],
    serversStatus: 'ready',
    settings: {
      ...defaultSettings,
      killSwitchEnabled: false,
      multiHopEnabled: true,
      multiHopEntryNodeId: 'a',
      multiHopExitNodeId: 'b',
    },
  });
  setPlan('RECON');
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'save_settings' && saveFails) throw 'disk full';
    if (cmd === 'get_vpn_status') return rust;
    if (cmd === 'connect_multi_hop') {
      marked = useAppStore.getState().pendingAction;
      // birdo-web's `refusalReason: "plan"`, as Rust sends it on.
      rust = { seq: null, kill_switch_blocking: false, ...REFUSED };
      throw REFUSED.error;
    }
    return undefined;
  });
});

afterEach(() => cancelScheduledReapply());

describe('Multi-Hop is on, and the plan does not include it', () => {
  it.each<[string, string | null]>([
    ['a plan without it', 'RECON'],
    ['a plan that is not known yet', null],
  ])('%s: the button shows it on, and one click turns it off', async (_which, plan) => {
    setPlan(plan);
    status({ state: 'disconnected' });
    render(<Dashboard />);
    expect(toggle()).toHaveAttribute('aria-pressed', 'true');
    expect(toggle()).toHaveAccessibleName('Multi-Hop');

    await userEvent.click(toggle());
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject(OFF);
    expect(toggle()).toHaveAttribute('aria-pressed', 'false');
    // Nobody asks for the plan, and nothing leads to the plans.
    expect(calls('get_subscription_status')).toHaveLength(0);
    expect(useAppStore.getState().navStack).toEqual([]);
    expect(notice()).toBeUndefined();

    // Back to one server.
    expect(screen.queryByRole('button', { name: /^Entry server/ })).not.toBeInTheDocument();
    await userEvent.click(mainButton());
    await waitFor(() => expect(calls('connect_vpn')).toHaveLength(1));
    expect(calls('connect_multi_hop')).toHaveLength(0);
  });

  it('says so when the server refuses it, and its button leads back to one server', async () => {
    status({ state: 'disconnected' });
    render(
      <>
        <Dashboard />
        <LiveAnnouncer />
      </>,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Connect Multi-Hop' }));
    expect(calls('connect_multi_hop')).toEqual([['connect_multi_hop', { entryNodeId: 'a', exitNodeId: 'b' }]]);
    expect(await screen.findByText(MULTI_HOP_NOT_IN_PLAN_COPY)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer')).toHaveTextContent(MULTI_HOP_NOT_IN_PLAN_COPY);
    // The command has settled: Rust's state was read again.
    await waitFor(() => expect(useAppStore.getState().pendingAction).toBeNull());

    await userEvent.click(screen.getByRole('button', { name: 'Turn off Multi-Hop' }));
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject(OFF);
    // The sentence is over with the switch, for a screen reader as well.
    expect(screen.queryByText(MULTI_HOP_NOT_IN_PLAN_COPY)).not.toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer')).not.toHaveTextContent(MULTI_HOP_NOT_IN_PLAN_COPY);
    expect(useAppStore.getState().navStack).toEqual([]);

    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(calls('connect_vpn')).toHaveLength(1));
    expect(calls('connect_multi_hop')).toHaveLength(1);
  });

  it('a save that fails leaves Multi-Hop on, and the message with it', async () => {
    saveFails = true;
    status(REFUSED);
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name: 'Turn off Multi-Hop' }));
    await waitFor(() => expect(notice()).toBeDefined());
    expect(settings()).toMatchObject({ multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'b' });
    expect(screen.getByText(MULTI_HOP_NOT_IN_PLAN_COPY)).toBeInTheDocument();
  });

  it('with the traffic held, turning it off touches no block, and the main button still releases it', async () => {
    status({ ...REFUSED, kill_switch_blocking: true });
    render(<Dashboard />);
    await userEvent.click(toggle());
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject(OFF);
    expect(screen.getByText('Kill Switch — all traffic blocked')).toBeInTheDocument();
    expect(calls('disconnect_vpn')).toHaveLength(0);
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(calls('disconnect_vpn')).toHaveLength(1));
  });
});

describe('turning Multi-Hop on still asks for the plan first', () => {
  beforeEach(() =>
    useAppStore.setState({
      settings: { ...settings(), multiHopEnabled: false, multiHopEntryNodeId: null, multiHopExitNodeId: null },
    }),
  );

  it('a plan without it: locked, and a click leads to the plans', async () => {
    status({ state: 'disconnected' });
    render(<Dashboard />);
    const locked = screen.getByRole('button', { name: 'Multi-Hop (Sovereign plan)' });
    expect(locked).toHaveAttribute('aria-pressed', 'false');
    await userEvent.click(locked);
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
    expect(saves()).toHaveLength(0);
  });

  it('a plan that is not known yet: a click asks for it and turns nothing on', async () => {
    setPlan(null);
    status({ state: 'disconnected' });
    render(<Dashboard />);
    await userEvent.click(toggle());
    expect(notice()).toBe('Checking your plan…');
    expect(calls('get_subscription_status')).toHaveLength(1);
    expect(settings().multiHopEnabled).toBe(false);
    expect(saves()).toHaveLength(0);
  });

  it('a plan with it: not over a running session, and again once a connect has failed', async () => {
    setPlan('SOVEREIGN');
    status({ state: 'connected', server_id: 'a' });
    render(<Dashboard />);
    await userEvent.click(toggle());
    expect(notice()).toBe(LOCKED_COPY);
    expect(saves()).toHaveLength(0);

    status({ state: 'error', server_id: 'a', error: { code: 'server_unreachable', message: '' } });
    await userEvent.click(toggle());
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject({ multi_hop_enabled: true });
  });
});

describe('after a failed connect the route is free', () => {
  beforeEach(() => setPlan('SOVEREIGN'));

  it.each<[string, Record<string, unknown>]>([
    ['the server refused the route', REFUSED],
    ['a session broke off, and its route was refused', { ...REFUSED, ...ROUTE }],
    ['a server of the pair is not available', failed('server_unavailable')],
    ['no handshake came', failed('server_unreachable')],
    ['the traffic is held', { ...failed('server_unreachable'), kill_switch_blocking: true }],
  ])('%s: another exit can be chosen, and the pair shows it', async (_why, fields) => {
    status(fields);
    render(<Dashboard />);
    expect(screen.queryByText(LOCKED_COPY)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Exit server: Node b/ }));
    const sheet = await screen.findByRole('dialog', { name: 'Choose exit server' });
    await userEvent.click(within(sheet).getByRole('button', { name: /^Connect to Node c,/ }));
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject({
      multi_hop_enabled: true,
      multi_hop_entry_node_id: 'a',
      multi_hop_exit_node_id: 'c',
    });
    expect(await screen.findByRole('button', { name: /^Exit server: Node c/ })).toBeInTheDocument();
  });

  it('shows the pair the user chose, not the route of the session that broke off', () => {
    useAppStore.setState({ settings: { ...settings(), multiHopEntryNodeId: 'c' } });
    status({ ...failed('server_unreachable'), ...ROUTE });
    render(<Dashboard />);
    expect(screen.getByRole('button', { name: /^Entry server: Node c/ })).toBeEnabled();
  });

  it('without Multi-Hop it is one server again, whatever route Rust still names', async () => {
    useAppStore.setState({ settings: { ...defaultSettings, killSwitchEnabled: false } });
    status({ ...failed('server_unreachable'), ...ROUTE });
    render(<Dashboard />);
    expect(screen.queryByRole('button', { name: /^Entry server/ })).not.toBeInTheDocument();
    expect(screen.getByTestId('server-selector')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(calls('connect_vpn')).toHaveLength(1));
  });

  it('"Choose server" opens the list of the pair, not the one a pick changes nothing in', async () => {
    status(failed('server_unreachable'));
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name: 'Choose server' }));
    const sheet = await screen.findByRole('dialog', { name: 'Choose entry server' });
    await userEvent.click(within(sheet).getByRole('button', { name: /^Connect to Node c,/ }));
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0]).toMatchObject({ multi_hop_entry_node_id: 'c', multi_hop_exit_node_id: 'b' });
  });
});

describe('two servers in one country are no route', () => {
  const US = [server('a', 'United States', 'US'), server('d', 'United States', ' us')];
  const choose = (entry: string, exit: string | null) =>
    useAppStore.setState({
      settings: { ...settings(), multiHopEntryNodeId: entry, multiHopExitNodeId: exit },
    });
  const pickExit = async (id: string) => {
    await userEvent.click(screen.getByRole('button', { name: /^Exit server:/ }));
    const sheet = await screen.findByRole('dialog', { name: 'Choose exit server' });
    await userEvent.click(within(sheet).getByRole('button', { name: new RegExp(`^Connect to Node ${id},`) }));
    await waitFor(() => expect(settings().multiHopExitNodeId).toBe(id));
  };

  beforeEach(() => {
    setPlan('SOVEREIGN');
    useAppStore.setState({ servers: [...US, server('c', 'Japan', 'JP'), server('e', 'Germany', 'DE')] });
    choose('a', 'c');
  });

  it('the pair says so as soon as it is picked, and is not dialled', async () => {
    status({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.queryByText(MULTI_HOP_SAME_COUNTRY_COPY)).not.toBeInTheDocument();
    expect(mainButton()).toBeEnabled();

    await pickExit('d');
    expect(screen.getByText(MULTI_HOP_SAME_COUNTRY_COPY)).toBeInTheDocument();
    expect(mainButton()).toBeDisabled();

    await pickExit('e');
    expect(screen.queryByText(MULTI_HOP_SAME_COUNTRY_COPY)).not.toBeInTheDocument();
    expect(mainButton()).toBeEnabled();
  });

  it('one server twice still says that it is one server', () => {
    choose('a', 'a');
    status({ state: 'disconnected' });
    render(<Dashboard />);
    expect(screen.getByText('Entry and exit must be different servers.')).toBeInTheDocument();
    expect(screen.queryByText(MULTI_HOP_SAME_COUNTRY_COPY)).not.toBeInTheDocument();
    expect(mainButton()).toBeDisabled();
  });

  it('Auto-Connect and the other ways to connect say so too, and dial nothing', async () => {
    choose('a', 'd');
    await expect(connectPreferred({ unattended: true })).resolves.toBe(false);
    expect(notice()).toBe(MULTI_HOP_SAME_COUNTRY_COPY);
    expect(calls('connect_multi_hop')).toHaveLength(0);

    for (const exit of [null, 'a', 'gone']) {
      choose('a', exit);
      await expect(connectPreferred()).resolves.toBe(false);
      expect(notice()).toBe('Choose your Multi-Hop entry and exit servers first.');
    }
    expect(calls('connect_multi_hop')).toHaveLength(0);
  });

  it('with no server list nobody can tell, so the server decides', async () => {
    choose('a', 'd');
    useAppStore.setState({ servers: [] });
    await connectPreferred();
    expect(calls('connect_multi_hop')).toEqual([['connect_multi_hop', { entryNodeId: 'a', exitNodeId: 'd' }]]);
  });

  it('a refusal says so until the pair is another one', async () => {
    choose('a', 'd');
    status(failed('multi_hop_same_country'));
    render(
      <>
        <Dashboard />
        <LiveAnnouncer />
      </>,
    );
    // In the banner and at the pair.
    expect(screen.getAllByText(MULTI_HOP_SAME_COUNTRY_COPY)).toHaveLength(2);
    expect(screen.getByTestId('vpn-announcer')).toHaveTextContent(MULTI_HOP_SAME_COUNTRY_COPY);

    await userEvent.click(screen.getByRole('button', { name: 'Choose server' }));
    const sheet = await screen.findByRole('dialog', { name: 'Choose entry server' });
    await userEvent.click(within(sheet).getByRole('button', { name: /^Connect to Node c,/ }));
    await waitFor(() => expect(settings().multiHopEntryNodeId).toBe('c'));
    expect(screen.queryByText(MULTI_HOP_SAME_COUNTRY_COPY)).not.toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer')).not.toHaveTextContent(MULTI_HOP_SAME_COUNTRY_COPY);
  });

  it('and until Multi-Hop is off', async () => {
    choose('a', 'd');
    status(failed('multi_hop_same_country'));
    render(<Dashboard />);
    await userEvent.click(toggle());
    await waitFor(() => expect(settings().multiHopEnabled).toBe(false));
    expect(screen.queryByText(MULTI_HOP_SAME_COUNTRY_COPY)).not.toBeInTheDocument();
  });

  it('and as long as the list cannot say where the two are', () => {
    choose('a', 'd');
    useAppStore.setState({ servers: [] });
    status(failed('multi_hop_same_country'));
    render(<Dashboard />);
    expect(screen.getByText(MULTI_HOP_SAME_COUNTRY_COPY)).toBeInTheDocument();
  });
});

describe('another exit on a live route needs a disconnect first', () => {
  beforeEach(() => setPlan('SOVEREIGN'));

  it('says so, and its button disconnects', async () => {
    status(failed('multi_hop_exit_change'));
    render(<Dashboard />);
    expect(screen.getByText(MULTI_HOP_EXIT_CHANGE_COPY)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(calls('disconnect_vpn')).toHaveLength(1));
  });

  // What the notification goes by (SessionController.test.tsx).
  it.each([
    ['connected', 'switching'],
    ['reconnecting', 'switching'],
    ['disconnected', 'connecting'],
    ['error', 'connecting'],
  ])('from %s the connect is marked as %s', async (state, mark) => {
    status({ state, ...(mark === 'switching' ? { server_id: 'b', ...ROUTE } : {}) });
    await connectMultiHop('a', 'c');
    expect(marked).toBe(mark);
  });
});

describe('while a session is up, or on its way, the route stays as it is (W2-010)', () => {
  it.each(['connected', 'connecting', 'switching', 'reconnecting', 'disconnecting'])(
    '%s: a click says how to change it, and saves nothing',
    async (state) => {
      status({ state, server_id: 'a', ...ROUTE });
      render(<Dashboard />);
      expect(toggle()).toHaveAccessibleName('Multi-Hop (disconnect to change your route)');
      expect(screen.getByRole('button', { name: /^Entry server: Node a/ })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^Exit server: Node b/ })).toBeDisabled();
      await userEvent.click(toggle());
      expect(notice()).toBe(LOCKED_COPY);
      expect(settings().multiHopEnabled).toBe(true);
      expect(saves()).toHaveLength(0);
    },
  );

  it('a connect on its way locks it before Rust has said anything', async () => {
    status(REFUSED);
    act(() => useAppStore.setState({ pendingAction: 'connecting' }));
    render(<Dashboard />);
    await userEvent.click(toggle());
    expect(notice()).toBe(LOCKED_COPY);
    expect(saves()).toHaveLength(0);
  });

  it.each([
    ['server_unavailable', 'Choose server'],
    ['multi_hop_not_in_plan', 'Turn off Multi-Hop'],
  ])('nor does the button of %s, whose banner still stands then', async (code, name) => {
    status(failed(code));
    act(() => useAppStore.setState({ pendingAction: 'connecting' }));
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name }));
    expect(notice()).toBe(LOCKED_COPY);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(settings().multiHopEnabled).toBe(true);
    expect(saves()).toHaveLength(0);
  });
});
