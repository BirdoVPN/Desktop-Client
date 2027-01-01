/**
 * The DNS banner (live run on the owner's PC, WIN-FIX-1): it showed Rust's
 * raw line ("… SMHNR may race the tunnel") as its message. Rust's entries are
 * free text, so the banner now says one human sentence and keeps the entries
 * behind Details.
 *
 * Against the real store.
 *
 * Run: npx vitest run src/__tests__/HomeBanners.test.tsx
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { LiveAnnouncer } from '@/components/LiveAnnouncer';
import { DNS_DEGRADED_COPY, HomeBanners, NAMES_ELSEWHERE_COPY } from '@/components/home/HomeBanners';
import {
  ADDRESS_BLOCKED_COPY,
  DEVICE_LIMIT_COPY,
  KILLSWITCH_HOLDING_COPY,
  MULTI_HOP_NOT_IN_PLAN_COPY,
  SERVER_UNAVAILABLE_BLOCKED_COPY,
  SESSION_LOST_BLOCKED_COPY,
  SESSION_LOST_COPY,
} from '@/lib/errors';
import { parseVpnStatus, type IpcError } from '@/lib/ipc';
import { useAppStore } from '@/store/app-store';

const RAW = 'Wi-Fi: Ethernet DNS 192.0.2.53 still set; SMHNR may race the tunnel';

beforeEach(() => {
  useAppStore.setState({
    isAdmin: true,
    connectionState: 'disconnected',
    dnsDegraded: [],
    giveUp: null,
    vpnError: null,
    commandError: null,
    killSwitchBlocking: false,
  });
});

describe('the DNS banner', () => {
  it('says one human sentence, never a raw Rust line', () => {
    useAppStore.setState({ dnsDegraded: [RAW] });
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(DNS_DEGRADED_COPY)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('SMHNR');
    expect(document.body.textContent).not.toContain('192.0.2.53');
  });

  it("keeps Rust's lines behind Details, every one of them", async () => {
    useAppStore.setState({
      dnsDegraded: [RAW, "The VPN's DNS servers could not be set, so websites may not load"],
    });
    render(<HomeBanners onAction={() => {}} />);
    const details = screen.getByRole('button', { name: 'Details' });
    expect(details).toHaveAttribute('aria-expanded', 'false');

    await userEvent.click(details);
    expect(screen.getByRole('button', { name: 'Hide details' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText(RAW)).toBeInTheDocument();
    expect(screen.getByText("The VPN's DNS servers could not be set, so websites may not load")).toBeInTheDocument();
    // Still one sentence for the banner itself, however many lines.
    expect(screen.getAllByText(DNS_DEGRADED_COPY)).toHaveLength(1);

    await userEvent.click(screen.getByRole('button', { name: 'Hide details' }));
    expect(document.body.textContent).not.toContain('SMHNR');
  });

  it('is absent when Rust reports nothing', () => {
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.queryByText(DNS_DEGRADED_COPY)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Details' })).not.toBeInTheDocument();
  });
});

/** A second VPN answers website names: what Rust's name watch puts into the status. */
describe('website names answered by something else', () => {
  const report = (status: Record<string, unknown>) =>
    act(() => {
      useAppStore.getState().applyVpnStatus(parseVpnStatus({ state: 'connected', ...status })!);
    });

  it('is said while it is so, on the screen and to a screen reader, with what to do', () => {
    render(
      <>
        <HomeBanners onAction={() => {}} />
        <LiveAnnouncer />
      </>,
    );
    const announced = () => screen.getByTestId('vpn-announcer').textContent;
    report({ namesElsewhere: false });
    expect(screen.queryByText(NAMES_ELSEWHERE_COPY)).not.toBeInTheDocument();
    expect(announced()).not.toContain(NAMES_ELSEWHERE_COPY);

    report({ namesElsewhere: true });
    expect(screen.getByText(NAMES_ELSEWHERE_COPY)).toBeInTheDocument();
    expect(announced()).toContain(NAMES_ELSEWHERE_COPY);
    expect(NAMES_ELSEWHERE_COPY).toContain('Turn the other program off.');

    report({ state: 'disconnected', namesElsewhere: false });
    expect(screen.queryByText(NAMES_ELSEWHERE_COPY)).not.toBeInTheDocument();
    expect(announced()).not.toContain(NAMES_ELSEWHERE_COPY);
  });

  it('says nothing when Rust does not say, and never that names are safe', () => {
    render(<HomeBanners onAction={() => {}} />);
    report({});
    expect(document.body.textContent).toBe('');
  });
});

/**
 * MR-2111: a failed connect kept its tunnel in place of the block the kill
 * switch could not put up (Desktop #313): `error`, `killswitch_failed`, and
 * `kill_switch_blocking`. The banner offered Try again, which repeats the same
 * failure, and never said that traffic is held or how to release it.
 */
describe('the kill-switch error while traffic is held', () => {
  // `session::kept_tunnel_error` as Rust sends it.
  const KEPT: IpcError = {
    code: 'killswitch_failed',
    message:
      'The kill switch could not block traffic, so the old tunnel is kept in place and nothing leaves ' +
      'outside it. Disconnect to release it.',
    retryable: true,
    retry_after_secs: null,
  };

  it('says traffic is held and offers Disconnect, never Try again', async () => {
    useAppStore.setState({ connectionState: 'error', vpnError: KEPT, killSwitchBlocking: true });
    const onAction = vi.fn();
    render(<HomeBanners onAction={onAction} />);

    expect(screen.getByText(KILLSWITCH_HOLDING_COPY)).toBeInTheDocument();
    expect(KILLSWITCH_HOLDING_COPY).toMatch(/traffic is held/);
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/Try again/);

    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    expect(onAction).toHaveBeenCalledTimes(1);
    expect(onAction).toHaveBeenCalledWith('disconnect');
  });

  it('keeps Try again for a kill-switch failure that holds nothing', () => {
    useAppStore.setState({ connectionState: 'error', vpnError: KEPT, killSwitchBlocking: false });
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.queryByText(KILLSWITCH_HOLDING_COPY)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disconnect' })).not.toBeInTheDocument();
  });
});

/**
 * MR-2390: the session's server was drained and there was nowhere to move it.
 * Rust ends it as `server_unavailable`; under the always-on kill switch the
 * block stays (fail-closed). The banner says the block is on purpose and
 * offers one Choose server; without the block it claims none.
 */
describe('an unavailable server while traffic is held', () => {
  // `reconnect_policy::server_left_error` as Rust sends it; the banner words it by code.
  const LEFT: IpcError = {
    code: 'server_unavailable',
    message: 'This server was taken out of service. Choose another location to connect.',
    retryable: false,
    retry_after_secs: null,
  };

  it('says the internet is blocked on purpose, with one Choose server', async () => {
    useAppStore.setState({ connectionState: 'error', vpnError: LEFT, killSwitchBlocking: true });
    const onAction = vi.fn();
    render(<HomeBanners onAction={onAction} />);

    expect(screen.getByText(SERVER_UNAVAILABLE_BLOCKED_COPY)).toBeInTheDocument();
    expect(document.body.textContent).toMatch(/blocked on purpose by the always-on kill switch/);
    expect(document.body.textContent).not.toContain('taken out of service. Choose another location');
    const choose = screen.getAllByRole('button', { name: 'Choose server' });
    expect(choose).toHaveLength(1);
    expect(screen.getAllByRole('button')).toHaveLength(1);

    await userEvent.click(choose[0]);
    expect(onAction).toHaveBeenCalledTimes(1);
    expect(onAction).toHaveBeenCalledWith('choose_server');
  });

  it('claims no block when nothing is held, and still offers Choose server', () => {
    useAppStore.setState({ connectionState: 'error', vpnError: LEFT, killSwitchBlocking: false });
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.queryByText(SERVER_UNAVAILABLE_BLOCKED_COPY)).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/block/i);
    expect(screen.getByRole('button', { name: 'Choose server' })).toBeInTheDocument();
  });
});

/**
 * The server has no record of the connection. Rust ends it as
 * `session_lost`; under the always-on kill switch the block stays. The banner
 * says so and offers Connect; without the block it claims none.
 */
describe('a connection the server has no record of', () => {
  // `reconnect_policy::session_lost_error` as Rust sends it; the banner words it by code.
  const LOST: IpcError = {
    code: 'session_lost',
    message: 'This connection is no longer active. Connect again to start a new one.',
    retryable: false,
    retry_after_secs: null,
  };

  it('says the internet is blocked on purpose, with one Connect', async () => {
    useAppStore.setState({ connectionState: 'error', vpnError: LOST, killSwitchBlocking: true });
    const onAction = vi.fn();
    render(<HomeBanners onAction={onAction} />);

    expect(screen.getByText(SESSION_LOST_BLOCKED_COPY)).toBeInTheDocument();
    expect(screen.getAllByRole('button')).toHaveLength(1);
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    expect(onAction).toHaveBeenCalledTimes(1);
    expect(onAction).toHaveBeenCalledWith('connect');
  });

  it('claims no block when nothing is held, and still offers Connect', () => {
    useAppStore.setState({ connectionState: 'error', vpnError: LOST, killSwitchBlocking: false });
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getByText(SESSION_LOST_COPY)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/block/i);
    expect(screen.getByRole('button', { name: 'Connect' })).toBeInTheDocument();
  });
});

/**
 * MR-3654: a connect over a limit of its own. While auto-reconnect tries again,
 * the status carries the refusal of the last try, so the server's sentence is
 * said then too.
 */
describe('a connect limit while auto-reconnect tries again', () => {
  it.each([
    'Too many connection attempts. Please wait a moment and try again.',
    'This server is busy. Please try again shortly or pick another location.',
  ])("says the server's sentence, to a screen reader too, without a button: %s", (sentence) => {
    render(
      <>
        <HomeBanners onAction={() => {}} />
        <LiveAnnouncer />
      </>,
    );
    act(() => {
      const st = parseVpnStatus({
        state: 'reconnecting',
        kill_switch_blocking: true,
        error: {
          code: 'rate_limited',
          message: sentence,
          retryable: true,
          retry_after_secs: null,
          server_sentence: sentence,
        },
      });
      useAppStore.getState().applyVpnStatus(st!);
    });
    expect(screen.getByText(sentence)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer').textContent).toContain(sentence);
    expect(screen.queryAllByRole('button')).toHaveLength(0);
  });
});

/**
 * The automatic reconnect gave up over something another location cannot
 * change. The banner and the announcement name it, with the button that helps.
 */
describe('a give-up whose code names the cause', () => {
  // As Rust sends it: the code decides, the message is Rust's own.
  const gaveUpOver = (code: string, attempts: number, blocking = false) =>
    act(() => {
      const st = parseVpnStatus({
        state: 'error',
        gaveUp: { attempts },
        kill_switch_blocking: blocking,
        error: { code, message: 'x', retryable: false, retry_after_secs: null },
      });
      useAppStore.getState().applyVpnStatus(st!);
    });
  const show = (onAction = vi.fn()) => {
    render(
      <>
        <HomeBanners onAction={onAction} />
        <LiveAnnouncer />
      </>,
    );
    return onAction;
  };

  it('sends nobody to another location over a blocked address', async () => {
    const onAction = show();
    gaveUpOver('address_blocked', 10);
    const text =
      'BirdoVPN stopped reconnecting after 10 attempts. Traffic is no longer being blocked. ' + ADDRESS_BLOCKED_COPY;
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer').textContent).toContain(text);
    expect(document.body.textContent).toMatch(/use a different network/);
    expect(document.body.textContent).not.toMatch(/another location|keeps dropping/);

    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onAction).toHaveBeenCalledExactlyOnceWith('retry');
  });

  it('offers the plans over the device limit, after the first answer', async () => {
    const onAction = show();
    gaveUpOver('device_limit', 1);
    expect(
      screen.getByText(
        `BirdoVPN stopped reconnecting after 1 attempt. Traffic is no longer being blocked. ${DEVICE_LIMIT_COPY}`,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Connect' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'View plans' }));
    expect(onAction).toHaveBeenCalledExactlyOnceWith('view_plans');
  });

  it('has no button of its own while the kill switch still blocks', () => {
    show();
    gaveUpOver('device_limit', 1, true);
    expect(document.body.textContent).toMatch(/still blocking traffic; click Disconnect/);
    expect(document.body.textContent).toContain(DEVICE_LIMIT_COPY);
    expect(screen.queryAllByRole('button')).toHaveLength(0);
  });

  it('names the plan while Multi-Hop is on, and no other cause once it is off', async () => {
    const multiHop = (multiHopEnabled: boolean) =>
      act(() => useAppStore.setState((s) => ({ settings: { ...s.settings, multiHopEnabled } })));
    multiHop(true);
    const onAction = show();
    gaveUpOver('multi_hop_not_in_plan', 1);
    const stopped = 'BirdoVPN stopped reconnecting after 1 attempt. Traffic is no longer being blocked. ';
    expect(screen.getByText(stopped + MULTI_HOP_NOT_IN_PLAN_COPY)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Turn off Multi-Hop' }));
    expect(onAction).toHaveBeenCalledExactlyOnceWith('turn_off_multi_hop');

    multiHop(false);
    const over = `${stopped}Click Connect to try again.`;
    expect(screen.getByText(over)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer').textContent).toContain(over);
    expect(document.body.textContent).not.toMatch(/keeps dropping|Multi-Hop/);
    expect(screen.getByRole('button', { name: 'Connect' })).toBeInTheDocument();
  });
});
