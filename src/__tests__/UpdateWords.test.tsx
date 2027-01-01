/**
 * What BirdoVPN says around an update, for each state of the connection on each
 * system. The words follow what `install_update` does (commands/updater.rs):
 *
 *  - on every system the install ends the VPN and lifts the kill switch's block;
 *  - on Windows the download gets through BirdoVPN's own block, and the
 *    installer starts the app again;
 *  - on macOS and Linux a block with no tunnel holds the download back until a
 *    Disconnect, and the app stays open after the install, so the person
 *    restarts it. (Linux has no update feed today. Its words are the same.)
 *    That restart ends what is up by then, and the text beside its button says it.
 *
 * And the question before a sign-out, which ends the same two things, and what
 * the "Update required" page says once the session behind it has ended, and
 * after an update that was not installed (MR-3026).
 *
 * Run: npx vitest run src/__tests__/UpdateWords.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Dashboard } from '@/components/Dashboard';
import { UpdateChecker } from '@/components/UpdateChecker';
import { UpdateRequired } from '@/components/UpdateRequired';
import { VpnSessionController } from '@/session/controller';
import { resetSessionData } from '@/session/session-data';
import { checkForUpdates, installUpdate, resetUpdater, RESTART_HELD_COPY, useUpdater } from '@/session/updater';
import { CONSENT_VERSION } from '@/lib/consent';
import { parseVpnStatus } from '@/lib/ipc';
import { defaultSettings, useAppStore, type AppStateSnapshot } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ exit: vi.fn() }));
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(false),
  requestPermission: vi.fn().mockResolvedValue('denied'),
  sendNotification: vi.fn(),
}));

const SYSTEMS = {
  Windows: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/141.0',
  macOS: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
  Linux: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15',
};
const realUserAgent = navigator.userAgent;
const setUserAgent = (value: string) => {
  Object.defineProperty(window.navigator, 'userAgent', { value, configurable: true });
};
afterAll(() => setUserAgent(realUserAgent));

const mockedInvoke = vi.mocked(invoke);
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
/** What Rust answers. A command that is not named gets null. */
const rust = (answers: Record<string, () => unknown>) => {
  mockedInvoke.mockImplementation(async (cmd: string) => answers[cmd]?.() ?? null);
};
const never = () => new Promise(() => {});
/** `install_update` while a kill-switch block holds the download back. */
const heldByTheBlock = () => {
  throw { code: 'held_by_kill_switch', message: 'x', reconnect: 'none' };
};
/** Let whatever Rust has just answered be dealt with. */
const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 0));
  });

type State = Partial<
  Pick<
    AppStateSnapshot,
    'connectionState' | 'killSwitchBlocking' | 'killSwitchEnding' | 'killSwitchLifted' | 'pendingAction' | 'giveUp'
  >
>;
/** The connection in this state, and nothing else up. */
const at = (state: State) => {
  useAppStore.setState({
    connectionState: 'disconnected',
    killSwitchBlocking: false,
    killSwitchEnding: false,
    killSwitchLifted: false,
    pendingAction: null,
    giveUp: null,
    ...state,
  });
};

/** The page's box about the connection: its heading, its text, its button. */
const box = () =>
  Array.from(screen.getByText(/^You're (still|not) connected$/).parentElement!.children, (part) => part.textContent);

beforeEach(() => {
  mockedInvoke.mockReset();
  rust({});
  resetUpdater();
  resetSessionData();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    acceptedConsentVersion: CONSENT_VERSION,
    settings: { ...defaultSettings },
    statusSeq: -1,
  });
  at({});
});

const RESTART_YOURSELF = 'BirdoVPN does not restart by itself: press Restart when the update is installed.';
const ENDS_ALL = 'Installing the update disconnects the VPN and lifts any Kill Switch block.';
const NOTHING_FOUND =
  'The last check found no update for this platform. You can try again, or download the latest version manually.';
/** The page about a download the block holds back, and the same once that block is gone. */
const HELD =
  'The Kill Switch stopped the download. Press Disconnect first. That lifts the block, and the update then starts by itself.';
const HELD_BLOCK_GONE = 'The Kill Switch stopped the download. Press Disconnect, and the update starts by itself.';
const HINT_ABOUT_THE_BLOCK =
  ' The Kill Switch is blocking traffic. If it fails again, press Disconnect first and then retry.';
/** What the store holds once Rust has stopped reconnecting for good. */
const ENDED: State = { connectionState: 'error', giveUp: { kind: 'died_after_handshake', attempts: 0 } };
/** The same once the block that was up is off (`BlockEnd::Gone` in manager.rs). */
const ENDED_BLOCK_GONE: State = { ...ENDED, killSwitchLifted: true };

describe.each(Object.entries(SYSTEMS))('on %s', (system, userAgent) => {
  const windows = system === 'Windows';
  beforeEach(() => setUserAgent(userAgent));

  describe('the "Update required" page', () => {
    const session = windows ? ENDS_ALL : `${ENDS_ALL} ${RESTART_YOURSELF}`;
    const block = windows
      ? 'Installing the update lifts the block.'
      : 'The block stops the update too: press Disconnect first.';
    const start = windows ? 'Install and restart' : 'Update now';

    it.each<[string, State, string[]]>([
      ['connected', { connectionState: 'connected' }, ["You're still connected", `Protected. ${session}`, 'Disconnect']],
      // macOS and Linux keep the block up behind the tunnel.
      [
        'connected, with the block behind the tunnel',
        { connectionState: 'connected', killSwitchBlocking: true },
        ["You're still connected", `Protected. ${session}`, 'Disconnect'],
      ],
      ['connecting', { connectionState: 'connecting' }, ["You're not connected", `Connecting… ${session}`, 'Disconnect']],
      [
        'switching',
        { connectionState: 'switching' },
        ["You're not connected", `Switching server… ${session}`, 'Disconnect'],
      ],
      [
        'reconnecting',
        { connectionState: 'reconnecting' },
        ["You're not connected", `Reconnecting… ${session}`, 'Disconnect'],
      ],
      [
        'disconnecting',
        { connectionState: 'disconnecting' },
        ["You're not connected", `Disconnecting… ${session}`, 'Disconnecting…'],
      ],
      [
        'reconnecting behind the block',
        { connectionState: 'reconnecting', killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
      [
        'a connection error behind the block',
        { connectionState: 'error', killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
      [
        'only the block',
        { killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
      // No tunnel and no block: there is nothing left for an install to end.
      ['a connection error', { connectionState: 'error' }, ["You're not connected", 'Connection error.', 'Disconnect']],
      ['nothing up', {}, ["You're not connected"]],
      [
        'a session that ended, and its block with it',
        ENDED_BLOCK_GONE,
        ["You're not connected", 'Connection error. Traffic is no longer being blocked.', 'Disconnect'],
      ],
      // Rust counts that as no give-up (`end_by_server` in auto_reconnect.rs).
      [
        'a session that the server ended, and its block with it',
        { connectionState: 'error', killSwitchLifted: true },
        ["You're not connected", 'Connection error. Traffic is no longer being blocked.', 'Disconnect'],
      ],
      [
        'a session that ended, and Disconnect is pressed',
        { ...ENDED_BLOCK_GONE, pendingAction: 'disconnecting' },
        ["You're not connected", `Disconnecting… ${session}`, 'Disconnecting…'],
      ],
      ['a session that ended with no block up', ENDED, ["You're not connected", 'Connection error.', 'Disconnect']],
      [
        'a session that ended, and its block is still being lifted',
        { ...ENDED, killSwitchBlocking: true, killSwitchEnding: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
      [
        'a session that ended, and its block stays',
        { ...ENDED, killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
      // Rust never says both. The block that is up counts.
      [
        'a block that is up beside the word that it is gone',
        { ...ENDED_BLOCK_GONE, killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
    ])('%s', (_name, state, says) => {
      at(state);
      render(<UpdateRequired info={{}} />);
      expect(box()).toEqual(says);
      if (state.connectionState !== 'connected') {
        expect(document.body.textContent).not.toMatch(/still connected|Protected/);
      }
      // The way to the update is open in every one of them.
      expect(screen.getByRole('button', { name: start })).toBeEnabled();
    });

    // The check after the start, or the daily one. A newer version may be out by
    // now, and the button asks again and installs it without a question.
    it.each<[string, State, string[]]>([
      ['connected', { connectionState: 'connected' }, ["You're still connected", `Protected. ${session}`, 'Disconnect']],
      [
        'only the block',
        { killSwitchBlocking: true },
        ["You're not connected", `Kill Switch — all traffic blocked. ${block}`, 'Disconnect'],
      ],
    ])('after an earlier check that found nothing it still says what the click ends: %s', async (_name, state, says) => {
      rust({ check_for_updates: () => null, install_update: never });
      at(state);
      await checkForUpdates(true);
      render(<UpdateRequired info={{}} />);
      expect(box()).toEqual(says);
      expect(screen.getByText(NOTHING_FOUND)).toBeInTheDocument();
      expect(callsTo('install_update')).toHaveLength(0);
      await userEvent.click(screen.getByRole('button', { name: start }));
      expect(callsTo('install_update')).toHaveLength(1);
    });
  });

  describe('the question in Settings', () => {
    const update = () => ({ version: '9.9.9', currentVersion: '1.0.0' });
    const start = windows ? 'Install and restart' : 'Download';
    const session = windows
      ? 'Installing will disconnect the VPN, lift any Kill Switch block and restart BirdoVPN.'
      : `Installing will disconnect the VPN and lift any Kill Switch block. ${RESTART_YOURSELF}`;
    const block = windows
      ? 'Installing will lift the Kill Switch block and restart BirdoVPN.'
      : `The Kill Switch is blocking the download. It starts when you press Disconnect, which lifts the block. ${RESTART_YOURSELF}`;
    const nothing = windows ? 'Installing will restart BirdoVPN.' : RESTART_YOURSELF;

    it.each<[string, State, string]>([
      ['connected', { connectionState: 'connected' }, session],
      ['connected, with the block behind the tunnel', { connectionState: 'connected', killSwitchBlocking: true }, session],
      ['connecting', { connectionState: 'connecting' }, session],
      ['switching', { connectionState: 'switching' }, session],
      ['reconnecting', { connectionState: 'reconnecting' }, session],
      ['disconnecting', { connectionState: 'disconnecting' }, session],
      ['reconnecting behind the block', { connectionState: 'reconnecting', killSwitchBlocking: true }, block],
      ['a connection error behind the block', { connectionState: 'error', killSwitchBlocking: true }, block],
      ['only the block', { killSwitchBlocking: true }, block],
      ['a connection error', { connectionState: 'error' }, nothing],
    ])('%s', async (_name, state, says) => {
      rust({ check_for_updates: update });
      at(state);
      render(<UpdateChecker />);
      await userEvent.click(await screen.findByRole('button', { name: start }));
      expect(screen.getByText(says)).toBeInTheDocument();
      expect(callsTo('install_update')).toHaveLength(0);
    });

    it('nothing up: there is nothing to ask about, and the install starts', async () => {
      rust({ check_for_updates: update, install_update: never });
      render(<UpdateChecker />);
      await userEvent.click(await screen.findByRole('button', { name: start }));
      expect(screen.queryByText('Install update now?')).not.toBeInTheDocument();
      expect(callsTo('install_update')).toHaveLength(1);
    });
  });
});

describe('Settings speaks of the block for as long as it is up', () => {
  const blocked: State = { connectionState: 'error', killSwitchBlocking: true };

  it('after a check that failed behind it', async () => {
    const failed = 'Update check unavailable right now.';
    rust({
      check_for_updates: () => {
        throw 'offline';
      },
    });
    at(blocked);
    render(<UpdateChecker />);
    expect(await screen.findByText(failed + HINT_ABOUT_THE_BLOCK)).toBeInTheDocument();
    act(() => at(ENDED_BLOCK_GONE));
    expect(screen.getByText(failed)).toBeInTheDocument();
    act(() => at(blocked));
    expect(screen.getByText(failed + HINT_ABOUT_THE_BLOCK)).toBeInTheDocument();
  });

  const WAITS =
    'The kill switch is blocking the download. You can download it once the VPN connects, or it starts by itself if you disconnect.';

  // Once the session has ended in an error, Home offers Connect and there is no
  // Disconnect in the window. So the card names its own two buttons.
  it('while a download waits, and then it names the buttons that start it again', async () => {
    setUserAgent(SYSTEMS.macOS);
    let blockIsUp = true;
    rust({
      check_for_updates: () => ({ version: '9.9.9', currentVersion: '1.0.0' }),
      install_update: () => (blockIsUp ? heldByTheBlock() : never()),
    });
    at(blocked);
    await checkForUpdates();
    await installUpdate();
    render(<UpdateChecker />);
    expect(screen.getByText(WAITS)).toBeInTheDocument();

    blockIsUp = false;
    act(() => at(ENDED_BLOCK_GONE));
    expect(
      screen.getByText('The Kill Switch stopped the download. To start it again, press Cancel and then Download.'),
    ).toBeInTheDocument();
    expect(screen.queryByText(WAITS)).not.toBeInTheDocument();
    // It goes on waiting: the session is still there to end.
    expect(callsTo('install_update')).toHaveLength(1);

    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await userEvent.click(screen.getByRole('button', { name: 'Download' }));
    // The question before an install.
    await userEvent.click(screen.getByRole('button', { name: 'Install' }));
    expect(callsTo('install_update')).toHaveLength(2);
  });

  // The block is up behind the old tunnel. That one carries the traffic, so
  // Rust does not say "blocking", and holds the download all the same.
  it('while a download waits during a server switch', async () => {
    setUserAgent(SYSTEMS.macOS);
    rust({ install_update: heldByTheBlock });
    at({ connectionState: 'switching' });
    await installUpdate();
    render(<UpdateChecker />);
    expect(screen.getByText(WAITS)).toBeInTheDocument();
    // As the text says: once the VPN is connected it can be downloaded.
    act(() => at({ connectionState: 'connected', killSwitchBlocking: true }));
    expect(screen.queryByText(WAITS)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();
  });
});

describe('once the update is in, on macOS', () => {
  beforeEach(() => setUserAgent(SYSTEMS.macOS));

  it('Settings says that it is installed, and restarts only on a click', async () => {
    rust({
      check_for_updates: () => ({ version: '9.9.9', currentVersion: '1.0.0' }),
      install_update: () => true,
      restart_into_update: never,
    });
    at({ connectionState: 'connected' });
    render(<UpdateChecker />);
    await userEvent.click(await screen.findByRole('button', { name: 'Download' }));
    await userEvent.click(screen.getByRole('button', { name: 'Install' }));
    expect(await screen.findByText('Update installed')).toBeInTheDocument();
    // The install has ended the session.
    act(() => at({}));
    expect(screen.getByText('Restart to apply the update')).toBeInTheDocument();
    expect(callsTo('restart_into_update')).toHaveLength(0);
    await userEvent.click(await screen.findByRole('button', { name: 'Restart' }));
    expect(callsTo('restart_into_update')).toHaveLength(1);
  });

  // The old version runs on until then and can connect again.
  const after = 'Until BirdoVPN connects again, your internet works without the VPN.';
  const session = `Restarting disconnects the VPN and lifts any Kill Switch block. ${after}`;
  const block = `Restarting lifts the Kill Switch block. ${after}`;
  const blocked: State = { connectionState: 'error', killSwitchBlocking: true };

  describe.each([
    ['Settings', () => <UpdateChecker />, '', 'Restart to apply the update', 'Restart'],
    [
      'the "Update required" page',
      () => <UpdateRequired info={{}} />,
      'The update is installed. Press Restart to finish. ',
      'The update is installed. Press Restart to finish.',
      'Restart to finish',
    ],
  ])('%s says before the click what the restart ends', (_where, page, lead, nothing, button) => {
    beforeEach(async () => {
      // The check of this run is done: opening Settings starts no other.
      await checkForUpdates();
      useUpdater.setState({ phase: 'ready' });
      mockedInvoke.mockClear();
      rust({ restart_into_update: never });
    });

    it.each<[string, State, string]>([
      ['connected', { connectionState: 'connected' }, lead + session],
      ['connected, with the block behind the tunnel', { connectionState: 'connected', killSwitchBlocking: true }, lead + session],
      ['reconnecting', { connectionState: 'reconnecting' }, lead + session],
      ['reconnecting behind the block', { connectionState: 'reconnecting', killSwitchBlocking: true }, lead + block],
      ['a connection error behind the block', { connectionState: 'error', killSwitchBlocking: true }, lead + block],
      ['a connection error', { connectionState: 'error' }, nothing],
      ['nothing up', {}, nothing],
    ])('%s', (_name, state, says) => {
      at(state);
      render(page());
      expect(screen.getByText(says)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: button })).toBeEnabled();
      expect(callsTo('restart_into_update')).toHaveLength(0);
    });

    it('with the page open, the words change as the state does', () => {
      render(page());
      for (const [state, says] of [
        [{}, nothing],
        [blocked, lead + block],
        [{ connectionState: 'connected' }, lead + session],
        [{}, nothing],
      ] as [State, string][]) {
        act(() => at(state));
        expect(screen.getByText(says)).toBeInTheDocument();
      }
      expect(callsTo('restart_into_update')).toHaveLength(0);
    });

    // Only Rust can lift the block or restart the app, so a page that asks it
    // for nothing does neither.
    it('only a click restarts: a day with a block up asks Rust for nothing', async () => {
      const pass = (ms: number) =>
        act(async () => {
          await vi.advanceTimersByTimeAsync(ms);
        });
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
      try {
        at(blocked);
        render(page());
        await pass(0);
        mockedInvoke.mockClear();
        for (const state of [{}, { connectionState: 'connected' }, blocked] as State[]) {
          act(() => at(state));
          await pass(8 * 60 * 60 * 1000);
        }
        expect(mockedInvoke).not.toHaveBeenCalled();
      } finally {
        vi.useRealTimers();
      }
      await userEvent.click(screen.getByRole('button', { name: button }));
      expect(mockedInvoke.mock.calls).toEqual([['restart_into_update']]);
      expect(screen.getByRole('button', { name: 'Restarting…' })).toBeDisabled();
    });

    it.each<[string, () => unknown]>([
      ['something of the session is left', () => false],
      [
        'the command fails',
        () => {
          throw new Error('x');
        },
      ],
    ])('%s: it says that BirdoVPN has not restarted, and can be tried again', async (_name, answer) => {
      rust({ restart_into_update: answer });
      at(blocked);
      render(page());
      await userEvent.click(screen.getByRole('button', { name: button }));
      expect(await screen.findByText(`${RESTART_HELD_COPY} ${block}`)).toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: button }));
      expect(callsTo('restart_into_update')).toHaveLength(2);
    });
  });
});

describe('the way from the "Update required" page to the update', () => {
  const INSTALLED = 'The update is installed. Press Restart to finish.';

  /** macOS and Linux: the block holds the download back until a Disconnect. */
  const blockHoldsTheDownload = () => {
    let lifted = false;
    rust({
      install_update: () => {
        if (!lifted) throw { code: 'held_by_kill_switch', message: 'x', reconnect: 'none' };
        return true;
      },
      restart_into_update: never,
      disconnect_vpn: () => {
        lifted = true;
      },
      get_vpn_status: () => ({
        state: lifted ? 'disconnected' : 'error',
        seq: 1,
        kill_switch_blocking: !lifted,
        error: null,
      }),
    });
  };

  it('from behind a block on a Mac: it names the button to press first, and that starts the update', async () => {
    setUserAgent(SYSTEMS.macOS);
    blockHoldsTheDownload();
    at({ connectionState: 'error', killSwitchBlocking: true });
    render(<UpdateRequired info={{}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Update now' }));
    expect(await screen.findByText(HELD)).toBeInTheDocument();
    expect(box()).toEqual(["You're not connected", 'Kill Switch — all traffic blocked.', 'Disconnect']);

    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    expect(await screen.findByText(INSTALLED)).toBeInTheDocument();
    expect(callsTo('disconnect_vpn')).toHaveLength(1);
    expect(callsTo('install_update')).toHaveLength(2);
    expect(box()).toEqual(["You're not connected"]);

    await userEvent.click(screen.getByRole('button', { name: 'Restart to finish' }));
    expect(callsTo('restart_into_update')).toHaveLength(1);
  });

  // The block is up behind the old tunnel, and Rust does not say "blocking".
  it('from a server switch on a Mac: it names the button that lifts the block behind the old tunnel', async () => {
    setUserAgent(SYSTEMS.macOS);
    rust({ install_update: heldByTheBlock });
    at({ connectionState: 'switching' });
    render(<UpdateRequired info={{}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Update now' }));
    expect(await screen.findByText(HELD)).toBeInTheDocument();
    expect(box()).toEqual(["You're not connected", 'Switching server…', 'Disconnect']);
  });

  // Signed out there is no session controller, so the store knows of no block.
  it('from behind a block the store does not know, signed out: the button is there too', async () => {
    setUserAgent(SYSTEMS.macOS);
    blockHoldsTheDownload();
    useAppStore.setState({ isAuthenticated: false });
    render(<UpdateRequired info={{}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Update now' }));
    // The click, and the one immediate retry (session/updater.ts).
    await waitFor(() => expect(callsTo('install_update')).toHaveLength(2));
    expect(await screen.findByText(HELD)).toBeInTheDocument();
    expect(box()).toEqual(["You're not connected", 'Disconnect']);

    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    expect(await screen.findByText(INSTALLED)).toBeInTheDocument();
    expect(callsTo('disconnect_vpn')).toHaveLength(1);
    expect(callsTo('install_update')).toHaveLength(3);
  });

  it('after a try that found nothing it still says what the next one ends', async () => {
    setUserAgent(SYSTEMS.Linux);
    rust({ install_update: () => false });
    at({ connectionState: 'connected' });
    render(<UpdateRequired info={{}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Update now' }));
    expect(await screen.findByText(NOTHING_FOUND)).toBeInTheDocument();
    expect(box()).toEqual(["You're still connected", `Protected. ${ENDS_ALL} ${RESTART_YOURSELF}`, 'Disconnect']);
    expect(screen.getByRole('button', { name: 'Update now' })).toBeEnabled();
  });
});

describe('the "Update required" page when the session behind it ends', () => {
  /** A status as Rust sends it. */
  const rustSays = (seq: number, status: Record<string, unknown>) =>
    act(() => {
      useAppStore.getState().applyVpnStatus(parseVpnStatus({ error: null, gave_up: null, ...status, seq })!);
    });
  const LIFTED = 'Connection error. Traffic is no longer being blocked.';
  /** The session ends for good, and its block is off. */
  const endsWithItsBlock = (seq: number) =>
    rustSays(seq, {
      state: 'error',
      error: { code: 'upgrade_required', message: 'x' },
      gave_up: { attempts: 0 },
      kill_switch_blocking: false,
      kill_switch_lifted: true,
    });

  it('it follows the session to its end, and says when traffic is not blocked any more', () => {
    setUserAgent(SYSTEMS.macOS);
    render(<UpdateRequired info={{}} />);
    // On a Mac the block is up behind the tunnel.
    rustSays(1, { state: 'connected', kill_switch_blocking: true });
    expect(box()).toEqual(["You're still connected", `Protected. ${ENDS_ALL} ${RESTART_YOURSELF}`, 'Disconnect']);

    // The tunnel died, and the server takes no new connection from this version.
    const blocked = 'Kill Switch — all traffic blocked. The block stops the update too: press Disconnect first.';
    rustSays(2, { state: 'reconnecting', kill_switch_blocking: true });
    expect(box()).toEqual(["You're not connected", blocked, 'Disconnect']);
    const ended = {
      state: 'error',
      error: { code: 'upgrade_required', message: 'x' },
      gave_up: { attempts: 0 },
    };
    // Its block is on the way out, and blocks until its lift is over.
    rustSays(3, { ...ended, kill_switch_blocking: true, kill_switch_ending: true });
    expect(box()).toEqual(["You're not connected", blocked, 'Disconnect']);
    rustSays(4, { ...ended, kill_switch_blocking: false, kill_switch_lifted: true });
    expect(box()).toEqual(["You're not connected", LIFTED, 'Disconnect']);

    rustSays(5, { state: 'disconnected', kill_switch_blocking: false });
    expect(box()).toEqual(["You're not connected"]);
  });

  it('a download that still waits then asks only for the Disconnect that starts it', async () => {
    setUserAgent(SYSTEMS.macOS);
    rust({ install_update: heldByTheBlock });
    render(<UpdateRequired info={{}} />);
    rustSays(1, { state: 'reconnecting', kill_switch_blocking: true });
    await userEvent.click(screen.getByRole('button', { name: 'Update now' }));
    expect(await screen.findByText(HELD)).toBeInTheDocument();

    endsWithItsBlock(2);
    expect(box()).toEqual(["You're not connected", LIFTED, 'Disconnect']);
    expect(screen.getByRole('status').textContent).toBe(HELD_BLOCK_GONE);
    // Nor does the text go back to that block while the Disconnect is under way.
    act(() => useAppStore.setState({ pendingAction: 'disconnecting' }));
    expect(screen.getByRole('status').textContent).toBe(HELD_BLOCK_GONE);
    rustSays(3, { state: 'disconnecting', kill_switch_blocking: false });
    expect(screen.getByRole('status').textContent).toBe(HELD_BLOCK_GONE);
    // It goes on waiting: the session is still there to end.
    expect(callsTo('install_update')).toHaveLength(1);
  });

  it('a download that failed behind the block then no longer says that traffic is blocked', async () => {
    const failed = 'The update could not be downloaded or verified. Please try again.';
    setUserAgent(SYSTEMS.Windows);
    rust({
      install_update: () => {
        throw { code: 'download_failed', message: 'x', reconnect: 'none' };
      },
    });
    render(<UpdateRequired info={{}} />);
    rustSays(1, { state: 'reconnecting', kill_switch_blocking: true });
    await userEvent.click(screen.getByRole('button', { name: 'Install and restart' }));
    expect(await screen.findByText(failed + HINT_ABOUT_THE_BLOCK)).toBeInTheDocument();

    endsWithItsBlock(2);
    expect(box()).toEqual(["You're not connected", LIFTED, 'Disconnect']);
    expect(screen.getByRole('alert').textContent).toBe(failed);
  });

  it('after a failed install it offers no Reconnect: the server refuses this version', async () => {
    rust({
      install_update: () => {
        throw { code: 'install_failed', message: 'x', reconnect: 'offered' };
      },
    });
    at({ connectionState: 'connected' });
    render(<UpdateRequired info={{}} />);
    await userEvent.click(screen.getByRole('button', { name: /^(Update now|Install and restart)$/ }));
    expect(
      await screen.findByText('The update was downloaded but could not be installed. Please try again.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /reconnect/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeEnabled();
  });
});

describe('the question before a sign-out', () => {
  const CONNECTED = 'You are still connected. Signing out will disconnect.';
  const BLOCKED = 'The Kill Switch is blocking all traffic. Signing out lifts the block.';
  const CONNECTING = 'BirdoVPN is still connecting. Signing out stops it.';
  const PLAIN = 'Are you sure you want to sign out?';

  it.each<[string, State, string]>([
    ['connected', { connectionState: 'connected' }, CONNECTED],
    ['connected, with the block behind the tunnel', { connectionState: 'connected', killSwitchBlocking: true }, CONNECTED],
    ['a connect that was just clicked', { pendingAction: 'connecting' }, CONNECTING],
    ['connecting', { connectionState: 'connecting' }, CONNECTING],
    ['switching', { connectionState: 'switching' }, CONNECTING],
    ['reconnecting', { connectionState: 'reconnecting' }, CONNECTING],
    ['reconnecting behind the block', { connectionState: 'reconnecting', killSwitchBlocking: true }, BLOCKED],
    ['a connection error behind the block', { connectionState: 'error', killSwitchBlocking: true }, BLOCKED],
    ['only the block', { killSwitchBlocking: true }, BLOCKED],
    // No tunnel and no block: nothing says "You are still connected".
    ['a connection error', { connectionState: 'error' }, PLAIN],
    ['disconnecting', { connectionState: 'disconnecting' }, PLAIN],
    ['nothing up', {}, PLAIN],
  ])('%s', async (_name, state, says) => {
    rust({ list_pending_changes: () => [] });
    useAppStore.setState({ serversStatus: 'ready' });
    at(state);
    render(<Dashboard />);
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('dialog', { name: 'Sign out?' })).toBeInTheDocument();
    expect([CONNECTED, BLOCKED, CONNECTING, PLAIN].filter((text) => screen.queryByText(text) !== null)).toEqual([says]);
  });
});

describe('the "Update required" page after an update that was not installed (MR-3026)', () => {
  const HERE = "The update wasn't installed. You can try again here.";
  const IN_SETTINGS = "The update wasn't installed. You can try again in Settings.";
  const notice = () => useAppStore.getState().notice;

  /** Rust says it once per run, to whoever asks first. */
  const lastUpdateFailed = () => {
    let told = false;
    rust({
      take_failed_update: () => {
        const first = !told;
        told = true;
        return first;
      },
      install_update: never,
      // What the session controller reads when it starts.
      get_vpn_status: () => ({ state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null }),
      get_settings: () => ({ auto_connect: false, killswitch_enabled: true, lockdown_mode: true }),
      get_servers: () => [],
      get_subscription_status: () => ({ plan: 'OPERATIVE', status: 'active' }),
      get_admin_status: () => true,
    });
  };

  /** As in App: the session controller beside the screen, and only signed in. */
  function AppWindow({ signedIn, page }: { signedIn: boolean; page: boolean }) {
    return (
      <>
        {signedIn && <VpnSessionController />}
        {page && <UpdateRequired info={{}} />}
      </>
    );
  }

  it('signed out, where no session controller asks, the page asks and says it', async () => {
    lastUpdateFailed();
    useAppStore.setState({ isAuthenticated: false });
    render(<AppWindow signedIn={false} page />);
    expect(await screen.findByText(HERE)).toBeInTheDocument();
    expect(callsTo('take_failed_update')).toHaveLength(1);
    expect(notice()).toBeNull();
  });

  it('signed in, it stands in for the notice that names Settings, which the page covers', async () => {
    lastUpdateFailed();
    const { rerender } = render(<AppWindow signedIn page={false} />);
    await waitFor(() => expect(notice()?.text).toBe(IN_SETTINGS));
    rerender(<AppWindow signedIn page />);
    expect(await screen.findByText(HERE)).toBeInTheDocument();
    expect(notice()).toBeNull();
  });

  it('signed in, with the page there from the start, it is the same', async () => {
    lastUpdateFailed();
    render(<AppWindow signedIn page />);
    expect(await screen.findByText(HERE)).toBeInTheDocument();
    await waitFor(() => expect(callsTo('take_failed_update')).toHaveLength(2));
    await settle();
    expect(notice()).toBeNull();
  });

  it('it takes away no other notice', async () => {
    lastUpdateFailed();
    useAppStore.getState().showNotice({ text: 'Something else', tone: 'info' });
    render(<AppWindow signedIn={false} page />);
    expect(await screen.findByText(HERE)).toBeInTheDocument();
    expect(notice()?.text).toBe('Something else');
  });

  it('it is about the last update: the next try takes it away', async () => {
    lastUpdateFailed();
    render(<AppWindow signedIn={false} page />);
    expect(await screen.findByText(HERE)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^(Install and restart|Update now)$/ }));
    expect(callsTo('install_update')).toHaveLength(1);
    expect(screen.queryByText(HERE)).not.toBeInTheDocument();
  });

  it('after any other start it says nothing about an update', async () => {
    rust({ take_failed_update: () => false });
    render(<AppWindow signedIn={false} page />);
    await waitFor(() => expect(callsTo('take_failed_update')).toHaveLength(1));
    await settle();
    expect(screen.queryByText(HERE)).not.toBeInTheDocument();
  });
});
