/**
 * Software-update state, owned by the app rather than by the Settings card
 * (W2-024). The card used to hold it in component state, so leaving Settings
 * mid-download and coming back re-ran the check and offered Download again
 * while `install_update` was still running — two installs of one update.
 *
 * The check and the download run in Rust over the CERT-PINNED client
 * (commands/updater.rs); the JS updater plugin's un-pinned path is not
 * reachable from the webview and must not become so.
 *
 * WINDOWS EXITS AT INSTALL. Per the Tauri v2 updater docs, "on Windows the
 * application is automatically exited when the install step is executed due to
 * a limitation of Windows installers" — so `install_update` does not return
 * there and the "Restart" step can never be reached. The UI says "Install and
 * restart" on Windows and warns first when a tunnel is up. Rust performs the
 * exit teardown (disconnect, release the kill switch) before it installs
 * (contract §3.5).
 *
 * macOS and Linux do the same teardown and then stay open: `install_update`
 * returns, and the old version runs on without the VPN until the person
 * presses Restart (`ready`). So the words before an install say on every
 * system what it ends (`installEnds`), and there also who restarts the app.
 *
 * HELD BY THE KILL SWITCH (MR-1824). The installer is downloaded from GitHub.
 * On macOS and Linux a kill-switch block lets the app reach only the BirdoVPN
 * control plane, deliberately, so while a block is up and no tunnel carries
 * the download Rust refuses it up front (`held_by_kill_switch`). The update
 * then waits (`waiting`) and says why. It starts by itself only once nothing
 * is active — the install ends the session and lifts the block, which must
 * never happen to a session nobody is watching — and once the tunnel is up it
 * is offered again, so the next click goes through the confirm. Windows
 * permits the app through its block and never waits.
 */
import { create } from 'zustand';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useAppStore, type AppStateSnapshot } from '@/store/app-store';
import { selectBlockedWithoutTunnel, selectDisplayState, selectTunnelActive } from '@/store/selectors';
import { isWindowsPlatform } from '@/utils/helpers';

/** Mirrors `commands::updater::UpdateInfo` (serde camelCase). */
export interface UpdateInfo {
  version: string;
  currentVersion: string;
  notes?: string | null;
}

export type UpdatePhase =
  | 'idle'
  | 'checking'
  | 'available'
  | 'up-to-date'
  | 'installing'
  /** Held by the kill switch (MR-1824): starts again by itself. */
  | 'waiting'
  | 'ready'
  | 'error';

interface UpdaterState {
  phase: UpdatePhase;
  info: UpdateInfo | null;
  progress: number;
  error: string | null;
  /**
   * The install failed after Rust ended the VPN session for it, and the
   * session can be put back with one click (REVIEW-WIN-002). Under always-on
   * Rust reconnects by itself and this stays false. The "Update required" page
   * has no button for it: the server refuses every new connection of this
   * version.
   */
  reconnectOffered: boolean;
  /**
   * MR-3026: this run began after an update that was not installed
   * (`takeFailedUpdate`), and none has been tried since. The "Update required"
   * page says so; elsewhere the session controller's notice does.
   */
  notInstalled: boolean;
  /**
   * The restart into the installed update: `asked` for with a click, or `held`,
   * when BirdoVPN stayed open because the old session did not end completely.
   */
  restart: 'none' | 'asked' | 'held';
  appVersion: string | null;
}

export const useUpdater = create<UpdaterState>(() => ({
  phase: 'idle',
  info: null,
  progress: 0,
  error: null,
  reconnectOffered: false,
  notInstalled: false,
  restart: 'none',
  appVersion: null,
}));

export const UPDATE_DOWNLOAD_FAILED_COPY = 'The update could not be downloaded or verified. Please try again.';
export const UPDATE_INSTALL_FAILED_COPY =
  'The update was downloaded but could not be installed. Please try again.';
const UPDATE_INSTALL_FAILED_RECONNECTING_COPY =
  'The update was downloaded but could not be installed. BirdoVPN is reconnecting.';
/** MR-1824. Wording flagged for review in the PR. */
export const UPDATE_WAITING_COPY =
  'The kill switch is blocking the download. You can download it once the VPN connects, or it starts by itself if you disconnect.';
/**
 * The same once that block is gone (`heldBlockIsGone`), in Settings. It names
 * the two buttons of that card: after a session that ended in an error Home
 * offers Connect, and there is no Disconnect in the window.
 */
export const UPDATE_WAITING_BLOCK_GONE_COPY =
  'The Kill Switch stopped the download. To start it again, press Cancel and then Download.';

export const UPDATE_CHECK_FAILED_COPY = 'Update check unavailable right now.';
/**
 * After a failed check or download behind a block: retrying is not the only way
 * on. Shown for as long as that block is up (`updateErrorText`).
 */
export const UPDATE_BLOCKED_HINT =
  ' The Kill Switch is blocking traffic. If it fails again, press Disconnect first and then retry.';
const blockedHint = (): string =>
  selectBlockedWithoutTunnel(useAppStore.getState()) ? UPDATE_BLOCKED_HINT : '';

/**
 * The text of a failed check or install, without the hint about a block that is
 * gone: the error stays on the screen, and the session may end behind it.
 */
export const updateErrorText = (error: string | null, blocked: boolean): string =>
  blocked ? error ?? '' : (error ?? '').replace(UPDATE_BLOCKED_HINT, '');

/** `install_update`'s code for a download a kill-switch block holds back. */
const HELD_BY_KILL_SWITCH = 'held_by_kill_switch';

function heldByKillSwitch(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as Record<string, unknown>).code === HELD_BY_KILL_SWITCH;
}

/**
 * What a held download does with the published status (MR-1824):
 *  - `resume`: nothing is active — no tunnel, no block, no command in
 *    flight. The install has no session to end, so it starts by itself.
 *  - `ask`: the tunnel is up. The download could go through it, but the
 *    install would end the session and lift the block, and an auto-reconnect
 *    can bring the tunnel back hours after the click with nobody watching
 *    (macOS/Linux do not restart into a new session). So the update is
 *    offered again, and the next click goes through the confirm.
 *  - `wait`: still blocked, or a session without a block (a give-up's error)
 *    that the install would end.
 */
export type HeldUpdateStep = 'resume' | 'ask' | 'wait';

export function heldUpdateStep(
  s: Pick<AppStateSnapshot, 'connectionState' | 'pendingAction' | 'killSwitchBlocking'>,
): HeldUpdateStep {
  if (s.connectionState === 'connected') return 'ask';
  if (!selectTunnelActive(s)) return 'resume';
  return 'wait';
}

/**
 * The block that held a waiting download back is gone, and only the session is
 * left for a Disconnect to end (`wait` above). Rust holds a download only while
 * a block is up, and in two states this window does not hear of that block:
 *  - `disconnected`: it knows of no session (signed out);
 *  - `switching`: the old tunnel still carries the traffic, so a block that is
 *    up behind it does not count as blocking.
 */
export function heldBlockIsGone(s: Pick<AppStateSnapshot, 'connectionState' | 'killSwitchBlocking'>): boolean {
  if (s.connectionState === 'disconnected' || s.connectionState === 'switching') return false;
  return !s.killSwitchBlocking;
}

let stopWaiting: (() => void) | null = null;

function stopWaitingForDownload(): void {
  stopWaiting?.();
  stopWaiting = null;
}

function settleHeld(step: 'resume' | 'ask', retryNowIfHeld: boolean): void {
  stopWaitingForDownload();
  if (step === 'ask') useUpdater.setState({ phase: 'available' });
  else void runInstall(retryNowIfHeld);
}

/**
 * Held: act once the status reaches `resume` or `ask`. On a CHANGE of that
 * answer, so a status that disagrees with Rust's cannot spin it; plus, if it
 * is already there while Rust was answering, `ask` at once, or one immediate
 * retry (`retryNow`) for `resume`.
 */
function waitForDownloadPath(retryNow: boolean): void {
  stopWaitingForDownload();
  const now = heldUpdateStep(useAppStore.getState());
  if (now === 'ask' || (now === 'resume' && retryNow)) {
    settleHeld(now, false);
    return;
  }
  stopWaiting = useAppStore.subscribe((next, prev) => {
    const step = heldUpdateStep(next);
    if (step === 'wait' || step === heldUpdateStep(prev)) return;
    settleHeld(step, true);
  });
}

/** Stop waiting for the kill switch; the update is offered again. */
export function cancelUpdateWait(): void {
  stopWaitingForDownload();
  if (useUpdater.getState().phase === 'waiting') useUpdater.setState({ phase: 'available' });
}

/**
 * `install_update`'s error (commands/updater.rs `UpdateFailure`): which stage
 * failed, and what Rust did about the session the install ended.
 */
function failureCopy(e: unknown): { error: string; reconnectOffered: boolean } {
  const f = typeof e === 'object' && e !== null ? (e as Record<string, unknown>) : {};
  if (f.code !== 'install_failed') {
    // A pin failure lands here too: the pinned client refuses the handshake
    // rather than downloading over an unverified chain.
    return { error: UPDATE_DOWNLOAD_FAILED_COPY + blockedHint(), reconnectOffered: false };
  }
  return f.reconnect === 'automatic'
    ? { error: UPDATE_INSTALL_FAILED_RECONNECTING_COPY, reconnectOffered: false }
    : { error: UPDATE_INSTALL_FAILED_COPY, reconnectOffered: f.reconnect === 'offered' };
}

const CHECK_TIMEOUT_MS = 10_000;
let checkedThisRun = false;

/** For tests. */
export function resetUpdater(): void {
  checkedThisRun = false;
  stopWaitingForDownload();
  useUpdater.setState({
    phase: 'idle',
    info: null,
    progress: 0,
    error: null,
    reconnectOffered: false,
    notInstalled: false,
    restart: 'none',
    appVersion: null,
  });
}

/** On Windows the installer exits the app, so there is no separate restart step. */
export const installExitsApp = (): boolean => isWindowsPlatform();

/** For macOS and Linux, where the app stays open after the install. */
export const RESTART_YOURSELF_COPY =
  'BirdoVPN does not restart by itself: press Restart when the update is installed.';

/** What an install ends: the VPN (up, or on its way), only a block, or nothing. */
export type InstallEnds = 'session' | 'block' | 'nothing';

/**
 * What an install started now would end, on every system alike. A connection
 * error with no block is `nothing`: `selectTunnelActive` counts it, but there is
 * no tunnel any more.
 */
export function installEnds(
  s: Pick<AppStateSnapshot, 'connectionState' | 'pendingAction' | 'killSwitchBlocking'>,
): InstallEnds {
  if (selectBlockedWithoutTunnel(s)) return 'block';
  const d = selectDisplayState(s);
  return d === 'disconnected' || d === 'error' ? 'nothing' : 'session';
}

/**
 * Beside the button that restarts into the installed update (macOS; Linux has
 * no in-app update), by what that ends.
 *
 * Rust ends the session and lifts the kill switch's block before the new
 * version starts (`updater::end_session_to_restart`): macOS starts that one,
 * and it may not have the rights to lift a block. One left up would keep the
 * Mac offline.
 */
export const RESTART_WORDS: Record<InstallEnds, string> = {
  session:
    'Restarting disconnects the VPN and lifts any Kill Switch block. Until BirdoVPN connects again, your internet ' +
    'works without the VPN.',
  block:
    'Restarting lifts the Kill Switch block. Until BirdoVPN connects again, your internet works without the VPN.',
  nothing: '',
};

/** Rust did not restart the app: the old session did not end completely. */
export const RESTART_HELD_COPY =
  'BirdoVPN has not restarted, because the VPN or the Kill Switch block could not be ended completely. Try again. ' +
  'If that does not help, restart your Mac, then start BirdoVPN again as an administrator.';

/**
 * The click on "Restart" or "Restart to finish", and nothing else: Rust ends
 * what is up and only then starts the new version (`restart_into_update`). The
 * app is gone after that, so the one answer to deal with is that it stayed.
 */
export async function restartIntoUpdate(): Promise<void> {
  if (useUpdater.getState().restart === 'asked') return;
  useUpdater.setState({ restart: 'asked' });
  const restarts = await invoke<boolean>('restart_into_update').catch(() => false);
  if (!restarts) useUpdater.setState({ restart: 'held' });
}

export async function loadAppVersion(): Promise<void> {
  if (useUpdater.getState().appVersion) return;
  try {
    useUpdater.setState({ appVersion: await invoke<string>('get_app_version') });
  } catch {
    useUpdater.setState({ appVersion: 'unknown' });
  }
}

/**
 * Check for an update. Once per app run unless `force` (the manual button and
 * the daily timer), and never while an install is running.
 */
export async function checkForUpdates(force = false): Promise<UpdateInfo | null> {
  const s = useUpdater.getState();
  if (s.phase === 'installing' || s.phase === 'checking' || s.phase === 'waiting') return s.info;
  if (!force && checkedThisRun) return s.info;
  checkedThisRun = true;
  useUpdater.setState({ phase: 'checking', error: null, reconnectOffered: false });
  try {
    const info = await Promise.race([
      invoke<UpdateInfo | null>('check_for_updates'),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('timeout')), CHECK_TIMEOUT_MS),
      ),
    ]);
    useUpdater.setState({ phase: info ? 'available' : 'up-to-date', info: info ?? null });
    return info ?? null;
  } catch {
    // Offline or the endpoint is down. Neutral: it says nothing about whether
    // this is the latest version.
    useUpdater.setState({ phase: 'error', error: UPDATE_CHECK_FAILED_COPY + blockedHint() });
    return null;
  }
}

export async function installUpdate(): Promise<void> {
  return runInstall(true);
}

async function runInstall(retryNowIfHeld: boolean): Promise<void> {
  if (useUpdater.getState().phase === 'installing') return;
  stopWaitingForDownload();
  useUpdater.setState({
    phase: 'installing',
    progress: 0,
    error: null,
    reconnectOffered: false,
    notInstalled: false,
    restart: 'none',
  });
  const unlisten = listen<{ downloaded: number; contentLength?: number | null }>(
    'updater-download-progress',
    (event) => {
      const { downloaded, contentLength } = event.payload;
      if (contentLength && contentLength > 0) {
        useUpdater.setState({ progress: Math.min(100, Math.round((downloaded / contentLength) * 100)) });
      }
    },
  );
  try {
    const installed = await invoke<boolean>('install_update');
    useUpdater.setState(
      installed ? { phase: 'ready', progress: 100 } : { phase: 'up-to-date', progress: 0 },
    );
  } catch (e) {
    if (heldByKillSwitch(e)) {
      useUpdater.setState({ phase: 'waiting', progress: 0 });
      waitForDownloadPath(retryNowIfHeld);
      return;
    }
    useUpdater.setState({ phase: 'error', ...failureCopy(e) });
  } finally {
    unlisten.then((off) => off()).catch(() => {});
  }
}
