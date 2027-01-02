import { useCallback, useEffect } from 'react';
import { exit } from '@tauri-apps/plugin-process';
import { openUrl as openExternal } from '@tauri-apps/plugin-opener';
import { TriangleAlert, Download, LoaderCircle, RefreshCw, ShieldOff } from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { UPDATE_REQUIRED_COPY } from '@/lib/errors';
import { KILL_SWITCH_BLOCKING_TEXT, statusPill } from '@/lib/vpn-display';
import { status, white } from '@/lib/birdo-theme';
import { disconnectVpn, takeFailedUpdate, UPDATE_NOT_INSTALLED_COPY } from '@/session/vpn-actions';
import {
  heldBlockIsGone,
  installEnds,
  installExitsApp,
  installUpdate,
  RESTART_HELD_COPY,
  RESTART_WORDS,
  RESTART_YOURSELF_COPY,
  restartIntoUpdate,
  updateErrorText,
  useUpdater,
  type InstallEnds,
} from '@/session/updater';
import { useAppStore } from '@/store/app-store';
import { selectBlockedWithoutTunnel, selectDisplayState, selectTunnelActive } from '@/store/selectors';

/** Mirrors `api::upgrade_gate::RequiredUpdate` (serde camelCase). */
export interface RequiredUpdate {
  requiredVersion?: string | null;
  downloadUrl?: string | null;
  message?: string | null;
}

const INSTALL_ENDS_SESSION = 'Installing the update disconnects the VPN and lifts any Kill Switch block.';

/**
 * What an install does to the connection, by what it ends (`installEnds`). Said
 * before the click, whatever the last check found: this page starts the install
 * without asking.
 */
const INSTALL_WORDS: Record<'restarts' | 'staysOpen', Record<InstallEnds, string>> = {
  // Windows: the download gets through BirdoVPN's own block, and the installer
  // starts the app again.
  restarts: {
    session: INSTALL_ENDS_SESSION,
    block: 'Installing the update lifts the block.',
    nothing: '',
  },
  // macOS and Linux: the block holds the download back too, and the app stays
  // open after the install (session/updater.ts).
  staysOpen: {
    session: `${INSTALL_ENDS_SESSION} ${RESTART_YOURSELF_COPY}`,
    block: 'The block stops the update too: press Disconnect first.',
    nothing: '',
  },
};

/** As on Home (`giveUpMessage`), which this page covers. */
const BLOCK_LIFTED = 'Traffic is no longer being blocked.';

/** A download the kill switch holds back, while its block is up, or for all this window knows. */
const HELD_BY_BLOCK =
  'The Kill Switch stopped the download. Press Disconnect first. That lifts the block, and the update then starts by itself.';
/** The same once that block is gone (`heldBlockIsGone`): the page keeps its Disconnect while it waits. */
const HELD_BLOCK_GONE =
  'The Kill Switch stopped the download. Press Disconnect, and the update starts by itself.';

/**
 * Hard block shown when the backend refuses this build with a 426 Upgrade
 * Required (`api::upgrade_gate`).
 *
 * A FIRST-CLASS state, not an error toast: nothing behind it can work. Every
 * action is user-initiated — no timer, no retry loop, no automatic re-check:
 * a fleet retrying forever against an upgrade wall is a self-inflicted DoS on
 * the control plane the user needs to recover.
 *
 * A tunnel that was up when the 426 arrived is STILL up (W2-025): the wall says
 * so and offers Disconnect, instead of claiming the app "can no longer
 * connect" over a live session the user had no in-app way to end. The session
 * controller keeps running underneath, so the tray works too. "Connected" is
 * said only of a tunnel that is up. Without one the wall always says that the
 * app is not connected, and calls a block or a re-dial that. A session that
 * dies here is not dialled again: when its end lifts the kill switch's block,
 * the wall says that too, because traffic then goes out without the VPN.
 *
 * "Update now" runs the CERT-PINNED updater (commands/updater.rs); a pin
 * failure surfaces as an error here rather than installing something
 * unverified. The install state lives in `session/updater.ts`. A download the
 * kill switch holds back waits for a Disconnect, so that button is there for as
 * long as it waits, also for a block this store knows nothing of (signed out).
 * No text here goes on speaking of a block that is gone.
 *
 * After a failed install Rust may offer the session it ended (`reconnectOffered`).
 * The wall has no button for that: the server refuses every new connection of
 * this version, so only the update leads on.
 *
 * MR-3026: that the last update was not installed is said here too, signed in
 * or out. The session controller's notice sends the user to Settings, which
 * this page covers, so that one goes.
 */
export function UpdateRequired({ info }: { info: RequiredUpdate }) {
  const { phase, progress, error, notInstalled, restart } = useUpdater();
  const { tunnelActive, connected, blocked, stateText, blockLifted, blockGone, ends, disconnecting } = useAppStore(
    useShallow((s) => {
      const d = selectDisplayState(s);
      // "Not connected" stands in the heading already.
      const pillText = d === 'disconnected' ? '' : statusPill(d).text;
      const blocked = selectBlockedWithoutTunnel(s);
      return {
        tunnelActive: selectTunnelActive(s),
        connected: s.connectionState === 'connected',
        blocked,
        stateText: blocked ? KILL_SWITCH_BLOCKING_TEXT : pillText,
        // Rust's own word: a block was up when the session ended, and its lift
        // is over. While it is being lifted (`killSwitchEnding`) it still blocks.
        blockLifted: d === 'error' && !blocked && s.killSwitchLifted,
        blockGone: heldBlockIsGone(s),
        ends: installEnds(s),
        disconnecting: d === 'disconnecting',
      };
    }),
  );
  const exitsApp = installExitsApp();

  const notice = useAppStore((s) => s.notice);
  useEffect(() => {
    void takeFailedUpdate();
  }, []);
  useEffect(() => {
    if (notice?.text === UPDATE_NOT_INSTALLED_COPY) useAppStore.getState().dismissNotice(notice.id);
  }, [notice]);

  const version = info.requiredVersion?.trim() || null;
  const downloadUrl = info.downloadUrl?.trim() || null;
  const installing = phase === 'installing';
  const waiting = phase === 'waiting';
  // Also after a check that found nothing: that may be a day ago, and the button
  // asks again and installs what it finds. Not while a held install waits (the
  // text below says what to do), nor when it is done.
  const installWords = waiting || phase === 'ready' ? '' : INSTALL_WORDS[exitsApp ? 'restarts' : 'staysOpen'][ends];
  const stateSentence = stateText && !stateText.endsWith('…') ? `${stateText}.` : stateText;
  const connectionDetail = [stateSentence, blockLifted && BLOCK_LIFTED, installWords].filter(Boolean).join(' ');

  // The backend's `updateUrl`: birdo-web sends https://birdo.app/clients on
  // every 426. The opener's scope (capabilities/default.json) refuses any
  // other host, and the notice below then says where to go (MR-2015).
  const openDownloadPage = useCallback(() => {
    if (!downloadUrl) return;
    openExternal(downloadUrl).catch(() => {
      useAppStore.getState().showNotice({
        text: "Couldn't open your browser. Visit birdo.app to download the latest version.",
        tone: 'danger',
      });
    });
  }, [downloadUrl]);

  return (
    <div className="flex h-full flex-col items-center justify-center gap-6 overflow-y-auto px-8 py-6 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-lg" style={{ backgroundColor: status.yellowBg }}>
        <TriangleAlert size={24} color={status.yellowLight} aria-hidden />
      </div>

      <div className="flex flex-col gap-2">
        <h1 className="text-lg font-semibold text-white">Update required</h1>
        <p className="max-w-xs text-sm" style={{ color: white.w60 }}>
          {info.message?.trim()
            ? info.message
            : version
              ? `BirdoVPN ${version} or later is required. ${UPDATE_REQUIRED_COPY}`
              : UPDATE_REQUIRED_COPY}
        </p>
        {version && (
          <p className="text-xs" style={{ color: white.w60 }}>
            Required version: v{version}
          </p>
        )}
      </div>

      <div
        className="flex w-full max-w-xs flex-col items-center gap-2 rounded-birdo-md px-4 py-3"
        style={{ backgroundColor: white.w05 }}
      >
        <p className="text-sm font-medium text-white">
          {connected ? "You're still connected" : "You're not connected"}
        </p>
        {connectionDetail && (
          <p className="text-xs" style={{ color: white.w60 }}>
            {connectionDetail}
          </p>
        )}
        {(tunnelActive || waiting) && (
          <button
            type="button"
            onClick={() => void disconnectVpn()}
            disabled={disconnecting}
            className="mt-1 flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold disabled:opacity-60"
            style={{ backgroundColor: status.redBg, color: status.red, border: `1px solid ${status.redBorder}` }}
          >
            <ShieldOff size={16} aria-hidden />
            {disconnecting ? 'Disconnecting…' : 'Disconnect'}
          </button>
        )}
      </div>

      {notInstalled && (
        <p role="alert" className="max-w-xs text-xs" style={{ color: status.yellowLight }}>
          The update wasn't installed. You can try again here.
        </p>
      )}

      {installing && (
        <div className="w-full max-w-xs">
          <div
            className="h-1.5 overflow-hidden rounded-full bg-white/10"
            role="progressbar"
            aria-label="Update download"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={progress}
          >
            <div className="h-full bg-emerald-500 transition-all duration-300" style={{ width: `${progress}%` }} />
          </div>
          <p className="mt-2 text-xs" style={{ color: white.w60 }}>
            {exitsApp ? `Installing… ${progress}% — BirdoVPN will restart` : `Downloading… ${progress}%`}
          </p>
        </div>
      )}

      {waiting && (
        <p role="status" className="max-w-xs text-xs" style={{ color: status.yellowLight }}>
          {blockGone ? HELD_BLOCK_GONE : HELD_BY_BLOCK}
        </p>
      )}
      {phase === 'ready' && !exitsApp && (
        <p role="status" className="max-w-xs text-xs" style={{ color: white.w60 }}>
          {[
            restart === 'held' ? RESTART_HELD_COPY : 'The update is installed. Press Restart to finish.',
            RESTART_WORDS[ends],
          ]
            .filter(Boolean)
            .join(' ')}
        </p>
      )}
      {phase === 'error' && error && (
        <p role="alert" className="max-w-xs text-xs" style={{ color: status.yellowLight }}>
          {updateErrorText(error, blocked)}
        </p>
      )}
      {/* What the last check found: an earlier one (after the start, then daily),
          or the one the button makes before it installs. */}
      {phase === 'up-to-date' && (
        <p role="alert" className="max-w-xs text-xs" style={{ color: status.yellowLight }}>
          The last check found no update for this platform. You can try again, or download the latest version manually.
        </p>
      )}

      <div className="flex flex-col items-center gap-3">
        {phase === 'ready' && !exitsApp ? (
          <button
            type="button"
            onClick={() => void restartIntoUpdate()}
            disabled={restart === 'asked'}
            className="flex items-center gap-2 rounded-lg bg-emerald-600 px-6 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-60"
          >
            <RefreshCw size={16} aria-hidden />
            {restart === 'asked' ? 'Restarting…' : 'Restart to finish'}
          </button>
        ) : (
          <button
            type="button"
            onClick={() => void installUpdate()}
            disabled={installing}
            className="flex items-center gap-2 rounded-lg bg-white px-6 py-2.5 text-sm font-semibold text-black transition hover:bg-white/90 disabled:opacity-50"
          >
            {installing ? (
              <LoaderCircle size={16} className="animate-spin motion-reduce:animate-none" aria-hidden />
            ) : (
              <Download size={16} aria-hidden />
            )}
            {phase === 'error' ? 'Try again' : exitsApp ? 'Install and restart' : 'Update now'}
          </button>
        )}

        {downloadUrl && (
          <button
            type="button"
            onClick={openDownloadPage}
            className="text-xs underline-offset-2 transition hover:text-white/80 hover:underline"
            style={{ color: white.w60 }}
          >
            Download manually
          </button>
        )}

        <button
          type="button"
          onClick={() => exit(0).catch(() => window.close())}
          className="text-xs transition hover:text-white/80"
          style={{ color: white.w60 }}
        >
          Quit
        </button>
      </div>
    </div>
  );
}
