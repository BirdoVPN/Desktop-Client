/**
 * Settings › About › Software Updates. A view over `session/updater.ts`, which
 * owns the state (so an install survives leaving Settings, W2-024).
 *
 * On Windows the installer exits the app, so the button says "Install and
 * restart" and there is no separate Restart step. On macOS and Linux the app
 * stays open and the person presses Restart. While a tunnel or a block is up
 * it asks first, on every system: installing ends both.
 */
import { useEffect, useState } from 'react';
import { Download, Check, LoaderCircle, RefreshCw } from 'lucide-react';
import { BirdoButton, BirdoCard, BirdoDialog } from '@/components/birdo';
import { brand, hairline, status, surface, white } from '@/lib/birdo-theme';
import { useAppStore } from '@/store/app-store';
import { selectBlockedWithoutTunnel, selectTunnelActive } from '@/store/selectors';
import {
  cancelUpdateWait,
  checkForUpdates,
  heldBlockIsGone,
  installEnds,
  installExitsApp,
  installUpdate,
  RESTART_HELD_COPY,
  RESTART_WORDS,
  RESTART_YOURSELF_COPY,
  restartIntoUpdate,
  UPDATE_WAITING_BLOCK_GONE_COPY,
  UPDATE_WAITING_COPY,
  updateErrorText,
  useUpdater,
  type InstallEnds,
} from '@/session/updater';
import { connectPreferred } from '@/session/vpn-actions';

/** What the question before an install says, by what it ends (`installEnds`). */
const CONFIRM_WORDS: Record<'restarts' | 'staysOpen', Record<InstallEnds, string>> = {
  // Windows
  restarts: {
    session: 'Installing will disconnect the VPN, lift any Kill Switch block and restart BirdoVPN.',
    block: 'Installing will lift the Kill Switch block and restart BirdoVPN.',
    nothing: 'Installing will restart BirdoVPN.',
  },
  // macOS and Linux: the block holds the download back too, until a Disconnect
  // (session/updater.ts).
  staysOpen: {
    session: `Installing will disconnect the VPN and lift any Kill Switch block. ${RESTART_YOURSELF_COPY}`,
    block: `The Kill Switch is blocking the download. It starts when you press Disconnect, which lifts the block. ${RESTART_YOURSELF_COPY}`,
    nothing: RESTART_YOURSELF_COPY,
  },
};

export function UpdateChecker() {
  const { phase, info, progress, error, reconnectOffered, restart } = useUpdater();
  const [confirmInstall, setConfirmInstall] = useState(false);
  const ends = useAppStore(installEnds);
  const blocked = useAppStore(selectBlockedWithoutTunnel);
  const blockGone = useAppStore(heldBlockIsGone);
  const exitsApp = installExitsApp();

  // Once per app run (the daily check in App covers the rest); a revisit of
  // this tab no longer re-checks or re-offers a download that is running.
  useEffect(() => {
    void checkForUpdates();
  }, []);

  const startInstall = () => {
    if (selectTunnelActive(useAppStore.getState())) {
      setConfirmInstall(true);
      return;
    }
    void installUpdate();
  };

  const title =
    phase === 'checking' ? 'Checking for updates…'
    : phase === 'available' || phase === 'waiting' ? `Update available: v${info?.version ?? ''}`
    : phase === 'installing' ? (exitsApp ? `Installing… ${progress}%` : `Downloading… ${progress}%`)
    : phase === 'ready' ? 'Update installed'
    : phase === 'up-to-date' ? "You're up to date"
    : 'Software Updates';
  const subtitle =
    phase === 'available' ? `Current: v${info?.currentVersion ?? ''}`
    : phase === 'installing' ? (exitsApp ? 'BirdoVPN will close and restart to finish.' : 'Please wait…')
    : phase === 'waiting' ? (blockGone ? UPDATE_WAITING_BLOCK_GONE_COPY : UPDATE_WAITING_COPY)
    : phase === 'ready'
      ? [restart === 'held' && RESTART_HELD_COPY, RESTART_WORDS[ends]].filter(Boolean).join(' ') ||
        'Restart to apply the update'
    : phase === 'error' ? updateErrorText(error, blocked)
    // Nothing under an idle row (owner, 2026-10-21: no descriptions): the
    // title and the Check button say it all.
    : '';

  return (
    // Styled as a Settings row (SettingsRows.tsx, mobile SettingsScreen.kt).
    <BirdoCard padding="14px">
      <div className="flex items-center gap-3">
        <div
          className="flex h-9 w-9 shrink-0 items-center justify-center"
          style={{
            borderRadius: 10,
            border: `1px solid ${hairline.soft}`,
            backgroundColor: phase === 'available' || phase === 'waiting' || phase === 'ready' ? brand.accentBg : surface.s2,
          }}
        >
          {phase === 'checking' || phase === 'installing' ? (
            <LoaderCircle size={18} className="animate-spin motion-reduce:animate-none" color={white.w80} aria-hidden />
          ) : phase === 'available' || phase === 'waiting' ? (
            <Download size={18} color={brand.accentLight} aria-hidden />
          ) : phase === 'ready' || phase === 'up-to-date' ? (
            <Check size={18} color={brand.accentLight} aria-hidden />
          ) : (
            <RefreshCw size={18} color={white.w60} aria-hidden />
          )}
        </div>
        <div className="min-w-0 flex-1" aria-live="polite">
          <div className="text-[14px] font-semibold" style={{ color: white.w100 }}>
            {title}
          </div>
          {subtitle && (
            <div className="mt-0.5 text-xs" style={{ color: phase === 'error' ? status.red : white.w60 }}>
              {subtitle}
            </div>
          )}
        </div>
        {/* The install ended the VPN session and then failed (REVIEW-WIN-002):
            putting the user back on their server comes before a retry. */}
        {phase === 'error' && reconnectOffered && (
          <UpdateAction
            label="Reconnect"
            onClick={() => {
              useUpdater.setState({ reconnectOffered: false });
              void connectPreferred();
            }}
          />
        )}
        {(phase === 'idle' || phase === 'up-to-date' || phase === 'error') && (
          <UpdateAction label={phase === 'error' ? 'Retry' : 'Check'} onClick={() => void checkForUpdates(true)} />
        )}
        {phase === 'available' && (
          <UpdateAction label={exitsApp ? 'Install and restart' : 'Download'} onClick={startInstall} />
        )}
        {phase === 'waiting' && <UpdateAction label="Cancel" onClick={cancelUpdateWait} />}
        {phase === 'ready' && !exitsApp && (
          <UpdateAction
            label={restart === 'asked' ? 'Restarting…' : 'Restart'}
            disabled={restart === 'asked'}
            onClick={() => void restartIntoUpdate()}
          />
        )}
      </div>

      {phase === 'installing' && (
        <div
          className="mt-3 h-1.5 overflow-hidden rounded-full"
          style={{ backgroundColor: surface.s2 }}
          role="progressbar"
          aria-label="Update download"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progress}
        >
          <div className="h-full transition-all duration-300" style={{ width: `${progress}%`, backgroundColor: brand.accent }} />
        </div>
      )}

      {phase === 'available' && info?.notes && (
        <div className="mt-3 rounded-birdo-sm p-3" style={{ backgroundColor: white.w05 }}>
          <p className="mb-1 text-xs font-medium" style={{ color: white.w60 }}>
            What's new:
          </p>
          <p className="line-clamp-3 text-xs" style={{ color: white.w60 }}>
            {info.notes}
          </p>
        </div>
      )}

      <BirdoDialog
        open={confirmInstall}
        onClose={() => setConfirmInstall(false)}
        title="Install update now?"
        icon={Download}
        iconColor={brand.accentLight}
      >
        <p className="text-[13px]" style={{ color: white.w60 }}>
          {CONFIRM_WORDS[exitsApp ? 'restarts' : 'staysOpen'][ends]}
        </p>
        <div className="flex gap-2.5">
          <BirdoButton text="Cancel" variant="secondary" fullWidth onClick={() => setConfirmInstall(false)} />
          <BirdoButton
            text={exitsApp ? 'Install and restart' : 'Install'}
            variant="primary"
            fullWidth
            onClick={() => {
              setConfirmInstall(false);
              void installUpdate();
            }}
          />
        </div>
      </BirdoDialog>
    </BirdoCard>
  );
}

function UpdateAction({ label, onClick, disabled }: { label: string; onClick: () => void; disabled?: boolean }) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="shrink-0 rounded-birdo-sm px-3 py-2 text-[13px] font-semibold transition-all hover:brightness-125 disabled:opacity-60"
      style={{ backgroundColor: brand.accentBg, color: brand.accentSoft }}
    >
      {label}
    </button>
  );
}
