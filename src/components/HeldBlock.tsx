/**
 * The kill switch's block is up because the last run ended without lifting it
 * (MR-3329; macOS, `killswitch::settle_last_run`): the user is offline, and
 * this says why and gives the way out.
 *
 * Outside every gate of App (loading, the biometric cover, the version wall,
 * consent, sign-in), because the block is there on all of them, and with its
 * own reading of Rust's status, because the session controller only runs once
 * someone is signed in. "Turn the internet back on" needs no sign-in and no
 * unlock: whoever sits at the Mac could restart it to the same effect.
 *
 * A dialog first. It must not stand in the way of a sign-in, an unlock or
 * another server either, all of which work under the block, so it can be put
 * aside; a bar with the same button then stays above every screen until the
 * block is gone.
 */
import { useEffect, useRef, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { BirdoButton, BirdoDialog } from '@/components/birdo';
import { status, white } from '@/lib/birdo-theme';
import { parseVpnStatus } from '@/lib/ipc';
import { connectPreferred, disconnectVpn } from '@/session/vpn-actions';
import { useAppStore } from '@/store/app-store';
import { selectDisplayState } from '@/store/selectors';

export const HELD_BLOCK_TITLE = 'Your internet is paused';
export const HELD_BLOCK_TEXT =
  'BirdoVPN closed unexpectedly while the kill switch was on. To protect you, the kill switch blocks the ' +
  'internet until you connect, or until you turn the internet back on here.';
export const HELD_BLOCK_SIGNED_OUT_TEXT =
  'Sign in with your email or anonymously to connect. Signing in through your browser, and Wi-Fi sign-in ' +
  'pages, need the internet back on first.';
export const HELD_BLOCK_RESTART_TEXT = 'Restarting your Mac also turns the internet back on.';
export const HELD_BLOCK_FAILED_TEXT =
  'BirdoVPN could not turn the internet back on. Restart your Mac to get it back.';

/** What Rust says about the block, on every screen. */
function useBlock(): { held: boolean; blocking: boolean } {
  const [block, setBlock] = useState({ held: false, blocking: false });
  useEffect(() => {
    let live = true;
    let newest = -1;
    const apply = (raw: unknown) => {
      const st = parseVpnStatus(raw);
      if (!live || !st) return;
      // The first reading can arrive after a newer event.
      if (st.seq !== null) {
        if (st.seq < newest) return;
        newest = st.seq;
      }
      setBlock({ held: st.killSwitchHeldOver, blocking: st.killSwitchBlocking });
    };
    const unlisten = listen('vpn-status-changed', (e) => apply(e.payload));
    // Asked once the events are heard, so no change falls between the two.
    unlisten
      .then(() => invoke('get_vpn_status'))
      .then(apply)
      .catch(() => {
        /* Rust lifts a block whose question never got on the screen */
      });
    return () => {
      live = false;
      unlisten.then((fn) => fn()).catch(() => {});
    };
  }, []);
  return block;
}

export function HeldBlock({ signedIn, canConnect }: { signedIn: boolean; canConnect: boolean }) {
  const { held, blocking } = useBlock();
  const [aside, setAside] = useState(false);
  const [lift, setLift] = useState<'idle' | 'running' | 'failed'>('idle');
  const connecting = useAppStore((s) => selectDisplayState(s) === 'connecting');
  const textRef = useRef<HTMLDivElement>(null);

  // Rust lifts the block if this never comes: a page that stays white must not
  // keep the Mac offline.
  useEffect(() => {
    if (held) invoke('kill_switch_hold_shown').catch(() => {});
  }, [held]);

  const turnBackOn = async () => {
    setLift('running');
    await disconnectVpn();
    // Disconnect answers "done" also when the firewall kept the block. Rust
    // then retries the lift, and the block is nobody's question any more
    // (`held` is false): it is said here until it is gone.
    const stuck = useAppStore.getState().killSwitchBlocking;
    setLift(stuck ? 'failed' : 'idle');
    if (stuck) setAside(false);
  };

  // Over as soon as the block is gone: a later one is a connection's own, and
  // neither the crash nor the restart belongs to it. Adjusted during render,
  // the way React documents for state that follows a value.
  if (lift === 'failed' && !blocking) setLift('idle');
  const failed = lift === 'failed' && blocking;
  // Rust withdraws its question before the block is gone. Until then this
  // stays, with its button at work.
  const up = held || (lift !== 'idle' && blocking);
  return (
    <>
      <BirdoDialog
        open={up && !aside}
        onClose={() => setAside(true)}
        title={HELD_BLOCK_TITLE}
        icon={ShieldAlert}
        iconColor={status.yellowLight}
        busy={lift === 'running'}
        // The text, not a button: a Return typed in Terminal a moment ago must
        // not answer the question.
        initialFocusRef={textRef}
      >
        <div
          ref={textRef}
          tabIndex={-1}
          className="flex flex-col gap-2 text-[13px] outline-none"
          style={{ color: white.w80 }}
        >
          <p>{HELD_BLOCK_TEXT}</p>
          {!signedIn && <p>{HELD_BLOCK_SIGNED_OUT_TEXT}</p>}
          {failed && (
            <p role="alert" style={{ color: status.red }}>
              {HELD_BLOCK_FAILED_TEXT}
            </p>
          )}
        </div>
        <div className="flex flex-col gap-2">
          {canConnect && (
            <BirdoButton
              text={connecting ? 'Connecting…' : 'Connect'}
              fullWidth
              isLoading={connecting}
              onClick={() => {
                setAside(true);
                void connectPreferred();
              }}
            />
          )}
          <BirdoButton
            text="Turn the internet back on"
            variant="secondary"
            fullWidth
            isLoading={lift === 'running'}
            onClick={() => void turnBackOn()}
          />
          <BirdoButton
            text="Keep it paused"
            variant="ghost"
            size="small"
            fullWidth
            disabled={lift === 'running'}
            onClick={() => setAside(true)}
          />
        </div>
        <p className="text-center text-[12px]" style={{ color: white.w60 }}>
          {HELD_BLOCK_RESTART_TEXT}
        </p>
      </BirdoDialog>
      {up && aside && (
        <div
          className="flex shrink-0 items-center justify-between gap-3 px-3 py-1.5 text-xs font-semibold"
          style={{ backgroundColor: status.yellowBg, color: status.yellowLight }}
        >
          <span role="status">{HELD_BLOCK_TITLE}</span>
          <button
            type="button"
            onClick={() => void turnBackOn()}
            disabled={lift === 'running'}
            className="shrink-0 rounded-birdo-xs px-2 py-1 underline underline-offset-2 hover:bg-white/10 disabled:opacity-60"
          >
            Turn the internet back on
          </button>
        </div>
      )}
    </>
  );
}
