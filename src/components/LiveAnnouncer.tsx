/**
 * LiveAnnouncer — the polite live region that tells a screen-reader user what
 * the VPN is doing (W2-016). Before this, the pill was a plain div: nobody
 * using Narrator heard the tunnel connect, drop, reconnect or fail — the core
 * state of the app. One region for the whole app (not a live region per
 * banner), so a single change is announced once.
 */
import { giveUpCopy, vpnErrorCopy } from '@/lib/errors';
import { KILL_SWITCH_BLOCKING_TEXT, statusPill } from '@/lib/vpn-display';
import {
  NAMES_ELSEWHERE_COPY,
  STEALTH_AFTER_RECONNECT_COPY,
  STEALTH_NOT_IN_PLAN_COPY,
} from '@/components/home/HomeBanners';
import { useAppStore } from '@/store/app-store';
import { selectDisplayState, selectShownError, selectWithoutStealth } from '@/store/selectors';

export function LiveAnnouncer() {
  // A string, so the selector's result compares by value and an unrelated
  // store write never re-announces.
  const text = useAppStore((s) => {
    // A session has ended, and its block is being lifted: said once, with what
    // became of the block (MR-3622).
    if (s.killSwitchEnding) return '';
    const state = selectDisplayState(s);
    const parts = [`VPN status: ${statusPill(state, !!s.liveMultiHop).text}`];
    if (s.killSwitchBlocking) parts.push(KILL_SWITCH_BLOCKING_TEXT);
    const err = selectShownError(s);
    if (s.giveUp) {
      parts.push(giveUpCopy(s.giveUp, err, s.killSwitchBlocking).message);
    } else if (err) {
      parts.push(vpnErrorCopy(err, s.killSwitchBlocking, s.killSwitchLifted).message);
    }
    const withoutStealth = selectWithoutStealth(s);
    if (withoutStealth === 'plan') parts.push(STEALTH_NOT_IN_PLAN_COPY);
    if (withoutStealth === 'reconnect') parts.push(STEALTH_AFTER_RECONNECT_COPY);
    if (s.namesElsewhere) parts.push(NAMES_ELSEWHERE_COPY);
    // Some parts end with a full stop of their own.
    return parts.reduce((said, part) => `${said}${/[.!?…]$/.test(said) ? '' : '.'} ${part}`);
  });
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className="sr-only"
      data-testid="vpn-announcer"
      // Still heard while a dialog makes the rest of the app inert.
      data-modal-exempt
    >
      {text}
    </div>
  );
}
