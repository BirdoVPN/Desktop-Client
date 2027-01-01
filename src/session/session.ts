/**
 * Ending a session, the two ways it happens.
 */
import { invoke } from '@tauri-apps/api/core';
import { askingSession } from '@/lib/asking-session';
import { clearHeldDeletion } from '@/lib/held-deletion';
import { useAppStore, type SessionEndedReason } from '@/store/app-store';

/** A Sign Out is under way: Rust is still ending the VPN session. */
let signingOut = false;

/**
 * Rust ended the session (contract §3.3: it has already torn the tunnel down
 * and cleared the tokens) — drop to Login and say why. Idempotent: the
 * `session-expired` event and the command that tripped it usually both arrive.
 *
 * MR-2517: `deleted` is Rust's word for a refresh refused after a deletion
 * whose answer was lost (the heartbeat's, or any request's): Rust has cleared
 * what a deletion clears, and Login says the account is deleted, whatever
 * arrived first (`endDeletedSession`).
 *
 * MR-3300: a reason the server named also reaches Login when nobody is signed
 * in here any more. The command that met the 401 has usually signed out as
 * `expired` by then, and at a start with a stored session nobody was signed in
 * yet. It never replaces `deleted`.
 */
export function endSession(reason: SessionEndedReason): void {
  if (reason === 'deleted') {
    endDeletedSession();
    return;
  }
  const s = useAppStore.getState();
  if (!s.isAuthenticated) {
    if (namedByTheServer(reason) && s.sessionEndedReason !== 'deleted') s.setSessionEndedReason(reason);
    return;
  }
  // MR-2335: the next account must not inherit this one's held deletion.
  clearHeldDeletion();
  s.logout();
  s.setSessionEndedReason(reason);
}

function namedByTheServer(reason: SessionEndedReason): boolean {
  return reason === 'signed_out_session_limit' || reason === 'signed_out_device_conflict';
}

/**
 * A command answered `session_expired` (REVIEW-WIN-012). Rust ends the
 * session by itself only when the refresh is rejected; an `Unauthorized`
 * after a good refresh, or a call with no session, reaches only the UI. Left
 * there, Login sat over a live tunnel and a running reconnect loop that
 * nothing watched any more. So Rust is told to end it too (the same teardown
 * as §3.3, idempotent), and the UI drops to Login at once.
 *
 * Not during a Sign Out: Rust answers `session_expired` then because it
 * renews nothing any more, and the Sign Out ends the session itself. Login
 * would let the next account sign in under it.
 */
export function expireSession(): void {
  if (signingOut || !useAppStore.getState().isAuthenticated) return;
  invoke('end_expired_session').catch(() => {
    /* best effort: the UI is signed out either way */
  });
  endSession('expired');
}

/**
 * MR-2483: a retried deletion found the account already gone (the first
 * try's 2xx could not be read, MR-2370). Rust's `delete_account` has already
 * ended the session and cleared everything a confirmed deletion clears; drop
 * to Login and say the account is gone.
 *
 * Synchronous, and it wins whatever the order: the refresh that found the
 * session dead may also have sent `session-expired`. If that arrived first,
 * `endSession('expired')` signed out and this corrects the reason; if it
 * arrives after, `endSession` finds nobody signed in and does nothing.
 */
export function endDeletedSession(): void {
  const s = useAppStore.getState();
  clearHeldDeletion();
  if (s.isAuthenticated) s.logout();
  s.setSessionEndedReason('deleted');
}

/**
 * The user signs out (W2-005). One implementation for Home, Profile and every
 * future caller: the two copies this replaces each disconnected only in
 * connected / connecting / reconnecting, so signing out after a failed switch
 * — the state in which Rust deliberately HOLDS the kill-switch block — landed
 * on Login with the machine firewalled and every control that could release
 * it behind the sign-in.
 *
 * Rust's `logout` ends the VPN session itself, in every state, before the
 * credentials go (contract §3.2: `end_session(SignOut)`), the held block
 * included. MR-2532, owner decision 2026-11-24 ("never refresh at sign-out"):
 * nothing here calls `disconnect_vpn` first any more. Its peer release
 * refreshes on a 401, and the Sign Out's own release goes once, never
 * refreshed, and only with a usable access token
 * (`BirdoApi::release_peer_for_sign_out`).
 */
export async function signOut(): Promise<void> {
  const stillSignedIn = askingSession();
  signingOut = true;
  try {
    await invoke('logout');
  } catch {
    /* best effort — local state is cleared regardless */
  } finally {
    signingOut = false;
  }
  // Rust has ended it meanwhile, and somebody else may have signed in.
  if (!stillSignedIn()) return;
  // MR-2335: the next account must not inherit this one's held deletion.
  // Signing out voids on the server only a hold THIS session filed (when its
  // session ends there); one filed on the website or another device stays
  // (birdo-web #883), and the next sign-in reads it again.
  clearHeldDeletion();
  useAppStore.getState().logout();
}
