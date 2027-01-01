/**
 * Derived connection state, kept OUT of app-store.ts so the many component
 * tests that replace the store module with a plain object still get the real
 * derivation (a mocked module has no selectors).
 */
import type { IpcError } from '@/lib/ipc';
import type { AppStateSnapshot, ConnectionState } from '@/store/app-store';

/**
 * What the pill, the CTA and the announcer show: the Rust state, with the
 * user's in-flight command laid over it until that command settles.
 */
export function selectDisplayState(
  s: Pick<AppStateSnapshot, 'connectionState' | 'pendingAction'>,
): ConnectionState {
  switch (s.pendingAction) {
    case 'disconnecting':
      return s.connectionState === 'disconnected' ? 'disconnected' : 'disconnecting';
    case 'connecting':
      return s.connectionState === 'connected' ? 'connected' : 'connecting';
    case 'switching':
      return 'switching';
    default:
      return s.connectionState;
  }
}

/** A tunnel exists, is being built, or traffic is being held for one. */
export function selectTunnelActive(
  s: Pick<AppStateSnapshot, 'connectionState' | 'pendingAction' | 'killSwitchBlocking'>,
): boolean {
  return s.connectionState !== 'disconnected' || s.pendingAction !== null || s.killSwitchBlocking;
}

/**
 * The Multi-Hop switch and its two servers cannot be changed now: a session
 * runs, is being built or is being ended (W2-010).
 *
 * Not `selectTunnelActive`: that one also counts a failed connect and a held
 * block. No tunnel carries traffic then, and a route the server refused is
 * what the user has to change (MR-3510).
 */
export function selectRouteLocked(
  s: Pick<AppStateSnapshot, 'connectionState' | 'pendingAction'>,
): boolean {
  return s.pendingAction !== null || !(s.connectionState === 'disconnected' || s.connectionState === 'error');
}

/**
 * The connection error Home and the announcer show, if there is one.
 *
 * "Your plan doesn't include this Multi-Hop route" is over once Multi-Hop is
 * off: the next connect goes to one server.
 */
export function selectShownError(
  s: Pick<AppStateSnapshot, 'vpnError' | 'commandError' | 'settings'>,
): IpcError | null {
  const error = s.vpnError ?? s.commandError;
  if (!error || error.code === 'cancelled') return null;
  return error.code === 'multi_hop_not_in_plan' && !s.settings.multiHopEnabled ? null : error;
}

/** The kill switch holds all traffic and no tunnel carries any. */
export function selectBlockedWithoutTunnel(
  s: Pick<AppStateSnapshot, 'connectionState' | 'killSwitchBlocking'>,
): boolean {
  return s.killSwitchBlocking && s.connectionState !== 'connected';
}

/**
 * The tunnel is up without the Stealth Mode it was asked for, because the plan
 * does not include it, and the switch is still on. Nobody may believe their
 * traffic is disguised when it is not, so Home and the announcer say it.
 */
export function selectStealthNotInPlan(
  s: Pick<AppStateSnapshot, 'connectionState' | 'stealthNotInPlan' | 'settings'>,
): boolean {
  return s.connectionState === 'connected' && s.stealthNotInPlan === true && s.settings.stealthMode;
}
