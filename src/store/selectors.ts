/**
 * Derived connection state, kept OUT of app-store.ts so the many component
 * tests that replace the store module with a plain object still get the real
 * derivation (a mocked module has no selectors).
 */
import type { IpcError } from '@/lib/ipc';
import { planHasFeature } from '@/lib/plan';
import { pairFault, type PairFault } from '@/lib/server-choice';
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
 * What is wrong with the chosen Multi-Hop pair: null for nothing, undefined
 * while the list does not have both servers.
 */
export function selectPairFault(
  s: Pick<AppStateSnapshot, 'settings' | 'servers'>,
): PairFault | null | undefined {
  const entry = s.servers.find((server) => server.id === s.settings.multiHopEntryNodeId);
  const exit = s.servers.find((server) => server.id === s.settings.multiHopExitNodeId);
  return entry && exit ? pairFault(entry, exit) : undefined;
}

/**
 * The connection error Home and the announcer show, if there is one.
 *
 * What is wrong with the Multi-Hop route is over once the next connect goes
 * another way: to one server with Multi-Hop off, or to a pair in two
 * countries.
 */
export function selectShownError(
  s: Pick<AppStateSnapshot, 'vpnError' | 'commandError' | 'settings' | 'servers'>,
): IpcError | null {
  const error = s.vpnError ?? s.commandError;
  switch (error?.code) {
    case 'cancelled':
      return null;
    case 'multi_hop_not_in_plan':
      return s.settings.multiHopEnabled ? error : null;
    case 'multi_hop_same_country':
      return s.settings.multiHopEnabled && selectPairFault(s) !== null ? error : null;
    default:
      return error;
  }
}

/** The kill switch holds all traffic and no tunnel carries any. */
export function selectBlockedWithoutTunnel(
  s: Pick<AppStateSnapshot, 'connectionState' | 'killSwitchBlocking'>,
): boolean {
  return s.killSwitchBlocking && s.connectionState !== 'connected';
}

/**
 * The tunnel is up without the Stealth Mode it was asked for, because the plan
 * did not include it, and the switch is still on. Nobody may believe their
 * traffic is disguised when it is not, so Home and the announcer say it.
 *
 * `'plan'`: the plan does not include it. `'reconnect'`: it does by now, and
 * only a new connection gets it. That takes a plan that was asked for after
 * this connection came up: an older answer is no news to the server, which
 * decided when the connection was made. And it takes a plan in force: the
 * server also names the plan of a payment that failed, and connects as without
 * one.
 */
export function selectWithoutStealth(
  s: Pick<
    AppStateSnapshot,
    'connectionState' | 'connectedAt' | 'stealthNotInPlan' | 'settings' | 'account' | 'planGates'
  >,
): 'plan' | 'reconnect' | null {
  if (s.connectionState !== 'connected' || s.stealthNotInPlan !== true || !s.settings.stealthMode) return null;
  const { plan, planAskedAt, status } = s.account;
  const askedSince =
    planAskedAt !== null && s.connectedAt !== null && planAskedAt > Date.parse(s.connectedAt);
  const inForce = status === 'active' || status === 'trialing';
  return askedSince && inForce && planHasFeature(plan, s.planGates, 'stealthMode') === true
    ? 'reconnect'
    : 'plan';
}
