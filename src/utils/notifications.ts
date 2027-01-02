/**
 * Native notification utility for BirdoVPN.
 *
 * Sends native desktop notifications for VPN connection events, gated behind
 * the user's notification preference. Copy is the canonical set (P1-parity-028):
 * "Protected / Reconnecting… / Not connected / Connection error /
 * Kill Switch — all traffic blocked", body "via {server}[ · location][ · IP]" —
 * one word per event on every client, where this used to say "Connected",
 * "Secured" and "Connection Lost" for what the phones call "Protected".
 *
 * No "BirdoVPN — " title prefix (MR-1514, owner decision: drop, as Android did
 * in Mobile #471): the OS already shows the app's name and icon on every
 * notification, so the prefix only pushed the state word out of view.
 * NOTIFICATION_TITLES is the one list of titles, and its test pins that none
 * starts with the app name.
 */

import {
  isPermissionGranted,
  requestPermission,
  sendNotification,
} from '@tauri-apps/plugin-notification';
import { useAppStore, type ConnectionState } from '@/store/app-store';

/**
 * Every connection notification's title (MR-1514: no "BirdoVPN — " prefix).
 * The update notice's "BirdoVPN update available" is a sentence, not a prefix.
 */
export const NOTIFICATION_TITLES = {
  protected: 'Protected',
  withoutStealth: 'Connected without Stealth Mode',
  notConnected: 'Not connected',
  reconnecting: 'Reconnecting…',
  connectionError: 'Connection error',
  serverNotChanged: 'Server not changed',
  quotaGrace: 'Free data allowance used',
  killSwitch: 'Kill Switch — all traffic blocked',
} as const;

let permissionReady = false;

/** Ensure notification permission is granted (call once at startup) */
export async function initNotifications(): Promise<void> {
  try {
    let granted = await isPermissionGranted();
    if (!granted) {
      const result = await requestPermission();
      granted = result === 'granted';
    }
    permissionReady = granted;
  } catch {
    // Notification plugin not available (e.g. dev mode)
    permissionReady = false;
  }
}

/** Send a notification if the user has notifications enabled */
function notify(title: string, body: string): void {
  if (!permissionReady) return;
  if (!(useAppStore.getState().settings?.notifications ?? false)) return;

  try {
    sendNotification({ title, body });
  } catch (err) {
    // Notification failures are non-fatal; log for debuggability.
    console.error('Failed to send notification:', err);
  }
}

/** Optional connection detail appended to connect/reconnect notifications. */
export interface ConnectionDetails {
  ip?: string | null;
  location?: string | null;
}

/**
 * Build a connect/reconnect body, appending IP and/or location only when the
 * user has the corresponding "show in notification" toggle enabled. Order:
 * location first, then IP — matching the order of the toggles in Settings.
 */
function connectionBody(prefix: string, serverName: string, details?: ConnectionDetails): string {
  const settings = useAppStore.getState().settings;
  let body = `${prefix} ${serverName || 'your VPN server'}`;
  const extras: string[] = [];
  if (settings?.showLocationInNotification && details?.location) extras.push(details.location);
  if (settings?.showIpInNotification && details?.ip) extras.push(details.ip);
  if (extras.length > 0) body += ` · ${extras.join(' · ')}`;
  return body;
}

export function notifyConnected(serverName: string, details?: ConnectionDetails): void {
  notify(NOTIFICATION_TITLES.protected, connectionBody('via', serverName, details));
}

export function notifyReconnected(serverName: string, details?: ConnectionDetails): void {
  notify(NOTIFICATION_TITLES.protected, connectionBody('Reconnected via', serverName, details));
}

/**
 * In place of "Protected", for a connection without the Stealth Mode that is
 * switched on: the plan does not include it (MR-3542). Home says so too, but a
 * reconnect, Auto-Connect or the tray's connect often has nobody looking.
 */
export function notifyWithoutStealth(message: string): void {
  notify(NOTIFICATION_TITLES.withoutStealth, message);
}

/** "Not connected" has been said, and no connection has begun since. */
let endTold = false;

/** Each state the UI is told: anything but `disconnected` is a new connection to tell the end of. */
export function connectionSeen(state: ConnectionState): void {
  if (state !== 'disconnected') endTold = false;
}

/**
 * Once for each end: an end by the server is told by the change of state, when
 * that shows it, and by `session-expired`, which always comes.
 */
export function notifyDisconnected(): void {
  if (endTold) return;
  endTold = true;
  notify(NOTIFICATION_TITLES.notConnected, 'Your connection is no longer protected.');
}

export function notifyConnectionLost(): void {
  notify(NOTIFICATION_TITLES.reconnecting, 'The connection dropped. BirdoVPN is restoring it.');
}

export function notifyConnectionError(message: string): void {
  notify(NOTIFICATION_TITLES.connectionError, message);
}

/** A change of server that failed and kept the old connection: no "Connection error", it still runs (MR-3616). */
export function notifyServerNotChanged(message: string): void {
  notify(NOTIFICATION_TITLES.serverNotChanged, message);
}

export function notifyQuotaGrace(message: string): void {
  notify(NOTIFICATION_TITLES.quotaGrace, message);
}

/** `ended`: the session is over, so nothing reconnects (MR-3622). */
export function notifyKillSwitchActive(ended: boolean): void {
  notify(
    NOTIFICATION_TITLES.killSwitch,
    ended
      ? 'The VPN is off, but traffic is still blocked. Open BirdoVPN and click Disconnect.'
      : 'Traffic is held until the VPN reconnects. Open BirdoVPN to disconnect.',
  );
}

/**
 * Which notification (if any) a state change deserves. Pure, so the rules are
 * testable without a store or a plugin: only transitions Rust REPORTED count,
 * and a Disconnect the user pressed (`userInitiated`) is not news to them.
 */
export type ConnectionNotification =
  | { kind: 'protected'; reconnected: boolean }
  | { kind: 'reconnecting' }
  | { kind: 'not_connected' }
  | { kind: 'error' }
  | { kind: 'blocking' };

/** One status. `ending`, `lifted`: `VpnStatus.killSwitchEnding` and `killSwitchLifted`. */
interface Told {
  state: ConnectionState;
  blocking: boolean;
  ending?: boolean;
  lifted?: boolean;
}

export function connectionNotification(
  prev: Told,
  /** `saysWhatHolds`: the error itself says that traffic is held, and what ends that. */
  next: Told & { saysWhatHolds?: boolean },
  userInitiated: boolean,
): ConnectionNotification | null {
  // MR-3622: the session has ended, and its block is being lifted. The end is
  // told once, when it is known what became of the block: it is gone, or the
  // lift is over and it stayed.
  if (next.ending) return null;
  if (next.lifted && !prev.lifted) return { kind: 'error' };
  const stayed = prev.ending === true && next.state === 'error';
  // Not while a session is being taken down: its block stays until the tunnel
  // is gone, and goes with the session. "Traffic is held until the VPN
  // reconnects" came at every Disconnect under the always-on kill switch.
  if (next.blocking && (!prev.blocking || stayed) && next.state !== 'disconnecting') {
    // MR-3622: nothing reconnects a session that is over, so its error is not
    // told as "held until the VPN reconnects".
    if (next.state === 'error' && next.saysWhatHolds) return { kind: 'error' };
    return { kind: 'blocking' };
  }
  if (prev.state === next.state) return null;
  if (next.state === 'connected') {
    return { kind: 'protected', reconnected: prev.state === 'reconnecting' };
  }
  if (next.state === 'reconnecting' && prev.state === 'connected') return { kind: 'reconnecting' };
  if (
    next.state === 'error' &&
    (prev.state === 'connected' || prev.state === 'reconnecting' || prev.state === 'switching')
  ) {
    return { kind: 'error' };
  }
  if (next.state === 'disconnected' && prev.state === 'connected' && !userInitiated) {
    return { kind: 'not_connected' };
  }
  return null;
}

/**
 * Update-available notice from the daily background check. Deliberately NOT
 * gated on the connection-notifications preference: shipping security fixes
 * to a VPN client matters more than notification quiet, and it fires at most
 * once per app run.
 */
export function notifyUpdateAvailable(version: string): void {
  if (!permissionReady) return;
  try {
    sendNotification({
      title: 'BirdoVPN update available',
      body: `Version ${version} is ready — open Settings › About to install.`,
    });
  } catch (err) {
    console.error('Failed to send update notification:', err);
  }
}
