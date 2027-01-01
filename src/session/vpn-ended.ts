/**
 * The server ended the sign-in while the VPN was on. Rust has taken
 * the tunnel and the kill switch's block down, and nobody pressed Disconnect:
 * say that the connection is open, on Login and in a notification.
 *
 * From Rust's event and not from the states the UI saw. A connection that was
 * being restored goes from `reconnecting` to `disconnected`, as it does after
 * the user's own Disconnect, and the last notification may have been "Traffic
 * is held".
 */
import { listen } from '@tauri-apps/api/event';
import { parseVpnEnded } from '@/lib/ipc';
import { useAppStore } from '@/store/app-store';
import { notifyDisconnected } from '@/utils/notifications';

/** For the whole run, signed in or not. Returns how to stop. */
export function watchVpnEndedWithSignIn(): () => void {
  const listening = listen('session-expired', (e) => {
    const ended = parseVpnEnded(e.payload);
    if (!ended) return;
    useAppStore.setState({ vpnEndedWithSignIn: ended });
    notifyDisconnected();
  });
  return () => {
    listening.then((off) => off()).catch(() => {});
  };
}
