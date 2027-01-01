/**
 * Whether anyone can see the window. `document.hidden` alone is not enough:
 * whether WebView2 flips it on hide-to-tray is unverified (W2 §e), and Rust's
 * `app-hidden` / `app-shown` events are the certain signal for that case. The
 * session controller hears them.
 */
let hiddenToTray = false;

export function setHiddenToTray(hidden: boolean): void {
  hiddenToTray = hidden;
}

export function windowVisible(): boolean {
  return !document.hidden && !hiddenToTray;
}
