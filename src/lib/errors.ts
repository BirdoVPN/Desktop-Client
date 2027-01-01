/**
 * The one place an `IpcError` becomes words (W2-012, P1-parity "Key errors").
 *
 * Copy is chosen by `code`, never by the text of `message`: Rust's message is
 * sanitised but written for logs, and matching substrings of it is how a
 * certificate-pinning warning ended up reading "Unable to reach the server".
 * Wording follows the canonical vocabulary in `audit/P1-parity.md`, sourced
 * from iOS where iOS has a sentence for the case.
 */
import { toIpcError, type EndedWithSignIn, type IpcError, type IpcErrorCode } from '@/lib/ipc';
import { websiteUrl } from '@/lib/links';

/** What the banner's button does, if it has one. */
export type ErrorAction =
  | 'sign_in'
  | 'view_plans'
  | 'open_settings'
  | 'choose_server'
  | 'turn_off_multi_hop'
  | 'connect'
  | 'retry'
  | 'update'
  | 'appeal'
  | 'disconnect'
  | null;

export interface ErrorCopy {
  message: string;
  action: ErrorAction;
}

/** Where the error happened, for the few codes whose wording depends on it. */
export type ErrorContext = 'vpn' | 'sign_in' | 'anonymous_sign_in' | 'password_confirm' | 'general';

// Canonical sentences that more than one code, screen or test refer to.
export const PQ_FAILED_COPY =
  'Quantum-protected handshake failed. Not connecting, because continuing would fall back to ' +
  'weaker encryption. Try again, or turn off Quantum Protection in Settings to connect without it.';
/** MR-2548: an interception of secure connections. Owner-approved wording, 2026-11-20. */
export const TLS_INTERCEPTED_COPY =
  'Something on this network or computer is intercepting secure connections (often antivirus ' +
  'HTTPS scanning or a work network), so BirdoVPN sent nothing. Turn off HTTPS scanning or try a ' +
  'different network.';
/**
 * MR-3169: the network in front of BirdoVPN's API refused the request (a block
 * or challenge page). Never about the plan: the API was not asked.
 */
export const REQUEST_BLOCKED_COPY =
  'Something between this computer and BirdoVPN refused the connection. Try again in a moment, ' +
  'or use a different network.';
/**
 * MR-3169: the API blocks the address of this network for a while after a
 * flood. In a hotel or an office everybody shares that address, so it says
 * that it may be somebody else, and what helps.
 */
export const ADDRESS_BLOCKED_COPY =
  'Too many requests came from this network, so BirdoVPN has blocked its address for a while. ' +
  'On a shared network, such as a hotel or an office, this can be somebody else. Try again ' +
  'later, or use a different network.';
/**
 * MR-2417: the server's BirdoPQ key-confirmation tag did not match the key this
 * app derived, so no tunnel was set up. Before the tag this surfaced as a
 * handshake that never completed, read as "try another location", which no
 * other server fixes: an update (or support) does. Never "turn Quantum
 * Protection off".
 */
export const PQ_KEY_MISMATCH_COPY =
  "Security handshake mismatch: BirdoVPN and the server didn't agree on the quantum-protected " +
  "key, so BirdoVPN didn't connect. Update BirdoVPN to the latest version. If that doesn't " +
  'help, contact support.';
export const STEALTH_FAILED_COPY =
  "Stealth Mode couldn't start. Not connecting, so your traffic isn't sent unprotected. " +
  'Try again, or choose another location.';
export const REVOKED_COPY = 'Connection has been revoked. Please reconnect.';
/**
 * MR-2333: the heartbeat said `evicted`: another device on the account took
 * this connection's slot. BirdoVPN never re-dials it by itself (that would push
 * the other device off in turn); Connect is the user's own choice.
 */
export const EVICTED_COPY =
  'Another device on your account took over this connection. Click Connect to use BirdoVPN here instead.';
/**
 * The server no longer has this connection, and the heartbeat named nobody who
 * ended it: this says that it is over, and not why.
 */
export const SESSION_LOST_COPY = 'This connection has ended. Click Connect to start a new one.';
/**
 * MR-3510: a Multi-Hop connect refused over the plan. Both ways out, and the
 * banner's button is the one that connects without paying. "This route": the
 * server says the same of a plan without Multi-Hop and of one that lacks one
 * of the two servers.
 */
export const MULTI_HOP_NOT_IN_PLAN_COPY =
  "Your plan doesn't include this Multi-Hop route. Upgrade to use it, or turn off Multi-Hop to " +
  'connect to one server.';
/**
 * The pair says it as soon as it is chosen. The server refuses it
 * only where nothing had looked at the pair: from the tray, or while the app
 * has no server list.
 */
export const MULTI_HOP_SAME_COUNTRY_COPY = 'Entry and exit must be in different countries.';
/**
 * Another exit behind the same entry, on a live route. The server
 * leaves the old route up, and cannot build the new one beside it.
 */
export const MULTI_HOP_EXIT_CHANGE_COPY =
  'To change only the exit server, disconnect first, then connect again.';
export const QUOTA_EXCEEDED_COPY =
  "You've used this month's free data allowance. Upgrade to keep using BirdoVPN.";
export const SESSION_EXPIRED_COPY = 'Your session has expired. Sign in again.';
/**
 * MR-3300: the server ended the sign-in and named why (the refresh's 401, by
 * its `error` code). The Android and iPhone apps get the same two sentences.
 */
export const SIGNED_OUT_SESSION_LIMIT_COPY =
  "You were signed out because your account signed in on another app and your plan's limit on signed-in apps was reached. Sign in again. If this wasn't you, check the sessions in your account on birdo.app.";
export const SIGNED_OUT_DEVICE_CONFLICT_COPY =
  "You were signed out because another device on your account kept using the free plan's connection. Sign in again. If this wasn't you, check the sessions in your account on birdo.app.";
/**
 * MR-2483: a retried deletion found the account already gone (the first
 * try's answer was lost on the way back). Not "sign in again": there is no
 * account to sign in to.
 */
export const ACCOUNT_ALREADY_DELETED_COPY =
  'Your account has already been deleted, so you have been signed out.';
/**
 * A line under the reason, when the VPN was on. Nobody pressed
 * Disconnect, so nothing else on the screen says that it is over.
 */
export const VPN_ENDED_WITH_SIGN_IN_COPY: Record<EndedWithSignIn, string> = {
  vpn: 'You were signed out, so the VPN is off.',
  vpn_and_kill_switch: 'You were signed out, so the VPN and the kill switch are off.',
};
export const UPDATE_REQUIRED_COPY =
  'This version of BirdoVPN is no longer supported. Update to keep connecting.';
export const DEVICE_LIMIT_COPY =
  'This account is already connected on the maximum number of devices for its plan. ' +
  'Disconnect another device or upgrade your plan.';
export const SERVER_UNREACHABLE_COPY =
  "Couldn't establish a secure tunnel to this server. Try another location.";
export const CLIENT_ATTESTATION_COPY =
  "BirdoVPN couldn't verify this copy of the app. Install the latest version from birdo.app, " +
  'then try again.';
/**
 * Quick Connect refused because Rust's record of the consent is older than
 * this build's text (MR-1607). The tray's brings the window up on the consent
 * screen. The window's own Quick Connect can only meet it with the consent
 * screen already accepted, when Rust's record failed to save (MR-2016): there
 * is nothing left to review then, and "Review and accept the privacy terms"
 * sent the user looking for a screen that was not there. The record is saved
 * again at once (`onConsentRequired`), which says to try again.
 */
export const CONSENT_REQUIRED_COPY = "Your privacy consent wasn't saved, so BirdoVPN didn't connect.";
export const SETTINGS_UNVERIFIED_COPY =
  "Your saved settings couldn't be verified right now, so this change wasn't saved. " +
  'Try again in a moment, or reset your settings to their defaults.';
/**
 * macOS and Linux: BirdoVPN ran as root before and keeps its settings where
 * only root can read them. The note in Settings, and the notice for a save
 * that was refused.
 */
export const SETTINGS_ADMIN_OWNED_COPY =
  'Your settings are saved for BirdoVPN started as an administrator. What you see here may differ, ' +
  "and changes can't be saved. Start BirdoVPN as an administrator to see and change them.";

/** Linux, MR-3369: said at a sign-in, and in Settings while it is so. */
export const SIGN_IN_IN_FILE_NOTICE_COPY =
  "BirdoVPN can't use this computer's keyring. Your sign-in is kept in a file that only an administrator can read.";
export const SIGN_IN_IN_FILE_COPY =
  "BirdoVPN can't use this computer's keyring, so your sign-in is kept in a file that only an administrator " +
  'can read. Signing out deletes it.';

export const ACCOUNT_RESTRICTED_COPY =
  'New connections on this account are paused for now. If this is a mistake, ask for a review.';
export const EMAIL_NOT_VERIFIED_COPY =
  'Please verify your email address first. Open birdo.app/verify-email to get a new link.';
export const REGISTRATION_NOT_ALLOWED_COPY =
  "BirdoVPN can't create new accounts from your country right now.";
export const HOLD_UNAVAILABLE_COPY = 'A delayed deletion is not available right now. Nothing was deleted.';
export const VOUCHER_REFUSED_COPY = "Couldn't redeem that voucher. Check the code and try again.";
/** The cause is on this computer: never "try another location", never "reinstall". */
export const CONNECTION_BLOCKED_COPY =
  "A firewall or security program on this computer blocked the connection, so BirdoVPN didn't " +
  'connect. Allow BirdoVPN in it, then try again.';

/**
 * The link for an `account_restricted` refusal's review page, only if the path
 * the server named is a plain same-site path. `birdo.app/dashboard/...` is the
 * website's own redirect to the dashboard host.
 */
export function appealUrl(error: IpcError): string | null {
  return error.code === 'account_restricted' ? websiteUrl(error.restriction?.appeal_path) : null;
}

/** `until` in the viewer's time zone, or null if it is not a date. */
function untilText(until: string | null | undefined): string | null {
  if (!until) return null;
  const date = new Date(until);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString();
}

const COPY: Record<Exclude<IpcErrorCode, 'cancelled'>, ErrorCopy> = {
  network_offline: {
    message: 'No internet connection. Check your network and try again.',
    action: 'retry',
  },
  server_unreachable: { message: SERVER_UNREACHABLE_COPY, action: 'choose_server' },
  server_unavailable: {
    message: "This server isn't available right now. Try another location.",
    action: 'choose_server',
  },
  session_expired: { message: SESSION_EXPIRED_COPY, action: 'sign_in' },
  revoked: { message: REVOKED_COPY, action: 'connect' },
  evicted: { message: EVICTED_COPY, action: 'connect' },
  session_lost: { message: SESSION_LOST_COPY, action: 'connect' },
  // The server ended the session over the Free allowance (birdo-web #590):
  // reconnecting cannot help, a plan can.
  quota_exceeded: { message: QUOTA_EXCEEDED_COPY, action: 'view_plans' },
  device_limit: { message: DEVICE_LIMIT_COPY, action: 'view_plans' },
  subscription_required: {
    message: "Your plan doesn't include this server or feature. Upgrade to unlock.",
    action: 'view_plans',
  },
  multi_hop_not_in_plan: { message: MULTI_HOP_NOT_IN_PLAN_COPY, action: 'turn_off_multi_hop' },
  multi_hop_same_country: { message: MULTI_HOP_SAME_COUNTRY_COPY, action: 'choose_server' },
  multi_hop_exit_change: { message: MULTI_HOP_EXIT_CHANGE_COPY, action: 'disconnect' },
  upgrade_required: { message: UPDATE_REQUIRED_COPY, action: 'update' },
  rate_limited: { message: 'Too many attempts. Please wait a moment.', action: null },
  invalid_credentials: {
    message: 'Incorrect email or password. Please try again.',
    action: null,
  },
  two_factor_required: {
    message: 'Enter the 6-digit code from your authenticator app.',
    action: null,
  },
  two_factor_invalid: {
    message: 'That verification code is invalid or has expired. Please try again.',
    action: null,
  },
  // MR-179 (owner 2026-11-13): the deletion step-up. Same words as the server's
  // own refusals (birdo-web deletion-step-up.ts), minus the "update the app"
  // hint an app that cannot ask would need.
  account_number_required: {
    message: 'Enter your 24-digit account number to delete your account.',
    action: null,
  },
  account_number_invalid: {
    message: 'That account number is not the number of this account.',
    action: null,
  },
  email_code_required: {
    message: 'Enter the code we emailed you to delete your account.',
    action: null,
  },
  // An Apple account with no e-mail address re-signs in with Apple, which only
  // the iOS app can do; the website refuses it too, so say where to go.
  apple_reauth_required: {
    message:
      'This account signs in with Apple. To delete it, open the BirdoVPN app on your iPhone or iPad and delete it there.',
    action: null,
  },
  email_code_invalid: {
    message: 'That code is not valid or has expired. Request a new code.',
    action: null,
  },
  // MR-2335: the 24-hour deletion hold. `hold_unavailable` shows the server's
  // own sentence when it sent one (see `errorCopy`): it says whether the hold
  // is switched off, not tied to this session, or already waiting.
  hold_unavailable: { message: HOLD_UNAVAILABLE_COPY, action: null },
  step_up_no_factor: {
    message: 'We cannot verify this account for an in-app deletion. Please contact support to delete it.',
    action: null,
  },
  step_up_unavailable: {
    message: "We couldn't check this request just now. Nothing was deleted. Please try again in a minute.",
    action: null,
  },
  // Kept apart from every connectivity message on purpose: a pin failure can
  // mean the connection is being intercepted, and "check your internet" would
  // tell the user to keep trying on exactly that network.
  // MR-2537: the update comes first. The pin is checked only after the chain
  // has passed ordinary validation against public roots, so the usual
  // interception (an antivirus or office proxy with its own root) never gets
  // this far; what does is mostly the service's certificate moving to a CA
  // this version does not pin, which a newer version fixes. In-app update
  // checks are pinned too, hence the website. The handshake failed before
  // the request went out, so nothing of the user's was sent.
  cert_pin_failed: {
    message:
      "BirdoVPN couldn't verify it is talking to its own servers, so it sent nothing. " +
      "Get the latest version from birdo.app. If that doesn't help, something on this " +
      'network may be intercepting secure connections: try a different network.',
    action: null,
  },
  // MR-2548 (wording owner-approved 2026-11-20): the server's certificate is not
  // from an authority the app trusts, refused before the pin is asked. The
  // app trusts its own compiled-in roots, not the computer's, so this is
  // what an antivirus's HTTPS scanning or an office proxy with its own root
  // looks like; it used to read "No internet connection", which sent the
  // user to check a network that works. Nothing was sent. Its own words, kept
  // apart from cert_pin_failed (whose first advice is the update) and from
  // every connectivity message.
  tls_intercepted: { message: TLS_INTERCEPTED_COPY, action: 'retry' },
  request_blocked: { message: REQUEST_BLOCKED_COPY, action: 'retry' },
  address_blocked: { message: ADDRESS_BLOCKED_COPY, action: 'retry' },
  stealth_failed: { message: STEALTH_FAILED_COPY, action: 'retry' },
  pq_failed: { message: PQ_FAILED_COPY, action: 'open_settings' },
  pq_key_mismatch: { message: PQ_KEY_MISMATCH_COPY, action: 'update' },
  killswitch_failed: {
    message: "The kill switch couldn't be armed, so BirdoVPN didn't connect. Try again.",
    action: 'retry',
  },
  adapter_failed: {
    message:
      "Couldn't start the VPN network adapter. Try again; if it keeps failing, reinstall BirdoVPN.",
    action: 'retry',
  },
  not_elevated: {
    message: 'BirdoVPN needs administrator rights to connect. Restart it as an administrator.',
    action: null,
  },
  server_error: {
    message: 'Something went wrong on our side. Please try again in a moment.',
    action: 'retry',
  },
  // The settings file's signing key is unreadable, so Rust refused to write
  // over the file. The save notice offers the reset itself.
  settings_unverified: { message: SETTINGS_UNVERIFIED_COPY, action: null },
  settings_admin_owned: { message: SETTINGS_ADMIN_OWNED_COPY, action: null },
  // The server's attestation policy refused this build (MR-1944). It used to
  // read as `subscription_required`, whose "upgrade" cannot help. Plain on
  // purpose: attestation is log-only on the server today, so this is rare,
  // and it is no accusation.
  client_attestation_required: { message: CLIENT_ATTESTATION_COPY, action: null },
  consent_required: { message: CONSENT_REQUIRED_COPY, action: null },
  // Both show the server's own sentence when it sent one (see `errorCopy`):
  // these are the fallbacks for an answer that carried none.
  account_restricted: { message: ACCOUNT_RESTRICTED_COPY, action: null },
  registration_not_allowed: { message: REGISTRATION_NOT_ALLOWED_COPY, action: null },
  email_not_verified: { message: EMAIL_NOT_VERIFIED_COPY, action: null },
  // MR-2672: the voucher dialog shows Rust's sentence for which refusal it
  // was (`VoucherRedeemDialog`); this is the fallback for one with none.
  voucher_refused: { message: VOUCHER_REFUSED_COPY, action: null },
  connection_blocked: { message: CONNECTION_BLOCKED_COPY, action: 'retry' },
  unknown: { message: 'Something went wrong. Please try again.', action: 'retry' },
};

/**
 * The heads-up inside the Free allowance's grace window (birdo-web #590): the
 * session is still up, and ends when the window closes.
 */
export function quotaGraceMessage(secondsRemaining: number | null): string {
  if (secondsRemaining === null) return 'Free data allowance used — your connection ends soon.';
  const minutes = Math.max(1, Math.ceil(secondsRemaining / 60));
  return `Free data allowance used — your connection ends in ${minutes} min.`;
}

/** `cancelled` is the user's own Disconnect during a connect: nothing to say. */
export function isSilentError(e: IpcError | null | undefined): boolean {
  return e?.code === 'cancelled';
}

export function errorCopy(error: IpcError, context: ErrorContext = 'general'): ErrorCopy {
  if (error.code === 'cancelled') return { message: '', action: null };
  if (error.code === 'invalid_credentials') {
    if (context === 'anonymous_sign_in') {
      return { message: 'Incorrect account number or password. Please try again.', action: null };
    }
    if (context === 'password_confirm') {
      return { message: 'Incorrect password. Please try again.', action: null };
    }
  }
  if (error.code === 'rate_limited' && error.retry_after_secs && error.retry_after_secs > 0) {
    const secs = Math.ceil(error.retry_after_secs);
    return {
      message: `Too many attempts. Please wait ${secs} second${secs === 1 ? '' : 's'}.`,
      action: null,
    };
  }
  // The server's own sentence says why, and for these nothing else does.
  // Keyed on the code, never on the wording; the sentence is shown, not read.
  if (error.code === 'registration_not_allowed') {
    return { message: error.message.trim() || REGISTRATION_NOT_ALLOWED_COPY, action: null };
  }
  if (error.code === 'hold_unavailable') {
    return { message: error.message.trim() || HOLD_UNAVAILABLE_COPY, action: null };
  }
  // A connect over a limit of its own (MR-3654): this account's or this
  // server's. No button: only the words say which, and over the account's
  // limit another server is refused as well. While traffic is held, a pick on
  // the server card connects (Dashboard).
  if (error.code === 'rate_limited' && error.server_sentence) {
    return { message: error.server_sentence, action: null };
  }
  if (error.code === 'account_restricted') {
    const until = untilText(error.restriction?.until);
    const base = error.message.trim() || ACCOUNT_RESTRICTED_COPY;
    return {
      message: until ? `${base} Connections resume ${until}.` : base,
      action: appealUrl(error) ? 'appeal' : null,
    };
  }
  return COPY[error.code];
}

/**
 * MR-2111: a kill switch that could not block, while traffic is held anyway.
 * A failed connect keeps its tunnel in place of the block it could not put up
 * (Desktop #313, MR-2070): the status is `error`, `killswitch_failed`, and
 * `kill_switch_blocking`. The `killswitch_failed` copy offered Try again,
 * which repeats the same failure while the kill switch stays broken, and
 * never said that traffic is held or how to release it.
 */
export const KILLSWITCH_HOLDING_COPY =
  "The kill switch couldn't be armed, so all traffic is held rather than sent unprotected. " +
  'Disconnect to release it.';

/**
 * MR-2390: the server is unavailable while traffic is held. A drained server
 * with nowhere to move the session to ends it as `server_unavailable`, and
 * the always-on kill switch keeps its block (fail-closed, Rust's
 * `give_up_keeps_block`, kept so on purpose). The plain copy said
 * only "try another location" over a machine with no internet, which read as
 * a fault. This one says the block is on purpose and what ends it; the
 * banner's Choose server opens the picker, and a pick there connects
 * (Dashboard). Without the block, the plain copy, which claims none.
 */
export const SERVER_UNAVAILABLE_BLOCKED_COPY =
  "This server isn't available right now. Your internet is blocked on purpose by the always-on " +
  'kill switch until you choose another server.';

/**
 * The server no longer has the connection while traffic is held.
 * The always-on kill switch keeps its block (Rust's `server_ended`): it goes
 * up again behind a new connection, or comes off with Disconnect.
 */
export const SESSION_LOST_BLOCKED_COPY =
  'This connection has ended. Your internet is blocked on purpose by the always-on kill switch ' +
  'until you click Connect or Disconnect.';

/** MR-2390: `server_unavailable` with traffic held: another server is the way out. */
export function blockedUntilAnotherServer(error: IpcError | null | undefined, blocking: boolean): boolean {
  return blocking && error?.code === 'server_unavailable';
}

/**
 * MR-3622: the session has ended and took the kill switch's block with it.
 * Nobody pressed Disconnect, so this is said, before the reason.
 */
export const BLOCK_LIFTED_COPY = 'The VPN is off, and traffic is no longer being blocked.';

/**
 * An error's own words for traffic that is held, with what ends that; null if
 * it has none. A kill-switch failure says so and offers Disconnect instead of
 * Try again (MR-2111), an unavailable server says the block is on purpose until
 * another server is chosen (MR-2390), and a connection the server no longer
 * has says what ends it.
 */
export function heldCopy(error: IpcError | null | undefined): ErrorCopy | null {
  switch (error?.code) {
    case 'killswitch_failed':
      return { message: KILLSWITCH_HOLDING_COPY, action: 'disconnect' };
    case 'server_unavailable':
      return { message: SERVER_UNAVAILABLE_BLOCKED_COPY, action: 'choose_server' };
    case 'session_lost':
      return { message: SESSION_LOST_BLOCKED_COPY, action: 'connect' };
    default:
      return null;
  }
}

/**
 * The connection error as the Home banner, the screen-reader announcement and
 * the error notification word it: `errorCopy(error, 'vpn')`, except while
 * traffic is held (`blocking`, the `kill_switch_blocking` bit), when the
 * error's own words for that come first (`heldCopy`), and after a session that
 * took the block with it (`lifted`, the `kill_switch_lifted` bit), which is
 * said before the reason. While that block is being lifted (`blocking` null,
 * the `kill_switch_ending` bit) it is the reason alone.
 */
export function vpnErrorCopy(error: IpcError, blocking: boolean | null, lifted = false): ErrorCopy {
  const held = blocking ? heldCopy(error) : null;
  if (held) return held;
  const copy = errorCopy(error, 'vpn');
  return lifted && !blocking ? { ...copy, message: `${BLOCK_LIFTED_COPY} ${copy.message}` } : copy;
}

/** Convenience for call sites that only need the sentence. */
export function errorText(e: unknown, context: ErrorContext = 'general'): string {
  return errorCopy(toIpcError(e), context).message;
}

// ── Reconnect give-up (P1-parity-020) ──────────────────────────────────────

/**
 * Why auto-reconnect stopped, in the three kinds iOS's TunnelCircuitBreaker
 * distinguishes, plus two of the desktop's own. The final `error` status says
 * THAT it gave up (`gaveUp`, REVIEW-WIN-009) and its error code says why
 * (§3.4); these are the codes that map onto the kinds.
 *
 * `killswitch_failed` (MR-2071): the kill switch could not block traffic for
 * a re-dial or a dead tunnel's teardown, so recovery stopped rather than go
 * on unprotected. Read as `died_after_handshake`, it blamed the server and
 * sent the user to another location, when the cause is on this device.
 *
 * `named`: the code names a cause and has words of its own (`COPY`): a
 * blocked address, the device limit, no internet, missing rights. Those were
 * read as `died_after_handshake` too, and another location helps with none of
 * them. It is the rule, so that a new code shows its own words as well; only
 * a code that says nothing about the cause is left to `died_after_handshake`.
 */
export type GiveUpKind = 'revoked' | 'never_established' | 'died_after_handshake' | 'killswitch_failed' | 'named';

export function giveUpKind(error: IpcError | null | undefined): GiveUpKind {
  switch (error?.code) {
    case 'revoked':
    case 'evicted':
      return 'revoked';
    case 'server_unreachable':
      return 'never_established';
    case 'killswitch_failed':
      return 'killswitch_failed';
    case undefined:
    case 'unknown':
    case 'cancelled':
      return 'died_after_handshake';
    default:
      return 'named';
  }
}

/** The start of every give-up sentence but the server's own ending. */
function stoppedAfter(attempts: number | null): string {
  return `BirdoVPN stopped reconnecting${
    attempts && attempts > 0 ? ` after ${attempts} attempt${attempts === 1 ? '' : 's'}` : ''
  }`;
}

/**
 * Whether traffic is still blocked, from the real `kill_switch_blocking` bit,
 * with the space behind it. Nothing while the block is being lifted (null,
 * MR-3622): that it is gone is said once it is.
 */
function blockedSentence(stillBlocking: boolean | null): string {
  if (stillBlocking === null) return '';
  return stillBlocking
    ? 'The kill switch is still blocking traffic; click Disconnect to restore your connection. '
    : 'Traffic is no longer being blocked. ';
}

/**
 * iOS `TunnelCircuitBreaker.userMessage`, with two deliberate edits: "Click",
 * not "Tap", on a desktop; and the blocked-traffic sentence follows the real
 * `kill_switch_blocking` bit. iOS always releases the block when it gives up;
 * Windows keeps it under the always-on kill switch (contract §3.4), and saying
 * "traffic is no longer being blocked" over a machine that is still firewalled
 * is the exact failure this message exists to end.
 */
export function giveUpMessage(
  kind: Exclude<GiveUpKind, 'named'>,
  attempts: number | null,
  stillBlocking: boolean | null,
): string {
  const blocked = blockedSentence(stillBlocking);
  const stopped = stoppedAfter(attempts);
  switch (kind) {
    case 'revoked':
      return (
        'BirdoVPN stopped reconnecting: the server ended this connection ' +
        '(it may have been revoked, or claimed by another device). ' +
        `${blocked}Click Connect to start a new session.`
      );
    case 'never_established':
      return (
        `${stopped}: the tunnel came up but never reached this ` +
        `server, so no traffic could pass. ${blocked}Try a different location, or a different network.`
      );
    case 'died_after_handshake':
      return (
        `${stopped}: the connection to this server keeps dropping. ` +
        `${blocked}Click Connect to retry, or pick another location.`
      );
    case 'killswitch_failed':
      return (
        `${stopped}: the kill switch couldn't be armed on this ` +
        `device, so BirdoVPN didn't reconnect without it. ${blocked}Click Connect to try again.`
      );
  }
}

/**
 * `stealth_failed` at a give-up. The sentence for a connect ends "Not
 * connecting, so your traffic isn't sent unprotected", which is not true any
 * more once the give-up has released the block.
 */
export const STEALTH_FAILED_GIVE_UP_COPY = "Stealth Mode couldn't start. Try again, or choose another location.";

/**
 * A give-up as the Home banner, the screen-reader announcement and the error
 * notification word it, with the banner's button. While traffic is still
 * blocked there is no button: the sentence names Disconnect, which is on the
 * screen already.
 */
export function giveUpCopy(
  { kind, attempts }: { kind: GiveUpKind; attempts: number | null },
  error: IpcError | null | undefined,
  stillBlocking: boolean | null,
): ErrorCopy {
  let copy: ErrorCopy;
  if (kind === 'named') {
    // No error: its cause is over, as Multi-Hop that is off by now.
    const own: ErrorCopy = error
      ? errorCopy(error, 'vpn')
      : { message: 'Click Connect to try again.', action: 'connect' };
    const cause = error?.code === 'stealth_failed' ? STEALTH_FAILED_GIVE_UP_COPY : own.message;
    copy = { message: `${stoppedAfter(attempts)}. ${blockedSentence(stillBlocking)}${cause}`, action: own.action };
  } else {
    copy = {
      message: giveUpMessage(kind, attempts, stillBlocking),
      action: kind === 'never_established' ? 'choose_server' : 'connect',
    };
  }
  return stillBlocking ? { ...copy, action: null } : copy;
}
