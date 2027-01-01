/**
 * errorCopy — the one IpcError → words map (W2-012, P1-parity "Key errors").
 *
 * Run: npx vitest run src/lib/errors.test.ts
 */
import { describe, it, expect } from 'vitest';
import {
  ACCOUNT_RESTRICTED_COPY,
  ADDRESS_BLOCKED_COPY,
  appealUrl,
  CLIENT_ATTESTATION_COPY,
  CONNECTION_BLOCKED_COPY,
  CONSENT_REQUIRED_COPY,
  errorCopy,
  errorText,
  giveUpCopy,
  giveUpKind,
  HOLD_UNAVAILABLE_COPY,
  giveUpMessage,
  heldCopy,
  isSilentError,
  KILLSWITCH_HOLDING_COPY,
  MULTI_HOP_EXIT_CHANGE_COPY,
  MULTI_HOP_NOT_IN_PLAN_COPY,
  MULTI_HOP_SAME_COUNTRY_COPY,
  PQ_FAILED_COPY,
  PQ_KEY_MISMATCH_COPY,
  QUOTA_EXCEEDED_COPY,
  REGISTRATION_NOT_ALLOWED_COPY,
  REQUEST_BLOCKED_COPY,
  EMAIL_NOT_VERIFIED_COPY,
  quotaGraceMessage,
  REVOKED_COPY,
  EVICTED_COPY,
  SERVER_UNAVAILABLE_BLOCKED_COPY,
  SESSION_EXPIRED_COPY,
  SESSION_LOST_BLOCKED_COPY,
  SESSION_LOST_COPY,
  STEALTH_FAILED_COPY,
  STEALTH_FAILED_GIVE_UP_COPY,
  TLS_INTERCEPTED_COPY,
  UPDATE_REQUIRED_COPY,
  vpnErrorCopy,
} from './errors';
import { toIpcError, type IpcError, type IpcErrorCode } from './ipc';

const err = (code: IpcErrorCode, extra: Partial<IpcError> = {}): IpcError => ({
  code,
  message: 'RAW RUST TEXT: os error 10061 at 192.0.2.1:51820',
  retryable: true,
  retry_after_secs: null,
  ...extra,
});

const ALL: IpcErrorCode[] = [
  'network_offline',
  'server_unreachable',
  'server_unavailable',
  'session_expired',
  'revoked',
  'evicted',
  'session_lost',
  'quota_exceeded',
  'device_limit',
  'subscription_required',
  'multi_hop_not_in_plan',
  'multi_hop_same_country',
  'multi_hop_exit_change',
  'upgrade_required',
  'rate_limited',
  'invalid_credentials',
  'two_factor_required',
  'two_factor_invalid',
  'account_number_required',
  'account_number_invalid',
  'email_code_required',
  'email_code_invalid',
  'apple_reauth_required',
  // 'hold_unavailable' shows the server's sentence: see its own test below.
  'step_up_no_factor',
  'step_up_unavailable',
  'cert_pin_failed',
  'tls_intercepted',
  'request_blocked',
  'address_blocked',
  'stealth_failed',
  'pq_failed',
  'pq_key_mismatch',
  'killswitch_failed',
  'adapter_failed',
  'not_elevated',
  'cancelled',
  'server_error',
  'settings_unverified',
  'settings_admin_owned',
  'client_attestation_required',
  'consent_required',
  'email_not_verified',
  'voucher_refused',
  'connection_blocked',
  'unknown',
];

/** MR-2229: the two refusals whose own sentence is the explanation. */
describe('account_restricted and registration_not_allowed', () => {
  const restricted = (extra: Partial<IpcError> = {}) =>
    err('account_restricted', {
      message: 'New free-plan connections on this account are paused.',
      retryable: false,
      restriction: { until: '2026-10-31T14:00:00.000Z', appeal_path: '/dashboard/devices' },
      ...extra,
    });

  it('shows the server sentence, the end time and a review link, and never offers Try again', () => {
    const copy = errorCopy(restricted(), 'vpn');
    expect(copy.message).toContain('New free-plan connections on this account are paused.');
    expect(copy.message).toMatch(/Connections resume .+/);
    expect(copy.action).toBe('appeal');
    expect(appealUrl(restricted())).toBe('https://birdo.app/dashboard/devices');
  });

  it('falls back to its own copy without a sentence or a time, and has no link without a path', () => {
    const copy = errorCopy(restricted({ message: '', restriction: undefined }), 'vpn');
    expect(copy).toEqual({ message: ACCOUNT_RESTRICTED_COPY, action: null });
  });

  it.each(['https://evil.example/x', '//evil.example/x', 'dashboard', '/a b', '/a\b', '/a\\b'])(
    'never opens %s',
    (appeal_path) => {
      const e = restricted({ restriction: { until: null, appeal_path } });
      expect(appealUrl(e)).toBeNull();
      expect(errorCopy(e, 'vpn').action).toBeNull();
    },
  );

  it('toIpcError reads the restriction (snake or camel) and ignores it on other codes', () => {
    const wire = { code: 'account_restricted', message: 'm', retryable: false, restriction: { until: 'u', appealPath: '/p' } };
    expect(toIpcError(wire).restriction).toEqual({ until: 'u', appeal_path: '/p' });
    expect(toIpcError({ ...wire, code: 'server_error' }).restriction).toBeUndefined();
    expect(toIpcError({ code: 'some_future_code', message: 'm' }).code).toBe('unknown');
  });

  it('a refused sign-up shows the server sentence instead of "Upgrade to unlock"', () => {
    const sentence = 'BirdoVPN cannot create new accounts in your country right now.';
    const copy = errorCopy(err('registration_not_allowed', { message: sentence, retryable: false }), 'general');
    expect(copy).toEqual({ message: sentence, action: null });
    expect(copy.message).not.toMatch(/upgrade/i);
    expect(errorCopy(err('registration_not_allowed', { message: '' })).message).toBe(REGISTRATION_NOT_ALLOWED_COPY);
    // Other 403s are unchanged.
    expect(errorCopy(err('subscription_required'), 'general').message).toMatch(/Upgrade to unlock/);
  });
});

describe('email_not_verified (MR-2210)', () => {
  it('shows the verify-your-email copy, never the upgrade copy', () => {
    const copy = errorCopy(err('email_not_verified', { message: 'RAW RUST TEXT' }), 'sign_in');
    expect(copy).toEqual({ message: EMAIL_NOT_VERIFIED_COPY, action: null });
    expect(copy.message).not.toMatch(/upgrade/i);
  });
});

/** MR-2335: a refused deletion hold says why in the server's own words. */
describe('hold_unavailable', () => {
  it('shows the server sentence, and its own copy without one', () => {
    const sentence =
      'We could not tie this request to your signed-in session. Sign in to the app again, then try again. Nothing was deleted.';
    expect(errorCopy(err('hold_unavailable', { message: sentence, retryable: false }))).toEqual({
      message: sentence,
      action: null,
    });
    expect(errorCopy(err('hold_unavailable', { message: '  ' })).message).toBe(HOLD_UNAVAILABLE_COPY);
    expect(HOLD_UNAVAILABLE_COPY).toMatch(/Nothing was deleted/);
  });
});

/** MR-3654: only the server's sentence says which limit a connect is over. */
describe('a connect over a limit of its own', () => {
  const BUSY_SERVER = 'This server is busy. Please try again shortly or pick another location.';
  const BUSY_ACCOUNT = 'Too many connection attempts. Please wait a moment and try again.';
  const PLAIN = 'Too many attempts. Please wait a moment.';

  /** Rust's rate limit on the wire, with `server_sentence`. */
  const limited = (server_sentence: unknown, extra: Record<string, unknown> = {}) =>
    toIpcError({
      code: 'rate_limited',
      message: 'raw',
      retryable: true,
      retry_after_secs: null,
      server_sentence,
      ...extra,
    });

  it.each([BUSY_SERVER, BUSY_ACCOUNT])('shows the server sentence without a button: %s', (sentence) => {
    const copy = { message: sentence, action: null };
    expect(errorCopy(limited(sentence), 'vpn')).toEqual(copy);
    expect(vpnErrorCopy(limited(sentence), true)).toEqual(copy);
  });

  it('says it once when auto-reconnect gave up', () => {
    const last = limited(BUSY_SERVER, {
      message: `BirdoVPN stopped reconnecting after 10 attempts. ${BUSY_SERVER}`,
    });
    const { message, action } = giveUpCopy({ kind: giveUpKind(last), attempts: 10 }, last, false);
    expect(message).toBe(
      `BirdoVPN stopped reconnecting after 10 attempts. Traffic is no longer being blocked. ${BUSY_SERVER}`,
    );
    expect(action).toBeNull();
  });

  it.each([undefined, null, '', '  ', 7])('keeps the words of the app when the sentence is %j', (none) => {
    // `message` is on every rate limit, so it is not the sentence.
    expect(errorCopy(limited(none, { message: BUSY_SERVER }), 'vpn')).toEqual({ message: PLAIN, action: null });
  });

  it('says how long to wait when Rust knows', () => {
    expect(errorCopy(limited(BUSY_SERVER, { retry_after_secs: 30 }), 'vpn').message).toBe(
      'Too many attempts. Please wait 30 seconds.',
    );
  });

  it('reads the sentence on a rate limit only', () => {
    const other = limited(BUSY_SERVER, { code: 'server_error' });
    expect(other.server_sentence).toBeUndefined();
    expect(errorCopy(other, 'vpn')).toEqual(errorCopy(err('server_error'), 'vpn'));
  });
});

describe('errorCopy', () => {
  it.each(ALL.filter((c) => c !== 'cancelled'))('%s has canonical copy and never echoes Rust\'s message', (code) => {
    const { message } = errorCopy(err(code));
    expect(message.length).toBeGreaterThan(10);
    expect(message).not.toContain('RAW RUST TEXT');
    expect(message).not.toContain('192.0.2.1');
    // Canonical punctuation: the Unicode ellipsis, never three dots.
    expect(message).not.toContain('...');
  });

  it('cancelled (the user\'s own Disconnect during a connect) is silent', () => {
    expect(isSilentError(err('cancelled'))).toBe(true);
    expect(errorCopy(err('cancelled')).message).toBe('');
  });

  it('uses the canonical sentences from P1-parity', () => {
    expect(errorCopy(err('pq_failed'))).toEqual({ message: PQ_FAILED_COPY, action: 'open_settings' });
    expect(errorCopy(err('stealth_failed')).message).toBe(STEALTH_FAILED_COPY);
    expect(errorCopy(err('revoked'))).toEqual({ message: REVOKED_COPY, action: 'connect' });
    // MR-2333: an eviction says another device took over, never 'revoked'.
    expect(errorCopy(err('evicted'))).toEqual({ message: EVICTED_COPY, action: 'connect' });
    expect(EVICTED_COPY).toMatch(/another device on your account took over/i);
    expect(EVICTED_COPY).not.toMatch(/revoked/i);
    // No record of the connection: it says that it is over, never who ended it.
    expect(errorCopy(err('session_lost'))).toEqual({ message: SESSION_LOST_COPY, action: 'connect' });
    expect(SESSION_LOST_COPY).not.toMatch(/revoked|another device|block/i);
    expect(errorCopy(err('quota_exceeded'))).toEqual({ message: QUOTA_EXCEEDED_COPY, action: 'view_plans' });
    expect(QUOTA_EXCEEDED_COPY).toBe(
      "You've used this month's free data allowance. Upgrade to keep using BirdoVPN.",
    );
    expect(errorCopy(err('session_expired'))).toEqual({ message: SESSION_EXPIRED_COPY, action: 'sign_in' });
    expect(errorCopy(err('upgrade_required')).message).toBe(UPDATE_REQUIRED_COPY);
    expect(errorCopy(err('rate_limited')).message).toBe('Too many attempts. Please wait a moment.');
    expect(errorCopy(err('server_unreachable')).message).toBe(
      "Couldn't establish a secure tunnel to this server. Try another location.",
    );
  });

  it('keeps a certificate-pinning failure distinct from "unable to reach the server" (W2-012)', () => {
    const { message } = errorCopy(err('cert_pin_failed'));
    expect(message).toMatch(/intercept/);
    expect(message).not.toMatch(/reach|check your (internet|connection)/i);
  });

  it('puts the update before the network for a pin failure, and says nothing was sent (MR-2537)', () => {
    const { message, action } = errorCopy(err('cert_pin_failed'));
    expect(message).toMatch(/sent nothing/);
    const update = message.indexOf('latest version from birdo.app');
    expect(update).toBeGreaterThan(-1);
    expect(update).toBeLessThan(message.indexOf('try a different network'));
    // The in-app update check is pinned as well, so no Update button.
    expect(action).toBeNull();
  });

  // MR-2548: an issuer the app does not trust (antivirus HTTPS scanning, an
  // office proxy) has its own words: never "no internet", never the update
  // advice of a pin failure, and it says nothing was sent.
  it('words an intercepted connection as an interception, not as no internet (MR-2548)', () => {
    const copy = errorCopy(err('tls_intercepted'));
    expect(copy).toEqual({ message: TLS_INTERCEPTED_COPY, action: 'retry' });
    // The owner's wording (2026-11-20), word for word.
    expect(copy.message).toBe(
      'Something on this network or computer is intercepting secure connections (often antivirus ' +
        'HTTPS scanning or a work network), so BirdoVPN sent nothing. Turn off HTTPS scanning or try ' +
        'a different network.',
    );
    expect(copy.message).toMatch(/intercepting secure connections/);
    expect(copy.message).toMatch(/sent nothing/);
    expect(copy.message).not.toMatch(/internet|latest version/i);
    expect(copy.message).not.toBe(errorCopy(err('network_offline')).message);
    expect(copy.message).not.toBe(errorCopy(err('cert_pin_failed')).message);
  });

  // The cause is on this computer: another server or a reinstall cannot help.
  it('names this computer when its firewall blocked the connection', () => {
    const copy = errorCopy(err('connection_blocked'), 'vpn');
    expect(copy).toEqual({ message: CONNECTION_BLOCKED_COPY, action: 'retry' });
    expect(copy.message).toMatch(/on this computer/);
    expect(copy.message).not.toMatch(/location|server|reinstall/i);
    // Rust's wire shape is a known code, not `unknown`.
    expect(errorText({ code: 'connection_blocked', message: 'raw' })).toBe(CONNECTION_BLOCKED_COPY);
  });

  // MR-3169: a 403 the API did not write says nothing about the plan.
  it('a request refused on the way is not a plan refusal and offers Try again (MR-3169)', () => {
    const wire = { code: 'request_blocked', message: 'raw', retryable: true, retry_after_secs: null };
    expect(toIpcError(wire).code).toBe('request_blocked');
    const copy = errorCopy(toIpcError(wire), 'vpn');
    expect(copy).toEqual({ message: REQUEST_BLOCKED_COPY, action: 'retry' });
    expect(copy.message).not.toMatch(/plan|upgrade|subscription|raw/i);
    expect(copy.message).toMatch(/different network/);
  });

  it('a blocked shared address says what it is and what helps, never a plan (MR-3169)', () => {
    const wire = { code: 'address_blocked', message: 'raw', retryable: true, retry_after_secs: null };
    const copy = errorCopy(toIpcError(wire), 'vpn');
    expect(copy).toEqual({ message: ADDRESS_BLOCKED_COPY, action: 'retry' });
    expect(copy.message).not.toMatch(/plan|upgrade|subscription|your account|raw/i);
    expect(copy.message).toMatch(/hotel or an office/);
    expect(copy.message).toMatch(/Try again later, or use a different network/);
  });

  it('a Multi-Hop route outside the plan names both ways out, and its button is the free one (MR-3510)', () => {
    const wire = { code: 'multi_hop_not_in_plan', message: 'raw', retryable: false, retry_after_secs: null };
    expect(toIpcError(wire).code).toBe('multi_hop_not_in_plan');
    expect(errorCopy(toIpcError(wire), 'vpn')).toEqual({
      message: MULTI_HOP_NOT_IN_PLAN_COPY,
      action: 'turn_off_multi_hop',
    });
    expect(MULTI_HOP_NOT_IN_PLAN_COPY).toBe(
      "Your plan doesn't include this Multi-Hop route. Upgrade to use it, or turn off Multi-Hop to " +
        'connect to one server.',
    );
    // A refusal of one server keeps its own words and its own button.
    expect(errorCopy(err('subscription_required'), 'vpn').action).toBe('view_plans');
  });

  it.each([
    [
      'multi_hop_same_country',
      MULTI_HOP_SAME_COUNTRY_COPY,
      'Entry and exit must be in different countries.',
      'choose_server',
    ],
    [
      'multi_hop_exit_change',
      MULTI_HOP_EXIT_CHANGE_COPY,
      'To change only the exit server, disconnect first, then connect again.',
      'disconnect',
    ],
  ])('%s says what to do, not that a server is unavailable', (code, copy, words, action) => {
    const wire = { code, message: 'raw', retryable: false, retry_after_secs: null };
    expect(toIpcError(wire).code).toBe(code);
    expect(errorCopy(toIpcError(wire), 'vpn')).toEqual({ message: copy, action });
    expect(copy).toBe(words);
  });

  it('words invalid credentials for the place they happened', () => {
    expect(errorCopy(err('invalid_credentials'), 'sign_in').message).toMatch(/email or password/);
    expect(errorCopy(err('invalid_credentials'), 'anonymous_sign_in').message).toMatch(/account number/);
    expect(errorCopy(err('invalid_credentials'), 'password_confirm').message).toBe(
      'Incorrect password. Please try again.',
    );
  });

  // MR-1944: its own words, never the plan copy a bare 403 gets.
  it('an attestation refusal is not a plan refusal, and says what helps without alarm', () => {
    const copy = errorCopy(err('client_attestation_required'), 'vpn');
    expect(copy).toEqual({ message: CLIENT_ATTESTATION_COPY, action: null });
    expect(copy.message).not.toBe(errorCopy(err('subscription_required')).message);
    expect(copy.message).not.toMatch(/plan|upgrade|subscription|unmodified|tamper/i);
    expect(copy.message).toMatch(/latest version/);
    // Rust's wire shape is a known code, not `unknown`.
    expect(errorText({ code: 'client_attestation_required', message: 'raw' })).toBe(CLIENT_ATTESTATION_COPY);
  });

  // MR-2016: the window's own Quick Connect meets `consent_required` only with
  // the consent screen already accepted (Rust's record failed to save), so the
  // copy says it was not saved, and sends nobody to "review the privacy terms".
  it('a consent refusal says the consent was not saved, not "review and accept"', () => {
    expect(errorCopy(err('consent_required'))).toEqual({ message: CONSENT_REQUIRED_COPY, action: null });
    expect(CONSENT_REQUIRED_COPY).toMatch(/wasn't saved/);
    expect(CONSENT_REQUIRED_COPY).not.toMatch(/review|accept/i);
  });

  it('says how long to wait when Rust knows', () => {
    expect(errorCopy(err('rate_limited', { retry_after_secs: 30 })).message).toBe(
      'Too many attempts. Please wait 30 seconds.',
    );
  });

  it('a legacy string error gets the generic sentence, not its own text', () => {
    expect(errorText('Session expired — please reconnect')).toBe('Something went wrong. Please try again.');
  });
});

// MR-2111: the kept tunnel (Desktop #313) is `killswitch_failed` with traffic
// held. Try again repeats the failure; Disconnect releases it.
describe('vpnErrorCopy', () => {
  it('says traffic is held, with Disconnect, for a kill-switch failure while blocking', () => {
    expect(vpnErrorCopy(err('killswitch_failed'), true)).toEqual({
      message: KILLSWITCH_HOLDING_COPY,
      action: 'disconnect',
    });
    expect(KILLSWITCH_HOLDING_COPY).toMatch(/traffic is held/);
    expect(KILLSWITCH_HOLDING_COPY).toMatch(/Disconnect/);
    expect(KILLSWITCH_HOLDING_COPY).not.toMatch(/try again/i);
  });

  // MR-2390: a drained server with nowhere to go, under the always-on kill
  // switch: the block is held on purpose, and another server ends it.
  it('says the block is on purpose, with Choose server, for an unavailable server while blocking', () => {
    expect(vpnErrorCopy(err('server_unavailable'), true)).toEqual({
      message: SERVER_UNAVAILABLE_BLOCKED_COPY,
      action: 'choose_server',
    });
    expect(SERVER_UNAVAILABLE_BLOCKED_COPY).toMatch(/internet is blocked on purpose/);
    expect(SERVER_UNAVAILABLE_BLOCKED_COPY).toMatch(/always-on kill switch/);
    expect(SERVER_UNAVAILABLE_BLOCKED_COPY).toMatch(/until you choose another server/);
  });

  it('claims no block for an unavailable server when nothing is held', () => {
    const plain = vpnErrorCopy(err('server_unavailable'), false);
    expect(plain).toEqual(errorCopy(err('server_unavailable'), 'vpn'));
    expect(plain.action).toBe('choose_server');
    expect(plain.message).not.toMatch(/block/i);
  });

  // The always-on kill switch keeps its block for a connection the
  // server has no record of; a new connection or Disconnect ends it.
  it('says the block is on purpose, with Connect, for a lost connection while blocking', () => {
    expect(vpnErrorCopy(err('session_lost'), true)).toEqual({
      message: SESSION_LOST_BLOCKED_COPY,
      action: 'connect',
    });
    expect(SESSION_LOST_BLOCKED_COPY).toMatch(/internet is blocked on purpose by the always-on kill switch/);
    expect(SESSION_LOST_BLOCKED_COPY).toMatch(/until you click Connect or Disconnect/);
    expect(vpnErrorCopy(err('session_lost'), false)).toEqual(errorCopy(err('session_lost'), 'vpn'));
  });

  // MR-3622: the block goes with a session that the server ended.
  it('says first that the VPN is off and the block gone, when the session took it along', () => {
    for (const code of ['quota_exceeded', 'evicted', 'revoked', 'server_unavailable', 'session_lost'] as const) {
      const plain = errorCopy(err(code), 'vpn');
      expect(vpnErrorCopy(err(code), false, true), code).toEqual({
        message: `The VPN is off, and traffic is no longer being blocked. ${plain.message}`,
        action: plain.action,
      });
      expect(vpnErrorCopy(err(code), false), code).toEqual(plain);
      // The block is being lifted, or it stayed.
      expect(vpnErrorCopy(err(code), null), code).toEqual(plain);
      expect(vpnErrorCopy(err(code), true, true).message, code).not.toMatch(/no longer being blocked/);
    }
    // The server's own sentence stays behind it.
    const restricted = err('account_restricted', { message: 'Paused until Monday.' });
    expect(vpnErrorCopy(restricted, false, true).message).toBe(
      'The VPN is off, and traffic is no longer being blocked. Paused until Monday.',
    );
  });

  it('knows which errors say themselves what holds the traffic', () => {
    for (const code of ['killswitch_failed', 'server_unavailable', 'session_lost'] as const) {
      expect(heldCopy(err(code)), code).toEqual(vpnErrorCopy(err(code), true));
      expect(heldCopy(err(code))?.message, code).toMatch(/traffic is held|internet is blocked on purpose/);
    }
    for (const e of [err('quota_exceeded'), err('network_offline'), null]) expect(heldCopy(e)).toBeNull();
  });

  it('is errorCopy for everything else', () => {
    expect(vpnErrorCopy(err('killswitch_failed'), false)).toEqual(errorCopy(err('killswitch_failed'), 'vpn'));
    expect(vpnErrorCopy(err('server_unreachable'), true)).toEqual(errorCopy(err('server_unreachable'), 'vpn'));
  });
});

describe('reconnect give-up (P1-parity-020)', () => {
  it('picks the iOS kind from the final error code', () => {
    expect(giveUpKind(err('revoked'))).toBe('revoked');
    expect(giveUpKind(err('evicted'))).toBe('revoked');
    expect(giveUpKind(err('server_unreachable'))).toBe('never_established');
    expect(giveUpKind(null)).toBe('died_after_handshake');
  });

  // "The connection to this server keeps dropping ... pick another location"
  // helps with none of these.
  it('shows the cause and the button of a code that has words of its own', () => {
    for (const code of [
      'address_blocked',
      'request_blocked',
      'network_offline',
      'connection_blocked',
      'tls_intercepted',
      'cert_pin_failed',
      'server_unavailable',
      'server_error',
      'rate_limited',
      'device_limit',
      'subscription_required',
      'upgrade_required',
      'client_attestation_required',
      'not_elevated',
      'adapter_failed',
      'pq_failed',
      'pq_key_mismatch',
    ] as const) {
      const e = err(code);
      expect(giveUpKind(e), code).toBe('named');
      expect(giveUpCopy({ kind: 'named', attempts: 10 }, e, false), code).toEqual({
        message:
          'BirdoVPN stopped reconnecting after 10 attempts. Traffic is no longer being blocked. ' +
          errorCopy(e, 'vpn').message,
        action: errorCopy(e, 'vpn').action,
      });
    }
  });

  it('reads as one text, for a blocked address and for the device limit', () => {
    expect(giveUpCopy({ kind: 'named', attempts: 10 }, err('address_blocked'), false).message).toBe(
      'BirdoVPN stopped reconnecting after 10 attempts. Traffic is no longer being blocked. ' +
        'Too many requests came from this network, so BirdoVPN has blocked its address for a while. ' +
        'On a shared network, such as a hotel or an office, this can be somebody else. Try again later, ' +
        'or use a different network.',
    );
    expect(giveUpCopy({ kind: 'named', attempts: 1 }, err('device_limit'), true)).toEqual({
      message:
        'BirdoVPN stopped reconnecting after 1 attempt. The kill switch is still blocking traffic; click ' +
        'Disconnect to restore your connection. This account is already connected on the maximum number of ' +
        'devices for its plan. Disconnect another device or upgrade your plan.',
      action: null,
    });
  });

  it('never says that nothing is sent unprotected after the block is gone', () => {
    const e = err('stealth_failed');
    const { message, action } = giveUpCopy({ kind: giveUpKind(e), attempts: 3 }, e, false);
    expect(message).toBe(
      `BirdoVPN stopped reconnecting after 3 attempts. Traffic is no longer being blocked. ${STEALTH_FAILED_GIVE_UP_COPY}`,
    );
    expect(message).not.toMatch(/unprotected/);
    expect(action).toBe('retry');
  });

  it('keeps the old words where the code says nothing about the cause', () => {
    for (const code of ['unknown', 'cancelled'] as const) {
      expect(giveUpKind(err(code)), code).toBe('died_after_handshake');
    }
    for (const kind of ['died_after_handshake', 'killswitch_failed', 'revoked'] as const) {
      expect(giveUpCopy({ kind, attempts: 10 }, err('unknown'), false), kind).toEqual({
        message: giveUpMessage(kind, 10, false),
        action: 'connect',
      });
    }
    expect(giveUpCopy({ kind: 'never_established', attempts: 10 }, err('server_unreachable'), false)).toEqual({
      message: giveUpMessage('never_established', 10, false),
      action: 'choose_server',
    });
    expect(giveUpCopy({ kind: 'never_established', attempts: 10 }, err('server_unreachable'), true).action).toBeNull();
  });

  it('names no other cause when the one it had is over', () => {
    expect(giveUpCopy({ kind: 'named', attempts: 10 }, null, false)).toEqual({
      message:
        'BirdoVPN stopped reconnecting after 10 attempts. Traffic is no longer being blocked. ' +
        'Click Connect to try again.',
      action: 'connect',
    });
  });

  // MR-3622: what becomes of the block is not known yet.
  it('says nothing of a block that is being lifted, and keeps its button', () => {
    for (const code of ['evicted', 'server_unreachable', 'unknown', 'killswitch_failed', 'device_limit'] as const) {
      const say = (stillBlocking: boolean | null) =>
        giveUpCopy({ kind: giveUpKind(err(code)), attempts: 10 }, err(code), stillBlocking);
      const gone = say(false);
      expect(gone.message, code).toContain('. Traffic is no longer being blocked. ');
      expect(say(null), code).toEqual({
        message: gone.message.replace(' Traffic is no longer being blocked.', ''),
        action: gone.action,
      });
    }
  });

  it('says what stopped, how many tries, and the next step', () => {
    expect(giveUpMessage('died_after_handshake', 10, false)).toBe(
      'BirdoVPN stopped reconnecting after 10 attempts: the connection to this server keeps dropping. ' +
        'Traffic is no longer being blocked. Click Connect to retry, or pick another location.',
    );
  });

  // MR-2071: recovery stopped because the kill switch could not be armed. It
  // used to read as 'died_after_handshake': blamed the server and sent the
  // user to another location, when the cause is on this device.
  it('names the kill switch when it is why reconnecting stopped', () => {
    expect(giveUpKind(err('killswitch_failed'))).toBe('killswitch_failed');
    const m = giveUpMessage('killswitch_failed', 10, false);
    expect(m).toBe(
      "BirdoVPN stopped reconnecting after 10 attempts: the kill switch couldn't be armed on this " +
        "device, so BirdoVPN didn't reconnect without it. Traffic is no longer being blocked. " +
        'Click Connect to try again.',
    );
    expect(m).not.toMatch(/server|location/);
  });

  it('never claims traffic is unblocked while the always-on kill switch still holds it', () => {
    const m = giveUpMessage('never_established', 1, true);
    expect(m).not.toContain('no longer being blocked');
    expect(m).toContain('still blocking traffic');
    expect(m).toContain('after 1 attempt:');
  });
});

/** birdo-web #590: the heads-up inside the Free allowance's grace window. */
describe('quotaGraceMessage', () => {
  it('says how many minutes are left, rounded up, never "0 min"', () => {
    expect(quotaGraceMessage(540)).toBe('Free data allowance used — your connection ends in 9 min.');
    expect(quotaGraceMessage(61)).toBe('Free data allowance used — your connection ends in 2 min.');
    expect(quotaGraceMessage(5)).toBe('Free data allowance used — your connection ends in 1 min.');
  });

  it('without a figure from the server, says soon', () => {
    expect(quotaGraceMessage(null)).toBe('Free data allowance used — your connection ends soon.');
  });
});

/**
 * MR-2417: the server's BirdoPQ key-confirmation tag did not match the key this
 * app derived. Before the tag this surfaced as a handshake that never completed
 * ("try another location"), which is untrue: no other server helps.
 */
describe('pq_key_mismatch: the security handshake mismatch (MR-2417)', () => {
  it('is a known code on the wire, not folded into unknown', () => {
    expect(toIpcError({ code: 'pq_key_mismatch', message: 'x', retryable: false }).code).toBe('pq_key_mismatch');
  });

  it('says what happened and what helps (update, then support), and never another location', () => {
    const copy = errorCopy(err('pq_key_mismatch', { retryable: false }), 'vpn');
    expect(copy.message).toBe(PQ_KEY_MISMATCH_COPY);
    expect(copy.action).toBe('update');
    expect(copy.message).toMatch(/security handshake mismatch/i);
    expect(copy.message).toMatch(/update/i);
    expect(copy.message).toMatch(/contact support/i);
    expect(copy.message).not.toMatch(/another (location|server)/i);
    expect(copy.message).not.toBe(PQ_FAILED_COPY);
  });
});
