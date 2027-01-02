/**
 * The Rust ⇄ UI wire contract, v2 (`CLIENT-OVERHAUL-2026-09-30/contracts/WINDOWS-IPC-V2.md`).
 *
 * Every payload that crosses IPC is `unknown` until one of the parsers below has
 * looked at it. `invoke<T>` is an unchecked cast, and wire drift has already
 * shipped real bugs here (the snake_case `server_name` that was permanently
 * undefined, `isOnline` falling through to its default for every server, a
 * `{ name }` status cast to a full `Server`). So the rule is: a component never
 * reads a raw IPC object, it reads what a parser returned.
 *
 * CASING. The contract says the status JSON "stays snake_case as today", but
 * today's `VpnStatus` is `#[serde(rename_all = "camelCase")]` (commands/vpn.rs),
 * so which spelling the v2 fields arrive in depends on a choice the Rust lane
 * makes. `pick()` reads the camelCase key and then the snake_case one for every
 * field, so the UI is correct under either.
 */
import type { Server, SessionEndedReason } from '@/store/app-store';

// ── Errors ─────────────────────────────────────────────────────────────────

/** Contract §2. Extend only by adding codes; the UI maps unknown ones to 'unknown'. */
export type IpcErrorCode =
  | 'network_offline'
  | 'server_unreachable'
  | 'server_unavailable'
  | 'session_expired'
  | 'revoked'
  | 'evicted'
  | 'session_lost'
  | 'quota_exceeded'
  | 'device_limit'
  | 'subscription_required'
  // MR-3510: the plan does not include the Multi-Hop route.
  | 'multi_hop_not_in_plan'
  // Its two servers are in one country; only the exit of a
  // live route was to change.
  | 'multi_hop_same_country'
  | 'multi_hop_exit_change'
  | 'upgrade_required'
  | 'rate_limited'
  | 'invalid_credentials'
  | 'two_factor_required'
  | 'two_factor_invalid'
  | 'account_number_required'
  | 'account_number_invalid'
  | 'email_code_required'
  | 'email_code_invalid'
  | 'apple_reauth_required'
  | 'hold_unavailable'
  | 'step_up_no_factor'
  | 'step_up_unavailable'
  | 'cert_pin_failed'
  | 'tls_intercepted'
  // MR-3169: a 403 that did not come from BirdoVPN's API.
  | 'request_blocked'
  // MR-3169: the API blocks this network's shared address for a while.
  | 'address_blocked'
  | 'stealth_failed'
  | 'pq_failed'
  | 'pq_key_mismatch'
  | 'killswitch_failed'
  | 'adapter_failed'
  | 'not_elevated'
  | 'cancelled'
  | 'server_error'
  | 'settings_unverified'
  | 'settings_admin_owned'
  | 'client_attestation_required'
  | 'consent_required'
  | 'account_restricted'
  | 'registration_not_allowed'
  | 'email_not_verified'
  // MR-2672, `redeem_voucher` only: the server refused the code itself, and
  // `message` is Rust's sentence for why (the dialog shows it).
  | 'voucher_refused'
  // A firewall or a policy on this computer would not let the handshake out.
  | 'connection_blocked'
  | 'unknown';

const ERROR_CODES: ReadonlySet<string> = new Set<IpcErrorCode>([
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
  'hold_unavailable',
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
  'account_restricted',
  'registration_not_allowed',
  'email_not_verified',
  'voucher_refused',
  'connection_blocked',
  'unknown',
]);

/** The wire shape, field for field (contract §2). */
export interface IpcError {
  code: IpcErrorCode;
  /** Sanitised by Rust, but still secondary: the UI shows `errorCopy(code)`. */
  message: string;
  retryable: boolean;
  retry_after_secs: number | null;
  /** `account_restricted` only: when the pause ends and the review page's path. */
  restriction?: { until: string | null; appeal_path: string | null };
  /** `rate_limited` only, for a connect over a limit of its own: the server's sentence, to be shown (MR-3654). */
  server_sentence?: string;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Read `camel` first, then `snake` — see the casing note at the top. */
function pick(o: Obj, camel: string, snake: string): unknown {
  return o[camel] !== undefined ? o[camel] : o[snake];
}

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const num = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null;
const bool = (v: unknown, fallback = false): boolean => (typeof v === 'boolean' ? v : fallback);

/**
 * Normalise anything a command can reject with into an `IpcError`.
 *
 * Accepts the v2 object, a legacy `String` error (the commands outside the
 * contract's list keep those for now), an `Error`, and garbage. A legacy string
 * becomes `code: 'unknown'` exactly as the contract specifies: classifying free
 * text by substring is the thing v2 exists to retire (W2-012 — "connect" in a
 * certificate-pinning warning read as "unable to reach the server").
 */
export function toIpcError(e: unknown): IpcError {
  if (isObj(e) && typeof e.code === 'string') {
    const code = ERROR_CODES.has(e.code) ? (e.code as IpcErrorCode) : 'unknown';
    const error: IpcError = {
      code,
      message: str(e.message) ?? '',
      retryable: bool(e.retryable, true),
      retry_after_secs: num(pick(e, 'retryAfterSecs', 'retry_after_secs')),
    };
    if (code === 'account_restricted' && isObj(e.restriction)) {
      error.restriction = {
        until: str(e.restriction.until),
        appeal_path: str(pick(e.restriction, 'appealPath', 'appeal_path')),
      };
    }
    const sentence = str(pick(e, 'serverSentence', 'server_sentence'))?.trim();
    if (code === 'rate_limited' && sentence) error.server_sentence = sentence;
    return error;
  }
  const message =
    typeof e === 'string' ? e : e instanceof Error ? e.message : isObj(e) ? str(e.message) ?? '' : '';
  return { code: 'unknown', message, retryable: true, retry_after_secs: null };
}

// ── VPN status ─────────────────────────────────────────────────────────────

export type VpnState =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'reconnecting'
  | 'switching'
  | 'error';

const VPN_STATES: ReadonlySet<string> = new Set<VpnState>([
  'disconnected',
  'connecting',
  'connected',
  'disconnecting',
  'reconnecting',
  'switching',
  'error',
]);

export type VpnPhase =
  | 'authenticating'
  | 'negotiating_pq'
  | 'starting_stealth'
  | 'handshaking'
  | 'configuring';

const VPN_PHASES: ReadonlySet<string> = new Set<VpnPhase>([
  'authenticating',
  'negotiating_pq',
  'starting_stealth',
  'handshaking',
  'configuring',
]);

/** The route a Multi-Hop session is actually on (contract §1 `multi_hop`). */
export interface LiveMultiHop {
  entryId: string;
  entryName: string;
  exitId: string;
  exitName: string;
}

/** A parsed `get_vpn_status` result / `vpn-status-changed` payload. */
export interface VpnStatus {
  state: VpnState;
  phase: VpnPhase | null;
  reconnectAttempt: number | null;
  reconnectMax: number | null;
  killSwitchBlocking: boolean;
  /**
   * MR-3622: the session has ended and takes the kill switch's block with it.
   * `Ending`: the block is still up, its lift is not over. `Lifted`: it was up
   * and is gone. Neither: there was none, or it stays.
   */
  killSwitchEnding: boolean;
  killSwitchLifted: boolean;
  /**
   * The block stays up while this session is connected: the always-on mode as
   * the session has it, not as it is saved. `null` = not said.
   */
  killSwitchAlwaysOn: boolean | null;
  /**
   * MR-3329: that block is one this start put back after a run that ended
   * without lifting it (macOS), and no connection has taken it over yet.
   */
  killSwitchHeldOver: boolean;
  /**
   * `undefined` = the field was ABSENT (a pre-v2 backend), which must not be
   * read as "no error": it would wipe the error a failed command just reported.
   */
  error: IpcError | null | undefined;
  serverId: string | null;
  /**
   * MR-2569: who chose `serverId`, as Rust holds it for the session. A server
   * Rust moved the session to is recorded under THIS origin, so a location the
   * user picked stays the user's. `null`: no server, or not said.
   */
  serverOrigin: 'user' | 'automatic' | null;
  multiHop: LiveMultiHop | null;
  /**
   * Set only on the `error` status that ENDED an auto-reconnect recovery
   * (REVIEW-WIN-009). Give-up is read from here, never inferred from seeing
   * `reconnecting` turn into `error`: Rust publishes the latest snapshot, so
   * that transition can arrive as `connected → error`.
   */
  gaveUp: { attempts: number } | null;
  /** `null` on a pre-v2 backend: nothing to order by, so it is applied as-is. */
  seq: number | null;
  bytesSent: number;
  bytesReceived: number;
  connectedAt: string | null;
  serverName: string | null;
  stealthActive: boolean;
  /**
   * This session was asked for with Stealth Mode and runs without it, because
   * the plan does not include it. Every other reason ends the connect in an
   * error. Home says it while the switch is on (`selectWithoutStealth`).
   */
  stealthNotInPlan: boolean;
  quantumActive: boolean;
  /** `undefined` = unknown (older backend), never "fine" — see Dashboard's banner. */
  dnsDegraded: string[] | undefined;
  /**
   * Connected, and something other than BirdoVPN answers website names. `false`
   * = not seen, which is not "protected".
   */
  namesElsewhere: boolean;
}

/**
 * States a v1 backend can still send while the two lanes land. v2 folds the
 * first two into `connecting` (the detail moves to `phase`), and never sends
 * the last two — they were in the union but no Rust path produced them (W2-004).
 */
const LEGACY_STATES: Record<string, { state: VpnState; phase?: VpnPhase; blocking?: boolean }> = {
  authenticating: { state: 'connecting', phase: 'authenticating' },
  stealth_connecting: { state: 'connecting', phase: 'starting_stealth' },
  rekeying: { state: 'connected' },
  kill_switch_active: { state: 'disconnected', blocking: true },
};

function parseGaveUp(v: unknown): { attempts: number } | null {
  if (!isObj(v)) return null;
  return { attempts: num(v.attempts) ?? 0 };
}

function parseMultiHop(v: unknown): LiveMultiHop | null {
  if (!isObj(v)) return null;
  const entryId = str(pick(v, 'entryId', 'entry_id'));
  const exitId = str(pick(v, 'exitId', 'exit_id'));
  if (!entryId || !exitId) return null;
  return {
    entryId,
    exitId,
    entryName: str(pick(v, 'entryName', 'entry_name')) ?? '',
    exitName: str(pick(v, 'exitName', 'exit_name')) ?? '',
  };
}

/** Returns null for anything that is not a recognisable status (never throws). */
/** Exactly Rust's two words (`SelectionOrigin::as_str`); anything else is not said. */
function parseOrigin(raw: unknown): 'user' | 'automatic' | null {
  return raw === 'user' || raw === 'automatic' ? raw : null;
}

export function parseVpnStatus(raw: unknown): VpnStatus | null {
  if (!isObj(raw) || typeof raw.state !== 'string') return null;
  const legacy = LEGACY_STATES[raw.state];
  if (!legacy && !VPN_STATES.has(raw.state)) return null;
  const state: VpnState = legacy ? legacy.state : (raw.state as VpnState);

  const rawPhase = str(raw.phase);
  const phase = rawPhase && VPN_PHASES.has(rawPhase) ? (rawPhase as VpnPhase) : legacy?.phase ?? null;

  const rawError = raw.error;
  const error = rawError === undefined ? undefined : rawError === null ? null : toIpcError(rawError);

  const blocking = pick(raw, 'killSwitchBlocking', 'kill_switch_blocking');
  const alwaysOn = pick(raw, 'killSwitchAlwaysOn', 'kill_switch_always_on');
  const degraded = pick(raw, 'dnsDegraded', 'dns_degraded');

  return {
    state,
    phase,
    reconnectAttempt: num(pick(raw, 'reconnectAttempt', 'reconnect_attempt')),
    reconnectMax: num(pick(raw, 'reconnectMax', 'reconnect_max')),
    killSwitchBlocking: bool(blocking, legacy?.blocking ?? false),
    killSwitchEnding: bool(pick(raw, 'killSwitchEnding', 'kill_switch_ending')),
    killSwitchLifted: bool(pick(raw, 'killSwitchLifted', 'kill_switch_lifted')),
    killSwitchAlwaysOn: typeof alwaysOn === 'boolean' ? alwaysOn : null,
    killSwitchHeldOver: bool(pick(raw, 'killSwitchHeldOver', 'kill_switch_held_over')),
    error,
    serverId: str(pick(raw, 'serverId', 'server_id')),
    serverOrigin: parseOrigin(pick(raw, 'serverOrigin', 'server_origin')),
    multiHop: parseMultiHop(pick(raw, 'multiHop', 'multi_hop')),
    gaveUp: parseGaveUp(pick(raw, 'gaveUp', 'gave_up')),
    seq: num(raw.seq),
    bytesSent: num(pick(raw, 'bytesSent', 'bytes_sent')) ?? 0,
    bytesReceived: num(pick(raw, 'bytesReceived', 'bytes_received')) ?? 0,
    connectedAt: str(pick(raw, 'connectedAt', 'connected_at')),
    serverName: str(pick(raw, 'serverName', 'server_name')),
    stealthActive: bool(pick(raw, 'stealthActive', 'stealth_active')),
    stealthNotInPlan: bool(pick(raw, 'stealthNotInPlan', 'stealth_not_in_plan')),
    quantumActive: bool(pick(raw, 'quantumActive', 'quantum_active')),
    dnsDegraded: Array.isArray(degraded)
      ? degraded.filter((d): d is string => typeof d === 'string')
      : undefined,
    namesElsewhere: bool(pick(raw, 'namesElsewhere', 'names_elsewhere')),
  };
}

/** `get_vpn_stats` (snake_case on the wire; commands/vpn.rs `VpnStats`). */
export interface VpnStats {
  bytesIn: number;
  bytesOut: number;
  uptimeSeconds: number;
  latencyMs: number | null;
}

export function parseVpnStats(raw: unknown): VpnStats | null {
  if (!isObj(raw)) return null;
  return {
    bytesIn: num(pick(raw, 'bytesIn', 'bytes_in')) ?? 0,
    bytesOut: num(pick(raw, 'bytesOut', 'bytes_out')) ?? 0,
    uptimeSeconds: num(pick(raw, 'uptimeSeconds', 'uptime_seconds')) ?? 0,
    latencyMs: num(pick(raw, 'currentLatencyMs', 'current_latency_ms')),
  };
}

/**
 * `quota-warning` (contract §4, birdo-web #590): the Free allowance is used up
 * and the server ends the session when its grace window closes. `null` when
 * the server did not say how long is left.
 */
export function parseQuotaWarning(raw: unknown): { secondsRemaining: number | null } {
  const secs = isObj(raw) ? num(pick(raw, 'secondsRemaining', 'seconds_remaining')) : null;
  return { secondsRemaining: secs !== null && secs >= 0 ? secs : null };
}

/**
 * `session-expired` (contract §3.3). An unrecognised reason is treated as expiry.
 * MR-2517: `deleted` when a refresh was refused after a deletion whose answer
 * was lost (MR-2370): the session went with the account. MR-3300: the server's
 * own code when it ended the sign-in itself and said why.
 */
export function parseSessionExpired(raw: unknown): SessionEndedReason {
  const reason = isObj(raw) ? raw.reason : null;
  return SESSION_ENDED_REASONS.find((known) => known === reason) ?? 'expired';
}

const SESSION_ENDED_REASONS: readonly SessionEndedReason[] = [
  'expired',
  'revoked',
  'deleted',
  'signed_out_session_limit',
  'signed_out_device_conflict',
];

/** What was on and ended with the sign-in. The kill switch is named only if it was on. */
export type EndedWithSignIn = 'vpn' | 'vpn_and_kill_switch';

/** The same event: what ended with the sign-in, `null` when the VPN was off. */
export function parseVpnEnded(raw: unknown): EndedWithSignIn | null {
  if (!isObj(raw) || raw.vpnEnded !== true) return null;
  return raw.killSwitchEnded === true ? 'vpn_and_kill_switch' : 'vpn';
}

/**
 * `take_update_resume` (MR-1861): the session an update ended, as Rust's
 * `commands::update_resume::ResumeTarget` sends it.
 */
export type ResumeTarget =
  | { kind: 'singleHop'; serverId: string }
  | { kind: 'multiHop'; entryId: string; exitId: string };

/** Null for nothing to resume, and for anything unrecognisable (never throws). */
export function parseResumeTarget(raw: unknown): ResumeTarget | null {
  if (!isObj(raw)) return null;
  if (raw.kind === 'singleHop') {
    const serverId = str(pick(raw, 'serverId', 'server_id'));
    return serverId ? { kind: 'singleHop', serverId } : null;
  }
  if (raw.kind === 'multiHop') {
    const entryId = str(pick(raw, 'entryId', 'entry_id'));
    const exitId = str(pick(raw, 'exitId', 'exit_id'));
    return entryId && exitId ? { kind: 'multiHop', entryId, exitId } : null;
  }
  return null;
}

/** `take_update_resume`'s answer: the session, and whether the update went in (MR-3026). */
export interface UpdateResume {
  target: ResumeTarget;
  /** The installer could not finish: this is the old version again. */
  updateFailed: boolean;
}

/** Null for nothing to resume. Only a plain `true` is a failed update. */
export function parseUpdateResume(raw: unknown): UpdateResume | null {
  const target = parseResumeTarget(raw);
  if (!target) return null;
  return { target, updateFailed: isObj(raw) && pick(raw, 'updateFailed', 'update_failed') === true };
}

// ── Servers ────────────────────────────────────────────────────────────────

/**
 * `get_servers` → `Server`. The Rust `ServerInfo` is camelCase; snake_case is
 * read second. A row without an id is dropped rather than rendered with an
 * undefined key (and an undefined `lastServerId` if the user picked it).
 */
export function parseServer(raw: unknown): Server | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  const minPlan = str(pick(raw, 'minPlan', 'min_plan'));
  return {
    id,
    name: str(raw.name) ?? '',
    country: str(raw.country) ?? '',
    countryCode: str(pick(raw, 'countryCode', 'country_code')) ?? '',
    city: str(raw.city) ?? '',
    hostname: str(raw.hostname) ?? undefined,
    ipAddress: str(pick(raw, 'ipAddress', 'ip_address')) ?? undefined,
    port: num(raw.port) ?? undefined,
    load: num(raw.load) ?? 0,
    isPremium: bool(pick(raw, 'isPremium', 'is_premium')),
    minPlan: minPlan ?? undefined,
    isHighSpeed: bool(pick(raw, 'isHighSpeed', 'is_high_speed')),
    isPortForwarding: bool(pick(raw, 'isPortForwarding', 'is_port_forwarding')),
    isOnline: bool(pick(raw, 'isOnline', 'is_online'), true),
    isAccessible: bool(raw.accessible, true),
  };
}

export function parseServers(raw: unknown): Server[] {
  if (!Array.isArray(raw)) return [];
  return raw.map(parseServer).filter((s): s is Server => s !== null);
}

/**
 * The best server: online and accessible, lowest load, then name, then id.
 * The SAME rule as Rust's `pick_quick_connect_server` (vpn.rs), so the Connect
 * button, auto-connect and the tray land on the same node (W2-028); both sides
 * run `src-tauri/src/commands/fixtures/best_server.json` (REVIEW-WIN-008).
 *
 * Names and ids compare with `<`, by UTF-16 code unit, never `localeCompare`:
 * Rust compares the same code units, while a locale-aware order follows the
 * user's locale and disagreed with Rust on ties.
 */
export function pickBestServer(servers: readonly Server[]): Server | null {
  let best: Server | null = null;
  for (const s of servers) {
    if (!s.isOnline || !s.isAccessible) continue;
    if (!best || compareBestServer(s, best) < 0) best = s;
  }
  return best;
}

function compareBestServer(a: Server, b: Server): number {
  if (a.load !== b.load) return a.load - b.load;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

// ── On-device logs (MR-808) ────────────────────────────────────────────────

/**
 * `delete_logs` (commands/logs.rs, `utils::file_log::Deleted`): how many of
 * the app's log and crash files were removed, and how many were not (in use
 * by another program, or refused). Counts only; Rust never sends a path.
 * `null` for anything else, so the UI cannot report a count it was not given.
 */
export interface DeleteLogsResult {
  deleted: number;
  failed: number;
}

export function parseDeleteLogsResult(raw: unknown): DeleteLogsResult | null {
  if (!isObj(raw)) return null;
  const deleted = num(raw.deleted);
  const failed = num(raw.failed);
  if (deleted === null || failed === null || deleted < 0 || failed < 0) return null;
  return { deleted, failed };
}
