/**
 * Convert a 2-letter ISO country code to a flag emoji.
 * Uses Unicode Regional Indicator symbols.
 * Mirrors the Android FlagUtils.kt implementation.
 */
export function countryCodeToFlag(countryCode: string): string {
  if (!countryCode || countryCode.length !== 2) return '🌐';

  const upper = countryCode.toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return '🌐';

  // Regex above guarantees two ASCII letters, so codePointAt returns numbers,
  // but satisfy the compiler without non-null assertions.
  const cp0 = upper.codePointAt(0) ?? 0x41;
  const cp1 = upper.codePointAt(1) ?? 0x41;
  const first = cp0 - 0x41 + 0x1f1e6;
  const second = cp1 - 0x41 + 0x1f1e6;

  return String.fromCodePoint(first) + String.fromCodePoint(second);
}

/**
 * Bytes for the stats tiles: KB/MB with one decimal, GB with two — the iOS /
 * Android `FormatUtils` rule (W2-031), so the same session reads the same on
 * every client.
 */
export function formatBytes(bytes: number): string {
  if (!(bytes > 0)) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const places = i === 0 ? 0 : i >= 3 ? 2 : 1;
  return `${(bytes / Math.pow(1024, i)).toFixed(places)} ${units[i]}`;
}

/** One "GB" of a data cap: the backend sends `bandwidthLimitGb × 1_073_741_824`. */
const CAP_BYTES_PER_GB = 1024 ** 3;

/**
 * The plan's monthly data cap as the Profile chip shows it: "50 GB / month",
 * or "Unlimited data" when there is none (0, null, or nothing usable).
 *
 * `bytes` is `/auth/me`'s `bandwidthLimit`, which is in BYTES: the backend
 * multiplies the plan's whole-GB `bandwidthLimitGb` by 2^30 (null = no cap).
 * It was printed as if it were GB — "53687091200 GB / month" for the 50 GB free
 * plan. Whole GB, as Android's `data_gb_per_month` and the Limit tab print the
 * same cap, so one account reads the same number on every screen and client.
 */
export function formatDataCap(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) return 'Unlimited data';
  const gb = bytes / CAP_BYTES_PER_GB;
  return `${Number.isInteger(gb) ? gb : Number(gb.toFixed(1))} GB / month`;
}

/** Session duration as MM:SS under an hour, H:MM:SS above (iOS HomeView). */
export function formatUptime(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (v: number) => String(v).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

/**
 * A date as "MMM d, yyyy" (P1-parity canonical; was `yyyy-MM-dd`). A bare
 * `yyyy-MM-dd` is a calendar date, not an instant, so it is formatted in UTC —
 * reading it as local midnight would show the day before for anyone west of
 * Greenwich.
 */
export function formatDate(raw: string | null | undefined): string | null {
  const v = (raw ?? '').trim();
  if (!v) return null;
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(v);
  const parsed = new Date(dateOnly ? `${v}T00:00:00Z` : v);
  if (Number.isNaN(parsed.getTime())) return null;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    ...(dateOnly ? { timeZone: 'UTC' } : {}),
  }).format(parsed);
}

/** What `get_auth_state` says about anonymity (Rust `AuthState`, item 86). */
export interface AuthStateAnonymity {
  is_anonymous?: boolean | null;
  account_number?: string | null;
}

/** The `get_auth_state` answer, as far as the account store reads it. */
export interface AuthStateIdentity extends AuthStateAnonymity {
  is_authenticated: boolean;
  email: string | null;
  account_id: string | null;
  plan: string | null;
  /** Absent when talking to a backend that predates the field. */
  has_password?: boolean;
}

/**
 * What a `get_auth_state` answer says about the signed-in account, as a merge
 * patch for `setAccount`. App startup and every post-sign-in hydration in
 * Login use this one function: Login's own copy left out `hasPassword`, so a
 * new anonymous or SSO account was asked for a password it does not have —
 * Delete disabled — until the app restarted (WIN-FIX-3).
 *
 * Only what was received is written: `setAccount` MERGES, and an explicit
 * null would wipe a known-good identity whenever the profile fetch failed
 * transiently (`get_auth_state` keeps the session alive with an unknown
 * identity in that case).
 */
export function identityPatch(st: AuthStateIdentity): Partial<AccountInfo> {
  const patch: Partial<AccountInfo> = anonymityPatch(st);
  if (st.email) patch.email = st.email;
  if (st.account_id) patch.accountId = st.account_id;
  if (st.plan) patch.plan = st.plan;
  if (st.is_authenticated) {
    patch.status = 'active';
    // `?? true` keeps the password prompt when the backend predates the
    // field: a stale `false` would REMOVE a safety prompt.
    patch.hasPassword = st.has_password ?? true;
  }
  return patch;
}

/**
 * The store patch for item 86's fields, with only what the server SAID: an
 * absent field leaves the store alone, so a cycle whose profile fetch failed
 * does not erase a good answer.
 */
export function anonymityPatch(st: AuthStateAnonymity): { isAnonymous?: boolean; accountNumber?: string } {
  const patch: { isAnonymous?: boolean; accountNumber?: string } = {};
  if (typeof st.is_anonymous === 'boolean') patch.isAnonymous = st.is_anonymous;
  if (
    typeof st.account_number === 'string' &&
    (/^\d{24}$/.test(st.account_number) || isMaskedAccountNumber(st.account_number))
  ) {
    patch.accountNumber = st.account_number;
  }
  return patch;
}

/**
 * Whether the signed-in account is anonymous, and its number — from
 * `/auth/me`'s `isAnonymous` / `accountNumber` (Account API contract item 86)
 * and nothing else (MR-918). The backend sends `accountType`, `isAnonymous`
 * and `accountNumber` on every `/auth/me`, for every kind of account
 * (birdo-web auth.controller.ts `me()`), so the synthetic
 * `anon_<number>@anonymous.local` email is no longer parsed: phase 2 of item
 * 86 drops it (`email: null`). Every surface that shows an identity goes
 * through this, and an anonymous account's email is never rendered
 * (P1-parity-007): the screens show "Anonymous account" instead.
 */
export function resolveAnonymousAccount(account: {
  isAnonymous: boolean | null;
  accountNumber: string | null;
}): { isAnon: boolean; accountNumber: string | null } {
  const isAnon = account.isAnonymous === true;
  return { isAnon, accountNumber: isAnon ? account.accountNumber : null };
}

/**
 * The email an identity line may show: `null` for an address on the
 * `anonymous.local` domain, the synthetic address an anonymous account
 * carries (`anon_<number>@anonymous.local` in phase 1 of item 86, which holds
 * the account's only credential). MR-2014: which account is anonymous is
 * still decided by `/auth/me` alone (`resolveAnonymousAccount`, MR-918); this
 * only keeps such an address off the screen while that answer is not in yet
 * (an email-form sign-in with the synthetic address puts it in `userEmail`
 * before `/auth/me` answers), or from a server that does not say.
 */
export function displayableEmail(email: string | null | undefined): string | null {
  const trimmed = email?.trim();
  if (!trimmed) return null;
  return /@anonymous\.local$/i.test(trimmed) ? null : trimmed;
}

/** "123456789012…" → "1234 5678 9012 …": six groups of four, space-separated (canonical). */
export function formatAccountNumber(digits: string): string {
  return digits.replace(/\D/g, '').replace(/(\d{4})(?=\d)/g, '$1 ');
}

/**
 * The server's own mask of the number (MR-1707, birdo-web #850,
 * `ANON_NUMBER_MASKING`): 24 characters, stars then the last digits
 * (`********************1234`). Not a credential: there is nothing to copy.
 */
export function isMaskedAccountNumber(value: string): boolean {
  return value.length === 24 && /^\*+\d*$/.test(value);
}

/** A server mask as the Profile card shows it: `•••• •••• •••• •••• •••• 1234`. */
export function formatServerMask(mask: string): string {
  const tail = mask.replace(/\D/g, '').slice(-4).padStart(4, '•');
  return `•••• •••• •••• •••• •••• ${tail}`;
}

/** The masked form shown by default: every group hidden but the last. */
export function maskAccountNumber(digits: string): string {
  return formatAccountNumber(digits).replace(/\d(?=.*\s)/g, '•');
}

/**
 * Validate an IPv4 address string.
 * Rejects loopback, link-local, multicast, and wildcard addresses (matching Android InputValidator).
 */
export function isValidDnsAddress(ip: string): { valid: boolean; error?: string } {
  const parts = ip.split('.');
  if (parts.length !== 4) return { valid: false, error: 'Enter a valid IPv4 address (e.g. 1.1.1.1)' };

  // Validate each octet: must be a number 0-255 with no leading zeros
  const nums: number[] = [];
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (isNaN(n) || n < 0 || n > 255 || String(n) !== parts[i]) {
      return { valid: false, error: 'Enter a valid IPv4 address (e.g. 1.1.1.1)' };
    }
    nums.push(n);
  }

  const [a, b] = nums;

  // Reject loopback (127.x.x.x)
  if (a === 127) return { valid: false, error: 'Loopback addresses are not allowed' };
  // Reject link-local (169.254.x.x)
  if (a === 169 && b === 254) return { valid: false, error: 'Link-local addresses are not allowed' };
  // Reject multicast (224-239.x.x.x)
  if (a >= 224 && a <= 239) return { valid: false, error: 'Multicast addresses are not allowed' };
  // Reject wildcard (0.0.0.0)
  if (nums.every((n) => n === 0)) return { valid: false, error: 'Wildcard address is not allowed' };
  // Reject broadcast (255.255.255.255)
  if (nums.every((n) => n === 255)) return { valid: false, error: 'Broadcast address is not allowed' };

  return { valid: true };
}

/**
 * Whether a valid Custom DNS address is on a private network (10/8,
 * 172.16/12, 192.168/16): the user's own resolver, a Pi-hole for instance.
 * Rust reaches one outside the tunnel, and only with Local Network Sharing on
 * (`wfp_policy::split_resolvers`, REVIEW-WIN2-006).
 */
export function isPrivateDnsAddress(ip: string): boolean {
  if (!isValidDnsAddress(ip).valid) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** WireGuard MTU range the tunnel builder accepts. */
export function isValidMtu(mtu: string): boolean {
  const n = Number(mtu);
  return Number.isInteger(n) && n >= 1280 && n <= 1500;
}

// ── Settings snake_case ↔ camelCase mapping ────────────────────────

/**
 * Platform gate for Windows-only features (split tunneling is enforced via
 * WFP, which has no Linux/macOS implementation yet). The Tauri webview UA
 * reliably contains "Windows" on Windows builds.
 */
export function isWindowsPlatform(): boolean {
  return typeof navigator !== 'undefined' && navigator.userAgent.includes('Windows');
}

/**
 * Platform gate for macOS-only copy. WKWebView's UA carries "Macintosh"
 * ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) …") on Intel and Apple
 * Silicon alike.
 */
export function isMacPlatform(): boolean {
  return typeof navigator !== 'undefined' && navigator.userAgent.includes('Macintosh');
}

/**
 * Platform gate for the Linux-only update notice (A-M50). WebKitGTK's UA
 * carries "Linux"; Android's also does, but this app has no Android build.
 */
export function isLinuxPlatform(): boolean {
  return typeof navigator !== 'undefined' && /Linux/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent);
}

/** Shape returned by the Rust `get_settings` command (snake_case). */
export interface RustSettings {
  killswitch_enabled: boolean;
  auto_connect: boolean;
  autostart: boolean;
  start_minimized: boolean;
  notifications_enabled: boolean;
  preferred_server_id: string | null;
  /** MR-2513: absent while unset (Rust omits it), so older files lack it. */
  preferred_server_country?: string | null;
  split_tunneling_enabled: boolean;
  split_tunnel_apps: string[];
  custom_dns: string[] | null;
  local_network_sharing: boolean;
  wireguard_port: string;
  wireguard_mtu: number;
  multi_hop_enabled: boolean;
  multi_hop_entry_node_id: string | null;
  multi_hop_exit_node_id: string | null;
  stealth_mode: boolean;
  quantum_protection: boolean;
  // BirdoShield (D18). Optional on the READ side only: the Rust struct omits
  // the key while it is false (`skip_serializing_if`) so a pre-D18 settings
  // file keeps its HMAC; settingsToRust always writes it.
  dns_filtering?: boolean;
  // LOCKDOWN (always-on kill switch). MUST round-trip: `save_settings` replaces
  // the whole Rust struct, so any field missing here is silently rewritten to
  // its serde default on every save — which made `false` unrepresentable and
  // force-reset lockdown on each settings write. Add any future Rust
  // AppSettings field here too, for the same reason.
  lockdown_mode: boolean;
  // Crash reports (opt-in, C-3). Optional on the READ side for the same reason
  // as dns_filtering: Rust omits the key while it is false.
  crash_reports_enabled?: boolean;
  // The on-device diagnostic log (MR-808). ON by default, so Rust omits the
  // key while it is TRUE; absent reads as on.
  file_logging_enabled?: boolean;
}

import type { AccountInfo, AppSettings, WireGuardPort } from '../store/app-store';

/** A stored or received port setting as one of the two that exist (see
 * `WireGuardPort`): "51820" stays, anything else — "53", a custom number from
 * an older build, nothing at all — is "auto". Since MR-920, Rust also loads a
 * saved "51820" as "auto" (`migrate_wireguard_port`), and `hydrateSettings`
 * takes the port from Rust, so in practice the store holds "auto". */
export function normalizeWireGuardPort(value: unknown): WireGuardPort {
  return value === '51820' ? '51820' : 'auto';
}

/** Convert Rust snake_case settings to store camelCase. */
export function settingsFromRust(rs: RustSettings): AppSettings {
  return {
    killSwitchEnabled: rs.killswitch_enabled ?? true,
    autoConnect: rs.auto_connect ?? false,
    autostart: rs.autostart ?? false,
    startMinimized: rs.start_minimized ?? false,
    notifications: rs.notifications_enabled ?? true,
    // Frontend-only notification detail sub-toggles: the Rust backend doesn't
    // round-trip these, so default them here. The store's hydrateSettings
    // preserves any localStorage-persisted value on top of this.
    showIpInNotification: false,
    showLocationInNotification: false,
    preferredServerId: rs.preferred_server_id ?? null,
    preferredServerCountry: rs.preferred_server_country ?? null,
    splitTunnelingEnabled: rs.split_tunneling_enabled ?? false,
    splitTunnelApps: rs.split_tunnel_apps ?? [],
    customDns: rs.custom_dns ?? null,
    // Rust has no on/off flag: a non-empty list IS "on" on the wire.
    customDnsEnabled: (rs.custom_dns ?? []).length > 0,
    protocol: 'wireguard',
    localNetworkSharing: rs.local_network_sharing ?? false,
    // A "53" or custom port from an older build is "auto": no relay answers
    // either (Rust migrates the file too).
    wireGuardPort: normalizeWireGuardPort(rs.wireguard_port),
    wireGuardMtu: rs.wireguard_mtu ?? 0,
    multiHopEnabled: rs.multi_hop_enabled ?? false,
    multiHopEntryNodeId: rs.multi_hop_entry_node_id ?? null,
    multiHopExitNodeId: rs.multi_hop_exit_node_id ?? null,
    stealthMode: rs.stealth_mode ?? false,
    // BirdoShield is opt-in; the key is absent (not false) while off.
    dnsFiltering: rs.dns_filtering ?? false,
    // Post-quantum is ON by default (matches Rust `AppSettings::default()`); the
    // `?? true` only applies if the field is absent from an older settings file.
    quantumProtection: rs.quantum_protection ?? true,
    // Matches the Rust serde default (default_true) for older settings files.
    lockdownMode: rs.lockdown_mode ?? true,
    // Opt-in; absent (not false) while off, and absent on every pre-opt-in file.
    crashReportsEnabled: rs.crash_reports_enabled ?? false,
    // On by default; absent (not true) while on (MR-808).
    fileLoggingEnabled: rs.file_logging_enabled ?? true,
  };
}

/** Convert store camelCase settings to Rust snake_case for `save_settings`. */
export function settingsToRust(s: AppSettings): RustSettings {
  return {
    killswitch_enabled: s.killSwitchEnabled,
    auto_connect: s.autoConnect,
    autostart: s.autostart,
    start_minimized: s.startMinimized,
    notifications_enabled: s.notifications,
    preferred_server_id: s.preferredServerId,
    preferred_server_country: s.preferredServerCountry ?? null,
    split_tunneling_enabled: s.splitTunnelingEnabled,
    split_tunnel_apps: s.splitTunnelApps,
    // Switched off = null on the wire, whatever addresses are kept locally.
    custom_dns: s.customDnsEnabled && (s.customDns ?? []).length > 0 ? s.customDns : null,
    local_network_sharing: s.localNetworkSharing,
    wireguard_port: s.wireGuardPort,
    wireguard_mtu: s.wireGuardMtu,
    multi_hop_enabled: s.multiHopEnabled,
    multi_hop_entry_node_id: s.multiHopEntryNodeId,
    multi_hop_exit_node_id: s.multiHopExitNodeId,
    stealth_mode: s.stealthMode,
    quantum_protection: s.quantumProtection,
    dns_filtering: s.dnsFiltering,
    lockdown_mode: s.lockdownMode,
    // Always written, so a full save can never silently drop the user's choice.
    crash_reports_enabled: s.crashReportsEnabled,
    // Always written too: its serde default is ON, so leaving it out of a
    // full save would switch a user's "off" back on (MR-808).
    file_logging_enabled: s.fileLoggingEnabled,
  };
}
