import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { sessionEnded } from '@/lib/asking-session';
import type { EndedWithSignIn, IpcError, LiveMultiHop, VpnPhase, VpnState, VpnStats, VpnStatus } from '@/lib/ipc';
import { giveUpKind, type GiveUpKind } from '@/lib/errors';
import type { PlanGates, PlanId, PlanPrice } from '@/lib/plan';
import type { SelectionOrigin } from '@/lib/server-choice';
import { CONSENT_VERSION } from '@/lib/consent';
import { normalizeWireGuardPort } from '@/utils/helpers';

export interface Server {
  id: string;
  name: string;
  country: string;
  countryCode: string;
  city: string;
  hostname?: string;
  ipAddress?: string;
  port?: number;
  load: number;
  isPremium: boolean;
  /** Minimum plan required to connect: 'RECON' | 'OPERATIVE' | 'SOVEREIGN'. */
  minPlan?: string;
  /** Low-load / high-throughput node. Not a streaming-unblocking claim. */
  isHighSpeed: boolean;
  /** Node supports inbound port forwarding. Not a torrenting offer. */
  isPortForwarding: boolean;
  isOnline: boolean;
  isAccessible: boolean;
}

/**
 * The connection state RUST reports (contract v2 §1). The old union also had
 * `authenticating` / `stealth_connecting` (now `connecting` + `phase`) and
 * `rekeying` / `kill_switch_active`, which no Rust path ever produced (W2-004,
 * W2-039) — the "Kill switch is blocking" banner they gated was unreachable.
 * Blocking is the separate `killSwitchBlocking` bit now, because it is true
 * across several states (reconnecting, switching, error, always-on idle).
 */
export type ConnectionState = VpnState;

/**
 * A command the USER started that has not settled yet. Kept apart from
 * `connectionState` so an optimistic "Disconnecting…" is never mistaken for a
 * Rust reading, and a Rust reading can never be overwritten by an optimistic
 * guess (the stale-poll flip-back, W2-009). See `selectDisplayState`.
 */
export type PendingAction = 'connecting' | 'disconnecting' | 'switching';

export type LoadStatus = 'idle' | 'loading' | 'ready' | 'error';

export interface AccountInfo {
  email: string | null;
  /**
   * `null` = NOT KNOWN YET (W2-011). `get_auth_state` never carries a plan, so
   * this stays null until `get_subscription_status` answers, and a null read
   * as Recon showed paying users locks, upsells and "Free plan". Consumers go
   * through `lib/plan.ts`, whose rank is `null` for unknown.
   */
  plan: string | null;
  /** When that plan was asked for (`Date.now()`), `null` while it is not known. */
  planAskedAt: number | null;
  accountId: string | null;
  maxDevices: number;
  activeDevices: number;
  expiresAt: string | null;
  bandwidthUsed: number;
  /**
   * The plan's monthly data cap in BYTES — `/auth/me`'s `bandwidthLimit` is
   * `bandwidthLimitGb × 2^30` — and 0 for none. Not GB: format it with
   * `formatDataCap`. (The Limit tab's `usage.bandwidthLimitGb` IS in GB.)
   */
  bandwidthLimit: number;
  /** `trialing` renews as `active` does, as on the website. */
  status: 'active' | 'trialing' | 'expired' | 'cancelled' | 'unknown';
  // MR-2396: the dates the website's billing page shows, from `/auth/me`
  // (web #1185; `renews` from web #1220). `expiresAt` above is when access
  // ends, credit included. All null from an older server.
  /** The next charge while a card subscription renews; otherwise the plan's end. */
  nextBillingDate: string | null;
  /** The plan is set to end at that date. */
  cancelAtPeriodEnd: boolean | null;
  /** `false`: nothing is charged at that date. `null` (older server) counts as renewing. */
  renews: boolean | null;
  /** Credit days kept for after the card subscription ends, and when access then ends. */
  creditDays: number | null;
  accessUntil: string | null;
  /** MR-3307: a store could not take the last payment and is still trying. `null` from an older server. */
  inGracePeriod: boolean | null;
  /** Who takes the money for the plan (`WEB`, `APPLE_APP_STORE`, `GOOGLE_PLAY`): names the store of a failed payment. */
  planSource: string | null;
  /**
   * Whether the account has a password. SSO accounts have none, so the UI must
   * not demand one from them. Defaults to `true` so an unknown identity keeps
   * the confirmation prompt rather than silently dropping it.
   */
  hasPassword: boolean;
  /**
   * `isAnonymous` / `accountType` from `/auth/me` (Account API contract item
   * 86), the only source `resolveAnonymousAccount` reads (MR-918). `null` =
   * not known yet (no profile fetched this session).
   */
  isAnonymous: boolean | null;
  /** Item 86: the anonymous account number. A credential: never logged. */
  accountNumber: string | null;
}

export type Protocol = 'wireguard';

/**
 * Where the (frameless) window sits. The four corners pin it to that corner of
 * the monitor it's currently on (non-movable); 'free' restores the native title
 * bar so it can be dragged anywhere. Frontend-only preference (persisted).
 */
export type WindowCorner =
  | 'top-left'
  | 'top-right'
  | 'bottom-left'
  | 'bottom-right'
  | 'free';

// ── Navigation (the canonical four tabs + push sub-screens) ───────────────
export type TabId = 'profile' | 'home' | 'limit' | 'settings';
export type RouteId =
  | 'vpnSettings'
  | 'splitTunnel'
  | 'portForward'
  | 'pricing'
  | 'licences';

export interface AppSettings {
  killSwitchEnabled: boolean;
  autoConnect: boolean;
  autostart: boolean;
  startMinimized: boolean;
  notifications: boolean;
  // Notification detail sub-toggles. Frontend-only preference (persisted in
  // localStorage), NOT part of the Rust `save_settings` payload — the backend
  // `AppSettings` struct has no matching fields, so these never go through
  // `settingsToRust`.
  showIpInNotification: boolean;
  showLocationInNotification: boolean;
  preferredServerId: string | null;
  /**
   * The country of `preferredServerId` when the USER chose it (MR-2513), so
   * the tray's Quick Connect stays in it when that server cannot be used.
   * Null when the client chose the server, or before it was recorded.
   */
  preferredServerCountry?: string | null;
  splitTunnelingEnabled: boolean;
  splitTunnelApps: string[];
  /**
   * The user's Custom DNS addresses, kept while the feature is switched OFF
   * (P1-parity-042): Rust has one `custom_dns` field and no on/off flag, so
   * `settingsToRust` sends these only while `customDnsEnabled` is on and
   * `null` otherwise. Turning the switch off therefore no longer throws the
   * addresses away — they stay here (localStorage) until it is turned back on.
   */
  customDns: string[] | null;
  /** Frontend-only, like the notification sub-toggles. See `customDns`. */
  customDnsEnabled: boolean;
  protocol: Protocol;
  // VPN settings (matching Android VpnSettingsScreen)
  localNetworkSharing: boolean;
  wireGuardPort: WireGuardPort;
  wireGuardMtu: number;  // 0 = automatic, 1280-1500 custom
  // Multi-Hop (Double VPN)
  multiHopEnabled: boolean;
  multiHopEntryNodeId: string | null;
  multiHopExitNodeId: string | null;
  // Stealth & Quantum
  stealthMode: boolean;
  quantumProtection: boolean;
  // BirdoShield (OPEN-WORK D18): per-device DNS filtering (ads, trackers,
  // malware domains) at the VPN resolver. Sent as the `dnsFiltering` connect
  // flag by the Rust dial paths; OFF by default, available on every plan.
  dnsFiltering: boolean;
  // LOCKDOWN (always-on kill switch, Windows WFP). ON by default on Windows
  // (Rust `AppSettings::default()`, desktop #34); switchable in Settings ›
  // Privacy & Security › "Always-on Kill Switch" (Windows only, `setAlwaysOn`).
  // What the session has is `killSwitchAlwaysOn`. Carried in the store so
  // settings saves round-trip it instead of silently resetting the persisted
  // flag to the Rust serde default.
  lockdownMode: boolean;
  // The diagnostic log kept on this device (birdo.log + crash files, MR-808).
  // ON by default (Rust `AppSettings::file_logging_enabled`); Settings ›
  // Privacy & Security saves it like any setting, and Rust applies it live.
  fileLoggingEnabled: boolean;
}

export interface PortForward {
  id: string;
  externalPort: number;
  internalPort: number;
  protocol: string;
  enabled: boolean;
  serverNodeId?: string;
  createdAt?: string;
}

/** `get_usage_stats` (/vpn/stats), camelCase on the wire. */
export interface UsageStats {
  plan: string | null;
  bandwidthLimitGb: number | null;
  bandwidthUsedGb: number | null;
  bandwidthPeriodEnd: string | null;
  bandwidthLastSyncAt: string | null;
  bandwidthIsFresh: boolean | null;
}

/** Why auto-reconnect stopped (P1-parity-020); rendered by `giveUpMessage`. */
export interface GiveUp {
  kind: GiveUpKind;
  attempts: number | null;
}

/**
 * The one transient message surface (W2-013): settings that failed to save, a
 * live reapply that failed, upsells, deep-link refusals. Rendered once, by
 * `NoticeHost`, as a polite live region — instead of each screen hand-rolling
 * its own toast or dropping the failure on the floor.
 */
export interface Notice {
  id: number;
  text: string;
  tone: 'info' | 'danger';
  actionLabel?: string;
  onAction?: () => void;
  /**
   * Does not leave by itself: only when it is closed or its action is used,
   * when another notice comes, or at sign-out. For the one text that is too
   * long to be read in the time a notice has.
   */
  stays?: true;
}

/**
 * Why the last session ended, for Login's banner. MR-3300: the two
 * `signed_out_*` are the server's own codes for a sign-in it ended itself.
 */
export type SessionEndedReason =
  | 'expired'
  | 'revoked'
  | 'deleted'
  | 'signed_out_session_limit'
  | 'signed_out_device_conflict';

export interface AppState {
  // Auth
  isAuthenticated: boolean;
  isLoading: boolean;
  userEmail: string | null;
  /**
   * Set when Rust (or a command) ended the session; Login shows why (W2-006).
   * `deleted`: a retried deletion found the account already gone (MR-2483).
   */
  sessionEndedReason: SessionEndedReason | null;
  /** What was on and ended with that sign-in: Login says it too. */
  vpnEndedWithSignIn: EndedWithSignIn | null;
  /**
   * The stores that go on billing an account that has just been deleted, until
   * the user has read it (`StillBillingDialog`).
   */
  stillBilling: readonly string[] | null;

  // Consent
  /**
   * The consent text version the user accepted, 0 for none (D7). The screen
   * shows while it is older than `CONSENT_VERSION` (`hasCurrentConsent`).
   */
  acceptedConsentVersion: number;

  // Account
  account: AccountInfo;
  planStatus: LoadStatus;

  // Connection — what Rust last reported (see applyVpnStatus)
  connectionState: ConnectionState;
  vpnPhase: VpnPhase | null;
  reconnectAttempt: number | null;
  reconnectMax: number | null;
  killSwitchBlocking: boolean;
  /** The session has ended, and its block is being lifted, or is gone (`VpnStatus`). */
  killSwitchEnding: boolean;
  killSwitchLifted: boolean;
  /**
   * Whether this session has the always-on mode (`VpnStatus.killSwitchAlwaysOn`).
   * `settings.lockdownMode` is the switch, which may be ahead of it. `null` =
   * not said.
   */
  killSwitchAlwaysOn: boolean | null;
  /** Something other than BirdoVPN answers website names (`VpnStatus`). Home says so. */
  namesElsewhere: boolean;
  /**
   * What protects a session that could not hold the always-on block, as Rust's
   * `always-on-unavailable` said: the standard kill switch, or nothing at all.
   * It stands until the switch is turned on anew, or the session ends.
   */
  alwaysOnFallback: 'standard' | 'none' | null;
  /** The error Rust attached to the status (contract §1: non-null iff `error`). */
  vpnError: IpcError | null;
  /**
   * The error the user's own last command rejected with. Separate from
   * `vpnError` so a status reading that says nothing about errors (a pre-v2
   * backend, or a refusal that left Rust in `disconnected`) cannot erase the
   * answer to what the user just clicked. Cleared by the next command, or once
   * a tunnel is up.
   */
  commandError: IpcError | null;
  giveUp: GiveUp | null;
  liveServerId: string | null;
  /** MR-2569: who chose the live server, as Rust says (`VpnStatus.serverOrigin`). */
  liveServerOrigin: 'user' | 'automatic' | null;
  /** Fallback for resolving the live server on a backend without `server_id`. */
  liveServerName: string | null;
  liveMultiHop: LiveMultiHop | null;
  stealthActive: boolean;
  /** Asked for with Stealth Mode, and without it for the plan (`VpnStatus`). */
  stealthNotInPlan: boolean;
  connectedAt: string | null;
  /**
   * Byte counters, uptime and latency from `get_vpn_stats`, polled only while
   * the window is visible and a tunnel is up. Its own field so a 2 s counter
   * tick re-renders the stats row and nothing else.
   */
  liveStats: VpnStats | null;
  /**
   * Physical adapters whose DNS this session could not verifiably park or put
   * back. Held across every connection state on purpose: the failure that
   * matters most is an adapter left un-restored AFTER a disconnect, and clearing
   * it on disconnect would hide exactly the case it exists for.
   */
  dnsDegraded: string[];
  /** Last applied status `seq`; statuses older than this are dropped (W2-009). */
  statusSeq: number;
  pendingAction: PendingAction | null;

  /** The user's server choice (not necessarily the one the tunnel is on). */
  currentServer: Server | null;
  /**
   * The server the user last actually connected to. Persisted (currentServer is
   * not), so a cold start restores the node you always use instead of showing
   * "Choose a server" and then silently connecting you to whichever server
   * happens to sort first in the list.
   */
  lastServerId: string | null;
  /**
   * Who chose `lastServerId` (MR-2492): `automatic` when the client did (the
   * fastest server, with nothing on record; or the tray's Quick Connect
   * taking one by itself), `user` otherwise. Persisted with it. It decides
   * how far Auto-Connect may go when that server cannot be used
   * (`planUnattendedConnect`): a server the user chose never leaves its
   * country without a click.
   */
  lastServerOrigin: SelectionOrigin;

  // Servers
  servers: Server[];
  serversStatus: LoadStatus;
  /**
   * Latency per server id, kept apart from `servers` so a ping result touches
   * one map instead of re-creating every server object (and re-rendering every
   * subscriber) per probe, and so a list refresh keeps the last measurements
   * instead of blanking them (W2-023).
   */
  serverPings: Record<string, number>;
  favoriteServers: string[];

  // Usage (Limit tab)
  usage: UsageStats | null;
  usageStatus: LoadStatus;

  // Settings
  settings: AppSettings;
  settingsHydrated: boolean;
  /** The saved settings are root's and this start is not root (`loadSettings`). */
  settingsAdminOwned: boolean;
  /** Linux: the sign-in is in a file, the keyring does not answer (`loadSignInFile`). */
  signInInFile: boolean;
  /** A live `reapply_vpn_settings` is in flight (VPN Settings says so). */
  reapplying: boolean;

  /**
   * BirdoShield (D18) FLEET GATE, from `GET /api/client-config`
   * (`dnsFilteringAvailable` = the backend's `DNS_FILTERING_ENABLED`).
   *
   * Distinct from the per-device `settings.dnsFiltering` preference: this says
   * whether turning that preference on can do anything. With the gate off the
   * backend ignores the connect flag and hands out the normal resolver, so a
   * toggle that read ON would be reassurance from missing data.
   *
   * STARTS UNKNOWN (`undefined`), and is deliberately NOT persisted (see
   * `partialize`) and NOT cleared on logout — it is a property of the fleet, not
   * of the account. Owner 2026-11-13: the BirdoShield row exists ONLY while the
   * gate is known to be on (`=== true`). Off HIDES it, and so does unknown: a
   * cold start before the first answer, and a fetch that never answers (offline,
   * a 500, a 429) leaves it unknown. `useClientConfig` writes only an explicit
   * boolean, so a failed fetch or a payload without the field keeps the last
   * answer. Hiding is not clearing: `settings.dnsFiltering` is untouched.
   *
   * The connect flag follows the same gate on the Rust side, which keeps its own
   * copy from the same `get_client_config` call (`api::client::
   * dns_filtering_gate_on`, on only for an explicit `true`) and applies it on
   * every dial path, the auto-reconnect re-dial included.
   *
   * Typed `boolean | undefined`, not `boolean`, so the type carries the
   * tri-state: consumers test `=== true`, and a `!== false` that treats unknown
   * as on is a type-visible change of meaning rather than an invisible one.
   */
  dnsFilteringAvailable: boolean | undefined;
  setDnsFilteringAvailable: (available: boolean) => void;

  /**
   * `features.<PLAN>.customDns` from `GET /api/client-config` (Account API
   * contract item 40), only the plans the server gave an explicit boolean for.
   * Custom DNS is on every plan (owner decision D6), so the server sends `true`
   * for each; a plan missing here is ENABLED (`customDnsAvailable`). Like the
   * fleet gate above: a property of the service, not of the account, so it is
   * neither persisted nor cleared on logout.
   */
  customDnsByPlan: Partial<Record<PlanId, boolean>>;
  setCustomDnsByPlan: (byPlan: Partial<Record<PlanId, boolean>>) => void;

  /**
   * `plans.<PLAN>` from `GET /api/client-config` (birdo-web #708): prices,
   * currency and data cap per plan, only the plans the server gave a valid
   * entry for. The Pricing screen fills any plan missing here from
   * `FALLBACK_PLAN_PRICES` (`resolvePlanPrices`), so `{}` — the default, an
   * older web deploy, an offline start — shows the built-in prices. A property
   * of the service, not of the account: neither persisted nor cleared on
   * logout, like `customDnsByPlan`.
   */
  planPrices: Partial<Record<PlanId, PlanPrice>>;
  setPlanPrices: (byPlan: Partial<Record<PlanId, PlanPrice>>) => void;

  /**
   * MR-1517: `features.<PLAN>.{stealthMode,multiHop,portForwarding}` from
   * `GET /api/client-config`, the server's plan-gating table, only the flags it
   * gave as booleans. `planHasFeature` falls back to `FEATURE_MIN_PLAN` for
   * anything missing here, so `{}` (the default, an older deploy, an offline
   * start) gates as the built-in table does. Like `customDnsByPlan`, a property
   * of the service: neither persisted nor cleared on logout.
   */
  planGates: Partial<Record<PlanId, PlanGates>>;
  setPlanGates: (byPlan: Partial<Record<PlanId, PlanGates>>) => void;

  portForwards: PortForward[];

  /** `null` until `get_admin_status` answers, so the warning cannot flash at startup. */
  isAdmin: boolean | null;

  notice: Notice | null;

  // Network
  isOnline: boolean;

  // Window position (frameless corner anchor / draggable). Persisted.
  windowCorner: WindowCorner;

  // Deep link
  deepLinkAction: { action: string; serverId?: string } | null;
  /**
   * A birdo://connect target staged for an explicit Accept (W2 "must not be
   * broken": a link is third-party input and never moves the egress on its
   * own). Rendered by AppShell so it shows on whatever tab is open.
   */
  deepLinkConfirm: Server | null;

  // ── Navigation (NOT persisted) ─────────────────────────────────────────
  tab: TabId;
  navStack: RouteId[];

  // Actions
  setAuthenticated: (auth: boolean) => void;
  setLoading: (loading: boolean) => void;
  setUserEmail: (email: string | null) => void;
  setSessionEndedReason: (reason: SessionEndedReason | null) => void;
  /** Accept the CURRENT consent text. */
  acceptConsent: () => void;
  setAccount: (account: Partial<AccountInfo>) => void;
  setPlanStatus: (status: LoadStatus) => void;
  setIsAdmin: (admin: boolean) => void;
  /**
   * Apply a Rust status reading. Returns false when it was dropped for being
   * older than what is already on screen. Writes only the fields that changed,
   * so an idle resync re-renders nothing (W2-037).
   */
  applyVpnStatus: (status: VpnStatus) => boolean;
  /** A local mirror of a state Rust is known to have reached (no seq). */
  setConnectionState: (state: ConnectionState) => void;
  setPendingAction: (action: PendingAction | null) => void;
  setCommandError: (error: IpcError | null) => void;
  setLiveStats: (stats: VpnStats | null) => void;
  setCurrentServer: (server: Server | null) => void;
  /** `origin` defaults to `user`, the safe reading (MR-2492). */
  setLastServerId: (id: string | null, origin?: SelectionOrigin) => void;
  setServers: (servers: Server[]) => void;
  setServersStatus: (status: LoadStatus) => void;
  mergeServerPings: (pings: Record<string, number>) => void;
  toggleFavorite: (serverId: string) => void;
  setUsage: (usage: UsageStats | null, status: LoadStatus) => void;
  updateSettings: (settings: Partial<AppSettings>) => void;
  hydrateSettings: (settings: AppSettings) => void;
  setReapplying: (reapplying: boolean) => void;
  setPortForwards: (forwards: PortForward[]) => void;
  showNotice: (notice: Omit<Notice, 'id'>) => number;
  dismissNotice: (id: number) => void;
  setOnline: (online: boolean) => void;
  setWindowCorner: (corner: WindowCorner) => void;
  setDeepLinkAction: (action: { action: string; serverId?: string } | null) => void;
  setDeepLinkConfirm: (server: Server | null) => void;
  setTab: (tab: TabId) => void;
  pushRoute: (route: RouteId) => void;
  popRoute: () => void;
  logout: () => void;
}

const defaultAccount: AccountInfo = {
  email: null,
  plan: null,
  planAskedAt: null,
  accountId: null,
  maxDevices: 0,
  activeDevices: 0,
  expiresAt: null,
  bandwidthUsed: 0,
  bandwidthLimit: 0,
  status: 'unknown',
  nextBillingDate: null,
  cancelAtPeriodEnd: null,
  renews: null,
  creditDays: null,
  accessUntil: null,
  inGracePeriod: null,
  planSource: null,
  hasPassword: true,
  isAnonymous: null,
  accountNumber: null,
};

/**
 * The WireGuard ports a setting can hold. The relays accept WireGuard on UDP
 * 51820 only (all ten measured: no DNAT, nothing on a public 53), so "53" and
 * a custom port are gone; "Automatic" dials the server's endpoint, which is
 * 51820 too. Same rule in Rust (`dialable_wireguard_port`) and on Android;
 * `normalizeWireGuardPort` maps anything else to "auto".
 */
export type WireGuardPort = 'auto' | '51820';

/**
 * Persisted-state migrations, from the version the blob was written under.
 *
 * 0 → 1 (D7): `hasAcceptedConsent: boolean` becomes `acceptedConsentVersion`.
 * A `true` was given to the text that preceded versioning, version 1, so an
 * existing user sees the current text once; anything else is 0 (never
 * accepted). The rest of the blob is untouched: `merge` lays the settings over
 * the defaults as before.
 *
 * 1 → 2 (WIN-FIX-3): a WireGuard port of "53" or a custom number, which no
 * relay answers, becomes "auto".
 */
export function migratePersistedState(persisted: unknown, fromVersion: number): unknown {
  const p: Record<string, unknown> =
    typeof persisted === 'object' && persisted !== null ? { ...(persisted as Record<string, unknown>) } : {};
  if (fromVersion < 1) {
    p.acceptedConsentVersion = p.hasAcceptedConsent === true ? 1 : 0;
    delete p.hasAcceptedConsent;
  }
  if (fromVersion < 2 && typeof p.settings === 'object' && p.settings !== null) {
    const settings = p.settings as Record<string, unknown>;
    if ('wireGuardPort' in settings) {
      p.settings = { ...settings, wireGuardPort: normalizeWireGuardPort(settings.wireGuardPort) };
    }
  }
  return p;
}

export const defaultSettings: AppSettings = {
  killSwitchEnabled: true,
  autoConnect: false,
  autostart: false,
  startMinimized: false,
  notifications: true,
  showIpInNotification: false,
  showLocationInNotification: false,
  preferredServerId: null,
  preferredServerCountry: null,
  splitTunnelingEnabled: false,
  splitTunnelApps: [],
  customDns: null,
  customDnsEnabled: false,
  protocol: 'wireguard',
  localNetworkSharing: false,
  wireGuardPort: 'auto',
  wireGuardMtu: 0,
  multiHopEnabled: false,
  multiHopEntryNodeId: null,
  multiHopExitNodeId: null,
  stealthMode: false,
  // BirdoShield is opt-in — matches the Rust `AppSettings::default()`.
  dnsFiltering: false,
  // Post-quantum protection (BirdoPQ / ML-KEM-1024) is ON by default for all
  // users — available on every plan, negligible overhead. Matches the Rust
  // `AppSettings::default()` so a fresh install agrees on both sides.
  quantumProtection: true,
  // Matches the Rust `default_true` serde default for lockdown_mode.
  lockdownMode: true,
  // The on-device log is on — matches the Rust `AppSettings::default()`.
  fileLoggingEnabled: true,
};

/** The session's connection fields, as they are with no tunnel and no reading. */
const idleConnection = {
  connectionState: 'disconnected' as ConnectionState,
  vpnPhase: null,
  reconnectAttempt: null,
  reconnectMax: null,
  killSwitchBlocking: false,
  killSwitchEnding: false,
  killSwitchLifted: false,
  killSwitchAlwaysOn: null as boolean | null,
  namesElsewhere: false,
  alwaysOnFallback: null as 'standard' | 'none' | null,
  vpnError: null,
  commandError: null,
  giveUp: null,
  liveServerId: null,
  liveServerOrigin: null,
  liveServerName: null,
  liveMultiHop: null,
  stealthActive: false,
  stealthNotInPlan: false,
  connectedAt: null,
  liveStats: null,
  pendingAction: null,
};

const sameStrings = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((v, i) => v === b[i]);

const sameError = (a: IpcError | null, b: IpcError | null) =>
  a === b || (!!a && !!b && a.code === b.code && a.message === b.message);

const sameRoute = (a: LiveMultiHop | null, b: LiveMultiHop | null) =>
  a === b || (!!a && !!b && a.entryId === b.entryId && a.exitId === b.exitId);

let noticeSeq = 0;

/** The store's state, for helpers that take a snapshot (selectors, tests). */
export type AppStateSnapshot = AppState;

export const useAppStore = create<AppState>()(
  persist(
    (set, get) => ({
      isAuthenticated: false,
      isLoading: false,
      userEmail: null,
      sessionEndedReason: null,
      vpnEndedWithSignIn: null,
      stillBilling: null,
      acceptedConsentVersion: 0,
      isOnline: true,
      account: { ...defaultAccount },
      planStatus: 'idle',

      ...idleConnection,
      dnsDegraded: [],
      statusSeq: -1,

      currentServer: null,
      lastServerId: null,
      lastServerOrigin: 'user',
      servers: [],
      serversStatus: 'idle',
      serverPings: {},
      favoriteServers: [],
      usage: null,
      usageStatus: 'idle',

      settings: { ...defaultSettings },
      settingsHydrated: false,
      settingsAdminOwned: false,
      signInInFile: false,
      reapplying: false,

      // See the AppState doc comment: unknown until the server says (owner
      // 2026-11-13: the BirdoShield row is hidden until the gate is known on).
      dnsFilteringAvailable: undefined,
      setDnsFilteringAvailable: (dnsFilteringAvailable) => set({ dnsFilteringAvailable }),
      customDnsByPlan: {},
      setCustomDnsByPlan: (customDnsByPlan) => set({ customDnsByPlan }),
      planPrices: {},
      setPlanPrices: (planPrices) => set({ planPrices }),
      planGates: {},
      setPlanGates: (planGates) => set({ planGates }),

      portForwards: [],
      isAdmin: null,
      notice: null,
      windowCorner: 'bottom-left' as WindowCorner,
      deepLinkAction: null,
      deepLinkConfirm: null,
      tab: 'home' as TabId,
      navStack: [],

      setAuthenticated: (auth) => set({ isAuthenticated: auth }),
      setLoading: (loading) => set({ isLoading: loading }),
      setUserEmail: (email) => set({ userEmail: email }),
      // Null is the next sign-in, and what ended with the last one goes with it.
      setSessionEndedReason: (sessionEndedReason) =>
        set({ sessionEndedReason, ...(sessionEndedReason === null ? { vpnEndedWithSignIn: null } : {}) }),
      acceptConsent: () => set({ acceptedConsentVersion: CONSENT_VERSION }),
      setAccount: (partial) => set((state) => ({ account: { ...state.account, ...partial } })),
      setPlanStatus: (planStatus) => set({ planStatus }),
      setIsAdmin: (admin) => set({ isAdmin: admin }),

      applyVpnStatus: (st) => {
        const s = get();
        // Contract §1: drop anything older than what is already applied. An
        // EQUAL seq is the same state re-read (a resync), so it is applied —
        // it can only refresh fields, never move the state backwards.
        if (st.seq !== null && st.seq < s.statusSeq) return false;

        const patch: Partial<AppState> = {};
        if (st.seq !== null && st.seq !== s.statusSeq) patch.statusSeq = st.seq;
        if (st.state !== s.connectionState) patch.connectionState = st.state;
        if (st.phase !== s.vpnPhase) patch.vpnPhase = st.phase;
        if (st.reconnectAttempt !== s.reconnectAttempt) patch.reconnectAttempt = st.reconnectAttempt;
        if (st.reconnectMax !== s.reconnectMax) patch.reconnectMax = st.reconnectMax;
        if (st.killSwitchBlocking !== s.killSwitchBlocking) patch.killSwitchBlocking = st.killSwitchBlocking;
        if (st.killSwitchEnding !== s.killSwitchEnding) patch.killSwitchEnding = st.killSwitchEnding;
        if (st.killSwitchLifted !== s.killSwitchLifted) patch.killSwitchLifted = st.killSwitchLifted;
        if (st.killSwitchAlwaysOn !== s.killSwitchAlwaysOn) patch.killSwitchAlwaysOn = st.killSwitchAlwaysOn;
        if (st.namesElsewhere !== s.namesElsewhere) patch.namesElsewhere = st.namesElsewhere;
        if (st.state === 'disconnected' && s.alwaysOnFallback) patch.alwaysOnFallback = null;
        if (st.serverId !== s.liveServerId) patch.liveServerId = st.serverId;
        if (st.serverOrigin !== s.liveServerOrigin) patch.liveServerOrigin = st.serverOrigin;
        if (st.serverName !== s.liveServerName) patch.liveServerName = st.serverName;
        if (!sameRoute(st.multiHop, s.liveMultiHop)) patch.liveMultiHop = st.multiHop;
        if (st.stealthActive !== s.stealthActive) patch.stealthActive = st.stealthActive;
        if (st.stealthNotInPlan !== s.stealthNotInPlan) patch.stealthNotInPlan = st.stealthNotInPlan;
        if (st.connectedAt !== s.connectedAt) patch.connectedAt = st.connectedAt;
        if (st.dnsDegraded !== undefined && !sameStrings(st.dnsDegraded, s.dnsDegraded)) {
          patch.dnsDegraded = st.dnsDegraded;
        }

        // `undefined` = a pre-v2 backend that does not send the field: it
        // says nothing about errors, so it changes nothing.
        if (st.error !== undefined && !sameError(st.error, s.vpnError)) patch.vpnError = st.error;
        if (st.state === 'connected' && s.commandError) patch.commandError = null;

        // Auto-reconnect gave up: Rust marks the final status itself
        // (REVIEW-WIN-009). Inferring it from a `reconnecting → error`
        // transition missed every give-up whose intermediate status was
        // coalesced away (a breaker trip arrives as `connected → error`).
        const giveUp: GiveUp | null =
          st.state === 'error' && st.gaveUp
            ? { kind: giveUpKind(st.error ?? null), attempts: st.gaveUp.attempts }
            : null;
        if (giveUp?.kind !== s.giveUp?.kind || giveUp?.attempts !== s.giveUp?.attempts) {
          patch.giveUp = giveUp;
        }

        if (Object.keys(patch).length > 0) set(patch);
        return true;
      },
      setConnectionState: (connectionState) =>
        set({
          connectionState,
          ...(connectionState !== 'error'
            ? { vpnError: null, commandError: null, giveUp: null, killSwitchEnding: false, killSwitchLifted: false }
            : {}),
          ...(connectionState === 'disconnected' ? { killSwitchBlocking: false } : {}),
        }),
      setPendingAction: (pendingAction) => set({ pendingAction }),
      setCommandError: (commandError) => set({ commandError }),
      setLiveStats: (liveStats) => set({ liveStats }),
      setCurrentServer: (currentServer) => set({ currentServer }),
      setLastServerId: (lastServerId, lastServerOrigin = 'user') => set({ lastServerId, lastServerOrigin }),

      setServers: (servers) => set({ servers }),
      setServersStatus: (serversStatus) => set({ serversStatus }),
      mergeServerPings: (pings) =>
        set((state) => ({ serverPings: { ...state.serverPings, ...pings } })),
      toggleFavorite: (serverId) => {
        const favorites = get().favoriteServers;
        set({
          favoriteServers: favorites.includes(serverId)
            ? favorites.filter((id) => id !== serverId)
            : [...favorites, serverId],
        });
      },
      setUsage: (usage, usageStatus) => set({ usage, usageStatus }),

      updateSettings: (partial) =>
        set((state) => ({ settings: { ...state.settings, ...partial } })),
      hydrateSettings: (s) =>
        set((state) => ({
          // Keep frontend-only preferences that the Rust backend doesn't
          // round-trip; merge the Rust-owned fields on top of defaults + the
          // current (localStorage) state.
          settings: {
            ...defaultSettings,
            ...s,
            // These come back as `false` from settingsFromRust (the Rust
            // backend doesn't store them) — re-apply the live localStorage
            // value so the user's choice survives a get_settings hydrate.
            showIpInNotification: state.settings.showIpInNotification,
            showLocationInNotification: state.settings.showLocationInNotification,
            // Rust sends `custom_dns: null` while Custom DNS is switched off;
            // the addresses the user entered live here (see AppSettings).
            customDns: s.customDns ?? state.settings.customDns,
          },
          settingsHydrated: true,
        })),
      setReapplying: (reapplying) => set({ reapplying }),
      setPortForwards: (forwards) => set({ portForwards: forwards }),

      showNotice: (notice) => {
        const id = ++noticeSeq;
        set({ notice: { ...notice, id } });
        return id;
      },
      dismissNotice: (id) => {
        if (get().notice?.id === id) set({ notice: null });
      },

      setOnline: (online) => set({ isOnline: online }),
      setWindowCorner: (windowCorner) => set({ windowCorner }),
      setDeepLinkAction: (action) => set({ deepLinkAction: action }),
      setDeepLinkConfirm: (deepLinkConfirm) => set({ deepLinkConfirm }),

      setTab: (tab) => set({ tab, navStack: [] }),
      pushRoute: (route) => set((state) => ({ navStack: [...state.navStack, route] })),
      popRoute: () => set((state) => ({ navStack: state.navStack.slice(0, -1) })),

      logout: () => {
        sessionEnded();
        set((state) => ({
          isAuthenticated: false,
          userEmail: null,
          account: { ...defaultAccount },
          planStatus: 'idle',
          ...idleConnection,
          currentServer: null,
          // Cleared on logout: the next account to sign in on this machine must
          // not inherit the previous user's server choice, Multi-Hop route,
          // server access or usage. Rust forgets the same at its own account
          // boundaries (sign-out, deletion, an expired session — REVIEW-WIN-007,
          // REVIEW-WIN2-023).
          lastServerId: null,
          lastServerOrigin: 'user',
          settings: {
            ...state.settings,
            preferredServerId: null,
            preferredServerCountry: null,
            multiHopEnabled: false,
            multiHopEntryNodeId: null,
            multiHopExitNodeId: null,
          },
          // The next session waits for ITS settings load: writers gated on
          // hydration (the preferred-server mirror) would otherwise save this
          // session's copy over Rust's before the next one has read it.
          settingsHydrated: false,
          servers: [],
          serversStatus: 'idle',
          serverPings: {},
          usage: null,
          usageStatus: 'idle',
          portForwards: [],
          notice: null,
          deepLinkConfirm: null,
          // Reset navigation so a logged-out user doesn't return to a stale
          // deep screen (settings/server list) on next login.
          tab: 'home' as TabId,
          navStack: [],
        }));
      },
    }),
    {
      name: 'birdo-vpn-storage',
      // SECURITY: Only non-sensitive preferences persisted in localStorage.
      // Auth tokens and VPN keys remain in Rust-side native secure storage.
      partialize: (state) => ({
        favoriteServers: state.favoriteServers,
        lastServerId: state.lastServerId,
        lastServerOrigin: state.lastServerOrigin,
        settings: state.settings,
        acceptedConsentVersion: state.acceptedConsentVersion,
        windowCorner: state.windowCorner,
      }),
      // 1: the consent boolean became a version (D7); 2: the dead WireGuard
      // ports became "auto" (WIN-FIX-3). See migratePersistedState.
      version: 2,
      migrate: migratePersistedState,
      // The default merge is shallow, so a settings object saved by an older
      // build would REPLACE the defaults wholesale and leave any field added
      // since (customDnsEnabled) undefined. Merge it over the defaults instead,
      // and carry an existing Custom DNS list over as "on" — before the switch
      // existed, a non-empty list was the only way the feature could be on.
      merge: (persisted, current) => {
        const p = (persisted ?? {}) as Partial<AppState>;
        const saved = (p.settings ?? {}) as Partial<AppSettings>;
        const settings: AppSettings = {
          ...current.settings,
          ...saved,
          customDnsEnabled:
            saved.customDnsEnabled ?? (Array.isArray(saved.customDns) && saved.customDns.length > 0),
        };
        // MR-2492: anything but a recorded `automatic` reads as the user's
        // choice, including a server saved before the origin was.
        const lastServerOrigin: SelectionOrigin = p.lastServerOrigin === 'automatic' ? 'automatic' : 'user';
        return { ...current, ...p, settings, lastServerOrigin };
      },
    },
  ),
);
