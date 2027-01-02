/**
 * The session controller (W2-001, W2-002, W2-003, W2-006, W2-009).
 *
 * Everything that watches or drives the VPN used to live in Dashboard, which
 * unmounts on every tab switch and under the biometric cover and the update
 * wall. These tests drive the REAL controller against a scripted Rust side
 * (invoke + emitted events) and the real store:
 *
 *  - Rust pushes `vpn-status-changed`; a slower `get_vpn_status` resync that
 *    read an OLDER state (lower `seq`) must never undo it;
 *  - with no events at all, the low-rate resync still catches up;
 *  - `session-expired` (and a command failing with `session_expired`) routes
 *    to Login with a reason;
 *  - tray Disconnect acts in `reconnecting` (it used to act only in
 *    `connected`), tray Quick Connect dials the user's own server;
 *  - Auto-Connect runs once per session, to the user's server, and never
 *    takes a server the user chose out of its country (MR-2492);
 *  - and the controller keeps working under the biometric cover (App-level).
 *
 * Run: npx vitest run src/__tests__/SessionController.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, waitFor, act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { SessionEndListener, showDeviceNotice, VpnSessionController, RESYNC_INTERVAL_MS } from '@/session/controller';
import { useAppStore, defaultSettings, type Server } from '@/store/app-store';
import { resetSessionData } from '@/session/session-data';
import { signOut } from '@/session/session';
import {
  ALWAYS_ON_FALLBACK_COPY,
  forgetKillSwitchChoices,
  KILL_SWITCH_OFF_THIS_CONNECTION_COPY,
  persistSettings,
  setKillSwitch,
} from '@/session/settings-persist';
import { CONSENT_VERSION } from '@/lib/consent';
import { MULTI_HOP_EXIT_CHANGE_COPY, SERVER_UNREACHABLE_COPY } from '@/lib/errors';
import { NoticeHost, NOTICE_LONG_MS, NOTICE_MS } from '@/components/NoticeHost';
import {
  connectMultiHop,
  connectToServer,
  switchToServer,
  RESUME_AFTER_FAILED_UPDATE_COPY,
  RESUME_AFTER_UPDATE_COPY,
  RESUME_ROUTE_GONE_COPY,
  RESUME_SERVER_GONE_COPY,
  UPDATE_NOT_INSTALLED_COPY,
  UPDATE_NOT_INSTALLED_LEAD,
} from '@/session/vpn-actions';
import { UNATTENDED_CONNECT_HELD_COPY } from '@/session/consent-sync';
import { setHiddenToTray } from '@/session/window-visible';

vi.mock('@tauri-apps/api/core');

// A scripted Tauri event bus: the test emits exactly what Rust would.
const handlers = new Map<string, Set<(e: { payload: unknown }) => void>>();
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    if (!handlers.has(name)) handlers.set(name, new Set());
    handlers.get(name)!.add(cb);
    return () => handlers.get(name)?.delete(cb);
  }),
}));
function emit(name: string, payload?: unknown) {
  act(() => {
    handlers.get(name)?.forEach((cb) => cb({ payload }));
  });
}

const sendNotification = vi.fn();
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(true),
  requestPermission: vi.fn().mockResolvedValue('granted'),
  sendNotification: (...args: unknown[]) => sendNotification(...args),
}));

const mockedInvoke = vi.mocked(invoke);

const server = (id: string, load: number, extra: Partial<Server> = {}) => ({
  id,
  name: `Node ${id}`,
  country: 'Germany',
  countryCode: 'DE',
  city: 'Frankfurt',
  load,
  isOnline: true,
  accessible: true,
  ...extra,
});

/** What `get_vpn_status` answers; tests reassign it. */
let status: Record<string, unknown>;
let rustSettings: Record<string, unknown>;
let servers: unknown[];

beforeEach(() => {
  handlers.clear();
  sendNotification.mockClear();
  resetSessionData();
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    sessionEndedReason: null,
    statusSeq: -1,
    settings: { ...defaultSettings, notifications: true },
    settingsHydrated: false,
    lastServerId: null,
    // The controller is mounted only past the consent screen (App).
    acceptedConsentVersion: CONSENT_VERSION,
  });
  status = { state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null };
  rustSettings = { auto_connect: false, killswitch_enabled: true, lockdown_mode: true };
  servers = [server('a', 50), server('b', 10), server('c', 30)];
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
    switch (cmd) {
      case 'get_vpn_status':
        return status;
      case 'get_vpn_stats':
        return { bytes_in: 0, bytes_out: 0, uptime_seconds: 0, current_latency_ms: null };
      case 'get_settings':
        return rustSettings;
      case 'get_servers':
        return servers;
      case 'get_subscription_status':
        return { plan: 'OPERATIVE', status: 'active' };
      case 'get_admin_status':
        return true;
      // Rust's consent record answers what it holds now (MR-1607).
      case 'record_consent':
        return (args as { version: number }).version;
      default:
        return undefined;
    }
  });
});

afterEach(() => {
  vi.useRealTimers();
});

const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);

describe('status sync: Rust events first, resync as the fallback', () => {
  it('applies a pushed status and ignores an older resync that arrives after it (W2-009)', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));

    emit('vpn-status-changed', { state: 'connected', seq: 5, kill_switch_blocking: false, error: null });
    expect(useAppStore.getState().connectionState).toBe('connected');

    // A resync whose read happened before that change (seq 4) lands late.
    status = { state: 'connecting', seq: 4, kill_switch_blocking: false, error: null };
    emit('app-shown');
    await waitFor(() => expect(callsTo('get_vpn_status').length).toBeGreaterThanOrEqual(2));
    await act(async () => {});
    expect(useAppStore.getState().connectionState).toBe('connected');
    expect(useAppStore.getState().statusSeq).toBe(5);
  });

  it('with no events at all, the periodic resync still catches up', async () => {
    vi.useFakeTimers();
    render(<VpnSessionController />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(useAppStore.getState().connectionState).toBe('disconnected');

    status = { state: 'reconnecting', seq: 2, kill_switch_blocking: true, error: null };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(RESYNC_INTERVAL_MS);
    });
    expect(useAppStore.getState().connectionState).toBe('reconnecting');
    expect(useAppStore.getState().killSwitchBlocking).toBe(true);
  });

  it('notifies from Rust transitions with no Connect screen mounted (the tray-resident case)', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, server_id: 'b', error: null });
    emit('vpn-status-changed', { state: 'reconnecting', seq: 3, server_id: 'b', error: null });
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Reconnecting…' }),
      ),
    );
  });

  /** The notifications of one connection that comes up out of `before`. */
  const told = async (before: string, stealthMode: boolean, stealth_not_in_plan: boolean) => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    act(() => useAppStore.setState((s) => ({ settings: { ...s.settings, stealthMode } })));
    emit('vpn-status-changed', { state: before, seq: 2, server_id: 'b', error: null });
    emit('vpn-status-changed', { state: 'connected', seq: 3, server_id: 'b', stealth_not_in_plan, error: null });
    return sendNotification.mock.calls.map(([notification]) => notification);
  };

  it.each([
    ['a reconnect', 'reconnecting'],
    ['a connect nobody is looking at', 'connecting'],
  ])('%s without the Stealth Mode that is switched on is not called "Protected" (MR-3542)', async (_what, before) => {
    expect(await told(before, true, true)).toEqual([
      {
        title: 'Connected without Stealth Mode',
        body: "Stealth Mode isn't included in your plan, so this connection isn't disguised.",
      },
    ]);
  });

  it.each([
    ['the connection has it', true, false],
    ['the switch is off', false, true],
  ])('a reconnect is "Protected" as before when %s', async (_when, stealthMode, notInPlan) => {
    expect((await told('reconnecting', stealthMode, notInPlan)).map((n) => n.title)).toEqual(['Protected']);
  });
});

describe('give-up (REVIEW-WIN-009)', () => {
  it.each([
    ['its block goes', { killSwitchLifted: true }, 'Traffic is no longer being blocked.'],
    [
      'the always-on block stays',
      { killSwitchBlocking: true },
      'The kill switch is still blocking traffic; click Disconnect to restore your connection.',
    ],
  ])('a give-up that reaches the UI as connected → error still says reconnecting stopped (%s)', async (_, block, said) => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, server_id: 'b', error: null });
    // The breaker trip's `reconnecting` (seq 3) was coalesced away.
    emit('vpn-status-changed', {
      state: 'error',
      seq: 4,
      ...block,
      gaveUp: { attempts: 0 },
      error: { code: 'adapter_failed', message: '', retryable: true, retry_after_secs: null },
    });
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Connection error',
          body: expect.stringContaining(`BirdoVPN stopped reconnecting. ${said} `),
        }),
      ),
    );
  });

  it('the notification names a cause that another location cannot change', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, server_id: 'b', error: null });
    emit('vpn-status-changed', {
      state: 'error',
      seq: 3,
      gaveUp: { attempts: 10 },
      error: { code: 'address_blocked', message: '', retryable: true, retry_after_secs: null },
    });
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Connection error',
          body: expect.stringMatching(/stopped reconnecting after 10 attempts\..*or use a different network\.$/),
        }),
      ),
    );
  });
});

describe('session expiry (W2-006, contract §3.3)', () => {
  it('the session-expired event routes to Login and says why', async () => {
    render(<SessionEndListener />);
    emit('session-expired', { reason: 'revoked' });
    expect(useAppStore.getState().isAuthenticated).toBe(false);
    expect(useAppStore.getState().sessionEndedReason).toBe('revoked');
  });

  it('a command rejecting with session_expired does the same', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_subscription_status') {
        throw { code: 'session_expired', message: 'Refresh rejected', retryable: false, retry_after_secs: null };
      }
      if (cmd === 'get_vpn_status') return status;
      return undefined;
    });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().isAuthenticated).toBe(false));
    expect(useAppStore.getState().sessionEndedReason).toBe('expired');
    // REVIEW-WIN-012: and Rust is told, so no tunnel or reconnect loop
    // outlives the session behind the Login screen. Once, however many
    // commands fail the same way.
    expect(callsTo('end_expired_session')).toHaveLength(1);
  });

  it('the session-expired EVENT does not echo back to Rust (Rust already ended it)', async () => {
    render(<SessionEndListener />);
    emit('session-expired', { reason: 'expired' });
    expect(useAppStore.getState().isAuthenticated).toBe(false);
    expect(callsTo('end_expired_session')).toHaveLength(0);
  });
});

describe('tray actions run in Rust (W1-023, W2-003)', () => {
  // Rust performs tray Quick Connect / Disconnect itself so they work with the
  // window hidden; the events are notifications only. Acting on them here as
  // well dialled twice (a wasted key and /vpn/connect per click).
  it('does not act on tray events, in any state', async () => {
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    emit('vpn-status-changed', { state: 'reconnecting', seq: 9, kill_switch_blocking: true, error: null });
    emit('tray-disconnect');
    emit('vpn-status-changed', { state: 'error', seq: 10, error: { code: 'server_unreachable', message: '' } });
    emit('tray-quick-connect');
    await new Promise((r) => setTimeout(r, 50));
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it("mirrors the user's server into preferred_server_id so the tray dials it", async () => {
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() =>
      expect(callsTo('save_settings').some(([, a]) =>
        (a as { settings: { preferred_server_id: string | null } }).settings.preferred_server_id === 'c')).toBe(true),
    );
  });

  it("never writes settings before Rust's copy has loaded (it would replace them with defaults)", async () => {
    let releaseSettings: (v: unknown) => void = () => {};
    const settingsLoaded = new Promise((r) => { releaseSettings = r; });
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === 'get_settings') { await settingsLoaded; return rustSettings; }
      return base(cmd, args);
    });
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await new Promise((r) => setTimeout(r, 50));
    expect(callsTo('save_settings')).toHaveLength(0);
    releaseSettings(undefined);
    await waitFor(() => expect(callsTo('save_settings').length).toBeGreaterThan(0));
  });

  it("the next account's session waits for its own settings before mirroring (REVIEW-WIN-007)", async () => {
    // Session one was hydrated; signing out must not carry that over.
    useAppStore.setState({ settingsHydrated: true, lastServerId: 'c' });
    useAppStore.getState().logout();
    useAppStore.setState({ isAuthenticated: true });

    let releaseSettings: (v: unknown) => void = () => {};
    const settingsLoaded = new Promise((r) => { releaseSettings = r; });
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === 'get_settings') { await settingsLoaded; return rustSettings; }
      return base(cmd, args);
    });
    // The new user picks a server before their settings have loaded.
    useAppStore.setState({ lastServerId: 'a' });
    render(<VpnSessionController />);
    await new Promise((r) => setTimeout(r, 50));
    expect(callsTo('save_settings')).toHaveLength(0);
    releaseSettings(undefined);
    await waitFor(() =>
      expect(callsTo('save_settings').some(([, a]) =>
        (a as { settings: { preferred_server_id: string | null } }).settings.preferred_server_id === 'a')).toBe(true),
    );
  });

  // MR-2513: the tray's Quick Connect stays in the country of a server the
  // user chose, so its country is mirrored with it; a server the client chose
  // may go anywhere, so it carries none.
  const savedWith = (id: string, country: string | null) =>
    callsTo('save_settings').some(([, a]) => {
      const s = (a as { settings: { preferred_server_id: string | null; preferred_server_country?: string | null } })
        .settings;
      return s.preferred_server_id === id && s.preferred_server_country === country;
    });

  it("mirrors the country of the user's server with it (MR-2513)", async () => {
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() => expect(savedWith('c', 'DE')).toBe(true));
  });

  it('mirrors no country for a server the client chose (MR-2513)', async () => {
    useAppStore.setState({ lastServerId: 'c', lastServerOrigin: 'automatic' });
    render(<VpnSessionController />);
    await waitFor(() => expect(savedWith('c', null)).toBe(true));
    expect(callsTo('save_settings').some(([, a]) =>
      (a as { settings: { preferred_server_country?: string | null } }).settings.preferred_server_country === 'DE'))
      .toBe(false);
  });

  it('adds the country to a server saved before it was recorded, once (MR-2513 migration)', async () => {
    rustSettings = { ...rustSettings, preferred_server_id: 'c' };
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() => expect(savedWith('c', 'DE')).toBe(true));
    await new Promise((r) => setTimeout(r, 50));
    expect(callsTo('save_settings')).toHaveLength(1);
  });

  it('does not rewrite settings when Rust already has the same server', async () => {
    rustSettings = { ...rustSettings, preferred_server_id: 'c', preferred_server_country: 'DE' };
    useAppStore.setState({ lastServerId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    await new Promise((r) => setTimeout(r, 50));
    expect(callsTo('save_settings')).toHaveLength(0);
  });
});

describe('Auto-Connect (W2-002)', () => {
  it('connects once per session, to the user\'s server rather than the least-loaded node', async () => {
    rustSettings = { ...rustSettings, auto_connect: true };
    useAppStore.setState({ lastServerId: 'a' });
    const { rerender } = render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'a', origin: 'user' }]]));
    expect(callsTo('quick_connect')).toHaveLength(0);

    // The tunnel drops back to disconnected and the app re-renders (the old
    // Dashboard re-ran auto-connect on every return to the Connect tab).
    emit('vpn-status-changed', { state: 'disconnected', seq: 50, error: null });
    rerender(<VpnSessionController />);
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(1);
  });

  it('without a remembered server, picks the fastest (lowest load), the Rust/iOS rule', async () => {
    rustSettings = { ...rustSettings, auto_connect: true };
    render(<VpnSessionController />);
    // MR-2390: the client's own pick says so; the user's server above does not.
    await waitFor(() =>
      expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'b', origin: 'automatic' }]]),
    );
  });

  // Round 7 (N3): a start-up that could not verify the file leaves the
  // settings unloaded; a save that lands later marks them loaded (24dc7f2).
  // By then the user may have connected and disconnected on purpose.
  it('a mid-run load of the settings never auto-connects after a connect or a disconnect (round 7, N3)', async () => {
    mockedInvoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case 'get_vpn_status':
          return status;
        case 'get_settings':
          throw { code: 'settings_unverified', message: 'unverified', retryable: true, retry_after_secs: null };
        case 'get_servers':
          return servers;
        default:
          return undefined;
      }
    });
    useAppStore.setState({ settings: { ...defaultSettings, autoConnect: true } });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    expect(useAppStore.getState().settingsHydrated).toBe(false);
    emit('vpn-status-changed', { state: 'connected', seq: 10, error: null });
    emit('vpn-status-changed', { state: 'disconnected', seq: 11, error: null });
    await act(async () => {});
    act(() => useAppStore.setState({ settingsHydrated: true }));
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('stays off when the setting is off', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  // MR-1607: Rust keeps its own record of the consent accepted, which the
  // tray asks. Auto-Connect writes it from the store first — so an install
  // that accepted this text in an earlier build is not held back — and dials
  // only once Rust holds the current version.
  it("dials only after Rust's consent record holds the current text", async () => {
    rustSettings = { ...rustSettings, auto_connect: true };
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toHaveLength(1));
    expect(callsTo('record_consent')).toEqual([['record_consent', { version: CONSENT_VERSION }]]);
    const order = mockedInvoke.mock.calls.map(([c]) => c);
    expect(order.indexOf('record_consent')).toBeLessThan(order.indexOf('connect_vpn'));
  });

  it('a consent record Rust cannot write holds Auto-Connect back, and says so', async () => {
    rustSettings = { ...rustSettings, auto_connect: true };
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'record_consent') throw { code: 'unknown', message: 'disk full', retryable: true };
      return scripted?.(cmd, args, options);
    });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(UNATTENDED_CONNECT_HELD_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('a Rust record still older than this text holds it back too', async () => {
    rustSettings = { ...rustSettings, auto_connect: true };
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) =>
      cmd === 'record_consent' ? CONSENT_VERSION - 1 : scripted?.(cmd, args, options),
    );
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(UNATTENDED_CONNECT_HELD_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  it('with nothing to dial, nothing is said about consent', async () => {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'record_consent') throw { code: 'unknown', message: 'disk full', retryable: true };
      return scripted?.(cmd, args, options);
    });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('take_update_resume')).toHaveLength(1));
    await act(async () => {});
    expect(callsTo('record_consent')).toHaveLength(0);
    expect(useAppStore.getState().notice).toBeNull();
  });
});

/**
 * MR-2492 [RETRY-RULE-PARITY]. The owner's rule for every client (2026-11-19,
 * MR-2212 Q2 + Q6; iOS: Mobile #645, `RelayRetry.swift`): a server the CLIENT
 * chose may move to another country, once; a location the USER chose never
 * leaves its country without a click. Auto-Connect is the one desktop dial
 * with no click that can land on a server other than the one on record: at
 * launch, when that server is offline, out of the plan or gone. It used to
 * fall back to the fastest server in any country.
 */
describe("Auto-Connect keeps the user's server in its country (MR-2492)", () => {
  const HELD_COPY =
    "Your server isn't available now, and BirdoVPN doesn't move you to another country by itself. " +
    'Choose a server to connect.';

  /** One server per city, as the fleet is; the United States has two. */
  const fleet = () => [
    server('fra', 10, { country: 'Germany', countryCode: 'DE', city: 'Frankfurt' }),
    server('ams', 30, { country: 'Netherlands', countryCode: 'NL', city: 'Amsterdam' }),
    server('sto', 20, { country: 'Sweden', countryCode: 'SE', city: 'Stockholm' }),
    server('nyc', 15, { country: 'United States', countryCode: 'US', city: 'New York' }),
    server('lax', 40, { country: 'United States', countryCode: 'US', city: 'Los Angeles' }),
    server('yyz', 55, { country: 'Canada', countryCode: 'CA', city: 'Toronto' }),
  ];
  const fleetWith = (id: string, patch: Record<string, unknown>) =>
    fleet().map((s) => (s.id === id ? { ...s, ...patch } : s));

  /** A new start of the app: what is persisted stays, the rest starts over. */
  function relaunch() {
    useAppStore.setState({
      connectionState: 'disconnected',
      liveServerId: null,
      liveServerOrigin: null,
      liveServerName: null,
      statusSeq: -1,
      pendingAction: null,
      currentServer: null,
      servers: [],
      serversStatus: 'idle',
      settingsHydrated: false,
      notice: null,
    });
    status = { state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null };
    mockedInvoke.mockClear();
  }

  beforeEach(() => {
    rustSettings = { ...rustSettings, auto_connect: true };
    servers = fleet();
  });

  it.each<[string, Record<string, unknown>]>([
    ['is offline', { isOnline: false }],
    ['is out of the plan', { accessible: false }],
  ])("the user's server %s and its country has no other: no other country, and the user is told", async (_, patch) => {
    servers = fleetWith('fra', patch);
    useAppStore.setState({ lastServerId: 'fra' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(HELD_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('a server gone from the list is not replaced either: its country is unknown', async () => {
    useAppStore.setState({ lastServerId: 'retired' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(HELD_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('it may move within its country: the same city first', async () => {
    servers = [
      server('fra', 10, { countryCode: 'DE', city: 'Frankfurt', isOnline: false }),
      server('fra2', 80, { countryCode: 'DE', city: 'Frankfurt' }),
      server('ber', 0, { countryCode: 'DE', city: 'Berlin' }),
      server('ams', 0, { countryCode: 'NL', city: 'Amsterdam' }),
    ];
    useAppStore.setState({ lastServerId: 'fra' });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'fra2', origin: 'user' }]]));
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('then another server in its country, never an emptier one abroad', async () => {
    servers = fleetWith('nyc', { isOnline: false }).map((s) => (s.id === 'yyz' ? { ...s, load: 0 } : s));
    useAppStore.setState({ lastServerId: 'nyc' });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'lax', origin: 'user' }]]));
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it("with no server list (the fetch failed), the user's server is dialled as recorded, never quick_connect", async () => {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'get_servers') throw { code: 'network_offline', message: 'offline', retryable: true };
      return scripted?.(cmd, args, options);
    });
    useAppStore.setState({ lastServerId: 'fra' });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'fra', origin: 'user' }]]));
    expect(useAppStore.getState().servers).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('with no server list and no server on record, Rust picks (quick_connect), as before', async () => {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'get_servers') throw { code: 'network_offline', message: 'offline', retryable: true };
      return scripted?.(cmd, args, options);
    });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('quick_connect')).toHaveLength(1));
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  // The other half of the rule: the client's own pick may still move.
  it("the client's own pick (no server on record) may move to another country at the next launch", async () => {
    const first = render(<VpnSessionController />);
    // Nothing on record: Auto-Connect takes the fastest server.
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'fra', origin: 'automatic' }]]));
    await waitFor(() => expect(useAppStore.getState().lastServerId).toBe('fra'));
    first.unmount();

    // Frankfurt is offline at the next start, and Germany has no other server.
    relaunch();
    servers = fleetWith('fra', { isOnline: false });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'nyc', origin: 'automatic' }]]));
    expect(useAppStore.getState().notice?.text).not.toBe(HELD_COPY);
  });

  it("a server the tray's Quick Connect chose by itself counts as the client's pick", async () => {
    rustSettings = { ...rustSettings, auto_connect: false };
    useAppStore.setState({ lastServerId: 'fra' });
    const first = render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    // Rust's Quick Connect found Frankfurt unusable and took Stockholm.
    // MR-2569: Rust says who chose the server its tray Quick Connect took.
    emit('vpn-status-changed', { state: 'connected', seq: 5, server_id: 'sto', server_origin: 'automatic', error: null });
    await waitFor(() => expect(useAppStore.getState().lastServerId).toBe('sto'));
    first.unmount();

    relaunch();
    rustSettings = { ...rustSettings, auto_connect: true };
    servers = fleetWith('sto', { isOnline: false });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'fra', origin: 'automatic' }]]));
    expect(useAppStore.getState().notice?.text).not.toBe(HELD_COPY);
  });

  // MR-2390: Rust is told the same origin this store records, on every dial,
  // so a later drain moves the session as far as that origin allows.
  it("a Quick Connect pick that Auto-Connect dials again stays the client's pick in Rust too", async () => {
    rustSettings = { ...rustSettings, auto_connect: false };
    useAppStore.setState({ lastServerId: 'fra' });
    const first = render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    // MR-2569: Rust says who chose the server its tray Quick Connect took.
    emit('vpn-status-changed', { state: 'connected', seq: 5, server_id: 'sto', server_origin: 'automatic', error: null });
    await waitFor(() => expect(useAppStore.getState().lastServerOrigin).toBe('automatic'));
    first.unmount();

    relaunch();
    rustSettings = { ...rustSettings, auto_connect: true };
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'sto', origin: 'automatic' }]]));
    await waitFor(() => expect(useAppStore.getState().lastServerOrigin).toBe('automatic'));
  });

  it("the user's own server is sent as the user's, the exact word Rust reads", async () => {
    useAppStore.setState({ lastServerId: 'sto', lastServerOrigin: 'user' });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'sto', origin: 'user' }]]));
  });
});

/**
 * MR-2514: a server that never answers its first handshake is retried ONCE by
 * Rust on another server (`commands::session::retry_on_another_server`): the
 * client's pick on the best one anywhere, a user's pick only within its own
 * country (owner, 2026-11-20, "Same country, like iPhone"). The UI says which,
 * and the card and the record follow where the tunnel really is.
 */
describe('the one retry on another server (MR-2514)', () => {
  const RELAY_RETRY_COPY =
    "That server didn't answer, so BirdoVPN is trying the best other server, which may be in another country.";
  const RELAY_RETRY_SAME_COUNTRY_COPY =
    "That server didn't answer, so BirdoVPN is trying another server in the same country.";
  const stored = (id: string, countryCode: string, city: string, load: number): Server => ({
    id,
    name: `Node ${id}`,
    country: countryCode,
    countryCode,
    city,
    load,
    isPremium: false,
    isHighSpeed: false,
    isPortForwarding: false,
    isOnline: true,
    isAccessible: true,
  });
  const fra = stored('fra', 'DE', 'Frankfurt', 10);
  const ams = stored('ams', 'NL', 'Amsterdam', 30);

  /** `connect_vpn` resolves with the tunnel up on `landedOn`. */
  function connectLandsOn(landedOn: string) {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd !== 'connect_vpn') return scripted?.(cmd, args, options);
      status = { state: 'connected', seq: 7, server_id: landedOn, kill_switch_blocking: false, error: null };
      return true;
    });
  }

  it("Rust's retry is said once, as information", async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('relay-retry');
    expect(useAppStore.getState().notice).toMatchObject({ text: RELAY_RETRY_COPY, tone: 'info' });
    emit('relay-retry', { reach: 'other-country' });
    expect(useAppStore.getState().notice).toMatchObject({ text: RELAY_RETRY_COPY, tone: 'info' });
  });

  it('a retry within the country says so, never "another country"', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    for (const payload of [{ reach: 'same-country' }, { reach: 'same-city' }, { origin: 'user', reach: 'same-country' }]) {
      emit('relay-retry', payload);
      expect(useAppStore.getState().notice).toMatchObject({ text: RELAY_RETRY_SAME_COUNTRY_COPY, tone: 'info' });
    }
  });

  it('the card and the record follow the server the retry connected to, still the client\'s pick', async () => {
    useAppStore.setState({ servers: [fra, ams] });
    // Frankfurt never answered; Rust's one retry connected Amsterdam.
    connectLandsOn('ams');
    await expect(connectToServer(fra, 'automatic')).resolves.toBe(true);
    const s = useAppStore.getState();
    expect(s.currentServer?.id).toBe('ams');
    expect(s.lastServerId).toBe('ams');
    expect(s.lastServerOrigin).toBe('automatic');
  });

  it("a user's pick keeps its card and its record", async () => {
    useAppStore.setState({ servers: [fra, ams] });
    connectLandsOn('fra');
    await expect(connectToServer(fra, 'user')).resolves.toBe(true);
    const s = useAppStore.getState();
    expect(s.currentServer?.id).toBe('fra');
    expect(s.lastServerId).toBe('fra');
    expect(s.lastServerOrigin).toBe('user');
  });

  // Review L1: the record names where the tunnel really is, even before the
  // UI's list has that server; the card follows once the list does.
  it("the record names the server Rust's retry landed on even when the UI's list lacks it", async () => {
    useAppStore.setState({ servers: [fra, ams] });
    connectLandsOn('zrh');
    await expect(connectToServer(fra, 'automatic')).resolves.toBe(true);
    const s = useAppStore.getState();
    expect(s.lastServerId).toBe('zrh');
    expect(s.lastServerOrigin).toBe('automatic');
  });

  // Review L1b of #470: a live switch is a user connect, so Rust may retry it
  // within its country; the record names where the tunnel landed, as on
  // every other connect path.
  it("a switch Rust retried in the user's country records where it landed, still the user's", async () => {
    const ber = stored('ber', 'DE', 'Berlin', 40);
    useAppStore.setState({ servers: [fra, ams, ber] });
    connectLandsOn('ber');
    await expect(switchToServer(fra)).resolves.toBe(true);
    const s = useAppStore.getState();
    expect(s.currentServer?.id).toBe('ber');
    expect(s.lastServerId).toBe('ber');
    expect(s.lastServerOrigin).toBe('user');
  });

  it("a user's pick that Rust retried in its own country: the card follows, and it stays the user's", async () => {
    const ber = stored('ber', 'DE', 'Berlin', 40);
    useAppStore.setState({ servers: [fra, ams, ber] });
    // Frankfurt never answered; Rust's one retry connected Berlin.
    connectLandsOn('ber');
    await expect(connectToServer(fra, 'user')).resolves.toBe(true);
    const s = useAppStore.getState();
    expect(s.currentServer?.id).toBe('ber');
    expect(s.lastServerId).toBe('ber');
    // Still the user's: a later move never takes it out of Germany.
    expect(s.lastServerOrigin).toBe('user');
  });
});

/**
 * A switch that failed before the old tunnel was touched keeps the old session
 * (Rust's `fail_connect`): the state goes `switching`, then `connected` on the
 * same server, and the command rejects. Nothing said why, and the system
 * notification read "Protected via" the old server.
 */
describe('a switch that failed and kept the old connection', () => {
  const unreachable = { code: 'server_unreachable', message: '', retryable: true, retry_after_secs: null };

  const onA = {
    server_id: 'a',
    connected_at: '2026-12-24T12:00:00+00:00',
    kill_switch_blocking: false,
    error: null,
  };

  const protectedBodies = () =>
    sendNotification.mock.calls
      .map(([n]) => n as { title: string; body: string })
      .filter((n) => n.title === 'Protected')
      .map((n) => n.body);

  /**
   * Protected on Node a; then `connect_vpn` publishes `after` and rejects with
   * `error`, or resolves. `closed`: the window goes to the tray meanwhile.
   */
  async function connectedThenSwitch(after: Record<string, unknown>, error: unknown, closed = false) {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().servers.map((s) => s.id)).toEqual(['a', 'b', 'c']));
    emit('vpn-status-changed', { state: 'connected', seq: 5, ...onA });
    // The first connect is news: notifications work in this test.
    await waitFor(() => expect(useAppStore.getState().currentServer?.id).toBe('a'));
    expect(protectedBodies()).toEqual(['via Node a']);
    sendNotification.mockClear();
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd !== 'connect_vpn') return scripted?.(cmd, args, options);
      emit('vpn-status-changed', { state: 'switching', seq: 6, ...onA });
      if (closed) emit('app-hidden');
      status = { seq: 7, ...onA, ...after };
      emit('vpn-status-changed', status);
      if (error) throw error;
      return true;
    });
    const target = useAppStore.getState().servers.find((s) => s.id === 'b')!;
    return switchToServer(target);
  }

  it('says why, and which server the traffic still goes through', async () => {
    await expect(connectedThenSwitch({ state: 'connected' }, unreachable)).resolves.toBe(false);
    const s = useAppStore.getState();
    expect(s.notice).toMatchObject({
      text: `${SERVER_UNREACHABLE_COPY} You're still connected to Node a.`,
      tone: 'danger',
    });
    expect(s.currentServer?.id).toBe('a');
    expect(s.pendingAction).toBeNull();
  });

  // With the old server dead, a change of server gets no answer while the state
  // still reads `connected`. With the network gone it looks the same.
  it('with no answer it claims neither a dead network nor a living connection', async () => {
    const unanswered = { ...unreachable, code: 'network_offline' };
    await expect(connectedThenSwitch({ state: 'connected' }, unanswered)).resolves.toBe(false);
    const { notice, currentServer } = useAppStore.getState();
    expect(notice).toMatchObject({
      text:
        "BirdoVPN got no answer, so your server wasn't changed. If websites don't load, " +
        'click Disconnect, then connect to the new server.',
      tone: 'danger',
    });
    expect(notice?.text).not.toMatch(/internet connection|still connected|try again/i);
    expect(currentServer?.id).toBe('a');
  });

  describe('with the window closed to the tray meanwhile (MR-3616)', () => {
    afterEach(() => setHiddenToTray(false));

    it.each(['server_unreachable', 'network_offline'])(
      '%s: the same words go out once, as a system notification',
      async (code) => {
        await expect(connectedThenSwitch({ state: 'connected' }, { ...unreachable, code }, true)).resolves.toBe(false);
        const text = useAppStore.getState().notice?.text;
        expect(text).toMatch(/Node a|wasn't changed/);
        // All of it: nothing says "Protected" about the server the user wanted to leave.
        expect(sendNotification.mock.calls).toEqual([[{ title: 'Server not changed', body: text }]]);
      },
    );

    it('a switch that works is told once, by the new server', async () => {
      const after = { state: 'connected', server_id: 'b', connected_at: '2026-12-24T12:05:00+00:00' };
      await expect(connectedThenSwitch(after, null, true)).resolves.toBe(true);
      expect(sendNotification.mock.calls).toEqual([[{ title: 'Protected', body: 'via Node b' }]]);
    });
  });

  it('a window on the screen says it itself: no system notification', async () => {
    await connectedThenSwitch({ state: 'connected' }, unreachable);
    expect(useAppStore.getState().notice).not.toBeNull();
    expect(sendNotification).not.toHaveBeenCalled();
  });

  it('sends no "Protected via" the server the user wanted to leave', async () => {
    await connectedThenSwitch({ state: 'connected' }, unreachable);
    expect(protectedBodies()).toEqual([]);
  });

  it('nor does it say a second time that the connection has no Stealth Mode (MR-3542)', async () => {
    rustSettings = { ...rustSettings, stealth_mode: true };
    await connectedThenSwitch({ state: 'connected', stealth_not_in_plan: true }, unreachable);
    expect(useAppStore.getState().settings.stealthMode).toBe(true);
    expect(useAppStore.getState().stealthNotInPlan).toBe(true);
    expect(sendNotification).not.toHaveBeenCalled();
  });

  it('a switch that works is still news, and has nothing to explain', async () => {
    const after = { state: 'connected', server_id: 'b', connected_at: '2026-12-24T12:05:00+00:00' };
    await expect(connectedThenSwitch(after, null)).resolves.toBe(true);
    expect(protectedBodies()).toEqual(['via Node b']);
    expect(useAppStore.getState().notice).toBeNull();
  });

  // Rust's one retry (MR-2514) may land on the server the user came from.
  it('a new tunnel to the old server is news too', async () => {
    const after = { state: 'connected', connected_at: '2026-12-24T12:05:00+00:00' };
    await expect(connectedThenSwitch(after, null)).resolves.toBe(true);
    expect(protectedBodies()).toEqual(['via Node a']);
  });

  it('a switch that ended without a connection leaves the word to the banner', async () => {
    await expect(connectedThenSwitch({ state: 'error', error: unreachable }, unreachable)).resolves.toBe(false);
    expect(useAppStore.getState().notice).toBeNull();
    expect(useAppStore.getState().vpnError?.code).toBe('server_unreachable');
  });

  it('a session that ended says so on Login, not that it is still connected', async () => {
    await connectedThenSwitch({ state: 'connected' }, { ...unreachable, code: 'session_expired' });
    expect(useAppStore.getState().sessionEndedReason).toBe('expired');
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('a failure stays long enough to be read', () => {
    // Not the animation frames: a faked frame that never comes would stop
    // every later animation in this file.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    render(<NoticeHost />);
    act(() => void useAppStore.getState().showNotice({ text: 'Failed.', tone: 'danger' }));
    act(() => void vi.advanceTimersByTime(NOTICE_LONG_MS - 1));
    expect(useAppStore.getState().notice).not.toBeNull();
    act(() => void vi.advanceTimersByTime(1));
    expect(useAppStore.getState().notice).toBeNull();
    act(() => void useAppStore.getState().showNotice({ text: 'Done.', tone: 'info' }));
    act(() => void vi.advanceTimersByTime(NOTICE_MS));
    expect(useAppStore.getState().notice).toBeNull();
  });
});

/**
 * The server takes no other exit behind the entry of a live route. It
 * leaves the old route up, so this ends like any switch that failed: with what
 * to do, and without "Protected via" the old route.
 */
describe('a change of only the Multi-Hop exit, refused', () => {
  it('says to disconnect first, and sends no "Protected via" the old route', async () => {
    const onRoute = {
      server_id: 'b',
      multi_hop: { entry_id: 'a', entry_name: 'Node a', exit_id: 'b', exit_name: 'Node b' },
      connected_at: '2026-12-24T12:00:00+00:00',
      kill_switch_blocking: false,
      error: null,
    };
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().servers).toHaveLength(3));
    emit('vpn-status-changed', { state: 'connected', seq: 5, ...onRoute });
    // The first connect is news: notifications work in this test.
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Protected', body: expect.stringContaining('Node a → Node b') }),
      ),
    );
    sendNotification.mockClear();

    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd !== 'connect_multi_hop') return scripted?.(cmd, args, options);
      emit('vpn-status-changed', { state: 'switching', seq: 6, ...onRoute });
      status = { state: 'connected', seq: 7, ...onRoute };
      emit('vpn-status-changed', status);
      throw { code: 'multi_hop_exit_change', message: 'x', retryable: false, retry_after_secs: null };
    });
    await expect(connectMultiHop('a', 'c')).resolves.toBe(false);
    expect(callsTo('connect_multi_hop')).toEqual([['connect_multi_hop', { entryNodeId: 'a', exitNodeId: 'c' }]]);
    const { notice, pendingAction, connectionState } = useAppStore.getState();
    expect(notice).toMatchObject({ text: `${MULTI_HOP_EXIT_CHANGE_COPY} You're still connected.`, tone: 'danger' });
    expect(pendingAction).toBeNull();
    expect(connectionState).toBe('connected');
    expect(sendNotification).not.toHaveBeenCalled();
  });
});

/**
 * MR-2569 (review M1 of #470): when Rust moves a session to another server
 * (a drain or a deletion, MR-2390; the retry after no handshake, MR-2514),
 * the card follows the tunnel and the record takes WHO CHOSE from Rust's
 * status. It used to record any server it had not recorded itself as the
 * client's pick, so a user's location moved within its country became
 * "automatic", and the next connect could take it abroad without a click.
 */
describe("a server Rust moved to keeps who chose it (MR-2569)", () => {
  beforeEach(() => {
    servers = [
      server('fra', 10, { countryCode: 'DE', city: 'Frankfurt' }),
      server('ber', 40, { countryCode: 'DE', city: 'Berlin' }),
      server('ams', 30, { country: 'Netherlands', countryCode: 'NL', city: 'Amsterdam' }),
    ];
    useAppStore.setState({ lastServerId: 'fra', lastServerOrigin: 'user' });
  });

  it("a user's pick Rust moved within its country stays the user's", async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    emit('vpn-status-changed', { state: 'connected', seq: 5, server_id: 'ber', server_origin: 'user', error: null });
    await waitFor(() => expect(useAppStore.getState().lastServerId).toBe('ber'));
    expect(useAppStore.getState().currentServer?.id).toBe('ber');
    expect(useAppStore.getState().lastServerOrigin).toBe('user');
  });

  it("a status that does not say who chose never turns the user's record into the client's", async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    emit('vpn-status-changed', { state: 'connected', seq: 5, server_id: 'ber', error: null });
    await waitFor(() => expect(useAppStore.getState().lastServerId).toBe('ber'));
    expect(useAppStore.getState().lastServerOrigin).toBe('user');
  });

  it("the client's own pick, as Rust says, is recorded as the client's", async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    emit('vpn-status-changed', { state: 'connected', seq: 5, server_id: 'ams', server_origin: 'automatic', error: null });
    await waitFor(() => expect(useAppStore.getState().lastServerId).toBe('ams'));
    expect(useAppStore.getState().lastServerOrigin).toBe('automatic');
  });
});

/**
 * MR-1861 (device test 2026-10-07, 1.4.46 on Windows, row 1b): an update
 * closed the app under a protected user and the new version came back
 * disconnected, Auto-Connect being off. Rust now hands out the session the
 * update ended, once, on the first start of the new version
 * (`commands::update_resume`); the controller puts it back.
 */
describe('Resume after an update (MR-1861)', () => {
  /** What `take_update_resume` answers this run; everything else as scripted. */
  function answerResume(target: unknown) {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) =>
      cmd === 'take_update_resume' ? target : scripted?.(cmd, args, options),
    );
  }

  it('reconnects to the server the update ended, with Auto-Connect off, says so, and only once', async () => {
    answerResume({ kind: 'singleHop', serverId: 'c' });
    useAppStore.setState({ lastServerId: 'a' });
    const { rerender } = render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'c', origin: 'user' }]]));
    expect(useAppStore.getState().notice?.text).toBe(RESUME_AFTER_UPDATE_COPY);
    expect(callsTo('quick_connect')).toHaveLength(0);

    emit('vpn-status-changed', { state: 'disconnected', seq: 50, error: null });
    rerender(<VpnSessionController />);
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(1);
    expect(callsTo('take_update_resume')).toHaveLength(1);
  });

  describe('after an update that was not installed (MR-3026)', () => {
    /** `take_failed_update` answers true once, as Rust does. */
    function failedUpdate(target: unknown) {
      answerResume(target);
      const scripted = mockedInvoke.getMockImplementation();
      let told = false;
      mockedInvoke.mockImplementation(async (cmd, args, options) => {
        if (cmd !== 'take_failed_update') return scripted?.(cmd, args, options);
        const answer = !told;
        told = true;
        return answer;
      });
    }

    it('the session comes back, and the text says that the update was not installed', async () => {
      failedUpdate({ kind: 'singleHop', serverId: 'c', updateFailed: true });
      render(<VpnSessionController />);
      await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'c', origin: 'user' }]]));
      expect(useAppStore.getState().notice?.text).toBe(RESUME_AFTER_FAILED_UPDATE_COPY);
      // As the user reads it.
      expect(RESUME_AFTER_FAILED_UPDATE_COPY).toBe("The update wasn't installed. Reconnecting…");
      // The update itself is not tried again (FailedUpdateRetry.test.tsx).
      expect(callsTo('install_update')).toHaveLength(0);
    });

    // The notice of a server or route that is gone replaces the one that says
    // the update was not installed, so it says that too.
    it('a server that is gone now: nothing dials, and the text still says that the update was not installed', async () => {
      failedUpdate({ kind: 'singleHop', serverId: 'retired', updateFailed: true });
      render(<VpnSessionController />);
      await waitFor(() =>
        expect(useAppStore.getState().notice?.text).toBe(UPDATE_NOT_INSTALLED_LEAD + RESUME_SERVER_GONE_COPY),
      );
      await act(async () => {});
      expect(useAppStore.getState().notice?.text).toBe(UPDATE_NOT_INSTALLED_LEAD + RESUME_SERVER_GONE_COPY);
      expect(callsTo('connect_vpn')).toHaveLength(0);
      expect(callsTo('quick_connect')).toHaveLength(0);
    });

    it('a Multi-Hop route that is gone now: the same', async () => {
      failedUpdate({ kind: 'multiHop', entryId: 'a', exitId: 'retired', updateFailed: true });
      render(<VpnSessionController />);
      await waitFor(() =>
        expect(useAppStore.getState().notice?.text).toBe(UPDATE_NOT_INSTALLED_LEAD + RESUME_ROUTE_GONE_COPY),
      );
      await act(async () => {});
      expect(useAppStore.getState().notice?.text).toBe(UPDATE_NOT_INSTALLED_LEAD + RESUME_ROUTE_GONE_COPY);
      expect(callsTo('connect_multi_hop')).toHaveLength(0);
      expect(callsTo('connect_vpn')).toHaveLength(0);
    });

    it('with no session on record nothing dials, and the user is told once', async () => {
      failedUpdate(null);
      const { unmount } = render(<VpnSessionController />);
      await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(UPDATE_NOT_INSTALLED_COPY));
      await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
      await act(async () => {});
      expect(callsTo('connect_vpn')).toHaveLength(0);
      expect(callsTo('quick_connect')).toHaveLength(0);

      // Signed out and in again in the same run: the controller is new.
      unmount();
      useAppStore.setState({ notice: null });
      render(<VpnSessionController />);
      await waitFor(() => expect(callsTo('take_failed_update')).toHaveLength(2));
      await act(async () => {});
      expect(useAppStore.getState().notice).toBeNull();
    });
  });

  it('a Multi-Hop session comes back on the same route', async () => {
    answerResume({ kind: 'multiHop', entryId: 'a', exitId: 'b' });
    render(<VpnSessionController />);
    await waitFor(() =>
      expect(callsTo('connect_multi_hop')).toEqual([['connect_multi_hop', { entryNodeId: 'a', exitNodeId: 'b' }]]),
    );
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  // MR-1932: exactly that session, or none. A server that is gone is never
  // replaced by another one (possibly in another country); the user is told
  // and stays disconnected.
  it('a server that is gone now is not replaced by another: the user is told and stays disconnected', async () => {
    answerResume({ kind: 'singleHop', serverId: 'retired' });
    useAppStore.setState({ lastServerId: 'a' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(RESUME_SERVER_GONE_COPY));
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('connect_multi_hop')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('nor is one that is offline, or no longer in the plan', async () => {
    servers = [server('a', 50), server('c', 30, { isOnline: false })];
    answerResume({ kind: 'singleHop', serverId: 'c' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(RESUME_SERVER_GONE_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  it('a Multi-Hop route is checked against the list too: a retired exit is not dialled', async () => {
    answerResume({ kind: 'multiHop', entryId: 'a', exitId: 'retired' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(RESUME_ROUTE_GONE_COPY));
    await act(async () => {});
    expect(callsTo('connect_multi_hop')).toHaveLength(0);
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
  });

  it('a Multi-Hop entry no longer in the plan is not dialled either', async () => {
    // The wire's `accessible` (the plan gate), which the parser reads as isAccessible.
    servers = [server('a', 50, { accessible: false } as Partial<Server>), server('b', 10)];
    answerResume({ kind: 'multiHop', entryId: 'a', exitId: 'b' });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(RESUME_ROUTE_GONE_COPY));
    expect(callsTo('connect_multi_hop')).toHaveLength(0);
  });

  it('with no server list (the fetch failed), the recorded server is dialled as it is, never quick_connect', async () => {
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'get_servers') throw { code: 'network_offline', message: 'offline', retryable: true };
      return cmd === 'take_update_resume' ? { kind: 'singleHop', serverId: 'c' } : scripted?.(cmd, args, options);
    });
    useAppStore.setState({ lastServerId: 'a' });
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('connect_vpn')).toEqual([['connect_vpn', { serverId: 'c', origin: 'user' }]]));
    expect(useAppStore.getState().servers).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
    expect(useAppStore.getState().notice?.text).toBe(RESUME_AFTER_UPDATE_COPY);
  });

  it('MR-1607: the resume waits for the consent record like Auto-Connect, and a failed one holds it back', async () => {
    answerResume({ kind: 'singleHop', serverId: 'c' });
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) => {
      if (cmd === 'record_consent') throw { code: 'unknown', message: 'disk full', retryable: true };
      return scripted?.(cmd, args, options);
    });
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(UNATTENDED_CONNECT_HELD_COPY));
    expect(callsTo('connect_vpn')).toHaveLength(0);
  });

  it('nothing to resume (no update, or disconnected when it began): nothing dials', async () => {
    answerResume(null);
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    await act(async () => {});
    expect(callsTo('take_update_resume')).toHaveLength(1);
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(callsTo('connect_multi_hop')).toHaveLength(0);
    expect(callsTo('quick_connect')).toHaveLength(0);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('a tunnel that is already up is left alone', async () => {
    answerResume({ kind: 'singleHop', serverId: 'c' });
    status = { state: 'connected', seq: 2, kill_switch_blocking: false, error: null };
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(useAppStore.getState().notice).toBeNull();
  });

  // Review of #276, L2: asked behind the same gates as Auto-Connect.
  it('a connect and a disconnect before the server list settles win: the resume is not even taken', async () => {
    answerResume({ kind: 'singleHop', serverId: 'c' });
    let releaseServers: (list: unknown) => void = () => {};
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) =>
      cmd === 'get_servers'
        ? new Promise((resolve) => {
            releaseServers = resolve;
          })
        : scripted?.(cmd, args, options),
    );
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    expect(useAppStore.getState().serversStatus).toBe('loading');
    emit('vpn-status-changed', { state: 'connected', seq: 10, error: null });
    emit('vpn-status-changed', { state: 'disconnected', seq: 11, error: null });
    await act(async () => releaseServers(servers));
    await waitFor(() => expect(useAppStore.getState().serversStatus).toBe('ready'));
    await act(async () => {});
    expect(callsTo('take_update_resume')).toHaveLength(0);
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('a connect made while Rust answers wins too', async () => {
    let answer: (target: unknown) => void = () => {};
    const scripted = mockedInvoke.getMockImplementation();
    mockedInvoke.mockImplementation(async (cmd, args, options) =>
      cmd === 'take_update_resume'
        ? new Promise((resolve) => {
            answer = resolve;
          })
        : scripted?.(cmd, args, options),
    );
    render(<VpnSessionController />);
    await waitFor(() => expect(callsTo('take_update_resume')).toHaveLength(1));
    emit('vpn-status-changed', { state: 'connecting', seq: 10, error: null });
    await act(async () => answer({ kind: 'singleHop', serverId: 'c' }));
    await act(async () => {});
    expect(callsTo('connect_vpn')).toHaveLength(0);
    expect(useAppStore.getState().notice).toBeNull();
  });
});

describe("sign-out ends the session's kill switch choices (follow-up 3 to the review of #222)", () => {
  it("a same-run sign-in shows the saved kill switch, not the last session's this-connection OFF", async () => {
    forgetKillSwitchChoices();
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd, args) => {
      // The file cannot be verified: an OFF holds for this connection only.
      if (cmd === 'save_settings') {
        throw {
          code: 'settings_unverified',
          message: 'the settings file could not be verified, so it was left as it is',
          retryable: true,
          retry_after_secs: null,
        };
      }
      return base(cmd, args);
    });
    // Mounted the way App mounts it: for as long as someone is signed in.
    function SignedIn() {
      return useAppStore((s) => s.isAuthenticated) ? <VpnSessionController /> : null;
    }
    render(<SignedIn />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    await act(async () => {
      await setKillSwitch(false);
    });
    expect(useAppStore.getState().notice?.text).toBe(KILL_SWITCH_OFF_THIS_CONNECTION_COPY);
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);

    await act(async () => {
      await signOut();
    });
    expect(useAppStore.getState().isAuthenticated).toBe(false);
    // Signed in again in the same run: the settings are re-read, and the
    // file says ON. There is no connection for an OFF to be off for.
    act(() => useAppStore.setState({ isAuthenticated: true }));
    await waitFor(() => expect(callsTo('get_settings')).toHaveLength(2));
    await waitFor(() => expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true));
  });

  // Review of #255, L2: an OFF still in flight at sign-out, whose save is
  // refused only after the next session has re-read the settings. It was
  // still the latest choice, so it put that session's toggle OFF over the
  // saved ON, and the next save of anything wrote the OFF into the file.
  it('an OFF still in flight at sign-out writes nothing into the next session when its refusal lands', async () => {
    forgetKillSwitchChoices();
    let refuseSave: () => void = () => {};
    let held = true;
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === 'save_settings' && held) {
        held = false;
        return new Promise((_, reject) => {
          refuseSave = () =>
            reject({
              code: 'settings_unverified',
              message: 'the settings file could not be verified, so it was left as it is',
              retryable: true,
              retry_after_secs: null,
            });
        });
      }
      return base(cmd, args);
    });
    function SignedIn() {
      return useAppStore((s) => s.isAuthenticated) ? <VpnSessionController /> : null;
    }
    render(<SignedIn />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    let off: Promise<void> = Promise.resolve();
    await act(async () => {
      off = setKillSwitch(false);
    });
    expect(callsTo('save_settings')).toHaveLength(1);

    await act(async () => {
      await signOut();
    });
    act(() => useAppStore.setState({ isAuthenticated: true }));
    await waitFor(() => expect(callsTo('get_settings')).toHaveLength(2));
    await waitFor(() => expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true));

    await act(async () => {
      refuseSave();
      await off;
    });
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true);
    // Nor is the next session told about it (review of #261).
    expect(useAppStore.getState().notice).toBeNull();
    // The next save of anything writes the file's ON, not the last session's OFF.
    await act(async () => {
      expect(await persistSettings({ autoConnect: true })).toBe(true);
    });
    const saved = callsTo('save_settings').map(([, a]) => (a as { settings: Record<string, unknown> }).settings);
    expect(saved).toHaveLength(2);
    expect(saved[1]).toMatchObject({ killswitch_enabled: true, auto_connect: true });
  });

  // Review of #261: an ON in flight at sign-out, refused in the next session
  // (perhaps another account's), said "couldn't save" there, with a reset to
  // offer for a file that could not be verified.
  it('an ON still in flight at sign-out says nothing in the next session when its refusal lands', async () => {
    forgetKillSwitchChoices();
    rustSettings = { ...rustSettings, killswitch_enabled: false };
    let refuseSave: () => void = () => {};
    const base = mockedInvoke.getMockImplementation()!;
    mockedInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === 'save_settings') {
        return new Promise((_, reject) => {
          refuseSave = () =>
            reject({
              code: 'settings_unverified',
              message: 'the settings file could not be verified, so it was left as it is',
              retryable: true,
              retry_after_secs: null,
            });
        });
      }
      return base(cmd, args);
    });
    function SignedIn() {
      return useAppStore((s) => s.isAuthenticated) ? <VpnSessionController /> : null;
    }
    render(<SignedIn />);
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    act(() => useAppStore.setState({ connectionState: 'connected' }));
    let on: Promise<void> = Promise.resolve();
    await act(async () => {
      on = setKillSwitch(true);
    });
    expect(callsTo('save_settings')).toHaveLength(1);

    await act(async () => {
      await signOut();
    });
    act(() => useAppStore.setState({ isAuthenticated: true }));
    await waitFor(() => expect(callsTo('get_settings')).toHaveLength(2));
    await waitFor(() => expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false));

    await act(async () => {
      refuseSave();
      await on;
    });
    expect(useAppStore.getState().notice).toBeNull();
    expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false);
    expect(callsTo('set_killswitch_live')).toHaveLength(0);
  });
});

describe('session data is loaded once, not per tab visit (W2-023)', () => {
  it('fetches servers once and writes pings once per batch of five', async () => {
    servers = Array.from({ length: 7 }, (_, i) => server(`s${i}`, i, { hostname: `h${i}.example` }));
    mockedInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_servers') return servers;
      if (cmd === 'ping_server') return 42;
      if (cmd === 'get_vpn_status') return status;
      return undefined;
    });
    const merge = vi.spyOn(useAppStore.getState(), 'mergeServerPings');
    render(<VpnSessionController />);
    await waitFor(() => expect(Object.keys(useAppStore.getState().serverPings)).toHaveLength(7));
    expect(callsTo('get_servers')).toHaveLength(1);
    expect(merge).toHaveBeenCalledTimes(2); // ceil(7 / 5)
  });
});

describe('App: the controller runs under the biometric cover (W2-001, W2-026)', () => {
  it('keeps tracking the tunnel while the app is locked', async () => {
    vi.doMock('@tauri-apps/api/window', () => ({
      getCurrentWindow: () => ({
        isVisible: async () => false,
        onScaleChanged: async () => () => {},
        setDecorations: async () => {},
        setSize: async () => {},
        setPosition: async () => {},
        minimize: async () => {},
        close: async () => {},
      }),
      currentMonitor: async () => null,
      primaryMonitor: async () => null,
    }));
    vi.doMock('@tauri-apps/plugin-process', () => ({ exit: vi.fn(), relaunch: vi.fn() }));
    vi.doMock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn() }));
    mockedInvoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case 'check_biometric_available':
          return { available: true, enabled: true, method: 'windows_hello' };
        case 'get_auth_state':
          return { is_authenticated: true, email: 'user@example.com', account_id: null, plan: null };
        case 'get_vpn_status':
          return { state: 'connected', seq: 3, error: null };
        default:
          return undefined;
      }
    });
    useAppStore.setState({ acceptedConsentVersion: CONSENT_VERSION });
    const { default: App } = await import('@/App');
    render(<App />);
    expect(await screen.findByText('BirdoVPN is locked')).toBeInTheDocument();
    // Hidden at launch (Start Minimized): no Windows Hello prompt yet.
    expect(callsTo('authenticate_biometric')).toHaveLength(0);

    await waitFor(() => expect(useAppStore.getState().connectionState).toBe('connected'));
    // A drop published by Rust (e.g. after a tray Disconnect, which Rust performs
    // itself) still reaches the store under the cover.
    emit('vpn-status-changed', { state: 'disconnected', seq: 999, kill_switch_blocking: false, error: null });
    await waitFor(() => expect(useAppStore.getState().connectionState).toBe('disconnected'));
  });
});

/** MR-2229: `deviceNotice` on a successful connect is a notice, never a stop. */
describe('the device notice', () => {
  it('shows the server sentence with a Devices link, and leaves the tunnel alone', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, kill_switch_blocking: false, error: null });
    emit('device-notice', { message: 'Another device took this connection.', managePath: '/dashboard/devices' });
    const notice = useAppStore.getState().notice;
    expect(notice?.text).toBe('Another device took this connection.');
    expect(notice?.tone).toBe('info');
    expect(notice?.actionLabel).toBe('Manage devices');
    expect(useAppStore.getState().connectionState).toBe('connected');
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
  });

  it('offers no link for a path that is not a plain site path, and ignores an empty notice', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('device-notice', { message: 'Hello.', managePath: 'https://evil.example/' });
    expect(useAppStore.getState().notice?.actionLabel).toBeUndefined();
    useAppStore.getState().showNotice({ text: 'previous', tone: 'info' });
    emit('device-notice', { message: '  ' });
    emit('device-notice', null);
    expect(useAppStore.getState().notice?.text).toBe('previous');
  });

  const SENTENCE =
    'Another device on your account was using the connection. The free plan allows one connection at a time: ' +
    'use one device at a time, or sign out apps you no longer use on the Devices page. ' +
    "If this wasn't you, set or change your password in your account settings and sign out the devices you " +
    "don't recognise on the Devices page, so only you can sign in.";
  const arrives = () =>
    act(() => showDeviceNotice({ message: SENTENCE, managePath: '/dashboard/devices' }));
  const inStore = () => useAppStore.getState().notice?.text ?? null;

  it('stays until it is closed, and gives way to a newer notice, which leaves after its time', () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    render(<NoticeHost />);
    arrives();
    act(() => void vi.advanceTimersByTime(100 * NOTICE_LONG_MS));
    expect(inStore()).toBe(SENTENCE);
    expect(within(screen.getByRole('status')).getByText(SENTENCE)).toBeInTheDocument();

    act(() => void useAppStore.getState().showNotice({ text: 'The block is off.', tone: 'danger' }));
    expect(inStore()).toBe('The block is off.');
    expect(screen.getByText('The block is off.')).toBeInTheDocument();
    act(() => void vi.advanceTimersByTime(NOTICE_LONG_MS));
    expect(inStore()).toBeNull();
  });

  it('closes with the keyboard, on a button that says so', async () => {
    render(<NoticeHost />);
    arrives();
    await userEvent.tab();
    expect(screen.getByRole('button', { name: 'Manage devices' })).toHaveFocus();
    await userEvent.tab();
    expect(screen.getByRole('button', { name: 'Dismiss' })).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    expect(inStore()).toBeNull();
  });

  // A notice that is put up again is read out again.
  it('is not put up a second time by the next connect while it stands, and is after it was closed', () => {
    arrives();
    const first = useAppStore.getState().notice!.id;
    arrives();
    expect(useAppStore.getState().notice?.id).toBe(first);
    act(() => useAppStore.getState().dismissNotice(first));
    arrives();
    expect(inStore()).toBe(SENTENCE);
  });

  // Hide App Contents: a locked window tells nothing about the account.
  it('waits while the biometric cover is up, and comes after the unlock', () => {
    const { rerender } = render(<NoticeHost held />);
    arrives();
    expect(screen.queryByText(SENTENCE)).toBeNull();
    expect(inStore()).toBe(SENTENCE);
    rerender(<NoticeHost held={false} />);
    expect(screen.getByText(SENTENCE)).toBeInTheDocument();
  });

  it('stands higher than another notice, above the Disconnect button', () => {
    render(<NoticeHost held />);
    act(() => void useAppStore.getState().showNotice({ text: 'Failed.', tone: 'danger' }));
    expect(screen.getByText('Failed.').closest('.birdo-notice')).not.toHaveClass('mb-[70px]');
    cleanup();
    render(<NoticeHost />);
    arrives();
    expect(screen.getByText(SENTENCE).closest('.birdo-notice')).toHaveClass('mb-[70px]');
  });

  it('goes with the sign-out', () => {
    arrives();
    act(() => useAppStore.getState().logout());
    expect(inStore()).toBeNull();
  });
});

/** Rust's `always-on-unavailable`, with what is left to protect the session. */
describe('a session that could not hold the always-on block', () => {
  it.each(['standard', 'none'] as const)('says what is left (%s), once, and Retry tries again at once', async (left) => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    const connected = (seq: number) =>
      emit('vpn-status-changed', {
        state: 'connected',
        seq,
        kill_switch_blocking: false,
        kill_switch_always_on: false,
        error: null,
      });
    connected(2);
    expect(useAppStore.getState().notice).toBeNull();

    emit('always-on-unavailable', left);
    const notice = useAppStore.getState().notice;
    expect(notice?.text).toBe(ALWAYS_ON_FALLBACK_COPY[left]);
    expect(notice?.actionLabel).toBe('Retry');
    expect(useAppStore.getState().alwaysOnFallback).toBe(left);
    expect(useAppStore.getState().killSwitchAlwaysOn).toBe(false);
    connected(3);
    expect(useAppStore.getState().notice?.id).toBe(notice?.id);

    act(() => notice?.onAction?.());
    expect(callsTo('reapply_vpn_settings')).toHaveLength(1);

    emit('vpn-status-changed', { state: 'disconnected', seq: 4, kill_switch_blocking: false, error: null });
    expect(useAppStore.getState().alwaysOnFallback).toBeNull();
  });

  // Always-on stays saved while the kill switch is off, and Rust tries it as it
  // is saved. The standard kill switch then protects nothing: no word about it.
  it.each([
    ['the kill switch is off', 'standard', { killswitch_enabled: false }, null],
    ['the kill switch is off', 'none', { killswitch_enabled: false }, null],
    ['always-on is off again', 'standard', { lockdown_mode: false }, null],
    ['always-on is off again', 'none', { lockdown_mode: false }, ALWAYS_ON_FALLBACK_COPY.none],
  ] as const)('%s: with "%s" left, the notice says no more than is so', async (_when, left, saved, said) => {
    rustSettings = { ...rustSettings, ...saved };
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    await waitFor(() => expect(useAppStore.getState().settingsHydrated).toBe(true));
    emit('vpn-status-changed', {
      state: 'connected',
      seq: 2,
      kill_switch_blocking: false,
      kill_switch_always_on: false,
      error: null,
    });

    emit('always-on-unavailable', left);
    expect(useAppStore.getState().notice?.text ?? null).toBe(said);
    // Kept all the same: `useNotInForce` needs it once both are on again.
    expect(useAppStore.getState().alwaysOnFallback).toBe(left);
  });
});

/** birdo-web #590: the Free allowance, inside and after its grace window. */
describe('the Free data allowance', () => {
  it('a grace warning is a notice with View plans and a system notification; the tunnel is untouched', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, kill_switch_blocking: false, error: null });

    emit('quota-warning', { secondsRemaining: 540 });
    const notice = useAppStore.getState().notice;
    expect(notice?.text).toBe('Free data allowance used — your connection ends in 9 min.');
    expect(notice?.actionLabel).toBe('View plans');
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith({
        title: 'Free data allowance used',
        body: 'Free data allowance used — your connection ends in 9 min.',
      }),
    );
    act(() => notice?.onAction?.());
    expect(useAppStore.getState().navStack).toEqual(['pricing']);
    expect(useAppStore.getState().connectionState).toBe('connected');
    expect(callsTo('disconnect_vpn')).toHaveLength(0);
  });

  it('when the server ends the session, the error says why', async () => {
    render(<VpnSessionController />);
    await waitFor(() => expect(useAppStore.getState().statusSeq).toBe(1));
    emit('vpn-status-changed', { state: 'connected', seq: 2, kill_switch_blocking: false, error: null });
    emit('vpn-status-changed', {
      state: 'error',
      seq: 3,
      kill_switch_blocking: false,
      kill_switch_lifted: true,
      error: { code: 'quota_exceeded', message: 'x', retryable: false, retry_after_secs: null },
    });
    expect(useAppStore.getState().vpnError?.code).toBe('quota_exceeded');
    expect(useAppStore.getState().giveUp).toBeNull();
    await waitFor(() =>
      expect(sendNotification).toHaveBeenCalledWith({
        title: 'Connection error',
        body:
          'The VPN is off, and traffic is no longer being blocked. ' +
          "You've used this month's free data allowance. Upgrade to keep using BirdoVPN.",
      }),
    );
  });
});
