/**
 * The tray's Quick Connect, refused (MR-3620). Rust dials it and sends
 * the window the error, and the window says it as it says the error of its own
 * Connect.
 *
 * Run: npx vitest run src/__tests__/QuickConnectRefused.test.tsx
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import { HomeBanners } from '@/components/home/HomeBanners';
import { CONSENT_VERSION } from '@/lib/consent';
import { errorCopy } from '@/lib/errors';
import type { IpcErrorCode } from '@/lib/ipc';
import { VpnSessionController } from '@/session/controller';
import { resetSessionData } from '@/session/session-data';
import { QUICK_CONNECT_REFUSED_EVENT } from '@/session/vpn-actions';
import { defaultSettings, useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
const handlers = new Map<string, Set<(e: { payload: unknown }) => void>>();
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    if (!handlers.has(name)) handlers.set(name, new Set());
    handlers.get(name)!.add(cb);
    return () => handlers.get(name)?.delete(cb);
  }),
}));
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(false),
  requestPermission: vi.fn().mockResolvedValue('denied'),
  sendNotification: vi.fn(),
}));

const mockedInvoke = vi.mocked(invoke);
const store = () => useAppStore.getState();
const callsTo = (cmd: string) => mockedInvoke.mock.calls.filter(([c]) => c === cmd);
const error = (code: IpcErrorCode) => ({ code, message: `rust: ${code}`, retryable: false, retry_after_secs: null });

const rawServer = (id: string) => ({
  id,
  name: `Node ${id}`,
  country: 'Germany',
  countryCode: 'DE',
  city: 'Frankfurt',
  load: 10,
  isOnline: true,
  accessible: true,
});

beforeEach(() => {
  handlers.clear();
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'get_vpn_status':
        return { state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null };
      case 'get_settings':
        return { auto_connect: false, killswitch_enabled: true, lockdown_mode: true };
      case 'get_servers':
        return [rawServer('a'), { ...rawServer('b'), country: 'Netherlands', countryCode: 'NL' }, rawServer('c')];
      case 'get_subscription_status':
        return { plan: 'SOVEREIGN', status: 'active' };
      case 'get_admin_status':
        return true;
      default:
        return undefined;
    }
  });
  resetSessionData();
  store().logout();
  useAppStore.setState({
    isAuthenticated: true,
    sessionEndedReason: null,
    statusSeq: -1,
    settings: { ...defaultSettings },
    acceptedConsentVersion: CONSENT_VERSION,
  });
});

/** The signed-in window, on its Settings tab, once everything has loaded. */
async function openWindow() {
  render(
    <>
      <VpnSessionController />
      <HomeBanners onAction={() => {}} />
    </>,
  );
  await waitFor(() => {
    expect(store().serversStatus).toBe('ready');
    expect(store().settingsHydrated).toBe(true);
    expect(store().statusSeq).toBe(1);
  });
  act(() => store().setTab('settings'));
}

const refuse = (code: IpcErrorCode) =>
  act(async () => {
    handlers.get(QUICK_CONNECT_REFUSED_EVENT)?.forEach((cb) => cb({ payload: error(code) }));
  });

describe("the tray's Quick Connect, refused", () => {
  it.each<IpcErrorCode>(['server_unavailable', 'not_elevated', 'network_offline'])(
    '%s: Home says why, in the words of a refused Connect',
    async (code) => {
      await openWindow();
      await refuse(code);
      expect(store().tab).toBe('home');
      expect(screen.getByText(errorCopy(error(code), 'vpn').message)).toBeInTheDocument();
    },
  );

  // Rust has no code of its own for this one, so the window names what is missing.
  it('a Multi-Hop route without both servers asks for them', async () => {
    await openWindow();
    act(() => store().updateSettings({ multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: null }));
    await refuse('unknown');
    expect(store().tab).toBe('home');
    expect(store().notice?.text).toBe('Choose your Multi-Hop entry and exit servers first.');
    expect(store().commandError).toBeNull();
  });

  it('a route within one country says that it needs two', async () => {
    await openWindow();
    act(() => store().updateSettings({ multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'c' }));
    await refuse('unknown');
    expect(store().notice?.text).toBe('Entry and exit must be in different countries.');
    expect(store().commandError).toBeNull();
  });

  it('with a complete route the same code is said as it is', async () => {
    await openWindow();
    act(() => store().updateSettings({ multiHopEnabled: true, multiHopEntryNodeId: 'a', multiHopExitNodeId: 'b' }));
    await refuse('unknown');
    expect(store().commandError?.code).toBe('unknown');
    expect(store().notice).toBeNull();
  });

  it('a sign-in that has expired leads to Login, which says so', async () => {
    await openWindow();
    await refuse('session_expired');
    expect(store().isAuthenticated).toBe(false);
    expect(store().sessionEndedReason).toBe('expired');
    expect(store().commandError).toBeNull();
    expect(callsTo('end_expired_session')).toHaveLength(1);
  });

  it.each(['tray-disconnect', 'tray-quick-connect'])('the next click in the tray ends it (%s)', async (event) => {
    await openWindow();
    await refuse('server_unavailable');
    const said = errorCopy(error('server_unavailable'), 'vpn').message;
    expect(screen.getByText(said)).toBeInTheDocument();
    act(() => handlers.get(event)?.forEach((cb) => cb({ payload: null })));
    expect(screen.queryByText(said)).not.toBeInTheDocument();
  });

  // The user's own cancel; and the consent, which has its own event and notice.
  it.each<IpcErrorCode>(['cancelled', 'consent_required'])('%s: nothing to add', async (code) => {
    await openWindow();
    await refuse(code);
    expect(store().commandError).toBeNull();
    expect(store().tab).toBe('settings');
  });
});

it('Rust sends the error once the window is up', () => {
  const main = readFileSync(resolve(process.cwd(), 'src-tauri/src/main.rs'), 'utf8');
  const tray = main.slice(main.indexOf('"connect" => {'), main.indexOf('"disconnect" => {'));
  const shown = tray.indexOf('restore_and_focus(&app);');
  const sent = tray.indexOf(`app.emit("${QUICK_CONNECT_REFUSED_EVENT}", &e)`);
  expect(shown).toBeGreaterThan(-1);
  expect(sent).toBeGreaterThan(shown);
});
