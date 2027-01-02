/**
 * MR-3622: what the app says last when a session ends for good.
 *
 * Rust publishes the `error` before the tunnel is down, and lifts the kill
 * switch's block after that. That first `error` says that the block is on its
 * way out (`killSwitchEnding`), and one more says when it is gone
 * (`killSwitchLifted`).
 *
 * Until then only the banner on Home gives the reason, and nothing says that
 * traffic is no longer blocked. Rust's half is in `manager.rs`,
 * `a_block_that_goes_with_the_session_is_told_as_gone_once_it_is`. These tests
 * send the statuses as Rust does, in its order, to the REAL controller, and
 * read all that the user is told: the notifications, the banner on Home and the
 * screen-reader line.
 *
 * Run: npx vitest run src/__tests__/SessionEndBlock.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { invoke } from '@tauri-apps/api/core';
import { HomeBanners } from '@/components/home/HomeBanners';
import { LiveAnnouncer } from '@/components/LiveAnnouncer';
import { CONSENT_VERSION } from '@/lib/consent';
import {
  ACCOUNT_RESTRICTED_COPY,
  EVICTED_COPY,
  QUOTA_EXCEEDED_COPY,
  REVOKED_COPY,
  SERVER_UNAVAILABLE_BLOCKED_COPY,
  SESSION_LOST_BLOCKED_COPY,
  SESSION_LOST_COPY,
} from '@/lib/errors';
import { KILL_SWITCH_BLOCKING_TEXT } from '@/lib/vpn-display';
import { VpnSessionController } from '@/session/controller';
import { resetSessionData } from '@/session/session-data';
import { defaultSettings, useAppStore } from '@/store/app-store';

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

const sendNotification = vi.fn();
vi.mock('@tauri-apps/plugin-notification', () => ({
  isPermissionGranted: vi.fn().mockResolvedValue(true),
  requestPermission: vi.fn().mockResolvedValue('granted'),
  sendNotification: (...args: unknown[]) => sendNotification(...args),
}));

let seq = 1;

beforeEach(() => {
  handlers.clear();
  sendNotification.mockClear();
  resetSessionData();
  seq = 1;
  useAppStore.getState().logout();
  useAppStore.setState({
    isAuthenticated: true,
    isAdmin: true,
    statusSeq: -1,
    settings: { ...defaultSettings, notifications: true },
    settingsHydrated: false,
    acceptedConsentVersion: CONSENT_VERSION,
  });
  vi.mocked(invoke).mockReset();
  vi.mocked(invoke).mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'get_vpn_status':
        return { state: 'disconnected', seq: 1, kill_switch_blocking: false, error: null };
      case 'get_settings':
        return { auto_connect: false, killswitch_enabled: true, lockdown_mode: true };
      case 'get_admin_status':
        return true;
      case 'get_servers':
        return [];
      case 'get_subscription_status':
        return { plan: 'OPERATIVE', status: 'active' };
      default:
        return undefined;
    }
  });
});

/** The next status from Rust. */
function rust(fields: Record<string, unknown>) {
  seq += 1;
  const block = { kill_switch_blocking: false, kill_switch_ending: false, kill_switch_lifted: false };
  const payload = { seq, ...block, gave_up: null, error: null, ...fields };
  act(() => {
    handlers.get('vpn-status-changed')?.forEach((cb) => cb({ payload }));
  });
}

/** The status that ends a session, and after how many attempts, if it gave up. */
const ends = (code: string, attempts: number | null = null) => ({
  state: 'error',
  gave_up: attempts === null ? null : { attempts },
  error: { code, message: '', retryable: false, retry_after_secs: null },
});

/** The block goes with the session, and its lift is not over. */
const GOING = { kill_switch_blocking: true, kill_switch_ending: true };

type From = 'connected' | 'reconnecting';

/** A session that is up, or is being restored behind the block. What was said until then is forgotten. */
async function session(from: From, block = true) {
  render(
    <>
      <VpnSessionController />
      <HomeBanners onAction={() => {}} />
      <LiveAnnouncer />
    </>,
  );
  // The first status, and the leave to send notifications.
  await act(async () => {
    await new Promise((done) => setTimeout(done, 0));
  });
  rust({ state: 'connected', server_id: 'b' });
  expect(sendNotification).toHaveBeenCalledTimes(1);
  if (from === 'reconnecting') rust({ state: 'reconnecting', kill_switch_blocking: block, reconnect_attempt: 1 });
  sendNotification.mockClear();
}

/** One notification, and the banner and the screen-reader line in the same words. */
function expectSaid(words: string, held: boolean) {
  expect(sendNotification.mock.calls).toEqual([[{ title: 'Connection error', body: words }]]);
  expect(screen.getByText(words)).toBeInTheDocument();
  const line = screen.getByTestId('vpn-announcer').textContent;
  expect(line).toContain(words);
  expect(line?.includes(KILL_SWITCH_BLOCKING_TEXT)).toBe(held);
}

/**
 * While the block is on its way out: the reason on Home, and nothing else. No
 * notification, nothing for a screen reader, no word of what becomes of the block.
 */
function expectOnlyTheReason(reason: string) {
  expect(sendNotification).not.toHaveBeenCalled();
  expect(screen.getByText(reason)).toBeInTheDocument();
  expect(screen.getByTestId('vpn-announcer')).toBeEmptyDOMElement();
}

const off = (reason: string) => `The VPN is off, and traffic is no longer being blocked. ${reason}`;
const tenAttempts = (block: string) =>
  'BirdoVPN stopped reconnecting after 10 attempts: the tunnel came up but never reached this server, so no ' +
  `traffic could pass. ${block}Try a different location, or a different network.`;

/** When, the code, the attempts of a give-up, and the last words. */
type Case = [string, string, number | null, string];

/** And, before the last words, the reason alone. */
type GoesCase = [...Case, string];

const goes = (when: string, code: string, reason: string): GoesCase => [when, code, null, off(reason), reason];

const BLOCK_GOES: GoesCase[] = [
  goes('the free data allowance is used up', 'quota_exceeded', QUOTA_EXCEEDED_COPY),
  goes('another device took its place', 'evicted', EVICTED_COPY),
  goes('the connection was revoked', 'revoked', REVOKED_COPY),
  goes('the account is restricted', 'account_restricted', ACCOUNT_RESTRICTED_COPY),
  goes(
    'its server left and no other one fits',
    'server_unavailable',
    "This server isn't available right now. Try another location.",
  ),
  goes('the server has no record of it', 'session_lost', SESSION_LOST_COPY),
  [
    'ten attempts failed',
    'server_unreachable',
    10,
    tenAttempts('Traffic is no longer being blocked. '),
    tenAttempts(''),
  ],
];

/** Windows with the always-on kill switch. */
const BLOCK_STAYS: Case[] = [
  ['its server left and no other one fits', 'server_unavailable', null, SERVER_UNAVAILABLE_BLOCKED_COPY],
  ['the server has no record of it', 'session_lost', null, SESSION_LOST_BLOCKED_COPY],
  [
    'ten attempts failed',
    'server_unreachable',
    10,
    tenAttempts('The kill switch is still blocking traffic; click Disconnect to restore your connection. '),
  ],
];

describe.each<From>(['connected', 'reconnecting'])('a session that ends from "%s" (MR-3622)', (from) => {
  it.each(BLOCK_GOES)('when %s: said once, when the block is gone', async (_when, code, attempts, words, reason) => {
    await session(from);
    // The tunnel is still held.
    rust({ ...ends(code, attempts), ...GOING, server_id: 'b' });
    expectOnlyTheReason(reason);
    // It is down, and the block is still up.
    rust({ ...ends(code, attempts), ...GOING });
    expectOnlyTheReason(reason);
    rust({ ...ends(code, attempts), kill_switch_lifted: true });
    expectSaid(words, false);
  });

  it.each(BLOCK_STAYS)('when %s: the always-on block stays, and what ends it', async (_when, code, attempts, words) => {
    await session(from);
    rust({ ...ends(code, attempts), kill_switch_blocking: true });
    expectSaid(words, true);
  });

  it('claims no block with the kill switch off', async () => {
    await session(from, false);
    rust(ends('quota_exceeded'));
    expectSaid(QUOTA_EXCEEDED_COPY, false);
  });

  it('a lift that failed: the last word is that traffic is still blocked, and what ends that', async () => {
    await session(from);
    rust({ ...ends('evicted'), ...GOING });
    expectOnlyTheReason(EVICTED_COPY);
    rust({ ...ends('evicted'), kill_switch_blocking: true });
    // Nothing reconnects a session that is over, so nothing speaks of that.
    const body = 'The VPN is off, but traffic is still blocked. Open BirdoVPN and click Disconnect.';
    expect(sendNotification.mock.calls).toEqual([[{ title: KILL_SWITCH_BLOCKING_TEXT, body }]]);
    expect(screen.getByText(EVICTED_COPY)).toBeInTheDocument();
    expect(screen.getByTestId('vpn-announcer').textContent).toContain(KILL_SWITCH_BLOCKING_TEXT);
    expect(document.body.textContent).not.toContain('no longer being blocked');
    // Linux tries again by itself, and that lift lands.
    sendNotification.mockClear();
    rust({ ...ends('evicted'), kill_switch_lifted: true });
    expectSaid(off(EVICTED_COPY), false);
  });

  it('is not said again for a connect that fails after it', async () => {
    await session(from);
    rust({ ...ends('quota_exceeded'), kill_switch_lifted: true });
    rust({ state: 'connecting' });
    expect(document.body.textContent).not.toContain('no longer being blocked');
    rust(ends('quota_exceeded'));
    expect(screen.getByText(QUOTA_EXCEEDED_COPY)).toBeInTheDocument();
  });
});
