/**
 * The session controller: everything that watches or drives the VPN for the
 * lifetime of a signed-in session, mounted ONCE by App — above the biometric
 * cover and the update wall, independent of which tab is showing (W2-001).
 *
 * All of this used to live in Dashboard, which AppShell unmounts on every tab
 * switch and App unmounts under the lock and the wall. So with the window on
 * Settings, or hidden to the tray behind Hide App Contents, nothing polled:
 * the tunnel could drop, reconnect or give up with no notification, and tray
 * Quick Connect / Disconnect restored the window and then did nothing because
 * nobody was listening. Auto-connect ran again on every return to Home (W2-002).
 *
 * Rust is the source of truth (contract v2): it pushes `vpn-status-changed`
 * from its state choke point. The `get_vpn_status` read here is only a resync
 * fallback — on start, when the window comes back, and every
 * `RESYNC_INTERVAL_MS` while it is visible — and both paths go through the
 * store's seq check, so a slow read can never undo a newer event (W2-009).
 */
import { useEffect, useRef } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { parseQuotaWarning, parseSessionExpired, parseVpnStats, parseVpnStatus } from '@/lib/ipc';
import { giveUpCopy, heldCopy, quotaGraceMessage, vpnErrorCopy } from '@/lib/errors';
import { openWebsite, websiteUrl } from '@/lib/links';
import { useAppStore, type Server } from '@/store/app-store';
import { selectTunnelActive, selectWithoutStealth } from '@/store/selectors';
import { STEALTH_AFTER_RECONNECT_COPY, STEALTH_NOT_IN_PLAN_COPY } from '@/components/home/HomeBanners';
import { endSession } from '@/session/session';
import {
  loadAdminStatus,
  loadServers,
  loadSubscription,
  resetSessionData,
} from '@/session/session-data';
import {
  connectPreferred,
  findLiveServer,
  QUICK_CONNECT_REFUSED_EVENT,
  resumeAfterUpdate,
  showQuickConnectRefusal,
  takeFailedUpdate,
  takeUpdateResume,
  UPDATE_NOT_INSTALLED_COPY,
} from '@/session/vpn-actions';
import {
  ALWAYS_ON_FALLBACK_COPY,
  forgetKillSwitchChoices,
  persistSettings,
  reloadSettings,
  retryOwed,
  watchKillSwitchAcrossDials,
  watchOwedReapply,
} from '@/session/settings-persist';
import { useCustomDnsGate } from '@/session/custom-dns-gate';
import { recordConsentInRust, UNATTENDED_CONNECT_HELD_COPY } from '@/session/consent-sync';
import { setHiddenToTray, windowVisible } from '@/session/window-visible';
import {
  connectionNotification,
  connectionSeen,
  initNotifications,
  notifyConnected,
  notifyConnectionError,
  notifyConnectionLost,
  notifyDisconnected,
  notifyKillSwitchActive,
  notifyQuotaGrace,
  notifyReconnected,
  notifyWithoutStealth,
} from '@/utils/notifications';

export const RESYNC_INTERVAL_MS = 10_000;
export const STATS_INTERVAL_MS = 2_000;

/** `listen` resolves asynchronously; tear down whichever way it settles. */
function unlistenLater(p: Promise<UnlistenFn>): () => void {
  return () => {
    p.then((off) => off()).catch(() => {});
  };
}

function useStatusSync(): void {
  useEffect(() => {
    let disposed = false;
    const apply = (raw: unknown) => {
      const st = parseVpnStatus(raw);
      if (st && !disposed) useAppStore.getState().applyVpnStatus(st);
    };
    const resync = () => {
      invoke('get_vpn_status').then(apply).catch(() => {
        /* the next event or resync catches up */
      });
    };

    const offStatus = unlistenLater(listen('vpn-status-changed', (e) => apply(e.payload)));
    const offShown = unlistenLater(
      listen('app-shown', () => {
        setHiddenToTray(false);
        resync();
      }),
    );
    const offHidden = unlistenLater(
      listen('app-hidden', () => {
        setHiddenToTray(true);
      }),
    );
    const onVisibility = () => {
      if (windowVisible()) resync();
    };
    document.addEventListener('visibilitychange', onVisibility);
    const timer = setInterval(() => {
      if (windowVisible()) resync();
    }, RESYNC_INTERVAL_MS);
    resync();

    return () => {
      disposed = true;
      offStatus();
      offShown();
      offHidden();
      document.removeEventListener('visibilitychange', onVisibility);
      clearInterval(timer);
    };
  }, []);
}

/**
 * Counters only (the contract never pushes stats): polled while the window is
 * visible and a tunnel is up, and not at all otherwise — nobody reads a byte
 * count in the tray.
 */
function useStatsPoll(): void {
  const connected = useAppStore((s) => s.connectionState === 'connected');
  useEffect(() => {
    if (!connected) {
      useAppStore.getState().setLiveStats(null);
      return;
    }
    let disposed = false;
    const poll = () => {
      if (!windowVisible()) return;
      invoke('get_vpn_stats')
        .then((raw) => {
          const stats = parseVpnStats(raw);
          if (!disposed && stats) useAppStore.getState().setLiveStats(stats);
        })
        .catch(() => {});
    };
    poll();
    const timer = setInterval(poll, STATS_INTERVAL_MS);
    const onVisibility = () => {
      if (windowVisible()) poll();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      disposed = true;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [connected]);
}

/**
 * Tray Quick Connect and Disconnect run in Rust (W1-023, W2-003): they must work
 * with the window hidden, behind the biometric cover or with the webview
 * suspended, so the UI no longer acts on the `tray-*` events — acting as well
 * dialled twice. Rust cannot read this store, though, so mirror the user's
 * server into the Rust setting quick-connect does read (`preferred_server_id`):
 * the tray then dials the server the Connect button would, not merely the
 * least-loaded one. Waits for hydration because `persistSettings` writes the
 * whole settings object, and writing it before Rust's copy has loaded would
 * replace the user's settings with defaults.
 *
 * MR-2513: the server's country goes with it (`preferredServerCountry`) when
 * the USER chose it, so the tray's Quick Connect stays in that country when the
 * server cannot be used, even once it is gone from the list. A server the
 * client chose (`lastServerOrigin` 'automatic') carries none and may be left
 * for the best server anywhere. A server saved before the country was recorded
 * gets it once the list names it. Until then, and for a server the list no
 * longer names, the saved country is kept.
 */
function usePreferredServerMirror(): void {
  const lastServerId = useAppStore((s) => s.lastServerId);
  const origin = useAppStore((s) => s.lastServerOrigin);
  const servers = useAppStore((s) => s.servers);
  const hydrated = useAppStore((s) => s.settingsHydrated);
  useEffect(() => {
    if (!hydrated || !lastServerId) return;
    const saved = useAppStore.getState().settings;
    const savedCountry = saved.preferredServerId === lastServerId ? (saved.preferredServerCountry ?? null) : null;
    const listed = servers.find((s) => s.id === lastServerId)?.countryCode || null;
    const country = origin === 'automatic' ? null : (listed ?? savedCountry);
    if (saved.preferredServerId === lastServerId && (saved.preferredServerCountry ?? null) === country) return;
    void persistSettings({ preferredServerId: lastServerId, preferredServerCountry: country }, { quiet: true });
  }, [hydrated, lastServerId, origin, servers]);
}

/**
 * The tray's Quick Connect was refused, and Rust has brought the window up
 * (MR-3620). The next click in the tray ends that error, as the next command of
 * the window does. Nothing else: Rust runs both itself.
 */
function useQuickConnectRefusal(): void {
  useEffect(() => {
    const clear = () => useAppStore.getState().setCommandError(null);
    const off = [
      unlistenLater(listen(QUICK_CONNECT_REFUSED_EVENT, (e) => showQuickConnectRefusal(e.payload))),
      unlistenLater(listen('tray-quick-connect', clear)),
      unlistenLater(listen('tray-disconnect', clear)),
    ];
    return () => off.forEach((stop) => stop());
  }, []);
}

/**
 * Contract §3.3: Rust already tore down and cleared tokens; route to Login and
 * say why. Renderless, and mounted by App for its whole life, signed in or not
 * (MR-3300): Rust sends this only after the teardown, when the command that met
 * the 401 has often signed the UI out already, and with it unmounted
 * `VpnSessionController`. Listened to there, the event was then lost, and the
 * reason with it. The same at a start whose stored session is refused.
 */
export function SessionEndListener(): null {
  useEffect(
    () => unlistenLater(listen('session-expired', (e) => endSession(parseSessionExpired(e.payload)))),
    [],
  );
  return null;
}

function useSessionData(): void {
  useEffect(() => {
    void reloadSettings();
    void loadAdminStatus();
    void loadSubscription();
    void loadServers();
    // Coming back from the tray: refresh whatever is past its TTL.
    const offShown = unlistenLater(
      listen('app-shown', () => {
        void loadSubscription();
        void loadServers();
      }),
    );
    return () => {
      offShown();
      resetSessionData();
      // Sign-out (follow-up 3 to the review of #222): this session's kill
      // switch choices end with it. Kept, a same-run sign-in re-read the
      // settings under the last session's this-connection OFF, and the
      // toggle showed OFF over a saved ON with no connection to be off for.
      forgetKillSwitchChoices();
    };
  }, []);
}

/**
 * Auto-Connect, once per signed-in session (W2-002; iOS runs it once per login
 * state change). It waits for the saved settings and the server list, so it
 * can connect to the user's own server rather than whatever sorts first, and a
 * ref — not the mount — is what makes it once: this component outlives tab
 * switches, the lock and the wall, and the ref outlives StrictMode's re-run.
 *
 * The first start after an update puts back the session the update ended,
 * Auto-Connect on or off (MR-1861): the installer closed the app under a
 * protected user, who used to come back disconnected. Rust hands that session
 * out once — first start of a new version (or of the old one, when the update
 * could not be installed, MR-3026), connected when the update began, within the
 * hour (`commands::update_resume`) — and it takes Auto-Connect's
 * place for this run. Asked here because this controller only exists signed
 * in and past consent: it never signs anyone in. Asked behind the same gates
 * as Auto-Connect (review of #276, L2): a user who connects or disconnects
 * before the list settles — or while Rust answers — has made the choice.
 *
 * Neither dials until Rust's own record of the consent holds the current
 * text (MR-1607, `consent-sync.ts`): the record the tray asks. It is written
 * from this store first, so an install that accepted the text in an earlier
 * build is never held back by a record it has not had the chance to write.
 * A record that cannot be written holds both back, and the user is told.
 *
 * MR-2016: the resume is TAKEN before that write, on purpose. Taking it is
 * what tells this controller there is a session to put back, and so whether
 * to say that nothing reconnected. Left untaken it would be lost all the same:
 * Rust deleted the record from disk at start (used once, MR-1933), keeps it in
 * memory for this run only, every Quit discards it, and nothing but this
 * controller, once per run, ever takes it.
 */
function useAutoConnectOnce(): void {
  const done = useRef(false);
  // Any change of state since mount, including one while Rust answers below.
  const moved = useRef(false);
  const hydrated = useAppStore((s) => s.settingsHydrated);
  const serversSettled = useAppStore(
    (s) => s.serversStatus === 'ready' || s.serversStatus === 'error',
  );
  // Once this run has connected or disconnected, Auto-Connect's moment has
  // passed (round 7 of the review of #222, N3): settings that count as loaded
  // only later — a save landing after a start-up that could not verify the
  // file (24dc7f2) — must not dial on their own, after a Disconnect the user
  // chose.
  useEffect(
    () =>
      useAppStore.subscribe((next, prev) => {
        if (next.connectionState !== prev.connectionState) {
          done.current = true;
          moved.current = true;
        }
      }),
    [],
  );
  useEffect(() => {
    if (done.current || !hydrated || !serversSettled) return;
    done.current = true;
    void (async () => {
      const resume = await takeUpdateResume();
      if (moved.current || selectTunnelActive(useAppStore.getState())) return;
      if (!resume && !useAppStore.getState().settings.autoConnect) return;
      const consented = await recordConsentInRust();
      const s = useAppStore.getState();
      if (moved.current || selectTunnelActive(s)) return;
      if (!consented) {
        s.showNotice({ text: UNATTENDED_CONNECT_HELD_COPY, tone: 'danger' });
        return;
      }
      if (resume) {
        void resumeAfterUpdate(resume);
        return;
      }
      // Nobody clicked: a server the user chose stays in its country (MR-2492).
      if (s.settings.autoConnect) void connectPreferred({ unattended: true });
    })();
  }, [hydrated, serversSettled]);
}

/**
 * MR-3026: an in-app update that the installer could not finish closed the app
 * all the same, and the installer started the old version again. Say so, once:
 * Rust hands the answer out once per run. A session that comes back says it in
 * its own text (`resumeAfterUpdate`), which replaces this one.
 */
function useFailedUpdateNotice(): void {
  useEffect(() => {
    void (async () => {
      if (await takeFailedUpdate()) {
        useAppStore.getState().showNotice({ text: UPDATE_NOT_INSTALLED_COPY, tone: 'danger' });
      }
    })();
  }, []);
}

function serverLabel(server: Server | null, fallback: string | null): string {
  return server?.name || fallback || '';
}

function useConnectionNotifications(): void {
  useEffect(() => {
    void initNotifications();
    return useAppStore.subscribe((next, prev) => {
      // Signed out: that clears the state here, whatever the tunnel does. What
      // became of the VPN is Rust's to say (`vpn-ended.ts`).
      if (prev.isAuthenticated && !next.isAuthenticated) return;
      if (
        next.connectionState === prev.connectionState &&
        next.killSwitchBlocking === prev.killSwitchBlocking &&
        next.killSwitchEnding === prev.killSwitchEnding
      ) {
        return;
      }
      connectionSeen(next.connectionState);
      const err = next.vpnError ?? next.commandError;
      const event = connectionNotification(
        {
          state: prev.connectionState,
          blocking: prev.killSwitchBlocking,
          ending: prev.killSwitchEnding,
          lifted: prev.killSwitchLifted,
        },
        {
          state: next.connectionState,
          blocking: next.killSwitchBlocking,
          ending: next.killSwitchEnding,
          lifted: next.killSwitchLifted,
          saysWhatHolds: next.giveUp !== null || heldCopy(err) !== null,
        },
        next.pendingAction !== null,
      );
      if (!event) return;
      switch (event.kind) {
        case 'protected': {
          // A switch that failed comes back to the session Rust kept, the same
          // tunnel (`connectedAt`) to the same server: "Protected via" the old
          // one read as the answer to the pick. The command's own notice says
          // why (`noticeKeptSession`). A new tunnel to that server is news.
          if (
            next.pendingAction === 'switching' &&
            next.liveServerId === prev.liveServerId &&
            next.connectedAt === prev.connectedAt
          ) {
            break;
          }
          const withoutStealth = selectWithoutStealth(next);
          if (withoutStealth !== null) {
            notifyWithoutStealth(
              withoutStealth === 'plan' ? STEALTH_NOT_IN_PLAN_COPY : STEALTH_AFTER_RECONNECT_COPY,
            );
            break;
          }
          // The EXIT is where traffic leaves, so it is the server and IP the
          // user is "via" — for Multi-Hop the entry node was named before
          // (W2-031).
          const route = next.liveMultiHop;
          const live = route
            ? next.servers.find((s) => s.id === route.exitId) ?? null
            : findLiveServer(next.servers, next.liveServerId, next.liveServerName);
          const name = route
            ? `${route.entryName || 'entry'} → ${route.exitName || 'exit'}`
            : serverLabel(live, next.liveServerName);
          const details = {
            ip: live?.ipAddress ?? live?.hostname ?? null,
            location: live ? [live.city, live.country].filter(Boolean).join(', ') : null,
          };
          if (event.reconnected) notifyReconnected(name, details);
          else notifyConnected(name, details);
          break;
        }
        case 'reconnecting':
          notifyConnectionLost();
          break;
        case 'not_connected':
          notifyDisconnected();
          break;
        case 'error':
          // A give-up says that reconnecting stopped and whether traffic is
          // still blocked, as the Home banner does (REVIEW-WIN-009).
          notifyConnectionError(
            next.giveUp
              ? giveUpCopy(next.giveUp, err, next.killSwitchBlocking).message
              : err
                ? vpnErrorCopy(err, next.killSwitchBlocking, next.killSwitchLifted).message
                : 'The VPN connection stopped. Open BirdoVPN to reconnect.',
          );
          break;
        case 'blocking':
          notifyKillSwitchActive(next.connectionState === 'error');
          break;
      }
    });
  }, []);
}

/**
 * The card follows the tunnel: after a tray connect, auto-connect or a
 * Rust-side reconnect onto another node, show the server the tunnel is really
 * on — resolved against the loaded list, never a `{ name }` cast to a Server.
 */
function useSelectionFollowsTunnel(): void {
  const liveServerId = useAppStore((s) => s.liveServerId);
  const liveServerName = useAppStore((s) => s.liveServerName);
  const servers = useAppStore((s) => s.servers);
  const connected = useAppStore((s) => s.connectionState === 'connected');
  useEffect(() => {
    const s = useAppStore.getState();
    if (!connected || s.pendingAction !== null || s.liveMultiHop) return;
    const live = findLiveServer(servers, liveServerId, liveServerName);
    if (live && s.currentServer?.id !== live.id) {
      s.setCurrentServer(live);
      // MR-2569: who chose it is Rust's word for this session
      // (`serverOrigin`): the tray's Quick Connect taking a server of its own
      // says "automatic"; a drain, a deletion or the retry after no handshake
      // keeps the origin of the server it moved off, so a location the user
      // picked and Rust moved within its country stays the user's. It used to
      // be recorded as the client's pick, which the next connect could take
      // abroad. A status that does not say never makes a server the client's.
      const origin = s.liveServerOrigin ?? (live.id === s.lastServerId ? s.lastServerOrigin : 'user');
      s.setLastServerId(live.id, origin);
    }
  }, [liveServerId, liveServerName, servers, connected]);
}

/**
 * Deep links (birdo://connect/<id>). App.tsx validates and stages the id; this
 * resolves it against the server list — waiting for the list if it has not
 * loaded — and stages the target for an explicit Accept. A link is third-party
 * input: it NEVER moves the egress by itself, and it can never downgrade a live
 * Multi-Hop session to one hop.
 */
function useDeepLinkConnect(): void {
  const deepLinkAction = useAppStore((s) => s.deepLinkAction);
  const servers = useAppStore((s) => s.servers);
  useEffect(() => {
    if (!deepLinkAction) return;
    const s = useAppStore.getState();
    if (deepLinkAction.action !== 'connect' || !deepLinkAction.serverId) {
      // 'settings' is App.tsx's setTab; nothing to do here.
      s.setDeepLinkAction(null);
      return;
    }
    const target = servers.find((srv) => srv.id === deepLinkAction.serverId);
    if (!target) {
      if (servers.length > 0) {
        s.showNotice({ text: 'The server in that link is unknown for this account.', tone: 'danger' });
        s.setDeepLinkAction(null);
      }
      return;
    }
    s.setDeepLinkAction(null);
    if (!target.isOnline || !target.isAccessible) {
      s.showNotice({ text: 'That server is offline or not included in your plan.', tone: 'danger' });
      return;
    }
    if (selectTunnelActive(s) && s.liveMultiHop) {
      s.showNotice({
        text: 'That link would replace your Multi-Hop route with a single hop. Disconnect first if you meant to switch.',
        tone: 'danger',
      });
      return;
    }
    s.setDeepLinkConfirm(target);
  }, [deepLinkAction, servers]);
}

/**
 * Multi-Hop selections whose node was retired. The ids are persisted and
 * nothing removed them, so the picker sat blank and Connect refused with no
 * explanation. Pruned only against a NON-EMPTY list (an empty one is far more
 * likely a failed fetch than a fleet that ceased to exist) and never under a
 * live session's route.
 */
function useMultiHopPrune(): void {
  const servers = useAppStore((s) => s.servers);
  useEffect(() => {
    const s = useAppStore.getState();
    if (servers.length === 0 || selectTunnelActive(s)) return;
    const { multiHopEntryNodeId: entry, multiHopExitNodeId: exit } = s.settings;
    const live = new Set(servers.map((srv) => srv.id));
    const entryGone = !!entry && !live.has(entry);
    const exitGone = !!exit && !live.has(exit);
    if (!entryGone && !exitGone) return;
    void persistSettings({
      ...(entryGone ? { multiHopEntryNodeId: null } : {}),
      ...(exitGone ? { multiHopExitNodeId: null } : {}),
    });
    s.showNotice({
      text:
        entryGone && exitGone
          ? 'Both of your Multi-Hop servers were retired. Pick a new entry and exit.'
          : entryGone
            ? 'Your Multi-Hop entry server was retired. Pick a new one.'
            : 'Your Multi-Hop exit server was retired. Pick a new one.',
      tone: 'info',
    });
  }, [servers]);
}

/**
 * Rust rebuilt the session over the stealth transport because direct WireGuard
 * got no handshake (a DPI-filtered network). Said once, as information — the
 * "Stealth" chip reports it for the rest of the session. Never red.
 */
function useStealthFallbackNotice(): void {
  useEffect(
    () =>
      unlistenLater(
        listen('adaptive-transport-fallback', () => {
          useAppStore.getState().showNotice({
            text: 'This network blocks standard VPN traffic — using Stealth Mode.',
            tone: 'info',
          });
        }),
      ),
    [],
  );
}

/** MR-2514: what the user is told while Rust retries elsewhere, maybe abroad. */
const RELAY_RETRY_COPY =
  "That server didn't answer, so BirdoVPN is trying the best other server, " +
  'which may be in another country.';

/** MR-2514: the same, when the retry stays in the country (always so for a user's pick). */
const RELAY_RETRY_SAME_COUNTRY_COPY =
  "That server didn't answer, so BirdoVPN is trying another server in the same country.";

/**
 * The notice for a `relay-retry` payload, `{ origin, reach }`: who chose the
 * server that did not answer and how far the retry goes (classes, never a
 * server). A user's pick only ever moves within its country, and so does a
 * same-city or same-country retry; anything else, or no payload, gets the
 * wider sentence, which says only that it MAY be another country.
 */
function relayRetryCopy(payload: unknown): string {
  const p = (typeof payload === 'object' && payload !== null ? payload : {}) as { origin?: unknown; reach?: unknown };
  const inCountry = p.origin === 'user' || p.reach === 'same-city' || p.reach === 'same-country';
  return inCountry ? RELAY_RETRY_SAME_COUNTRY_COPY : RELAY_RETRY_COPY;
}

/**
 * MR-2514: the server never answered its first handshake, so Rust is
 * retrying the connect ONCE on another server: the client's pick on the best
 * one anywhere, a user's pick only within its own country (the owner's rule,
 * as on iOS). Said once, as information: the card follows the tunnel. Never
 * red.
 */
function useRelayRetryNotice(): void {
  useEffect(
    () =>
      unlistenLater(
        listen('relay-retry', (e) => {
          useAppStore.getState().showNotice({ text: relayRetryCopy(e.payload), tone: 'info' });
        }),
      ),
    [],
  );
}

/**
 * The Free allowance is used up and the server ends the session when its grace
 * window closes (birdo-web #590). Rust sends this once per session; the
 * session itself is untouched until the server ends it, which arrives as an
 * `error` status with `quota_exceeded`. Non-blocking: a notice in the window
 * and, since the app usually sits in the tray, a system notification.
 */
function useQuotaWarning(): void {
  useEffect(
    () =>
      unlistenLater(
        listen('quota-warning', (e) => {
          const text = quotaGraceMessage(parseQuotaWarning(e.payload).secondsRemaining);
          const s = useAppStore.getState();
          s.showNotice({
            text,
            tone: 'info',
            actionLabel: 'View plans',
            onAction: () => useAppStore.getState().pushRoute('pricing'),
          });
          notifyQuotaGrace(text);
        }),
      ),
    [],
  );
}

/**
 * Rust says other devices on a free account kept taking its one connection
 * (`deviceNotice` on a successful connect). The connection is up and stays up:
 * a notice in the window, with a way to the Devices page. Never red. It ends
 * with what to do if the device is not the user's, so it stays until it is
 * closed (MR-3708); a later connect does not put up the same one again.
 */
export function showDeviceNotice(payload: unknown): void {
  const p = typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
  const text = typeof p.message === 'string' ? p.message.trim() : '';
  if (!text) return;
  const { notice, showNotice } = useAppStore.getState();
  if (notice?.stays && notice.text === text) return;
  const manage = websiteUrl(typeof p.managePath === 'string' ? p.managePath : null);
  showNotice({
    text,
    tone: 'info',
    stays: true,
    ...(manage ? { actionLabel: 'Manage devices', onAction: () => openWebsite(manage) } : {}),
  });
}

function useDeviceNotice(): void {
  useEffect(() => unlistenLater(listen('device-notice', (e) => showDeviceNotice(e.payload))), []);
}

/**
 * The kill switch toggle across dials (round 5 of the review of #222;
 * `watchKillSwitchAcrossDials`).
 */
function useKillSwitchAcrossDials(): void {
  useEffect(() => watchKillSwitchAcrossDials(), []);
}

/**
 * The always-on kill switch is on, but this session could not hold its block
 * (Rust's `fall_back_to_reactive`): it runs on the standard kill switch
 * (`standard`), or on none (`none`). The switch still shows the saved choice,
 * so this says what is in force, and a line stays for as long as that is so
 * (`useNotInForce`). Retry rebuilds the tunnel, which tries it again.
 *
 * Rust tries always-on as it is saved, also while the kill switch is off. Then
 * the standard kill switch protects nothing, so the notice may not say it does.
 */
function useAlwaysOnUnavailableNotice(): void {
  useEffect(
    () =>
      unlistenLater(
        listen('always-on-unavailable', (e) => {
          const left = e.payload === 'none' ? 'none' : 'standard';
          useAppStore.setState({ alwaysOnFallback: left });
          const { killSwitchEnabled, lockdownMode } = useAppStore.getState().settings;
          if (!killSwitchEnabled || (left === 'standard' && !lockdownMode)) return;
          useAppStore.getState().showNotice({
            text: ALWAYS_ON_FALLBACK_COPY[left],
            tone: 'danger',
            actionLabel: 'Retry',
            onAction: retryOwed,
          });
        }),
      ),
    [],
  );
}

/** A setting changed during a reconnect, applied once it is up (`watchOwedReapply`). */
function useOwedReapply(): void {
  useEffect(() => watchOwedReapply(), []);
}

/** Renderless. Mounted by App for the whole signed-in session. */
export function VpnSessionController(): null {
  useStatusSync();
  useStatsPoll();
  usePreferredServerMirror();
  useCustomDnsGate();
  useQuickConnectRefusal();
  useSessionData();
  useFailedUpdateNotice();
  useAutoConnectOnce();
  useConnectionNotifications();
  useSelectionFollowsTunnel();
  useDeepLinkConnect();
  useMultiHopPrune();
  useStealthFallbackNotice();
  useRelayRetryNotice();
  useQuotaWarning();
  useDeviceNotice();
  useKillSwitchAcrossDials();
  useOwedReapply();
  useAlwaysOnUnavailableNotice();
  return null;
}
