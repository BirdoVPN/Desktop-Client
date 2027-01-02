/**
 * Dashboard — the Connect tab, mirroring iOS HomeView / Android HomeScreen.
 *
 * Layout:
 *  - Full-bleed WorldGlobe background (rotates only while idle)
 *  - HomeTopBar: Multi-Hop toggle (left), identity + Sign out (right)
 *  - StatusArea: the pill and its chips (kill switch, Stealth)
 *  - Bottom panel: stats (connected) → banners → server selector (single, or
 *    the Entry/Exit pair when Multi-Hop is armed) → Connect button
 *  - Server picker is a modal bottom sheet
 *
 * A VIEW over the store, nothing more (W2-001, W2-038). The status sync, tray
 * actions, notifications, auto-connect, deep links and data loading live in
 * the session controller (`session/controller.tsx`), which App mounts once for
 * the whole session — this component unmounts on every tab switch, and while
 * it owned them, none of them ran off the Connect tab.
 */
import { useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { Globe } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';
import { CompactConnectButton, ServerSelectorSheet, WorldGlobe } from './birdo';
import { HomeTopBar } from './home/HomeTopBar';
import { StatusArea } from './home/StatusArea';
import { StatsRow } from './home/StatsRow';
import { HomeBanners } from './home/HomeBanners';
import { MultiHopServerPair, ServerSelectorCard } from './home/ServerCards';
import { SignOutDialog } from './home/SignOutDialog';
import { hairline, motion as motionTokens, white } from '@/lib/birdo-theme';
import { connectCta } from '@/lib/vpn-display';
import { lowestPlanWith, planHasFeature, planName, titleCasePlan } from '@/lib/plan';
import { appealUrl, blockedUntilAnotherServer, vpnErrorCopy, type ErrorAction } from '@/lib/errors';
import { openWebsite } from '@/lib/links';
import { pairFault } from '@/lib/server-choice';
import { useAppStore, type Server } from '@/store/app-store';
import { selectDisplayState, selectRouteLocked } from '@/store/selectors';
import {
  connectPreferred,
  connectToServer,
  disconnectVpn,
  findLiveServer,
  resolveConnectTarget,
  switchToServer,
} from '@/session/vpn-actions';
import { persistSettings } from '@/session/settings-persist';
import { loadServers, loadSubscription } from '@/session/session-data';
import { resolveAnonymousAccount } from '@/utils/helpers';

/** Which hop the multi-hop server sheet is currently picking. */
type MultiHopTarget = 'entry' | 'exit';

export function Dashboard() {
  const [showServerSheet, setShowServerSheet] = useState(false);
  const [multiHopPickerTarget, setMultiHopPickerTarget] = useState<MultiHopTarget | null>(null);
  const [showSignOut, setShowSignOut] = useState(false);

  const {
    display,
    routeLocked,
    blocking,
    servers,
    serversStatus,
    serverPings,
    favoriteServers,
    currentServer,
    target,
    liveServer,
    liveMultiHop,
    userEmail,
    anonymous,
    plan,
    planGates,
    lastServerId,
    multiHopEnabled,
    entryId,
    exitId,
    pendingAction,
    toggleFavorite,
    covered,
  } = useAppStore(
    useShallow((s) => ({
      display: selectDisplayState(s),
      routeLocked: selectRouteLocked(s),
      blocking: s.killSwitchBlocking,
      servers: s.servers,
      serversStatus: s.serversStatus,
      serverPings: s.serverPings,
      favoriteServers: s.favoriteServers,
      currentServer: s.currentServer,
      target: resolveConnectTarget(s),
      liveServer: s.liveMultiHop
        ? s.servers.find((srv) => srv.id === s.liveMultiHop?.exitId) ?? null
        : findLiveServer(s.servers, s.liveServerId, s.liveServerName),
      liveMultiHop: s.liveMultiHop,
      userEmail: s.account.email ?? s.userEmail,
      anonymous: resolveAnonymousAccount(s.account).isAnon,
      plan: s.account.plan,
      planGates: s.planGates,
      lastServerId: s.lastServerId,
      multiHopEnabled: s.settings.multiHopEnabled,
      entryId: s.settings.multiHopEntryNodeId,
      exitId: s.settings.multiHopExitNodeId,
      pendingAction: s.pendingAction,
      toggleFavorite: s.toggleFavorite,
      // A pushed sub-screen (Plans & Pricing) is drawn opaque over this tab,
      // which stays mounted underneath it.
      covered: s.navStack.length > 0,
    })),
  );

  const isConnected = display === 'connected';
  // null = the plan is not known yet: no lock, no upsell (W2-011). MR-1517:
  // the server's plan-gating table decides, the built-in one where it is silent.
  const multiHopUnlocked = planHasFeature(plan, planGates, 'multiHop');
  const multiHopPlan = planName(lowestPlanWith('multiHop', planGates) ?? 'SOVEREIGN');

  // ── Multi-Hop route ─────────────────────────────────────────────────
  // While a session is up (or coming up) the pair shows the LIVE route and
  // cannot be edited: editing it used to relabel the cards while traffic kept
  // taking the old route (W2-010). In `error` no traffic takes any route, though
  // Rust can still name the one of a session that broke off: the pair is the
  // chosen one again, and free (MR-3510).
  // Multi-Hop can be on while the session takes one hop: a birdo://connect link
  // names one server and is accepted as that. The card then names that server,
  // not the pair, which is only what the next Connect takes (MR-3619).
  const inSession = isConnected || display === 'reconnecting' || display === 'switching';
  const liveRoute = routeLocked ? liveMultiHop : null;
  const showPair = liveRoute !== null || (multiHopEnabled && !inSession);
  const byId = (id: string | null | undefined) => servers.find((s) => s.id === id) ?? null;
  const entryServer = byId(liveRoute?.entryId ?? entryId);
  const exitServer = byId(liveRoute?.exitId ?? exitId);
  const fault = entryServer && exitServer ? pairFault(entryServer, exitServer) : null;
  const multiHopReady = !!(multiHopEnabled && entryServer && exitServer && !fault);

  const cta = connectCta(display, { blocking, multiHopArmed: showPair, multiHopReady });
  const midTransition = display === 'connecting' || display === 'switching' || display === 'disconnecting';

  const notice: ReturnType<typeof useAppStore.getState>['showNotice'] = (n) =>
    useAppStore.getState().showNotice(n);

  const sayRouteLocked = () => notice({ text: 'Disconnect to change your route.', tone: 'info' });

  // Clears the route too, so the single selector returns clean.
  const turnOffMultiHop = () => {
    if (routeLocked) sayRouteLocked();
    else void persistSettings({ multiHopEnabled: false, multiHopEntryNodeId: null, multiHopExitNodeId: null });
  };

  const handleToggleMultiHop = () => {
    // Off needs no plan. After a downgrade it is the way back to a connection
    // through one server, so it comes before the plan check (MR-3510).
    if (multiHopEnabled) {
      turnOffMultiHop();
      return;
    }
    if (multiHopUnlocked === null) {
      notice({ text: 'Checking your plan…', tone: 'info' });
      void loadSubscription(true);
      return;
    }
    if (!multiHopUnlocked) {
      notice({ text: `Multi-Hop is a ${multiHopPlan} feature. Upgrade to enable.`, tone: 'info' });
      useAppStore.getState().pushRoute('pricing');
      return;
    }
    if (routeLocked) {
      sayRouteLocked();
      return;
    }
    void persistSettings({ multiHopEnabled: true });
  };

  const upsellLocked = (server: Server) => {
    const which = server.minPlan ? `the ${titleCasePlan(server.minPlan)} plan` : 'a higher plan';
    notice({
      text: `This server requires ${which}. Upgrade to unlock.`,
      tone: 'info',
      actionLabel: 'View plans',
      onAction: () => useAppStore.getState().pushRoute('pricing'),
    });
  };

  const handlePickServer = (server: Server) => {
    const s = useAppStore.getState();
    const d = selectDisplayState(s);
    // On a live single-hop session, picking another node is a real switch.
    if ((d === 'connected' || d === 'reconnecting') && !s.liveMultiHop && liveServer?.id !== server.id) {
      void switchToServer(server);
      return;
    }
    // MR-2390: traffic is blocked on purpose until the user chooses another
    // server (a drained server with nowhere to go, under the always-on kill
    // switch). The pick is that choice, so it connects; Rust keeps the block
    // until the new tunnel is up. It used to change only the card, under a
    // Disconnect button that drops the block.
    if (
      d === 'error' &&
      !s.settings.multiHopEnabled &&
      blockedUntilAnotherServer(s.vpnError ?? s.commandError, s.killSwitchBlocking)
    ) {
      void connectToServer(server);
      return;
    }
    // MR-3617: the same for every error whose button is Choose server, while
    // traffic is held: a switch that failed after the old tunnel was gone, or
    // a connect refused before it began, which leaves "Not connected". And for
    // a connect over a limit of its own (MR-3654): it has no button, but the
    // server's sentence can say "pick another location".
    const error = s.vpnError ?? s.commandError;
    if (
      (d === 'error' || d === 'disconnected') &&
      s.killSwitchBlocking &&
      !s.settings.multiHopEnabled &&
      error !== null &&
      (vpnErrorCopy(error, true).action === 'choose_server' || error.server_sentence !== undefined)
    ) {
      void connectToServer(server);
      return;
    }
    s.setCurrentServer(server);
  };

  const handlePickMultiHop = (server: Server) => {
    if (multiHopPickerTarget === 'entry') void persistSettings({ multiHopEntryNodeId: server.id });
    else if (multiHopPickerTarget === 'exit') void persistSettings({ multiHopExitNodeId: server.id });
    setMultiHopPickerTarget(null);
  };

  const handleBannerAction = (action: ErrorAction) => {
    const s = useAppStore.getState();
    switch (action) {
      case 'view_plans':
        s.pushRoute('pricing');
        break;
      case 'open_settings':
        s.setTab('settings');
        break;
      case 'appeal': {
        // The review page `account_restricted` named, if it is a plain path.
        const error = s.vpnError ?? s.commandError;
        const url = error ? appealUrl(error) : null;
        if (url) openWebsite(url);
        break;
      }
      case 'choose_server':
        // With the pair on screen, the server to choose is one of the two: a
        // pick in the single-server list would change nothing here.
        if (!showPair) setShowServerSheet(true);
        else if (routeLocked) sayRouteLocked();
        else setMultiHopPickerTarget('entry');
        break;
      case 'turn_off_multi_hop':
        turnOffMultiHop();
        break;
      case 'connect':
      case 'retry':
        void connectPreferred();
        break;
      case 'disconnect':
        void disconnectVpn();
        break;
      default:
        break;
    }
  };

  const handleCta = () => {
    if (cta.action === 'disconnect') void disconnectVpn();
    else if (cta.action === 'connect') void connectPreferred();
  };

  // The automatic pick, not a server the user chose or last used (W2-028).
  const isFastest =
    !!target && !isConnected && target.id !== currentServer?.id && target.id !== lastServerId;
  const cardServer = isConnected && liveServer ? liveServer : target;
  const serverIp = liveServer?.ipAddress ?? liveServer?.hostname ?? null;
  const sheetOpen = showServerSheet || multiHopPickerTarget !== null;

  return (
    // No ambient pixel grid behind this tab (App.tsx, as on Android): the
    // globe is the backdrop, over the window's black.
    <div className="relative h-full overflow-hidden">
      {/* Globe background — hidden while a sheet is open to avoid flicker */}
      {!sheetOpen && (
        <WorldGlobe
          servers={servers}
          selectedServerId={(isConnected ? liveServer : target)?.id ?? null}
          isConnected={isConnected}
          // Rotate only while idle. Connected is the steady state a VPN client
          // sits in for days; an infinite transform there means the compositor
          // never idles, for a decoration nobody is watching. Nor while a
          // sub-screen covers it: nobody can see it then either.
          autoRotate={!isConnected && !covered}
        />
      )}

      <HomeTopBar
        userEmail={userEmail}
        anonymous={anonymous}
        multiHopArmed={multiHopEnabled}
        multiHopUnlocked={multiHopUnlocked}
        multiHopPlan={multiHopPlan}
        multiHopLocked={routeLocked}
        onToggleMultiHop={handleToggleMultiHop}
        onSignOut={() => setShowSignOut(true)}
      />

      <StatusArea />

      <div className="pointer-events-none absolute inset-0 flex flex-col">
        <div className="flex-1" />
        <div
          className="pointer-events-auto rounded-t-birdo-xl px-5 pt-4 pb-4"
          style={{
            // Near-opaque fill instead of backdrop-filter blur — the blur
            // shader smears the repainting globe into vertical streaks on
            // WebView2 GPUs.
            backgroundColor: 'rgba(11,11,16,0.97)',
            borderTop: `1px solid ${hairline.soft}`,
          }}
        >
          <AnimatePresence>
            {isConnected && (
              <motion.div
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                transition={{ duration: motionTokens.standard, delay: 0.08 }}
              >
                <StatsRow />
                {/* The node's address, labelled as such: this is where the
                    tunnel terminates (the exit, for Multi-Hop), not a
                    measured public IP (W2-031). */}
                {serverIp && (
                  <div
                    className="mt-2 flex items-center justify-center gap-1.5 text-xs"
                    style={{ color: white.w60 }}
                  >
                    <Globe size={12} aria-hidden />
                    <span>Server IP</span>
                    <span className="font-mono" style={{ color: white.w80 }}>
                      {serverIp}
                    </span>
                  </div>
                )}
                <div className="h-2.5" />
              </motion.div>
            )}
          </AnimatePresence>

          <HomeBanners onAction={handleBannerAction} />

          {showPair ? (
            <MultiHopServerPair
              entry={entryServer}
              exit={exitServer}
              fault={fault}
              disabled={midTransition}
              routeLocked={routeLocked}
              onPickEntry={() => setMultiHopPickerTarget('entry')}
              onPickExit={() => setMultiHopPickerTarget('exit')}
            />
          ) : (
            <ServerSelectorCard
              server={cardServer}
              isFastest={isFastest}
              serversStatus={serversStatus}
              switching={pendingAction === 'switching'}
              disabled={midTransition}
              onClick={() => {
                // Always opens: on an empty or failed list the sheet explains
                // and offers Retry, instead of a card that did nothing (W2-014).
                if (serversStatus === 'error') void loadServers(true);
                setShowServerSheet(true);
              }}
            />
          )}
          <div className="h-2.5" />

          <CompactConnectButton
            state={cta.look}
            label={cta.label}
            busy={cta.busy}
            disabled={cta.action === 'none'}
            onClick={handleCta}
          />
        </div>
      </div>

      <ServerSelectorSheet
        open={showServerSheet}
        servers={servers}
        status={serversStatus}
        pings={serverPings}
        selectedServerId={(isConnected ? liveServer : currentServer)?.id ?? null}
        favoriteServers={favoriteServers}
        onSelect={handlePickServer}
        onSelectLocked={upsellLocked}
        onToggleFavorite={toggleFavorite}
        onRetry={() => void loadServers(true)}
        onDismiss={() => setShowServerSheet(false)}
      />

      <ServerSelectorSheet
        open={multiHopPickerTarget !== null}
        title={multiHopPickerTarget === 'entry' ? 'Choose entry server' : 'Choose exit server'}
        servers={servers}
        status={serversStatus}
        pings={serverPings}
        selectedServerId={multiHopPickerTarget === 'entry' ? entryId : exitId}
        favoriteServers={favoriteServers}
        onSelect={handlePickMultiHop}
        onSelectLocked={upsellLocked}
        onToggleFavorite={toggleFavorite}
        onRetry={() => void loadServers(true)}
        onDismiss={() => setMultiHopPickerTarget(null)}
      />

      <SignOutDialog open={showSignOut} onClose={() => setShowSignOut(false)} />
    </div>
  );
}
