/**
 * VpnSettings — pushed sub-screen, laid out as mobile's `VpnSettingsScreen.kt`
 * (owner, 2026-10-21: "exactly the same design as the mobile").
 *
 * Sections: SECURITY (Stealth Mode, BirdoShield), NETWORK (Local Network
 * Sharing), WIREGUARD (the port, which is not a choice, + MTU), then the info
 * note. Kill Switch Exceptions moved to Settings › VPN, where mobile has Split
 * Tunneling. One row per card, title and control only: a row says something
 * more only while it cannot be used, and why.
 *
 * Every setting here shapes the tunnel, so each save goes through
 * `persistSettings(…, { reapply: true })`: saved, rolled back and reported if
 * the save fails, and applied to a live session by one debounced fail-closed
 * rebuild. The MTU field is a draft saved when the field is left (W2-007):
 * saving per keystroke rebuilt the tunnel on every digit.
 *
 * The port is not a choice (MR-920, Android and iOS parity): the relays accept
 * WireGuard on 51820 only (WIN-FIX-3). The "53" preset and custom port this
 * screen used to offer failed the handshake on every one of them, and the
 * "51820" choice that outlived them dialled what Automatic dials. The card says
 * so; a saved value is still migrated by Rust (`migrate_wireguard_port`) and
 * by the store (`normalizeWireGuardPort`).
 */
import { useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { EyeOff, Shield, Network, Router, SlidersHorizontal, Info } from 'lucide-react';
import { BirdoTopBar, BirdoTextField } from '@/components/birdo';
import {
  SettingsCard,
  SettingsCheckRow,
  SettingsNote,
  SettingsSectionHeader,
  SettingsToggle,
  SettingsValueRow,
} from '@/components/settings/SettingsRows';
import { AdminOwnedSettingsNote } from '@/components/settings/AdminOwnedSettingsNote';
import { useAppStore } from '@/store/app-store';
import { isValidMtu } from '@/utils/helpers';
import { white, status, brand } from '@/lib/birdo-theme';
import { lowestPlanWith, planHasFeature, planName } from '@/lib/plan';
import { persistSettings } from '@/session/settings-persist';
import { NotInForceBanner } from '@/components/home/HomeBanners';
import { loadSubscription } from '@/session/session-data';

/** The one line Local Network Sharing keeps (owner, 2026-11-07; mobile's text). */
export const LOCAL_NETWORK_SHARING_WARNING = 'While on, devices on your local network can reach this device.';

/** The Stealth Mode row while it is on and the plan does not include it. */
export const STEALTH_NO_EFFECT_COPY = "Stealth Mode isn't included in your plan, so this setting has no effect.";

export function VpnSettings() {
  const { settings, popRoute, pushRoute, plan, planGates, connectionState, dnsFilteringAvailable, reapplying } =
    useAppStore(
    useShallow((s) => ({
      settings: s.settings,
      popRoute: s.popRoute,
      pushRoute: s.pushRoute,
      plan: s.account.plan,
      planGates: s.planGates,
      connectionState: s.connectionState,
      dnsFilteringAvailable: s.dnsFilteringAvailable,
      reapplying: s.reapplying,
    })),
  );
  const connected = connectionState === 'connected';
  const save = (patch: Parameters<typeof persistSettings>[0]) => void persistSettings(patch, { reapply: true });

  // Stealth Mode is OPERATIVE+ (enforced server-side too). `null` = the plan is
  // not known yet: the row waits instead of showing a paying user a lock.
  // MR-1517: the server's plan-gating table decides, the built-in one where it
  // is silent.
  //
  // The plan decides only who may turn it ON. A switch that is on is shown on,
  // and can be turned off on any plan or none: shown off and locked, a choice
  // that outlived its plan could not be taken back.
  const stealthUnlocked = planHasFeature(plan, planGates, 'stealthMode');
  const stealthWaits = !settings.stealthMode && stealthUnlocked === null;
  const stealthPlan = planName(lowestPlanWith('stealthMode', planGates) ?? 'OPERATIVE');

  // BirdoShield vs Custom DNS (PR #160 review, must-fix 1): the Rust tunnel
  // builder applies the user's Custom DNS servers BEFORE the server-supplied
  // resolver, so with Custom DNS in force the filtering resolver is never
  // written into the tunnel — zero filtering. The row reads OFF, is disabled
  // and says why; Rust's `effective_dns_filtering` applies the same rule.
  // Custom DNS is "in force" only while its switch is on AND it has addresses
  // (the addresses are kept while it is off, P1-parity-042).
  const customDnsActive = settings.customDnsEnabled && (settings.customDns ?? []).length > 0;

  // BirdoShield fleet gate. Owner 2026-11-13: the row exists ONLY while the gate
  // is known to be on (`=== true`); off or unknown HIDES it. The app store starts
  // it unknown (`undefined`) and only a config fetch that answers with a boolean
  // moves it, so a cold start, or a client that never reaches the web app, shows
  // no row. Hiding is not clearing: the saved `settings.dnsFiltering` is
  // untouched and comes back with the row once the gate is on.
  const fleetGateOff = dnsFilteringAvailable !== true;

  // Custom DNS replaces the filtering resolver, so with it active the row reads
  // OFF and disabled (and says why); clearing Custom DNS restores the choice.
  const shieldBlocked = customDnsActive;

  // ── MTU (a draft while custom) ─────────────────────────────────────────────
  const mtuAuto = settings.wireGuardMtu === 0;
  const [mtuDraft, setMtuDraft] = useState(settings.wireGuardMtu > 0 ? String(settings.wireGuardMtu) : '');
  const [mtuError, setMtuError] = useState<string | null>(null);
  // A change Rust could not apply is put back (WIN-FIX-3): follow the saved
  // value when it changes under the field (it does not while typing). Adjusted
  // during render, the way React documents for state derived from a prop.
  const [mtuSaved, setMtuSaved] = useState(settings.wireGuardMtu);
  if (mtuSaved !== settings.wireGuardMtu) {
    setMtuSaved(settings.wireGuardMtu);
    setMtuDraft(settings.wireGuardMtu > 0 ? String(settings.wireGuardMtu) : '');
  }
  const commitMtu = () => {
    const v = mtuDraft.trim();
    if (!v) return;
    if (!isValidMtu(v)) {
      setMtuError('Enter a value from 1280 to 1500.');
      return;
    }
    setMtuError(null);
    if (Number(v) !== settings.wireGuardMtu) save({ wireGuardMtu: Number(v) });
  };

  return (
    // Transparent so the App-level PixelCanvas backdrop shows through.
    <div className="flex h-full flex-col">
      <BirdoTopBar title="VPN Settings" onBack={popRoute} />

      <div className="flex-1 overflow-y-auto">
        <div className="flex flex-col gap-1 px-4 pb-8 pt-2">
          <AdminOwnedSettingsNote />
          <NotInForceBanner />
          {/* ── SECURITY ──────────────────────────────────────────────── */}
          <SettingsSectionHeader title="Security" />

          {/* Title without "· Premium" (P1-parity-032): a paying user saw an
              upsell word on a setting they own. When locked, the whole row
              routes to the plans — one affordance, not a dead switch plus a
              separate link. */}
          <SettingsToggle
            rowStyle="bare"
            icon={EyeOff}
            iconColor={status.blue}
            title="Stealth Mode"
            status={
              stealthWaits
                ? 'Checking your plan…'
                : settings.stealthMode && stealthUnlocked === false
                  ? STEALTH_NO_EFFECT_COPY
                  : undefined
            }
            checked={settings.stealthMode}
            onCheckedChange={(v) => save({ stealthMode: v })}
            enabled={!stealthWaits}
            locked={
              !settings.stealthMode && stealthUnlocked === false
                ? { onClick: () => pushRoute('pricing'), label: stealthPlan }
                : undefined
            }
          />
          {stealthWaits && (
            <button
              type="button"
              onClick={() => void loadSubscription(true)}
              className="self-start px-1 pb-1 text-xs font-semibold"
              style={{ color: brand.accentSoft }}
            >
              Retry
            </button>
          )}
          {/* BirdoShield (D18): per-device DNS filtering, sent as the
              `dnsFiltering` connect flag by BOTH Rust dial paths. No plan
              gate. HIDDEN while the fleet gate is not known to be on (owner
              2026-11-13); Custom DNS blocks it and then the row says so:
              that reason is the only text a row carries. */}
          {!fleetGateOff && (
            <SettingsToggle
              rowStyle="bare"
              icon={Shield}
              iconColor={brand.accent}
              title="BirdoShield"
              status={
                customDnsActive
                  ? 'Custom DNS overrides BirdoShield. Turn off Custom DNS Servers under Settings › VPN to use the filtering resolver.'
                  : undefined
              }
              checked={settings.dnsFiltering && !shieldBlocked}
              onCheckedChange={(v) => save({ dnsFiltering: v })}
              enabled={!shieldBlocked}
            />
          )}

          {/* ── NETWORK ───────────────────────────────────────────────── */}
          <SettingsSectionHeader title="Network" />
          <SettingsToggle
            rowStyle="bare"
            icon={Network}
            iconColor={status.blue}
            title="Local Network Sharing"
            // A warning, not a description: kept (owner, 2026-11-07), in
            // mobile's words.
            warning={LOCAL_NETWORK_SHARING_WARNING}
            checked={settings.localNetworkSharing}
            onCheckedChange={(v) => save({ localNetworkSharing: v })}
          />

          {/* ── WIREGUARD ─────────────────────────────────────────────── */}
          <SettingsSectionHeader title="WireGuard" />
          <SettingsValueRow icon={Router} iconColor={brand.accent} title="WireGuard Port" value="Automatic" />

          <SettingsCard rowStyle="bare" padding="16px">
            <div className="flex items-center gap-3.5">
              <SlidersHorizontal size={22} color={status.yellow} aria-hidden className="shrink-0" />
              <div className="text-[14px] font-medium" style={{ color: white.w100 }}>
                WireGuard MTU
              </div>
            </div>
            <div className="mt-3 space-y-2">
              <SettingsCheckRow
                title="Automatic (server default)"
                checked={mtuAuto}
                onCheckedChange={(auto) => {
                  setMtuError(null);
                  if (auto) {
                    setMtuDraft('');
                    save({ wireGuardMtu: 0 });
                  } else {
                    setMtuDraft('1420');
                    save({ wireGuardMtu: 1420 });
                  }
                }}
              />
              {!mtuAuto && (
                <BirdoTextField
                  ariaLabel="WireGuard MTU"
                  placeholder="1280-1500"
                  inputMode="numeric"
                  value={mtuDraft}
                  onChange={(raw) => {
                    setMtuDraft(raw.replace(/\D/g, '').slice(0, 4));
                    if (mtuError) setMtuError(null);
                  }}
                  onBlur={commitMtu}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') commitMtu();
                  }}
                  errorText={mtuError}
                />
              )}
            </div>
          </SettingsCard>

          {/* ── Info note ─────────────────────────────────────────────── */}
          <div className="h-2" />
          <SettingsNote icon={Info} live>
            {reapplying
              ? 'Applying settings — reconnecting…'
              : connected
                ? 'Changes apply to your current connection automatically (brief reconnect).'
                : connectionState === 'reconnecting'
                  ? 'Changes apply once you have been connected again for 30 seconds (brief reconnect).'
                  : 'Changes take effect on the next connection.'}
          </SettingsNote>
        </div>
      </div>
    </div>
  );
}
