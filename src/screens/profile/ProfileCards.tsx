/**
 * The Profile tab's cards: identity (with the connection status row), the
 * anonymous account number, and the subscription summary.
 */
import { useState } from 'react';
import { CircleAlert, Check, Copy, Eye, EyeOff, KeyRound, Shield, ShieldAlert, Star } from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { BirdoCard } from '@/components/birdo';
import { FairUseNote } from '@/components/FairUseNote';
import { brand, hairline, status as statusTokens, surface, white } from '@/lib/birdo-theme';
import { copySensitive } from '@/lib/clipboard';
import { accountDevices } from '@/lib/fair-use';
import { planGradient, planName, planRank } from '@/lib/plan';
import { findLiveServer } from '@/session/vpn-actions';
import { useAppStore, type LoadStatus } from '@/store/app-store';
import { selectDisplayState } from '@/store/selectors';
import {
  UNLIMITED_DATA,
  formatAccountNumber,
  formatDataCap,
  formatDate,
  formatServerMask,
  isMaskedAccountNumber,
  maskAccountNumber,
} from '@/utils/helpers';

// ── Identity ────────────────────────────────────────────────────────────────

export function IdentityCard({ email, plan, isAnon }: { email: string | null; plan: string | null; isAnon: boolean }) {
  // Three distinct states — a real email, a genuinely anonymous account, and an
  // identity we could not load yet. Falling back to "Anonymous" for a null
  // email told users with a real, verified address that they had no account.
  let name: string;
  let subtitle: string;
  if (isAnon) {
    name = 'Anonymous account';
    subtitle = 'No email — private account';
  } else if (!email) {
    name = 'Signed in';
    subtitle = 'Loading your account…';
  } else {
    name = (email.split('@')[0] || email).trim();
    subtitle = email;
  }
  const initial = isAnon || !email ? '·' : (name.charAt(0) || '?').toUpperCase();

  return (
    <BirdoCard cornerRadius={22} padding="20px">
      <div className="flex items-center">
        {/* The user's initial on the plan colour (slate while unknown). */}
        <div
          className="flex h-14 w-14 shrink-0 items-center justify-center rounded-birdo-lg text-[22px] font-bold text-white"
          style={{
            backgroundImage: planGradient(plan ?? 'RECON'),
            boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.18)',
          }}
          aria-hidden
        >
          {initial}
        </div>
        <div className="ml-3.5 min-w-0 flex-1">
          <div className="truncate text-[18px] font-semibold" style={{ color: '#FFFFFF' }}>
            {name}
          </div>
          <div className="truncate text-[13px]" style={{ color: white.w60 }}>
            {subtitle}
          </div>
        </div>
        {plan && (
          <span
            className="shrink-0 rounded-full px-2.5 py-1 text-[10px] font-bold text-white"
            style={{ backgroundImage: planGradient(plan) }}
          >
            {plan.toUpperCase()}
          </span>
        )}
      </div>
      <ConnectionStatusRow />
    </BirdoCard>
  );
}

/** "Protected / Not connected" with the server (iOS ProfileView, P1-parity-033). */
function ConnectionStatusRow() {
  const { protectedNow, serverName } = useAppStore(
    useShallow((s) => {
      const live = s.liveMultiHop
        ? `${s.liveMultiHop.entryName} → ${s.liveMultiHop.exitName}`
        : findLiveServer(s.servers, s.liveServerId, s.liveServerName)?.name ?? s.liveServerName;
      return { protectedNow: selectDisplayState(s) === 'connected', serverName: live };
    }),
  );
  const tint = protectedNow ? statusTokens.green : white.w40;
  return (
    <div
      className="mt-4 flex items-center gap-2.5 rounded-birdo-md px-3.5 py-2.5"
      style={{ backgroundColor: surface.s2 }}
    >
      <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: tint }} aria-hidden />
      <div className="min-w-0 flex-1">
        <div className="text-[13px] font-semibold" style={{ color: white.w100 }}>
          {protectedNow ? 'Protected' : 'Not connected'}
        </div>
        <div className="truncate text-[11px]" style={{ color: white.w60 }}>
          {protectedNow ? (serverName ? `Connected · ${serverName}` : 'Connected') : 'Click Connect to start'}
        </div>
      </div>
      <Shield size={20} color={tint} aria-hidden />
    </div>
  );
}

// ── Anonymous account number (recovery credential) ─────────────────────────
//
// The 24-digit number is the ONLY way back into an anonymous account. Grouped
// in fours with spaces (canonical), copied as digits only — the old copy
// inserted pipes the sign-in field then had to strip — and MASKED until the
// user asks to see it (Account API contract item 86): this tab is on screen
// whenever the window is, and screenshots and screen shares are how a
// credential that is shown in full gets lost.
//
// `null`: an anonymous account whose number the server did not send. The card
// says so instead of showing an empty or made-up number.

//
// MR-1707: once the server masks it (`ANON_NUMBER_MASKING`), `accountNumber`
// holds `********************1234`. That is shown as it is, with no copy and
// no reveal, and the card says where the number can still be had. `onReplace`
// is set only when the replacement flow is switched on (`lib/features.ts`).

export const MASKED_NUMBER_NOTE =
  'Shown once at sign-up or when you replace it. Replace it if you lost it.';

export function AccountNumberCard({
  accountNumber,
  onReplace,
}: {
  accountNumber: string | null;
  onReplace?: () => void;
}) {
  const masked = accountNumber !== null && isMaskedAccountNumber(accountNumber);
  return (
    <BirdoCard cornerRadius={20} padding="16px">
      <div className="flex items-center gap-2">
        <KeyRound size={16} color={brand.accent} aria-hidden />
        <span className="text-[11px] font-bold uppercase tracking-wide" style={{ color: white.w60 }}>
          Account number
        </span>
      </div>
      {accountNumber && masked ? (
        <MaskedNumberRow mask={accountNumber} />
      ) : accountNumber ? (
        <AccountNumberRow accountNumber={accountNumber} />
      ) : (
        <p className="mt-2 text-[12px]" style={{ color: white.w60 }}>
          Your account number was shown once, when this account was created, and can&apos;t be shown
          here. If you saved it, keep it safe: it is the only way back into this account.
        </p>
      )}
      {onReplace && (
        <button
          type="button"
          onClick={onReplace}
          className="mt-3 rounded-birdo-sm px-3 py-1.5 text-[12px] font-semibold transition-colors hover:bg-white/5"
          style={{ color: brand.accentLight, border: `1px solid ${hairline.soft}` }}
        >
          Replace account number
        </button>
      )}
    </BirdoCard>
  );
}

/** The server's mask: shown, never copyable, and with the way to a new number. */
function MaskedNumberRow({ mask }: { mask: string }) {
  return (
    <>
      <div
        className="mt-2.5 flex w-full items-center gap-2 rounded-birdo-sm px-3 py-1.5"
        style={{ backgroundColor: surface.s2, border: `1px solid ${hairline.soft}` }}
      >
        <span
          className="min-w-0 flex-1 truncate font-mono text-[13px] tracking-wide"
          style={{ color: '#FFFFFF' }}
          data-testid="account-number"
        >
          {formatServerMask(mask)}
        </span>
      </div>
      <p className="mt-2 flex items-start gap-1.5 text-[12px]" style={{ color: white.w60 }}>
        <ShieldAlert size={14} color={statusTokens.yellow} aria-hidden className="mt-0.5 shrink-0" />
        <span>{MASKED_NUMBER_NOTE}</span>
      </p>
    </>
  );
}

function AccountNumberRow({ accountNumber }: { accountNumber: string }) {
  const [copied, setCopied] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const pretty = revealed ? formatAccountNumber(accountNumber) : maskAccountNumber(accountNumber);

  const copy = async () => {
    try {
      // MR-1723: kept out of clipboard history and cleared after a minute.
      await copySensitive(accountNumber.replace(/\D/g, ''));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard unavailable — the number is still visible to copy manually */
    }
  };

  return (
    <>
      <div
        className="mt-2.5 flex w-full items-center gap-2 rounded-birdo-sm px-3 py-1.5"
        style={{ backgroundColor: surface.s2, border: `1px solid ${hairline.soft}` }}
      >
        <span
          className="min-w-0 flex-1 truncate font-mono text-[13px] tracking-wide"
          style={{ color: '#FFFFFF' }}
          data-testid="account-number"
        >
          {pretty}
        </span>
        <button
          type="button"
          onClick={() => setRevealed((r) => !r)}
          aria-pressed={revealed}
          aria-label={revealed ? 'Hide account number' : 'Show account number'}
          className="rounded-birdo-xs p-1.5 transition-colors hover:bg-white/5"
        >
          {revealed ? (
            <EyeOff size={16} color={white.w60} aria-hidden />
          ) : (
            <Eye size={16} color={white.w60} aria-hidden />
          )}
        </button>
        <button
          type="button"
          onClick={copy}
          aria-label="Copy account number"
          className="rounded-birdo-xs p-1.5 transition-colors hover:bg-white/5"
        >
          {copied ? (
            <Check size={16} color={brand.accentLight} aria-hidden />
          ) : (
            <Copy size={16} color={white.w60} aria-hidden />
          )}
        </button>
      </div>
      <p className="mt-2 flex items-start gap-1.5 text-[12px]" style={{ color: white.w60 }}>
        <ShieldAlert size={14} color={statusTokens.yellow} aria-hidden className="mt-0.5 shrink-0" />
        <span>
          This is your <strong style={{ color: white.w80 }}>only</strong> way to recover this account.
          Save it somewhere safe — we can&apos;t reset it.
        </span>
      </p>
    </>
  );
}

// ── Subscription summary ─────────────────────────────────────────────────

/** What the plan's date line reads (MR-2396): the account's plan and its dates. */
export interface PlanDates {
  plan: string | null;
  accountStatus: 'active' | 'trialing' | 'expired' | 'cancelled' | 'unknown';
  /** When access ends, credit included (`/auth/me`'s `expiresAt`). */
  expiresAt: string | null;
  /** The next charge while a card subscription renews; otherwise the plan's end. */
  nextBillingDate?: string | null;
  cancelAtPeriodEnd?: boolean | null;
  /** `false`: nothing is charged at that date. Absent counts as renewing. */
  renews?: boolean | null;
  creditDays?: number | null;
  accessUntil?: string | null;
  /** MR-3307: a store could not take the last payment and is still trying. */
  inGracePeriod?: boolean | null;
  /** Who takes the money for the plan, as `/auth/me` names it. */
  planSource?: string | null;
}

interface SubscriptionCardProps extends PlanDates {
  planStatus: LoadStatus;
  maxDevices: number;
  /** The monthly cap in BYTES (`/auth/me`), 0 = none; see `formatDataCap`. */
  bandwidthLimit: number;
  onRetry: () => void;
}

/**
 * True when `raw` (ISO instant or `yyyy-MM-dd`) is already in the past. A plain
 * date counts as lasting to the end of that UTC day. Unparseable is not past.
 */
export function isPastDate(raw: string | null | undefined, now: number = Date.now()): boolean {
  const v = (raw ?? '').trim();
  if (!v) return false;
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(v);
  const t = new Date(dateOnly ? `${v}T23:59:59.999Z` : v).getTime();
  return Number.isFinite(t) && t < now;
}

/**
 * MR-2396 (owner 2026-12-13, "mirror the website"): the line under the plan's
 * name, and the credit line under it, as the website's billing page words
 * them (birdo-web app/dashboard/subscription/page.tsx, with `endsWithoutCharge`
 * from lib/plan-date.ts). Twin of Android's `planLine` (Mobile #755).
 *
 * `expiresAt` is when access ends, credit included: later than the next
 * charge by the credit days, so "Renews <expiresAt>" named the wrong day. It
 * is the date only for an older server that sends no `nextBillingDate`, and
 * that answer reads as it did before.
 */
export function planDateLine(p: PlanDates, now: number = Date.now()): { subtitle: string; credit: string | null } {
  const isActive = p.accountStatus === 'active' || p.accountStatus === 'trialing';
  const paid = (planRank(p.plan) ?? 0) >= 1;
  // MR-2260: the free plan never renews (the server's period for it is a
  // monthly metering window).
  if (!paid) return { subtitle: 'Free tier — upgrade for premium', credit: null };

  const days = p.creditDays ?? 0;
  const credit =
    days > 0
      ? days === 1
        ? '1 more day from vouchers, referrals or grants is kept for after your card subscription ends.'
        : `${days} more days from vouchers, referrals or grants are kept for after your card subscription ends.`
      : null;

  // A date already behind us is never shown.
  const date = isPastDate(p.nextBillingDate, now) ? null : formatDate(p.nextBillingDate);
  if (date) {
    // Set to end, or nothing charges for it (a voucher, referral, grant or
    // crypto plan, or a store that could not take the payment): access just
    // ends. "Renews" would be a lie.
    const endsWithoutCharge =
      p.cancelAtPeriodEnd === true || (isActive && (p.renews === false || p.inGracePeriod === true));
    const label = endsWithoutCharge ? 'Access until' : isActive ? 'Renews' : 'Expires';
    return { subtitle: `${label} ${date}`, credit };
  }
  // The charge date has gone, and the credit still gives access.
  const until = isPastDate(p.accessUntil, now) ? null : formatDate(p.accessUntil);
  if (until) return { subtitle: `Access until ${until}`, credit };
  // A server older than web PR 1185 sends no nextBillingDate: the line as
  // before, from expiresAt. Only an active plan "Renews".
  const ends = p.nextBillingDate == null && !isPastDate(p.expiresAt, now) ? formatDate(p.expiresAt) : null;
  if (ends) return { subtitle: `${isActive ? 'Renews' : 'Access until'} ${ends}`, credit };
  return { subtitle: isActive ? 'Active subscription' : 'Free tier — upgrade for premium', credit };
}

/**
 * MR-3307: a store could not take the last payment and is still trying. The
 * card then says "Access until", and this says why and where to put it right,
 * as the website and the phone apps do. Nothing without a day to come, or when
 * the server names no store.
 */
export function failedPaymentNote(p: PlanDates, now: number = Date.now()): string | null {
  const isActive = p.accountStatus === 'active' || p.accountStatus === 'trialing';
  if (p.inGracePeriod !== true || !isActive || !p.nextBillingDate || isPastDate(p.nextBillingDate, now)) return null;
  switch (p.planSource) {
    case 'APPLE_APP_STORE':
      return 'Payment failed. Apple will try again. To keep your plan, update your payment method in Settings › Apple Account › Payment & Shipping on your Apple device.';
    case 'GOOGLE_PLAY':
      return 'Payment failed. Google Play will try again. To keep your plan, update your payment method in the Play Store under Payments & subscriptions.';
    default:
      return null;
  }
}

export function SubscriptionCard({
  plan,
  planStatus,
  accountStatus,
  expiresAt,
  nextBillingDate,
  cancelAtPeriodEnd,
  renews,
  creditDays,
  accessUntil,
  inGracePeriod,
  planSource,
  maxDevices,
  bandwidthLimit,
  onRetry,
}: SubscriptionCardProps) {
  // Unknown is NOT Free (W2-011): no "Free plan", no "0 devices", no
  // "INACTIVE" — say it is loading, or that it failed, and offer Retry.
  if (plan === null) {
    return (
      <BirdoCard cornerRadius={20} padding="18px">
        {planStatus === 'error' ? (
          <div className="flex items-center gap-3">
            <CircleAlert size={20} color={statusTokens.red} aria-hidden className="shrink-0" />
            <p className="flex-1 text-[13px]" style={{ color: white.w80 }}>
              Couldn't load your plan.
            </p>
            <button
              type="button"
              onClick={onRetry}
              className="shrink-0 rounded-birdo-sm px-3 py-1.5 text-[13px] font-semibold"
              style={{ backgroundColor: brand.accentBg, color: brand.accentSoft }}
            >
              Retry
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-3" aria-busy="true">
            <span
              className="h-12 w-12 shrink-0 animate-pulse rounded-birdo-md motion-reduce:animate-none"
              style={{ backgroundColor: surface.s2 }}
              aria-hidden
            />
            <p className="text-[13px]" style={{ color: white.w60 }}>
              Loading your plan…
            </p>
          </div>
        )}
      </BirdoCard>
    );
  }

  const isActive = accountStatus === 'active' || accountStatus === 'trialing';
  const paid = (planRank(plan) ?? 0) >= 1;
  const dates: PlanDates = {
    plan,
    accountStatus,
    expiresAt,
    nextBillingDate,
    cancelAtPeriodEnd,
    renews,
    creditDays,
    accessUntil,
    inGracePeriod,
    planSource,
  };
  const { subtitle, credit } = planDateLine(dates);
  const paymentNote = failedPaymentNote(dates);

  const dataCap = formatDataCap(bandwidthLimit);
  const chips = [
    `${maxDevices} device${maxDevices === 1 ? '' : 's'}`,
    dataCap,
    ...(paid ? ['Premium servers'] : []),
  ];
  // MR-3029: "Unlimited data" always carries the fair-use note, with the
  // account's own device limit.
  const unlimited = dataCap === UNLIMITED_DATA;

  return (
    <BirdoCard cornerRadius={20} padding="18px">
      <div className="flex flex-col gap-3.5">
        <div className="flex items-center">
          <div
            className="flex h-12 w-12 shrink-0 items-center justify-center rounded-birdo-md"
            style={{ backgroundImage: planGradient(plan) }}
          >
            <Star size={20} color="#FFFFFF" aria-hidden />
          </div>
          <div className="ml-3.5 min-w-0 flex-1">
            <div className="truncate text-[16px] font-semibold" style={{ color: '#FFFFFF' }}>
              {planName(plan)} plan
            </div>
            <div className="truncate text-[12px]" style={{ color: white.w60 }}>
              {subtitle}
            </div>
          </div>
          <span
            className="birdo-badge shrink-0 rounded-full px-2.5 py-1 text-[10px] font-bold"
            style={{
              backgroundColor: isActive ? statusTokens.greenBg : surface.s2,
              color: isActive ? statusTokens.green : white.w60,
            }}
          >
            {isActive ? 'ACTIVE' : 'INACTIVE'}
          </span>
        </div>

        {/* MR-2396, as the website: credit on a card subscription runs after it ends. */}
        {credit && (
          <p className="text-[12px]" style={{ color: white.w60 }}>
            {credit}
          </p>
        )}

        {paymentNote && (
          <p className="flex items-start gap-1.5 text-[12px]" style={{ color: white.w80 }}>
            <CircleAlert size={14} color={statusTokens.yellow} aria-hidden className="mt-0.5 shrink-0" />
            <span>{paymentNote}</span>
          </p>
        )}

        <div className="flex flex-wrap gap-2">
          {chips.map((label) => (
            <span
              key={label}
              className="rounded-birdo-sm px-2.5 py-1.5 text-[11px] font-medium"
              style={{ backgroundColor: surface.s2, border: `1px solid ${hairline.soft}`, color: white.w60 }}
            >
              {label}
            </span>
          ))}
        </div>
        {unlimited && <FairUseNote devices={accountDevices(maxDevices, plan)} />}
      </div>
    </BirdoCard>
  );
}
