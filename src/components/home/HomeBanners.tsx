/**
 * Banners above the server selector: administrator rights, DNS protection
 * degraded, and the connection error — with the one action that helps.
 *
 * The error banner used to show whatever string reached `errorMessage`, which
 * for anything Rust raised in the background (auto-reconnect giving up, a
 * failed reapply, a revoked session) was nothing: the pill read "Error" and
 * nothing said why (W2-008). It now reads the error Rust attaches to the
 * status, or the one the user's own command returned, mapped by code.
 *
 * And a saved change that is not in force, which VPN Settings shows too
 * (`NotInForceBanner`), and a connection without the Stealth Mode that is
 * switched on, because the plan does not include it
 * (`STEALTH_NOT_IN_PLAN_COPY`) or did not when it was made
 * (`STEALTH_AFTER_RECONNECT_COPY`).
 */
import { useId, useState } from 'react';
import { CircleAlert, EyeOff, TriangleAlert, ShieldAlert, type LucideIcon } from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { giveUpCopy, vpnErrorCopy, type ErrorAction } from '@/lib/errors';
import { status } from '@/lib/birdo-theme';
import { MacAdminNotice } from '@/components/MacAdminNotice';
import { useAppStore } from '@/store/app-store';
import { selectShownError, selectWithoutStealth } from '@/store/selectors';
import { persistSettings } from '@/session/settings-persist';
import { isMacPlatform } from '@/utils/helpers';
import { retryOwed, useNotInForce } from '@/session/settings-persist';

const ACTION_LABEL: Record<Exclude<ErrorAction, null | 'update' | 'sign_in'>, string> = {
  appeal: 'Ask for a review',
  view_plans: 'View plans',
  open_settings: 'Open Settings',
  choose_server: 'Choose server',
  turn_off_multi_hop: 'Turn off Multi-Hop',
  connect: 'Connect',
  retry: 'Try again',
  disconnect: 'Disconnect',
};

interface HomeBannersProps {
  onAction: (action: ErrorAction) => void;
}

/**
 * The DNS banner's one sentence, whatever Rust reported. Its entries are free
 * text (the IPC shape is a list of strings) and have been technical before
 * ("… SMHNR may race the tunnel" reached a user's screen), so the banner
 * never shows one as its message: they sit behind Details. Accurate for every
 * entry Rust reports today: the tunnel's resolvers could not be set, or an
 * adapter's settings an older version changed could not be put back. Either
 * way names may fail to resolve. It claims no leak, because the DNS guard
 * blocks lookups outside the tunnel while connected.
 */
export const DNS_DEGRADED_COPY = "Some DNS settings couldn't be applied, so some websites may not load.";

/** Android's words, and its button (`SessionCopy.STEALTH_NOT_IN_PLAN`). */
export const STEALTH_NOT_IN_PLAN_COPY =
  "Stealth Mode isn't included in your plan, so this connection isn't disguised.";
export const TURN_OFF_STEALTH_LABEL = 'Turn off Stealth';

/** The same connection once the plan includes it: the server decides at a connect. */
export const STEALTH_AFTER_RECONNECT_COPY =
  "Your plan includes Stealth Mode now, but this connection isn't disguised until you reconnect.";
export const RECONNECT_LABEL = 'Reconnect';

/**
 * Turn the saved switch off. No reapply: the session this is about already
 * runs without Stealth Mode, so a rebuild would change nothing.
 */
const turnOffStealth = () => void persistSettings({ stealthMode: false });

/**
 * A second VPN stands in front of the tunnel's name servers, whichever was
 * started first. Where those lookups go is not known, so this says "may", and
 * the way out is the user's: nothing is taken back by force.
 */
export const NAMES_ELSEWHERE_COPY =
  'Something other than BirdoVPN answers website names on this computer, usually a second VPN program. Pages may ' +
  'not open, and name lookups may go around BirdoVPN. Turn the other program off. If pages still do not open, ' +
  'disconnect and connect again.';

export function HomeBanners({ onAction }: HomeBannersProps) {
  const { isAdmin, dnsDegraded, giveUp, blocking, withoutStealth, namesElsewhere, error } = useAppStore(
    useShallow((s) => ({
      isAdmin: s.isAdmin,
      dnsDegraded: s.dnsDegraded,
      giveUp: s.giveUp,
      // Not known while the block of an ended session is being lifted (MR-3622).
      blocking: s.killSwitchEnding ? null : s.killSwitchBlocking,
      withoutStealth: selectWithoutStealth(s),
      namesElsewhere: s.namesElsewhere,
      error: selectShownError(s),
    })),
  );
  const lifted = useAppStore((s) => s.killSwitchLifted);

  let errorText: string | null = null;
  let action: ErrorAction = null;
  if (giveUp) {
    // Takes priority over the generic error, as on iOS: it is the one message
    // that says reconnecting stopped and whether traffic is still blocked.
    const copy = giveUpCopy(giveUp, error, blocking);
    errorText = copy.message;
    action = copy.action;
  } else if (error) {
    // A kill-switch failure while traffic is held (the kept tunnel, MR-2111)
    // says so, with Disconnect: Try again would repeat the failure.
    const copy = vpnErrorCopy(error, blocking, lifted);
    errorText = copy.message;
    action = copy.action;
  }
  const actionLabel = action && action !== 'update' && action !== 'sign_in' ? ACTION_LABEL[action] : null;

  return (
    <>
      {/* On a Mac this names the way: the Terminal command (MR-3179). */}
      <MacAdminNotice />
      {isAdmin === false && !isMacPlatform() && (
        <BannerRow
          icon={ShieldAlert}
          tone="warning"
          text="BirdoVPN is not running as an administrator, so it cannot connect."
        />
      )}

      {/* DNS degradation: what Rust read back and found wrong (the tunnel's
          resolvers not set, an adapter an older version changed not put
          back). Invisible everywhere else, so it renders on every connection
          state. One human sentence; Rust's own lines behind Details. */}
      {dnsDegraded.length > 0 && (
        <BannerRow icon={TriangleAlert} tone="warning" text={DNS_DEGRADED_COPY} details={dnsDegraded} />
      )}

      {withoutStealth === 'plan' && (
        <BannerRow
          icon={EyeOff}
          tone="warning"
          text={STEALTH_NOT_IN_PLAN_COPY}
          actionLabel={TURN_OFF_STEALTH_LABEL}
          onAction={turnOffStealth}
        />
      )}
      {/* One rebuild with what is saved. One that fails changes no setting. */}
      {withoutStealth === 'reconnect' && (
        <BannerRow
          icon={EyeOff}
          tone="warning"
          text={STEALTH_AFTER_RECONNECT_COPY}
          actionLabel={RECONNECT_LABEL}
          onAction={retryOwed}
        />
      )}

      {namesElsewhere && <BannerRow icon={TriangleAlert} tone="warning" text={NAMES_ELSEWHERE_COPY} />}

      {errorText && (
        <BannerRow
          icon={CircleAlert}
          tone="danger"
          text={errorText}
          actionLabel={actionLabel ?? undefined}
          onAction={action ? () => onAction(action) : undefined}
        />
      )}

      <NotInForceBanner />
    </>
  );
}

/**
 * A saved change that could not be applied to this connection, with Retry, for
 * as long as that is so. The notice raised when it happened lasts 8 seconds.
 * That notice is also what a screen reader hears, once: this is no live
 * region, so it is not read out again on every screen that shows it.
 */
export function NotInForceBanner() {
  const text = useNotInForce();
  if (!text) return null;
  return <BannerRow icon={TriangleAlert} tone="warning" text={text} actionLabel="Retry" onAction={retryOwed} />;
}

const BANNER_TONE = {
  warning: { fg: status.yellowLight, bg: 'rgba(245,158,11,0.10)', border: 'rgba(245,158,11,0.30)' },
  danger: { fg: status.red, bg: status.redBg, border: status.redBorder },
} as const;

function BannerRow({
  icon: Icon,
  tone,
  text,
  actionLabel,
  onAction,
  details,
}: {
  icon: LucideIcon;
  tone: keyof typeof BANNER_TONE;
  text: string;
  actionLabel?: string;
  onAction?: () => void;
  /** Secondary lines, collapsed behind a Details disclosure. */
  details?: string[];
}) {
  const t = BANNER_TONE[tone];
  const [open, setOpen] = useState(false);
  const detailsId = useId();
  const buttonClass = 'shrink-0 rounded-birdo-xs px-2 py-1 text-xs font-semibold hover:bg-white/10';
  return (
    <div
      className="birdo-banner mb-2.5 rounded-2xl px-3.5 py-3"
      style={{ backgroundColor: t.bg, border: `1px solid ${t.border}` }}
    >
      <div className="flex items-center gap-2.5">
        <Icon size={18} color={t.fg} className="shrink-0" aria-hidden />
        <p className="flex-1 text-xs leading-snug" style={{ color: t.fg }}>
          {text}
        </p>
        {details && details.length > 0 && (
          <button
            type="button"
            onClick={() => setOpen((o) => !o)}
            aria-expanded={open}
            aria-controls={detailsId}
            className={buttonClass}
            style={{ color: t.fg }}
          >
            {open ? 'Hide details' : 'Details'}
          </button>
        )}
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className={buttonClass}
            style={{ color: t.fg, border: `1px solid ${t.border}` }}
          >
            {actionLabel}
          </button>
        )}
      </div>
      {details && open && (
        <ul id={detailsId} className="mt-2 list-disc space-y-1 pl-9 text-[11px] leading-snug" style={{ color: t.fg }}>
          {details.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
