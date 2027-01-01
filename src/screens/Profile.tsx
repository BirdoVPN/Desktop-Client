/**
 * Profile — top-level tab root.
 *
 * Identity card (with the connection status row), the anonymous account
 * number, the subscription summary, and the account actions kept IN-APP:
 * redeem voucher, export data, delete account and sign out. Managing a paid
 * subscription and the legal links live on the web (dashboard.birdo.app).
 * Usage moved to the Limit tab (P1-parity-009).
 *
 * MR-2335: an account deletion waiting out its 24-hour hold shows as a banner
 * at the top, with Cancel (`PendingDeletion.tsx`), read on open and on focus.
 */
import { useCallback, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { openUrl } from '@tauri-apps/plugin-opener';
import { useShallow } from 'zustand/react/shallow';
import { Gift, LogOut, Trash, Download, CreditCard } from 'lucide-react';
import { useAppStore } from '@/store/app-store';
import { selectTunnelActive } from '@/store/selectors';
import { BirdoCard, BirdoSectionHeader, BirdoNavRow } from '@/components/birdo';
import { SignOutDialog } from '@/components/home/SignOutDialog';
import { brand, status as statusTokens } from '@/lib/birdo-theme';
import { askingSession } from '@/lib/asking-session';
import { planRank } from '@/lib/plan';
import { BILLING_URL } from '@/lib/links';
import { displayableEmail, resolveAnonymousAccount } from '@/utils/helpers';
import { anonNumberRotationEnabled } from '@/lib/features';
import { loadSubscription } from '@/session/session-data';
import { signOut } from '@/session/session';
import { HOLD_READ_WAIT_MS, refreshHeldDeletionWithin, usePendingDeletion } from '@/session/held-deletion';
import { clearHeldDeletion, getHeldDeletion } from '@/lib/held-deletion';
import { AccountNumberCard, IdentityCard, SubscriptionCard } from './profile/ProfileCards';
import { DeleteAccountDialog } from './profile/DeleteAccountDialog';
import { PendingDeletionBanner } from './profile/PendingDeletion';
import { ReplaceAccountNumberDialog } from './profile/ReplaceAccountNumberDialog';
import { VoucherRedeemDialog } from './profile/VoucherRedeemDialog';

export {
  PREFLIGHT_WEB_CANCELLED,
  STORE_BILLING_WARNING,
  preflightStoreWarning,
  type DeleteAccountResult,
  type DeletionPreflight,
  type DeletionHold,
  HOLD_OFFER_NUMBER,
  HOLD_OFFER_CODE,
} from './profile/DeleteAccountDialog';

export function Profile() {
  const { account, planStatus, userEmail, logout, pushRoute, tunnelActive } = useAppStore(
    useShallow((s) => ({
      account: s.account,
      planStatus: s.planStatus,
      userEmail: s.userEmail,
      logout: s.logout,
      pushRoute: s.pushRoute,
      tunnelActive: selectTunnelActive(s),
    })),
  );
  // Unknown (null) is not free: offer "View plans" only when the plan is KNOWN
  // to be the free one, "Manage Subscription" when known to be paid.
  const rank = planRank(account.plan);
  const isFreeTier = rank === 0;
  // The email is mirrored in both `account.email` and `userEmail` (set at
  // sign-in); fall back so the card never reads "Anonymous" for a real user.
  // MR-2014: never the synthetic anonymous address, even before `/auth/me`
  // has said the account is anonymous (the card then reads "Signed in").
  const resolvedEmail = displayableEmail(account.email ?? userEmail);
  // An anonymous account's email is never rendered; its number is shown
  // instead — both from `/auth/me`'s own fields (item 86, MR-918).
  const { isAnon, accountNumber } = resolveAnonymousAccount(account);

  const [showVoucherDialog, setShowVoucherDialog] = useState(false);
  const [showDeleteDialog, setShowDeleteDialog] = useState(false);
  const [showReplaceDialog, setShowReplaceDialog] = useState(false);
  const [exportState, setExportState] = useState<'idle' | 'working' | 'done' | 'error'>('idle');
  const pendingDeletion = usePendingDeletion();
  // MR-2335: while a deletion is on hold, Sign out asks first (the shared
  // `SignOutDialog`): it says what signing out does to that hold, by where the
  // hold came from, and offers Cancel deletion.
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  // With no hold known yet (Profile's own opening read may still be out),
  // Sign out reads the list before deciding, so a fast click cannot skip
  // the warning. The row is disabled meanwhile, for at most
  // HOLD_READ_WAIT_MS: a read that fails or is slower opens the confirmation
  // too, which says it could not check.
  const [checkingHold, setCheckingHold] = useState(false);
  const handleSignOut = async () => {
    if (checkingHold) return;
    let answered = true;
    if (!getHeldDeletion()) {
      setCheckingHold(true);
      try {
        // Part of the Sign Out (MR-2532): once, never refreshed.
        answered = await refreshHeldDeletionWithin(HOLD_READ_WAIT_MS, { signingOut: true });
      } finally {
        setCheckingHold(false);
      }
    }
    if (getHeldDeletion() || !answered) setConfirmSignOut(true);
    else void signOut();
  };

  // GDPR data export (Art. 20). The backend command returns the full JSON blob;
  // save it via a webview download so the user gets a file with no extra plugin.
  const handleExportData = useCallback(async () => {
    if (exportState === 'working') return;
    setExportState('working');
    const stillSignedIn = askingSession();
    try {
      const data = await invoke<unknown>('export_user_data');
      if (!stillSignedIn()) return;
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'birdo-account-data.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setExportState('done');
      setTimeout(() => setExportState('idle'), 2500);
    } catch {
      setExportState('error');
      setTimeout(() => setExportState('idle'), 3000);
    }
  }, [exportState]);

  return (
    // Transparent so the App-level PixelCanvas backdrop shows through.
    <div className="h-full overflow-y-auto">
      <div className="px-5 pb-2 pt-6">
        <h1 className="text-[22px] font-semibold" style={{ color: '#FFFFFF' }}>
          Profile
        </h1>
      </div>

      <div className="flex flex-col gap-3 px-5 pb-12 pt-2">
        {pendingDeletion.hold && <PendingDeletionBanner hold={pendingDeletion.hold} />}

        <IdentityCard email={resolvedEmail} plan={account.plan} isAnon={isAnon} />

        {isAnon && (
          <AccountNumberCard
            accountNumber={accountNumber}
            onReplace={anonNumberRotationEnabled() ? () => setShowReplaceDialog(true) : undefined}
          />
        )}

        <SubscriptionCard
          plan={account.plan}
          planStatus={planStatus}
          accountStatus={account.status}
          expiresAt={account.expiresAt}
          nextBillingDate={account.nextBillingDate}
          cancelAtPeriodEnd={account.cancelAtPeriodEnd}
          renews={account.renews}
          creditDays={account.creditDays}
          accessUntil={account.accessUntil}
          inGracePeriod={account.inGracePeriod}
          planSource={account.planSource}
          maxDevices={account.maxDevices}
          bandwidthLimit={account.bandwidthLimit}
          onRetry={() => void loadSubscription(true)}
        />

        {/* ── ACCOUNT ─────────────────────────────────────────────────── */}
        <div className="mt-1">
          <BirdoSectionHeader title="Account" />
          <BirdoCard padding="0.25rem">
            <BirdoNavRow
              title={rank === null || isFreeTier ? 'View plans' : 'Manage Subscription'}
              leadingIcon={CreditCard}
              leadingTint={brand.accent}
              onClick={
                rank === null || isFreeTier
                  ? () => pushRoute('pricing')
                  : () => {
                      void openUrl(BILLING_URL).catch(() => {});
                    }
              }
            />
            <BirdoNavRow
              title="Redeem voucher"
              leadingIcon={Gift}
              leadingTint={brand.accentSoft}
              onClick={() => setShowVoucherDialog(true)}
            />
            <BirdoNavRow
              title="Export my data"
              subtitle={
                exportState === 'working'
                  ? 'Preparing your data…'
                  : exportState === 'done'
                    ? 'Saved to your downloads'
                    : exportState === 'error'
                      ? 'Export failed — try again'
                      : undefined
              }
              leadingIcon={Download}
              leadingTint={statusTokens.blue}
              onClick={handleExportData}
            />
            <BirdoNavRow
              title="Delete Account"
              leadingIcon={Trash}
              leadingTint={statusTokens.red}
              onClick={() => setShowDeleteDialog(true)}
            />
          </BirdoCard>
        </div>

        {/* ── SESSION ─────────────────────────────────────────────────── */}
        <div className="mt-1">
          <BirdoSectionHeader title="Session" />
          <BirdoCard padding="0.25rem">
            <BirdoNavRow
              title="Sign out"
              subtitle={isAnon ? 'Anonymous account' : (resolvedEmail ?? undefined)}
              leadingIcon={LogOut}
              leadingTint={statusTokens.red}
              enabled={!checkingHold}
              onClick={() => void handleSignOut()}
            />
          </BirdoCard>
        </div>
      </div>

      <VoucherRedeemDialog
        open={showVoucherDialog}
        onDismiss={() => setShowVoucherDialog(false)}
        onRedeemed={() => void loadSubscription(true)}
      />
      {showReplaceDialog && (
        <ReplaceAccountNumberDialog
          open
          hasPassword={account.hasPassword}
          onDismiss={() => setShowReplaceDialog(false)}
        />
      )}
      <SignOutDialog
        open={confirmSignOut}
        stillConnected={tunnelActive}
        onClose={() => setConfirmSignOut(false)}
      />
      {showDeleteDialog && (
        <DeleteAccountDialog
          open
          // Authoritative from /auth/me, and deliberately NOT combined with
          // `isAnon`: an anonymous user who set a password on the website
          // still has one, and the backend will demand it.
          hasPassword={account.hasPassword}
          onDismiss={() => setShowDeleteDialog(false)}
          onDeleted={() => {
            // Rust has ended the session and cleared everything. At once: a
            // request sent now would be told that the session has expired.
            clearHeldDeletion();
            logout();
          }}
        />
      )}
    </div>
  );
}
